"""Connect HECV to the hash-pinned FastTrack A1 static-review stages."""

from __future__ import annotations

import json
import sys
import time
from dataclasses import replace
from pathlib import Path
from types import MethodType

from .a1_resource_evidence import install
from .candidate_capacity import review_pending
from .codeql_evidence import sha, source_hash
from .dag_harness import AgentTeam
from .experiment_policy import BudgetExceeded, RequestJournal, request_reserve
from .fasttrack import baseline, build_runner
from .fasttrack_supplement import verify_seal
from .hecv_defensive import ReviewScope, run_defensive_review
from .resource_references import ResourceReferences, resource_identity
from .web_output_evidence import resource_followups, web_output_packets


_INITIAL_FOCUSES = 8
_SOURCE_WINDOW_LINES = 40
_RELATED_WINDOWS = 3


class _DiscoveryReady(Exception):
    """Stop the baseline before its first legacy reasoning turn."""


def _write(path: Path, value) -> None:
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def _rows(path: Path, values) -> None:
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in values), encoding="utf-8")


def _read_rows(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def _resume_state(directory, expected_source_hash):
    directory = Path(directory).resolve()
    verify_seal(directory, "SHA256SUMS")
    verify_seal(directory / "hecv", "SHA256SUMS")
    binding = json.loads((directory / "hecv/binding.json").read_bytes())
    if binding["source_sha256"] != expected_source_hash:
        raise ValueError("Continuation source differs from its sealed checkpoint.")
    summary = json.loads((directory / "hecv/summary.json").read_bytes())
    scopes = {row["scope_id"]: ReviewScope(**row) for row in binding["scopes"]}
    hypotheses = {row["hypothesis_id"]: row for row in summary["hypotheses"]}
    evidence, relations = {}, {}
    delivered = {}
    for event in _read_rows(directory / "hecv/evidence.jsonl"):
        if event.get("event") == "RETRIEVED":
            scope_id = event.get("scope_id") or hypotheses[event["hypothesis_id"]]["scope_id"]
            evidence.setdefault(scope_id, {}).update(event.get("items", {}))
            if scope_id not in scopes:
                proof = next(p for p in event["items"].values()
                             if p.get("resource_id", p.get("method_id")) == scope_id)
                scopes[scope_id] = ReviewScope(scope_id, "Continue the previously read source scope",
                                               proof["file"], proof["start_line"], proof["end_line"])
            if "relations" in event:
                relations[scope_id] = event["relations"]
        if event.get("event") == "DELIVERED" and event.get("role") == "explorer":
            delivered.setdefault(event["hypothesis_id"], []).append(event["evidence_ids"])
    from .hecv_defensive import _connection_key, _hash

    fingerprints = []
    positions = {}
    for task in _read_rows(directory / "hecv/investigations.jsonl"):
        if "report" not in task:
            continue
        identity = task["hypothesis_id"]
        offset = positions.get(identity, 0)
        ids = delivered[identity][offset]
        positions[identity] = offset + 1
        fingerprints.append(_hash([_connection_key(task["scope_id"], task["value_anchor"], task["consumer_anchor"]),
                                   task["open_connection"], sorted(ids)]))
    return {**summary, "source": str(directory), "scopes": scopes, "scope_evidence": evidence,
            "relations": relations, "fingerprints": fingerprints,
            "initial_discovery": json.loads((directory / "initial-discovery.json").read_bytes()),
            "frontier": {key: ReviewScope(**row) for key, row in summary["pending_project_scopes"].items()}}


def _discovery(runner) -> list[dict]:
    leads = []
    original = runner.explore

    def capture(self, lead):
        leads.extend((lead, *self.queue))
        raise _DiscoveryReady

    runner.explore = MethodType(capture, runner)
    try:
        runner.run()
    except _DiscoveryReady:
        pass
    finally:
        runner.explore = original
    if runner.stop or runner.last_error:
        raise ValueError(f"Frozen A1 Discovery did not complete: {runner.stop or runner.last_error}")
    return leads


def _method_window(method, control, start_line):
    return ReviewScope(method.entity_id, control, method.repository_relative_path, start_line,
                       min(start_line + _SOURCE_WINDOW_LINES - 1, method.end_line))


def _candidate_cwe(value):
    if isinstance(value, str):
        return value.strip().removeprefix("tentative ")
    return value


def _followup_windows(runner, scope, methods_in_file):
    options = {}
    focus = runner.methods[scope.scope_id]
    if scope.end_line < focus.end_line:
        options["next-window"] = _method_window(focus, "Read the next part of this method", scope.end_line + 1)
    seen = {scope.scope_id}
    for relation in runner.neighbors(scope.scope_id)[:_RELATED_WINDOWS]:
        method = runner.methods[relation["method_id"]]
        if method.entity_id in seen:
            continue
        start = max(method.start_line, min(relation["line"] - 10, method.end_line))
        options[f"related-{len(seen)}"] = _method_window(
            method, f"{relation['relation']}: {method.qualified_name}", start)
        seen.add(method.entity_id)
    nearby = sorted(
        (method for method in methods_in_file if method.entity_id not in seen),
        key=lambda method: (
            method.enclosing_type != focus.enclosing_type,
            min(abs(method.start_line - focus.end_line), abs(focus.start_line - method.end_line)),
            method.start_line, method.entity_id,
        ),
    )
    for method in nearby[:_RELATED_WINDOWS + 1 - len(seen)]:
        options[f"nearby-{len(seen)}"] = _method_window(
            method, f"Nearby declaration: {method.qualified_name}. No call relation is implied.", method.start_line)
        seen.add(method.entity_id)
    return options


def run_a1_hecv(
    *, project_id, root, expected_source_hash, provider, output, frozen_a1,
    investigator, explorer, policy_factory, binding, behavior=None,
    connection_review=True,
    resume_from=None, complete_queue=False,
):
    """Run one project using a single physical request journal and A1 review implementation."""
    root, output = Path(root).resolve(), Path(output).resolve()
    if output.is_relative_to(root):
        raise ValueError("Output must be outside the source tree.")
    started = time.monotonic()
    base = baseline(frozen_a1)
    if provider.repository != root or source_hash(root) != expected_source_hash:
        raise ValueError("The static inputs do not match the frozen source.")
    output.mkdir()
    a1_output = output / "a1"
    a1_output.mkdir()
    journal = RequestJournal(output / "requests.jsonl", max_requests=sys.maxsize if complete_queue else 28,
                             max_tokens=sys.maxsize if complete_queue else 300_000,
                             max_seconds=sys.maxsize if complete_queue else 1200, binding=binding)
    discovery = journal.wrap(policy_factory(base.PROMPTS["discovery"]))
    verification_policy = policy_factory(base.PROMPTS["verification"])
    verification = journal.wrap(verification_policy)

    def unused_reasoning(_):
        raise AssertionError("HECV owns the reasoning stage.")

    runner = build_runner(
        root, a1_output, AgentTeam(discovery, unused_reasoning, verification),
        r12_implementation=frozen_a1, strategy="A1",
        limits=replace(base.BenchmarkLimits(), max_candidates=None, per_cwe=None),
        static_graph=provider.graph_path, static_report=provider.static_report,
        tool_limit=sys.maxsize if complete_queue else 128,
        clip_source_windows=True,
        request_headroom=lambda: journal.max_requests - journal.requests,
        token_headroom=lambda: max(0, journal.max_tokens - journal.tokens),
    )
    promotions = []
    phases, result = {}, {}
    early_error = None
    resumed = None
    try:
        resumed = _resume_state(resume_from, expected_source_hash) if resume_from else None
        if resumed:
            runner.inventory()
            runner.activate_reads()
            leads = resumed["initial_discovery"]
            runner.evidence.update({row["evidence_id"]: row for row in _read_rows(Path(resume_from) / "source-evidence.jsonl")})
            runner.candidates.update({row["candidate_path_id"]: row for row in _read_rows(Path(resume_from) / "candidates.jsonl")})
            runner.reviews.update({row["candidate_path_id"]: row for row in _read_rows(Path(resume_from) / "reviews.jsonl")})
            _write(output / "continuation.json", {"source": str(Path(resume_from).resolve()),
                "sealed_manifest_sha256": sha(Path(resume_from) / "SHA256SUMS"),
                "inherited_cost": json.loads((Path(resume_from) / "finished.json").read_bytes()),
                "inherited_prefix": _read_rows(Path(resume_from) / "discovery-reuse.jsonl"),
                "complete_queue": complete_queue, "prior_responses_replayed": 0})
        else:
            leads = _discovery(runner)
        _write(output / "initial-discovery.json", leads)
        phases["discovery"] = "COMPLETE"
        scopes = []
        selected = set()
        packets = {}
        resource_windows = {}
        visible = {}
        methods_by_file = {}
        for method in runner.methods.values():
            methods_by_file.setdefault(method.repository_relative_path, []).append(method)

        references = ResourceReferences(root, runner.ast.parser)
        for proofs, relations, truncations, followups in (() if resumed else web_output_packets(runner, references)):
            page = proofs[0]
            scope_id = page["resource_id"]
            scopes.append(ReviewScope(scope_id, "Investigate Web output consumption and its referenced inputs",
                                      page["file"], page["start_line"], page["end_line"]))
            for proof in proofs:
                runner.evidence.setdefault(proof["evidence_id"], proof)
            packets[scope_id] = {
                "root_id": page["evidence_id"], "relations": relations, "truncations": truncations,
                "followups": followups,
                "evidence": {proof["evidence_id"]: {
                    "type": "SOURCE", "source_tree_sha256": expected_source_hash, **proof,
                } for proof in proofs},
            }
        install(runner, automatic=False, candidate_windows=lambda: visible)

        if resumed:
            scopes = list(resumed["scopes"].values())
            selected.update(scope.scope_id for scope in scopes if scope.scope_id in runner.methods)
            for scope in scopes:
                if scope.scope_id in runner.methods:
                    continue
                proofs = resumed["scope_evidence"][scope.scope_id]
                root_proof = next(p for p in proofs.values() if p.get("resource_id") == scope.scope_id
                                  and p["start_line"] == scope.start_line and p["end_line"] == scope.end_line)
                links = resumed["relations"].get(scope.scope_id, [])
                scripts = list(dict.fromkeys(link["to_file"] for link in links
                                             if link.get("kind") == "SCRIPT_SRC" and link.get("to_file")))
                packets[scope.scope_id] = {"root_id": root_proof["evidence_id"], "evidence": proofs,
                    "relations": links, "truncations": [],
                    "followups": resource_followups(references, proofs.values(), scripts)}

        for lead in ([] if resumed else leads):
            method_id = lead["method_id"]
            if method_id in selected:
                continue
            method = runner.methods[method_id]
            selected.add(method_id)
            scopes.append(_method_window(method, "Review the protection and input handling in this method",
                                         method.start_line))
            if len(scopes) == _INITIAL_FOCUSES:
                break

        def followup_scopes(scope):
            if scope.scope_id in packets:
                choices = {}
                packet = packets[scope.scope_id]
                for item in packet["followups"]:
                    if any(p["file"] == item["file"] and p["start_line"] <= item["start_line"]
                           and p["end_line"] >= item["end_line"] for p in runner.evidence.values()):
                        continue
                    option = ReviewScope(item["resource_id"], item["control"], item["file"],
                                         item["start_line"], item["end_line"])
                    resource_windows[(option.scope_id, option.start_line, option.end_line)] = option
                    choices[f"resource-{len(choices) + 1}"] = option
                    if len(choices) == _RELATED_WINDOWS:
                        return choices
                read = {(proof.get("method_id"), proof["start_line"], proof["end_line"])
                        for proof in packet["evidence"].values()}
                for link in packet["relations"]:
                    if link["kind"] != "ROUTE_LITERAL_MATCH" or link["status"] != "RESOLVED":
                        continue
                    method = runner.methods[link["method_id"]]
                    endpoint = _method_window(method, "Read the referenced endpoint", method.start_line)
                    for option in (endpoint, *_followup_windows(
                        runner, endpoint, methods_by_file[endpoint.file]
                    ).values()):
                        key = (option.scope_id, option.start_line, option.end_line)
                        if key not in read:
                            choices[f"web-related-{len(choices) + 1}"] = option
                            read.add(key)
                        if len(choices) == _RELATED_WINDOWS:
                            return choices
                return choices
            return _followup_windows(runner, scope, methods_by_file[scope.file])

        def read_scope(scope):
            packet = packets.get(scope.scope_id)
            if packet:
                proof = runner.evidence[packet["root_id"]]
            elif scope.scope_id not in runner.methods:
                key = scope.scope_id, scope.start_line, scope.end_line
                if resource_windows.get(key) != scope:
                    raise ValueError("Resource follow-up must match an offered source window.")
                extra = references.build([], methods=runner.methods, window_limit=min(
                    1, runner.tool_limit - runner.tool_calls),
                    resource_ranges=[(scope.file, scope.start_line, scope.end_line)], window_bytes=5_000)
                runner.tool_calls += len(extra["window_reads"])
                if not extra["source_evidence"]:
                    raise ValueError("Resource follow-up exceeds the source-read bounds.")
                proof = extra["source_evidence"][0]
                if proof["resource_id"] != scope.scope_id:
                    raise ValueError("Resource changed before its follow-up read.")
                runner.evidence[proof["evidence_id"]] = proof
                for owner in packets.values():
                    owner["followups"] = [item for item in owner["followups"] if (
                        item["resource_id"], item["start_line"], item["end_line"]
                    ) != key]
            else:
                proof = runner.read(scope.scope_id, scope.start_line, scope.end_line)
            return proof["evidence_id"], {"type": "SOURCE", "source_tree_sha256": expected_source_hash, **proof}

        frontier = {}
        for file, (_, lines, file_hash) in sorted(references.files.items()):
            if Path(file).suffix.lower() not in {".html", ".htm", ".ftl", ".jsp"} or not lines:
                continue
            identity = resource_identity(file, file_hash)
            if identity not in packets:
                frontier[identity] = ReviewScope(identity, "Inspect concrete values and consumers in this referenced page",
                                                file, 1, min(40, len(lines)))
        for lead in leads:
            identity = lead["method_id"]
            if identity not in selected:
                method = runner.methods[identity]
                frontier.setdefault(identity, _method_window(
                    method, "Unprocessed Discovery source lead. Inspect its actual values and consumers.", method.start_line))
        if resumed:
            frontier = dict(sorted(resumed["frontier"].items(), key=lambda pair: (
                not pair[0].startswith("resource-"), pair[1].file, pair[1].start_line, pair[0])))

        def project_scope_options():
            return {key: {"scope_id": value.scope_id, "file": value.file, "start_line": value.start_line,
                          "end_line": value.end_line, "control": value.control} for key, value in frontier.items()}

        def next_project_scope(identity=None):
            if not frontier:
                return None
            scope = frontier.pop(identity if identity in frontier else next(iter(frontier)))
            if scope.scope_id not in runner.methods:
                for proofs, relations, truncations, followups in web_output_packets(
                    runner, references, maximum=1, only_page=scope.file
                ):
                    page = proofs[0]
                    for proof in proofs:
                        runner.evidence.setdefault(proof["evidence_id"], proof)
                    packet = {"root_id": page["evidence_id"], "relations": relations,
                              "truncations": truncations, "followups": followups,
                              "evidence": {proof["evidence_id"]: {
                                  "type": "SOURCE", "source_tree_sha256": expected_source_hash, **proof,
                              } for proof in proofs}}
                    packets[scope.scope_id] = packet
                    return ReviewScope(scope.scope_id, scope.control, scope.file,
                                       page["start_line"], page["end_line"]), packet
                resource_windows[(scope.scope_id, scope.start_line, scope.end_line)] = scope
                proof_id, row = read_scope(scope)
                proof = runner.evidence[proof_id]
                packets[scope.scope_id] = {"root_id": proof_id, "relations": [], "truncations": [],
                                          "followups": [], "evidence": {proof_id: row}}
                return scope, packets[scope.scope_id]
            return scope, {}

        def promote(draft, hypothesis):
            item = {
                "hypothesis_id": hypothesis["hypothesis_id"],
                "parent_hypothesis_ids": ([hypothesis["parent_hypothesis_id"]]
                                          if hypothesis["parent_hypothesis_id"] else []),
                "supporting_evidence_ids": hypothesis["supporting"],
                "counter_evidence_ids": hypothesis["counter"],
                "unknown_conditions": hypothesis["unknowns"],
                "investigation_ids": hypothesis["investigation_ids"],
            }
            submitted = {**draft, "cwe": _candidate_cwe(draft.get("cwe")), "uncertainties": list(dict.fromkeys(
                [*draft.get("uncertainties", []), *hypothesis["unknowns"]]
            ))}
            before = set(runner.candidates)
            visible.update((key, runner.evidence[key]) for key in hypothesis["evidence_ids"]
                           if key in runner.evidence)
            try:
                candidate_id = runner.candidate(submitted)
                if candidate_id is None:
                    raise ValueError("Frozen A1 candidate cap reached.")
            except (ValueError, TypeError, KeyError, AttributeError) as error:
                row = {**item, "accepted": False, "reason": str(error)}
                promotions.append(row)
                _rows(output / "candidate-ledger.jsonl", promotions)
                return row
            finally:
                visible.clear()
            row = {**item, "accepted": True, "candidate_id": candidate_id, "duplicate": candidate_id in before}
            promotions.append(row)
            _rows(output / "candidate-ledger.jsonl", promotions)
            if candidate_id not in runner.reviews:
                # Review accepted candidates before sending any further exploration requests.
                candidate = runner.candidates[candidate_id]
                context = {"role": "verification", "task": "benchmark_verification", "benchmark_first": True,
                           "candidates": [candidate], "source_evidence": [
                               {**runner.evidence[key], "source": base.source_safe(runner.evidence[key]["source"])}
                               for key in sorted(candidate["evidence_refs"])
                           ]}
                needed, _ = request_reserve(context, verification_policy)
                runner.checkpoint()
                if journal.requests >= journal.max_requests or journal.tokens + needed > journal.max_tokens:
                    raise BudgetExceeded("Insufficient budget for pending A1 Verification.")
                review_pending(runner, [candidate_id])
                if candidate_id not in runner.reviews:
                    raise ValueError("Frozen A1 Verification left an accepted candidate incomplete.")
            return row

        if scopes:
            result = run_defensive_review(
                project_id=project_id, root=root, expected_source_hash=expected_source_hash,
                scopes=tuple(scopes), investigator=investigator, explorer=explorer,
                output=output / "hecv", codeql=provider, behavior=behavior,
                discovery=leads, a1_evidence=read_scope, followup_scopes=followup_scopes, shared_journal=journal,
                submit_for_verification=promote,
                source_packets=packets,
                connection_review=connection_review, next_project_scope=next_project_scope,
                project_scope_options=project_scope_options,
                resume_state=resumed,
            )
        else:
            result = {"status": "COMPLETE", "hypotheses": [], "detail": "No valid A1 Discovery focuses."}
        phases["hecv"] = result["status"]
        if source_hash(root) != expected_source_hash:
            raise ValueError("Frozen source changed during the run.")
    except BudgetExceeded as error:
        early_error = str(error)
    except (OSError, ValueError, KeyError, TypeError) as error:
        early_error = str(error)
    finally:
        pending_reviews = sorted(runner.candidates.keys() - runner.reviews.keys())
        if pending_reviews:
            try:
                review_pending(runner, pending_reviews)
            except (BudgetExceeded, OSError, ValueError, KeyError, TypeError) as error:
                early_error = early_error or str(error)
        if not runner.trace.closed:
            runner.trace.close()
    pending = sorted(runner.candidates.keys() - runner.reviews.keys())
    phases["verification"] = "INCOMPLETE" if pending else "COMPLETE" if runner.reviews else "NO_CANDIDATES"
    complete = not early_error and not pending and phases.get("hecv") == "COMPLETE"
    status = {
        "project_id": project_id, "status": "COMPLETE" if complete else "PARTIAL",
        "detail": early_error or result.get("detail"), "stages": phases, "verification_incomplete": pending,
        "requests": journal.requests, "tokens_charged": journal.tokens, "a1_tool_calls": runner.tool_calls,
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "candidates": len(runner.candidates), "verified": len(runner.reviews), "eligible_for_scoring": complete,
    }
    _rows(output / "candidate-ledger.jsonl", promotions)
    _rows(output / "source-evidence.jsonl", runner.evidence.values())
    _rows(output / "reviews.jsonl", runner.reviews.values())
    candidates = [{**candidate, "filter_verdict": runner.reviews.get(key, {}).get("verdict", "NOT_REVIEWED")}
                  for key, candidate in runner.candidates.items()]
    _rows(output / "candidates.jsonl", candidates)
    if complete:
        _rows(output / "benchmark-candidates.jsonl",
              (candidate for candidate in candidates if candidate["filter_verdict"] == "RETAIN_UNCONFIRMED"))
    _write(output / "finished.json", status)
    artifacts = sorted(path for path in output.rglob("*") if path.is_file())
    (output / "SHA256SUMS").write_text("".join(
        f"{sha(path)}  {path.relative_to(output).as_posix()}\n" for path in artifacts
    ), encoding="ascii")
    return status
