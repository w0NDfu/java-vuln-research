"""One optional source window after the frozen FastTrack A1 lifecycle."""
from collections import Counter, defaultdict, deque
from copy import copy, deepcopy
import hashlib
import json
from pathlib import Path
import time
from shutil import copyfile

from .benchmark import SUPPORTED_CWES, source_safe
from .dag_harness import AgentTeam
from .experiment_policy import BudgetExceeded, RequestJournal, request_reserve
from .fasttrack import baseline


PLAN = {
    "selection": "first unseen canonical method in the original A1 discovery inventory order",
    "entries": 1, "source_reads": 1, "relation_queries": 0, "source_lines": 80,
    "evidence_bytes": 12000, "reasoning_requests": 1, "verification_requests": 1,
    "tokens": 48000, "verification_reserve_tokens": 32000, "seconds": 240,
}
NORMAL_STOPS = {"GRAPH_COMPLETE", "BENCHMARK_BUDGET_COMPLETE"}


def prepare(args, repository):
    directory = Path(args.output)
    if directory.resolve().is_relative_to(repository):
        raise ValueError("Supplement outputs must stay outside the repository.")
    files = [path for path in (args.static_report, args.static_graph, args.r12_implementation)
             if path is not None]

    def current_inputs():
        return {"source_sha256": source_digest(repository),
                "files": {str(path.resolve()): sha(path) for path in files}}

    frozen = current_inputs()
    prompts = baseline(args.r12_implementation).PROMPTS
    directory.mkdir(parents=True, exist_ok=False)
    write_json(directory / "plan.json", {
        "supplement": PLAN, "input_binding": frozen,
        "main": {"requests": args.max_physical_requests, "tokens": args.max_tokens,
                 "seconds": args.max_seconds, "tools": args.max_tool_calls,
                 "exact_prefix": bool(args.exact_prefix_journal), "max_candidates": args.max_candidates,
                 "light_review": not args.no_light_review, "max_focus": args.max_focus},
        "model_config": {"endpoint": args.endpoint, "output_tokens": args.max_output_tokens,
                         "request_timeout": args.timeout, "json_mode": not args.legacy_protocol,
                         "roles": {role: {"model": getattr(args, role + "_model") or args.model,
                                          "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest()}
                                   for role, prompt in prompts.items()}},
    })
    seal_files(directory, [directory / "plan.json"], "plan.sha256")

    def input_check():
        if current_inputs() != frozen:
            raise ValueError("Frozen A1 source or static inputs changed.")

    def after_main(runner, summary, journal, policies, reuse, binding):
        verify_seal(directory, "plan.sha256")
        run_supplement(runner, summary, directory, journal=journal, policies=policies,
                       input_binding=binding + ":supplement", input_check=input_check, reuse=reuse)

    return directory / "a1_only", after_main


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def source_digest(root):
    digest = hashlib.sha256()
    for path in sorted(Path(root).rglob("*.java")):
        if path.is_file():
            if not path.resolve().is_relative_to(Path(root).resolve()):
                raise ValueError("Java source escapes the frozen repository.")
            digest.update(path.relative_to(root).as_posix().encode() + b"\0")
            digest.update(bytes.fromhex(sha(path)))
    return digest.hexdigest()


def write_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def json_rows(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def seal_files(directory, files, name):
    if not files:
        raise ValueError("Cannot seal empty detection output.")
    manifest = directory / name
    with manifest.open("x", encoding="utf-8") as stream:
        for path in sorted(files):
            stream.write(f"{sha(path)}  {path.relative_to(directory).as_posix()}\n")
    verify_seal(directory, name)


def verify_seal(directory, name):
    lines = (directory / name).read_text(encoding="utf-8").splitlines()
    if not lines:
        raise ValueError("Empty detection seal.")
    seen = set()
    for line in lines:
        expected, relative = line.split("  ", 1)
        path = (directory / relative).resolve()
        if (relative in seen or not path.is_relative_to(directory.resolve())
                or sha(path) != expected):
            raise ValueError(f"Detection seal mismatch: {relative}")
        seen.add(relative)
    return seen


def request_key(context, policy):
    # Same binding as RequestJournal. A trace entry alone precedes admission.
    encoded = json.dumps({"context": context, "system": policy.system_prompt,
                          "model": policy.model, "endpoint": policy.endpoint,
                          "output_limit": policy.max_output_tokens},
                         ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def source_windows(value):
    if isinstance(value, dict):
        if (isinstance(value.get("source"), str) and value["source"].strip()
                and isinstance(value.get("file"), str)
                and type(value.get("start_line")) is int and type(value.get("end_line")) is int):
            yield {key: value[key] for key in ("file", "start_line", "end_line")}
        location = value.get("location")
        if (isinstance(value.get("snippet"), str) and value["snippet"].strip()
                and isinstance(location, dict) and isinstance(location.get("repository_relative_path"), str)
                and type(location.get("line")) is int):
            yield {"file": location["repository_relative_path"],
                   "start_line": location["line"], "end_line": location["line"]}
        for item in value.values():
            yield from source_windows(item)
    elif isinstance(value, list):
        for item in value:
            yield from source_windows(item)


def sent_windows(trace, journal, policies):
    starts = Counter(row["request_key"] for row in json_rows(journal)
                     if row["event"] == "request_started")
    windows = set()
    for row in json_rows(trace):
        if row["event"] != "model_input":
            continue
        key = request_key(row["context"], policies[row["role"]])
        if starts[key]:
            starts[key] -= 1
            windows.update((w["file"], w["start_line"], w["end_line"])
                           for w in source_windows(row["context"]))
    if any(starts.values()):
        raise ValueError("A1 trace could not account for all physical request inputs.")
    return sorted(windows)


def journal_totals(path):
    rows = json_rows(path)
    starts = [r for r in rows if r["event"] == "request_started"]
    pending = defaultdict(deque)
    reported = unknown = missing_usage = 0
    for row in rows:
        if row["event"] == "request_started":
            pending[row["request_key"]].append(row["reserved_tokens"])
        if row["event"] != "response":
            continue
        pending[row["request_key"]].popleft()
        usage = row["usage"].get("total_tokens")
        if type(usage) is int and usage >= 0:
            reported += usage
        else:
            unknown += row["charged_tokens"]
            missing_usage += 1
    outstanding = [reserve for queue in pending.values() for reserve in queue]
    return {"physical_requests": len(starts), "reported_tokens": reported,
            "unsettled_reserved_tokens": unknown + sum(outstanding),
            "unsettled_requests": len(outstanding) + missing_usage}


def first_unseen(main, rows, windows):
    seen = set()
    for row in rows:
        method_id = row["method_id"]
        method = main.ast.methods.get(main.ast_ids.get(method_id)) or main.methods.get(method_id)
        if method is None or method_id not in main.methods:
            continue
        key = method.repository_relative_path, method.start_line, method.end_line
        if key in seen:
            continue
        seen.add(key)
        if not any(file == key[0] and start <= key[2] and end >= key[1]
                   for file, start, end in windows):
            return row, main.methods[method_id]
    return None


def bounded_policy(policy, journal, directory, role, reserve):
    wrapped = journal.wrap(policy)
    used = False

    def call(context):
        nonlocal used
        cost, method = request_reserve(context, policy)
        available = journal.max_tokens - journal.tokens
        seconds_left = journal.max_seconds - (time.monotonic() - journal.started)
        admitted = not used and cost + reserve <= available and seconds_left > 0
        effective_timeout = min(policy.timeout, seconds_left)
        with (directory / "admissions.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({"role": role, "requested_tokens": cost, "estimator": method,
                                     "held_verification_tokens": reserve, "available_tokens": available,
                                     "seconds_left": seconds_left, "effective_read_timeout": effective_timeout,
                                     "admitted": admitted}) + "\n")
        if not admitted:
            raise BudgetExceeded("Supplement role, token, or time allowance reached.")
        used = True
        write_json(directory / (role + "-input.json"),
                   {"system": policy.system_prompt, "context": context, "model": policy.model})
        # RequestJournal binds the copied transport to this increment's deadline.
        # Keep the configured 180s distinct from its remaining-time cap.
        started = time.monotonic()
        try:
            return wrapped(context)
        except Exception as error:
            journal.append({"event": "request_failed", "role": role,
                            "error_type": type(error).__name__, "error": str(error),
                            "elapsed_seconds": round(time.monotonic() - started, 3),
                            "effective_read_timeout": effective_timeout,
                            "usage_unsettled": True, "automatic_retry": False})
            raise

    return call


def run_supplement(main, summary, directory, *, journal, policies, input_binding, input_check, reuse=None):
    """Use a separate runner state; the existing A1 runner has already finished."""
    main_dir = main.output
    if not (main_dir / "benchmark-candidates.jsonl").is_file():
        raise ValueError("A1 did not publish its final candidate output.")
    kept = json_rows(main_dir / "benchmark-candidates.jsonl")
    original_ids = set(main.candidates)
    result = {"status": "MAIN_INCOMPLETE", "started": False, "source_sent": False,
              "main_scorable": False, "plus_scorable": False, "proposals": [],
              "unresolved_requests": [], "new_source_evidence": [], "retained_added": [],
              "main_stop_reason": summary["stop_reason"]}
    input_check()
    main_usage = journal_totals(journal.path)
    if journal.path.exists():
        copyfile(journal.path, main_dir / "request-journal.jsonl")
    write_json(main_dir / "resource-summary.json", {**main_usage, "tool_calls": main.tool_calls,
               "logical_reuse_requests": reuse.requests if reuse else 0,
               "logical_reuse_tokens": reuse.tokens if reuse else 0})
    seal_files(main_dir, [p for p in main_dir.iterdir() if p.is_file()], "SHA256SUMS")
    if (summary["stop_reason"] in NORMAL_STOPS and not summary["protocol_failed_nodes"]
            and any(row.get("role") == "discovery" and row["event"] == "model_response"
                    for row in json_rows(main_dir / "trace.jsonl"))):
        result["main_scorable"] = result["plus_scorable"] = True
        result["status"] = "SKIPPED_NO_UNSEEN_ENTRY"
        windows = sent_windows(main_dir / "trace.jsonl", journal.path, policies)
        result["main_source_windows_sent"] = windows
        inventory = json.loads((main_dir / "discovery-inventory.json").read_text(encoding="utf-8"))
        picked = first_unseen(main, inventory["methods"], windows)
        if picked is not None:
            if len(kept) >= main.limits.max_candidates:
                result["status"] = "SKIPPED_CAPACITY"
            else:
                try:
                    _supplement(main, picked, kept, original_ids, directory, result, policies, input_binding)
                except (OSError, ValueError, KeyError, TypeError) as error:
                    result.update(status="INTERRUPTED_INCREMENT", plus_scorable=False, stop_reason=str(error))

    input_check()
    verify_seal(main_dir, "SHA256SUMS")
    increment_usage = journal_totals(directory / "incremental-requests.jsonl")
    if increment_usage["physical_requests"] and not result["started"]:
        result.update(started=True, source_sent=None)
    result["incremental_resources"] = increment_usage
    result["main_resources"] = main_usage
    result["main_prefix_reuse"] = {"requests": reuse.requests if reuse else 0,
                                  "tokens": reuse.tokens if reuse else 0}
    result["total_resources"] = {key: main_usage[key] + increment_usage[key] for key in main_usage}
    result["main_tool_calls"] = main.tool_calls
    result["total_tool_calls"] = main.tool_calls + result.get("incremental_tool_calls", 0)
    plus = directory / "a1_plus"
    if result["main_scorable"]:
        plus.mkdir()
        old = (main_dir / "benchmark-candidates.jsonl").read_bytes()
        extra = b"".join((json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
                         for row in result["retained_added"])
        (plus / "benchmark-candidates.jsonl").write_bytes(old + extra)
        write_json(plus / "run.json", {"supplement_status": result["status"],
                    "eligible_for_scoring": result["plus_scorable"],
                    "main_retained_candidates": len(kept), "incremental_retained_candidates": len(result["retained_added"])})
    write_json(directory / "incremental_proposals.json", result["proposals"])
    write_json(directory / "supplement.json", result)
    seal_files(directory, [p for p in directory.rglob("*") if p.is_file()], "SHA256SUMS")
    return result


def _supplement(main, picked, kept, original_ids, directory, result, policies, binding):
    row, method = picked
    result["selected_entry"] = {"method_id": row["method_id"], "file": method.repository_relative_path,
                                "method_start_line": method.start_line, "method_end_line": method.end_line}
    increment = copy(main)
    increment.output = directory
    increment.evidence, increment.reviews = {}, {}
    increment.queue, increment.queued, increment.explored = [], set(), set()
    increment.observations = []
    increment.candidates = {c["candidate_path_id"]: deepcopy(c) for c in kept}
    retained_ids = set(increment.candidates)
    increment.stop = increment.last_error = None
    increment.model_calls = increment.tool_calls = 0
    increment.tool_limit = PLAN["source_reads"]
    increment.usage, increment.protocol_failures = Counter(), Counter()
    journal = RequestJournal(directory / "incremental-requests.jsonl",
                             max_requests=PLAN["reasoning_requests"] + PLAN["verification_requests"],
                             max_tokens=PLAN["tokens"], max_seconds=PLAN["seconds"], binding=binding)
    verification_reserve = PLAN["verification_reserve_tokens"] if main.limits.light_review else 0
    def no_discovery(_):
        raise AssertionError("Supplement must not run Discovery.")

    increment.team = AgentTeam(
        no_discovery,
        bounded_policy(copy(policies["reasoning"]), journal, directory, "reasoning", verification_reserve),
        bounded_policy(copy(policies["verification"]), journal, directory, "verification", 0))
    increment.request_headroom = lambda: journal.max_requests - journal.requests
    increment.token_headroom = lambda: max(0, journal.max_tokens - journal.tokens)
    with (directory / "incremental-trace.jsonl").open("x", encoding="utf-8") as trace:
        increment.trace = trace
        first = method.start_line
        last = min(method.end_line, first + PLAN["source_lines"] - 1)
        proof = increment.read(row["method_id"], first, last)
        evidence = {**proof, "source": source_safe(proof["source"]),
                    "truncated": proof["end_line"] < method.end_line,
                    "unread_lines": ([proof["end_line"] + 1, method.end_line]
                                     if proof["end_line"] < method.end_line else None),
                    "relation_scope": "NOT_QUERIED"}
        result["incremental_tool_calls"] = increment.tool_calls
        if len(json.dumps(evidence, ensure_ascii=False).encode("utf-8")) > PLAN["evidence_bytes"]:
            result["status"] = "SKIPPED_EVIDENCE_SIZE"
            return
        result["new_source_evidence"] = [evidence]
        focus = {key: row[key] for key in ("method_id", "file", "start_line", "end_line") if key in row}
        context = {"focus": focus, "supported_cwes": list(SUPPORTED_CWES),
                   "source_evidence": [evidence], "related_methods": [], "retrieval_results": [],
                   "evidence_catalog": [{key: value for key, value in proof.items() if key != "source"}],
                   "existing_candidates": [{"cwe": c["cwe"], "title": c["title"],
                                            "candidate_path_id": c["candidate_path_id"]} for c in kept],
                   "native_alerts": [], "recent_observations": [], "feedback": [],
                   "final_for_focus": True, "focuses_left": 0}
        value = increment.ask("reasoning", context)
        result["started"] = journal.requests > 0
        result["source_sent"] = True if increment.model_calls else None if result["started"] else False
        result["source_windows_sent"] = list(source_windows(context)) if result["source_sent"] else []
        if not result["started"]:
            result["status"] = "SKIPPED_BUDGET"
            return
        if increment.stop or increment.last_error or increment.protocol_failures["reasoning"]:
            result.update(status="INTERRUPTED_REASONING", plus_scorable=False,
                          stop_reason=increment.stop or increment.last_error)
            return
        result["unresolved_requests"] = value.get("requests", [])
        result["unresolved_leads"] = value.get("leads", [])
        result["reasoning_disposition"] = value.get("disposition")
        disposition = result["reasoning_disposition"]
        result["evidence_cited_in_disposition"] = isinstance(disposition, str) and proof["evidence_id"] in disposition
        for index, draft in enumerate(value.get("candidates", [])):
            proposal = {"draft": draft}
            result["proposals"].append(proposal)
            if index >= 3:
                proposal["status"] = "REASONING_PROPOSAL_LIMIT"
                continue
            try:
                identity = increment.candidate(draft)
            except (ValueError, TypeError, KeyError, AttributeError) as error:
                proposal.update(status="REJECTED_BY_A1_CANDIDATE", reason=str(error))
                continue
            if identity is None:
                proposal["status"] = "CANDIDATE_CAPACITY"
            elif identity in original_ids or any(p.get("candidate_id") == identity for p in result["proposals"][:-1]):
                if identity not in retained_ids and identity in original_ids:
                    increment.candidates.pop(identity, None)
                proposal.update(status="DUPLICATE", candidate_id=identity)
            else:
                proposal.update(status="ACCEPTED_UNCONFIRMED", candidate_id=identity)

        increment.candidates = {i: c for i, c in increment.candidates.items() if i not in retained_ids}
        result["evidence_cited_in_proposal"] = any(
            isinstance(draft, dict) and isinstance(draft.get("steps"), list)
            and any(isinstance(step, dict) and step.get("evidence_id") == proof["evidence_id"]
                    for step in draft["steps"]) for draft in value.get("candidates", []))
        result["status"] = "COMPLETE"
        try:
            increment.review()
        except (ValueError, TypeError, KeyError, AttributeError) as error:
            result.update(status="INTERRUPTED_VERIFICATION", plus_scorable=False, stop_reason=str(error))
        if increment.stop or increment.last_error:
            result.update(status="INTERRUPTED_VERIFICATION", plus_scorable=False,
                          stop_reason=increment.stop or increment.last_error)
        write_json(directory / "incremental_reviews.json", list(increment.reviews.values()))
        for proposal in result["proposals"]:
            if proposal["status"] != "ACCEPTED_UNCONFIRMED":
                continue
            identity = proposal["candidate_id"]
            candidate = increment.candidates[identity]
            review = increment.reviews.get(identity)
            if review is None and main.limits.light_review:
                proposal["status"] = "VERIFICATION_INCOMPLETE"
                if result["status"] == "COMPLETE":
                    result["status"] = "PARTIAL_VERIFICATION"
                    result["plus_scorable"] = False
                continue
            candidate["filter_verdict"] = review["verdict"] if review else "NOT_REVIEWED"
            if candidate["filter_verdict"] == "REJECTED":
                proposal["status"] = "REJECTED_BY_A1_VERIFICATION"
            else:
                proposal["status"] = "RETAINED_UNCONFIRMED"
                result["retained_added"].append(candidate)
