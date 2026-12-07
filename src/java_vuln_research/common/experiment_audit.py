"""Read-only audit of a closure experiment's evidence and accounting.

This consumes reporting artifacts after detection. It cannot authorize a run or
establish a release gate from summary booleans, test counts, or zero candidates.
No detector, model client, benchmark labels, or query executor is imported.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any
import xml.etree.ElementTree as ET

from .test_evidence import snapshot_source, verify_test_receipt

COUNTERS = ("physical_requests", "reported_tokens", "held_reservations", "unsettled_requests")


def _json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path.name}")
    return value


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _within(root: Path, relative: str) -> Path:
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError(f"artifact outside evidence root: {relative}")
    return path


def _count(value: Any, name: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"invalid nonnegative integer: {name}")
    return value


def _counters(row: dict[str, Any]) -> dict[str, int]:
    if not isinstance(row, dict):
        raise ValueError("cost record must be an object")
    counts = {key: _count(row.get(key), key) for key in COUNTERS}
    if counts["unsettled_requests"] > counts["physical_requests"]:
        raise ValueError("unsettled requests exceed physical requests")
    if counts["unsettled_requests"] == 0 and counts["held_reservations"] != 0:
        raise ValueError("held reservations without unsettled requests")
    return counts


def audit_request_ledger(path: Path) -> dict[str, int]:
    """Reject duplicate lifecycle events rather than silently keeping the last."""
    starts: dict[str, dict[str, Any]] = {}
    settled: dict[str, dict[str, Any]] = {}
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict):
            raise ValueError(f"non-object ledger row: {line_number}")
        event = row.get("event")
        if event not in {"request_started", "usage_settled"}:
            continue
        request_id = row.get("request_id")
        if not isinstance(request_id, str) or not request_id:
            raise ValueError(f"missing request id: {line_number}")
        target = starts if event == "request_started" else settled
        if request_id in target:
            raise ValueError(f"duplicate {event}: {request_id}")
        if row.get("test_only"):
            raise ValueError("test-only event in physical request ledger")
        if event == "usage_settled":
            if request_id not in starts:
                raise ValueError(f"settlement without preceding start: {request_id}")
            _count(row.get("charged_tokens"), "charged_tokens")
        else:
            _count(row.get("reserved_tokens"), "reserved_tokens")
        target[request_id] = row
    missing = starts.keys() - settled.keys()
    return {
        "physical_requests": len(starts),
        "reported_tokens": sum(row["charged_tokens"] for row in settled.values()),
        "held_reservations": sum(starts[key]["reserved_tokens"] for key in missing),
        "unsettled_requests": len(missing),
    }


def audit_closure_bundle(
    bundle: Path, *, ledger_root: Path | None = None, require_code_binding: bool = False,
) -> dict[str, Any]:
    """Validate available artifacts; keep reported semantic outcomes unverified."""
    bundle = bundle.resolve()
    errors: list[str] = []
    checks: dict[str, Any] = {}
    inputs: dict[str, str] = {}
    manifest: dict[str, str] = {}

    def load(name: str) -> dict[str, Any]:
        path = _within(bundle, name)
        value = _json(path)
        inputs[name] = _hash(path)
        return value

    try:
        verification = load("VERIFICATION.json")
        costs = load("GLOBAL_COSTS.json")
    except (OSError, ValueError) as exc:
        return {"schema_version": 1, "artifact_integrity": "FAIL", "errors": [str(exc)],
                "release_gate": "NOT_ESTABLISHED", "input_sha256": inputs}

    try:
        manifest = load("CODE_SHA256.json")
        if not manifest:
            raise ValueError("empty source manifest")
        runtime = _within(bundle, "runtime")
        for relative, expected in manifest.items():
            path = _within(runtime, relative)
            if _hash(path) != expected:
                raise ValueError(f"source hash mismatch: {relative}")
        if snapshot_source(runtime) != manifest:
            raise ValueError("source manifest is incomplete or stale")
        if len(manifest) != _count(verification.get("verified_current_source_files"), "source files"):
            raise ValueError("source file count mismatch")
        checks["source"] = {"status": "VERIFIED", "files": len(manifest)}
    except (OSError, ValueError, TypeError) as exc:
        errors.append(f"source: {exc}")
        checks["source"] = {"status": "FAIL"}

    distinct: set[tuple[str, str]] = set()
    test_results: dict[str, Any] = {}
    bound_runs: dict[str, Any] = {}
    code_binding = "NOT_ESTABLISHED_BY_SUMMARIES"
    try:
        tests = verification.get("tests")
        if not isinstance(tests, dict) or not tests:
            raise ValueError("missing test runs")
        for name, expected in tests.items():
            xml = _within(bundle, name + ".xml")
            exit_name = name + "-exit.json"
            result = load(exit_name)
            digest = _hash(xml)
            inputs[name + ".xml"] = digest
            if digest != expected["junit_sha256"]:
                raise ValueError(f"JUnit hash mismatch: {name}")
            if type(result.get("exit_code")) is not int or result["exit_code"] != 0:
                raise ValueError(f"test process did not pass: {name}")
            root = ET.parse(xml).getroot()
            if root.tag not in {"testsuites", "testsuite"}:
                raise ValueError(f"invalid JUnit root: {name}")
            cases = root.findall(".//testcase")
            failed = root.findall(".//failure") + root.findall(".//error")
            # Collection failures can exist without a testcase. Honor suite counts too.
            suites = list(root.iter("testsuite")) + ([root] if root.tag == "testsuites" else [])
            declared_bad = any(int(s.get(key, "0")) for s in suites for key in ("failures", "errors"))
            if failed or declared_bad:
                raise ValueError(f"failed or errored tests: {name}")
            for suite in suites:
                own_cases = suite.findall(".//testcase")
                for key, actual in (("tests", len(own_cases)),
                                    ("skipped", sum(c.find("skipped") is not None for c in own_cases))):
                    if key in suite.attrib and int(suite.attrib[key]) != actual:
                        raise ValueError(f"JUnit {key} count mismatch: {name}")
            passed = [c for c in cases if c.find("skipped") is None]
            if len(passed) != _count(expected.get("passed"), "passed tests"):
                raise ValueError(f"passing test count mismatch: {name}")
            if not passed:
                raise ValueError(f"no passing tests: {name}")
            run_ids: set[tuple[str, str]] = set()
            for case in passed:
                identity = (case.get("classname"), case.get("name"))
                if not all(identity):
                    raise ValueError(f"missing test identity: {name}")
                if identity in run_ids:
                    raise ValueError(f"duplicate test identity: {name}")
                run_ids.add(identity)
                distinct.add(identity)
            test_results[name] = {"passed": len(passed), "skipped": len(cases) - len(passed)}
            if "code_binding_receipt" in expected or "code_binding_sha256" in expected:
                receipt_name = expected["code_binding_receipt"]
                receipt = load(receipt_name)
                if inputs[receipt_name] != expected["code_binding_sha256"]:
                    raise ValueError(f"code binding receipt hash mismatch: {name}")
                if checks["source"]["status"] != "VERIFIED":
                    raise ValueError("code binding requires a valid source manifest")
                runner_digest = None
                if "runner_artifact" in expected or "runner_sha256" in expected:
                    runner_path = _within(bundle, expected["runner_artifact"])
                    runner_digest = _hash(runner_path)
                    inputs["runner:" + name] = runner_digest
                    if runner_digest != expected["runner_sha256"]:
                        raise ValueError(f"runner artifact hash mismatch: {name}")
                elif require_code_binding:
                    raise ValueError(f"missing runner artifact identity: {name}")
                bound_runs[name] = verify_test_receipt(
                    _within(bundle, "runtime"), receipt, xml, _within(bundle, exit_name),
                    expected_source=manifest, expected_runner_sha256=runner_digest,
                )
            elif require_code_binding:
                raise ValueError(f"missing code binding receipt: {name}")
        if len(distinct) != _count(verification.get("distinct_passing_tests"), "distinct tests"):
            raise ValueError("distinct passing test count mismatch")
        checks["tests"] = {"status": "VERIFIED", "distinct_passed": len(distinct), "runs": test_results}
        if len(bound_runs) == len(tests):
            code_binding = ("VERIFIED_CONTENT_BINDING" if all(
                run["runner_binding"] == "VERIFIED" for run in bound_runs.values())
                else "VERIFIED_SOURCE_RESULT_BINDING")
        elif bound_runs:
            code_binding = "PARTIAL"
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError) as exc:
        errors.append(f"tests: {exc}")
        checks["tests"] = {"status": "FAIL", "runs": test_results}
        code_binding = "FAIL"
    checks["code_binding"] = {"status": code_binding, "required": require_code_binding, "runs": bound_runs}

    try:
        rows: list[dict[str, int]] = []
        new_rows = costs["new_control_run_ledgers"]
        history = costs["unchanged_historical_projects"]
        if not isinstance(new_rows, dict) or not isinstance(history, dict) or not (new_rows or history):
            raise ValueError("missing cost records")
        if history.keys() & new_rows.keys():
            raise ValueError("overlapping historical and new cost records")
        checked_ledgers = 0
        seen_hashes: set[str] = set()
        for name, row in list(history.items()) + list(new_rows.items()):
            expected_counts = _counters(row)
            rows.append(expected_counts)
            if name not in new_rows or ledger_root is None:
                continue
            ledger = _within(ledger_root, name + "/requests.jsonl")
            digest = _hash(ledger)
            inputs["ledger:" + name] = digest
            if digest != row.get("ledger_sha256"):
                raise ValueError(f"ledger hash mismatch: {name}")
            if digest in seen_hashes:
                raise ValueError(f"duplicate billed ledger: {name}")
            seen_hashes.add(digest)
            if audit_request_ledger(ledger) != expected_counts:
                raise ValueError(f"ledger counters mismatch: {name}")
            checked_ledgers += 1
        total = {key: sum(row[key] for row in rows) for key in COUNTERS}
        if _counters(costs["total"]) != total:
            raise ValueError("global cost total mismatch")
        checks["costs"] = {"status": "CONSISTENT", "total": total,
                           "new_ledgers_verified": checked_ledgers,
                           "new_ledgers_reported": len(new_rows),
                           "history": "SUMMARY_ONLY",
                           "settlement": "OPEN" if total["unsettled_requests"] else "SETTLED"}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        errors.append(f"costs: {exc}")
        checks["costs"] = {"status": "FAIL"}

    # Summary flags are claims, not proof of a default-entrypoint semantic chain.
    followups = verification.get("actual_final_followups", {})
    observations = {}
    try:
        if not isinstance(followups, dict):
            raise ValueError("invalid followup summary")
        for name, row in followups.items():
            if not isinstance(row, dict):
                raise ValueError("followup record must be an object")
            candidates = _count(row.get("candidates"), "candidates")
            pending = _count(row.get("pending_tasks"), "pending tasks")
            observations[name] = {"reported_candidates": candidates, "reported_pending_tasks": pending,
                                  "reported_stop_reason": row.get("stop_reason"),
                                  "conclusion": "INCOMPLETE" if pending else "UNVERIFIED"}
        if verification.get("release_gate_passed") is not False:
            errors.append("release: summary cannot establish a release gate")
    except (ValueError, TypeError, AttributeError) as exc:
        errors.append(f"followups: {exc}")
    return {
        "schema_version": 1,
        "artifact_integrity": "FAIL" if errors else "PASS",
        "checks": checks,
        "reported_engineering_control": verification.get("current_scripted_full_chain_positive"),
        "engineering_semantics": "NOT_INDEPENDENTLY_VERIFIED",
        "code_test_binding": code_binding,
        "reported_positive_control_detected": verification.get("actual_positive_control_detected"),
        "followups": observations,
        "reported_target_full_runs": verification.get("curekit_and_perfecto_latest_full_runs"),
        "release_gate": "NOT_ESTABLISHED",
        "errors": errors,
        "input_sha256": inputs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--ledger-root", type=Path)
    parser.add_argument("--require-code-binding", action="store_true", help="reject unbound test results")
    parser.add_argument("--output", type=Path, help="new output outside the input bundle")
    args = parser.parse_args()
    if args.output and args.output.resolve().is_relative_to(args.bundle.resolve()):
        parser.error("output must be outside the read-only input bundle")
    result = audit_closure_bundle(args.bundle, ledger_root=args.ledger_root,
                                  require_code_binding=args.require_code_binding)
    encoded = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as handle:
            handle.write(encoded)
    print(encoded, end="")
    return int(result["artifact_integrity"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
