"""Read-only recovery checks for runs whose controlling chat was interrupted.

An intact freeze and consistent accounting establish artifact integrity only.
This module never runs detection, imports labels, or declares effectiveness.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .experiment_audit import _count, _json, _within, audit_request_ledger
from .test_evidence import sha256_file


def audit_frozen_run(run: Path) -> dict[str, Any]:
    run = run.resolve()
    result: dict[str, Any] = {
        "schema_version": 1, "artifact_integrity": "FAIL", "errors": [],
        "release_gate": "NOT_ESTABLISHED", "effectiveness": "NOT_EVALUATED",
        "independent_scoring": "NOT_CHECKED", "input_sha256": {},
    }
    try:
        freeze_path = _within(run, "OUTPUT_FREEZE.json")
        freeze = _json(freeze_path)
        result["input_sha256"]["OUTPUT_FREEZE.json"] = sha256_file(freeze_path)
        files = freeze.get("files")
        if not isinstance(files, dict) or not files:
            raise ValueError("missing frozen file manifest")
        required = {"DRIVER_RESULT.json", "requests.jsonl", "candidates.jsonl", "WORKFLOW_PROGRESS.json"}
        if not required.issubset(files):
            raise ValueError("freeze omits required terminal artifacts")
        present = set()
        for path in run.rglob("*"):
            if path.is_symlink():
                raise ValueError("symlink in frozen run")
            if path.is_file():
                name = path.relative_to(run).as_posix()
                if name not in {"OUTPUT_FREEZE.json", "SHA256SUMS"}:
                    present.add(name)
        if present != set(files):
            raise ValueError("frozen file inventory changed")
        for name, expected in files.items():
            path = _within(run, name)
            actual = sha256_file(path)
            if actual != expected:
                raise ValueError(f"frozen hash mismatch: {name}")
        result["frozen_files_verified"] = len(files)
        driver = _json(_within(run, "DRIVER_RESULT.json"))
        progress = _json(_within(run, "WORKFLOW_PROGRESS.json"))
        counts = audit_request_ledger(_within(run, "requests.jsonl"))
        for name, actual in counts.items():
            field = "held_token_reservations" if name == "held_reservations" else name
            if _count(driver.get(field), field) != actual:
                raise ValueError(f"driver/ledger mismatch: {field}")
        candidate_count = 0
        for line in _within(run, "candidates.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                if not isinstance(json.loads(line), dict):
                    raise ValueError("candidate row must be an object")
                candidate_count += 1
        if _count(driver.get("candidates"), "candidates") != candidate_count:
            raise ValueError("driver/candidate count mismatch")
        for name in ("pending_tasks", "pending_actions"):
            if _count(driver.get(name), name) != _count(progress.get(name), name):
                raise ValueError(f"driver/progress mismatch: {name}")
        reason = driver.get("stop_reason")
        if not isinstance(reason, str) or not reason:
            raise ValueError("missing terminal stop reason")
        if freeze.get("stop_reason") != reason or progress.get("bounded_stop_reason") != reason:
            raise ValueError("terminal stop reasons disagree")
        result.update(
            artifact_integrity="PASS", accounting=counts,
            settlement="OPEN" if counts["unsettled_requests"] else "SETTLED",
            reported_status=driver.get("status"), stop_reason=reason,
            candidates=candidate_count, pending_tasks=driver["pending_tasks"],
            pending_actions=driver["pending_actions"],
            reported_exploration_complete=driver.get("exploration_complete"),
            reported_workflow_complete=progress.get("full_workflow_complete"),
            workflow_conclusion="NOT_ESTABLISHED_BY_TERMINAL_ARTIFACTS",
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        result["errors"].append(str(exc))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output and args.output.resolve().is_relative_to(args.run.resolve()):
        parser.error("output must be outside the read-only run")
    result = audit_frozen_run(args.run)
    encoded = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(encoded)
    print(encoded, end="")
    return int(result["artifact_integrity"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
