"""Read-only reconciliation of an interrupted chat's checkpoint with a frozen run.

This is reporting infrastructure. It imports no detector, labels or model client,
and neither authorizes continuation nor treats a terminal run as acceptance.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from java_vuln_research.common.experiment_audit import _json
from java_vuln_research.common.run_recovery import audit_frozen_run
from java_vuln_research.common.test_evidence import sha256_file


def reconcile_progress(
    run: Path, checkpoint: Path, *, safety_blocked: bool = False,
) -> dict[str, Any]:
    """Bind one checkpoint to one run before replacing stale progress fields."""
    run = run.resolve()
    result: dict[str, Any] = {
        "schema_version": 1, "status": "UNVERIFIED", "errors": [],
        "release_gate": "NOT_ESTABLISHED", "effectiveness": "NOT_EVALUATED",
        "independent_scoring": "NOT_CHECKED",
        "continuation": "BLOCKED_FOR_HUMAN_REVIEW" if safety_blocked else "NOT_AUTHORIZED_BY_REPORT",
        "safety_blocked": safety_blocked,
    }
    try:
        saved = _json(checkpoint)
        result["checkpoint_sha256"] = sha256_file(checkpoint)
        hold = saved.get("safety_review_hold", {})
        if isinstance(hold, dict) and hold.get("status") == "BLOCKED_FOR_HUMAN_REVIEW":
            result.update(safety_blocked=True, continuation="BLOCKED_FOR_HUMAN_REVIEW")
        active = saved["active_public_attempt"]
        root = Path(saved["remote_root"])
        case, attempt = active["case"], active["attempt"]
        # Literal components only: do not accept a checkpoint that navigates to
        # another directory, even if that directory holds a valid freeze.
        for value in (case, attempt):
            if not isinstance(value, str) or not value or any(c in value for c in "/\\") or value in {".", ".."}:
                raise ValueError("invalid case/attempt identity")
        expected = root / "public-controls" / f"case-{case}-{attempt}"
        if expected.resolve() != run or active["source_root"] != root.name:
            raise ValueError("checkpoint/run identity mismatch")
        audit = audit_frozen_run(run)
        result["audit"] = audit
        if audit["artifact_integrity"] != "PASS":
            raise ValueError("frozen run audit failed")
        freeze = _json(run / "OUTPUT_FREEZE.json")
        if "INPUT_BINDING.json" not in freeze["files"]:
            raise ValueError("input binding is not frozen")
        binding = _json(run / "INPUT_BINDING.json")
        if binding.get("code_manifest_sha256") != saved["manifest_sha256"]:
            raise ValueError("checkpoint/code identity mismatch")
        if not isinstance(saved["manifest_sha256"], str) or len(saved["manifest_sha256"]) != 64:
            raise ValueError("invalid checkpoint code digest")
        counts = audit["accounting"]
        observed = {
            "status": audit["reported_status"],
            "physical_requests": counts["physical_requests"],
            "settled_requests": counts["physical_requests"] - counts["unsettled_requests"],
            "reported_tokens": counts["reported_tokens"],
        }
        result.update(
            status="RECONCILED_FROZEN_RUN", run_identity=str(run),
            code_manifest_sha256=binding["code_manifest_sha256"],
            freeze_sha256=audit["input_sha256"]["OUTPUT_FREEZE.json"],
            recorded={k: active.get(k) for k in observed}, observed=observed,
            checkpoint_stale=any(active.get(k) != value for k, value in observed.items()),
            accounting=counts, pending_tasks=audit["pending_tasks"],
            pending_actions=audit["pending_actions"], stop_reason=audit["stop_reason"],
            reported_workflow_complete=audit["reported_workflow_complete"],
            workflow_conclusion=audit["workflow_conclusion"],
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        result["errors"].append(str(exc))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--safety-blocked", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output and (args.output.resolve().is_relative_to(args.run.resolve())
                        or args.output.resolve() == args.checkpoint.resolve()):
        parser.error("output must be outside the read-only run and checkpoint")
    result = reconcile_progress(args.run, args.checkpoint, safety_blocked=args.safety_blocked)
    encoded = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(encoded)
    print(encoded, end="")
    return int(result["status"] != "RECONCILED_FROZEN_RUN")


if __name__ == "__main__":
    raise SystemExit(main())
