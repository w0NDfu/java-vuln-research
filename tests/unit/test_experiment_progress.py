from __future__ import annotations

import json
import sys

import pytest

from java_vuln_research.common.experiment_progress import main, reconcile_progress
from java_vuln_research.common.test_evidence import sha256_file


def save(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def seal(run):
    save(run / "OUTPUT_FREEZE.json", {
        "stop_reason": "INSUFFICIENT_TIME_FOR_STAGE",
        "files": {p.name: sha256_file(p) for p in run.iterdir()
                  if p.name != "OUTPUT_FREEZE.json"},
    })


@pytest.fixture
def evidence(tmp_path):
    root = tmp_path / "version-20"
    run = root / "public-controls" / "case-p1-03"
    run.mkdir(parents=True)
    save(run / "DRIVER_RESULT.json", {
        "status": "CLOSED_BOUNDED_PARTIAL", "stop_reason": "INSUFFICIENT_TIME_FOR_STAGE",
        "physical_requests": 1, "reported_tokens": 25, "held_token_reservations": 0,
        "unsettled_requests": 0, "candidates": 0, "pending_tasks": 50,
        "pending_actions": 0, "exploration_complete": False,
    })
    save(run / "WORKFLOW_PROGRESS.json", {
        "pending_tasks": 50, "pending_actions": 0, "full_workflow_complete": False,
        "bounded_stop_reason": "INSUFFICIENT_TIME_FOR_STAGE",
    })
    save(run / "INPUT_BINDING.json", {"code_manifest_sha256": "a" * 64})
    (run / "requests.jsonl").write_text('\n'.join(json.dumps(v) for v in [
        {"event": "request_started", "request_id": "r", "reserved_tokens": 40},
        {"event": "usage_settled", "request_id": "r", "charged_tokens": 25},
    ]), encoding="utf-8")
    (run / "candidates.jsonl").write_text("", encoding="utf-8")
    seal(run)
    checkpoint = tmp_path / "checkpoint.json"
    save(checkpoint, {"remote_root": str(root), "manifest_sha256": "a" * 64,
                      "active_public_attempt": {"case": "p1", "attempt": "03",
                                                "source_root": root.name, "status": "RUNNING",
                                                "physical_requests": 0, "reported_tokens": 0}})
    return run, checkpoint


def test_stale_checkpoint_reconciles_without_writing_or_claiming_acceptance(evidence):
    run, checkpoint = evidence
    before = {p: p.read_bytes() for p in [*run.iterdir(), checkpoint]}
    result = reconcile_progress(run, checkpoint, safety_blocked=True)
    assert result["status"] == "RECONCILED_FROZEN_RUN", result["errors"]
    assert result["checkpoint_stale"] is True
    assert result["observed"]["status"] == "CLOSED_BOUNDED_PARTIAL"
    assert result["observed"]["reported_tokens"] == 25
    assert result["pending_tasks"] == 50
    assert result["release_gate"] == "NOT_ESTABLISHED"
    assert result["effectiveness"] == "NOT_EVALUATED"
    assert result["independent_scoring"] == "NOT_CHECKED"
    assert result["continuation"] == "BLOCKED_FOR_HUMAN_REVIEW"
    assert before == {p: p.read_bytes() for p in before}


@pytest.mark.parametrize("change", ["case", "attempt", "source_root", "manifest", "traversal"])
def test_other_run_or_code_cannot_replace_checkpoint(evidence, change):
    run, checkpoint = evidence
    saved = json.loads(checkpoint.read_text())
    if change == "manifest":
        saved["manifest_sha256"] = "b" * 64
    else:
        key = "case" if change == "traversal" else change
        saved["active_public_attempt"][key] = "../p1" if change == "traversal" else "other"
    save(checkpoint, saved)
    result = reconcile_progress(run, checkpoint)
    assert result["status"] == "UNVERIFIED"
    assert "observed" not in result


@pytest.mark.parametrize("change", ["missing_freeze", "tamper", "omitted_binding", "ledger_mismatch"])
def test_incomplete_or_inconsistent_terminal_artifacts_are_not_promoted(evidence, change):
    run, checkpoint = evidence
    if change == "missing_freeze":
        (run / "OUTPUT_FREEZE.json").unlink()
    elif change == "tamper":
        (run / "candidates.jsonl").write_text('{}\n')
    elif change == "omitted_binding":
        (run / "INPUT_BINDING.json").unlink()
        seal(run)
    else:
        driver = json.loads((run / "DRIVER_RESULT.json").read_text())
        driver["reported_tokens"] = 26
        save(run / "DRIVER_RESULT.json", driver)
        seal(run)
    result = reconcile_progress(run, checkpoint)
    assert result["status"] == "UNVERIFIED"
    assert "observed" not in result


def test_repeated_read_does_not_add_cost_or_authorize_continuation(evidence):
    run, checkpoint = evidence
    first = reconcile_progress(run, checkpoint)
    saved = json.loads(checkpoint.read_text())
    saved["active_public_attempt"].update(first["observed"])
    save(checkpoint, saved)
    second = reconcile_progress(run, checkpoint)
    assert second["checkpoint_stale"] is False
    assert second["accounting"] == first["accounting"]
    assert second["continuation"] == "NOT_AUTHORIZED_BY_REPORT"


def test_checkpoint_safety_hold_is_preserved_without_a_cli_flag(evidence):
    run, checkpoint = evidence
    saved = json.loads(checkpoint.read_text())
    saved["safety_review_hold"] = {"status": "BLOCKED_FOR_HUMAN_REVIEW"}
    save(checkpoint, saved)
    result = reconcile_progress(run, checkpoint)
    assert result["status"] == "RECONCILED_FROZEN_RUN"
    assert result["safety_blocked"] is True
    assert result["continuation"] == "BLOCKED_FOR_HUMAN_REVIEW"


@pytest.mark.parametrize("destination", ["checkpoint", "frozen"])
def test_cli_cannot_overwrite_evidence(evidence, monkeypatch, destination):
    run, checkpoint = evidence
    output = checkpoint if destination == "checkpoint" else run / "report.json"
    monkeypatch.setattr(sys, "argv", ["progress", str(run), "--checkpoint", str(checkpoint), "--output", str(output)])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
