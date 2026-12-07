from __future__ import annotations

import json

import pytest

from java_vuln_research.common.run_recovery import audit_frozen_run
from java_vuln_research.common.test_evidence import sha256_file


def save(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def seal(run):
    save(run / "OUTPUT_FREEZE.json", {
        "stop_reason": "NO_ACTIONABLE_TASKS",
        "files": {p.name: sha256_file(p) for p in run.iterdir()
                  if p.is_file() and p.name != "OUTPUT_FREEZE.json"},
    })


@pytest.fixture
def run(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    save(run / "DRIVER_RESULT.json", {
        "status": "CLOSED_BOUNDED_PARTIAL", "stop_reason": "NO_ACTIONABLE_TASKS",
        "physical_requests": 1, "reported_tokens": 25, "held_token_reservations": 0,
        "unsettled_requests": 0, "candidates": 0, "pending_tasks": 2,
        "pending_actions": 0, "exploration_complete": False,
    })
    save(run / "WORKFLOW_PROGRESS.json", {
        "pending_tasks": 2, "pending_actions": 0, "full_workflow_complete": False,
        "bounded_stop_reason": "NO_ACTIONABLE_TASKS",
    })
    (run / "requests.jsonl").write_text('\n'.join(json.dumps(v) for v in [
        {"event": "request_started", "request_id": "r", "reserved_tokens": 40},
        {"event": "usage_settled", "request_id": "r", "charged_tokens": 25},
    ]), encoding="utf-8")
    (run / "candidates.jsonl").write_text("", encoding="utf-8")
    seal(run)
    return run


def test_frozen_partial_run_is_recovered_without_promoting_effectiveness(run):
    before = {p: p.read_bytes() for p in run.iterdir()}
    result = audit_frozen_run(run)
    assert result["artifact_integrity"] == "PASS", result["errors"]
    assert result["accounting"]["reported_tokens"] == 25
    assert result["pending_tasks"] == 2
    assert result["settlement"] == "SETTLED"
    assert result["release_gate"] == "NOT_ESTABLISHED"
    assert result["independent_scoring"] == "NOT_CHECKED"
    assert before == {p: p.read_bytes() for p in run.iterdir()}


@pytest.mark.parametrize("field,value,message", [
    ("reported_tokens", 26, "driver/ledger"),
    ("physical_requests", True, "invalid nonnegative"),
    ("candidates", 1, "driver/candidate"),
    ("pending_tasks", 0, "driver/progress"),
    ("stop_reason", "BUDGET", "stop reasons"),
])
def test_resigned_inconsistent_terminal_summaries_are_rejected(run, field, value, message):
    path = run / "DRIVER_RESULT.json"
    driver = json.loads(path.read_text())
    driver[field] = value
    save(path, driver)
    seal(run)
    result = audit_frozen_run(run)
    assert result["artifact_integrity"] == "FAIL"
    assert message in result["errors"][0]


def test_missing_or_tampered_freeze_is_failure(run):
    (run / "candidates.jsonl").write_text('{}\n', encoding="utf-8")
    assert "hash mismatch" in audit_frozen_run(run)["errors"][0]
    (run / "OUTPUT_FREEZE.json").unlink()
    assert audit_frozen_run(run)["artifact_integrity"] == "FAIL"


def test_required_files_cannot_be_omitted_from_an_otherwise_valid_freeze(run):
    path = run / "OUTPUT_FREEZE.json"
    freeze = json.loads(path.read_text())
    freeze["files"].pop("requests.jsonl")
    save(path, freeze)
    assert "omits required" in audit_frozen_run(run)["errors"][0]


def test_freeze_cannot_reference_outside_run(run):
    outside = run.parent / "outside.json"
    save(outside, {})
    path = run / "OUTPUT_FREEZE.json"
    freeze = json.loads(path.read_text())
    freeze["files"]["../outside.json"] = sha256_file(outside)
    save(path, freeze)
    assert audit_frozen_run(run)["artifact_integrity"] == "FAIL"


def test_file_added_after_freeze_is_rejected(run):
    (run / "late-response.json").write_text('{}', encoding="utf-8")
    assert "inventory changed" in audit_frozen_run(run)["errors"][0]


def test_file_removed_after_freeze_is_rejected(run):
    (run / "WORKFLOW_PROGRESS.json").unlink()
    assert "inventory changed" in audit_frozen_run(run)["errors"][0]


def test_no_pending_work_does_not_establish_negative_control_success(run):
    for name in ["DRIVER_RESULT.json", "WORKFLOW_PROGRESS.json"]:
        path = run / name
        row = json.loads(path.read_text())
        row["pending_tasks"] = 0
        save(path, row)
    seal(run)
    result = audit_frozen_run(run)
    assert result["artifact_integrity"] == "PASS"
    assert result["effectiveness"] == "NOT_EVALUATED"
    assert result["workflow_conclusion"] == "NOT_ESTABLISHED_BY_TERMINAL_ARTIFACTS"


def test_unsettled_request_preserves_reservation_without_inflating_usage(run):
    ledger = run / "requests.jsonl"
    ledger.write_text(ledger.read_text() + '\n' + json.dumps({
        "event": "request_started", "request_id": "lost", "reserved_tokens": 70,
    }), encoding="utf-8")
    path = run / "DRIVER_RESULT.json"
    driver = json.loads(path.read_text())
    driver.update(physical_requests=2, unsettled_requests=1, held_token_reservations=70)
    save(path, driver)
    seal(run)
    result = audit_frozen_run(run)
    assert result["artifact_integrity"] == "PASS", result["errors"]
    assert result["accounting"]["reported_tokens"] == 25
    assert result["accounting"]["held_reservations"] == 70
    assert result["settlement"] == "OPEN"
