from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from java_vuln_research.common.experiment_audit import audit_closure_bundle, audit_request_ledger
from java_vuln_research.common.test_evidence import create_test_receipt, snapshot_source


def write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def bundle(tmp_path):
    root = tmp_path / "bundle"
    root.mkdir()
    (root / "runtime").mkdir()
    source = root / "runtime" / "control.py"
    source.write_text("# offline fixture\n", encoding="utf-8")
    write_json(root / "CODE_SHA256.json", {"control.py": digest(source)})
    tests = {}
    # The shared test must count once across both runs.
    for run, name in (("first", "one"), ("second", "two")):
        xml = root / (run + ".xml")
        xml.write_text('<testsuites><testsuite tests="2" failures="0" errors="0">'
                       '<testcase classname="control" name="shared"/>'
                       f'<testcase classname="control" name="{name}"/>'
                       '</testsuite></testsuites>', encoding="utf-8")
        write_json(root / (run + "-exit.json"), {"exit_code": 0})
        tests[run] = {"passed": 2, "junit_sha256": digest(xml)}
    verification = {
        "tests": tests, "distinct_passing_tests": 3, "verified_current_source_files": 1,
        "current_scripted_full_chain_positive": "PASS", "actual_positive_control_detected": False,
        "release_gate_passed": False, "curekit_and_perfecto_latest_full_runs": "NOT_STARTED",
        "actual_final_followups": {"a": {"candidates": 0, "pending_tasks": 7,
                                           "stop_reason": "NO_ACTIONABLE_TASKS"}},
    }
    write_json(root / "VERIFICATION.json", verification)
    ledger_root = tmp_path / "experiments"
    ledger = ledger_root / "control" / "requests.jsonl"
    ledger.parent.mkdir(parents=True)
    events = [
        {"event": "request_started", "request_id": "one", "reserved_tokens": 40},
        {"event": "usage_settled", "request_id": "one", "charged_tokens": 25},
        {"event": "request_started", "request_id": "two", "reserved_tokens": 30},
    ]
    ledger.write_text("\n".join(json.dumps(row) for row in events), encoding="utf-8")
    current = {"physical_requests": 2, "reported_tokens": 25,
               "held_reservations": 30, "unsettled_requests": 1, "ledger_sha256": digest(ledger)}
    historical = {"physical_requests": 1, "reported_tokens": 10,
                  "held_reservations": 0, "unsettled_requests": 0}
    total = {"physical_requests": 3, "reported_tokens": 35,
             "held_reservations": 30, "unsettled_requests": 1}
    write_json(root / "GLOBAL_COSTS.json", {"new_control_run_ledgers": {"control": current},
                                          "unchanged_historical_projects": {"old": historical}, "total": total})
    return root, ledger_root


def modify(root, name, change):
    path = root / name
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data)
    write_json(path, data)


def test_realistic_bundle_keeps_integrity_separate_from_detection_and_settlement(bundle):
    root, ledger_root = bundle
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    result = audit_closure_bundle(root, ledger_root=ledger_root)
    assert result["artifact_integrity"] == "PASS", result["errors"]
    assert result["checks"]["tests"]["distinct_passed"] == 3
    assert result["checks"]["costs"]["total"]["reported_tokens"] == 35
    assert result["checks"]["costs"]["total"]["held_reservations"] == 30
    assert result["checks"]["costs"]["settlement"] == "OPEN"
    assert result["checks"]["costs"]["new_ledgers_verified"] == 1
    assert result["followups"]["a"]["conclusion"] == "INCOMPLETE"
    assert result["release_gate"] == "NOT_ESTABLISHED"
    assert result["engineering_semantics"] == "NOT_INDEPENDENTLY_VERIFIED"
    assert before == {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_absent_raw_ledgers_are_explicitly_unverified(bundle):
    root, _ = bundle
    result = audit_closure_bundle(root)
    assert result["artifact_integrity"] == "PASS"
    assert result["checks"]["costs"]["new_ledgers_verified"] == 0
    assert result["checks"]["costs"]["new_ledgers_reported"] == 1


@pytest.mark.parametrize("change", [
    lambda v: v.update(release_gate_passed=True, actual_positive_control_detected=True),
    lambda v: v.update(distinct_passing_tests=4),
    lambda v: v["tests"]["first"].update(passed=3),
    lambda v: v["tests"]["first"].update(junit_sha256="0" * 64),
    lambda v: v["actual_final_followups"]["a"].update(candidates=True),
])
def test_summary_claims_cannot_promote_evidence(bundle, change):
    root, ledger_root = bundle
    modify(root, "VERIFICATION.json", change)
    result = audit_closure_bundle(root, ledger_root=ledger_root)
    assert result["artifact_integrity"] == "FAIL"
    assert result["release_gate"] == "NOT_ESTABLISHED"


@pytest.mark.parametrize("body", [
    '<testcase classname="control" name="one"><skipped/></testcase>',
    '<testcase classname="control" name="one"><failure/></testcase>',
    '<testcase classname="control" name="one"><error/></testcase>',
    '<testcase name="one"/>',
])
def test_nonpassing_testcases_do_not_count_as_passes(bundle, body):
    root, _ = bundle
    xml = root / "first.xml"
    xml.write_text('<testsuite><testcase classname="control" name="shared"/>' + body + '</testsuite>', encoding="utf-8")
    modify(root, "VERIFICATION.json", lambda v: v["tests"]["first"].update(junit_sha256=digest(xml)))
    assert audit_closure_bundle(root)["checks"]["tests"]["status"] == "FAIL"


def test_collection_failure_counts_reject_even_without_failure_element(bundle):
    root, _ = bundle
    xml = root / "first.xml"
    xml.write_text(xml.read_text().replace('errors="0"', 'errors="1"'), encoding="utf-8")
    modify(root, "VERIFICATION.json", lambda v: v["tests"]["first"].update(junit_sha256=digest(xml)))
    assert audit_closure_bundle(root)["checks"]["tests"]["status"] == "FAIL"


@pytest.mark.parametrize("replacement", [
    ('errors="0"', 'errors="0" skipped="1"'),
    ('name="one"', 'name="shared"'),
])
def test_inconsistent_skip_counts_and_duplicate_identity_rejected(bundle, replacement):
    root, _ = bundle
    xml = root / "first.xml"
    xml.write_text(xml.read_text().replace(*replacement), encoding="utf-8")
    modify(root, "VERIFICATION.json", lambda v: v["tests"]["first"].update(junit_sha256=digest(xml)))
    assert audit_closure_bundle(root)["checks"]["tests"]["status"] == "FAIL"


@pytest.mark.parametrize("exit_code", [1, False, None])
def test_test_process_failure_or_malformed_exit_rejected(bundle, exit_code):
    root, _ = bundle
    write_json(root / "first-exit.json", {"exit_code": exit_code})
    assert audit_closure_bundle(root)["checks"]["tests"]["status"] == "FAIL"


def test_source_tamper_and_path_escape_rejected(bundle):
    root, _ = bundle
    (root / "runtime/control.py").write_text("changed", encoding="utf-8")
    assert audit_closure_bundle(root)["checks"]["source"]["status"] == "FAIL"
    write_json(root / "CODE_SHA256.json", {"../VERIFICATION.json": digest(root / "VERIFICATION.json")})
    assert audit_closure_bundle(root)["checks"]["source"]["status"] == "FAIL"


@pytest.mark.parametrize("change", [
    lambda v: v["total"].update(reported_tokens=65),  # Reservations are not usage.
    lambda v: v["total"].update(physical_requests=True),
    lambda v: v["total"].update(held_reservations=-1),
    lambda v: v["new_control_run_ledgers"]["control"].update(unsettled_requests=3),
    lambda v: v["new_control_run_ledgers"]["control"].update(unsettled_requests=0),
])
def test_invalid_or_inflated_accounting_rejected(bundle, change):
    root, _ = bundle
    modify(root, "GLOBAL_COSTS.json", change)
    assert audit_closure_bundle(root)["checks"]["costs"]["status"] == "FAIL"


@pytest.mark.parametrize("events", [
    [{"event": "usage_settled", "request_id": "x", "charged_tokens": 4}],
    [{"event": "request_started", "request_id": "x", "reserved_tokens": 4}] * 2,
    [{"event": "request_started", "request_id": "x", "reserved_tokens": 4},
     *[{"event": "usage_settled", "request_id": "x", "charged_tokens": 2}] * 2],
    [{"event": "request_started", "request_id": "x", "reserved_tokens": -1}],
    [{"event": "request_started", "request_id": "x", "reserved_tokens": 4, "test_only": True}],
])
def test_ledger_lifecycle_rejects_silent_overwrites_and_synthetic_usage(tmp_path, events):
    path = tmp_path / "requests.jsonl"
    path.write_text("\n".join(json.dumps(row) for row in events), encoding="utf-8")
    with pytest.raises(ValueError):
        audit_request_ledger(path)


def test_ledger_hash_and_counters_both_verified(bundle):
    root, ledger_root = bundle
    ledger = ledger_root / "control/requests.jsonl"
    ledger.write_text(ledger.read_text().replace('"charged_tokens": 25', '"charged_tokens": 26'), encoding="utf-8")
    assert audit_closure_bundle(root, ledger_root=ledger_root)["checks"]["costs"]["status"] == "FAIL"
    modify(root, "GLOBAL_COSTS.json", lambda v: v["new_control_run_ledgers"]["control"].update(ledger_sha256=digest(ledger)))
    result = audit_closure_bundle(root, ledger_root=ledger_root)
    assert "ledger counters mismatch" in result["errors"][0]


def test_missing_bundle_is_failure_not_zero_results(tmp_path):
    result = audit_closure_bundle(tmp_path)
    assert result["artifact_integrity"] == "FAIL"
    assert result["release_gate"] == "NOT_ESTABLISHED"


def test_cli_does_not_write_into_or_overwrite_evidence(bundle, monkeypatch, tmp_path):
    from java_vuln_research.common.experiment_audit import main
    root, _ = bundle
    verification = root / 'VERIFICATION.json'
    before = verification.read_bytes()
    monkeypatch.setattr('sys.argv', ['audit', str(root), '--output', str(verification)])
    with pytest.raises(SystemExit):
        main()
    assert verification.read_bytes() == before
    output = tmp_path / 'existing.json'
    output.write_text('keep', encoding='utf-8')
    monkeypatch.setattr('sys.argv', ['audit', str(root), '--output', str(output)])
    with pytest.raises(FileExistsError):
        main()
    assert output.read_text() == 'keep'


def add_binding_receipts(root):
    runner = root / "runner.py"
    runner.write_text("# fixture runner\n", encoding="utf-8")
    for name in ("first", "second"):
        receipt = create_test_receipt(root / "runtime", snapshot_source(root / "runtime"),
                                      root / (name + ".xml"), root / (name + "-exit.json"),
                                      pytest_args=["-q", "tests/unit"], runner=runner,
                                      runner_before_sha256=digest(runner))
        receipt_name = name + "-binding.json"
        write_json(root / receipt_name, receipt)
        modify(root, "VERIFICATION.json", lambda v: v["tests"][name].update(
            code_binding_receipt=receipt_name, code_binding_sha256=digest(root / receipt_name),
            runner_artifact="runner.py", runner_sha256=digest(runner)))


def test_all_runs_need_receipts_for_strict_content_binding(bundle):
    root, _ = bundle
    assert audit_closure_bundle(root)["code_test_binding"] == "NOT_ESTABLISHED_BY_SUMMARIES"
    assert audit_closure_bundle(root, require_code_binding=True)["artifact_integrity"] == "FAIL"
    add_binding_receipts(root)
    result = audit_closure_bundle(root, require_code_binding=True)
    assert result["artifact_integrity"] == "PASS", result["errors"]
    assert result["code_test_binding"] == "VERIFIED_CONTENT_BINDING"
    assert result["release_gate"] == "NOT_ESTABLISHED"


def test_some_receipts_do_not_establish_complete_binding(bundle):
    root, _ = bundle
    add_binding_receipts(root)
    modify(root, "VERIFICATION.json", lambda v: v["tests"]["second"].pop("code_binding_receipt"))
    # A hash without its receipt is malformed, rather than an absent receipt.
    assert audit_closure_bundle(root)["artifact_integrity"] == "FAIL"
    modify(root, "VERIFICATION.json", lambda v: v["tests"]["second"].pop("code_binding_sha256"))
    assert audit_closure_bundle(root)["code_test_binding"] == "PARTIAL"


def test_refreshing_source_summary_does_not_refresh_old_test_receipts(bundle):
    root, _ = bundle
    add_binding_receipts(root)
    source = root / "runtime/control.py"
    source.write_text("# newer code\n", encoding="utf-8")
    write_json(root / "CODE_SHA256.json", {"control.py": digest(source)})
    result = audit_closure_bundle(root, require_code_binding=True)
    assert result["checks"]["source"]["status"] == "VERIFIED"
    assert result["checks"]["tests"]["status"] == "FAIL"
    assert "code binding does not match" in result["errors"][0]


def test_swapped_binding_hash_or_unlisted_source_is_rejected(bundle):
    root, _ = bundle
    add_binding_receipts(root)
    (root / "runtime/unlisted.py").write_text("# added code\n", encoding="utf-8")
    assert audit_closure_bundle(root)["artifact_integrity"] == "FAIL"
    (root / "runtime/unlisted.py").unlink()
    modify(root, "VERIFICATION.json", lambda v: v["tests"]["first"].update(code_binding_sha256="0" * 64))
    assert "receipt hash mismatch" in audit_closure_bundle(root)["errors"][0]


def test_model_review_incomplete_manifest_is_not_verified_without_receipts(bundle):
    root, _ = bundle
    (root / "runtime/unlisted.py").write_text("# omitted from CODE_SHA256\n", encoding="utf-8")
    result = audit_closure_bundle(root)
    assert result["checks"]["source"]["status"] == "FAIL"


def test_strict_binding_requires_actual_runner_and_rejects_changed_runner(bundle):
    root, _ = bundle
    add_binding_receipts(root)
    def remove_runner(v):
        for row in v["tests"].values():
            row.pop("runner_artifact")
            row.pop("runner_sha256")
    modify(root, "VERIFICATION.json", remove_runner)
    assert audit_closure_bundle(root)["code_test_binding"] == "VERIFIED_SOURCE_RESULT_BINDING"
    assert "missing runner artifact" in audit_closure_bundle(root, require_code_binding=True)["errors"][0]
    add_binding_receipts(root)
    (root / "runner.py").write_text("# changed runner\n", encoding="utf-8")
    assert "runner artifact hash mismatch" in audit_closure_bundle(root)["errors"][0]


@pytest.mark.parametrize("attribute", ['tests="0"', 'tests="2" skipped="1"'])
def test_model_review_nested_junit_wrong_aggregate_is_rejected(bundle, attribute):
    root, _ = bundle
    xml = root / "first.xml"
    children = ('<testcase classname="control" name="shared"/>'
                '<testcase classname="control" name="one"/>')
    xml.write_text(f'<testsuites><testsuite {attribute}><testsuite tests="2">'
                   + children + '</testsuite></testsuite></testsuites>', encoding="utf-8")
    modify(root, "VERIFICATION.json", lambda v: v["tests"]["first"].update(junit_sha256=digest(xml)))
    assert audit_closure_bundle(root)["checks"]["tests"]["status"] == "FAIL"
