from __future__ import annotations

import json
from pathlib import Path

import pytest

from java_vuln_research.common.test_evidence import (
    create_test_receipt, sha256_file, snapshot_source, verify_test_receipt,
)


@pytest.fixture
def evidence(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "code.py").write_text("value = 1\n", encoding="utf-8")
    junit = tmp_path / "unit.xml"
    junit.write_text('<testsuite><testcase name="one"/></testsuite>', encoding="utf-8")
    exit_path = tmp_path / "unit-exit.json"
    exit_path.write_text('{"exit_code": 0}', encoding="utf-8")
    runner = tmp_path / "runner.py"
    runner.write_text("# test runner\n", encoding="utf-8")
    before = snapshot_source(source)
    receipt = create_test_receipt(source, before, junit, exit_path, pytest_args=["-q", "tests/unit"],
                                  runner=runner, runner_before_sha256=sha256_file(runner))
    return source, junit, exit_path, runner, before, receipt


def verify(evidence):
    source, junit, exit_path, runner, manifest, receipt = evidence
    return verify_test_receipt(source, receipt, junit, exit_path, expected_source=manifest,
                               expected_runner_sha256=sha256_file(runner))


def test_valid_receipt_binds_complete_snapshot_without_modifying_inputs(evidence):
    source, _, _, _, before, receipt = evidence
    result = verify(evidence)
    assert result["status"] == "VERIFIED_CONTENT_BINDING"
    assert result["source_files"] == 1
    assert result["execution_attestation"] == "NOT_SIGNED"
    assert receipt["source_before"] == before == snapshot_source(source)


@pytest.mark.parametrize("change", ["modify", "add", "delete"])
def test_stale_tests_rejected_even_when_current_manifest_is_refreshed(evidence, change):
    source, _, _, _, manifest, _ = evidence
    if change == "modify":
        (source / "code.py").write_text("value = 2\n", encoding="utf-8")
    elif change == "add":
        (source / "other.py").write_text("new = True\n", encoding="utf-8")
    else:
        (source / "other.py").write_text("keep nonempty\n", encoding="utf-8")
        (source / "code.py").unlink()
    manifest.clear()
    manifest.update(snapshot_source(source))
    with pytest.raises(ValueError, match="current complete source manifest"):
        verify(evidence)


@pytest.mark.parametrize("artifact", ["junit", "exit"])
def test_substituting_test_results_rejected(evidence, artifact):
    _, junit, exit_path, _, _, _ = evidence
    path = junit if artifact == "junit" else exit_path
    path.write_text(path.read_text() + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="does not match code binding"):
        verify(evidence)


@pytest.mark.parametrize("change", [
    lambda r: r.update(schema_version=True),
    lambda r: r.update(schema_version=2),
    lambda r: r.update(kind="OTHER"),
    lambda r: r.update(status="SOURCE_CHANGED"),
    lambda r: r.update(source_before={}),
    lambda r: r["source_after"].update({"extra": "a" * 64}),
    lambda r: r.update(runner_after_sha256="0" * 64),
    lambda r: r.update(pytest_args=[]),
    lambda r: r.update(pytest_args=[None]),
])
def test_incomplete_or_inconsistent_receipts_rejected(evidence, change):
    change(evidence[-1])
    with pytest.raises(ValueError):
        verify(evidence)


@pytest.mark.parametrize("exit_code", [1, False, None])
def test_failing_or_invalid_exit_is_not_promoted_by_matching_hash(evidence, exit_code):
    _, _, exit_path, _, _, receipt = evidence
    exit_path.write_text(json.dumps({"exit_code": exit_code}), encoding="utf-8")
    receipt["exit_receipt_sha256"] = sha256_file(exit_path)
    with pytest.raises(ValueError, match="did not pass"):
        verify(evidence)


def test_creation_preserves_source_change_as_a_failed_binding(evidence):
    source, junit, exit_path, runner, before, _ = evidence
    (source / "code.py").write_text("changed during test\n", encoding="utf-8")
    receipt = create_test_receipt(source, before, junit, exit_path, pytest_args=["-q"],
                                  runner=runner, runner_before_sha256=sha256_file(runner))
    assert receipt["status"] == "SOURCE_CHANGED"
    with pytest.raises(ValueError):
        verify_test_receipt(source, receipt, junit, exit_path, expected_source=snapshot_source(source))


def test_creation_preserves_runner_change_as_a_failed_binding(evidence):
    source, junit, exit_path, runner, before, _ = evidence
    runner_before = sha256_file(runner)
    runner.write_text("# changed runner\n", encoding="utf-8")
    receipt = create_test_receipt(source, before, junit, exit_path, pytest_args=["-q"],
                                  runner=runner, runner_before_sha256=runner_before)
    assert receipt["status"] == "SOURCE_CHANGED"


def test_snapshot_ignores_only_runtime_caches(evidence):
    source, _, _, _, before, _ = evidence
    cache = source / "__pycache__"
    cache.mkdir()
    (cache / "code.pyc").write_bytes(b"cache")
    assert snapshot_source(source) == before
    (source / "config.json").write_text("{}", encoding="utf-8")
    assert snapshot_source(source) != before


def test_empty_snapshot_rejected(tmp_path):
    with pytest.raises(ValueError, match="empty source snapshot"):
        snapshot_source(tmp_path)


def test_model_review_self_consistent_other_runner_is_not_fully_bound(evidence):
    source, junit, exit_path, _, manifest, receipt = evidence
    receipt["runner_before_sha256"] = receipt["runner_after_sha256"] = "a" * 64
    result = verify_test_receipt(source, receipt, junit, exit_path, expected_source=manifest)
    assert result["status"] != "VERIFIED_CONTENT_BINDING"
    assert result["runner_binding"] == "NOT_ESTABLISHED"


def test_supplied_runner_artifact_must_match_receipt(evidence):
    receipt = evidence[-1]
    receipt["runner_before_sha256"] = receipt["runner_after_sha256"] = "a" * 64
    with pytest.raises(ValueError, match="supplied runner artifact"):
        verify(evidence)
