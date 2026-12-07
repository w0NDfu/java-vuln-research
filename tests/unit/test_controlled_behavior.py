import json
from pathlib import Path

import pytest

from java_vuln_research.work1_agent.codeql_evidence import sha
from java_vuln_research.work1_agent.controlled_behavior import (
    ApprovedCheck, BehaviorChecks, Binding, Investigation, Status,
)
from java_vuln_research.work1_agent.proposal.evidence import EvidenceRef


def make_runner(tmp_path):
    check = ApprovedCheck(
        "project-a", "approved-id", "Check normal behavior", "fixed input",
        "unavailable", "", "pom.xml", 1, 1, ("No test was approved.",),
    )
    ledger = tmp_path / "evidence"
    runner = BehaviorChecks(
        {check.check_id: check},
        {check.project_id: Binding(tmp_path / "absent-source", "0" * 64)},
        ledger,
    )
    return runner, ledger


@pytest.mark.parametrize("project,check", [("project-b", "approved-id"), ("project-a", "unknown-id")])
def test_scope_is_enforced_before_any_execution(project, check, tmp_path):
    runner, ledger = make_runner(tmp_path)
    with pytest.raises(ValueError, match="not approved"):
        runner.run(Investigation(project, "hypothesis", "investigation", check))
    assert not ledger.exists()


def test_blocked_check_is_sealed_and_is_not_confirmation(tmp_path):
    runner, ledger = make_runner(tmp_path)
    result = runner.run(Investigation("project-a", "hypothesis", "investigation", "approved-id"))
    evidence = EvidenceRef.from_dict(result["evidence"])
    receipt = ledger / Path(evidence.artifact_ref)
    assert evidence.result_hash == sha(receipt)
    assert result["status"] == Status.BLOCKED.value
    observation = json.loads(receipt.read_bytes())
    assert observation["execution"] is None
    assert observation["semantic_confirmation"] is False
    assert observation["logs"] == {}
