import json
from types import SimpleNamespace

import pytest

from java_vuln_research.work1_agent.codeql_evidence import source_hash
from java_vuln_research.work1_agent.harness import ModelTurn
from java_vuln_research.work1_agent.hecv_a1 import _candidate_cwe, _followup_windows
from java_vuln_research.work1_agent.hecv_defensive import ReviewScope, run_defensive_review


class RecordedPolicy:
    model = "protocol-fixture"
    endpoint = "http://localhost/unused"
    max_output_tokens = 4096

    def __init__(self, role, *replies):
        self.system_prompt = f"fixture:{role}"
        self.replies = iter(replies)
        self.contexts = []

    def __call__(self, context):
        self.contexts.append(context)
        reply = next(self.replies)
        value = reply(context)
        return ModelTurn(value if isinstance(value, str) else json.dumps(value), {"total_tokens": 80}, {})


def hypothesis(_):
    return {"hypotheses": [{"scope_id": "access-policy", "mechanism": "Explicit role check",
                           "question": "Is a role required?", "support_if": "Missing role check",
                           "counter_if": "Presence of role check", "unknowns": ["Caller context"]}]}


def checked_policy(context):
    return {"supporting": [], "counter": list(context["evidence"]), "unknowns": [],
            "note": "The declared method checks the role before returning.", "run_check": False}


def run(tmp_path, investigator, explorer, **options):
    root = tmp_path / "source"
    root.mkdir()
    (root / "Policy.java").write_text(
        "class Policy {\n  boolean allowed(boolean role) {\n    return role;\n  }\n}\n",
        encoding="utf-8",
    )
    (root / "Caller.java").write_text(
        "class Caller {\n  boolean allowed(boolean role) {\n    return new Policy().allowed(role);\n  }\n}\n",
        encoding="utf-8",
    )
    output = tmp_path / "run"
    result = run_defensive_review(
        project_id="fixture", root=root, expected_source_hash=source_hash(root),
        scopes=(ReviewScope("access-policy", "Role check", "Policy.java", 2, 4),),
        investigator=investigator, explorer=explorer, output=output, **options,
    )
    return result, output


def test_roles_share_only_structured_messages_and_use_one_journal(tmp_path):
    def decision(context):
        return {"action": "REJECT", "reason": "Scoped guard exists.",
                "evidence_ids": context["investigation"]["counter"], "unknowns": []}

    investigator = RecordedPolicy("investigator", hypothesis, decision)
    explorer = RecordedPolicy("explorer", checked_policy)
    summary, output = run(tmp_path, investigator, explorer)
    assert summary["status"] == "COMPLETE"
    assert summary["requests"] == 3 and summary["charged_tokens"] == 240
    assert summary["hypotheses"][0]["status"] == "REJECTED"
    assert all("scopes" not in item for item in explorer.contexts)
    assert "initial_review" not in investigator.contexts[-1]["investigation"]
    revisions = [json.loads(row) for row in (output / "hypotheses.jsonl").read_text().splitlines()]
    assert [revision["revision"] for revision in revisions] == [1, 2]
    assert (output / "SHA256SUMS").is_file()


def test_guard_review_accepts_nine_supplied_evidence_ids(tmp_path):
    supplemental = {f"fixture-{number}": {"type": "SOURCE"} for number in range(8)}

    def decision(context):
        cited = context["investigation"]["counter"]
        assert len(cited) == 9
        return {"action": "REJECT", "reason": "The cited windows establish the fixture guard.",
                "evidence_ids": cited, "unknowns": []}

    investigator = RecordedPolicy("investigator", hypothesis, decision)
    explorer = RecordedPolicy("explorer", checked_policy)
    summary, _ = run(tmp_path, investigator, explorer,
                     source_packets={"access-policy": {"evidence": supplemental, "relations": []}})

    assert summary["status"] == "COMPLETE", summary["detail"]
    assert len(summary["hypotheses"][0]["evidence_ids"]) == 9


def test_explorer_cannot_introduce_a_reference_from_outside_the_scope(tmp_path):
    def forged(context):
        return {**checked_policy(context), "counter": ["source-from-another-project"]}

    investigator = RecordedPolicy("investigator", hypothesis)
    explorer = RecordedPolicy("explorer", forged)
    summary, _ = run(tmp_path, investigator, explorer)
    assert summary["status"] == "BLOCKED"
    assert summary["requests"] == 2
    assert [row["status"] for row in summary["hypotheses"]] == ["ACTIVE"]
    assert "not supplied" in summary["detail"]


def test_fenced_explorer_reply_preserves_conflicting_evidence_as_unknown(tmp_path):
    def mixed(context):
        response = {**checked_policy(context), "supporting": list(context["evidence"]),
                    "note": "The note preserves the context for both readings. " * 24}
        return "```json\r\n" + json.dumps(response) + "\r\n```"

    def decision(context):
        report = context["investigation"]
        assert report["supporting"] == report["counter"] == []
        assert set(report["mixed"]) == set(context["cited_evidence"])
        assert len(report["note"]) > 600
        return {"action": "RETAIN", "reason": "Evidence has competing readings.",
                "evidence_ids": report["mixed"], "unknowns": []}

    investigator = RecordedPolicy("investigator", hypothesis, decision)
    explorer = RecordedPolicy("explorer", mixed)
    summary, _ = run(tmp_path, investigator, explorer)
    assert summary["status"] == "COMPLETE"
    assert summary["requests"] == 3
    assert summary["hypotheses"][0]["status"] == "RETAINED_UNCONFIRMED"
    assert summary["hypotheses"][0]["mixed"]
    assert "unresolved" in summary["hypotheses"][0]["unknowns"][0]


def test_investigator_can_cite_its_scoped_source_without_explorer_adopting_it(tmp_path):
    def unresolved(context):
        return {**checked_policy(context), "counter": [], "unknowns": ["Caller context"]}

    def decision(context):
        assert not context["cited_evidence"]
        evidence = list(context["scope_evidence"])
        assert evidence
        return {"action": "RETAIN", "reason": "The caller was not available.",
                "evidence_ids": [*evidence, "source-not-supplied"], "unknowns": ["Caller context"]}

    investigator = RecordedPolicy("investigator", hypothesis, decision)
    explorer = RecordedPolicy("explorer", unresolved, unresolved)
    summary, output = run(tmp_path, investigator, explorer)
    assert summary["status"] == "COMPLETE"
    assert summary["hypotheses"][0]["evidence_ids"] == list(investigator.contexts[-1]["scope_evidence"])
    assert not summary["hypotheses"][0]["counter"]
    events = [json.loads(line) for line in (output / "evidence.jsonl").read_bytes().splitlines()]
    assert [event["evidence_ids"] for event in events if event["event"] == "REFERENCE_REJECTED"] == [
        ["source-not-supplied"],
    ]


def test_split_children_are_investigated_and_merge_keeps_both_histories(tmp_path):
    def split(context):
        assert context["can_split"]
        seed = hypothesis({})["hypotheses"][0]
        return {"action": "SPLIT", "reason": "Review protection at two levels.",
                "evidence_ids": context["investigation"]["counter"], "unknowns": [],
                "children": [{**seed, "mechanism": "Role comparison"},
                             {**seed, "mechanism": "Guard return value"}]}

    def retain(context):
        assert context["hypothesis"]["parent_hypothesis_id"] == "h-01"
        return {"action": "RETAIN", "reason": "The caller is outside the window.",
                "evidence_ids": context["investigation"]["counter"], "unknowns": ["Caller context"]}

    def merge(context):
        assert context["merge_targets"] == {"h-02": "Role comparison"}
        return {"action": "MERGE", "reason": "Both questions refer to the same guard.",
                "evidence_ids": context["investigation"]["counter"], "unknowns": ["Output consumers"],
                "merge_into": "h-02"}

    investigator = RecordedPolicy("investigator", hypothesis, split, retain, merge)
    explorer = RecordedPolicy("explorer", *([checked_policy] * 3))
    summary, output = run(tmp_path, investigator, explorer)
    assert summary["status"] == "COMPLETE"
    assert summary["evolution"] == {"CREATE": 3, "SPLIT": 1, "RETAIN": 1, "MERGE": 1}
    rows = {row["hypothesis_id"]: row for row in summary["hypotheses"]}
    assert rows["h-03"]["merged_into"] == "h-02"
    assert rows["h-02"]["revision"] == 3
    assert rows["h-02"]["investigation_ids"] == ["i-02", "i-03"]
    assert rows["h-02"]["unknowns"] == ["Caller context", "Output consumers"]
    revisions = [json.loads(row) for row in (output / "hypotheses.jsonl").read_text().splitlines()]
    assert [row["status"] for row in revisions if row["hypothesis_id"] == "h-02"] == [
        "ACTIVE", "RETAINED_UNCONFIRMED", "NEEDS_EVIDENCE",
    ]


def test_split_cannot_add_a_new_scope(tmp_path):
    def invalid_split(context):
        seed = hypothesis({})["hypotheses"][0]
        return {"action": "SPLIT", "reason": "Propose two hypotheses.",
                "evidence_ids": context["investigation"]["counter"], "unknowns": [],
                "children": [seed, {**seed, "scope_id": "outside-approved-window"}]}

    investigator = RecordedPolicy("investigator", hypothesis, invalid_split)
    explorer = RecordedPolicy("explorer", checked_policy)
    summary, _ = run(tmp_path, investigator, explorer)
    assert summary["status"] == "BLOCKED"
    assert [row["hypothesis_id"] for row in summary["hypotheses"]] == ["h-01"]
    assert "approved scope" in summary["detail"]


def test_update_reads_approved_caller_and_reassesses_same_hypothesis(tmp_path):
    def initial(context):
        return {**checked_policy(context), "counter": [], "unknowns": ["Caller context"]}

    def update(context):
        assert set(context["followup_options"]) == {"caller"}
        return {"action": "UPDATE", "reason": "Check the caller before making a decision.",
                "evidence_ids": [], "unknowns": ["Caller context"], "followup_id": "caller"}

    def followup(context):
        assert context["phase"] == "followup"
        assert {row["repository_relative_path"] for row in context["evidence"].values()} == {"Policy.java", "Caller.java"}
        return checked_policy(context)

    def reject(context):
        assert not context["followup_options"]
        assert context["hypothesis"]["hypothesis_id"] == "h-01"
        return {"action": "REJECT", "reason": "The caller preserves the policy check.",
                "evidence_ids": context["investigation"]["counter"], "unknowns": []}

    investigator = RecordedPolicy("investigator", hypothesis, update, reject)
    explorer = RecordedPolicy("explorer", initial, followup)
    caller = ReviewScope("caller", "Review delegation", "Caller.java", 2, 4)
    summary, output = run(tmp_path, investigator, explorer, followup_scopes=lambda scope: {"caller": caller})
    assert summary["status"] == "COMPLETE", summary["detail"]
    assert summary["requests"] == 5
    assert summary["evolution"] == {"CREATE": 1, "UPDATE": 1, "REJECT": 1}
    final = summary["hypotheses"][0]
    assert final["revision"] == 3 and final["status"] == "REJECTED"
    assert final["investigation_ids"] == ["i-01", "i-02"]
    ledger = [json.loads(line) for line in (output / "requests.jsonl").read_bytes().splitlines()]
    assert all(row["reserve_method"] in {"o200k_base_estimate", "utf8_byte_upper_bound"}
               for row in ledger if row["event"] == "request_started")


def test_update_records_unknown_citations_and_uses_an_available_window(tmp_path):
    def decision(context):
        return {"action": "UPDATE", "reason": "Review the remaining context.",
                "evidence_ids": [*context["cited_evidence"], "not-provided"],
                "unknowns": ["Caller context"]}

    investigator = RecordedPolicy("investigator", hypothesis, decision, decision)
    explorer = RecordedPolicy("explorer", checked_policy, checked_policy)
    caller = ReviewScope("caller", "Review delegation", "Caller.java", 2, 4)
    summary, output = run(tmp_path, investigator, explorer, followup_scopes=lambda scope: {"caller": caller})
    assert summary["status"] == "COMPLETE", summary["detail"]
    assert len(explorer.contexts) == 2
    assert summary["hypotheses"][0]["investigation_ids"] == ["i-01", "i-02"]
    assert len(summary["hypotheses"][0]["evidence_ids"]) == 2
    events = [json.loads(line) for line in (output / "evidence.jsonl").read_bytes().splitlines()]
    assert [event["followup_id"] for event in events if event["event"] == "FOLLOWUP_SELECTED"] == ["caller"]
    assert [event["evidence_ids"] for event in events if event["event"] == "REFERENCE_REJECTED"] == [
        ["not-provided"], ["not-provided"],
    ]


def test_followup_can_show_nearby_declarations_when_navigation_has_no_edges():
    def method(identity, first, last, owner="Page"):
        return SimpleNamespace(entity_id=identity, repository_relative_path="Page.java", enclosing_type=owner,
                               qualified_name=f"{owner}.{identity}", start_line=first, end_line=last)

    focus = method("render", 12, 20)
    candidates = [method("helper", 22, 80), focus, method("startup", 7, 10), method("other", 1, 2, "Other")]
    runner = SimpleNamespace(methods={m.entity_id: m for m in candidates}, neighbors=lambda identity: [])
    options = _followup_windows(runner, ReviewScope("render", "Review output handling", "Page.java", 12, 20),
                                candidates)
    assert [window.scope_id for window in options.values()] == ["startup", "helper", "other"]
    assert options["nearby-2"].end_line == 61
    assert all("No call relation is implied." in window.control for window in options.values())


def test_candidate_cwe_removes_the_qualifier_seen_in_live_control():
    assert _candidate_cwe("tentative CWE-79") == "CWE-79"
    assert _candidate_cwe("CWE-22") == "CWE-22"
    assert _candidate_cwe("tentative CWE-79 or CWE-94") == "CWE-79 or CWE-94"


@pytest.mark.parametrize("agrees", [True, False])
def test_disputed_rejection_gets_an_independent_review_with_exact_aliases(tmp_path, agrees):
    evidence_id = "source-canonical-1234567890"

    def initial(context):
        assert list(context["evidence"]) == ["ev-1"]
        assert context["evidence"]["ev-1"]["evidence_id"] == "ev-1"
        return {**checked_policy(context), "counter": [], "unknowns": ["Other callers"]}

    def decision(context):
        return {"action": "REJECT", "reason": "The specific guard appears sufficient in this method.",
                "evidence_ids": list(context["scope_evidence"]), "unknowns": ["Other callers"]}

    def second_review(context):
        assert context["phase"] == "guard-review"
        assert context["task"]["proposed_review"]["evidence_ids"] == ["ev-1"]
        return checked_policy(context) if agrees else initial(context)

    investigator = RecordedPolicy("investigator", hypothesis, decision)
    explorer = RecordedPolicy("explorer", initial, second_review)
    summary, _ = run(tmp_path, investigator, explorer, a1_evidence=lambda scope: (
        evidence_id, {"type": "SOURCE", "evidence_id": evidence_id},
    ))
    assert summary["status"] == "COMPLETE", summary["detail"]
    result = summary["hypotheses"][0]
    assert result["status"] == ("REJECTED" if agrees else "RETAINED_UNCONFIRMED")
    assert result["evidence_ids"] == [evidence_id]


def test_candidate_format_repair_is_bounded_and_validates_the_same_evidence(tmp_path):
    attempts = []

    def candidate(evidence_id, last_role):
        return {"steps": [{"evidence_id": evidence_id, "role": "SOURCE"},
                          {"evidence_id": evidence_id, "role": last_role}]}

    def promote(context):
        evidence_id = next(iter(context["cited_evidence"]))
        return {"action": "PROMOTE", "reason": "Submit the fixture for review.",
                "evidence_ids": [evidence_id], "unknowns": [], "candidate": candidate(evidence_id, "GUARD")}

    def repair(context):
        assert context["phase"] == "promotion-repair"
        assert context["validation_error"] == "Ordered steps must start SOURCE and end SINK."
        return {"candidate": candidate(next(iter(context["cited_evidence"])), "SINK")}

    def submit(draft, decision):
        attempts.append(draft)
        assert {step["evidence_id"] for step in draft["steps"]} == set(decision["evidence_ids"])
        if draft["steps"][-1]["role"] == "SINK":
            return {"accepted": True, "candidate_id": "fixture-candidate"}
        return {"accepted": False, "reason": "Ordered steps must start SOURCE and end SINK."}

    investigator = RecordedPolicy("investigator", hypothesis, promote, repair)
    explorer = RecordedPolicy("explorer", checked_policy)
    summary, _ = run(tmp_path, investigator, explorer, submit_for_verification=submit)
    assert summary["status"] == "COMPLETE"
    assert len(attempts) == 2
    assert summary["hypotheses"][0]["submission"]["candidate_id"] == "fixture-candidate"
