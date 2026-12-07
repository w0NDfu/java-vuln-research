"""Connection scheduling regressions through the actual frozen A1 entry point."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from java_vuln_research.work1_agent.codeql_evidence import source_hash
from java_vuln_research.work1_agent.fasttrack import baseline
from java_vuln_research.work1_agent.harness import ModelTurn
from java_vuln_research.work1_agent.hecv_a1 import run_a1_hecv
from test_a1_resource_evidence import pinned


class LocalPolicy:
    model, endpoint, max_output_tokens = "fixture", "http://localhost/unused", 1024

    def __init__(self, role, callback):
        self.system_prompt = role
        self.callback = callback
        self.contexts = []

    def __call__(self, context):
        self.contexts.append(context)
        return ModelTurn(json.dumps(self.callback(context)), {"total_tokens": 40}, {})


def anchor(evidence, expression):
    for identity, proof in evidence.items():
        for line in proof["source"].splitlines():
            number, separator, raw = line.partition(" | ")
            if separator and expression in raw:
                return dict(evidence_id=identity, line=int(number), expression=expression)
    raise AssertionError(f"Missing fixture expression {expression}")


@pytest.mark.parametrize("mode", ["switch", "text", "exhaust", "no_candidate", "frontier", "revise", "reserve",
                                  "bad_span", "bad_identity", "both_bad", "bad_observation", "bad_revision"])
def test_value_consumer_queue_uses_local_counter_and_keeps_other_work(tmp_path, pinned, mode, monkeypatch):
    if mode == "reserve":
        from java_vuln_research.work1_agent import hecv_a1
        journal = hecv_a1.RequestJournal

        def small_journal(*args, **kwargs):
            return journal(*args, **{**kwargs, "max_requests": 8})

        monkeypatch.setattr(hecv_a1, "RequestJournal", small_journal)
    root = tmp_path / "source"
    files = {
        "src/main/java/demo/Api.java": '''package demo;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseBody;
@Controller
class Api {
  @ResponseBody
  @RequestMapping("/items")
  String reply(String value) { return value; }
}
''',
        "src/main/resources/templates/a.html": '<script src="/bundle.js"></script>\n',
        "src/main/resources/static/bundle.js": '''fetch("/items");
cell.textContent = "";
const fixed = {
  data: "caption",
  render: function(row) {
    return "Fixed";
  }
};
const safe = {
  data: "title",
  render: function(row) { return row.title; }
};
cell.textContent = row.title;
const dynamic = {
  data: "detail",
  render: function(row) { return row.detail; }
};
cell.innerHTML = row.detail;
''',
    }
    if mode == "exhaust":
        for name in ("one", "two", "three"):
            files["src/main/resources/static/bundle.js"] += "// spacing\n" * 45 + f"const {name} = {{render: x => x}};\n"
    if mode == "frontier":
        files.update({f"src/main/resources/templates/{name}.html": '<script src="/bundle.js"></script>\n'
                      for name in ("b", "c")})
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    selected = []
    initial_scopes = []
    dynamic_explored = []
    verification_calls = []
    target_scope = []

    def seed(scope_id, evidence, field):
        consumer = {"caption": 'return "Fixed";', "title": "cell.textContent = row.title;",
                    "detail": "cell.innerHTML = row.detail;"}[field]
        return dict(scope_id=scope_id, mechanism="Value and consumer relationship",
                    question=f"Does the {field} value enter this output as its original text?",
                    support_if="The field reaches the displayed expression.",
                    counter_if="The callback uses a fixed result or correct text handling.", unknowns=[],
                    value_anchor=anchor(evidence, f'data: "{field}"'), consumer_anchor=anchor(evidence, consumer),
                    open_connection=f"Does the original {field} value reach {consumer}?")

    def investigate(context):
        if context["phase"] == "generation":
            initial_scopes.extend(s["scope_id"] for s in context["scopes"])
            scope = context["scopes"][0]
            initial = seed(scope["scope_id"], scope["evidence"], "title" if mode == "text" else "caption")
            if mode == "bad_span":
                initial["consumer_anchor"]["end_line"] = initial["consumer_anchor"]["line"] + 2
            if mode in {"bad_identity", "both_bad"}:
                initial["consumer_anchor"]["evidence_id"] = "not-a-visible-source"
            if mode == "both_bad":
                initial["value_anchor"]["evidence_id"] = "not-a-visible-source"
            return {"hypotheses": [initial]}
        if context["phase"] == "connection-generation":
            focus, scope = context["focus_connection"], context["scopes"][0]
            if mode == "frontier" and scope["scope_id"] in target_scope:
                return {"hypotheses": [seed(scope["scope_id"], scope["evidence"], "detail")]}
            current = focus["value_anchor"] or focus["consumer_anchor"]
            if mode in {"switch", "exhaust", "revise", "reserve", "bad_span", "bad_identity", "both_bad",
                        "bad_observation", "bad_revision"} and current and "detail" in current["expression"]:
                return {"hypotheses": [seed(scope["scope_id"], scope["evidence"], "detail")]}
            return {"hypotheses": [], "reason": "The fixture leaves this distinct cue paused with its source intact."}
        assert context["phase"] == "evolution"
        task = context["hypothesis"]
        evidence = {**context["scope_evidence"], **context["cited_evidence"]}
        if "detail" in task["open_connection"]:
            assert not context["investigation"]["counter"]
            if mode == "frontier":
                return dict(action="PAUSE", next_action="PAUSE", reason="Additional page was read.",
                            evidence_ids=[], unknowns=["Source binding remains conditional."])
            java = next(p for p in evidence.values() if "method_id" in p and "return value;" in p["source"])
            js_anchor = anchor(evidence, "cell.innerHTML = row.detail;")
            script = evidence[js_anchor["evidence_id"]]
            source = anchor(evidence, "return value;")
            candidate = dict(cwe="CWE-79", title="Conditional fixture connection",
                             input_reason="An interface receives a value.", effect_reason="The script assigns a response field.",
                             guard_analysis="This conditional fixture preserves the shown text consumer on the other path.",
                             conditions=["The response binds this interface value to the displayed property."],
                             uncertainties=["Runtime response serialization is not exercised."],
                             steps=[{**source, "method_id": java["method_id"], "role": "SOURCE"},
                                    {**js_anchor, "resource_id": script["resource_id"], "role": "SINK"}])
            return dict(action="PROMOTE", next_action="PROMOTE", reason="Submit a conditional fixture path.",
                        evidence_ids=[source["evidence_id"], js_anchor["evidence_id"]], unknowns=[], candidate=candidate)
        if mode == "exhaust" and context["followup_options"]:
            choice = next(key for key in context["followup_options"] if key.startswith("resource-"))
            selected.append(choice)
            return dict(action="CONTINUE", next_action="CONTINUE", reason="Read the remaining callback expression.",
                        evidence_ids=[], unknowns=["Callback expression remains open."],
                        followup_id=choice, evidence_target="The offered rendering callback source.")
        if mode in {"revise", "bad_revision"}:
            revised = seed(task["scope_id"], evidence, "detail")
            if mode == "bad_revision":
                revised["value_anchor"]["evidence_id"] = "not-a-visible-source"
                revised["consumer_anchor"]["evidence_id"] = "not-a-visible-source"
            return dict(action="REVISE", next_action="REVISE", reason="The fixed consumer is refuted, inspect the distinct dynamic value.",
                        evidence_ids=context["investigation"]["counter"], unknowns=[],
                        hypothesis=revised)
        if mode == "frontier":
            target = next((key for key, p in context["pending_project_scopes"].items() if p["file"].endswith("/c.html")), None)
            assert target and target not in initial_scopes
            target_scope.append(target)
            switch_to = target
        else:
            switch_to = next((p["connection_id"] for p in context["pending_connections"]
                              if "detail" in str(p["value_anchor"] or p["consumer_anchor"])), None)
        action = "REJECT" if mode == "text" else "SWITCH"
        return dict(action=action, next_action=action, switch_to=switch_to,
                    reason="The counter evidence applies only to this consumer. Continue other queued work.",
                    evidence_ids=context["investigation"]["counter"], unknowns=[])

    def explore(context):
        task, evidence = context["task"], context["evidence"]
        detail = "detail" in task["open_connection"]
        if detail:
            dynamic_explored.append(task)
            assert not task.get("counter_evidence")
        elif mode in {"bad_span", "bad_identity"}:
            assert task["consumer_anchor"] is None and task["value_anchor"] is not None
            assert any("anchor rejected" in gap for gap in task["unknowns"])
        expression = "cell.innerHTML = row.detail;" if detail else (
            "cell.textContent = row.title;" if mode == "text" else 'return "Fixed";')
        evidence_id = anchor(evidence, expression)["evidence_id"]
        counter = not detail and mode != "exhaust"
        links = []
        if mode == "bad_observation" and not detail:
            invalid = {**anchor(evidence, expression), "end_line": anchor(evidence, expression)["line"] + 2}
            links = [dict(kind="SOURCE_ASSIGNMENT_OR_READ", from_anchor=invalid,
                          to_anchor=anchor(evidence, expression), evidence_ids=[evidence_id],
                          reason="Fixture observation contains an invalid source span.")]
        return dict(supporting=[evidence_id] if detail else [], counter=[evidence_id] if counter else [],
                    unknowns=[] if counter else ["Conditional response binding."],
                    note="The original source shows the exact value or its fixed/text transformation.",
                    run_check=False, connection_verdict="REFUTED" if counter else "UNKNOWN", connections=links)

    def verify(context):
        verification_calls.append(context)
        candidate, = context["candidates"]
        assert [n["location_kind"] for n in candidate["ordered_nodes"]] == ["JAVA_METHOD", "RESOURCE"]
        assert {p["evidence_id"] for p in context["source_evidence"]} == set(candidate["evidence_refs"])
        return {"reviews": [dict(candidate_path_id=candidate["candidate_path_id"], verdict="RETAIN_UNCONFIRMED",
                                 reason="Fixture retains the stated serialization condition.", evidence_refs=candidate["evidence_refs"])]}

    base = baseline(pinned)
    policies = {base.PROMPTS["discovery"]: LocalPolicy("discovery", lambda _: {"leads": []}),
                base.PROMPTS["verification"]: LocalPolicy("verification", verify)}
    output = tmp_path / "run"
    result = run_a1_hecv(project_id="fixture", root=root, expected_source_hash=source_hash(root),
                        provider=SimpleNamespace(repository=root.resolve(), graph_path=None, static_report=None,
                                                 graph_sha256=None, report_sha256=None, pack=lambda *_: ([], None)),
                        output=output, frozen_a1=pinned, investigator=LocalPolicy("investigator", investigate),
                        explorer=LocalPolicy("explorer", explore), policy_factory=policies.__getitem__, binding="fixture")
    summary = json.loads((output / "hecv/summary.json").read_text())
    hypotheses = [json.loads(line) for line in (output / "hecv/hypotheses.jsonl").read_text().splitlines()]
    if mode in {"exhaust", "frontier", "reserve"}:
        assert result["status"] in {"COMPLETE", "PARTIAL"}, result
        if result["status"] == "PARTIAL":
            assert result["requests"] >= (5 if mode == "reserve" else 25) and summary["pending_connections"]
    else:
        assert result["status"] == "COMPLETE", result
    assert not result["verification_incomplete"]
    assert all("next_action" in h for h in hypotheses)
    if mode in {"switch", "exhaust", "revise", "reserve", "bad_span", "bad_identity", "both_bad",
                "bad_observation", "bad_revision"}:
        assert dynamic_explored and len(verification_calls) == 1
        assert result["candidates"] == result["verified"] == 1
    else:
        assert result["candidates"] == result["verified"] == 0
    if mode == "text":
        assert any(h.get("operation") == "REJECT" and h["counter_evidence"] for h in hypotheses)
    if mode == "exhaust":
        assert len(selected) == 3
        assert any(item["resource_reads"] == 3 and item["state"] == "PAUSED" for item in summary["connection_queue"])
    if mode == "frontier":
        assert dynamic_explored and dynamic_explored[0]["scope_id"] in target_scope
    if mode == "revise":
        assert any(h.get("operation") == "REVISE" and h["counter_evidence"] for h in hypotheses)
    if mode in {"bad_span", "bad_identity", "both_bad", "bad_observation", "bad_revision"}:
        events = [json.loads(line) for line in (output / "hecv/investigations.jsonl").read_text().splitlines()]
        assert any(event.get("event") == "ANCHOR_REJECTED" for event in events)
    if mode == "bad_observation":
        assert any(h.get("connection_observations") and h["connection_observations"][0]["kind"] == "UNVERIFIED"
                   for h in hypotheses)
    assert len({task["connection_id"] for task in dynamic_explored}) == len(dynamic_explored)
    if mode == "reserve":
        monkeypatch.setattr(hecv_a1, "RequestJournal", journal)
        def continue_queue(context):
            assert context["phase"] == "connection-generation"
            return {"hypotheses": [], "reason": "The remaining fixture connection is attempted and paused."}

        def no_replay(_):
            pytest.fail("Continuation must not replay Discovery, completed investigations or Verification.")

        continuation = tmp_path / "continuation"
        continued = run_a1_hecv(
            project_id="fixture", root=root, expected_source_hash=source_hash(root),
            provider=SimpleNamespace(repository=root.resolve(), graph_path=None, static_report=None,
                                     graph_sha256=None, report_sha256=None, pack=lambda *_: ([], None)),
            output=continuation, frozen_a1=pinned,
            investigator=LocalPolicy("investigator", continue_queue), explorer=LocalPolicy("explorer", no_replay),
            policy_factory=lambda _: LocalPolicy("unused", no_replay), binding="continued-fixture",
            resume_from=output, complete_queue=True,
        )
        assert continued["status"] == "COMPLETE", continued
        assert continued["candidates"] == continued["verified"] == 1
        restored = json.loads((continuation / "hecv/summary.json").read_bytes())
        assert not restored["pending_connections"] and not restored["pending_project_scopes"]
        assert all(item["state"] != "QUEUED" for item in restored["connection_queue"])
        lineage = json.loads((continuation / "continuation.json").read_bytes())
        assert lineage["prior_responses_replayed"] == 0
