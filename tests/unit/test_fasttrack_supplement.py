"""The supplement runs after the real pinned A1 with an offline model double."""
import json
from pathlib import Path

import pytest

from java_vuln_research.work1_agent import fasttrack_supplement as supplement, run_dag
from java_vuln_research.work1_agent.harness import ModelTurn, PolicyError


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[2]
    pinned = next((p for p in (root / "frozen-r12-benchmark.py",
                               root / ".tmp/fasttrack-r12-benchmark.py") if p.is_file()), None)
    if pinned is None:
        pytest.skip("The lab-only frozen A1 baseline is unavailable.")
    source = tmp_path / "source"
    source.mkdir()
    (source / "F.java").write_text(
        "class F {\n" + "".join(
            f"  String route{i}(String input) {{\n"
            "    String value = input;\n"
            "    return value;\n"
            "  }\n" for i in range(5)) + "}\n",
        encoding="utf-8")
    calls = []
    settings = {"review": "RETAIN_UNCONFIRMED", "increment_review": "RETAIN_UNCONFIRMED", "main_failure": False}

    class Policy:
        def __init__(self, endpoint, model, _key, *, system_prompt, timeout, max_output_tokens, **_):
            self.endpoint, self.model = endpoint, model
            self.system_prompt, self.timeout, self.max_output_tokens = system_prompt, timeout, max_output_tokens

        def __call__(self, context):
            calls.append(json.loads(json.dumps(context)))
            role = context["role"]
            if role == "discovery":
                if settings["main_failure"]:
                    raise PolicyError("offline transport failed")
                value = {}
            elif role == "verification":
                is_increment = sum(c["role"] == "verification" for c in calls) > 1
                verdict = settings["increment_review"] if is_increment else settings["review"]
                value = {"reviews": [{"candidate_path_id": c["candidate_path_id"],
                                      "verdict": verdict, "reason": "Review the supplied source.",
                                      "evidence_refs": c["evidence_refs"]}
                                     for c in context["candidates"]] if verdict else []}
            else:
                proof = context["source_evidence"][0]
                first = proof["start_line"]
                step = {"evidence_id": proof["evidence_id"], "method_id": proof["method_id"]}
                value = {"candidates": [{"cwe": "CWE-79", "title": "Fixture candidate for lifecycle testing",
                          "input_reason": "The method accepts a caller-supplied value.",
                          "effect_reason": "The method returns the value to its caller.",
                          "guard_analysis": "No caller context is present in the fixture.",
                          "conditions": ["The caller uses the returned value."], "uncertainties": [],
                          "steps": [{**step, "line": first + 1, "expression": "value = input", "role": "SOURCE"},
                                    {**step, "line": first + 2, "expression": "return value", "role": "SINK"}]}]}
                if proof.get("relation_scope") == "NOT_QUERIED":
                    value["requests"] = [{"action": "inspect_entity", "entity_id": proof["method_id"]}]
            return ModelTurn(json.dumps(value), {"total_tokens": 100, "prompt_tokens": 90, "completion_tokens": 10})

    monkeypatch.setattr(run_dag, "ChatPolicy", Policy)
    monkeypatch.setattr(run_dag, "OpenLuxChatPolicy", Policy)

    def execute(name, enabled=True, candidate_cap=12, endpoint="http://localhost:1/v1/chat/completions"):
        output = tmp_path / name
        arguments = ["--repository", str(source), "--output", str(output),
                     "--endpoint", endpoint, "--model", "offline",
                     "--benchmark-first", "--fasttrack", "A1", "--r12-implementation", str(pinned),
                     "--max-focus", "1", "--max-candidates", str(candidate_cap),
                     "--max-tokens", "300000", "--max-physical-requests", "28", "--max-tool-calls", "128"]
        if enabled:
            arguments.append("--a1-supplement")
        calls.clear()
        return output, run_dag.main(arguments), list(calls)

    return execute, settings, source


def test_openlux_entry_uses_180_for_main_and_increment(fixture, monkeypatch):
    execute, _, _ = fixture
    settings = []
    original = run_dag.OpenLuxChatPolicy

    class Observed(original):
        def __call__(self, context):
            settings.append((context["role"], self.timeout))
            return super().__call__(context)

    monkeypatch.setattr(run_dag, "OpenLuxChatPolicy", Observed)
    _, result, calls = execute("sdk-role-path", endpoint=run_dag.OPENLUX_ENDPOINT)
    assert result == 0
    assert [role for role, _ in settings] == [c["role"] for c in calls]
    assert [role for role, _ in settings] == [
        "discovery", "reasoning", "verification", "reasoning", "verification"]
    assert all(timeout == 180.0 for _, timeout in settings)


def test_opt_in_keeps_main_inputs_budget_and_candidates_and_sends_one_new_window(fixture):
    execute, _, _ = fixture
    plain, rc, plain_calls = execute("plain", enabled=False)
    assert rc == 0
    assert [c["role"] for c in plain_calls] == ["discovery", "reasoning", "verification"]
    root, rc, calls = execute("with-supplement")
    assert rc == 0 and calls[:len(plain_calls)] == plain_calls
    assert [c["role"] for c in calls[len(plain_calls):]] == ["reasoning", "verification"]
    for name in ("run.json", "discovery-inventory.json", "benchmark-candidates.jsonl", "trace.jsonl"):
        assert (plain / name).read_bytes() == (root / "a1_only" / name).read_bytes()
    plan = json.loads((root / "plan.json").read_bytes())
    assert (plan["main"]["requests"], plan["main"]["tokens"], plan["main"]["tools"]) == (28, 300000, 128)
    state = json.loads((root / "supplement.json").read_bytes())
    assert state["status"] == "COMPLETE" and state["evidence_cited_in_proposal"]
    assert state["main_resources"]["physical_requests"] == 3
    assert state["incremental_resources"]["physical_requests"] == 2
    assert state["total_resources"]["reported_tokens"] == 500
    assert len(state["unresolved_requests"]) == 1
    assert calls[3]["source_evidence"][0]["method_id"] != plain_calls[1]["source_evidence"][0]["method_id"]
    assert calls[4]["candidates"][0]["status"] == "UNCONFIRMED"
    assert len(calls[4]["candidates"]) == 1
    old = (root / "a1_only/benchmark-candidates.jsonl").read_bytes()
    new = (root / "a1_plus/benchmark-candidates.jsonl").read_bytes()
    assert new.startswith(old) and len(new.splitlines()) == 2
    assert "a1_only/SHA256SUMS" in supplement.verify_seal(root, "SHA256SUMS")
    assert not (plain / "supplement.json").exists()


def test_increment_budget_skip_and_capacity_skip_do_not_touch_main(fixture, monkeypatch):
    execute, _, _ = fixture
    monkeypatch.setitem(supplement.PLAN, "tokens", supplement.PLAN["verification_reserve_tokens"])
    root, rc, calls = execute("budget")
    state = json.loads((root / "supplement.json").read_bytes())
    assert rc == 0 and len(calls) == 3
    assert state["status"] == "SKIPPED_BUDGET" and not state["started"] and not state["source_sent"]
    assert state["incremental_resources"]["physical_requests"] == 0
    assert (root / "a1_only/benchmark-candidates.jsonl").read_bytes() == (root / "a1_plus/benchmark-candidates.jsonl").read_bytes()
    capped, rc, calls = execute("capacity", candidate_cap=1)
    assert rc == 0 and len(calls) == 3
    assert json.loads((capped / "supplement.json").read_bytes())["status"] == "SKIPPED_CAPACITY"


def test_interrupted_main_never_starts_supplement(fixture):
    execute, settings, _ = fixture
    settings["main_failure"] = True
    root, rc, calls = execute("broken-main")
    assert rc == 2 and [c["role"] for c in calls] == ["discovery"]
    state = json.loads((root / "supplement.json").read_bytes())
    assert state["status"] == "MAIN_INCOMPLETE" and not state["main_scorable"]
    assert state["main_resources"]["unsettled_requests"] == 1
    assert not (root / "a1_plus").exists()


def test_score_refuses_unsealed_or_tampered_output_before_labels(fixture, tmp_path):
    from reproduction.agentic_detection import fasttrack_supplement_score

    execute, _, source = fixture
    root, rc, _ = execute("sealed")
    assert rc == 0
    assert fasttrack_supplement_score.verified_outputs(root, source)["status"] == "COMPLETE"
    (root / "a1_only/benchmark-candidates.jsonl").write_bytes(b"")
    with pytest.raises(ValueError, match="seal mismatch"):
        fasttrack_supplement_score.score(root, source, tmp_path, tmp_path / "unavailable-labels",
                                         tmp_path / "unavailable-reference", tmp_path / "score")
    assert not (tmp_path / "score").exists()


def test_incomplete_verification_preserves_main_and_records_unscored_proposal(fixture):
    execute, settings, _ = fixture
    settings["increment_review"] = None
    root, rc, calls = execute("incomplete-review")
    state = json.loads((root / "supplement.json").read_bytes())
    assert rc == 0 and [c["role"] for c in calls][-2:] == ["reasoning", "verification"]
    assert state["status"] == "PARTIAL_VERIFICATION" and not state["plus_scorable"] and state["main_scorable"]
    assert [p["status"] for p in state["proposals"]] == ["VERIFICATION_INCOMPLETE"]
    assert (root / "a1_only/benchmark-candidates.jsonl").read_bytes() == (root / "a1_plus/benchmark-candidates.jsonl").read_bytes()


def test_score_uses_original_iris_for_both_outputs_after_seal(fixture, tmp_path, monkeypatch):
    import csv
    from reproduction.agentic_detection import fasttrack_supplement_score

    repo = Path(__file__).resolve().parents[2]
    reference = repo / ".tmp/a1-supplement-iris-reference.py"
    if not reference.is_file():
        pytest.skip("The lab-only original IRIS scorer is unavailable.")
    pytest.importorskip("pandas")
    monkeypatch.syspath_prepend(str(repo / "reproduction"))
    execute, _, source = fixture
    root, rc, calls = execute("to-score")
    assert rc == 0
    window = calls[3]["source_evidence"][0]
    method = window["source"].split("(", 1)[0].split()[-1]
    dataset = tmp_path / "synthetic-labels"
    metadata = dataset / "metadata"
    metadata.mkdir(parents=True)
    target = {"project_slug": "offline-fixture", "file": "F.java", "class": "F", "method": method}
    with (metadata / "fix_info.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(target))
        writer.writeheader()
        writer.writerow(target)
    project = tmp_path / "project.json"
    supplement.write_json(project, {"project_slug": "offline-fixture", "cwe_id": "CWE-79"})
    output = tmp_path / "scoring"
    fasttrack_supplement_score.score(root, source, dataset, project, reference, output)
    result = json.loads((output / "results.json").read_bytes())
    assert result["a1_only"]["#Detected"] == 0 and result["a1_plus"]["#Detected"] == 1
    assert len(result["new_cwe_aligned_position_hits"]) == 1
    assert result["a1_plus"]["semantic_confirmation"]["confirmed"] == 0


def test_openlux_sdk_effective_timeout_and_zero_retry(monkeypatch):
    import httpx
    import openai
    from java_vuln_research.work1_agent.run_harness import ChatPolicy, OpenLuxChatPolicy, OPENLUX_ENDPOINT

    sdk = openai.OpenAI
    requests, clients = [], []

    def response(request):
        requests.append(request)
        return httpx.Response(200, json={"model": "gpt-6.1-sol", "choices": [
            {"message": {"content": '{"reviews":[]}'}, "finish_reason": "stop"}],
            "usage": {"total_tokens": 12}})

    def factory(**options):
        clients.append(options)
        return sdk(**options, http_client=httpx.Client(transport=httpx.MockTransport(response)))

    monkeypatch.setattr(openai, "OpenAI", factory)
    policy = OpenLuxChatPolicy(OPENLUX_ENDPOINT, "gpt-6.1-sol", "offline-key",
                               timeout=180, max_output_tokens=4096, json_mode=True)
    context = {"role": "verification", "candidates": []}
    turn = policy(context)
    assert len(requests) == 1 and clients[0]["max_retries"] == 0
    assert requests[0].extensions["timeout"] == dict(connect=15, read=180, write=30, pool=15)
    assert json.loads(requests[0].content) == ChatPolicy.request_body(policy, context)
    assert turn.metadata["max_retries"] == 0 and turn.metadata["http_status"] == 200
    import time
    policy.deadline = time.monotonic() + 7.5
    policy(context)
    assert all(0 < value <= 7.5 for value in requests[1].extensions['timeout'].values())


def test_sdk_failure_logs_category_preserves_reservation_and_never_retries(tmp_path, monkeypatch):
    import httpx
    import openai
    import time
    from java_vuln_research.work1_agent.experiment_policy import RequestJournal
    from java_vuln_research.work1_agent.run_harness import OpenLuxChatPolicy, OPENLUX_ENDPOINT

    sdk = openai.OpenAI
    requests = []

    def failure(request):
        requests.append(request)
        raise httpx.ReadTimeout("offline-key", request=request)

    monkeypatch.setattr(openai, "OpenAI", lambda **options: sdk(
        **options, http_client=httpx.Client(transport=httpx.MockTransport(failure))))
    journal = RequestJournal(tmp_path / "requests.jsonl", max_requests=2, max_tokens=48000,
                             max_seconds=240, binding="offline-failure")
    journal.started = time.monotonic() - 230
    journal.created_at -= 230
    policy = OpenLuxChatPolicy(OPENLUX_ENDPOINT, "gpt-6.1-sol", "offline-key", timeout=180)
    call = supplement.bounded_policy(policy, journal, tmp_path, "verification", 0)
    with pytest.raises(PolicyError, match="ReadTimeout"):
        call({"role": "verification", "benchmark_first": True})
    assert len(requests) == 1
    assert 0 < requests[0].extensions["timeout"]["read"] <= 10
    failures = [r for r in supplement.json_rows(journal.path) if r["event"] == "request_failed"]
    assert len(failures) == 1 and failures[0]["usage_unsettled"]
    assert failures[0]["effective_read_timeout"] <= 10
    assert "offline-key" not in failures[0]["error"]
    totals = supplement.journal_totals(journal.path)
    assert totals["physical_requests"] == totals["unsettled_requests"] == 1
    assert totals["unsettled_reserved_tokens"] > 0
    with pytest.raises(supplement.BudgetExceeded):
        call({"role": "verification", "benchmark_first": True})
    assert len(requests) == 1
