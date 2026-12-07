"""One source-window intervention; no model/network in these checks."""
import json
from pathlib import Path

import pytest

from java_vuln_research.work1_agent.fasttrack import baseline, build_runner
from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.harness import ModelTurn
from java_vuln_research.work1_agent.source_window import clip_exact_window
from java_vuln_research.work1_agent.repository.tools import RepositoryTools
from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols


def test_only_explicit_exact_method_window_is_intersected(tmp_path):
    (tmp_path / 'F.java').write_text('class F {\n void a() {\n  use();\n }\n void b() {}\n}\n')
    symbols = JavaSymbols(RepositoryTools.open(tmp_path).index)
    method = symbols.resolve('F.a')[0]
    action = dict(action='inspect_entity', entity_id=method.entity_id, start_line=1, end_line=6)
    audit = clip_exact_window(action, symbols, {})
    assert audit['action'] == {**action, 'start_line': 2, 'end_line': 4}
    assert audit['original_request'] == action
    for changed in ({'entity_id': 'entity-invalid'}, {'entity_id': 'F.a'},
                    {'start_line': 5}, {'start_line': False}, {'target_line': 1},
                    {'start_line': 2, 'end_line': 4}):
        assert clip_exact_window({**action, **changed}, symbols, {}) is None


def test_clipped_source_and_disclosure_enter_original_reasoning(tmp_path):
    root = Path(__file__).resolve().parents[2]
    pinned = next((p for p in (root / 'frozen-r12-benchmark.py', root / '.tmp/fasttrack-r12-benchmark.py')
                   if p.is_file()), None)
    if pinned is None:
        pytest.skip('Frozen laboratory A1 reference not present.')
    source = tmp_path / 'source'
    source.mkdir()
    (source / 'F.java').write_text('class F {\n void a() {\n  use();\n }\n void b() {\n  use();\n }\n}\n')
    calls = []
    target = None

    def recorded(context):
        nonlocal target
        calls.append(context)
        if context['role'] == 'discovery':
            inventory = context['inventory']
            target = next(r for r in inventory if r['name'].endswith('.b'))
            first = next(r for r in inventory if r['name'].endswith('.a'))
            value = {'leads': [{'method_id': first['method_id'], 'cwe': 'CWE-22', 'reason': 'Fixture'}]}
        elif sum(c['role'] == 'reasoning' for c in calls) == 1:
            value = {'requests': [{'action': 'inspect_entity', 'entity_id': target['method_id'],
                                   'start_line': 1, 'end_line': 8}]}
        else:
            value = {'disposition': 'No candidate from the supplied facts.'}
        return ModelTurn(json.dumps(value), {'total_tokens': 1})

    output = tmp_path / 'run'
    output.mkdir()
    runner = build_runner(source, output, AgentTeam(recorded, recorded, recorded),
                          r12_implementation=pinned, strategy='A1', clip_source_windows=True,
                          limits=baseline(pinned).BenchmarkLimits(max_focus=1))
    try:
        runner.run()
    finally:
        runner.trace.close()
    reasoning = [c for c in calls if c['role'] == 'reasoning']
    assert len(reasoning) == 2
    assert not any(p['method_id'] == target['method_id'] for p in reasoning[0]['source_evidence'])
    assert any(p['method_id'] == target['method_id'] and p['start_line'] == 5 and p['end_line'] == 7
               for p in reasoning[1]['source_evidence'])
    adjustment = reasoning[1]['retrieval_results'][0]['result']['source_window_adjustment']
    assert adjustment['original_request']['start_line'] == 1
    assert adjustment['returned_range'] == [5, 7]
    assert not runner.candidates and not runner.reviews


def test_openlux_rejects_old_override_and_expired_deadline_without_network(monkeypatch):
    import time
    import openai
    from java_vuln_research.work1_agent.run_harness import OpenLuxChatPolicy, OPENLUX_ENDPOINT
    from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
    monkeypatch.setattr(openai, 'OpenAI', lambda **_: pytest.fail('Unexpected model client'))
    with pytest.raises(ValueError, match='180'):
        OpenLuxChatPolicy(OPENLUX_ENDPOINT, 'gpt-6.1-sol', 'not-a-key', timeout=120)
    policy = OpenLuxChatPolicy(OPENLUX_ENDPOINT, 'gpt-6.1-sol', 'not-a-key')
    policy.deadline = time.monotonic() - 1
    with pytest.raises(BudgetExceeded):
        policy({'role': 'verification'})
