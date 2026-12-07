"""Offline regression tests using local response doubles and actual file tampering."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
from java_vuln_research.work1_agent.harness import ModelTurn
from research.next_stage.discovery_v2.tests.test_discovery_v2 import project
from research.next_stage.discovery_v2.project_mapping import build_project
from research.next_stage.discovery_v2.project_mapping.graph import CWES
from research.next_stage.discovery_v2.fusion import fuse_v2
from research.next_stage.discovery_v2.runtime import DiscoveryConfig, tree_hash
from research.next_stage.expansion_agent.react import json_bytes, sha
from research.next_stage.expansion_agent.tool_contract import TOOL_CONTRACTS
from research.next_stage.tests.test_e4_e5 import candidate
from research.next_stage.discovery_v2_repair02.budget import JournaledProvider, SharedBudget, RequestFailed
from research.next_stage.discovery_v2_repair02.integrity import FrozenInputs, IntegrityFailure, CheckedCandidateAdapter
from research.next_stage.discovery_v2_repair02.runtime import run
from research.next_stage.discovery_v2_repair02.workers import CoveragePlan, RepairWorker, MappedExplorer, run_workers


PINNED = Path('frozen-r12-benchmark.py')


def action(tool='project_inventory', arguments=None):
    return {'action': 'tool', 'tool': tool, 'arguments': {'limit': 1} if arguments is None else arguments,
            'hypothesis': 'Inspect source scope', 'missing_fact': 'The next project entry',
            'purpose': 'Choose a source target', 'expected_evidence': 'Source-grounded inventory',
            'next_decision': 'Inspect a relevant method', 'known_evidence': []}


class Double:
    offline_test_double = True

    def __init__(self, respond):
        self.respond, self.calls, self.bodies = respond, [], []

    def __call__(self, endpoint, body, timeout):
        context = json.loads(json.loads(body)['messages'][1]['content'])
        self.calls.append(context)
        self.bodies.append(body)
        return ModelTurn(json.dumps(self.respond(context)), {'total_tokens': 100})


def frozen(project):
    return {'source': tree_hash(project[0]), 'static_graph': sha(project[1].read_bytes()), 'static_report': None}


def workers_for(project, output, respond, cwes=CWES, *, budget=None):
    output.mkdir()
    graph, symbols = build_project(*project, {})
    guard = FrozenInputs(*project, None, frozen(project))
    graph.write(output)
    guard.bind_semantic_graph(output/'semantic-graph.jsonl', sha((output/'semantic-graph.jsonl').read_bytes()))
    provider = JournaledProvider(output, budget or SharedBudget(), Double(respond), 'test', integrity=guard)
    coverage = CoveragePlan(graph)
    shared = SimpleNamespace(tool_calls=0, tool_limit=128)
    workers = []
    for cwe in cwes:
        tools = MappedExplorer(project[0], symbols, project[1], output/cwe,
                               source_sha256=tree_hash(project[0]), semantic_graph=graph)
        tools.shared_runner = shared
        workers.append(RepairWorker(cwe, tools, lambda _: pytest.fail('Unexpected submission'),
                                    graph, coverage, provider, integrity=guard))
    return workers, provider, guard


def test_third_identical_action_stops_without_fourth_request(project, tmp_path):
    workers, provider, _ = workers_for(project, tmp_path/'repeat', lambda _: action(), (CWES[0],))
    rows = run_workers(workers, provider.budget, 'exploration')
    assert len(provider.transport.calls) == 3
    assert [r['actual_tool_executions'] for r in rows] == [1, 0, 0]
    assert [r['cache_hits'] for r in rows] == [0, 1, 1]
    assert [r['consecutive_duplicate_count'] for r in rows] == [0, 1, 2]
    assert workers[0].stop_reason == 'STOPPED_NO_INFORMATION_GAIN'
    run_workers(workers, provider.budget, 'rescan')
    assert len(provider.transport.calls) == 3


def test_argument_order_defaults_and_root_scope_cannot_bypass_cache(project, tmp_path):
    variants = [{'limit': 1}, {'scope': '.', 'offset': 0, 'limit': 1},
                {'limit': 1, 'offset': 0, 'scope': ''}]
    workers, provider, _ = workers_for(project, tmp_path/'canonical',
                                      lambda c: action(arguments=variants[c['turn']]), (CWES[0],))
    rows = run_workers(workers, provider.budget, 'exploration')
    assert len({r['tool_action_fingerprint'] for r in rows}) == 1
    assert sum(r['actual_tool_executions'] for r in rows) == 1
    assert len(rows) == 3


def test_new_source_evidence_resets_duplicate_counter(project, tmp_path):
    workers, provider, _ = workers_for(project, tmp_path/'new-evidence', lambda _: action(), (CWES[0],))
    method = next(iter(workers[0].tools.methods))
    responses = [action(), action(), action('inspect_method', {'method_id': method}),
                 action('inspect_method', {'method_id': method}), {'action': 'finish'}]
    provider.transport.respond = lambda c: responses[c['turn']]
    rows = run_workers(workers, provider.budget, 'exploration')
    assert [r['consecutive_duplicate_count'] for r in rows] == [0, 1, 0, 1, 1]
    assert rows[2]['new_evidence_ids'] and len(rows) == 5


def test_workers_keep_independent_cache_and_observations(project, tmp_path):
    workers, provider, _ = workers_for(project, tmp_path/'isolation',
                                      lambda c: action() if c['turn'] == 0 else {'action': 'finish'})
    rows = run_workers(workers, provider.budget, 'exploration')
    assert [c['worker'] for c in provider.transport.calls[:4]] == list(CWES)
    assert len({id(w.observed) for w in workers}) == len({id(w.tool_results) for w in workers}) == 4
    assert sum(r['actual_tool_executions'] for r in rows) == 4
    assert provider.budget.used_requests['exploration'] == 8
    assert provider.budget.actual_usage['exploration'] == 800
    assert provider.budget.initial_worker_reserves == {}


def test_budget_holds_other_starts_and_releases_settled_reserve():
    budget = SharedBudget()
    budget.hold_worker_starts(dict.fromkeys(CWES, 15000))
    budget.admission('exploration', 15000, CWES[0])
    budget.settle('exploration', 15000, {'total_tokens': 100}, CWES[0])
    with pytest.raises(BudgetExceeded):
        budget.admission('exploration', 20000, CWES[0])
    for cwe in CWES[1:]:
        budget.admission('exploration', 15000, cwe)
        budget.settle('exploration', 15000, {'total_tokens': 100}, cwe)
    budget.admission('exploration', 60000, CWES[0])
    assert budget.used_tokens['exploration'] == 60400
    assert budget.used_tokens['verification'] == 0 and budget.tokens['verification'] == 55000
    assert sum(budget.tokens.values()) == 150000


def test_explicit_215k_cap_admits_seed_and_preserves_other_stage_allocations(tmp_path):
    tokens = {'mapping': 80000, 'exploration': 65000, 'verification': 55000, 'rescan': 15000}
    budget = SharedBudget(tokens=tokens, token_limit=215000)
    provider = JournaledProvider(tmp_path, budget, None, 'authorized-budget-revision')
    assert provider.journal.max_tokens == 215000
    budget.admission('mapping', 77401, 'A1_discovery')
    budget.settle('mapping', 77401, {'total_tokens': 62000}, 'A1_discovery')
    budget.hold_worker_starts(dict.fromkeys(CWES, 16222))
    for worker in CWES:
        budget.admission('exploration', 16222, worker)
        budget.settle('exploration', 16222, {'total_tokens': 3000}, worker)
    budget.admission('verification', 55000, 'A1_verification')
    budget.settle('verification', 55000, {'total_tokens': 50000}, 'A1_verification')
    budget.admission('rescan', 15000, CWES[0])
    budget.settle('rescan', 15000, {'total_tokens': 10000}, CWES[0])
    assert sum(budget.used_tokens.values()) == 134000 and not budget.overrun
    assert budget.snapshot()['total_token_cap'] == sum(tokens.values()) == 215000
    with pytest.raises(ValueError):
        SharedBudget(tokens=tokens)


def test_explicit_global_cap_rejects_excess_reservation():
    budget = SharedBudget(tokens={'mapping': 215000, 'exploration': 0, 'verification': 0, 'rescan': 0},
                          token_limit=215000)
    budget.admission('mapping', 210000)
    budget.settle('mapping', 210000, {'total_tokens': 210000})
    with pytest.raises(BudgetExceeded):
        budget.admission('mapping', 5001)
    assert budget.used_requests['mapping'] == 1 and budget.used_tokens['mapping'] == 210000


def test_oversized_request_is_never_sent(tmp_path):
    transport = Double(lambda _: {})
    budget = SharedBudget()
    provider = JournaledProvider(tmp_path, budget, transport, 'test')
    with pytest.raises(BudgetExceeded):
        provider.ask('mapping', 'CWE-22', 'system', {'large': 'x'*16000})
    assert not transport.calls and not list(tmp_path.glob('request-*.json'))
    assert sum(budget.used_requests.values()) == 0
    with pytest.raises(BudgetExceeded):
        budget.admission('rescan', 15001)
    assert budget.tokens['verification'] == 55000


def test_timeout_retains_reserved_cost_and_prevents_retry(tmp_path):
    calls = []
    def timeout(*args):
        calls.append(1)
        raise TimeoutError('intentional timeout')
    provider = JournaledProvider(tmp_path, SharedBudget(), timeout, 'test')
    with pytest.raises(RequestFailed):
        provider.ask('mapping', 'test', 'system', {})
    charged = provider.budget.used_tokens['mapping']
    assert charged > 0 and provider.budget.unsettled_tokens['mapping'] == charged
    assert provider.budget.unsettled == 1 and provider.journal.requests == 1
    with pytest.raises(RequestFailed):
        provider.ask('mapping', 'test', 'system', {})
    assert calls == [1]


def test_missing_usage_and_provider_overrun_are_charged(tmp_path):
    provider = JournaledProvider(tmp_path, SharedBudget(), lambda *a: ModelTurn('{}', {}), 'test')
    provider.ask('mapping', 'test', 'system', {})
    assert provider.budget.unsettled == 1 and provider.budget.used_tokens['mapping'] > 0
    other = tmp_path/'overrun'
    other.mkdir()
    provider = JournaledProvider(other, SharedBudget(), lambda *a: ModelTurn('{}', {'total_tokens': 16000}), 'test')
    with pytest.raises(BudgetExceeded):
        provider.ask('mapping', 'test', 'system', {})
    assert provider.budget.overrun


@pytest.mark.parametrize('target,kind', [('source', 'SOURCE_HASH_MISMATCH'),
                                       ('static_graph', 'STATIC_GRAPH_MISMATCH'),
                                       ('semantic_graph', 'STATIC_GRAPH_MISMATCH')])
def test_actual_file_tampering_aborts_all_workers(project, tmp_path, target, kind):
    workers, provider, guard = workers_for(project, tmp_path/'tamper', lambda _: action())
    path = next(project[0].rglob('*.java')) if target == 'source' else guard.paths[target]
    expected = guard.snapshot()
    def tamper(context):
        path.write_bytes(path.read_bytes()+b'\n ')
        return action()
    provider.transport.respond = tamper
    with pytest.raises(IntegrityFailure) as failure:
        run_workers(workers, provider.budget, 'exploration')
    assert failure.value.kind == kind and guard.failure is failure.value
    assert len(provider.transport.calls) == 1 and not any(w.ledger for w in workers)
    with pytest.raises(IntegrityFailure):
        workers[1].step('exploration')
    assert len(provider.transport.calls) == 1
    assert guard.snapshot()[target] != expected[target]


def test_candidate_with_forged_provenance_aborts_run(project, tmp_path):
    invalid = {'action': 'submit_candidate', 'candidate': {
        'cwe': 'CWE-22', 'steps': [{'evidence_id': 'forged', 'method_id': 'forged'}]}, 'known_evidence': []}
    workers, provider, _ = workers_for(project, tmp_path/'provenance', lambda _: invalid)
    with pytest.raises(IntegrityFailure, match='Unverifiable'):
        run_workers(workers, provider.budget, 'exploration')
    assert len(provider.transport.calls) == 1


def test_source_unavailable_is_recoverable(project, tmp_path, monkeypatch):
    workers, provider, _ = workers_for(project, tmp_path/'unavailable', lambda _: action(), (CWES[0],))
    def unavailable(*args):
        raise FileNotFoundError('Optional resource is unavailable')
    monkeypatch.setattr(workers[0].tools, 'dispatch', unavailable)
    assert workers[0].step('exploration')['result']['status'] == 'SOURCE_UNAVAILABLE'
    assert not workers[0].done


def test_candidate_adapter_revalidates_real_read_window_and_hash(project, tmp_path):
    workers, _, guard = workers_for(project, tmp_path/'adapter', lambda _: action(), (CWES[0],))
    tools = workers[0].tools
    method = next(iter(tools.methods))
    proof = tools.dispatch('inspect_method', {'method_id': method})['evidence']
    submitted = []
    tools.shared_runner.legacy_for_ast = {}
    tools.shared_runner.read = lambda method, first, last: {'method_id': method, 'evidence_id': 'transferred'}
    tools.shared_runner.candidate = lambda draft: submitted.append(draft) or 'accepted'
    adapter = CheckedCandidateAdapter(tools.shared_runner, tools, guard)
    draft = {'steps': [{'method_id': method, 'evidence_id': proof['evidence_id']}]}
    assert adapter(draft) == 'accepted'
    assert submitted[0]['steps'][0]['evidence_id'] == 'transferred'
    path = project[0]/proof['file']
    path.write_bytes(path.read_bytes()+b'\n // actual tamper')
    with pytest.raises(IntegrityFailure) as failure:
        adapter(draft)
    assert failure.value.kind == 'SOURCE_HASH_MISMATCH'
    assert len(submitted) == 1


def test_changed_evidence_content_with_stale_id_is_fatal(project, tmp_path):
    workers, _, guard = workers_for(project, tmp_path/'proof-content', lambda _: action(), (CWES[0],))
    tools = workers[0].tools
    method = next(iter(tools.methods))
    proof = tools.dispatch('inspect_method', {'method_id': method})['evidence']
    proof['source'] = 'forged source window'
    with pytest.raises(IntegrityFailure) as failure:
        guard.check_candidate({'candidate': {'steps': [
            {'method_id': method, 'evidence_id': proof['evidence_id']}]}}, set(tools.proofs), tools.proofs)
    assert failure.value.kind == 'EVIDENCE_PROVENANCE_INVALID'


def test_fusion_keeps_all_original_candidates():
    original = [candidate()]
    expected = deepcopy(original)
    result = fuse_v2(original, [], [], enabled=True)
    assert result['original_a1'] == result['candidates'] == expected == original


def test_compact_contract_preserves_all_validation_rules():
    from research.next_stage.discovery_v2_repair02.workers import STARTUP_TOOLS
    restored = deepcopy(STARTUP_TOOLS['tools'])
    for contract in restored.values():
        schema = contract['parameters']
        for branch in schema.get('oneOf', [schema]):
            for name, value in branch['properties'].items():
                branch['properties'][name] = STARTUP_TOOLS['$defs'][value['$ref'].rsplit('/', 1)[1]]
    assert restored == TOOL_CONTRACTS


@pytest.mark.parametrize('target,kind', [('source', 'SOURCE_HASH_MISMATCH'),
                                       ('static_graph', 'STATIC_GRAPH_MISMATCH'),
                                       ('semantic_graph', 'STATIC_GRAPH_MISMATCH'),
                                       ('candidate', 'EVIDENCE_PROVENANCE_INVALID')])
def test_entry_point_integrity_failure_has_no_scoring_output(project, tmp_path, target, kind):
    graph, _ = build_project(*project, {})
    semantic = tmp_path/'semantic'
    semantic.mkdir()
    graph.write(semantic)
    expected = {**frozen(project), 'semantic_graph': sha((semantic/'semantic-graph.jsonl').read_bytes())}
    output = tmp_path/'execution'
    def respond(context):
        if 'worker' not in context:
            return {}
        if target == 'candidate':
            return {'action': 'submit_candidate', 'candidate': {
                'cwe': context['worker'], 'steps': [{'evidence_id': 'forged'}]}, 'known_evidence': []}
        path = {'source': next(project[0].rglob('*.java')), 'static_graph': project[1],
                'semantic_graph': output/'semantic-graph.jsonl'}[target]
        path.write_bytes(path.read_bytes()+b'\n ')
        return action()
    transport = Double(respond)
    result = run(*project, None, PINNED, output, expected=expected, transport=transport, simulation=True,
                 config=DiscoveryConfig(enabled=True, arm='A5'))
    assert result['status'] == 'RUN_ABORTED_INTEGRITY_FAILURE' and result['failure_kind'] == kind
    assert result['eligible_for_scoring'] is False
    assert not list(output.rglob('benchmark-candidates.jsonl'))
    assert (output/'integrity.json').exists() and (output/'detector.sha256').exists()
    assert Counter(c.get('worker') for c in transport.calls if 'worker' in c) == {'CWE-22': 1}
