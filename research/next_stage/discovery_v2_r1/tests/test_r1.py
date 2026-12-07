"""Regressions for the observed failures and the R1 closure/budget boundaries."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
from research.next_stage.discovery_v2.tests.test_discovery_v2 import project
from research.next_stage.discovery_v2.project_mapping import build_project
from research.next_stage.discovery_v2.project_mapping.graph import CWES
from research.next_stage.discovery_v2_repair02.tests.test_repair02 import Double, action, frozen
from research.next_stage.discovery_v2.runtime import tree_hash
from research.next_stage.expansion_agent.react import json_bytes, sha
from research.next_stage.discovery_v2_r1.protocol import parse_actions, ActionError
from research.next_stage.discovery_v2_r1.integrity import FrozenInputs, IntegrityFailure
from research.next_stage.discovery_v2_r1.budget import SharedBudget, JournaledProvider
from research.next_stage.discovery_v2_r1.workers import CoveragePlan, MappedExplorer, R1Worker, run_workers
from research.next_stage.discovery_v2_r1.runtime import run, DiscoveryConfig, TOKENS
from research.next_stage.discovery_v2_r1.batch import execute_batch, RUNS


def setup(project, output, respond, cwes=CWES, budget=None):
    output.mkdir()
    graph, symbols = build_project(*project, {})
    guard = FrozenInputs(*project, None, frozen(project))
    graph.write(output)
    guard.bind_semantic_graph(output/'semantic-graph.jsonl', sha((output/'semantic-graph.jsonl').read_bytes()))
    budget = budget or SharedBudget(tokens=TOKENS.copy(), token_limit=215000)
    budget.transfer('mapping', 'exploration', reason='Unit fixture has completed its no-model mapping')
    provider = JournaledProvider(output, budget, Double(respond), 'R1-test', integrity=guard)
    coverage = CoveragePlan(graph)
    shared = SimpleNamespace(tool_calls=0, tool_limit=128)
    workers = []
    for cwe in cwes:
        tools = MappedExplorer(project[0], symbols, project[1], output/cwe,
                               source_sha256=tree_hash(project[0]), semantic_graph=graph)
        tools.shared_runner = shared
        workers.append(R1Worker(cwe, tools, lambda _: 'accepted', graph, coverage, provider, integrity=guard))
    return workers, provider, guard


def test_single_and_bounded_messages_consume_entire_response():
    tool = action()
    encoded = json.dumps(tool)
    assert parse_actions(encoded) == [tool]
    assert parse_actions(encoded+encoded+encoded) == [tool]*3
    assert parse_actions(json.dumps({'actions': [tool, tool]})) == [tool]*2
    for bad in ['preface'+encoded, encoded+'trailing', encoded[:-1], encoded*4,
                json.dumps({'actions': [tool, {'action': 'finish'}]})]:
        with pytest.raises(ActionError):
            parse_actions(bad)


def test_actual_historical_response_shapes_are_replayed_without_extraction():
    failures = json.loads((Path(__file__).with_name('historical-failures.json')).read_bytes())
    with pytest.raises(ActionError, match='Complete JSON'):
        parse_actions(failures[0]['content'])
    assert len(parse_actions(failures[1]['content'])) == 3
    assert len(parse_actions(failures[2]['content'])) == 2


def test_detection_outcomes_do_not_cancel_later_cases_but_shared_defect_does():
    observed = []
    def execute(index, case, arm):
        observed.append((case, arm))
        return {'negative_control_false_alarm': True, 'worker_stop': 'STOPPED_PROTOCOL_REPEATED',
                'candidate_count': 0, 'benchmark_hit': False, 'shared_defect': False}
    assert len(execute_batch(execute, lambda rows: None)) == len(RUNS) == 6
    assert observed == RUNS
    assert len(execute_batch(lambda *args: {'shared_defect': True}, lambda rows: None)) == 1


def test_multiple_tools_count_each_execution_and_cache_duplicates(project, tmp_path):
    workers, provider, _ = setup(project, tmp_path/'batch', lambda _: {}, (CWES[0],))
    methods = list(workers[0].tools.methods)
    batch = [action('inspect_method', {'method_id': methods[0]}),
             action('inspect_method', {'method_id': methods[1]}),
             action('inspect_method', {'method_id': methods[0]})]
    provider.transport.respond = lambda _: {'actions': batch}
    row = workers[0].step('exploration')
    assert row['accepted_response']
    assert row['tool_action_attempts'] == 3 and row['actual_tool_executions'] == 2 and row['cache_hits'] == 1


def test_batch_dependency_rejected_before_any_execution(project, tmp_path):
    batch = [action(), action('inspect_dependency_contract', {
        'evidence_id': 'not-observed-until-first-action', 'entry': 'Example.java', 'start_line': 1, 'end_line': 1})]
    workers, _, guard = setup(project, tmp_path/'dependency', lambda _: {'actions': batch}, (CWES[0],))
    row = workers[0].step('exploration')
    assert row['result']['code'] == 'UNOBSERVED_DEPENDENCY'
    assert row['actual_tool_executions'] == 0 and guard.failure is None


def test_one_unknown_method_rejects_complete_batch_without_guessing(project, tmp_path):
    workers, _, guard = setup(project, tmp_path/'method-id', lambda _: {}, (CWES[0],))
    method = next(iter(workers[0].tools.methods))
    workers[0].provider.transport.respond = lambda _: {'actions': [
        action('inspect_method', {'method_id': method}),
        action('inspect_method', {'method_id': method+'incorrect'})]}
    row = workers[0].step('exploration')
    assert row['result']['code'] == 'TOOL_ARGUMENTS'
    assert row['actual_tool_executions'] == 0 and not workers[0].tools.proofs and guard.failure is None


def test_protocol_recovery_and_repeat_failure_stop_only_one_worker(project, tmp_path):
    workers, provider, _ = setup(project, tmp_path/'isolation',
                                  lambda c: 'invalid-action' if c['worker'] == CWES[0] else {'action': 'finish'})
    run_workers(workers, provider.budget, 'exploration')
    assert workers[0].stop_reason == 'STOPPED_PROTOCOL_REPEATED'
    assert workers[0].protocol_failure_tokens == 200
    assert all(w.stop_reason == 'MODEL_FINISHED' for w in workers[1:])
    assert len(provider.transport.calls) == 5
    workers, provider, _ = setup(project, tmp_path/'recovered',
                                 lambda c: 'bad' if c['turn'] == 0 else {'action': 'finish'}, (CWES[0],))
    run_workers(workers, provider.budget, 'exploration')
    assert workers[0].stop_reason == 'MODEL_FINISHED' and workers[0].protocol_errors == 0
    assert len(provider.transport.calls) == 2


def test_unknown_model_evidence_is_not_integrity_failure(project, tmp_path):
    draft = action()
    draft.update(action='submit_candidate', candidate={'cwe': CWES[0],
                 'steps': [{'method_id': 'imagined', 'evidence_id': 'imagined'}]})
    workers, _, guard = setup(project, tmp_path/'unknown', lambda _: draft, (CWES[0],))
    row = workers[0].step('exploration')
    assert row['result']['code'] == 'UNOBSERVED_SOURCE' and guard.failure is None
    guard.check()


def test_transfers_exclude_inflight_and_unsettled_costs_and_protect_closure():
    budget = SharedBudget(tokens=TOKENS.copy(), token_limit=215000)
    budget.admission('mapping', 60000)
    with pytest.raises(BudgetExceeded):
        budget.transfer('mapping', 'exploration', tokens=20001, requests=0, reason='invalid')
    budget.settle('mapping', 60000, {})
    budget.transfer('mapping', 'exploration', reason='mapping ended')
    assert budget.tokens['mapping'] == 60000 and budget.tokens['exploration'] == 85000
    assert budget.unsettled_tokens['mapping'] == 60000
    budget.transfer('rescan', 'exploration', reason='no executable rescan tasks')
    assert budget.tokens['exploration'] == 100000
    assert budget.tokens['verification'] == 55000 and sum(budget.tokens.values()) == 215000
    with pytest.raises(ValueError):
        budget.transfer('verification', 'exploration', tokens=1, requests=0, reason='invalid')


def test_no_read_without_consumption_budget_then_existing_worker_closes(project, tmp_path):
    workers, provider, _ = setup(project, tmp_path/'closure', lambda _: action(), (CWES[0],))
    worker = workers[0]
    provider.budget.tokens['exploration'] = provider.reservation(
        provider.request_bytes(worker.system(), worker.context()), worker.cwe)[0]
    worker._future_reserve = lambda actions: provider.budget.tokens['exploration']+1
    row = worker.step('exploration')
    assert row['result']['status'] == 'DEFERRED_FOR_SYNTHESIS' and row['actual_tool_executions'] == 0
    provider.transport.respond = lambda _: {'action': 'finish'}
    run_workers(workers, provider.budget, 'verification')
    assert worker.done and provider.budget.used_requests['verification'] == 1
    assert len(provider.transport.calls) == 2 and provider.budget.requests['verification'] >= 2


def test_real_integrity_change_still_aborts(project, tmp_path):
    workers, provider, guard = setup(project, tmp_path/'tamper', lambda _: action())
    file = next(project[0].rglob('*.java'))
    file.write_bytes(file.read_bytes()+b'\n // real tamper')
    with pytest.raises(IntegrityFailure):
        run_workers(workers, provider.budget, 'exploration')
    assert not provider.transport.calls and guard.failure.kind == 'SOURCE_HASH_MISMATCH'


def test_runtime_reuses_existing_worker_closure_and_verifier(project, tmp_path):
    graph, _ = build_project(*project, {})
    semantic = tmp_path/'semantic'; semantic.mkdir(); graph.write(semantic)
    expected = {**frozen(project), 'semantic_graph': sha((semantic/'semantic-graph.jsonl').read_bytes())}
    double = Double(lambda c: {'action': 'finish'} if c.get('phase') == 'synthesis' else
                    action() if 'worker' in c else {})
    result = run(*project, None, Path('frozen-r12-benchmark.py'), tmp_path/'run',
                 expected=expected, config=DiscoveryConfig(enabled=True, arm='V2-R1'),
                 transport=double, simulation=True)
    assert result['status'] in {'COMPLETE', 'PARTIAL_EXPLORATION'}
    assert any(c.get('phase') == 'synthesis' for c in double.calls)
    assert result['budget']['total_token_cap'] == 215000
    assert any(e['event'] == 'allocation_transfer' for e in json.loads((tmp_path/'run/budget-events.json').read_bytes()))


def test_successful_sdk_settings_and_zero_retries_are_offline_only(tmp_path):
    import httpx
    from openai import OpenAI
    from research.next_stage.discovery_v2_r1.budget import openlux_sdk_transport
    captured=[]
    def reply(request):
        captured.append(request)
        return httpx.Response(200,json={'id':'offline','model':'gpt-6.1-sol','choices':[
            {'index':0,'message':{'role':'assistant','content':'{"action":"finish"}'},'finish_reason':'stop'}],
            'usage':{'prompt_tokens':7,'completion_tokens':3,'total_tokens':10}})
    client=OpenAI(api_key='offline-only',base_url='https://api.openlux.ai/v1',max_retries=0,
        timeout=httpx.Timeout(180,connect=15,write=30,pool=15),http_client=httpx.Client(transport=httpx.MockTransport(reply)))
    body=json_bytes({'model':'gpt-6.1-sol','max_completion_tokens':4096,
                     'messages':[{'role':'user','content':'offline fixture'}]})
    try:
        with openlux_sdk_transport('offline-only',tmp_path,client=client) as send:
            turn=send('https://api.openlux.ai/v1/chat/completions',body,180)
            assert turn.usage['total_tokens']==10
            send('https://api.openlux.ai/v1/chat/completions',body,7.5)
    finally:
        client.close()
    assert len(captured)==2 and all(json.loads(r.content)==json.loads(body) for r in captured)
    assert captured[0].extensions['timeout']==dict(connect=15,read=180,write=30,pool=15)
    assert captured[1].extensions['timeout']==dict(connect=7.5,read=7.5,write=7.5,pool=7.5)


def test_sdk_server_failure_is_one_physical_attempt_without_secret_logging(tmp_path):
    import httpx
    from openai import OpenAI
    from research.next_stage.discovery_v2_r1.budget import openlux_sdk_transport
    calls=[]
    def failure(request):
        calls.append(request)
        return httpx.Response(500,json={'error':{'message':'offline-secret','type':'server_error'}})
    client=OpenAI(api_key='offline-secret',base_url='https://api.openlux.ai/v1',max_retries=0,
                 http_client=httpx.Client(transport=httpx.MockTransport(failure)))
    try:
        with openlux_sdk_transport('offline-secret',tmp_path,client=client) as send:
            with pytest.raises(RuntimeError):
                send('https://api.openlux.ai/v1/chat/completions',json_bytes({'model':'gpt-6.1-sol',
                     'max_completion_tokens':4096,'messages':[]}),180)
    finally:
        client.close()
    assert len(calls)==1
    assert all(b'offline-secret' not in p.read_bytes() for p in tmp_path.iterdir())


def test_shared_provider_uses_180_and_remaining_deadline_for_every_role(tmp_path):
    from java_vuln_research.work1_agent.harness import ModelTurn
    seen=[]
    def fake(endpoint,body,timeout):
        seen.append(timeout)
        return ModelTurn('{}',{'total_tokens':10})
    budget=SharedBudget(tokens=TOKENS.copy(),token_limit=215000)
    budget.time_left=lambda:250.0
    provider=JournaledProvider(tmp_path,budget,fake,'offline')
    for stage,role in [('mapping','A1_discovery'),('mapping','A1_reasoning'),
                       ('verification','A1_verification'),('exploration','CWE-22')]:
        provider.ask(stage,role,'offline',{})
    budget.time_left=lambda:7.5
    provider.ask('rescan','CWE-79','offline',{})
    assert seen==[180.0]*4+[7.5]


def test_transport_interruption_is_not_an_empty_negative_result(project,tmp_path):
    graph,_=build_project(*project,{})
    semantic=tmp_path/'semantic'; semantic.mkdir(); graph.write(semantic)
    expected={**frozen(project),'semantic_graph':sha((semantic/'semantic-graph.jsonl').read_bytes())}
    class Failing:
        offline_test_double=True
        def __call__(self,*args):raise TimeoutError('offline timeout')
    result=run(*project,None,Path('frozen-r12-benchmark.py'),tmp_path/'failed',expected=expected,
               config=DiscoveryConfig(enabled=True,arm='V2-R1'),transport=Failing(),simulation=True)
    assert result['status']=='PARTIAL' and not result['eligible_for_scoring']
    assert result['execution_classification']=='ABNORMAL_INTERRUPTION'
    assert not (tmp_path/'failed/benchmark-candidates.jsonl').exists()
