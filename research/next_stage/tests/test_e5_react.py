"""Offline protocol tests. The response stub never opens a socket."""
import json
from io import BytesIO
from pathlib import Path

import pytest

from java_vuln_research.work1_agent.fasttrack import R12_SHA256
from java_vuln_research.work1_agent.harness import ModelTurn
from research.next_stage.expansion_agent.explorer import Explorer
from research.next_stage.expansion_agent.react import ENDPOINT, MODEL, RunGrant, freeze_startup, openlux_transport, sha
from research.next_stage.prepare_e5_react import checked_explorer, run_prepared, tree_hash
from research.next_stage.tests.test_e4_e5 import tools  # shared Java and CodeQL fixture


@pytest.fixture
def explorer(tools, tmp_path):
    (tools.source/'view.ftl').write_text('Display ${value}\n', encoding='utf-8')
    (tools.source/'framework.xml').write_text('<bean class="example.App"/>\n', encoding='utf-8')
    return Explorer(tools.source, tools.symbols, tools.graph, tmp_path/'e5-cache',
                    source_sha256=tree_hash(tools.source))


def test_scoped_inventory_search_and_static_relation_coordinates(explorer):
    inventory = explorer.dispatch('project_inventory', {})
    assert inventory['template_files'] == 1
    assert explorer.dispatch('project_inventory', {'scope': 'other'})['indexed_java_files'] == 0
    methods = explorer.dispatch('search_symbol', {'query': 'App', 'limit': 1})
    assert methods['total'] > 1 and methods['next_offset'] == 1
    second = explorer.dispatch('search_symbol', {'query': 'App', 'limit': 1, 'offset': 1})
    assert second['candidates'] != methods['candidates']
    method = explorer.symbols.resolve('App.source(String)')[0]
    arguments = {'method_id': method.entity_id}
    result = explorer.dispatch('inspect_callers', arguments)
    edge = result['relations'][0]
    assert result['column_encoding'] == 'utf16'
    assert edge['source'][1:] == [4, 39] and 'source(value)' in edge['anchors'][0]['source_preview']
    assert explorer.dispatch('inspect_dispatch', arguments)['status'] == 'unknown'
    assert explorer.dispatch('inspect_field_relations', {**arguments, 'direction': 'backward'})['status'] == 'unknown'
    slot = {'kind': 'parameter', 'line': 3, 'column': 16}
    dataflow = {**arguments, 'slot': slot}
    local = explorer.dispatch('inspect_local_dataflow', dataflow)
    assert local['relations'][0]['kind'] == 'CODEQL_LOCAL_FLOW'
    assert explorer.dispatch('inspect_local_dataflow', dataflow) == local
    assert explorer.cache.hits == 1
    unrelated = {**arguments, 'slot': {**slot, 'line': 4}}
    assert explorer.dispatch('inspect_consumers', unrelated)['status'] == 'invalid_arguments'


def test_resource_evidence_is_separate_from_binding(explorer):
    method = explorer.symbols.resolve('App.source(String)')[0]
    args = {'method_id': method.entity_id}
    config = explorer.dispatch('inspect_framework_bindings', {**args, 'query': 'example.App'})
    assert config['references'][0]['line'] == 1 and config['binding_status'] == 'unknown'
    template = explorer.dispatch('inspect_template_binding', {**args, 'query': 'value'})
    assert template['references'][0]['file'] == 'view.ftl' and template['binding_status'] == 'unknown'
    window = explorer.dispatch('inspect_template_binding',
                               {**args, 'resource': 'view.ftl', 'start_line': 1, 'end_line': 1})
    assert window['evidence']['source'] == 'Display ${value}'
    assert explorer.dispatch('inspect_template_binding',
                             {**args, 'resource': '../labels.ftl', 'start_line': 1, 'end_line': 1})['status'] == 'invalid_arguments'
    assert explorer.dispatch('inspect_dependency_contract', {})['status'] == 'invalid_arguments'
    assert explorer.dispatch('inspect_dependency_contract',
                             {'coordinate': 'example:codec:1.0', 'class_name': 'lib.Codec',
                              'method_name': 'encode', 'parameter_types': []})['status'] == 'unknown'


@pytest.fixture
def setup_run(explorer, tmp_path):
    root = Path(__file__).resolve().parents[3]
    pinned = root/'frozen-r12-benchmark.py'
    if not pinned.exists():
        pinned = root/'.tmp/fasttrack-r12-benchmark.py'
    query = tmp_path/'query.ql'
    query.write_text('select 1', encoding='ascii')
    prepared = tmp_path/'sealed'
    freeze_startup(explorer, prepared, query_sha256=sha(query.read_bytes()), a1_sha256=R12_SHA256)
    args = (explorer.source, explorer.graph, query, pinned, prepared)
    return args, sha((prepared/'plan.json').read_bytes()), tmp_path/'run'


def action(kind, **values):
    return {'action': kind, 'hypothesis': 'Track the method parameter', 'known_evidence': [],
            'missing_fact': 'See the source', 'purpose': 'Collect evidence',
            'expected_evidence': 'Exact line', 'next_decision': 'Inspect the returned proof', **values}


def response(value):
    return ModelTurn(json.dumps(value), {'total_tokens': 100})


def test_live_entry_routes_response_and_original_validator(explorer, setup_run):
    args, key, out = setup_run
    method = explorer.symbols.resolve('App.source(String)')[0]
    calls = []

    def stub(endpoint, body, timeout):
        assert endpoint.startswith('https://') and 0 < timeout <= 120
        calls.append(body)
        context = json.loads(json.loads(body)['messages'][1]['content'])
        if context['turn'] == 0:
            return response(action('tool', tool='inspect_method', arguments={'method_id': method.entity_id}))
        proof = context['observations'][-1]['result']['evidence']
        step = {'method_id': method.entity_id, 'evidence_id': proof['evidence_id'], 'line': 3}
        draft = {'cwe': 'CWE-79', 'title': 'Conditional source-return hypothesis',
                 'input_reason': 'The parameter is visible here', 'effect_reason': 'A caller may consume the result',
                 'guard_analysis': 'No runtime context has been established',
                 'conditions': ['The caller renders HTML'], 'uncertainties': ['The consumer is unknown'],
                 'steps': [{**step, 'role': 'SOURCE', 'expression': 'String value'},
                           {**step, 'role': 'SINK', 'expression': 'return value;'}]}
        return response(action('submit_candidate', known_evidence=[proof['evidence_id']], candidate=draft))

    result = run_prepared(*args, out, grant=RunGrant(key, 1, 1), transport=stub)
    assert result['requests'] == 2 and result['charged_or_reserved_tokens'] == 200
    assert result['tool_calls'] == 2  # Explorer window plus original A1 transfer
    candidates = json.loads((out/'candidates.json').read_bytes())
    assert len(candidates) == 1 and candidates[0]['status'] == 'UNCONFIRMED'
    assert calls[0] == (args[-1]/'startup.request.json').read_bytes()
    events = [json.loads(line) for line in (out/'execution/request-journal.jsonl').read_text().splitlines()]
    starts = [e for e in events if e['event'] == 'request_started']
    assert [e['stage'] for e in starts] == ['startup', 'continuation']
    assert [e['request_body_sha256'] for e in starts] == [sha(body) for body in calls]
    assert (out/'detector.sha256').is_file()


def test_startup_only_no_followup(explorer, setup_run):
    args, key, out = setup_run
    def stub(*_):
        return response(action('tool', tool='project_inventory', arguments={}))
    result = run_prepared(*args, out, grant=RunGrant(key, 1, 0), transport=stub)
    assert result['requests'] == result['tool_calls'] == 1
    assert result['stop_reason'] == 'AUTHORIZED_REQUEST_LIMIT'


def test_repeat_tool_returns_observation_without_redispatch(setup_run):
    args, key, out = setup_run
    def stub(*_):
        return response(action('tool', tool='project_inventory', arguments={}))
    result = run_prepared(*args, out, grant=RunGrant(key, 1, 1), transport=stub)
    assert result['requests'] == 2 and result['tool_calls'] == 1
    assert '"cached_observation": true' in (out/'execution/request-journal.jsonl').read_text()


def test_timeout_keeps_reservation_and_never_retries(setup_run):
    args, key, out = setup_run
    def stub(*_):
        raise TimeoutError('injected timeout')
    result = run_prepared(*args, out, grant=RunGrant(key, 1, 4), transport=stub)
    assert result['requests'] == 1 and result['tool_calls'] == 0
    assert result['charged_or_reserved_tokens'] > 4096
    assert 'request_failed' in (out/'execution/request-journal.jsonl').read_text()


def test_rejects_missing_grant_and_mutated_input(setup_run):
    args, key, out = setup_run
    def forbidden(*_):
        pytest.fail('Unapproved or altered input reached the transport')
    with pytest.raises(PermissionError):
        run_prepared(*args, out, grant=None, transport=forbidden)
    source, graph, query, pinned, prepared = args
    with pytest.raises(ValueError, match='hash mismatch'):
        checked_explorer(source, graph, query, pinned, out, source_hash='wrong',
                         graph_hash=sha(graph.read_bytes()), query_hash=sha(query.read_bytes()))
    startup = prepared/'startup.request.json'
    startup.write_bytes(startup.read_bytes()+b' ')
    with pytest.raises(ValueError, match='Frozen startup'):
        run_prepared(*args, out, grant=RunGrant(key, 1, 0), transport=forbidden)


def test_provider_adapter_preserves_request_bytes_without_network():
    class LocalOpener:
        def open(self, request, *, timeout):
            assert request.get_method() == 'POST' and request.data == b'{ "byte": "exact" }'
            assert request.full_url == ENDPOINT and timeout == 0.5
            return BytesIO(json.dumps({'model': MODEL, 'usage': {'total_tokens': 11},
                                       'choices': [{'message': {'content': '{"action":"finish"}'}}]}).encode())
    adapter = openlux_transport('fixture', opener=LocalOpener())
    turn = adapter(ENDPOINT, b'{ "byte": "exact" }', 0.5)
    assert json.loads(turn.content) == {'action': 'finish'}
    assert turn.usage['total_tokens'] == 11
