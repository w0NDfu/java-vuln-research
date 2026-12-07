"""Schema, dispatch and recoverability tests using no network transport."""
from copy import deepcopy
import inspect
import json
import hashlib
from types import SimpleNamespace
import zipfile

import pytest
from jsonschema import Draft202012Validator

from research.next_stage.expansion_agent.explorer import Explorer, RELATIONS, _page
from research.next_stage.expansion_agent.react import RunGrant
from research.next_stage.expansion_agent.tool_contract import TOOL_CONTRACTS, validate_tool_arguments
from research.next_stage.prepare_e5_react import run_prepared
from research.next_stage.prepare_e5_continuation import prepare
from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols
from java_vuln_research.work1_agent.repository.tools import RepositoryTools
from research.next_stage.tests.test_e5_react import action, explorer, response, setup_run, tools


def arguments(explorer, name):
    method = explorer.symbols.resolve('App.source(String)')[0]
    result = {'method_id': method.entity_id}
    if name == 'project_inventory':
        return {}
    if name == 'search_symbol':
        return {'query': 'App'}
    if name in {'inspect_consumers', 'inspect_local_dataflow'}:
        result['slot'] = {'kind': 'parameter', 'line': 3, 'column': 16}
    if name == 'inspect_dependency_contract':
        return {'coordinate': 'example:codec:1.0', 'class_name': 'lib.Codec',
                'method_name': 'encode', 'parameter_types': []}
    return result


def paged_tools():
    return [name for name, spec in TOOL_CONTRACTS.items()
            if 'limit' in spec['parameters'].get('properties', spec['parameters'].get('oneOf', [{}])[0].get('properties', {}))]


@pytest.mark.parametrize('limit,accepted', [(16, True), (20, False), (1, True), (0, False),
                                           ('16', False), (True, False), (1.0, False), (None, False)])
@pytest.mark.parametrize('name', paged_tools())
def test_page_limits_and_no_rejected_execution(explorer, name, limit, accepted):
    explorer.shared_runner = SimpleNamespace(tool_calls=0, tool_limit=128)
    args = {**arguments(explorer, name), 'limit': limit}
    original = deepcopy(args)
    result = explorer.dispatch(name, args)
    assert args == original
    assert (result['status'] != 'invalid_arguments') == accepted
    assert explorer.shared_runner.tool_calls == int(accepted)
    if not accepted:
        assert result['executed'] is False and result['recoverable'] is True
        assert not explorer.proofs


@pytest.mark.parametrize('name', list(TOOL_CONTRACTS))
def test_all_tool_contracts_required_fields_types_defaults(explorer, name, monkeypatch):
    spec = TOOL_CONTRACTS[name]
    Draft202012Validator.check_schema(spec['parameters'])
    args = arguments(explorer, name)
    assert validate_tool_arguments(name, args) is None
    explorer.shared_runner = SimpleNamespace(tool_calls=0, tool_limit=128)
    assert explorer.dispatch(name, args)['status'] != 'invalid_arguments'
    assert explorer.shared_runner.tool_calls == 1
    original = explorer.shared_runner.tool_calls
    for bad in (None, [], 'arguments', {'unexpected': 1}):
        assert explorer.dispatch(name, bad)['status'] == 'invalid_arguments'
    schema = spec['parameters'].get('oneOf', [spec['parameters']])[0]
    for required in schema['required']:
        missing = {key: value for key, value in args.items() if key != required}
        assert explorer.dispatch(name, missing)['status'] == 'invalid_arguments'
    assert explorer.shared_runner.tool_calls == original


def test_inventory_invalid_is_rejected_before_backend(explorer, monkeypatch):
    def forbidden(**_):
        pytest.fail('An invalid action reached inventory')
    monkeypatch.setattr(explorer, 'inventory', forbidden)
    assert explorer.dispatch('project_inventory', {'limit': 20})['errors'][0]['constraint'] == 'maximum'


def test_page_defaults_and_relation_directions_are_shared():
    for function in (Explorer.inventory, Explorer._search, Explorer._relations, Explorer._binding, _page):
        assert inspect.signature(function).parameters['limit'].default == 8
    for name in paged_tools():
        schema = TOOL_CONTRACTS[name]['parameters']
        props = schema.get('oneOf', [schema])[0]['properties']
        assert props['limit'] == {'type': 'integer', 'minimum': 1, 'maximum': 16, 'default': 8}
        assert props['offset']['default'] == 0
    for name, (_, direction) in RELATIONS.items():
        assert TOOL_CONTRACTS[name]['parameters']['properties']['direction']['default'] == direction


@pytest.mark.parametrize('name', list(RELATIONS))
def test_invalid_direction_and_slots_never_execute(explorer, name):
    explorer.shared_runner = SimpleNamespace(tool_calls=0, tool_limit=128)
    args = arguments(explorer, name)
    assert explorer.dispatch(name, {**args, 'direction': 'sideways'})['status'] == 'invalid_arguments'
    if name in {'inspect_callers', 'inspect_callees'}:
        wrong = 'forward' if name == 'inspect_callers' else 'backward'
        assert explorer.dispatch(name, {**args, 'direction': wrong})['status'] == 'invalid_arguments'
    else:
        assert explorer.dispatch(name, {**args, 'slot': {'kind': 'invalid'}})['status'] == 'invalid_arguments'
    assert explorer.shared_runner.tool_calls == 0


@pytest.mark.parametrize('scope', ['../x', 'a/../x', '/x', 'C:/x', 'a\\b', 'line\n'])
def test_scope_rejected_before_execution(explorer, scope):
    assert explorer.dispatch('project_inventory', {'scope': scope})['status'] == 'invalid_arguments'


@pytest.mark.parametrize('span,valid', [(1, True), (40, True), (41, False), (0, False)])
def test_source_window_schema_span(span, valid):
    args = {'method_id': 'method', 'start_line': 1, 'end_line': span}
    assert (validate_tool_arguments('inspect_method', args) is None) == valid
    assert (validate_tool_arguments('inspect_template_binding', {**args, 'resource': 'view.ftl'}) is None) == valid


@pytest.mark.parametrize('span,valid', [(1, True), (160, True), (161, False), (0, False)])
def test_dependency_window_schema_span(span, valid):
    args = {'evidence_id': 'contract', 'entry': 'lib/Codec.java', 'start_line': 1, 'end_line': span}
    assert (validate_tool_arguments('inspect_dependency_contract', args) is None) == valid


def test_mode_exclusion_and_line_type_errors(explorer):
    for name in ('inspect_method', 'inspect_template_binding'):
        args = arguments(explorer, name)
        assert explorer.dispatch(name, {**args, 'start_line': '1'})['status'] == 'invalid_arguments'
    method = arguments(explorer, 'inspect_template_binding')
    bad = {**method, 'resource': 'view.ftl', 'start_line': 1, 'end_line': 1, 'limit': 8}
    assert explorer.dispatch('inspect_template_binding', bad)['status'] == 'invalid_arguments'
    dep = {**arguments(explorer, 'inspect_dependency_contract'), 'evidence_id': 'other'}
    assert explorer.dispatch('inspect_dependency_contract', dep)['status'] == 'invalid_arguments'
    long_query = {'query': 'x'*161}
    assert explorer.dispatch('search_symbol', long_query)['status'] == 'invalid_arguments'
    assert explorer.dispatch('unknown_tool', {})['status'] == 'invalid_arguments'


def test_source_and_template_window_executor_boundaries(explorer, tmp_path):
    (explorer.source/'Long.java').write_text('class Long {\n void work() {\n'+'  int x = 1;\n'*48+' }\n}\n')
    (explorer.source/'long.ftl').write_text('line\n'*50)
    symbols = JavaSymbols(RepositoryTools.open(explorer.source).index)
    view = Explorer(explorer.source, symbols, explorer.graph, tmp_path/'bounds-cache', source_sha256='fixture')
    view.shared_runner = SimpleNamespace(tool_calls=0, tool_limit=128)
    method = symbols.resolve('Long.work()')[0]
    args = {'method_id': method.entity_id, 'start_line': method.start_line,
            'end_line': method.start_line+40}
    assert view.dispatch('inspect_method', args)['status'] == 'invalid_arguments'
    assert view.shared_runner.tool_calls == 0 and not view.proofs
    args['end_line'] -= 1
    assert view.dispatch('inspect_method', args)['status'] == 'supported'
    resource = {'method_id': method.entity_id, 'resource': 'long.ftl', 'start_line': 1, 'end_line': 40}
    assert view.dispatch('inspect_template_binding', resource)['status'] == 'supported'
    assert view.dispatch('inspect_template_binding', {**resource, 'end_line': 41})['status'] == 'invalid_arguments'
    assert view.shared_runner.tool_calls == 2


def test_dependency_window_executor_boundaries(explorer, tmp_path):
    archive = tmp_path/'pinned-sources.jar'
    source = b'// known source\n'*200
    with zipfile.ZipFile(archive, 'w') as stream:
        stream.writestr('lib/Codec.java', source)
    explorer.contract_recovery = object()
    explorer.contract_packages['contract'] = {'evidence': [
        {'entry': 'lib/Codec.java', 'archive': str(archive), 'source_hash': hashlib.sha256(source).hexdigest()}]}
    explorer.shared_runner = SimpleNamespace(tool_calls=0, tool_limit=128)
    args = {'evidence_id': 'contract', 'entry': 'lib/Codec.java', 'start_line': 1, 'end_line': 160}
    assert explorer.dispatch('inspect_dependency_contract', args)['status'] == 'supported'
    assert explorer.shared_runner.tool_calls == 1
    for bad in ({**args, 'end_line': 161}, {**args, 'start_line': 190, 'end_line': 201},
                {**args, 'evidence_id': 'unknown'}, {**args, 'entry': 'unknown.java'}):
        assert explorer.dispatch('inspect_dependency_contract', bad)['status'] == 'invalid_arguments'
    assert explorer.shared_runner.tool_calls == 1


def test_react_invalid_action_is_preserved_and_recoverable(setup_run):
    args, key, out = setup_run
    original = action('tool', tool='project_inventory', arguments={'limit': 20})
    original_copy = deepcopy(original)
    def stub(endpoint, body, timeout):
        context = json.loads(json.loads(body)['messages'][1]['content'])
        if context['turn'] == 0:
            return response(original)
        observation = context['observations'][-1]
        assert observation['action'] == original_copy
        assert observation['result']['status'] == 'invalid_arguments'
        assert observation['result']['executed'] is False
        assert context['tools_remaining'] == 128
        return response(action('tool', tool='project_inventory', arguments={'limit': 16}))
    result = run_prepared(*args, out, grant=RunGrant(key, 1, 1), transport=stub)
    assert original == original_copy
    assert result['requests'] == 2 and result['tool_action_attempts'] == 2
    assert result['tool_calls'] == 1 and result['invalid_arguments'] == 1
    assert not result['candidates'] and not result['exposed_methods']
    assert result['stop_reason'] == 'AUTHORIZED_REQUEST_LIMIT'
    events = [json.loads(line) for line in (out/'execution/request-journal.jsonl').read_bytes().splitlines()]
    decisions = [e for e in events if e['event'] == 'decision']
    assert len(decisions) == 2 and decisions[0]['action'] == original_copy


def test_continuation_contains_original_response_and_error_only(setup_run, tmp_path):
    args, key, _ = setup_run
    history = tmp_path/'history'
    history.mkdir()
    original = action('tool', tool='project_inventory', arguments={'limit': 20})
    run_prepared(*args, history/'detector', grant=RunGrant(key, 1, 0),
                 transport=lambda *_: response(original))
    files = {p: p.read_bytes() for p in history.rglob('*') if p.is_file()}
    manifest = tmp_path/'code.sha256'
    manifest.write_text('offline fixture\n')
    output = tmp_path/'continuation'
    plan = prepare(history, args[-1], output, manifest)
    body = json.loads((output/'continuation.request.json').read_bytes())
    assert json.loads(body['messages'][-2]['content']) == original
    feedback = json.loads(body['messages'][-1]['content'])
    assert feedback['validation_feedback']['status'] == 'invalid_arguments'
    assert feedback['tool_contracts']['project_inventory']['parameters']['properties']['limit']['maximum'] == 16
    assert 'action' not in feedback
    assert plan['historical_tokens'] == 100 and plan['proposed_new_continuation_requests'] == 1
    assert plan['authorized_new_requests'] == plan['actual_new_requests'] == 0
    assert files == {p: p.read_bytes() for p in files}
