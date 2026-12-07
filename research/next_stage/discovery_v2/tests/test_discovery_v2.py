"""Offline regressions. All provider responses below are explicit test doubles."""
from copy import deepcopy
import csv
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from jsonschema import Draft202012Validator

from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
from java_vuln_research.work1_agent.harness import ModelTurn
from research.next_stage.discovery_v2.budget import SharedBudget, JournaledProvider
from research.next_stage.discovery_v2.project_mapping import build_project
from research.next_stage.discovery_v2.project_mapping.graph import CWES, ORIGINS
from research.next_stage.discovery_v2.workers import CoveragePlan, DiscoveryWorker, MappedExplorer, run_workers
from research.next_stage.discovery_v2.fusion import fuse_v2
from research.next_stage.discovery_v2.rescan import EvidenceRescan
from research.next_stage.discovery_v2.runtime import DiscoveryConfig, run, tree_hash
from research.next_stage.expansion_agent.react import json_bytes
from research.next_stage.tests.test_e4_e5 import candidate


@pytest.fixture
def project(tmp_path):
    source = tmp_path/'source'
    directory = source/'src/main/java/demo'
    directory.mkdir(parents=True)
    code = '''package demo;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
@Controller
class App extends javax.servlet.http.HttpServlet {
 String field;
 @GetMapping("/v")
 public String view(String value) { return "page"; }
 public String wrapper(String value) { return other(value); }
 public String other(String value) { return value; }
 public void write(String value) { this.field = value; }
 public String read() { return this.field; }
}
'''
    (directory/'App.java').write_text(code)
    (source/'pom.xml').write_text('<project/>')
    resources = source/'src/main/resources'
    (resources/'templates').mkdir(parents=True)
    (resources/'templates/page.ftl').write_text('Display ${value}')
    (resources/'application.properties').write_text(
        'spring.freemarker.suffix=.ftl\nspring.freemarker.template-loader-path=classpath:/templates/\n')
    (resources/'web.xml').write_text('<web-app><!-- <bean class="demo.App"/> --><servlet-class>demo.App</servlet-class></web-app>')
    file = 'src/main/java/demo/App.java'
    lines = code.splitlines()
    export = tmp_path/'graph.csv'
    with export.open('w', newline='') as stream:
        csv.writer(stream).writerows([
            ['kind', 'file', 'line', 'col', 'file', 'line', 'col', 'detail'],
            ['CODEQL_DIRECT_CALL', file, 9, lines[8].index('other(')+1, file, 10, 2, ''],
            ['CODEQL_VIRTUAL_DISPATCH', file, 9, lines[8].index('other(')+1, file, 10, 2, ''],
            ['CODEQL_LOCAL_FLOW', file, 10, 29, file, 10, 45, ''],
            ['CODEQL_FIELD_STATE', file, 11, lines[10].index('this.field')+1,
             file, 12, lines[11].index('this.field')+1, 'demo.App.field'],
        ])
    return source, export


def test_full_structure_and_typed_source_edges(project):
    graph, symbols = build_project(*project, {})
    summary = graph.summary()
    assert summary['files']['java'] == 1 and summary['nodes']['method'] == 5
    for relation in ('declares_type', 'declares_inheritance', 'declares_parameter', 'declares_return_type',
                     'direct_call', 'virtual_dispatch', 'local_value_flow', 'field_write_to_read',
                     'field_write', 'field_read', 'declares_field', 'delegating_wrapper'):
        assert summary['edges'][relation] > 0
    schema = json.loads((Path(__file__).parents[1]/'schemas/semantic_edge.json').read_text())
    validator = Draft202012Validator(schema)
    for edge in graph.edges.values():
        validator.validate(edge)
        assert edge['source'] in graph.nodes and edge['target'] in graph.nodes
    assert set(graph.files) == {p.relative_to(project[0]).as_posix() for p in project[0].rglob('*') if p.is_file()}


def test_framework_and_template_are_conditional(project):
    graph, _ = build_project(*project, {})
    configs = [e for e in graph.edges.values() if e['relation_type'] == 'configuration_registration']
    assert len(configs) == 1 and configs[0]['status'] == 'POSSIBLE_REGISTRATION'
    bindings = [e for e in graph.edges.values() if e['relation_type'] == 'template_selection']
    assert len(bindings) == 1 and bindings[0]['status'] == 'CONDITIONAL_BINDING'
    assert all(e['status'] != 'RUNTIME_REGISTERED' for e in graph.edges.values())
    (project[0]/'src/main/resources/application.properties').write_text('')
    graph, _ = build_project(*project, {})
    assert not any(e['relation_type'] == 'template_selection' for e in graph.edges.values())


def test_response_body_is_not_a_view_binding(project):
    file = project[0]/'src/main/java/demo/App.java'
    file.write_text(file.read_text().replace('@GetMapping("/v")',
                    '@org.springframework.web.bind.annotation.ResponseBody\n @GetMapping("/v")'))
    # No export relationships are needed to establish this source-level exclusion.
    project[1].write_text('kind,file,line,col,file,line,col,detail\n')
    graph, _ = build_project(*project, {})
    assert not any(e['relation_type'] == 'template_selection' for e in graph.edges.values())


def test_constructor_result_is_distinct_from_method_return(project):
    (project[0]/'src/main/java/demo/Ctor.java').write_text('class Ctor { Ctor() {} }')
    graph, _ = build_project(*project, {})
    assert graph.summary()['nodes']['construction_result'] == 1
    assert graph.summary()['edges']['constructs_type'] == 1


def test_all_modules_and_entries_have_enumerable_coverage(project):
    (project[0]/'other/src/main/java').mkdir(parents=True)
    (project[0]/'other/pom.xml').write_text('<project/>')
    (project[0]/'other/src/main/java/Low.java').write_text('class Low { void low() {} }')
    graph, _ = build_project(*project, {})
    coverage = CoveragePlan(graph)
    for cwe in CWES:
        keys = {tuple([cwe, row['partition'], row['origin']]) for row in coverage.inventory(cwe)}
        offered = set()
        for turn in range(len(keys)+1):
            offered.update(tuple(e['group']) for e in coverage.offer(cwe, turn))
        assert offered == keys
        assert {key[1] for key in keys} == {'.', 'other'}
    assert 'low' in str(graph.nodes.values())


def test_budget_holds_total_and_stage_reserves():
    budget = SharedBudget()
    assert sum(budget.requests.values()) == 28 and sum(budget.tokens.values()) == 300000
    for _ in range(10):
        budget.admission('exploration', 100)
        budget.settle('exploration', 100, {'total_tokens': 50})
    with pytest.raises(BudgetExceeded):
        budget.admission('exploration', 1)
    assert budget.remaining('verification') == 8
    with pytest.raises(ValueError):
        SharedBudget(requests={'mapping': 7, 'exploration': 11, 'verification': 8, 'rescan': 3})
    with pytest.raises(ValueError):
        SharedBudget(tool_limit=129)
    budget.admission('verification', 100)
    budget.settle('verification', 100, {'total_tokens': 100000})
    with pytest.raises(BudgetExceeded):
        budget.admission('rescan', 1)


def test_failed_requests_are_charged_and_not_retried(tmp_path):
    budget = SharedBudget()
    count = []
    def failing(*args):
        count.append(1)
        raise TimeoutError('fixture')
    provider = JournaledProvider(tmp_path, budget, failing, 'fixture')
    with pytest.raises(TimeoutError):
        provider.ask('mapping', 'fixture', 'system', {})
    assert len(count) == 1 and budget.used_requests['mapping'] == 1 and budget.unsettled == 1


def test_four_contexts_share_budget_and_runtime(project, tmp_path):
    graph, symbols = build_project(*project, {})
    budget = SharedBudget()
    seen = []
    def transport(endpoint, body, timeout):
        context = json.loads(json.loads(body)['messages'][1]['content'])
        seen.append(context['worker'])
        return ModelTurn('{"action":"finish"}', {'total_tokens': 10})
    provider = JournaledProvider(tmp_path, budget, transport, 'fixture')
    coverage = CoveragePlan(graph)
    shared = SimpleNamespace(tool_calls=0, tool_limit=128)
    workers = []
    for cwe in CWES:
        tools = MappedExplorer(*project[:1], symbols, project[1], tmp_path/cwe,
                               source_sha256=tree_hash(project[0]), semantic_graph=graph)
        tools.shared_runner = shared
        workers.append(DiscoveryWorker(cwe, tools, lambda _: pytest.fail('No candidate expected'), graph, coverage, provider))
    run_workers(workers, budget, 'exploration')
    assert seen == list(CWES) and budget.used_requests['exploration'] == 4
    assert all(len(worker.ledger) == 1 for worker in workers)
    assert budget.initial_worker_reserves == {}


def test_fusion_keeps_originals_cwe_and_mechanisms():
    original = [candidate()]
    snapshot = deepcopy(original)
    same = candidate('copy')
    different = candidate('different', 'CWE-94')
    result = fuse_v2(original, [same, different], [], enabled=True)
    assert result['original_a1'] == snapshot == original
    assert len(result['merged']) == 1 and len(result['candidates']) == 2
    assert result['semantic_tp'] == []


def test_rescan_needs_real_graph_facts_and_new_methods(project):
    graph, symbols = build_project(*project, {})
    wrapper = symbols.resolve('demo.App.wrapper(String)')[0]
    original = candidate()
    original['ordered_nodes'][0]['entity_id'] = wrapper.entity_id
    original['ordered_nodes'][0]['repository_relative_path'] = wrapper.repository_relative_path
    ref = next(k for k, e in graph.edges.items() if e['relation_type'] == 'direct_call')
    loc = graph.edges[ref]['source_location']
    fact = {'status': 'CONFIRMED', 'kind': 'operation', 'fact': 'An exact static call',
            'evidence_ids': [ref], 'source_hash': loc['source_sha256'], 'file': loc['file'], 'line': loc['line']}
    rescan = EvidenceRescan(graph)
    assert rescan.generate(original, 'UNCONFIRMED', [], set()) == []
    tasks = rescan.generate(original, 'UNCONFIRMED', [fact], set())
    assert tasks and tasks[0]['target_symbols'] != [wrapper.entity_id]
    assert rescan.generate(original, 'UNCONFIRMED', [fact], set()) == []
    assert not EvidenceRescan(graph).generate(original, 'UNCONFIRMED', [fact],
                                              set(symbols.methods))
    assert not EvidenceRescan(graph).generate(original, 'FP', [fact], set())
    for verdict in ('TP', 'FP'):
        typed_fact = {**fact, 'kind': 'protection' if verdict == 'FP' else 'operation'}
        review = {'source': 'independent_semantic_review', 'candidate_path_id': original['candidate_path_id'],
                  'verdict': verdict, 'evidence_ids': [ref], 'reason': 'Explicit synthetic fixture verdict'}
        assert EvidenceRescan(graph).generate(original, verdict, [typed_fact], set(), semantic_review=review)


def test_disabled_runtime_never_reads_or_calls():
    assert run(None, None, None, None, None)['status'] == 'disabled'


@pytest.mark.parametrize('arm', ['A0', 'A1', 'A2', 'A3', 'A4', 'A5'])
def test_each_arm_runs_through_pinned_a1_and_real_runtime_with_test_transport(project, tmp_path, arm):
    root = Path(__file__).resolve().parents[4]
    pinned = root/'frozen-r12-benchmark.py'
    if not pinned.exists():
        pinned = root/'.tmp/fasttrack-r12-benchmark.py'
    seen = []
    def transport(endpoint, body, timeout):
        context = json.loads(json.loads(body)['messages'][1]['content'])
        seen.append(context.get('worker', 'A1'))
        if 'worker' in context:
            if context['turn'] == 0:
                action = {'action': 'tool', 'tool': 'project_inventory', 'arguments': {'limit': 16},
                          'hypothesis': 'Inspect project inventory', 'known_evidence': [],
                          'missing_fact': 'Module structure', 'purpose': 'Choose a module',
                          'expected_evidence': 'Source inventory', 'next_decision': 'Choose a symbol query'}
            else:
                action = {'action': 'finish'}
        elif context['role'] == 'verification':
            action = {'reviews': []}
        elif context['role'] == 'discovery':
            action = {'leads': []}
        else:
            action = {'candidates': [], 'requests': [], 'leads': [], 'disposition': 'No candidate'}
        return ModelTurn(json.dumps(action), {'total_tokens': 20})
    output = tmp_path/arm
    result = run(project[0], project[1], {}, pinned, output,
                 config=DiscoveryConfig(enabled=True, arm=arm), transport=transport, authorized=True)
    assert result['status'] == 'MODEL_EXECUTION'
    assert sum(result['budget']['requests'].values()) <= 28 and result['tool_calls'] <= 128
    if arm not in {'A0', 'A1'}:
        assert set(CWES) <= set(seen)
        assert all(result['worker_decisions'][cwe] >= 1 for cwe in CWES)
    assert (output/'detector.sha256').is_file()


@pytest.mark.parametrize('arm', ['A0', 'A1', 'A2', 'A3', 'A4', 'A5'])
def test_arm_configuration_is_explicit(arm):
    assert DiscoveryConfig(arm=arm).enabled is False


def test_a5_preserves_budgeted_a1_candidates_and_calls_original_review(project, tmp_path):
    root = Path(__file__).resolve().parents[4]
    pinned = root/'frozen-r12-benchmark.py'
    if not pinned.exists():
        pinned = root/'.tmp/fasttrack-r12-benchmark.py'
    def transport(endpoint, body, timeout):
        context = json.loads(json.loads(body)['messages'][1]['content'])
        if 'worker' in context:
            value = {'action': 'finish'}
        elif context['role'] == 'verification':
            value = {'reviews': [{'candidate_path_id': c['candidate_path_id'], 'verdict': 'RETAIN_UNCONFIRMED',
                                   'reason': 'Synthetic consumer condition remains unresolved',
                                   'evidence_refs': c['evidence_refs']} for c in context['candidates']]}
        elif context['role'] == 'discovery':
            value = {'leads': []}
        else:
            drafts = []
            for proof in context['source_evidence']:
                for offset, line in enumerate(proof['source'].splitlines()):
                    if 'String value' in line and 'return value;' in line:
                        step = {'method_id': proof['method_id'], 'evidence_id': proof['evidence_id'],
                                'line': proof['start_line']+offset}
                        drafts.append({'cwe': 'CWE-22', 'title': 'Synthetic conditional return candidate',
                                       'input_reason': 'The parameter is visible in source',
                                       'effect_reason': 'A hypothetical caller may use the return as a path',
                                       'guard_analysis': 'The actual consumer is unknown',
                                       'conditions': ['An unsafe path consumer would be required'],
                                       'uncertainties': ['The actual consumer is unknown'],
                                       'steps': [{**step, 'role': 'SOURCE', 'expression': 'String value'},
                                                 {**step, 'role': 'SINK', 'expression': 'return value;'}]})
            value = {'candidates': drafts[:1], 'requests': [], 'leads': [], 'disposition': 'Synthetic fixture'}
        return ModelTurn(json.dumps(value), {'total_tokens': 20})
    output = tmp_path/'a5'
    result = run(project[0], project[1], {}, pinned, output, config=DiscoveryConfig(enabled=True),
                 transport=transport, authorized=True)
    assert result['status'] == 'MODEL_EXECUTION'
    fusion = json.loads((output/'fusion.json').read_bytes())
    reviews = json.loads((output/'reviews.json').read_bytes())
    assert fusion['original_a1'] and all(c['status'] == 'UNCONFIRMED' for c in fusion['original_a1'])
    assert reviews and all(review['verdict'] == 'RETAIN_UNCONFIRMED' for review in reviews.values())
    assert result['budget']['requests']['verification'] >= 1
