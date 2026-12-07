import copy
import hashlib
import json
from pathlib import Path

import pytest

from java_vuln_research.work1_agent.a1_resource_evidence import candidate_step, install
from java_vuln_research.work1_agent import a1_resource_experiment as experiment
from java_vuln_research.work1_agent.a1_resource_experiment import freeze_pair, protocol, run_arm
from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.fasttrack import baseline, build_runner
from java_vuln_research.work1_agent.harness import ModelTurn, PolicyError
from java_vuln_research.work1_agent.experiment_policy import RequestJournal
from java_vuln_research.work1_agent.fasttrack_supplement import journal_totals
from java_vuln_research.work1_agent.resource_references import resource_identity
from java_vuln_research.work1_agent import resource_references
from java_vuln_research.work1_agent.codeql_evidence import source_hash
from java_vuln_research.work1_agent.hecv_a1 import run_a1_hecv


ROOT = Path(__file__).parents[2]


@pytest.mark.parametrize('cause,max_requests,fail_twice,expected',[
    ('ReadTimeout',2,False,2),('ReadTimeout',2,True,2),
    ('ReadTimeout',1,False,1),('ConnectTimeout',2,False,1),
])
def test_read_timeout_retry_stays_in_the_same_physical_budget(tmp_path,cause,max_requests,fail_twice,expected):
    class Policy:
        system_prompt, model, endpoint, max_output_tokens = 'fixture','fixture','https://invalid.example',128
        sent = []

        def __call__(self, context):
            self.sent.append(context)
            if len(self.sent)==1 or fail_twice:
                raise PolicyError('OpenLux request failed '+json.dumps({
                    'error_type':'APITimeoutError','cause_type':cause,'http_status':None}))
            return ModelTurn('{}',{'total_tokens':17})

    journal = RequestJournal(tmp_path/'requests.jsonl',max_requests=max_requests,max_tokens=100000,
                             max_seconds=1200,binding='fixture')
    policy = Policy()
    send = experiment.journaled_read_retry(journal,policy,1)
    context = {'role':'reasoning','benchmark_first':True}
    success = cause=='ReadTimeout' and max_requests==2 and not fail_twice
    if success:
        assert send(context).usage['total_tokens']==17
    else:
        with pytest.raises(PolicyError,match=cause):
            send(context)
    assert policy.sent==[context]*expected
    ledger = journal_totals(journal.path)
    assert ledger['physical_requests']==expected
    assert ledger['unsettled_requests']==expected-int(success)
    assert ledger['reported_tokens']==17*int(success)


@pytest.fixture
def pinned():
    path = ROOT / '.tmp/fasttrack-r12-benchmark.py'
    if not path.exists():
        path = ROOT / 'frozen-r12-benchmark.py'
    if not path.exists():
        pytest.skip('Frozen A1 source is available in the lab bundle.')
    return path


@pytest.fixture
def project(tmp_path):
    root = tmp_path / 'project'
    fixture = {
        'src/main/java/demo/Panel.java': '''package demo;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseBody;
@Controller
class Panel {
    Store store;
    @RequestMapping("/panel")
    String index() { return "panel"; }
    @ResponseBody
    @RequestMapping("/panel/save")
    void save(String value) { store.save(value); }
}
''',
        'src/main/resources/query/panel.xml': '''<mapper namespace="demo.Store">
  <sql id="columns">value</sql>
  <insert id="save">insert into panel (<include refid="columns"/>) values (#{value})</insert>
</mapper>
''',
        'src/main/resources/templates/panel.ftl': (
            '<script src="${request.contextPath}/scripts/panel.js"></script>\n'
            '<script src="${dynamicScript}"></script>\n'),
        'src/main/resources/static/scripts/panel.js': 'view.textContent =\n  value;\n',
        'src/main/resources/static/scripts/unrelated.js': 'unrelated();\n',
    }
    for file, text in fixture.items():
        path = root / file
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_text(text,encoding='utf-8')
    return root


@pytest.mark.parametrize('resource_updates', [0, 2])
def test_hecv_delivers_web_source_and_promotes_mixed_candidate_for_original_review(
        tmp_path, project, pinned, resource_updates):
    from types import SimpleNamespace

    from test_hecv_defensive import RecordedPolicy

    java = project / 'src/main/java/demo/Panel.java'
    java.write_text(java.read_text(encoding='utf-8').replace(
        'void save(String value) { store.save(value); }',
        'String save(String value) {\n        store.save(value);\n        return value;\n    }'), encoding='utf-8')
    script = project / 'src/main/resources/static/scripts/panel.js'
    script_text = 'fetch("/panel/save");\nview.textContent =\n  row.value;\n// \\ 样例\n'
    if resource_updates:
        script_text += '// filler\n' * 50 + 'const first = {render: value => value};\n'
        script_text += '// filler\n' * 50 + 'const second = {render: value => value};\n'
    script.write_text(script_text, encoding='utf-8')
    captured = {}

    def seed(context):
        scope = context['scopes'][0]
        assert scope['scope_id'].startswith('resource-')
        assert any(row['kind'] == 'ROUTE_LITERAL_MATCH' and row['status'] == 'RESOLVED'
                   for row in scope['relations'])
        assert any(proof['file'].endswith('panel.xml') for proof in scope['evidence'].values())
        captured.update(scope['evidence'])
        return {'hypotheses': [dict(scope_id=scope['scope_id'], mechanism='Consumer context',
                                    question='How does the consumer display the field?',
                                    support_if='The consumer parses a value as markup.',
                                    counter_if='The consumer displays plain text.', unknowns=[])]}

    def inspect(context):
        assert {key for key in captured} <= context['evidence'].keys()
        assert context['task']['relations']
        captured.update(context['evidence'])
        return {'supporting': list(captured)[:6], 'counter': [], 'unknowns': [],
                'note': 'Exercise citations through the normal interface.', 'run_check': False}

    def decide(context):
        proofs = {**context['scope_evidence'], **context['cited_evidence']}
        js = next(p for p in proofs.values() if p['file'].endswith('panel.js') and 'view.textContent' in p['source'])
        method = next(p for p in proofs.values() if 'store.save(value);' in p['source'])
        decoded = json.loads(json.dumps(js))['source']
        assert '\n'.join(line.split(' | ', 1)[1] for line in decoded.splitlines()) == '\n'.join(
            script.read_text(encoding='utf-8').splitlines()[js['start_line']-1:js['end_line']])
        if resource_updates:
            assert any('const first' in proof['source'] for proof in proofs.values())
            assert any('const second' in proof['source'] for proof in proofs.values())
        draft = dict(cwe='CWE-79', title='Fixture path for admission',
                     input_reason='Parameter received at interface.', effect_reason='Consumer property assignment.',
                     guard_analysis='Verifier will inspect the actual DOM property.',
                     conditions=['Fixture uses the displayed value.'], uncertainties=['Runtime binding untested.'],
                     steps=[dict(evidence_id=method['evidence_id'], method_id='entity-unknown', line=13,
                                 end_line=14, expression='store.save(value);\n        return value;', role='SOURCE'),
                            dict(evidence_id=js['evidence_id'], resource_id=js['resource_id'], line=2,
                                 end_line=3, expression='view.textContent =\n  row.value;', role='SINK')])
        captured['method_id'] = method['method_id']
        return dict(action='PROMOTE', reason='Exercise exact identities before independent review.',
                    evidence_ids=[step['evidence_id'] for step in draft['steps']], candidate=draft, unknowns=[])

    def repair(context):
        assert 'identity' in context['validation_error']
        candidate = context['candidate']
        candidate['steps'][0]['method_id'] = captured['method_id']
        return {'candidate': candidate}

    def verify(context):
        candidate, = context['candidates']
        assert [n['location_kind'] for n in candidate['ordered_nodes']] == ['JAVA_METHOD', 'RESOURCE']
        assert [(n['start_line'], n['end_line']) for n in candidate['ordered_nodes']] == [(13, 14), (2, 3)]
        assert set(candidate['evidence_refs']) == {p['evidence_id'] for p in context['source_evidence']}
        return {'reviews': [dict(candidate_path_id=candidate['candidate_path_id'], verdict='REJECTED',
                                 reason='The fixture assigns to the text property.',
                                 evidence_refs=candidate['evidence_refs'])]}

    provider = SimpleNamespace(repository=project.resolve(), graph_path=None, static_report=None,
                               graph_sha256=None, report_sha256=None,
                               pack=lambda *_: ([], None))
    discovery = RecordedPolicy('discovery', lambda _: {'leads': []})
    verification = RecordedPolicy('verification', verify)
    def update(context):
        options = context['followup_options']
        choice = next(key for key in options if key.startswith('resource-'))
        assert options[choice]['scope_id'].startswith('resource-')
        return dict(action='UPDATE', reason='Inspect the offered rendering callback.', evidence_ids=[],
                    unknowns=['Unseen consumer context.'], followup_id=choice)

    investigator = RecordedPolicy('investigator', seed, *([update] * resource_updates), decide, repair)
    explorer = RecordedPolicy('explorer', *([inspect] * (resource_updates + 1)))
    base = baseline(pinned)
    policies = {base.PROMPTS['discovery']: discovery, base.PROMPTS['verification']: verification}
    output = tmp_path / 'hecv'
    status = run_a1_hecv(project_id='fixture', root=project, expected_source_hash=source_hash(project),
                        provider=provider, output=output, frozen_a1=pinned, investigator=investigator,
                        explorer=explorer, policy_factory=policies.__getitem__, binding='fixture', connection_review=False)
    assert status['status'] == 'COMPLETE', status
    assert status['candidates'] == status['verified'] == 1
    assert len(verification.contexts) == 1
    decisions = [json.loads(line) for line in (output / 'candidate-ledger.jsonl').read_text().splitlines()]
    assert [row['accepted'] for row in decisions] == [False, True]
    assert not (output / 'benchmark-candidates.jsonl').read_text().strip()


def test_a1_hooks_pass_mixed_sources_to_review_and_keep_arms_matched(tmp_path, project, pinned):
    received = {}
    draft = None
    for enabled in (True, False):
        captures = []

        def reasoning(context):
            nonlocal draft
            captures.append(context)
            proofs = context['source_evidence']
            script = next((p for p in proofs if p['file'].endswith('/panel.js')),None)
            if enabled:
                assert script is not None
                java = proofs[0]
                draft = dict(cwe='CWE-79', title='Fixture path for admission',
                             input_reason='The fixture exposes a parameter.',
                             effect_reason='The fixture writes to a DOM property.',
                             guard_analysis='This is a format validation fixture.',
                             conditions=['Caller supplies the parameter.'],uncertainties=['Runtime binding untested.'],
                             steps=[
                                 dict(evidence_id=java['evidence_id'],method_id=java['method_id'],
                                      line=12,expression='store.save(value)',role='SOURCE'),
                                 dict(evidence_id=script['evidence_id'],resource_id=script['resource_id'],
                                      line=1,end_line=2,expression='view.textContent =\n  value;',role='SINK')])
            return ModelTurn(json.dumps(dict(candidates=[draft],requests=[],leads=[],disposition='Fixture.')),{})

        def review(context):
            assert enabled
            ids = {p['evidence_id'] for p in context['source_evidence']}
            candidate = context['candidates'][0]
            assert set(candidate['evidence_refs']) == ids
            return ModelTurn(json.dumps({'reviews':[
                {'candidate_path_id':candidate['candidate_path_id'],'verdict':'RETAIN_UNCONFIRMED',
                 'reason':'Fixture review using visible evidence.','evidence_refs':sorted(ids)}]}),{})

        output = tmp_path/str(enabled)
        output.mkdir()
        runner = build_runner(project,output,AgentTeam(reasoning,reasoning,review),
                              r12_implementation=pinned,strategy='A1')
        try:
            runner.inventory()
            runner.activate_reads()
            method = next(m for m in runner.methods.values() if m.simple_name=='save')
            archive = install(runner,automatic=enabled)
            runner.explore(dict(method_id=method.entity_id,cwe='CWE-79',reason='Fixture focus.'))
            received[enabled] = captures[0]
            if enabled:
                candidate = next(iter(runner.candidates.values()))
                sink = candidate['ordered_nodes'][-1]
                assert sink['location_kind']=='RESOURCE' and 'entity_id' not in sink
                assert (sink['start_line'],sink['end_line'])==(1,2)
                paths = {p['file'] for p in archive.values()}
                assert {'src/main/resources/query/panel.xml',
                        'src/main/resources/templates/panel.ftl',
                        'src/main/resources/static/scripts/panel.js'} == paths
                assert any(r['status']=='UNKNOWN' for r in captures[0]['resource_references'])
                for change in ({'resource_id':'invented'}, {'end_line':3}, {'expression':'edited'},
                               {'method_id':method.entity_id}):
                    invalid = copy.deepcopy(draft)
                    invalid['steps'][-1].update(change)
                    with pytest.raises(ValueError):
                        runner.candidate(invalid)
                runner.review()
                assert runner.reviews[candidate['candidate_path_id']]['verdict']=='RETAIN_UNCONFIRMED'
            else:
                assert not archive and not runner.candidates
                assert not received[False]['resource_references']
                assert any('visible' in line for line in (output/'trace.jsonl').read_text().splitlines()
                           if 'candidate_rejected_protocol' in line)
        finally:
            runner.trace.close()
    for key in set(received[True]) - {'source_evidence','resource_references'}:
        assert received[True][key]==received[False][key]
    assert received[True]['source_evidence'][:len(received[False]['source_evidence'])] == received[False]['source_evidence']


def test_frozen_resource_window_can_express_multiline_location():
    path = ROOT/'research/next_stage/results/j-given-evidence-diagnostic-20261111/run-01'
    if not (path/'B.context.json').exists():
        pytest.skip('Existing frozen source receipts are lab artifacts.')
    old = json.loads((path/'B.context.json').read_bytes())
    manifest = {p['evidence_id']:p for p in json.loads((path/'evidence-manifest.json').read_bytes())}
    proof = next(p for p in old['source_evidence'] if p['file'].endswith('jquery.dataTables.min.js')
                 and p['start_line']<=24<25<=p['end_line'])
    assert 'method_id' not in proof
    file_hash = manifest[proof['evidence_id']]['file_sha256']
    identity = resource_identity(proof['file'],file_hash)
    adapted = {**proof,'resource_id':identity,'file_sha256':file_hash}
    lines = {int(n):line for n,line in (row.split(' | ',1) for row in proof['source'].splitlines())}
    expression = lines[24][lines[24].rindex('i.innerHTML='):]+'\n'+lines[25].split(';',1)[0]+';'
    step = dict(evidence_id=proof['evidence_id'],resource_id=identity,
                line=24,end_line=25,expression=expression,role='SINK')
    assert candidate_step(step,adapted,{})['end_line']==25
    with pytest.raises(ValueError):
        candidate_step({**step,'line':25},adapted,{})


def test_pair_freeze_binds_roster_and_input_before_provider_access(tmp_path, project, pinned, monkeypatch):
    reference, adapter = tmp_path/'iris.py', tmp_path/'adapter.py'
    reference.write_text('# mock scorer used only to test binding',encoding='utf-8')
    adapter.write_text('# mock adapter used only to test binding',encoding='utf-8')
    monkeypatch.setattr(experiment,'IRIS_SHA256',hashlib.sha256(reference.read_bytes()).hexdigest())
    spec, plan = tmp_path/'protocol.json', tmp_path/'pair.json'
    spec.write_text(json.dumps(protocol(pinned)),encoding='utf-8')
    graph, report = tmp_path/'graph.csv', tmp_path/'report.json'
    graph.write_text('placeholder frozen graph',encoding='utf-8')
    report.write_text('{}',encoding='utf-8')
    dev = tmp_path/'dev'
    dev.mkdir()
    (dev/'Demo.java').write_text('class Demo {}',encoding='utf-8')
    fields = dict(static_report=report,static_graph=graph)
    roster = [dict(sample='J',split='development',repository=dev,**fields),
              dict(sample='other',split='comparison',repository=project,**fields)]
    pair_hash = freeze_pair(spec,plan,implementation=pinned,roster=roster,scorer=reference,scorer_adapter=adapter)
    assert pair_hash==hashlib.sha256(plan.read_bytes()).hexdigest()
    assert json.loads(plan.read_bytes())['sample_order']==['J','other']
    with pytest.raises(FileExistsError):
        freeze_pair(spec,plan,implementation=pinned,roster=roster[::-1],scorer=reference,scorer_adapter=adapter)
    (project/'src/main/resources/static/scripts/panel.js').write_text('changed\n')
    output = tmp_path/'should-not-exist'
    with pytest.raises(ValueError,match='not in the frozen roster'):
        run_arm(plan,pair_hash,'substitution','automatic_resources',output)
    for arm in ('interface_only','automatic_resources'):
        with pytest.raises(ValueError,match='Frozen inputs changed'):
            run_arm(plan,pair_hash,'other',arm,output)
    assert not output.exists()


@pytest.mark.parametrize('automatic',[False,True])
def test_null_caps_survive_admission_export_and_original_review_batches(tmp_path,pinned,automatic):
    source, output = tmp_path/'source', tmp_path/'run'
    source.mkdir()
    output.mkdir()
    (source/'Demo.java').write_text(
        'class Demo {\n void use(int value) {\n' +
        ''.join(f'  value += {i};\n' for i in range(13)) + '}\n}\n',encoding='utf-8')
    batches = []

    def discovery(_):
        return ModelTurn('{"leads":[]}',{})

    def reason(_):
        return ModelTurn('{"candidates":[],"requests":[],"leads":[]}',{})

    def review(context):
        batch = context['candidates']
        batches.append(len(batch))
        return ModelTurn(json.dumps({'reviews':[
            {'candidate_path_id':p['candidate_path_id'],'verdict':'RETAIN_UNCONFIRMED',
             'reason':'Fixture review.','evidence_refs':p['evidence_refs']} for p in batch]}),{})

    runner = build_runner(source,output,AgentTeam(discovery,reason,review),r12_implementation=pinned,
                          strategy='A1',limits=baseline(pinned).BenchmarkLimits(max_candidates=None,per_cwe=None))
    try:
        runner.inventory()
        runner.activate_reads()
        method = next(m for m in runner.methods.values() if m.simple_name=='use')
        install(runner,automatic=automatic)
        proof = runner.read(method.entity_id)
        runner.ask('reasoning',{'focus':{'method_id':method.entity_id},'source_evidence':[proof],'evidence_catalog':[]})
        for i in range(13):
            base = {'evidence_id':proof['evidence_id'],'method_id':method.entity_id}
            draft = dict(cwe='CWE-79',title='Fixture candidate path',input_reason='A fixture input parameter.',
                         effect_reason='Fixture line for endpoint identity.',guard_analysis='Fixture only.',
                         conditions=['Fixture input.'],uncertainties=[],steps=[
                             {**base,'line':2,'expression':'int value','role':'SOURCE'},
                             {**base,'line':i+3,'expression':f'value += {i};','role':'SINK'}])
            first = runner.candidate(draft)
            assert first and runner.candidate(draft)==first
        result = runner.run()
        assert result['limits']['max_candidates'] is None and result['limits']['per_cwe'] is None
        assert result['candidate_paths']==13 and len(runner.reviews)==13
        assert len((output/'benchmark-candidates.jsonl').read_text().splitlines())==13
        assert batches==[4,4,4,1]
    finally:
        runner.trace.close()


def test_frozen_window_cache_yields_to_new_evidence_and_counts_delivery(tmp_path, project, pinned, monkeypatch):
    output = tmp_path/'cache-run'
    output.mkdir()
    calls, captured, replay = [0], [], [False]

    def reason(context):
        captured.append(context)
        if not replay[0]:
            calls[0] += 1
        return ModelTurn('{"candidates":[],"requests":[],"leads":[]}',{})

    runner = build_runner(project,output,AgentTeam(reason,reason,reason),
                          r12_implementation=pinned,strategy='A1')
    monkeypatch.setattr(resource_references,'MAX_WINDOWS',1)
    try:
        runner.inventory()
        runner.activate_reads()
        method = next(m for m in runner.methods.values() if m.simple_name=='save')
        proof = runner.read(method.entity_id)
        install(runner,automatic=True,physical_requests=lambda:calls[0])
        context = {'focus':{'method_id':method.entity_id},'source_evidence':[proof],'evidence_catalog':[]}
        runner.ask('reasoning',context)
        runner.ask('reasoning',context)
        first, second = [item['source_evidence'][-1] for item in captured]
        assert first['evidence_id']!=second['evidence_id']
        assert first['evidence_id'] in {p['evidence_id'] for p in captured[1]['evidence_catalog']}
        packets = runner.resource_exposure['roots'][method.entity_id]['packages']
        assert packets[1]['read_counts']['file_reads']==0
        assert packets[1]['window_cache_hits']==[first['evidence_id']]
        assert runner.resource_exposure['repeated_sends']==0
        runner.ask('verification',{'candidates':[],'source_evidence':[first]})
        assert runner.resource_exposure['repeated_sends']==1
        # A journal replay returns a response but does not represent a new physical send.
        replay[0] = True
        runner.ask('verification',{'candidates':[],'source_evidence':[first]})
        assert runner.resource_exposure['repeated_sends']==1
        assert len(runner.resource_exposure['delivered'])==2
    finally:
        runner.trace.close()
