import csv
from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

from java_vuln_research.work1_agent.a1_ceg import install_ceg
from java_vuln_research.work1_agent.codeql_evidence import (
    CodeQLEvidenceProvider, fact_reference,
    sha, source_hash, table_hash, verify_fact_refs,
)


@pytest.fixture
def frozen(tmp_path):
    root, db = tmp_path/'source',tmp_path/'database'
    root.mkdir()
    (root/'F.java').write_text('fixture source')
    (db/'db-java').mkdir(parents=True)
    (db/'db-java'/'fixture').write_text('table')
    files = {
        'database_metadata':db/'codeql-database.yml', 'database_source_zip':db/'src.zip',
        'graph_csv':tmp_path/'graph.csv','native_sarif':tmp_path/'native.sarif',
        'native_report':tmp_path/'native.json','query_execution_receipt':tmp_path/'graph-receipt.json',
        'native_execution_receipt':tmp_path/'native-receipt.json',
    }
    files['database_metadata'].write_text('finalised: true')
    files['database_source_zip'].write_bytes(b'fixture archive')
    files['native_report'].write_text('{"vulnerabilities":[]}')
    graph_query,native_query = tmp_path/'Graph.ql',tmp_path/'Path.ql'
    graph_query.write_text('fixture graph query')
    native_query.write_text('fixture path query')
    with files['graph_csv'].open('w',newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(range(8))
        writer.writerow(['CODEQL_DIRECT_CALL','F.java',2,3,'F.java',10,4,''])
        for i in range(30):
            writer.writerow(['CODEQL_CFG','F.java',3,1,'F.java',4,i+1,''])
    def loc(line):
        return {'location':{'physicalLocation':{'artifactLocation':{'uri':'F.java'},
                                                  'region':{'startLine':line,'startColumn':1}}}}
    sarif = {'version':'2.1.0','runs':[{'invocations':[{'executionSuccessful':True}],
        'results':[{'ruleId':'fixture/path','codeFlows':[{'threadFlows':[{
            'locations':[loc(n) for n in range(1,11)]}]}]}]}]}
    files['native_sarif'].write_text(json.dumps(sarif))
    s_hash = source_hash(root)
    files['query_execution_receipt'].write_text(json.dumps({
        'source_tree_sha256':s_hash,'database':str(db),'graph_sha256':sha(files['graph_csv']),
        'query_sha256':sha(graph_query)}))
    files['native_execution_receipt'].write_text(json.dumps({
        'source_tree_sha256':s_hash,'sarif_sha256':sha(files['native_sarif']),
        'report_sha256':sha(files['native_report']),
        'queries':[{'path':str(native_query),'sha256':sha(native_query)}]}))
    item = {'source_root':str(root),'source_tree_sha256':s_hash,'database_finalised':True,
            'native_status':'complete','database':str(db),
            'database_table_fingerprint':{'directory':str(db/'db-java'),'tree_sha256':table_hash(db/'db-java')},
            'native_queries':[{'file':str(native_query),'sha256':sha(native_query),'id':'fixture/path','kind':'path-problem'}],
            **{k:{'file':str(p),'sha256':sha(p)} for k,p in files.items()}}
    manifest = tmp_path/'inventory.json'
    manifest.write_text(json.dumps({'navigation_query':{'file':str(graph_query),'sha256':sha(graph_query)},
                                    'projects':{'fixture':item}}))
    methods = {'main':SimpleNamespace(repository_relative_path='F.java',start_line=1,end_line=5),
               'callee':SimpleNamespace(repository_relative_path='F.java',start_line=10,end_line=12)}
    proof = {'method_id':'main','file':'F.java','start_line':1,'end_line':5,'source':'unchanged'}
    return root, manifest, files, methods, proof


def test_full_facts_provenance_cache_and_unknown(frozen):
    root, manifest, files, methods, proof = frozen
    provider = CodeQLEvidenceProvider(manifest,sha(manifest),'fixture',root)
    facts,stats = provider.pack('main',[proof],methods)
    assert len(facts)==stats['eligible']==stats['selected']==32
    assert stats['utf8_bytes']>12_000
    assert stats['truncated_count']==stats['truncated_bytes']==0
    native,call = facts[:2]
    assert native['type']=='NATIVE_TAINT_PATH' and native['omitted_path_points']==0
    assert [p['line'] for p in native['path_points']]==list(range(1,11))
    assert native['query']['rule_id']=='fixture/path'
    assert native['artifact']['sha256']==sha(files['native_sarif'])
    assert call['from']=={'file':'F.java','line':2,'column':3,'method_id':'main'}
    assert call['to']=={'file':'F.java','line':10,'column':4,'method_id':'callee'}
    assert call['origin']=={'csv_record':2}
    assert all(f['unknown'] and f['database']['table_sha256'] and f['query']['sha256'] for f in facts)
    saved = deepcopy(facts)
    facts[0]['to']['line'] = 99
    assert provider.pack('main',[proof],methods)[0]==saved
    assert provider.stats['csv_reads']==provider.stats['sarif_reads']==1
    assert provider.stats['focus_cache_hits']==1
    assert provider.pack('main',[],methods)[1]['status']=='FOCUS_SOURCE_NOT_VISIBLE'


def test_fact_refs_reject_unsupported_claims_and_mutation(frozen):
    root, manifest, _, methods, proof = frozen
    provider = CodeQLEvidenceProvider(manifest,sha(manifest),'fixture',root)
    facts,_ = provider.pack('main',[proof],methods)
    fact = facts[1]
    ref = fact_reference(fact)
    active = {fact['fact_id']:fact}
    assert verify_fact_refs([ref],active)==[ref]
    invalid = [
        {**ref,'fact_id':'unknown'}, {**ref,'type':'NATIVE_TAINT_PATH'},
        {**ref,'artifact_sha256':'wrong'}, {**ref,'to':{**ref['to'],'column':99}},
        {**ref,'from':{**ref['from'],'line':True}},
    ]
    for value in invalid:
        with pytest.raises(ValueError):
            verify_fact_refs([value],active)
    for refs,current in (([ref,ref],active),([ref],{})):
        with pytest.raises(ValueError):
            verify_fact_refs(refs,current)


def test_input_drift_rejected(frozen):
    root,manifest,files,_,_ = frozen
    files['graph_csv'].write_text('tampered')
    with pytest.raises(ValueError,match='input hash mismatch'):
        CodeQLEvidenceProvider(manifest,sha(manifest),'fixture',root)


def test_reasoning_only_and_sidecar_leave_legacy_candidate_intact(tmp_path, frozen):
    root,manifest,_,methods,proof = frozen
    provider = CodeQLEvidenceProvider(manifest,sha(manifest),'fixture',root)
    calls, accepted = [],[]
    def ask(role,context):
        calls.append((role,context))
        return {}
    def candidate(draft):
        accepted.append(draft['steps'])
        return 'legacy-candidate'
    runner = SimpleNamespace(ask=ask,candidate=candidate,methods=methods,output=tmp_path,event=lambda *a,**k:None)
    install_ceg(runner,None)
    assert runner.ask is ask and runner.candidate is candidate
    install_ceg(runner,provider)
    ctx = {'focus':{'method_id':'main'},'source_evidence':[proof]}
    runner.ask('discovery',{})
    runner.ask('reasoning',ctx)
    assert calls[-1][1]['source_evidence']==ctx['source_evidence'] and 'codeql_facts' not in ctx
    fact = calls[-1][1]['codeql_facts'][1]
    draft = {'steps':['same legacy steps'],'fact_refs':[fact_reference(fact)]}
    assert runner.candidate(draft)=='legacy-candidate'
    assert accepted==[['same legacy steps']]
    assert json.loads((tmp_path/'codeql-fact-refs.jsonl').read_bytes())['fact_refs']==draft['fact_refs']
    runner.ask('verification',{'candidates':['legacy']})
    assert calls[-1][1]=={'candidates':['legacy']}
    with pytest.raises(ValueError):
        runner.candidate(draft)


def test_selective_directory_then_exact_full_path_and_scope(tmp_path, frozen):
    from java_vuln_research.work1_agent.selective_ceg import SelectiveCEG
    root, manifest, _, methods, proof = frozen
    provider = CodeQLEvidenceProvider(manifest, sha(manifest), 'fixture', root)
    calls, events = [], []

    class Admission:
        last_denial = None

        def __call__(self, *args, **kwargs):
            return True

    runner = SimpleNamespace(methods=methods, candidates={}, tool_calls=0, tool_limit=128,
        output=tmp_path, ask=lambda role, ctx: calls.append(deepcopy(ctx)) or {},
        request=lambda action: {'original': action}, candidate=lambda _: 'candidate',
        event=lambda *args, **kwargs: None)
    journal = SimpleNamespace(append=events.append)
    service = SelectiveCEG(runner, provider, journal, Admission())
    service.install()
    context = {'focus': {'method_id': 'main'}, 'source_evidence': [proof], 'existing_candidates': []}
    runner.ask('reasoning', context)
    first = calls[-1]
    assert first['codeql_facts'] == [] and first['codeql_catalog']['total'] == 32
    path = first['codeql_catalog']['entries'][0]['path_id']
    result = runner.request({'action': 'codeql_path', 'path_id': path})
    assert result['status'] == 'AVAILABLE_NEXT_REASONING'
    runner.ask('reasoning', context)
    full, = calls[-1]['codeql_facts']
    assert len(full['path_points']) == 10 and full['omitted_path_points'] == 0
    assert full == provider.pack('main', [proof], methods)[0][0]
    assert runner.request({'action': 'codeql_path', 'path_id': path})['status'] == 'ALREADY_VISIBLE'
    assert runner.tool_calls == 1
    assert runner.request({'action': 'codeql_fact', 'fact_id': 'unknown'})['status'] == 'INVALID_CODEQL_REQUEST'
    assert runner.request({'action': 'inspect_entity', 'entity_id': 'main'})['original']['entity_id'] == 'main'
    runner.ask('reasoning', {'focus': {'method_id': 'callee'}, 'source_evidence': [
        {'method_id': 'callee', 'file': 'F.java', 'start_line': 10, 'end_line': 12}], 'existing_candidates': []})
    assert calls[-1]['codeql_facts'] == []


def test_selective_unadmitted_path_is_never_partially_delivered(tmp_path, frozen):
    from java_vuln_research.work1_agent.selective_ceg import SelectiveCEG
    root, manifest, _, methods, proof = frozen
    calls = []

    class Admission:
        last_denial = None

        def __call__(self, context, **kwargs):
            self.last_denial = 'CEG_SUBBUDGET_EXHAUSTED' if context.get('codeql_facts') else None
            return self.last_denial is None

    runner = SimpleNamespace(methods=methods, candidates={}, tool_calls=0, tool_limit=128,
        output=tmp_path, ask=lambda role, ctx: calls.append(deepcopy(ctx)) or {},
        request=lambda _: {}, candidate=lambda _: 'candidate', event=lambda *args, **kwargs: None)
    service = SelectiveCEG(runner, CodeQLEvidenceProvider(manifest, sha(manifest), 'fixture', root),
                           SimpleNamespace(append=lambda _: None), Admission())
    service.install()
    context = {'focus': {'method_id': 'main'}, 'source_evidence': [proof], 'existing_candidates': []}
    runner.ask('reasoning', context)
    entry = calls[-1]['codeql_catalog']['entries'][0]
    result = runner.request({'action': 'codeql_record', 'artifact_sha256': entry['artifact_sha256'],
                             'origin': entry['origin']})
    assert result['status'] == 'NOT_ADMITTED' and runner.tool_calls == 0
    runner.ask('reasoning', context)
    assert calls[-1]['codeql_facts'] == []


def test_selective_budget_closure_preserves_subsequent_a1_focus(tmp_path, frozen):
    from java_vuln_research.work1_agent.selective_ceg import SelectiveCEG
    root, manifest, _, methods, proof = frozen
    calls = []

    class Admission:
        last_denial = None

        def __call__(self, context, **kwargs):
            self.last_denial = 'CEG_SUBBUDGET_EXHAUSTED' if 'codeql_catalog' in context else None
            return self.last_denial is None

    runner = SimpleNamespace(methods=methods, candidates={}, tool_calls=0, tool_limit=128,
        output=tmp_path, ask=lambda role, ctx: calls.append(deepcopy(ctx)) or {},
        request=lambda _: {'original': True}, candidate=lambda _: 'candidate', event=lambda *args, **kwargs: None)
    service = SelectiveCEG(runner, CodeQLEvidenceProvider(manifest, sha(manifest), 'fixture', root),
                           SimpleNamespace(append=lambda _: None), Admission())
    service.install()
    runner.ask('reasoning', {'focus': {'method_id': 'main'}, 'source_evidence': [proof], 'existing_candidates': []})
    runner.ask('reasoning', {'focus': {'method_id': 'callee'}, 'source_evidence': [
        {'method_id': 'callee', 'file': 'F.java', 'start_line': 10, 'end_line': 12}], 'existing_candidates': []})
    assert len(calls) == 2 and service.ceg_closed and not service.exploration_closed
    assert all('codeql_catalog' not in context for context in calls)
    assert all(context['feedback'][-1]['codeql_status'] == 'CEG_SUBBUDGET_EXHAUSTED' for context in calls)
    assert runner.request({'action': 'inspect_entity', 'entity_id': 'callee'})['original']


def test_guided_focus_delivers_whole_native_path_without_a_fact_request(tmp_path, frozen):
    from java_vuln_research.work1_agent.codeql_guided_focus import CodeQLGuidedFocus
    root, manifest, _, methods, proof = frozen
    calls = []

    class Admission:
        last_denial = None

        def __call__(self, context, **kwargs):
            return True

    runner = SimpleNamespace(methods=methods, candidates={}, tool_calls=0, tool_limit=128, stop=None,
        output=tmp_path, ask=lambda role, ctx: calls.append(deepcopy(ctx)) or {},
        request=lambda _: {}, candidate=lambda _: 'candidate', event=lambda *args, **kwargs: None)
    provider = CodeQLEvidenceProvider(manifest, sha(manifest), 'fixture', root)
    service = CodeQLGuidedFocus(runner, provider, SimpleNamespace(append=lambda _: None), Admission())
    service.install()
    context = {'focus': {'method_id': 'main'}, 'source_evidence': [proof], 'existing_candidates': []}
    runner.ask('reasoning', context)
    supplied = calls[-1]['codeql_facts']
    assert {f['type'] for f in supplied} == {'NATIVE_TAINT_PATH', 'CODEQL_DIRECT_CALL'}
    assert len(supplied[0]['path_points']) == 10 and supplied[0]['omitted_path_points'] == 0
    assert 'codeql_focus_task' in calls[-1] and 'codeql_facts' not in context
    assert service.stats['fact_requests'] == service.stats['path_requests'] == 0
    cfg = next(f for f in provider.pack('main', [proof], methods)[0] if f['type']=='CODEQL_CFG')
    runner.request({'action':'codeql_fact','fact_id':cfg['fact_id']})
    runner.ask('reasoning', context)
    assert cfg in calls[-1]['codeql_facts']


def test_guided_protocol_correction_budget_stop_hands_off_to_verification(tmp_path, frozen):
    from java_vuln_research.work1_agent.codeql_guided_focus import CodeQLGuidedFocus
    root, manifest, _, methods, proof = frozen

    class Admission:
        last_denial = None

        def __call__(self, context, **kwargs):
            self.last_denial = None
            return True

    admit = Admission()
    runner = SimpleNamespace(methods=methods, candidates={}, tool_calls=0, tool_limit=128, stop=None,
        output=tmp_path, request=lambda _: {}, candidate=lambda _: 'candidate', event=lambda *args, **kwargs: None)

    def corrected_request_stops(role, context):
        admit.last_denial = 'VERIFICATION_TOKENS_PROTECTED'
        runner.stop = 'BENCHMARK_BUDGET_COMPLETE'
        return {}

    runner.ask = corrected_request_stops
    service = CodeQLGuidedFocus(runner, CodeQLEvidenceProvider(manifest, sha(manifest), 'fixture', root),
                               SimpleNamespace(append=lambda _: None), admit)
    service.install()
    runner.ask('reasoning', {'focus': {'method_id': 'main'}, 'source_evidence': [proof], 'existing_candidates': []})
    assert runner.stop is None and service.exploration_closed
