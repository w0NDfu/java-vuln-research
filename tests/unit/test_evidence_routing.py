import copy
import pytest
from java_vuln_research.work1_agent.evidence_routing import ReadOnlyEvidenceView,SinkSemanticRouter,shadow_rank,conservative_dedup


def call(owner,name,args=None):
    return {'resolved_owners':owner,'name':name,'arguments':args or [],'file':'Fixture.java','line':8,
            'expression':name+'(...)','evidence_ids':['source-1'],'source_sha256':'hash'}


@pytest.mark.parametrize('name',['run','execute','resolve','launch','checkout','createLauncher'])
def test_names_and_framework_lifecycle_do_not_create_command_hypotheses(name):
    r=SinkSemanticRouter().route(call(['example.Framework'],name,['input']))
    assert not r['cwe_hypotheses'] and r['status']=='UNRESOLVED_HYPOTHESIS'


@pytest.mark.parametrize('owners',[[],['java.lang.Runtime','example.Executor']])
def test_unresolved_or_ambiguous_targets_are_not_promoted(owners):
    assert not SinkSemanticRouter().route(call(owners,'exec',['cmd']))['cwe_hypotheses']


@pytest.mark.parametrize('owner,name,cwe',[('java.lang.Runtime','exec','CWE-78'),('hudson.FilePath','readToString','CWE-22'),
    ('javax.servlet.ServletOutputStream','write','CWE-79'),('javax.script.ScriptEngine','eval','CWE-94')])
def test_resolved_api_effect_still_does_not_prove_vulnerability(owner,name,cwe):
    r=SinkSemanticRouter().route(call([owner],name,[] if name=='readToString' else ['input']))
    assert r['cwe_hypotheses'][0]['cwe']==cwe
    assert r['flow_status']=='NOT_PROVEN' and r['cwe_hypotheses'][0]['status']=='UNRESOLVED_HYPOTHESIS'


def test_known_type_with_impossible_signature_is_not_a_sink():
    assert not SinkSemanticRouter().route(call(['java.lang.Runtime'],'exec',[]))['cwe_hypotheses']
    assert not SinkSemanticRouter().route(call(['hudson.FilePath'],'readToString',['invented']))['cwe_hypotheses']


def test_console_writer_is_not_a_web_sink():
    assert not SinkSemanticRouter().route(call(['java.io.PrintWriter'],'println',['input']))['cwe_hypotheses']


def test_read_only_evidence_cannot_cross_project_or_upgrade_status():
    original={'evidence_id':'e1','project_id':'one','status':'UNCONFIRMED','relations':[{'status':'POTENTIAL'}]}
    view=ReadOnlyEvidenceView('one',[original])
    with pytest.raises(TypeError):view.records['e1']['status']='CONFIRMED'
    with pytest.raises(TypeError):view.records['e1']['relations'][0]['status']='CONFIRMED'
    with pytest.raises(ValueError):ReadOnlyEvidenceView('two',[original])
    assert original['status']=='UNCONFIRMED'


def test_shadow_never_changes_pool_members_or_uses_names_as_transfer():
    rows=[{'method_id':str(i),'name':'same'} for i in range(35)]
    ranked=shadow_rank(rows,{'17':{'resolved_sensitive_calls':1}})
    assert ranked[0]['method_id']=='17'
    assert {x['method_id'] for x in ranked}=={str(i) for i in range(30)}


def candidate(identity='one'):
    return {'candidate_path_id':identity,'cwe':'CWE-22','input_reason':'configured path',
            'effect_reason':'read file','guard_analysis':'guard unknown','conditions':['caller controls path'],
            'uncertainties':['provider unknown'],'ordered_nodes':[
                {'repository_relative_path':'F.java','start_line':3,'role':'SOURCE','expression':'path','content_sha256':'a'},
                {'repository_relative_path':'F.java','start_line':8,'role':'SINK','expression':'file.readToString()','content_sha256':'b'}]}


@pytest.mark.parametrize('change',['cwe','sink','mechanism','path','literal','unresolved'])
def test_dedup_does_not_merge_different_risks(change):
    a=candidate();b=copy.deepcopy(a);b['candidate_path_id']='two'
    if change=='cwe':b['cwe']='CWE-78'
    if change=='sink':b['ordered_nodes'][-1]['start_line']=9
    if change=='mechanism':b['effect_reason']='read file through symbolic link'
    if change=='path':b['ordered_nodes'][0]['start_line']=4
    if change=='literal':b['ordered_nodes'][0]['expression']='"a b"'
    retained,mapping=conservative_dedup([a,b],lambda _:None if change=='unresolved' else 'hudson.FilePath.readToString/0')
    assert len(retained)==2 and [x['retained'] for x in mapping]==['one','two']


def test_only_exact_duplicate_can_merge_and_originals_are_untouched():
    a=candidate();b=copy.deepcopy(a);b['candidate_path_id']='two';before=copy.deepcopy([a,b])
    retained,mapping=conservative_dedup([a,b],lambda _:'hudson.FilePath.readToString/0')
    assert len(retained)==1 and mapping[1]['reason']=='EXACT_EQUIVALENCE' and [a,b]==before
