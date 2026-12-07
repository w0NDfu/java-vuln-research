import shutil
from pathlib import Path
import pytest
from java_vuln_research.work1_agent.repository.tools import RepositoryTools
from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols
from java_vuln_research.work1_agent.read_repair import SafeReadRepair
from vecho_experiment.evaluation import ignore_code_flow


@pytest.fixture
def repair(tmp_path):
    shutil.copy(Path(__file__).parents[1]/'fixtures/r13_native/R13Symbols.java', tmp_path/'R13Symbols.java')
    return SafeReadRepair(JavaSymbols(RepositoryTools.open(tmp_path).index))


def test_nested_overload_and_explicit_narrowing(repair):
    req={'action':'inspect_entity','entity_id':'Container.Worker.select'}
    assert repair.normalize(req)['status']=='AMBIGUOUS'
    out=repair.normalize({**req,'argument_types':['String']})
    assert out['selected_method']['signature']=='select(String)'
    assert out['status']=='REPAIRED'
    assert repair.normalize({**req,'argument_types':['boolean']})['status']=='NOT_FOUND'


@pytest.mark.parametrize('query', ['Worker.inherited(java.lang.String)', 'run', 'carry'])
def test_inherited_anonymous_and_local(repair,query):
    assert repair.normalize({'action':'inspect_entity','entity_id':query})['status']=='REPAIRED'
    if 'inherited' in query:
        assert repair.normalize({'action':'inspect_entity','entity_id':query,
                                 'receiver_type':'symbols.Container.Worker'})['status']=='REPAIRED'


def test_invalid_ids_never_bind_by_window_or_suggestion(repair):
    out=repair.normalize({'action':'inspect_entity','entity_id':'entity-invalid','file':'R13Symbols.java','start_line':1,'end_line':90})
    assert out['status']=='NOT_FOUND' and out['candidates']
    assert repair.normalize({'action':'inspect_entity','entity_id':'select'})['status']=='AMBIGUOUS'
    m=repair.symbols.resolve('Container.Worker.select(String)')[0]
    recovered=repair.normalize({'action':'inspect_entity','entity_id':'entity-invalid',
        'canonical_callable_id':m.entity_id})
    assert recovered['selected_method']['method_id']==m.entity_id
    assert recovered['status']=='REPAIRED'


def test_clipping_keeps_identity_target_and_bound(repair):
    m=repair.symbols.resolve('Container.Worker.select(String)')[0]
    req={'action':'inspect_entity','entity_id':m.entity_id,'start_line':1,'end_line':m.end_line+2}
    out=repair.normalize(req)
    assert out['status']=='REPAIRED' and out['returned_range']==[m.start_line,m.end_line]
    assert out['original_request']==req
    assert repair.normalize({**req,'target_line':m.end_line+1})['status']=='SAFE_REFUSAL'
    assert repair.normalize({**req,'start_line':m.end_line+1})['status']=='SAFE_REFUSAL'
    assert repair.normalize({**req,'start_line':False})['status']=='SAFE_REFUSAL'
    legal={**req,'start_line':m.start_line,'end_line':m.end_line}
    assert repair.normalize(legal)['action']==legal
    assert repair.normalize(legal)['status']=='UNCHANGED'


def test_ambiguous_overload_narrows_only_from_exact_static_call_site(repair):
    from types import SimpleNamespace
    target=repair.symbols.resolve('Container.Worker.select(String)')[0]
    edge={'kind':'CODEQL_DIRECT_CALL','from':{'file':'Caller.java','line':20,'column':7},
          'to':{'entity_id':target.entity_id}}
    repair.graph=SimpleNamespace(by_entity={'caller':[edge]})
    request={'action':'inspect_entity','entity_id':'Container.Worker.select',
             'call_site':{'file':'Caller.java','line':20,'column':7}}
    assert repair.normalize(request)['selected_method']['method_id']==target.entity_id
    assert repair.normalize({**request,'call_site':{'file':'Caller.java','line':20,'column':8}})['status']=='AMBIGUOUS'
    other=repair.symbols.resolve('Container.Worker.select(int)')[0]
    repair.graph.by_entity['caller'].append({**edge,'to':{'entity_id':other.entity_id}})
    assert repair.normalize(request)['status']=='AMBIGUOUS'


@pytest.mark.parametrize('messages,expected', [(['x','toString()'],True),(['println(x)','y'],True),
    (['x','println','y'],False),(['ToString','Println'],False),(['print(x)','run()'],False),([],False)])
def test_exact_original_endpoint_filter(messages,expected):
    assert ignore_code_flow([{'description':m} for m in messages]) is expected


def test_ignored_flow_is_removed_before_location_validation(tmp_path):
    from vecho_experiment.evaluation import evaluate
    (tmp_path/'Example.java').write_text('class Example { void take() {} }')
    record={'fingerprint':'two-flows','tainted_data_flow':[
        [{'file_path':'missing.java','line_number':900,'description':'x.toString()'}],
        [{'file_path':'Example.java','line_number':1,'description':'value'}]]}
    result=evaluate(tmp_path,[record],[{'file':'Example.java','class':'Example','method':'take'}])
    assert result['status']=='available'
    assert (result['alerts'],result['paths'],result['ignored_paths'],result['tp_paths'])==(1,1,1,1)
    assert result['precision']==result['recall']==result['f1']==1
