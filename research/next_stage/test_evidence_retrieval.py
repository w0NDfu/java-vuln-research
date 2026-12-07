import csv
from copy import deepcopy
import pytest

from evidence_retrieval import EvidenceCache, EvidenceRetrieval, RULE_VERSION, cwe_diagnostic
from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols
from java_vuln_research.work1_agent.repository.tools import RepositoryTools


@pytest.fixture
def analyzer(tmp_path):
    (tmp_path/'Contract.java').write_text('''package example;
interface Contract {
  /** Returns text for a standalone script resource. */
  String encode(String input);
}
class Implementation implements Contract {
  /** @see example.Contract#encode(String) */
  public String encode(String input) {
    return input;
  }
  public void other(String input) { System.out.print(input); }
}
''')
    symbols=JavaSymbols(RepositoryTools.open(tmp_path).index)
    graph=tmp_path/'graph.csv'
    with graph.open('w',newline='') as stream:
        csv.writer(stream).writerows([
            ['kind','from_file','from_line','from_col','to_file','to_line','to_col','detail'],
            ['CODEQL_LOCAL_FLOW','Contract.java',8,24,'Contract.java',9,12,''],
            ['CODEQL_VIRTUAL_DISPATCH','Contract.java',11,36,'Contract.java',8,3,''],
            ['CODEQL_FIELD_STATE','Contract.java',8,24,'Contract.java',11,51,'example.Field.value'],
        ])
    return EvidenceRetrieval(tmp_path,symbols,graph,enabled=True)


def test_exact_contract_finds_interface_declaration_without_inventing_consumer(analyzer):
    method=analyzer.symbols.resolve('Implementation.encode(String)')[0]
    answer=analyzer.query(method_id=method.entity_id,query_type='api_contract')
    assert answer['status']=='supported'
    assert any(r['target'].get('name')=='example.Contract.encode' for r in answer['relations'])
    assert all(r['relation_type']=='security_contract' and r['evidence'] for r in answer['relations'])
    assert analyzer.query(method_id=method.entity_id,query_type='framework_consumer')['status']=='unknown'
    analyzer.enabled=False
    assert analyzer.query(method_id=method.entity_id,query_type='api_contract')['status']=='disabled'


def test_value_edges_require_exact_slot_and_remain_typed(analyzer):
    method=analyzer.symbols.resolve('Implementation.encode(String)')[0]
    empty=analyzer.query(method_id=method.entity_id,query_type='value_consumer',slot={'kind':'parameter'})
    assert empty['status']=='unknown'
    result=analyzer.query(method_id=method.entity_id,query_type='value_consumer',slot={'kind':'parameter','line':8,'column':24})
    assert {r['relation_type'] for r in result['relations']}=={'local_value_flow','field_state_association'}
    assert all(r['applicable_conditions'] for r in result['relations'])
    miss=analyzer.query(method_id=method.entity_id,query_type='value_consumer',slot={'kind':'parameter','line':8,'column':25})
    assert miss['status']=='unknown'


def test_two_negative_controls_do_not_create_web_or_template_bindings(analyzer):
    method=analyzer.symbols.resolve('Implementation.other(String)')[0]
    for kind in ('framework_consumer','template_binding'):
        result=analyzer.query(method_id=method.entity_id,query_type=kind)
        assert result['status']=='unknown' and not result['relations']
    assert analyzer.query(method_id='wrong-id',query_type='api_contract')['status']=='unknown'


def test_dispatch_stays_possible_and_bounded(analyzer):
    method=analyzer.symbols.resolve('Implementation.other(String)')[0]
    result=analyzer.query(method_id=method.entity_id,query_type='dynamic_dispatch',limit=1)
    assert len(result['relations'])==1 and result['relations'][0]['relation_type']=='possible_call'
    with pytest.raises(ValueError):
        analyzer.query(method_id=method.entity_id,query_type='dynamic_dispatch',limit=1000)


def key():
    return dict(source_sha256='source',dependencies={'encoder':'1.1.1'},method_id='method',slot={'index':0},
                context={'output':'script'},query_type='api_contract',rule_version=RULE_VERSION)


def test_cache_identity_separates_slots_contexts_versions_and_unknowns(tmp_path):
    cache=EvidenceCache(tmp_path/'cache',enabled=True)
    counter=[]
    def unknown():
        counter.append(1)
        return {'status':'unknown','relations':[]}
    assert cache.fetch(key(),unknown)['status']=='unknown'
    assert cache.fetch(key(),unknown)['status']=='unknown'
    assert len(counter)==1 and cache.hits==1
    for field,new in [('source_sha256','new'),('dependencies',{'encoder':'1.2'}),('method_id','other'),
                      ('slot',{'index':1}),('context',{'output':'json'}),('query_type','value_consumer'),('rule_version','new')]:
        changed=deepcopy(key());changed[field]=new
        cache.fetch(changed,unknown)
    assert len(counter)==8
    def failed():
        raise ValueError('Query failed')
    changed=key();changed['method_id']='failed'
    assert cache.fetch(changed,failed)['status']=='query_failed'
    assert cache.fetch(changed,unknown)['status']=='unknown'


def test_api_operation_alone_cannot_select_cwe():
    states={dimension:{'status':'unknown','evidence':[]} for dimension in
            ('controllability','value_relation','execution_effect','security_context','framework_contract')}
    for effect in ('System.load','Runtime.exec','unneutralized_web_context'):
        assert cwe_diagnostic(states,effect)['type']=='type_unresolved'
