import csv
from copy import deepcopy
import hashlib
import shutil
import subprocess
import zipfile

import pytest

from research.next_stage.automatic_contract import ContractRecovery, DependencyResolver
from research.next_stage.expansion_agent import ExpansionAgent, ExpansionTools, ExpansionConfig
from research.next_stage.evidence_rescan import RescanGenerator
from research.next_stage.candidate_fusion import fuse
from java_vuln_research.work1_agent.repository.tools import RepositoryTools
from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols


@pytest.fixture
def artifact(tmp_path):
    if not shutil.which('javac'):
        pytest.skip('Requires real javac/javap for archive comparison')
    tmp_path=tmp_path/'artifact';tmp_path.mkdir()
    source=tmp_path/'source'; source.mkdir()
    code='''package lib;
public class Codec {
 /** JavaScript Source for JSON files. NOT safe in HTML script blocks or HTML attributes.
  * Caller supplies quotes. @param value input characters @return encoded string */
 public static String encode(String value) { return value.replace("<", "\\\\u003c"); }
 public static String encode(int value) { return "number"; }
}'''
    java=source/'Codec.java'; java.write_text(code)
    classes=tmp_path/'classes'; classes.mkdir()
    subprocess.run(['javac','-proc:none','-d',str(classes),str(java)],check=True,capture_output=True)
    repo=tmp_path/'repo'; repo.mkdir()
    binary=repo/'codec-1.0.jar'; sources=repo/'codec-1.0-sources.jar'
    with zipfile.ZipFile(binary,'w') as jar:
        jar.write(classes/'lib/Codec.class','lib/Codec.class')
        jar.writestr('META-INF/maven/example/codec/pom.properties','groupId=example\nartifactId=codec\nversion=1.0\n')
    with zipfile.ZipFile(sources,'w') as jar:
        jar.writestr('lib/Codec.java',code)
    for path in (binary,sources):
        path.with_name(path.name+'.sha1').write_text(hashlib.sha1(path.read_bytes()).hexdigest())
    project=tmp_path/'project'; project.mkdir()
    (project/'pom.xml').write_text('''<project><properties><codec.version>1.0</codec.version></properties>
      <dependencies><dependency><groupId>example</groupId><artifactId>codec</artifactId>
      <version>${codec.version}</version></dependency></dependencies></project>''')
    dep=DependencyResolver(project).declarations()[0]
    return ContractRecovery([repo],enabled=True),dep,binary,sources


def test_contract_exact_binary_signature_and_source_version(artifact):
    recovery,dep,_,_=artifact
    result=recovery.recover(dep,'lib.Codec','encode',['java.lang.String'])
    assert result['status']=='supported' and result['binary_source_method_match']
    assert result['parameters']==['java.lang.String']
    assert result['parameter_semantics'] and result['return_semantics']
    assert result['evidence'][0]['start_line']==3
    assert all(result['context_mentions'][c] for c in ('javascript_source','javascript_block','html_script_element','json','html_attribute'))
    assert 'NOT safe' in result['contract_text']
    assert result['security_status']=='CONTRACT_ONLY_NOT_A_VULNERABILITY_OR_GLOBAL_SAFETY_CLAIM'


def test_negative_wrong_version_is_not_substituted(artifact):
    recovery,dep,_,_=artifact
    changed={**dep,'version':'2.0','coordinate':'example:codec:2.0'}
    assert recovery.recover(changed,'lib.Codec','encode',['java.lang.String'])['status']=='unknown'


def test_negative_wrong_overload_is_not_substituted(artifact):
    recovery,dep,_,_=artifact
    assert recovery.recover(dep,'lib.Codec','encode',['java.lang.Object'])['reason']=='EXACT_SIGNATURE_NOT_UNIQUE'


def test_negative_sources_with_same_filename_but_different_implementation(artifact):
    recovery,dep,_,sources=artifact
    with zipfile.ZipFile(sources) as jar:
        text=jar.read('lib/Codec.java').decode().replace('return value.replace("<", "\\\\u003c");','return "changed";')
    with zipfile.ZipFile(sources,'w') as jar:
        jar.writestr('lib/Codec.java',text)
    sources.with_name(sources.name+'.sha1').write_text(hashlib.sha1(sources.read_bytes()).hexdigest())
    assert recovery.recover(dep,'lib.Codec','encode',['java.lang.String'])['reason']=='SOURCE_BINARY_METHOD_MISMATCH'


def test_dynamic_and_gradle_versions_are_not_guessed(tmp_path):
    (tmp_path/'build.gradle').write_text("implementation 'example:one:1.2.3'\napi('example:two:1.+')\nimplementation(group: 'example', name: 'three', version: '2.0')\n// implementation 'wrong:comment:7.0'\n/* api 'wrong:comment:8.0' */")
    rows=DependencyResolver(tmp_path).declarations()
    assert [r['version_status'] for r in rows]==['EXACT_DECLARATION','UNRESOLVED','EXACT_DECLARATION']
    assert ContractRecovery().recover({},'x.X','run',[])['status']=='disabled'


def test_bytecode_layout_normalization_preserves_constants_and_branch_targets():
    normal=ContractRecovery._class_dump
    narrow='Code:\n0: ldc #1 // String two  spaces\n2: ifnull 6\n5: return\n6: return'
    wide='Code:\n0: ldc_w #300 // String two  spaces\n3: ifnull 7\n6: return\n7: return'
    assert normal(narrow)==normal(wide)
    assert normal(wide)!=normal(wide.replace('ifnull 7','ifnull 6'))
    assert normal(wide)!=normal(wide.replace('two  spaces','two spaces'))
    # Object-return descriptors in instruction comments are not declarations.
    narrow+='\n7: invokestatic #1 // Method f:()Ljava/lang/String;\n10: return'
    wide+='\n8: invokestatic #301 // Method f:()Ljava/lang/String;\n11: return'
    assert normal(narrow)==normal(wide)


@pytest.fixture
def tools(tmp_path):
    source=tmp_path/'project'; source.mkdir()
    (source/'App.java').write_text('''package example;
class App {
 String source(String value) { return value; }
 String wrapper(String value) { return source(value); }
 void console(String value) { System.out.println(value); }
 void fixed() throws Exception { new ProcessBuilder("printf", "%s", "fixed").start(); }
}''')
    graph=tmp_path/'graph.csv'
    with graph.open('w',newline='') as stream:
        csv.writer(stream).writerows([
            ['kind','from_file','from_line','from_col','to_file','to_line','to_col','detail'],
            ['CODEQL_DIRECT_CALL','App.java',4,39,'App.java',3,2,'example.App'],
            ['CODEQL_LOCAL_FLOW','App.java',3,16,'App.java',3,38,''],
        ])
    symbols=JavaSymbols(RepositoryTools.open(source).index)
    return ExpansionTools(source,symbols,graph,tmp_path/'cache',source_sha256='fixture-source')


def test_no_native_alert_needed_and_no_api_name_vulnerability(tools):
    entries,_=tools.independent_entries()
    assert entries  # fixed process operation is an exploration entry, not a vulnerability.
    assert all('candidate_path_id' not in e for e in entries)
    assert not any(e['evidence'].get('sink_semantics')=='WEB_RESPONSE_OUTPUT' for e in entries)


def test_tool_resolution_and_value_slots_are_conservative(tools):
    method=tools.symbols.resolve('App.source(String)')[0]
    assert tools.dispatch('inspect_method',{'method_id':method.entity_id})['status']=='supported'
    with pytest.raises(ValueError):
        tools.dispatch('inspect_method',{'method_id':'source'})
    with pytest.raises(ValueError):
        tools.dispatch('inspect_method',{'method_id':method.entity_id,'end_line':99})
    callers=tools.dispatch('inspect_callers',{'method_id':method.entity_id})
    assert len(callers['relations'])==1
    unknown=tools.dispatch('inspect_consumers',{'method_id':method.entity_id,'slot':{'kind':'parameter'}})
    assert unknown['status']=='unknown'
    tools.dispatch('inspect_consumers',{'method_id':method.entity_id,'slot':{'kind':'parameter'}})
    assert tools.cache.hits==1


def test_react_requires_purpose_deduplicates_and_is_disabled_by_default(tools):
    def forbidden(_):
        pytest.fail('Disabled feature called policy')
    assert ExpansionAgent(tools,forbidden,forbidden).run({})['status']=='disabled'
    method=tools.symbols.resolve('App.wrapper(String)')[0]
    action={'action':'tool','tool':'inspect_method','arguments':{'method_id':method.entity_id},
            'hypothesis':'A wrapper may carry a value','missing_fact':'Exact implementation',
            'purpose':'Read wrapper source','expected_evidence':'Return expression with source anchor'}
    agent=ExpansionAgent(tools,lambda _:action,forbidden,config=ExpansionConfig(enabled=True,max_steps=2))
    result=agent.run({})
    assert result['tool_calls']==1
    assert result['ledger'][-1]['result']['status']=='DUPLICATE_QUERY_REJECTED'
    with pytest.raises(ValueError):
        ExpansionAgent(tools,lambda _:{'action':'tool'},forbidden,config=ExpansionConfig(enabled=True)).run({})


def candidate(identity='one',cwe='CWE-79'):
    return {'candidate_path_id':identity,'cwe':cwe,'input_reason':'Input from call argument',
            'effect_reason':'Hypothetical output effect','guard_analysis':'Context is unresolved',
            'conditions':['Consumer must interpret HTML'],'uncertainties':['Consumer unknown'],
            'ordered_nodes':[{'repository_relative_path':'App.java','entity_id':'old','start_line':3,
                              'role':'SOURCE','expression':'value','evidence_id':'source','content_sha256':'hash'}],
            'evidence_refs':['source']}


@pytest.mark.parametrize('verdict',['TP','FP','UNCONFIRMED'])
def test_rescan_new_target_once_and_no_unconfirmed_fact_promotion(tools,verdict):
    generator=RescanGenerator(enabled=True)
    method=tools.symbols.resolve('App.wrapper(String)')[0]
    facts=[{'status':'CONFIRMED','fact':'Exact source operation','kind':'protection' if verdict=='FP' else 'operation',
            'evidence_ids':['anchor'],'source_hash':'hash','file':'App.java','line':4},
           {'status':'UNCONFIRMED','fact':'Attacker controls everything','evidence_ids':['guess']}]
    targets=[{'method_id':method.entity_id,'relation':'CALLER','evidence_ids':['edge']}]
    tasks=generator.generate(candidate(),verdict,facts,targets)
    assert len(tasks)==1
    assert 'Attacker controls everything' not in str(tasks)
    assert generator.generate(candidate(),verdict,facts,targets)==[]
    assert generator.execute(tasks[0],tools)['status']=='supported'
    with pytest.raises(ValueError):
        generator.execute(tasks[0],tools)
    assert RescanGenerator().generate(candidate(),verdict,facts,targets)==[]


def test_rescan_does_not_revisit_origin_or_accept_unknown_facts():
    generator=RescanGenerator(enabled=True)
    assert generator.generate(candidate(),'UNCONFIRMED',[],[{'method_id':'new'}])==[]
    facts=[{'status':'CONFIRMED','fact':'Operation','kind':'operation','evidence_ids':['a'],'source_hash':'h','file':'A.java','line':1}]
    assert generator.generate(candidate(),'UNCONFIRMED',facts,[{'method_id':'old','relation':'CALLER','evidence_ids':['b']}])==[]


def test_fusion_preserves_originals_cwe_mechanisms_and_caps():
    original=[candidate()]; baseline=deepcopy(original)
    same=candidate('two'); other=candidate('three','CWE-94')
    different=candidate('four'); different['effect_reason']='A distinct browser context'
    result=fuse(original,[same,other,different],enabled=True,max_candidates=2)
    assert original==baseline and result['candidates'][0]==baseline[0]
    assert len(result['dedup_mapping'])==1
    assert result['candidates'][1]['cwe']=='CWE-94'
    assert len(result['deferred'])==1 and len(result['raw_additions'])==3
    assert fuse(original,[same])['candidates']==original
    changed=candidate('changed-source');changed['ordered_nodes'][0]['content_sha256']='other-hash'
    assert not fuse(original,[changed],enabled=True)['dedup_mapping']


def test_expansion_candidate_uses_original_a1_validator(tools,tmp_path):
    from java_vuln_research.work1_agent.fasttrack import build_runner
    from java_vuln_research.work1_agent.dag_harness import AgentTeam
    from research.next_stage.candidate_fusion.a1_adapter import A1CandidateAdapter
    from pathlib import Path
    pinned=Path(__file__).resolve().parents[3]/'frozen-r12-benchmark.py'
    if not pinned.exists():
        pinned=Path(__file__).resolve().parents[3]/'.tmp/fasttrack-r12-benchmark.py'
    output=tmp_path/'isolated-a1';output.mkdir()
    def forbidden(_):
        pytest.fail('Offline validation called model')
    runner=build_runner(tools.source,output,AgentTeam(forbidden,forbidden,forbidden),
                        r12_implementation=pinned,strategy='A1',static_graph=tools.graph)
    method=tools.symbols.resolve('App.source(String)')[0]
    proof=tools.inspect(method.entity_id)['evidence']
    draft={'cwe':'CWE-79','title':'Conditional library return hypothesis','input_reason':'Method parameter input is visible',
           'effect_reason':'Consumer interpretation still needs evidence','guard_analysis':'No consumer context proved',
           'conditions':['An HTML consumer would be necessary'],'uncertainties':['No HTML output has been observed'],
           'steps':[{'method_id':method.entity_id,'evidence_id':proof['evidence_id'],'line':3,'role':'SOURCE','expression':'String value'},
                    {'method_id':method.entity_id,'evidence_id':proof['evidence_id'],'line':3,'role':'SINK','expression':'return value;'}]}
    adapter=A1CandidateAdapter(runner,tools)
    try:
        result=adapter(draft)
        assert runner.candidates[result]['status']=='UNCONFIRMED'
        assert runner.model_calls==0
        invalid=deepcopy(draft);invalid['steps'][-1]['expression']='NONEXISTENT'
        with pytest.raises(ValueError):
            adapter(invalid)
    finally:
        runner.trace.close()


def test_journal_adapter_uses_same_shared_budget_and_arm_identity(tmp_path):
    from java_vuln_research.work1_agent.experiment_policy import RequestJournal, BudgetExceeded
    from java_vuln_research.work1_agent.harness import ModelTurn
    from research.next_stage.expansion_agent.harness_adapter import JournaledExpansionPolicy, EXPANSION_PROMPT
    class LocalPolicy:
        system_prompt=EXPANSION_PROMPT
        max_output_tokens=10
        model='gpt-6.1-sol'
        endpoint='local://non-network-test'
        def __call__(self, context):
            return ModelTurn('{"action":"finish"}',{'total_tokens':20})
    journal=RequestJournal(tmp_path/'journal.jsonl',max_requests=1,max_tokens=100000,max_seconds=60,binding='fixture')
    policy=JournaledExpansionPolicy(journal,LocalPolicy(),experiment_arm='A2')
    assert policy({})=={'action':'finish'}
    assert journal.requests==1
    with pytest.raises(BudgetExceeded):
        JournaledExpansionPolicy(journal,LocalPolicy(),experiment_arm='A3')({})


def test_dependency_tool_is_project_scoped_and_source_window_bounded(tools,artifact):
    recovery,dep,_,_=artifact
    tools.contract_recovery=recovery
    result=tools.dispatch('inspect_dependency_contract',{'dependency':dep,'class_name':'lib.Codec',
                                                        'method_name':'encode','parameter_types':['java.lang.String']})
    assert result['status']=='supported' and 'support_references' in result
    arguments={'evidence_id':result['evidence_id'],'entry':'lib/Codec.java','start_line':3,'end_line':5}
    assert tools.dispatch('inspect_dependency_contract',arguments)['evidence']['source_hash']
    with pytest.raises(ValueError):
        tools.dispatch('inspect_dependency_contract',{**arguments,'end_line':1000})
    assert tools.dispatch('inspect_dependency_contract',{**arguments,'evidence_id':'other-project'})['status']=='unknown'


def test_shared_tool_budget_cannot_be_extended_by_expansion(tools):
    from types import SimpleNamespace
    from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
    tools.shared_runner=SimpleNamespace(tool_limit=1,tool_calls=0)
    tools.dispatch('search_symbol',{'query':'source'})
    with pytest.raises(BudgetExceeded):
        tools.dispatch('search_symbol',{'query':'wrapper'})
    def forbidden(_):
        pytest.fail('Exhausted shared tool budget still asked policy')
    result=ExpansionAgent(tools,forbidden,forbidden,config=ExpansionConfig(enabled=True)).run({})
    assert result['tool_calls']==0
