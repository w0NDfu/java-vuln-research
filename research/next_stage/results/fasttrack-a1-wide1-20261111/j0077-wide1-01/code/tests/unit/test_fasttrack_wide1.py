"""Checks for Wide1's scheduler, using frozen A1 and model doubles only."""
import json
from pathlib import Path
import pytest

from java_vuln_research.work1_agent.fasttrack_wide1 import CONFIG, execute
from java_vuln_research.work1_agent.fasttrack_supplement import json_rows,verify_seal
from java_vuln_research.work1_agent.harness import ModelTurn


def test_wide_batches_full_index_and_verified_candidates_are_not_repeated(tmp_path):
    repo=Path(__file__).resolve().parents[2]
    implementation=next((p for p in (repo/'frozen-r12-benchmark.py',repo/'.tmp/fasttrack-r12-benchmark.py') if p.exists()),None)
    if implementation is None:
        pytest.skip('Frozen lab reference absent.')
    source=tmp_path/'source'
    source.mkdir()
    (source/'F.java').write_text('class F {\n'+''.join(f' String route{i}(String input) {{\n String value = input;\n return value;\n }}\n' for i in range(20))+'}\n')
    # Frozen indexes may include no edges/native alerts; these are ordinary legal static inputs.
    graph=tmp_path/'graph.csv'
    graph.write_text('kind,from_file,from_line,from_column,to_file,to_line,to_column\n')
    report=tmp_path/'report.json'
    report.write_text('{"vulnerabilities":[]}')
    calls=[]
    class Policy:
        def __init__(self,endpoint,model,key,**kw):
            self.endpoint,self.model=endpoint,model
            self.system_prompt,self.max_output_tokens=kw['system_prompt'],kw['max_output_tokens']
        def __call__(self,context):
            calls.append(context)
            if context['role']=='discovery':
                value={}
            elif context['role']=='verification':
                value={'reviews':[{'candidate_path_id':c['candidate_path_id'],'verdict':'RETAIN_UNCONFIRMED',
                                  'reason':'Fixture has unknown caller context.','evidence_refs':c['evidence_refs']}
                                  for c in context['candidates']]}
            else:
                p=context['source_evidence'][0]
                step={'method_id':p['method_id'],'evidence_id':p['evidence_id']}
                value={'disposition':'finish','candidates':[{'cwe':'CWE-79','title':'Fixture library output',
                    'input_reason':'Caller controls input.','effect_reason':'Value returned.',
                    'guard_analysis':'Unknown consumer.','conditions':['HTML consumer'], 'uncertainties':['Caller unknown'],
                    'steps':[{**step,'line':p['start_line']+1,'expression':'value = input','role':'SOURCE'},
                             {**step,'line':p['start_line']+2,'expression':'return value','role':'SINK'}]}]}
            return ModelTurn(json.dumps(value),{'total_tokens':100,'prompt_tokens':90,'completion_tokens':10})
    out=tmp_path/'run'
    result=execute(source,out,implementation,graph,report,policy_class=Policy,
                   config={**CONFIG,'reported_token_soft_stop':1200,'max_seconds':60})
    verify_seal(out,'SHA256SUMS')
    assert len(result['stages'])>=2
    assert result['stages'][0]['phase']=='initial'
    assert not result['stages'][0]['pending_queue']
    assert all(len(s['selected'])==4 for s in result['stages'][1:])
    order=json.loads((out/'coverage-order.json').read_bytes())
    assert len(order['ordered'])>=20
    verification=[c for c in calls if c['role']=='verification']
    reviewed=[c['candidate_path_id'] for batch in verification for c in batch['candidates']]
    assert len(reviewed)==len(set(reviewed))
    assert all('truncated' in p and 'unknown_ranges' in p for c in calls if c['role']=='reasoning' for p in c['source_evidence'])
    assert result['resources']['reported_tokens']>=1200
    assert len(json_rows(out/'source-exposure.jsonl'))==result['resources']['physical_requests']
    assert len([c for c in calls if c['role']=='discovery'])==1
