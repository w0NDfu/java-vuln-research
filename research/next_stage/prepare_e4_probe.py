"""Seal one reviewable future request. This module has no network/provider code."""
import argparse
from copy import deepcopy
import hashlib
import json
import zipfile
from pathlib import Path

from agentic_detection.r12_lab import verify
from java_vuln_research.work1_agent.fasttrack import baseline
from java_vuln_research.work1_agent.experiment_policy import request_reserve
from research.next_stage.run_e4_e5_offline import load, rows, write, sha


def main():
    p=argparse.ArgumentParser();p.add_argument('--base',type=Path,required=True)
    p.add_argument('--frozen',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    args=p.parse_args();verify(args.frozen/'detector.sha256',args.frozen)
    parent=args.base/'agentic-path-builder-20261109'
    job=parent/'fasttrack-a1-12-20261110/run-01/experiment/runs/case_k'
    trace=rows(job/'attempt-0001/trace.jsonl')
    original=trace[71]
    assert original['event']=='model_input' and original['role']=='reasoning'
    assert trace[72]['event']=='model_response'
    module=baseline(parent/'fasttrack-20261109/comparison-02/code/frozen-r12-benchmark.py')
    prefix=[r for r in trace[:71] if r['event']=='model_response']
    prefix_tokens=sum(r['usage']['total_tokens'] for r in prefix)
    packages=load(args.frozen/'case_k/automatic-contracts.json')['packages']
    package=next(p for p in packages if p['method_signature']=='java.lang.String forJavaScriptSource(java.lang.String)')
    assert package['binary_source_method_match'] and len(package['implementation_classes_verified'])==22
    anchors=[package['evidence'][0]]
    for related in package['related_context_contracts']:
        if related['method'] in {'forJavaScriptBlock','forJavaScriptAttribute'}:
            with zipfile.ZipFile(package['evidence'][0]['archive']) as archive:
                raw=archive.read(related['entry'])
            assert hashlib.sha256(raw).hexdigest()==related['source_hash']
            anchors.append({'entry':related['entry'],'start_line':related['start_line'],'end_line':related['end_line'],
                            'source_hash':related['source_hash'],'source':'\n'.join(raw.decode().splitlines()[related['start_line']-1:related['end_line']])})
    for evidence in package['evidence']:
        token='JAVASCRIPT_SOURCE_ENCODER' if evidence['entry'].endswith('/Encoders.java') else 'Mode.SOURCE' if evidence['entry'].endswith('/JavaScriptEncoder.java') else None
        if token:
            lines=evidence['source'].splitlines()
            index=next(i for i,line in enumerate(lines) if token in line)
            start=max(0,index-14);end=min(len(lines),index+8)
            anchors.append({k:evidence[k] for k in ('entry','source_hash')}|{
                'start_line':start+1,'end_line':end,'source':'\n'.join(lines[start:end])})
    context=deepcopy(original['context'])
    context['automatic_dependency_evidence']={'coordinate':package['coordinate'],'method_signature':package['method_signature'],
        'evidence_id':package['evidence_id'],'archives':package['archives'],'implementation_bytecode_sha256':package['implementation_bytecode_sha256'],
        'source_evidence':anchors,'scope':package['applicability'],'unresolved':package['unresolved'],
        'instruction':'Use these source-anchored dependency facts only when relevant. Do not infer a production HTML consumer or input control. Original candidate protocol and limits remain unchanged.'}
    body={'model':'gpt-6.1-sol','messages':[{'role':'system','content':module.PROMPTS['reasoning']},
          {'role':'user','content':json.dumps(context,ensure_ascii=False)}],
          'max_completion_tokens':4096,'response_format':{'type':'json_object'}}
    class PlannedPolicy:
        system_prompt=module.PROMPTS['reasoning']
        max_output_tokens=4096
    reserve,method=request_reserve(context,PlannedPolicy())
    assert reserve<=40000 and len(prefix)+1<=28 and prefix_tokens+40000<=300000
    args.output.mkdir(exist_ok=False)
    write(args.output/'request.json',body)
    original_identity={'context':original['context'],'system':module.PROMPTS['reasoning'],'model':'gpt-6.1-sol',
                       'endpoint':'https://api.openlux.ai/v1/chat/completions','output_limit':4096}
    original_key=hashlib.sha256(json.dumps(original_identity,ensure_ascii=False,sort_keys=True).encode()).hexdigest()
    new_identity={**original_identity,'context':context}
    new_key=hashlib.sha256(json.dumps(new_identity,ensure_ascii=False,sort_keys=True).encode()).hexdigest()
    manifest={'status':'PREPARED_ONLY_NOT_AUTHORIZED_NOT_SENT','new_requests':0,'new_tokens':0,
              'selection_reason':'Only recovered exact dependency calls, verified source/binary contracts and missing consumer context; no scoring labels or E1 supplemental text.',
              'trace_sha256':sha(job/'attempt-0001/trace.jsonl'),'trace_index':71,
              'historical_request_key':original_key,'changed_request_key':new_key,
              'request_body_sha256':sha(args.output/'request.json'), 'prefix_requests':len(prefix),'prefix_tokens':prefix_tokens,
              'proposed_max_requests':1,'proposed_max_tokens':40000,'output_limit':4096,'retries':0,
              'admission_estimate':reserve,'estimate_method':method,'maximum_logical_requests':len(prefix)+1,
              'maximum_logical_tokens':prefix_tokens+40000,'endpoint':'https://api.openlux.ai/v1/chat/completions',
              'B1':False,'E5':False,'rescan':False,'score_original_twelve':False}
    write(args.output/'plan.json',manifest)
    print(json.dumps(manifest))


if __name__=='__main__':main()
