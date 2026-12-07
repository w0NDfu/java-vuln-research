"""Independent scoring and literal fact-use audit after the two guided runs close."""
import argparse
import csv
import hashlib
import importlib.util
import json
from pathlib import Path

import pandas as pd
from score_closed_pair import score
from java_vuln_research.work1_agent.codeql_evidence import sha, source_hash
from java_vuln_research.work1_agent.fasttrack_supplement import verify_seal, seal_files, write_json


def load(path):
    return json.loads(path.read_bytes())


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()] if path.is_file() else []


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result)
    return result


def history(lab):
    work=lab/'agentic-path-builder-20261109'
    p3_root=work/'a1-cross-resource-v3-20261111'
    p3_file=p3_root/'batch-02/offline-scoring/results.json'
    p3=load(p3_file)['cases']['pool_0003']['interface_only']
    assert p3['status']=='COMPLETE'
    verify_seal(p3_root/'batch-02/detection/pool_0003/interface_only','SHA256SUMS')
    old_pair=load(p3_root/'pair.json')
    old_protocol=load(Path(old_pair['protocol']))
    j_files={
        'A1':work/'ceg-full-facts-20261112/offline-scoring-01/summary.json',
        'Full_Facts':work/'ceg-full-facts-20261112/offline-scoring-01/summary.json',
        'Selective_CEG':work/'a1-selective-ceg-20261112/final-01/offline-scoring/summary.json'}
    for f in set(j_files.values()):verify_seal(f.parent,'SHA256SUMS')
    pair_history=load(j_files['A1'])['projects']['pool_0077']['arms']
    selective=next(p for p in load(j_files['Selective_CEG'])['projects'] if p['pool_id']=='pool_0077')
    return {
      'pool_0003':{
        'A1':{'score':p3['score'],'model':old_protocol['config']['model'],'source':str(p3_file),
              'sha256':sha(p3_file),'ledger':p3['ledger']},
        'Full_Facts':{'score':None,'status':'NOT_RUN_FOR_THIS_PROJECT'},
        'Selective_CEG':{'score':None,'status':'NOT_RUN_FOR_THIS_PROJECT'}},
      'pool_0077':{
        'A1':{'score':pair_history['A']['score'],'model':'gpt-6-luna','source':str(j_files['A1']),'sha256':sha(j_files['A1'])},
        'Full_Facts':{'score':pair_history['B']['score'],'model':'gpt-6-luna','source':str(j_files['Full_Facts']),'sha256':sha(j_files['Full_Facts'])},
        'Selective_CEG':{'score':selective['Selective_CEG'],'model':'gpt-6-luna','source':str(j_files['Selective_CEG']),'sha256':sha(j_files['Selective_CEG'])}}}


def evidence_audit(directory):
    ledger=rows(directory/'requests.jsonl')
    replies={r['request_num']:r for r in ledger if r['event']=='response'}
    role_numbers={}
    audit=[]
    for request in (r for r in ledger if r['event']=='request_started'):
        role=request['role'];role_numbers[role]=role_numbers.get(role,0)+1
        file=directory/'messages'/f'{role}-{role_numbers[role]:03d}.request.json'
        body=load(file)
        expected=hashlib.sha256(json.dumps(body,ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
        assert expected==request['request_key']
        context=json.loads(body['messages'][1]['content'])
        facts=context.get('codeql_facts',[])
        response=replies.get(request['request_num'])
        try:
            parsed=json.loads(response['content']) if response else {}
        except (ValueError,TypeError):
            parsed={}
        disposition=parsed.get('disposition','')
        if not isinstance(disposition,str):disposition=json.dumps(disposition,ensure_ascii=False)
        refs=[f['fact_id'] for f in facts if f['fact_id'] in disposition]
        actions=parsed.get('requests',[])
        exact_endpoint_requests=[]
        for fact in facts:
            owners={p.get('method_id') for p in fact.get('path_points',[fact['from'],fact['to']])}
            owners.discard(None)
            for action in actions:
                if action.get('entity_id') in owners:
                    exact_endpoint_requests.append({'fact_id':fact['fact_id'],'request':action})
        audit.append({
            'request_num':request['request_num'],'role':role,'focus':context.get('focus'),
            'wire_file':str(file),'wire_sha256':sha(file),'input_tokens_estimate':request['inputs_estimate'],
            'usage':response['usage'] if response else None,'response_received':response is not None,
            'provided_facts':facts,'fact_selection':context.get('codeql_focus_selection'),
            'omitted_packet':context.get('codeql_focus_status'),
            'explicit_fact_ids_in_disposition':refs,'disposition':disposition,
            'requested_actions':actions,'exact_fact_endpoint_requests':exact_endpoint_requests,
            'raw_proposals':parsed.get('candidates',[])})
    return audit


def main(root,labels,output):
    verify_seal(root,'SHA256SUMS');verify_seal(root,'batch.sha256')
    cfg=load(root/'config.json');batch=load(root/'batch-summary.json')
    assert len(batch['runs'])==2
    for r in batch['runs']:verify_seal(root/'runs'/r['sample'],'SHA256SUMS')
    reference=Path(cfg['iris']['file'])
    assert sha(reference)==cfg['iris']['sha256']
    adapter_file=root/'runtime/reproduction/agentic_detection/scorer_conformance.py'
    assert sha(adapter_file)==load(root/'runtime-files.json')['reproduction/agentic_detection/scorer_conformance.py']
    assert sha(labels)=='ae61bcafba7ceeec826c8a42ab887be69f6d319e588a5504f04c322ef297f26f'
    with labels.open(encoding='utf-8-sig',newline='') as handle:fixes=list(csv.DictReader(handle))
    with (root.parents[2]/'dataset/metadata/project_info.csv').open(encoding='utf-8-sig',newline='') as handle:
        metadata={r['id']:r for r in csv.DictReader(handle)}
    histories=history(root.parents[2])
    iris,adapter=module('original_iris_guided',reference),module('original_adapter_guided',adapter_file)
    output.mkdir()
    roster=load(root/'samples.json')['projects'];manifest=load(root/'codeql-evidence-manifest.json')['projects']
    results=[]
    for sample in roster:
        key=sample['pool_id'];finish=next(r for r in batch['runs'] if r['sample']==key)
        directory=root/'runs'/key;source=Path(manifest[key]['source_root'])
        assert source_hash(source)==sample['source_tree_sha256']
        item={'sample':key,'project_slug':sample['project_slug'],'project':sample['github_url'],
              'version':sample['github_tag'],'split':sample['split'],'finished':finish,
              'history':histories[key],'score':None}
        dest=output/key;dest.mkdir()
        if finish['status']=='COMPLETE':
            project_fixes=[r for r in fixes if r['project_slug']==sample['project_slug']]
            assert project_fixes
            c,m=adapter.declaration_ranges(source)
            columns=['file','name','start_line','end_line']
            cf,mf=pd.DataFrame(c,columns=columns),pd.DataFrame(m,columns=columns)
            cf.to_csv(dest/'classes.csv',index=False);mf.to_csv(dest/'methods.csv',index=False)
            pipeline=iris.EvaluationPipeline(pd.DataFrame(project_fixes),str(dest/'classes.csv'),str(dest/'methods.csv'),str(source))
            expected=f"CWE-{int(metadata[str(sample['id'])]['cwe_id'].split('-')[-1])}"
            item['score']=score(directory,dest,pipeline,adapter,project_fixes,expected,cf,mf)
        audit=evidence_audit(directory)
        write_json(dest/'fact-use-trace.json',audit)
        supplied={f['fact_id']:f for r in audit if r['response_received'] for f in r['provided_facts']}
        mentioned={i for r in audit for i in r['explicit_fact_ids_in_disposition']}
        accepted_refs=rows(directory/'codeql-fact-refs.jsonl')
        ref_ids={q['fact_id'] for row in accepted_refs for q in row['fact_refs']}
        trace=rows(directory/'trace.jsonl')
        item['fact_use']={
            'reasoning_requests_with_facts':sum(r['role']=='reasoning' and bool(r['provided_facts']) for r in audit),
            'successful_reasoning_with_facts':sum(r['role']=='reasoning' and bool(r['provided_facts']) and r['response_received'] for r in audit),
            'unique_delivered':len(supplied),
            'delivered_by_type':{t:sum(f['type']==t for f in supplied.values()) for t in sorted({f['type'] for f in supplied.values()})},
            'explicitly_discussed_ids':sorted(mentioned),'accepted_candidate_fact_refs':sorted(ref_ids),
            'native_paths_delivered':sum(f['type']=='NATIVE_TAINT_PATH' for f in supplied.values()),
            'native_paths_discussed':sum(supplied[i]['type']=='NATIVE_TAINT_PATH' for i in mentioned),
            'complete_native_path_point_counts':{i:len(f['path_points']) for i,f in supplied.items() if f['type']=='NATIVE_TAINT_PATH'},
            'endpoint_requests':sum(len(r['exact_fact_endpoint_requests']) for r in audit),
            'source_requests_after_facts':[r for r in trace if r['event']=='source_request_after_codeql'],
            'verification_handoffs':[r for r in trace if r['event']=='guided_verification_handoff'],
            'accepted_ref_records':accepted_refs,
            'whole_fact_not_admitted':[r for r in trace if r['event']=='guided_focus_selection' and r.get('whole_facts_not_admitted')],
            'facts_omitted_path_points':sum(f.get('omitted_path_points',0) for f in supplied.values())}
        item['reviews']=rows(directory/'reviews.jsonl')
        item['retained_candidates']=rows(directory/'benchmark-candidates.jsonl')
        results.append(item)
        print(key,finish['status'],None if item['score'] is None else item['score']['#Detected'],item['fact_use']['unique_delivered'],flush=True)
    write_json(output/'summary.json',{'projects':results,'scorer_sha256':sha(reference),
        'historical_comparison':True,'independent_full_facts_or_selective_run_missing_for_pool_0003':True})
    seal_files(output,[p for p in output.rglob('*') if p.is_file()],'SHA256SUMS')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('root','labels','output'):parser.add_argument(name,type=Path)
    args=parser.parse_args()
    main(args.root,args.labels,args.output)
