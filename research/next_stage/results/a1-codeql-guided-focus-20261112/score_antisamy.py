"""Score the one historical A1 miss after its new detection output is sealed."""
import argparse
import csv
from pathlib import Path

import pandas as pd
from score import evidence_audit, load, module, rows
from score_closed_pair import score
from java_vuln_research.work1_agent.codeql_evidence import sha, source_hash
from java_vuln_research.work1_agent.fasttrack_supplement import verify_seal, seal_files, write_json


def main(root,output):
    verify_seal(root,'SHA256SUMS');verify_seal(root,'batch.sha256')
    batch=load(root/'batch-summary.json')
    assert batch['planned']==len(batch['runs'])==1
    finish,=batch['runs'];assert finish['sample']=='pool_0081'
    source_run=root/'runs/pool_0081'
    verify_seal(source_run,'SHA256SUMS')
    lab=root.parents[2]
    previous=lab/'agentic-path-builder-20261109/a1-selective-ceg-20261112/final-01/offline-scoring/summary.json'
    verify_seal(previous.parent,'SHA256SUMS')
    historical=next(r for r in load(previous)['projects'] if r['pool_id']=='pool_0081')
    assert historical['history_A1']['#Detected']==0
    cfg=load(root/'config.json');sample,=load(root/'samples.json')['projects']
    assert sample['project_slug']==historical['project_slug']
    item=load(root/'codeql-evidence-manifest.json')['projects']['pool_0081']
    source=Path(item['source_root']);assert source_hash(source)==sample['source_tree_sha256']
    labels=lab/'dataset/metadata/fix_info.csv'
    assert sha(labels)=='ae61bcafba7ceeec826c8a42ab887be69f6d319e588a5504f04c322ef297f26f'
    with labels.open(encoding='utf-8-sig',newline='') as handle:
        fixes=[r for r in csv.DictReader(handle) if r['project_slug']==sample['project_slug']]
    with (lab/'dataset/metadata/project_info.csv').open(encoding='utf-8-sig',newline='') as handle:
        project=next(r for r in csv.DictReader(handle) if r['id']=='81')
    reference=Path(cfg['iris']['file'])
    assert sha(reference)==cfg['iris']['sha256']
    adapter_file=root/'runtime/reproduction/agentic_detection/scorer_conformance.py'
    assert sha(adapter_file)==load(root/'runtime-files.json')['reproduction/agentic_detection/scorer_conformance.py']
    iris,adapter=module('original_iris_antisamy',reference),module('original_adapter_antisamy',adapter_file)
    output.mkdir();new_score=None
    if finish['status']=='COMPLETE':
        dest=output/'pool_0081';dest.mkdir()
        c,m=adapter.declaration_ranges(source);columns=['file','name','start_line','end_line']
        cf,mf=pd.DataFrame(c,columns=columns),pd.DataFrame(m,columns=columns)
        cf.to_csv(dest/'classes.csv',index=False);mf.to_csv(dest/'methods.csv',index=False)
        pipeline=iris.EvaluationPipeline(pd.DataFrame(fixes),str(dest/'classes.csv'),str(dest/'methods.csv'),str(source))
        new_score=score(source_run,dest,pipeline,adapter,fixes,
            f"CWE-{int(project['cwe_id'].split('-')[-1])}",cf,mf)
    audit=evidence_audit(source_run)
    write_json(output/'fact-use-trace.json',audit)
    delivered={f['fact_id']:f for r in audit if r['response_received'] for f in r['provided_facts']}
    discussed={i for r in audit for i in r['explicit_fact_ids_in_disposition']}
    candidate_refs=rows(source_run/'codeql-fact-refs.jsonl')
    trace=rows(source_run/'trace.jsonl')
    summary={'sample':'pool_0081','project':sample['github_url'],'version':sample['github_tag'],
        'project_slug':sample['project_slug'],'selection':'Outcome-selected historical A1 miss, first eligible original-order non-J project.',
        'finished':finish,'history':{'A1':historical['history_A1'],'Full_Facts':historical['history_Full_Facts'],
                                   'Selective_CEG':historical['Selective_CEG']},
        'history_receipt':{'file':str(previous),'sha256':sha(previous)},'score':new_score,
        'fact_use':{'unique_delivered':len(delivered),'explicitly_discussed':sorted(discussed),
            'delivered_by_type':{t:sum(f['type']==t for f in delivered.values()) for t in sorted({f['type'] for f in delivered.values()})},
            'successful_reasoning_with_facts':sum(r['role']=='reasoning' and bool(r['provided_facts']) and r['response_received'] for r in audit),
            'candidate_fact_refs':candidate_refs,
            'native_paths_delivered':sum(f['type']=='NATIVE_TAINT_PATH' for f in delivered.values()),
            'endpoint_requests':sum(len(r['exact_fact_endpoint_requests']) for r in audit),
            'source_requests_after_facts':[r for r in trace if r['event']=='source_request_after_codeql'],
            'verification_handoffs':[r for r in trace if r['event']=='guided_verification_handoff']},
        'reviews':rows(source_run/'reviews.jsonl'),'retained_candidates':rows(source_run/'benchmark-candidates.jsonl')}
    write_json(output/'summary.json',summary)
    seal_files(output,[p for p in output.rglob('*') if p.is_file()],'SHA256SUMS')
    print('pool_0081',finish['status'],None if new_score is None else new_score['#Detected'],flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path);parser.add_argument('output',type=Path)
    args=parser.parse_args()
    main(args.root,args.output)
