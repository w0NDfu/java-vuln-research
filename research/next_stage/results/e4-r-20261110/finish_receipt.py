from pathlib import Path
import hashlib,json,sys
base=Path('/home/dcj/java_vuln_work1/vecho-reproduction')
parent=base/'agentic-path-builder-20261109'
root=parent/'a1-e4-r-20261110'
sys.path.insert(0,str(root))
from e4_real_validation import verify,sha,load,rows,write,BODY_SHA
run=root/'run-01';previous=parent/'a1-e4-e5-20261110/run-01'
checks={'preflight_files':verify(run/'SHA256SUMS',run),
 'execution_files':verify(run/'execution/SHA256SUMS',run/'execution'),
 'A1_code':verify(parent/'fasttrack-20261109/comparison-02/code.sha256',parent/'fasttrack-20261109/comparison-02'),
 'twelve_case_history':verify(parent/'fasttrack-a1-12-20261110/run-01/frozen-all.sha256',parent/'fasttrack-a1-12-20261110/run-01'),
 'E1_history':verify(parent/'a1-evidence-driven-20261110.xbWYWZ/research-final.sha256',parent/'a1-evidence-driven-20261110.xbWYWZ'),
 'E4_detector_freeze':verify(previous/'offline-final/detector.sha256',previous/'offline-final'),
 'E4_implementation':verify(previous/'implementation-budget-final.sha256',previous)}
reference=parent/'r12-benchmark-first/scorer-reference/evaluation_pipeline.py'
assert sha(reference)=='9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404'
execution=load(run/'execution/execution.json')
assert execution['status']=='COMPLETED' and execution['new_requests']==1 and execution['new_model_tokens']==21278
assert execution['usage']['completion_tokens']==889 and execution['tools_dispatched']==0
journal=rows(run/'execution/request-journal.jsonl');assert sum(r['event']=='request_started' for r in journal)==1
assert sha(run/'sealed-input/request.json')==BODY_SHA
audit=load(run/'candidate-audit.json')
assert len(audit['candidate_validation'])==1 and audit['candidate_validation'][0]['state']=='ACCEPTED_UNCONFIRMED'
assert not audit['proposed_requests'] and not audit['proposed_leads']
write(root/'final-receipt.json',{'status':'ONE_REQUEST_COMPLETE_STOPPED','checks':checks,'new_model_requests':1,
 'actual_model_tokens':21278,'prompt_tokens':20389,'completion_tokens':889,'duration_s':execution['duration_s'],
 'logical_requests':18,'logical_tokens':184589,'retries':0,'tools_dispatched':0,
 'body_sha256':BODY_SHA,'response_sha256':sha(run/'execution/provider-response.json'),
 'driver_sha256':sha(root/'e4_real_validation.py'),'checker_module':audit['checker_module'],
 'checker_module_sha256':sha(Path(audit['checker_module'])),
 'new_candidate_id':audit['candidate_validation'][0]['candidate_path_id'],'candidate_status':'UNCONFIRMED',
 'reference_sha256':sha(reference),'benchmark_scored':False,'historical_metrics_updated':False,
 'remaining_authorized_model_requests':0,'E5':False,'transport_tests':'3 passed, fake opener only',
 'authorization_basis':load(run/'preflight.json')['authorized_scope_basis']})
files=sorted(p for p in root.rglob('*') if p.is_file() and '__pycache__' not in p.parts and '.pytest_cache' not in p.parts
             and p.suffix!='.gz' and p.name!='SHA256SUMS.final' and p.name!='freeze-final.log')
with (root/'SHA256SUMS.final').open('x') as stream:
    stream.write(''.join(f'{sha(p)}  {p.relative_to(root).as_posix()}\n' for p in files))
assert verify(root/'SHA256SUMS.final',root)==len(files)
print(json.dumps({'files':len(files),'manifest_sha256':sha(root/'SHA256SUMS.final'),**load(root/'final-receipt.json')}))
