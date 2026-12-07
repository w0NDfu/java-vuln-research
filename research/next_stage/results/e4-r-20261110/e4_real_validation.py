"""One byte-exact E4 request: preflight, explicit execution, offline A1 checks.

No provider retries, redirect following, model repair or tool exploration loop.
The execution directory is exclusive and a start receipt is fsynced before POST.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener
import zipfile


BODY_SHA='d90dce223dcb94326d208a55509aadb4e6e72022015ca4427717fdf914074583'
TRACE_SHA='0f6226497e718c88c28630696d50683dc142d1c058d36d124f9f48e267056aca'
ENDPOINT='https://api.openlux.ai/v1/chat/completions'
MODEL='gpt-6.1-sol'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def digest(value):
    return hashlib.sha256(json.dumps(value,ensure_ascii=False,sort_keys=True).encode()).hexdigest()


def load(path):
    return json.loads(Path(path).read_text())


def rows(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line]


def write(path,value):
    with Path(path).open('x',encoding='utf-8') as stream:
        stream.write(json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
        stream.flush();os.fsync(stream.fileno())


def verify(manifest,root):
    count=0
    for line in Path(manifest).read_text().splitlines():
        expected,name=line.split('  ',1)
        path=(root/name).resolve()
        assert path.is_relative_to(root.resolve()) and sha(path)==expected,name
        count+=1
    return count


def append(path,value):
    with path.open('a',encoding='utf-8') as stream:
        stream.write(json.dumps(value,ensure_ascii=False)+'\n');stream.flush();os.fsync(stream.fileno())


def preflight(base,out):
    parent=base/'agentic-path-builder-20261109'
    previous=parent/'a1-e4-e5-20261110/run-01'
    e1=parent/'a1-evidence-driven-20261110.xbWYWZ'
    history=parent/'fasttrack-a1-12-20261110/run-01'
    comparison=parent/'fasttrack-20261109/comparison-02'
    checks={'A1_code':verify(comparison/'code.sha256',comparison),
            'automatic_evidence_freeze':verify(previous/'offline-final/detector.sha256',previous/'offline-final'),
            'E1_freeze':verify(e1/'research-final.sha256',e1),
            'E4_implementation':verify(previous/'implementation-budget-final.sha256',previous)}
    plan_path=previous/'real-model-plan/plan.json';body_path=previous/'real-model-plan/request.json'
    assert sha(body_path)==BODY_SHA
    plan=load(plan_path);body=load(body_path)
    assert plan['request_body_sha256']==BODY_SHA and plan['endpoint']==ENDPOINT
    assert plan['proposed_max_requests']==1 and plan['proposed_max_tokens']==40000 and plan['retries']==0
    assert body['model']==MODEL and body['max_completion_tokens']==4096
    assert set(body)=={'model','messages','max_completion_tokens','response_format'}
    assert body['response_format']=={'type':'json_object'}
    assert [m['role'] for m in body['messages']]==['system','user']
    from java_vuln_research.work1_agent.fasttrack import baseline
    from java_vuln_research.work1_agent.experiment_policy import request_reserve
    from agentic_detection.validate import tree_hash
    pinned=comparison/'code/frozen-r12-benchmark.py';module=baseline(pinned)
    assert body['messages'][0]['content']==module.PROMPTS['reasoning']
    job=history/'experiment/runs/case_k';trace_path=job/'attempt-0001/trace.jsonl'
    assert sha(trace_path)==TRACE_SHA==plan['trace_sha256']
    trace=rows(trace_path);ledger=rows(job/'request-journal.jsonl')
    responses=[r for r in ledger if r['event']=='response']
    prefix=[r for r in trace[:71] if r['event']=='model_response']
    assert len(prefix)==17 and sum(r['usage']['total_tokens'] for r in prefix)==163311
    pending=None;prefix_keys=[]
    for event in trace[:71]:
        if event['event']=='model_input':pending=event
        elif event['event']=='model_response':
            original_key=digest({'context':pending['context'],'system':module.PROMPTS[pending['role']],
                                 'model':MODEL,'endpoint':ENDPOINT,'output_limit':4096})
            receipt=responses[len(prefix_keys)]
            assert original_key==receipt['request_key'] and event['content']==receipt['content'] and event['usage']==receipt['usage']
            prefix_keys.append(original_key);pending=None
    context=json.loads(body['messages'][1]['content'])
    original=deepcopy(context);added=original.pop('automatic_dependency_evidence')
    assert original==trace[71]['context']
    assert digest({'context':original,'system':module.PROMPTS['reasoning'],'model':MODEL,'endpoint':ENDPOINT,'output_limit':4096})==plan['historical_request_key']
    assert digest({'context':context,'system':module.PROMPTS['reasoning'],'model':MODEL,'endpoint':ENDPOINT,'output_limit':4096})==plan['changed_request_key']
    packages_path=previous/'offline-final/case_k/automatic-contracts.json'
    automatic=load(packages_path)
    package=next(p for p in automatic['packages'] if p['evidence_id']==added['evidence_id'])
    assert not automatic['manual_E1_payloads_read']
    assert package['coordinate']==added['coordinate']=='org.owasp.encoder:encoder:1.1.1'
    assert package['binary_source_method_match'] and len(package['implementation_classes_verified'])==22
    archives=package['archives'];expected_archives=['45195faeb11e5ab6251da4f0f19f06748ab340f3477d2a5eef73bdf8a867c74d',
                                                   'ba1a78bc05d178997bafb807f771efed55a283652e379ba35be1a29b61948c49']
    assert added['archives']==archives
    for artifact,expected in zip(archives,expected_archives):
        assert sha(artifact['file'])==artifact['sha256']==expected
        assert sha(artifact['checksum_file'])==artifact['checksum_sha256']
        assert hashlib.sha1(Path(artifact['file']).read_bytes()).hexdigest()==Path(artifact['checksum_file']).read_text().strip()
    with zipfile.ZipFile(archives[0]['file']) as jar:
        properties=jar.read('META-INF/maven/org.owasp.encoder/encoder/pom.properties').decode()
        assert 'version=1.1.1' in properties and 'artifactId=encoder' in properties
    with zipfile.ZipFile(archives[1]['file']) as jar:
        for anchor in added['source_evidence']:
            raw=jar.read(anchor['entry']);lines=raw.decode().splitlines()
            assert hashlib.sha256(raw).hexdigest()==anchor['source_hash']
            assert '\n'.join(lines[anchor['start_line']-1:anchor['end_line']])==anchor['source']
    declaration=package['declaration'];assert sha(declaration['file'])==declaration['sha256']
    source=Path(declaration['file']).parent
    outcome=load(job/'outcome.json');assert tree_hash(source)==outcome['static']['source_tree_sha256']
    assert sha(outcome['static']['graph'])==outcome['static']['graph_sha256']
    for directory,manifest in [('e1-online-01','execution.sha256'),('e1-d-retry-01','execution.sha256'),('e1-offline-audit-02','audit.sha256')]:
        checks[directory]=verify(e1/directory/manifest,e1/directory)
    # Comparison metadata only. C/D manual request bodies are never opened/parsed.
    old_audit=load(e1/'e1-offline-audit-02/candidate-audit.json')
    comparisons=[r for r in old_audit['cases'] if r['arm'] in {'A','C','D'}]
    e1_journals=rows(e1/'e1-online-01/request-journal.jsonl')+rows(e1/'e1-d-retry-01/request-journal.jsonl')
    class PlannedPolicy:
        system_prompt=module.PROMPTS['reasoning']
        max_output_tokens=4096
    reserve,method=request_reserve(context,PlannedPolicy())
    prefix_seconds=sum(r['duration_s'] for r in responses[:17])
    assert reserve==plan['admission_estimate']==17654 and reserve<=40000
    assert 17+1<=28 and 163311+40000<=300000 and prefix_seconds+120<=1200
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    sealed=out/'sealed-input';sealed.mkdir()
    for src,name in [(body_path,'request.json'),(plan_path,'plan.json'),(packages_path,'automatic-contracts.json')]:
        shutil.copyfile(src,sealed/name)
    write(out/'E1-comparison.json',{'audit_sha256':sha(e1/'e1-offline-audit-02/candidate-audit.json'),
          'cases':comparisons,'request_journals':e1_journals,'manual_request_bodies_read':False})
    proof={'status':'PREPARED_ONLY','checks':checks,'body_sha256':BODY_SHA,'endpoint':ENDPOINT,'model':MODEL,
           'source':str(source),'source_tree_sha256':tree_hash(source),'pinned_A1':str(pinned),
           'system_prompt_sha256':hashlib.sha256(body['messages'][0]['content'].encode()).hexdigest(),
           'original_journal_sha256':sha(job/'request-journal.jsonl'),'prefix_request_keys':prefix_keys,
           'prefix_requests':17,'prefix_tokens':163311,'prefix_seconds':prefix_seconds,
           'admission_estimate':reserve,'estimate_method':method,'timeout_seconds':120,
           'original_named_SHA256SUMS_present':False,
           'checksum_basis':'Existing hash-pinned detector and implementation manifests; SHA256SUMS is newly generated in this audit only.',
           'authorized_scope_basis':'Current task explicitly instructs execution of the already sealed E4 experiment and allows one new model request under the stated caps. Previous B1/E1 permissions are not reused.',
           'execution_requires_explicit_flag':True,'new_requests':0,'new_tokens':0,'E5':False}
    write(out/'preflight.json',proof)
    shutil.copyfile(Path(__file__),out/'executed-driver.py')
    (out/'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.relative_to(out).as_posix()}\n' for p in sorted(out.rglob('*')) if p.is_file()))
    print(json.dumps({k:v for k,v in proof.items() if k!='prefix_request_keys'}))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


def execute(out,credential_file):
    verify(out/'SHA256SUMS',out)
    assert sha(Path(__file__))==sha(out/'executed-driver.py')
    proof=load(out/'preflight.json');body=(out/'sealed-input/request.json').read_bytes()
    assert sha(out/'sealed-input/request.json')==BODY_SHA and proof['endpoint']==ENDPOINT
    from dotenv import dotenv_values
    key=os.environ.get('OPENLUX_API_KEY') or dotenv_values(credential_file).get('OPENLUX_API_KEY')
    if not key:raise ValueError('Configured credential unavailable')
    run=out/'execution';run.mkdir(mode=0o700,exist_ok=False)
    journal=run/'request-journal.jsonl'
    record={'body_sha256':BODY_SHA,'model':MODEL,'endpoint':ENDPOINT,'max_new_requests':1,
            'max_tokens':40000,'max_completion_tokens':4096,'timeout_seconds':120,'retries':0,
            'authorization_basis':proof['authorized_scope_basis'],'driver_sha256':sha(Path(__file__))}
    write(run/'admission.json',record)
    request=Request(ENDPOINT,data=body,method='POST',headers={'Content-Type':'application/json','Authorization':'Bearer '+key})
    append(journal,{'event':'request_started','unix_time':time.time(),**record})
    started=time.monotonic()
    result={'new_requests':1,'new_model_tokens':None,'charged_or_reserved_tokens':40000,'tools_dispatched':0,
            'status':'PROVIDER_FAILURE','body_sha256':BODY_SHA,'retry':False}
    try:
        with build_opener(NoRedirect).open(request,timeout=120) as reply:
            raw=reply.read(256*1024+1);status=reply.status
        (run/'provider-response.json').write_bytes(raw)
        result.update(status='RESPONSE_PROTOCOL_ERROR',http_status=status,response_sha256=sha(run/'provider-response.json'))
        response=json.loads(raw)
        usage=response['usage'];total=usage['total_tokens']
        assert type(total) is int and total>=0
        result.update(new_model_tokens=total,charged_or_reserved_tokens=total,usage=usage)
        assert len(raw)<=256*1024 and response['model']==MODEL
        choice=response['choices'][0];content=choice['message']['content']
        decoded=json.loads(content)
        assert isinstance(decoded,dict) and all(isinstance(decoded.get(k,[]),list) for k in ('candidates','requests','leads'))
        result.update(status='COMPLETED',finish_reason=choice.get('finish_reason'),model=response['model'],
                      logical_requests=18,logical_tokens=163311+total)
        if total>40000 or usage.get('completion_tokens',0)>4096:
            result['status']='REPORTED_USAGE_LIMIT_EXCEEDED'
    except (HTTPError,URLError,OSError,ValueError,AssertionError,KeyError,IndexError,TypeError) as error:
        result.update(error_type=type(error).__name__,http_status=getattr(error,'code',result.get('http_status')))
        if isinstance(error,HTTPError):error.close()
    result['duration_s']=round(time.monotonic()-started,3)
    append(journal,{'event':'response_or_stop',**result})
    write(run/'execution.json',result)
    (run/'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.name}\n' for p in sorted(run.iterdir()) if p.is_file()))
    print(json.dumps(result))


def audit(base,out):
    verify(out/'SHA256SUMS',out);verify(out/'execution/SHA256SUMS',out/'execution')
    run=load(out/'execution/execution.json')
    if run['status']!='COMPLETED':
        write(out/'candidate-audit.json',{'status':'NOT_AUDITED_PROVIDER_STOP','execution':run,'tools_dispatched':0});return
    parent=base/'agentic-path-builder-20261109';history=parent/'fasttrack-a1-12-20261110/run-01'
    job=history/'experiment/runs/case_k';trace=rows(job/'attempt-0001/trace.jsonl')
    assert sha(job/'attempt-0001/trace.jsonl')==TRACE_SHA
    proof=load(out/'preflight.json');outcome=load(job/'outcome.json')
    from java_vuln_research.work1_agent.fasttrack import build_runner
    from java_vuln_research.work1_agent.dag_harness import AgentTeam
    from agentic_detection.validate import tree_hash
    assert tree_hash(Path(proof['source']))==proof['source_tree_sha256']
    evidence={r['evidence_id']:{k:v for k,v in r.items() if k!='event'} for r in trace[:71] if r['event']=='source_read'}
    prior={r['candidate']['candidate_path_id']:r['candidate'] for r in trace[:71] if r['event']=='candidate_submitted'}
    response=load(out/'execution/provider-response.json');model=json.loads(response['choices'][0]['message']['content'])
    directory=out/'candidate-check';directory.mkdir()
    def forbidden(_):raise AssertionError('Offline candidate checks cannot call a model')
    runner=build_runner(Path(proof['source']),directory,AgentTeam(forbidden,forbidden,forbidden),strategy='A1',
        r12_implementation=Path(proof['pinned_A1']),static_graph=Path(outcome['static']['graph']),static_report=Path(outcome['native']['report']))
    runner.activate_reads();runner.evidence=dict(evidence);runner.candidates=dict(prior)
    validations=[]
    try:
        for draft in model.get('candidates',[])[:3]:
            try:
                before=set(runner.candidates);identity=runner.candidate(draft)
                validations.append({'candidate_path_id':identity,'state':'CAPPED' if identity is None else 'DUPLICATE' if identity in before else 'ACCEPTED_UNCONFIRMED'})
            except (ValueError,TypeError,KeyError,AttributeError) as error:
                validations.append({'state':'REJECTED_BY_A1_PROTOCOL','reason':str(error)})
    finally:runner.trace.close()
    write(out/'candidate-audit.json',{'status':'AUDITED','prior_candidate_ids':sorted(prior),'prior_source_windows':len(evidence),
        'draft_count':len(model.get('candidates',[])),'candidate_validation':validations,
        'not_processed_beyond_original_three_draft_limit':max(0,len(model.get('candidates',[]))-3),
        'new_candidates':[c for key,c in runner.candidates.items() if key not in prior],
        'disposition':model.get('disposition'),'proposed_requests':model.get('requests',[]),'proposed_leads':model.get('leads',[]),
        'tools_dispatched':0,'new_model_requests':0,'checker_module':str(sys.modules[build_runner.__module__].__file__),
        'semantic_status':'UNCONFIRMED; protocol acceptance does not verify propagation, attacker control or a production consumer.'})
    print(json.dumps(load(out/'candidate-audit.json')))


def main():
    p=argparse.ArgumentParser();p.add_argument('phase',choices=['preflight','execute','audit'])
    p.add_argument('--base',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--credential-file',type=Path);p.add_argument('--authorize-current-task-single-request',action='store_true')
    args=p.parse_args()
    pinned=args.base/'agentic-path-builder-20261109/fasttrack-20261109/comparison-02/code'
    sys.path[:0]=[str(pinned/'src'),str(pinned/'reproduction')]
    if args.phase=='preflight':preflight(args.base,args.output)
    elif args.phase=='execute':
        if not args.authorize_current_task_single_request or args.credential_file is None:
            raise ValueError('PREPARED_ONLY: explicit current-task authorization flag and configured credential path required')
        execute(args.output,args.credential_file)
    else:audit(args.base,args.output)


if __name__=='__main__':main()
