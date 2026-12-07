"""Two independent CodeQL-guided Focus runs over the frozen A1 and static inputs."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import execute
from java_vuln_research.work1_agent import a1_resource_evidence, candidate_capacity
from java_vuln_research.work1_agent.codeql_evidence import CodeQLEvidenceProvider, sha
from java_vuln_research.work1_agent.codeql_guided_focus import CodeQLGuidedFocus, AUTOMATIC_FACTS, PRIMARY, SECONDARY
from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.fasttrack import baseline, build_runner
from java_vuln_research.work1_agent.fasttrack_supplement import seal_files, verify_seal, write_json
from java_vuln_research.work1_agent.selective_ceg import token_estimate

ROOT = Path(__file__).resolve().parent
KEYS = ('pool_0003', 'pool_0077')
NEW_FILE = 'src/java_vuln_research/work1_agent/codeql_guided_focus.py'


def load(path):
    return json.loads(path.read_bytes())


def freeze(parent, audit_manifest):
    verify_seal(parent, 'SHA256SUMS')
    expected = '70165ae7b48fc6ff419eab4d4f59921c2ad30bb36a0573c2cb19b406b4d83153'
    if sha(audit_manifest) != expected:
        raise ValueError('Original static audit manifest changed.')
    cfg = load(parent/'config.json')
    old_runtime = load(parent/'runtime-files.json')
    for path, digest in old_runtime.items():
        if sha(ROOT/'runtime'/path) != digest:
            raise ValueError(f'Frozen A1 runtime changed: {path}')
    old_runtime[NEW_FILE] = sha(ROOT/'runtime'/NEW_FILE)
    write_json(ROOT/'runtime-files.json', old_runtime)
    audit, original = load(audit_manifest), load(parent/'codeql-evidence-manifest.json')
    assert audit['navigation_query']['sha256'] == original['navigation_query']['sha256']
    manifest = {'navigation_query': audit['navigation_query'], 'projects': {
        'pool_0003': audit['projects']['pool_0003'], 'pool_0077': original['projects']['pool_0077']}}
    write_json(ROOT/'codeql-evidence-manifest.json', manifest)
    (ROOT/'system-prompts.json').write_bytes((parent/'system-prompts.json').read_bytes())
    old_j = next(r for r in load(parent/'samples.json')['projects'] if r['pool_id']=='pool_0077')
    import csv
    lab = parent.parents[2]
    metadata = list(csv.DictReader((lab/'dataset/metadata/project_info.csv').open(encoding='utf-8-sig')))
    p3 = next(r for r in metadata if r['id']=='3')
    sample3 = {k:p3[k] for k in ('project_slug','github_url','github_tag','buggy_commit_id')}
    sample3.update(id=3,pool_id='pool_0003',split='pilot',source_tree_sha256=manifest['projects']['pool_0003']['source_tree_sha256'])
    sample_j = {**old_j,'split':'development'}
    # Scoring labels remain solely in the independent scorer's dataset.
    sample3.pop('cwe_id',None);sample_j.pop('cwe_id',None)
    write_json(ROOT/'samples.json',{'projects':[sample3,sample_j]})
    cfg.pop('recovery',None)
    cfg.pop('ceg_subbudget',None)
    cfg.update(method='A1-CodeQL-Guided-Focus',model='gpt-6-luna',parallelism=2,
        automatic_facts=AUTOMATIC_FACTS,primary=list(PRIMARY),secondary=list(SECONDARY),
        cfg_default=False,native_path='Whole original record; never omit intermediate positions',
        whole_fact_budget_failure='Skip whole automatic record with reason; leave on-demand available',
        foreground_budget='Shared global 300000; no additional phase token pool',
        verification_handoff='A protected Discovery or Reasoning protocol-correction stop hands off to original Verification',
        parent_sha256=sha(parent/'config.json'),experiment_sha256=sha(Path(__file__)))
    cfg['ceg_manifest']['sha256'] = sha(ROOT/'codeql-evidence-manifest.json')
    cfg['runtime_fingerprints']['sha256'] = sha(ROOT/'runtime-files.json')
    write_json(ROOT/'config.json',cfg)
    seal_files(ROOT,[ROOT/name for name in ('config.json','runtime-files.json','samples.json',
        'system-prompts.json','codeql-evidence-manifest.json','execute.py','experiment.py')],'SHA256SUMS')


class FocusGuard(execute.Guard):
    """Keep the shared journal and original review hold, with only the global token ceiling."""
    def __call__(self,context,*,reserve_verification,dry_run):
        role=context.get('role','reasoning')
        payload={'role':role,'task':'benchmark_'+role,'benchmark_first':True,**context}
        inputs,reserve,_=token_estimate(self.policies[role],payload,self.encoding)
        plain={k:v for k,v in payload.items() if not k.startswith('codeql_')}
        plain_inputs=token_estimate(self.policies[role],plain,self.encoding)[0]
        ceg=max(0,inputs-plain_inputs)
        held,slots,pending=self.verification_hold(payload) if reserve_verification else (0,0,0)
        reason=None
        if self.journal.requests+1+slots>self.journal.max_requests:
            reason='REQUEST_SLOTS_PROTECTED'
        elif self.journal.tokens+reserve+held>self.journal.max_tokens:
            reason='VERIFICATION_TOKENS_PROTECTED' if held else 'TOKEN_LIMIT'
        elif time.monotonic()>=self.deadline or (held and self.deadline-time.monotonic()<min(60*slots,180)):
            reason='RUN_TIME_PROTECTED'
        elif reserve_verification and self.runner.tool_calls>=self.runner.tool_limit:
            reason='TOOL_LIMIT'
        self.last_denial=reason
        self.last_reserve={'inputs_estimate':inputs,'reserve':reserve,'ceg_input_estimate':ceg,
            'ceg_reserve':ceg+math.ceil(ceg/5),'held_verification_tokens':held,
            'held_verification_slots':slots,'pending_candidates':pending}
        if reason and not dry_run:
            self.journal.append({'event':'not_admitted','role':role,'reason':reason,
                'charged_tokens':self.journal.tokens,**self.last_reserve})
        return reason is None


def run(sample,*,offline):
    verify_seal(ROOT,'SHA256SUMS')
    cfg=load(ROOT/'config.json');item=load(ROOT/'codeql-evidence-manifest.json')['projects'][sample]
    output=ROOT/('offline' if offline else 'runs')/sample
    output.mkdir(parents=True,exist_ok=False);(output/'messages').mkdir()
    budget=cfg['resource_budget_per_arm'];started=time.monotonic();deadline=started+budget['run_seconds']
    journal=execute.RequestJournal(output/'requests.jsonl',max_requests=28,max_tokens=300000,max_seconds=1200,
        binding=f'{sha(ROOT/"config.json")}:{sample}')
    prompts=load(ROOT/'system-prompts.json')
    key='' if offline else os.environ['OPENLUX_API_KEY']
    policies={role:execute.RecordedPolicy(cfg['endpoint'],cfg['model'],key,system_prompt=prompt,
        timeout=180.,max_output_tokens=4096,json_mode=True,archive=output/'messages')
        for role,prompt in prompts.items()}
    guard=FocusGuard(journal,policies,deadline)
    captures=[]

    def forbidden(_):
        raise AssertionError('Offline check cannot issue a model request.')

    def capture(context):
        captures.append(deepcopy(context))
        return execute.ModelTurn('{"candidates":[],"requests":[],"leads":[],"disposition":"offline fixture"}',{})

    def timeout(*_):
        raise TimeoutError('Global run deadline reached.')

    signal.signal(signal.SIGALRM,timeout);signal.alarm(1200)
    runner,service,result=None,None,{}
    status,error='PARTIAL',None
    try:
        execute.check_static(item)
        impl=Path(cfg['a1']['file'])
        if sha(impl)!=cfg['a1']['sha256']:raise ValueError('Frozen A1 implementation changed.')
        base=baseline(impl);assert a1_resource_evidence.prompts(base.PROMPTS)==prompts
        team=AgentTeam(capture,capture,capture) if offline else AgentTeam(**{
            role:guard.policy(policy) for role,policy in policies.items()})
        setup=cfg['a1_runner']
        runner=build_runner(item['source_root'],output,team,r12_implementation=impl,strategy='A1',
            static_graph=Path(item['graph_csv']['file']),static_report=Path(item['native_report']['file']),
            limits=base.BenchmarkLimits(max_candidates=None,per_cwe=None,**{
                k:setup[k] for k in ('max_focus','calls_per_focus','inventory_size','light_review')}),
            tool_limit=128,clip_source_windows=setup['clip_source_windows'],safe_read_repair=setup['safe_read_repair'],
            request_headroom=lambda:1 if service and service.exploration_closed else 28-journal.requests,
            token_headroom=lambda:max(0,300000-journal.tokens))
        guard.runner=runner
        candidate_capacity.install(runner)
        a1_resource_evidence.install(runner,automatic=False,physical_requests=lambda:journal.requests)
        manifest=ROOT/'codeql-evidence-manifest.json'
        provider=CodeQLEvidenceProvider(manifest,sha(manifest),sample,item['source_root'])
        service=CodeQLGuidedFocus(runner,provider,journal,guard);service.install()
        if not offline:
            result=runner.run()
            if result['stop_reason'] in ('GRAPH_COMPLETE','BENCHMARK_BUDGET_COMPLETE') and not result['protocol_failed_nodes']:
                status='COMPLETE'
        else:
            inventory=runner.inventory()[0]
            runner.activate_reads()
            provider._bind_methods(runner.methods)
            target_type='NATIVE_TAINT_PATH' if sample=='pool_0003' else 'CODEQL_DIRECT_CALL'
            record=next(r for r in provider._records if r.kind==target_type and
                any(provider._method_at(file,line) for file,line,column in r.locations))
            focus=next(provider._method_at(file,line) for file,line,column in record.locations
                       if provider._method_at(file,line))
            method=runner.methods[focus]
            proof=runner.read(focus)
            context={'focus':{'method_id':focus},'source_evidence':[proof],
                'evidence_catalog':[],'existing_candidates':[]}
            runner.ask('reasoning',context)
            facts=captures[-1]['codeql_facts']
            assert target_type in {f['type'] for f in facts} and len(facts)<=3
            assert all(f['type']!='CODEQL_CFG' and f.get('omitted_path_points',0)==0 for f in facts)
            assert all(f['fact_id'] in service.available for f in facts)
            result={'inventory_sha256':hashlib.sha256(json.dumps(inventory,sort_keys=True).encode()).hexdigest(),
                'focus':focus,'fact_types':[f['type'] for f in facts],
                'path_points':[len(f['path_points']) for f in facts if f['type']=='NATIVE_TAINT_PATH'],
                'model_input_fact_packet':captures[-1]}
            status='OFFLINE_CHECKED'
        execute.check_static(item)
    except TimeoutError:
        error='RUN_DEADLINE'
    except Exception as exc:
        error=type(exc).__name__;status='FAILED';raise
    finally:
        signal.alarm(0)
        if runner:runner.trace.close()
        incomplete=[i for i in runner.candidates if i not in runner.reviews] if runner else []
        write_json(output/'finished.json',{'sample':sample,'status':status,'error':error,
            'elapsed_seconds':time.monotonic()-started,'result':result,'ledger':execute.totals(journal.path),
            'verification_incomplete':len(incomplete),'selective_stats':service.stats if service else {},
            'fact_refs':service.refs if service else []})
        seal_files(output,[p for p in output.rglob('*') if p.is_file()],'SHA256SUMS')


def batch(*,offline):
    verify_seal(ROOT,'SHA256SUMS')
    for path,digest in load(ROOT/'runtime-files.json').items():
        if sha(ROOT/'runtime'/path)!=digest:raise ValueError('Frozen runtime changed.')
    if not offline:
        assert load(ROOT/'offline-summary.json')['checked']==2
        from dotenv import dotenv_values
        key=os.environ.get('OPENLUX_API_KEY') or dotenv_values(ROOT.parents[2]/'vEcho/.env')['OPENLUX_API_KEY']
        os.environ['OPENLUX_API_KEY']=key
    folder=ROOT/('offline' if offline else 'runs');folder.mkdir()

    def launch(sample):
        with (folder/f'{sample}.log').open('xb') as log:
            status=subprocess.call([sys.executable,'-B',__file__,'check' if offline else 'run',sample],
                stdout=log,stderr=subprocess.STDOUT)
        path=folder/sample
        verify_seal(path,'SHA256SUMS')
        row=load(path/'finished.json')
        print(sample,row['status'],status,flush=True)
        return row

    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(launch,KEYS))
    if offline:
        assert all(row['status']=='OFFLINE_CHECKED' for row in results)
        write_json(ROOT/'offline-summary.json',{'checked':2,'model_requests':0,'runs':results})
    else:
        write_json(ROOT/'batch-summary.json',{'runs':results,'planned':2,'scoring':'PENDING_OFFLINE'})
        seal_files(ROOT,[ROOT/'config.json',ROOT/'batch-summary.json'],'batch.sha256')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=('freeze','offline','start','check','run'))
    parser.add_argument('args',nargs='*')
    args=parser.parse_args()
    if args.mode=='freeze':freeze(*map(Path,args.args))
    elif args.mode in ('offline','start'):batch(offline=args.mode=='offline')
    else:run(args.args[0],offline=args.mode=='check')
