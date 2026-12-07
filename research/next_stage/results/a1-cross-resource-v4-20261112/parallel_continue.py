"""Take over a paused dispatcher, preserving its active arm and immutable inputs."""
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time


PAIR = '8b3f2ef67f5e18e6ad1c067886373ad6f5fac85451ecff7df6fe03b7424f5f3f'
SAMPLES = ('pool_0019','pool_0026','pool_0030','J-0077')
ARMS = ('interface_only','automatic_resources')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def write(path, payload):
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(payload,indent=2)+'\n',encoding='utf-8')
    temp.replace(path)


def command(pid):
    return Path(f'/proc/{pid}/cmdline').read_bytes().split(bytes([0]))


def process_state(pid):
    try:
        return Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()[0]
    except FileNotFoundError:
        return None


def receipt(directory, sample, arm, exit_code):
    seal = directory/'SHA256SUMS'
    intact = seal.is_file()
    if intact:
        for line in seal.read_text(encoding='utf-8').splitlines():
            digest,name = line.split('  ',1)
            path = directory/name
            intact = intact and path.resolve().is_relative_to(directory) and path.is_file() and sha(path)==digest
    finish_path = directory/'finished.json'
    finish = read(finish_path) if finish_path.is_file() else {}
    ledger = finish.get('ledger',{})
    status = finish.get('status','FAILED_NO_RECEIPT')
    trace = directory/'trace.jsonl'
    errors = []
    if trace.is_file():
        for line in trace.read_bytes().splitlines():
            row = json.loads(line)
            if row['event']=='model_error':
                errors.append(row.get('error',''))
    result = {'sample':sample,'arm':arm,'exit_code':exit_code if exit_code is not None else
              {'COMPLETE':0,'PARTIAL':2}.get(status,1),'status':status,'sealed':intact,
              'ledger':ledger,'elapsed_seconds':finish.get('elapsed_seconds')}
    if any(re.search(r'"http_status"\s*:\s*(401|403)\b',e) for e in errors):
        result['batch_stop_reason'] = 'PROVIDER_AUTHORIZATION_FAILURE'
    elif not intact or not finish.get('inputs_unchanged'):
        result['batch_stop_reason'] = 'INPUT_OR_OUTPUT_INTEGRITY_FAILURE'
    elif status=='FAILED' and not ledger.get('physical_requests'):
        result['batch_stop_reason'] = 'SHARED_STARTUP_FAILURE'
    elif finish.get('error')=='RuntimeError':
        result['batch_stop_reason'] = 'RUNTIME_INTEGRITY_FAILURE'
    elif ledger.get('physical_requests',0)>28:
        result['batch_stop_reason'] = 'REQUEST_BUDGET_FAILURE'
    return result


def run(root,batch,old_pid,adopted_pid):
    plan, state_file = root/'pair.json',batch/'batch-status.json'
    assert sha(plan)==PAIR
    plan_data, state = read(plan),read(state_file)
    assert plan_data['sample_order']==['pool_0003',*SAMPLES]
    assert state['status']=='RUNNING' and state['pair_sha256']==PAIR
    adopted = ('pool_0019','automatic_resources')
    assert state['active']==dict(zip(('sample','arm'),adopted))
    assert process_state(old_pid)=='T' and b'tmp/a1_resource_v4_incoming/continue_pair.py' in command(old_pid)
    if process_state(adopted_pid) not in (None,'Z'):
        args = command(adopted_pid)
        assert b'run-arm' in args and str(batch/'detection'/adopted[0]/adopted[1]).encode() in args
    work = [(sample,arm) for sample in SAMPLES for arm in ARMS]
    completed = state['completed']
    assert [(r['sample'],r['arm']) for r in completed]==[('pool_0019','interface_only')]
    env = dict(os.environ,PYTHONPATH=str(root/'src'),PYTHONDONTWRITEBYTECODE='1')
    if not env.get('OPENLUX_API_KEY'):
        from dotenv import dotenv_values
        key = dotenv_values(root.parents[1]/'vEcho/.env').get('OPENLUX_API_KEY')
        if not key:
            raise ValueError('Existing OpenLux credential unavailable.')
        env['OPENLUX_API_KEY'] = key
    pending = [(s,'interface_only') for s in SAMPLES[1:-1]]
    assert all(not (batch/'detection'/s/a).exists() for s,a in pending)
    # Only the dispatcher is stopped. Its adopted model process keeps its own deadline and output.
    os.kill(old_pid,signal.SIGKILL)
    active = {adopted:None}
    halted = None
    reused = [dict(sample='pool_0003',arm=a) for a in ARMS]

    def status(value):
        live = [dict(sample=s,arm=a) for s,a in active]
        write(state_file,{'status':value,'pair_sha256':PAIR,'started_at':state['started_at'],
                          'closed_at':time.time() if value!='RUNNING' else None,'reason':halted,
                          'active':live[0] if live else None,'active_parallel':live,
                          'completed':completed,'reused':reused,
                          'not_started':[dict(sample=s,arm=a) for s,a in work
                                         if (s,a) not in active and
                                         not any((r['sample'],r['arm'])==(s,a) for r in completed)]+reused})

    def launch(sample,arm):
        output = batch/'detection'/sample/arm
        log = batch/'logs'/f'{sample}-{arm}.log'
        assert not output.exists()
        args = [sys.executable,'-B','-m','java_vuln_research.work1_agent.a1_resource_experiment',
                'run-arm','--plan',str(plan),'--pair-sha256',PAIR,'--sample',sample,'--arm',arm,
                '--output',str(output)]
        with log.open('xb') as stream:
            return subprocess.Popen(args,cwd=root,env=env,stdout=stream,stderr=subprocess.STDOUT)

    j_started = False
    while True:
        if sha(plan)!=PAIR:
            halted = 'PAIR_INTEGRITY_FAILURE'
        for (sample,arm),proc in list(active.items()):
            code = proc.poll() if proc is not None else None
            done = code is not None if proc is not None else process_state(adopted_pid) in (None,'Z')
            if not done:
                continue
            row = receipt(batch/'detection'/sample/arm,sample,arm,code)
            completed.append(row)
            del active[(sample,arm)]
            halted = halted or row.get('batch_stop_reason')
            if arm==ARMS[0]:
                pending.insert(0,(sample,ARMS[1]))
        if not halted:
            if not active and not pending and not j_started:
                pending.append(('J-0077',ARMS[0]))
                j_started = True
            while pending and sum(p is not None for p in active.values())<2:
                sample,arm = pending.pop(0)
                active[(sample,arm)] = launch(sample,arm)
        if not active and (halted or (j_started and not pending)):
            break
        status('RUNNING')
        time.sleep(5)
    status('HALTED_INTEGRITY' if halted else 'DETECTION_CLOSED')


if __name__=='__main__':
    run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve(),int(sys.argv[3]),int(sys.argv[4]))
