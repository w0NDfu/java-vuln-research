"""Execute the already frozen pair on the lab host in its fixed sample order."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time


ORDER = ('pool_0003','pool_0019','pool_0026','pool_0030','J-0077')
ARMS = ('interface_only','automatic_resources')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, data):
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    temp.replace(path)


def rows(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def batch(root, output, credential_file, pair_sha256):
    pair_file = root/'pair.json'
    if digest(pair_file)!=pair_sha256:
        raise ValueError('Frozen pair hash mismatch.')
    pair = json.loads(pair_file.read_bytes())
    if tuple(pair['sample_order'])!=ORDER:
        raise ValueError('Frozen sample order mismatch.')
    env = dict(os.environ, PYTHONPATH=str(root/'src'), PYTHONDONTWRITEBYTECODE='1')
    if not env.get('OPENLUX_API_KEY'):
        from dotenv import dotenv_values
        key = dotenv_values(credential_file).get('OPENLUX_API_KEY')
        if not key:
            raise ValueError('Existing OpenLux credential unavailable.')
        env['OPENLUX_API_KEY'] = key
    previous = root.parent/'a1-cross-resource-v4-20261112/batch-03/batch-status.json'
    while json.loads(previous.read_bytes())['status']=='RUNNING':
        time.sleep(10)
    assert json.loads(previous.read_bytes())['status']=='DETECTION_CLOSED'
    output.mkdir(exist_ok=False)
    completed, halted, started = [], None, time.time()
    state = output/'batch-status.json'
    work = [('J-0077',arm) for arm in ARMS]
    for sample,arm in work:
        if digest(pair_file)!=pair_sha256:
            halted = 'PAIR_INTEGRITY_FAILURE'
            break
        relative = f'{sample}/{arm}'
        directory = output/'detection'/relative
        log = output/'logs'/(sample+'-'+arm+'.log')
        log.parent.mkdir(parents=True,exist_ok=True)
        write(state,{'status':'RUNNING','pair_sha256':pair_sha256,'started_at':started,
                     'active':{'sample':sample,'arm':arm},'completed':completed})
        command = [sys.executable,'-B','-m','java_vuln_research.work1_agent.a1_resource_experiment',
                   'run-arm','--plan',str(pair_file),'--pair-sha256',pair_sha256,
                   '--sample',sample,'--arm',arm,'--output',str(directory)]
        with log.open('xb') as stream:
            result = subprocess.run(command,cwd=root,env=env,stdout=stream,stderr=subprocess.STDOUT,check=False)
        receipt = directory/'finished.json'
        finish = json.loads(receipt.read_bytes()) if receipt.exists() else {}
        trace = rows(directory/'trace.jsonl')
        # Read only runner-generated failure fields, never classify based on model prose.
        errors = [r.get('error','') for r in trace if r.get('event')=='model_error']
        import re
        auth = any(re.search(r'"http_status"\s*:\s*(401|403)\b',s) for s in errors)
        seal = directory/'SHA256SUMS'
        intact = False
        if seal.exists():
            lines = seal.read_text(encoding='utf-8').splitlines()
            intact = bool(lines) and all((directory/file).resolve().is_relative_to(directory.resolve())
                and (directory/file).is_file() and digest(directory/file)==sha
                for sha,file in (line.split('  ',1) for line in lines))
        record = {'sample':sample,'arm':arm,'exit_code':result.returncode,
                  'status':finish.get('status','FAILED_NO_RECEIPT'),'sealed':intact,
                  'ledger':finish.get('ledger',{}),'elapsed_seconds':finish.get('elapsed_seconds')}
        if auth:
            halted = 'PROVIDER_AUTHORIZATION_FAILURE'
        elif not intact or not finish.get('inputs_unchanged'):
            halted = 'INPUT_OR_OUTPUT_INTEGRITY_FAILURE'
        elif finish.get('status')=='FAILED' and not finish.get('ledger',{}).get('physical_requests'):
            halted = 'SHARED_STARTUP_FAILURE'
        elif finish.get('error')=='RuntimeError':
            halted = 'RUNTIME_INTEGRITY_FAILURE'
        elif finish.get('ledger',{}).get('physical_requests',0)>28:
            halted = 'REQUEST_BUDGET_FAILURE'
        if halted:
            record['batch_stop_reason'] = halted
        completed.append(record)
        write(state,{'status':'RUNNING','pair_sha256':pair_sha256,'started_at':started,
                     'active':None,'completed':completed})
        if halted:
            break
    write(state,{'status':'HALTED_INTEGRITY' if halted else 'DETECTION_CLOSED',
                 'pair_sha256':pair_sha256,'started_at':started,'closed_at':time.time(),
                 'reason':halted,'completed':completed,
                 'not_started':[dict(sample=s,arm=a) for s,a in work[len(completed):]] +
                               [dict(sample=s,arm=a) for s in ORDER[:-1] for a in ARMS]})


if __name__=='__main__':
    batch(*(Path(arg).resolve() for arg in sys.argv[1:4]), sys.argv[4])
