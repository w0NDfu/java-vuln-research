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
    prior = root.parent/'a1-cross-resource-v3-20261111'
    old_pair = json.loads((prior/'pair.json').read_bytes())
    old_protocol = json.loads((prior/'protocol.json').read_bytes())
    protocol = json.loads((root/'protocol.json').read_bytes())
    assert digest(prior/'pair.json')=='38ef68a3c329e8b56eee56de98150fb479393ea6dd8801e8e7941b180ae25cfc'
    assert pair['samples']==old_pair['samples'] and pair['sample_order']==old_pair['sample_order']
    assert {k:v for k,v in protocol.items() if k!='runtime_code_sha256'} == {
        k:v for k,v in old_protocol.items() if k!='runtime_code_sha256'}
    before = prior/'batch-02'
    previous = json.loads((before/'batch-status.json').read_bytes())
    for arm in ARMS:
        match = next(x for x in previous['completed'] if x['sample']==ORDER[0] and x['arm']==arm)
        assert match['status']=='COMPLETE' and match['sealed']
        directory = before/'detection'/ORDER[0]/arm
        for line in (directory/'SHA256SUMS').read_text(encoding='utf-8').splitlines():
            expected, name = line.split('  ',1)
            target = directory/name
            assert target.resolve().is_relative_to(directory) and digest(target)==expected
    assert next(x for x in previous['completed'] if x['sample']==ORDER[1])['ledger']['physical_requests']==0
    env = dict(os.environ, PYTHONPATH=str(root/'src'), PYTHONDONTWRITEBYTECODE='1')
    if not env.get('OPENLUX_API_KEY'):
        from dotenv import dotenv_values
        key = dotenv_values(credential_file).get('OPENLUX_API_KEY')
        if not key:
            raise ValueError('Existing OpenLux credential unavailable.')
        env['OPENLUX_API_KEY'] = key
    output.mkdir(exist_ok=False)
    completed, halted, started = [], None, time.time()
    state = output/'batch-status.json'
    work = [(sample,arm) for sample in ORDER[1:] for arm in ARMS]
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
                 'reused':[dict(sample=ORDER[0],arm=a) for a in ARMS],
                 'not_started':[dict(sample=s,arm=a) for s,a in work[len(completed):]] +
                               [dict(sample=ORDER[0],arm=a) for a in ARMS]})


if __name__=='__main__':
    batch(*(Path(arg).resolve() for arg in sys.argv[1:4]), sys.argv[4])
