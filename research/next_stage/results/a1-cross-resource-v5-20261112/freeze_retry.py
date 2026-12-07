"""Bind the repaired entry to the identical cohort and prove the first call is reachable offline."""
import hashlib
import json
import os
from pathlib import Path
import sys
from zipfile import ZipFile

lab = Path('/home/dcj/java_vuln_work1/vecho-reproduction')
parent = lab/'agentic-path-builder-20261109'
old = parent/'a1-cross-resource-v4-20261112'
new = parent/'a1-cross-resource-v5-20261112'
new.mkdir(exist_ok=False)
archive = Path(sys.argv[1])
assert hashlib.sha256(archive.read_bytes()).hexdigest()==sys.argv[2]
with ZipFile(archive) as bundle:
    assert all((new/name).resolve().is_relative_to(new) for name in bundle.namelist())
    bundle.extractall(new)
sys.path.insert(0,str(new/'src'))
from java_vuln_research.work1_agent import a1_resource_experiment as exp
from java_vuln_research.work1_agent.harness import ModelTurn
from java_vuln_research.work1_agent.fasttrack_supplement import sha
from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded

assert sha(old/'pair.json')=='8b3f2ef67f5e18e6ad1c067886373ad6f5fac85451ecff7df6fe03b7424f5f3f'
old_pair = json.loads((old/'pair.json').read_bytes())
old_protocol = json.loads((old/'protocol.json').read_bytes())
new_protocol = json.loads((new/'protocol.json').read_bytes())
assert {k:v for k,v in old_protocol.items() if k not in ('config','runtime_code_sha256')} == {
    k:v for k,v in new_protocol.items() if k not in ('config','runtime_code_sha256')}
plan = new/'pair.json'
pair_hash = exp.freeze_pair(new/'protocol.json',plan,implementation=new/'frozen-r12-benchmark.py',
    roster=json.loads((new/'roster.json').read_bytes()),scorer=old_pair['scorer']['reference'],
    scorer_adapter=new/'scorer_conformance.py')
pair = json.loads(plan.read_bytes())
assert pair['samples']==old_pair['samples'] and pair['sample_order']==old_pair['sample_order']
assert pair['scorer']['adapter_sha256']==old_pair['scorer']['adapter_sha256']

import httpx
import openai
calls = []
class OfflinePolicy:
    def __init__(self, endpoint, model, key, *, system_prompt, max_output_tokens, **kwargs):
        self.endpoint,self.model,self.system_prompt,self.max_output_tokens = endpoint,model,system_prompt,max_output_tokens

    def __call__(self, context):
        calls.append(context['role'])
        raise BudgetExceeded('Offline stand-in reached after frozen entry initialization.')

exp.OpenLuxChatPolicy = OfflinePolicy
os.environ['OPENLUX_API_KEY'] = 'offline-stand-in'

results = {}
for sample in ['J-0077']:
    output = new/'offline-path-check'/sample
    before = len(calls)
    status = exp.run_arm(plan,pair_hash,sample,'interface_only',output)
    assert calls[before:]==['discovery'] and status=='COMPLETE', sample
    graph = json.loads((output/'run.json').read_bytes())['codeql_graph']
    original = pair['samples'][sample]['bindings']['static_graph_sha256']
    assert graph['sha256']==original and graph['rows']==graph['mapped']+graph['unmapped'], sample
    if sample=='pool_0003':
        previous = old/'batch-02/detection/pool_0003/interface_only/run.json'
        assert graph==json.loads(previous.read_bytes())['codeql_graph']
    results[sample] = graph
    print(json.dumps({'sample':sample,'graph':graph}),flush=True)
(new/'PAIR_SHA256').write_text(pair_hash+'  pair.json\n',encoding='utf-8')
receipt = {'pair_hash':pair_hash,'offline_entry_reached':'discovery','real_model_requests':0,'graphs':results}
(new/'offline-smoke.json').write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'pair_hash':pair_hash,'real_model_requests':0,'verified_samples':list(results)}),flush=True)
