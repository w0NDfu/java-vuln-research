"""Offline replay of already sealed request bodies using a no-network policy."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import time

lab = Path('/home/dcj/java_vuln_work1/vecho-reproduction')
parent = lab/'agentic-path-builder-20261109'
base = parent/'a1-cross-resource-v4-20261112'
audit = lab/'tmp/codeql-evidence-audit-20261112-01'
out = Path(sys.argv[1])
out.mkdir(exist_ok=False)
sys.path.insert(0,str(base/'src'))
import java_vuln_research.work1_agent as package
package.__path__.insert(0,str(Path(__file__).resolve().parent))
from java_vuln_research.work1_agent.a1_ceg import build_ceg_runner
from java_vuln_research.work1_agent.codeql_evidence import MAX_FACTS, MAX_FACT_BYTES, fact_reference, sha, verify_fact_refs
from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.harness import ModelTurn
from java_vuln_research.work1_agent.proposal.model import canonical_json

manifest = audit/'inventory.json'
manifest_hash = '70165ae7b48fc6ff419eab4d4f59921c2ad30bb36a0573c2cb19b406b4d83153'
assert sha(manifest)==manifest_hash
assert sha(audit/'focus-request-audit.json')=='51c38b3108282a2b388e316974b26dd4e9b31bc36b8ba94afe886495a5084a6b'
data = json.loads(manifest.read_bytes())['projects']
traces = {r['label']:r for r in json.loads((audit/'focus-request-audit.json').read_bytes())}
native = json.loads((audit/'native-facts.json').read_bytes())
assert sha(audit/'native-facts.json')=='01b98b35b1c37915ed31b43a6121db4874cb177fbd4d688198f5f244ee7fa7ca'
try:
    import tiktoken
    import requests
    remote_get = requests.get
    def no_download(*_a,**_kw):
        raise OSError('Offline tokenizer cache only.')
    requests.get = no_download
    try:
        tokenizer = tiktoken.get_encoding('o200k_base')
    finally:
        requests.get = remote_get
except (ImportError,OSError,ValueError):
    tokenizer = None


def write(name, payload):
    (out/name).write_text(json.dumps(payload,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')


examples, stats, checks = {}, [], {}
for sample,label in [('pool_0003','pool_0003-interface-only'),('pool_0077','J-frozen-FastTrack-A1')]:
    t = traces[label]
    trace_file = Path(t['trace']['file'])
    assert sha(trace_file)==t['trace']['sha256']
    trace = [json.loads(line) for line in trace_file.read_bytes().splitlines()]
    first_by_focus = {}
    for row in t['request_evidence']:
        first_by_focus.setdefault(row['focus'],row)
    common = data[sample]
    inputs = {k:Path(common[v]['file']) for k,v in (('static_graph','graph_csv'),('static_report','native_report'))}
    inputs.update(r12_implementation=base/'frozen-r12-benchmark.py')
    captures = {False:[],True:[]}
    runners = {}
    inventory_hashes = []
    load_times = []
    for enabled in (False,True):
        directory = out/f'{sample}-{enabled}'
        directory.mkdir()
        def fake(context, bucket=captures[enabled]):
            bucket.append(deepcopy(context))
            return ModelTurn('{"candidates":[],"requests":[],"leads":[],"disposition":"offline receipt"}',{})
        team = AgentTeam(fake,fake,fake)
        started = time.monotonic()
        runner,provider = build_ceg_runner(common['source_root'],directory,team,enabled=enabled,
                                           manifest=manifest,manifest_sha256=manifest_hash,sample=sample,**inputs)
        load_times.append(round(time.monotonic()-started,3))
        inventory,_,_ = runner.inventory()
        inventory_hashes.append(canonical_json(inventory))
        runner.activate_reads()
        runners[enabled] = (runner,provider)
    assert inventory_hashes[0]==inventory_hashes[1]
    off,on = (runners[k][0] for k in (False,True))
    provider = runners[True][1]
    for key,row in first_by_focus.items():
        archived = trace[row['trace_line']-1]['context']
        off.ask('reasoning',deepcopy(archived))
        on.ask('reasoning',deepcopy(archived))
        actual = captures[True][-1]
        assert canonical_json(captures[False][-1])==canonical_json(archived)
        assert {k:v for k,v in actual.items() if k not in {'codeql_facts','codeql_fact_instructions'}}==archived
        facts,pack = provider.pack(key,archived['source_evidence'],on.methods)
        assert facts==actual['codeql_facts']
        assert len(facts)<=MAX_FACTS and len(canonical_json(facts).encode())==pack['utf8_bytes']<=MAX_FACT_BYTES
        assert pack['eligible']==pack['selected']+pack['truncated_count']+pack['truncated_bytes']
        for fact in facts:
            assert {'file','line','column'}<=fact['from'].keys() and {'file','line','column'}<=fact['to'].keys()
            assert fact['database']['table_sha256']==common['database_table_fingerprint']['tree_sha256']
            assert fact['unknown'] and fact['query']['sha256'] and fact['artifact']['sha256']
            if fact['type']=='NATIVE_TAINT_PATH':
                i = fact['origin']
                result = next(a for a in native[sample] if a['run']==i['run'] and a['result']==i['result'])
                path = next(a for a in result['flows'] if a['code_flow']==i['code_flow']
                            and a['thread_flow']==i['thread_flow'])
                assert fact['query']['rule_id']==result['rule_id']
                for actual_point,expected in ((fact['from'],path['nodes'][0]),(fact['to'],path['nodes'][-1])):
                    assert {k:actual_point[k] for k in ('file','line','column')}=={
                        k:expected['location'][k] for k in ('file','line','column')}
                examples.setdefault('pool_0003_native_path',dict(trace_line=row['trace_line'],focus=key,fact=fact))
            if sample=='pool_0077' and fact['type']=='CODEQL_DIRECT_CALL' and fact['origin']['csv_record']==36101:
                assert fact['from']['line']==114 and fact['from']['column']==51
                assert fact['to']['line']==25 and fact['to']['column']==45
                examples['J_direct_call'] = dict(trace_line=row['trace_line'],focus=key,fact=fact)
        before = json.dumps(archived,ensure_ascii=False)
        after = json.dumps(actual,ensure_ascii=False)
        measurement = {'extra_user_message_utf8_bytes':len(after.encode())-len(before.encode())}
        if tokenizer:
            measurement['extra_local_o200k_tokens'] = (
                len(tokenizer.encode(after,disallowed_special=()))-len(tokenizer.encode(before,disallowed_special=())))
        stats.append(dict(sample=sample,focus=key,trace_line=row['trace_line'],**pack,**measurement))
    assert provider.stats['csv_reads']==provider.stats['sarif_reads']==1
    assert provider.stats['focus_cache_hits']>=len(first_by_focus)
    checks[sample] = {'frozen_reasoning_inputs_equal_with_ceg_off':len(first_by_focus),
                      'discovery_inventory_equal_between_arms':True,'provider_stats':provider.stats,
                      'baseline_setup_seconds':load_times[0],'ceg_setup_seconds':load_times[1]}
    for runner,_ in runners.values():
        runner.trace.close()

assert set(examples)=={'pool_0003_native_path','J_direct_call'}
for key,value in examples.items():
    fact = value['fact']
    ref = fact_reference(fact)
    active = {fact['fact_id']:fact}
    assert verify_fact_refs([ref],active)==[ref]
    errors = {}
    for name,invalid in [('wrong_id',{**ref,'fact_id':'unknown'}),
                         ('wrong_type',{**ref,'type':'CODEQL_CFG'}),
                         ('wrong_coordinate',{**ref,'to':{**ref['to'],'column':ref['to']['column']+1}}),
                         ('wrong_artifact',{**ref,'artifact_sha256':'0'*64})]:
        try:
            verify_fact_refs([invalid],active)
        except ValueError as exc:
            errors[name] = str(exc)
        else:
            raise AssertionError(name)
    checks[key+'_reference_validation'] = {'valid_accepted':True,'invalid_rejected':errors}
write('examples.json',examples)
write('focus-costs.json',{'fact_count_limit':MAX_FACTS,'fact_utf8_limit':MAX_FACT_BYTES,
                        'local_tokenizer':'o200k_base' if tokenizer else None,'focuses':stats})
write('acceptance.json',{'real_model_requests':0,'checks':checks})
print(json.dumps({'real_model_requests':0,'focuses':len(stats),'examples':list(examples),'checks':checks}))
