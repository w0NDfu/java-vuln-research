"""Freeze a shared A1 protocol and run one explicitly selected arm."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import time

from . import resource_references as resources
from .a1_resource_evidence import install, prompts
from .dag_harness import AgentTeam
from .experiment_policy import BudgetExceeded, RequestJournal
from .fasttrack import baseline, build_runner
from .fasttrack_supplement import journal_totals, request_key, seal_files, sha, write_json
from .harness import PolicyError
from .run_harness import OPENLUX_ENDPOINT, OpenLuxChatPolicy


CONFIG = {
    'model': 'gpt-6.1-sol', 'endpoint': OPENLUX_ENDPOINT, 'json_mode': True,
    'max_requests': 28, 'max_tokens': 300_000, 'max_seconds': 1200, 'max_tools': 128,
    'completion_tokens': 4096, 'read_timeout': 180, 'connect_timeout': 15,
    'write_timeout': 30, 'pool_timeout': 15, 'transport_retries': 1,
    'retry_trigger': 'OpenLux APITimeoutError caused by ReadTimeout only',
    'max_focus': 12, 'calls_per_focus': 2, 'max_candidates': None, 'per_cwe': None,
    'inventory_size': 360, 'light_review': True, 'clip_source_windows': True,
    'resource_limits': {'max_windows':resources.MAX_WINDOWS, 'package_bytes':resources.MAX_PACKAGE_BYTES,
                        'max_window_bytes':resources.MAX_WINDOW_BYTES,
                        'max_window_lines':resources.MAX_WINDOW_LINES,
                        'max_mapper_files':resources.MAX_MAPPER_FILES, 'max_file_bytes':resources.MAX_FILE_BYTES,
                        'max_relations':resources.MAX_RELATIONS},
}
ARMS = {'interface_only': False, 'automatic_resources': True}
IRIS_SHA256 = '9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404'


def fingerprint(files, root):
    digest = hashlib.sha256()
    for file in sorted(files,key=lambda p:p.relative_to(root).as_posix()):
        if file.resolve() != file:
            raise ValueError(f'Input contains a linked file: {file.relative_to(root)}')
        name = file.relative_to(root).as_posix().encode()
        digest.update(name + b'\0' + bytes.fromhex(sha(file)))
    return digest.hexdigest()


def protocol(implementation):
    package = Path(__file__).resolve().parents[2]
    code = [p for p in package.rglob('*.py') if p.is_file()]
    return {'config':CONFIG,'arms':ARMS,'runtime_code_sha256':fingerprint(code,package),
            'a1_sha256':sha(implementation),'prompts':prompts(baseline(implementation).PROMPTS),
            'objective':'Whether automatic resource evidence improves detection for Java focuses already reached by A1.',
            'comparison':'Same mixed interface, uncapped candidate admission, budgets, A1 review and original IRIS scoring. Automatic resource collection is the only arm setting.',
            'reference_scope':'Static file references do not establish field propagation. Acquiring a script does not establish acquisition of a dangerous consumer.',
            'scoring':{'reference_sha256':IRIS_SHA256,'subset':'benchmark-candidates.jsonl',
                       'adapter':'existing agentic_detection.scorer_conformance.to_sarif and declaration_ranges',
                       'phase':'Offline after sealing. Incomplete runs are not scored. Keep development samples separate.',
                       'metrics':'Original IRIS path, method detection, FDR and F1 semantics.'}}


def bindings(inputs):
    root = Path(inputs['repository'])
    if not root.is_dir():
        raise ValueError('Repository must be a frozen source directory.')
    files = [f for f in root.rglob('*') if f.is_file() and (
        f.suffix=='.java' or (
            '/src/main/resources/' in '/'+f.relative_to(root).as_posix()
            and f.suffix in resources.RESOURCE_SUFFIXES | {'.properties'}))]
    if not any(f.suffix=='.java' for f in files):
        raise ValueError('No Java source found in the supplied repository.')
    return {'source_sha256':fingerprint(files,root),
            **{k+'_sha256':sha(v) for k,v in inputs.items() if k!='repository'}}


def checked_protocol(path, implementation):
    frozen = json.loads(path.read_bytes())
    if frozen != protocol(implementation):
        raise ValueError('Frozen protocol differs from the current interface, code or settings.')
    return frozen


def freeze_pair(protocol_path, plan, *, implementation, roster, scorer, scorer_adapter):
    implementation = Path(implementation).resolve()
    checked_protocol(protocol_path,implementation)
    scorer, scorer_adapter = Path(scorer).resolve(),Path(scorer_adapter).resolve()
    if sha(scorer)!=IRIS_SHA256:
        raise ValueError('Original IRIS reference hash mismatch.')
    if not isinstance(roster,list) or not roster:
        raise ValueError('A nonempty fixed sample roster is required.')
    samples, bound_inputs = {}, set()
    for sample in roster:
        if not isinstance(sample,dict) or set(sample)!={
                'sample','split','repository','static_report','static_graph'}:
            raise ValueError('Each roster row needs sample, split, repository, static_report and static_graph.')
        identity, split = sample['sample'],sample['split']
        if (not isinstance(identity,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]*',identity)
                or identity in samples or split not in ('development','comparison')):
            raise ValueError('Unique sample IDs and an explicit split are required.')
        inputs = {k:str(Path(sample[k]).resolve()) for k in ('repository','static_report','static_graph')}
        if plan.resolve().is_relative_to(Path(inputs['repository'])):
            raise ValueError('Pair manifest must be outside model-visible source.')
        if inputs['repository'] in bound_inputs:
            raise ValueError('The same source directory cannot be counted as multiple samples.')
        bound_inputs.add(inputs['repository'])
        samples[identity] = {'split':split,'inputs':inputs,'bindings':bindings(inputs)}
    if not any(s['split']=='comparison' for s in samples.values()):
        raise ValueError('At least one comparison sample must be fixed alongside any development samples.')
    pair = {'protocol':str(protocol_path.resolve()),'protocol_sha256':sha(protocol_path),
            'implementation':str(implementation),'a1_sha256':sha(implementation),
            'sample_order':list(samples),'samples':samples,
            'scorer':{'reference':str(scorer),'sha256':IRIS_SHA256,
                      'adapter':str(scorer_adapter),'adapter_sha256':sha(scorer_adapter)}}
    with plan.open('x',encoding='utf-8') as stream:
        json.dump(pair,stream,indent=2)
        stream.write('\n')
    # The caller supplies this digest to either arm. They cannot bind different samples under one pair.
    return sha(plan)


def journaled_read_retry(journal, policy, retries):
    """Re-admit the exact same request once; retain the first attempt's unknown usage."""
    send = journal.wrap(policy)
    if retries == 0:
        return send
    if retries != 1:
        raise ValueError('The frozen transport permits only one read-timeout retry.')

    def read_timeout(error):
        prefix = 'OpenLux request failed '
        if not str(error).startswith(prefix):
            return False
        try:
            detail = json.loads(str(error)[len(prefix):])
        except ValueError:
            return False
        return (isinstance(detail, dict) and detail.get('error_type')=='APITimeoutError'
                and detail.get('cause_type')=='ReadTimeout' and detail.get('http_status') is None)

    def call(context):
        before = journal.requests
        try:
            return send(context)
        except PolicyError as first:
            if journal.requests != before + 1 or not read_timeout(first):
                raise
            key = request_key(context,policy)
            journal.append({'event':'request_read_timeout','request_key':key,
                            'physical_request':journal.requests,'retry_allowed':True,
                            'role':context['role'],'error':str(first)})
            try:
                return send(context)
            except BudgetExceeded as blocked:
                journal.append({'event':'read_timeout_retry_blocked','request_key':key,
                                'role':context['role'],'error':str(blocked)})
                raise first from blocked
            except PolicyError as second:
                if read_timeout(second):
                    journal.append({'event':'request_read_timeout','request_key':key,
                                    'physical_request':journal.requests,'retry_allowed':False,
                                    'role':context['role'],'error':str(second)})
                raise

    return call


def run_arm(plan_path, expected_hash, sample_id, arm, output):
    if sha(plan_path) != expected_hash:
        raise ValueError('Pair manifest hash mismatch.')
    pair = json.loads(plan_path.read_bytes())
    if sample_id not in pair['samples']:
        raise ValueError('Sample is not in the frozen roster.')
    sample = pair['samples'][sample_id]
    inputs = sample['inputs']
    implementation = pair['implementation']
    spec = Path(pair['protocol'])
    if sha(spec) != pair['protocol_sha256'] or bindings(inputs) != sample['bindings']:
        raise ValueError('Frozen inputs changed.')
    scorer = pair['scorer']
    if sha(scorer['reference'])!=IRIS_SHA256 or sha(scorer['adapter'])!=scorer['adapter_sha256']:
        raise ValueError('Frozen scoring code changed.')
    frozen = checked_protocol(spec,implementation)
    if any(output.resolve().is_relative_to(Path(row['inputs']['repository'])) for row in pair['samples'].values()):
        raise ValueError('Output must be outside model-visible source.')
    cfg = frozen['config']
    if not hasattr(signal,'SIGALRM'):
        raise ValueError('A lab host with SIGALRM is required for the run deadline.')
    key = os.environ.get('OPENLUX_API_KEY')
    if not key:
        raise ValueError('Load OPENLUX_API_KEY through the existing secure environment.')
    output.mkdir(parents=True,exist_ok=False)
    write_json(output/'arm.json',{'arm':arm,'sample':sample_id,'split':sample['split'],
                                 'pair_sha256':expected_hash,'pair':pair})
    journal = RequestJournal(output/'requests.jsonl',max_requests=cfg['max_requests'],
                             max_tokens=cfg['max_tokens'],max_seconds=cfg['max_seconds'],
                             binding=f'{expected_hash}:{sample_id}:{arm}')
    team = AgentTeam(**{
        role:journaled_read_retry(journal,OpenLuxChatPolicy(
            cfg['endpoint'],cfg['model'],key,system_prompt=prompt,timeout=cfg['read_timeout'],
            max_output_tokens=cfg['completion_tokens'],json_mode=cfg['json_mode']),cfg['transport_retries'])
        for role,prompt in frozen['prompts'].items()
    })
    base = baseline(implementation)
    runner = None
    archive = {}

    def expired(*_):
        raise TimeoutError('Shared run deadline reached.')

    previous = signal.signal(signal.SIGALRM,expired)
    signal.alarm(math.ceil(cfg['max_seconds']))
    status, error = 'FAILED', None
    started = time.monotonic()
    try:
        runner = build_runner(Path(inputs['repository']),output,team,r12_implementation=Path(implementation),
                              strategy='A1',static_report=Path(inputs['static_report']),
                              static_graph=Path(inputs['static_graph']),
                              limits=base.BenchmarkLimits(**{k:cfg[k] for k in (
                                  'max_focus','calls_per_focus','max_candidates','per_cwe','inventory_size','light_review')}),
                              tool_limit=cfg['max_tools'],clip_source_windows=cfg['clip_source_windows'],
                              request_headroom=lambda:cfg['max_requests']-journal.requests,
                              token_headroom=lambda:max(0,cfg['max_tokens']-journal.tokens))
        archive = install(runner,automatic=frozen['arms'][arm],physical_requests=lambda:journal.requests)
        result = runner.run()
        status = ('COMPLETE' if result['stop_reason'] in {'GRAPH_COMPLETE','BENCHMARK_BUDGET_COMPLETE'}
                  and not result['protocol_failed_nodes'] else 'PARTIAL')
    except TimeoutError:
        status, error = 'PARTIAL','RUN_DEADLINE'
    except Exception as exc:
        error = type(exc).__name__
        raise
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM,previous)
        if runner is not None:
            runner.trace.close()
        write_json(output/'resource-evidence.json',list(archive.values()))
        try:
            intact = bindings(inputs)==sample['bindings'] and protocol(implementation)==frozen
        except (OSError,ValueError):
            intact = False
        if not intact:
            status, error = 'FAILED','INTEGRITY_MISMATCH'
        exposure = getattr(runner,'resource_exposure',{})
        delivered = bool(exposure.get('delivered'))
        write_json(output/'resource-exposure.json',{'sample':sample_id,'split':sample['split'],
                   'status':('RESOURCE_EXPOSURE' if delivered else 'NO_RESOURCE_EXPOSURE')
                   if frozen['arms'][arm] else 'INTERFACE_ONLY',**exposure})
        write_json(output/'finished.json',{'status':status,'error':error,'inputs_unchanged':intact,
                   'sample':sample_id,'split':sample['split'],'ledger':journal_totals(journal.path),
                   'elapsed_seconds':round(time.monotonic()-started,3),
                   'candidates':len(runner.candidates) if runner else 0,
                   'reviews':len(runner.reviews) if runner else 0,
                   'original_iris':'PENDING_OFFLINE' if status=='COMPLETE' else 'NOT_SCORED'})
        seal_files(output,[f for f in output.iterdir() if f.is_file()],'SHA256SUMS')
    return status


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action',required=True)
    spec = sub.add_parser('protocol')
    spec.add_argument('--implementation',type=Path,required=True)
    spec.add_argument('--output',type=Path,required=True)
    freeze = sub.add_parser('freeze-pair')
    for field in ('protocol','output','roster','implementation','scorer','scorer-adapter'):
        freeze.add_argument('--'+field,type=Path,required=True)
    run = sub.add_parser('run-arm')
    run.add_argument('--plan',type=Path,required=True)
    run.add_argument('--pair-sha256',required=True)
    run.add_argument('--sample',required=True)
    run.add_argument('--arm',choices=ARMS,required=True)
    run.add_argument('--output',type=Path,required=True)
    args = parser.parse_args(argv)
    if args.action=='protocol':
        frozen = protocol(args.implementation)
        with args.output.open('x',encoding='utf-8') as stream:
            json.dump(frozen,stream,ensure_ascii=False,indent=2)
            stream.write('\n')
    elif args.action=='freeze-pair':
        print(freeze_pair(args.protocol,args.output,implementation=args.implementation,
                          roster=json.loads(args.roster.read_bytes()),scorer=args.scorer,
                          scorer_adapter=args.scorer_adapter))
    else:
        return 0 if run_arm(args.plan,args.pair_sha256,args.sample,args.arm,args.output)=='COMPLETE' else 2
    return 0


if __name__=='__main__':
    raise SystemExit(main())
