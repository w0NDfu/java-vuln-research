"""The separately authorized six-run R1 diagnostic batch."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from research.next_stage.discovery_v2_pilot_20261111.launcher import load, digest
from .durable import verify, write, write_bytes, seal
from research.next_stage.discovery_v2_r1.batch import RUNS, execute_batch


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()] if path.exists() else []


def journal_cost(ledger):
    pending, charged, requests = [], 0, 0
    for row in ledger:
        if row['event'] == 'request_started':
            pending.append(row)
            requests += 1
        elif row['event'] == 'response':
            index = next(i for i, item in enumerate(pending) if item['request_key'] == row['request_key'])
            pending.pop(index)
            charged += row['charged_tokens']
    return requests, charged+sum(row['reserved_tokens'] for row in pending)


def initialize(args):
    from dotenv import dotenv_values
    from agentic_detection.validate import check_database
    from research.next_stage.discovery_v2_r1.integrity import FrozenInputs
    from research.next_stage.discovery_v2_r1.protocol import PROTOCOL_PROMPT
    from research.next_stage.expansion_agent.tool_contract import TOOL_CONTRACTS
    from research.next_stage.expansion_agent.react import sha, json_bytes
    verify(args.snapshot/'code.sha256', args.snapshot/'code')
    key = os.environ.get('OPENLUX_API_KEY') or dotenv_values(args.base/'vEcho/.env').get('OPENLUX_API_KEY')
    if not key:
        raise ValueError('Configured credential is unavailable')
    original = args.base/'agentic-path-builder-20261109/discovery-v2-20261110/run-06'
    prior = args.base/'agentic-path-builder-20261109/discovery-v2-pilot-20261110/preflight-03'
    verify(prior/'SHA256SUMS', prior)
    cases = {case['key']: case for case in load(original/'cases.json')}
    plans = {plan['case']: plan for plan in load(prior/'A0-A5-request-plans.json')}
    selected, checks = {}, []
    for case_key in dict(RUNS):
        case = cases[case_key]
        expected = plans[case_key]['input_bindings']
        FrozenInputs(case['source'], case['graph'], case['native'], expected).check()
        packages = load(case['contracts'])['packages'] if case['contracts'] else []
        roots = sorted({str(Path(e['archive']).parent) for p in packages for e in p['evidence']})
        if case['native']:
            receipt = load(Path(case['graph']).with_name('receipt.json'))
            native = load(Path(case['native']).with_name('native-receipt.json'))
            check_database(Path(receipt['database']), Path(case['source']))
            assert receipt['graph_sha256'] == case['graph_sha256']
            assert receipt['source_tree_sha256'] == case['source_sha256']
            assert receipt['query_sha256'] == digest(args.snapshot/'code/codeql/work1_agent/RepositorySiteGraph.ql')
            assert native['status'] == 'complete' and len(native['queries']) == 27
            assert digest(Path(case['native']).with_name('native.sarif')) == native['sarif_sha256']
            assert native['report_sha256'] == digest(case['native'])
            assert all(digest(query['path']) == query['sha256'] for query in native['queries'])
        for package in packages:
            assert all(digest(archive['file']) == archive['sha256'] for archive in package['archives'])
        selected[case_key] = {key: case[key] for key in ('source', 'graph', 'native', 'contracts')}
        selected[case_key].update(expected=expected, contract_roots=roots)
        checks.append({'case': case_key, 'expected': expected, 'static_inputs': plans[case_key]['static_inputs']})
    args.root.mkdir(parents=True, exist_ok=False)
    write(args.root/'inputs.json', selected)
    write(args.root/'input-checks.json', checks)
    write_bytes(args.root/'inputs.sha256', f"{digest(args.root/'inputs.json')}  inputs.json\n".encode())
    write(args.root/'authorization.json', {
        'basis': 'User explicitly requested automatic rerun after the interrupted batch; a new six-run batch, without mixing old outputs or costs.',
        'runs': RUNS, 'max_model_requests': 168, 'max_new_tokens': 1290000,
        'per_run_tokens': 215000, 'per_run_requests': 28, 'per_run_tools': 128,
        'per_run_wall_seconds': 1200, 'completion_tokens': 4096, 'transport_retries': 0,
        'snapshot': str(args.snapshot), 'code_manifest_sha256': digest(args.snapshot/'code.sha256'),
        'protocol_sha256': sha(PROTOCOL_PROMPT.encode()), 'tool_schema_sha256': sha(json_bytes(TOOL_CONTRACTS)),
        'inputs_sha256': digest(args.root/'inputs.json'), 'created_unix': time.time()})
    write(args.root/'status.json', {'status': 'AUTHORIZED_READY', 'completed_runs': 0})
    print(json.dumps({'status': 'AUTHORIZED_READY', 'runs': len(RUNS), 'model_requests': 0}))


def leaf(args):
    from dotenv import dotenv_values
    from research.next_stage.discovery_v2_r1.budget import openlux_sdk_transport
    from research.next_stage.automatic_contract import ContractRecovery
    from .runtime import run, DiscoveryConfig, TOKENS
    from research.next_stage.discovery_v2_r1.budget import SharedBudget
    auth = load(args.root/'authorization.json')
    if auth.get('maximum_runs') == 1:
        assert args.index == 1 and auth['case'] == 'J' and auth['arm'] == 'V2-R1'
        assert list(load(args.root/'inputs.json')) == ['J']
    verify(args.snapshot/'code.sha256', args.snapshot/'code')
    verify(args.root/'inputs.sha256', args.root)
    assert digest(args.snapshot/'code.sha256') == auth['code_manifest_sha256']
    case_key, arm = RUNS[args.index]
    case = load(args.root/'inputs.json')[case_key]
    assert 'vecho_experiment.evaluation' not in sys.modules
    parent = args.root/'runs'/f'{args.index:02d}-{case_key}-{arm}'
    parent.mkdir(parents=True, exist_ok=False)
    transport_dir = parent/'transport'; transport_dir.mkdir()
    key = os.environ.get('OPENLUX_API_KEY') or dotenv_values(args.base/'vEcho/.env').get('OPENLUX_API_KEY')
    packages = load(case['contracts'])['packages'] if case['contracts'] else []
    started = time.monotonic()
    budget = SharedBudget(tokens=TOKENS.copy(), token_limit=215000)
    if auth.get('maximum_runs') == 1:
        deadline = float(os.environ['J_SINGLE_DEADLINE_MONOTONIC'])
        if not time.monotonic() < deadline <= time.monotonic()+1200:
            raise ValueError('Invalid or expired single-run deadline')
        budget.started = deadline-1200.0
    with openlux_sdk_transport(key, transport_dir) as transport:
        result = run(Path(case['source']), Path(case['graph']), case['native'],
                     args.snapshot/'code/frozen-r12-benchmark.py', parent/'detector',
                     expected=case['expected'], config=DiscoveryConfig(enabled=True, arm=arm),
                     budget=budget,
                     contracts=packages, contract_recovery=ContractRecovery(case['contract_roots'], enabled=True),
                     transport=transport, authorized=True)
    write(parent/'receipt.json', {'index': args.index, 'case': case_key, 'arm': arm,
                                  'wall_seconds': time.monotonic()-started, 'result': result})
    print(json.dumps({'case': case_key, 'arm': arm, 'status': result['status'],
                      'requests': result['new_model_requests'], 'tokens': result['new_model_tokens']}), flush=True)


def single(args):
    """Exactly one authorized J leaf, protected by the existing hard deadline."""
    from agentic_detection.validate import command
    marker=args.root/'single-started.json'
    with marker.open('x') as stream:
        stream.write('{}\n'); stream.flush(); os.fsync(stream.fileno())
    auth=load(args.root/'authorization.json')
    verify(args.snapshot/'code.sha256',args.snapshot/'code')
    verify(args.root/'inputs.sha256',args.root)
    assert auth['max_model_requests']==28 and auth['max_new_tokens']==215000
    assert auth['maximum_runs']==1 and auth['case']=='J' and auth['arm']=='V2-R1'
    assert list(load(args.root/'inputs.json'))==['J']
    assert digest(args.snapshot/'code.sha256')==auth['code_manifest_sha256']
    write(args.root/'status.json',{'status':'RUNNING','case':'J','arm':'V2-R1','run_id':auth['run_id']})
    started=time.monotonic(); failure=None
    deadline=started+1200.0
    try:
        command([sys.executable,'-m','research.next_stage.discovery_v2_r1_rerun.execute','--mode','leaf',
            '--base',str(args.base),'--snapshot',str(args.snapshot),'--root',str(args.root),'--index','1'],
            args.root/'J-V2-R1.log',env=dict(os.environ,J_SINGLE_DEADLINE_MONOTONIC=str(deadline)),
            timeout=max(0.001,deadline-time.monotonic()))
    except (subprocess.TimeoutExpired,RuntimeError,ValueError,AssertionError) as error:
        failure={'kind':type(error).__name__,'detail':str(error)}
    parent=args.root/'runs/01-J-V2-R1'; parent.mkdir(parents=True,exist_ok=True)
    detector=parent/'detector'; trusted=False; result={}
    try:
        verify(detector/'detector.sha256',detector)
        result=load(detector/'run.json')
        assert isinstance(load(detector/'integrity.json'),dict)
        trusted=True
    except (OSError,ValueError,AssertionError) as error:
        failure=failure or {'kind':'INVALID_FINAL_FREEZE','detail':str(error)}
    count,charged=journal_cost(rows(detector/'requests.jsonl'))
    if count>28 or charged>215000:
        failure={'kind':'BUDGET_PROTECTION_FAILURE','physical_requests':count,'charged_or_reserved_tokens':charged}
    outcome={'case':'J','arm':'V2-R1','run_id':auth['run_id'],'runtime_status':result.get('status','FAILED'),
        'execution_classification':result.get('execution_classification','ABNORMAL_INTERRUPTION'),
        'artifact_trustworthy':trusted,'eligible_for_scoring':trusted and failure is None and result.get('eligible_for_scoring',False),
        'execution_error':failure,'physical_requests':count,'charged_or_reserved_tokens':charged,
        'wall_seconds':time.monotonic()-started,'automatic_retry':False,'automatic_restart':False}
    write(parent/'outcome.json',outcome); seal(parent,'arm.sha256')
    write(args.root/'outcomes.json',[outcome])
    paths=sorted(p for p in (args.root/'runs').rglob('*') if p.is_file())
    write_bytes(args.root/'detection.sha256',''.join(f'{digest(p)}  {p.relative_to(args.root).as_posix()}\n' for p in paths).encode())
    verify(args.root/'detection.sha256',args.root)
    write(args.root/'status.json',{'status':'DETECTION_FROZEN','run_id':auth['run_id'],
        'attempted_runs':1,'automatic_restart':False,'outcome':outcome})
    print(json.dumps(outcome),flush=True)


def detect(args):
    from agentic_detection.validate import command
    marker = args.root/'batch-started.json'
    if marker.exists():
        raise FileExistsError('No automatic resume of a started batch')
    write(marker, {'started_unix': time.time()})
    auth = load(args.root/'authorization.json')
    verify(args.snapshot/'code.sha256', args.snapshot/'code')
    totals = {'requests': 0, 'charged_or_reserved_tokens': 0}

    def execute(index, case, arm):
        parent = args.root/'runs'/f'{index:02d}-{case}-{arm}'
        write(args.root/'status.json', {'status': 'RUNNING', 'index': index, 'case': case, 'arm': arm,
                                       'completed_runs': index, 'totals': totals})
        failure, shared, trusted = None, False, False
        start = time.monotonic()
        try:
            verify(args.snapshot/'code.sha256', args.snapshot/'code')
            verify(args.root/'inputs.sha256', args.root)
            assert digest(args.snapshot/'code.sha256') == auth['code_manifest_sha256']
            assert totals['requests']+28 <= 168 and totals['charged_or_reserved_tokens']+215000 <= 1290000
            command([sys.executable, '-m', 'research.next_stage.discovery_v2_r1_rerun.execute', '--mode', 'leaf',
                     '--base', str(args.base), '--snapshot', str(args.snapshot), '--root', str(args.root),
                     '--index', str(index)], args.root/f'{index:02d}-{case}-{arm}.log',
                    env=os.environ.copy(), timeout=1200)
        except subprocess.TimeoutExpired as error:
            failure = {'kind': 'HARD_DEADLINE', 'detail': str(error)}
        except (RuntimeError, ValueError, AssertionError) as error:
            failure, shared = {'kind': type(error).__name__, 'detail': str(error)}, True
        parent.mkdir(parents=True, exist_ok=True)
        detector = parent/'detector'
        if (detector/'detector.sha256').exists():
            try:
                verify(detector/'detector.sha256', detector)
                for required in ('run.json', 'integrity.json'):
                    if not isinstance(load(detector/required), dict):
                        raise ValueError('Invalid final metadata '+required)
                trusted = True
            except (OSError, ValueError) as error:
                failure, shared = {'kind': 'ARTIFACT_INTEGRITY_FAILURE', 'detail': str(error)}, True
        elif failure is None:
            failure, shared = {'kind': 'MISSING_FINAL_FREEZE'}, True
        ledger = rows(detector/'requests.jsonl')
        requests, charged = journal_cost(ledger)
        totals['requests'] += requests
        totals['charged_or_reserved_tokens'] += charged
        result = load(detector/'run.json') if trusted and not shared else {}
        outcome = {'index': index, 'case': case, 'arm': arm, 'execution_error': failure,
                   'shared_defect': shared, 'runtime_status': result.get('status'),
                   'eligible_for_scoring': result.get('eligible_for_scoring', False),
                   'artifact_trustworthy': trusted and not shared,
                   'physical_requests': requests, 'charged_or_reserved_tokens': charged,
                   'wall_seconds': time.monotonic()-start}
        write(parent/'outcome.json', outcome)
        seal(parent, 'arm.sha256')
        print(json.dumps(outcome), flush=True)
        return outcome

    def save(outcomes):
        write(args.root/'outcomes.json', outcomes)
    outcomes = execute_batch(execute, save)
    paths = sorted(path for path in (args.root/'runs').rglob('*') if path.is_file())
    for parent in sorted(path for path in (args.root/'runs').iterdir() if path.is_dir()):
        verify(parent/'arm.sha256', parent)
    write_bytes(args.root/'detection.sha256', ''.join(
        f'{digest(path)}  {path.relative_to(args.root).as_posix()}\n' for path in paths).encode())
    verify(args.root/'detection.sha256', args.root)
    write(args.root/'status.json', {'status': 'SHARED_DEFECT_PAUSE' if len(outcomes) < 6 else 'DETECTION_FROZEN',
                                   'completed_runs': len(outcomes), 'totals': totals})


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=['init', 'detect', 'leaf', 'single'], required=True)
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--snapshot', type=Path, required=True)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--index', type=int)
    options = parser.parse_args()
    {'init': initialize, 'detect': detect, 'leaf': leaf, 'single':single}[options.mode](options)
