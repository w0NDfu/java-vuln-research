"""The separately authorized six-run R1 diagnostic batch."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from research.next_stage.discovery_v2_pilot_20261111.launcher import load, digest, verify, write, RecordingOpener
from .batch import RUNS, execute_batch


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()] if path.exists() else []


def seal(directory, name):
    paths = sorted(path for path in directory.rglob('*') if path.is_file() and path.name != name)
    (directory/name).write_text(''.join(f'{digest(path)}  {path.relative_to(directory).as_posix()}\n' for path in paths))
    verify(directory/name, directory)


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
    (args.root/'inputs.sha256').write_text(f"{digest(args.root/'inputs.json')}  inputs.json\n")
    write(args.root/'authorization.json', {
        'basis': 'User explicitly authorized this six-run R1 batch in the current chat.',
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
    from research.next_stage.expansion_agent.react import openlux_transport
    from research.next_stage.automatic_contract import ContractRecovery
    from .runtime import run, DiscoveryConfig, TOKENS
    from .budget import SharedBudget
    auth = load(args.root/'authorization.json')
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
    result = run(Path(case['source']), Path(case['graph']), case['native'],
                 args.snapshot/'code/frozen-r12-benchmark.py', parent/'detector',
                 expected=case['expected'], config=DiscoveryConfig(enabled=True, arm=arm),
                 budget=SharedBudget(tokens=TOKENS.copy(), token_limit=215000),
                 contracts=packages, contract_recovery=ContractRecovery(case['contract_roots'], enabled=True),
                 transport=openlux_transport(key, opener=RecordingOpener(transport_dir)), authorized=True)
    write(parent/'receipt.json', {'index': args.index, 'case': case_key, 'arm': arm,
                                  'wall_seconds': time.monotonic()-started, 'result': result})
    print(json.dumps({'case': case_key, 'arm': arm, 'status': result['status'],
                      'requests': result['new_model_requests'], 'tokens': result['new_model_tokens']}), flush=True)


def detect(args):
    from agentic_detection.validate import command
    marker = args.root/'batch-started.json'
    with marker.open('x') as stream:
        json.dump({'started_unix': time.time()}, stream)
    auth = load(args.root/'authorization.json')
    verify(args.snapshot/'code.sha256', args.snapshot/'code')
    totals = {'requests': 0, 'charged_or_reserved_tokens': 0}

    def execute(index, case, arm):
        parent = args.root/'runs'/f'{index:02d}-{case}-{arm}'
        write(args.root/'status.json', {'status': 'RUNNING', 'index': index, 'case': case, 'arm': arm,
                                       'completed_runs': index, 'totals': totals})
        failure, shared = None, False
        start = time.monotonic()
        try:
            verify(args.snapshot/'code.sha256', args.snapshot/'code')
            verify(args.root/'inputs.sha256', args.root)
            assert digest(args.snapshot/'code.sha256') == auth['code_manifest_sha256']
            assert totals['requests']+28 <= 168 and totals['charged_or_reserved_tokens']+215000 <= 1290000
            command([sys.executable, '-m', 'research.next_stage.discovery_v2_r1.execute', '--mode', 'leaf',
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
            verify(detector/'detector.sha256', detector)
        ledger = rows(detector/'requests.jsonl')
        starts = [row for row in ledger if row['event'] == 'request_started']
        responses = {row['request_key']: row for row in ledger if row['event'] == 'response'}
        charged = sum(responses[row['request_key']]['charged_tokens'] if row['request_key'] in responses
                      else row['reserved_tokens'] for row in starts)
        totals['requests'] += len(starts)
        totals['charged_or_reserved_tokens'] += charged
        result = load(detector/'run.json') if (detector/'run.json').exists() else {}
        outcome = {'index': index, 'case': case, 'arm': arm, 'execution_error': failure,
                   'shared_defect': shared, 'runtime_status': result.get('status'),
                   'eligible_for_scoring': result.get('eligible_for_scoring', False),
                   'physical_requests': len(starts), 'charged_or_reserved_tokens': charged,
                   'wall_seconds': time.monotonic()-start}
        write(parent/'outcome.json', outcome)
        seal(parent, 'arm.sha256')
        print(json.dumps(outcome), flush=True)
        return outcome

    def save(outcomes):
        write(args.root/'outcomes.json', outcomes)
    outcomes = execute_batch(execute, save)
    paths = sorted(path for path in (args.root/'runs').rglob('*') if path.is_file())
    (args.root/'detection.sha256').write_text(''.join(
        f'{digest(path)}  {path.relative_to(args.root).as_posix()}\n' for path in paths))
    verify(args.root/'detection.sha256', args.root)
    write(args.root/'status.json', {'status': 'SHARED_DEFECT_PAUSE' if len(outcomes) < 6 else 'DETECTION_FROZEN',
                                   'completed_runs': len(outcomes), 'totals': totals})


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=['init', 'detect', 'leaf'], required=True)
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--snapshot', type=Path, required=True)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--index', type=int)
    options = parser.parse_args()
    {'init': initialize, 'detect': detect, 'leaf': leaf}[options.mode](options)
