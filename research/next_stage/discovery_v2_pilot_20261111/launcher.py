"""Run authorized pilot arms against a hash-pinned detector snapshot."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from urllib.request import build_opener


ORDER = ('negative_http', 'negative_fixed', 'J', 'K')


def load(path):
    return json.loads(Path(path).read_bytes())


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, data):
    temporary = path.with_suffix(path.suffix+'.tmp')
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    temporary.replace(path)


def verify(manifest, root):
    count = 0
    for line in manifest.read_text().splitlines():
        expected, relative = line.split('  ', 1)
        path = (root/relative).resolve()
        if not path.is_relative_to(root.resolve()) or digest(path) != expected:
            raise ValueError('Frozen manifest mismatch '+relative)
        count += 1
    return count


def bootstrap(snapshot):
    code = snapshot/'code'
    sys.path[:0] = [str(code), str(code/'src'), str(code/'reproduction'), str(code/'research/next_stage')]
    return code


def initialize(args):
    summary = load(args.preflight/'preflight.json')
    snapshot = Path(summary['snapshot'])
    code = bootstrap(snapshot)
    verify(args.preflight/'SHA256SUMS', args.preflight)
    verify(snapshot/'code.sha256', code)
    assert summary['complete_pilot_ready_for_authorization'] and summary['total_token_cap_per_arm'] == 215000
    from dotenv import dotenv_values
    if not (os.environ.get('OPENLUX_API_KEY') or dotenv_values(args.base/'vEcho/.env').get('OPENLUX_API_KEY')):
        raise ValueError('Configured model credential is unavailable')
    from agentic_detection.validate import check_database
    from research.next_stage.discovery_v2.runtime import tree_hash
    from research.next_stage.discovery_v2_repair02.integrity import FrozenInputs
    original = args.base/'agentic-path-builder-20261109/discovery-v2-20261110/run-06'
    cases = {case['key']: case for case in load(original/'cases.json')}
    plans = {plan['case']: plan for plan in load(args.preflight/'A0-A5-request-plans.json')}
    inputs, checks = {}, []
    for key in ORDER:
        case, plan = cases[key], plans[key]
        FrozenInputs(case['source'], case['graph'], case['native'], plan['input_bindings']).check()
        contracts = load(case['contracts'])['packages'] if case['contracts'] else []
        roots = sorted({str(Path(evidence['archive']).parent) for package in contracts for evidence in package['evidence']})
        archives = {}
        for package in contracts:
            for archive in package['archives']:
                assert digest(archive['file']) == archive['sha256']
                archives[archive['file']] = archive['sha256']
        db = None
        if case['native']:
            receipt = load(Path(case['graph']).with_name('receipt.json'))
            native = load(Path(case['native']).with_name('native-receipt.json'))
            check_database(Path(receipt['database']), Path(case['source']))
            assert receipt['source_tree_sha256'] == case['source_sha256']
            assert receipt['graph_sha256'] == case['graph_sha256']
            assert receipt['query_sha256'] == digest(code/'codeql/work1_agent/RepositorySiteGraph.ql')
            assert native['status'] == 'complete' and len(native['queries']) == 27
            assert native['report_sha256'] == case['native_sha256']
            assert digest(Path(case['native']).with_name('native.sarif')) == native['sarif_sha256']
            assert all(digest(query['path']) == query['sha256'] for query in native['queries'])
            db = {'path': receipt['database'],
                  'descriptor_sha256': digest(Path(receipt['database'])/'codeql-database.yml')}
        inputs[key] = {name: case[name] for name in ('source', 'graph', 'native', 'contracts')}
        inputs[key].update(expected=plan['input_bindings'], contract_roots=roots, plan=plan)
        checks.append({'case': key, 'database': db, 'contracts': archives,
                       'source_sha256': tree_hash(Path(case['source'])), 'static_input_pair': plan['static_inputs']})
    args.root.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(Path(__file__), args.root/'launcher.py')
    write(args.root/'detector-inputs.json', inputs)
    write(args.root/'authorization.json', {
        'scope': 'First-stage four cases, A0 and A5 once each. No retries or stage 2.',
        'basis': 'User approved exceeding the old quota and then requested execution.',
        'case_order': ORDER, 'arms': ['A0', 'A5'], 'maximum_new_requests': 224,
        'per_arm_requests': 28, 'per_arm_tokens': 215000, 'per_arm_tool_calls': 128,
        'per_arm_wall_seconds': 1200, 'model': 'gpt-6.1-sol',
        'snapshot': str(snapshot), 'code_manifest_sha256': digest(snapshot/'code.sha256'),
        'preflight': str(args.preflight), 'preflight_manifest_sha256': digest(args.preflight/'SHA256SUMS'),
        'launcher_sha256': digest(args.root/'launcher.py'), 'created_unix': time.time()})
    write(args.root/'input-checks.json', checks)
    write(args.root/'status.json', {'status': 'AUTHORIZED_READY', 'completed_cases': []})
    print(json.dumps({'status': 'AUTHORIZED_READY', 'cases': list(ORDER), 'model_requests': 0}))


class RecordingOpener:
    def __init__(self, directory):
        from java_vuln_research.work1_agent.run_harness import _NoRedirect
        self.opener = build_opener(_NoRedirect)
        self.directory, self.count = directory, 0

    def open(self, request, timeout):
        self.count += 1
        reply = self.opener.open(request, timeout=timeout)
        owner, number = self, self.count
        class RecordedReply:
            def __enter__(self):
                return self
            def read(self, limit):
                raw = reply.read(limit)
                (owner.directory/f'response-{number:02d}.json').write_bytes(raw)
                return raw
            def __exit__(self, *exc):
                reply.close()
        return RecordedReply()


def arm(args):
    auth = load(args.root/'authorization.json')
    snapshot = Path(auth['snapshot'])
    code = bootstrap(snapshot)
    verify(snapshot/'code.sha256', code)
    assert digest(snapshot/'code.sha256') == auth['code_manifest_sha256']
    assert digest(Path(__file__)) == auth['launcher_sha256']
    if args.case not in ORDER or args.arm not in auth['arms']:
        raise PermissionError('Arm outside the explicit pilot grant')
    case = load(args.root/'detector-inputs.json')[args.case]
    parent = args.root/'runs'/args.case/args.arm
    parent.mkdir(parents=True, exist_ok=False)
    responses = parent/'transport'
    responses.mkdir()
    from dotenv import dotenv_values
    key = os.environ.get('OPENLUX_API_KEY') or dotenv_values(args.base/'vEcho/.env').get('OPENLUX_API_KEY')
    from research.next_stage.expansion_agent.react import openlux_transport
    from research.next_stage.discovery_v2_repair02.runtime import run
    from research.next_stage.discovery_v2_repair02.budget import SharedBudget
    from research.next_stage.discovery_v2.runtime import DiscoveryConfig
    from research.next_stage.automatic_contract import ContractRecovery
    budget = SharedBudget(tokens=case['plan']['A5_stage_tokens'].copy(), token_limit=215000)
    packages = load(case['contracts'])['packages'] if case['contracts'] else []
    started = time.monotonic()
    result = run(Path(case['source']), Path(case['graph']), case['native'], code/'frozen-r12-benchmark.py',
                 parent/'detector', expected=case['expected'], config=DiscoveryConfig(enabled=True, arm=args.arm),
                 budget=budget, transport=openlux_transport(key, opener=RecordingOpener(responses)),
                 contracts=packages, contract_recovery=ContractRecovery(case['contract_roots'], enabled=True),
                 authorized=True)
    write(parent/'receipt.json', {'case': args.case, 'arm': args.arm, 'elapsed_s': time.monotonic()-started,
                                  'result': result})
    print(json.dumps({'case': args.case, 'arm': args.arm, 'status': result['status'],
                      'requests': result['new_model_requests'], 'tokens': result['new_model_tokens']}), flush=True)


def run_case(args):
    auth = load(args.root/'authorization.json')
    snapshot = Path(auth['snapshot'])
    bootstrap(snapshot)
    assert digest(Path(__file__)) == auth['launcher_sha256']
    verify(snapshot/'code.sha256', snapshot/'code')
    outcomes_file = args.root/'case-outcomes.json'
    outcomes = load(outcomes_file) if outcomes_file.exists() else []
    if [entry['case'] for entry in outcomes] != list(ORDER[:ORDER.index(args.case)]):
        raise ValueError('Cases must run once in the frozen order')
    if any(entry['execution_failure'] for entry in outcomes):
        raise ValueError('A prior execution failed. No further cases are automatically admitted')
    from agentic_detection.validate import command

    def execute(arm_name):
        log = args.root/(args.case+'-'+arm_name+'.log')
        start = time.monotonic()
        try:
            command([sys.executable, str(Path(__file__)), '--stage', 'arm', '--base', str(args.base),
                     '--root', str(args.root), '--case', args.case, '--arm', arm_name], log, env=os.environ.copy(),
                    timeout=1200)
            failure = None
        except (subprocess.TimeoutExpired, RuntimeError) as error:
            failure = {'error_type': type(error).__name__, 'reason': str(error),
                       'hard_deadline_seconds': 1200}
        parent = args.root/'runs'/args.case/arm_name
        parent.mkdir(parents=True, exist_ok=True)
        output = parent/'detector'
        if (output/'detector.sha256').exists():
            verify(output/'detector.sha256', output)
        result = load(output/'run.json') if (output/'run.json').exists() else {}
        if failure is None and not result.get('eligible_for_scoring'):
            failure = {'status': result.get('status'), 'reason': result.get('reason')}
        paths = sorted(path for path in parent.rglob('*') if path.is_file())
        (parent/'arm.sha256').write_text(''.join(
            f'{digest(path)}  {path.relative_to(parent).as_posix()}\n' for path in paths), encoding='utf-8')
        verify(parent/'arm.sha256', parent)
        return {'arm': arm_name, 'error': failure, 'elapsed_s': time.monotonic()-start, 'result': result}

    write(args.root/'status.json', {'status': 'RUNNING', 'case': args.case, 'started_unix': time.time()})
    with ThreadPoolExecutor(max_workers=2) as pool:
        arms = list(pool.map(execute, ('A0', 'A5')))
    row = {'case': args.case, 'arms': arms, 'execution_failure': any(entry['error'] for entry in arms)}
    outcomes.append(row)
    write(outcomes_file, outcomes)
    if args.case == ORDER[-1] or row['execution_failure']:
        paths = sorted(path for path in (args.root/'runs').rglob('*') if path.is_file())
        (args.root/'detection.sha256').write_text(''.join(
            f'{digest(path)}  {path.relative_to(args.root).as_posix()}\n' for path in paths), encoding='utf-8')
    write(args.root/'status.json', {'status': 'EXECUTION_STOPPED' if row['execution_failure'] else
                                  'DETECTION_FROZEN' if args.case == ORDER[-1] else 'CASE_FROZEN_REVIEW',
                                  'completed_cases': [entry['case'] for entry in outcomes]})
    print(json.dumps(row), flush=True)


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', choices=['init', 'case', 'arm'], required=True)
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--preflight', type=Path)
    parser.add_argument('--case', choices=ORDER)
    parser.add_argument('--arm', choices=['A0', 'A5'])
    options = parser.parse_args()
    {'init': initialize, 'case': run_case, 'arm': arm}[options.stage](options)
