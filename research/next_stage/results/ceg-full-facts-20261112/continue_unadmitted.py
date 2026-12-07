"""Resume only the 12 CEG arms after their sealed, already-paid response."""
from concurrent.futures import ThreadPoolExecutor
import argparse
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from replay_unadmitted import body_key, reconstruct, rows
from java_vuln_research.work1_agent.codeql_evidence import sha
from java_vuln_research.work1_agent.experiment_policy import RequestJournal
from java_vuln_research.work1_agent.fasttrack_supplement import seal_files, verify_seal, write_json
from java_vuln_research.work1_agent.harness import ModelTurn
from java_vuln_research.work1_agent.run_harness import OpenLuxChatPolicy


def load(path):
    return json.loads(path.read_bytes())


class Continuation:
    def __init__(self, driver, target, batch_stop, cfg, prompts, replay, original_finish):
        self.driver = driver
        self.stop = batch_stop
        self.budget = cfg['resource_budget_per_arm']
        self.replay = replay
        self.original_finish = original_finish
        self.journal = RequestJournal(target/'new-requests.jsonl', max_requests=self.budget['model_requests'],
                                      max_tokens=self.budget['token_limit'], max_seconds=self.budget['run_seconds'],
                                      binding=f"continuation:{replay['request_key']}")
        self.key = os.environ['OPENLUX_API_KEY']
        self.policies = {role: OpenLuxChatPolicy(cfg['endpoint'], cfg['model'], self.key, system_prompt=prompt,
            timeout=cfg['transport']['read_seconds'], max_output_tokens=self.budget['completion_tokens_per_request'],
            json_mode=cfg['json_mode']) for role, prompt in prompts.items()}
        self.dispatch = {}
        self.initial = None

    def accept_replay(self, previous_requests, previous_tokens, policy, context):
        digest, size = body_key(policy, context)
        if (digest, size) != (self.replay['request_key'], self.replay['request_bytes']):
            raise ValueError('Stored supplemental response belongs to a different request.')
        usage = self.replay['usage']
        total = usage.get('total_tokens')
        if type(total) is not int or total < 0:
            raise ValueError('Cannot resume with unaccounted supplemental usage.')
        old = self.original_finish['ledger']
        if previous_requests != old['requests'] or previous_tokens != old['reported_tokens'] or old['unknown_usage_reserved_tokens']:
            raise ValueError('Reconstructed prefix does not match the settled original ledger.')
        self.journal.requests = previous_requests + 1
        self.journal.tokens = previous_tokens + total
        remaining_time = max(0, self.budget['run_seconds']-self.original_finish['elapsed_seconds']-self.replay['seconds'])
        deadline = time.monotonic() + remaining_time
        if remaining_time:
            signal.alarm(math.ceil(remaining_time))
        self.dispatch = {role: self.driver.budgeted(p, self.journal, deadline, self.stop)
                         for role, p in self.policies.items()}
        self.initial = {'charged_tokens': self.journal.tokens, 'physical_requests': self.journal.requests,
                        'remaining_tokens': self.budget['token_limit']-self.journal.tokens,
                        'remaining_seconds': remaining_time}
        return ModelTurn(self.replay['content'], usage, self.replay['metadata'])

    def call(self, role, context):
        return self.dispatch[role](context)


def arm(original, replay_root, output, sample):
    sys.path.insert(0, str(original))
    import run_pair as driver
    replay_dir = replay_root/sample
    original_dir = original/'arms'/sample/'B'
    verify_seal(replay_dir, 'SHA256SUMS')
    verify_seal(original_dir, 'SHA256SUMS')
    old = load(original_dir/'finished.json')
    replay = load(replay_dir/'receipt.json')
    ledger = list(rows(original_dir/'requests.jsonl'))
    expected, = (r for r in ledger if r.get('reason') == driver.FULL_REJECTED)
    archived = [r['context'] for r in rows(original_dir/'trace.jsonl') if r['event'] == 'model_input'][-1]
    if old['status'] != 'COMPLETE' or replay['status'] != 'RESPONSE' or replay['request_key'] != expected['request_key']:
        raise ValueError('Original arm or replay input is incomplete.')
    cfg = load(original/'pair-config.json')['arms']['B']
    prompts = load(original/'system-prompts.json')
    item = load(original/'codeql-evidence-manifest.json')['projects'][sample]
    target = output/sample
    target.mkdir()
    stop = output/'SHARED_STOP'
    continuation = Continuation(driver, target, stop, cfg, prompts, replay, old)
    result, error = {}, None
    status = 'PARTIAL'

    def deadline(*_):
        raise TimeoutError('Remaining wall-time budget reached.')

    signal.signal(signal.SIGALRM, deadline)
    try:
        result = reconstruct(original, sample, cfg, prompts, ledger, expected, archived, target,
                             continuation=continuation)
        driver.verify_project(item)
        if result['stop_reason'] in {'GRAPH_COMPLETE', 'BENCHMARK_BUDGET_COMPLETE'} and not result['protocol_failed_nodes']:
            status = 'COMPLETE'
    except TimeoutError:
        error = 'RUN_DEADLINE'
    except Exception as exc:
        error = type(exc).__name__
        status = 'FAILED'
        stop.touch()
        raise
    finally:
        signal.alarm(0)
        write_json(target/'finished.json', {'sample': sample, 'status': status, 'error': error,
            'initial_after_cached_response': continuation.initial, 'result': result,
            'new_ledger': driver.summarize(continuation.journal.path),
            'combined_requests': continuation.journal.requests,
            'combined_charged_tokens': continuation.journal.tokens})
        seal_files(target, [f for f in target.iterdir() if f.is_file()], 'SHA256SUMS')


def start(original, replay_root, output, credential_file):
    verify_seal(original, 'SHA256SUMS')
    verify_seal(replay_root, 'SHA256SUMS')
    assert load(replay_root/'summary.json')['responses'] == 12
    for name, digest in load(original/'runtime-files.json').items():
        if sha(original/'runtime'/name) != digest:
            raise ValueError(f'Frozen runtime mismatch: {name}')
    if not os.environ.get('OPENLUX_API_KEY'):
        from dotenv import dotenv_values
        key = dotenv_values(credential_file).get('OPENLUX_API_KEY')
        if not key:
            raise ValueError('Missing the existing OpenLux credential.')
        os.environ['OPENLUX_API_KEY'] = key
    output.mkdir()
    write_json(output/'input-binding.json', {
        'original_pair': sha(original/'pair-config.json'), 'original_batch': sha(original/'batch-summary.json'),
        'replay_seal': sha(replay_root/'SHA256SUMS'), 'driver': sha(Path(__file__)),
        'budget': 'Original aggregate ceilings; the 12 already-paid response exceptions are charged.',
        'max_parallel_requests': 8, 'retry': 0})
    samples = [r['pool_id'] for r in load(original/'samples.json')['projects']]

    def launch(sample):
        if (output/'SHARED_STOP').exists():
            return {'sample': sample, 'status': 'NOT_STARTED_SHARED_STOP'}
        with (output/f'{sample}.log').open('xb') as log:
            code = subprocess.call([sys.executable, '-B', __file__, str(original), str(replay_root), str(output),
                                    '--arm', sample], stdout=log, stderr=subprocess.STDOUT)
        if code:
            (output/'SHARED_STOP').touch()
        target = output/sample
        if (target/'finished.json').exists():
            verify_seal(target, 'SHA256SUMS')
            record = load(target/'finished.json')
        else:
            record = {'sample': sample, 'status': 'FAILED_CHILD', 'exit_code': code}
        print(sample, record['status'], record.get('new_ledger', {}).get('requests', 0), flush=True)
        return record

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(launch, samples))
    write_json(output/'summary.json', {'samples': results, 'shared_stop': (output/'SHARED_STOP').exists()})
    seal_files(output, [file for file in output.rglob('*') if file.is_file()], 'SHA256SUMS')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('original', type=Path)
    parser.add_argument('replay', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--credential-file', type=Path)
    parser.add_argument('--arm')
    args = parser.parse_args()
    if args.arm:
        arm(args.original, args.replay, args.output, args.arm)
    else:
        start(args.original, args.replay, args.output, args.credential_file)
