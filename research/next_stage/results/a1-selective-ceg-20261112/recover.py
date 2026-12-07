"""Resume the authorized Selective-CEG repair with exact paid-response reuse."""
from concurrent.futures import ThreadPoolExecutor
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

import execute
from java_vuln_research.work1_agent import a1_resource_evidence, candidate_capacity
from java_vuln_research.work1_agent.codeql_evidence import CodeQLEvidenceProvider, sha
from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.fasttrack import baseline, build_runner
from java_vuln_research.work1_agent.fasttrack_supplement import seal_files, verify_seal, write_json
from java_vuln_research.work1_agent.harness import ModelTurn, PolicyError
from java_vuln_research.work1_agent.selective_ceg import SelectiveCEG
from java_vuln_research.work1_agent.proposal.model import canonical_json

ROOT = Path(__file__).resolve().parent
SELECTIVE_FILE = 'src/java_vuln_research/work1_agent/selective_ceg.py'


def load(path):
    return json.loads(path.read_bytes())


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()] if path.is_file() else []


def request_key(policy, context):
    return hashlib.sha256(json.dumps(policy.request_body(context), ensure_ascii=False,
                                     separators=(',', ':')).encode()).hexdigest()


def freeze(original):
    verify_seal(original, 'SHA256SUMS')
    old_runtime = load(original/'runtime-files.json')
    for file, expected in old_runtime.items():
        if file != SELECTIVE_FILE and sha(ROOT/'runtime'/file) != expected:
            raise ValueError(f'Unrelated frozen runtime changed: {file}')
    for name in ('samples.json', 'system-prompts.json', 'codeql-evidence-manifest.json'):
        (ROOT/name).write_bytes((original/name).read_bytes())
    cfg = load(original/'config.json')
    cfg['recovery'] = {
        'original_root': str(original), 'original_config_sha256': sha(original/'config.json'),
        'authorization': 'Resume twelve cases; reuse successful paid responses; retry the four interrupted requests once each.',
        'source_costs': 'All original successful usage and all unknown reservations remain charged.',
        'time_budget': 'Original elapsed time plus recovery elapsed time, including offline state reconstruction.',
        'candidate_reviews': 'Reuse an original completed review only for unchanged candidate and exact cited source evidence.',
        'recovery_driver_sha256': sha(Path(__file__)),
    }
    cfg['driver_sha256'] = sha(ROOT/'execute.py')
    old_runtime[SELECTIVE_FILE] = sha(ROOT/'runtime'/SELECTIVE_FILE)
    write_json(ROOT/'runtime-files.json', old_runtime)
    cfg['runtime_fingerprints']['sha256'] = sha(ROOT/'runtime-files.json')
    write_json(ROOT/'config.json', cfg)
    interruption = load(original/'interrupted-batch-summary.json')
    assert len(interruption['runs']) == 12
    assert sum(r['ledger']['failed_requests'] for r in interruption['runs']) == 4
    seal_files(ROOT, [ROOT/n for n in ('config.json', 'samples.json', 'system-prompts.json',
        'codeql-evidence-manifest.json', 'runtime-files.json', 'execute.py', 'recover.py')], 'SHA256SUMS')


class RecoveryBoundary(Exception):
    pass


class RecoveryGuard(execute.Guard):
    def __init__(self, journal, policies, deadline, original, sample, *, audit):
        super().__init__(journal, policies, deadline)
        self.sample, self.original, self.audit = sample, original, audit
        self.start = time.monotonic()
        self.finish = load(original/'runs'/sample/'finished.json')
        self.source = original/'runs'/sample
        verify_seal(self.source, 'SHA256SUMS')
        self.cache, self.failed_keys = {}, set()
        self.cache_hits = []
        self.bound = False
        self.boundary = None
        self.old_reviews = {r['candidate_path_id']: r for r in rows(self.source/'reviews.jsonl')}
        self.old_candidates = {r['candidate_path_id']: r for r in rows(self.source/'candidates.jsonl')}
        self.old_evidence = {r['evidence_id']: r for r in rows(self.source/'source-evidence.jsonl')}
        self.reused_reviews = set()
        self.retried_keys = set()
        ledger = rows(self.source/'requests.jsonl')
        responses = {r['request_num']: r for r in ledger if r['event'] == 'response'}
        failed_numbers = {r['request_num'] for r in ledger if r['event'] == 'request_failed'}
        role_numbers = Counter()
        for row in ledger:
            if row['event'] != 'request_started':
                continue
            role = row['role']
            role_numbers[role] += 1
            body_file = self.source/'messages'/f'{role}-{role_numbers[role]:03d}.request.json'
            body = load(body_file)
            digest = hashlib.sha256(json.dumps(body, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()
            if digest != row['request_key']:
                raise ValueError('Original wire message does not match its request receipt.')
            if row['request_num'] in responses:
                response = responses[row['request_num']]
                value = {'start': row, 'response': response, 'body_file': str(body_file)}
                self.cache.setdefault(digest, value)
            elif row['request_num'] in failed_numbers:
                self.failed_keys.add(digest)
            else:
                raise ValueError('Original request has neither a response nor a failure receipt.')
        if len(self.failed_keys) != self.finish['ledger']['failed_requests']:
            raise ValueError('Original interrupted-request inventory is inconsistent.')
        self.old_totals = self.finish['ledger']

    def restore_reviews(self):
        for identity, candidate in self.runner.candidates.items():
            if identity in self.runner.reviews or identity not in self.old_reviews:
                continue
            previous = self.old_candidates[identity]
            current = {k: v for k, v in candidate.items() if k != 'filter_verdict'}
            old = {k: v for k, v in previous.items() if k != 'filter_verdict'}
            if canonical_json(current) != canonical_json(old):
                continue
            if any(canonical_json(self.runner.evidence.get(ref)) != canonical_json(self.old_evidence.get(ref))
                   for ref in candidate['evidence_refs']):
                continue
            self.runner.reviews[identity] = deepcopy(self.old_reviews[identity])
            self.reused_reviews.add(identity)
            self.journal.append({'event': 'original_review_reused', 'candidate_path_id': identity,
                                 'source_review_file': str(self.source/'reviews.jsonl')})

    def reconcile(self):
        if self.bound:
            return
        self.bound = True
        self.journal.requests = self.old_totals['requests']
        self.journal.tokens = self.old_totals['reported_tokens']+self.old_totals['unknown_usage_reserved_tokens']
        self.ceg_charged = (self.old_totals['ceg_attributed_tokens_estimate']
                            + self.old_totals['ceg_unknown_reserve'])
        self.deadline = self.start+1200-self.finish['elapsed_seconds']
        self.restore_reviews()
        self.journal.append({'event': 'original_costs_bound', 'ledger': self.old_totals,
                             'charged_tokens_including_unknown': self.journal.tokens,
                             'ceg_charged_including_unknown': self.ceg_charged,
                             'remaining_seconds': max(0, self.deadline-time.monotonic())})
        if not self.audit:
            remaining = self.deadline-time.monotonic()
            if remaining > 0:
                signal.alarm(math.ceil(remaining))

    def __call__(self, context, *, reserve_verification, dry_run):
        role = context.get('role', 'reasoning')
        payload = {'role': role, 'task': 'benchmark_'+role, 'benchmark_first': True, **context}
        digest = request_key(self.policies[role], payload)
        if digest in self.cache:
            return True
        # A dry check precedes the mixed-evidence wrapper's final payload assembly.
        # Bind aggregate historical costs only at the actual uncached policy call.
        if not dry_run:
            self.reconcile()
        return super().__call__(context, reserve_verification=reserve_verification, dry_run=dry_run)

    def policy(self, policy):
        live = super().policy(policy)

        def call(context):
            digest = request_key(policy, context)
            if digest in self.cache:
                item = self.cache[digest]
                response = item['response']
                self.cache_hits.append(digest)
                if not self.bound:
                    self.journal.requests += 1
                    self.journal.tokens += response['charged_tokens']
                    self.ceg_charged += response['ceg_attributed_tokens']
                self.journal.append({'event': 'original_response_reused', 'request_key': digest,
                    'source_request_num': item['start']['request_num'], 'role': context['role'],
                    'source_message_file': item['body_file'], 'original_usage': response['usage'],
                    'cost_already_in_original_ledger': True})
                return ModelTurn(response['content'], response['usage'], response['metadata'])
            self.reconcile()
            self.restore_reviews()
            if digest in self.retried_keys:
                raise PolicyError('The authorized interrupted request was already retried once.')
            is_retry = digest in self.failed_keys
            self.boundary = {'request_key': digest, 'role': context['role'],
                             'retry_of_interrupted_request': is_retry}
            if self.audit:
                raise RecoveryBoundary()
            if is_retry:
                self.failed_keys.remove(digest)
                self.retried_keys.add(digest)
                self.journal.append({'event': 'authorized_interruption_retry', **self.boundary})
            return live(context)
        return call


def combined_ledger(original, additional):
    result = deepcopy(original)
    for key in ('requests', 'reported_tokens', 'unknown_usage_reserved_tokens',
                'ceg_attributed_tokens_estimate', 'ceg_unknown_reserve', 'verification_requests', 'failed_requests'):
        result[key] = original.get(key, 0)+additional.get(key, 0)
    result['reported_cost_values'] = original['reported_cost_values']+additional['reported_cost_values']
    return result


def run(sample, *, audit):
    verify_seal(ROOT, 'SHA256SUMS')
    cfg = load(ROOT/'config.json')
    original = Path(cfg['recovery']['original_root'])
    output = ROOT/('audit' if audit else 'runs')/sample
    output.mkdir(parents=True, exist_ok=False)
    (output/'messages').mkdir()
    started = time.monotonic()
    deadline = started+1200
    budget = cfg['resource_budget_per_arm']
    journal = execute.RequestJournal(output/'requests.jsonl', max_requests=28, max_tokens=300000,
                                    max_seconds=1200, binding=f'{sha(ROOT/"config.json")}:{sample}')
    prompts = load(ROOT/'system-prompts.json')
    api_key = '' if audit else os.environ['OPENLUX_API_KEY']
    policies = {role: execute.RecordedPolicy(cfg['endpoint'], cfg['model'], api_key, system_prompt=prompt,
        timeout=180., max_output_tokens=4096, json_mode=True, archive=output/'messages')
        for role, prompt in prompts.items()}
    guard = RecoveryGuard(journal, policies, deadline, original, sample, audit=audit)
    item = load(ROOT/'codeql-evidence-manifest.json')['projects'][sample]
    runner, service, result = None, None, {}
    status, error = 'PARTIAL', None

    def timeout(*_):
        raise TimeoutError('Original elapsed time plus recovery reached the frozen deadline.')

    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(1200)
    try:
        execute.check_static(item)
        implementation = Path(cfg['a1']['file'])
        if sha(implementation) != cfg['a1']['sha256']:
            raise ValueError('Frozen A1 changed.')
        base = baseline(implementation)
        assert prompts == a1_resource_evidence.prompts(base.PROMPTS)
        setup = cfg['a1_runner']
        runner = build_runner(item['source_root'], output, AgentTeam(**{
            role: guard.policy(policy) for role, policy in policies.items()}), r12_implementation=implementation,
            strategy='A1', static_graph=Path(item['graph_csv']['file']), static_report=Path(item['native_report']['file']),
            limits=base.BenchmarkLimits(max_candidates=None, per_cwe=None, **{
                k: setup[k] for k in ('max_focus', 'calls_per_focus', 'inventory_size', 'light_review')}),
            tool_limit=128, clip_source_windows=setup['clip_source_windows'], safe_read_repair=setup['safe_read_repair'],
            request_headroom=lambda: 1 if service and service.exploration_closed else 28-journal.requests,
            token_headroom=lambda: max(0, 300000-journal.tokens))
        guard.runner = runner
        candidate_capacity.install(runner)
        a1_resource_evidence.install(runner, automatic=False, physical_requests=lambda: journal.requests)
        manifest = ROOT/'codeql-evidence-manifest.json'
        provider = CodeQLEvidenceProvider(manifest, sha(manifest), sample, item['source_root'])
        service = SelectiveCEG(runner, provider, journal, guard)
        service.install()
        original_review = runner.review

        def pending_review():
            guard.reconcile()
            guard.restore_reviews()
            pending = [identity for identity in runner.candidates if identity not in runner.reviews]
            if not pending:
                return
            runner.review = original_review
            try:
                return candidate_capacity.review_pending(runner, pending)
            finally:
                runner.review = pending_review

        runner.review = pending_review
        result = runner.run()
        if audit:
            status = 'AUDIT_ENDED_WITHOUT_NEW_REQUEST'
        elif result['stop_reason'] in {'GRAPH_COMPLETE', 'BENCHMARK_BUDGET_COMPLETE'} and not result['protocol_failed_nodes']:
            status = 'COMPLETE'
        execute.check_static(item)
    except RecoveryBoundary:
        status = 'AUDIT_CHECKED'
    except TimeoutError:
        error = 'RUN_DEADLINE'
    except Exception as exc:
        error = type(exc).__name__
        status = 'FAILED'
        raise
    finally:
        signal.alarm(0)
        if runner:
            runner.trace.close()
        new = execute.totals(journal.path)
        old = guard.old_totals
        unverified = [identity for identity in runner.candidates if identity not in runner.reviews] if runner else []
        write_json(output/'verification-incomplete.json', unverified)
        write_json(output/'finished.json', {
            'sample': sample, 'status': status, 'error': error, 'result': result,
            'elapsed_seconds': guard.finish['elapsed_seconds']+time.monotonic()-started,
            'recovery_elapsed_seconds': time.monotonic()-started,
            'ledger': combined_ledger(old, new), 'new_ledger': new, 'original_ledger': old,
            'cached_response_hits': len(guard.cache_hits), 'first_new_request': guard.boundary,
            'reused_review_ids': sorted(guard.reused_reviews),
            'selective_stats': service.stats if service else {}, 'fact_refs': service.refs if service else [],
            'verification_incomplete': len(unverified)})
        seal_files(output, [f for f in output.rglob('*') if f.is_file()], 'SHA256SUMS')


def batch(*, audit):
    verify_seal(ROOT, 'SHA256SUMS')
    for path, digest in load(ROOT/'runtime-files.json').items():
        if sha(ROOT/'runtime'/path) != digest:
            raise ValueError('Frozen recovery runtime changed.')
    if not audit:
        checks = load(ROOT/'audit-summary.json')
        assert checks['checked'] == 12 and checks['new_model_requests'] == 0
        from dotenv import dotenv_values
        os.environ['OPENLUX_API_KEY'] = (os.environ.get('OPENLUX_API_KEY')
            or dotenv_values(ROOT.parents[2]/'vEcho/.env')['OPENLUX_API_KEY'])
    folder = ROOT/('audit' if audit else 'runs')
    folder.mkdir()

    def launch(sample):
        with (folder/f'{sample}.log').open('xb') as log:
            code = subprocess.call([sys.executable, '-B', __file__, 'check' if audit else 'run', sample],
                                   stdout=log, stderr=subprocess.STDOUT)
        file = folder/sample/'finished.json'
        if not file.exists():
            raise RuntimeError(f'Recovery process exited without receipts: {sample}, {code}')
        verify_seal(file.parent, 'SHA256SUMS')
        result = load(file)
        print(sample, result['status'], result['new_ledger']['requests'], flush=True)
        return result

    with ThreadPoolExecutor(max_workers=8) as workers:
        results = list(workers.map(launch, execute.KEYS))
    if audit:
        assert all(r['status'] in ('AUDIT_CHECKED', 'AUDIT_ENDED_WITHOUT_NEW_REQUEST') for r in results)
        assert all(r['new_ledger']['requests'] == 0 for r in results)
        for record in results:
            old = record['original_ledger']
            expected = old['requests']-old['failed_requests']-old['verification_requests']
            if record['cached_response_hits'] < expected:
                raise ValueError(f"Paid non-verification prefix not fully reused: {record['sample']}")
        write_json(ROOT/'audit-summary.json', {'checked': len(results), 'new_model_requests': 0, 'runs': results})
    else:
        write_json(ROOT/'batch-summary.json', {'runs': results, 'planned': 12, 'scoring': 'PENDING_OFFLINE'})
        seal_files(ROOT, [ROOT/'batch-summary.json', ROOT/'config.json'], 'batch.sha256')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('freeze', 'audit', 'start', 'check', 'run'))
    parser.add_argument('arg', nargs='?')
    args = parser.parse_args()
    if args.mode == 'freeze':
        freeze(Path(args.arg))
    elif args.mode in ('audit', 'start'):
        batch(audit=args.mode == 'audit')
    else:
        run(args.arg, audit=args.mode == 'check')
