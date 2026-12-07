"""Independent Selective-CEG lab run using the frozen A1 and existing static inputs."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from java_vuln_research.work1_agent import a1_resource_evidence, candidate_capacity
from java_vuln_research.work1_agent.codeql_evidence import CodeQLEvidenceProvider, sha, source_hash, table_hash
from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded, RequestJournal, _token_encoding
from java_vuln_research.work1_agent.fasttrack import baseline, build_runner
from java_vuln_research.work1_agent.fasttrack_supplement import seal_files, verify_seal, write_json
from java_vuln_research.work1_agent.harness import ModelTurn, PolicyError
from java_vuln_research.work1_agent.run_harness import OpenLuxChatPolicy
from java_vuln_research.work1_agent.selective_ceg import CEG_TOKEN_LIMIT, SelectiveCEG, ceg_input_tokens, token_estimate

ROOT = Path(__file__).resolve().parent
KEYS = ('pool_0030', 'pool_0032', 'pool_0055', 'pool_0061', 'pool_0062', 'pool_0064',
        'pool_0077', 'pool_0081', 'pool_0087', 'pool_0106', 'pool_0111', 'pool_0114')


def load(path):
    return json.loads(path.read_bytes())


def check_static(item):
    if source_hash(Path(item['source_root'])) != item['source_tree_sha256']:
        raise ValueError('Frozen source tree hash mismatch.')
    for name in ('database_metadata', 'database_source_zip', 'graph_csv', 'native_report', 'native_sarif',
                 'query_execution_receipt', 'native_execution_receipt'):
        value = item[name]
        if sha(value['file']) != value['sha256']:
            raise ValueError('Frozen static artifact hash mismatch.')
    tables = item['database_table_fingerprint']
    if table_hash(Path(tables['directory'])) != tables['tree_sha256']:
        raise ValueError('Frozen CodeQL database hash mismatch.')


def freeze(previous):
    verify_seal(previous, 'SHA256SUMS')
    pair = load(previous/'pair-config.json')
    roster = load(previous/'samples.json')
    assert tuple(row['pool_id'] for row in roster['projects']) == KEYS
    old_runtime = load(previous/'runtime-files.json')
    for name, digest in old_runtime.items():
        if sha(ROOT/'runtime'/name) != digest:
            raise ValueError(f'Frozen A1 runtime differs: {name}')
    for name in ('samples.json', 'system-prompts.json', 'codeql-evidence-manifest.json'):
        (ROOT/name).write_bytes((previous/name).read_bytes())
    runtime = {**old_runtime,
               'src/java_vuln_research/work1_agent/selective_ceg.py':
                   sha(ROOT/'runtime/src/java_vuln_research/work1_agent/selective_ceg.py')}
    write_json(ROOT/'runtime-files.json', runtime)
    cfg = deepcopy(pair['arms']['A'])
    cfg.pop('ceg')
    cfg.pop('ceg_enabled')
    cfg.update(method='A1-Selective-CEG', model='gpt-6-luna', ceg_subbudget=CEG_TOKEN_LIMIT, parallelism=8,
               catalog_page_size=12, catalog_order='Frozen provider type priority then original record order',
               unrequested_facts='Never automatically expand', native_paths='Indivisible original order',
               budget_accounting='Local CEG input delta with 20% reservation; provider usage attributed by input share on settlement',
               verification_protection='Estimate all pending four-item batches and reserve one potential new batch before Reasoning',
               baseline_kind='Historical frozen A1 results, never replayed as paid requests',
               J_scope='New J run authorized explicitly, reported as a development case and separately from eleven-project main set',
               parent_sha256=sha(previous/'pair-config.json'), driver_sha256=sha(Path(__file__)))
    cfg['ceg_manifest']['sha256'] = sha(ROOT/'codeql-evidence-manifest.json')
    cfg['runtime_fingerprints']['sha256'] = sha(ROOT/'runtime-files.json')
    write_json(ROOT/'config.json', cfg)
    seal_files(ROOT, [ROOT/f for f in ('config.json', 'samples.json', 'system-prompts.json',
                                     'codeql-evidence-manifest.json', 'runtime-files.json', 'execute.py')], 'SHA256SUMS')


class RecordedPolicy(OpenLuxChatPolicy):
    """Keep the established transport and save complete wire bodies without credentials."""
    def __init__(self, *args, archive, **kwargs):
        super().__init__(*args, **kwargs)
        self.archive = archive
        self.number = 0

    def __call__(self, context):
        import httpx
        from openai import OpenAI
        self.number += 1
        prefix = self.archive/f'{context["role"]}-{self.number:03d}'
        body = self.request_body(context)
        write_json(prefix.with_suffix('.request.json'), body)
        remaining = min(180., self.deadline-time.monotonic())
        if remaining <= 0:
            raise BudgetExceeded('Run deadline reached before dispatch.')
        timeout = httpx.Timeout(remaining, connect=min(15., remaining), write=min(30., remaining),
                                pool=min(15., remaining))
        started = time.monotonic()
        try:
            with OpenAI(api_key=self.api_key, base_url='https://api.openlux.ai/v1', timeout=timeout,
                        max_retries=0) as client:
                response = client.chat.completions.with_raw_response.create(**body, timeout=timeout)
                raw = response.http_response.content
                prefix.with_suffix('.response.json').write_bytes(raw)
                metadata = {'max_retries': 0, 'timeout': timeout.as_dict(), 'http_status': response.status_code,
                            'request_id': response.headers.get('x-request-id'),
                            'elapsed_seconds': round(time.monotonic()-started, 3)}
        except Exception as error:
            detail = {'error_type': type(error).__name__, 'cause_type': type(error.__cause__).__name__,
                      'http_status': getattr(error, 'status_code', None),
                      'elapsed_seconds': round(time.monotonic()-started, 3), 'max_retries': 0,
                      'timeout': timeout.as_dict()}
            write_json(prefix.with_suffix('.error.json'), detail)
            raise PolicyError('OpenLux request failed '+json.dumps(detail)) from None
        turn = self.response_turn(raw)
        return ModelTurn(turn.content, turn.usage, {**turn.metadata, **metadata})


class Guard:
    def __init__(self, journal, policies, deadline):
        self.journal, self.policies, self.deadline = journal, policies, deadline
        self.encoding = _token_encoding()
        self.ceg_charged = 0
        self.runner = None
        self.last_denial = None
        self.last_reserve = {}

    def verification_hold(self, context):
        runner = self.runner
        pending = [c for identity, c in runner.candidates.items() if identity not in runner.reviews]
        policy = self.policies['verification']
        batches = []
        for start in range(0, len(pending), 4):
            group = pending[start:start+4]
            refs = sorted({r for c in group for r in c['evidence_refs']})
            body = {'role': 'verification', 'task': 'benchmark_verification', 'benchmark_first': True,
                    'candidates': group, 'source_evidence': [runner.evidence[r] for r in refs]}
            batches.append(token_estimate(policy, body, self.encoding)[1])
        # A Reasoning response may add up to the frozen A1 per-turn candidate count.
        # Reserve one more review, estimated from the actual current source payload.
        potential = {'role': 'verification', 'task': 'benchmark_verification', 'benchmark_first': True,
                     'candidates': [], 'source_evidence': context.get('source_evidence', [])}
        extra = max(12000, token_estimate(policy, potential, self.encoding)[1])
        return sum(batches)+extra, len(batches)+1, len(pending)

    def __call__(self, context, *, reserve_verification, dry_run):
        role = context.get('role', 'reasoning')
        payload = {'role': role, 'task': 'benchmark_'+role, 'benchmark_first': True, **context}
        inputs, reserve, _ = token_estimate(self.policies[role], payload, self.encoding)
        ceg = ceg_input_tokens(payload, self.encoding)
        ceg_reserve = ceg + math.ceil(ceg/5)
        held, slots, pending = self.verification_hold(payload) if reserve_verification else (0, 0, 0)
        reason = None
        if self.ceg_charged+ceg_reserve > CEG_TOKEN_LIMIT:
            reason = 'CEG_SUBBUDGET_EXHAUSTED'
        elif self.journal.requests+1+slots > self.journal.max_requests:
            reason = 'REQUEST_SLOTS_PROTECTED'
        elif self.journal.tokens+reserve+held > self.journal.max_tokens:
            reason = 'VERIFICATION_TOKENS_PROTECTED' if held else 'TOKEN_LIMIT'
        elif time.monotonic() >= self.deadline or (held and self.deadline-time.monotonic() < min(60*slots, 180)):
            reason = 'RUN_TIME_PROTECTED'
        elif reserve_verification and self.runner.tool_calls >= self.runner.tool_limit:
            reason = 'TOOL_LIMIT'
        self.last_denial = reason
        self.last_reserve = {'inputs_estimate': inputs, 'reserve': reserve, 'ceg_input_estimate': ceg,
                             'ceg_reserve': ceg_reserve, 'held_verification_tokens': held,
                             'held_verification_slots': slots, 'pending_candidates': pending}
        if reason and not dry_run:
            self.journal.append({'event': 'not_admitted', 'role': role, 'reason': reason,
                                 'charged_tokens': self.journal.tokens, 'ceg_charged': self.ceg_charged,
                                 **self.last_reserve})
        return reason is None

    def policy(self, policy):
        def call(context):
            protected = context['role'] != 'verification'
            if not self(context, reserve_verification=protected, dry_run=False):
                raise BudgetExceeded(self.last_denial)
            info = dict(self.last_reserve)
            body = policy.request_body(context)
            digest = hashlib.sha256(json.dumps(body, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()
            number = self.journal.requests+1
            self.journal.append({'event': 'request_started', 'request_num': number, 'request_key': digest,
                                 'role': context['role'], 'model': policy.model, **info})
            self.journal.requests += 1
            self.journal.tokens += info['reserve']
            self.ceg_charged += info['ceg_reserve']
            policy.deadline = self.deadline
            started = time.monotonic()
            try:
                turn = policy(context)
            except PolicyError as error:
                self.journal.append({'event': 'request_failed', 'request_num': number,
                                     'role': context['role'], 'error': str(error),
                                     'unknown_usage_reserve': info['reserve'], 'ceg_reserve': info['ceg_reserve']})
                raise
            usage = turn.usage
            total = usage.get('total_tokens')
            known = type(total) is int and total >= 0
            charged = total if known else info['reserve']
            prompt = usage.get('prompt_tokens')
            if known and type(prompt) is int and info['ceg_input_estimate']:
                ceg_charge = max(info['ceg_input_estimate'],
                    math.ceil(prompt*info['ceg_input_estimate']/max(1, info['inputs_estimate'])))
            else:
                ceg_charge = info['ceg_reserve']
            self.journal.tokens += charged-info['reserve']
            self.ceg_charged += ceg_charge-info['ceg_reserve']
            self.journal.append({'event': 'response', 'request_num': number, 'request_key': digest,
                                 'role': context['role'], 'model': policy.model, 'usage': dict(usage),
                                 'metadata': dict(turn.metadata), 'content': turn.content,
                                 'charged_tokens': charged, 'ceg_attributed_tokens': ceg_charge,
                                 'ceg_attribution_is_estimate': True,
                                 'seconds': round(time.monotonic()-started, 3), **info})
            return turn
        return call


def totals(path):
    rows = [json.loads(l) for l in path.read_text().splitlines()] if path.exists() else []
    starts = {r['request_num']: r for r in rows if r['event'] == 'request_started'}
    replies = {r['request_num']: r for r in rows if r['event'] == 'response'}
    known = {n: r for n, r in replies.items() if type(r['usage'].get('total_tokens')) is int}
    return {'requests': len(starts), 'reported_tokens': sum(r['usage']['total_tokens'] for r in known.values()),
            'unknown_usage_reserved_tokens': sum(r['reserve'] for n, r in starts.items() if n not in known),
            'ceg_attributed_tokens_estimate': sum(r['ceg_attributed_tokens'] for r in replies.values()),
            'ceg_unknown_reserve': sum(r['ceg_reserve'] for n, r in starts.items() if n not in replies),
            'verification_requests': sum(r['role'] == 'verification' for r in starts.values()),
            'reported_cost_values': [r['metadata'].get('reported_cost') for r in replies.values()],
            'failed_requests': sum(r['event'] == 'request_failed' for r in rows)}


def run(sample, *, live):
    verify_seal(ROOT, 'SHA256SUMS')
    cfg = load(ROOT/'config.json')
    item = load(ROOT/'codeql-evidence-manifest.json')['projects'][sample]
    output = ROOT/('runs' if live else 'offline')/sample
    output.mkdir(parents=True, exist_ok=False)
    (output/'messages').mkdir()
    budget = cfg['resource_budget_per_arm']
    started = time.monotonic()
    deadline = started+budget['run_seconds']
    journal = RequestJournal(output/'requests.jsonl', max_requests=budget['model_requests'], max_tokens=budget['token_limit'],
                             max_seconds=budget['run_seconds'], binding=f'{sha(ROOT/"config.json")}:{sample}')
    prompts = load(ROOT/'system-prompts.json')
    key = os.environ.get('OPENLUX_API_KEY', '')
    if live and not key:
        raise ValueError('Existing secure credential is missing.')
    policies = {role: RecordedPolicy(cfg['endpoint'], cfg['model'], key, system_prompt=prompt,
                    timeout=180., max_output_tokens=4096, json_mode=True, archive=output/'messages')
                for role, prompt in prompts.items()}
    guard = Guard(journal, policies, deadline)

    def forbidden(_):
        raise AssertionError('Offline check cannot invoke the model.')

    def timeout(*_):
        raise TimeoutError('Hard run deadline reached.')

    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(budget['run_seconds'])
    runner, service, result = None, None, {}
    status, error = 'PARTIAL', None
    try:
        check_static(item)
        implementation = Path(cfg['a1']['file'])
        if sha(implementation) != cfg['a1']['sha256']:
            raise ValueError('Frozen A1 implementation hash mismatch.')
        base = baseline(implementation)
        assert a1_resource_evidence.prompts(base.PROMPTS) == prompts
        team = AgentTeam(**{role: guard.policy(policy) if live else forbidden for role, policy in policies.items()})
        setup = cfg['a1_runner']
        runner = build_runner(item['source_root'], output, team, r12_implementation=implementation, strategy='A1',
            static_graph=Path(item['graph_csv']['file']), static_report=Path(item['native_report']['file']),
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
        if live:
            result = runner.run()
            complete = result['stop_reason'] in {'GRAPH_COMPLETE', 'BENCHMARK_BUDGET_COMPLETE'}
            status = 'COMPLETE' if complete and not result['protocol_failed_nodes'] else 'PARTIAL'
        else:
            inventory = runner.inventory()[0]
            result = {'inventory_sha256': hashlib.sha256(json.dumps(inventory, sort_keys=True).encode()).hexdigest(),
                      'candidate_cap': runner.limits.max_candidates, 'per_cwe_cap': runner.limits.per_cwe}
            status = 'OFFLINE_CHECKED'
        check_static(item)
    except TimeoutError:
        error = 'RUN_DEADLINE'
    except Exception as exc:
        error = type(exc).__name__
        status = 'FAILED'
        raise
    finally:
        signal.alarm(0)
        if runner is not None:
            runner.trace.close()
        unverified = [i for i in runner.candidates if i not in runner.reviews] if runner else []
        write_json(output/'verification-incomplete.json', unverified)
        write_json(output/'finished.json', {'sample': sample, 'status': status, 'error': error, 'result': result,
            'elapsed_seconds': round(time.monotonic()-started, 3), 'ledger': totals(journal.path),
            'selective_stats': service.stats if service else {}, 'fact_refs': service.refs if service else [],
            'verification_incomplete': len(unverified)})
        seal_files(output, [f for f in output.rglob('*') if f.is_file()], 'SHA256SUMS')


def batch(*, live):
    verify_seal(ROOT, 'SHA256SUMS')
    for path, digest in load(ROOT/'runtime-files.json').items():
        if sha(ROOT/'runtime'/path) != digest:
            raise ValueError('Frozen runtime hash mismatch.')
    if live:
        assert load(ROOT/'offline-summary.json')['checked'] == 12
        if not os.environ.get('OPENLUX_API_KEY'):
            from dotenv import dotenv_values
            credential = ROOT.parents[2]/'vEcho/.env'
            key = dotenv_values(credential).get('OPENLUX_API_KEY')
            if not key:
                raise ValueError('Existing secure credential is missing.')
            os.environ['OPENLUX_API_KEY'] = key
    folder = ROOT/('runs' if live else 'offline')
    folder.mkdir(exist_ok=False)

    def launch(sample):
        with (folder/f'{sample}.log').open('xb') as log:
            code = subprocess.call([sys.executable, '-B', __file__, 'run' if live else 'check', sample],
                                   stdout=log, stderr=subprocess.STDOUT)
        file = folder/sample/'finished.json'
        if file.exists():
            verify_seal(file.parent, 'SHA256SUMS')
            record = load(file)
        else:
            record = {'sample': sample, 'status': 'FAILED_CHILD', 'exit_code': code}
        print(sample, record['status'], flush=True)
        return record

    with ThreadPoolExecutor(max_workers=8) as threads:
        results = list(threads.map(launch, KEYS))
    if not live:
        assert all(x['status'] == 'OFFLINE_CHECKED' for x in results)
        write_json(ROOT/'offline-summary.json', {'checked': len(results), 'model_requests': 0, 'runs': results})
    else:
        write_json(ROOT/'batch-summary.json', {'runs': results, 'planned': len(KEYS), 'scoring': 'PENDING_OFFLINE'})
        seal_files(ROOT, [ROOT/'batch-summary.json', ROOT/'config.json'], 'batch.sha256')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('freeze', 'offline', 'start', 'run', 'check'))
    parser.add_argument('arg', nargs='?')
    args = parser.parse_args()
    if args.mode == 'freeze':
        freeze(Path(args.arg))
    elif args.mode in ('offline', 'start'):
        batch(live=args.mode == 'start')
    else:
        run(args.arg, live=args.mode == 'run')
