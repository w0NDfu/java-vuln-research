"""Freeze and start the Full-Facts experiment on the lab host."""
from concurrent.futures import ThreadPoolExecutor, as_completed
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from java_vuln_research.work1_agent import a1_resource_evidence, candidate_capacity
from java_vuln_research.work1_agent.a1_ceg import install_ceg
from java_vuln_research.work1_agent.codeql_evidence import CodeQLEvidenceProvider, sha, source_hash, table_hash
from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded, RequestJournal, _token_encoding
from java_vuln_research.work1_agent.fasttrack import baseline, build_runner
from java_vuln_research.work1_agent.fasttrack_supplement import seal_files, verify_seal, write_json
from java_vuln_research.work1_agent.harness import PolicyError
from java_vuln_research.work1_agent.run_harness import OpenLuxChatPolicy

MODEL = 'gpt-6-luna'
PARALLELISM = 8
FULL_REJECTED = 'FULL_FACT_PACKAGE_NOT_ADMITTED'
PRIOR_RECEIPT = 'b73a6330296eb5089fbf19e164884bdb2232486a1b3f88f20927d99fa13284c9'
PROVIDER_FILE = 'src/java_vuln_research/work1_agent/codeql_evidence.py'
ROOT = Path(__file__).resolve().parent


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def checked(record):
    path = Path(record['file'])
    if sha(path) != record['sha256']:
        raise ValueError(f'Frozen input hash mismatch: {path.name}')
    return path


def freeze(previous):
    verify_seal(previous, 'SHA256SUMS')
    assert sha(previous/'freeze-receipt.json') == PRIOR_RECEIPT
    pair = load(previous/'pair-config.json')
    runtime = load(previous/'runtime-files.json')
    for name, digest in runtime.items():
        if name != PROVIDER_FILE and sha(ROOT/'runtime'/name) != digest:
            raise ValueError(f'Unexpected runtime change: {name}')
    for arm in pair['arms'].values():
        arm['model'] = MODEL
        for cap in ('max_facts', 'max_fact_json_bytes', 'max_native_path_points'):
            del arm['ceg'][cap]
        arm['ceg']['supply'] = 'All associated original records and every original Native path point'
        arm['ceg']['admission'] = FULL_REJECTED
    assert {k for k in pair['arms']['A'] if pair['arms']['A'][k] != pair['arms']['B'][k]} == {'ceg_enabled'}
    pair.update(parallelism=PARALLELISM, ready_for_launch=True, source_freeze_receipt_sha256=PRIOR_RECEIPT,
                provider_sha256=sha(ROOT/'runtime'/PROVIDER_FILE), driver_sha256=sha(Path(__file__)),
                admission='Actual request_body system and user messages, existing estimate margin and completion reserve',
                request_retry=0)
    files = ('samples.json', 'detector-inputs.json', 'codeql-evidence-manifest.json', 'system-prompts.json')
    for name in files:
        (ROOT/name).write_bytes((previous/name).read_bytes())
    runtime[PROVIDER_FILE] = pair['provider_sha256']
    write_json(ROOT/'runtime-files.json', runtime)
    for arm in pair['arms'].values():
        arm['runtime_fingerprints']['sha256'] = sha(ROOT/'runtime-files.json')
    write_json(ROOT/'pair-config.json', pair)
    seal_files(ROOT, [ROOT/name for name in (*files, 'runtime-files.json', 'pair-config.json', Path(__file__).name)], 'SHA256SUMS')


def verify_project(item):
    if source_hash(Path(item['source_root'])) != item['source_tree_sha256']:
        raise ValueError('Frozen source changed')
    for field in ('graph_csv', 'native_sarif', 'native_report', 'database_metadata', 'database_source_zip',
                  'query_execution_receipt', 'native_execution_receipt'):
        checked(item[field])
    tables = item['database_table_fingerprint']
    if table_hash(Path(tables['directory'])) != tables['tree_sha256']:
        raise ValueError('Frozen CodeQL tables changed')


def estimate(body, completion):
    material = json.dumps(body['messages'], ensure_ascii=False, separators=(',', ':'))
    encoding = _token_encoding()
    if encoding is None:
        inputs = len(material.encode('utf-8'))
        method = 'utf8_bytes_fallback'
    else:
        inputs = len(encoding.encode(material, disallowed_special=()))
        method = 'o200k_base_estimate'
    return inputs, inputs + max(512, inputs // 5) + completion, method


def budgeted(policy, journal, deadline, batch_stop):
    def call(context):
        if batch_stop.exists():
            raise PolicyError('Shared batch stopped before provider dispatch.')
        body = policy.request_body(context)
        payload = json.dumps(body, ensure_ascii=False, separators=(',', ':')).encode()
        identity = hashlib.sha256(payload).hexdigest()
        inputs, reserve, method = estimate(body, policy.max_output_tokens)
        facts = context.get('codeql_facts')
        has_package = context['role'] == 'reasoning' and isinstance(facts, list)
        record = {'request_key': identity, 'role': context['role'], 'model': policy.model,
                  'input_tokens_estimate': inputs, 'reserve_method': method, 'reserved_tokens': reserve,
                  'remaining_tokens': journal.max_tokens - journal.tokens, 'request_bytes': len(payload),
                  'full_fact_count': len(facts) if has_package else 0,
                  'focus': context.get('focus', {}).get('method_id') if isinstance(context.get('focus'), dict) else None}
        if journal.requests >= journal.max_requests or journal.tokens + reserve > journal.max_tokens or time.monotonic() >= deadline:
            reason = FULL_REJECTED if has_package else 'RESOURCE_BUDGET_EXHAUSTED'
            journal.append({'event': 'not_admitted', 'reason': reason, **record})
            raise BudgetExceeded(reason)
        if batch_stop.exists():
            raise PolicyError('Shared batch stopped before provider dispatch.')
        request_num = journal.requests + 1
        journal.append({'event': 'request_started', 'request_num': request_num, **record})
        journal.requests = request_num
        journal.tokens += reserve
        started = time.monotonic()
        policy.deadline = deadline
        try:
            turn = policy(context)
        except PolicyError as error:
            error_text = str(error)
            transport = {}
            if error_text.startswith('OpenLux request failed '):
                transport = json.loads(error_text.removeprefix('OpenLux request failed '))
            code = transport.get('error_type')
            status = {'AuthenticationError': 401, 'PermissionDeniedError': 403, 'NotFoundError': 404,
                      'BadRequestError': 400}.get(code)
            journal.append({'event': 'request_failed', 'request_num': request_num, 'transport': transport,
                            'error': error_text, 'duration_s': round(time.monotonic()-started, 3), **record})
            if status in (401, 403, 404) or (context['role'] == 'discovery' and status == 400) or 'different or unidentified model' in error_text:
                batch_stop.touch()
            raise
        total = turn.usage.get('total_tokens')
        charged = total if type(total) is int and total >= 0 else reserve
        journal.tokens += charged - reserve
        journal.append({'event': 'response', 'request_num': request_num, 'charged_tokens': charged,
                        'usage': dict(turn.usage), 'metadata': dict(turn.metadata), 'content': turn.content,
                        'duration_s': round(time.monotonic()-started, 3), **record})
        if journal.tokens > journal.max_tokens:
            raise BudgetExceeded('Reported usage exceeded the local admission estimate and exhausted the arm budget.')
        return turn
    return call


def summarize(path):
    rows = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    started = {row['request_num']: row for row in rows if row['event'] == 'request_started'}
    responses = {row['request_num']: row for row in rows if row['event'] == 'response'}
    known = {i: r['usage']['total_tokens'] for i, r in responses.items()
             if type(r['usage'].get('total_tokens')) is int and r['usage']['total_tokens'] >= 0}
    return {'requests': len(started), 'reported_tokens': sum(known.values()),
            'unknown_usage_reserved_tokens': sum(r['reserved_tokens'] for i, r in started.items() if i not in known),
            'full_fact_packets_sent': sum(r['full_fact_count'] > 0 for r in started.values()),
            'full_fact_packets_with_response': sum(r['full_fact_count'] > 0 for r in responses.values()),
            'full_fact_packets_not_admitted': sum(r.get('reason') == FULL_REJECTED for r in rows),
            'transport_failures': sum(r['event'] == 'request_failed' for r in rows)}


def run_arm(key, arm, *, live):
    pair = load(ROOT/'pair-config.json')
    cfg = pair['arms'][arm]
    item = load(ROOT/'codeql-evidence-manifest.json')['projects'][key]
    path = ROOT/('arms' if live else 'preflight')/key/arm
    path.mkdir(parents=True, exist_ok=False)
    batch_stop = ROOT/'BATCH_STOP'
    budget = cfg['resource_budget_per_arm']
    started = time.monotonic()
    deadline = started + budget['run_seconds']
    journal = RequestJournal(path/'requests.jsonl', max_requests=budget['model_requests'],
                             max_tokens=budget['token_limit'], max_seconds=budget['run_seconds'],
                             binding=f"{sha(ROOT/'pair-config.json')}:{key}:{arm}")
    setup = cfg['a1_runner']
    impl = checked(cfg['a1'])
    prompts = load(ROOT/cfg['system_prompts']['file'])
    result, runner = {}, None
    status, error = 'PARTIAL', None

    def alarm(*_):
        raise TimeoutError('Hard run deadline reached.')

    def offline_only(_):
        raise AssertionError('Offline construction must not dispatch.')

    signal.signal(signal.SIGALRM, alarm)
    signal.alarm(budget['run_seconds'])
    try:
        verify_project(item)
        if live:
            api_key = os.environ['OPENLUX_API_KEY']
            team = AgentTeam(**{
                role: budgeted(OpenLuxChatPolicy(cfg['endpoint'], cfg['model'], api_key, system_prompt=prompt,
                    timeout=cfg['transport']['read_seconds'], max_output_tokens=budget['completion_tokens_per_request'],
                    json_mode=cfg['json_mode']), journal, deadline, batch_stop)
                for role, prompt in prompts.items()})
        else:
            team = AgentTeam(offline_only, offline_only, offline_only)
        base = baseline(impl)
        assert prompts == a1_resource_evidence.prompts(base.PROMPTS)
        runner = build_runner(item['source_root'], path, team, r12_implementation=impl, strategy='A1',
                              static_graph=Path(item['graph_csv']['file']), static_report=Path(item['native_report']['file']),
                              limits=base.BenchmarkLimits(max_candidates=None, per_cwe=None, **{
                                  k: setup[k] for k in ('max_focus', 'calls_per_focus', 'inventory_size', 'light_review')}),
                              tool_limit=budget['tools'], clip_source_windows=setup['clip_source_windows'],
                              safe_read_repair=setup['safe_read_repair'],
                              request_headroom=lambda: journal.max_requests-journal.requests,
                              token_headroom=lambda: max(0, journal.max_tokens-journal.tokens))
        candidate_capacity.install(runner)
        a1_resource_evidence.install(runner, automatic=False, physical_requests=lambda: journal.requests)
        provider = None
        if cfg['ceg_enabled']:
            manifest = checked({**cfg['ceg_manifest'], 'file': str(ROOT/cfg['ceg_manifest']['file'])})
            provider = CodeQLEvidenceProvider(manifest, cfg['ceg_manifest']['sha256'], key, item['source_root'])
            assert runner.retrieval.graph.sha256 == provider.graph_sha256
            assert runner.retrieval.static_sha256 == provider.report_sha256
        install_ceg(runner, provider)
        if live:
            result = runner.run()
            if result['stop_reason'] in {'GRAPH_COMPLETE', 'BENCHMARK_BUDGET_COMPLETE'} and not result['protocol_failed_nodes']:
                status = 'COMPLETE'
        else:
            inventory = runner.inventory()[0]
            result['inventory_sha256'] = hashlib.sha256(json.dumps(inventory, sort_keys=True).encode()).hexdigest()
            result['ceg_enabled'] = cfg['ceg_enabled']
            if provider is not None:
                observed = []
                for method_id, method in runner.methods.items():
                    facts, stats = provider.pack(method_id, [{
                        'method_id': method_id, 'file': method.repository_relative_path,
                        'start_line': method.start_line, 'end_line': method.end_line,
                    }], runner.methods)
                    assert stats['selected'] == stats['eligible']
                    assert not stats['truncated_count'] and not stats['truncated_bytes'] and not stats['omitted_path_points']
                    observed.append((len(facts), stats['utf8_bytes'],
                                     max((len(f.get('path_points', ())) for f in facts), default=0)))
                    if len(facts) > 8 and stats['utf8_bytes'] > 12000 and observed[-1][2] > 8:
                        break
                    if len(observed) >= 20:
                        break
                result['tested_focus_packets'] = len(observed)
                result['max_facts'] = max((row[0] for row in observed), default=0)
                result['max_fact_bytes'] = max((row[1] for row in observed), default=0)
                result['max_native_path_points'] = max((row[2] for row in observed), default=0)
            status = 'OFFLINE_CHECKED'
        if provider is not None:
            result['provider_stats'] = provider.stats
        verify_project(item)
    except TimeoutError:
        error = 'RUN_DEADLINE'
    except Exception as exc:
        error = type(exc).__name__
        status = 'FAILED'
        batch_stop.touch()
        raise
    finally:
        signal.alarm(0)
        if runner is not None:
            runner.trace.close()
        write_json(path/'finished.json', {'sample': key, 'arm': arm, 'status': status, 'error': error,
                                          'elapsed_seconds': round(time.monotonic()-started, 3),
                                          'ledger': summarize(journal.path), 'result': result})
        seal_files(path, [f for f in path.iterdir() if f.is_file()], 'SHA256SUMS')


def batch(live, credential_file):
    verify_seal(ROOT, 'SHA256SUMS')
    pair = load(ROOT/'pair-config.json')
    for name, digest in load(ROOT/'runtime-files.json').items():
        if sha(ROOT/'runtime'/name) != digest:
            raise ValueError(f'Frozen runtime changed: {name}')
    checked(pair['arms']['A']['iris'])
    samples = [row['pool_id'] for row in load(ROOT/'samples.json')['projects']]
    if live:
        preflight = load(ROOT/'preflight-summary.json')
        assert preflight['checked_arms'] == 2*len(samples) and preflight['pair_sha256'] == sha(ROOT/'pair-config.json')
        if not os.environ.get('OPENLUX_API_KEY'):
            from dotenv import dotenv_values
            key = dotenv_values(credential_file).get('OPENLUX_API_KEY')
            if not key:
                raise ValueError('Missing OpenLux credential.')
            os.environ['OPENLUX_API_KEY'] = key
    mode = 'arms' if live else 'preflight'
    (ROOT/mode).mkdir(exist_ok=False)
    plan = [(key, arm) for key in samples for arm in ('A', 'B')]

    def launch(job):
        if (ROOT/'BATCH_STOP').exists():
            return {'sample': job[0], 'arm': job[1], 'status': 'NOT_STARTED_SHARED_STOP'}
        with (ROOT/mode/f'{job[0]}-{job[1]}.log').open('xb') as log:
            code = subprocess.call([sys.executable, '-B', __file__, 'arm' if live else 'check-arm', *job],
                                   stdout=log, stderr=subprocess.STDOUT)
        receipt = ROOT/mode/job[0]/job[1]/'finished.json'
        if not receipt.is_file() or code:
            (ROOT/'BATCH_STOP').touch()
            return {'sample': job[0], 'arm': job[1], 'status': 'FAILED_CHILD', 'exit_code': code}
        verify_seal(receipt.parent, 'SHA256SUMS')
        return load(receipt)

    results = []
    with ThreadPoolExecutor(max_workers=PARALLELISM) as slots:
        jobs = [slots.submit(launch, job) for job in plan]
        for pending in as_completed(jobs):
            item = pending.result()
            results.append(item)
            print(item['sample'], item['arm'], item['status'], flush=True)
    if not live:
        assert len(results)==len(plan) and all(r['status']=='OFFLINE_CHECKED' for r in results)
        for key in samples:
            arms = [r for r in results if r['sample']==key]
            assert arms[0]['result']['inventory_sha256'] == arms[1]['result']['inventory_sha256']
        write_json(ROOT/'preflight-summary.json', {'checked_arms': len(results),
                   'pair_sha256': sha(ROOT/'pair-config.json'), 'live_model_requests': 0, 'arms': results})
    else:
        write_json(ROOT/'batch-summary.json', {'planned_arms': len(plan), 'max_concurrent_requests': PARALLELISM,
                   'shared_stop': (ROOT/'BATCH_STOP').exists(), 'arms': results, 'scoring': 'PENDING_OFFLINE'})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('freeze', 'preflight', 'start', 'arm', 'check-arm'))
    parser.add_argument('args', nargs='*')
    args = parser.parse_args()
    if args.mode == 'freeze':
        freeze(Path(args.args[0]))
    elif args.mode in ('start', 'preflight'):
        batch(args.mode == 'start', Path(args.args[0]) if args.args else None)
    else:
        run_arm(*args.args, live=args.mode == 'arm')
