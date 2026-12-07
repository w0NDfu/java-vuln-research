"""Send only the complete, previously budget-rejected requests from a sealed batch."""
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from java_vuln_research.work1_agent import a1_resource_evidence, candidate_capacity
from java_vuln_research.work1_agent.a1_ceg import install_ceg
from java_vuln_research.work1_agent.codeql_evidence import CodeQLEvidenceProvider, sha
from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
from java_vuln_research.work1_agent.fasttrack import baseline, build_runner
from java_vuln_research.work1_agent.fasttrack_supplement import seal_files, verify_seal, write_json
from java_vuln_research.work1_agent.harness import ModelTurn, PolicyError
from java_vuln_research.work1_agent.run_harness import OpenLuxChatPolicy


def rows(path):
    with path.open(encoding='utf-8') as stream:
        for line in stream:
            yield json.loads(line)


def body_key(policy, context):
    body = json.dumps(policy.request_body(context), ensure_ascii=False, separators=(',', ':')).encode()
    return hashlib.sha256(body).hexdigest(), len(body)


def reconstruct(original, sample_id, cfg, prompts, ledger, expected, archived, target, *, continuation=None):
    """Replay recorded responses locally so original JSON insertion order is recoverable."""
    dispatched = [r for r in ledger if r['event'] in ('request_started', 'not_admitted')]
    responses = {r['request_num']: r for r in ledger if r['event'] == 'response'}
    if len(responses) != len(dispatched)-1:
        raise ValueError('Original replay ledger contains missing responses.')
    budget = cfg['resource_budget_per_arm']
    requests, charged = 0, 0
    sealed_context = None

    def fake(role):
        policy = OpenLuxChatPolicy(cfg['endpoint'], cfg['model'], '', system_prompt=prompts[role],
            timeout=cfg['transport']['read_seconds'], max_output_tokens=budget['completion_tokens_per_request'],
            json_mode=cfg['json_mode'])

        def answer(context):
            nonlocal requests, charged, sealed_context
            if continuation is not None and sealed_context is not None:
                return continuation.call(role, context)
            row = dispatched[requests]
            digest, size = body_key(policy, context)
            if (digest, size) != (row['request_key'], row['request_bytes']) or role != row['role']:
                raise ValueError(f'{sample_id} reconstructed {role} request {requests+1} differs from the sealed ledger.')
            if row['event'] == 'not_admitted':
                if row != expected or archived != context:
                    raise ValueError(f'{sample_id} final request differs from its sealed trace.')
                sealed_context = context
                if continuation is not None:
                    return continuation.accept_replay(requests, charged, policy, context)
                raise BudgetExceeded(row['reason'])
            requests += 1
            response = responses[row['request_num']]
            charged += response['charged_tokens']
            return ModelTurn(response['content'], response['usage'], response['metadata'])
        return answer

    manifest = original/cfg['ceg_manifest']['file']
    inputs = json.loads(manifest.read_text())['projects'][sample_id]
    implementation = Path(cfg['a1']['file'])
    if sha(implementation) != cfg['a1']['sha256']:
        raise ValueError('Frozen A1 implementation has changed.')
    provider = CodeQLEvidenceProvider(manifest, cfg['ceg_manifest']['sha256'], sample_id, inputs['source_root'])
    setup = cfg['a1_runner']
    def request_count():
        return continuation.journal.requests if continuation is not None and sealed_context is not None else requests

    def token_count():
        return continuation.journal.tokens if continuation is not None and sealed_context is not None else charged

    runner = build_runner(inputs['source_root'], target, AgentTeam(**{role: fake(role) for role in prompts}),
        r12_implementation=implementation, strategy='A1', static_graph=provider.graph_path,
        static_report=provider.static_report,
        limits=baseline(implementation).BenchmarkLimits(max_candidates=None, per_cwe=None, **{
            key: setup[key] for key in ('max_focus', 'calls_per_focus', 'inventory_size', 'light_review')}),
        tool_limit=budget['tools'], clip_source_windows=setup['clip_source_windows'],
        safe_read_repair=setup['safe_read_repair'], request_headroom=lambda: budget['model_requests']-request_count(),
        token_headroom=lambda: max(0, budget['token_limit']-token_count()))
    try:
        candidate_capacity.install(runner)
        a1_resource_evidence.install(runner, automatic=False, physical_requests=request_count)
        install_ceg(runner, provider)
        result = runner.run()
    finally:
        runner.trace.close()
    if sealed_context is None or requests != len(responses):
        raise ValueError(f'{sample_id} never reached its original rejected packet.')
    if continuation is not None:
        return result
    return sealed_context


def replay_plan(original, cfg, prompts):
    verify_seal(original, 'SHA256SUMS')
    summary = json.loads((original/'batch-summary.json').read_text())
    if len(summary['arms']) != 24 or any(row['status'] != 'COMPLETE' for row in summary['arms']):
        raise ValueError('Expected all 24 original arms to be sealed and complete.')
    plans = []
    for sample in json.loads((original/'samples.json').read_text())['projects']:
        sample_id = sample['pool_id']
        arm = original/'arms'/sample_id/'B'
        verify_seal(arm, 'SHA256SUMS')
        ledger = list(rows(arm/'requests.jsonl'))
        rejected = [row for row in ledger if row['event'] == 'not_admitted'
                    and row.get('reason') == 'FULL_FACT_PACKAGE_NOT_ADMITTED']
        sent = {row['request_key'] for row in ledger if row['event'] == 'request_started'}
        if len(rejected) != 1 or rejected[0]['request_key'] in sent:
            raise ValueError(f'Expected one never-sent full-fact request in {sample_id}.')
        original_row = rejected[0]
        trace_inputs = [row['context'] for row in rows(arm/'trace.jsonl') if row.get('event') == 'model_input']
        context = trace_inputs[-1]
        if (context.get('role') != 'reasoning' or len(context['codeql_facts']) != original_row['full_fact_count']
                or context['focus']['method_id'] != original_row['focus']):
            raise ValueError(f'Original complete packet changed in {sample_id}.')
        plans.append((sample_id, original_row, context, ledger))
    if len(plans) != 12:
        raise ValueError('The authorized replay set contains exactly 12 original requests.')
    with TemporaryDirectory(prefix='ceg-reconstruct-') as folder:
        def restore(job):
            sample, row, context, ledger = job
            target = Path(folder)/sample
            target.mkdir()
            rebuilt = reconstruct(original, sample, cfg, prompts, ledger, row, context, target)
            print(sample, 'HASH_VERIFIED', flush=True)
            return sample, row, rebuilt
        with ThreadPoolExecutor(max_workers=4) as executor:
            return list(executor.map(restore, plans))


def send_plan(original, output, credential_file, cfg, prompts, plan, *, continuation_seal=None):
    options = {'system_prompt': prompts['reasoning'], 'timeout': cfg['transport']['read_seconds'],
               'max_output_tokens': cfg['resource_budget_per_arm']['completion_tokens_per_request'],
               'json_mode': cfg['json_mode']}
    if cfg['model'] != 'gpt-6-luna' or cfg['transport']['sdk_retries'] != 0:
        raise ValueError('The frozen transport configuration is unexpected.')
    key = os.environ.get('OPENLUX_API_KEY')
    if not key:
        from dotenv import dotenv_values
        key = dotenv_values(credential_file).get('OPENLUX_API_KEY')
    if not key:
        raise ValueError('Missing the existing OpenLux credential.')
    output.mkdir(exist_ok=False)
    write_json(output/'plan.json', {'original': str(original), 'model': cfg['model'],
               'mode': 'Single exact-body dispatch per previously unadmitted original request',
               'continuation_seal': continuation_seal,
               'max_parallel_requests': 8, 'automatic_retries': 0,
               'items': [{'sample': sample, **row} for sample, row, _ in plan]})

    def dispatch(item):
        sample, row, context = item
        policy = OpenLuxChatPolicy(cfg['endpoint'], cfg['model'], key, **options)
        if body_key(policy, context) != (row['request_key'], row['request_bytes']):
            raise ValueError(f'Verified request changed before dispatch: {sample}')
        target = output/sample
        target.mkdir()
        receipt = {'sample': sample, 'model': cfg['model'], 'request_key': row['request_key'],
                   'full_fact_count': row['full_fact_count'], 'request_bytes': row['request_bytes'],
                   'original_reserve_estimate': row['reserved_tokens']}
        write_json(target/'request-started.json', {**receipt, 'started_unix': time.time()})
        start = time.monotonic()
        policy.deadline = start + cfg['resource_budget_per_arm']['run_seconds']
        try:
            turn = policy(context)
        except PolicyError as error:
            receipt.update(status='PROVIDER_OR_TRANSPORT_FAILURE', error=str(error), usage=None,
                           unknown_usage_estimate=row['reserved_tokens'])
        else:
            receipt.update(status='RESPONSE', content=turn.content, usage=dict(turn.usage), metadata=dict(turn.metadata))
            if type(turn.usage.get('total_tokens')) is not int:
                receipt['unknown_usage_estimate'] = row['reserved_tokens']
        receipt['seconds'] = round(time.monotonic()-start, 3)
        write_json(target/'receipt.json', receipt)
        seal_files(target, list(target.iterdir()), 'SHA256SUMS')
        print(sample, receipt['status'], flush=True)
        return {k: v for k, v in receipt.items() if k != 'content'}

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(dispatch, plan))
    write_json(output/'summary.json', {'dispatches': len(results), 'responses': sum(r['status'] == 'RESPONSE' for r in results),
               'reported_tokens': sum((r['usage'] or {}).get('total_tokens', 0) for r in results
                                      if type((r['usage'] or {}).get('total_tokens')) is int),
               'unknown_usage_estimates': sum(r.get('unknown_usage_estimate', 0) for r in results),
               'original_batch_unchanged': True, 'items': results})
    seal_files(output, sorted(f for f in output.rglob('*') if f.is_file()), 'SHA256SUMS')


def main(original, output, credential_file, *, send):
    pair = json.loads((original/'pair-config.json').read_text())
    cfg = pair['arms']['B']
    prompts = json.loads((original/'system-prompts.json').read_text())
    if pair['parallelism'] != 8:
        raise ValueError('The frozen parallelism is unexpected.')
    plan = replay_plan(original, cfg, prompts)
    if send:
        send_plan(original, output, credential_file, cfg, prompts, plan)
    else:
        print(json.dumps({'verified_exact_requests': len(plan),
                          'fact_counts': {sample: row['full_fact_count'] for sample, row, _ in plan}}), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('original', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('credential_file', type=Path)
    parser.add_argument('--send', action='store_true')
    args = parser.parse_args()
    main(args.original, args.output, args.credential_file, send=args.send)
