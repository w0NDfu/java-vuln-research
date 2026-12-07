"""Spend the already-protected remainder on the original pending Verification batches."""
import argparse
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import time

import execute
from java_vuln_research.work1_agent import a1_resource_evidence, candidate_capacity
from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.codeql_evidence import sha
from java_vuln_research.work1_agent.fasttrack import baseline, build_runner
from java_vuln_research.work1_agent.fasttrack_supplement import seal_files, verify_seal, write_json
from java_vuln_research.work1_agent.proposal.model import canonical_json


def load(path):
    return json.loads(path.read_bytes())


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()] if path.exists() else []


def main(root, output):
    sample = 'pool_0114'
    source = root/'runs'/sample
    verify_seal(source, 'SHA256SUMS')
    finish = load(source/'finished.json')
    assert finish['verification_incomplete'] == 5 and finish['ledger']['requests'] == 23
    cfg = load(root/'config.json')
    item = load(root/'codeql-evidence-manifest.json')['projects'][sample]
    execute.check_static(item)
    output.mkdir()
    messages = output/'messages'
    messages.mkdir()
    from dotenv import dotenv_values
    key = os.environ.get('OPENLUX_API_KEY') or dotenv_values(root.parents[2]/'vEcho/.env')['OPENLUX_API_KEY']
    policy = execute.RecordedPolicy(cfg['endpoint'], cfg['model'], key,
        system_prompt=load(root/'system-prompts.json')['verification'], timeout=180., max_output_tokens=4096,
        json_mode=True, archive=messages)
    journal = execute.RequestJournal(output/'requests.jsonl', max_requests=28, max_tokens=300000,
        max_seconds=1200, binding=f'protected-verification:{sha(source/"SHA256SUMS")}')
    old = finish['ledger']
    journal.requests = old['requests']
    journal.tokens = old['reported_tokens']+old['unknown_usage_reserved_tokens']
    started = time.monotonic()
    remaining = max(0, 1200-finish['elapsed_seconds'])
    guard = execute.Guard(journal, {'verification': policy}, started+remaining)
    guard.ceg_charged = old['ceg_attributed_tokens_estimate']+old['ceg_unknown_reserve']

    def forbidden(_):
        raise AssertionError('Only the original Verification policy may run.')

    def timeout(*_):
        raise TimeoutError('Original aggregate deadline reached.')

    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(max(1, int(remaining)))
    base = baseline(Path(cfg['a1']['file']))
    setup = cfg['a1_runner']
    runner = build_runner(item['source_root'], output, AgentTeam(forbidden, forbidden, guard.policy(policy)),
        r12_implementation=Path(cfg['a1']['file']), strategy='A1', static_graph=Path(item['graph_csv']['file']),
        static_report=Path(item['native_report']['file']),
        limits=base.BenchmarkLimits(max_candidates=None, per_cwe=None, **{
            k: setup[k] for k in ('max_focus','calls_per_focus','inventory_size','light_review')}),
        tool_limit=128, clip_source_windows=setup['clip_source_windows'], safe_read_repair=setup['safe_read_repair'],
        request_headroom=lambda: 28-journal.requests, token_headroom=lambda: max(0,300000-journal.tokens))
    guard.runner = runner
    candidate_capacity.install(runner)
    a1_resource_evidence.install(runner, automatic=False, physical_requests=lambda: journal.requests)
    runner.candidates = {r['candidate_path_id']: {k:v for k,v in r.items() if k!='filter_verdict'}
                         for r in rows(source/'candidates.jsonl')}
    runner.evidence = {r['evidence_id']:r for r in rows(source/'source-evidence.jsonl')}
    runner.reviews = {r['candidate_path_id']:r for r in rows(source/'reviews.jsonl')}
    original_candidates = deepcopy(runner.candidates)
    status, error = 'PARTIAL', None
    try:
        runner.review()
        assert runner.candidates == original_candidates
        execute.check_static(item)
        if all(identity in runner.reviews for identity in runner.candidates):
            status = 'COMPLETE'
    except TimeoutError:
        error = 'RUN_DEADLINE'
    finally:
        signal.alarm(0)
        runner.trace.close()
        for identity, candidate in runner.candidates.items():
            candidate['filter_verdict'] = runner.reviews.get(identity, {}).get('verdict', 'NOT_REVIEWED')
        retained = [c for c in runner.candidates.values() if c['filter_verdict']!='REJECTED']
        for name, values in (('candidates',list(runner.candidates.values())),('reviews',list(runner.reviews.values())),
                             ('benchmark-candidates',retained),('source-evidence',list(runner.evidence.values()))):
            (output/(name+'.jsonl')).write_text(''.join(canonical_json(v)+'\n' for v in values),encoding='utf-8')
        new = execute.totals(journal.path)
        ledger = deepcopy(old)
        for k in ('requests','reported_tokens','unknown_usage_reserved_tokens','ceg_attributed_tokens_estimate',
                  'ceg_unknown_reserve','verification_requests','failed_requests'):
            ledger[k] += new[k]
        ledger['reported_cost_values'] += new['reported_cost_values']
        final = deepcopy(finish)
        final.update(status=status,error=error,ledger=ledger,verification_incomplete=
            sum(identity not in runner.reviews for identity in runner.candidates),
            elapsed_seconds=finish['elapsed_seconds']+time.monotonic()-started,
            verification_completion_ledger=new, source_recovery_seal_sha256=sha(source/'SHA256SUMS'))
        final['result'].update(benchmark_candidates=len(retained),protection_rejected=
                              sum(r['verdict']=='REJECTED' for r in runner.reviews.values()))
        write_json(output/'run.json',final['result'])
        write_json(output/'finished.json',final)
        seal_files(output,[p for p in output.rglob('*') if p.is_file()],'SHA256SUMS')
        print(status,new,flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root',type=Path)
    parser.add_argument('output',type=Path)
    args=parser.parse_args()
    main(args.root,args.output)
