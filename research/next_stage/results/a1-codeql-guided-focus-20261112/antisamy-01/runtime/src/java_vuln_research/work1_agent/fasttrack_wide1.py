"""A1-Wide1: the frozen A1 reasoning chain with a bounded coverage loop."""
from __future__ import annotations

import argparse
from collections import deque
from dataclasses import asdict
import hashlib
import json
import math
import os
from pathlib import Path
import signal
import sys
import time

from .benchmark import source_safe
from .dag_harness import AgentTeam
from .experiment_policy import RequestJournal, audited_policy
from .fasttrack import baseline, build_runner
from .fasttrack_supplement import (json_rows, journal_totals, seal_files, sha, source_digest,
                                  source_windows, verify_seal, write_json)
from .harness import PolicyError, SUPPORTED_CWES
from .run_harness import OpenLuxChatPolicy, OPENLUX_ENDPOINT
from .candidate_capacity import install as install_unbounded, bounded_archive_context, review_pending

CONFIG = {'version': 'A1-Wide1-Candidate-Uncapped', 'batch_size': 4, 'reported_token_soft_stop': 2000000,
          'max_requests': 128, 'max_tools': 1024, 'max_seconds': 7200, 'completion_cap': 4096,
          'read': 180, 'connect': 15, 'write': 30, 'pool': 15, 'transport_retries': 0,
          'model': 'gpt-6.1-sol', 'max_candidates': None, 'per_cwe': None,
          'selection': 'existing CWE score groups, rank round-robin, stable file/line/ID; exact AST aliases; skip source actually sent',
          'hard_token_cap': None, 'scope': 'one J/0077 run; no probes/restarts'}


def append(path, row):
    with path.open('a', encoding='utf-8') as stream:
        stream.write(json.dumps(row, ensure_ascii=False) + '\n')
        stream.flush()
        os.fsync(stream.fileno())


class Deadline(PolicyError):
    stop_reason = 'RUN_TIME_LIMIT'


class RecordedTransport(OpenLuxChatPolicy):
    def request_body(self, context):
        body = super().request_body(context)
        append(self.logdir / 'transport-inputs.jsonl', {'phase': self.phase(), 'role': context['role'], 'body': body})
        return body

    def response_turn(self, raw):
        append(self.logdir / 'transport-raw-responses.jsonl', {'phase': self.phase(), 'raw': raw.decode('utf-8', errors='replace')})
        return super().response_turn(raw)


def coverage_order(runner):
    """Reuse the existing four score groups; do not invent scores for AST extras."""
    groups = {c: sorted(runner.full_rows, key=lambda r: (-r['scores'][c], r['file'], r['start_line'], r['method_id']))
              for c in SUPPORTED_CWES}
    ordered, seen, unmapped = [], set(), []
    for rank in range(len(runner.full_rows)):
        for cwe in SUPPORTED_CWES:
            row = groups[cwe][rank]
            canonical = runner.ast_ids.get(row['method_id'], row['method_id'])
            method = runner.ast.methods.get(canonical)
            if method is None:
                if row['method_id'] not in seen:
                    unmapped.append(row)
                    seen.add(row['method_id'])
                continue
            if canonical in seen:
                continue
            seen.add(canonical)
            ordered.append({**row, 'canonical_id': canonical, 'selection_group': cwe, 'selection_rank': rank,
                            'declaration': runner.ast.describe(method)})
    return ordered, unmapped


def initial_queue(runner, base):
    """The exact frozen initial Discovery and fallback queue construction."""
    inventory, ranked, all_rows = runner.inventory()
    write_json(runner.output / 'discovery-inventory.json',
               {'total_methods': len(all_rows), 'visible_methods': len(inventory), 'methods': inventory})
    value = runner.ask('discovery', {'supported_cwes': list(SUPPORTED_CWES), 'inventory': inventory,
                                   'guidance': {c: [v[2] for v in base.KNOWLEDGE[c]] for c in SUPPORTED_CWES}})
    for lead in value.get('leads', [])[:12]:
        try:
            runner.enqueue(lead)
        except (ValueError, AttributeError) as error:
            runner.event('discovery_lead_rejected', reason=str(error))
    model_queue = runner.queue[:]
    runner.queue = []
    for cwe in SUPPORTED_CWES:
        chosen = next((x for x in model_queue if x['cwe'] == cwe), None)
        if chosen:
            runner.queue.append(chosen)
            model_queue.remove(chosen)
        elif ranked[cwe]:
            runner.enqueue({'method_id': ranked[cwe][0], 'cwe': cwe, 'reason': 'Generic API/boundary recall fallback.'})
    runner.queue.extend(model_queue)
    for rank in range(min(4, len(all_rows))):
        for cwe in SUPPORTED_CWES:
            runner.enqueue({'method_id': ranked[cwe][rank], 'cwe': cwe, 'reason': 'Diverse static/boundary discovery prior.'})
    write_json(runner.output / 'initial-queue.json', runner.queue)


def execute(repository, directory, implementation, static_graph, static_report, *, policy_class=RecordedTransport, config=None):
    cfg = dict(CONFIG if config is None else config)
    directory.mkdir(parents=True, exist_ok=False)
    directory = directory.resolve()
    inputs = {'source_sha256': source_digest(repository),
              'files': {str(p.resolve()): sha(p) for p in (implementation, static_graph, static_report)}}
    base = baseline(implementation)
    write_json(directory / 'plan.json', {'config': cfg, 'inputs': inputs,
        'prompts': base.PROMPTS, 'candidate_logic': 'unchanged frozen A1',
        'source_windows': 'exact method intersection opt-in; original 160-line reader',
        'initial_queue_logic': 'frozen A1 Discovery and generic fallbacks; stage drains queue',
        'verification': 'original review() over only unreviewed/changed candidates, four per request',
        'soft_stop': 'no new batch after reported usage reaches threshold; current stage may drain',
        'token_estimate': 'original o200k estimate; not a provider upper bound; no hard token pool'})
    seal_files(directory, [directory / 'plan.json'], 'plan.sha256')
    journal = RequestJournal(directory / 'requests.jsonl', max_requests=cfg['max_requests'],
                             max_tokens=sys.maxsize, max_seconds=cfg['max_seconds'], binding=sha(directory / 'plan.json'))
    phase = 'initial'
    sent, attempted = [], []
    stages, proposals = [], []
    start_time = time.monotonic()
    runner = None
    verified_fingerprints = {}
    error = None
    before={**journal_totals(journal.path),'tools':0}

    def input_check():
        if source_digest(repository) != inputs['source_sha256'] or any(sha(Path(p)) != h for p,h in inputs['files'].items()):
            raise ValueError('FROZEN_INPUT_INTEGRITY_FAILURE')

    policies = {}
    for role, prompt in base.PROMPTS.items():
        policy = policy_class(OPENLUX_ENDPOINT, cfg['model'], os.environ.get('OPENLUX_API_KEY', ''),
                              system_prompt=prompt, timeout=180, max_output_tokens=cfg['completion_cap'], json_mode=True)
        policy.logdir, policy.phase = directory, lambda: phase
        wrapped = journal.wrap(policy)

        def observed(context, call=wrapped):
            current = {'phase': phase, 'role': context['role'], 'request': journal.requests + 1,
                       'windows': list(source_windows(context))}
            before = journal.requests
            try:
                turn = call(context)
            except Exception as exc:
                if journal.requests > before:
                    attempted.append(current)
                    append(directory / 'requests.jsonl', {'event': 'request_failed', 'phase': phase,
                        'role': context['role'], 'error_type': type(exc).__name__, 'error': str(exc),
                        'usage_unsettled': True, 'automatic_retry': False})
                raise
            if journal.requests > before:
                attempted.append(current)
                sent.append(current)
                append(directory / 'source-exposure.jsonl', current)
            return turn

        for attribute in ('system_prompt','max_output_tokens','model','endpoint'):
            setattr(observed,attribute,getattr(policy,attribute))
        policies[role] = audited_policy(observed, lambda **r: append(directory / 'receipts.jsonl', {'phase':phase, **r}),
                                       input_rate=0.000002, output_rate=0.000010, repair_in_harness=True, max_attempts=1)

    def save_stage(status, before, selected=None, detail=None):
        path = directory / 'stages' / phase
        path.mkdir(parents=True, exist_ok=False)
        retained = [{**c, 'filter_verdict': runner.reviews.get(i, {}).get('verdict', 'NOT_REVIEWED')}
                    for i,c in runner.candidates.items() if runner.reviews.get(i, {}).get('verdict') != 'REJECTED']
        for name, rows in [('candidates',list(runner.candidates.values())),('reviews',list(runner.reviews.values())),
                           ('benchmark-candidates',retained),('source-evidence',list(runner.evidence.values()))]:
            (path/(name+'.jsonl')).write_text(''.join(json.dumps(r,ensure_ascii=False)+'\n' for r in rows),encoding='utf-8')
        now = journal_totals(journal.path)
        result = {'phase':phase,'status':status,'selected':selected or [],'detail':detail,
                  'resources_total':now,'resources_phase':{k:now[k]-before[k] for k in now},
                  'tool_calls_total':runner.tool_calls,'tools_phase':runner.tool_calls-before.get('tools',0),
                  'elapsed_seconds':time.monotonic()-start_time,'pending_queue':list(runner.queue),
                  'proposals':[p for p in proposals if p['phase']==phase],
                  'unverified_candidates':[i for i in runner.candidates if i not in runner.reviews],
                  'retained':len(retained), 'stop':runner.stop,'last_error':runner.last_error}
        write_json(path/'stage.json',result)
        seal_files(path,list(path.iterdir()),'SHA256SUMS')
        stages.append(result)
        write_json(directory/'progress.json',{'phase':phase,'stages':stages,'resources':now,'stop':runner.stop})

    def verify_pending():
        saved = runner.candidates
        pending = {}
        for i,c in saved.items():
            fingerprint = hashlib.sha256(json.dumps({'candidate':c,'evidence':[runner.evidence[r] for r in c['evidence_refs']]},sort_keys=True).encode()).hexdigest()
            if i not in runner.reviews or verified_fingerprints.get(i) != fingerprint:
                pending[i] = c
        if not pending:
            runner.event('stage_verification_skipped', phase=phase, reason='NO_UNREVIEWED_OR_CHANGED_CANDIDATES')
            return
        review_pending(runner, pending)
        for i,c in pending.items():
            if i in runner.reviews:
                verified_fingerprints[i] = hashlib.sha256(json.dumps({'candidate':c,'evidence':[runner.evidence[r] for r in c['evidence_refs']]},sort_keys=True).encode()).hexdigest()

    def drain():
        while runner.queue and not runner.stop:
            if journal.requests >= cfg['max_requests']-1 or runner.tool_calls >= cfg['max_tools']-3:
                runner.event('stage_exploration_limited', phase=phase, reason='REQUEST_OR_TOOL_HEADROOM')
                break
            lead = runner.queue.pop(0)
            canonical = runner.ast_ids.get(lead['method_id'],lead['method_id'])
            if canonical in {runner.ast_ids.get(i,i) for i,_ in runner.explored}:
                runner.event('duplicate_method_focus_skipped',lead=lead,phase=phase)
                continue
            runner.explored.add((lead['method_id'],lead['cwe']))
            runner.event('wide_method_scheduled',phase=phase,lead=lead,canonical_id=canonical)
            runner.explore(lead)
            if runner.last_error:
                break
        verify_pending()

    old_handler = None
    def deadline_handler(*_):
        raise Deadline('A1-Wide1 global wall-time deadline reached.')

    try:
        runner = build_runner(repository,directory,AgentTeam(**policies),r12_implementation=implementation,strategy='A1',
            static_graph=static_graph,static_report=static_report,clip_source_windows=True,
            limits=base.BenchmarkLimits(max_candidates=None,per_cwe=None),tool_limit=cfg['max_tools'],
            request_headroom=lambda:cfg['max_requests']-journal.requests,token_headroom=lambda:sys.maxsize)
        runner.limits=base.BenchmarkLimits(max_focus=len(runner.methods)+len(runner.supplement),max_candidates=None,per_cwe=None)
        install_unbounded(runner)
        original_ask = runner.ask
        def ask(role, context):
            if role == 'reasoning':
                context = bounded_archive_context(context, len(runner.candidates))
            return original_ask(role, context)
        runner.ask = ask
        # Keep original read/proof validation; disclose exactly which declaration lines remain unknown.
        original_read, original_candidate = runner.read, runner.candidate
        def read(method_id,start=None,end=None):
            proof = original_read(method_id,start,end)
            method = runner.methods[proof['method_id']]
            proof.update(truncated=proof['start_line']>method.start_line or proof['end_line']<method.end_line,
                unknown_ranges=[[a,b] for a,b in ((method.start_line,proof['start_line']-1),(proof['end_line']+1,method.end_line)) if a<=b],
                canonical_method_id=runner.ast_ids.get(proof['method_id'],proof['method_id']))
            return proof
        def candidate(draft):
            item = {'phase':phase,'draft':draft,'request':journal.requests}
            proposals.append(item)
            try:
                old_ids=set(runner.candidates)
                identity=original_candidate(draft)
                if identity is None:
                    raise AssertionError('Unbounded admission returned no candidate identity.')
                item.update(candidate_id=identity,status='DUPLICATE' if identity in old_ids else 'ACCEPTED_UNCONFIRMED')
                return identity
            except Exception as exc:
                item.update(status='REJECTED_PROTOCOL',reason=str(exc))
                raise
        runner.read, runner.candidate = read, candidate
        if hasattr(signal,'setitimer'):
            old_handler=signal.signal(signal.SIGALRM,deadline_handler)
            signal.setitimer(signal.ITIMER_REAL,max(0.001,cfg['max_seconds']-(time.time()-journal.created_at)))
        before={**journal_totals(journal.path),'tools':0}
        initial_queue(runner,base)
        order,unmapped=coverage_order(runner)
        write_json(directory/'coverage-order.json',{'ordered':order,'unmapped':unmapped})
        runner.limits=base.BenchmarkLimits(max_focus=len(order),max_candidates=None,per_cwe=None)
        drain()
        save_stage('COMPLETE' if not runner.stop and not runner.last_error and not runner.queue else 'PARTIAL',before)
        batch=0
        while not runner.stop and not runner.last_error:
            if runner.queue or journal.requests>=cfg['max_requests']-1 or runner.tool_calls>=cfg['max_tools']-3:
                break
            if journal_totals(journal.path)['reported_tokens']>=cfg['reported_token_soft_stop']:
                runner.event('wide_soft_stop',reason='REPORTED_TOKEN_SOFT_STOP')
                break
            exposed=[w for record in sent for w in record['windows']]
            chosen=[]
            for row in order:
                method=row['declaration']
                if any(w['file']==method['file'] and w['start_line']<=method['end_line'] and w['end_line']>=method['start_line'] for w in exposed):
                    continue
                chosen.append(row)
                if len(chosen)==cfg['batch_size']:
                    break
            if not chosen:
                runner.event('wide_exhausted',reason='NO_UNEXPOSED_MAPPED_METHODS')
                break
            batch+=1
            phase=f'batch-{batch:03d}'
            before={**journal_totals(journal.path),'tools':runner.tool_calls}
            runner.event('wide_batch_selected',phase=phase,methods=chosen)
            input_check()
            for row in chosen:
                runner.read(row['method_id'])
                runner.enqueue({'method_id':row['method_id'],'cwe':row['selection_group'],
                                'reason':'Unexposed exact method selected by frozen full-index round-robin.'})
            drain()
            save_stage('COMPLETE' if not runner.stop and not runner.last_error and not runner.queue else 'PARTIAL',before,chosen)
    except Exception as exc:
        error={'type':type(exc).__name__,'message':str(exc)}
        if runner is not None and not any(s['phase']==phase for s in stages):
            save_stage('PARTIAL',before,detail=error)
    finally:
        if old_handler is not None:
            signal.setitimer(signal.ITIMER_REAL,0)
            signal.signal(signal.SIGALRM,old_handler)
        if runner is not None:
            runner.checkpoint()
            runner.trace.close()
        try:
            input_check()
        except Exception as exc:
            error={'type':type(exc).__name__,'message':str(exc)}
        resources=journal_totals(journal.path)
        status='FAILED' if runner is None else 'PARTIAL' if error or runner.stop or runner.last_error else 'NORMAL_LIMIT_STOP' if runner.queue or resources['reported_tokens']>=cfg['reported_token_soft_stop'] or journal.requests>=cfg['max_requests']-1 else 'EXHAUSTED'
        final={'status':status,'error':error,'resources':resources,'elapsed_seconds':time.monotonic()-start_time,
               'tool_calls':runner.tool_calls if runner else 0,'stages':stages,'stop':runner.stop if runner else None,
               'unverified_candidates':[i for i in runner.candidates if i not in runner.reviews] if runner else [],
               'attempted_source_requests':attempted,'candidate_proposals':proposals,
               'semantic_confirmation':'UNCONFIRMED_ONLY_ORIGINAL_A1_RULES',
               'scorable_completed_stages':[s['phase'] for s in stages if s['status']=='COMPLETE']}
        write_json(directory/'result.json',final)
        seal_files(directory,[p for p in directory.rglob('*') if p.is_file()],'SHA256SUMS')
    return final


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for field in ('repository','output','implementation','static-graph','static-report'):
        parser.add_argument('--'+field,type=Path,required=True)
    args=parser.parse_args()
    if args.output.resolve().is_relative_to(args.repository.resolve()):
        parser.error('Outputs must stay outside source.')
    result=execute(args.repository,args.output,args.implementation,args.static_graph,args.static_report)
    print(json.dumps({k:v for k,v in result.items() if k not in ('stages','attempted_source_requests','candidate_proposals')},indent=2))


if __name__=='__main__':
    main()
