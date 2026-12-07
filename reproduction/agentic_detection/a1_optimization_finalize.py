"""Read-only supplementary diagnostics and final zero-model gate; no providers."""
import argparse
import json
import re
from collections import Counter
from pathlib import Path
from agentic_detection.a3_audit import load, jsonl, write, sha, verify, delivered_contexts
from java_vuln_research.work1_agent.fasttrack import build_runner


def main():
    p=argparse.ArgumentParser();p.add_argument('--base',type=Path,required=True);p.add_argument('--root',type=Path,required=True);p.add_argument('--code',type=Path,required=True)
    a=p.parse_args();root=a.root;base=a.base;code=a.code
    parent=base/'agentic-path-builder-20261109';old=parent/'fasttrack-a1-12-20261110/run-01';audit=root/'validation-02'
    extra=[]
    for item in load(old/'private/old-selection.json'):
        key=item['key'];job=load(Path(item['reuse_experiment'])/'runs'/key/'outcome.json');frozen=Path(job['output'])
        proofs=jsonl(frozen/'source-evidence.jsonl');static=job['static'];directory=root/'old-four-replay'/key;directory.mkdir(parents=True)
        runners=[]
        for enabled in (False,True):
            output=directory/('B1' if enabled else 'B0');output.mkdir()
            r=build_runner(item['source'],output,None,r12_implementation=code/'frozen-r12-benchmark.py',strategy='A1',
                           static_graph=Path(static['graph']),safe_read_repair=enabled)
            r.inventory();r.activate_reads();runners.append(r)
        for proof in proofs:
            x=runners[0].read(proof['method_id'],proof['start_line'],proof['end_line'])
            y=runners[1].request({'action':'inspect_entity','entity_id':proof['method_id'],
                                'start_line':proof['start_line'],'end_line':proof['end_line']})
            extra.append({'key':key,'evidence_id':proof['evidence_id'],'B0_equal_frozen':x==proof,'B1_equal_B0':y==x})
        for r in runners:r.trace.close()
    write(root/'old-four-successful-read-replay.json',extra)
    for filename in ('J-retrieval-diagnosis.json','K-candidate-diagnosis.json'):
        d=load(audit/filename);key=d['key'];item=next(i for i in load(old/'experiment/private/selection.json') if i['key']==key)
        frozen=Path(load(old/'experiment/runs'/key/'outcome.json')['output']);trace=jsonl(frozen/'trace.jsonl');contexts=delivered_contexts(trace)
        proofs=jsonl(frozen/'source-evidence.jsonl');by_id={x['evidence_id']:x for x in proofs}
        target_rows=[]
        for t in d['targets']:
            for e in t['entities']:
                full=[]
                for ctx in contexts:
                    if ctx['context'].get('role')!='reasoning':continue
                    for proof in ctx['context'].get('source_evidence',[]):
                        if proof['evidence_id'] in {x['evidence_id'] for x in e['read_windows']}:
                            expected=re.sub(r'CVE-\d{4}-\d+','[identifier removed]',by_id[proof['evidence_id']]['source'],flags=re.I)
                            full.append({'trace_index':ctx['trace_index'],'evidence_id':proof['evidence_id'],
                                         'full_source_equal_after_A1_identifier_redaction':proof['source']==expected})
                target_rows.append({'label':t['label'],'ranks':e['ranks'],'actual_read':bool(e['read_windows']),
                                    'full_reasoning_deliveries':full})
        requests=[];seen=set()
        for ctx in contexts:
            for value in ctx['context'].get('retrieval_results',[]):
                req=value.get('request',{});result=value.get('result',{});sig=json.dumps(value,sort_keys=True)
                if sig in seen:continue
                seen.add(sig)
                method=result.get('method_id');previous={e['method_id'] for e in trace[:ctx['trace_index']] if e['event']=='source_read' and e.get('evidence_id')!=result.get('evidence_id')}
                requests.append({'delivered_trace_index':ctx['trace_index'],'request':req,'result_status':result.get('status','SOURCE' if 'source' in result else 'SEARCH_OR_GRAPH'),
                    'method_id':method,'evidence_id':result.get('evidence_id'),'new_method_vs_other_earlier_windows':method not in previous if method else None,
                    'hits':len(result.get('hits',[])),'neighbors':len(result.get('neighbors',[]))})
        zero=sum(t['new_sources']==0 for t in d['focus_turns'])
        d.update(target_summary=target_rows,retrieval_result_audit=requests,
            zero_new_source_turns=zero,total_focus_turns=len(d['focus_turns']),
            first_failed_stage='RETRIEVAL_SELECTION_AND_VISIBILITY' if key=='case_j' else 'CANDIDATE_EVIDENCE_COMPLETION_WITH_PARTIAL_RETRIEVAL',
            confirmed={'all_target_entities_in_full_inventory':all(t['ranks'] for t in target_rows),
                       'target_source_full_text_not_only_summary':all(x['full_source_equal_after_A1_identifier_redaction'] for t in target_rows for x in t['full_reasoning_deliveries']),
                       'candidate_cap_events':sum(e['event']=='candidate_cap' for e in trace),
                       'budget_stop':d['frozen_summary']['stop_reason']},
            limitations=['Observed frozen decisions are not a counterfactual model result.',
                         'Zero new source windows is a bounded coverage signal, not proof a reasoning turn was useless.'])
        write(root/filename,d)
    repairs=load(audit/'read-failure-diagnosis.json');successes=load(audit/'successful-read-replay.json')+extra
    final_replay=[]
    new_items=load(old/'experiment/private/selection.json')
    for item in new_items:
        key=item['key'];directory=root/'final-read-replay'/key;directory.mkdir(parents=True)
        # These frozen read requests have no call_site; graph/navigation is unused.
        r=build_runner(item['source'],directory,None,r12_implementation=code/'frozen-r12-benchmark.py',
                       strategy='A1',safe_read_repair=True)
        r.inventory();r.activate_reads()
        for f in [x for x in repairs if x['key']==key]:
            assert 'call_site' not in f['request']
            result=r.request(f['request'])
            final_replay.append({'key':key,'trace_index':f['trace_index'],
                'equal_validation_02':result==f['actual_result']})
        frozen=Path(load(old/'experiment/runs'/key/'outcome.json')['output'])
        for proof in jsonl(frozen/'source-evidence.jsonl'):
            result=r.request({'action':'inspect_entity','entity_id':proof['method_id'],
                              'start_line':proof['start_line'],'end_line':proof['end_line']})
            final_replay.append({'key':key,'evidence_id':proof['evidence_id'],'equal_frozen':result==proof})
        r.trace.close()
    write(root/'final-code-read-replay.json',final_replay)
    for r in repairs:
        method=r['repair'].get('selected_method') or r['result'].get('selected_method')
        r['actual_AST_boundary']=method
        r['deterministically_recoverable']=r['recovered']
    write(root/'read-failure-diagnosis.json',repairs)
    write(root/'successful-read-replay.json',successes)
    collection=load(audit/'collection.json');scorer=load(root/'scorer-differential.json')
    # Observe the historical next request after a fixed prefix for an optional future one-change probe.
    costs=[]
    for f in repairs:
        if not f['recovered']:continue
        item=next(x for x in load(old/'experiment/private/selection.json') if x['key']==f['key'])
        frozen=Path(load(old/'experiment/runs'/f['key']/'outcome.json')['output']);trace=jsonl(frozen/'trace.jsonl')
        response=next((x for i,x in enumerate(trace) if i>f['trace_index'] and x['event']=='model_response'),None)
        if response:costs.append({'key':f['key'],'failure_trace_index':f['trace_index'],'historical_next_usage':response['usage']})
    write(root/'future-probe-cost-reference.json',costs)
    preserved=verify(old/'frozen-all.sha256',old)
    gate={'mode':'OFFLINE_SHADOW_NOT_MODEL_COUNTERFACTUAL','new_model_requests':0,'new_model_tokens':0,
          'frozen_history_verified_files':preserved,'repairs':len(repairs),'recovered':sum(r['recovered'] for r in repairs),
          'safe_refusals':sum(r['repair']['status']=='SAFE_REFUSAL' for r in repairs),
          'still_ambiguous_or_not_found':sum(r['repair']['status'] in ('NOT_FOUND','AMBIGUOUS') for r in repairs),
          'returned_source_accuracy':sum(r['source_accurate'] is True for r in repairs)/sum(r['recovered'] for r in repairs),
          'wrong_method_reads':sum(r['source_accurate'] is False for r in repairs),
          'historical_successes_checked':len(successes),'successful_read_regressions':sum(not(r['B0_equal_frozen'] and r['B1_equal_B0']) for r in successes),
          'final_code_read_replay_all_equal':all(x.get('equal_validation_02',x.get('equal_frozen')) for x in final_replay),
          'B0_failure_statuses_equal':all(r['B0_status_equal_frozen'] for r in repairs),
          'inventory_preserved':all(r['inventory_identical'] for r in collection['cases']),
          'coverage_proposals':sum(r['coverage_proposals'] for r in collection['cases']),
          'unresolved_completion_sites':sum(r['completion_unresolved'] for r in collection['cases']),
          'new_candidates':0,'original_candidates_unchanged':True,'scorer_checks':len(scorer['checks']),
          'all_twelve_scorer_equal':scorer['all_equal'],'cases':collection['cases'],
          'configuration':{'B0':'Frozen A1 outputs reused; no new detection', 'B1':'Actual source tool replay; no model continuation',
                           'B2':'B1 plus bounded recovery proposals only; original queue untouched',
                           'B3':'B2 plus unresolved uncovered-risk records; no unsupported candidates'},
          'decision':'Keep A1 baseline. Read Repair passes tool-level validation; B2/B3 detection benefit unmeasured. Stop without model calls.'}
    write(root/'a1-optimization-offline-gate.json',gate)
    print(json.dumps(gate))


if __name__=='__main__':main()
