"""Zero-model frozen-trace audit. Collection precedes the separate label diagnostic."""
import argparse
import importlib.util
import json
from collections import Counter
from pathlib import Path

from agentic_detection.a3_audit import load, jsonl, write, sha, verify, delivered_contexts, call_facts
from java_vuln_research.work1_agent.fasttrack import build_runner
from java_vuln_research.work1_agent.read_repair import SafeReadRepair
from java_vuln_research.work1_agent.evidence_routing import SinkSemanticRouter
from java_vuln_research.work1_agent.optimization_shadow import coverage_recovery, completion_sidecar


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--base',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--code',type=Path)
    args=parser.parse_args();base=args.base;out=args.output
    parent=base/'agentic-path-builder-20261109';old=parent/'fasttrack-a1-12-20261110/run-01'
    new=load(old/'experiment/private/selection.json');failed=load(old/'read-failures.json')
    adapters=load(old/'a1-input-adapter.json')['adapters']
    baseline=(args.code or out/'code')/'frozen-r12-benchmark.py'
    summaries=[];repairs=[];successes=[];collected={}
    for item in new:
        key=item['key'];verify(old/f'frozen-{key}.sha256',old)
        job=load(old/'experiment/runs'/key/'outcome.json');frozen=Path(job['output'])
        trace=jsonl(frozen/'trace.jsonl');proofs=jsonl(frozen/'source-evidence.jsonl');candidates=jsonl(frozen/'benchmark-candidates.jsonl')
        directory=out/'replay'/key;directory.mkdir(parents=True)
        static=Path(adapters.get(key,item['reuse_static']))
        runners=[]
        for flag in (False,True):
            target=directory/('B1' if flag else 'B0');target.mkdir()
            r=build_runner(item['source'],target,None,r12_implementation=baseline,strategy='A1',
                           static_report=static/'native.canonical.json' if (static/'native.canonical.json').exists() else Path(item['reuse_static'])/'native.canonical.json',
                           static_graph=static/'graph.csv',safe_read_repair=flag)
            selected,ranked,rows=r.inventory();r.activate_reads();runners.append(r)
        r0,r1=runners
        assert r0.full_rows==r1.full_rows
        normalizer=SafeReadRepair(r1.ast,r1.ast_ids,r1.retrieval.entities,r1.retrieval.graph)
        for failure in [x for x in failed if x['key']==key]:
            request=failure['request'];decision=normalizer.normalize(request)
            original_result=r0.request(request)
            before=set(r1.evidence);result=r1.request(request)
            emitted=[r1.evidence[k] for k in r1.evidence.keys()-before]
            # A cached proof is still an exact read result.
            proof=result if isinstance(result,dict) and 'source' in result else None
            method=decision.get('selected_method')
            accurate=False
            if proof and method:
                lines=(Path(item['source'])/method['file']).read_text().splitlines()
                expected='\n'.join(f'{i:6d} | {lines[i-1]}' for i in range(proof['start_line'],proof['end_line']+1))
                accurate=(proof['file']==method['file'] and method['start_line']<=proof['start_line']<=proof['end_line']<=method['end_line']
                          and proof['source']==expected)
            repairs.append({**failure,'B0_status_equal_frozen':original_result.get('status')==failure['result']['status'],
                            'repair':decision,'returned_source':proof,
                            'recovered':bool(proof),'source_accurate':accurate if proof else None,
                            'actual_result':result})
        for proof in proofs:
            # Frozen successful reads are replayed on both configurations, including nested methods.
            a=r0.read(proof['method_id'],proof['start_line'],proof['end_line'])
            action={'action':'inspect_entity','entity_id':proof['method_id'],'start_line':proof['start_line'],'end_line':proof['end_line']}
            b=r1.request(action)
            successes.append({'key':key,'evidence_id':proof['evidence_id'],'B0_equal_frozen':a==proof,'B1_equal_B0':b==a})
        contexts=delivered_contexts(trace)
        calls,relations=call_facts(Path(item['source']),r1.ast,Path(item['reuse_static'])/'graph.csv')
        for call in calls:
            call['evidence_ids']=[p['evidence_id'] for p in proofs if p['file']==call['file'] and p['start_line']<=call['line'] and call['end_line']<=p['end_line']]
        sites=[]
        for call in calls:
            route=SinkSemanticRouter().route(call)
            if route['cwe_hypotheses']:
                covered=[]
                for hypothesis in route['cwe_hypotheses']:
                    ids=[c['candidate_path_id'] for c in candidates if c['cwe']==hypothesis['cwe'] and any(
                        n['repository_relative_path']==call['file'] and n['start_line']<=call['end_line'] and n.get('end_line',n['start_line'])>=call['line'] for n in c['ordered_nodes'])]
                    covered.append({'cwe':hypothesis['cwe'],'candidate_ids':ids})
                sites.append({**route,'method_id':call['method_id'],'already_read':bool(call['evidence_ids']),
                              'coverage':covered,'input_association':'UNRESOLVED; arguments preserved, no inferred dataflow',
                              'candidate_completion':'PENDING_INPUT_LINK_AND_GUARDS_NO_SYNTHETIC_PATH'})
        # Artifact contains no labels. Existing candidate lists are copied only into this sidecar.
        write(directory/'risk-sites.json',sites)
        write(directory/'original-candidates.json',candidates)
        write(directory/'additional-candidates.json',[])
        zero_turns=[{'trace_index':i,'method_id':e['lead']['method_id'],'cwe':e['lead']['cwe'],'turn':e['turn'],
                    'new_sources':e['new_sources'],'disposition':e.get('disposition')} for i,e in enumerate(trace) if e['event']=='focus_turn']
        related={r0.ast_ids.get(i,i):[r0.ast_ids.get(n['method_id'],n['method_id']) for n in r0.neighbors(i)] for i in {t['method_id'] for t in zero_turns}}
        normalized_turns=[{**t,'method_id':r0.ast_ids.get(t['method_id'],t['method_id'])} for t in zero_turns]
        recovery=coverage_recovery(normalized_turns,sites,{r0.ast_ids.get(p['method_id'],p['method_id']) for p in proofs},enabled=True,related=related)
        completion=completion_sidecar(sites,enabled=True)
        write(directory/'B2-coverage-recovery.json',recovery)
        write(directory/'B3-candidate-completion.json',completion)
        collected[key]={'item':item,'trace':trace,'contexts':contexts,'proofs':proofs,'rows':r0.full_rows,'symbols':r0.ast,
                        'calls':calls,'sites':sites,'turns':zero_turns,'frozen':frozen,'summary':job['summary']}
        summaries.append({'key':key,'original_candidates':len(candidates),'additional_candidates':0,
                          'inventory_identical':r0.full_rows==r1.full_rows,'coverage_proposals':len(recovery),
                          'completion_unresolved':len(completion),'resolved_risk_sites':len(sites),
                          'read_risk_sites':sum(s['already_read'] for s in sites),
                          'uncovered_read_risk_sites':sum(s['already_read'] and any(not c['candidate_ids'] for c in s['coverage']) for s in sites)})
        for r in runners:r.trace.close()
    write(out/'read-failure-diagnosis.json',repairs)
    write(out/'successful-read-replay.json',successes)
    write(out/'collection.json',{'cases':summaries,'model_requests':0,'model_tokens':0,'labels_used_in_collection':False})
    # Freeze detector-facing collection before the diagnostic process consults old labels.
    files=[p for p in (out/'replay').rglob('*') if p.is_file()]
    (out/'collection.sha256').write_text(''.join(f'{sha(p)}  {p.relative_to(out)}\n' for p in sorted(files)))
    reference=load(old/'twelve-case-results.json')
    by_key={x['key']:x for x in reference['cases']}
    for key in ('case_j','case_k'):
        d=collected[key];targets=by_key[key]['metric']['targets'];symbols=d['symbols'];proofs=d['proofs'];contexts=d['contexts']
        targets_out=[]
        for file,typ,name in targets:
            matches=[m for m in symbols.by_file.get(file,[]) if m.simple_name==name and m.enclosing_type.split('.')[-1]==typ]
            entries=[]
            for m in matches:
                rankings=[i+1 for i,r in enumerate(d['rows']) if r['file']==file and r['start_line']==m.start_line and r['end_line']==m.end_line]
                reads=[p for p in proofs if p['file']==file and m.start_line<=p['start_line']<=m.end_line]
                delivered=[]
                for c in contexts:
                    if any(p.get('evidence_id') in {r['evidence_id'] for r in reads} and p.get('source') for p in c['context'].get('source_evidence',[])):
                        delivered.append({'input_index':c['trace_index'],'response_index':c['response_index'],
                                          'context_sha256':c['context_sha256'],'focus':c['context'].get('focus'),
                                          'response':c['response']})
                entries.append({'method':symbols.describe(m),'ranks':rankings,'read_windows':reads,'reasoning_deliveries':delivered,
                                'actual_calls':[c for c in d['calls'] if c['method_id']==m.entity_id]})
            targets_out.append({'label':[file,typ,name],'entities':entries})
        repeated=Counter(p['method_id'] for p in proofs)
        responses=[]
        for c in contexts:
            try:value=json.loads(c['response'])
            except (ValueError,TypeError):continue
            responses.append({'input_index':c['trace_index'],'response_index':c['response_index'],'focus':c['context'].get('focus'),
                              'requests':value.get('requests',[]),'candidates':value.get('candidates',[]),'disposition':value.get('disposition')})
        write(out/('J-retrieval-diagnosis.json' if key=='case_j' else 'K-candidate-diagnosis.json'),{
            'key':key,'diagnostic_only_labels_after_collection_freeze':True,'targets':targets_out,
            'frozen_summary':d['summary'],'focus_turns':d['turns'],'responses':responses,
            'repeat_windows_by_method':dict(repeated),'risk_sites':d['sites'],
            'candidate_events':[{'trace_index':i,**e} for i,e in enumerate(d['trace']) if e['event'] in ('candidate_submitted','candidate_cap','candidate_protocol_error','model_error')],
            'context_policy':'Only response-paired source_evidence counts as delivered; catalog metadata is not source.',
            'all_model_outputs_preserved':True})
    print(json.dumps({'repairs':len(repairs),'recovered':sum(x['recovered'] for x in repairs),
        'accurate':sum(x['source_accurate'] is True for x in repairs),'successful_reads':len(successes),
        'success_regressions':sum(not(x['B0_equal_frozen'] and x['B1_equal_B0']) for x in successes),'cases':summaries}))


if __name__=='__main__':main()
