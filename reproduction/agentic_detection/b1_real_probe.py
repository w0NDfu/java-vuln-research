"""One frozen-prefix B1 continuation. No labels, scoring, routing or auto retries."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import time


BASE = Path('/home/dcj/java_vuln_work1/vecho-reproduction')
PARENT = BASE / 'agentic-path-builder-20261109'
HISTORY = PARENT / 'fasttrack-a1-12-20261110/run-01'
B1 = PARENT / 'a1-optimization-20261110/run-01'
CODE = B1 / 'code-final-03'
ENDPOINT = 'https://api.openlux.ai/v1/chat/completions'
MODEL = 'gpt-6.1-sol'


def load(path): return json.loads(Path(path).read_text())
def rows(path): return [json.loads(x) for x in Path(path).read_text().splitlines() if x]
def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def digest(value): return hashlib.sha256(json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def write(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n')


def append(path,value):
    with Path(path).open('a') as stream:
        stream.write(json.dumps(value,ensure_ascii=False)+'\n');stream.flush();os.fsync(stream.fileno())


def verify(manifest,root):
    count=0
    for line in Path(manifest).read_text().splitlines():
        expected,name=line.split('  ',1)
        if sha(Path(root)/name)!=expected:raise ValueError('Frozen hash mismatch: '+name)
        count+=1
    return count


def seal(path,root,files):
    if path.exists():raise ValueError('Do not overwrite a freeze.')
    path.write_text(''.join(sha(f)+'  '+f.relative_to(root).as_posix()+'\n' for f in sorted(files)))


def request_key(context,prompt):
    return hashlib.sha256(json.dumps({'context':context,'system':prompt,'model':MODEL,
        'endpoint':ENDPOINT,'output_limit':4096},ensure_ascii=False,sort_keys=True).encode()).hexdigest()


def select(root):
    from agentic_detection.validate import tree_hash, check_database
    verified=verify(B1/'frozen-optimization.sha256',B1)
    failures=load(B1/'read-failure-diagnosis.json')
    candidates=[];chosen=None;verified_cases=set()
    for failure in sorted(failures,key=lambda f:(f['key'],f['trace_index'])):
        record={'key':failure['key'],'trace_index':failure['trace_index'],'recovered':failure['recovered']}
        if not failure['recovered']:
            record['excluded']='Offline repair does not return verified source.';candidates.append(record);continue
        if failure['key'] not in verified_cases:
            verify(HISTORY/('frozen-'+failure['key']+'.sha256'),HISTORY)
            verified_cases.add(failure['key'])
        job=HISTORY/'experiment/runs'/failure['key'];outcome=load(job/'outcome.json');frozen=Path(outcome['output'])
        trace=rows(frozen/'trace.jsonl');prefix=trace[:failure['trace_index']];proof=failure['returned_source']
        novel=[n for n in range(proof['start_line'],proof['end_line']+1) if not any(e['event']=='source_read' and
            e['file']==proof['file'] and e['start_line']<=n<=e['end_line'] for e in prefix)]
        responses=[e for e in prefix if e['event']=='model_response']
        journal=rows(job/'request-journal.jsonl');settled=[e for e in journal if e['event']=='response']
        started=sum(e['event']=='request_started' for e in journal)
        if started!=len(settled):raise ValueError('Unsettled historical provider request.')
        prefix_tokens=sum(e['usage']['total_tokens'] for e in responses)
        paid=sum(e['charged_tokens'] for e in settled)
        call_cap=min(2,28-len(responses),28-started)
        token_cap=min(40000,300000-prefix_tokens,300000-paid)
        record.update(novel_lines=novel,prefix_requests=len(responses),prefix_tokens=prefix_tokens,
                      historical_paid_requests=started,historical_paid_tokens=paid,
                      effective_request_cap=call_cap,effective_token_cap=token_cap)
        if not novel:record['excluded']='All returned lines were already available in earlier source windows.'
        elif call_cap<1 or token_cap<16000:record['excluded']='Insufficient conservative original-case and prefix admission capacity.'
        else:
            latest=next(e['context'] for e in reversed(prefix) if e['event']=='model_input')
            available=latest.get('source_evidence',[])
            method=failure['repair']['selected_method'];graph=Path(outcome['static']['graph'])
            relations=[]
            for row in csv.reader(graph.open()):
                if len(row)!=8 or row[0] not in {'CODEQL_FIELD_STATE','CODEQL_CALL','CODEQL_DIRECT_CALL'}:continue
                if not row[2].isdigit() or not row[5].isdigit():continue
                forward=row[1]==method['file'] and method['start_line']<=int(row[2])<=method['end_line']
                backward=row[4]==method['file'] and method['start_line']<=int(row[5])<=method['end_line']
                linked=[p['evidence_id'] for p in available if
                    (forward and p['file']==row[4] and p['start_line']<=int(row[5])<=p['end_line']) or
                    (backward and p['file']==row[1] and p['start_line']<=int(row[2])<=p['end_line'])]
                if linked:relations.append({'raw_codeql_row':row,'already_delivered_evidence':linked,
                                            'meaning':'Program structure relation only, not vulnerability/taint proof.'})
            record['structural_relation_count']=len(relations)
            if not relations:record['excluded']='No existing static link to the current delivered source.'
            elif chosen is None:
                source=HISTORY/'sources'/graph.parent.name
                if not source.is_dir():raise ValueError('Selected source root is not independently locatable without private metadata.')
                assert tree_hash(source)==outcome['static']['source_tree_sha256']
                assert sha(graph)==outcome['static']['graph_sha256']
                check_database(Path(outcome['static']['database']),source)
                native=outcome['native'];assert native['status']=='complete'
                assert sha(Path(native['report']))==native['report_sha256']
                assert sha(graph.parent/'native.sarif')==native['sarif_sha256']
                assert all(sha(Path(q['path']))==q['sha256'] for q in native['queries'])
                raw_response=json.loads(next(e['content'] for e in reversed(prefix) if e['event']=='model_response'))
                requests=[r for r in raw_response.get('requests',[]) if r.get('action')=='inspect_entity' and
                    r.get('start_line')==failure['request'].get('start_line') and r.get('end_line')==failure['request'].get('end_line')]
                if len(requests)!=1:raise ValueError('Cannot uniquely bind the logged adapted request to the original model request.')
                chosen={**record,'source':str(source),'source_tree_sha256':tree_hash(source),
                    'source_file_sha256':sha(source/method['file']),'method':method,'raw_model_request':requests[0],
                    'logged_adapted_failure_request':failure['request'],'original_failure_result':failure['result'],
                    'expected_repaired_source':proof,'relations':relations,'job':str(job),'frozen_output':str(frozen),
                    'static_graph':str(graph),'static_graph_sha256':sha(graph),'static_report':native['report'],
                    'static_report_sha256':sha(Path(native['report'])),'query_sha256':outcome['static']['query_sha256'],
                    'trace_sha256':sha(frozen/'trace.jsonl'),'journal_sha256':sha(job/'request-journal.jsonl'),
                    'prefix_trace_sha256':digest(prefix),'breakpoint_prefix_event_count':len(prefix),
                    'current_focus':latest['focus'],'historical_total_requests':started,'historical_total_tokens':paid}
                record['selected']=True
        candidates.append(record)
    write(root/'selection-audit.json',candidates)
    if chosen is None:
        write(root/'selection.json',{'status':'NO_ELIGIBLE_BREAKPOINT','model_requests':0});return
    chosen.update(status='SELECTED_BEFORE_PROVIDER_CALL',selection_rule='First eligible (opaque case key, trace index); verified novel source + current structural link + original budget. No scores or labels read.',
        controller_sha256=sha(Path(__file__)),code_manifest_sha256=sha(B1/'code-final.sha256'),
        verified_B1_files=verified,model=MODEL,endpoint=ENDPOINT,max_output_tokens=4096,json_mode=True,
        max_new_requests=chosen['effective_request_cap'],max_new_tokens=chosen['effective_token_cap'],
        runtime_code=str(CODE),r12_sha256=sha(CODE/'frozen-r12-benchmark.py'),
        flags={'safe_read_repair':True,'coverage_recovery':False,'candidate_completion':False,'A3':False},
        stop_rule='One changed-context response and its A1 tool processing, then stop. No retry, whole-project continuation, or scoring.',
        budget_policy='Both replay-prefix logical totals and historical paid totals plus this probe stay within 28/300000.',
        labels_or_scores_read=False)
    write(root/'selection.json',chosen)
    seal(root/'selection.sha256',root,[root/'selection.json',root/'selection-audit.json',Path(__file__)])
    print(json.dumps({k:chosen[k] for k in ('key','trace_index','novel_lines','prefix_requests','prefix_tokens','max_new_requests','max_new_tokens')}),flush=True)


class ProbeFinished(BaseException):pass
class Prepared(BaseException):pass


def replay(root,online):
    from java_vuln_research.work1_agent.fasttrack import build_runner,baseline
    from java_vuln_research.work1_agent.dag_harness import AgentTeam
    from java_vuln_research.work1_agent.harness import ModelTurn
    from java_vuln_research.work1_agent.experiment_policy import RequestJournal,request_reserve
    from agentic_detection.validate import tree_hash
    verify(root/'selection.sha256',root)
    s=load(root/'selection.json');assert s['controller_sha256']==sha(Path(__file__))
    assert sha(B1/'code-final.sha256')==s['code_manifest_sha256']
    assert tree_hash(Path(s['source']))==s['source_tree_sha256']
    assert sha(Path(s['static_graph']))==s['static_graph_sha256']
    assert sha(Path(s['static_report']))==s['static_report_sha256']
    frozen=Path(s['frozen_output']);assert sha(frozen/'trace.jsonl')==s['trace_sha256']
    trace=rows(frozen/'trace.jsonl');prefix=trace[:s['trace_index']]
    assert digest(prefix)==s['prefix_trace_sha256']
    prior=[];pending=None
    for event in prefix:
        if event['event']=='model_input':pending=event
        elif event['event']=='model_response':
            assert pending is not None
            prior.append((pending,event));pending=None
    journals=[e for e in rows(Path(s['job'])/'request-journal.jsonl') if e['event']=='response']
    stage='real' if online else 'prepare';directory=root/stage;directory.mkdir(exist_ok=False)
    state={'cursor':0,'events':[],'changed':False,'real_response':False,'new_usage':None,'provider_calls':0,'error':None}
    binding=digest({'selection':sha(root/'selection.json'),'controller':s['controller_sha256']})
    journal=None
    if online:
        verify(root/'ready.sha256',root)
        if (root/'provider-journal.jsonl').exists():raise ValueError('A provider ledger already exists; no automatic rerun.')
        journal=RequestJournal(root/'provider-journal.jsonl',max_requests=min(1,s['max_new_requests']),
            max_tokens=s['max_new_tokens'],max_seconds=1200,binding=binding)
    base=baseline(CODE/'frozen-r12-benchmark.py')
    def policy(context):
        cursor=state['cursor'];role=context['role']
        if cursor<len(prior):
            inp,response=prior[cursor]
            assert context==inp['context'],f'Prefix context differs at request {cursor}'
            assert request_key(context,base.PROMPTS[role])==journals[cursor]['request_key']
            assert response['content']==journals[cursor]['content'] and response['usage']==journals[cursor]['usage']
            append(directory/'prefix-reuse.jsonl',{'prefix_request':cursor,'request_key':journals[cursor]['request_key'],
                'context_sha256':inp['context_sha256'],'usage':response['usage'],'new_provider_request':False})
            state['cursor']+=1
            return ModelTurn(response['content'],response['usage'],journals[cursor].get('metadata',{}))
        assert state['changed'] and cursor==len(prior)
        assert role=='reasoning'
        repaired=[p for p in context.get('source_evidence',[]) if p['file']==s['method']['file'] and
                  p['start_line']==s['method']['start_line'] and p['end_line']==s['method']['end_line']]
        assert len(repaired)==1 and repaired[0]['source']==s['expected_repaired_source']['source']
        assert repaired[0]['content_sha256']==s['expected_repaired_source']['content_sha256']
        assert any(x.get('result',{}).get('evidence_id')==repaired[0]['evidence_id'] for x in context.get('retrieval_results',[]))
        write(directory/'changed-model-input.json',context)
        write(directory/'repaired-proof.json',repaired[0])
        if not online:
            next_input=next((e for e in trace[s['trace_index']+1:] if e['event']=='model_input'),None)
            next_response=next((e for e in trace[s['trace_index']+1:] if e['event']=='model_response'),None)
            write(root/'A1-reference-local-continuation.json',{'input':next_input,'response':next_response})
            write(root/'ready.json',{'status':'READY_NO_MODEL_CALLS','selection_sha256':sha(root/'selection.json'),
                'context_sha256':digest(context),'repaired_proof':repaired[0],'prefix_requests':state['cursor'],
                'prefix_events_equal':len(prefix),'raw_request_replayed':s['raw_model_request'],
                'source_entered_context':True,'model_requests':0,'system_prompt_sha256':hashlib.sha256(base.PROMPTS[role].encode()).hexdigest()})
            raise Prepared()
        ready=load(root/'ready.json');assert digest(context)==ready['context_sha256']
        assert hashlib.sha256(base.PROMPTS[role].encode()).hexdigest()==ready['system_prompt_sha256']
        if state['real_response']:raise ProbeFinished()
        # Load the existing credential only after every prefix/context gate succeeds.
        from dotenv import dotenv_values
        from java_vuln_research.work1_agent.run_harness import ChatPolicy
        key=os.environ.get('OPENLUX_API_KEY') or dotenv_values(BASE/'vEcho/.env').get('OPENLUX_API_KEY')
        if not key:raise ValueError('Existing model credential unavailable.')
        provider=ChatPolicy(ENDPOINT,MODEL,key,system_prompt=base.PROMPTS[role],timeout=120,max_output_tokens=4096,json_mode=True)
        reserved,estimate=request_reserve(context,provider)
        assert journal.tokens+reserved<=s['max_new_tokens']
        assert s['prefix_tokens']+journal.tokens+reserved<=300000
        assert s['historical_total_tokens']+journal.tokens+reserved<=300000
        assert s['historical_total_requests']+journal.requests+1<=28
        assert s['prefix_requests']+journal.requests+1<=28
        write(root/'provider-admission.json',{'reserved_tokens':reserved,'reserve_method':estimate,
            'context_sha256':digest(context),'request_key':request_key(context,base.PROMPTS[role]),
            'requested_model':MODEL,'json_mode':True,'output_limit':4096,'max_requests':journal.max_requests,
            'max_tokens':journal.max_tokens,'retries':0,'selection_manifest_sha256':sha(root/'selection.sha256')})
        started=time.monotonic();state['provider_calls']+=1
        turn=journal.wrap(provider)(context)
        state.update(real_response=True,new_usage=dict(turn.usage),duration_s=round(time.monotonic()-started,3))
        write(root/'real-response.json',{'content':turn.content,'usage':dict(turn.usage),'metadata':dict(turn.metadata),'duration_s':state['duration_s']})
        return turn
    runner=build_runner(s['source'],directory,AgentTeam(policy,policy,policy),r12_implementation=CODE/'frozen-r12-benchmark.py',
        strategy='A1',static_report=Path(s['static_report']),static_graph=Path(s['static_graph']),
        request_headroom=lambda:28-(state['cursor']+(journal.requests if journal else 0)),
        token_headroom=lambda:max(0,300000-sum(e['usage']['total_tokens'] for _,e in prior[:state['cursor']])-(journal.tokens if journal else 0)))
    emit=runner.event
    def event(kind,**data):
        value={'event':kind,**data};index=len(state['events'])
        if index<len(prefix):assert value==prefix[index],f'Tool/state prefix differs at event {index}: {kind}'
        state['events'].append(value);emit(kind,**data)
        if kind=='focus_turn' and state['real_response']:raise ProbeFinished()
    runner.event=event
    request=runner.request
    def request_probe(action):
        if not state['changed'] and len(state['events'])==s['trace_index']:
            assert action==s['raw_model_request']
            assert state['events']==prefix and state['cursor']==s['prefix_requests']
            state['changed']=True;runner.safe_read_repair=True
            write(directory/'prefix-verified.json',{'events':len(prefix),'requests':state['cursor'],'equal':True,
                'prefix_sha256':digest(state['events']),'next_changed_request':action})
        before=set(runner.evidence);value=request(action)
        if state['changed']:
            append(directory/'continuation-tools.jsonl',{'request':action,'result':value,
                'new_evidence_ids':sorted(set(runner.evidence)-before),'after_real_response':state['real_response']})
        return value
    runner.request=request_probe
    started=time.monotonic()
    try:runner.run()
    except Prepared:state['stopped']='PREPARED_BEFORE_PROVIDER'
    except ProbeFinished:state['stopped']='ONE_LOCAL_CONTINUATION_COMPLETE'
    except Exception as error:
        state['error']={'type':type(error).__name__,'message':str(error)};state['stopped']='ERROR_STOP_NO_RETRY'
    finally:
        runner.checkpoint();runner.trace.close()
        write(directory/'local-state.json',{'candidates':list(runner.candidates.values()),'queue':runner.queue,
            'evidence':list(runner.evidence.values()),'tool_calls':runner.tool_calls,'read_failures':runner.read_failures,
            'model_calls_including_reused':runner.model_calls,'stop':runner.stop})
        write(directory/'execution.json',{k:v for k,v in state.items() if k!='events'}|{
            'elapsed_s':round(time.monotonic()-started,3),'new_requests':journal.requests if journal else 0,
            'new_charged_or_reserved_tokens':journal.tokens if journal else 0})
    if not online:
        if not (root/'ready.json').exists():raise ValueError('Exact-prefix preparation failed; no model calls allowed.')
        seal(root/'ready.sha256',root,[p for p in directory.rglob('*') if p.is_file()]+[
            root/'ready.json',root/'A1-reference-local-continuation.json'])
    print(json.dumps(load(directory/'execution.json')),flush=True)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--stage',choices=('select','prepare','call'),required=True);args=parser.parse_args()
    assert args.root.resolve().is_relative_to(PARENT/'b1-real-probe-20261110')
    args.root.mkdir(parents=True,exist_ok=True)
    if args.stage=='select':select(args.root)
    else:replay(args.root,args.stage=='call')


if __name__=='__main__':main()
