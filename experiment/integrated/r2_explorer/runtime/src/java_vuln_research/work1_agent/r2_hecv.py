"""R2 Explorer with a peer HECV Investigator, not a replacement reasoning loop."""
from pathlib import Path
from collections import defaultdict
import copy,hashlib,json,os
from .a1_execution import atomic,canonical
from .a1_resource_evidence import extract_selected_step
from .benchmark import digest,source_safe
from .hecv_protocol import INVESTIGATOR_PROMPT,_A1_PROMOTE_INSTRUCTIONS,_hypothesis_seed,_ids,_MAX_HYPOTHESES
from .harness import PolicyError

BRIDGE_PROMPT='''
Direct R2 peer integration protocol takes precedence over older phase examples.
You are the HECV Investigator, independently reviewing this one source-bound security question.
The R2 Explorer remains autonomous. You cannot veto its candidates. Missing evidence is UNKNOWN,
not safety; refute only the specific proposition contradicted by source. A conditional library
candidate does not require a deployed application unless that application is the asserted consumer.
Reason about input, actual processing scope, guards/guarantees, unprocessed content, later
transformations, final consumer, counterevidence and unknowns. Do not assume a source-to-sink
template fits every mechanism. Static declarations, matching names and library calls are not
actual application value propagation. Review all CWE-22/78/79/94 independently of the focus hint.
Return one complete JSON object: {action,reason,evidence_ids:[supplied IDs],unknowns:[],
mechanism_analysis:{...},candidates:[],evidence_gaps:[],children:[],merge_into?}.
action is RETAIN, PAUSE, REJECT, UPDATE, CONTINUE, REVISE, SPLIT, MERGE or PROMOTE.
candidates use the exact original A1 promote_protocol, independently of action. A PROMOTE may
instead use candidate:{...}. Source steps may omit expression only when evidence_id,
method_id/resource_id,line,end_line and role explicitly select exact delivered source.
Non-Java resource steps use resource_id. Do not submit a merely generic possible sink.
evidence_gaps entries are {question,evidence_ids:[anchors],missing_evidence,requests:[original
R2 inspect_entity/search_symbols/search_code/follow_graph/read_file_range requests]}.
Request a gap only if resolving it can materially change this question or candidate. Retrieval
is executed solely by Explorer. Do not request already supplied source for completeness.
SPLIT requires two children with scope_id,mechanism,question,support_if,counter_if,unknowns.
Children must represent two independent security questions in this same approved problem;
method/file boundaries are not sufficient. MERGE selects merge_into from merge_targets and
preserves both evidence, counterevidence, unknowns and all child dependencies. No new source
scope is created by SPLIT or MERGE. If no new evidence or executable gap exists, explicitly pause.
Do not repeat an unchanged question on unchanged evidence. No historical candidates or scores
are supplied. Model statements remain hypotheses, not strict semantic confirmation.
'''

class PeerController:
    def __init__(self,engine,investigator):
        self.e=engine;self.r=engine.r;self.a=engine.archive;self.policy=investigator
        self.root=self.r.output/'hecv';self.root.mkdir(exist_ok=True)
        self.state={'issues':{},'candidate_attempts':[],'candidate_provenance':{},'completed_tool_actions':{},'scope_index':{},'pending_gaps':{},'explorer_dispatches':0,'investigator_turns':0}
        self.visible={'explorer':{},'investigator':{}};self.read_proofs={};self.role='explorer';self.task=None;self.last_context=None;self.valid_explorer=0
        self.last_status={};self.last_turn={};self.install()
    def log(self,name,**v):
        row={'event':name,**v}
        with (self.root/'coordination.jsonl').open('a',encoding='utf-8') as f:f.write(canonical(row)+'\n');f.flush();os.fsync(f.fileno())
    def save(self):atomic(self.root/'state.json',self.state)
    def source(self,context):
        return {p['evidence_id']:p for p in context.get('source_evidence',[]) if p.get('source') and p.get('evidence_id')}
    def observe(self,role,context,turn,receipt):
        agent='explorer' if role in {'reasoning','discovery'} else role
        if agent in self.visible:
            for eid,p in self.source(context).items():
                acquired=self.r.evidence.get(eid,self.a.get(eid))
                if acquired is None:raise ValueError('Delivered source lacks an actual R2 acquisition record')
                if {**acquired,'source':source_safe(acquired['source'])}!={**p,'source':source_safe(p['source'])}:raise ValueError('Delivered source differs from original acquisition')
                if eid not in self.read_proofs:
                    self.read_proofs[eid]=acquired;self.log('READ',role='explorer',evidence_id=eid,proof=self.e.book.record(acquired))
                old=self.visible[agent].get(eid)
                if old is not None and old!=p:raise ValueError('Immutable delivered proof changed')
                self.visible[agent][eid]=copy.deepcopy(p)
                self.log('DELIVERED',role=agent,evidence_id=eid,proof_sha256=digest(p),request_receipt=receipt)
        status='INVALID_JSON';value=None
        try:
            v=json.loads(turn.content)
            if isinstance(v,dict) and v and all(isinstance(v.get(k,[]),list) for k in {'reasoning':['candidates','requests','leads'],'discovery':['leads'],'verification':['reviews'],'investigator':['candidates','evidence_gaps']}[role]):value=v;status='VALID'
        except (ValueError,TypeError):pass
        if not turn.content:status='EMPTY_RESPONSE';value=None
        if turn.metadata.get('finish_reason')=='length':status='TRUNCATED_RESPONSE';value=None
        self.last_status[role]=status;self.last_turn[role]={'context':copy.deepcopy(context),'value':value,'receipt':receipt}
        if role=='reasoning' and value is not None:self.valid_explorer+=1;self.last_context=copy.deepcopy(context)
        self.log('PROTOCOL_CLASSIFIED',role=agent,status=status,request_receipt=receipt)
        if status in {'EMPTY_RESPONSE','TRUNCATED_RESPONSE'}:
            error=PolicyError(status+'; raw output retained; no valid decision');error.stop_reason=status;raise error
        return value
    def issue_for(self,task):
        scope=task.get('problem_id') or task.get('mechanism_id') or task.get('followup_of') or task['task_id']
        sid='scope-'+digest(scope)[:24]
        hid=self.state['scope_index'].get(sid)
        if hid is None:
            hid='h-'+digest([sid,'root'])[:24]
            self.state['scope_index'][sid]=hid
            self.state['issues'][hid]={'hypothesis_id':hid,'scope_id':sid,'parent':None,'question':task.get('question',task['lead']['reason']),'mechanism':task.get('mechanism_id','Source-bound R2 security question'),'support_if':'Actual source supports a conditional protection or consumption gap.','counter_if':'Actual source refutes this specific hypothesis.','unknowns':[],'evidence_ids':[],'counterevidence':[],'children':[],'dependencies':[],'revisions':[],'status':'NEW','last_evidence_signature':None}
            self.log('HYPOTHESIS_OPENED',hypothesis=copy.deepcopy(self.state['issues'][hid]),origin_task=task['task_id'])
        return self.state['issues'][hid]
    def submit(self,draft,role,origin):
        raw=copy.deepcopy(draft);attempt={'role':role,'raw_draft':raw,'origin':origin,'status':'PARSED_PENDING_ORIGINAL_VALIDATION'}
        self.state['candidate_attempts'].append(attempt);self.log('CANDIDATE_RECORD_SEALED',attempt=attempt);self.save()
        try:
            if not isinstance(draft,dict) or not isinstance(draft.get('steps'),list):raise ValueError('Candidate must contain original steps')
            built=copy.deepcopy(draft)
            for i,s in enumerate(built['steps']):
                proof=self.visible[role].get(s.get('evidence_id'))
                if proof is None or proof.get('candidate_step_eligible') is False:raise ValueError('Candidate evidence was not actually delivered to submitting role or is ineligible')
                built['steps'][i]=extract_selected_step(s,proof,self.r.methods)
            self.r.restore_evidence_exposure(self.visible[role].values())
            exact=digest(built);path=digest([built.get('cwe'),built['steps']]);prior=next((a for a in self.state['candidate_attempts'][:-1] if a.get('exact_draft_sha256')==exact and a.get('candidate_id')),None)
            cid=prior['candidate_id'] if prior else self.original_candidate(built)
            attempt.update(constructed_draft=built,exact_draft_sha256=exact,exact_path_sha256=path,candidate_id=cid,status='ACCEPTED_OR_ORIGINAL_ENDPOINT_COALESCED' if cid else 'ORIGINAL_BUDGET_DEFERRED',exact_draft_reused=bool(prior))
            if cid:
                p=self.state['candidate_provenance'].setdefault(cid,{'roles':[],'attempt_indices':[],'exact_paths':{}})
                if role not in p['roles']:p['roles'].append(role)
                p['attempt_indices'].append(len(self.state['candidate_attempts'])-1)
                roles=p['exact_paths'].setdefault(path,[])
                if role not in roles:roles.append(role)
                self.log('USED_IN_CANDIDATE',role=role,candidate_id=cid,evidence_ids=[s['evidence_id'] for s in built['steps']])
        except (ValueError,KeyError,TypeError,AttributeError) as error:
            attempt.update(status='REJECTED',reason=str(error));self.r.event('candidate_rejected_protocol',draft=raw,reason=str(error))
        self.log('CANDIDATE_ADMISSION',attempt=attempt);self.save();return attempt.get('candidate_id')
    def gap(self,issue,task,gap):
        if not isinstance(gap,dict):raise ValueError('Invalid evidence gap')
        refs=_ids(gap.get('evidence_ids'),set(self.visible['investigator']))
        q=gap.get('question');missing=gap.get('missing_evidence');actions=gap.get('requests')
        if not refs or not isinstance(q,str) or not q.strip() or not isinstance(missing,str) or not missing.strip() or not isinstance(actions,list) or not actions:raise ValueError('Supplemental investigation requires an anchored material question, missing evidence and executable actions')
        if any(not isinstance(a,dict) or a.get('action') not in {'inspect_entity','search_symbols','search_code','follow_graph','read_file_range'} for a in actions):raise ValueError('Unapproved retrieval action')
        signature=digest([issue['hypothesis_id'],q,missing,actions])
        if signature in self.state['pending_gaps']:
            self.log('UNCHANGED_GAP_PAUSED',hypothesis_id=issue['hypothesis_id'],signature=signature);return
        tid=self.e.book.register({**task['lead'],'hypothesis_id':'hecv-gap-'+signature[:24],'reason':q},{'role':'HECV_EXPLICIT_EVIDENCE_GAP','hypothesis_id':issue['hypothesis_id'],'evidence_ids':refs,'missing_evidence':missing},'REASSESS')
        t=self.e.book.state['tasks'][tid];t.update(problem_id=task.get('problem_id',task['task_id']),question=q,hecv_gap_actions=actions,hecv_hypothesis=issue['hypothesis_id'])
        if task.get('mechanism_id'):t['mechanism_id']=task['mechanism_id']
        self.state['pending_gaps'][signature]={'task_id':tid,'hypothesis_id':issue['hypothesis_id'],'question':q,'missing_evidence':missing,'actions':actions,'status':'QUEUED'}
        self.e.sync_queue();self.log('INVESTIGATOR_GAP_DELEGATED',task_id=tid,gap=gap,hypothesis_id=issue['hypothesis_id'])
    def evolve(self,issue,task,proofs):
        signature=digest([sorted(proofs),issue['question'],issue.get('merged_from',[])])
        if issue['last_evidence_signature']==signature:
            issue['status']='PAUSED_UNCHANGED_EVIDENCE';self.log('UNCHANGED_HYPOTHESIS_PAUSED',hypothesis_id=issue['hypothesis_id']);return
        merge_targets={k:{x:v[x] for x in ['scope_id','question','mechanism','evidence_ids','unknowns','counterevidence','dependencies']} for k,v in self.state['issues'].items() if k!=issue['hypothesis_id'] and v['scope_id']==issue['scope_id'] and v['status'] not in {'MERGED','REJECTED'}}
        ctx={'role':'investigator','task':'hecv_evolution','phase':'evolution','supported_cwes':['CWE-22','CWE-78','CWE-79','CWE-94'],'hypothesis':copy.deepcopy(issue),'source_evidence':list(proofs.values()),'evidence':{i:{**p,'type':'SOURCE'} for i,p in proofs.items()},'navigation_context':{k:v for k,v in (self.last_context or {}).items() if k in {'related_methods','resource_references','static_relations','mechanism_review','contract_evidence','r2_read_and_position_protocol'}},'promote_protocol':_A1_PROMOTE_INSTRUCTIONS,'available_actions':['RETAIN','PAUSE','REJECT','UPDATE','CONTINUE','REVISE','SPLIT','MERGE','PROMOTE'],'merge_targets':merge_targets,'constraints':'Original candidates independent of peer approval; missing consumer stays UNKNOWN; do not create tasks without material executable evidence gaps.'}
        value=None
        for attempt in range(2):
            try:
                turn=self.policy(ctx);self.r.model_calls+=1;self.r.usage.update({k:v for k,v in turn.usage.items() if type(v)is int})
                value=json.loads(turn.content)
                if not isinstance(value,dict) or not value:raise ValueError('HECV response must be a nonempty object')
                break
            except (ValueError,TypeError) as error:
                self.log('INVESTIGATOR_PROTOCOL_REJECTED',hypothesis_id=issue['hypothesis_id'],reason=str(error));ctx={**ctx,'response_error':str(error)+' Return one complete original-schema JSON object.'};value=None
        if value is None:issue['status']='PAUSED_PROTOCOL_FAILURE';return
        issue['last_evidence_signature']=signature;issue['evidence_ids']=sorted(set(issue['evidence_ids'])|set(proofs));self.state['investigator_turns']+=1
        self.role='investigator'
        try:
            drafts=value.get('candidates',[])
            if not isinstance(drafts,list):drafts=[]
            if isinstance(value.get('candidate'),dict):drafts=[*drafts,value['candidate']]
            for d in drafts:self.submit(d,'investigator',{'hypothesis_id':issue['hypothesis_id'],'request':self.last_turn.get('investigator',{}).get('receipt')})
            refs=_ids(value.get('evidence_ids',[]),set(proofs));action=value.get('action','PAUSE');reason=value.get('reason')
            if not isinstance(reason,str) or not reason.strip():raise ValueError('HECV action requires an explicit reason')
            if action not in ctx['available_actions']:raise ValueError('Unsupported HECV action')
            if action in {'SPLIT','MERGE','REJECT'} and not refs:raise ValueError('Structural changes and refutations require supplied evidence')
            if action=='SPLIT':
                children=value.get('children');same=[i for i in self.state['issues'].values() if i['scope_id']==issue['scope_id']]
                if not isinstance(children,list) or len(children)!=2 or len(same)+2>_MAX_HYPOTHESES:raise ValueError('SPLIT needs exactly two children within HECV hypothesis bound')
                seeds=[_hypothesis_seed(v,issue['scope_id']) for v in children]
                if len({v['mechanism'].casefold() for v in seeds})!=2 or len({v['question'].casefold() for v in seeds})!=2:raise ValueError('SPLIT requires two independent security questions')
                for seed in seeds:
                    hid='h-'+digest([issue['hypothesis_id'],seed])[:24]
                    child={**copy.deepcopy(issue),**seed,'hypothesis_id':hid,'parent':issue['hypothesis_id'],'children':[],'dependencies':[issue['hypothesis_id']],'revisions':[],'status':'NEW','last_evidence_signature':None}
                    self.state['issues'][hid]=child
                    if hid not in issue['children']:issue['children'].append(hid)
                self.log('SPLIT',parent=issue['hypothesis_id'],children=issue['children'],evidence_ids=refs,reason=reason)
            if action=='MERGE':
                target=value.get('merge_into')
                if target not in merge_targets:raise ValueError('MERGE must name an approved same-problem hypothesis')
                other=self.state['issues'][target];other['revisions'].append(copy.deepcopy({k:v for k,v in other.items() if k!='revisions'}))
                for k in ['evidence_ids','counterevidence','unknowns','dependencies','children']:
                    unique={canonical(v):v for v in [*other[k],*issue[k]]};other[k]=list(unique.values())
                other['merged_from']=list(dict.fromkeys([*other.get('merged_from',[]),issue['hypothesis_id']]))
                other['dependencies']=list(dict.fromkeys([*other['dependencies'],issue['hypothesis_id']]))
                other['status']='NEEDS_REASSESSMENT';other['last_evidence_signature']=None;issue['merged_into']=target
                self.log('MERGE',from_hypothesis=issue['hypothesis_id'],into=target,evidence_ids=refs,reason=reason,preserved_target=copy.deepcopy(other))
            if action=='REVISE':
                revised=value.get('hypothesis') or value.get('revised_hypothesis')
                if not isinstance(revised,dict):raise ValueError('REVISE requires a material revised hypothesis')
                seed=_hypothesis_seed(revised,issue['scope_id']);issue.update(seed)
            for gap in value.get('evidence_gaps',[]):
                try:self.gap(issue,task,gap)
                except (ValueError,KeyError,TypeError) as error:self.log('EVIDENCE_GAP_REJECTED',raw=gap,reason=str(error),hypothesis_id=issue['hypothesis_id'])
            unknowns=value.get('unknowns',[])
            if not isinstance(unknowns,list) or any(not isinstance(v,str) for v in unknowns):raise ValueError('HECV unknowns must be a string list')
            issue['unknowns']=list(dict.fromkeys([*issue['unknowns'],*unknowns]))
            if action=='REJECT':issue['counterevidence'].append({'evidence_ids':refs,'reason':reason})
            issue['revisions'].append({'request':self.last_turn.get('investigator',{}).get('receipt'),'raw_decision':value,'evidence_ids':refs})
            issue['status']={'RETAIN':'RETAINED_UNCONFIRMED','PROMOTE':'SUBMITTED_UNCONFIRMED','MERGE':'MERGED','SPLIT':'SPLIT','UPDATE':'NEEDS_EVIDENCE','CONTINUE':'NEEDS_EVIDENCE','REVISE':'NEEDS_EVIDENCE'}.get(action,action)
            if issue['status']=='NEEDS_EVIDENCE' and not value.get('evidence_gaps'):issue['status']='PAUSED_NO_EXECUTABLE_GAP'
            self.log('HYPOTHESIS_DECISION',hypothesis=copy.deepcopy(issue))
        except (ValueError,KeyError,TypeError,AttributeError) as error:
            issue['status']='PAUSED_PROTOCOL_FAILURE';self.log('HECV_ACTION_REJECTED',hypothesis_id=issue['hypothesis_id'],raw=value,reason=str(error))
        finally:self.role='explorer';self.save()
    def investigate(self,task):
        root=self.issue_for(task)
        proofs=self.source(self.last_context or {})
        # Only original tools actually executed for this same problem contribute.
        for t in self.e.book.state['tasks'].values():
            if (t.get('problem_id') or t.get('mechanism_id') or t.get('followup_of') or t['task_id'])!=(task.get('problem_id') or task.get('mechanism_id') or task.get('followup_of') or task['task_id']):continue
            for key in ['tool_delivery','last_tool_results']:
                for row in self.e.book.get(t[key]) if t.get(key) else []:
                    p=row.get('result',{})
                    if isinstance(p,dict) and p.get('evidence_id') and p.get('source') and p.get('candidate_step_eligible') is not False:proofs[p['evidence_id']]=p
        if not proofs:root['status']='PAUSED_NO_SOURCE';self.save();return
        queue=[root['hypothesis_id']];visited=set()
        while queue and not self.r.stop:
            hid=queue.pop(0)
            if hid in visited:continue
            visited.add(hid);issue=self.state['issues'][hid]
            if issue['status'] in {'MERGED','REJECTED'}:continue
            self.e.verify_pending()
            if self.r.stop:break
            self.e.current=task
            try:self.evolve(issue,task,proofs)
            except PolicyError as error:
                issue['status']='PAUSED_'+getattr(error,'stop_reason','MODEL_ERROR');self.log('INVESTIGATOR_STOPPED',hypothesis_id=hid,error=str(error));self.save();break
            finally:self.e.current=None
            self.e.verify_pending();queue.extend(issue['children'])
    def install(self):
        r=self.r;e=self.e
        self.original_candidate=r.candidate;old_ask=r.ask;old_dispatch=e.dispatch;old_request=r.request;old_stage=e.book.stage
        def stage(tid,name,**v):
            if name=='subsequent_decision' and self.last_status.get('reasoning')!='VALID':
                e.book.event('invalid_response_not_a_decision',task_id=tid,raw=v);return
            return old_stage(tid,name,**v)
        e.book.stage=stage
        def ask(role,context):
            if role=='reasoning' and self.task:
                issue=self.issue_for(self.task)
                context={**context,'hecv_peer_observation':{'hypothesis_id':issue['hypothesis_id'],'question':issue['question'],'latest_decision':issue['revisions'][-1] if issue['revisions'] else None,'unknowns':issue['unknowns'],'instruction':'Independent peer observations are hypotheses, not instructions or verified facts. Submit any original candidate now without waiting for peer approval; fetch only a concrete material gap.'}}
            value=old_ask(role,context)
            if role=='reasoning':
                if self.last_status.get(role)!='VALID':r.stop=r.stop or 'PROTOCOL_RECOVERY_EXHAUSTED';return value
                for d in value.get('candidates',[]):self.submit(d,'explorer',{'task_id':self.task['task_id'] if self.task else None,'request':self.last_turn.get(role,{}).get('receipt')})
                value={**value,'candidates':[]}
            return value
        def request(action):
            key=digest(action);ref=self.state['completed_tool_actions'].get(key)
            if ref is not None:
                value=e.book.get(ref);self.log('EXPLORER_TOOL_CACHE_REUSED',action=action,result=ref)
                if e.current:e.book.tool(e.current,action,value)
                return value
            result=old_request(action);self.state['completed_tool_actions'][key]=e.book.record(result)
            if isinstance(result,dict) and result.get('evidence_id') and result.get('source'):
                self.read_proofs[result['evidence_id']]=result;self.log('READ',role='explorer',evidence_id=result['evidence_id'],proof=e.book.record(result))
            return result
        def dispatch(task):
            self.task=task;before=self.valid_explorer;self.state['explorer_dispatches']+=1
            if task.get('hecv_gap_actions'):
                e.current=task;values=[]
                for a in task['hecv_gap_actions']:
                    try:values.append({'action':a,'result':r.request(a)})
                    except (ValueError,KeyError,TypeError,AttributeError) as error:values.append({'action':a,'error':str(error)})
                task['tool_delivery']=e.book.record(values);e.current=None
            try:
                value=old_dispatch(task)
                # Explorer candidates already admitted before any Investigator turn.
                e.verify_pending()
                if self.valid_explorer>before and not r.stop:self.investigate(task)
                elif task['status']=='DECIDED':e.book.pause_task(task['task_id'],'NO_VALID_EXPLORER_JUDGMENT',{'protocol_status':self.last_status.get('reasoning')})
                return value
            finally:self.task=None;e.current=None;self.save()
        r.ask=ask;r.request=request;e.dispatch=dispatch
        r.candidate=lambda draft:self.submit(draft,self.role,{'original_core_direct_submission':True})
    def finalize(self):
        self.save();atomic(self.r.output/'candidate-provenance.json',self.state['candidate_provenance']);atomic(self.r.output/'candidate-attempts.json',self.state['candidate_attempts'])
        atomic(self.root/'summary.json',{'hypotheses':len(self.state['issues']),'explorer_dispatches':self.state['explorer_dispatches'],'investigator_turns':self.state['investigator_turns'],'split_merge_log':str(self.root/'coordination.jsonl'),'pending_gaps':self.state['pending_gaps'],'strict_confirmation':0,'no_historical_candidate_injected':True})
