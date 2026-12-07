"""Behavior → invariant → falsifiable violation → investigation → assessment → CWE."""
from pathlib import Path
from types import SimpleNamespace
from copy import deepcopy
import time,json
from .standalone_common import save,append,digest,BudgetStop,ContextSplit,span
from .standalone_evidence import EvidenceVault
from .evidence_store import EvidenceStore
from .program_fact_index import ProgramFactIndex
from .behavior_builder import BehaviorBuilder
from .behavior_discovery import behavior_batches,portfolio,coverage_gate
from .behavior_store import BehaviorStore,response_scope
from .invariant_model import validate_invariant
from .violation_hypothesis import validate_violation
from .behavior_gaps import gap
from .action_queue import ActionQueue
from .query_executor import OpenWorldQueryExecutor
from .investigation_planner import InvestigationPlanner
from .context_split_planner import BehaviorContextBuilder
from .invariant_inference import UNDERSTAND_PROMPT,INFER_PROMPT,VIOLATION_PROMPT,ASSESS_PROMPT,REVIEW_PROMPT,PORTFOLIO_PROMPT
from .proof_obligations import FAMILIES,OUTER
from .invariant_assessor import InvariantAssessor
from .cwe_classifier import classify,CLASSIFY_PROMPT
from .candidate_adapter import OriginalCandidateAdapter,encoding_registry,preserve_open_world_claim
from . import action_feedback,portfolio_pages,action_repair,argument_repair,atomic_submission,obligation_review
from .proof_bundle import ProofBundleBuilder,ROW_FIELDS,row_identity

PROMPTS={'UNDERSTAND':UNDERSTAND_PROMPT,'INFER':INFER_PROMPT,'VIOLATION':VIOLATION_PROMPT,'INVESTIGATE':ASSESS_PROMPT,'ASSESS':ASSESS_PROMPT}
PROMPTS['BEHAVIOR_PORTFOLIO_REVIEW']=PORTFOLIO_PROMPT
PROMPTS.update(INVARIANT_INVESTIGATE='Investigate applicability and required relations of this invariant. There may be no violation. Return JSON {actions:[],new_gaps:[],gap_resolutions:[]}. Retain uncertainty and never produce a violation argument without a hypothesis.',VIOLATION_REASSESS=VIOLATION_PROMPT)
PROMPTS['INVARIANT_INVESTIGATE']+=' Each gap_resolutions entry must use an existing atomic_claim_id, claim_statement, evidence_refs, source_witnesses, relation_refs, required_relation_kinds, source_hash and what_this_does_not_establish. A local SOURCE claim cannot close a parent applicability or authority gap.'
from .coalesced_scheduler import coalesce,choose,finish,request_budget_plan
from .gap_classifier import EvidenceGapClassifier
from .reference_protocol import response_contract,declared_contract,validate_proposal,require_object,require_list,ProposalShapeError
from .standalone_transport import ResponseNotComplete,completion_cap

class BehaviorFirstRunController:
    def __init__(self,model,output,client,provider=None,core_path=None,*,historical_replay=False,native_evidence_trust=None,native_evidence_records=None,workflow_requirements=None):
        if historical_replay and getattr(client,'token',None):raise ValueError('Historical stage replay cannot use a live credential')
        if (Path(output)/'OUTPUT_FREEZE.json').exists():raise ValueError('Frozen output cannot be migrated in place; use an independent checkpoint copy')
        self.historical_replay=historical_replay
        self.model=model;self.output=Path(output);self.client=client;self.output.mkdir(parents=True,exist_ok=True);self.provider=provider
        if provider is not None and getattr(provider,'joern',None) is not None:model.joern_entity_ids=set(provider.joern.entity_map)
        from .hard_deadline import HardDeadline
        self.deadline=HardDeadline(seconds=client.max_seconds,carried=getattr(client,'carry_elapsed_seconds',0));self.client.hard_deadline=self.deadline
        self.created=time.time();self.vault=EvidenceVault(self.output/'evidence',model.source_hash);model.source_store=EvidenceStore(self.output/'source-reader')
        self.store=BehaviorStore(self.output,model.source_hash);self.queue=ActionQueue(self.output/'action-queue.json',model.source_hash,model)
        EvidenceGapClassifier().refresh_unclassified(self.store.state)
        if not historical_replay:obligation_review.reconcile_local_plans(self)
        if native_evidence_trust is not None:
            model.configure_native_evidence(native_evidence_trust,Path(__file__).resolve().parents[4]/'codeql/open_world')
        if native_evidence_records:
            if getattr(model,'native_relation_registry',None) is None:raise ValueError('Native bootstrap requires explicit producer trust roots')
            for record in native_evidence_records:
                if record.get('execution_mode')!='NATIVE_CODEQL_QUERY':raise ValueError('Native bootstrap accepts sealed Native records only')
                self.vault.commit(record)
        # Native points are replayed only from content-addressed, producer-bound
        # records. A convenient overlay file is never a source of new relations.
        for identity in list(self.vault.records):
            record=self.vault.get(identity)
            if record.get('execution_mode')=='NATIVE_CODEQL_QUERY':
                if getattr(model,'native_relation_registry',None) is not None:model.register_native_evidence(self.vault,identity)
                else:
                    from .native_row_mapping import materialize_native_rows
                    materialize_native_rows(model,deepcopy(record),self.output/'native-entity-map.json')
        registered=getattr(model,'native_relation_registry',None)
        bootstrap_ids=sorted(identity for identity in self.vault.records if registered is not None and registered.contains_evidence(identity,self.vault.records[identity]))
        prior_bootstrap=self.store.state.get('native_bootstrap_evidence_ids')
        if bootstrap_ids and self.store.state['objects']['behaviors'] and prior_bootstrap!=bootstrap_ids:raise ValueError('Native bootstrap set changed: start a fresh main run; do not reuse stale behavior slices')
        if bootstrap_ids:self.store.state['native_bootstrap_evidence_ids']=bootstrap_ids
        self.index=ProgramFactIndex(model,self.vault).build();self.builder=BehaviorBuilder(self.index)
        from .workflow_readiness import capabilities,require_capabilities
        self.workflow_capabilities=capabilities(model,provider,self.index)
        save(self.output/'WORKFLOW_CAPABILITIES.json',self.workflow_capabilities)
        require_capabilities(self.workflow_capabilities,workflow_requirements)
        self.executor=OpenWorldQueryExecutor(model,self.vault,provider,SimpleNamespace(records=self.index.query_sites()),self.output/'query-ledger.jsonl')
        self.executor.hard_deadline=self.deadline
        self.planner=InvestigationPlanner(model,provider is not None,self.index);self.context=BehaviorContextBuilder(model,self.vault,self.output/'slices');self.assessor=InvariantAssessor(model,self.vault)
        self.bundles=ProofBundleBuilder(model,self.vault,self.output/'proof-bundles')
        self.adapter=OriginalCandidateAdapter(model,self.vault,self.output,core_path) if core_path else None
        self.store.state.setdefault('contexts',{});self.store.state.setdefault('started_at',time.time())
        if self.historical_replay:self.store.state.setdefault('request_budget_plan',request_budget_plan())
        else:
            from .coalesced_scheduler import install_budget_policy,run_budget_policy
            install_budget_policy(self.store.state)
            self.store.state['budget_policy']=run_budget_policy(self.client)
            self.store.save()
        self.store.state.setdefault('iteration_initial_requests',self.client.requests)
        self.store.state.setdefault('interleaving',{'portfolio_batches':0,'batches_since_quantum':0,'queries_by_invariant':{},'actions_by_invariant':{},'last_query_invariant':None,'reassessment_due':False})
        carry_file=self.output/'BUDGET_CARRY.json'
        if carry_file.exists():
            carry=json.loads(carry_file.read_text());self.store.state.setdefault('original_started_at',self.store.state['started_at']);self.created-=carry.get('elapsed_seconds',0)
            self.store.state['started_at']=self.created;self.store.state['clock_basis']='CUMULATIVE_ACTIVE_RUN_SECONDS; provider-outage and offline-repair wait excluded, no consumed execution time reset'
        else:self.created=self.store.state['started_at']
        self.client.started=time.monotonic()-max(0,time.time()-self.created)
        self.store.state.setdefault('deferred_invariants',[]);self.store.state.setdefault('native_query_counts',{'codeql':0,'joern':0})
        if provider is not None and getattr(provider,'codeql',None) is not None:
            executor=provider.codeql.executor;original_runner=executor._runner
            def counted_runner(command,**kwargs):
                if len(command)>2 and command[1:3]==['query','run']:
                    return self.native_run('codeql',original_runner,command,kwargs)
                return original_runner(command,**kwargs)
            executor._runner=counted_runner
        if provider is not None and getattr(provider,'joern',None) is not None:
            config=getattr(provider.joern,'native_config',None)
            if config is not None:
                joern_runner=config['runner']
                config['runner']=lambda command,**kwargs:self.native_run('joern',joern_runner,command,kwargs)
        if not self.store.state['objects']['behaviors']:
            built=self.builder.build()
            for b in built:self.store.put('behaviors',b,persist=False)
            if historical_replay:
                for b in built:self.task(b['behavior_id'],None,None,'UNDERSTAND',persist=False)
            else:
                self.store.state['portfolio']=portfolio(built)
                selected={i['behavior_id'] for i in self.store.state['portfolio'] if i['initial_review_tranche']}
                for batch in behavior_batches([b for b in built if b['behavior_id'] in selected]):
                    ids=[b['behavior_id'] for b in batch]
                    self.task(ids[0],None,None,'BEHAVIOR_PORTFOLIO_REVIEW',portfolio_batch_ids=ids,focus_gap_id='portfolio-'+digest(ids)[:24],persist=False)
                self.store.state['program_anomalies']={}
                self.store.state['behavior_differences']=self.index.differences()
                self.store.state['discovery_revision']='OPERATION_PORTFOLIO_CORE_V1'
            self.store.save()
        q=self.store.state['interleaving'];q.setdefault('actions_by_invariant',deepcopy(q.get('queries_by_invariant',{})))
        q['queries_by_invariant_deprecated']='Legacy action count, never a native/program query metric'
        action_feedback.recover(self)
        save(self.output/'candidate-encoding-registry.json',encoding_registry())
        save(self.output/'program-fact-index.json',self.index.to_dict());save(self.output/'architecture.json',{'entry':'BehaviorFirstRunController','no_mechanism_seeding':True,'no_cwe_discovery_prior':True,'classification_after_assessment':True})
    def compile_invariant_strategy(self,b,i,context):
        if i.get('evidence_plan_validation',{}).get('status')=='REJECTED_REQUIRES_REPAIR':
            i['compiled_evidence_strategy']={'status':'UNACTIONABLE_INVARIANT_PROPOSAL','plans':[],
                'original_model_evidence_plan':deepcopy(i['evidence_plan_validation']['original_evidence_plan']),
                'source_observations_do_not_establish_propagation_or_violation':True}
            i['investigation_state']='UNACTIONABLE_INVARIANT_PROPOSAL'
            return i
        from .evidence_strategy import compile_strategy
        strategy=compile_strategy(self.index,b,i,context)
        if strategy['status']=='UNACTIONABLE_INVARIANT_PROPOSAL' and i.get('compiled_evidence_strategy',{}).get('status')=='BOUND_EVIDENCE_STRATEGY':
            strategy=deepcopy(i['compiled_evidence_strategy'])
        i['compiled_evidence_strategy']=strategy;i['investigation_state']=strategy['status']
        return i
    def program_analysis(self,b,i,extra_record=None):
        targets=self.store.state.setdefault('program_query_targets',{})
        for record in self.index.relation_discovery(b):targets[record['anomaly_id']]=record
        strategy=i.get('compiled_evidence_strategy',{})
        if not strategy:
            i['investigation_state']='UNACTIONABLE_INVARIANT_PROPOSAL';return
        for plan in strategy.get('plans',[]):
            if plan['plan_type']=='EXTERNAL_MATERIAL_PLAN':continue
            preview=plan.get('native_query_preview',{})
            question='Investigate source-bound plan '+plan['plan_id']+': '+plan.get('expected_local_relation',plan.get('expected_evidence','exact typed relation'))
            entities=[plan['method_entity_id']]+[x['entity_id'] for x in (plan.get('source_expression_selector'),plan.get('target_expression_selector')) if x and x.get('entity_id')]
            values={'question':question,'kind':'DATA_PROPAGATION' if plan['plan_type']=='TYPED_RELATION_PLAN' else 'OTHER_QUERYABLE',
                'claim_impact':'CONTEXT' if plan['plan_type']=='LOCAL_SEMANTIC_CHECK' else 'CRITICAL','related_entity_ids':list(dict.fromkeys(entities)),
                'compiled_strategy_plan':deepcopy(plan),'capability_id':plan['capability_id'],'claim_effect':plan['claim_effect']}
            self.add_gaps([values],b,i)
            g=next(g for g in self.gaps(b['behavior_id'],i['invariant_id']) if g['question']==question)
            g['compiled_strategy_plan']=deepcopy(plan);g['capability_id']=plan['capability_id']
            if not self.historical_replay:obligation_review.reconcile_local_plans(self)
            capability=self.planner.capability(g,b,[])
            if capability['task_state']=='ACTIONABLE':
                self.task(b['behavior_id'],i['invariant_id'],None,'INVARIANT_INVESTIGATE',focus_gap_id=g['gap_id'],evidence_version=self.row(b['behavior_id'],i['invariant_id'])['evidence_version'])
            else:g['investigation_status']=capability['task_state']
    def build_context(self,method,*args,**kwargs):
        with span(self.output,'context_build',input_hash=digest([args,kwargs])) as record:
            result=method(*args,**kwargs)
            if getattr(self.model,'static_conditional_enabled',False):
                result['analysis_policy']={'mode':'STATIC_CONDITIONAL',
                    'instruction':'This is static source analysis. Propose falsifiable source-scoped security properties and preserve evidence gaps. Environmental invocation, external callers and downstream consumers may be explicit applicability conditions; do not demand an observed deployment to propose or review their conditional implication. Local propagation, API semantics, guards and counterevidence still require actual evidence. Do not invent a path or classify from a label.'}
            record['output_hash']=digest(result);return result
    @response_scope
    def step_portfolio(self,task,*,recorded_turn=None):
        caller_task=task
        from .invariant_inference import PORTFOLIO_PROMPT
        from .invariant_model import portfolio_invariant,merge_semantic_invariant
        from .context_split_planner import portfolio_evidence_scopes,normalize_portfolio_citations
        ids=list(task['portfolio_batch_ids']);behaviors=[self.store.get('behaviors',bid) for bid in ids]
        legacy=recorded_turn is not None and not recorded_turn.get('exact_current_contract');reused_exact=False;pending_investigations={}
        if recorded_turn:
            from context_serialization import unpack
            context=deepcopy(recorded_turn['context']);body=recorded_turn['body']
            if unpack(json.loads(body['messages'][1]['content']))!=context or {x['behavior_id'] for x in context['operation_slices']}!=set(ids):raise ValueError('Historical Portfolio payload binding mismatch')
            for p in context['source_windows']:
                if p!=self.vault.get(p['evidence_id']):raise ValueError('Historical source payload differs from producer record')
            value=deepcopy(recorded_turn['response'])
        else:
            context=self.build_context(self.context.portfolio_batch,behaviors,self.store.state.get('behavior_differences',[]),source_shards=task.get('source_shards'));context['response_schema']=response_contract('behavior_portfolio_review')
            from .source_action_scope import bind_source_contract
            bind_source_contract(context,self.model)
            try:self.context.admitted(context,PORTFOLIO_PROMPT)
            except ContextSplit:
                if len(ids)>1:
                    tail=ids[-1:];task['portfolio_batch_ids']=ids[:-1];task['status']='QUEUED'
                    self.task(tail[0],None,None,'BEHAVIOR_PORTFOLIO_REVIEW',portfolio_batch_ids=tail,focus_gap_id='portfolio-'+digest(tail)[:24]);self.store.save();return
                if not task.get('source_shards'):
                    portfolio_pages.start(self,task,context);self.store.save();return
                task['status']='CONTEXT_LIMIT_UNRESOLVED'
                portfolio_pages.complete(self,task,blocked=True)
                save(self.output/'portfolio-deferrals'/(task['task_id']+'.json'),{'context':context,'reason':'Whole operation unit exceeds prompt limit; no guard/upstream/downstream removed to force admission','no_request_sent':True})
                self.store.save();return
            cache=self.store.state.setdefault('portfolio_exact_response_cache',{})
            cache_key=digest([self.model.source_hash,self.model.graph_hash,['BEHAVIOR_PORTFOLIO_REVIEW',ids],task.get('target_evidence_version'),task.get('source_shards'),context,PORTFOLIO_PROMPT,context.get('response_schema'),completion_cap('behavior_portfolio_review')])
            if cache_key in cache:
                value=deepcopy(cache[cache_key]['response']);reused_exact=True
            else:
                value=self.client.call('behavior_portfolio_review',context,PORTFOLIO_PROMPT)
                visits=self.store.state.setdefault('portfolio_model_visits',{})
                for bid in ids:visits[bid]=visits.get(bid,0)+1
                cache[cache_key]={'response':deepcopy(value),'semantic_context_sha256':digest(context),'prompt_sha256':digest(PORTFOLIO_PROMPT),'source_request_index':self.client.requests}
        delivery={'context':context,'response':deepcopy(value),'task_id':task['task_id'],'historical_response_replay':legacy,'reused_exact_portfolio_response':reused_exact,'test_only':self.client.test_responder is not None}
        identity=digest(delivery);save(self.output/'portfolio-deliveries'/(identity+'.json'),delivery)
        self.begin_response(task,context,value,recorded_turn)
        if self._response_repeated:self.end_response();return
        results=require_list(require_object(value,'').get('results'),'/results')
        ids_set=set(ids);seen=set();reports=[]
        for n,result in enumerate(results):
            pointer=f'/results/{n}'
            def consume_result(result=result,pointer=pointer):
                require_object(result,pointer)
                bid=result.get('behavior_id')
                if bid not in ids_set or bid in seen:raise ValueError('Missing, duplicate or unassociated operation result')
                if not isinstance(result.get('understanding'),str) or not isinstance(result.get('reason'),str):raise ProposalShapeError(pointer,'understanding and reason strings','missing or incorrect type')
                allowed={'BEHAVIOR_OBSERVATION_ONLY','CONTRACT_PROPERTY_PROPOSED','SECURITY_INVARIANT_PROPOSED','INSUFFICIENT_BEHAVIOR_CONTEXT','NO_SECURITY_INVARIANT_IDENTIFIED'}
                if legacy:allowed.add('INVARIANT_PROPOSED')
                if result.get('disposition') not in allowed:raise ValueError('Unknown disposition')
                raw=require_list(result.get('invariants',[]),pointer+'/invariants')
                if len(raw)>3:raise ValueError('At most three invariant proposals per operation')
                if raw and result['disposition'] not in ('CONTRACT_PROPERTY_PROPOSED','SECURITY_INVARIANT_PROPOSED','INVARIANT_PROPOSED'):raise ValueError('Observation disposition cannot submit invariants')
                b=self.store.get('behaviors',bid)
                b['understanding']={'summary':result['understanding'],'origin':'MODEL_INFERENCE','status':'PROPOSED_UNVERIFIED','coverage_limits':result.get('coverage_limits',[])}
                self.store.put('behaviors',b)
                for item in self.store.state.get('portfolio',[]):
                    if item['behavior_id']==bid:item.update(review_status='PARTIALLY_REVIEWED' if raw else result['disposition'],review_reason=result['reason'])
                return bid
            bid=self.consume_item(pointer,result,consume_result,shape_only=True)
            reports.append({'json_pointer':pointer,'status':'COMMITTED' if bid else 'REJECTED_SCHEMA'})
            if not bid:continue
            seen.add(bid);valid=0
            for j,raw in enumerate(result.get('invariants',[])):
                from .plan_repair import normalize_invariant
                raw=normalize_invariant(raw)
                ip=pointer+f'/invariants/{j}'
                def consume_invariant(raw=raw,bid=bid,ip=ip):
                    b=self.store.get('behaviors',bid);value=normalize_portfolio_citations(raw,context,bid)
                    refs=list(dict.fromkeys(value.get('evidence_refs',[])+value.get('contract_refs',[])+value.get('version_evidence_refs',[])))
                    scopes=portfolio_evidence_scopes(context,bid,refs)
                    if any(r['scope']=='UNDELIVERED_EVIDENCE' for r in scopes):raise ValueError('Citation not present in the exact delivered Wire')
                    inv,observation=portfolio_invariant(value,b,self.vault,self.model,legacy=legacy,require_canonical=not legacy and self.client.test_responder is None,isolate_plan_errors=not legacy and not self.historical_replay)
                    if observation:b.setdefault('behavior_observations',[]).append(observation);self.store.put('behaviors',b)
                    if inv:
                        from .research_identity import register_invariant
                        inv['portfolio_evidence_scopes']=scopes
                        inv=register_invariant(self.store.state.setdefault('canonical_invariant_registry',{}),inv)
                        previous=self.store.state['objects']['invariants'].get(inv['invariant_id'])
                        if previous:inv=merge_semantic_invariant(previous['value'],inv)
                        inv=self.compile_invariant_strategy(b,inv,context)
                        self.store.put('invariants',inv)
                        canonical=self.store.get('behaviors',inv['behavior_id']);row=self.row(canonical['behavior_id'],inv['invariant_id'])
                        source_ids=[p['evidence_id'] for p in context['source_windows']]
                        row['delivered_sources']=sorted(set(row['delivered_sources'])|set(source_ids));row['delivered_evidence_ids']=sorted(set(row.get('delivered_evidence_ids',[]))|set(source_ids))
                        self.investigate_invariant(canonical,inv)
                        # A source-bound strategy authorizes one hypothesis turn,
                        # not a verdict. Source rereads may be fully deduplicated;
                        # requiring a novel typed query before this first turn
                        # otherwise leaves an accepted portfolio item stranded.
                        if inv.get('compiled_evidence_strategy',{}).get('status')=='BOUND_EVIDENCE_STRATEGY':
                            self.task(canonical['behavior_id'],inv['invariant_id'],None,'VIOLATION',evidence_version=row['evidence_version'])
                        elif not self.historical_replay:
                            from .plan_repair import eligible
                            if eligible(inv) and inv['invariant_id'] not in self.store.state.get('plan_repair_attempts',{}):self.task(canonical['behavior_id'],inv['invariant_id'],None,'INVARIANT_PLAN_REPAIR')
                    rejected=inv.get('evidence_plan_validation',{}).get('rejected_plans',[]) if inv else []
                    return {'invariant_id':inv['invariant_id'] if inv else None,'observation':bool(observation),'rejected_plan_diagnostics':[{**p['diagnostic'],'json_pointer':ip+p['diagnostic']['json_pointer']} for p in rejected]}
                result_item=self.consume_item(ip,raw,consume_invariant,shape_only=not legacy and not self.historical_replay)
                if result_item:
                    valid+=1
                    self._response['rejected_items'].extend(result_item.get('rejected_plan_diagnostics',[]))
                else:reports.append({'json_pointer':ip,'status':'REJECTED_SCHEMA'})
            if valid==len(result.get('invariants',[])):
                for item in self.store.state.get('portfolio',[]):
                    if item['behavior_id']==bid:item['review_status']=result['disposition']
        for bid in ids_set-seen:reports.append({'behavior_id':bid,'status':'MISSING_RESULT'})
        task=self.store.state['tasks'][task['task_id']]
        finish(task);q=self.store.state['interleaving'];q['portfolio_batches']+=not self._response_repeated;q['batches_since_quantum']+=not self._response_repeated
        portfolio_pages.complete(self,task)
        caller_task.update(task)
        self.store.state['portfolio_coverage_gate']=coverage_gate(self.store.state.get('portfolio',[]))
        save(self.output/'portfolio-item-results'/(identity+'.json'),{'delivery_id':identity,'items':reports,'raw_response_archived':True,'per_item_commit':True})
        self.end_response()
    def native_run(self,tool,runner,command,kwargs):
        import uuid
        requested=min(kwargs.get('timeout',120),120) # bounded native phase, including compilation
        kwargs={**kwargs,'timeout':self.deadline.timeout(requested,minimum=requested)}
        identity=uuid.uuid4().hex
        # Count only evidence that the runner actually started, not an admitted intent.
        append(self.output/'native-invocations.jsonl',{'event':'invocation_started','invocation_id':identity,'tool':tool,'command':list(map(str,command)),'cache_reuse':False})
        try:
            result=runner(command,**kwargs)
        except Exception as exc:
            if getattr(exc,'native_process_started',False):
                self.store.state['native_query_counts'][tool]+=1
                from .action_metrics import counters
                counters(self.store.state)['native_codeql_queries' if tool=='codeql' else 'native_joern_queries']+=1
                self.store.save()
            append(self.output/'native-invocations.jsonl',{'event':'invocation_failed','invocation_id':identity,'tool':tool,'error_type':type(exc).__name__})
            raise
        self.store.state['native_query_counts'][tool]+=1
        from .action_metrics import counters
        counters(self.store.state)['native_codeql_queries' if tool=='codeql' else 'native_joern_queries']+=1
        self.store.save()
        append(self.output/'native-invocations.jsonl',{'event':'invocation_completed','invocation_id':identity,'tool':tool,'exit_code':result.returncode})
        return result
    def advance_context_splits(self):
        terminal={'DONE','NO_NEW_EVIDENCE','CONTEXT_LIMIT_UNRESOLVED','PROTOCOL_UNRESOLVED'}
        for parent in list(self.store.state['tasks'].values()):
            plan=parent.get('context_split_plan')
            if plan is None or parent['status'] not in ('SPLIT_INTO_GAP_CHILDREN','QUEUED'):continue
            # New evidence invalidates an older plan; rebuild it from current
            # source-bound evidence instead of silently closing the parent.
            if parent['status']=='QUEUED':
                child=self.store.state['tasks'].get(plan.get('active_child'))
                if child and child['status']=='QUEUED':child['status']='SUPERSEDED_BY_EVIDENCE_VERSION'
                self.store.state.setdefault('superseded_split_plans',[]).append({'parent':parent['task_id'],'plan':deepcopy(plan)})
                parent.pop('context_split_plan',None);continue
            child=self.store.state['tasks'].get(plan.get('active_child'))
            if child is not None:
                if child['status'] not in terminal:continue
                bucket='completed_indices' if child['status'] in ('DONE','NO_NEW_EVIDENCE') else 'blocked_indices'
                if child['split_index'] not in plan[bucket]:plan[bucket].append(child['split_index'])
            if plan['next_index']<plan['total']:
                child=self.context.shard(plan,parent,plan['next_index']);plan['next_index']+=1
                self.store.state['tasks'][child['task_id']]=child;plan['active_child']=child['task_id']
            else:
                plan['coverage_complete']=not plan['blocked_indices'] and len(plan['completed_indices'])==plan['total']
                parent['status']='CONTEXT_INVESTIGATED_PARTIAL' if plan['coverage_complete'] else 'CONTEXT_LIMIT_UNRESOLVED'
                # Even exhaustive page delivery is not a joint proof or gap resolution.
        self.store.save()
    def task(self,bid,iid,hid,stage,*,persist=True,**extra):
        if stage=='ASSESS':
            extra={k:v for k,v in extra.items() if k not in ('focus_gap_id','after_query_action_id')}
        identity=coalesce(self.store.state,self.model.source_hash,bid,iid,hid,stage,extra)
        if persist:self.store.save()
        return identity
    def row(self,bid,iid):
        identity=bid+':'+str(iid)
        return self.store.state['contexts'].setdefault(identity,{'evidence_ids':[],'evidence_version':0,'last_context_hash':None,'delivered_sources':[],'delivered_relations':[],'semantic_seen':[]})
    def semantic_keys(self,record):
        if record['kind']=='SOURCE':return [digest(['source',*[record.get(k) for k in ('source_hash','file_hash','path','start_line','end_line','source')]])]
        if record['kind']=='COUNTEREXAMPLE':return [digest(['counterexample',record['source_hash'],record.get('receipt'),record.get('actual')])]
        if record.get('status') in ('ERROR','FAILED','EMPTY'):return []
        return [digest(['producer-row',record['source_hash'],row_identity(row)]) for field in ROW_FIELDS for row in record.get(field,[])]+[digest(['relation',record['source_hash'],r['relation_id'],r.get('artifact_hash')]) for r in record.get('relations',[])]
    def add_gaps(self,values,b,i):
        added=[]
        for value in values or []:
            g=gap(value,b['behavior_id'],i['invariant_id'],b['primary_entity_ids'])
            g=EvidenceGapClassifier().classify(g,b,i)
            if any(e not in self.model.entities for e in g['related_entity_ids']):raise ValueError('Gap has unknown entity')
            old=self.store.state['gaps'].get(g['gap_id'])
            if old and old['question']!=g['question']:raise ValueError('Gap identity conflict')
            if not old:
                from .proof_bundle import atomic_contract
                atomic_contract(g);self.store.state['gaps'][g['gap_id']]=g;added.append(g)
            else:
                from .gap_material_refinement import refine
                refine(old,g,b,i,getattr(self,'_response',{}).get('request_id'))
        self.store.save();return added
    def gaps(self,bid,iid):return [g for g in self.store.state['gaps'].values() if (g['behavior_id'],g['invariant_id'])==(bid,iid)]
    def enqueue(self,raw,b,i,g,origin):
        if isinstance(raw,dict) and raw.get('query_id')=='EXPRESSION_FACTS' and (g.get('required_material') or g['kind'] in ('RUNTIME_SEMANTICS','AUTHORITY_BASIS','ACTOR_ORIGIN','DETERMINISTIC_COUNTEREXAMPLE')):raise ValueError('QUERY_SEMANTICS_DO_NOT_SATISFY_GAP; question retained')
        aid=self.queue.enqueue(raw,behavior_id=b['behavior_id'],invariant_id=i['invariant_id'],gap_id=g['gap_id'],question=g['question'],expected_evidence='Actual source/typed relations and provenance answering this question',origin=origin,declared_schema=origin.get('declared_action_schema'))
        action=self.queue.state['actions'][aid]
        if action['status'] in ('DONE','FAILED'):action_feedback.register_result(self,action)
        return aid
    def investigate_invariant(self,b,i):
        self.program_analysis(b,i)
        values=list(i['unknowns'])
        for field,impact in [('preconditions','APPLICABILITY'),('required_relations','CRITICAL')]:
            for value in i[field]:
                question=value if isinstance(value,str) else json.dumps(value,sort_keys=True)
                values.append({'question':('Establish applicability: ' if field=='preconditions' else 'Establish required relation: ')+question,'claim_impact':impact})
        if not values:values=[{'question':'Which callers and guards establish applicability of this invariant?','kind':'CALLER_ORIGIN','claim_impact':'APPLICABILITY'}]
        self.add_gaps(values,b,i)
        for g in self.gaps(b['behavior_id'],i['invariant_id']):
            if g['answerability']=='EXECUTABLE_INVESTIGATION' and self.planner.capability(g,b,[])['task_state']=='ACTIONABLE':self.task(b['behavior_id'],i['invariant_id'],None,'INVARIANT_INVESTIGATE',focus_gap_id=g['gap_id'],evidence_version=self.row(b['behavior_id'],i['invariant_id'])['evidence_version'])
        from .counterexample_planner import plan_counterexample
        raw=plan_counterexample(self.model,b,i)
        if raw:
            g=self.add_gaps([{'question':raw['question'],'kind':'COUNTEREVIDENCE'}],b,i)
            g=g[0] if g else next(g for g in self.gaps(b['behavior_id'],i['invariant_id']) if g['question']==raw['question'])
            self.enqueue(raw,b,i,g,{'automatic_falsification_plan':i['invariant_id']})
    def drain(self,allowed_operations=None):
        if not self.historical_replay:self.deadline.admit()
        pending=self.queue.pending();counts=self.store.state['interleaving']['actions_by_invariant']
        if allowed_operations is not None:
            pending=[a for a in pending if a['action'].get('operation') in allowed_operations]
        active=self.store.state.get('foreground_invariant_ids')
        if active:pending=[a for a in pending if a['invariant_id'] in active]
        scheduling=self.store.state['interleaving']
        if scheduling.get('behavior_consecutive',0)>=2:
            alternatives=[a for a in pending if a['behavior_id']!=scheduling.get('last_query_behavior')]
            if alternatives:pending=alternatives
        action=min(pending,key=lambda a:(counts.get(a['invariant_id'],0),a['behavior_id']==self.store.state['interleaving'].get('last_query_behavior'),list(self.queue.state['actions']).index(a['action_id']))) if pending else None
        if action is None:return False
        if self.executor.tool_operations>=128:raise BudgetStop('TOOL_BUDGET_EXHAUSTED')
        bid,iid=action['behavior_id'],action['invariant_id'];row=self.row(bid,iid)
        known_evidence=set(self.vault.records)
        raw=action['action']
        if raw['operation']=='read_behavior_catalog':
            self.executor.tool_operations+=1;b=self.store.get('behaviors',bid);offset=raw.get('offset',0);limit=raw.get('max_results',8)
            if type(offset)is not int or offset<0 or type(limit)is not int or not 1<=limit<=12:
                identity=self.vault.commit({'kind':'PROGRAM_QUERY','source_hash':self.model.source_hash,'query_id':'BEHAVIOR_FACT_CATALOG_PAGE','execution_mode':'IN_MEMORY_SOURCE_BOUND_INDEX','status':'ERROR','error':'Catalog page bounds invalid','entities':[],'relations':[]})
                self.queue.finish(action['action_id'],identity,'ERROR');append(self.output/'query-ledger.jsonl',{'action':raw,'gap_id':action['gap_id'],'evidence_id':identity,'status':'ERROR','native_execution_performed':False});self.store.save();return True
            ids=b.get('archived_fact_ids',[]);records=[self.index.facts[f] for f in ids[offset:offset+limit]]
            record={'kind':'PROGRAM_QUERY','query_id':'BEHAVIOR_FACT_CATALOG_PAGE','execution_mode':'IN_MEMORY_SOURCE_BOUND_INDEX','source_hash':self.model.source_hash,'graph_hash':self.model.graph_hash,'query_hash':digest([bid,offset,limit]),'status':'PARTIAL' if offset+limit<len(ids) else 'OK','raw_nodes':records,'entities':[],'relations':[],'truncation_reasons':['CATALOG_PAGE_BOUND'] if offset+limit<len(ids) else [],'next_offset':offset+len(records),'limitations':['Fact catalog is not authority/propagation proof; read actual referenced source/relations']}
            identity=self.vault.commit(record);record=self.vault.get(identity);append(self.output/'query-ledger.jsonl',{'action':raw,'gap_id':action['gap_id'],'evidence_id':identity,'execution_mode':record['execution_mode'],'native_execution_performed':False,'status':record['status']})
        else:
            with span(self.output,'static_query',task_id=action['action_id'],input_hash=digest(raw)):
                identity=self.executor.execute(raw,row['evidence_version'],action['gap_id']);record=self.vault.get(identity) if identity else {'status':'ERROR'}
        self.queue.finish(action['action_id'],identity,record.get('status','OK'))
        if record.get('role_constraint_match',{}).get('complete'):
            g=self.store.state['gaps'].get(action['gap_id'],{})
            obligation=g.get('proof_obligation') or ('propagation' if g.get('kind')=='DATA_PROPAGATION' else None)
            if obligation:row.setdefault('obligation_evidence',[]).append({'obligation':obligation,'evidence_id':identity,'relation_ids':record['role_constraint_match']['relation_ids']})
        if record.get('kind')=='COUNTEREXAMPLE':
            receipts=self.store.state.setdefault('counterexample_receipt_ids',[])
            if identity not in receipts:receipts.append(identity)
        before_metrics=self.store.state.setdefault('action_metrics',{})
        from .action_metrics import record_action
        new_typed=record_action(self,action,identity,record,known_evidence)
        novel=set()
        if identity and identity not in row['evidence_ids']:
            row['evidence_ids'].append(identity);keys=self.semantic_keys(record);novel=set(keys)-set(row['semantic_seen'])
            if novel:
                row['semantic_seen']=sorted(set(row['semantic_seen'])|set(keys));row['evidence_version']+=1
                if iid:self.program_analysis(self.store.get('behaviors',bid),self.store.get('invariants',iid),record)
                if iid and new_typed and not action_feedback.is_model_action(action):self.task(bid,iid,None,'VIOLATION_REASSESS',evidence_version=row['evidence_version'],focus_gap_id=action['gap_id'],trigger='TYPED_OBLIGATION_EVIDENCE')
                for h in self.store.state['objects']['violations'].values():
                    if h['value']['invariant_id']==iid and new_typed and not action_feedback.is_model_action(action):self.task(bid,iid,h['value']['hypothesis_id'],'INVESTIGATE',evidence_version=row['evidence_version'],focus_gap_id=action['gap_id'],trigger='TYPED_OBLIGATION_EVIDENCE')
        for t in self.store.state['tasks'].values():
            if t.get('focus_gap_id')==action['gap_id'] and t['status']=='WAITING_FOR_EVIDENCE':finish(t)
        if record.get('status') in ('EMPTY','PARTIAL','ERROR'):
            g=self.store.state['gaps'].get(action['gap_id'])
            if g:
                behavior=self.store.get('behaviors',bid);invariant=self.store.get('invariants',iid);history=[a for a in self.queue.state['actions'].values() if a['gap_id']==g['gap_id']]
                self.task(bid,iid,None,'INVARIANT_INVESTIGATE',focus_gap_id=g['gap_id'],evidence_version=row['evidence_version'],after_query_action_id=action['action_id'])
        q=self.store.state['interleaving'];q['actions_by_invariant'][iid]=q['actions_by_invariant'].get(iid,0)+1
        q['behavior_consecutive']=q.get('behavior_consecutive',0)+1 if q.get('last_query_behavior')==bid else 1
        q.update(last_query_invariant=iid,last_query_behavior=bid,reassessment_due=bool(new_typed),batches_since_quantum=0)
        action_feedback.register_result(self,action)
        self.store.save();return True
    def refresh_stage_usage(self):
        from .stage_accounting import stage_usage
        path=self.output/'requests.jsonl'
        events=[json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        carried=self.store.state.get('historical_stage_events',[])
        self.store.state['stage_usage']=stage_usage(carried+events)
        self.store.state['stage_usage']['portfolio_review']['slices_reviewed']=len({bid for bid,visits in self.store.state.get('portfolio_model_visits',{}).items() if visits})
        self.store.state['stage_usage']['invariant_investigate']['gaps_attempted']=len({a['gap_id'] for a in self.queue.state['actions'].values() if a.get('result_evidence_id')})
        self.store.state['stage_soft_budgets']={'portfolio_review':{'requests':10},'violation_reassess':{'requests':8},'assess':{'requests':2},'independent_review':{'requests':2},'buffer':{'requests':2}}
        if not self.historical_replay:self.store.state['stage_soft_budgets']=deepcopy(self.store.state['request_budget_plan'])
        return self.store.state['stage_usage']
    def readiness(self,b,i,h):
        from .assessment_readiness import assessment_readiness
        row=self.row(b['behavior_id'],i['invariant_id']);groups=self.gaps(b['behavior_id'],i['invariant_id'])
        cheaper=any(self.planner.plans(g,b,[a for a in self.queue.state['actions'].values() if a['gap_id']==g['gap_id']]) for g in groups if g['status']!='RESOLVED')
        return assessment_readiness(h,row,groups,self.vault,family=(row.get('argument_draft') or {}).get('proof_family'),cheaper_query=cheaper)
    def discovery_share_exhausted(self):
        portfolio_tokens=self.client.purpose_usage.get('behavior_portfolio_review',0)
        provider_seconds=sum(self.client.stage_duration_samples.get('behavior_portfolio_review',[]))
        available_seconds=max(1,self.deadline.seconds-self.deadline.carried-self.deadline.reserve)
        return portfolio_tokens>=.30*self.client.max_tokens or provider_seconds>=.30*available_seconds
    def select(self):
        self.refresh_stage_usage()
        if getattr(self.model,'static_conditional_enabled',False):
            outcomes=self.store.state.get('static_review_outcomes',{})
            for t in self.store.state['tasks'].values():
                if (t.get('hypothesis_id') in outcomes and t['stage'] in ('ASSESS','INVESTIGATE')
                    and t.get('trigger')!='STATIC_CONDITIONAL' and t['status']=='QUEUED'):
                    t['status']='DEFERRED_STRICT_APPLICATION_PROOF'
        if not self.historical_replay:
            for t in self.store.state['tasks'].values():
                if t['stage']!='ASSESS' or t['status'] not in ('QUEUED','NEEDS_TARGETED_INVESTIGATION','EXTERNAL_MATERIAL_REQUIRED'):continue
                b=self.store.get('behaviors',t['behavior_id']);i=self.store.get('invariants',t['invariant_id']);h=self.store.get('violations',t['hypothesis_id'])
                ready=self.readiness(b,i,h);t['assessment_readiness']=ready
                t['status']='QUEUED' if ready['status'] in ('READY_FOR_ASSESS','REFUTED_CANDIDATE_REQUIRES_REVIEW') else ready['status']
        for task in self.store.state['tasks'].values():
            hid=task.get('hypothesis_id')
            from .static_workflow import subject as static_subject
            if hid and static_subject(self,hid)['status'] in ('ARGUMENT_COMPLETE','REFUTED_WITH_EVIDENCE') and task['status']=='QUEUED':task['status']='SUPERSEDED_BY_COMPLETED_ASSESSMENT'
        # Re-evaluate blocked tasks when legal material/producers change, without closing gaps.
        for task in self.store.state['tasks'].values():
            if task['stage']!='INVARIANT_INVESTIGATE' or task['status'] not in ('QUEUED','WAITING_FOR_MATERIAL','BLOCKED_BY_DISABLED_CAPABILITY','LOCAL_OBSERVATION_ONLY','EXHAUSTED_DISTINCT_ACTIONS'):continue
            g=self.store.state['gaps'].get(task.get('focus_gap_id'))
            if g is None:continue
            b=self.store.get('behaviors',task['behavior_id']);history=[a for a in self.queue.state['actions'].values() if a['gap_id']==g['gap_id']]
            capability=self.planner.capability(g,b,history);task['producer_capability']=capability
            if capability['task_state']!='ACTIONABLE':task['status']=capability['task_state']
            elif task['status']!='EXHAUSTED_DISTINCT_ACTIONS':task['status']='QUEUED'
        pending=[t for t in self.store.state['tasks'].values() if t['status']=='QUEUED']
        if not pending:return None
        if not self.historical_replay:
            self.store.state['portfolio_coverage_gate']=coverage_gate(self.store.state.get('portfolio',[]));q=self.store.state['interleaving']
            reviews=[t for t in pending if t['stage']=='BEHAVIOR_PORTFOLIO_REVIEW'];investigations=[t for t in pending if t['stage']=='INVARIANT_INVESTIGATE']
            assessments=[t for t in pending if t['stage']=='ASSESS']
            work=[t for t in pending if t.get('invariant_id')]
            active=list(dict.fromkeys(t['invariant_id'] for t in sorted(work,key=lambda t:(not bool(action_feedback.pending(self,t) or argument_repair.pending(self,t) or atomic_submission.pending(self,t) or obligation_review.pending(self,t)),t['stage']!='ASSESS',t['age']))))[:2]
            investigations=[t for t in investigations if t['invariant_id'] in active]
            assessments=[t for t in assessments if t['invariant_id'] in active]
            typed_followups=[t for t in pending if t['stage']=='INVESTIGATE' and t['invariant_id'] in active and t.get('trigger')=='TYPED_OBLIGATION_EVIDENCE' and t['target_evidence_version']>t['last_processed_evidence_version']]
            self.store.state['foreground_invariant_ids']=active
            share=self.discovery_share_exhausted()
            self.store.state['discovery_share_observed']=share
            # Source/navigation/external-only work never disables portfolio.
            reassess=[t for t in pending if t['stage'] in ('VIOLATION','VIOLATION_REASSESS') and t['invariant_id'] in active]
            feedback_tasks=[t for t in pending if t['invariant_id'] in active and (action_feedback.pending(self,t) or action_repair.pending(self,t) or argument_repair.pending(self,t))]
            source_reviews=[t for t in pending if t['invariant_id'] in active and (atomic_submission.pending(self,t) or obligation_review.pending(self,t) or t.get('trigger')=='STATIC_CONDITIONAL')]
            plan_repairs=[t for t in pending if t['stage']=='INVARIANT_PLAN_REPAIR' and t['invariant_id'] in active]
            chosen=None
            static_tasks=[t for t in source_reviews if t.get('trigger')=='STATIC_CONDITIONAL']
            if static_tasks and (not reviews or q.get('typed_followup_streak',0)<2):
                chosen=min(static_tasks,key=lambda t:t['age'])
            elif feedback_tasks:
                chosen=min(feedback_tasks,key=lambda t:t['age'])
            elif source_reviews and (not reviews or q.get('typed_followup_streak',0)<2):
                chosen=min(source_reviews,key=lambda t:t['age'])
            elif assessments:
                chosen=min(assessments,key=lambda t:t['age'])
            elif typed_followups and (not reviews or q.get('typed_followup_streak',0)<2):
                # Already delivered typed evidence needs its requesting gap's
                # model review before unrelated discovery consumes the budget.
                # Keep a portfolio turn after at most two such followups.
                chosen=min(typed_followups,key=lambda t:t['age'])
            elif plan_repairs and (q['batches_since_quantum']>=2 or not reviews):
                chosen=min(plan_repairs,key=lambda t:t['age'])
            elif reassess and (q.get('reassessment_due') or q['batches_since_quantum']>=2 or not reviews):
                chosen=min(reassess,key=lambda t:t['age']);q['reassessment_due']=False
            elif investigations and (q['batches_since_quantum']>=2 or not reviews):
                counts=q['actions_by_invariant'];chosen=min(investigations,key=lambda t:(counts.get(t['invariant_id'],0),t['behavior_id']==q.get('last_query_behavior'),t['age']))
            elif reviews:
                visits=self.store.state.get('portfolio_model_visits',{})
                # A dense operation's relation pages cannot consume every
                # first review slot while other operations await their turn.
                def review_key(t):
                    parts=list(t.get('source_shards',{}).values())
                    prepared=min(({'OBSERVATION_MINIMUM':0,'SOURCE_RANGE_PAGE':1,'RELATION_PAGE':2}.get(p.get('shard_stage'),3) for p in parts),default=3)
                    return (max((visits.get(bid,0) for bid in t['portfolio_batch_ids']),default=0),prepared,t['age'])
                chosen=min(reviews,key=review_key)
            if chosen is not None:
                if chosen['stage']=='BEHAVIOR_PORTFOLIO_REVIEW':
                    from .stage_accounting import diversity_checkpoint
                    self.store.state['diversity_checkpoint']=diversity_checkpoint(self.store.state['stage_usage'],self.store.state.get('canonical_invariant_registry',{}),self.store.state['portfolio'])
                    self.store.save()
                if chosen['stage']=='BEHAVIOR_PORTFOLIO_REVIEW':q['typed_followup_streak']=0
                elif chosen in typed_followups or chosen in source_reviews:q['typed_followup_streak']=q.get('typed_followup_streak',0)+1
                chosen.update(status='RUNNING',visits=chosen['visits']+1,processing_evidence_version=chosen['target_evidence_version']);self.store.state['clock']+=1;return chosen
        reserved=self.client.max_requests-self.client.requests<=2 and bool(self.store.state['objects']['violations'])
        if not self.historical_replay:
            permitted=[t for t in pending if t.get('invariant_id') in self.store.state.get('foreground_invariant_ids',[]) and t['stage']!='BEHAVIOR_PORTFOLIO_REVIEW']
            if permitted:
                chosen=min(permitted,key=lambda t:t['age']);chosen.update(status='RUNNING',visits=chosen['visits']+1,processing_evidence_version=chosen['target_evidence_version']);return chosen
            return None
        chosen=choose(self.store.state,self.store.state['objects']['behaviors'],self.store.state.get('max_consecutive_investigations_per_invariant',2),exclude_stages=('UNDERSTAND',) if reserved else ())
        if chosen is None:raise BudgetStop('DISCOVERY_REQUEST_RESERVE_NO_EXISTING_INVESTIGATION')
        b=self.store.get('behaviors',chosen['behavior_id']);g=self.store.state['gaps'].get(chosen.get('focus_gap_id'))
        append(self.output/'scheduling.jsonl',{'task_id':chosen['task_id'],'research_question':g['question'] if g else chosen['stage']+' source-bound operation '+b['behavior_id'],'gap_id':g['gap_id'] if g else None,'next_action':chosen['stage'],'expected_evidence':'Source-grounded interpretation, falsification or independently reviewable proof','estimated_cost':{'model_requests':1,'prompt_token_cap':16000},'selection_reason':'Behavior-first bounded quantum; module/family coverage and invariant fairness','deferred_task_ids':[t['task_id'] for t in pending if t is not chosen],'coverage_limits':b['coverage']})
        return chosen
    def begin_response(self,task,context,response,recorded_turn=None):
        from .reference_protocol import declared_contract
        require_object(response,'')
        role=task['stage'].lower();contract=declared_contract(context,role)
        from .reference_protocol import check_schema
        check_schema(response,{'type':'object','required':contract.get('required',[])},'')
        for name,spec in contract['properties'].items():
            if name in response:
                from .reference_protocol import check_schema
                check_schema(response[name],{k:v for k,v in spec.items() if k!='items'},'/'+name)
        rawhash=recorded_turn.get('raw_response_hash') if recorded_turn else getattr(self.client.last_outcome,'raw_response_hash',None)
        request_id=recorded_turn.get('request_id') if recorded_turn else getattr(self.client.last_outcome,'request_id',None)
        if recorded_turn and recorded_turn.get('content_state','COMPLETE')!='COMPLETE':
            from .standalone_transport import ResponseOutcome
            raise ResponseNotComplete(ResponseOutcome(request_id,rawhash,'RESPONSE_RECEIVED','KNOWN_SETTLED',recorded_turn['content_state']))
        # Migration receipts identify immutable historical inputs and the new consumer.
        self._response={'request_id':request_id or task['task_id'],'raw_response_hash':rawhash or digest(response),'schema_hash':digest(contract),'consumer_version':digest([Path(__file__).with_name(name).read_text() for name in ('behavior_controller.py','reference_protocol.py','invariant_model.py','property_plan_admission.py','evidence_strategy.py','query_registry.py','behavior_store.py','plan_repair.py','main_assessment_contract.py','candidate_adapter.py','action_contract.py','action_repair.py','argument_repair.py','source_witness_contract.py','terminal_artifacts.py','gap_material_refinement.py','atomic_submission.py','obligation_review.py','partial_proof.py','proof_status.py','invariant_assessor.py','proof_bundle.py','investigation_planner.py')]),'context':context,'contract':contract,'accepted_items':[],'rejected_items':[],'retained_unknown_ids':[]}
        for name,value in response.items():
            if name not in contract['properties']:self._response['rejected_items'].append({'json_pointer':'/'+name,'error_code':'FIELD_NOT_DECLARED','expected_type':'field absent','actual_type':type(value).__name__})
        self._response_key=digest([self._response[k] for k in ('request_id','raw_response_hash','schema_hash','consumer_version')])
        self._response_repeated=self._response_key in self.store.state.get('completed_responses',{})
        if not self._response_repeated:
            self.store.begin_response(self._response_key,self.queue)
            if task.get('trigger')=='TYPED_OBLIGATION_EVIDENCE' and task['stage'] in ('VIOLATION','VIOLATION_REASSESS'):
                from .action_metrics import counters
                counters(self.store.state)['reassessments_with_new_evidence']+=1
    def consume_item(self,pointer,value,consumer,*,shape_only=False):
        from .reference_protocol import normalize_citations
        r=self._response;identity=digest([r['request_id'],r['raw_response_hash'],pointer,r['schema_hash'],r['consumer_version']])
        prior=self.store.state.get('processing_receipts',{}).get(identity)
        if prior:
            r['accepted_items' if prior['status']=='COMMITTED' else 'rejected_items'].append(prior.get('diagnostic',{'json_pointer':pointer,'reused':True}))
            return deepcopy(prior.get('result'))
        receipt={k:r[k] for k in ('request_id','raw_response_hash','schema_hash','consumer_version')};receipt.update(receipt_id=identity,item_pointer=pointer,status='COMMITTED',migration_receipt=True)
        try:
            with self.store.atomic_item(receipt,self.queue):
                if shape_only:require_object(value,pointer)
                else:validate_proposal(value,pointer)
                receipt['result']=consumer()
            r['accepted_items'].append({'json_pointer':pointer,'receipt_id':identity});return deepcopy(receipt.get('result',True))
        except (ValueError,TypeError,KeyError) as exc:
            diagnostic=exc.record() if isinstance(exc,ProposalShapeError) else {'json_pointer':pointer,'error_code':'STRICT_VALIDATOR_REJECTION','expected_type':'source-bound declared proposal','actual_type':type(value).__name__,'reason':str(exc)[:500]}
            receipt.update(status='REJECTED',diagnostic=diagnostic)
            with self.store.atomic_item(receipt,self.queue):pass
            r['rejected_items'].append(diagnostic);return None
        except Exception as exc:
            import jsonschema
            if not isinstance(exc,jsonschema.ValidationError):raise
            diagnostic=argument_repair.schema_diagnostic(exc,pointer)
            receipt.update(status='REJECTED',diagnostic=diagnostic)
            with self.store.atomic_item(receipt,self.queue):pass
            r['rejected_items'].append(diagnostic);return None
    def end_response(self):
        if not hasattr(self,'_response'):return
        r=self._response
        name='response-processing/'+digest([r['request_id'],r['raw_response_hash'],r['consumer_version']])+'.json'
        if self._response_repeated:
            path=self.output/name
            if path.exists():
                prior=json.loads(path.read_text())
                for field in ('accepted_items','rejected_items','retained_unknown_ids'):r[field]=deepcopy(prior[field])
            return
        self.store.state.setdefault('completed_responses',{})[self._response_key]={'request_id':r['request_id'],'raw_response_hash':r['raw_response_hash']}
        outcome={k:deepcopy(v) for k,v in r.items() if k not in ('context','contract')}
        self.store.stage_response_file(name,outcome)
        if self.client.last_outcome and self.client.last_outcome.request_id==r['request_id']:
            self.client.last_outcome.accepted_items=outcome['accepted_items'];self.client.last_outcome.rejected_items=outcome['rejected_items'];self.client.last_outcome.retained_unknown_ids=outcome['retained_unknown_ids']
            from dataclasses import asdict
            folder=self.output/'request-audit'/'-'.join(r['request_id'].split('-')[:2])
            if folder.exists():self.store.stage_response_file((folder/'RESPONSE_OUTCOME.json').relative_to(self.output).as_posix(),asdict(self.client.last_outcome))
        with span(self.output,'state_commit',request_id=r['request_id'],input_hash=r['raw_response_hash']):self.store.commit_response()
    def apply_validated_updates(self,response,b,i,context,task):
        from .reference_protocol import normalize_citations
        from .uncertainty_protocol import reconcile_reassessment
        stage=task['stage'];allowed=self._response['contract']['properties'];visible={p['evidence_id'] for p in context.get('source_windows',[])+context.get('query_results',[])+context.get('tool_results',[])}
        if stage in ('VIOLATION','VIOLATION_REASSESS'):
            effective,retained=reconcile_reassessment(i.get('unknowns',[]),{})
            self._response['retained_unknown_ids']=[x['unknown_id'] for x in retained['original_unknown_ledger']]
            self.consume_item('/host_retained_unknowns',{},lambda:self.add_gaps(effective['unknowns'],b,i) or True)
        for field in ('new_unknowns','new_gaps','unknowns'):
            if field not in allowed:continue
            for n,value in enumerate(response.get(field,[])):
                wrapper={'question':value} if isinstance(value,str) else value
                self.consume_item(f'/{field}/{n}',wrapper,lambda value=value:self.add_gaps([value],b,i) or True)
        for field in ('evidence_role_bindings','gap_resolutions','actions','violation_hypotheses'):
            if field not in allowed:
                if response.get(field):self._response['rejected_items'].append({'json_pointer':'/'+field,'error_code':'FIELD_NOT_DECLARED','expected_type':'field absent','actual_type':type(response[field]).__name__})
                continue
            values=response.get(field,{} if field=='evidence_role_bindings' else [])
            for key,value in (values.items() if field=='evidence_role_bindings' else enumerate(values)):
                pointer=f'/{field}/{key}'
                def accept(value=value,key=key,field=field):
                    normalized,_=normalize_citations(value,context)
                    if field=='evidence_role_bindings':
                        from .evidence_role_binding import accept_delivered_role_bindings
                        current=self.store.get('behaviors',b['behavior_id']);current['evidence_role_bindings']=accept_delivered_role_bindings({key:normalized},current,i,context);self.store.put('behaviors',current);self.program_analysis(current,i);return True
                    if field=='gap_resolutions':
                        from .reference_protocol import check_schema
                        check_schema(normalized,allowed['gap_resolutions'].get('items',{'type':'object'}),pointer)
                        if normalized.get('source_hash')!=self.model.source_hash:
                            raise ValueError('gap_resolutions.source_hash mismatch: expected exact delivered project source_hash '+
                                self.model.source_hash+'; received '+repr(normalized.get('source_hash'))[:120]+
                                '. No hash was substituted; the atomic claim remains open.')
                        self.apply_resolutions({'gap_resolutions':[normalized]},b,i,context);return True
                    if field=='actions':
                        g=self.store.state['gaps'].get(normalized.get('gap_id'))
                        if g is None or (g['behavior_id'],g['invariant_id'])!=(b['behavior_id'],i['invariant_id']):raise ValueError('Action gap lineage mismatch')
                        aid=self.enqueue(normalized,b,i,g,{'task_id':task['task_id'],'stage':stage,'declared_action_schema':context.get('action_schema')})
                        if self.queue.state['actions'][aid]['status']=='REJECTED_INVALID':raise ValueError(self.queue.state['actions'][aid]['reason'])
                        return aid
                    violation=validate_violation(normalized,b,i,self.vault)
                    if not set(violation['evidence_refs'])<=visible:raise ValueError('Undelivered contradiction basis')
                    from .research_identity import register_violation
                    violation=register_violation({k:v['value'] for k,v in self.store.state['objects']['violations'].items()},violation)
                    self.store.put('violations',violation);self.add_gaps(violation['unknowns'],b,i);self.task(b['behavior_id'],i['invariant_id'],violation['hypothesis_id'],'ASSESS',evidence_version=self.row(b['behavior_id'],i['invariant_id'])['evidence_version'])
                    atomic_submission.schedule_source_review(self,b,i,violation)
                    return violation['hypothesis_id']
                self.consume_item(pointer,value,accept)
        atomic_submission.consume(self,task,context,response)
        obligation_review.consume(self,task,context,response)
        action_repair.register(self,task,response)
    def apply_resolutions(self,response,b,i,context):
        from .proof_bundle import apply_atomic_resolution
        for resolution in response.get('gap_resolutions',[]) or []:
            g=self.store.state['gaps'].get(resolution.get('gap_id'))
            if g is None or (g['behavior_id'],g['invariant_id'])!=(b['behavior_id'],i['invariant_id']):raise ValueError('Resolution lineage mismatch')
            before={k for k,c in g.get('atomic_claims',{}).items() if c.get('status')=='ESTABLISHED'}
            apply_atomic_resolution(g,resolution,self.model,self.vault,context)
            from .action_metrics import atomic_progress
            atomic_progress(self.store.state,g,before)
        self.add_gaps(response.get('new_gaps',[]),b,i)
    def export(self,assessment,invariant,response):
        classification=classify(assessment,invariant,response);self.store.put('classifications',classification)
        # Preserve non-taint claims; never invent SOURCE/SINK steps for the original adapter.
        if not encoding_registry()[assessment['proof_family']]['original_adapter_supported']:
            candidate=preserve_open_world_claim(assessment,invariant,classification)
            save(self.output/'open-world-candidates'/(candidate['open_world_candidate_id']+'.json'),candidate)
            save(self.output/'unsupported-exports'/(classification['classification_id']+'.json'),{'assessment_id':assessment['assessment_id'],'classification_id':classification['classification_id'],'status':'OPEN_WORLD_CANDIDATE_UNSUPPORTED_BY_IRIS_ADAPTER','argument_preserved':True,'open_world_candidate_id':candidate['open_world_candidate_id'],'iris_scoring_coverage':False});return
        if classification['cwe']=='CWE_UNCLASSIFIED':
            save(self.output/'unsupported-exports'/(classification['classification_id']+'.json'),{'assessment_id':assessment['assessment_id'],'classification_id':classification['classification_id'],'status':'CWE_UNCLASSIFIED' if classification['cwe']=='CWE_UNCLASSIFIED' else 'ORIGINAL_ADAPTER_UNSUPPORTED_INVARIANT_ENCODING','argument_preserved':True});return
        candidate=assessment['argument'].get('original_candidate')
        if candidate is None:
            argument=assessment['argument'];proof=argument['proof'];steps=argument.get('source_steps')
            if not steps or type(proof['protection'].get('effective')) is not bool:
                save(self.output/'unsupported-exports'/(classification['classification_id']+'.json'),{'status':'EXACT_PATH_OR_GUARD_ENCODING_REQUIRED','argument_preserved':True});return
            mapping={'input_origin':'input_origin','input_control':'input_control','trust_boundary':'trust_boundary','propagation':'propagation','sensitive_effect':'sensitive_effect','guard_review':'protection','counterevidence_review':'counterevidence'}
            facts={k:{'supports':True,'evidence_refs':proof[v]['evidence_refs']} for k,v in mapping.items()}
            candidate={'claim':{'security_property':invariant['property_name'],'violation_argument':proof['violation']['statement'],'title':invariant['property_name'],'input_reason':proof['input_origin']['statement'],'effect_reason':proof['sensitive_effect']['statement'],'guard_analysis':proof['protection']['statement'],'facts':facts,'conditions':argument.get('conditions',[]),'uncertainties':argument.get('unknowns',[]),'steps':steps},'program_relation_refs':proof['propagation'].get('relation_refs',[]),'protection_checks':[{'status':'REVIEWED','effective':proof['protection']['effective'],'evidence_refs':proof['protection']['evidence_refs']}],'counterevidence_to_check':[{'status':'REVIEWED','evidence_refs':proof['counterevidence']['evidence_refs']}]}
        if self.adapter is None or not isinstance(candidate,dict):return
        # Also pass the unchanged strict data-path closure before original admission.
        from .claim_builder import build_claim
        h={'hypothesis_id':assessment['hypothesis_id'],'claim_scope':'APPLICATION_FLOW','evidence_gaps':[],'unknowns':[],'protection_checks':candidate.get('protection_checks',[]),'counterevidence_to_check':candidate.get('counterevidence_to_check',[]),'program_relation_refs':candidate.get('program_relation_refs',[])}
        row={'hypothesis':h,'evidence_ids':assessment['evidence_refs'],'visible_source_refs':assessment['delivered_sources'],'visible_relation_refs':assessment['delivered_relations']}
        closed=build_claim(row,candidate.get('claim'),self.vault,self.model)
        if closed['status']!='CANDIDATE_READY':save(self.output/'unsupported-exports'/(classification['classification_id']+'.json'),{'status':'ORIGINAL_PATH_PROOF_INCOMPLETE','missing':closed['missing'],'argument_preserved':True});return
        try:identity=self.adapter.submit(closed,classification)
        except ValueError as exc:
            save(self.output/'unsupported-exports'/(classification['classification_id']+'.json'),{'status':'ORIGINAL_ADAPTER_REJECTED_OR_UNSUPPORTED_CWE','reason':str(exc),'assessment_id':assessment['assessment_id'],'classification_id':classification['classification_id'],'argument_preserved':True});return
        self.store.put('candidates',{'candidate_id':identity,'classification_id':classification['classification_id'],'status':'ORIGINAL_ADMITTED_UNCONFIRMED'})
        def ask(role,payload):return self.client.call(role,{'role':role,**payload},self.adapter.verification_prompt)
        review_context={'role':'verification','candidates':list(self.adapter.runner.candidates.values()),'source_evidence':list(self.adapter.proofs.values())}
        try:reserve=self.client.can_reserve_verification(review_context,self.adapter.verification_prompt)
        except ContextSplit:reserve=False
        if reserve:self.adapter.verify(ask)
        else:save(self.output/'pending-verification.json',{'candidate_id':identity,'status':'READY_PENDING_VERIFICATION'})
    @response_scope
    def step(self,task,*,recorded_turn=None):
        if recorded_turn is None and not self.historical_replay:self.deadline.admit()
        if task.get('trigger')=='STATIC_CONDITIONAL':
            if recorded_turn is not None or self.historical_replay:raise ValueError('Static conditional review needs its own host-selected task')
            from .conditional_static import run as static_review
            from .static_workflow import subject as static_subject
            b=self.store.get('behaviors',task['behavior_id']);i=self.store.get('invariants',task['invariant_id']);h=static_subject(self,task['hypothesis_id'])
            result=static_review(self,b,i,h,task['source_selection'],task['query_selection'],feedback=task.get('conditional_proposal_feedback'))
            from .static_workflow import completed as static_completed
            static_completed(self,task,result)
            task['conditional_result_id']=result['conditional_candidate_id'];task['conditional_result_status']=result['status']
            finish(task);self.store.save();return result
        if task['stage']=='BEHAVIOR_PORTFOLIO_REVIEW':return self.step_portfolio(task,recorded_turn=recorded_turn)
        if task['stage']=='INVARIANT_PLAN_REPAIR':
            from .plan_repair import execute
            return execute(self,task,recorded_turn=recorded_turn)
        b=self.store.get('behaviors',task['behavior_id']);i=self.store.get('invariants',task['invariant_id']) if task['invariant_id'] else None
        h=self.store.get('violations',task['hypothesis_id']) if task['hypothesis_id'] else None;row=self.row(b['behavior_id'],i['invariant_id'] if i else None)
        if task['stage']=='ASSESS' and recorded_turn is None and not self.historical_replay:
            ready=self.readiness(b,i,h);task['assessment_readiness']=ready
            if ready['status'] not in ('READY_FOR_ASSESS','REFUTED_CANDIDATE_REQUIRES_REVIEW'):
                task['status']=ready['status'];self.store.save();return
        if recorded_turn is None and not action_feedback.prepare(self,task):self.store.save();return
        groups=self.gaps(b['behavior_id'],i['invariant_id']) if i else []
        if recorded_turn is None and task['stage'] in ('VIOLATION','VIOLATION_REASSESS'):
            signature=digest([row['semantic_seen'],row.get('obligation_evidence',[]),b.get('evidence_role_bindings'),[{k:g.get(k) for k in ('gap_id','atomic_claims','status')} for g in groups]])
            if row.get('last_reassessment_evidence_signature')==signature and not action_feedback.pending(self,task):
                task['status']='NO_NEW_EVIDENCE';self.store.save();return
            task['reassessment_evidence_signature']=signature

        focus=self.store.state['gaps'].get(task.get('focus_gap_id'))
        if recorded_turn is None and task['stage']=='INVARIANT_INVESTIGATE':
            history=[a for a in self.queue.state['actions'].values() if a['gap_id']==focus['gap_id']]
            plans=self.planner.plans(focus,b,history)
            if plans:
                aid=self.enqueue(plans[0]['action'],b,i,focus,{'task_id':task['task_id'],'planner':plans[0]})
                if self.queue.state['actions'][aid]['status']=='PENDING':task['status']='WAITING_FOR_EVIDENCE'
                else:finish(task)
            elif any(a['status']=='PENDING' for a in history):task['status']='WAITING_FOR_EVIDENCE'
            else:task['status']=focus.get('investigation_status',focus.get('producer_capability',{}).get('task_state','EXHAUSTED_DISTINCT_ACTIONS'))
            self.store.save();return
        prompt=PROMPTS[task['stage']]
        if not self.historical_replay and task['stage'] in ('ASSESS','INVESTIGATE') and h and h.get('proof_family') in FAMILIES:
            prompt=obligation_review.JOINT_PROMPT
        context=None
        try:
            if recorded_turn is not None:
                from context_serialization import unpack
                from .context_builder import OpenWorldContextBuilder
                context=deepcopy(recorded_turn['context']);prompt=recorded_turn['body']['messages'][0]['content']
                if unpack(json.loads(recorded_turn['body']['messages'][1]['content']))!=context or context['behavior']['behavior_id']!=b['behavior_id'] or context['role']!=task['stage'].lower():raise ValueError('Recorded turn is not the exact actual source-bound payload')
                if any(p['source_hash']!=self.model.source_hash for p in context['source_windows']):raise ValueError('Recorded source snapshot mismatch')
            else:context=self.build_context(self.context.build,task['stage'].lower(),b,i,h,gaps=groups,evidence_ids=row['evidence_ids'],focus_gap=focus,source_selection=task.get('source_selection'),query_selection=task.get('query_selection'))
            if recorded_turn is None:context.update(evidence_version=row['evidence_version'],object_versions={'behavior':self.store.state['objects']['behaviors'][b['behavior_id']]['version'],'invariant':self.store.state['objects']['invariants'][i['invariant_id']]['version'] if i else None,'violation':self.store.state['objects']['violations'][h['hypothesis_id']]['version'] if h else None})
            if recorded_turn is None and task['stage'] in ('ASSESS','INVESTIGATE') and row.get('argument_draft'):
                context['current_proof_draft']={'draft_id':'draft-'+digest(row['argument_draft']),'argument':row['argument_draft'],'status':'UNCONFIRMED_REQUIRES_JOINT_SOURCE_REVIEW','previously_read_evidence_catalog':self.vault.catalog(row.get('delivered_evidence_ids',[])),'not_historical_reasoning':True}
            if recorded_turn is None and task['stage']=='UNDERSTAND':
                methods=sorted(self.index.methods);offset=self.store.state.get('method_catalog_offset',0)%max(1,len(methods));context['ordinary_method_catalog']=[{k:self.index.methods[mid].get(k) for k in ('entity_id','path','signature','start_line','end_line','file_hash')} for mid in methods[offset:offset+12]]
                context['method_catalog_has_more']=offset+12<len(methods)
            if recorded_turn is None and task['stage'] in ('ASSESS','INVESTIGATE'):
                family=(row.get('argument_draft') or {}).get('proof_family')
                context['proof_obligations']={k:list(OUTER)+list(v) for k,v in FAMILIES.items() if family not in FAMILIES or k==family}
                context['proof_family_registry']={'available_families':sorted(FAMILIES),'registry_sha256':digest({'outer':OUTER,'families':FAMILIES}),'assessment_uses_complete_unchanged_registry':True}
            if recorded_turn is None and task['stage'] in ('ASSESS','INVESTIGATE'):context['original_adapter_encoding']={'for_DATA_INTERPRETER_only':'argument.source_steps [{evidence_id,method_id,line,end_line?,expression,role:SOURCE|PROPAGATION|GUARD|SINK}], exact delivered text; protection.effective explicit boolean; nonempty conditions and explicit unknowns','non_data_claims':'Do not manufacture a taint path; unsupported original encoding preserves the completed OpenWorld argument'}
            if recorded_turn is None and task['stage'] in ('ASSESS','INVESTIGATE','INVARIANT_INVESTIGATE','VIOLATION_REASSESS'):
                from .behavior_gaps import GAP_QUERIES
                from .action_queue import ACTION_FIELDS,METADATA,OPERATIONS
                active_kinds={g['kind'] for g in groups if g['status']!='RESOLVED'}
                from .behavior_gaps import input_contract
                context['gap_schema']=input_contract(active_kinds)
                from .action_contract import describe
                context['action_schema']=describe(provider_available=self.provider is not None,
                    counterexample_available=bool(getattr(self.model,'counterexample_inventory',None)))
            if recorded_turn is None:
                context['response_schema']=response_contract(task['stage'].lower())
                if not self.historical_replay and task['stage'] in ('ASSESS','INVESTIGATE'):
                    from .main_assessment_contract import response_contract as main_contract,field_types
                    context['response_schema']=main_contract(task['stage'].lower(),proof_family=h.get('proof_family') if h else None)
                    context['argument_field_types']=field_types()
                    from .source_witness_contract import attach as attach_source_witness_contract
                    attach_source_witness_contract(context)
                action_feedback.attach(self,task,context)
                action_repair.attach(self,task,context)
                argument_repair.attach(self,task,context)
                from .source_action_scope import bind_source_contract
                bind_source_contract(context,self.model)
                atomic_submission.attach(self,task,context)
                obligation_review.attach(self,task,context)
                self.context.admitted(context,prompt)
        except ContextSplit as exc:
            save(self.output/'context-deferrals'/(task['task_id']+'.json'),{'task_id':task['task_id'],'reason':str(exc),'context':context,'prompt_sha256':digest(prompt),'no_model_request_sent':True})
            task['status']='SPLIT_INTO_GAP_CHILDREN'
            if task.get('split_parent'):task['status']='CONTEXT_LIMIT_UNRESOLVED';return
            minimal=context or {'source_windows':[],'omitted_source_ids':list(dict.fromkeys([r for r in b['evidence_refs']+row['evidence_ids'][-2:] if self.vault.get(r)['kind']=='SOURCE'])),'query_catalog':[{'evidence_id':r,'raw_row_count':max([len(self.vault.records[r].get(k,[])) for k in ('raw_nodes','search_hits','semantic_sites','raw_source_windows')]),'relation_count':len(self.vault.records[r].get('relations',[]))} for r in row['evidence_ids'][-2:] if self.vault.records[r]['kind']=='PROGRAM_QUERY']}
            task['context_split_plan']=self.context.split_plan(minimal)
            self.advance_context_splits()
            self.store.save();return
        if recorded_turn is None and task['stage'] in ('VIOLATION','VIOLATION_REASSESS'):
            context['proof_family_capabilities']={k:list(OUTER)+list(v) for k,v in FAMILIES.items()}
            context['assessment_readiness_contract']='Provide proof_family or UNKNOWN; exact violation-specific evidence progress is required before ASSESS. A source-only observation cannot prove a relation.'
        key=digest([task['stage'],context])
        if recorded_turn is None and key==row['last_context_hash']:task['status']='NO_NEW_EVIDENCE';return
        row['last_context_hash']=key
        response=deepcopy(recorded_turn['response']) if recorded_turn is not None else self.client.call(task['stage'].lower(),context,prompt)
        self.begin_response(task,context,response,recorded_turn)
        if self._response_repeated:
            self.end_response();return
        raw_response=deepcopy(response)
        if task.get('reassessment_evidence_signature'):row['last_reassessment_evidence_signature']=task['reassessment_evidence_signature']
        audit_directory=recorded_turn['audit_directory'] if recorded_turn is not None else str(self.output/'request-audit'/f'{self.client.requests:03d}-{task["stage"].lower()}')
        delivery_id='delivery-'+digest([task['task_id'],context,response])[:32]
        if recorded_turn is not None and delivery_id in self.store.state['deliveries'] and task['status']=='DONE':return
        self.store.state['deliveries'][delivery_id]={'task_id':task['task_id'],'behavior_id':b['behavior_id'],'invariant_id':i['invariant_id'] if i else None,'hypothesis_id':h['hypothesis_id'] if h else None,'slice_id':context['slice_id'],'semantic_context_hash':digest(context),'request_audit':audit_directory,'reused_actual_response':recorded_turn is not None,'evidence_version':row['evidence_version'],'response':deepcopy(response),'source_ids':[p['evidence_id'] for p in context['source_windows']],'query_pages':[{k:p[k] for k in ('evidence_id','raw_page','materialized_relation_ids')} for p in context['query_results']]}
        action_feedback.acknowledge(self,task,context,delivery_id)
        action_repair.acknowledge(self,task,delivery_id)
        argument_repair.acknowledge(self,task,delivery_id)
        if not isinstance(response,dict):raise ValueError('Stage response must be an object')
        visible={p['evidence_id'] for p in context['source_windows']+context['query_results']+context.get('tool_results',[])}
        row['delivered_evidence_ids']=sorted(set(row.get('delivered_evidence_ids',[]))|visible)
        for query in context['query_results']:
            seen=row.setdefault('delivered_raw_rows',{}).setdefault(query['evidence_id'],[])
            row['delivered_raw_rows'][query['evidence_id']]=sorted(set(seen)|{row_identity(r) for field in ROW_FIELDS for r in query.get(field,[])})
        row['delivered_sources']=sorted(set(row['delivered_sources'])|{p['evidence_id'] for p in context['source_windows']});row['delivered_relations']=sorted(set(row['delivered_relations'])|{r['relation_id'] for r in context['relations']})
        for source in context['source_windows']:row['semantic_seen']=sorted(set(row['semantic_seen'])|set(self.semantic_keys(source)))
        stage=task['stage'];finish(task)
        if stage in ('ASSESS','INVESTIGATE'):
            # Preserve the received assessment before independent action admission.
            save(self.output/'assessment-results'/(delivery_id+'.json'),{'delivery_id':delivery_id,'decision':response.get('decision'),'argument':deepcopy(response.get('argument')),'gap_resolutions':deepcopy(response.get('gap_resolutions',[])),'new_gaps':deepcopy(response.get('new_gaps',[])),'raw_actions':deepcopy(response.get('actions',[])),'status':'MODEL_PROPOSAL_REQUIRES_ASSESSOR'})
        if stage=='UNDERSTAND':
            from .reference_protocol import normalize_citations
            response,_=normalize_citations(response,context)
            def accept_understanding():
                if not isinstance(response.get('summary'),str) or not response['summary'].strip() or not response.get('evidence_refs') or not set(response['evidence_refs'])<=visible or not any(self.vault.get(r)['kind']=='SOURCE' for r in response['evidence_refs']):raise ValueError('Behavior understanding needs delivered source')
                b['understanding']={'summary':response['summary'],'origin':'MODEL_INFERENCE','status':'PROPOSED_UNVERIFIED','evidence_refs':response['evidence_refs']};self.store.put('behaviors',b);self.task(b['behavior_id'],None,None,'INFER')
                self.store.state['method_catalog_offset']=self.store.state.get('method_catalog_offset',0)+12
                return True
            self.consume_item('/understanding',response,accept_understanding)
            catalog={e['entity_id'] for e in context.get('ordinary_method_catalog',[])}
            for n,identity in enumerate(response.get('ordinary_method_selections',[])):
                def accept_selection(identity=identity):
                    if identity not in catalog:raise ValueError('Ordinary method selection outside delivered catalog')
                    extra=self.builder.build_one(identity,'MODEL_SELECTED_OPERATION',explicit=True);self.store.put('behaviors',extra);self.task(extra['behavior_id'],None,None,'UNDERSTAND');return extra['behavior_id']
                self.consume_item(f'/ordinary_method_selections/{n}',{'entity_id':identity},accept_selection)
        elif stage=='INFER':
            for n,raw in enumerate(response.get('invariants',[])[:3]):
                def accept(raw=raw):
                    inv=validate_invariant(raw,b,self.vault)
                    if not set(inv['evidence_refs'])<=visible:raise ValueError('Undelivered invariant basis')
                    inv=self.compile_invariant_strategy(b,inv,context)
                    self.store.put('invariants',inv);self.investigate_invariant(b,inv);self.task(b['behavior_id'],inv['invariant_id'],None,'VIOLATION')
                    return inv['invariant_id']
                self.consume_item(f'/invariants/{n}',raw,accept)
        elif stage in ('VIOLATION','VIOLATION_REASSESS','INVARIANT_INVESTIGATE'):
            self.apply_validated_updates(response,b,i,context,task)
        else:
            self.apply_validated_updates(response,b,i,context,task)
            if stage=='ASSESS':
                signature=task.get('assessment_readiness',{}).get('evidence_signature')
                if signature:row.setdefault('assessed_evidence_signatures',[]).append(signature)
            argument=response.get('argument')
            if argument is not None:
                def validate_argument():
                    from .reference_protocol import normalize_citations
                    normalized,_=normalize_citations(argument,context)
                    if not self.historical_replay:
                        from .main_assessment_contract import normalize_argument
                        previous=list(i.get('unknowns',[]))+list(h.get('unknowns',[]))+list((row.get('argument_draft') or {}).get('unknowns',[]))
                        normalized=normalize_argument(normalized,previous,proof_family=h.get('proof_family'))
                        from .partial_proof import merge as merge_partial_proof
                        normalized=merge_partial_proof(self,h,row,normalized)
                    return normalized
                checked=self.consume_item('/argument',argument,validate_argument)
                if checked is None:
                    argument_repair.register(self,task)
                    self.end_response();return
                argument=checked
            if argument is None:
                row['last_assessment_missing_obligations']=deepcopy(response.get('missing_obligations',response.get('unknowns',[])))
                # new_gaps was already admitted item by item above. Repeating
                # it here bypasses rejection receipts and rolls back siblings.
                for missing in row['last_assessment_missing_obligations']:
                    if isinstance(missing,str):self.add_gaps([{'question':'Assessment missing evidence: '+missing,'kind':'OTHER_QUERYABLE','claim_impact':'CRITICAL'}],b,i)
            if isinstance(argument,dict):
                self.add_gaps(argument.get('unknowns',[]),b,i);row['argument_draft']=deepcopy(argument)
            joint=None;joint_error=None
            if isinstance(argument,dict):
                try:
                    joint=self.bundles.build(b,i,h,argument,self.gaps(b['behavior_id'],i['invariant_id']),seen_sources=row['delivered_sources'],seen_relations=row['delivered_relations'],seen_evidence=row['delivered_evidence_ids'],seen_rows=row.get('delivered_raw_rows',{}))
                except (ValueError,KeyError,TypeError) as exc:joint_error=str(exc)
            proof_context=joint or context
            assessment=self.assessor.assess(b,i,h,argument,delivered_sources={p['evidence_id'] for p in proof_context['source_windows']},delivered_relations={r['relation_id'] for r in proof_context['relations']},delivered_evidence={p['evidence_id'] for p in proof_context['source_windows']+proof_context['query_results']+proof_context.get('tool_results',[])},gaps=self.gaps(b['behavior_id'],i['invariant_id']))
            assessment['delivery_id']=delivery_id
            if response.get('_protocol_failure'):
                assessment['provider_protocol_failure']=deepcopy(response['_protocol_failure'])
                assessment['missing'].append('PROVIDER_RESPONSE_INCOMPLETE; not a model null decision')
                row['last_assessment_protocol_failure']=deepcopy(response['_protocol_failure'])
            if joint:assessment['proof_bundle_id']=joint['bundle_id']
            if isinstance(argument,dict) and not joint:
                assessment['status']='UNRESOLVED';assessment['missing'].append('JOINT_PROOF_CONTEXT_REASSEMBLY_REQUIRED');assessment['joint_evidence_error']=joint_error
            if assessment['status'] in ('ARGUMENT_READY_FOR_INDEPENDENT_REVIEW','REFUTATION_READY_FOR_INDEPENDENT_REVIEW'):
                try:
                    review_context={**joint,'assessment':{k:v for k,v in assessment.items() if k!='argument'}}
                    self.bundles.admit(review_context,REVIEW_PROMPT)
                    review=self.client.call_once('invariant_review',review_context,REVIEW_PROMPT)
                    from .reference_protocol import normalize_citations
                    review,_=normalize_citations(review,review_context)
                    if not set(review.get('evidence_refs',[]))<={p['evidence_id'] for p in review_context['source_windows']+review_context['query_results']+review_context.get('tool_results',[])}:raise ValueError('Independent review cites undelivered evidence')
                    assessment=self.assessor.review(assessment,review)
                    assessment['review_request_audit']=str(self.output/'request-audit'/f'{self.client.requests:03d}-invariant_review')
                except ContextSplit:
                    assessment['status']='UNRESOLVED';assessment['missing'].append('INDEPENDENT_REVIEW_CONTEXT_LIMIT_UNRESOLVED')
            def commit_assessment():
                assessment.update(delivered_sources=[p['evidence_id'] for p in proof_context['source_windows']],delivered_relations=[r['relation_id'] for r in proof_context['relations']]);self.store.put('assessments',assessment)
                i.update(status='ASSESSED_'+assessment['status'],investigation_evidence_version=row['evidence_version']);self.store.put('invariants',i)
                h['status']='REFUTED_WITH_EVIDENCE' if assessment['status']=='REFUTED_WITH_EVIDENCE' else 'ARGUMENT_COMPLETE' if assessment['status']=='VIOLATION_ARGUMENT_COMPLETE' else 'UNRESOLVED';self.store.put('violations',h)
                return assessment['assessment_id']
            if self.consume_item('/assessment_commit',{},commit_assessment) is None:self.end_response();return
            if assessment['status']=='VIOLATION_ARGUMENT_COMPLETE':
                result=self.client.call_once('classification',{'role':'classification','assessment':assessment,'invariant':i},CLASSIFY_PROMPT);self.export(assessment,i,result)
            for g in self.gaps(b['behavior_id'],i['invariant_id']) if assessment['status']=='UNRESOLVED' else []:
                history=[a for a in self.queue.state['actions'].values() if a['gap_id']==g['gap_id']]
                for plan in self.planner.plans(g,b,history):self.enqueue(plan['action'],b,i,g,{'task_id':task['task_id'],'planner':plan})
        task=self.store.state['tasks'][task['task_id']]
        finish(task)
        if stage in ('ASSESS','INVESTIGATE'):
            action_ids=[o['action_id'] for o in self.queue.state['occurrences'] if o['origin'].get('task_id')==task['task_id']]
            save(self.output/'followup-actions'/(delivery_id+'.json'),{'delivery_id':delivery_id,'actions':[deepcopy(self.queue.state['actions'][aid]) for aid in dict.fromkeys(action_ids)],'assessment_is_not_candidate':True})
        if not self.historical_replay and h is not None:
            obligation_review.schedule(self,b,i,self.store.get('violations',h['hypothesis_id']))
        self.end_response()
    def run(self):
        stop='NO_ACTIONABLE_TASKS';error=None
        try:
            with self.deadline.enforce():
                while True:
                    self.deadline.admit()
                    active=self.store.state.get('foreground_invariant_ids')
                    all_pending=self.queue.pending()
                    pending_actions=[a for a in all_pending if not active or a['invariant_id'] in active]
                    if all_pending and not pending_actions:
                        waiting=all_pending[0]['invariant_id']
                        active=list(dict.fromkeys([waiting]+list(active or [])))[:2]
                        self.store.state['foreground_invariant_ids']=active
                        pending_actions=[a for a in all_pending if a['invariant_id'] in active]
                        append(self.output/'queue-recovery.jsonl',{'reason':'PENDING_ACTION_OUTSIDE_STALE_FOREGROUND','foreground':active,'pending_actions':len(all_pending)})
                    local_operations={'read_source','search_source','read_evidence','read_behavior_catalog','program_fact_query'}
                    last_local=self.store.state.get('local_query_quantum_at_requests')
                    if (not self.historical_replay and last_local!=self.client.requests
                        and any(a['action'].get('operation') in local_operations for a in pending_actions)):
                        # One already validated local action per model-request
                        # count. Persist the marker across stage checkpoints;
                        # do not let paid reasoning indefinitely defer evidence.
                        if self.drain(allowed_operations=local_operations):
                            self.store.state['local_query_quantum_at_requests']=self.client.requests
                            self.store.save();continue
                    if pending_actions and (self.historical_replay or self.store.state['interleaving']['batches_since_quantum']>=2 or not any(t['stage']=='BEHAVIOR_PORTFOLIO_REVIEW' and t['status']=='QUEUED' for t in self.store.state['tasks'].values())):self.drain();continue
                    self.advance_context_splits()
                    from .static_workflow import advance as advance_static_workflow
                    advance_static_workflow(self)
                    task=self.select()
                    if task is None:break
                    try:self.step(task)
                    except ResponseNotComplete as exc:
                        task['status']='OUTPUT_INCOMPLETE';self.store.save();stop='OUTPUT_INCOMPLETE';break
                    except ContextSplit as exc:
                        task['status']='CONTEXT_LIMIT_UNRESOLVED';append(self.output/'protocol-errors.jsonl',{'stage':task['stage'],'reason':str(exc),'evidence_and_pending_work_retained':True,'project_continues':True});self.store.save()
                    except (ValueError,KeyError,TypeError,AttributeError) as exc:
                        task['status']='PROTOCOL_UNRESOLVED';append(self.output/'protocol-errors.jsonl',{'stage':task['stage'],'reason':str(exc),'diagnostic':exc.record() if isinstance(exc,ProposalShapeError) else None,'no_violation_inferred':True});self.store.save()
                else:stop='TIME_BUDGET_EXHAUSTED'
        except BudgetStop as exc:
            stop=str(exc)
            for task in self.store.state['tasks'].values():
                if task['status']=='RUNNING':task['status']='BUDGET_DEFERRED'
            self.store.save()
        except Exception as exc:error={'type':type(exc).__name__,'message':str(exc)};stop='ENGINEERING_ERROR'
        result={'status':'INCOMPLETE_ERROR' if error else 'CLOSED_BOUNDED_PARTIAL','stop_reason':stop,'error':error,'exploration_complete':False,'behaviors':len(self.store.state['objects']['behaviors']),'invariants':len(self.store.state['objects']['invariants']),'violation_hypotheses':len(self.store.state['objects']['violations']),'complete_arguments':sum(v['value']['status']=='VIOLATION_ARGUMENT_COMPLETE' for v in self.store.state['objects']['assessments'].values()),'refuted':sum(v['value']['status']=='REFUTED_WITH_EVIDENCE' for v in self.store.state['objects']['assessments'].values()),'unresolved':sum(g['status']!='RESOLVED' for g in self.store.state['gaps'].values()),'candidates':len(self.store.state['objects']['candidates']),'pending_actions':len(self.queue.pending()),'pending_tasks':sum(t['status'] not in ('DONE','NO_NEW_EVIDENCE') for t in self.store.state['tasks'].values()),'physical_requests':self.client.actual_model_requests,'test_only_requests':self.client.requests if self.client.test_responder is not None else 0,'reported_tokens':self.client.tokens,'tool_operations':self.executor.tool_operations,'native_queries':self.store.state['native_query_counts']}
        if not self.historical_replay:
            result['budget_policy']=deepcopy(self.store.state['budget_policy'])
            result['budget_policy_version']=self.store.state['budget_policy_version']
        if self.adapter:
            for name,values in [('candidates',self.adapter.runner.candidates.values()),('reviews',self.adapter.runner.reviews.values())]:
                (self.output/(name+'.jsonl')).write_text(''.join(json.dumps(v,ensure_ascii=False)+'\n' for v in values),encoding='utf-8')
        else:
            from .terminal_artifacts import empty_candidate_export
            try:
                result['candidate_export']=empty_candidate_export(self.output,result['candidates'])
            except ValueError as exc:
                result.update(status='INCOMPLETE_ERROR',stop_reason='CANDIDATE_EXPORT_INCONSISTENT',
                    error={'type':type(exc).__name__,'message':str(exc)})
        result['action_metrics']=deepcopy(self.store.state.get('action_metrics',{}))
        native_plans=[p for item in self.store.state['objects']['invariants'].values() for p in item['value'].get('compiled_evidence_strategy',{}).get('plans',[]) if p.get('native_query_preview')]
        result['native_plan_readiness']={'provider_enabled':self.provider is not None,'bound_previews':sum(p['native_query_preview']['status']=='READY_PREVIEW_ONLY' for p in native_plans),'waiting_for_role_binding':sum(p['native_query_preview']['status']=='WAITING_FOR_ROLE_BINDING' for p in native_plans)}
        result['native_zero_reason']=('NATIVE_PROVIDER_NOT_CONFIGURED' if self.provider is None else 'NO_BOUND_EXECUTABLE_PLAN' if not result['native_plan_readiness']['bound_previews'] else 'BOUND_PLANS_NOT_EXECUTED_BEFORE_STOP') if not any(self.store.state['native_query_counts'].values()) else None
        result['model_action_feedback']=action_feedback.report(self)
        result['candidate_encoding_coverage']=encoding_registry()
        result['open_world_unsupported_candidates']=len(list((self.output/'open-world-candidates').glob('*.json')))
        from .static_material_delivery import sync as sync_static_materials
        sync_static_materials(self,terminal=True)
        result['static_material_followups']=deepcopy(self.store.state.get('static_material_followups',{}))
        result['conditional_static_candidates']=len(list((self.output/'conditional-static-candidates').glob('*.json')))
        result['conditional_static_proposals']=len(list((self.output/'conditional-static-proposals').glob('*.json')))
        result['conditional_static_refutations']=sum(json.loads(p.read_text()).get('status')=='REFUTED_WITH_EVIDENCE' for p in (self.output/'conditional-static-proposals').glob('*.json'))
        result['portfolio_coverage_gate']=self.store.state.get('portfolio_coverage_gate')
        result['investigation_coverage']={'actions_by_invariant':self.store.state['interleaving']['actions_by_invariant'],'uninvestigated_invariant_ids':[iid for iid in self.store.state['objects']['invariants'] if not self.store.state['interleaving']['actions_by_invariant'].get(iid)]}
        result['program_query_targets']=len(self.store.state.get('program_query_targets',{}));result['program_patterns']=len(self.store.state.get('program_patterns',{}))
        result['counterexample_attempts']=len(self.store.state.get('counterexample_receipt_ids',[]))
        result['unreported_token_reservations']=getattr(self.client,'token_holds',0)
        self.refresh_stage_usage();result['active_seconds_including_carry']=self.deadline.carried+self.deadline.clock()-self.deadline.started;result['freeze_reserve_seconds']=self.deadline.reserve
        from .workflow_readiness import progress
        result['workflow_progress']=progress(self,result)
        save(self.output/'WORKFLOW_PROGRESS.json',result['workflow_progress'])
        self.store.save();save(self.output/'RUN_RESULT.json',result);return result

def main(argv=None):
    import argparse,hashlib
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--config',required=True);p.add_argument('--output',required=True);p.add_argument('--prepare',action='store_true');p.add_argument('--live',action='store_true');p.add_argument('--resume',action='store_true');a=p.parse_args(argv)
    if a.prepare==a.live:p.error('Choose exactly one of --prepare or --live')
    c=json.loads(Path(a.config).read_text());out=Path(a.output);manifest=Path(c['code_manifest'])
    if hashlib.sha256(manifest.read_bytes()).hexdigest()!=c['code_identity']:raise ValueError('Pinned behavior-first code identity changed')
    from .workflow_readiness import verify_code_manifest
    verify_code_manifest(manifest,c.get('code_root',manifest.parent))
    if out.exists() and not a.resume:raise ValueError('Fresh output required')
    out.mkdir(parents=True,exist_ok=a.resume)
    from runtime_guard import install,verify_tokenizers,isolated_native_run
    install('PROVIDER_ONLY' if a.live else 'OFFLINE',out/'network-events.jsonl');verify_tokenizers(Path(c['workspace'])/'toolchain/tokenizer-cache')
    from .factory import load_provider
    graph=Path(c['workspace'])/'analysis/unified-program-facts'/c['graph_file']
    if hashlib.sha256(graph.read_bytes()).hexdigest()!=c['graph_file_sha256']:raise ValueError('Pinned graph hash changed')
    provider=load_provider(Path(c['workspace']),project=c['project'],graph_file=c['graph_file'],evidence_directory='behavior-first-'+c['project'])
    from ..codeql.executor import CodeQLExecutor
    old=provider.codeql.executor;provider.codeql.executor=CodeQLExecutor(old.executable,artifact_root=out/'native-codeql',timeout_seconds=120,threads=2,runner=lambda command,**kw:isolated_native_run(command,root=Path(c['isolation_root']),**kw))
    from .repository_model import RepositoryProgramModel
    model=RepositoryProgramModel(provider.source_root,provider.graph,provider.toolchain_binding)
    model.counterexample_inventory=json.loads((Path(c['workspace'])/'toolchain/inventory/java.json').read_text())
    if model.source_hash!=c['source_hash'] or provider.toolchain_binding['database_core_hash']!=c['database_core_hash'] or provider.toolchain_binding['cpg_hash']!=c['cpg_hash']:raise ValueError('Source/database/CPG mismatch')
    if c['model']!='gpt-6-luna' or c['reasoning_effort']!='medium':raise ValueError('Pinned model required')
    limits={'requests':28,'tokens':300000,'seconds':1200,'tools':128,'prompt_tokens_per_request':16000,'completion_tokens_per_request':4096}
    if c.get('limits')!=limits:raise ValueError('Original pilot budgets must remain pinned')
    binding={'source_hash':model.source_hash,'graph_hash':model.graph_hash,'code_identity':c['code_identity'],'model':c['model'],'reasoning_effort':c['reasoning_effort'],'architecture':'BEHAVIOR_INVARIANT_VIOLATION','prompt_hash':digest({'stages':PROMPTS,'independent_review':REVIEW_PROMPT,'classification':CLASSIFY_PROMPT}),'limits':limits,'toolchain_binding':model.binding,'network_policy':'PROVIDER_ONLY; fixed native queries unshare-net; deterministic execution empty-root unshare-all'}
    if (out/'INPUT_BINDING.json').exists() and json.loads((out/'INPUT_BINDING.json').read_text())!=binding:raise ValueError('Resume identity mismatch')
    save(out/'INPUT_BINDING.json',binding)
    from .standalone_transport import OpenWorldModelClient
    native_records=[]
    for item in c.get('native_evidence_inputs',[]):
        path=Path(item['path'])
        if hashlib.sha256(path.read_bytes()).hexdigest()!=item['sha256']:raise ValueError('Native input file hash mismatch')
        native_records.append(json.loads(path.read_text()))
    native_options={'native_evidence_trust':c.get('native_evidence_trust'),'native_evidence_records':native_records,'workflow_requirements':c.get('workflow_requirements')}
    if a.prepare:
        client=OpenWorldModelClient(out,test_responder=lambda *args:(_ for _ in ()).throw(ValueError('Preparation cannot call any model')))
        controller=BehaviorFirstRunController(model,out,client,provider,Path(c['core_path']),**native_options)
        save(out/'PREPARED.json',{'behaviors':len(controller.store.state['objects']['behaviors']),'invariants':0,'violation_hypotheses':0,'new_model_requests':0,'live_ready':False,'phase_gates_required':['A','B','C','D','E']});return
    gates=json.loads(Path(c['phase_gate_file']).read_text())
    if gates.get('core_revision')!='OPERATION_PORTFOLIO_CORE_V1' or not all(gates.get('core_pilot_conditions',{}).get(str(n)) is True for n in range(1,14)):raise ValueError('Core operation/portfolio gates and separate live authorization required')
    if gates.get('code_identity')!=c['code_identity'] or not all(gates.get('phases',{}).get(k)=='PASS' for k in 'ABCDE'):raise ValueError('All behavior-first A-E gates must pass before live')
    from dotenv import dotenv_values
    token=dotenv_values(c['credential_file']).get('OPENLUX_API_KEY')
    if not token:raise ValueError('Configured credential unavailable')
    controller=BehaviorFirstRunController(model,out,OpenWorldModelClient(out,token=token),provider,Path(c['core_path']),**native_options);result=controller.run()
    save(out/'OUTPUT_FREEZE.json',{'files':{f.relative_to(out).as_posix():hashlib.sha256(f.read_bytes()).hexdigest() for f in out.rglob('*') if f.is_file() and f.name!='OUTPUT_FREEZE.json'},'result_status':result['status']})
    print(json.dumps(result,ensure_ascii=False))
