"""Gap-specific queries escalate from frozen observations to native/source evidence."""
from .behavior_gaps import GAP_QUERIES
from .codeql_adapter import QUERY_IDS
from .standalone_common import digest
from .action_contract import FROZEN_QUERIES
from .query_registry import capabilities_for_gap,QUERY_CAPABILITY_REGISTRY
from .investigation_requirements import material_requirement,needs_endpoint_binding

JOERN_MAP={'CALL_RELATIONS':'callers','PARAMETER_FACTS':'backward_slice','INTERPROCEDURAL_DATAFLOW':'backward_slice','LOCAL_DATA_DEPENDENCY':'local_dataflow','FIELD_READ_WRITE':'field_writes','CONFIGURATION_FACTS':'field_reads','CONTROL_DEPENDENCY':'control_dependencies','CONTROL_BRANCHES':'control_structure','CONTROL_FLOW_EDGES':'control_structure','ANNOTATION_AND_FRAMEWORK_FACTS':'callers','EXTERNAL_EFFECTS':'callees','EXCEPTION_AND_FALLBACK':'control_structure'}

class InvestigationPlanner:
    def __init__(self,model,provider_available,index=None):self.model=model;self.provider_available=provider_available;self.index=index
    def plans(self,g,behavior,history):
        capability=self.capability(g,behavior,history)
        g['producer_capability']=capability
        actionable=any(c['task_state']=='ACTIONABLE' for c in capability['claims'])
        if not actionable:
            g['investigation_status']=capability['task_state'];return []
        if g.get('required_material') in ('business_contract','framework_version','runtime_configuration'):
            action=capability.get('static_source_action')
            return [{'action':action,'question':g['question'],'claim_effect':'SOURCE_OBSERVATION_ONLY',
                     'estimated_cost':{'tools':1,'native_seconds_cap':0}}] if action else []
        if g.get('compiled_strategy_plan'):
            preview=g['compiled_strategy_plan'].get('native_query_preview',{})
            action=capability.get('frozen_relation_action') or capability.get('static_source_action') or preview.get('action')
            if action and not any(digest(a.get('action'))==digest(action) for a in history):
                return [{'action':action,'question':g['question'],'compiled_plan':g['compiled_strategy_plan'],'claim_effect':g['compiled_strategy_plan']['claim_effect'],'estimated_cost':{'tools':1,'native_seconds_cap':0 if capability.get('static_source_action') or capability.get('frozen_relation_action') else 120}}]
            g['investigation_status']='EXHAUSTED_DISTINCT_ACTIONS';return []
        # Runtime/authority/material obligations do not become answerable by L0 expression queries.
        strong_only=g['kind'] in ('RUNTIME_SEMANTICS','INTERPRETER_SEMANTICS','DETERMINISTIC_COUNTEREXAMPLE','AUTHORITY_BASIS','ACTOR_ORIGIN') or material_requirement(g)
        if strong_only:
            if any(a.get('action',{}).get('operation')=='read_source' and a.get('status') in ('DONE','FAILED','PENDING','RUNNING') for a in history):return []
            identities=[e for e in g['related_entity_ids'] if e in self.model.entities]
            return [{'action':{'operation':'read_source','entity_id':identities[0]},'question':g['question'],'claim_effect':'SOURCE_OBSERVATION_ONLY','estimated_cost':{'tools':1,'native_seconds_cap':0}}] if identities else []
        result=self._plans(g,behavior,history)
        for item in result:
            if g['kind']=='DATA_PROPAGATION' and item['action'].get('query_id')=='FIELD_READ_WRITE':item.update(claim_effect='STATIC_STORAGE_NAVIGATION_ONLY; NO_DATA_DEPENDENCY_PROOF',required_relation_kinds_not_established=['DATA_DEPENDENCY'])
        if not result and not any(a.get('status')=='PENDING' for a in history) and g.get('investigation_status') not in ('WAITING_FOR_ENDPOINT_BINDING','WAITING_FOR_MATERIAL','UNAVAILABLE_WITH_REASON'):
            g['investigation_status']='EXHAUSTED_DISTINCT_ACTIONS'
        return result
    def capability(self,g,behavior,history):
        from .proof_bundle import atomic_contract
        from .proof_status import is_derived_status
        if is_derived_status(g):
            return {'gap_id':g['gap_id'],'gap_status':g['status'],'task_state':'DERIVED_ASSESSMENT_STATUS',
                'claims':[],'known_blocker':'Completeness is decided by all proof clauses and independent review, never an additional prerequisite for itself.',
                'proof_status_not_advanced':True}
        if g.get('required_material') in ('business_contract','framework_version','runtime_configuration'):
            source_history=[a for a in history if a.get('action',{}).get('operation')=='read_source']
            entities=[e for e in g['related_entity_ids'] if e in self.model.entities]
            authorized=set(getattr(self.model,'authorized_producers',{'SOURCE','STATIC_RELATION'}))
            rows=[]
            for identity,claim in atomic_contract(g).items():
                state='WAITING_FOR_MATERIAL';blocker='Explicit required material: '+g['required_material']
                if claim['status']=='ESTABLISHED':state='LOCAL_OBSERVATION_ONLY';blocker='Atomic fact retained; parent material requirement remains open'
                elif claim['kind']=='SOURCE_FACT_ESTABLISHED' and 'SOURCE' in authorized and entities:
                    if any(a.get('status') in ('PENDING','RUNNING') for a in source_history):state='WAITING_FOR_EVIDENCE';blocker='Existing source observation is pending'
                    elif any(a.get('status') in ('DONE','FAILED') for a in source_history):state='EXHAUSTED_DISTINCT_ACTIONS';blocker='Source observation already attempted; no implicit retry or parent closure'
                    else:state='ACTIONABLE';blocker=None
                rows.append({'atomic_claim_id':identity,'claim_kind':claim['kind'],'task_state':state,'known_blocker':blocker})
            state=next((s for s in ('ACTIONABLE','WAITING_FOR_EVIDENCE','WAITING_FOR_MATERIAL','EXHAUSTED_DISTINCT_ACTIONS','LOCAL_OBSERVATION_ONLY') if any(row['task_state']==s for row in rows)),'WAITING_FOR_MATERIAL')
            return {'gap_id':g['gap_id'],'gap_status':g['status'],'task_state':state,'claims':rows,
                'static_source_action':{'operation':'read_source','entity_id':entities[0]} if state=='ACTIONABLE' else None,
                'required_material':g['required_material'],'proof_standards_unchanged':True,
                'known_blocker':'Only a local source subclaim is investigable; required external material remains unavailable'}
        if g.get('compiled_strategy_plan'):
            p=g['compiled_strategy_plan'];preview=p.get('native_query_preview',{})
            from .static_source_plan import source_plan_action
            static_action=source_plan_action(self.model,p)
            from .frozen_relation_plan import frozen_plan_action
            frozen_action=frozen_plan_action(self.index,behavior,p)
            action=frozen_action or static_action or preview.get('action')
            state='ACTIONABLE' if frozen_action or static_action or preview.get('status')=='READY_PREVIEW_ONLY' and self.provider_available else 'WAITING_FOR_ROLE_BINDING' if preview.get('status')!='READY_PREVIEW_ONLY' else 'BLOCKED_BY_DISABLED_CAPABILITY'
            if any(a.get('action')==action and a.get('status') in ('DONE','FAILED') for a in history):state='EXHAUSTED_DISTINCT_ACTIONS'
            return {'gap_id':g['gap_id'],'gap_status':g['status'],'claims':[{'task_state':state,'claim_kind':p['claim_effect']}],
                'task_state':state,'static_source_action':static_action,'frozen_relation_action':frozen_action,'native_query_preview':preview,'known_blocker':None if state=='ACTIONABLE' else 'No unique endpoint, disabled native provider, or already attempted producer; typed relation plans have no source fallback','proof_standards_unchanged':True}
        if needs_endpoint_binding(g):
            return {'gap_id':g['gap_id'],'gap_status':g['status'],'claims':[{'task_state':'WAITING_FOR_ROLE_BINDING','claim_kind':'STATIC_RELATION_ESTABLISHED'}],'task_state':'WAITING_FOR_ROLE_BINDING','known_blocker':'Exact source/target roles are required before native flow; no fabricated endpoint','proof_standards_unchanged':True}
        if not any(c.get('source_operation') or c.get('frozen_query_id') or c.get('native_query_id') for c in capabilities_for_gap(g['kind'])):
            return {'gap_id':g['gap_id'],'gap_status':g['status'],'claims':[{'task_state':'WAITING_FOR_MATERIAL','claim_kind':'EXTERNAL_MATERIAL'}],'task_state':'WAITING_FOR_MATERIAL','known_blocker':'No registered static producer for this question','proof_standards_unchanged':True}
        claims=atomic_contract(g);rows=[]
        source_done=any(a.get('action',{}).get('operation')=='read_source' and a.get('status')=='DONE' for a in history)
        authorized=set(getattr(self.model,'authorized_producers',{'SOURCE','STATIC_RELATION'}))
        if getattr(self.model,'counterexample_inventory',None):authorized.add('COUNTEREXAMPLE')
        requirements={'SOURCE_FACT_ESTABLISHED':['SOURCE'],'STATIC_RELATION_ESTABLISHED':['STATIC_RELATION'],'RUNTIME_FACT_ESTABLISHED':['COUNTEREXAMPLE'],'COUNTEREVIDENCE_ESTABLISHED':['COUNTEREXAMPLE'],'APPLICABILITY_ESTABLISHED':['COUNTEREXAMPLE','VERSION_BOUND_CONTRACT'],'AUTHORITY_ESTABLISHED':['AUTHORITY_MODEL']}
        requirement=material_requirement(g);material=requirement['material'] if requirement else None
        if requirement:g['routing_requirement']=requirement
        if needs_endpoint_binding(g):g['endpoint_binding_requirement']={'material':'endpoint_binding','basis':'Exact source/target roles and producer-bound endpoint plan required; static navigation is not DATA_DEPENDENCY proof'}
        else:g.pop('endpoint_binding_requirement',None)
        for identity,claim in claims.items():
            required=requirements[claim['kind']];available=sorted(set(required)&authorized);existing=claim.get('resolution',{}).get('evidence_refs',[])
            if claim['status']=='ESTABLISHED':status='LOCAL_OBSERVATION_ONLY';blocker='Atomic claim established; parent gap remains governed by original proof validator'
            elif material and claim['kind']!='SOURCE_FACT_ESTABLISHED':status='WAITING_FOR_MATERIAL';blocker='Missing '+material
            elif not available:status='BLOCKED_BY_DISABLED_CAPABILITY' if 'COUNTEREXAMPLE' in required else 'WAITING_FOR_MATERIAL';blocker='No authorized producer for '+claim['kind']
            elif claim['kind']=='STATIC_RELATION_ESTABLISHED' and needs_endpoint_binding(g):status='WAITING_FOR_MATERIAL';blocker='Bind source/target roles and exact endpoint evidence before a data-dependency query'
            elif claim['kind']=='SOURCE_FACT_ESTABLISHED' and source_done:status='LOCAL_OBSERVATION_ONLY';blocker='Source read is an observation; no automatic claim discharge'
            else:status='ACTIONABLE';blocker=None
            rows.append({'atomic_claim_id':identity,'claim_kind':claim['kind'],'required_evidence_types':required,'available_authorized_producers':available,'existing_materialized_evidence':existing,'known_blocker':blocker,'task_state':status,'next_action':'bounded source/typed query' if status=='ACTIONABLE' else None})
        state=next((s for s in ('ACTIONABLE','WAITING_FOR_MATERIAL','BLOCKED_BY_DISABLED_CAPABILITY','LOCAL_OBSERVATION_ONLY') if any(r['task_state']==s for r in rows)),'EXHAUSTED_DISTINCT_ACTIONS')
        return {'gap_id':g['gap_id'],'gap_status':g['status'],'claims':rows,'task_state':state,'proof_standards_unchanged':True}
    def _plans(self,g,behavior,history):
        if g['status']=='RESOLVED' or g['answerability']=='EXTERNAL_MATERIAL_REQUIRED':return []
        if any(a.get('status') in ('PENDING','RUNNING') for a in history):return []
        entities=[i for i in g['related_entity_ids'] if i in self.model.entities]
        if not entities:return []
        plan=g.get('evidence_plan')
        if needs_endpoint_binding(g):
            attempted={digest(a['action']) for a in history if a.get('status')!='REJECTED_INVALID'}
            for identity in entities[:3]:
                action={'operation':'read_source','entity_id':identity}
                if digest(action) not in attempted:
                    return [{'action':action,'question':g['question'],'claim_effect':'SOURCE_OBSERVATION_FOR_ENDPOINT_BINDING_ONLY; NO_DATA_DEPENDENCY_PROOF','estimated_cost':{'tools':1,'native_seconds_cap':0}}]
            g.update(investigation_status='WAITING_FOR_MATERIAL',unavailable_reason='No exact source/target role plan is bound; field/navigation edges cannot establish DATA_DEPENDENCY')
            return []
        if plan and plan.get('required_relations'):
            return self.role_bound_plans(g,behavior,history,plan)
        attempted={digest(a['action']) for a in history if a.get('status')!='REJECTED_INVALID'}
        plans=[];blocked=[]
        for capability in capabilities_for_gap(g['kind']):
            if capability.get('source_operation'):
                action={'operation':'read_source','entity_id':entities[0]}
                if digest(action) not in attempted:plans.append(action)
                continue
            query=capability.get('frozen_query_id')
            frozen={'operation':'program_fact_query','query_id':query,'seeds':entities[:3],'direction':'BOTH','max_nodes':16,'max_edges':8,'max_depth':4}
            previous=[a for a in history if a.get('action')==frozen]
            if query and digest(frozen) not in attempted:
                plans.append(frozen);break
            native=capability.get('native_query_id')
            if any(a.get('result_status') in ('ERROR','TIMEOUT','FAILED') for a in previous):
                blocked.append({'capability_id':capability['capability_id'],'reason':'Producer failure retained; not EMPTY and not an automatic retry'});continue
            may_escalate=not query or any(a.get('result_status') in ('EMPTY','PARTIAL') for a in previous)
            if self.provider_available and native and capability.get('native_enabled') and may_escalate:
                if capability['required_roles']==['source_expression','target_expression']:
                    blocked.append({'capability_id':capability['capability_id'],'reason':'WAITING_FOR_ROLE_BINDING'});continue
                entity=self.model.entities[entities[0]];span=self.model.method_span(entity['entity_id'])
                action={'operation':'codeql_generic_facts','query_id':native,'path':entity['path'],'start_line':span['start_line'],'end_line':min(span['start_line']+79,span['end_line']),'max_rows':12,'max_depth':1 if native=='EXPRESSION_FACTS' else 4}
                if digest(action) not in attempted:plans.append(action);break
            else:blocked.append({'capability_id':capability['capability_id'],'reason':capability.get('unavailable_reason') or 'Native provider disabled or frozen result already sufficient for navigation'})
        g['capability_blockers']=blocked
        if not plans:g.update(investigation_status='UNAVAILABLE_WITH_REASON',unavailable_reason='Registered producers exhausted/unavailable; no silent source fallback')
        return [{'action':a,'query_identifier':a.get('query_id',a.get('template_id',a['operation'])),'query_identifier_basis':'Installed query/template or exact source-reader operation, not a fabricated native query','seed_selection_relation_ids':g.get('seed_selection_relation_ids',[]),'question':g['question'],'expected_evidence':'Exact source/typed rows with producer mode and bounds, answering this gap','estimated_cost':{'tools':1,'native_seconds_cap':120 if a['operation']=='codeql_generic_facts' else 0},'reason':'Unresolved '+g['kind']+'; distinct evidence source, not a repeated empty lookup','coverage_limits':behavior['coverage']} for a in plans]

    def role_bound_plans(self,g,behavior,history,plan):
        attempted={digest(a['action']) for a in history}
        compiled=self.index.compile_evidence_plan(behavior,plan,g.get('invariant_id')) if self.index else None
        g['compiled_evidence_plan']=compiled
        if compiled is None or compiled['status']!='ROLE_BOUND':
            g['role_binding_status']='UNRESOLVED_OR_SOURCE_ONLY; no interprocedural query permitted'
            for identity in g['related_entity_ids'][:3]:
                action={'operation':'read_source','entity_id':identity}
                if digest(action) not in attempted:return [{'action':action,'question':g['question'],'compiled_plan':compiled,'estimated_cost':{'tools':1,'native_seconds_cap':0}}]
            if self.provider_available:
                entity=self.model.entities[entities[0]] if (entities:=g['related_entity_ids']) else None
                if entity:
                    span=self.model.method_span(entity['entity_id'])
                    action={'operation':'codeql_generic_facts','query_id':'EXPRESSION_FACTS','path':entity['path'],'start_line':span['start_line'],'end_line':min(span['start_line']+79,span['end_line']),'max_rows':12,'max_depth':1}
                    if digest(action) not in attempted:return [{'action':action,'question':g['question'],'compiled_plan':compiled,'estimated_cost':{'tools':1,'native_seconds_cap':120},'claim_effect':'L0_ENDPOINT_IDENTITIES_ONLY; NO_FLOW'}]
            g['investigation_status']='UNAVAILABLE_WITH_REASON';g['unavailable_reason']='Unique native endpoint identities required; role names are not selectors'
            return []
        routes={'CALL':'CALL_RELATIONS','DATA_DEPENDENCY':'INTERPROCEDURAL_DATAFLOW','FIELD_READ':'FIELD_READ_WRITE','FIELD_WRITE':'FIELD_READ_WRITE','STATE_READ':'FIELD_READ_WRITE','STATE_WRITE':'FIELD_READ_WRITE','CFG':'CONTROL_FLOW_EDGES','CONTROL_DEPENDENCY':'CONTROL_DEPENDENCY'}
        for relation in compiled['required_relations']:
            query=routes.get(relation['relation_kind'])
            action={'operation':'program_fact_query','query_id':query,'seeds':list(dict.fromkeys(relation['source_endpoint_ids']+relation['target_endpoint_ids']))[:3],'direction':relation['direction'],'max_nodes':16,'max_edges':8,'max_depth':4,'role_constraints':compiled}
            if query in FROZEN_QUERIES and digest(action) not in attempted:return [{'action':action,'question':g['question'],'compiled_plan':compiled,'estimated_cost':{'tools':1,'native_seconds_cap':0}}]
            if relation['relation_kind']!='DATA_DEPENDENCY' or not compiled['native_eligible']:continue
            source=self.model.entities[relation['source_endpoint_ids'][0]];target=self.model.entities[relation['target_endpoint_ids'][0]]
            source_owner=self.model.entities.get(self.model.owner(source),source);target_owner=self.model.entities.get(self.model.owner(target),target)
            left,right=relation['source_native_id'],relation['target_native_id']
            if relation['direction']=='IN':left,right=right,left;source,target=target,source;source_owner,target_owner=target_owner,source_owner
            if relation['direction']=='BOTH':
                g['unavailable_reason']='Split BOTH into explicit directed role plans before native execution';continue
            constraint={'source_entity_id':source['entity_id'],'target_entity_id':target['entity_id'],'source_id':left,'target_id':right,'source_hash':compiled['source_hash'],'graph_hash':compiled['graph_hash'],'database_hash':compiled['database_hash'],'source_owner_path':source_owner['path'],'source_owner_line':source_owner['start_line'],'target_owner_path':target_owner['path'],'target_owner_line':target_owner['start_line'],'relation_kind':'DATA_DEPENDENCY','direction':'OUT'}
            for query in ('LOCAL_DATAFLOW_ENDPOINTS','INTERPROCEDURAL_DATAFLOW_ENDPOINTS'):
                if query.startswith('LOCAL') and source_owner['entity_id']!=target_owner['entity_id']:continue
                # Interprocedural escalation needs producer CALL/FIELD bridge evidence.
                if query.startswith('INTER') and not any(r['kind'] in ('CALL','FIELD_READ','FIELD_WRITE') and r.get('artifact_hash') and r.get('source_hash')==self.model.source_hash and r.get('evidence_grade') in ('STATIC_RELATION','FRAMEWORK_MODELLED') and {self.model.owner(self.model.entities.get(r['source'],source)),self.model.owner(self.model.entities.get(r['target'],target))}=={source_owner['entity_id'],target_owner['entity_id']} for r in self.model.graph['relations']):continue
                action={'operation':'codeql_generic_facts','query_id':query,'path':source['path'],'start_line':source['start_line'],'end_line':source['end_line'],'max_rows':12,'max_depth':4,'endpoint_constraints':constraint}
                if self.provider_available and digest(action) not in attempted:return [{'action':action,'question':g['question'],'compiled_plan':compiled,'estimated_cost':{'tools':1,'native_seconds_cap':120}}]
        g['investigation_status']='UNAVAILABLE_WITH_REASON';g['unavailable_reason']='No supported exact-endpoint template or verified bridge; Joern mapping not established'
        return []
