"""Explicit evidence roles and producer-bound endpoint constraints; no name-based flow."""
from copy import deepcopy
from .standalone_common import digest

def resolve_evidence_role(index,behavior,role_spec):
    spec=role_spec if isinstance(role_spec,dict) else {'role_name':str(role_spec)}
    name=spec.get('role_name','UNKNOWN');model=index.model
    facts=[index.facts[f] for f in spec.get('fact_ids',[]) if f in index.facts and index.facts[f]['source_hash']==model.source_hash]
    candidates=set(spec.get('entity_ids',[]))
    for fact in facts:
        # Only explicit native entity references can bind an expression role.
        value=fact['value']
        candidates.update(x for x in (value.get('entity_id'),value.get('call_entity')) if x)
    loc=spec.get('source_location')
    if loc:
        from .reference_protocol import require_object
        require_object(loc,'/roles/'+name+'/source_location')
        candidates.update(eid for eid,e in model.entities.items() if e.get('source_hash')==model.source_hash and all(e.get(k)==loc.get(k) for k in ('path','start_line','start_column','end_line','end_column')) and all(loc.get(k) is not None for k in ('path','start_line','start_column','end_line','end_column')))
    unknown=sorted(candidates-set(model.entities));candidates=sorted(e for e in candidates if e in model.entities and model.entities[e]['source_hash']==model.source_hash)
    status='RESOLVED_UNIQUE' if len(candidates)==1 and not unknown else 'RESOLVED_AMBIGUOUS' if len(candidates)>1 else 'UNAVAILABLE' if unknown else 'UNRESOLVED'
    selected=candidates[0] if status=='RESOLVED_UNIQUE' else None
    # Raw native point identities are emitted by the pinned producer, never guessed
    # from a source-only declaration, method name, or variable spelling.
    from .evidence_strategy import producer_identity
    native_id=producer_identity(model,selected) if selected else None
    return {'role_name':name,'status':status,'candidate_entities':candidates,'selected_entity':selected,'entity_ids':candidates,'native_id':native_id,'source_locations':[{k:model.entities[e].get(k) for k in ('path','start_line','start_column','end_line','end_column','file_hash')} for e in candidates],
      'supporting_fact_ids':[f['fact_id'] for f in facts],'supporting_relation_ids':[r['relation_id'] for r in model.proof_relations().values() if r.get('source_hash')==model.source_hash and (r['source'] in candidates or r['target'] in candidates) and r.get('artifact_hash')],
      'binding_confidence':'EXPLICIT_SOURCE_BOUND_IDENTITY' if selected else 'UNKNOWN','native_query_eligible':bool(selected and native_id),'limitations':['Role mapping does not establish confidentiality, authority, data dependency, or runtime feasibility']}

def compile_evidence_plan(index,behavior,plan,invariant_id=None):
    from .reference_protocol import require_object
    require_object(plan,'/evidence_plan');require_object(plan.get('roles',{}),'/evidence_plan/roles')
    declared=plan.get('roles',{});bindings={};relations=[]
    for relation in plan.get('required_relations',[]):
        for key in ('from_role','to_role'):
            name=relation[key]
            spec=deepcopy(declared.get(name,behavior.get('evidence_role_bindings',{}).get(name,{})))
            require_object(spec,'/evidence_plan/roles/'+name)
            spec['role_name']=name;bindings[name]=resolve_evidence_role(index,behavior,spec)
        left,right=bindings[relation['from_role']],bindings[relation['to_role']]
        relations.append({**relation,'source_endpoint_ids':left['candidate_entities'] if left['status']=='RESOLVED_UNIQUE' else [],'target_endpoint_ids':right['candidate_entities'] if right['status']=='RESOLVED_UNIQUE' else [],'source_native_id':left['native_id'],'target_native_id':right['native_id']})
    bound=bool(relations) and all(bindings[r[k]]['status']=='RESOLVED_UNIQUE' for r in relations for k in ('from_role','to_role'))
    native=bound and all(r['source_native_id'] and r['target_native_id'] for r in relations)
    return {'plan_id':'compiled-'+digest([index.model.source_hash,invariant_id,plan,bindings])[:24],'invariant_id':invariant_id,'goal':plan['goal'],'roles':bindings,'required_relations':relations,'source_hash':index.model.source_hash,'graph_hash':index.model.graph_hash,'database_hash':index.model.binding.get('database_core_hash',index.model.binding.get('database_hash')),'query_stages':['EXACT_SOURCE_INSPECTION','LOCAL_DATAFLOW','INTERPROCEDURAL_DATAFLOW'] if native else ['EXACT_SOURCE_INSPECTION'],
      'status':'ROLE_BOUND' if bound else 'QUERY_TARGET','native_eligible':native,'max_depth':4,'max_results':12,'claim_effect':plan['claim_effect'],'limitations':['Unresolved roles block interprocedural queries; source facts are not typed flow']}

def match_constraints(model,compiled,edges):
    matched=[];missing=[];producer=model.proof_relations()
    for required in compiled.get('required_relations',[]):
        left=set(required['source_endpoint_ids']);right=set(required['target_endpoint_ids']);direction=required['direction']
        def exact(edge):
            direct=edge['source'] in left and edge['target'] in right
            reverse=edge['target'] in left and edge['source'] in right
            return direct if direction=='OUT' else reverse if direction=='IN' else direct or reverse
        found=[e for e in edges if e.get('source_hash')==model.source_hash and e['kind']==required['relation_kind'] and exact(e) and e.get('artifact_hash') and e.get('evidence_grade') in ('STATIC_RELATION','FRAMEWORK_MODELLED') and e['relation_id'] in producer and all(e.get(k)==producer[e['relation_id']].get(k) for k in ('source','target','kind','artifact_hash','source_hash'))]
        if not found:missing.append(required)
        matched.extend(found)
    return {'complete':bool(compiled.get('required_relations')) and not missing,'relation_ids':sorted({e['relation_id'] for e in matched}),'missing_relations':missing,'propagation_proven':False}

def accept_delivered_role_bindings(proposals,behavior,invariant,context):
    """Interpretation selects delivered identities; it never creates an edge."""
    roles={r[k] for p in invariant.get('evidence_plan',[]) for r in p.get('required_relations',[]) for k in ('from_role','to_role')}
    visible={e['entity_id'] for e in context.get('entities',[]) if e.get('entity_id')}
    visible|={e['entity_id'] for q in context.get('query_results',[]) for e in q.get('entities',[]) if e.get('entity_id')}
    refs={p['evidence_id'] for p in context.get('source_windows',[])+context.get('query_results',[])}
    result=deepcopy(behavior.get('evidence_role_bindings',{}))
    if not isinstance(proposals,dict):raise ValueError('Role bindings must be an object')
    for name,spec in proposals.items():
        if name not in roles or not isinstance(spec,dict):raise ValueError('Unknown evidence-plan role')
        ids=spec.get('entity_ids',[]);evidence=spec.get('evidence_refs',[])
        if not isinstance(ids,list) or not ids or not set(ids)<=visible or not isinstance(evidence,list) or not evidence or not set(evidence)<=refs:raise ValueError('Role binding requires actually delivered identities and evidence')
        producers={p['evidence_id']:p for p in context.get('source_windows',[])+context.get('query_results',[])}
        entities={e['entity_id']:e for e in context.get('entities',[]) if e.get('entity_id')}
        for identity in ids:
            entity=entities.get(identity,{})
            bound=False
            for ref in evidence:
                p=producers[ref]
                if p.get('entity_id')==identity:bound=True
                if identity in {e.get('entity_id') for e in p.get('entities',[])}:bound=True
                if p.get('kind')=='SOURCE' and entity.get('path')==p.get('path') and entity.get('file_hash')==p.get('file_hash') and p.get('start_line',0)<=entity.get('start_line',-1)<=entity.get('end_line',-1)<=p.get('end_line',0):bound=True
                if any(identity in (r['source'],r['target']) and r['relation_id'] in p.get('materialized_relation_ids',[]) for r in context.get('relations',[])):bound=True
            if not bound:raise ValueError('Role identity is not associated with the cited delivered producer')
        result[name]={'entity_ids':list(dict.fromkeys(ids)),'evidence_refs':list(dict.fromkeys(evidence)),'origin':'MODEL_ROLE_INTERPRETATION_NOT_RELATION_PROOF','limitations':['Does not establish sensitivity, applicability or propagation']}
    return result
