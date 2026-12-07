"""The actual Wire exposes read selectors; a catalog grants no proof."""
from copy import deepcopy

def bind_source_contract(context,model):
    candidates={s.get('entity_id') for s in context.get('source_windows',[]) if s.get('entity_id')}
    candidates|={e.get('entity_id') for e in context.get('entities',[]) if e.get('entity_id')}
    for item in context.get('operation_slices',[]):candidates.update(item.get('operation_entities',[]))
    table={}
    for identity in sorted(candidates):
        e=model.entities.get(identity)
        if not e or e.get('source_hash')!=model.source_hash or e.get('kind') not in ('METHOD','CONSTRUCTOR','SOURCE_FILE','RESOURCE'):continue
        span=model.method_span(identity)
        table[identity]={'entity_id':identity,'path':e['path'],'signature':e.get('signature'),'source_hash':model.source_hash,
            'permitted_start_line':span.get('documentation_start',span['start_line']),'permitted_end_line':span['end_line'],
            'max_lines_per_action':80,'catalog_is_not_read_evidence':True}
    context['source_action_catalog']=table
    context['source_action_rule']='Choose entity_id from source_action_catalog for the method actually requested. Use its own permitted line range; another method line cannot be read through the anchor selector. Catalog entries are navigation, never CALL/DATA/authority proof.'
    if 'action_schema' in context:context['action_schema']['source_entity_selectors']=deepcopy(table)
    return context

def strategy_projection(invariant):
    if not invariant or 'compiled_evidence_strategy' not in invariant:return invariant
    result=deepcopy(invariant);strategy=result.pop('compiled_evidence_strategy')
    result['evidence_strategy']={'status':strategy['status'],'model_empty_plan_retained':strategy.get('model_empty_plan_retained'),
        'plans':[{k:p.get(k) for k in ('plan_id','plan_type','status','capability_id','claim_effect')} for p in strategy['plans']],
        'unknowns_not_discharged':True,'query_target_is_not_a_violation':True}
    return result
