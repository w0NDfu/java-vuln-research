"""CWE-neutral, source-quality tranche selection; no discovery claim from rank."""
from collections import Counter

def review_signals(b):
    roles=sum(bool(b.get(k)) for k in ('inputs','calls','state_writes','control_conditions','external_effects','error_and_fallback_paths'))
    kinds={r['kind'] for r in b.get('static_composition_relations',[])}
    body=b.get('source_context_status')!='INSUFFICIENT_BEHAVIOR_CONTEXT'
    score=100*bool(b.get('production_source',True))+30*body+3*roles+2*len(kinds&{'CALL','DATA_DEPENDENCY','FIELD_READ','FIELD_WRITE','CONTROL_DEPENDENCY'})
    score+=8*bool(b.get('external_effects') and (b.get('inputs') or b.get('control_conditions')))
    score-=min(15,len(b['coverage'].get('truncation',[]))*5)
    return {'production_source':b.get('production_source',True),'method_body_present':body,'observed_fact_roles':roles,'typed_relation_kinds':sorted(kinds),'truncation_penalty':min(15,len(b['coverage'].get('truncation',[]))*5),'score_for_review_only':score}

def ordered(behaviors):
    pending=list(behaviors);packages=Counter();roles=Counter();anchors=Counter();result=[]
    while pending:
        def key(b):
            signals=review_signals(b);anchor=b.get('anchor_entity_id',b['primary_entity_ids'][0])
            return (signals['production_source'],signals['method_body_present'],signals['score_for_review_only']-18*anchors[anchor]-8*packages[b['package']]-8*roles[b.get('operation_role',b['family'])],b['behavior_id'])
        b=max(pending,key=key);pending.remove(b);result.append(b);packages[b['package']]+=1;roles[b.get('operation_role',b['family'])]+=1;anchors[b.get('anchor_entity_id',b['primary_entity_ids'][0])]+=1
    return result

def behavior_batches(behaviors,size=2):
    if not 1<=size<=3:raise ValueError('Token-aware operation batches use 1–3 slices')
    items=ordered(behaviors)
    for offset in range(0,len(items),size):yield items[offset:offset+size]

def portfolio(behaviors,high_value_limit=20,*,initial_review_limit=None):
    # high_value_limit is only a legacy API spelling, never an output claim.
    limit=high_value_limit if initial_review_limit is None else initial_review_limit;items=[]
    for rank,b in enumerate(ordered(behaviors)):
        signal=review_signals(b)
        items.append({'behavior_id':b['behavior_id'],'source_hash':b['source_hash'],'source_paths':sorted({s['path'] for s in b['source_locations']}),'package':b['package'],
          'operation_role':b.get('operation_role','UNCLASSIFIED_OPERATION'),'operation_summary':b.get('operation_role',b['family'])+' at '+b.get('anchor_entity_id',b['primary_entity_ids'][0]),
          'boundary_fact_ids':b.get('boundary_fact_ids',[]),'entity_ids':b['primary_entity_ids'],'relation_coverage':b['coverage'],'known_unknowns':b['unknowns'],
          'production_source':b.get('production_source',True),'review_status':'UNREVIEWED','initial_review_tranche':False,'review_rank':rank,'review_signals':signal})
    eligible=[i for i in items if i['production_source'] and i['review_signals']['method_body_present']]
    for i in eligible[:limit]:i['initial_review_tranche']=True
    return items

def coverage_gate(items):
    available=[i for i in items if i['production_source']] or items;reviewed=[i for i in available if i['review_status'] not in ('UNREVIEWED','PARTIALLY_REVIEWED')]
    roles={i['operation_role'] for i in available};modules={i['package'] for i in available}
    missing=[i['behavior_id'] for i in available if i.get('initial_review_tranche',i.get('high_value',False)) and i['review_status'] in ('UNREVIEWED','PARTIALLY_REVIEWED')]
    return {'ready':not missing and len({i['operation_role'] for i in reviewed})>=min(5,len(roles)) and len({i['package'] for i in reviewed})>=min(3,len(modules)),
      'roles_available':len(roles),'modules_available':len(modules),'roles_reviewed':len({i['operation_role'] for i in reviewed}),'modules_reviewed':len({i['package'] for i in reviewed}),
      'initial_tranche_unreviewed':missing,'unreviewed_retained':sum(i['review_status']=='UNREVIEWED' for i in items),'repository_shortfalls':{'roles':max(0,5-len(roles)),'modules':max(0,3-len(modules))},'gate_limits_exploration_claim_not_investigation':True}
