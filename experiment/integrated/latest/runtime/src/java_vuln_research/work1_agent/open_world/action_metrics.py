"""Action, producer and proof progress are deliberately different counters."""
from .standalone_common import digest
FIELDS=('actions_completed','source_reads','frozen_lookups','native_codeql_queries','native_joern_queries',
    'new_evidence_records','new_typed_relations','atomic_claim_progress','obligation_progress','reassessments_with_new_evidence')

def counters(state):
    result=state.setdefault('action_metrics',{})
    for key in FIELDS:result.setdefault(key,0)
    return result

def record_action(ctl,action,identity,record,known_evidence):
    state=ctl.store.state;metrics=counters(state);receipts=state.setdefault('action_metric_receipts',{})
    if action['action_id'] in receipts:return False
    before=dict(metrics);metrics['actions_completed']+=1;op=action['action']['operation'];mode=record.get('execution_mode')
    if op=='read_source' or op=='read_evidence' and record.get('kind')=='SOURCE':metrics['source_reads']+=1
    if mode=='FROZEN_UNIFIED_EXPORT_LOOKUP':metrics['frozen_lookups']+=1
    if identity and identity not in known_evidence:metrics['new_evidence_records']+=1
    seen=set(state.setdefault('metric_typed_relation_ids',[]))
    registered=ctl.model.proof_relations() if mode=='NATIVE_CODEQL_QUERY' else None
    registry=getattr(ctl.model,'native_relation_registry',None)
    native_eligible=mode!='NATIVE_CODEQL_QUERY' or registry is not None and record.get('status') in ('OK','PARTIAL') and registry.contains_evidence(identity,record)
    typed={r['relation_id'] for r in record.get('relations',[]) if native_eligible and (registered is None or registered.get(r['relation_id'])==r) and r.get('source_hash')==ctl.model.source_hash
        and r.get('artifact_hash') and r.get('evidence_grade') in ('STATIC_RELATION','FRAMEWORK_MODELLED')}
    new=typed-seen;metrics['new_typed_relations']+=len(new);state['metric_typed_relation_ids']=sorted(seen|typed)
    relevant=bool(new and (record.get('role_constraint_match',{}).get('complete') or record.get('query_id') in ('LOCAL_DATAFLOW_ENDPOINTS','INTERPROCEDURAL_DATAFLOW_ENDPOINTS')))
    if relevant:metrics['obligation_progress']+=1
    receipts[action['action_id']]={'operation':op,'execution_mode':mode,'producer_status':record.get('status'),
        'evidence_id':identity,'delta':{k:metrics[k]-before[k] for k in FIELDS},'relevant_typed_progress':relevant,
        'action_completion_is_not_evidence_or_gap_resolution':True}
    return relevant

def atomic_progress(state,gap,before):
    after={k for k,c in gap.get('atomic_claims',{}).items() if c.get('status')=='ESTABLISHED'}
    counters(state)['atomic_claim_progress']+=len(after-before)
