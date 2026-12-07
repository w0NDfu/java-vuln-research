"""One source-only plan clarification in the main loop; never a proof producer."""
from copy import deepcopy
from .standalone_common import digest,save

PROMPT='''Repair only the proposed evidence plan against the exact delivered source. Return {"evidence_plan":[...]}. evidence_plan is always an ARRAY even for one plan. Use invariant_evidence_plan_schema exactly. Each selector denotes one exact Java expression: copy its selector object from source_expression_catalog. Do not combine expressions with prose. Do not invent a canonical entity or relation. Preserve the property and all unknowns; no proof, violation, CWE or gap resolution is requested. An unbindable plan may remain empty and unactionable. This turn creates no evidence or candidate.'''

def normalize_invariant(value):
    result=deepcopy(value)
    if not isinstance(result,dict):return result
    plan=result.get('evidence_plan')
    if isinstance(plan,dict) and plan.get('plan_type') in ('LOCAL_SEMANTIC_CHECK','TYPED_RELATION_PLAN','EXTERNAL_MATERIAL_PLAN'):
        result['evidence_plan']=[deepcopy(plan)]
        result.setdefault('wire_contract_normalizations',[]).append({'field':'evidence_plan','operation':'EXACT_SINGLE_PLAN_OBJECT_TO_SINGLETON_LIST','semantic_content_changed':False})
    return result

def eligible(invariant):
    strategy=invariant.get('compiled_evidence_strategy',{})
    rejected=invariant.get('evidence_plan_validation',{}).get('status')=='REJECTED_REQUIRES_REPAIR'
    return strategy.get('status')=='UNACTIONABLE_INVARIANT_PROPOSAL' and (rejected or any(p.get('plan_type') in ('LOCAL_SEMANTIC_CHECK','TYPED_RELATION_PLAN') for p in invariant.get('evidence_plan',[])))

def context(ctl,b,i):
    from tree_sitter import Parser,Language
    import tree_sitter_java
    from .effect_inventory import walk
    from .evidence_strategy import _selector
    from .invariant_model import evidence_plan_schema
    from .reference_protocol import response_contract
    parser=Parser(Language(tree_sitter_java.language()));sources=[];catalog=[]
    for ref in b.get('primary_source_refs',b['evidence_refs']):
        source=ctl.vault.get(ref)
        if source['kind']!='SOURCE':continue
        if len(sources)>=2:break
        sources.append(source)
        data=(ctl.model.root/source['path']).read_bytes();tree=parser.parse(data)
        for node in walk(tree.root_node):
            if node.type not in ('method_invocation','identifier','object_creation_expression'):continue
            selected=_selector(ctl.model,node,data,source)
            if selected:catalog.append(selected)
    # Calls first, then source-order identifiers. Every entry remains syntax only.
    catalog.sort(key=lambda s:(s['syntax']!='method_invocation',s['source_location']['start_line'],s['source_location']['start_column']))
    unique={digest(s):s for s in catalog};catalog=list(unique.values())[:24]
    return {'role':'invariant_plan_repair','source_hash':ctl.model.source_hash,'graph_hash':ctl.model.graph_hash,
      'behavior_id':b['behavior_id'],'invariant_id':i['invariant_id'],'property_name':i['property_name'],'statement':i['statement'],
      'unknowns':deepcopy(i['unknowns']),'original_evidence_plan':deepcopy(i.get('evidence_plan_validation',{}).get('original_evidence_plan',i['evidence_plan'])),
      'plan_validation_feedback':deepcopy(i.get('evidence_plan_validation',{}).get('rejected_plans',[])),
      'source_windows':sources,'source_expression_catalog':catalog,'invariant_evidence_plan_schema':evidence_plan_schema(),
      'response_schema':response_contract('invariant_plan_repair'),'one_repair_per_invariant':True,'no_security_or_flow_proof':True}

def execute(ctl,task,*,recorded_turn=None):
    from .coalesced_scheduler import finish
    from .invariant_model import evidence_plan_schema
    import jsonschema
    iid=task['invariant_id'];attempts=ctl.store.state.setdefault('plan_repair_attempts',{})
    if iid in attempts:finish(task);return
    b=ctl.store.get('behaviors',task['behavior_id']);i=ctl.store.get('invariants',iid)
    if not eligible(i):finish(task);return
    if recorded_turn is None:
        c=context(ctl,b,i);ctl.context.admitted(c,PROMPT)
        response=ctl.client.call('invariant_plan_repair',c,PROMPT)
    else:
        from context_serialization import unpack
        import json
        c=deepcopy(recorded_turn['context']);body=recorded_turn['body']
        if (unpack(json.loads(body['messages'][1]['content']))!=c or c.get('role')!='invariant_plan_repair' or
            c.get('source_hash')!=ctl.model.source_hash or c.get('invariant_id')!=iid or c.get('behavior_id')!=b['behavior_id']):raise ValueError('Plan-repair replay is not the exact source-bound request')
        if any(p!=ctl.vault.get(p['evidence_id']) for p in c['source_windows']):raise ValueError('Plan-repair replay source differs from producer')
        response=deepcopy(recorded_turn['response'])
    ctl.begin_response(task,c,response,recorded_turn)
    # Copying an encoded catalog object is not copying its decoded identifiers.
    # Resolve only references from this exact admitted request before persisting
    # the plan. Unknown metadata IDs still fail closed in the shared resolver.
    from .reference_protocol import normalize_citations
    normalized,citation_trace=normalize_citations(response,c)
    attempts[iid]={'request_id':ctl._response['request_id'],'status':'RECEIVED','no_evidence_created':True}
    def accept():
        plans=normalized.get('evidence_plan');jsonschema.Draft202012Validator(evidence_plan_schema()).validate(plans)
        updated=deepcopy(i);updated['evidence_plan']=deepcopy(plans)
        if 'evidence_plan_validation' in updated:updated['evidence_plan_validation']['status']='REPAIRED_VALIDATED_PLAN' if plans else 'REPAIR_RETURNED_EMPTY'
        # The compiler rebinds every selector to the actual delivered source;
        # no model-selected ID or status establishes a relation.
        if plans:updated=ctl.compile_invariant_strategy(b,updated,c)
        else:
            updated['compiled_evidence_strategy']={'status':'UNACTIONABLE_INVARIANT_PROPOSAL','plans':[],'original_model_evidence_plan':[],'source_observations_do_not_establish_propagation_or_violation':True}
            updated['investigation_state']='UNACTIONABLE_INVARIANT_PROPOSAL'
        ctl.store.put('invariants',updated);ctl.investigate_invariant(b,updated)
        status=updated['compiled_evidence_strategy']['status'];attempts[iid]['status']=status
        if status=='BOUND_EVIDENCE_STRATEGY':ctl.task(b['behavior_id'],iid,None,'VIOLATION',evidence_version=ctl.row(b['behavior_id'],iid)['evidence_version'])
        return {'invariant_id':iid,'status':status,'unknowns_unchanged':updated['unknowns']==i['unknowns']}
    checked=ctl.consume_item('/plan_repair',{'evidence_plan':normalized.get('evidence_plan')},accept)
    if checked is None:attempts[iid]['status']='REJECTED_UNACTIONABLE'
    finish(ctl.store.state['tasks'][task['task_id']]);ctl.store.state['interleaving']['batches_since_quantum']=0;ctl.end_response();ctl.store.save()
    save(ctl.output/'plan-repairs'/(iid+'.json'),attempts[iid])
