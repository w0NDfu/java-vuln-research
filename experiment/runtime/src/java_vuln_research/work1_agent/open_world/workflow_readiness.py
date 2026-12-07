"""Execution coverage, proof capability and scoring coverage are separate facts."""
import hashlib,json,re
from pathlib import Path
from .proof_obligations import obligations,FAMILIES
from .candidate_adapter import encoding_registry

def verify_code_manifest(path,root):
    path=Path(path);root=Path(root).resolve();text=path.read_text()
    if text.lstrip().startswith('{'):records=json.loads(text)
    else:records=dict((line.split('  ',1)[1],line.split('  ',1)[0]) for line in text.splitlines() if line.strip())
    if not isinstance(records,dict) or not records:raise ValueError('Empty code manifest')
    for name,expected in records.items():
        target=(root/name).resolve()
        if Path(name).is_absolute() or '..' in Path(name).parts or not target.is_relative_to(root):raise ValueError('Code manifest path escape')
        if not isinstance(expected,str) or not re.fullmatch('[a-f0-9]{64}',expected) or hashlib.sha256(target.read_bytes()).hexdigest()!=expected:raise ValueError('Code manifest mismatch: '+name)
    return records

def capabilities(model,provider,index):
    registry=encoding_registry();inventory=getattr(model,'counterexample_inventory',None)
    native_ids=list(getattr(index,'registered_native_evidence_ids',[]))
    base_ids={e['relation_id'] for e in model.graph['relations']}
    native_edges=[r for r in model.proof_relations().values() if r['relation_id'] not in base_ids]
    families={}
    for family in FAMILIES:
        requires_counterexample='deterministic_counterexample' in obligations(family)
        families[family]={'strict_proof_obligations':list(obligations(family)),
          'requires_executed_counterexample':requires_counterexample,'counterexample_tool_configured':bool(inventory),
          'known_capability_blockers':['EXECUTED_COUNTEREXAMPLE_CAPABILITY_UNAVAILABLE'] if requires_counterexample and not inventory else [],
          'iris_export_supported':registry[family]['original_adapter_supported'],'proof_established':False}
    return {'main_entry':'BehaviorFirstRunController.run','native_execution_available':provider is not None,
      'registered_native_records_available':len(native_ids),'registered_native_evidence_ids':native_ids,
      'registered_native_relations_available':len(native_edges),'families':families,
      'native_relations_in_program_index':sum(bool(set(f['evidence_refs']).intersection(native_ids)) and 'relation' in f['value'] for f in index.records),
      'current_code_e2e_attestation':'NOT_PROVIDED_TO_CONTROLLER','post_freeze_scoring_required':True,
      'observations_are_not_complete_arguments':True,'capability_is_not_proof':True}

def require_capabilities(value,requirements):
    if not requirements:return
    blockers=[]
    if requirements.get('native_evidence') and not (value['native_execution_available'] or value['registered_native_records_available']):blockers.append('NO_NATIVE_EXECUTION_OR_REGISTERED_RECEIPTS')
    for family in requirements.get('proof_families',[]):
        if family not in value['families']:raise ValueError('Unknown proof family')
        info=value['families'][family]
        blockers.extend(family+':'+item for item in info['known_capability_blockers'])
        if requirements.get('iris_export') and not info['iris_export_supported']:blockers.append(family+':IRIS_EXPORT_UNSUPPORTED')
    if blockers:raise ValueError('WORKFLOW_CAPABILITY_BLOCKED:'+','.join(blockers))

def progress(controller,result):
    objects=controller.store.state['objects'];assessments=[r['value'] for r in objects['assessments'].values()]
    stage_counts={}
    for delivery in controller.store.state.get('deliveries',{}).values():
        task=controller.store.state['tasks'].get(delivery['task_id'],{});stage=task.get('stage','UNKNOWN')
        stage_counts[stage]=stage_counts.get(stage,0)+1
    return {'scope':'BOUNDED_MAIN_CONTROLLER','main_controller_run_called':True,'stage_deliveries':stage_counts,
      'invariants':len(objects['invariants']),'hypotheses':len(objects['violations']),
      'assessments':len(assessments),'independent_reviews':sum(bool(a.get('independent_review')) for a in assessments),
      'classifications':len(objects['classifications']),'iris_candidates':len(objects['candidates']),
      'pending_tasks':result['pending_tasks'],'pending_actions':result['pending_actions'],
      'exploration_complete':result['exploration_complete'],'bounded_stop_reason':result['stop_reason'],
      'as_of':'CONTROLLER_RETURN_BEFORE_FREEZE_AND_SCORING','full_workflow_complete':False,'research_effectiveness':'NOT_EVALUATED',
      'unverified_required_milestones':['CURRENT_CODE_POSITIVE_AND_NEGATIVE_END_TO_END_CONTROLS','OUTPUT_FREEZE','INDEPENDENT_POST_FREEZE_SCORING'],
      'zero_candidates_is_not_a_transport_failure':True,'zero_candidates_does_not_pass_effectiveness_gate':True}
