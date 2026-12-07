"""Classifies investigation questions; never resolves or weakens an unknown."""
from copy import deepcopy
from .behavior_gaps import GAP_QUERIES

RULES=[
 ('FRAMEWORK_CONTRACT',('framework','version','api contract','jenkins contract')),
 ('AUTHORITY_BASIS',('permission','authority','administer','authorization','privilege','ownership','owner check')),
 ('ACTOR_ORIGIN',('actor','attacker','user control','untrusted')),
 ('CALLER_ORIGIN',('caller','call site','reachable','reachability','entry point','entrypoint')),
 ('CONFIGURATION_BINDING',('configuration','config','credential','parameter binding','setter')),
 ('FIELD_WRITER',('field','writer','assignment')),
 ('INTERPRETER_SEMANTICS',('shell','bash','cmd.exe','interpreter','command string')),
 ('PATH_SEMANTICS',('path','canonical','directory','containment','prefix')),
 ('CONTROL_GUARD',('guard','branch','condition','validation','check','bypass')),
 ('DATA_PROPAGATION',('dataflow','data flow','propagat','transfer','flow','argument','return value')),
 ('STATE_TRANSITION',('state','transition','persist')),
 ('EXTERNAL_EFFECT',('effect','execution','process','file write','network')),
 ('LIFECYCLE',('lifecycle','close','release','resource','cleanup')),
 ('CONCURRENCY',('concurrency','race','thread','atomic','synchron')),
 ('COUNTEREVIDENCE',('counterevidence','counterexample','falsif','refut')),
 ('RUNTIME_SEMANTICS',('runtime','environment','platform','semantic')),
]

class EvidenceGapClassifier:
 def classify(self,g,behavior,invariant=None):
  g=deepcopy(g);g.setdefault('original_question',g['question']);kind=g.get('kind');text=g['question'].casefold()
  explicit_kind=kind in GAP_QUERIES and kind!='UNKNOWN_UNCLASSIFIED'
  if g.get('required_material') in ('business_contract','framework_version','runtime_configuration'):
   g.update(kind='EXTERNAL_MATERIAL_REQUIRED',answerability='EXTERNAL_MATERIAL_REQUIRED',unavailable_reason='Local static syntax cannot establish required '+g['required_material'])
  else:
   if not explicit_kind:
    kind=next((name for name,terms in RULES if any(term in text for term in terms)),'OTHER_QUERYABLE')
   g.update(kind=kind,answerability='EXECUTABLE_INVESTIGATION')
  g['classification']={'reason':'Explicit canonical kind' if explicit_kind else 'Conservative question routing; original uncertainty retained','expected_evidence':'Source-bound evidence addressing: '+g['question'],'query_templates':GAP_QUERIES.get(g['kind'],[]),'classification_is_not_resolution':True}
  if g['kind']=='EXTERNAL_MATERIAL_REQUIRED':g['investigation_status']='UNAVAILABLE_WITH_REASON'
  return g

 def refresh_unclassified(self,state):
  """Repair persisted sentinel routes without changing claims or evidence versions."""
  changed=[]
  for identity,g in state.get('gaps',{}).items():
   if g.get('kind')!='UNKNOWN_UNCLASSIFIED' or g.get('status')=='RESOLVED':continue
   updated=self.classify(g,{},None)
   if updated['kind']==g['kind']:continue
   updated.setdefault('routing_reclassifications',[]).append({
    'previous_kind':g['kind'],'kind':updated['kind'],
    'previous_investigation_status':g.get('investigation_status'),
    'proof_progress':False,'atomic_claims_unchanged':True})
   updated.pop('producer_capability',None)
   updated.pop('unavailable_reason',None)
   updated['investigation_status']='ROUTING_REEVALUATION_REQUIRED'
   g.clear();g.update(updated);changed.append(identity)
  for task in state.get('tasks',{}).values():
   if (task.get('focus_gap_id') in changed and task.get('stage')=='INVARIANT_INVESTIGATE'
       and task.get('status') in ('WAITING_FOR_MATERIAL','BLOCKED_BY_DISABLED_CAPABILITY',
                                'LOCAL_OBSERVATION_ONLY','EXHAUSTED_DISTINCT_ACTIONS')):
    task['status']='QUEUED'
  return changed
