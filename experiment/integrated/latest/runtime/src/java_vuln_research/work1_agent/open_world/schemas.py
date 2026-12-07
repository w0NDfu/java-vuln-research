from __future__ import annotations
from .entity_identity import digest
SCOPES=frozenset(('APPLICATION_FLOW','LIBRARY_CONTRACT','PROJECT_API_CONTRACT','SANITIZER_INTERNAL','DANGEROUS_OPERATION','OTHER'))
REQUIRED=('hypothesis_id','security_property','claim_scope','claim_statement','entities','relations','evidence_refs','expected_invariant','possible_violation','counterevidence_to_check','unknowns','next_best_query','cwe_classification')
def validate_hypothesis(value,*,known_entities,known_evidence):
 if not isinstance(value,dict) or any(k not in value for k in REQUIRED):raise ValueError('missing hypothesis fields')
 if value['claim_scope'] not in SCOPES:raise ValueError('invalid claim scope')
 properties=value['security_property']
 if isinstance(properties,str):properties=[properties]
 if not isinstance(properties,list) or not properties or any(not isinstance(s,str) or not s.strip() or len(s)>160 for s in properties):raise ValueError('open security property required')
 if not isinstance(value['entities'],list) or not value['entities'] or any(x not in known_entities for x in value['entities']):raise ValueError('source entities required')
 if not isinstance(value['evidence_refs'],list) or not value['evidence_refs'] or any(x not in known_evidence for x in value['evidence_refs']):raise ValueError('actual delivered evidence required')
 for k in ('claim_statement','expected_invariant','possible_violation'):
  if not isinstance(value[k],str) or not value[k].strip():raise ValueError('narrow claim/invariant required')
 for k in ('relations','counterevidence_to_check','unknowns'):
  if not isinstance(value[k],list):raise ValueError('invalid hypothesis list')
 for k in ('counterevidence_to_check','unknowns'):
  if any(not isinstance(s,str) or not s.strip() or len(s)>1200 for s in value[k]):raise ValueError('bounded textual unknown/counterevidence required')
 if value['cwe_classification'] is not None:raise ValueError('exploration precedes classification')
 conditions=value.get('applicability_conditions',[])
 if not isinstance(conditions,list):raise ValueError('applicability conditions must be explicit objects')
 for condition in conditions:
  if not isinstance(condition,dict) or any(not isinstance(condition.get(k),str) or not condition[k].strip() for k in ('question','condition','why_outside_claim')):raise ValueError('applicability conditions require question, condition and scope reason')
  refs=condition.get('evidence_refs')
  if not isinstance(refs,list) or not refs or any(r not in known_evidence for r in refs):raise ValueError('applicability condition requires delivered scope evidence')
 from .evidence_gap import validate_gaps
 validate_gaps(value.get('evidence_gaps',[]),value['entities'],known_evidence)
 return dict(value)
def hypothesis(*,property,entity_ids,evidence_refs,claim,invariant,unknowns,relations=()):
 value={'security_property':[property],'claim_scope':'OTHER','claim_statement':claim,'entities':list(entity_ids),'relations':list(relations),'evidence_refs':list(evidence_refs),'expected_invariant':invariant,'possible_violation':'Pending source and counterevidence review','counterevidence_to_check':['Read relevant authorization, validation, exception and fallback conditions'],'unknowns':list(unknowns),'next_best_query':None,'cwe_classification':None}
 value['hypothesis_id']='hypothesis-'+digest(value)[:24];return value
