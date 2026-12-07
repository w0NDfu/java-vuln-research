from .schemas import hypothesis,validate_hypothesis
class HypothesisGenerator:
 def generate(self,seeds,*,evidence_by_entity,cwe_targets=(),max_hypotheses=12):
  if cwe_targets:raise ValueError('generic discovery accepts no target labels; explicitly use compatibility adapter')
  if type(max_hypotheses)is not int or not 1<=max_hypotheses<=24:raise ValueError('bounded hypothesis count required')
  result=[]
  groups={}
  for seed in seeds:groups.setdefault(seed['security_property'],[]).append(seed)
  ordered=[]
  for i in range(max([len(v) for v in groups.values()] or [0])):
   for key in sorted(groups):
    if i<len(groups[key]):ordered.append(groups[key][i])
  for seed in ordered:
   refs=sorted({ref for eid in seed['entities'] for ref in evidence_by_entity.get(eid,[])})
   if not refs:continue
   result.append(hypothesis(property=seed['security_property'],entity_ids=seed['entities'],evidence_refs=refs,claim='Check the narrow '+seed['security_property'].lower().replace('_',' ')+' invariant at the supplied source boundary',invariant='Authority, data interpretation, state and guards must preserve the intended boundary',unknowns=seed['unknowns']))
   if len(result)>=max_hypotheses:break
  return result
 def accept_offline_response(self,response,*,known_entities,known_evidence):
  return validate_hypothesis(response,known_entities=known_entities,known_evidence=known_evidence)
