from __future__ import annotations
from .entity_identity import digest
RELATIONS=frozenset(('CALL','DATA_DEPENDENCY','CONTROL_DEPENDENCY','FIELD_READ','FIELD_WRITE','TYPE_INHERITANCE','VIRTUAL_DISPATCH','STATE_READ','STATE_WRITE','ASYNC_HANDOFF','CONFIG_AFFECTS','EXTERNAL_EFFECT','TRUST_BOUNDARY_CANDIDATE','AUTHORITY_CHECK_CANDIDATE','AST','REF','CFG'))
GRADES=frozenset(('SOURCE_OBSERVED','STATIC_RELATION','FRAMEWORK_MODELLED','HEURISTIC_INFERRED','LLM_HYPOTHESIS','RUNTIME_OBSERVED'))
class ProgramFacts:
 def __init__(self,source_hash):self.source_hash=source_hash;self.entities={};self.relations=[];self.unresolved=[]
 def add(self,*,source,target,kind,tool,query_id,location,artifact_hash,status='OK',grade='STATIC_RELATION',raw_ids=None,limitations=None,claim=None):
  if kind not in RELATIONS or grade not in GRADES:raise ValueError('unknown relation/evidence grade')
  if tool not in ('CODEQL','JOERN','AST','CONFIG','FRAMEWORK_MODEL','TEST_ONLY'):raise ValueError('unknown source tool')
  if kind.endswith('_CANDIDATE') and grade not in ('HEURISTIC_INFERRED','LLM_HYPOTHESIS'):raise ValueError('candidate relation cannot be promoted to static fact')
  if not query_id or not artifact_hash or status not in ('OK','EMPTY','PARTIAL','ERROR'):raise ValueError('provenance required')
  if source not in self.entities or target not in self.entities:raise ValueError('relation endpoint not canonical')
  value={'source':source,'target':target,'kind':kind,'source_tool':tool,'query_id':query_id,'location':dict(location),'source_hash':self.source_hash,'artifact_hash':artifact_hash,'result_status':status,'evidence_grade':grade,'raw_ids':raw_ids or {},'limitations':list(limitations or []),'claim':claim}
  value['relation_id']='relation-'+digest(value)[:32]
  if not any(r['relation_id']==value['relation_id'] for r in self.relations):self.relations.append(value)
  return value
 def export(self):
  corroboration={}
  for r in self.relations:corroboration.setdefault((r['source'],r['target'],r['kind']),[]).append(r['relation_id'])
  conflicts=[]
  for i,a in enumerate(self.relations):
   for b in self.relations[i+1:]:
    if a['source']==b['source'] and a['target']==b['target'] and a['kind']==b['kind'] and a['claim'] is not None and b['claim'] is not None and a['claim']!=b['claim']:conflicts.append([a['relation_id'],b['relation_id']])
  return {'source_hash':self.source_hash,'entities':list(self.entities.values()),'relations':self.relations,'unresolved':self.unresolved,'corroborated_by':[v for v in corroboration.values() if len({r['source_tool'] for r in self.relations if r['relation_id'] in v})>1 and len({str(r['claim']) for r in self.relations if r['relation_id'] in v and r['claim'] is not None})<=1],'conflicts':conflicts,'semantics':'Independent provenance retained; tool agreement is not runtime proof'}
