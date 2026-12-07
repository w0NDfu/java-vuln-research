"""Version/source-bound model admission. Proposed models never change defaults."""
from .entity_identity import digest
ADMITTED=frozenset(('VERIFIED','REPOSITORY_VALIDATED'))
class FrameworkModels:
 def __init__(self,records):
  self.records=[]
  for row in records:
   value={k:v for k,v in row.items() if k!='model_hash'}
   if row.get('model_hash')!=digest(value):raise ValueError('framework model hash mismatch')
   if not row.get('positive_fixture') or not row.get('negative_fixture') or not row.get('evidence_source'):raise ValueError('model evidence and paired fixtures required')
   self.records.append(dict(row))
 def defaults(self,*,observed_artifacts,version):
  return [r for r in self.records if r.get('state') in ADMITTED and r.get('artifact') in observed_artifacts and version in r.get('validated_versions',[]) and r.get('source_hash')]
 def proposal(self,record):
  value={**record,'state':'PROPOSED_UNVERIFIED'};value.pop('model_hash',None);value['model_hash']=digest(value);return value
