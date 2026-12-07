from __future__ import annotations
from pathlib import Path, PurePosixPath
import hashlib,json,re
def digest(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
def normalize_signature(name,signature):
 signature=re.sub(r"\s+","",signature)
 if '(' not in signature:return signature
 return name+signature[signature.index('('):]
def entity(root,source_hash,*,path,kind,qualified_name,signature,start_line,end_line,enclosing_type='',start_column=1,end_column=1,ast_fingerprint=None):
 root=Path(root).resolve();p=PurePosixPath(path)
 if not path or p.is_absolute() or '..' in p.parts or '\\' in path:raise ValueError('invalid canonical path')
 file=(root/path).resolve()
 if not file.is_relative_to(root) or not file.is_file():raise ValueError('canonical source missing/escape')
 if not re.fullmatch('[a-f0-9]{64}',source_hash):raise ValueError('invalid source hash')
 raw=file.read_bytes();lines=raw.decode().splitlines()
 if type(start_line) is not int or type(end_line) is not int or not 1<=start_line<=end_line<=len(lines):raise ValueError('invalid canonical range')
 if not qualified_name:raise ValueError('qualified identity required')
 qualified_name=qualified_name.strip();enclosing_type=enclosing_type.strip()
 name=qualified_name.rsplit('.',1)[-1];signature=normalize_signature(name,signature)
 value={'source_hash':source_hash,'path':p.as_posix(),'kind':kind,'qualified_name':qualified_name,'signature':signature,'start_line':start_line,'end_line':end_line,'start_column':start_column,'end_column':end_column,'enclosing_type':enclosing_type,'ast_fingerprint':ast_fingerprint,'file_hash':hashlib.sha256(raw).hexdigest()}
 value['entity_id']='entity-'+digest(value)[:32];return value
class EntityIndex:
 def __init__(self):self.entities={};self.mappings=[]
 def register(self,candidate,tool,raw_id):
  same=[x for x in self.entities.values() if all(x[k]==candidate[k] for k in ('source_hash','file_hash','path','kind','qualified_name','signature')) and x['start_line']<=candidate['end_line'] and candidate['start_line']<=x['end_line']]
  if candidate['kind'] not in ('METHOD','CONSTRUCTOR','TYPE'):
   same=[x for x in same if (x.get('ast_fingerprint') is None and candidate.get('ast_fingerprint') is None or x.get('ast_fingerprint')==candidate.get('ast_fingerprint')) and x['start_line']==candidate['start_line'] and x['end_line']==candidate['end_line'] and x['start_column']==candidate['start_column'] and x['end_column']==candidate['end_column']]
  exact=[x for x in same if all(x[k]==candidate[k] for k in ('start_line','end_line','start_column','end_column'))]
  matches=exact if exact else same
  if len(matches)>1:status='AMBIGUOUS';canonical=candidate;self.entities.setdefault(candidate['entity_id'],candidate)
  elif len(matches)==1:canonical=matches[0];status='EXACT' if exact else 'UNIQUE_RANGE_MATCH'
  else:canonical=candidate;self.entities[candidate['entity_id']]=candidate;status='EXACT'
  record={'tool':tool,'raw_id':str(raw_id),'entity_id':canonical['entity_id'],'mapping_status':status,'mapping_method':'SOURCE_HASH_PATH_KIND_QUALIFIED_SIGNATURE_RANGE','candidate_ids':[x['entity_id'] for x in matches],'observed_source_span':{k:candidate[k] for k in ('path','start_line','end_line','file_hash')},'raw_entity':candidate}
  self.mappings.append(record);return record
 def resolve(self,tool,raw_id):
  ids={m['entity_id'] for m in self.mappings if m['tool']==tool and m['raw_id']==str(raw_id) and m['mapping_status'] in ('EXACT','UNIQUE_RANGE_MATCH')}
  return next(iter(ids)) if len(ids)==1 else None
