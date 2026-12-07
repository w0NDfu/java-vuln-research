from pathlib import Path
import json,hashlib
from .entity_identity import digest
from .program_facts import GRADES
class EvidenceStore:
 def __init__(self,root):self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True)
 def put(self,value):
  if value.get('evidence_grade') not in GRADES:raise ValueError('explicit evidence grade required')
  identity=digest(value);path=self.root/(identity+'.json');raw=(json.dumps(value,sort_keys=True,ensure_ascii=False,indent=2)+'\n').encode()
  if path.exists():
   if path.read_bytes()!=raw:raise ValueError('immutable evidence collision')
  else:
   with path.open('xb') as f:f.write(raw)
  return {'evidence_id':'evidence-'+identity,'artifact_path':str(path),'sha256':hashlib.sha256(raw).hexdigest()}
 def source(self,root,*,path,start_line,end_line,source_hash,expected_file_hash,max_lines=80):
  root=Path(root).resolve();file=(root/path).resolve()
  if not file.is_relative_to(root) or not file.is_file():raise ValueError('source path escapes snapshot')
  raw=file.read_bytes()
  if hashlib.sha256(raw).hexdigest()!=expected_file_hash:raise ValueError('source hash changed')
  lines=raw.decode().splitlines()
  if type(start_line) is not int or type(end_line) is not int or not 1<=start_line<=end_line<=len(lines) or end_line-start_line+1>max_lines:raise ValueError('source range invalid or requires explicit multiple windows')
  proof={'evidence_grade':'SOURCE_OBSERVED','path':path,'start_line':start_line,'end_line':end_line,'source_hash':source_hash,'file_hash':expected_file_hash,'source':'\n'.join(lines[start_line-1:end_line]),'unknown_ranges':([[1,start_line-1]] if start_line>1 else [])+([[end_line+1,len(lines)]] if end_line<len(lines) else [])}
  return {**proof,**self.put(proof)}
