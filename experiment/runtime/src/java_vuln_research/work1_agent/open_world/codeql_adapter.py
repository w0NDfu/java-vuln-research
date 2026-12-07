from __future__ import annotations
from pathlib import Path, PurePosixPath
import hashlib, json
from ..codeql.analysis_tools import CodeQLAnalysisTools
from ..codeql.executor import QuerySpec
COLUMNS=("kind","path","start_line","end_line","start_column","end_column","qualified_name","signature","enclosing_type","detail","source_id","target_id")
from .query_registry import NATIVE_QUERY_IDS as QUERY_IDS
def file_hash(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def tree_hash(root):
 root=Path(root)
 return hashlib.sha256(json.dumps([(p.relative_to(root).as_posix(),file_hash(p)) for p in sorted(root.rglob("*")) if p.is_file()],separators=(",",":")).encode()).hexdigest()
def database_core_hash(database):
 root=Path(database)/'db-java'
 files=[(p.relative_to(root).as_posix(),file_hash(p)) for p in sorted(root.rglob('*')) if p.is_file() and 'cache' not in p.relative_to(root).parts and not p.name.endswith('.lock')]
 return hashlib.sha256(json.dumps(files,separators=(',',':')).encode()).hexdigest()
class OpenWorldCodeQLTools(CodeQLAnalysisTools):
 """Extends the existing facade; executes only through inherited CodeQLExecutor."""
 def __init__(self,executor,query_root,source_root,database,binding):
  super().__init__(executor,Path(query_root).parent/"work1_agent")
  self.source_root=Path(source_root).resolve();self.database=Path(database).resolve();self.binding=dict(binding)
  self.generic_queries={k:QuerySpec(k,Path(query_root)/(k+".ql"),COLUMNS,2000) for k in QUERY_IDS}
 def generic_facts(self,query_id,*,path,max_rows=200,start_line=None,end_line=None,max_depth=4,endpoint_constraints=None):
  if query_id not in self.generic_queries: raise ValueError("query not allowlisted")
  if type(max_rows) is not int or not 1<=max_rows<=2000:raise ValueError("invalid row bound")
  p=PurePosixPath(path)
  if p.is_absolute() or ".." in p.parts or "\\" in path or not path.endswith(".java"):raise ValueError("invalid source path")
  actual=(self.source_root/path).resolve()
  if not actual.is_relative_to(self.source_root) or not actual.is_file():raise ValueError("source escapes snapshot or missing")
  if tree_hash(self.source_root)!=self.binding["source_hash"]:raise ValueError("source binding changed")
  receipt=self.database/"open-world-binding.json"
  if not receipt.exists() or json.loads(receipt.read_text())!=self.binding:raise ValueError("database binding missing/mismatch")
  if file_hash(self.database/"codeql-database.yml")!=self.binding["database_metadata_hash"]:raise ValueError("database metadata changed")
  lines=actual.read_text().splitlines();first=1 if start_line is None else start_line;last=min(len(lines),first+79) if end_line is None else end_line
  if type(first)is not int or type(last)is not int or not 1<=first<=last<=len(lines) or last-first>=80 or type(max_depth)is not int or not 1<=max_depth<=4:raise ValueError("invalid flow source span/depth")
  if self.binding.get("database_hash_basis")=="CORE_EXCLUDING_MUTABLE_QUERY_CACHE" and database_core_hash(self.database)!=self.binding["database_hash"]:raise ValueError("immutable database core changed")
  values={"PATH":path,"START_LINE":first,"END_LINE":last,"MAX_DEPTH":max_depth}
  if query_id in ('INTERPROCEDURAL_DATAFLOW','LOCAL_DATA_DEPENDENCY'):raise ValueError('Legacy unbound dataflow disabled')
  if query_id.endswith('_ENDPOINTS'):
   c=endpoint_constraints or {}
   if c.get('source_hash')!=self.binding['source_hash'] or c.get('database_hash')!=self.binding['database_hash']:raise ValueError('Endpoint database/source binding mismatch')
   from .native_endpoint import parse_native_id
   for prefix in ('SOURCE','TARGET'):
    point=parse_native_id(c.get(prefix.lower()+'_id',''))
    if point['end_line'] is None:raise ValueError('Full native endpoint span required')
    values.update({prefix+'_TYPE':point['native_type'],prefix+'_PATH':point['path'],prefix+'_LINE':point['start_line'],prefix+'_COLUMN':point['start_column'],prefix+'_END_LINE':point['end_line'],prefix+'_END_COLUMN':point['end_column']})
   for k in ('source_id','target_id','source_owner_path','source_owner_line','target_owner_path','target_owner_line'):
    if not c.get(k):raise ValueError('Missing exact endpoint selector '+k)
    values[k.upper()]=c[k]
  from dataclasses import replace
  result=self.executor.execute(database=self.database,query=replace(self.generic_queries[query_id],max_rows=max_rows),tool_name="open_world_program_analysis",template_values=values,threads=2,ram_mb=4096)
  result.provenance.update(source_hash=self.binding["source_hash"],source_file_hash=file_hash(actual),database_hash=self.binding["database_hash"],database_hash_basis=self.binding.get("database_hash_basis","LEGACY_TREE_INCLUDING_QUERY_CACHE"),limitations=["Static program fact; not attacker reachability or vulnerability", "Bounded mixed flow may join incompatible call contexts; not a proof", "Guard-controls facts are not exhaustive exceptional-path feasibility"])
  try:
   from runtime_guard import NATIVE_RUN_RECEIPTS
   command=result.provenance.get('command',[]);receipt=NATIVE_RUN_RECEIPTS.get(command[3]) if len(command)>3 else None
   if receipt and receipt['query_sha256']==result.provenance.get('query_hash'):result.provenance['isolated_execution_receipt']=receipt
  except ImportError:pass
  return result
