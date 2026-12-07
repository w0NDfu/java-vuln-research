from pathlib import Path
import re,hashlib
from ..repository.tools import RepositoryTools
from .codeql_adapter import tree_hash
RESOURCE_SUFFIXES=frozenset(('.xml','.yaml','.yml','.properties','.html','.jsp','.js','.sql','.json'))
def reconnaissance(root,source_hash,*,max_files=10000,max_bytes=16*1024*1024):
 root=Path(root).resolve()
 if tree_hash(root)!=source_hash:raise ValueError('recon source identity mismatch')
 files=[p for p in sorted(root.rglob('*')) if p.is_file()];partial=len(files)>max_files;entries=[];frameworks=[];total=0
 for p in files[:max_files]:
  if p.is_symlink() or not p.resolve().is_relative_to(root):raise ValueError('snapshot symlink escape')
  raw=p.read_bytes();total+=len(raw)
  if total>max_bytes:partial=True;break
  path=p.relative_to(root).as_posix();text=raw.decode(errors='replace');kind='JAVA' if p.suffix=='.java' else 'RESOURCE' if p.suffix in RESOURCE_SUFFIXES else 'BUILD' if p.name in ('pom.xml','build.gradle','build.gradle.kts','settings.gradle') else 'OTHER'
  annotations=[{'value':m.group(0),'line':text[:m.start()].count('\n')+1} for m in re.finditer(r'@[A-Za-z_][\w.]*',text)] if kind=='JAVA' else []
  entries.append({'path':path,'kind':kind,'source_hash':source_hash,'file_hash':hashlib.sha256(raw).hexdigest(),'annotations':annotations,'source_tool':'SOURCE_OBSERVED'})
  for name,pattern in [('Spring','org.springframework'),('Servlet','javax.servlet|jakarta.servlet'),('MyBatis','org.mybatis|org.apache.ibatis'),('JPA','javax.persistence|jakarta.persistence'),('Jackson','com.fasterxml.jackson')]:
   if re.search(pattern,text):frameworks.append({'framework':name,'path':path,'version':'UNKNOWN_REQUIRES_DEPENDENCY_LOCK','status':'OBSERVED_DEPENDENCY_OR_IMPORT_NOT_VERIFIED_MODEL'})
 tools=RepositoryTools.open(root)
 entities=[{'entity_id':e.entity_id,'kind':e.kind.value,'path':e.repository_relative_path,'start_line':e.start_line,'end_line':e.end_line,'source_hash':source_hash} for e in tools.index.entities]
 return {'source_hash':source_hash,'files':entries,'entities':entities,'frameworks':frameworks,'status':'PARTIAL' if partial else 'COMPLETE_SOURCE_INVENTORY','analysis_coverage':'STATIC_RELATIONS_MAY_BE_INCOMPLETE','no_target_labels':True}
