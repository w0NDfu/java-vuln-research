"""Fixed Joern DSL executed against a verified private CPG copy, without network."""
from pathlib import Path
import hashlib,json,os,shutil,subprocess,tempfile,time

SUPPORTED={'callers','callees','method_source'}

def query_native(adapter,template_id,*,entity_id=None,max_results=12,max_nodes=16,max_edges=8,max_depth=4,**kwargs):
 from .codeql_adapter import file_hash,tree_hash
 config=getattr(adapter,'native_config',None)
 if config is None:raise ValueError('Native Joern executable is not configured')
 if template_id not in SUPPORTED:raise ValueError('Native Joern template unavailable')
 if entity_id not in adapter.entity_map:raise ValueError('Canonical seed is not mapped to current CPG')
 raw=str(adapter.entity_map[entity_id])
 if not raw.isdigit():raise ValueError('Numeric actual CPG ID required')
 cpg=Path(adapter.cpg_path);inventory=config['inventory'];executable=Path(inventory['executable'])
 if file_hash(cpg)!=adapter.cpg_hash or tree_hash(adapter.source_root)!=adapter.source_hash or file_hash(executable)!=inventory['binary_sha256']:raise ValueError('Native Joern source/CPG/executable binding changed')
 root=Path(config['root']);root.mkdir(parents=True,exist_ok=True);folder=Path(tempfile.mkdtemp(prefix='joern-query-',dir=root));scratch=folder/'input.cpg.bin';shutil.copyfile(cpg,scratch)
 # Edges remain obtained from the bound export by typed traversal. The native
 # selector runs on the actual CPG and is recorded separately, never AST-as-DFG.
 methods={str(adapter.entity_map.get(entity_id)):adapter.nodes.get(raw,{})};label=adapter.nodes.get(raw,{}).get('labelV')
 selector='cpg.method.id('+raw+'L)' if label=='METHOD' else 'cpg.id('+raw+'L).method'
 selector+= {'callers':'.caller','callees':'.callee'}.get(template_id,'')
 result_file=folder/'native-rows.json';script=folder/'query.sc'
 body='''@main def main(cpgFile: String, resultFile: String) = {
 importCpg(cpgFile)
 val rows = SELECTOR.take(LIMIT).map(n => ujson.Obj("id" -> n.id.toString, "labelV" -> "METHOD", "FULL_NAME" -> n.fullName, "FILENAME" -> n.filename, "LINE_NUMBER" -> n.lineNumber.getOrElse(0))).toList
 java.nio.file.Files.writeString(java.nio.file.Paths.get(resultFile), ujson.Arr.from(rows).render())
 cpg.close()
}
'''.replace('SELECTOR',selector).replace('LIMIT',str(min(max_results,max_nodes)))
 script.write_text(body);command=[str(executable),'--script',str(script),'--param','cpgFile='+str(scratch),'--param','resultFile='+str(result_file)]
 env={'PATH':inventory['JDK21']+'/bin:/usr/bin:/bin','JAVA_HOME':inventory['JDK21'],'JAVA_OPTS':'-Xmx2G','HOME':str(folder),'TMPDIR':str(folder)}
 started=time.monotonic();completed=None;failure=None
 try:completed=config['runner'](command,cwd=folder,env=env,capture_output=True,text=True,timeout=120)
 except subprocess.TimeoutExpired as exc:failure='TIMEOUT';(folder/'stdout.log').write_text(str(exc.stdout or ''));(folder/'stderr.log').write_text(str(exc.stderr or ''))
 if completed is not None:
  (folder/'stdout.log').write_text(completed.stdout);(folder/'stderr.log').write_text(completed.stderr)
  if completed.returncode:failure='CLI_EXIT_'+str(completed.returncode)
 if file_hash(cpg)!=adapter.cpg_hash:raise ValueError('Native query modified input CPG')
 rows=json.loads(result_file.read_text()) if failure is None and result_file.exists() else []
 if failure is None and not result_file.exists():failure='NATIVE_RESULT_MISSING'
 receipt={'execution_mode':'NATIVE_JOERN_QUERY','executed':True,'query_template_id':template_id,'native_selector':selector,'query_sha256':file_hash(script),'source_hash':adapter.source_hash,'cpg_hash':adapter.cpg_hash,'input_cpg_preserved':True,'scratch_initial_cpg_hash':adapter.cpg_hash,'tool_version':inventory['version'],'executable_sha256':inventory['binary_sha256'],'command':command,'exit_code':completed.returncode if completed else None,'failure':failure,'elapsed_seconds':time.monotonic()-started,'artifacts':{str(p):file_hash(p) for p in [script,folder/'stdout.log',folder/'stderr.log',result_file] if p.exists()}}
 (folder/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
 if failure:return {'status':'ERROR','nodes':[],'edges':[],'source_hash':adapter.source_hash,'cpg_hash':adapter.cpg_hash,'native_receipt':receipt,'limitations':['Execution failed; no absence or proof inferred']}
 if template_id in ('callers','callees','method_source'):
  result={'status':'PARTIAL' if len(rows)>=min(max_results,max_nodes) else 'OK' if rows else 'EMPTY','nodes':rows,'edges':[],'limitations':['Native method selector; caller nodes do not assert a data-flow edge','Result cap and static dispatch coverage remain bounded']}
 else:
  # Querying an exported PDG after a native method selector is not a native
  # PDG query; keep this operation unavailable rather than mislabeling it.
  result={'status':'PARTIAL','nodes':rows,'edges':[],'limitations':['Native anchor only; requested relation template is not implemented in native DSL','No AST adjacency is asserted as data/control flow']}
 return {**result,'native_receipt':receipt,'source_hash':adapter.source_hash,'cpg_hash':adapter.cpg_hash,'query_template_id':template_id,'execution_mode':'NATIVE_JOERN_QUERY'}
