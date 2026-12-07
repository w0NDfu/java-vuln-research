"""Load only source-bound, completed artifacts from this isolated workspace."""
from pathlib import Path
import json,re,zipfile,hashlib
from .codeql_adapter import OpenWorldCodeQLTools,tree_hash,database_core_hash,file_hash
from ..codeql.executor import CodeQLExecutor
from .joern_adapter import JoernAdapter
from .provider import OpenWorldProgramAnalysisProvider
from .framework_models import FrameworkModels

def load_provider(workspace,*,project='generic-mechanisms',graph_file='unified-fixture-v2.json',evidence_directory='loaded-provider'):
 w=Path(workspace).resolve()
 if graph_file in ('.','..') or not graph_file.endswith('.json'):raise ValueError('JSON program fact artifact required')
 if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',project) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,120}',graph_file) or not re.fullmatch(r'[A-Za-z0-9_-]{1,80}',evidence_directory):raise ValueError('invalid workspace artifact selector')
 source=(w/'repositories/source-snapshots'/project).resolve();graph_path=(w/'analysis/unified-program-facts'/graph_file).resolve()
 if not source.is_relative_to(w) or not graph_path.is_relative_to(w):raise ValueError('source/graph escapes workspace')
 graph=json.loads(graph_path.read_text());sha=tree_hash(source)
 if sha!=graph['source_hash']:raise ValueError('program graph source binding mismatch')
 r=w/'worktree/open-world/runtime';db=w/'analysis/codeql-databases'/project/sha
 binding=json.loads((db/'open-world-binding.json').read_text())
 if binding['source_hash']!=sha or file_hash(db/'codeql-database.yml')!=binding['database_metadata_hash']:raise ValueError('CodeQL source/metadata binding mismatch')
 if binding.get('database_hash_basis')!='CORE_EXCLUDING_MUTABLE_QUERY_CACHE' or database_core_hash(db)!=binding['database_hash']:raise ValueError('CodeQL immutable core binding unavailable or changed')
 cli=json.loads((w/'toolchain/inventory/codeql.json').read_text())
 if file_hash(cli['executable'])!=cli['sha256']:raise ValueError('CodeQL executable changed')
 executor=CodeQLExecutor(cli['executable'],artifact_root=w/'analysis/evidence'/evidence_directory/'codeql',timeout_seconds=120,threads=2)
 codeql=OpenWorldCodeQLTools(executor,r/'codeql/open_world',source,db,binding)
 receipt=w/'analysis/joern-cpg'/project/sha/'build-receipt.json'
 maps={m['entity_id']:m['raw_id'] for m in graph['entity_mappings'] if m['tool']=='JOERN' and m['mapping_status'] in ('EXACT','UNIQUE_RANGE_MATCH')}
 joern=JoernAdapter.from_receipt(receipt,source,maps)
 inventory=w/'toolchain/inventory/joern.json'
 if inventory.exists():
  from runtime_guard import isolated_native_run
  joern.native_config={'inventory':json.loads(inventory.read_text()),'root':w/'analysis/evidence'/evidence_directory/'joern','runner':lambda command,**kw:isolated_native_run(command,root=w.parent,**kw)}
 registry=json.loads((r/'codeql/open_world/models/registry.json').read_text())['models'];models=FrameworkModels(registry);java=json.loads((w/'toolchain/inventory/java.json').read_text())
 observed={m['artifact'] for m in registry if any(e['kind']=='CALL' and e['qualified_name'].startswith(m['artifact']+'.') for e in graph['entities'])}
 admitted=models.defaults(observed_artifacts=observed,version=java['version']);admitted=[m for m in admitted if m['source_hash']==sha]
 for model in admitted:
  evidence=model['evidence_source'];archive=Path(evidence['archive']).resolve()
  if not archive.is_relative_to(w):raise ValueError('framework evidence escapes workspace')
  with zipfile.ZipFile(archive) as z:
   if hashlib.sha256(z.read(evidence['member'])).hexdigest()!=evidence['sha256']:raise ValueError('framework contract evidence changed')
 provider=OpenWorldProgramAnalysisProvider(source_root=source,graph=graph,evidence_root=w/'analysis/evidence'/evidence_directory/'source',codeql=codeql,joern=joern)
 provider.framework_models=admitted;provider.toolchain_binding={'source_hash':sha,'graph_hash':file_hash(graph_path),'database_core_hash':binding['database_hash'],'cpg_hash':joern.cpg_hash,'model_hashes':[m['model_hash'] for m in admitted]}
 return provider
