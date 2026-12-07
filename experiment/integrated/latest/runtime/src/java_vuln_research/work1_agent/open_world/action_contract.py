"""One source of executable action contracts for prompts, queues and adapters."""
from copy import deepcopy
from pathlib import PurePosixPath
from .codeql_adapter import QUERY_IDS as CODEQL
from .joern_adapter import QUERY_IDS as JOERN
from .relation_traversal import QUERY_RELATIONS

METADATA={'gap_id','question','reason','expected_evidence','estimated_cost','priority','rationale','purpose'}
SCHEMAS={
 'read_source':({'entity_id'}, {'start_line','end_line'}),
 'read_evidence':({'evidence_id'},set()),
 'search_source':({'text'},{'max_results','path_prefix'}),
 'program_fact_query':({'query_id','seeds'},{'direction','max_depth','max_nodes','max_edges','role_constraints','lookup_scope'}),
 'codeql_generic_facts':({'query_id','path'},{'start_line','end_line','max_rows','max_depth','endpoint_constraints'}),
 'joern_query':({'template_id'},{'entity_id','path','signature','max_depth','max_nodes','max_edges','max_results','timeout','execution_mode'}),
 'read_behavior_catalog':(set(),{'offset','max_results'}),
 'deterministic_counterexample':({'entity_id','fixture_mode','arguments','expected'},set()),
}
OPERATIONS=set(SCHEMAS)
ACTION_FIELDS={'operation'}|set().union(*(required|optional for required,optional in SCHEMAS.values()))
from .query_registry import FROZEN_QUERY_IDS
FROZEN_QUERIES=set(FROZEN_QUERY_IDS)

def describe(*,provider_available=None,counterexample_available=None):
 value={'format_version':'flat-v1','operations':{op:{'required':sorted(req),'optional':sorted(opt)} for op,(req,opt) in SCHEMAS.items()},'metadata':sorted(METADATA),'query_ids':{'program_fact_query':sorted(FROZEN_QUERIES),'codeql_generic_facts':sorted(CODEQL),'joern_query':sorted(JOERN)},'bounds':{'source_lines':80,'search_results':12,'native_rows':24,'depth':4},'dependency_contract':'UNAVAILABLE: not exposed; no enabled adapter'}
 value['operations']['search_source']['value_constraints']={
  'text':{'type':'string','minLength':1,'maxLength':256,'matching':'One exact case-sensitive literal substring; no regex, OR, or multi-term query language'},
  'max_results':{'type':'integer','minimum':1,'maximum':12,'default':8},
  'path_prefix':{'type':'string','matching':'Literal prefix of repository-relative source paths; omit this optional field to search the entire snapshot. A dot is a literal dot, not a root selector. Never use an audit, evidence-store, or absolute filesystem path.'}}
 value['response_rule']='action_schema describes the host interface; return executable proposals only in actions, never echo action_schema.'
 unavailable={}
 if provider_available is False:
  unavailable.update({op:'No native/dependency provider is configured in this run.' for op in ('codeql_generic_facts','joern_query')})
 if counterexample_available is False:
  unavailable['deterministic_counterexample']='No pinned counterexample toolchain is configured in this run.'
 for op in unavailable:
  value['operations'].pop(op,None);value['query_ids'].pop(op,None)
 if unavailable:
  value['unavailable_operations']=unavailable
  value['availability_is_not_proof']=True
  value['static_alternatives']='read_source and search_source read the current snapshot; program_fact_query retrieves the existing frozen graph. Neither source observations nor missing edges prove runtime applicability or absence.'
 return value

def relative(path):
 if not isinstance(path,str) or not path or '\\' in path or ':' in path or PurePosixPath(path).is_absolute() or '..' in PurePosixPath(path).parts:raise ValueError('Repository-relative path required')

def bound(a,name,default,maximum,minimum=1):
 value=a.get(name,default)
 if type(value)is not int or not minimum<=value<=maximum:
  raise ValueError(name+' outside action contract: received '+repr(value)[:120]+' ('+type(value).__name__+
   '); required integer in ['+str(minimum)+', '+str(maximum)+']. Omit '+name+' to use default '+str(default)+'. No action executed.')

def normalize(raw,model=None,*,split_source=True,interactive=True,allow_metadata=True):
 if not isinstance(raw,dict):raise ValueError('Action must be an object')
 op=raw.get('operation')
 if op not in SCHEMAS:raise ValueError('Operation unavailable: '+str(op))
 required,optional=SCHEMAS[op];extra=set(raw)-required-optional-METADATA-{'operation'}
 if not allow_metadata and set(raw)&METADATA:raise ValueError('Invalid query action: unexpected fields '+','.join(sorted(set(raw)&METADATA)))
 if extra or required-set(raw):raise ValueError('Action fields mismatch: extra='+str(sorted(extra))+' missing='+str(sorted(required-set(raw))))
 a={k:deepcopy(v) for k,v in raw.items() if k not in METADATA}
 if 'entity_id' in a and (not isinstance(a['entity_id'],str) or model is not None and a['entity_id'] not in model.entities):raise ValueError('Unknown canonical entity')
 if 'path' in a:
  relative(a['path'])
  if model is not None and not any(e['path']==a['path'] for e in model.entities.values()):raise ValueError('Path outside current snapshot')
 if op=='read_source':
  if model is not None:
   span=model.method_span(a['entity_id']);first=span.get('documentation_start',span['start_line']);last=span['end_line']
   start=a.get('start_line',first);end=a.get('end_line',min(start+79,last))
   if type(start)is not int or type(end)is not int or not first<=start<=end<=last:raise ValueError('Source window outside canonical entity span')
   if end-start>=80:
    if not split_source:raise ValueError('Source window exceeds 80 lines')
    return [{**a,'start_line':n,'end_line':min(n+79,end)} for n in range(start,end+1,80)]
  elif 'start_line' in a and 'end_line' in a and (type(a['start_line'])is not int or type(a['end_line'])is not int or not 1<=a['start_line']<=a['end_line'] or a['end_line']-a['start_line']>=80):raise ValueError('Invalid bounded source range')
 if op=='program_fact_query':
  if a['query_id'] not in FROZEN_QUERIES:raise ValueError('Unknown frozen query ID')
  if not isinstance(a['seeds'],list) or not 1<=len(a['seeds'])<=3 or any(not isinstance(s,str) or model is not None and s not in model.entities for s in a['seeds']):raise ValueError('One to three canonical seeds required')
  if 'role_constraints' in a:
   c=a['role_constraints']
   if not isinstance(c,dict) or not c.get('required_relations'):raise ValueError('Typed endpoint constraints required')
   if model is not None and (c.get('source_hash')!=model.source_hash or c.get('graph_hash')!=model.graph_hash):raise ValueError('Frozen role snapshot mismatch')
   for r in c['required_relations']:
    if not r.get('source_endpoint_ids') or not r.get('target_endpoint_ids') or r.get('direction') not in ('IN','OUT','BOTH'):raise ValueError('Unique directed frozen endpoints required')
  if a.get('direction','BOTH') not in ('IN','OUT','BOTH'):raise ValueError('Invalid relation direction')
  for k,v,cap in [('max_depth',4,4),('max_nodes',16,80),('max_edges',8,160)]:bound(a,k,v,cap)
 if 'lookup_scope' in a:
  from .exact_frozen_endpoints import validate
  if op!='program_fact_query':raise ValueError('Exact lookup scope belongs to frozen program queries')
  validate(a,model)
 if op=='codeql_generic_facts':
  if a['query_id'] not in CODEQL:raise ValueError('Unknown CodeQL query ID')
  if a['query_id'] in ('INTERPROCEDURAL_DATAFLOW','LOCAL_DATA_DEPENDENCY'):raise ValueError('Unbound legacy flow query disabled; compile exact role endpoints')
  if a['query_id'].endswith('_ENDPOINTS'):
   c=a.get('endpoint_constraints',{})
   required={'source_id','target_id','source_hash','graph_hash','database_hash','source_owner_path','source_owner_line','target_owner_path','target_owner_line','relation_kind','direction'}
   if set(c)-{'source_entity_id','target_entity_id'}!=required or c.get('relation_kind')!='DATA_DEPENDENCY' or c.get('direction')!='OUT':raise ValueError('Complete directed endpoint constraint required')
   if any(not isinstance(c[k],str) or not c[k] for k in ('source_id','target_id','source_hash','graph_hash','database_hash')):raise ValueError('Bound hashes and native endpoints required')
   if any(type(c[k]) is not int or c[k]<1 for k in ('source_owner_line','target_owner_line')):raise ValueError('Invalid endpoint owner')
   for key in ('source_owner_path','target_owner_path'):relative(c[key])
   if model is not None:
    if c['source_hash']!=model.source_hash or c['graph_hash']!=model.graph_hash:raise ValueError('Endpoint constraint snapshot mismatch')
    from .native_endpoint import exact_endpoint
    for side in ('source','target'):
     from .evidence_strategy import producer_identity
     if c.get(side+'_entity_id'):producer_identity(model,c[side+'_entity_id'])
     c[side+'_id']=exact_endpoint(model,c[side+'_id'],c.get(side+'_entity_id'),c[side+'_owner_path'],c[side+'_owner_line'])
  bound(a,'max_rows',12,24 if interactive else 2000);bound(a,'max_depth',4,4)
  if 'start_line' in a or 'end_line' in a:
   if not all(type(a.get(k))is int for k in ('start_line','end_line')) or not 1<=a['start_line']<=a['end_line'] or a['end_line']-a['start_line']>=80:raise ValueError('Native source range requires bounded pair')
 if op=='joern_query':
  if a['template_id'] not in JOERN:raise ValueError('Unknown Joern template')
  if not any(a.get(k) for k in ('entity_id','path','signature')):raise ValueError('Joern query needs a source-bound selector')
  if a.get('execution_mode','EXPORT') not in ('EXPORT','NATIVE'):raise ValueError('Unknown Joern mode')
  for k,v,cap in [('max_depth',4,4),('max_nodes',16,80),('max_edges',8,160),('max_results',12,200),('timeout',5,30)]:bound(a,k,v,cap)
 if op=='search_source':
  if not isinstance(a['text'],str) or not 1<=len(a['text'])<=256:raise ValueError('Bounded literal required')
  bound(a,'max_results',8,12)
  if a.get('path_prefix'):relative(a['path_prefix'])
 if op=='read_behavior_catalog':bound(a,'offset',0,100000,0);bound(a,'max_results',8,12)
 if op=='deterministic_counterexample':
  if a['fixture_mode'] not in ('PURE_METHOD','SOURCE_UNIT','BASH_INTERPRETER') or not isinstance(a['arguments'],list):raise ValueError('Invalid counterexample fixture')
 return [a]
