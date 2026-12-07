from __future__ import annotations
from .entity_identity import digest
from .security_slice import SecuritySliceBuilder
from .security_relations import relation_seeds
from .hypothesis_generator import HypothesisGenerator
from .reconnaissance import reconnaissance
from .evidence_store import EvidenceStore
from .context_budget import ContextBudget
from .prompt_builder import SYSTEM_PROMPT
class OpenWorldProgramAnalysisProvider:
 OPERATIONS=frozenset(('reconnaissance','canonical_lookup','codeql_generic_facts','joern_query','read_source','security_slice','context_pack','security_relation_candidates','generate_hypotheses'))
 def __init__(self,*,source_root,graph,evidence_root,codeql=None,joern=None):
  self.source_root=source_root;self.graph=graph;self.entities={e['entity_id']:e for e in graph['entities']};self.store=EvidenceStore(evidence_root);self.codeql=codeql;self.joern=joern;self.reads={};self.slices={};self.history=[]
 def enable_dependency_contracts(self,contracts):
  if contracts.catalog['source_hash']!=self.graph['source_hash']:raise ValueError('dependency source mismatch')
  self.dependency_contracts=contracts
  self.OPERATIONS=self.OPERATIONS|{'dependency_contract'}
 def program_reference(self,record):
  return self.store.put({'evidence_grade':'STATIC_RELATION','source_hash':self.graph['source_hash'],
                         'queried_program_fact_receipt':record,'limitations':['Bounded program fact, not runtime reachability or vulnerability proof']})
 def validate_program_result(self,value):
  record=value.get('open_world_receipt');ref=value.get('program_evidence_ref')
  if not isinstance(record,dict) or record not in self.history or not isinstance(ref,dict):return None
  plain={k:v for k,v in value.items() if k not in ('open_world_receipt','program_evidence_ref')}
  if digest(plain)!=record['result_hash'] or record['source_hash']!=self.graph['source_hash']:return None
  expected=self.program_reference(record)
  return expected['evidence_id'] if expected==ref else None
 def execute(self,action):
  requested_action_hash=digest(action);resolution=None
  supplied=action.get('entity_id')
  if supplied is not None and supplied not in self.entities:
   matches=[canonical for canonical,r2 in getattr(self,'r2_entity_map',{}).items() if r2==supplied and canonical in self.entities]
   if len(matches)==1:
    resolution={'requested_entity_id':supplied,'canonical_entity_id':matches[0],'mapping_method':'EXACT_R2_SOURCE_RANGE_AND_SIGNATURE_BRIDGE','source_hash':self.graph['source_hash']}
    action={**action,'entity_id':matches[0]}
  op=action.get('operation')
  if op not in self.OPERATIONS:raise ValueError('operation not allowlisted')
  from .action_contract import SCHEMAS,normalize
  if op in SCHEMAS:
   normalize({k:v for k,v in action.items() if k!='action'},split_source=False,interactive=False)
  else:
   allowed={'action','operation','entity_id','query_id','path','max_rows','template_id','max_depth','max_nodes','max_edges','max_results','timeout','signature','seeds','question','directions','start_line','end_line','slice_id','token_budget','node_alias'}
   if any(k not in allowed for k in action):raise ValueError('unknown operation argument')
  if op=='reconnaissance':
   result=reconnaissance(self.source_root,self.graph['source_hash']);result['framework_models']=getattr(self,'framework_models',[]);result['toolchain_binding']=getattr(self,'toolchain_binding',{})
  elif op=='canonical_lookup':
   entity_id=action.get('entity_id')
   if 'node_alias' in action:
    selected=self.slices.get(action.get('slice_id'));alias=action['node_alias']
    if selected is None or type(alias)is not int or not 0<=alias<len(selected['entities']) or entity_id is not None:raise ValueError('invalid slice alias binding')
    entity_id=selected['entities'][alias]['entity_id']
   e=self.entities.get(entity_id)
   if e is None:raise ValueError('unknown canonical entity')
   result={'status':'OK','entity':e,'r2_method_id':getattr(self,'r2_entity_map',{}).get(e['entity_id']),'mappings':[m for m in self.graph.get('entity_mappings',[]) if m['entity_id']==e['entity_id']]}
  elif op=='codeql_generic_facts':
   if self.codeql is None:return {'status':'ERROR','failure':'CODEQL_UNAVAILABLE','source_hash':self.graph['source_hash']}
   options={k:action[k] for k in ('start_line','end_line','max_depth','endpoint_constraints') if k in action}
   result=self.codeql.generic_facts(action.get('query_id'),path=action.get('path'),max_rows=action.get('max_rows',200),**options).to_dict()
  elif op=='joern_query':
   if self.joern is None:return {'status':'ERROR','failure':'JOERN_UNAVAILABLE','source_hash':self.graph['source_hash']}
   args={k:action[k] for k in ('entity_id','path','signature','max_depth','max_nodes','max_edges','max_results','timeout') if k in action}
   if action.get('execution_mode')=='NATIVE':
    from .native_joern import query_native
    result=query_native(self.joern,action.get('template_id'),**args)
   else:result=self.joern.query(action.get('template_id'),**args)
  elif op=='dependency_contract':
   if not hasattr(self,'dependency_contracts'):raise ValueError('dependency contracts not enabled')
   result={'status':'OK','evidence':self.dependency_contracts.read(action.get('entity_id'))}
  elif op=='read_source':
   e=self.entities.get(action.get('entity_id'))
   if e is None:raise ValueError('unknown canonical entity')
   spans=[m['raw_entity'] for m in self.graph.get('entity_mappings',[]) if m['entity_id']==e['entity_id'] and m['mapping_status'] in ('EXACT','UNIQUE_RANGE_MATCH')]
   first=min([e['start_line']]+[x['start_line'] for x in spans]);last=max([e['end_line']]+[x['end_line'] for x in spans]);start=action.get('start_line',first);end=action.get('end_line',last)
   if type(start)is not int or type(end)is not int or start<first or end>last:raise ValueError('read outside observed entity range')
   result=self.store.source(self.source_root,path=e['path'],start_line=start,end_line=end,source_hash=self.graph['source_hash'],expected_file_hash=e['file_hash']);self.reads.setdefault(e['entity_id'],{})[result['evidence_id']]=result
  elif op=='security_slice':
   seeds=action.get('seeds',[])
   if not isinstance(seeds,list) or not 1<=len(seeds)<=3:raise ValueError('one to three seeds required')
   question=action.get('question')
   if not isinstance(question,str) or not 1<=len(question)<=1000:raise ValueError('specific bounded question required')
   s=SecuritySliceBuilder(self.graph).build(seeds,question=question,directions=action.get('directions'),max_depth=action.get('max_depth',4),max_nodes=action.get('max_nodes',80),max_edges=action.get('max_edges',160));key='slice-'+digest(s)[:24];self.slices[key]=s
   result={'status':'PARTIAL' if s['excluded'] or s['missing_critical_ids'] else 'OK','slice_id':key,'slice':s,'evidence_store_ref':self.store.put({'evidence_grade':'STATIC_RELATION','slice':s})}
  elif op=='context_pack':
   s=self.slices.get(action.get('slice_id'))
   if s is None:raise ValueError('unknown completed slice')
   proofs=[p for values in self.reads.values() for p in values.values()]
   result=ContextBudget().pack(s,proofs,system=SYSTEM_PROMPT,budget=action.get('token_budget',12000),slice_ref=self.store.put({'evidence_grade':'STATIC_RELATION','slice':s}))
  elif op=='security_relation_candidates':result={'status':'OK','seeds':relation_seeds(self.graph)[:24],'not_vulnerability_findings':True}
  elif op=='generate_hypotheses':
   refs={eid:list(values) for eid,values in self.reads.items()};h=HypothesisGenerator().generate(relation_seeds(self.graph),evidence_by_entity=refs,cwe_targets=[])
   result={'status':'OK' if h else 'EMPTY_SOURCE_EVIDENCE_REQUIRED','hypotheses':h,'cwe_targets':[],'not_candidates':True}
  if resolution is not None:result={**result,'canonical_entity_resolution':resolution}
  record={'requested_action_hash':requested_action_hash,'canonical_entity_resolution':resolution,'operation':op,'action_hash':digest(action),'result_hash':digest(result),'source_hash':self.graph['source_hash'],'provenance':'OPEN_WORLD_OPTIONAL_R2_TOOL_PROVIDER'};self.history.append(record)
  return {**result,'open_world_receipt':record,'program_evidence_ref':self.program_reference(record)}
