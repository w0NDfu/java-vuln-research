from __future__ import annotations
import json,hashlib
class EvidenceBudgetInsufficient(ValueError):pass
class ContextBudget:
 def __init__(self,encoding='o200k_base'):
  import tiktoken
  self.encoding=tiktoken.get_encoding(encoding);self.tokenizer='tiktoken';self.version=tiktoken.__version__;self.encoding_name=encoding
 def serialize(self,body):return json.dumps(body,sort_keys=True,separators=(',',':'),ensure_ascii=False)
 def count(self,body):return len(self.encoding.encode(self.serialize(body)))
 def body(self,pack,system,tools=()):return {'model':'gpt-6.1-luna','messages':[{'role':'system','content':system},{'role':'user','content':self.serialize(pack)}],'tools':list(tools),'temperature':0,'max_tokens':8192}
 def pack(self,slice_,proofs,*,system,budget=12000,tools=(),full_proofs=None,slice_ref=None):
  if type(budget)is not int or budget<100:raise ValueError('invalid token budget')
  unique={p['evidence_id']:p for p in proofs}
  wanted=[]
  for w in slice_['source_windows']:
   match=[p['evidence_id'] for p in unique.values() if all(p[k]==w[k] for k in ('path','start_line','end_line','file_hash'))]
   if not match:raise EvidenceBudgetInsufficient('Source window absent; do not summarize away code')
   if w['mandatory']:wanted.extend(match)
  mandatory=set(wanted)
  if slice_ref is None or not slice_ref.get('evidence_id') or not slice_ref.get('evidence_id','').startswith('evidence-'):raise ValueError('immutable complete slice reference required')
  entity_ids=[e['entity_id'] for e in slice_['entities']];alias={v:i for i,v in enumerate(entity_ids)}
  provenance=[];pindex={}
  kinds=sorted({r['kind'] for r in slice_['relations'] if r['kind']!='AST'})
  edges=[]
  for r in slice_['relations']:
   prov={k:r[k] for k in ('source_tool','query_id','artifact_hash','evidence_grade','limitations')};key=self.serialize(prov)
   if key not in pindex:pindex[key]=len(provenance);provenance.append(prov)
   if r['kind']!='AST':edges.append([alias[r['source']],alias[r['target']],kinds.index(r['kind']),pindex[key]])
  files=sorted({e['path'] for e in slice_['entities']});node_kinds=sorted({e['kind'] for e in slice_['entities']})
  same_provenance=len(provenance)==1
  if same_provenance:edges=[e[:3] for e in edges]
  same_file=len(files)==1
  node_rows=[[e['start_line'],e['start_column'],node_kinds.index(e['kind'])] if same_file else [files.index(e['path']),e['start_line'],e['start_column'],node_kinds.index(e['kind'])] for e in slice_['entities']]
  summary={'source_hash':slice_['source_hash'],'files':files,'node_kinds':node_kinds,'node_alias':'array_index','default_file_index':0 if same_file else None,'node_columns':([] if same_file else ['file_index'])+['line','column','kind_index'],'nodes':node_rows,'edge_columns':['source_alias','target_alias','kind_index']+([] if same_provenance else ['provenance_index']),'default_provenance_index':0 if same_provenance else None,'kinds':kinds,'edges':edges,'archived_ast_edges':sum(r['kind']=='AST' for r in slice_['relations']),'unresolved_count':len(slice_['unresolved_relations']),'excluded_count':len(slice_['excluded']),'semantics':slice_['semantics']}
  # Group adjacency by the exact relation kind/provenance; branch outcomes remain separate.
  grouped={}
  for edge in edges:
   src,dst,kind=edge[:3];prov=0 if same_provenance else edge[3]
   grouped.setdefault((kind,prov),{}).setdefault(src,[]).append(dst)
  summary['edge_groups']=[[kind,prov,[[src,targets] for src,targets in adjacency.items()]] for (kind,prov),adjacency in grouped.items()]
  summary['edge_group_columns']=['kind','provenance','adjacency']
  summary.pop('edges');summary.pop('edge_columns');summary.pop('default_provenance_index')
  columns=summary['node_columns'];summary['nodes']={name:[row[i] for row in node_rows] for i,name in enumerate(columns)}
  summary['node_alias']='column_array_index'
  summary.pop('node_columns')
  if not slice_['excluded']:summary.pop('excluded_count')
  bases=[];base_ids={};provenance_rows=[]
  for record in provenance:
   base={k:record[k] for k in ('source_tool','artifact_hash','evidence_grade')};key=self.serialize(base)
   if key not in base_ids:base_ids[key]=len(bases);bases.append(base)
   provenance_rows.append([base_ids[key],record['query_id'],record['limitations']])
  common_limits={}
  for base_index in range(len(bases)):
   records=[row for row in provenance_rows if row[0]==base_index]
   if len(records)>1:
    common=[v for v in records[0][2] if all(v in row[2] for row in records)]
    if common:
     common_limits[str(base_index)]=common
     for row in records:row[2]=[v for v in row[2] if v not in common]
  provenance={'artifact_columns':['tool','sha256','grade'],'artifact_bases':[[b['source_tool'],b['artifact_hash'],b['evidence_grade']] for b in bases],'common_limitations':common_limits,'record_columns':['artifact_index','query_id','limitations'],'records':provenance_rows}
  def source_projection(p):return {k:p[k] for k in ('evidence_id','evidence_grade','path','start_line','end_line','source','file_hash') if k in p}
  archive_ref={'evidence_id':slice_ref['evidence_id']}
  def build(selected):
   return {'L0_GRAPH_SUMMARY':summary,'L1_SOURCE_EVIDENCE':[source_projection(unique[k]) for k in selected],'L2_PROVENANCE_INDEX':provenance,'L3_EVIDENCE_STORE_LINKS':{'complete_slice':archive_ref},'question':slice_['question'],'unknowns':slice_['missing_critical_ids'],'coverage_stop':slice_['stop_reason']}
  selected=sorted(mandatory);pack=build(selected)
  if self.count(self.body(pack,system,tools))>budget:raise EvidenceBudgetInsufficient('Mandatory source/control/provenance exceeds budget; expand budget or retain unknown')
  for key in sorted(unique):
   if key in mandatory:continue
   trial=build([*selected,key])
   if self.count(self.body(trial,system,tools))<=budget:selected.append(key);pack=trial
  if set(selected)!=set(unique):raise EvidenceBudgetInsufficient('Selected slice evidence would be omitted; narrow slice explicitly before packing')
  body=self.body(pack,system,tools);tokens=self.count(body);baseline=None
  if full_proofs is not None:
   full={**pack,'L1_SOURCE_EVIDENCE':[source_projection(p) for p in {p['evidence_id']:p for p in full_proofs}.values()]};baseline=self.count(self.body(full,system,tools))
  metrics={'serialized_request_tokens':tokens,'full_context_serialized_request_tokens':baseline,'reduction_ratio':(1-tokens/baseline) if baseline else None,'critical_evidence_retention':1.0,'guard_counterevidence_retention':'ALL_SUPPLIED_SLICE_SOURCE_RETAINED','unresolved_relations_retained':len(slice_['unresolved_relations']),'excluded_entities_edges':slice_['excluded'],'tokenizer':self.tokenizer,'tokenizer_version':self.version,'encoding':self.encoding_name,'provider_prompt_usage':'NOT_MEASURED_NO_REQUEST','request_sha256':hashlib.sha256(self.serialize(body).encode()).hexdigest(),'note':'Offline tokenization of complete final serialized body; provider framing/tokenizer may differ'}
  return {'context_pack':pack,'request_body':body,'metrics':metrics,'evidence_archive_ref':slice_ref}
