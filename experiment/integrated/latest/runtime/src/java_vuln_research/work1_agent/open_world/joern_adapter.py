from __future__ import annotations
from pathlib import Path
from collections import deque
import hashlib, json, re, time, xml.etree.ElementTree as ET
QUERY_IDS=frozenset(("find_types","find_methods","callers","callees","field_reads","field_writes","local_dataflow","reachable_dataflow","control_structure","control_dependencies","backward_slice","forward_slice","usages_slice","type_hierarchy","method_source","query_path_explanation"))
def read_graphml(path,max_nodes=100000,max_edges=200000):
 p=Path(path)
 if p.stat().st_size>64*1024*1024:raise ValueError("CPG export size bound")
 raw=p.read_bytes()
 if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:raise ValueError("XML declarations forbidden")
 root=ET.fromstring(raw);ns={"g":"http://graphml.graphdrawing.org/xmlns"}
 keys={k.attrib['id']:k.attrib.get('attr.name',k.attrib['id']) for k in root.findall('g:key',ns)}
 def data(el):
  value={keys.get(d.attrib['key'],d.attrib['key']):d.text or '' for d in el.findall('g:data',ns)}
  for k in ('NAME','FULL_NAME','METHOD_FULL_NAME','SIGNATURE','FILENAME','TYPE_FULL_NAME','AST_PARENT_FULL_NAME'):
   if k in value:value[k]=value[k].strip()
  return value
 nodes=[{'id':n.attrib['id'],**data(n)} for n in root.findall('.//g:node',ns)]
 edges=[{'id':e.attrib.get('id'),'source':e.attrib['source'],'target':e.attrib['target'],**data(e)} for e in root.findall('.//g:edge',ns)]
 partial=len(nodes)>max_nodes or len(edges)>max_edges
 return nodes[:max_nodes],edges[:max_edges],partial
class JoernAdapter:
 """Queries a hash-bound export from actual Joern; no model Scala execution."""
 def __init__(self,nodes,edges,*,cpg_hash,source_hash,entity_map=None,partial=False):
  if not re.fullmatch(r"[a-f0-9]{64}",cpg_hash) or not re.fullmatch(r"[a-f0-9]{64}",source_hash):raise ValueError("invalid identity hash")
  self.nodes={str(n['id']):dict(n) for n in nodes};self.edges=list(edges);self.cpg_hash=cpg_hash;self.source_hash=source_hash;self.entity_map=dict(entity_map or {});self.partial=partial;self.source_root=None
 def query(self,template_id,*,entity_id=None,path=None,signature=None,max_depth=4,max_nodes=80,max_edges=160,max_results=80,timeout=5):
  if template_id not in QUERY_IDS:raise ValueError("query not allowlisted")
  for value,limit in ((max_depth,4),(max_nodes,80),(max_edges,160),(max_results,200),(timeout,30)):
   if type(value) is not int or not 1<=value<=limit:raise ValueError("invalid bound")
  if path is not None and (not isinstance(path,str) or path.startswith('/') or '..' in Path(path).parts or '\\' in path):raise ValueError("invalid source path")
  if signature is not None and (not isinstance(signature,str) or len(signature)>512 or any(c in signature for c in ('\n','\r',';','{','}'))):raise ValueError("invalid signature")
  if template_id in ('field_reads','field_writes'):
   return self._field_query(template_id,entity_id,max_depth,max_nodes,max_edges,max_results,timeout)
  selected=[];selected_edges=[];partial=self.partial;start=time.monotonic();stop='COMPLETE_BOUNDED_QUERY'
  def label(n):return n.get('labelV',n.get('LABEL',n.get('label','')))
  def edge_label(e):return e.get('labelE',e.get('LABEL',e.get('label','')))
  if template_id in ('find_types','find_methods','control_structure') and entity_id is None:
   kinds={'find_types':{'TYPE_DECL'},'find_methods':{'METHOD'},'control_structure':{'CONTROL_STRUCTURE'}}[template_id]
   selected=[n for n in self.nodes.values() if label(n) in kinds and (path is None or n.get('FILENAME')==path) and (signature is None or n.get('SIGNATURE')==signature)]
  else:
   if entity_id not in self.entity_map:raise ValueError('canonical entity not mapped to this CPG')
   raw=str(self.entity_map[entity_id]);seen={raw};frontier=deque([(raw,0)])
   mode={"callers":({'CALL','CONTAINS'},'IN'),"callees":({'CALL','CONTAINS'},'OUT'),"local_dataflow":({'REACHING_DEF'},'BOTH'),"reachable_dataflow":({'REACHING_DEF'},'OUT'),"backward_slice":({'REACHING_DEF'},'IN'),"forward_slice":({'REACHING_DEF'},'OUT'),"usages_slice":({'REF','REACHING_DEF'},'BOTH'),"control_dependencies":({'CDG'},'IN'),"control_structure":({'AST'},'BOTH'),"field_reads":({'REF'},'IN'),"field_writes":({'REF'},'IN'),"type_hierarchy":({'INHERITS_FROM','BINDS'},'BOTH'),"method_source":(set(),'OUT'),"query_path_explanation":({'CALL','REACHING_DEF','CDG','REF'},'BOTH')}[template_id]
   allowed,direction=mode
   while frontier:
    node,depth=frontier.popleft()
    if depth>=max_depth:
     if any(edge_label(e) in allowed and ((direction in ('OUT','BOTH') and e['source']==node and e['target'] not in seen) or (direction in ('IN','BOTH') and e['target']==node and e['source'] not in seen)) for e in self.edges):partial=True;stop='DEPTH_BOUND'
     continue
    for edge in self.edges:
     if time.monotonic()-start>timeout:partial=True;stop='TIMEOUT_PARTIAL';break
     if edge_label(edge) not in allowed:continue
     dst=None
     if direction in ('OUT','BOTH') and edge['source']==node:dst=edge['target']
     if direction in ('IN','BOTH') and edge['target']==node:dst=edge['source']
     if dst is None or dst not in self.nodes:continue
     if len(selected_edges)>=max_edges or (dst not in seen and len(seen)>=max_nodes):partial=True;stop='GRAPH_BOUND';continue
     if edge not in selected_edges:selected_edges.append(edge)
     if dst not in seen:seen.add(dst);frontier.append((dst,depth+1))
    if stop=='TIMEOUT_PARTIAL':break
   selected=[self.nodes[n] for n in sorted(seen) if n in self.nodes]
   if template_id in ('field_reads','field_writes'):
    # REF alone cannot distinguish read versus write. Keep unknown, never invent access mode.
    partial=True;stop='FIELD_ACCESS_DIRECTION_UNRESOLVED'
  selected=sorted(selected,key=lambda n:(n.get('FILENAME',''),n.get('LINE_NUMBER',''),str(n['id'])))
  result_limit=min(max_nodes,max_results)
  if len(selected)>result_limit:partial=True;stop='RESULT_BOUND'
  status='PARTIAL' if partial else 'OK' if selected else 'EMPTY'
  source_windows=[]
  if template_id=='method_source':
   if self.source_root is None:status='PARTIAL';stop='SOURCE_ROOT_NOT_BOUND'
   else:
    from .evidence_store import EvidenceStore
    for n in selected[:result_limit]:
     path=n.get('FILENAME');first=n.get('LINE_NUMBER');last=n.get('LINE_NUMBER_END')
     if path and first and last and 1<=int(first)<=int(last) and int(last)-int(first)<80:
      file=(self.source_root/path).resolve()
      if not file.is_relative_to(self.source_root):raise ValueError('source escape')
      lines=file.read_text().splitlines();source_windows.append({'path':path,'start_line':int(first),'end_line':int(last),'source':'\n'.join(lines[int(first)-1:int(last)]),'file_hash':hashlib.sha256(file.read_bytes()).hexdigest()})
     else:status='PARTIAL';stop='SOURCE_RANGE_REQUIRES_EXPLICIT_WINDOWS'
  return {'status':status,'source_windows':source_windows,'nodes':selected[:result_limit],'edges':selected_edges,'query_template_id':template_id,'cpg_hash':self.cpg_hash,'source_hash':self.source_hash,'stop_reason':stop,'limitations':['Exported static relations; not attacker reachability','CALL and REACHING_DEF remain distinct','FIELD REF requires assignment-source verification','Depth frontier may leave unvisited dependencies'],'elapsed_seconds':time.monotonic()-start}

 @classmethod
 def from_receipt(cls,receipt_path,source_root,entity_map=None):
  from .codeql_adapter import tree_hash,file_hash
  receipt=json.loads(Path(receipt_path).read_text());root=Path(source_root).resolve()
  if receipt['source_hash']!=tree_hash(root):raise ValueError('CPG source binding mismatch')
  if receipt.get('status')!='CPG_BUILT_EXPORTED' or file_hash(receipt['cpg_path'])!=receipt['cpg_sha256']:raise ValueError('CPG incomplete or hash changed')
  graph=Path(receipt['graphml_files'][0])
  if file_hash(graph)!=receipt['export_hash']:raise ValueError('CPG export hash mismatch')
  nodes,edges,partial=read_graphml(graph);partial=partial or receipt['parsed_files']<receipt['input_files']
  result=cls(nodes,edges,cpg_hash=receipt['cpg_sha256'],source_hash=receipt['source_hash'],entity_map=entity_map,partial=partial);result.source_root=root;result.cpg_path=receipt['cpg_path'];return result
 def __getattr__(self,name):
  if name in QUERY_IDS:return lambda **kwargs:self.query(name,**kwargs)
  raise AttributeError(name)

 def _field_query(self,template_id,entity_id,max_depth,max_nodes,max_edges,max_results,timeout):
  if entity_id not in self.entity_map:raise ValueError('canonical entity not mapped to this CPG')
  raw=str(self.entity_map[entity_id]);root=self.nodes[raw];start=time.monotonic();children={};parents={};references={}
  for e in self.edges:
   label=e.get('labelE',e.get('label',''))
   if label=='AST':children.setdefault(e['source'],[]).append(e);parents.setdefault(e['target'],[]).append(e)
   if label=='REF' and self.nodes.get(e['target'],{}).get('labelV')=='MEMBER':references.setdefault(e['source'],[]).append(e)
  scope={raw};frontier=[(raw,0)];partial=self.partial
  if root.get('labelV')=='MEMBER':scope.update(a for a,edges in references.items() if any(e['target']==raw for e in edges))
  else:
   # AST traversal stays inside this source entity; result graph bounds remain independent.
   while frontier:
    n,depth=frontier.pop()
    if depth>=max_depth:
     if children.get(n):partial=True
     continue
    for e in children.get(n,[]):
     if e['target'] not in scope:scope.add(e['target']);frontier.append((e['target'],depth+1))
    if len(scope)>10000 or time.monotonic()-start>timeout:partial=True;break
  output=[];nodes={}
  for access,refs in sorted(references.items()):
   if access not in scope:continue
   n=self.nodes[access];is_write=False;is_read=True;witness=[]
   for ast in parents.get(access,[]):
    parent=self.nodes[ast['source']];name=parent.get('NAME','');arg=int(n.get('ARGUMENT_INDEX','-1'))
    if name=='<operator>.assignment' and arg==1:is_write=True;is_read=False;witness.append(ast)
    elif (name.startswith('<operator>.assignment') or name in ('<operator>.preIncrement','<operator>.postIncrement','<operator>.preDecrement','<operator>.postDecrement')) and arg==1:is_write=True;is_read=True;witness.append(ast)
   if not (is_read if template_id=='field_reads' else is_write):continue
   for ref in refs:
    if len(output)>=min(max_edges,max_results) or len(set(nodes)|{access,ref['target']})>max_nodes:partial=True;continue
    nodes[access]=n;nodes[ref['target']]=self.nodes[ref['target']]
    output.append({'id':None,'source':access,'target':ref['target'],'labelE':'FIELD_READ' if template_id=='field_reads' else 'FIELD_WRITE','derived_from_raw_edges':[ref,*witness],'access_mode_source':'AST_ASSIGNMENT_ARGUMENT_AND_MEMBER_REF','source_tool':'JOERN','evidence_grade':'STATIC_RELATION'})
  return {'status':'PARTIAL' if partial else 'OK' if output else 'EMPTY','nodes':list(nodes.values()),'edges':output,'query_template_id':template_id,'cpg_hash':self.cpg_hash,'source_hash':self.source_hash,'stop_reason':'AST_BOUND_OR_PARTIAL_PARSE' if partial else 'COMPLETE_BOUNDED_QUERY','limitations':['Field declaration identity is not runtime object identity','Assignment/compound-write classification is source-structural; not a state-propagation proof'],'elapsed_seconds':time.monotonic()-start}
