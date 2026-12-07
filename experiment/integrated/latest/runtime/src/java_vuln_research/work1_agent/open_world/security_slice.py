from __future__ import annotations
from collections import deque
DIRECTIONS={
 'backward_data_slice':({'DATA_DEPENDENCY'},'IN'),
 'forward_data_slice':({'DATA_DEPENDENCY'},'OUT'),
 'control_slice':({'CONTROL_DEPENDENCY'},'IN'),
 'state_slice':({'FIELD_READ','FIELD_WRITE','STATE_READ','STATE_WRITE','ASYNC_HANDOFF','REF'},'BOTH'),
 'type_dispatch_slice':({'TYPE_INHERITANCE','VIRTUAL_DISPATCH','CALL'},'BOTH'),
 'configuration_slice':({'CONFIG_AFFECTS'},'IN'),
 'counterevidence_slice':({'CONTROL_DEPENDENCY','AST'},'BOTH')}
class SecuritySliceBuilder:
 def __init__(self,graph):
  self.bad={m['entity_id'] for m in graph.get('entity_mappings',[]) if m.get('mapping_status') in ('AMBIGUOUS','UNMAPPED')}
  self.graph=graph;self.entities={e['entity_id']:e for e in graph['entities']};self.relations=graph['relations']
 def build(self,seeds,*,question,directions=None,max_depth=4,max_nodes=80,max_edges=160,critical_ids=()):
  if not question or not seeds or any(s not in self.entities for s in seeds):raise ValueError('source-bound seed and question required')
  for v,cap in ((max_depth,4),(max_nodes,80),(max_edges,160)):
   if type(v)is not int or not 1<=v<=cap:raise ValueError('invalid slice bound')
  dirs=list(directions or DIRECTIONS)
  if any(d not in DIRECTIONS for d in dirs):raise ValueError('unknown direction')
  selected=set(seeds);edges={};excluded=[];audit=[]
  if len(selected)>max_nodes or any(i not in self.entities for i in critical_ids):raise ValueError('invalid critical seeds')
  for direction in dirs:
   kinds,orient=DIRECTIONS[direction];frontier=deque((s,0) for s in sorted(selected));visited=set()
   while frontier:
    node,depth=frontier.popleft()
    if node in visited:continue
    visited.add(node)
    if node in self.bad:
     excluded.append({'entity':node,'direction':direction,'reason':'AMBIGUOUS_OR_UNMAPPED_ENDPOINT'});continue
    choices=[]
    for edge in self.relations:
     if edge['kind'] not in kinds:continue
     if any(v not in self.entities or v in self.bad for v in (edge['source'],edge['target'])):
      if node in (edge['source'],edge['target']):excluded.append({'relation':edge['relation_id'],'direction':direction,'reason':'AMBIGUOUS_OR_UNMAPPED_ENDPOINT'})
      continue
     if edge['kind']=='AST' and any(self.entities[v]['kind'] in ('TYPE','TYPE_DECL','FILE','NAMESPACE_BLOCK') for v in (edge['source'],edge['target'])):continue
     nxt=None
     if orient in ('OUT','BOTH') and edge['source']==node:nxt=edge['target']
     if orient in ('IN','BOTH') and edge['target']==node:nxt=edge['source']
     if nxt is not None:choices.append((edge,nxt))
    # Guard/control evidence first; stable IDs break ties.
    choices.sort(key=lambda x:(x[0]['kind']!='CONTROL_DEPENDENCY',x[1] not in critical_ids,x[0]['relation_id']))
    for edge,nxt in choices:
     if edge['relation_id'] in edges:continue
     if depth>=max_depth or len(edges)>=max_edges or (nxt not in selected and len(selected)>=max_nodes):
      excluded.append({'entity':nxt,'relation':edge['relation_id'],'direction':direction,'reason':'DEPTH_CAP' if depth>=max_depth else 'EDGE_CAP' if len(edges)>=max_edges else 'NODE_CAP'});continue
     selected.add(nxt);edges[edge['relation_id']]=edge;frontier.append((nxt,depth+1))
     audit.append({'seed':node,'question':question,'relation':edge['relation_id'],'direction':direction,'depth':depth+1})
  missing=[i for i in critical_ids if i not in selected]
  # Full source windows are prepared from widest tool-observed method spans.
  ranges={}
  for eid in sorted(selected):
   spans=[m['raw_entity'] for m in self.graph.get('entity_mappings',[]) if m['entity_id']==eid and m['mapping_status'] in ('EXACT','UNIQUE_RANGE_MATCH')]
   e=self.entities[eid];spans=spans or [e]
   start=min(x['start_line'] for x in spans);end=max(x['end_line'] for x in spans);key=(e['path'],e['file_hash'])
   ranges.setdefault(key,[]).append((start,end,eid))
  windows=[]
  for (path,file_hash),intervals in sorted(ranges.items()):
   merged=[]
   for start,end,eid in sorted(intervals):
    if merged and start<=merged[-1][1]+1:merged[-1][1]=max(merged[-1][1],end);merged[-1][2].append(eid)
    else:merged.append([start,end,[eid]])
   for start,end,ids in merged:
    for first in range(start,end+1,80):windows.append({'path':path,'file_hash':file_hash,'start_line':first,'end_line':min(end,first+79),'entity_ids':ids,'mandatory':bool(set(ids)&(set(seeds)|set(critical_ids)))})
  return {'source_hash':self.graph['source_hash'],'seeds':list(seeds),'entities':[self.entities[i] for i in sorted(selected)],'relations':list(edges.values()),'source_windows':windows,'missing_critical_ids':missing,'excluded':excluded,'unresolved_relations':self.graph.get('unresolved',[]),'audit':audit,'question':question,'stop_reason':'CRITICAL_EVIDENCE_GAP' if missing else 'BOUNDED_PARTIAL' if excluded else 'COMPLETE_SELECTED_DIRECTIONS','semantics':['CALL is not DATA_DEPENDENCY','Static reachability is not attacker reachability','Unobserved guards remain unknown']}
