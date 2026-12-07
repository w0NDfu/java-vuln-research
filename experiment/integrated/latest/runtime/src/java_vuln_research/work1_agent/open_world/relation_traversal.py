"""Bounded relation traversal over frozen exports, never a native query."""
from collections import defaultdict,deque
from .entity_identity import digest

QUERY_RELATIONS={
 'CALL_RELATIONS':({'CALL','VIRTUAL_DISPATCH'},'BOTH'),
 'FIELD_READ_WRITE':({'FIELD_READ','FIELD_WRITE','STATE_READ','STATE_WRITE'},'BOTH'),
 'LOCAL_DATA_DEPENDENCY':({'DATA_DEPENDENCY'},'IN'),
 'INTERPROCEDURAL_DATAFLOW':({'DATA_DEPENDENCY'},'BOTH'),
 'CONTROL_DEPENDENCY':({'CONTROL_DEPENDENCY'},'IN'),
 'CONTROL_BRANCHES':({'CONTROL_DEPENDENCY'},'BOTH'),
 'PROJECT_TYPES':({'TYPE_INHERITANCE','VIRTUAL_DISPATCH'},'BOTH'),
 'EXTERNAL_EFFECTS':({'EXTERNAL_EFFECT'},'OUT'),
 'ASYNC_RELATIONS':({'ASYNC_HANDOFF'},'BOTH'),
 'CONFIGURATION_FACTS':({'CONFIG_AFFECTS'},'IN'),
 'EXCEPTION_AND_FALLBACK':({'CONTROL_DEPENDENCY','CFG'},'BOTH'),
 'PROJECT_METHODS':({'CALL'},'BOTH'),
 'PARAMETER_FACTS':({'DATA_DEPENDENCY'},'IN'),
 'ANNOTATION_AND_FRAMEWORK_FACTS':({'ANNOTATES','AUTHORITY_CHECK','FRAMEWORK_BINDING'},'BOTH'),
 'PERSISTENCE_RELATIONS':({'PERSISTENCE','STATE_READ','STATE_WRITE'},'BOTH')}

class RelationTraversal:
    def __init__(self,graph):
        self.graph=graph;self.entities={e['entity_id']:e for e in graph['entities']}
        self.out=defaultdict(list);self.inc=defaultdict(list);self.ast=defaultdict(list);self.bad=set()
        for m in graph.get('entity_mappings',[]):
            if m.get('mapping_status') in ('AMBIGUOUS','UNMAPPED'):self.bad.add(m['entity_id'])
        for edge in graph['relations']:
            self.out[edge['source']].append(edge);self.inc[edge['target']].append(edge)
            if edge['kind']=='AST':self.ast[edge['source']].append(edge)

    def traverse(self,seeds,query_id,*,direction=None,max_depth=4,max_nodes=80,max_edges=160):
        if query_id not in QUERY_RELATIONS:raise ValueError('query unsupported')
        kinds,default=QUERY_RELATIONS[query_id];orient=direction or default
        if orient not in ('IN','OUT','BOTH'):raise ValueError('invalid direction')
        if not seeds or len(set(seeds))>max_nodes or any(s not in self.entities for s in seeds):raise ValueError('invalid traversal seeds')
        for value,cap in [(max_depth,4),(max_nodes,80),(max_edges,160)]:
            if type(value)is not int or not 1<=value<=cap:raise ValueError('invalid traversal cap')
        cuts=[];audit=[];selected=set(seeds);edges={};depths={s:0 for s in seeds}
        # AST is only used to locate local semantic anchors. It consumes neither
        # semantic hop depth nor proof of data propagation; both are audited.
        anchors=set(seeds);q=deque(seeds);local_seen=set(seeds)
        while q:
            node=q.popleft()
            if node in self.bad:cuts.append({'entity':node,'reason':'AMBIGUOUS_OR_UNMAPPED_ANCHOR'});continue
            for edge in self.ast[node]:
                nxt=edge['target']
                if edge.get('source_hash')!=self.graph['source_hash']:raise ValueError('stale graph AST anchor')
                if nxt in local_seen:continue
                if len(local_seen)>=2000:cuts.append({'entity':nxt,'reason':'AST_ANCHOR_CAP'});continue
                local_seen.add(nxt)
                if nxt not in self.entities:cuts.append({'entity':nxt,'reason':'UNMAPPED_ENDPOINT'});continue
                if nxt in self.bad:cuts.append({'entity':nxt,'reason':'AMBIGUOUS_OR_UNMAPPED_ANCHOR'});continue
                q.append(nxt)
                if any(e['kind'] in kinds for e in self.out[nxt]+self.inc[nxt]):anchors.add(nxt)
        candidates=sorted(anchors-set(seeds))
        for node in candidates:
            if len(selected)>=max_nodes:cuts.append({'entity':node,'reason':'NODE_CAP'});continue
            selected.add(node);depths[node]=0
        frontier=deque((s,0) for s in sorted(selected));expanded=set()
        while frontier:
            node,depth=frontier.popleft()
            if node in expanded:continue
            expanded.add(node)
            if node in self.bad:cuts.append({'entity':node,'reason':'AMBIGUOUS_OR_UNMAPPED_ENDPOINT'});continue
            # On entering a callee, discover its local relation endpoints at
            # this semantic depth. AST navigation never counts as a data hop.
            if self.entities[node].get('kind') in ('METHOD','CONSTRUCTOR') and node not in local_seen:
                aq=deque([node]);local_seen.add(node)
                while aq:
                    parent=aq.popleft()
                    for ast in self.ast[parent]:
                        nxt=ast['target']
                        if ast.get('source_hash')!=self.graph['source_hash']:raise ValueError('stale graph AST anchor')
                        if nxt in local_seen:continue
                        if len(local_seen)>=2000:cuts.append({'entity':nxt,'reason':'AST_ANCHOR_CAP'});continue
                        local_seen.add(nxt)
                        if nxt not in self.entities or nxt in self.bad:cuts.append({'entity':nxt,'reason':'UNMAPPED_OR_AMBIGUOUS_CALLEE_ANCHOR'});continue
                        aq.append(nxt)
                        if any(e['kind'] in kinds for e in self.out[nxt]+self.inc[nxt]):
                            if nxt not in selected and len(selected)>=max_nodes:cuts.append({'entity':nxt,'reason':'NODE_CAP'});continue
                            selected.add(nxt);depths.setdefault(nxt,depth);frontier.append((nxt,depth))
            choices=[]
            if orient in ('OUT','BOTH'):choices.extend((e,e['target'],'OUT') for e in self.out[node] if e['kind'] in kinds)
            if orient in ('IN','BOTH'):choices.extend((e,e['source'],'IN') for e in self.inc[node] if e['kind'] in kinds)
            for edge,nxt,actual in sorted(choices,key=lambda x:(x[0]['relation_id'],x[2])):
                rid=edge['relation_id']
                if rid in edges:continue
                if edge.get('source_hash')!=self.graph['source_hash']:raise ValueError('stale graph relation')
                if edge.get('evidence_grade') not in ('STATIC_RELATION','FRAMEWORK_MODELLED'):cuts.append({'relation':rid,'reason':'UNVERIFIED_RELATION'});continue
                reason=('UNMAPPED_ENDPOINT' if nxt not in self.entities else 'AMBIGUOUS_OR_UNMAPPED_ENDPOINT' if nxt in self.bad else 'DEPTH_CAP' if depth>=max_depth else 'EDGE_CAP' if len(edges)>=max_edges else 'NODE_CAP' if nxt not in selected and len(selected)>=max_nodes else None)
                if reason:cuts.append({'entity':nxt,'relation':rid,'reason':reason});continue
                edges[rid]=edge;selected.add(nxt);depths.setdefault(nxt,depth+1);frontier.append((nxt,depth+1))
                audit.append({'from':node,'to':nxt,'relation_id':rid,'kind':edge['kind'],'direction':actual,'depth':depth+1})
        return {'entities':[self.entities[e] for e in sorted(selected)],'relations':list(edges.values()),
            'visited_nodes':sorted(expanded),'node_depths':depths,'audit':audit,'excluded':cuts,
            'direction':orient,'relation_kinds':sorted(kinds),'query_hash':digest([query_id,sorted(kinds),orient,'relation-traversal-v1']),
            'ast_anchor_lookup':{'visited_count':len(local_seen),'semantic_anchor_count':len(anchors),'not_dataflow_depth':True},
            'partial_reasons':sorted({c['reason'] for c in cuts}),
            'status':'PARTIAL' if cuts else 'OK' if edges else 'EMPTY'}
