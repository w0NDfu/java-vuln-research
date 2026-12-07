"""Whole-program observations, not one security hypothesis per API/CFG edge."""
from collections import defaultdict
from copy import deepcopy
from .standalone_common import digest
from .effect_inventory import SecurityEffectInventory,walk,text,enclosing
from .mechanism_inventory import PATH_MODELS,BINDINGS

class ProgramFactIndex:
    def __init__(self,model,vault):
        self.model=model;self.vault=vault;self.facts={};self.by_owner=defaultdict(list);self.methods={};self.source_cache={};self.aliases={};self.records=[];self.registered_native_evidence_ids=[]
    def canonical(self,identity):return self.aliases.get(identity,identity)
    def source(self,identity,line=None):
        e=self.model.entities[identity];span=self.model.method_span(identity)
        first=span['documentation_start'] if line is None else span['start_line']+max(0,(line-span['start_line'])//80)*80
        last=min(first+79,span['end_line']);key=(identity,first,last)
        if key not in self.source_cache:
            record=self.model.source(identity,first,last);record['kind']='SOURCE';self.source_cache[key]=self.vault.commit(record)
        return self.source_cache[key]
    def add(self,owner,kind,value,refs,origin,location=None,**extra):
        identity='fact-'+digest([self.model.source_hash,owner,kind,value,location])[:32]
        fact={'fact_id':identity,'owner_id':owner,'kind':kind,'value':value,'source_hash':self.model.source_hash,'evidence_refs':list(refs),'origin':origin,'status':'PROPOSED_UNVERIFIED' if origin=='MODEL_INFERENCE' else 'OBSERVED_PARTIAL',**extra}
        if location:fact['source_location']=location
        if identity not in self.facts:self.facts[identity]=fact;self.by_owner[owner].append(identity)
        return identity
    def build(self):
        from tree_sitter import Parser,Language
        import tree_sitter_java
        groups=defaultdict(list)
        for identity,e in self.model.entities.items():
            if e['kind'] in ('METHOD','CONSTRUCTOR'):
                span=self.model.method_span(identity);groups[(e['path'],span.get('ast_fingerprint',identity))].append(identity)
        for ids in groups.values():
            canonical=min(ids,key=lambda i:(self.model.mapping(i)!='EXACT',i))
            for identity in ids:self.aliases[identity]=canonical
            self.methods[canonical]={**self.model.entities[canonical],'aliases':ids}
        self.entity_owners={identity:self.canonical(self.model.owner(e)) for identity,e in self.model.entities.items()}
        parser=Parser(Language(tree_sitter_java.language()));trees={}
        for identity,e in self.methods.items():
            path=e['path']
            if path not in trees:
                data=(self.model.root/path).read_bytes();trees[path]=(data,parser.parse(data).root_node)
            data,root=trees[path];span=self.model.method_span(identity)
            import hashlib
            nodes=[n for n in walk(root) if n.type in ('method_declaration','constructor_declaration') and n.start_point.row+1==span['start_line'] and n.end_point.row+1==span['end_line'] and (not span.get('ast_fingerprint') or hashlib.sha256(data[n.start_byte:n.end_byte]).hexdigest()==span['ast_fingerprint'])]
            if len(nodes)!=1:continue
            method=nodes[0];self.source(identity)
            for node in walk(method):
                kind=None;value={};name=node.type
                if name in ('formal_parameter','spread_parameter'):kind='INPUT_PARAMETER';value={'declaration':text(node,data),'origin':'UNKNOWN','authority':'UNKNOWN'}
                elif name=='variable_declarator':kind='LOCAL_VALUE_BINDING';value={'declaration':text(node,data),'propagation':'NOT_PROVEN_BY_SYNTAX'}
                elif name=='method_invocation':
                    args=node.child_by_field_name('arguments');kind='CALL_OBSERVATION';value={'expression':text(node,data),'method_name':text(node.child_by_field_name('name'),data),'arguments':[{'position':i,'expression':text(a,data),'role':'UNKNOWN'} for i,a in enumerate(args.named_children if args else [])],'dispatch':'UNRESOLVED_UNLESS_NATIVE_RELATION','caller_entity':identity,'receiver':text(node.child_by_field_name('object'),data),'callee_entity':None,'api_signature':None,'relation_ids':[]}
                elif name in ('assignment_expression','update_expression'):kind='STATE_TRANSITION';value={'expression':text(node,data),'atomicity':'UNKNOWN','storage_binding':'SOURCE_SYNTAX_ONLY'}
                elif name in ('binary_expression','unary_expression','cast_expression'):kind='DATA_TRANSFORMATION';value={'expression':text(node,data),'semantics':'SOURCE_SYNTAX_ONLY'}
                elif name in ('if_statement','switch_expression','switch_statement','while_statement','for_statement'):kind='CONTROL_FLOW_STRUCTURE';value={'condition':text(node.child_by_field_name('condition'),data),'decision_consequences':'REQUIRE_REVIEW'}
                elif name in ('catch_clause','finally_clause','throw_statement','try_statement'):kind='ERROR_HANDLING';value={'syntax':name,'fail_open_or_closed':'UNKNOWN'}
                elif name=='return_statement':kind='RETURN_VALUE';value={'expression':text(node,data),'contract':'UNKNOWN'}
                elif name in ('marker_annotation','annotation'):
                    short=text(node.child_by_field_name('name'),data);imports=[text(n,data).replace('import ','').strip().rstrip(';') for n in root.named_children if n.type=='import_declaration']
                    qualified=short if '.' in short else next((i for i in imports if i.rsplit('.',1)[-1]==short),short)
                    kind='CONFIGURATION_BINDING' if qualified in BINDINGS else 'EXECUTION_BOUNDARY_OBSERVATION';value={'annotation':qualified,'authority':'UNKNOWN','framework_version':'UNKNOWN'}
                if kind:
                    ref=self.source(identity,node.start_point.row+1);p=self.vault.get(ref);last=min(node.end_point.row+1,p['end_line'])
                    location={'path':path,'start_line':node.start_point.row+1,'end_line':last,'file_hash':e['file_hash']}
                    if node.end_point.row+1>last:value={'source_fragment_partial':True,'observed_fragment_evidence_id':ref,'syntax':name,'unobserved_values':'UNKNOWN'}
                    self.add(identity,kind,value,[ref],'SOURCE_SYNTAX_OBSERVATION',location)
        for site in SecurityEffectInventory(self.model.root,self.model.graph,self.model.binding).build():
            e=self.model.entities[site['entity_id']];owner=self.entity_owners[e['entity_id']]
            if owner not in self.methods:continue
            ref=self.source(owner,e['start_line']);semantic=site['semantics']
            self.add(owner,'EXTERNAL_EFFECT',{'categories':site['categories'],'signature':site['signature'],'semantics':semantic,'operation_phase':site['operation_phase'],'process_started':site['process_started']},[ref],'SOURCE_SYNTAX_OBSERVATION',site['source_location'] if 'source_location' in site else {k:e[k] for k in ('path','start_line','end_line','file_hash')})
        for entity,e in self.model.entities.items():
            if e['kind']!='CALL' or '.' not in e.get('qualified_name',''):continue
            api,name=e['qualified_name'].rsplit('.',1);operation=PATH_MODELS.get((api,name));owner=self.entity_owners[entity]
            if operation and owner in self.methods:self.add(owner,'DATA_TRANSFORMATION',{'operation':operation,'signature':e.get('signature'),'entity_id':entity,'filesystem_platform_semantics':'UNKNOWN'},[self.source(owner,e['start_line'])],'SOURCE_SYNTAX_OBSERVATION',{k:e[k] for k in ('path','start_line','end_line','file_hash')})
        relations=self.model.graph['relations']
        for offset in range(0,len(relations),32):
            rows=relations[offset:offset+32];ends={x for r in rows for x in (r['source'],r['target'])}
            ref=self.vault.commit({'kind':'PROGRAM_QUERY','source_hash':self.model.source_hash,'query_id':'PROGRAM_FACT_INDEX','execution_mode':'FROZEN_UNIFIED_EXPORT_LOOKUP','status':'OK','graph_hash':self.model.graph_hash,'entities':[self.model.entities[i] for i in sorted(ends) if i in self.model.entities],'relations':rows,'limitations':['Native static observations; no runtime/attacker proof']})
            for relation in rows:
                e=self.model.entities.get(relation['source'])
                if not e:continue
                owner=self.entity_owners[e['entity_id']];kind=relation['kind']
                dimension='CONTROL_FLOW_STRUCTURE' if kind in ('CFG','CONTROL_DEPENDENCY') else 'STATE_TRANSITION' if kind in ('FIELD_READ','FIELD_WRITE','STATE_READ','STATE_WRITE') else 'ASYNC_AND_CONCURRENCY' if kind=='ASYNC_HANDOFF' else 'NATIVE_RELATION'
                self.add(owner,dimension,{'relation':relation},[ref],'FRAMEWORK_MODELLED' if relation.get('evidence_grade')=='FRAMEWORK_MODELLED' else 'NATIVE_STATIC_RELATION',relation.get('location') or relation.get('source_location'))
        for fact in self.facts.values():
            if fact['kind']!='CALL_OBSERVATION':continue
            loc=fact['source_location'];calls=[e for e in self.model.entities.values() if e['kind']=='CALL' and e['path']==loc['path'] and e['start_line']==loc['start_line'] and e.get('qualified_name','').rsplit('.',1)[-1]==fact['value'].get('method_name')]
            if len(calls)!=1:continue
            call=calls[0];edges=[r for r in relations if r['kind']=='CALL' and r['source']==call['entity_id']]
            fact['value'].update(call_entity=call['entity_id'],api_signature=call.get('signature'),relation_ids=[r['relation_id'] for r in edges])
            targets={r['target'] for r in edges}
            if len(targets)==1:fact['value'].update(callee_entity=next(iter(targets)),dispatch='NATIVE_STATIC_RELATION')
        # Keep the sealed Native producer as the evidence source. Never copy its
        # edges into a synthetic FROZEN_UNIFIED_EXPORT_LOOKUP record.
        registry=getattr(self.model,'native_relation_registry',None)
        self.registered_native_evidence_ids=[]
        if registry is not None:
            verified=self.model.proof_relations()
            base_ids={r['relation_id'] for r in self.model.graph['relations']}
            for identity in sorted(list(self.vault.records)):
                if self.vault.records[identity].get('execution_mode')!='NATIVE_CODEQL_QUERY':continue
                record=self.vault.get(identity)
                if record.get('execution_mode')!='NATIVE_CODEQL_QUERY' or record.get('status') not in ('OK','PARTIAL') or not registry.contains_evidence(identity,record):continue
                self.registered_native_evidence_ids.append(identity)
                for edge in record.get('relations',[]):
                    if edge['relation_id'] in base_ids or verified.get(edge['relation_id'])!=edge:continue
                    owner=self.entity_owners.get(edge['source'])
                    if owner not in self.methods:continue
                    self.add(owner,'NATIVE_RELATION',{'relation':deepcopy(edge)},[identity],'NATIVE_STATIC_RELATION',edge.get('source_location'))
        self.records=list(self.facts.values());return self
    def to_dict(self):return {'source_hash':self.model.source_hash,'methods':self.methods,'facts':self.records,'all_methods_indexed':True,'security_tasks_created':0,'classification_prior':None,'registered_native_evidence_ids':self.registered_native_evidence_ids}
    def query_sites(self):
        sites=[]
        for f in self.records:
            value=f['value']
            if value.get('operation') in PATH_MODELS.values():sites.append({'owner_id':f['owner_id'],'entity_id':value['entity_id'],'security_property':'PATH_TRANSFORMATION','semantics':value})
            if f['kind']=='EXTERNAL_EFFECT':sites.append({'owner_id':f['owner_id'],'entity_id':f['owner_id'],'security_property':'SHELL_ARGUMENT_INTERPRETATION' if value['semantics'].get('explicit_shell') else 'PROCESS_CREATE','semantics':value})
        return sites

    def resolve_evidence_role(self,behavior,role_spec):
        from .evidence_role_binding import resolve_evidence_role
        return resolve_evidence_role(self,behavior,role_spec)
    def compile_evidence_plan(self,behavior,plan,invariant_id=None):
        from .evidence_role_binding import compile_evidence_plan
        return compile_evidence_plan(self,behavior,plan,invariant_id)
    def relation_discovery(self,behavior,invariant=None):
        ids=set(behavior.get('archived_fact_ids',[]));facts=[self.facts[i] for i in ids if i in self.facts]
        edges=behavior.get('static_composition_relations',[]);kinds={r['kind'] for r in edges}
        families={'BOUNDARY_TO_EFFECT':({'INPUT_PARAMETER','CONFIGURATION_BINDING','EXTERNAL_EFFECT'},{'DATA_DEPENDENCY'}),
          'AUTHORITY_TO_OPERATION':({'CONTROL_FLOW_STRUCTURE','STATE_TRANSITION','EXTERNAL_EFFECT'},{'CONTROL_DEPENDENCY','CFG'}),
          'STATE_TRANSITION':({'STATE_TRANSITION'},{'FIELD_READ','FIELD_WRITE'}),
          'INTERPRETER_PARSER':({'CALL_OBSERVATION','EXTERNAL_EFFECT'},{'DATA_DEPENDENCY'}),
          'PATH_RESOURCE_SCOPE':({'DATA_TRANSFORMATION','RETURN_VALUE','EXTERNAL_EFFECT'},{'DATA_DEPENDENCY'}),
          'LIFECYCLE_EXCEPTION':({'ERROR_HANDLING','EXTERNAL_EFFECT'},{'CFG'})}
        result=[]
        producer_edges=self.model.proof_relations()
        for family,(types,required) in families.items():
            selected=[f for f in facts if f['kind'] in types]
            # Directed typed sequences are navigation/evidence candidates only.
            # CONTROL and CALL are never traversed as DATA_DEPENDENCY edges.
            from collections import deque
            adjacency=defaultdict(list)
            for edge in edges:
                if edge['kind'] in required:adjacency[edge['source']].append(edge)
            paths=[]
            for start in sorted(adjacency)[:8]:
                queue=deque([(start,[],{start})])
                while queue and len(paths)<3:
                    node,path,seen=queue.popleft()
                    if len(path)>=4:continue
                    for edge in sorted(adjacency[node],key=lambda e:e['relation_id']):
                        target=edge['target']
                        if target in seen:continue
                        sequence=path+[edge['relation_id']];paths.append({'start_entity':start,'end_entity':target,'relation_ids':sequence,'relation_kinds':[next(e['kind'] for e in edges if e['relation_id']==rid) for rid in sequence],'context_feasibility':'UNKNOWN'})
                        queue.append((target,sequence,seen|{target}))
                        if len(paths)>=3:break
                if len(paths)>=3:break
            matched=[r for r in edges if r['kind'] in required and r['relation_id'] in producer_edges and r.get('artifact_hash') and all(r.get(k)==producer_edges[r['relation_id']].get(k) for k in ('source','target','kind','source_hash','artifact_hash'))]
            result.append({'anomaly_id':'anomaly-'+digest([self.model.source_hash,behavior['behavior_id'],family,invariant.get('invariant_id') if invariant else None])[:32],
                'family':family,'status':'QUERY_TARGET','pattern_scope':'Producer-bound typed tuple observed, not a feasible boundary-to-effect path','fact_ids':[f['fact_id'] for f in selected],
                'relation_refs':[r['relation_id'] for r in edges if r['kind'] in required],'missing_relation_kinds':sorted(required-kinds),
                'static_relation_sequences':paths,'path_search_limits':{'starts':8,'depth':4,'paths':3},'boundary_to_effect_path_proven':False,
                'source_hash':self.model.source_hash,'graph_hash':self.model.graph_hash,'guard_absence':'UNKNOWN','violation_established':False})
        if invariant:
            from .evidence_role_binding import match_constraints
            for plan in [p for p in invariant.get('evidence_plan',[]) if p.get('required_relations')]:
                compiled=self.compile_evidence_plan(behavior,plan,invariant['invariant_id']);match=match_constraints(self.model,compiled,edges)
                result.append({'anomaly_id':compiled['plan_id'],'family':'INVARIANT_ROLE_PATTERN','status':('MULTI_RELATION_PATTERN_OBSERVED' if len(compiled['required_relations'])>1 else 'TYPED_RELATION_OBSERVED') if match['complete'] else compiled['status'],'compiled_plan':compiled,'endpoint_match':match,'relation_refs':match['relation_ids'],'source_hash':self.model.source_hash,'graph_hash':self.model.graph_hash,'guard_absence':'UNKNOWN','violation_established':False,'boundary_to_effect_path_proven':False})
        return result
    def differences(self,limit=64):
        groups=defaultdict(list)
        for owner,e in self.methods.items():groups[e['qualified_name'].rsplit('.',1)[0]].append(owner)
        result=[]
        for members in groups.values():
            for n,left in enumerate(sorted(members)):
                for right in sorted(members)[n+1:]:
                    a=[self.facts[i] for i in self.by_owner[left]];b=[self.facts[i] for i in self.by_owner[right]]
                    calls=lambda fs:{f['value'].get('api_signature') for f in fs if f['kind']=='CALL_OBSERVATION' and f['value'].get('api_signature')}
                    shared=calls(a)&calls(b)
                    fields=lambda fs:{x for f in fs for x in (f['value'].get('relation',{}).get('source'),f['value'].get('relation',{}).get('target')) if x and self.model.entities.get(x,{}).get('kind')=='FIELD'}
                    common=fields(a)&fields(b)
                    if not shared and not common:continue
                    shape=lambda fs:dict(__import__('collections').Counter(f['kind'] for f in fs if f['kind'] in ('CONTROL_FLOW_STRUCTURE','STATE_TRANSITION','ERROR_HANDLING','EXTERNAL_EFFECT','DATA_TRANSFORMATION')))
                    semantic=lambda fs:sorted([{'kind':f['kind'],'value':f['value']} for f in fs if f['kind'] in ('CONTROL_FLOW_STRUCTURE','STATE_TRANSITION','ERROR_HANDLING','EXTERNAL_EFFECT')],key=digest)
                    if shape(a)==shape(b) and semantic(a)==semantic(b):continue
                    result.append({'kind':'BEHAVIOR_DIFFERENCE','source_hash':self.model.source_hash,'methods':[left,right],'comparison_basis':{'shared_resolved_signatures':sorted(shared),'shared_canonical_fields':sorted(common)},'structural_counts':[shape(a),shape(b)],'semantic_comparison':[{kind:[{'fact_id':f['fact_id'],'value':f['value'],'source_location':f.get('source_location'),'evidence_refs':f['evidence_refs']} for f in fs if f['kind']==kind] for kind in ('CONTROL_FLOW_STRUCTURE','STATE_TRANSITION','ERROR_HANDLING','EXTERNAL_EFFECT')} for fs in (a,b)],'violation_established':False,'business_equivalence':'BUSINESS_EQUIVALENCE_UNKNOWN','guard_absence':'UNKNOWN','status':'DIFFERENTIAL_CANDIDATE','evidence_refs':sorted({r for f in a+b for r in f['evidence_refs']})})
                    if len(result)>=limit:return result
        return result
