"""Operation slices preserve typed composition; labels never gate discovery."""
from collections import defaultdict,Counter,deque
from .behavior_model import FACT_FIELDS,behavior_identity,validate_behavior
from .standalone_common import digest
FIELDS={'INPUT_PARAMETER':'inputs','CALL_OBSERVATION':'calls','STATE_TRANSITION':'state_writes','LOCAL_VALUE_BINDING':'transformations','DATA_TRANSFORMATION':'transformations','CONTROL_FLOW_STRUCTURE':'control_conditions','ERROR_HANDLING':'error_and_fallback_paths','RETURN_VALUE':'transformations','CONFIGURATION_BINDING':'inputs','EXECUTION_BOUNDARY_OBSERVATION':'inputs','EXTERNAL_EFFECT':'external_effects','ASYNC_AND_CONCURRENCY':'lifecycle_events','NATIVE_RELATION':'observed_relations'}
SEMANTIC={'CALL','DATA_DEPENDENCY','FIELD_READ','FIELD_WRITE','STATE_READ','STATE_WRITE','CONTROL_DEPENDENCY','CFG','ASYNC_HANDOFF','AUTHORITY_CHECK','FRAMEWORK_BINDING'}
COMPOSITION=SEMANTIC-{'CONTROL_DEPENDENCY','CFG','AUTHORITY_CHECK'}
ROLES={'CALL_OBSERVATION':'CALL_BOUNDARY','INPUT_PARAMETER':'INPUT_BOUNDARY','EXTERNAL_EFFECT':'EXTERNAL_EFFECT','STATE_TRANSITION':'STATE_CHANGE','CONTROL_FLOW_STRUCTURE':'DECISION','ERROR_HANDLING':'EXCEPTION_LIFECYCLE','RETURN_VALUE':'VALUE_TRANSFORMATION','CONFIGURATION_BINDING':'CONFIGURATION_INPUT'}
class BehaviorBuilder:
    def __init__(self,index):
        self.index=index;self.model=index.model;self.vault=index.vault;self.adj=defaultdict(list)
        for r in self.model.proof_relations().values():
            if r['kind'] not in COMPOSITION or r.get('source_hash')!=self.model.source_hash or r.get('evidence_grade') not in ('STATIC_RELATION','FRAMEWORK_MODELLED'):continue
            ends=[index.entity_owners.get(e,e) for e in (r['source'],r['target'])]
            for owner in set(ends):self.adj[owner].append((r,ends))
    def family(self,facts):
        effects=[f for f in facts if f['kind']=='EXTERNAL_EFFECT']
        shells={f['value']['semantics'].get('shell_kind') for f in effects if f['value']['semantics'].get('explicit_shell')}
        calls=[f['value'].get('method_name','') for f in facts if f['kind']=='CALL_OBSERVATION'];kinds={f['kind'] for f in facts};families=[]
        if shells:families+=['INTERPRETER:'+str(s) for s in sorted(shells)]+['INTERPRETER_BOUNDARY']
        if effects and 'CONFIGURATION_BINDING' in kinds:families.append('CONFIGURATION_TO_EFFECT')
        if any(n in ('getCanonicalPath','getCanonicalFile','normalize','toRealPath','resolve') for n in calls) and any(n in ('startsWith','equals','compareTo') for n in calls) and kinds&{'RETURN_VALUE','CONTROL_FLOW_STRUCTURE'}:families.append('PATH_SCOPE_CHECK')
        if any(n in ('checkPermission','hasPermission','checkAccess','checkOwner') for n in calls) and (effects or 'STATE_TRANSITION' in kinds):families.append('AUTHORITY_GUARDED_OPERATION')
        if 'STATE_TRANSITION' in kinds and 'CONTROL_FLOW_STRUCTURE' in kinds:families.append('STATE_TRANSITION_WITH_GUARD')
        if any(n in ('parse','decode','readValue','parseInt','resolve') for n in calls) and (effects or 'RETURN_VALUE' in kinds):families.append('PARSER_OR_DECODER_BOUNDARY')
        if any(n in ('open','acquire','start') for n in calls) and any(n in ('close','release','destroy') for n in calls):families.append('RESOURCE_LIFECYCLE')
        if families:return list(dict.fromkeys(families))
        if effects:return ['EXTERNAL_OPERATION']
        if any(f['kind']=='CONFIGURATION_BINDING' for f in facts):return ['CONFIGURATION_BINDING']
        if any(f['kind']=='STATE_TRANSITION' for f in facts):return ['STATE_TRANSITION']
        if any(f['value'].get('relation',{}).get('kind')=='DATA_DEPENDENCY' for f in facts):return ['VALUE_TRANSFER_OPERATION']
        if any(f['kind']=='RETURN_VALUE' for f in facts) and any(f['kind'] in ('DATA_TRANSFORMATION','CALL_OBSERVATION','CONTROL_FLOW_STRUCTURE') for f in facts):return ['VALUE_DECISION_OR_TRANSFORMATION']
        if sum(f['kind']=='CALL_OBSERVATION' for f in facts)>=2:return ['BUSINESS_OPERATION']
        return []
    def facts_for(self,owner):
        return [self.index.facts[i] for i in self.index.by_owner.get(owner,[])]
    def build_one(self,owner,family=None,explicit=False,*,operation_role=None,boundary_fact_ids=None):
        owner=self.index.canonical(owner)
        if owner not in self.index.methods:raise ValueError('Observed callable boundary required')
        own=self.facts_for(owner);role=operation_role or 'MODEL_SELECTED_OPERATION' if explicit else operation_role or 'OPERATION_REVIEW'
        boundaries=boundary_fact_ids or [f['fact_id'] for f in own if f['kind'] in ROLES][:1]
        connected={owner};links={};frontier=deque([(owner,0)]);cuts=[]
        while frontier:
            node,depth=frontier.popleft()
            for edge,ends in self.adj[node]:
                new=set(ends)-connected
                if not new:continue
                if depth>=4 or len(connected|new)>16 or len(links)>=64:
                    cuts.append({'relation_id':edge['relation_id'],'reason':'OPERATION_BOUND'});continue
                connected.update(new);links[edge['relation_id']]=edge
                frontier.extend((n,depth+1) for n in sorted(new))
        methods={m for m in connected if m in self.index.methods};contexts=[]
        # Constructor declarations describe the same object's configuration
        # surface only. No CALL or value-flow edge is inferred from class membership.
        cls=self.index.methods[owner]['qualified_name'].rsplit('.',1)[0]
        for m,e in self.index.methods.items():
            if e['kind']=='CONSTRUCTOR' and e['qualified_name'].rsplit('.',1)[0]==cls and m not in methods:
                contexts.append({'entity_id':m,'role':'DECLARATION_CONTEXT_ONLY','value_transfer':'UNKNOWN'});methods.add(m)
        archived={f['fact_id']:f for m in sorted(methods) for f in self.facts_for(m)}
        selected={fid:f for fid,f in archived.items() if 'relation' not in f['value'] and (f['owner_id']==owner or f['kind'] in ('INPUT_PARAMETER','CONFIGURATION_BINDING'))}
        anchor_lines=[self.index.facts[f].get('source_location',{}).get('start_line',0) for f in boundaries] or [self.index.methods[owner]['start_line']]
        local=[f for f in own if f['value'].get('relation',{}).get('kind') in SEMANTIC]
        def sort_line(value):
            if type(value)is int:return value
            if isinstance(value,str) and value.isdecimal():return int(value)
            return 0  # unknown location ranks as navigation only; producer record is unchanged
        registered=set(getattr(self.index,'registered_native_evidence_ids',[]))
        local.sort(key=lambda f:(0 if registered.intersection(f['evidence_refs']) else 1,min(abs(sort_line((f.get('source_location') or {}).get('start_line'))-sort_line(line)) for line in anchor_lines),f['value']['relation']['kind'],f['fact_id']))
        for fact in local[:64]:selected[fact['fact_id']]=fact
        for fact in self.index.facts.values():
            if fact['value'].get('relation',{}).get('relation_id') in links:
                selected[fact['fact_id']]=fact;archived[fact['fact_id']]=fact
        b={k:[] for k in FACT_FIELDS};refs=set();all_sources=[]
        contextual_effects=[]
        for f in selected.values():
            field='observed_relations' if 'relation' in f['value'] else FIELDS.get(f['kind'],'transformations')
            if field=='observed_relations' and f['value']['relation']['kind'] not in SEMANTIC:continue
            if operation_role=='EXTERNAL_EFFECT' and f['kind']=='EXTERNAL_EFFECT' and f['fact_id'] not in boundaries:
                contextual_effects.append(f);refs.update(f['evidence_refs']);continue
            b[field].append(f);refs.update(f['evidence_refs'])
        for m in sorted(methods):
            span=self.model.method_span(m)
            for line in range(span['documentation_start'],span['end_line']+1,80):
                ref=self.index.source(m,line if line>=span['start_line'] else None);refs.add(ref);all_sources.append(ref)
        locations=[{k:self.vault.get(ref)[k] for k in ('path','start_line','end_line','file_hash')} for ref in sorted(refs) if self.vault.get(ref)['kind']=='SOURCE']
        all_edges={f['value']['relation']['relation_id']:f['value']['relation'] for f in selected.values() if 'relation' in f['value'] and f['value']['relation']['kind'] in SEMANTIC}
        edge_refs={f['value']['relation']['relation_id']:f['evidence_refs'] for f in selected.values() if 'relation' in f['value']}
        for rid,r in links.items():
            all_edges[rid]=r
            if rid in edge_refs:refs.update(edge_refs[rid])
        kinds={r['kind'] for r in all_edges.values()};coverage={key:'UNKNOWN' for key in ('entry_coverage','caller_coverage','dataflow_coverage','field_coverage','control_coverage','guard_coverage','effect_coverage','framework_coverage','exception_coverage')}
        for key,present in [('entry_coverage',bool(b['inputs'])),('caller_coverage','CALL' in kinds),('dataflow_coverage','DATA_DEPENDENCY' in kinds),('field_coverage',bool(kinds&{'FIELD_READ','FIELD_WRITE','STATE_READ','STATE_WRITE'})),('control_coverage',bool(kinds&{'CFG','CONTROL_DEPENDENCY'})),('guard_coverage',bool(b['control_conditions'])),('effect_coverage',bool(b['external_effects'])),('framework_coverage','FRAMEWORK_BINDING' in kinds),('exception_coverage',bool(b['error_and_fallback_paths']))]:
            if present:coverage[key]='PARTIAL'
        coverage['truncation']=[{'reason':'OPERATION_BOUND','count':len(cuts),'catalog_hash':digest(cuts)}] if cuts else []
        descriptive=[f for f in selected.values() if f['kind']!='EXTERNAL_EFFECT' or operation_role!='EXTERNAL_EFFECT' or f['fact_id'] in boundaries]
        labels=self.family(descriptive);labels=list(dict.fromkeys(([family] if family else [])+labels))
        primary_methods={owner}
        # Primary operation follows actual outgoing calls. Incoming callers and
        # field-related siblings are context, never an undirected call closure.
        for _ in range(4):
            for relation in all_edges.values():
                if relation['kind']!='CALL':continue
                left=self.index.entity_owners.get(relation['source'],relation['source'])
                right=self.index.entity_owners.get(relation['target'],relation['target'])
                if left in primary_methods and right in methods:primary_methods.add(right)
        operation_entities=sorted(primary_methods)
        identity=behavior_identity(self.model.source_hash,operation_entities,{'role':role,'boundary_fact_ids':sorted(boundaries),'relation_ids':sorted(all_edges)})
        primary=operation_entities if operation_role else [owner];source_refs=list(dict.fromkeys(all_sources));archive=list(archived)
        omitted=sorted(set(archived)-set(selected))
        if omitted:coverage['truncation'].append({'reason':'NON_BOUNDARY_COLLABORATOR_FACTS_CATALOGUED','count':len(omitted),'catalog_hash':digest(omitted),'catalog_key':'archived_fact_ids','absence_not_established':True})
        b.update(behavior_id=identity,source_hash=self.model.source_hash,primary_entity_ids=primary,related_method_ids=sorted(methods-set(primary)),
          anchor_entity_id=owner,operation_role=role,boundary_fact_ids=boundaries,operation_entity_ids=operation_entities,labels=labels,family=family or (labels[0] if labels else 'UNCLASSIFIED_OPERATION'),
          contextual_effect_observations=contextual_effects,
          composition_truncation_catalog=cuts,
          package=self.index.methods[owner]['qualified_name'].rsplit('.',2)[0],source_locations=locations,evidence_refs=sorted(refs),coverage=coverage,
          static_composition_relations=[{**r,'direction':'SOURCE_TO_TARGET','evidence_refs':edge_refs.get(r['relation_id'],[]),'establishes':'TYPED_STATIC_RELATION_ONLY'} for r in all_edges.values()],
          composition_contexts=contexts,archived_fact_ids=archive,archived_evidence_catalog=sorted({r for f in archived.values() for r in f['evidence_refs']}),unexpanded_fact_count=len(omitted),primary_source_refs=[self.index.source(owner)],
          source_window_refs=source_refs,production_source='/src/test/' not in '/'+self.index.methods[owner]['path'],selected_by_model=explicit,
          observed_interpreter_boundary=any(f['kind']=='EXTERNAL_EFFECT' and f['value'].get('semantics',{}).get('explicit_shell') for f in own),
          unknowns=['Typed composition is not a context-feasible execution or value-flow proof','Actor/authority, guards and deployment applicability remain unproven','Declaration context does not establish parameter/field propagation'],status='OBSERVED_PARTIAL')
        inventory=[]
        anchor_fields={endpoint for r in all_edges.values() if r['kind'] in ('FIELD_READ','FIELD_WRITE','STATE_READ','STATE_WRITE') and owner in {self.index.entity_owners.get(r[e],r[e]) for e in ('source','target')} for endpoint in (r['source'],r['target']) if self.model.entities.get(endpoint,{}).get('kind')=='FIELD'}
        for mid in sorted(methods,key=lambda m:(m!=owner,m not in primary_methods,m)):
            span=self.model.method_span(mid);parts=[]
            for first in range(span['documentation_start'],span['end_line']+1,80):
                record=self.model.source(mid,first,min(first+79,span['end_line']));record['kind']='SOURCE'
                parts.append(self.vault.commit(record))
            direct=[r for r in all_edges.values() if r['kind']=='CALL' and owner in {self.index.entity_owners.get(r[e],r[e]) for e in ('source','target')} and mid in {self.index.entity_owners.get(r[e],r[e]) for e in ('source','target')}]
            field=[r for r in all_edges.values() if r['kind'] in ('FIELD_READ','FIELD_WRITE','STATE_READ','STATE_WRITE') and {r['source'],r['target']}&anchor_fields and mid in {self.index.entity_owners.get(r[e],r[e]) for e in ('source','target')}]
            role='PRIMARY_OPERATION_SOURCE' if mid in primary_methods else 'CALL_CONNECTED_COLLABORATOR' if direct else 'FIELD_RELATION_CONTEXT' if field else 'FRAMEWORK_DECLARATION_CONTEXT' if any(c['entity_id']==mid for c in contexts) else 'UNRELATED_OR_UNMAPPED_CONTEXT'
            text='\n'.join(self.vault.get(r)['source'] for r in parts)
            body_present='{' in text and '}' in text
            inventory.append({'entity_id':mid,'role':role,'source_refs':parts,'method_range':{'path':self.model.entities[mid]['path'],'start_line':span['start_line'],'end_line':span['end_line']},'body_present':body_present,'mapping_status':self.model.mapping(mid),'connecting_relation_ids':[r['relation_id'] for r in direct+field],'value_transfer':'UNKNOWN'})
        b['portfolio_source_inventory']=inventory
        b['source_context_status']='AVAILABLE_OPERATION_SOURCE' if next(i for i in inventory if i['entity_id']==owner)['body_present'] else 'INSUFFICIENT_BEHAVIOR_CONTEXT'
        b['evidence_refs']=sorted(set(b['evidence_refs'])|{r for item in inventory for r in item['source_refs']})
        b['source_window_refs']=list(dict.fromkeys(r for item in inventory for r in item['source_refs']))
        return validate_behavior(b,self.model,self.vault)
    def build(self):
        result=[];boundaries=defaultdict(list)
        for f in self.index.facts.values():
            if f['owner_id'] not in self.index.methods or f['kind'] not in ROLES or 'relation' in f['value']:continue
            role=ROLES[f['kind']];key=(f['owner_id'],role,f['fact_id'] if role=='EXTERNAL_EFFECT' else '')
            boundaries[key].append(f['fact_id'])
        for (anchor,role,_),ids in sorted(boundaries.items()):
            result.append(self.build_one(anchor,operation_role=role,boundary_fact_ids=ids))
        anchored={key[0] for key in boundaries}
        for owner in sorted(set(self.index.methods)-anchored):result.append(self.build_one(owner,operation_role='UNCLASSIFIED_OPERATION',boundary_fact_ids=[]))
        return list({b['behavior_id']:b for b in result}.values())
