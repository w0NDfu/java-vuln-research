"""Versioned gap contexts; oversize work is deferred as children, never a project stop."""
from copy import deepcopy
from .standalone_common import digest,save,ContextSplit
from .context_builder import OpenWorldContextBuilder
from .source_action_scope import strategy_projection

def canonical_property_projection(invariant,archive_root):
    """Archive repeated provenance prose; retain all conditions and origin scopes."""
    if not invariant or not invariant.get('source_variants'):return invariant
    view=deepcopy(invariant);variants=view.pop('source_variants')
    archive={'source_hash':invariant['source_hash'],'invariant_id':invariant['invariant_id'],'source_variants':variants,'is_program_evidence':False}
    identity=digest(archive);path=archive_root/('property-variants-'+identity+'.json');save(path,archive)
    view['source_variant_catalog']={'path':path.name,'relative_to':'context slices directory','sha256':identity,'count':len(variants),'is_program_evidence':False,'omitted_provenance_prose_not_source_or_proof':True}
    scopes=list({digest(v.get('scope')):v.get('scope') for v in variants}.values());view['scope_variants']=scopes
    view['source_variant_origins_and_scopes']=[{'origin':v.get('origin'),'scope_variant_index':scopes.index(v.get('scope')),'contract_refs':v.get('contract_refs')} for v in variants]
    return view

def portfolio_slice_projection(model,vault,behavior,*,source_shard=None):
    """One producer-bound projection used by delivery and citation validation."""
    import json
    from context_serialization import token_count
    from .behavior_model import FACT_FIELDS
    b=behavior;inventory=b.get('portfolio_source_inventory',[])
    if not inventory:
        inventory=[{'entity_id':model.entities.get(vault.get(ref).get('entity_id'),{}).get('entity_id',b['primary_entity_ids'][0]),'role':'PRIMARY_OPERATION_SOURCE','source_refs':[ref],'body_present':'{' in vault.get(ref)['source'] and '}' in vault.get(ref)['source'],'method_range':vault.get(ref).get('method_source_span',{}),'mapping_status':vault.get(ref).get('mapping_status','UNKNOWN'),'connecting_relation_ids':[]} for ref in b.get('primary_source_refs',[])]
    primary=[i for i in inventory if i['role']=='PRIMARY_OPERATION_SOURCE']
    connected=[i for i in inventory if i['role'] in ('CALL_CONNECTED_COLLABORATOR','FIELD_RELATION_CONTEXT')]
    declarations=[i for i in inventory if i['role']=='FRAMEWORK_DECLARATION_CONTEXT']
    selected=primary+connected+declarations
    shard=source_shard if isinstance(source_shard,dict) else {'entity_ids':source_shard} if source_shard is not None else None
    if shard is not None:
        if shard.get('entity_ids') is not None:selected=[i for i in selected if i['entity_id'] in shard['entity_ids']]
        if shard.get('source_refs') is not None:
            selected=[{**i,'source_refs':[r for r in i['source_refs'] if r in shard['source_refs']]} for i in selected]
            selected=[i for i in selected if i['source_refs']]
    refs=list(dict.fromkeys(r for i in selected for r in i['source_refs']))
    sources=[vault.get(r) for r in refs];owners={i['entity_id'] for i in selected}
    relations=[];relation_catalog=[];provenance={};query_records={}
    for r in b.get('static_composition_relations',[]):
        if shard is not None and shard.get('relation_ids') is not None and r['relation_id'] not in shard['relation_ids']:
            relation_catalog.append(r['relation_id']);continue
        if r.get('source_hash')!=model.source_hash or r.get('evidence_grade') not in ('STATIC_RELATION','FRAMEWORK_MODELLED'):continue
        left=model.owner(model.entities[r['source']]) if r['source'] in model.entities else r['source'];right=model.owner(model.entities[r['target']]) if r['target'] in model.entities else r['target']
        # Inter-method semantic relations are the operation spine. Local CFG
        # observations remain in the catalog; full source guards are delivered.
        relation_in_scope=left in owners if r['kind']=='CALL' else left in owners or right in owners
        if r['kind'] in ('CALL','DATA_DEPENDENCY','FIELD_READ','FIELD_WRITE','STATE_READ','STATE_WRITE','FRAMEWORK_BINDING','ASYNC_HANDOFF','AUTHORITY_CHECK') and relation_in_scope:
            producer={k:deepcopy(r[k]) for k in ('evidence_grade','source_tool','source_hash','artifact_hash','query_hash','query_id','evidence_refs','limitations') if k in r}
            producer_id='producer-'+digest(producer)[:24];provenance[producer_id]=producer
            keys=('relation_id','source','target','kind','direction','source_location','location')
            edge={k:deepcopy(r[k]) for k in keys if k in r};edge['provenance_ref']=producer_id
            edge['mapping_status']={'source':model.mapping(r['source']),'target':model.mapping(r['target'])}
            edge['proof_limit']='Typed static observation only; feasibility and authority remain UNKNOWN'
            relations.append(edge)
            for ref in r.get('evidence_refs',[]):
                record=vault.get(ref)
                if record['kind']=='PROGRAM_QUERY':
                    query_records.setdefault(ref,{k:deepcopy(record.get(k)) for k in ('evidence_id','kind','query_id','execution_mode','source_hash','graph_hash','status','query_hash')})
                    query_records[ref].setdefault('materialized_relation_ids',[]).append(r['relation_id'])
                    query_records[ref]['proof_limit']='Selected typed relations only; other producer rows remain unread'
        else:relation_catalog.append(r['relation_id'])
    fact_candidates=[]
    for field in FACT_FIELDS:
        for fact in b.get(field,[]) if isinstance(b.get(field),list) else []:
            if fact['origin']=='NATIVE_STATIC_RELATION':continue
            location=fact.get('source_location') or {}
            covered=[s['evidence_id'] for s in sources if s['path']==location.get('path') and s['file_hash']==location.get('file_hash') and s['start_line']<=location.get('start_line',0)<=location.get('end_line',0)<=s['end_line']]
            if fact['owner_id'] in owners and covered:
                observation=deepcopy(fact);observation['original_producer_evidence_refs']=observation['evidence_refs'];observation['evidence_refs']=covered
                fact_candidates.append((field,observation))
    fact_candidates.sort(key=lambda pair:(pair[1]['fact_id'] not in b.get('boundary_fact_ids',[]),pair[0] not in ('control_conditions','external_effects','inputs','authority_relations'),pair[1]['fact_id']))
    # First expose each available observation role, then add boundary detail.
    first={}
    for pair in fact_candidates:first.setdefault(pair[0],pair)
    first_ids={pair[1]['fact_id'] for pair in first.values()}
    fact_candidates=list(first.values())+[pair for pair in fact_candidates if pair[1]['fact_id'] not in first_ids]
    facts={};omitted=[];used=0
    for field,fact in fact_candidates:
        view={k:deepcopy(fact[k]) for k in ('fact_id','kind','owner_id','source_location','evidence_refs','origin','value') if k in fact}
        view.update(is_observation_not_proof=True,relation_refs=[fact['value']['relation']['relation_id']] if 'relation' in fact['value'] else [])
        cost=token_count(json.dumps(view,ensure_ascii=False))
        if used+cost>(shard or {}).get('max_observation_tokens',2200):omitted.append(fact['fact_id']);continue
        facts.setdefault(field,[]).append(view);used+=cost
    endpoints={e for r in relations for e in (r['source'],r['target'])}
    entities=[{k:model.entities[e].get(k) for k in ('entity_id','kind','path','start_line','end_line','qualified_name')} for e in sorted(endpoints) if e in model.entities]
    selected_ids={i['entity_id'] for i in selected}
    missing=[i['entity_id'] for i in inventory if i['entity_id'] not in selected_ids or not set(i['source_refs'])<=set(refs)]
    view={'behavior_id':b['behavior_id'],'source_hash':b['source_hash'],'graph_hash':model.graph_hash,'operation_role':b.get('operation_role'),'operation_entities':b.get('operation_entity_ids',b['primary_entity_ids']),
      'facts':facts,'typed_relations':relations,'relation_provenance':provenance,'query_results':list(query_records.values()),'relation_entities':entities,'coverage':b['coverage'],'unknowns':b['unknowns'],
      'source_paths':sorted({s['path'] for s in sources}),'source_windows':sources,'source_selection':selected,
      'delivered_evidence_ids':refs+list(query_records),'primary_evidence_ids':[r for i in selected if i['role']=='PRIMARY_OPERATION_SOURCE' for r in i['source_refs']],
      'connected_evidence_ids':[r for i in selected if i['role'] in ('CALL_CONNECTED_COLLABORATOR','FIELD_RELATION_CONTEXT') for r in i['source_refs']]+list(query_records),
      'source_coverage':{'method_ranges':[{'entity_id':i['entity_id'],'range':i['method_range'],'role':i['role'],'body_present':i['body_present']} for i in inventory],
       'delivered_ranges':[{'entity_id':s.get('entity_id'),'path':s['path'],'start_line':s['start_line'],'end_line':s['end_line']} for s in sources],
       'undelivered_method_ids':missing,'unexpanded_fact_count':len(omitted),'unexpanded_fact_catalog_hash':digest(omitted),'truncated_relation_count':len(relation_catalog),
       'relation_catalog_hash':digest(relation_catalog),'coverage_complete':not missing and not omitted and not relation_catalog,
       'source_context_status':'PARTIAL_OPERATION_SOURCE_SHARD' if shard is not None else b.get('source_context_status','UNKNOWN'),'partial_projection':shard is not None,'all_guards_in_selected_source_windows_retained':True},
      'undelivered_evidence_count':len(set(b['evidence_refs'])-set(refs)),'unexpanded_facts_action':{'operation':'read_behavior_catalog','offset':0,'max_results':8}}
    return view

def portfolio_evidence_scopes(context,behavior_id,refs):
    items={b['behavior_id']:b for b in context['operation_slices']};item=items[behavior_id]
    sources={s['evidence_id'] for s in context.get('source_windows',[])}
    queries={q['evidence_id'] for q in context.get('query_results',[])}
    visible=sources|queries
    result=[]
    for ref in refs:
        if ref not in visible:scope='UNDELIVERED_EVIDENCE'
        elif ref in item.get('primary_evidence_ids',item.get('delivered_evidence_ids',[])):scope='SLICE_PRIMARY_EVIDENCE'
        elif ref in item.get('connected_evidence_ids',[]):scope='SLICE_CONNECTED_EVIDENCE'
        else:scope='BATCH_SHARED_CONTEXT'
        result.append({'evidence_id':ref,'scope':scope,'source_behavior_ids':[bid for bid,b in items.items() if ref in b.get('delivered_evidence_ids',[])],
          'cross_slice_relation_unknown':scope=='BATCH_SHARED_CONTEXT','proof_scope':'Actual source observation only; CALL/FIELD/DATA need separately delivered typed producer relations'})
    return result


def normalize_portfolio_citations(value,context,behavior_id):
    """Separate actual visible relation IDs from their producer evidence IDs.

    No catalog or graph lookup can make an undelivered edge visible. Contract
    and version citations are deliberately not eligible for this conversion.
    """
    result=deepcopy(value);changes=[]
    visible={p['evidence_id'] for p in context.get('source_windows',[])+context.get('query_results',[])}
    edges={r['relation_id']:(r,b.get('relation_provenance',{})) for b in context['operation_slices'] for r in b.get('typed_relations',[])}
    refs=result.get('evidence_refs',[])
    if not isinstance(refs,list):raise ValueError('evidence_refs must be a list')
    relation_refs=result.get('relation_refs',[])
    if not isinstance(relation_refs,list):raise ValueError('relation_refs must be a list')
    for ref in relation_refs:
        if ref not in edges:raise ValueError('Relation citation not present in exact delivered Wire')
    evidence=[]
    for ref in refs:
        if ref not in edges:
            evidence.append(ref);continue
        edge,provenance=edges[ref];producer=provenance.get(edge.get('provenance_ref'),{})
        bound=[r for r in producer.get('evidence_refs',[]) if r in visible]
        if producer.get('source_hash')!=context['source_hash'] or not bound:
            raise ValueError('Delivered relation lacks visible source-bound producer evidence')
        evidence.extend(bound);relation_refs.append(ref)
        changes.append({'original_evidence_ref':ref,'relation_ref':ref,'producer_evidence_refs':bound,'scope':'EXACT_WIRE_TYPED_RELATION_ONLY','does_not_establish':'Authority, feasibility, value transfer, or guard absence'})
    result['evidence_refs']=list(dict.fromkeys(evidence))
    if relation_refs:result['relation_refs']=list(dict.fromkeys(relation_refs))
    if changes:result['citation_normalizations']=changes
    return result

class BehaviorContextBuilder:
    def __init__(self,model,vault,root):self.model=model;self.vault=vault;self.root=root
    def build(self,role,behavior,invariant=None,hypothesis=None,*,gaps=(),evidence_ids=(),focus_gap=None,source_selection=None,query_selection=None):
        sources=set();facts=[]
        for field in ('inputs','transformations','state_reads','state_writes','control_conditions','calls','external_effects','authority_relations','error_and_fallback_paths','lifecycle_events','observed_relations'):
            limit=len(behavior[field]) if behavior.get('operation_role') else 6 if field=='observed_relations' else 2
            for f in (behavior[field][:limit] if isinstance(behavior[field],list) else []):
                if behavior.get('operation_role') or len(facts)<24:
                    facts.append(f);sources.update(r for r in f['evidence_refs'] if self.vault.get(r)['kind']=='SOURCE')
        all_source=sorted({r for r in behavior['evidence_refs'] if self.vault.get(r)['kind']=='SOURCE'}|sources)
        prioritized=list(dict.fromkeys(behavior.get('primary_source_refs',[])+all_source))
        selected=prioritized[:2] if source_selection is None else list(source_selection)
        records=[self.vault.get(i) for i in evidence_ids]
        if query_selection is None and behavior.get('operation_role'):
            active=[r['evidence_id'] for r in records if r['kind']=='PROGRAM_QUERY'][-2:]
            # Initial main-run contexts have no action-result row yet. Retain a
            # bounded page of the registered producer already supporting this
            # behavior, rather than silently hiding it behind an empty selector.
            registry=getattr(self.model,'native_relation_registry',None);seeded=[]
            if registry is not None:
                verified=self.model.proof_relations()
                for fact in facts:
                    edge=fact.get('value',{}).get('relation',{})
                    if verified.get(edge.get('relation_id'))!=edge:continue
                    for ref in fact.get('evidence_refs',[]):
                        record=self.vault.get(ref)
                        if registry.contains_evidence(ref,record) and ref not in seeded:seeded.append(ref)
            # Newly delivered action evidence takes precedence on follow-up;
            # bootstrap producers fill otherwise empty bounded query slots.
            active=list(dict.fromkeys(active+seeded))[:2]
            query_selection={identity:{'raw_offset':0,'raw_limit':4,'relation_offset':0,'relation_limit':4} for identity in active}
        for r in records:
            if r['kind']=='SOURCE':
                if r['evidence_id'] not in all_source:all_source.append(r['evidence_id'])
                if source_selection is None and r['evidence_id'] not in selected:selected.append(r['evidence_id'])
        selected=list(dict.fromkeys(selected))
        if len(selected)>4:raise ContextSplit('Gap context needs multiple source shards')
        actualfacts=[f for f in facts if any(r in selected for r in f['evidence_refs']) or f['origin']=='NATIVE_STATIC_RELATION']
        if not behavior.get('operation_role'):actualfacts=actualfacts[:18]
        from .evidence_projection import counterexample_projection
        relations={};nodes={};queries=[];tools=[counterexample_projection(r) for r in records if r['kind']=='COUNTEREXAMPLE']
        # Relation refs from observed behavior and newly obtained query results.
        refs=set(evidence_ids)|{r for f in actualfacts if f['origin']=='NATIVE_STATIC_RELATION' for r in f['evidence_refs']}
        query_catalog=[{'evidence_id':r,'raw_row_count':max([len(self.vault.records[r].get(k,[])) for k in ('raw_nodes','search_hits','semantic_sites','raw_source_windows')]),'relation_count':len(self.vault.records[r].get('relations',[]))} for r in sorted(refs) if self.vault.records[r]['kind']=='PROGRAM_QUERY']
        if query_selection is not None:
            refs.intersection_update(query_selection)
            actualfacts=[f for f in actualfacts if f['origin']!='NATIVE_STATIC_RELATION' or any(r in refs for r in f['evidence_refs'])]
        requested={f['value']['relation']['relation_id'] for f in actualfacts if 'relation' in f['value']}
        for identity in sorted(refs):
            r=self.vault.get(identity)
            if r['kind']!='PROGRAM_QUERY':continue
            page=query_selection.get(identity,{}) if query_selection is not None else {}
            edges=[e for e in r.get('relations',[]) if identity in evidence_ids or e['relation_id'] in requested]
            if query_selection is not None:edges=r.get('relations',[])[page.get('relation_offset',0):page.get('relation_offset',0)+page.get('relation_limit',4)]
            room=max(0,8-len(relations));edges=edges[:room]
            for edge in edges:relations[edge['relation_id']]=edge
            endpoints={x for edge in edges for x in (edge['source'],edge['target'])}
            for e in r.get('entities',[]):
                if e.get('entity_id') in endpoints:nodes[e['entity_id']]={k:e[k] for k in ('entity_id','kind','path','start_line','end_line','file_hash','qualified_name','signature','mapping_status') if k in e}
            offset=page.get('raw_offset',0);limit=page.get('raw_limit',12);raw=r.get('raw_nodes',[])
            queries.append({k:r.get(k) for k in ('evidence_id','query_id','execution_mode','status','query_hash','toolchain','truncation_reasons','producer_provenance','limitations','next_offset')}|{'raw_nodes':raw[offset:offset+limit],'raw_page':{'offset':offset,'limit':limit,'total_returned_rows':len(raw),'omitted_rows_remain_unreviewed':len(raw)>len(raw[offset:offset+limit])},'returned_relation_count':len(r.get('relations',[])),'materialized_relation_ids':[e['relation_id'] for e in edges],'unmaterialized_relation_ids':[e['relation_id'] for e in r.get('relations',[]) if e['relation_id'] not in relations]})
            queries[-1].update({k:r.get(k,[])[offset:offset+limit] for k in ('search_hits','semantic_sites','raw_source_windows')})
            queries[-1]['archived_row_counts']={k:len(r.get(k,[])) for k in ('raw_nodes','search_hits','semantic_sites','raw_source_windows')}
            from .proof_bundle import ROW_FIELDS,row_identity
            queries[-1]['raw_row_ids']={field:[row_identity(row) for row in queries[-1].get(field,[])] for field in ROW_FIELDS}
            from .evidence_projection import producer_projection
            queries[-1]['producer_provenance']=producer_projection(r)
        gaplist=[g for g in gaps if g['status']!='RESOLVED']
        behavior_view={k:deepcopy(behavior[k]) for k in ('behavior_id','source_hash','primary_entity_ids','related_method_ids','family','coverage','unknowns') if k in behavior}
        behavior_view['facts']=actualfacts;behavior_view['archived_fact_count']=sum(len(v) for k,v in behavior.items() if k in ('inputs','calls','observed_relations') and isinstance(v,list))
        if behavior.get('operation_role'):
            withheld=[f for f in actualfacts if 'relation' in f['value'] and f['value']['relation']['relation_id'] not in relations]
            behavior_view['facts']=[f for f in actualfacts if f not in withheld]
            behavior_view['undelivered_fact_ids']=[f['fact_id'] for f in withheld]
        context={'role':role,'behavior':behavior_view,'invariant':canonical_property_projection(strategy_projection(invariant),self.root),'violation_hypothesis':hypothesis,'focus_gap':focus_gap,'source_windows':[self.vault.get(i) for i in selected],'entities':list(nodes.values()),'relations':list(relations.values()),'query_results':queries,'unresolved_gap_catalog':[{'gap_id':g['gap_id'],'kind':g['kind'],'claim_impact':g['claim_impact'],'question':g['question']} for g in gaplist if focus_gap is None or g['gap_id']==focus_gap['gap_id']],'other_unresolved_critical_gap_ids':[g['gap_id'] for g in gaplist if g['claim_impact']=='CRITICAL' and (focus_gap is not None and g['gap_id']!=focus_gap['gap_id'])],'source_catalog':self.vault.catalog(all_source),'omitted_source_ids':sorted(set(all_source)-set(selected)),'source_coverage_in_payload_complete':not(set(all_source)-set(selected)),'no_historical_reasoning':True,'no_classification_prior':True}
        for gap_view in context['unresolved_gap_catalog']:
            original=next(g for g in gaplist if g['gap_id']==gap_view['gap_id'])
            gap_view['atomic_claims']=deepcopy(original.get('atomic_claims',{}))
            gap_view['answerability']=original.get('answerability')
            gap_view['required_material']=original.get('required_material')
            gap_view['parent_resolution_rule']='All required atomic claims must be ESTABLISHED; local source is not applicability/authority'
            if original.get('required_material'):
                gap_view['parent_resolution_rule']='Required external material remains open even after source subclaims are established. Preserve the exact declared required_material; do not repeat or replace it without new supporting material.'
        context['gap_resolution_scope_contract']={
            'source_subclaim':'An exact delivered source witness may establish only SOURCE_FACT_ESTABLISHED; this never discharges external material, applicability, authority, runtime or typed-relation claims.',
            'material_requirement':'Use each gap catalog entry required_material and answerability. An existing requirement is not new evidence; keep conflicting or unavailable requirements unresolved.'}
        context['graph_hash']=self.model.graph_hash
        required={r['relation_id'] for r in behavior.get('static_composition_relations',[])}
        context['operation_evidence_coverage']={'coverage_vector':behavior['coverage'],'required_relation_ids':sorted(required),'undelivered_relation_ids':sorted(required-set(relations)),'omitted_source_ids':context['omitted_source_ids'],'complete_behavior_not_established':True}
        if behavior.get('operation_role'):
            coverage_catalog=deepcopy(context['operation_evidence_coverage'])
            syntax=[f for f in context['behavior']['facts'] if f['origin']=='SOURCE_SYNTAX_OBSERVATION']
            # The complete selected source windows already carry these AST
            # expressions, guards and branches. Keep derived syntax observations
            # in the existing paged fact catalog instead of repeating them as
            # independent evidence. Producer relations keep their actual values.
            context['behavior']['facts']=[f for f in context['behavior']['facts'] if f['origin']!='SOURCE_SYNTAX_OBSERVATION']
            context['behavior']['syntax_observation_catalog']={'count':len(syntax),'catalog_hash':digest(syntax),
                'read_action':{'operation':'read_behavior_catalog','offset':0,'max_results':8},
                'status':'UNEXPANDED_DERIVED_OBSERVATIONS; delivered source windows remain complete',
                'limits':['Syntax is not value propagation, dispatch, authority or applicability proof','Undelivered fact values remain unreviewed']}
            catalog_id=self.vault.commit({'kind':'PROGRAM_QUERY','query_id':'OPERATION_COVERAGE_CATALOG','execution_mode':'NAVIGATION_CATALOG_ONLY',
                'source_hash':self.model.source_hash,'graph_hash':self.model.graph_hash,'status':'PARTIAL','relations':[],'entities':[],
                'raw_nodes':[coverage_catalog],'limitations':['Navigation only; unread IDs and omitted program facts are never proof']})
            context['operation_evidence_coverage']={'coverage_vector':behavior['coverage'],'required_relation_count':len(required),
                'undelivered_relation_count':len(required-set(relations)),'catalog_evidence_id':catalog_id,'complete_behavior_not_established':True}
            context['source_catalog']=[{k:p[k] for k in ('evidence_id','kind','summary')} for p in context['source_catalog']]
            context['source_catalog_scope']='Navigation IDs only; producer contents remain unread until explicitly delivered. Source/record hashes are verified by the evidence store.'
        for f in context['behavior']['facts']:
            if f['origin']=='NATIVE_STATIC_RELATION' and f['value'].get('relation',{}).get('relation_id') not in relations:f['not_delivered_as_proof']=True
        context['query_catalog']=query_catalog
        context['tool_results']=tools
        context['query_selection']=query_selection
        context['unmaterialized_query_ids']=[q['evidence_id'] for q in query_catalog if q['evidence_id'] not in refs]
        context['behavior_catalog']={'archived_fact_count':len(behavior.get('archived_fact_ids',[])),'unexpanded_fact_count':behavior.get('unexpanded_fact_count',0),'action':{'operation':'read_behavior_catalog','offset':0,'max_results':8},'all_unexpanded_facts_remain_unknown_for_assessment':True}
        key=digest([self.model.graph_hash,behavior['behavior_id'],digest(behavior),digest(invariant),digest(hypothesis),focus_gap,sorted(evidence_ids),selected,digest(context)])
        context['slice_id']='behavior-slice-'+key;save(self.root/(key+'.json'),context);return context
    def portfolio_batch(self,behaviors,differences=(),*,source_shards=None):
        from .invariant_model import evidence_plan_schema,invariant_output_schema
        from .invariant_inference import property_proposal_contract
        if not 1<=len(behaviors)<=3:raise ValueError('Portfolio batch must contain 1–3 operation slices')
        slices=[];sources={};queries={}
        for b in behaviors:
            view=portfolio_slice_projection(self.model,self.vault,b,source_shard=(source_shards or {}).get(b['behavior_id']))
            for source in view.pop('source_windows'):sources[source['evidence_id']]=source
            for query in view.pop('query_results'):queries[query['evidence_id']]=query
            slices.append(view)
        return {'role':'behavior_portfolio_review','projection_version':'OPERATION_WIRE_V2','source_hash':self.model.source_hash,'graph_hash':self.model.graph_hash,
            'property_proposal_contract':property_proposal_contract(),
            'invariant_evidence_plan_schema':evidence_plan_schema(),
            'invariant_output_schema':invariant_output_schema(),
            'ordinary_method_catalog':[], 'operation_slices':slices,'source_windows':list(sources.values()),'query_results':list(queries.values()),
            'comparison_catalog':[{'kind':d['kind'],'methods':d['methods'],'comparison_basis':d['comparison_basis'],'business_equivalence':'UNKNOWN'} for d in differences if any(set(d['methods'])&set(b['primary_entity_ids']) for b in behaviors)][:4],
            'evidence_scope_contract':['SLICE_PRIMARY_EVIDENCE','SLICE_CONNECTED_EVIDENCE','BATCH_SHARED_CONTEXT','UNDELIVERED_EVIDENCE'],
            'no_classification_prior':True,'unreviewed_slices_remain_unreviewed':True}
    def admitted(self,context,prompt):return OpenWorldContextBuilder.wire(context,prompt)
    def shards(self,context,task):
        # Compatibility iterator for offline inspection; the live controller
        # persists a plan and materializes only one child at a time.
        plan=self.split_plan(context)
        return [self.shard(plan,task,n) for n in range(plan['total'])]
    def split_plan(self,context):
        ids=list(dict.fromkeys([s['evidence_id'] for s in context.get('source_windows',[])]+context.get('omitted_source_ids',[])))
        pages=[]
        for query in context.get('query_catalog',[]):
            for offset in range(0,max(1,query['raw_row_count'],query['relation_count']),4):
                pages.append({query['evidence_id']:{'raw_offset':offset,'raw_limit':4,'relation_offset':offset,'relation_limit':4}})
        # Cover every source and every query page once before repeating either.
        # Joint proof and independent review still require the full proof bundle;
        # an investigation shard never establishes cross-page propagation.
        return {'source_ids':ids,'pages':pages,'total':max(len(ids),len(pages)),'next_index':0,'completed_indices':[],'blocked_indices':[],'coverage_complete':False}
    def shard(self,plan,task,index):
        if not 0<=index<plan['total']:raise ValueError('Split cursor outside retained plan')
        ids=plan['source_ids'];pages=plan['pages'];selected=[ids[index%len(ids)]] if ids else []
        page=pages[index%len(pages)] if pages else None
        child={k:deepcopy(v) for k,v in task.items() if k not in ('context_split_plan','dirty')}
        child.update(task_id='task-'+digest([task['task_id'],'lazy-shard',task.get('target_evidence_version',0),index,selected,page])[:32],source_selection=selected,query_selection=page,status='QUEUED',split_parent=task['task_id'],split_index=index,partial_investigation_only=True,visits=0)
        return child
