"""Reassemble actual previously delivered proof evidence, including guards, without summaries."""
from copy import deepcopy
from .standalone_common import digest,save,ContextSplit
from .context_builder import OpenWorldContextBuilder
from .proof_obligations import obligations

ROW_FIELDS=('raw_nodes','search_hits','semantic_sites','raw_source_windows')

def row_identity(value):return 'row-'+digest(value)

ATOMIC_RELATIONS={'CALLER_ORIGIN':{'CALL'},'DATA_PROPAGATION':{'DATA_DEPENDENCY'},'FIELD_WRITER':{'FIELD_READ','FIELD_WRITE'},
 'CONTROL_GUARD':{'CONTROL_DEPENDENCY','CFG'},'STATE_TRANSITION':{'FIELD_READ','FIELD_WRITE','STATE_READ','STATE_WRITE'}}

def atomic_contract(g):
    if 'atomic_claims' in g:return g['atomic_claims']
    types=['SOURCE_FACT_ESTABLISHED']
    if g['kind'] in ATOMIC_RELATIONS:types+=['STATIC_RELATION_ESTABLISHED','APPLICABILITY_ESTABLISHED']
    elif g['kind'] in ('RUNTIME_SEMANTICS','INTERPRETER_SEMANTICS','DETERMINISTIC_COUNTEREXAMPLE'):types+=['RUNTIME_FACT_ESTABLISHED']
    elif g['kind']=='COUNTEREVIDENCE':types+=['COUNTEREVIDENCE_ESTABLISHED']
    elif g['claim_impact'] in ('CRITICAL','APPLICABILITY'):types+=['APPLICABILITY_ESTABLISHED']
    if g['kind'] in ('AUTHORITY_BASIS','ACTOR_ORIGIN'):types+=['AUTHORITY_ESTABLISHED']
    g['atomic_claims']={ 'atomic-'+digest([g['gap_id'],t])[:32]:{'kind':t,'status':'OPEN','required_relation_kinds':sorted(ATOMIC_RELATIONS.get(g['kind'],set())) if t=='STATIC_RELATION_ESTABLISHED' else []} for t in types}
    return g['atomic_claims']

def apply_atomic_resolution(g,resolution,model,vault,context):
    from .assessment_contract_v2 import clause_errors
    claims=atomic_contract(g);identity=resolution.get('atomic_claim_id');claim=claims.get(identity)
    if not claim:raise ValueError('Resolution requires an existing atomic_claim_id; legacy broad resolution cannot close a gap')
    if resolution.get('source_hash')!=model.source_hash or not resolution.get('claim_statement') or not resolution.get('what_this_does_not_establish'):raise ValueError('Atomic resolution needs source binding, precise claim and explicit limits')
    refs=resolution.get('evidence_refs',[])
    clause={'statement':resolution['claim_statement'],'evidence_refs':refs,'source_witnesses':resolution.get('source_witnesses',[]),'relation_refs':resolution.get('relation_refs',[])}
    errors=clause_errors(clause,model,vault,context)
    if errors:raise ValueError('Atomic evidence rejected: '+str(errors))
    kind=claim['kind'];records=[vault.get(ref) for ref in refs]
    external=(g.get('answerability')=='EXTERNAL_MATERIAL_REQUIRED' or
              g.get('required_material') in ('business_contract','framework_version','runtime_configuration'))
    if external and kind!='SOURCE_FACT_ESTABLISHED':raise ValueError('Required external applicability material remains unavailable')
    if kind=='STATIC_RELATION_ESTABLISHED':
        if any(r.get('status') in ('EMPTY','PARTIAL','ERROR','FAILED') for r in records):raise ValueError('Partial query cannot discharge relation coverage')
        delivered={r['relation_id']:r for r in context.get('relations',[])};edges=[delivered[r] for r in resolution.get('relation_refs',[]) if r in delivered]
        required=set(claim['required_relation_kinds'])
        if set(resolution.get('required_relation_kinds',[]))!=required or not edges or not required<={r['kind'] for r in edges}:raise ValueError('Every required typed relation kind must be established')
    if kind in ('RUNTIME_FACT_ESTABLISHED','COUNTEREVIDENCE_ESTABLISHED','APPLICABILITY_ESTABLISHED'):
        from .counterexample_runner import validate_counterexample
        executed=any(r.get('kind')=='COUNTEREXAMPLE' and validate_counterexample(r,model) and (kind!='APPLICABILITY_ESTABLISHED' or g.get('scope')=='EXACT_SOURCE_METHOD') for r in records)
        contractual=any(r.get('kind')=='VERSION_BOUND_CONTRACT' and r.get('version') and r.get('producer_receipt') and r.get('applicability_scope') for r in records)
        if not executed and not (kind=='APPLICABILITY_ESTABLISHED' and contractual):raise ValueError('Runtime/applicability claim lacks executable or version-bound producer evidence')
    if kind=='AUTHORITY_ESTABLISHED':
        if not any(r.get('kind')=='AUTHORITY_MODEL' and r.get('version') and r.get('producer_receipt') and all(r.get(k) for k in ('subject','resource','action')) for r in records):raise ValueError('Authority cannot be inferred from names or annotations')
    claim.update(status='ESTABLISHED',resolution=deepcopy(resolution))
    g['status']='RESOLVED' if not external and all(c['status']=='ESTABLISHED' for c in claims.values()) else 'OPEN'
    g['resolution_refs']=sorted({r for c in claims.values() for r in c.get('resolution',{}).get('evidence_refs',[])})
    return g

class ProofBundleBuilder:
    def __init__(self,model,vault,root):self.model=model;self.vault=vault;self.root=root
    def build(self,behavior,invariant,hypothesis,argument,gaps,*,seen_sources,seen_relations,seen_evidence,seen_rows):
        proof=argument.get('proof',{});family=argument.get('proof_family');required=obligations(family)
        if not isinstance(proof,dict):raise ValueError('Proof clauses required')
        clauses=[v for v in proof.values() if isinstance(v,dict)]
        references={r for c in clauses for r in c.get('evidence_refs',[])}
        relations_needed={r for c in clauses for r in c.get('relation_refs',[])}
        if not references<=set(seen_evidence)|set(seen_sources):raise ValueError('Joint proof cites undelivered evidence')
        if not relations_needed<=set(seen_relations):raise ValueError('Joint proof cites undelivered relation rows')
        windows=[];queries=[];tools=[];relations={};entities={};omitted=[]
        source_keys=('evidence_id','kind','source_hash','file_hash','path','start_line','end_line','source','entity_id','signature')
        for identity in sorted(references):
            record=self.vault.get(identity)
            if record['source_hash']!=self.model.source_hash:raise ValueError('Joint evidence snapshot mismatch')
            if record['kind']=='SOURCE':
                if identity not in seen_sources:raise ValueError('Joint source not previously read')
                # Retain the complete previously read window, including guards and
                # alternative branches. Only duplicate navigation metadata is removed.
                windows.append({k:record[k] for k in source_keys if k in record})
            elif record['kind']=='COUNTEREXAMPLE':
                from .evidence_projection import counterexample_projection
                tools.append(counterexample_projection(record))
            elif record['kind']=='PROGRAM_QUERY':
                selected=[r for r in record.get('relations',[]) if r['relation_id'] in relations_needed]
                for r in selected:relations[r['relation_id']]=r
                endpoints={e for r in selected for e in (r['source'],r['target'])}
                for e in record.get('entities',[]):
                    if e.get('entity_id') in endpoints:entities[e['entity_id']]={k:e[k] for k in ('entity_id','kind','path','start_line','end_line','file_hash','qualified_name','signature') if k in e}
                query={k:deepcopy(record.get(k)) for k in ('evidence_id','query_id','execution_mode','status','query_hash','toolchain','producer_provenance','truncation_reasons','limitations')}
                from .evidence_projection import producer_projection
                query['producer_provenance']=producer_projection(record)
                explicit={r for c in clauses if identity in c.get('evidence_refs',[]) for r in c.get('raw_row_refs',[])}
                query['raw_row_ids']={}
                for field in ROW_FIELDS:
                    all_rows=record.get(field,[]);rows=[r for r in all_rows if row_identity(r) in explicit] if explicit else all_rows
                    ids={row_identity(r) for r in rows}
                    if not ids<=set(seen_rows.get(identity,[])):raise ValueError('Joint proof has unreviewed native/raw rows; request the missing page')
                    query[field]=rows;query['raw_row_ids'][field]=[row_identity(r) for r in rows]
                    omitted.extend(row_identity(r) for r in all_rows if row_identity(r) not in ids)
                query['materialized_relation_ids']=[r['relation_id'] for r in selected];query['unmaterialized_relation_count']=sum(r['relation_id'] not in relations for r in record.get('relations',[]));query['complete_relation_catalog_evidence_id']=identity
                queries.append(query)
        if not relations_needed<=set(relations):raise ValueError('Joint relation has no cited producer record')
        context={'role':'invariant_review','behavior':{k:deepcopy(behavior[k]) for k in ('behavior_id','source_hash','primary_entity_ids','related_method_ids','family','coverage','unknowns') if k in behavior},'invariant':deepcopy(invariant),'violation_hypothesis':deepcopy(hypothesis),'argument':deepcopy(argument),'proof_obligations':list(required),'source_windows':windows,'relations':list(relations.values()),'entities':list(entities.values()),'query_results':queries,'tool_results':tools,'all_gap_records':deepcopy(gaps),'guard_and_counterevidence':{k:deepcopy(proof.get(k)) for k in ('protection','counterevidence','conditions_review')},'unreviewed_raw_row_ids':sorted(set(omitted)),'coverage_complete':False,'reassembled_from_actual_deliveries':True,'no_source_text_removed_from_cited_windows':True,'no_historical_reasoning':True,'no_classification_prior':True}
        if len(context['unreviewed_raw_row_ids'])>8:
            ids=context['unreviewed_raw_row_ids'];catalog={'source_hash':self.model.source_hash,'unreviewed_raw_row_ids':ids,'all_remain_unreviewed':True};identity='unreviewed-rows-'+digest(catalog);save(self.root/(identity+'.json'),catalog)
            context['unreviewed_raw_row_count']=len(ids);context['unreviewed_raw_row_ids']=ids[:8];context['complete_unreviewed_row_catalog']={'path':str(self.root/(identity+'.json')),'sha256':digest(catalog),'no_absence_or_exhaustiveness_inferred':True}
        from .proof_status import is_derived_status
        context['derived_completeness_status_gap_ids']=[g['gap_id'] for g in gaps if is_derived_status(g)]
        context['completeness_status_rule']='These exact proof-status questions are derived from assessment and remain archived OPEN; they are not independent factual premises. All substantive critical/applicability gaps, evidence limits and proof obligations still require review.'
        context['bundle_id']='proof-bundle-'+digest(context);save(self.root/(context['bundle_id']+'.json'),context);return context
    def admit(self,context,prompt):return OpenWorldContextBuilder.wire(context,prompt)
