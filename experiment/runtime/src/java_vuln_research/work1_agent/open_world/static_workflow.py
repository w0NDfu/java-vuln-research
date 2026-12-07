"""Explicit static-analysis mode for the ordinary behavior-first run loop."""
from copy import deepcopy
from .standalone_common import digest


def enabled(ctl):return not ctl.historical_replay and getattr(ctl.model,'static_conditional_enabled',False) is True


def subject(ctl,identity):
    return ctl.store.state.get('static_invariant_checks',{}).get(identity) or ctl.store.get('violations',identity)


def advance(ctl):
    if not enabled(ctl):return
    from .static_material_delivery import sync
    sync(ctl)
    from .conditional_static import schedule
    state=ctl.store.state;visits=state.setdefault('automatic_static_reviews',{})
    checks=state.setdefault('static_invariant_checks',{})
    for task in list(state['tasks'].values()):
        if task['stage']!='VIOLATION' or task['status']!='DONE' or task.get('hypothesis_id'):continue
        iid=task['invariant_id']
        if any(w['value']['invariant_id']==iid for w in state['objects']['violations'].values()):continue
        identity='static-invariant-check-'+digest([ctl.model.source_hash,iid])[:32]
        if identity not in checks:
            inv=ctl.store.get('invariants',iid)
            checks[identity]={'hypothesis_id':identity,'behavior_id':task['behavior_id'],'invariant_id':iid,
                'proof_family':'DATA_INTERPRETER','status':'SOURCE_CHECK_NOT_A_VIOLATION',
                'check_kind':'FALSIFICATION_OF_MODEL_PROPOSED_PROPERTY','is_violation_hypothesis':False,
                'claim':inv['statement'],'expected_behavior':inv.get('expected_property',inv['statement']),
                'potential_violation':'Check whether the actual source supports or refutes this proposed property; no violation is assumed.',
                'unknowns':deepcopy(inv['unknowns']),'required_conditions':deepcopy(inv.get('preconditions',[]))}
    subjects=list(state['objects']['violations'].values())+[{'value':h} for h in checks.values()]
    for wrapped in subjects:
        h=wrapped['value']
        if h.get('proof_family')!='DATA_INTERPRETER':continue
        if h.get('status') in ('ARGUMENT_COMPLETE','REFUTED_WITH_EVIDENCE'):continue
        key=digest([ctl.model.source_hash,h['hypothesis_id'],'AUTO_STATIC_V1'])
        if key in visits:continue
        b=ctl.store.get('behaviors',h['behavior_id']);i=ctl.store.get('invariants',h['invariant_id'])
        row=ctl.row(b['behavior_id'],i['invariant_id'])
        from .static_material_delivery import initial_sources
        chosen=initial_sources(ctl,b,i,h,row)
        primary=set(b.get('primary_entity_ids',[]))
        if not chosen:continue
        # Include producer records already supporting the behavior, not just
        # later query deltas. Select actual contiguous pages; never synthesize
        # or relabel a relation to fit the desired path.
        queries={};covered=set();pages=[]
        primary.update(ctl.vault.get(ref).get('entity_id') for ref in chosen)
        primary_methods=[]
        for identity in primary:
            entity=ctl.model.entities.get(identity,{})
            if entity.get('kind') not in ('METHOD','CONSTRUCTOR'):continue
            span=ctl.model.method_span(identity)
            primary_methods.append({**entity,'start_line':span['start_line'],'end_line':span['end_line']})
        def relevant(edge):
            if edge['kind']!='DATA_DEPENDENCY':return False
            return any(any(e.get('path')==m['path'] and m['start_line']<=e.get('start_line',-1)<=m['end_line']
                for m in primary_methods) for e in (ctl.model.entities.get(edge['source'],{}),ctl.model.entities.get(edge['target'],{})))
        for ref in dict.fromkeys(row['evidence_ids']+b['evidence_refs']):
            p=ctl.vault.get(ref);edges=p.get('relations',[])
            if p.get('kind')!='PROGRAM_QUERY' or not edges:continue
            for offset in range(0,len(edges),4):
                ids={e['relation_id'] for e in edges[offset:offset+4] if relevant(e)}
                if ids:pages.append((ref,offset,ids))
        while pages and len(queries)<2:
            ref,offset,ids=max(pages,key=lambda v:(len(v[2]-covered),len(v[2])))
            # The normalized relation page is the model's native fact view.
            # Raw CSV rows remain archived and explicitly unreviewed, avoiding
            # unrelated duplicate row payloads in the bounded static frame.
            queries[ref]={'raw_offset':0,'raw_limit':0,'relation_offset':offset,'relation_limit':4}
            covered|=ids;pages=[v for v in pages if v[0]!=ref]
        tid=schedule(ctl,b,i,h,chosen,queries)
        visits[key]={'task_id':tid,'hypothesis_id':h['hypothesis_id'],'source_selection':chosen,
            'scope':'SOURCE_CONDITIONAL_NOT_OBSERVED_EXECUTION','status':'SCHEDULED'}
    ctl.store.save()


def attach_materials(ctl,context):
    producer=getattr(ctl.model,'static_dependency_contracts',None)
    if producer is None:return
    # Select actual calls in the delivered source, in source order. All
    # overload/owner/source binding checks stay inside DependencyContracts.
    calls=[e for e in producer.entities.values() if e.get('kind')=='CALL'
        and (e.get('qualified_name'),e.get('signature')) in producer.entries
        and any(e.get('path')==w.get('path') and w['start_line']<=e['start_line']<=e['end_line']<=w['end_line'] for w in context['source_windows'])]
    primary=[ctl.model.entities[x] for x in context['behavior'].get('primary_entity_ids',[]) if x in ctl.model.entities]
    def in_primary(e):return any(e['path']==m['path'] and m['start_line']<=e['start_line']<=m['end_line'] for m in primary)
    callees=[ctl.model.entities[e['target']] for e in ctl.model.graph.get('relations',[])
        if e['kind']=='CALL' and e['source'] in ctl.model.entities and in_primary(ctl.model.entities[e['source']])
        and e['target'] in ctl.model.entities and ctl.model.entities[e['target']]['kind']=='METHOD']
    def in_callee(e):return any(e['path']==m['path'] and m['start_line']<=e['start_line']<=m['end_line'] for m in callees)
    calls.sort(key=lambda e:(e['path'],e['start_line'],e.get('start_column') or 0,e.get('end_column') or 0,e['entity_id']))
    groups=[[e for e in calls if in_primary(e)],
        [e for e in calls if not in_primary(e) and in_callee(e)],
        [e for e in calls if not in_primary(e) and not in_callee(e)]]
    calls=[]
    while groups[0] or groups[1]:
        for group in groups[:2]:
            if group:calls.append(group.pop(0))
    calls.extend(groups[2])
    # Source lookups for declared third-party calls compete within the same
    # nine-contract budget; they must not be displaced by unrelated JDK calls.
    calls.sort(key=lambda e:0 if 'maven_artifact_index' in producer.entries[(e['qualified_name'],e['signature'])] else 1)
    tools=[];seen=set();material_lines=0;omitted=[]
    for call in calls:
        entry=producer.entries[(call['qualified_name'],call['signature'])]
        signature=(entry.get('source_owner',call['qualified_name']),call['signature'])
        if signature in seen:continue
        proof=producer.read(call['entity_id']);assert producer.validate_delivered(proof)
        line_count=proof['end_line']-proof['start_line']+1
        if material_lines+line_count>240:
            omitted.append({'entity_id':call['entity_id'],'status':'COMPLETE_CONTRACT_OMITTED_BY_SOURCE_LINE_BOUND'});continue
        receipt=deepcopy(ctl.model.static_dependency_receipt)
        if len(context['source_windows'])>4 and 'origin_binding' in receipt:
            receipt['origin_binding_sha256']=digest(receipt.pop('origin_binding'))
        eid=ctl.vault.commit({**{k:v for k,v in proof.items() if k!='evidence_id'},
            'kind':'DEPENDENCY_SOURCE_MATERIAL','status':'OK','graph_hash':ctl.model.graph_hash,
            'applicability_scope':'DECLARED_DEPENDENCY_SOURCE_NOT_DEPLOYMENT' if proof.get('dependency_coordinate') else 'PINNED_ANALYSIS_JDK_ONLY_NOT_DEPLOYMENT',
            'producer_receipt':receipt})
        tools.append(ctl.vault.get(eid));seen.add(signature);material_lines+=line_count
        if len(tools)>=9:break
    if tools:
        context['tool_results']=tools
        context['dependency_material_omissions']=omitted
        versions=sorted({p.get('dependency_coordinate','analysis-JDK-'+producer.catalog['version']) for p in tools})
        context['supplemental_scope_conditions']=[{'condition_id':'analysis-api-contracts','kind':'DEPLOYMENT',
            'statement':'Relevant API behavior conforms to these supplied analysis source contracts: '+', '.join(versions)+'. Unresolved-call source lookups do not establish dispatch. Actual runtime behavior is not observed.'}]


def completed(ctl,task,result):
    if not enabled(ctl):return
    ctl.store.state.setdefault('static_review_outcomes',{})[task['hypothesis_id']]={
        'status':result['status'],'record_id':result['conditional_candidate_id']}
    errors=result.get('host_validation_errors',[])
    repairs=ctl.store.state.setdefault('static_generation_repairs',{})
    structural={'STEP_METHOD_OR_SOURCE_BINDING','STEP_EXACT_LINE_REQUIRED','SOURCE_SINK_STEPS_REQUIRED',
        'DUPLICATE_CONDITION_ID','DUPLICATE_SEGMENT_ID','INCOMPLETE_ORDERED_PROPAGATION',
        'SEGMENT_ENDPOINT_WITNESS_REQUIRED','RELATION_STEP_ENDPOINT_MISMATCH','NATIVE_SEGMENT_RELATION_REQUIRED',
        'SOURCE_TRANSFORM_MUST_NOT_CLAIM_NATIVE_RELATION','DIRECT_DATA_RELATION_REQUIRED'}
    correctable=bool(result.get('validation_error')) or any(x in structural or any(t in x for t in (':SOURCE_UNDELIVERED',':EXPRESSION_MISMATCH',':WRONG_LINE',':MISSING_SOURCE_WITNESSES')) for x in errors)
    counter_check=set(errors)=={'counterevidence:MISSING_CLAUSE','counterevidence:UNREVIEWED'}
    correctable=correctable or counter_check
    from .static_material_delivery import material_followup
    if not correctable or task.get('conditional_material_followup'):material_followup(ctl,task,result)
    if result['status']=='UNRESOLVED_PROPOSAL' and correctable and task['hypothesis_id'] not in repairs:
        candidate=result.get('proposal',{}).get('candidate')
        # Schema-invalid payloads are archived intact. Never traverse their
        # untrusted containers while building the bounded correction feedback.
        if not isinstance(candidate,dict) or result.get('validation_feedback'):candidate={}
        feedback={'previous_proposal_id':result['conditional_candidate_id'],'errors':deepcopy(errors),
            'schema_validation':deepcopy(result.get('validation_feedback')),
            'previous_source_steps':deepcopy(candidate.get('source_steps',[])),
            'previous_segment_links':[{k:deepcopy(s[k]) for k in ('segment_id','basis','from_step','to_step') if k in s} for s in candidate.get('flow_segments',[])],
            'raw_proposal_preserved_sha256':digest(result.get('raw_proposal',result['proposal'])),
            'instruction':'Correct this source-bound submission using the actual supplied evidence. All source_steps must be consecutive through flow_segments, each segment citing both endpoint source lines. Never cite an absent source/contract ID. Keep actual semantic gaps; errors are not evidence of a violation.'}
        if result.get('validation_feedback'):
            # Schema corrections already identify the offending fields. The
            # current frame retains every selected source/query/SDK witness;
            # copying the malformed proposal's steps again is redundant.
            feedback['previous_source_steps']=[]
            feedback['previous_segment_links']=[]
        if counter_check:
            feedback['counterevidence_check_rule']='Record the bounded counterevidence checks on the actual delivered path. A checked absence of contrary facts is allowed only with explicit coverage limits and real source citations; it is not a whole-project absence proof. Keep null if those checks cannot be supported. No positive or negative finding is assumed.'
        tid=ctl.task(task['behavior_id'],task['invariant_id'],task['hypothesis_id'],'INVESTIGATE',
            trigger='STATIC_CONDITIONAL',conditional_scope_key='STATIC_FORMAT_CORRECTION_'+digest([task['hypothesis_id'],feedback]),
            source_selection=deepcopy(task['source_selection']),query_selection=deepcopy(task['query_selection']),
            conditional_proposal_feedback=feedback)
        repairs[task['hypothesis_id']]={'task_id':tid,'after_proposal_id':result['conditional_candidate_id'],'max_corrections':1}
    # A static-mode result is never a complete application proof. Keep the
    # unexecuted strict-proof tasks explicitly deferred, not marked completed.
    for other in ctl.store.state['tasks'].values():
        if (other['task_id']!=task['task_id'] and other.get('hypothesis_id')==task['hypothesis_id']
            and other['stage'] in ('ASSESS','INVESTIGATE') and other['status']=='QUEUED'
            and other.get('trigger')!='STATIC_CONDITIONAL'):
            other['status']='DEFERRED_STRICT_APPLICATION_PROOF'


def classification_context(record,context):
    """Keep all source evidence and only resolutions bound to this candidate."""
    from .reference_protocol import response_contract
    from .static_citations import attach,compact_source_anchors
    candidate=record['proposal']['candidate']
    ctx={k:deepcopy(context[k]) for k in ('source_windows','query_results','tool_results','supplemental_scope_conditions') if k in context}
    review=deepcopy(record['independent_review']);count=len(candidate['static_gaps'])
    extra=[r for r in review.get('static_gap_resolutions',[]) if r['gap_index']>=count]
    if 'static_gap_resolutions' in review:review['static_gap_resolutions']=[r for r in review['static_gap_resolutions'] if r['gap_index']<count]
    refs=set()
    def collect(value):
        if isinstance(value,list):
            for item in value:collect(item)
        elif isinstance(value,dict):
            refs.update(value.get('relation_refs',[]))
            for item in value.values():collect(item)
    collect(candidate);collect(review)
    ctx['relations']=[deepcopy(r) for r in context.get('relations',[]) if r['relation_id'] in refs]
    if {r['relation_id'] for r in ctx['relations']}!=refs:raise ValueError('Classification proof has an undelivered relation')
    entity_ids={s['method_id'] for s in candidate['source_steps']}|{r[k] for r in ctx['relations'] for k in ('source','target')}
    entities=context.get('entities',[])
    ctx['entities']=[deepcopy(e) for e in (entities.values() if isinstance(entities,dict) else entities) if e['entity_id'] in entity_ids]
    ctx['candidate']=compact_source_anchors(candidate,context)
    ctx['unbound_assertion_archive']={'count':len(extra),'sha256':digest(extra),'discharges_no_candidate_gap':True}
    ctx['complete_review_sha256']=digest(record['independent_review'])
    ctx['original_review_relation_aliases']={a:r for a,r in context.get('citation_aliases',{}).get('relations',{}).items() if r in refs}
    ctx.update(role='classification',conditional_static_for_classification=True,
        independent_review=compact_source_anchors(review,context),response_schema=response_contract('classification'))
    attach(ctx)
    return ctx


def classify_and_limit(ctl,record,context):
    """Classify a supported static implication; never call the strict adapter."""
    if not enabled(ctl):return True
    from .standalone_common import BudgetStop,ContextSplit
    from .standalone_transport import ResponseNotComplete
    from .cwe_classifier import classify_after_evidence
    from .static_citations import translate
    candidate=record['proposal']['candidate']
    if getattr(ctl.model,'static_classify_enabled',False):
        try:
            ctx=classification_context(record,context)
            visible={p['evidence_id'] for p in ctx['source_windows']+ctx['query_results']+ctx.get('tool_results',[])}
            answer=ctl.client.call_once('classification',translate(ctx,ctx,encode=True),'Classify only this independently supported conditional STATIC finding. Return JSON {cwe,mapping_reason,evidence_refs,uncertainties:[]}; CWE_UNCLASSIFIED is allowed. Cite the delivered source/proof evidence. Keep all scope conditions and do not assert an observed execution. No label or patch is supplied. Prefer the exact citation_aliases evidence handles in evidence_refs.')
            record['raw_classification']=deepcopy(answer)
            answer=translate(answer,ctx)
            if not answer.get('mapping_reason') or not answer.get('evidence_refs') or not set(answer['evidence_refs'])<=visible:raise ValueError('Static classification needs delivered proof citations')
            if answer.get('cwe')!='CWE_UNCLASSIFIED':classify_after_evidence({'evidence_refs':list(visible)},answer,evidence_sufficient=True)
            record['classification']={**deepcopy(answer),'status':'CONDITIONAL_STATIC_MAPPING_NOT_VULNERABILITY_CONFIRMATION'}
        except (BudgetStop,ContextSplit,ResponseNotComplete,ValueError,KeyError,TypeError) as exc:
            record['classification']={'cwe':'CWE_UNCLASSIFIED','status':'CLASSIFICATION_INCOMPLETE','error_type':type(exc).__name__}
    code=record.get('classification',{}).get('cwe','CWE_UNCLASSIFIED')
    def endpoints(value):
        steps=value['proposal']['candidate']['source_steps']
        return [(s['method_id'],s['line'],s['expression'].strip()) for s in (steps[0],steps[-1])]
    import json
    previous=[json.loads(p.read_text()) for p in (ctl.output/'conditional-static-candidates').glob('*.json')]
    if any(p.get('classification',{}).get('cwe','CWE_UNCLASSIFIED')==code and endpoints(p)==endpoints(record) for p in previous):
        record['status']='DUPLICATE_CONDITIONAL_STATIC_CANDIDATE';return False
    if len(previous)>=12 or sum(p.get('classification',{}).get('cwe','CWE_UNCLASSIFIED')==code for p in previous)>=4:
        record['status']='STATIC_CANDIDATE_CAP_REACHED';return False
    return True
