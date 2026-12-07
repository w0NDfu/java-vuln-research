"""Request-bound assessment contract generated from the unchanged proof registry."""
from copy import deepcopy
import json
from pathlib import Path
from .proof_obligations import OUTER,FAMILIES,RELATION_REQUIREMENTS,obligations
from .action_contract import describe,normalize,SCHEMAS,METADATA
from .standalone_common import digest

VERSION='behavior-assess-v2'


def skeleton(family):
    return {name:None for name in obligations(family)}


def to_assessor_argument(argument):
    """Null v2 slots mean missing obligations; never invent an empty guard fact."""
    value=deepcopy(argument)
    value['proof']={name:clause for name,clause in value['proof'].items() if clause is not None}
    return value


def clause_schema(protection=False):
    properties={'statement':{'type':'string','minLength':8},'reviewed':{'type':'boolean'},
        'evidence_refs':{'type':'array','minItems':1,'uniqueItems':True,'items':{'type':'string'}},
        'source_witnesses':{'type':'array','minItems':1,'items':{'type':'object','additionalProperties':False,
            'required':['evidence_id','line','expression'],'properties':{'evidence_id':{'type':'string'},'line':{'type':'integer','minimum':1},'expression':{'type':'string','minLength':1}}}},
        'relation_refs':{'type':'array','uniqueItems':True,'items':{'type':'string'}},
        'raw_row_refs':{'type':'array','items':{'type':'string'}}}
    required=['statement','reviewed','evidence_refs','source_witnesses','relation_refs']
    if protection:properties['effective']={'type':'boolean'};required.append('effective')
    return {'type':'object','properties':properties,'required':required,'additionalProperties':False}


def action_schema():
    # Parameter names and query enums come only from the executable contract.
    registry=describe();variants=[]
    integer_names={'start_line','end_line','max_results','max_depth','max_nodes','max_edges','max_rows','offset','timeout'}
    for op,entry in registry['operations'].items():
        props={'operation':{'const':op}}
        for name in entry['required']+entry['optional']:
            props[name]={'type':'integer','minimum':0 if name=='offset' else 1} if name in integer_names else {'type':'array','items':{'type':'string'}} if name=='seeds' else {'type':'array'} if name=='arguments' else {} if name=='expected' else {'type':'string'}
        if op in registry['query_ids']:props['template_id' if op=='joern_query' else 'query_id']={'enum':registry['query_ids'][op]}
        if 'direction' in props:props['direction']={'enum':['IN','OUT','BOTH']}
        for name in registry['metadata']:props[name]={}
        props.update(gap_id={'type':'string','minLength':1},expected_evidence={'type':'string','minLength':1},question={'type':'string','minLength':1})
        variants.append({'type':'object','properties':props,'required':['operation','gap_id','question','expected_evidence']+entry['required'],'additionalProperties':False})
    return {'oneOf':variants}


def schema():
    branches=[]
    for family in FAMILIES:
        names=obligations(family)
        branches.append({'type':'object','additionalProperties':False,'required':['proof_family','applicability_basis','conditions','unknowns','proof'],
            'properties':{'proof_family':{'const':family},'applicability_basis':{'type':'string'},'conditions':{'type':'array'},'unknowns':{'type':'array'},
            'proof':{'type':'object','additionalProperties':False,'required':list(names),'properties':{name:{'anyOf':[{'type':'null'},clause_schema(name=='protection')]} for name in names}}}})
    return {'$schema':'https://json-schema.org/draft/2020-12/schema','$id':'urn:java-vuln-research:'+VERSION,
        'type':'object','additionalProperties':False,'required':['schema_version','decision','argument','gap_resolutions','new_gaps','followup_actions'],
        'properties':{'schema_version':{'const':VERSION},'decision':{'enum':['SUPPORTED_PENDING_REVIEW','REFUTED_PENDING_REVIEW','INCONCLUSIVE']},
            'argument':{'oneOf':branches},'gap_resolutions':{'type':'array','items':{'type':'object','additionalProperties':False,
                'required':['gap_id','atomic_claim_id','claim_statement','evidence_refs','source_witnesses','relation_refs','required_relation_kinds','source_hash','what_this_does_not_establish'],
                'properties':{'gap_id':{'type':'string'},'atomic_claim_id':{'type':'string'},'claim_statement':{'type':'string','minLength':8},
                    'evidence_refs':{'type':'array','minItems':1,'items':{'type':'string'}},'source_witnesses':clause_schema()['properties']['source_witnesses'],
                    'relation_refs':{'type':'array','items':{'type':'string'}},'required_relation_kinds':{'type':'array','items':{'type':'string'}},
                    'source_hash':{'type':'string'},'what_this_does_not_establish':{'type':'array','minItems':1,'items':{'type':'string'}}}}},
            'new_gaps':{'type':'array','items':{'type':'object'}},'followup_actions':{'type':'array','items':action_schema()},'legacy_observations':{'type':'array'}}}


def clause_errors(clause,model,vault,context,*,obligation=None,family=None):
    errors=[]
    if not isinstance(clause,dict):return ['MISSING_CLAUSE']
    if context.get('graph_hash',model.graph_hash)!=model.graph_hash:errors.append('WRONG_GRAPH_HASH')
    if not isinstance(clause.get('statement'),str) or not clause['statement'].strip():errors.append('MISSING_STATEMENT')
    if not isinstance(clause.get('evidence_refs'),list) or not clause['evidence_refs']:errors.append('MISSING_EVIDENCE_REFS')
    if not isinstance(clause.get('source_witnesses'),list) or not clause['source_witnesses']:errors.append('MISSING_SOURCE_WITNESSES')
    visible={p['evidence_id'] for p in context.get('source_windows',[])+context.get('query_results',[])+context.get('tool_results',[])}
    sources={p['evidence_id']:p for p in context.get('source_windows',[])}
    if context.get('static_conditional_contract') in ('STATIC_CONDITIONAL_V5','STATIC_CONDITIONAL_V6','STATIC_CONDITIONAL_V7'):
        for p in context.get('tool_results',[]):
            if (p.get('kind')=='DEPENDENCY_SOURCE_MATERIAL' and p.get('candidate_step_eligible') is False
                and p.get('origin')=='VERSION_BOUND_DEPENDENCY_SOURCE' and p.get('producer_receipt')
                and p.get('member_sha256') and p.get('archive_sha256') and p.get('version')
                and (p.get('applicability_scope')=='PINNED_ANALYSIS_JDK_ONLY_NOT_DEPLOYMENT'
                     or (p.get('applicability_scope')=='DECLARED_DEPENDENCY_SOURCE_NOT_DEPLOYMENT'
                         and isinstance(p.get('dependency_coordinate'),str) and p['dependency_coordinate'].endswith(':'+p['version'])
                         and p.get('declaration_pom_sha256')
                         and p.get('source_binding') in ('UNIQUE_OWNER_ARITY_SOURCE_LOOKUP_NOT_RESOLVED_DISPATCH','EXACT_OBSERVED_STATIC_SIGNATURE_DECLARED_SOURCE')))
                and p.get('evidence_id') in vault.records and vault.get(p['evidence_id'])==p):
                lines=p['source'].splitlines();first=p['start_line']
                if not all(line.startswith(str(first+n)+' | ') for n,line in enumerate(lines)):continue
                sources[p['evidence_id']]={**p,'source':'\n'.join(line.split(' | ',1)[1] for line in lines)}
    graph_relations=model.proof_relations()
    stored={r['relation_id']:r for p in vault.records.values() for r in p.get('relations',[])}
    delivered={r['relation_id']:r for r in context.get('relations',[])}
    for ref in clause.get('evidence_refs',[]):
        if ref not in vault.records:errors.append('EVIDENCE_MISSING_OR_WRONG_ID_NAMESPACE:'+ref);continue
        record=vault.get(ref)
        if ref not in visible:errors.append('EVIDENCE_UNDELIVERED:'+ref)
        if record.get('source_hash')!=model.source_hash:errors.append('WRONG_SOURCE_HASH:'+ref)
        if record.get('graph_hash',model.graph_hash)!=model.graph_hash:errors.append('WRONG_GRAPH_HASH:'+ref)
        if record.get('status') in ('EMPTY','ERROR','FAILED'):errors.append('NON_SUPPORTING_EVIDENCE:'+ref)
    for w in clause.get('source_witnesses',[]):
        p=sources.get(w.get('evidence_id'));line=w.get('line');expr=w.get('expression')
        if not p:errors.append('SOURCE_UNDELIVERED');continue
        if p.get('source_hash')!=model.source_hash:errors.append('WRONG_SOURCE_HASH')
        if w['evidence_id'] not in clause.get('evidence_refs',[]):errors.append('WITNESS_NOT_CITED')
        if type(line) is not int or not p['start_line']<=line<=p['end_line']:errors.append('WRONG_LINE');continue
        literal=p['source'].splitlines()[line-p['start_line']]
        matches=isinstance(expr,str) and expr in (literal,literal.strip())
        if not matches and isinstance(expr,str) and context.get('static_conditional_contract') in ('STATIC_CONDITIONAL_V6','STATIC_CONDITIONAL_V7') and p.get('kind') in ('SOURCE','DEPENDENCY_SOURCE_MATERIAL'):
            # V6 citations can vary in external indentation. SDK material is
            # delivered as "absolute line | original source"; accept that prefix.
            # all internal characters must still equal the actual bound line.
            prefix=str(line)+' | '
            quoted=expr[len(prefix):] if p.get('kind')=='DEPENDENCY_SOURCE_MATERIAL' and expr.startswith(prefix) else expr
            matches=quoted.strip(' \t')==literal.strip(' \t')
        if not matches:errors.append('EXPRESSION_MISMATCH')
    edges=[]
    for ref in clause.get('relation_refs',[]):
        edge=stored.get(ref)
        if not edge:errors.append('RELATION_MISSING:'+ref);continue
        if ref not in delivered:errors.append('RELATION_UNDELIVERED:'+ref)
        if edge.get('source_hash')!=model.source_hash:errors.append('WRONG_SOURCE_HASH:'+ref)
        producer_keys=('relation_id','source','target','kind','source_hash','artifact_hash')
        if not edge.get('artifact_hash') or ref not in graph_relations or any(graph_relations[ref].get(k)!=edge.get(k) for k in producer_keys):errors.append('RELATION_GRAPH_BINDING_UNPROVEN:'+ref)
        if any(edge.get(k) not in model.entities for k in ('source','target')):errors.append('RELATION_ENDPOINT_UNMAPPED')
        edges.append(edge)
    required=RELATION_REQUIREMENTS.get(family,{}).get(obligation)
    if required and (not edges or any(e['kind'] not in required for e in edges)):errors.append('RELATION_KIND_MISMATCH_OR_MISSING')
    if obligation=='protection' and type(clause.get('effective')) is not bool:errors.append('MISSING_EFFECTIVE')
    if obligation!='protection' and 'effective' in clause:errors.append('EFFECTIVE_OUTSIDE_PROTECTION')
    return sorted(set(errors))


def validate_response(value,request,model,vault,context,*,previous_unknowns,gaps):
    import jsonschema
    if request.get('response_schema_version')!=VERSION or request.get('response_schema_sha256')!=digest(schema()):raise ValueError('Request did not bind behavior-assess-v2')
    jsonschema.Draft202012Validator(schema()).validate(value)
    argument=value['argument'];family=argument['proof_family']
    if value['decision']!='INCONCLUSIVE' and any(v is None for v in argument['proof'].values()):raise ValueError('Pending review decision requires every obligation before unchanged assessor review')
    if not {digest(u) for u in previous_unknowns}<={digest(u) for u in argument['unknowns']}:raise ValueError('UNKNOWN_DELETION')
    errors={name:clause_errors(clause,model,vault,context,obligation=name,family=family) for name,clause in argument['proof'].items() if clause is not None}
    if any(errors.values()):raise ValueError('Invalid proof references: '+json.dumps(errors,sort_keys=True))
    for resolution in value['gap_resolutions']:
        g=gaps.get(resolution['gap_id'])
        if not g or (g['behavior_id'],g['invariant_id'])!=(context['behavior']['behavior_id'],context['invariant']['invariant_id']):raise ValueError('Resolution lineage mismatch')
        visible={p['evidence_id'] for p in context.get('source_windows',[])+context.get('query_results',[])+context.get('tool_results',[])}
        if not set(resolution['evidence_refs'])<=visible:raise ValueError('Resolution must cite delivered evidence IDs, not relations')
        from .proof_bundle import apply_atomic_resolution
        apply_atomic_resolution(deepcopy(g),resolution,model,vault,context)
    pending=[]
    for raw in value['followup_actions']:
        g=gaps.get(raw['gap_id'])
        if not g or g['status']=='RESOLVED' or (g['behavior_id'],g['invariant_id'])!=(context['behavior']['behavior_id'],context['invariant']['invariant_id']):raise ValueError('Action gap mismatch')
        if raw['operation']=='read_evidence':
            ref=raw['evidence_id']
            if ref not in vault.records or vault.get(ref).get('source_hash')!=model.source_hash:raise ValueError('Action evidence missing or from another snapshot')
        if raw['operation']=='codeql_generic_facts' and not model.binding.get('database_core_hash'):raise ValueError('Action requires a verified database binding')
        if raw['operation']=='joern_query' and not model.binding.get('cpg_hash'):raise ValueError('Action requires a verified CPG binding')
        for executable in normalize(raw,model):pending.append({'action_id':'action-'+digest([model.source_hash,raw['gap_id'],executable])[:32],'action':executable,'metadata':{k:deepcopy(v) for k,v in raw.items() if k in METADATA}})
    return {'argument':deepcopy(argument),'assessor_argument':to_assessor_argument(argument),'followup_actions':pending,'missing_obligations':[k for k,v in argument['proof'].items() if v is None],
            'requires_unchanged_assessor_and_independent_review':True,'no_candidate_creation':True}


def build_request(context,legacy_import,open_gaps,*,max_output_tokens=8192):
    from .context_builder import OpenWorldContextBuilder
    family=context['violation_hypothesis'].get('proof_family') or legacy_import['argument']['proof_family']
    required=list(obligations(family));path=Path(__file__).resolve().parents[4]/'prompts/behavior_assess_v2.md'
    # Runtime root is resolved from this module, not the caller's current directory.
    if not path.is_file():raise ValueError('Versioned assessment prompt missing')
    meanings={name:{'meaning':'Provide a precise source-backed statement establishing '+name.replace('_',' ')+' for this exact invariant and stated conditions; use null when not established.',
                    'relation_kinds':sorted(RELATION_REQUIREMENTS.get(family,{}).get(name,[]))} for name in required}
    payload={**deepcopy(context),'response_schema_version':VERSION,'response_schema_sha256':digest(schema()),'proof_family':family,
        'required_proof_keys':required,'proof_field_semantics':meanings,'argument_skeleton':deepcopy(legacy_import['argument']),
        'legacy_observations':deepcopy(legacy_import['legacy_observations']),'unresolved_gaps':deepcopy(open_gaps),
        'action_schema':describe(),'followup_action_schema_version':'flat-v2','followup_action_contract':'flat-v2 envelope metadata; executable fields exactly action_contract flat-v1',
        'evidence_catalog':[{'evidence_id':p['evidence_id'],'source_hash':p.get('source_hash'),'path':p.get('path'),'start_line':p.get('start_line'),'end_line':p.get('end_line')} for p in context.get('source_windows',[])+context.get('query_results',[])+context.get('tool_results',[])]}
    prompt=path.read_text(encoding='utf-8')+'\nRequired keys and their semantics: '+json.dumps(meanings,sort_keys=True)+'\nFlat action schema: '+json.dumps(describe(),sort_keys=True)
    from context_serialization import pack,unpack,token_count
    encoded,_=pack(payload)
    if unpack(encoded)!=payload:raise ValueError('Preview serialization changed evidence')
    body={'model':'gpt-6-luna','reasoning_effort':'medium','max_completion_tokens':max_output_tokens,'response_format':{'type':'json_object'},
          'messages':[{'role':'system','content':prompt},{'role':'user','content':json.dumps(encoded,ensure_ascii=False)}]}
    count=token_count(json.dumps(body,ensure_ascii=False,sort_keys=True))
    audit={'final_wire_prompt_tokens_estimate':count,'wire_body_hash':digest(body),'semantic_hash':digest(payload),'encoding_roundtrip_equal':True,'provider_actual_usage_separate':True}
    return {'request':body,'semantic_context':payload,'wire_audit':audit,'response_schema_version':VERSION,'response_schema_sha256':digest(schema()),'prompt_sha256':digest(prompt),
        'transport_authorized':False,'model_requests_sent':0,'admission_status':'READY_FOR_SEPARATE_AUTHORIZATION' if count<=16000 else 'CONTEXT_LIMIT_BLOCKED',
        'token_count_basis':'exact serialized final request body, pinned local tokenizer; provider framing unmeasured'}
