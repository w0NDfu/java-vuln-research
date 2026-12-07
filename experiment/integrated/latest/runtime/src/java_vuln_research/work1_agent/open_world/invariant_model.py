"""Open-vocabulary properties with explicit, non-interchangeable origins."""
from copy import deepcopy
from .behavior_model import neutral,refs_valid
from .standalone_common import digest

INVARIANT_ORIGINS={'EXPLICIT_CONTRACT','FRAMEWORK_PLATFORM_CONTRACT','SECURITY_PRINCIPLE','MODEL_INFERENCE'}

def validate_invariant(value,behavior,vault):
    from .reference_protocol import validate_proposal
    validate_proposal(value,'/invariant')
    neutral(value);i=deepcopy(value)
    # The former prompt allowed prose without specifying its array shape.
    # Preserve each nonempty scalar exactly; structured conditions and other
    # fields still require their declared types.
    for field in ('violation_conditions','falsification_conditions'):
        if isinstance(i.get(field),str) and i[field].strip():
            i[field]=[i[field]]
            i.setdefault('wire_contract_normalizations',[]).append({'field':field,'operation':'EXACT_PROSE_SCALAR_TO_SINGLETON_LIST','semantic_text_changed':False})
    if i.get('behavior_id')!=behavior['behavior_id'] or not i.get('property_name') or not i.get('statement'):raise ValueError('Invariant must describe a grounded behavior and open property')
    import re
    if re.search(r'\bCWE[\s_-]*\d',i['property_name'],re.I):raise ValueError('CWE is not an invariant discovery property')
    if i.get('origin') not in INVARIANT_ORIGINS or not refs_valid(i.get('evidence_refs'),vault):raise ValueError('Invariant origin and delivered source basis required')
    for k in ('preconditions','required_relations','violation_conditions','falsification_conditions','assumptions','unknowns'):
        if not isinstance(i.get(k,[]),list):raise ValueError('Invariant conditions must be explicit lists')
        i.setdefault(k,[])
    if not i['violation_conditions'] or not i['falsification_conditions']:raise ValueError('Invariant must be falsifiable')
    if i['origin']=='EXPLICIT_CONTRACT':
        contracts=i.get('contract_refs',[])
        if not refs_valid(contracts,vault) or not all(vault.get(r)['kind']=='SOURCE' for r in contracts):raise ValueError('Explicit contract needs actual project source/documentation')
    if i['origin']=='FRAMEWORK_PLATFORM_CONTRACT':
        i.setdefault('framework_version','UNKNOWN')
        if i['framework_version']!='UNKNOWN' and not refs_valid(i.get('version_evidence_refs'),vault):raise ValueError('Framework version must have evidence')
    if i['origin'] in ('SECURITY_PRINCIPLE','MODEL_INFERENCE'):i['project_contract_established']=False
    i.setdefault('invariant_id','invariant-'+digest([behavior['source_hash'],i['behavior_id'],' '.join(i['property_name'].split()).casefold(),i.get('scope'),i['preconditions']])[:32])
    i['source_hash']=behavior['source_hash'];i.setdefault('confidence','UNASSESSED');i['status']='PROPOSED';return i


RELATION_KINDS={'CALL','DATA_DEPENDENCY','FIELD_READ','FIELD_WRITE','STATE_READ','STATE_WRITE','CONTROL_DEPENDENCY','CFG','ASYNC_HANDOFF','FRAMEWORK_BINDING','AUTHORITY_CHECK'}

def invariant_output_schema():
    required=['behavior_id','property_name','scope','statement','expected_property','protected_asset_or_security_decision','origin','evidence_refs','preconditions','required_relations','violation_conditions','falsification_conditions','assumptions','unknowns','evidence_plan']
    properties={k:{'type':'string','minLength':1} for k in ('behavior_id','property_name','statement','expected_property','protected_asset_or_security_decision')}
    properties['origin']={'enum':sorted(INVARIANT_ORIGINS)}
    for field in ('preconditions','required_relations','violation_conditions','falsification_conditions','assumptions','unknowns'):
        properties[field]={'type':'array'}
    for field in ('violation_conditions','falsification_conditions'):
        properties[field].update(minItems=1,items={'type':'string','minLength':1})
    for field in ('evidence_refs','relation_refs','contract_refs','version_evidence_refs'):
        properties[field]={'type':'array','items':{'type':'string','minLength':1}}
    properties['evidence_plan']=evidence_plan_schema()
    properties['canonical_property']={'type':'object','required':['protected_asset','subject_role','operation','required_property','boundary','scope'],'properties':{k:{'type':'string','minLength':1} for k in ('protected_asset','subject_role','operation','required_property','boundary','scope')},'additionalProperties':False}
    properties['applicability']={'type':'object','required':['preconditions','known','unknown'],'properties':{k:{'type':'array'} for k in ('preconditions','known','unknown')},'additionalProperties':False}
    properties['violation_predicate']={'type':'object','required':['actor_or_input_condition','observed_condition','expected_condition'],'properties':{k:{'type':'string','minLength':1} for k in ('actor_or_input_condition','observed_condition','expected_condition')},'additionalProperties':False}
    required+=['canonical_property','applicability','violation_predicate']
    return {'type':'object','required':required,'properties':properties}

def legacy_evidence_plan_schema():
    from .behavior_gaps import GAP_QUERIES
    return {'type':'array','maxItems':6,'items':{'type':'object','additionalProperties':False,
      'required':['goal','gap_kind','required_relations','expected_evidence','claim_effect'],
      'properties':{'proof_obligation':{'type':'string'},'roles':{'type':'object','additionalProperties':{'type':'object','properties':{'entity_ids':{'type':'array','items':{'type':'string'}},'fact_ids':{'type':'array','items':{'type':'string'}},'source_location':{'type':'object','properties':{k:{'type':'string' if k=='path' else 'integer'} for k in ('path','start_line','start_column','end_line','end_column')}}}}},'goal':{'type':'string','minLength':8},'gap_kind':{'enum':sorted(GAP_QUERIES)},
       'required_relations':{'type':'array','maxItems':6,'items':{'type':'object','additionalProperties':False,
        'required':['from_role','relation_kind','to_role','direction'],'properties':{'from_role':{'type':'string','minLength':1},'to_role':{'type':'string','minLength':1},'relation_kind':{'enum':sorted(RELATION_KINDS)},'direction':{'enum':['IN','OUT','BOTH']}}}},
       'expected_evidence':{'type':'string','minLength':8},'claim_effect':{'enum':['SOURCE_OBSERVATION_ONLY','ESTABLISH_CALLER_RELATION_ONLY','ESTABLISH_TYPED_RELATION_ONLY','CONTEXT_ONLY']}}}}

def evidence_plan_schema():
    legacy=legacy_evidence_plan_schema()['items']
    def plan(kind,fields):
        return {'type':'object','additionalProperties':False,'required':['plan_type']+list(fields),
            'properties':{'plan_type':{'const':kind},**fields}}
    selector={'type':['object','string']}
    local=plan('LOCAL_SEMANTIC_CHECK',{'method_entity_id':{'type':'string'},'source_expression_selector':selector,
        'target_expression_selector':selector,'expected_local_relation':{'type':'string','minLength':1},
        'required_source_evidence_ids':{'type':'array','minItems':1,'items':{'type':'string'}},'claim_effect':{'enum':['SOURCE_EXPRESSION_FACT_ONLY','SOURCE_OBSERVATION_ONLY']},
        'falsification_condition':{'type':['string','array']}})
    typed=plan('TYPED_RELATION_PLAN',{'from_role':{'type':'string'},'to_role':{'type':'string'},'relation_kind':{'enum':sorted(RELATION_KINDS)},
        'direction':{'enum':['IN','OUT','BOTH']},'role_selector_ids':{'type':'array','minItems':2,'maxItems':2,'items':selector},
        'expected_evidence':{'type':'string'},'claim_effect':{'enum':['ESTABLISH_LOCAL_TYPED_DATAFLOW_ONLY','ESTABLISH_TYPED_RELATION_ONLY','ESTABLISH_CALLER_RELATION_ONLY']}})
    external=plan('EXTERNAL_MATERIAL_PLAN',{'required_material':{'type':['string','array']},'why_static_analysis_cannot_establish_it':{'type':'string','minLength':1},
        'which_existing_evidence_is_already_sufficient':{'type':['string','array']},'what_must_remain_unknown':{'type':'array','minItems':1}})
    return {'type':'array','maxItems':6,'items':{'anyOf':[local,typed,external,legacy]}}

def portfolio_invariant(value,behavior,vault,model,*,legacy=False,require_canonical=False,isolate_plan_errors=False):
    import jsonschema
    admission=None
    if isolate_plan_errors and not legacy:
        from .property_plan_admission import separate_plan_validation
        value,admission=separate_plan_validation(value)
    i=validate_invariant(value,behavior,vault)
    if legacy:
        i['historical_schema_migration']={'source':'Actual portfolio-v1 response','new_model_fields_not_claimed':True}
        if i['origin']=='MODEL_INFERENCE' and not i.get('expected_property'):
            return None,{'disposition':'BEHAVIOR_OBSERVATION_ONLY','original_proposal':deepcopy(value),'reason':'Historical implementation inference has no independently specified security goal; retained as observation'}
        i.setdefault('expected_property',i['statement'])
        i.setdefault('protected_asset_or_security_decision','Documented API contract' if i['origin']=='EXPLICIT_CONTRACT' else 'Source-bound proposed security decision; applicability unproven')
        i.setdefault('evidence_plan',[{'goal':'Review additional operation source before evaluating the historical proposal','gap_kind':'OTHER_QUERYABLE','required_relations':[],
          'expected_evidence':'Exact additional method source, not authority or runtime proof','claim_effect':'SOURCE_OBSERVATION_ONLY'}])
        i['evidence_plan_origin']='DECLARED_LEGACY_SCHEMA_SOURCE_REVIEW_DEFAULT; not a reconstructed model plan'
    if not isinstance(i.get('expected_property'),str) or not i['expected_property'].strip() or not isinstance(i.get('protected_asset_or_security_decision'),str) or not i['protected_asset_or_security_decision'].strip():
        raise ValueError('Independent expected_property and protected asset/security decision required')
    if 'evidence_plan' not in i:raise ValueError('Explicit evidence_plan required; prose violation_conditions remain prose')
    jsonschema.Draft202012Validator(evidence_plan_schema()).validate(i['evidence_plan'])
    if admission is not None:i['evidence_plan_validation']=admission
    if not legacy:
        schema=invariant_output_schema()
        if not require_canonical and 'canonical_property' not in i:
            i['canonical_property']={k:'UNKNOWN' for k in ('protected_asset','subject_role','operation','required_property','boundary','scope')}
            i['applicability']={'preconditions':deepcopy(i['preconditions']),'known':[],'unknown':['Historical response omitted canonical semantics']}
            i['violation_predicate']={k:'UNKNOWN' for k in ('actor_or_input_condition','observed_condition','expected_condition')}
            i['canonical_migration_status']='UNKNOWN_NOT_MODEL_PROPOSED'
        jsonschema.Draft202012Validator(schema).validate(i)
        if require_canonical and i['canonical_property']['required_property']==i['property_name']:raise ValueError('Canonical property cannot just copy property_name')
    if i['origin']=='EXPLICIT_CONTRACT':
        i.setdefault('contract_context',{'documented_contract_refs':i['contract_refs'],'dependency_version':'UNKNOWN','callers':'UNKNOWN','usage_context':i.get('preconditions',[]),'consequence_of_violation':'UNKNOWN_REQUIRES_INVESTIGATION'})
    i['investigation_state']='UNACTIONABLE_INVARIANT_PROPOSAL' if not i.get('evidence_plan') or all(p.get('claim_effect')=='CONTEXT_ONLY' for p in i['evidence_plan']) else 'REQUIRES_SOURCE_BOUND_PLAN_COMPILATION'
    i['quality_status']='CONTRACT_PROPERTY_PROPOSED' if i['origin']=='EXPLICIT_CONTRACT' else 'SECURITY_INVARIANT_PROPOSED'
    i['behavior_ids']=[behavior['behavior_id']]
    i['canonical_target_entities']=sorted({min(model.equivalent_declarations(e)) for e in [behavior.get('anchor_entity_id',behavior['primary_entity_ids'][0])]})
    from .research_identity import canonical_property_key
    i['semantic_key']=canonical_property_key(i,model.source_hash) or semantic_invariant_key(i,model,vault)
    i['invariant_id']='invariant-'+i['semantic_key'][:32]
    return i,None

def semantic_invariant_key(i,model,vault):
    import re
    normalize=lambda value:' '.join(re.sub(r'[^a-z0-9]+',' ',str(value).casefold()).split())
    prop=normalize(i.get('normalized_property',i['property_name']));scope=normalize(i.get('semantic_scope',i.get('scope','')));preconditions=[normalize(p) for p in i['preconditions']]
    targets=i.get('canonical_target_entities',[]);permission_args=set()
    text=' '.join([i['statement']]+i['violation_conditions']) if all(isinstance(v,str) for v in i['violation_conditions']) else i['statement']
    # A narrow source-bound normalization for the same permission-gated return
    # policy. It is an identity aid, never authority or guard-effectiveness proof.
    for ref in i['evidence_refs']:
        r=vault.get(ref)
        if r['kind']=='SOURCE':permission_args.update(re.findall(r'checkPermission\s*\(\s*([A-Za-z_$][\w.$]*)\s*\)',r['source']))
    if len(targets)==1 and len(permission_args)==1 and re.search(r'permission|unauthori[sz]|authori[sz]|ADMINISTER',text,re.I) and re.search(r'validation|response|result|proceed',text,re.I):
        method=model.entities[targets[0]]['qualified_name'].rsplit('.',1)[-1]
        stripped=re.sub(r'[A-Za-z_$][\w.$]*\.'+re.escape(method)+r'(?:\([^)]*\))?','TARGET',str(i.get('scope','')))
        scope_words=set(normalize(stripped).split())
        generic=all(re.fullmatch(r'the (?:method|endpoint) is invoked(?: in a .* environment where .* is the applicable permission)?\.?',p,re.I) for p in i['preconditions'])
        if scope_words<={'executions','of','target','validation','endpoint','method'} and generic:
            prop='PERMISSION_GATES_VALIDATION_RESULT:'+next(iter(permission_args));scope='EXACT_TARGET_METHOD';preconditions=['METHOD_INVOKED; PERMISSION_CONTRACT_APPLICABILITY_UNKNOWN']
    return digest([model.source_hash,prop,targets,scope,i.get('subject_role','UNKNOWN'),i.get('resource_role',i.get('protected_asset_or_security_decision')),i.get('action_role','UNKNOWN'),preconditions])

def merge_semantic_invariant(previous,current):
    if previous['semantic_key']!=current['semantic_key']:raise ValueError('Different semantic property/scope cannot merge')
    from .research_identity import merge_variants
    return merge_variants(previous,current)
    merged=deepcopy(previous)
    for field in ('behavior_ids','evidence_refs','contract_refs','unknowns','assumptions','preconditions','required_relations','violation_conditions','falsification_conditions','evidence_plan'):
        merged[field]=list({digest(v):v for v in previous.get(field,[])+current.get(field,[])}.values())
    variant=lambda x:{k:deepcopy(x.get(k)) for k in ('behavior_id','origin','property_name','scope','preconditions','expected_property','protected_asset_or_security_decision')}
    merged['source_variants']=list({digest(v):v for v in previous.get('source_variants',[variant(previous)])+current.get('source_variants',[variant(current)])}.values())
    merged['origin_variants']=sorted({v['origin'] for v in merged['source_variants']})
    merged['scopes']=list({digest(v):v for v in previous.get('scopes',[previous.get('scope')])+current.get('scopes',[current.get('scope')])}.values())
    if len(merged['origin_variants'])>1:merged['origin']='MODEL_INFERENCE';merged['project_contract_established']=False
    return merged
