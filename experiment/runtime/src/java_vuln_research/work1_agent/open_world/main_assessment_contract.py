"""Versioned default-controller argument boundary; historical v2 stays immutable."""
from copy import deepcopy
from .proof_obligations import FAMILIES,obligations
from .assessment_contract_v2 import clause_schema,to_assessor_argument

VERSION='main-assessment-v2'


def field_types():
    return {'argument':'object or null; null is permitted when no argument is supported',
        'proof_family':'string from the supplied proof-family registry',
        'applicability_basis':'string, never an array or null; use UNKNOWN if unestablished',
        'conditions':'array; use [] if unestablished', 'unknowns':'array; retain unresolved unknowns',
        'proof':'object keyed by the selected family obligation names; unsupported clauses may be null',
        'proof.protection':'null if effectiveness is unknown; an object requires effective:boolean grounded in evidence; never default to false'}

def source_steps_schema():
    return {'type':'array','minItems':2,'maxItems':12,'items':{'type':'object','additionalProperties':False,
      'required':['evidence_id','method_id','line','expression','role'],
      'properties':{'evidence_id':{'type':'string','minLength':1},'method_id':{'type':'string','minLength':1},
        'line':{'type':'integer','minimum':1},'end_line':{'type':'integer','minimum':1},
        'expression':{'type':'string','minLength':1},'role':{'enum':['SOURCE','PROPAGATION','GUARD','SINK']}}}}

def argument_schema(proof_family=None):
    variants=[{'type':'null'}]
    for family in ([proof_family] if proof_family in FAMILIES else FAMILIES):
        props={'proof_family':{'const':family},'applicability_basis':{'type':'string'},
          'conditions':{'type':'array'},'unknowns':{'type':'array'},
          'proof':{'type':'object','additionalProperties':False,'properties':{
            name:{'anyOf':[{'type':'null'},clause_schema(name=='protection')]} for name in obligations(family)}}}
        if family=='DATA_INTERPRETER':props['source_steps']=source_steps_schema()
        variants.append({'type':'object','additionalProperties':False,'required':['proof_family','applicability_basis','conditions','unknowns','proof'],'properties':props})
    return {'oneOf':variants}

def response_contract(role,proof_family=None):
    from .reference_protocol import response_contract as legacy
    if role not in ('assess','investigate'):raise ValueError('Main assessment contract is stage-bound')
    value=legacy(role);value['contract_version']=VERSION
    # Envelope validation checks the container only. The controller consumes
    # this proposal independently, so an invalid argument cannot discard a
    # separate valid follow-up action from the same paid response.
    value['properties']['argument']={'type':['object','null'],'proposal_schema':argument_schema(proof_family)}
    from .atomic_submission import resolution_schema,review_schema
    value['properties']['gap_resolutions']={'type':'array','items':resolution_schema()}
    value['properties']['claim_reviews']={'type':'array','items':review_schema()}
    from .obligation_review import review_schema as obligation_schema
    value['properties']['obligation_reviews']={'type':'array','items':obligation_schema()}
    return value

def normalize_argument(value,previous_unknowns,proof_family=None):
    import jsonschema
    from .uncertainty_protocol import retain_unknowns
    jsonschema.Draft202012Validator(argument_schema(proof_family)).validate(value)
    if value is None:return None
    result=deepcopy(value)
    result['unknowns']=retain_unknowns(previous_unknowns,result['unknowns'])['unknowns']
    # Null means unestablished, not an executable guard clause or an empty fact.
    return to_assessor_argument(result)
