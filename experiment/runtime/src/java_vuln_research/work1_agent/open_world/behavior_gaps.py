"""Unknowns get investigation routes; classification cannot erase uncertainty."""
from copy import deepcopy
from .standalone_common import digest

from .query_registry import GAP_QUERIES


def input_contract(active_kinds):
    return {'required':['question','kind','claim_impact','related_entity_ids'],
        'required_applies_to':'New questions. Existing-question material refinements may use the minimal shape below.',
        'claim_impact':{'type':'string','enum':['CRITICAL','APPLICABILITY','CONTEXT'],
                        'prose_explanation_is_not_an_enum':True},
        'related_entity_ids':{'type':'array','minItems':1,'source':'Actually supplied canonical entity IDs'},
        'existing_question_material_refinement':{
            'required':['question','required_material'],
            'question':'Copy the exact question from the supplied unresolved gap catalog.',
            'required_material':['business_contract','framework_version','runtime_configuration'],
            'other_metadata':'Omit gap_id, kind, claim_impact and related_entity_ids, or preserve their exact existing values. Existing claims, impact and evidence remain host-owned.',
            'proof_progress':False,'conflicting_material':'Retain the current requirement and all unknowns; conflicting replacements are rejected.'},
        'known_query_routes':{k:v for k,v in GAP_QUERIES.items() if k in active_kinds},
        'all_supported_kinds':sorted(GAP_QUERIES),
        'registry_sha256':digest(GAP_QUERIES),
        'unknown_kind_route':'Bounded source investigation or explicit required_material; never a proof from missing data',
        'required_material':['business_contract','framework_version','runtime_configuration'],
        'critical_unknowns_cannot_be_deleted':True}

def gap(value,behavior_id,invariant_id,entities):
    g={'question':value} if isinstance(value,str) else deepcopy(value)
    if not isinstance(g,dict) or not isinstance(g.get('question'),str) or not g['question'].strip():raise ValueError('Explicit evidence question required')
    g.setdefault('kind','UNKNOWN_UNCLASSIFIED');g.setdefault('claim_impact','CRITICAL')
    if g['claim_impact'] not in ('CRITICAL','APPLICABILITY','CONTEXT'):raise ValueError('Unknown claim impact')
    g.setdefault('related_entity_ids',list(entities));g.setdefault('required_material',None)
    if not g['related_entity_ids']:raise ValueError('Question must have source context')
    g['behavior_id']=behavior_id;g['invariant_id']=invariant_id
    # Model-provided status is never a resolution proof.
    g['status']='OPEN';g['resolution_refs']=[]
    g['answerability']='EXTERNAL_MATERIAL_REQUIRED' if g['required_material'] in ('business_contract','framework_version','runtime_configuration') else 'EXECUTABLE_INVESTIGATION' if g['related_entity_ids'] else 'TEMPORARILY_UNANSWERABLE'
    g.setdefault('gap_id','gap-'+digest([behavior_id,invariant_id,' '.join(g['question'].split()).casefold()])[:32])
    g.setdefault('evidence_refs',[]);return g
