"""Source-bound behavior facts; no security or attacker inference from API names."""
from copy import deepcopy
from .standalone_common import digest

FACT_FIELDS=('actors','inputs','state_reads','state_writes','transformations','control_conditions','calls','external_effects','resources','trust_boundaries','authority_relations','error_and_fallback_paths','lifecycle_events','observed_relations')
ORIGINS={'NATIVE_STATIC_RELATION','FRAMEWORK_MODEL_RELATION','FRAMEWORK_MODELLED','RUNTIME_OBSERVATION','SOURCE_SYNTAX_OBSERVATION','MODEL_INFERENCE'}
COVERAGE=('source_complete','callers_complete','dataflow_complete','controlflow_complete','framework_semantics_complete')

def refs_valid(refs,vault):
    return isinstance(refs,list) and bool(refs) and all(isinstance(i,str) and i in vault.records and vault.get(i)['source_hash']==vault.source_hash for i in refs)

def neutral(value):
    if not isinstance(value,dict):raise ValueError('Object required')
    if any(k in value for k in ('cwe','cwe_id','target_cwe','supported_cwes')) or value.get('cwe_classification') is not None:raise ValueError('Classification is not a discovery input')

def validate_behavior(value,model,vault):
    neutral(value);b=deepcopy(value)
    if b.get('source_hash')!=model.source_hash or not b.get('behavior_id'):raise ValueError('Behavior source/identity required')
    if not b.get('primary_entity_ids') or any(i not in model.entities for i in b['primary_entity_ids']):raise ValueError('Canonical behavior entities required')
    if not b.get('source_locations') or not refs_valid(b.get('evidence_refs'),vault):raise ValueError('Behavior needs observed source evidence')
    verified={r:vault.get(r) for r in b['evidence_refs']};source_records=[p for p in verified.values() if p['kind']=='SOURCE']
    for location in b['source_locations']:
        if not all(location.get(k) for k in ('path','start_line','end_line','file_hash')):raise ValueError('Exact behavior location required')
        if not any(p['path']==location['path'] and p['file_hash']==location['file_hash'] and p['start_line']<=location['start_line']<=location['end_line']<=p['end_line'] for p in source_records):raise ValueError('Behavior location outside observed source')
    for key in FACT_FIELDS:
        facts=b.setdefault(key,[])
        if facts=='UNKNOWN':continue
        if not isinstance(facts,list):raise ValueError('Behavior facts must be a list or UNKNOWN')
        for fact in facts:
            if not isinstance(fact,dict) or fact.get('origin') not in ORIGINS or not isinstance(fact.get('evidence_refs'),list) or not fact['evidence_refs'] or not set(fact['evidence_refs'])<=set(verified):raise ValueError('Every behavior fact needs origin and evidence')
            if fact.get('attacker_controlled') is True or fact.get('authority_established') is True:raise ValueError('Behavior observations cannot establish attacker authority')
            if fact['origin']=='MODEL_INFERENCE' and fact.get('status')!='PROPOSED_UNVERIFIED':raise ValueError('Inferred behavior is not an observed fact')
    coverage=b.setdefault('coverage',{})
    vector=('entry_coverage','caller_coverage','dataflow_coverage','field_coverage','control_coverage','guard_coverage','effect_coverage','framework_coverage','exception_coverage')
    legacy={k:v for k,v in coverage.items() if type(v)is bool}
    if legacy:b['legacy_coverage_not_proof']=legacy
    coverage={k:coverage.get(k,'UNKNOWN') for k in vector}|{'truncation':coverage.get('truncation',[])}
    if any(coverage[k] not in ('COMPLETE','PARTIAL','UNKNOWN') for k in vector):raise ValueError('Coverage vector requires explicit states')
    b['coverage']=coverage
    b.setdefault('unknowns',[]);b.setdefault('status','OBSERVED_PARTIAL');return b

def behavior_identity(source_hash,entities,boundary):return 'behavior-'+digest([source_hash,sorted(entities),boundary])[:32]
