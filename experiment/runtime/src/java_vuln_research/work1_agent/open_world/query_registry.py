"""Installed producers and their exact claim limits, shared by every query consumer."""
from pathlib import Path
import hashlib
from copy import deepcopy
from .relation_traversal import QUERY_RELATIONS

_NATIVE=('LOCAL_DATAFLOW_ENDPOINTS','INTERPROCEDURAL_DATAFLOW_ENDPOINTS','CONTROL_FLOW_EDGES','PROJECT_TYPES','PROJECT_METHODS','CALL_RELATIONS','FIELD_READ_WRITE','LOCAL_DATA_DEPENDENCY','INTERPROCEDURAL_DATAFLOW','CONTROL_BRANCHES','CONTROL_DEPENDENCY','ANNOTATION_AND_FRAMEWORK_FACTS','EXTERNAL_EFFECTS','EXPRESSION_FACTS','CONFIGURATION_FACTS','ASYNC_RELATIONS','EXCEPTION_AND_FALLBACK','PARAMETER_FACTS','PERSISTENCE_RELATIONS')
_FROZEN=set(QUERY_RELATIONS)|{'PATH_TRANSFORMATIONS','PATH_CONSUMERS','PROCESS_EXECUTION_SEMANTICS'}
_ALIASES={'EXPRESSION_FACTS':'LOCAL_EXPRESSION_SEMANTICS','LOCAL_DATAFLOW_ENDPOINTS':'LOCAL_VALUE_PROPAGATION','INTERPROCEDURAL_DATAFLOW_ENDPOINTS':'INTERPROCEDURAL_VALUE_PROPAGATION'}
QUERY_CAPABILITY_REGISTRY={}
for query in sorted(set(_NATIVE)|_FROZEN):
    capability=_ALIASES.get(query,query)
    flow=query.endswith('_ENDPOINTS')
    QUERY_CAPABILITY_REGISTRY[capability]={
        'capability_id':capability,'frozen_query_id':query if query in _FROZEN else None,
        'native_query_id':query if query in _NATIVE else None,
        'execution_mode':'CODEQL_NATIVE' if query in _NATIVE else 'FROZEN_ONLY',
        'required_roles':['source_expression','target_expression'] if flow else ['method'],
        'required_relations':['DATA_DEPENDENCY'] if flow else [],
        'claim_effect':'ESTABLISH_LOCAL_TYPED_DATAFLOW_ONLY' if query=='LOCAL_DATAFLOW_ENDPOINTS' else
            'ESTABLISH_BRIDGED_STATIC_FLOW_ONLY' if flow else
            'SOURCE_EXPRESSION_FACT_ONLY' if query=='EXPRESSION_FACTS' else 'STATIC_OBSERVATION_ONLY',
        'native_enabled':query not in ('LOCAL_DATA_DEPENDENCY','INTERPROCEDURAL_DATAFLOW'),
        'unavailable_reason':('Legacy unbound native flow is disabled; bind exact endpoint roles' if query in ('LOCAL_DATA_DEPENDENCY','INTERPROCEDURAL_DATAFLOW') else
            'No installed native producer for this frozen semantic lookup' if query not in _NATIVE else None),
        'result_limits':['EMPTY/PARTIAL are not absence or gap closure','ERROR/TIMEOUT are producer failures, not EMPTY']}
QUERY_CAPABILITY_REGISTRY['SOURCE_OBSERVATION']={'capability_id':'SOURCE_OBSERVATION','frozen_query_id':None,'native_query_id':None,
    'source_operation':'read_source','execution_mode':'SOURCE_READER','required_roles':['method'],'required_relations':[],
    'claim_effect':'SOURCE_OBSERVATION_ONLY','native_enabled':False,'unavailable_reason':'Source is not a native relation producer'}
QUERY_CAPABILITY_REGISTRY['EXTERNAL_MATERIAL']={'capability_id':'EXTERNAL_MATERIAL','frozen_query_id':None,'native_query_id':None,
    'execution_mode':'UNAVAILABLE_WITH_REASON','required_roles':[],'required_relations':[],'claim_effect':'NONE',
    'native_enabled':False,'unavailable_reason':'Deployment, permissions, runtime behavior and external contracts require corresponding material'}

GAP_CAPABILITIES={
 'ACTOR_ORIGIN':('CALL_RELATIONS','PARAMETER_FACTS'),'AUTHORITY_BASIS':('ANNOTATION_AND_FRAMEWORK_FACTS','CONTROL_DEPENDENCY'),
 'DATA_PROPAGATION':('LOCAL_VALUE_PROPAGATION','INTERPROCEDURAL_VALUE_PROPAGATION','FIELD_READ_WRITE'),
 'CONTROL_GUARD':('CONTROL_DEPENDENCY','CONTROL_BRANCHES','CONTROL_FLOW_EDGES'),
 'STATE_TRANSITION':('FIELD_READ_WRITE','PERSISTENCE_RELATIONS','CONTROL_FLOW_EDGES'),
 'EXTERNAL_EFFECT':('EXTERNAL_EFFECTS',),'CONFIGURATION_BINDING':('CONFIGURATION_FACTS','FIELD_READ_WRITE'),
 'INTERPRETER_SEMANTICS':('PROCESS_EXECUTION_SEMANTICS','EXTERNAL_MATERIAL'),
 'PATH_SEMANTICS':('PATH_TRANSFORMATIONS','PATH_CONSUMERS','LOCAL_EXPRESSION_SEMANTICS'),
 'LIFECYCLE':('CALL_RELATIONS','EXCEPTION_AND_FALLBACK','CONTROL_FLOW_EDGES'),
 'CONCURRENCY':('ASYNC_RELATIONS','FIELD_READ_WRITE'),'COUNTEREVIDENCE':('CONTROL_BRANCHES',),
 'DETERMINISTIC_COUNTEREXAMPLE':('EXTERNAL_MATERIAL',),'CALLER_ORIGIN':('CALL_RELATIONS',),
 'FIELD_WRITER':('FIELD_READ_WRITE',),'FRAMEWORK_CONTRACT':('ANNOTATION_AND_FRAMEWORK_FACTS',),
 'RUNTIME_SEMANTICS':('EXTERNAL_MATERIAL',),'OTHER_QUERYABLE':('SOURCE_OBSERVATION',),
 'UNKNOWN_UNCLASSIFIED':('EXTERNAL_MATERIAL',),'EXTERNAL_MATERIAL_REQUIRED':('EXTERNAL_MATERIAL',),
 'PATH_SCOPE_CHECK':('PATH_TRANSFORMATIONS','CALL_RELATIONS','LOCAL_EXPRESSION_SEMANTICS'),
 'INTERPRETER_BOUNDARY':('PROCESS_EXECUTION_SEMANTICS','CALL_RELATIONS','FIELD_READ_WRITE')}

NATIVE_QUERY_IDS=frozenset(c['native_query_id'] for c in QUERY_CAPABILITY_REGISTRY.values() if c.get('native_query_id'))
FROZEN_QUERY_IDS=frozenset(c['frozen_query_id'] for c in QUERY_CAPABILITY_REGISTRY.values() if c.get('frozen_query_id'))
# Read-only compatibility views, never independent registries.
GAP_QUERIES={kind:list(dict.fromkeys(c['frozen_query_id'] or c['native_query_id'] or ('SOURCE' if c.get('source_operation') else '')
    for c in (QUERY_CAPABILITY_REGISTRY[n] for n in names) if c.get('frozen_query_id') or c.get('native_query_id') or c.get('source_operation')))
    for kind,names in GAP_CAPABILITIES.items()}

def capabilities_for_gap(kind):
    if kind not in GAP_CAPABILITIES:
        return [{**deepcopy(QUERY_CAPABILITY_REGISTRY['EXTERNAL_MATERIAL']),'unavailable_reason':'Unregistered gap kind: '+str(kind)}]
    return [deepcopy(QUERY_CAPABILITY_REGISTRY[n]) for n in GAP_CAPABILITIES[kind]]

def query_capability(query):
    matches=[c for c in QUERY_CAPABILITY_REGISTRY.values() if query in (c.get('frozen_query_id'),c.get('native_query_id'))]
    if len(matches)!=1:raise ValueError('Query has no unique registered capability: '+str(query))
    return deepcopy(matches[0])

def template_receipt(query):
    cap=query_capability(query)
    if cap.get('native_query_id')!=query or not cap.get('native_enabled'):return {'status':'UNAVAILABLE_WITH_REASON','reason':cap['unavailable_reason']}
    path=Path(__file__).resolve().parents[4]/'codeql/open_world'/(query+'.ql')
    if not path.is_file():return {'status':'UNAVAILABLE_WITH_REASON','reason':'Installed template missing: '+query}
    return {'status':'INSTALLED','query_id':query,'path':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'executed':False}

def validate_registry():
    rows=[]
    for kind,names in GAP_CAPABILITIES.items():
        for name in names:
            assert name in QUERY_CAPABILITY_REGISTRY
            cap=QUERY_CAPABILITY_REGISTRY[name]
            assert cap.get('frozen_query_id') in _FROZEN or cap.get('native_query_id') in _NATIVE or cap.get('source_operation') or cap.get('unavailable_reason')
            rows.append({'gap_kind':kind,'capability_id':name,'producer':cap['execution_mode']})
    for query in NATIVE_QUERY_IDS:
        cap=query_capability(query)
        if cap['native_enabled']:assert template_receipt(query)['status']=='INSTALLED'
    return {'status':'PASS','gap_routes':rows,'unregistered_query_ids':[],'new_native_queries':0}
