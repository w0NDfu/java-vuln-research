"""Typed gap planning. Free text is retained, never keyword-routed."""
from copy import deepcopy

GAP_QUERY_MAP={
 'UNKNOWN_CALLER': [('CALL_RELATIONS','IN')],
 'UNKNOWN_CALLEE_OR_DISPATCH':[('CALL_RELATIONS','OUT')],
 'UNKNOWN_INPUT_ORIGIN':[('LOCAL_DATA_DEPENDENCY','IN'),('PARAMETER_FACTS','IN')],
 'UNKNOWN_PARAMETER_PROPAGATION':[('INTERPROCEDURAL_DATAFLOW','BOTH')],
 'UNKNOWN_FIELD_WRITER':[('FIELD_READ_WRITE','IN')],
 'UNKNOWN_CONFIGURATION_SOURCE':[('CONFIGURATION_FACTS','IN'),('FIELD_READ_WRITE','BOTH')],
 'UNKNOWN_EXTERNAL_EFFECT':[('EXTERNAL_EFFECTS','OUT')],
 'UNKNOWN_SHELL_INTERPRETATION':[('PROCESS_EXECUTION_SEMANTICS','OUT')],
 'UNKNOWN_AUTHORITY_OR_PERMISSION':[('ANNOTATION_AND_FRAMEWORK_FACTS','IN'),('CONTROL_DEPENDENCY','IN')],
 'UNKNOWN_GUARD':[('CONTROL_DEPENDENCY','IN')],
 'UNKNOWN_COUNTEREVIDENCE':[('CONTROL_DEPENDENCY','BOTH')],
 'UNKNOWN_ASYNC_HANDOFF':[('ASYNC_RELATIONS','BOTH')],
 'UNKNOWN_FRAMEWORK_CONTRACT':[('ANNOTATION_AND_FRAMEWORK_FACTS','BOTH')],
 'UNKNOWN_RUNTIME_SEMANTICS':[], 'UNKNOWN_UNCLASSIFIED':[]}
LEGACY={'CALL_CONTEXT':'UNKNOWN_CALLER','STATE':'UNKNOWN_FIELD_WRITER','DATA_ORIGIN':'UNKNOWN_INPUT_ORIGIN',
 'DATA_PROPAGATION':'UNKNOWN_PARAMETER_PROPAGATION','CONTROL':'UNKNOWN_GUARD','COUNTEREVIDENCE':'UNKNOWN_COUNTEREVIDENCE',
 'EFFECT':'UNKNOWN_EXTERNAL_EFFECT','ASYNC':'UNKNOWN_ASYNC_HANDOFF','CONFIGURATION':'UNKNOWN_CONFIGURATION_SOURCE'}

def validate_gaps(gaps,entities,known):
    if not isinstance(gaps,list):raise ValueError('evidence_gaps must be an array')
    seen=set()
    for g in gaps:
        if not isinstance(g,dict):raise ValueError('typed evidence gap required')
        if g.get('kind') in LEGACY:
            if not isinstance(g.get('entity_ids'),list) or not set(g['entity_ids'])<=set(entities):raise ValueError('invalid legacy gap entities')
            continue
        if any(k not in g for k in ('gap_id','kind','claim_impact','related_entity_ids','question','evidence_refs','status')):raise ValueError('missing structured gap fields')
        if g['gap_id'] in seen or not isinstance(g['gap_id'],str) or not g['gap_id']:raise ValueError('unique gap id required')
        seen.add(g['gap_id'])
        if g['status']=='RESOLVED':
            refs=g.get('resolution_refs')
            if not isinstance(g.get('resolution'),str) or not g['resolution'].strip() or not isinstance(refs,list) or not refs or any(not isinstance(r,str) or r not in known for r in refs):raise ValueError('resolved gap requires explicit delivered resolution evidence')
        if g['kind'] not in GAP_QUERY_MAP or g['claim_impact'] not in ('CRITICAL','APPLICABILITY') or g['status'] not in ('OPEN','PARTIAL','RESOLVED','UNSUPPORTED'):raise ValueError('invalid gap enum')
        if not isinstance(g['question'],str) or not 1<=len(g['question'])<=1200:raise ValueError('bounded gap question required')
        if not isinstance(g['related_entity_ids'],list) or not g['related_entity_ids'] or not set(g['related_entity_ids'])<=set(entities):raise ValueError('gap entities outside hypothesis')
        if not isinstance(g['evidence_refs'],list) or not g['evidence_refs'] or any(not isinstance(r,str) or r not in known for r in g['evidence_refs']):raise ValueError('gap refs must be delivered')

def plan_gaps(h):
    plans=[];unclassified=[]
    for g in h.get('evidence_gaps',[]):
        if g.get('status')=='RESOLVED':continue
        kind=LEGACY.get(g.get('kind'),g.get('kind'))
        seeds=g.get('related_entity_ids',g.get('entity_ids',[]))
        for query,direction in GAP_QUERY_MAP.get(kind,[]):
            for first in range(0,len(seeds),3):
                plans.append({'action':'open_world_program_analysis','operation':'program_fact_query',
                    'query_id':query,'seeds':seeds[first:first+3],'direction':direction})
        if not GAP_QUERY_MAP.get(kind):unclassified.append(deepcopy(g))
    # Preserve every original unknown; no caller/shell/etc. keyword inference.
    classified={g.get('question') for g in h.get('evidence_gaps',[])}
    unclassified += [{'kind':'UNKNOWN_UNCLASSIFIED','question':q,'status':'OPEN','claim_impact':'CRITICAL'} for q in h.get('unknowns',[]) if q not in classified]
    unique={}
    for p in plans:unique.setdefault((p['query_id'],p['direction'],tuple(p['seeds'])),p)
    return list(unique.values()),unclassified
