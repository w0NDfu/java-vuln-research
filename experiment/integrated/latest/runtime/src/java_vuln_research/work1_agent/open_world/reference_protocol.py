"""Resolve only materialized citations to their exact delivered producer evidence."""
from copy import deepcopy
import re
from context_serialization import pack,unpack
from .standalone_common import digest

EVIDENCE_FIELDS={'evidence_refs','contract_refs','version_evidence_refs','resolution_refs','source_evidence_refs'}

class ProposalShapeError(ValueError):
    def __init__(self,pointer,expected,actual):
        self.pointer=pointer;self.expected=expected;self.actual=actual
        super().__init__(f'{pointer}: expected {expected}, got {actual}')
    def record(self):
        return {'json_pointer':self.pointer,'error_code':'INVALID_SCHEMA','expected_type':self.expected,'actual_type':self.actual}

def require_object(value,pointer):
    if not isinstance(value,dict):raise ProposalShapeError(pointer,'object',type(value).__name__)
    return value

def require_list(value,pointer):
    if not isinstance(value,list):raise ProposalShapeError(pointer,'array',type(value).__name__)
    return value

def response_contract(role):
    """One host-selected contract, used in the wire and at execution. No negotiation."""
    if role=='native_reassess':
        from .bounded_reassessment import response_schema
        return response_schema()
    obj={'type':'object'};array={'type':'array','items':obj}
    fields={
      'behavior_portfolio_review':{'results':array},
      'understand':{'summary':{'type':'string'},'evidence_refs':{'type':'array'},'ordinary_method_selections':{'type':'array'}},
      'infer':{'invariants':array},
      'invariant_plan_repair':{'evidence_plan':array},
      'violation':{'violation_hypotheses':array,'unknowns':{'type':'array'},'new_unknowns':{'type':'array'},'evidence_role_bindings':obj,'gap_resolutions':array,'new_gaps':{'type':'array'},'actions':array},
      'invariant_investigate':{'actions':array,'gap_resolutions':array,'new_gaps':{'type':'array'}},
      'assess':{'argument':{'type':['object','null']},'decision':{'type':'string'},'actions':array,'unknowns':{'type':'array'},'new_gaps':{'type':'array'},'gap_resolutions':array,'missing_obligations':{'type':'array'}},
      'invariant_review':{'verdict':{'type':'string'},'reason':{'type':'string'},'evidence_refs':{'type':'array'},'unresolved_critical':{'type':'array'}},
      'classification':{'type':{'type':'string'},'cwe':{'type':['string','integer']}},
      # Explicit host roles for the existing standalone-v1 consumer. They are
      # never inferred from the model response or aliased to modern proof stages.
      'discovery':{'hypotheses':array,'notes':{'type':'array'}},
      'reasoning':{'hypothesis_id':{'type':'string'},'source_evidence_refs':{'type':'array'},'program_relation_refs':{'type':'array'},'claim_scope':{'type':'string'},'claim_statement':{'type':'string'},'resolutions':array,'scope_reviews':array,'new_gaps':array,'unknowns':{'type':'array'},'protection_checks':array,'counterevidence_to_check':array,'input_or_state_origin':array,'sensitive_effect_or_asset':array,'entities':{'type':'array'},'actions':array,'decision':{'type':'string'},'claim':{'type':['object','null']}},
      'verification':{'reviews':array}
    }
    key={'violation_reassess':'violation','investigate':'assess'}.get(role,role)
    if key not in fields:raise ValueError('Undeclared response role: '+role)
    required={'behavior_portfolio_review':['results'],'understand':['summary','evidence_refs'],'infer':['invariants'],'violation':['violation_hypotheses'],'invariant_investigate':[],'assess':['argument'],'invariant_review':['verdict','reason','evidence_refs','unresolved_critical'],'classification':['cwe']}
    required.update(discovery=['hypotheses'],reasoning=[],verification=['reviews'])
    required['invariant_plan_repair']=['evidence_plan']
    return {'type':'object','required':required[key],'properties':deepcopy(fields[key]),'contract_version':'runloop-v1','role':role}

def declared_contract(context,role):
    contract=context.get('response_schema')
    if contract is not None:
        if context.get('static_conditional_contract') in ('STATIC_CONDITIONAL_V6','STATIC_CONDITIONAL_V7'):
            from .conditional_static import response_contract as static_contract
            if role not in ('investigate','invariant_review') or contract!=static_contract(review=role=='invariant_review'):raise ValueError('Unrecognized static conditional contract')
            return contract
        if contract!=response_contract(role):
            from .main_assessment_contract import response_contract as main_contract
            family=(context.get('violation_hypothesis') or {}).get('proof_family')
            if role not in ('assess','investigate') or contract not in (main_contract(role),main_contract(role,proof_family=family)):raise ValueError('Unrecognized host response contract')
        return contract
    contract=response_contract(role)
    # Historical prompts did not authorize atomic updates/actions in reassessment.
    if role in ('violation','violation_reassess'):
        for key in ('gap_resolutions','new_gaps','actions'):contract['properties'].pop(key,None)
    return contract

def check_schema(value,schema,pointer):
    import jsonschema
    error=next(iter(jsonschema.Draft202012Validator(schema).iter_errors(value)),None)
    if error is not None:
        path=pointer+''.join('/'+str(p).replace('~','~0').replace('/','~1') for p in error.absolute_path)
        raise ProposalShapeError(path,str(error.validator_value),type(error.instance).__name__)

def validate_proposal(value,pointer,kind=None):
    """Check nested containers before existing semantic validators see them."""
    require_object(value,pointer)
    if 'depends_on' in value:raise ProposalShapeError(pointer+'/depends_on','no undeclared dependency protocol',type(value['depends_on']).__name__)
    for name in ('canonical_property','applicability','violation_predicate','evidence_role_bindings','proof'):
        if name in value:require_object(value[name],pointer+'/'+name)
    if 'proof' in value:
        for name,clause in value['proof'].items():
            if clause is not None:validate_proposal(clause,pointer+'/proof/'+name)
    for name in ('results','invariants','violation_hypotheses','actions','gap_resolutions','evidence_plan','required_relations','source_witnesses'):
        if name in value:
            require_list(value[name],pointer+'/'+name)
            if name not in ('required_relations',):
                for n,item in enumerate(value[name]):validate_proposal(item,f'{pointer}/{name}/{n}')
    for n,plan in enumerate(value.get('evidence_plan',[])):
        pp=f'{pointer}/evidence_plan/{n}'
        for name,spec in require_object(plan.get('roles',{}),pp+'/roles').items():
            require_object(spec,pp+'/roles/'+name)
            if 'source_location' in spec:require_object(spec['source_location'],pp+'/roles/'+name+'/source_location')
        for j,relation in enumerate(require_list(plan.get('required_relations',[]),pp+'/required_relations')):require_object(relation,pp+f'/required_relations/{j}')
    for name in EVIDENCE_FIELDS|{'relation_refs','entity_ids','fact_ids'}:
        if name in value:
            require_list(value[name],pointer+'/'+name)
            # Citation descriptors are validated by the unchanged resolver.
            if name not in EVIDENCE_FIELDS:
                for n,item in enumerate(value[name]):
                    if not isinstance(item,str):raise ProposalShapeError(f'{pointer}/{name}/{n}','string',type(item).__name__)
    for name in ('unknowns','new_unknowns','new_gaps'):
        if name in value:
            # Strings and question objects remain distinct and verbatim.
            for n,item in enumerate(require_list(value[name],pointer+'/'+name)):
                if not isinstance(item,(str,dict)):raise ProposalShapeError(f'{pointer}/{name}/{n}','string or question object',type(item).__name__)
    return value

def delivery_manifest(request_id,body,context,wire_hash,*,source_hash=None):
    sources=list(context.get('source_windows',[]));queries=list(context.get('query_results',[]));tools=list(context.get('tool_results',[]));entities=list(context.get('entities',[]))
    relations=list(context.get('relations',[]))+[r for s in context.get('operation_slices',[]) for r in s.get('typed_relations',[])]
    # The old consumer has a distinct, explicitly selected request layout.
    # Catalogs are never searched for producer IDs or promoted into a delivery.
    role=context.get('role')
    if role=='discovery':
        for packet in context.get('mechanism_batch',[]):
            sources.extend(packet.get('source_evidence',[]));queries.extend(packet.get('program_evidence',[]))
    elif role=='reasoning':
        active=context.get('active_evidence_state',{});sources.extend(active.get('source_windows',[]));queries.extend(active.get('query_results',[]));relations.extend(active.get('relations',[]));entities.extend(active.get('entities',[]))
        for record in context.get('expanded_evidence',[]):
            (sources if record.get('kind')=='SOURCE' else queries if record.get('kind')=='PROGRAM_QUERY' else tools).append(record)
    elif role=='verification':sources.extend(context.get('source_evidence',[]))
    visible=sources+queries+tools
    for q in queries:relations.extend(q.get('relations',[]))
    relations=list({r['relation_id']:r for r in relations}.values())
    return {'request_id':request_id,'wire_sha256':wire_hash,'source_hash':source_hash or context.get('source_hash',context.get('behavior',{}).get('source_hash')),
      'source_windows':[{k:p.get(k) for k in ('evidence_id','source_hash','file_hash','entity_id','path','file','method_id','content_sha256','start_line','end_line')} for p in sources],
      'producer_records':[{k:p.get(k) for k in ('evidence_id','source_hash','query_hash','database_hash','status','execution_mode','materialized_relation_ids')} for p in visible],
      'delivered_relation_bindings':[{'relation_id':r['relation_id'],'source':r['source'],'target':r['target'],'source_hash':r.get('source_hash'),'artifact_hash':r.get('artifact_hash'),'producer_evidence_ids':[q['evidence_id'] for q in queries if r['relation_id'] in q.get('materialized_relation_ids',[]) or any(x['relation_id']==r['relation_id'] for x in q.get('relations',[]))]} for r in relations],
      'entities':deepcopy(entities),'catalog_ids_are_not_read_evidence':True}

def normalize_citations(response,context):
    visible={p['evidence_id']:p for p in context.get('source_windows',[])+context.get('query_results',[])+context.get('tool_results',[])}
    objects={};trace=[]
    def register(identity,parents,value,path):
        parents=list(dict.fromkeys(parents))
        if not identity or not parents or not set(parents)<=set(visible):return
        previous=objects.get(identity)
        if previous and previous['parents']!=parents:
            # Multiple equally valid producer records are retained; no guessed ID.
            parents=list(dict.fromkeys(previous['parents']+parents))
        objects[identity]={'parents':parents,'object_sha256':digest(value),'payload_path':path}
    for index,p in enumerate(context.get('source_windows',[])):
        register(p.get('entity_id'),[p['evidence_id']],p,['source_windows',index])
    for index,f in enumerate(context.get('behavior',{}).get('facts',[])):
        parents=f.get('evidence_refs',[]);register(f.get('fact_id'),parents,f,['behavior','facts',index])
        relation=f.get('value',{}).get('relation')
        if relation:register(relation.get('relation_id'),parents,relation,['behavior','facts',index,'value','relation'])
    for index,r in enumerate(context.get('relations',[])):
        parents=[q['evidence_id'] for q in context.get('query_results',[]) if r['relation_id'] in q.get('materialized_relation_ids',[])]
        register(r['relation_id'],parents,r,['relations',index])
        for endpoint in ('source','target'):
            e=next((e for e in context.get('entities',[]) if e['entity_id']==r[endpoint]),None)
            if e:register(e['entity_id'],parents,e,['entities',e['entity_id']])
    encoded=None
    def expand(value):
        nonlocal encoded
        if isinstance(value,dict) and set(value)=={'$metadata_ref'}:
            if encoded is None:encoded,_=pack(context)
            if value['$metadata_ref'] not in encoded.get('_shared_metadata',{}):raise ValueError('Unknown response metadata reference')
            wrapper={**encoded,'_citation_resolution_probe':value}
            return unpack(wrapper)['_citation_resolution_probe']
        return value
    def refs(value):
        value=expand(value)
        if value is None:return []
        if not isinstance(value,list):raise ValueError('Evidence citations require an array or an exact admitted metadata-array reference')
        result=[]
        for raw in value:
            item=expand(raw)
            if isinstance(item,list):result.extend(refs(item));continue
            if isinstance(item,dict):
                identity=item.get('evidence_id')
                if identity not in visible:raise ValueError('Structured citation is not delivered evidence')
                actual=visible[identity]
                allowed={'evidence_id','path','line','lines','start_line','end_line','supports'}
                if item!=actual and set(item)-allowed:raise ValueError('Citation descriptor has unrecognized evidence claims')
                if 'path' in item and actual.get('path')!=item['path']:raise ValueError('Structured citation path mismatch')
                if 'lines' in item or 'line' in item or 'start_line' in item:
                    if actual.get('kind')!='SOURCE':raise ValueError('Source locator must cite an actual source window')
                    line=item.get('lines',item.get('line',item.get('start_line')))
                    match=re.fullmatch(r'\s*(\d+)\s*(?:[-–]\s*(\d+))?\s*',str(line))
                    if not match:raise ValueError('Structured citation range invalid')
                    first=int(match[1]);last=int(item.get('end_line',match[2] or first))
                    if not actual['start_line']<=first<=last<=actual['end_line']:raise ValueError('Structured citation outside delivered window')
                trace.append({'supplied':deepcopy(raw),'canonical_evidence_refs':[identity],'resolution':'EXACT_DELIVERED_RECORD','locator_retained':deepcopy(item)})
                result.append(identity)
            elif isinstance(item,str):
                if item in visible:result.append(item)
                elif item in objects:
                    binding=objects[item];result.extend(binding['parents']);trace.append({'supplied':item,'canonical_evidence_refs':binding['parents'],'resolution':'ACTUAL_MATERIALIZED_OBJECT_PRODUCER',**binding})
                else:
                    # Previous-page proof IDs are checked by joint reassembly.
                    # No catalog-only fact, relation or entity ID is promoted.
                    if not item.startswith('ow-evidence-'):raise ValueError('Citation is not materialized evidence or an actual delivered object')
                    result.append(item)
            else:raise ValueError('Invalid citation type')
        return list(dict.fromkeys(result))
    def walk(value):
        value=expand(value)
        if isinstance(value,dict):return {k:refs(v) if k in EVIDENCE_FIELDS else walk(v) for k,v in value.items()}
        if isinstance(value,list):return [walk(v) for v in value]
        return value
    normalized=walk(deepcopy(response));return normalized,trace
