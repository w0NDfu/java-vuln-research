"""Short selectors in; exact unchanged proof clauses out. Never repair old answers."""
from copy import deepcopy
import re
from .standalone_common import digest
from .proof_obligations import obligations
from .assessment_contract_v2 import clause_errors,schema as argument_schema,to_assessor_argument
from .native_endpoint import parse_native_id

PROMPT='''Review only this existing hypothesis and the delivered evidence delta. Return native_reassess response_schema JSON, not a full argument dump. applicability_basis MUST be a string (use "UNKNOWN"), conditions MUST be a string array (use [] when no conditions are established); neither is null. Produce at most six concise observations. SOURCE uses only witness_ids from witness_catalog; do not copy evidence IDs or source lines. NATIVE_LOCAL selects a step_id and one of THAT STEP's allowed_slots, preferably its preferred_slot; never use a slot from another family. The host renders the exact producer endpoint statement, so no free-form statement or target override is allowed. Distinct observations may share a slot: each is checked and retained separately, without merging their claims or evidence into stronger proof. Exact duplicates are deduplicated. Unknowns are host-retained: review them by unknown_id; do not repeat their text or delete them. Use only required_proof_slots. Unsupported obligations remain absent, never fill them speculatively. No tools, new hypotheses, candidates, classification or Gap closure. Missing/partial rows never establish absence. Keep output concise (target 2048 visible tokens).'''

NATIVE_LOCAL_SLOTS=('observed','propagation','path_origin','path_transformations')
OBSERVATION_POLICY='independent-observations-first-valid-proof-v2'

def native_slots(family):
    required=obligations(family)
    return [slot for slot in NATIVE_LOCAL_SLOTS if slot in required]

def response_schema():
    text={'type':'string','minLength':1};ids={'type':'array','maxItems':4,'uniqueItems':True,'items':text}
    source={'type':'object','additionalProperties':False,'required':['kind','slot','statement','witness_ids'],
        'properties':{'kind':{'const':'SOURCE'},'slot':text,'statement':{'type':'string','minLength':8,'maxLength':600},'witness_ids':{**ids,'minItems':1},'effective':{'type':'boolean'}}}
    native={'type':'object','additionalProperties':False,'required':['kind','slot','step_id'],
        'properties':{'kind':{'const':'NATIVE_LOCAL'},'slot':text,'step_id':text}}
    unknown={'type':'object','additionalProperties':False,'required':['unknown_id','status','witness_ids'],
        'properties':{'unknown_id':text,'status':{'enum':['OPEN','SOURCE_ONLY_ANSWER']},'witness_ids':ids}}
    return {'type':'object','additionalProperties':False,
        'required':['decision','applicability_basis','conditions','observations','unknown_reviews','missing_obligations'],
        'properties':{'decision':{'enum':['INCONCLUSIVE_RETAIN','INCONCLUSIVE_NARROW','INCONCLUSIVE_DEFER']},
          'applicability_basis':text,'conditions':{'type':'array','maxItems':8,'items':{'type':'string','maxLength':300}},
          'observations':{'type':'array','maxItems':6,'items':{'oneOf':[source,native]}},
          'unknown_reviews':{'type':'array','maxItems':16,'items':unknown},
          'new_unknowns':{'type':'array','maxItems':8,'items':text},
          'missing_obligations':{'type':'array','maxItems':32,'items':text}},
        'contract_version':'native-delta-v1','role':'native_reassess'}

def _point(point,sources):
    source=next(s for s in sources if s['path']==point['path'] and s['start_line']<=point['start_line']<=point['end_line']<=s['end_line'])
    if point['start_line']!=point['end_line']:raise ValueError('Multiline endpoint requires a dedicated witness contract')
    line=source['source'].splitlines()[point['start_line']-source['start_line']]
    # CodeQL Java columns are UTF-16, inclusive at the right endpoint.
    expression=line.encode('utf-16-le')[(point['start_column']-1)*2:point['end_column']*2].decode('utf-16-le')
    if not expression:raise ValueError('Empty Native endpoint span')
    return {**point,'expression':expression,'evidence_id':source['evidence_id']}

def build_context(previous,model,vault):
    sources=deepcopy(previous['source_windows']);queries=[]
    for q in previous['query_results']:
        record=vault.get(q['evidence_id'])
        if record.get('execution_mode')!='NATIVE_CODEQL_QUERY':raise ValueError('Only sealed Native query records are allowed')
        queries.append({k:deepcopy(record[k]) for k in ('evidence_id','query_id','status','source_hash','graph_hash','raw_nodes','relations','limitations','truncation_reasons')})
    family=previous['violation_hypothesis']['proof_family'];unknowns=previous['original_unknowns_unchanged']
    witnesses={};lookup={}
    for source in sources:
        for offset,line in enumerate(source['source'].splitlines()):
            if not line.strip():continue
            wid='w'+str(len(witnesses)+1);w={'evidence_id':source['evidence_id'],'line':source['start_line']+offset,'expression':line.strip()}
            witnesses[wid]=w;lookup[(source['evidence_id'],w['line'])]=wid
    native_steps={};relations=[];verified=model.proof_relations()
    for edge in previous['relations']:
        if verified.get(edge['relation_id'])!=edge:raise ValueError('Native relation not registered for proof')
        if edge['kind']!='DATA_DEPENDENCY' or edge.get('propagation_granularity')!='DIRECT_NATIVE_STEP':continue
        left=_point(parse_native_id(edge['raw_ids']['source']),sources);right=_point(parse_native_id(edge['raw_ids']['target']),sources)
        holders=[]
        for q in queries:
            for row in q['raw_nodes']:
                if row['kind']=='CALL' and row['path']==right['path'] and int(row['start_line'])==right['start_line']==int(row['end_line']) and int(row['start_column'])<=right['start_column']<=right['end_column']<=int(row['end_column']):holders.append(row['qualified_name'])
        claim=f"CODEQL direct local DATA_DEPENDENCY from {left['expression']} at {left['path']}:{left['start_line']}:{left['start_column']}-{left['end_column']} to {right['expression']} at {right['path']}:{right['start_line']}:{right['start_column']}-{right['end_column']}."
        if holders:claim+=' The target is within delivered Native call '+', '.join(sorted(set(holders)))+'.'
        claim+=' This establishes only these exact static points, not applicability, authority, runtime execution or security impact.'
        step='n'+str(len(native_steps)+1)
        native_steps[step]={'relation_id':edge['relation_id'],'source':left,'target':right,'target_enclosing_native_calls':sorted(set(holders)),
            'witness_ids':list(dict.fromkeys([lookup[(left['evidence_id'],left['start_line'])],lookup[(right['evidence_id'],right['start_line'])]])),
            'canonical_statement':claim,'allowed_slots':native_slots(family),
            'preferred_slot':next(slot for slot in ('propagation','path_origin','path_transformations','observed') if slot in native_slots(family))}
        relations.append(deepcopy(edge))
    context={'role':'native_reassess','source_hash':model.source_hash,'graph_hash':model.graph_hash,
        'existing_family':family,'required_proof_slots':list(obligations(family)),
        'invariant':{k:deepcopy(previous['invariant'][k]) for k in ('invariant_id','property_name','canonical_property','statement','origin','preconditions')},
        'hypothesis':{k:deepcopy(previous['violation_hypothesis'][k]) for k in ('hypothesis_id','claim','proof_family')},
        'source_windows':sources,'query_results':queries,'relations':relations,'witness_catalog':witnesses,'native_steps':native_steps,
        'unknown_catalog':{'u'+str(n+1):{'original_text':deepcopy(text),'host_retains_verbatim':True} for n,text in enumerate(unknowns)},
        'response_schema':response_schema(),'unselected_csv_rows_remain_undelivered':True,
        'field_types':{'applicability_basis':'non-null string; UNKNOWN if unestablished','conditions':'non-null array; [] if unestablished'},
        'unknown_reviews_do_not_close_claims':True,
        'observation_policy':{'version':OBSERVATION_POLICY,'multiple_per_slot':True,'max_total':6,
            'validation':'Each observation independently passes the unchanged clause gate',
            'proof_selection':'First valid clause only; no merging of statements, witnesses or relations',
            'conflicting_protection_effectiveness':'Keep observations, leave proof slot unresolved'}}
    visible={s['evidence_id'] for s in sources+queries}
    import json
    refs=set(re.findall(r'ow-evidence-[a-f0-9]{64}',json.dumps(context)))
    if not refs<=visible:raise ValueError('Undelivered evidence ID leaked into the new request')
    return context

def consume(response,context,model,vault):
    import jsonschema
    # Validate containers and scalar fields first; isolate observation failures.
    contract=response_schema();root=deepcopy(contract)
    for name in ('observations','unknown_reviews'):root['properties'][name].pop('items')
    jsonschema.Draft202012Validator(root).validate(response)
    family=context['existing_family'];proof={name:None for name in obligations(family)};accepted=[];rejected=[]
    ledger=[];groups={};unique={};conflicts={}
    visible={q['evidence_id']:q for q in context['query_results']}
    for ordinal,item in enumerate(response['observations']):
        pointer='/observations/'+str(ordinal)
        try:
            jsonschema.Draft202012Validator(contract['properties']['observations']['items']).validate(item)
            slot=item['slot']
            if slot not in proof:raise ValueError('UNKNOWN_PROOF_SLOT_FOR_FAMILY:'+str(slot))
            if item['kind']=='SOURCE':
                selected=[deepcopy(context['witness_catalog'][wid]) for wid in item['witness_ids']]
                clause={'statement':item['statement'],'reviewed':True,'source_witnesses':selected,
                    'evidence_refs':list(dict.fromkeys(w['evidence_id'] for w in selected)),'relation_refs':[]}
                if slot=='protection':
                    if 'effective' not in item:raise ValueError('Explicit protection effectiveness required')
                    clause['effective']=item['effective']
                elif 'effective' in item:raise ValueError('Effectiveness outside protection')
            else:
                step=context['native_steps'][item['step_id']]
                if slot not in native_slots(family) or slot not in step['allowed_slots']:raise ValueError('Local relation cannot establish this obligation')
                edge=next(r for r in context['relations'] if r['relation_id']==step['relation_id'])
                if model.proof_relations().get(edge['relation_id'])!=edge:raise ValueError('Unverified Native step')
                witnesses=[deepcopy(context['witness_catalog'][wid]) for wid in step['witness_ids']]
                producers=[key for key,q in visible.items() if any(r['relation_id']==edge['relation_id'] for r in q['relations'])]
                clause={'statement':step['canonical_statement'],'reviewed':True,'source_witnesses':witnesses,
                    'evidence_refs':list(dict.fromkeys([w['evidence_id'] for w in witnesses]+producers)),'relation_refs':[edge['relation_id']]}
            errors=clause_errors(clause,model,vault,context,obligation=slot,family=family)
            if errors:raise ValueError('UNCHANGED_PROOF_GATE:'+','.join(errors))
            identity=digest([slot,clause]);entry={'json_pointer':pointer,'slot':slot}
            if identity in unique:
                entry['duplicate_of']=unique[identity]['json_pointer']
            else:
                observation={'json_pointer':pointer,'slot':slot,'kind':item['kind'],'clause':clause,'selected_for_proof':False}
                ledger.append(observation);groups.setdefault(slot,[]).append(observation);unique[identity]=observation
            accepted.append(entry)
        except (ValueError,KeyError,jsonschema.ValidationError) as exc:rejected.append({'json_pointer':pointer,'reason':str(exc)[:600]})
    # Keep independent witnesses and statements independent. More observations
    # never splice a missing typed relation into another clause's claim.
    for slot,items in groups.items():
        if slot=='protection' and len({o['clause']['effective'] for o in items})>1:
            conflicts[slot]={'reason':'CONFLICTING_PROTECTION_EFFECTIVENESS','json_pointers':[o['json_pointer'] for o in items]}
            continue
        proof[slot]=deepcopy(items[0]['clause']);items[0]['selected_for_proof']=True
    selected={o['json_pointer'] for o in ledger if o['selected_for_proof']}
    for item in accepted:item['selected_for_proof']=item['json_pointer'] in selected
    original=[deepcopy(v['original_text']) for v in context['unknown_catalog'].values()]
    argument={'proof_family':family,'applicability_basis':response['applicability_basis'],'conditions':response['conditions'],
        'unknowns':original+response.get('new_unknowns',[]),'proof':proof}
    jsonschema.Draft202012Validator(argument_schema()['properties']['argument']).validate(argument)
    reviews=[]
    for ordinal,item in enumerate(response['unknown_reviews']):
        try:
            jsonschema.Draft202012Validator(contract['properties']['unknown_reviews']['items']).validate(item)
            question=context['unknown_catalog'][item['unknown_id']]
            witnesses=[context['witness_catalog'][wid] for wid in item['witness_ids']]
            if item['status']=='SOURCE_ONLY_ANSWER' and not witnesses:raise ValueError('Source-only annotation needs a delivered witness')
            reviews.append({'original_text':question['original_text'],'model_annotation':item['status'],'claim_resolution':'UNCHANGED','history_retained':True})
        except (ValueError,KeyError,jsonschema.ValidationError) as exc:rejected.append({'json_pointer':'/unknown_reviews/'+str(ordinal),'reason':str(exc)[:600]})
    return {'argument':argument,'assessor_argument':to_assessor_argument(argument),'decision':response['decision'],'accepted_items':accepted,'rejected_items':rejected,
        'unknown_reviews':reviews,'original_unknowns_retained':original,'missing_obligations':[slot for slot,clause in proof.items() if clause is None],
        'observation_policy':OBSERVATION_POLICY,'observation_ledger':ledger,
        'slot_observations':{slot:[o['json_pointer'] for o in items] for slot,items in groups.items()},'slot_conflicts':conflicts,
        'parent_gap_closures':0,'new_candidates':0,'no_formal_completion_claim':True}
