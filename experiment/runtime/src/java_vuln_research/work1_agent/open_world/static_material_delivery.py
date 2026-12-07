"""Bounded source delivery tasks, distinct from semantic gap resolution."""
from copy import deepcopy
import re
from .standalone_common import digest

MAX_WINDOWS = 10
MAX_LINES = 240


def initial_sources(ctl,b,i,h,row):
    """Property references and real dependencies precede prior read history."""
    selected=[];seen=set()
    def add(ref):
        p=ctl.vault.records.get(ref,{})
        if p.get('kind')!='SOURCE' or p.get('source_hash')!=ctl.model.source_hash:return
        key=tuple(p.get(k) for k in ('path','file_hash','start_line','end_line','source'))
        if key not in seen and len(selected)<4:selected.append(ref);seen.add(key)
    for ref in h.get('evidence_refs',[])+i.get('evidence_refs',[]):add(ref)
    for ref in b.get('primary_source_refs') or b.get('evidence_refs',[]):add(ref)
    if not selected:
        for ref in row.get('delivered_sources',[]):add(ref)
    for _,entity,_ in dependencies(ctl.model,[ctl.vault.get(r) for r in selected]):
        if len(selected)>=4:break
        ref,_=read_entity(ctl,row,entity)
        if ref:add(ref)
    return selected


def source_covered(proof,windows):
    return any(proof.get('path')==p.get('path') and proof.get('file_hash')==p.get('file_hash')
               and p['start_line']<=proof['start_line']<=proof['end_line']<=p['end_line']
               and p['source'].splitlines()[proof['start_line']-p['start_line']:proof['end_line']-p['start_line']+1]==proof['source'].splitlines()
               for p in windows)


def sync(ctl, *, terminal=False):
    for record in ctl.store.state.get('static_material_followups', {}).values():
        if record.get('status') != 'QUEUED_NEW_SOURCE_REVIEW':continue
        task=ctl.store.state['tasks'].get(record.get('task_id'),{})
        status=task.get('status','MISSING_TASK')
        if status not in ('QUEUED','RUNNING','DONE') or terminal:
            record.update(status='MATERIAL_REVIEW_INCOMPLETE',task_terminal_status=status,
                          semantic_gap_status='UNCHANGED_SEE_ORIGINAL_PROPOSAL',semantic_gaps_closed=False)


def dependencies(model, windows):
    def covered(entity, complete=False):
        span=(model.method_span(entity['entity_id']) if complete and hasattr(model,'method_span') else entity)
        return any(entity.get('path') == w.get('path') and w['start_line'] <= span.get('start_line', -1)
                   and span.get('end_line', -1) <= w['end_line'] for w in windows)
    found = {}
    for edge in model.graph.get('relations', []):
        source = model.entities.get(edge['source'], {}); target = model.entities.get(edge['target'], {})
        if not covered(source): continue
        valid = edge['kind'] == 'CALL' and target.get('kind') in ('METHOD', 'CONSTRUCTOR')
        valid = valid or source.get('kind') == 'FIELD_ACCESS' and target.get('kind') == 'FIELD'
        if valid and not covered(target,complete=True):
            found.setdefault(target['entity_id'], (source.get('start_line', 0), target, edge['relation_id']))
    return sorted(found.values(), key=lambda x: (x[0], x[1]['path'], x[1]['start_line'], x[1]['entity_id']))


def read_entity(ctl, row, entity):
    span=ctl.model.method_span(entity['entity_id']) if hasattr(ctl.model,'method_span') else entity
    if span.get('mapping_status')=='AMBIGUOUS':return None,'AMBIGUOUS_COMPLETE_DECLARATION'
    first=span.get('documentation_start',span['start_line'])
    if span.get('end_line', 0)-first >= 80:
        return None, 'OVERSIZE_COMPLETE_DECLARATION'
    if ctl.executor.tool_operations >= 128:
        return None, 'TOOL_BUDGET_UNAVAILABLE'
    ref = ctl.executor.execute({'operation': 'read_source', 'entity_id': entity['entity_id'],
                               'start_line': first, 'end_line': span['end_line']}, row['evidence_version'], None)
    value = ctl.vault.records.get(ref, {})
    if value.get('kind') != 'SOURCE' or value.get('source_hash') != ctl.model.source_hash:
        return None, 'SOURCE_READER_UNAVAILABLE'
    if ref not in row['evidence_ids']: row['evidence_ids'].append(ref)
    return ref, 'SOURCE_AVAILABLE_NOT_SEMANTICALLY_RESOLVED'


def extend(ctl, context):
    row = ctl.row(context['behavior']['behavior_id'], context['invariant']['invariant_id'])
    def content_key(w):return tuple(w.get(k) for k in ('path','file_hash','start_line','end_line','source'))
    unique={}
    for window in context['source_windows']:unique.setdefault(content_key(window),window)
    windows=list(unique.values());context['source_windows']=windows
    selected = {w['evidence_id'] for w in windows}; receipts = []; visited = set()
    for depth in range(2):
        candidates = dependencies(ctl.model, windows)
        for _, entity, relation in candidates:
            identity = entity['entity_id']
            if identity in visited: continue
            visited.add(identity)
            ref, status = read_entity(ctl, row, entity)
            if ref and ref not in selected:
                proof = ctl.vault.get(ref)
                if content_key(proof) in unique:
                    status='SOURCE_ALREADY_DELIVERED_UNDER_ANOTHER_ENTITY';ref=unique[content_key(proof)]['evidence_id']
                elif len(windows) >= MAX_WINDOWS or sum(w['end_line']-w['start_line']+1 for w in windows)+proof['end_line']-proof['start_line']+1 > MAX_LINES:
                    status = 'AVAILABLE_OMITTED_BY_FRAME_BOUND'
                else:
                    windows.append(proof);selected.add(ref);unique[content_key(proof)]=proof;status='DELIVERED_PENDING_SOURCE_REVIEW'
            receipts.append({'entity_id': identity, 'native_lookup_relation': relation,
                             'source_evidence_id': ref, 'status': status, 'depth': depth+1})
    state = ctl.store.state.setdefault('static_material_deliveries', {})
    record = {'source_hash': ctl.model.source_hash, 'hypothesis_id': context['violation_hypothesis']['hypothesis_id'],
              'source_ids': sorted(selected), 'lookups': receipts, 'semantic_gaps_closed': False,
              'no_native_flow_relation_created': True}
    key = 'material-delivery-' + digest(record)[:32]; state[key] = record
    context['material_delivery'] = {'receipt_id': key, 'receipt_sha256': digest(record),
                                    'delivered_source_count': len(windows), 'semantic_gaps_closed': False}
    ids = {e['entity_id'] for e in context['entities']}
    for proof in windows:
        identity = proof.get('entity_id')
        if identity in ctl.model.entities and identity not in ids:
            context['entities'].append({k:v for k,v in ctl.model.entities[identity].items()
                                       if k in ('entity_id','kind','path','start_line','end_line','file_hash','qualified_name','signature','mapping_status')})
            ids.add(identity)
    ctl.store.save()


def project_routing_metadata(ctl,context):
    """Archive storage/routing metadata; retain every semantic source and fact."""
    if len(context['source_windows'])<=4:return
    from .standalone_common import save
    original={'source_windows':deepcopy(context['source_windows']),'relations':deepcopy(context['relations']),
              'query_results':deepcopy(context.get('query_results',[])),
              'dependency_receipt':deepcopy(getattr(ctl.model,'static_dependency_receipt',{}))}
    identity='static-input-provenance-'+digest(original)
    save(ctl.output/'conditional-static-input-archives'/(identity+'.json'),original)
    routing={'artifact_path','query_action','query_hash','query_id','toolchain','seed_entity_ids','direction','execution_mode'}
    context['source_windows']=[{k:v for k,v in p.items() if k not in routing} for p in context['source_windows']]
    context['relations']=[{k:v for k,v in r.items() if k not in ('raw_ids','native_receipt_binding')} for r in context['relations']]
    context['query_results']=[{k:v for k,v in p.items() if k not in ('query_id','query_hash','toolchain','producer_provenance')}
                              | {'producer_provenance_sha256':digest({k:p[k] for k in ('query_id','query_hash','toolchain','producer_provenance') if k in p})}
                              for p in context.get('query_results',[])]
    context['input_provenance_archive']={'archive_id':identity,'sha256':digest(original),'storage_routing_only':True}
    compact_unreviewed_navigation(ctl,context)


def compact_unreviewed_navigation(ctl,context):
    """Archive opaque unreviewed IDs, retaining all delivered facts and scope."""
    if len(context.get('source_windows',[]))<=4:return
    pending=[{'evidence_id':q['evidence_id'],'unmaterialized_relation_ids':deepcopy(q['unmaterialized_relation_ids'])}
             for q in context.get('query_results',[]) if q.get('unmaterialized_relation_ids')]
    if not pending:return
    from .standalone_common import save
    archive={'queries':pending,'omitted_relations_remain_unreviewed':True}
    identity='unreviewed-navigation-'+digest(archive)
    save(ctl.output/'conditional-static-input-archives'/(identity+'.json'),archive)
    for query in context['query_results']:
        if query.get('unmaterialized_relation_ids'):
            ids=query.pop('unmaterialized_relation_ids')
            query['unmaterialized_relation_archive']={'count':len(ids),'sha256':digest(ids),
                'omitted_relations_remain_unreviewed':True,'exact_ids_in_navigation_archive':True}
    context['unreviewed_navigation_archive']={'archive_id':identity,'sha256':digest(archive),
        'omitted_relations_remain_unreviewed':True,'contains_no_delivered_relation_facts':True}


def material_followup(ctl, task, result):
    """At most one new-source follow-up. No new material means no model retry."""
    records = ctl.store.state.setdefault('static_material_followups', {})
    identity = task['hypothesis_id']
    if task.get('conditional_material_followup'):
        record = records[identity]
        record.update(status='DELIVERED_AND_INDEPENDENTLY_REVIEWED' if result['status'] in ('REFUTED_WITH_EVIDENCE','CONDITIONAL_STATIC_UNCONFIRMED') else 'DELIVERED_BUT_PROPOSAL_UNRESOLVED', resulting_proposal_id=result['conditional_candidate_id'],
                      result_status=result['status'], semantic_gap_status='UNCHANGED_SEE_ORIGINAL_AND_NEW_PROPOSALS')
        return
    candidate = result.get('proposal', {}).get('candidate')
    if result.get('validation_error') or not isinstance(candidate, dict) or not candidate.get('static_gaps'):
        return
    if identity in records: return
    tokens = {t for question in candidate['static_gaps'] for t in re.findall(r'[A-Za-z_$][\w$]*', question)}
    methods = [m for m in ctl.model.entities.values() if m.get('kind') in ('METHOD','CONSTRUCTOR','FIELD')
               and (m.get('qualified_name','').rsplit('.',1)[-1] in tokens
                    or m.get('kind')=='CONSTRUCTOR' and m.get('qualified_name','').rsplit('.',1)[0].rsplit('$',1)[-1] in tokens)]
    # Ambiguous names remain multiple source candidates; never assert a call.
    methods.sort(key=lambda m:(m['path'],m['start_line'],m['entity_id']))
    row = ctl.row(task['behavior_id'], task['invariant_id']); previous = set(result.get('delivered_source_ids', task['source_selection']))
    previous_windows=[ctl.vault.get(ref) for ref in previous if ctl.vault.records.get(ref,{}).get('kind')=='SOURCE']
    added = []; lookups = [];queue=list(methods[:8]);visited=set()
    for method in queue:
        if method['entity_id'] in visited or len(visited)>=8:continue
        visited.add(method['entity_id'])
        ref, status = read_entity(ctl,row,method)
        if ref:
            proof=ctl.vault.get(ref)
            if source_covered(proof,previous_windows+[ctl.vault.get(r) for r in added]):status='SOURCE_ALREADY_DELIVERED'
            elif ref not in added:added.append(ref)
            # A delivered getter's body may still require its omitted field or
            # local helper. Follow actual native dependencies, not name guesses.
            queue.extend(entity for _,entity,_ in dependencies(ctl.model,[proof]) if entity['entity_id'] not in visited)
        lookups.append({'entity_id':method['entity_id'],'evidence_id':ref,'status':status})
    record = {'after_proposal_id':result['conditional_candidate_id'],'question_sha256':digest(candidate['static_gaps']),
              'lookups':lookups,'new_source_ids':added,'max_followups':1,'semantic_gaps_closed':False,
              'status':'EXHAUSTED_NO_NEW_MATERIAL' if not added else 'NEW_MATERIAL_READY'}
    records[identity] = record
    if not added: return
    b = ctl.store.get('behaviors',task['behavior_id'])
    primary = [r for r in task.get('source_selection',[]) if ctl.vault.get(r)['kind']=='SOURCE'][:2]
    if not primary:primary=[r for r in b.get('primary_source_refs',[]) if ctl.vault.get(r)['kind']=='SOURCE'][:2]
    source = list(dict.fromkeys(primary+added))[:4]
    if not set(source)-previous:
        record['status']='EXHAUSTED_FRAME_BOUND';return
    tid = ctl.task(task['behavior_id'],task['invariant_id'],identity,'INVESTIGATE', trigger='STATIC_CONDITIONAL',
                   conditional_scope_key='STATIC_NEW_MATERIAL_'+digest([identity,source]),source_selection=source,
                   query_selection=deepcopy(task['query_selection']),conditional_material_followup=True)
    record.update(status='QUEUED_NEW_SOURCE_REVIEW',task_id=tid)
