"""Durable model-action results: cached and empty reads still require feedback."""
from copy import deepcopy
from .standalone_common import digest
from .coalesced_scheduler import finish
from .proof_bundle import ROW_FIELDS

STAGES={'INVESTIGATE','ASSESS','VIOLATION','VIOLATION_REASSESS'}

def is_model_action(action):return action.get('origin',{}).get('stage') in STAGES

def _entries(ctl):return ctl.store.state.setdefault('model_action_feedback',{})


def _requesters(ctl, action):
    """Execution is shared; each persisted model requester keeps its lineage."""
    origins = [action.get('origin', {})]
    origins.extend(o.get('origin', {}) for o in ctl.queue.state.get('occurrences', [])
                   if o.get('action_id') == action['action_id'])
    requesters = {}
    for origin in origins:
        if not isinstance(origin, dict) or origin.get('stage') not in STAGES:
            continue
        parent = origin.get('task_id')
        task = ctl.store.state['tasks'].get(parent)
        if task is None:
            task = next((d for d in ctl.store.state.get('deliveries', {}).values()
                         if d.get('task_id') == parent), None)
        if task is None or any(task.get(k) != action[k] for k in ('behavior_id', 'invariant_id')):
            continue
        requesters[parent] = task
    return requesters

def _schedule(ctl,parent):
    records=[r for r in _entries(ctl).values() if r['parent_task_id']==parent and r['status']!='DELIVERED']
    if not records:return
    r=records[0];stage='INVESTIGATE' if r['hypothesis_id'] else 'VIOLATION_REASSESS'
    tid=ctl.task(r['behavior_id'],r['invariant_id'],r['hypothesis_id'],stage,focus_gap_id=r['gap_id'],after_query_action_id='model-feedback-'+parent,evidence_version=ctl.row(r['behavior_id'],r['invariant_id'])['evidence_version'])
    t=ctl.store.state['tasks'][tid];t['feedback_parent_task_id']=parent
    t['feedback_action_ids']=[r['action_id'] for r in records]
    # This is a scheduling generation, not evidence or proof progress.
    if t['status']=='RUNNING':
        t['dirty']=True;t['target_evidence_version']=max(t['target_evidence_version'],t.get('processing_evidence_version',0)+1)
    else:t['status']='QUEUED'

def register_result(ctl,action):
    if not action.get('result_evidence_id'):return False
    records=_entries(ctl);aid=action['action_id']
    requesters=_requesters(ctl,action)
    for parent,task in requesters.items():
        existing=next((key for key,r in records.items()
                       if r['action_id']==aid and r['parent_task_id']==parent),None)
        if existing is None:
            # Preserve old action-keyed receipts, including delivered offsets.
            key=aid if aid not in records else 'action-feedback-'+digest([aid,parent])[:32]
            records[key]={'action_id':aid,'parent_task_id':parent,'behavior_id':action['behavior_id'],'invariant_id':action['invariant_id'],'hypothesis_id':task.get('hypothesis_id'),'gap_id':action['gap_id'],'evidence_id':action['result_evidence_id'],'producer_status':action.get('result_status','UNKNOWN'),'operation':action['action']['operation'],'question':action['question'],'status':'PENDING','raw_offset':0,'relation_offset':0}
        _schedule(ctl,parent)
    return bool(requesters)

def recover(ctl):
    for action in list(ctl.queue.state['actions'].values()):
        if action['status'] in ('DONE','FAILED'):register_result(ctl,action)

def pending(ctl,task):
    return [r for r in _entries(ctl).values() if r['parent_task_id']==task.get('feedback_parent_task_id') and r['status']!='DELIVERED'] if task.get('feedback_parent_task_id') else []

def prepare(ctl,task):
    if not task.get('feedback_parent_task_id'):return True
    records=pending(ctl,task)
    if not records:finish(task);return False
    if task.get('split_parent'):
        source_ids=set(task.get('source_selection',[]));query_ids=set(task.get('query_selection',{}))
        task['feedback_page_action_ids']=[r['action_id'] for r in records if r['evidence_id'] in source_ids|query_ids]
        if not task['feedback_page_action_ids']:finish(task);return False
        return True
    behavior=ctl.store.get('behaviors',task['behavior_id'])
    anchors=behavior.get('primary_source_refs') or behavior['evidence_refs']
    source=list(dict.fromkeys(e for e in anchors if ctl.vault.get(e)['kind']=='SOURCE'))[:2]
    queries={};selected=[]
    for r in records:
        evidence=ctl.vault.get(r['evidence_id']);kind=evidence['kind']
        if kind=='SOURCE':
            if r['evidence_id'] not in source and len(source)>=4:continue
            if r['evidence_id'] not in source:source.append(r['evidence_id'])
        elif kind=='PROGRAM_QUERY':
            if r['evidence_id'] not in queries and len(queries)>=2:continue
            queries[r['evidence_id']]={'raw_offset':r['raw_offset'],'raw_limit':4,'relation_offset':r['relation_offset'],'relation_limit':4}
        else:continue
        selected.append(r['action_id'])
    if not source:
        b=ctl.store.get('behaviors',task['behavior_id'])
        source=[e for e in b.get('primary_source_refs',b['evidence_refs']) if ctl.vault.get(e)['kind']=='SOURCE'][:2]
    task.update(source_selection=source,query_selection=queries,feedback_page_action_ids=selected)
    return True

def attach(ctl,task,context):
    ids=set(task.get('feedback_page_action_ids',[]))
    if not ids:return
    context['requested_action_results']=[{k:deepcopy(r[k]) for k in ('action_id','operation','question','evidence_id','producer_status','raw_offset','relation_offset')} for r in pending(ctl,task) if r['action_id'] in ids]
    context['requested_action_result_rule']='These are actual producer results, including cached/empty reads. Review the delivered source/pages. EMPTY/PARTIAL and this delivery receipt do not establish a proof. Do not repeat a completed lookup without a new bounded question.'

def acknowledge(ctl,task,context,delivery_id):
    sources={s['evidence_id'] for s in context.get('source_windows',[])}
    queries={q['evidence_id']:q for q in context.get('query_results',[])}
    for r in pending(ctl,task):
        if r['action_id'] not in task.get('feedback_page_action_ids',[]):continue
        eid=r['evidence_id'];record=ctl.vault.get(eid)
        if record['kind']=='SOURCE' and eid in sources:r['status']='DELIVERED'
        elif record['kind']=='PROGRAM_QUERY' and eid in queries:
            page=queries[eid];total=max([len(record.get(k,[])) for k in ROW_FIELDS])
            offset=page['raw_page']['offset'];count=max([len(page.get(k,[])) for k in ROW_FIELDS])
            r['raw_offset']=max(r['raw_offset'],min(total,offset+count))
            rel_offset=context.get('query_selection',{}).get(eid,{}).get('relation_offset',0)
            r['relation_offset']=max(r['relation_offset'],min(len(record.get('relations',[])),rel_offset+len(page['materialized_relation_ids'])))
            r['status']='DELIVERED' if r['raw_offset']>=total and r['relation_offset']>=len(record.get('relations',[])) else 'PENDING'
        else:continue
        r.setdefault('deliveries',[]).append(delivery_id)
    _schedule(ctl,task.get('feedback_parent_task_id'))

def report(ctl):
    records=list(_entries(ctl).values())
    return {'completed_model_actions':len({r['action_id'] for r in records}),'delivered_results':sum(r['status']=='DELIVERED' for r in records),'pending_result_deliveries':sum(r['status']!='DELIVERED' for r in records),'not_proof_or_gap_resolution':True}
