"""Finite, resumable operation pages; no source or typed edge is discarded."""
from copy import deepcopy
from .standalone_common import digest

def plan(context):
    if len(context['operation_slices'])!=1:raise ValueError('Split batches before operation pages')
    item=context['operation_slices'][0]
    sources=list(dict.fromkeys(s['evidence_id'] for s in context['source_windows']))
    relations=list(dict.fromkeys(r['relation_id'] for r in item['typed_relations']))
    sp=[sources[n:n+2] for n in range(0,len(sources),2)] or [[]]
    rp=[relations[n:n+4] for n in range(0,len(relations),4)] or [[]]
    pages=[{'source_refs':sp[n%len(sp)],'relation_ids':rp[n%len(rp)],'max_observation_tokens':400,'shard_stage':'SOURCE_RANGE_PAGE','proof_scope':'Partial operation context; unreviewed sources/edges remain unknown'} for n in range(max(len(sp),len(rp)))]
    assert set(sources)=={s for p in pages for s in p['source_refs']}
    assert set(relations)=={r for p in pages for r in p['relation_ids']}
    return {'behavior_id':item['behavior_id'],'source_ids':sources,'relation_ids':relations,'pages':pages,'next_index':0,'completed_indices':[],'blocked_indices':[],'coverage_complete':False}

def _queue(ctl,pid):
    p=ctl.store.state['portfolio_context_plans'][pid];n=p['next_index']
    if n>=len(p['pages']):return
    bid=p['behavior_id'];ctl.task(bid,None,None,'BEHAVIOR_PORTFOLIO_REVIEW',portfolio_batch_ids=[bid],focus_gap_id='portfolio-page-'+pid+'-'+str(n),source_shards={bid:deepcopy(p['pages'][n])},portfolio_context_plan_id=pid,portfolio_context_page=n)
    p['next_index']+=1

def start(ctl,task,context):
    p=plan(context);pid='portfolio-plan-'+digest([context['source_hash'],context['graph_hash'],p['behavior_id'],p['source_ids'],p['relation_ids']])[:32]
    plans=ctl.store.state.setdefault('portfolio_context_plans',{})
    if pid not in plans:plans[pid]=p;_queue(ctl,pid)
    task['status']='SPLIT_INTO_CONTEXT_PAGES';task['portfolio_split_plan_id']=pid
    for item in ctl.store.state.get('portfolio',[]):
        if item['behavior_id']==p['behavior_id']:item['review_status']='PARTIALLY_REVIEWED'

def complete(ctl,task,blocked=False):
    pid=task.get('portfolio_context_plan_id')
    if not pid:return
    p=ctl.store.state['portfolio_context_plans'][pid];n=task['portfolio_context_page']
    target=p['blocked_indices'] if blocked else p['completed_indices']
    if n not in target:target.append(n)
    p['coverage_complete']=len(p['completed_indices'])==len(p['pages']) and not p['blocked_indices']
    for item in ctl.store.state.get('portfolio',[]):
        if item['behavior_id']==p['behavior_id']:
            if item['review_status'] not in ('UNREVIEWED','PARTIALLY_REVIEWED'):p.setdefault('model_dispositions',[]).append(item['review_status'])
            item['review_status']='BEHAVIOR_OBSERVATION_ONLY' if p['coverage_complete'] else 'PARTIALLY_REVIEWED'
    _queue(ctl,pid)
