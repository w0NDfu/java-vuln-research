"""Derived, idempotent stage accounting; original provider ledger is never rewritten."""
from .standalone_common import digest
STAGES=('portfolio_review','invariant_investigate','violation_reassess','assess','independent_review','other')
ROLES={'behavior_portfolio_review':'portfolio_review','invariant_investigate':'invariant_investigate','violation_reassess':'violation_reassess','assess':'assess','investigate':'assess','invariant_review':'independent_review','verification':'independent_review'}
ROLES['invariant_plan_repair']='invariant_investigate'
def stage_usage(events):
    out={s:{'requests':0,'tokens':0,'request_ids':[]} for s in STAGES};starts={};responses={}
    for e in events:
        identity=(e.get('ledger_id',''),e.get('request_id'))
        if e.get('event')=='request_started':starts[identity]=e
        if e.get('event')=='response':
            if identity in responses and responses[identity]!=e:raise ValueError('Conflicting duplicate response')
            responses[identity]=e
    for identity,e in responses.items():
        start=starts.get(identity,{})
        if start.get('test_only') or e.get('metadata',{}).get('test_only'):continue
        tokens=e.get('usage',{}).get('total_tokens')
        if type(tokens)is not int or tokens<0:continue
        stage=ROLES.get(e.get('role',start.get('role')),'other');out[stage]['requests']+=1;out[stage]['tokens']+=tokens;out[stage]['request_ids'].append(digest(identity))
    out['portfolio_review']['slices_reviewed']=0;out['invariant_investigate']['gaps_attempted']=0
    return out

def diversity_checkpoint(usage,properties,portfolio,min_reviews=6):
    count=usage['portfolio_review']['requests'];unreviewed=[p['behavior_id'] for p in portfolio if p['review_status']=='UNREVIEWED']
    return {'portfolio_requests':count,'canonical_property_groups':len(properties),'unreviewed_behavior_ids':unreviewed,'minimum_portfolio_requests':min_reviews,'status':'SAMPLING_INCOMPLETE' if count<min_reviews else 'DIVERSITY_DIAGNOSTIC_CONTINUE_OTHER_OPERATIONS' if unreviewed and len(properties)<=1 else 'OBSERVED','stop_run':False}
