"""Stable tasks and behavior-first fairness; evidence versions are mutable targets."""
from .standalone_common import digest

PRIORITY={'CONFIGURATION_TO_EFFECT':90,'INTERPRETER_BOUNDARY':85,'PATH_SCOPE_CHECK':80,'AUTHORITY_GUARDED_OPERATION':70,'STATE_TRANSITION_WITH_GUARD':60,'PARSER_OR_DECODER_BOUNDARY':50,'RESOURCE_LIFECYCLE':40}

def coalesce(state,source,bid,iid,hid,stage,extra):
 identity_parts=[source,bid,iid,hid,stage,extra.get('focus_gap_id')]
 if extra.get('conditional_scope_key'):identity_parts.append(['STATIC_CONDITIONAL',extra['conditional_scope_key']])
 if extra.get('after_query_action_id'):identity_parts.append(['AFTER_QUERY',extra['after_query_action_id']])
 identity='task-'+digest(identity_parts)[:32]
 version=extra.get('evidence_version',0);tasks=state['tasks'];t=tasks.get(identity)
 if t is None:
  t={'task_id':identity,'behavior_id':bid,'invariant_id':iid,'hypothesis_id':hid,'stage':stage,'status':'QUEUED','age':state['clock'],'visits':0,'target_evidence_version':version,'last_processed_evidence_version':-1,'dirty':False,**{k:v for k,v in extra.items() if k!='evidence_version'}};tasks[identity]=t
 else:
  t['target_evidence_version']=max(t['target_evidence_version'],version)
  # Splitting attempted this evidence version even when no model request fit.
  # An unchanged producer version must not discard its plan or spawn it again.
  # New evidence still reopens the task without claiming the old gap resolved.
  attempted=t['last_processed_evidence_version']
  if t['status'] in ('SPLIT_INTO_GAP_CHILDREN','CONTEXT_INVESTIGATED_PARTIAL','CONTEXT_LIMIT_UNRESOLVED'):
   attempted=max(attempted,t.get('processing_evidence_version',-1))
  if version>attempted:
   if t['status']=='RUNNING':t['dirty']=True
   elif t['status'] in ('DONE','NO_NEW_EVIDENCE','SPLIT_INTO_GAP_CHILDREN','CONTEXT_INVESTIGATED_PARTIAL','CONTEXT_LIMIT_UNRESOLVED'):t['status']='QUEUED'
 return identity

def finish(t):
 t.setdefault('target_evidence_version',0)
 t['last_processed_evidence_version']=t.get('processing_evidence_version',t['target_evidence_version'])
 t['status']='QUEUED' if t.pop('dirty',False) and t['target_evidence_version']>t['last_processed_evidence_version'] else 'DONE'

def choose(state,behaviors,max_consecutive=2,*,exclude_stages=()):
 pending=[t for t in state['tasks'].values() if t['status']=='QUEUED' and t['stage'] not in exclude_stages]
 if not pending:return None
 schedule=state.setdefault('fair_scheduler',{'behavior_visits':{},'module_visits':{},'family_visits':{},'last_invariant':None,'consecutive':0})
 grouped={}
 for t in pending:grouped.setdefault(t['behavior_id'],[]).append(t)
 ids=list(grouped)
 if schedule.get('behavior_consecutive',0)>=max_consecutive:
  alternatives=[bid for bid in ids if bid!=schedule.get('last_behavior')]
  if alternatives:ids=alternatives
 if schedule['consecutive']>=max_consecutive:
  other=[bid for bid in ids if any(t.get('invariant_id')!=schedule['last_invariant'] for t in grouped[bid])]
  if other:ids=other
 def key(bid):
  b=behaviors[bid]['value'];family=b['family'];priority=PRIORITY.get(family,75 if family.startswith('INTERPRETER:') else 5)
  if b.get('observed_interpreter_boundary'):priority+=20
  test_only=b.get('production_source',True) is False
  return (not test_only,priority>=40,-schedule['family_visits'].get(family,0),priority,-schedule['behavior_visits'].get(bid,0),-schedule['module_visits'].get(b.get('package',''),0),-min(t['age'] for t in grouped[bid]))
 bid=max(ids,key=key);b=behaviors[bid]['value']
 # At most two consecutive turns when another behavior is pending.
 active=schedule.get('active_behavior')
 if active in ids and schedule.get('active_turns',0)<2:bid=active;b=behaviors[bid]['value']
 if active!=bid:schedule['active_behavior']=bid;schedule['active_turns']=0
 rank={'BEHAVIOR_PORTFOLIO_REVIEW':7,'ASSESS':6,'VIOLATION_REASSESS':5,'INVARIANT_PLAN_REPAIR':4,'INVARIANT_INVESTIGATE':4,'INVESTIGATE':4,'VIOLATION':3,'INFER':2,'UNDERSTAND':1}
 t=max(grouped[bid],key=lambda t:(rank[t['stage']],-t['age']))
 if t['stage']!='INVARIANT_INVESTIGATE':schedule['active_turns']=schedule.get('active_turns',0)+1
 for name,value in [('behavior_visits',bid),('family_visits',b['family']),('module_visits',b.get('package',''))]:schedule[name][value]=schedule[name].get(value,0)+1
 iid=t.get('invariant_id');schedule['consecutive']=schedule['consecutive']+1 if iid and iid==schedule['last_invariant'] else 1;schedule['last_invariant']=iid
 schedule['behavior_consecutive']=schedule.get('behavior_consecutive',0)+1 if bid==schedule.get('last_behavior') else 1;schedule['last_behavior']=bid
 t['visits']+=1;t['status']='RUNNING';t['processing_evidence_version']=t['target_evidence_version'];state['clock']+=1
 return t

def request_budget_plan(max_requests=28):
    if max_requests!=28:raise ValueError('This revision preserves the authorized 28-request hard cap')
    return {'mode':'DYNAMIC_NO_FIXED_FINAL_RESERVE',
        'portfolio_review':{'target_only':6},'investigation':{'target_only':12},
        'counterevidence':{'target_only':5},
        'assessment':{'target_only':None,'readiness_gated':True},
        'independent_review':{'target_only':None,'candidate_gated':True},
        'final_reserve_requests':0,'final_reserve_tokens':0,'buffer_requests':0,
        'soft_targets_only':True,'hard_cap':28}


BUDGET_POLICY_VERSION='NO_FIXED_FINAL_RESERVE_V1'


def install_budget_policy(state):
    """Migrate only the caller's writable checkpoint; retain the original policy."""
    from copy import deepcopy
    plan=request_budget_plan()
    prior=state.get('request_budget_plan')
    previous_version=state.get('budget_policy_version')
    if prior is not None and (prior!=plan or previous_version!=BUDGET_POLICY_VERSION):
        state.setdefault('budget_policy_migrations',[]).append({
            'event':'BUDGET_POLICY_MIGRATION','from_version':previous_version,
            'to_version':BUDGET_POLICY_VERSION,'original_request_budget_plan':deepcopy(prior),
            'new_request_budget_plan':deepcopy(plan),'accounting_reset':False})
    state['request_budget_plan']=plan
    state['budget_policy_version']=BUDGET_POLICY_VERSION


def run_budget_policy(client):
    return {'mode':'NO_FIXED_FINAL_RESERVE',
        'hard_caps':{'requests':client.max_requests,'tokens':client.max_tokens,
                     'seconds':client.max_seconds,'tools':128,'prompt_tokens_per_request':16000},
        'final_reserve_requests':0,'final_reserve_tokens':0,
        'per_request_reservation_enabled':True,'unknown_cost_holds_enforced':True,
        'historical_cumulative_accounting_enforced':True}
