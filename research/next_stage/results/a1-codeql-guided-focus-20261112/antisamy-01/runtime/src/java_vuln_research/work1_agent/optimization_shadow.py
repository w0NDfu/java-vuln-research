"""Explicit offline-only B2/B3 sidecars; never modify an A1 queue or candidate."""
from dataclasses import dataclass
import hashlib
import json


@dataclass(frozen=True)
class OptimizationOptions:
    read_repair: bool = False
    coverage_recovery: bool = False
    candidate_completion: bool = False

    @classmethod
    def configuration(cls, name):
        flags={'B0':(False,False,False),'B1':(True,False,False),
               'B2':(True,True,False),'B3':(True,True,True)}
        return cls(*flags[name])


def coverage_recovery(turns, sites, read_methods, *, enabled=False, limit=4, related=None):
    """Bounded replacement-slot proposals after two zero-new-source turns.

    No claim that the proposed read or model continuation has happened. Direct
    static neighbours define the current call cluster; co-location is not flow.
    """
    if not enabled:return []
    proposals=[];seen=set(read_methods);streak={};related=related or {}
    for turn in turns:
        method=turn['method_id']
        streak[method]=streak.get(method,0)+1 if turn['new_sources']==0 else 0
        if streak[method]<2 or len(proposals)>=limit:continue
        current={method,*related.get(method,[])}
        available=[s for s in sites if s.get('method_id') and s['method_id'] not in seen
                   and s['method_id'] not in current and s.get('cwe_hypotheses')]
        if not available:continue
        # Stable source order, not a score trained from benchmark labels.
        chosen=min(available,key=lambda s:(s['file'],s['line'],s.get('column',0)))
        seen.add(chosen['method_id'])
        proposals.append({'trigger_trace_index':turn['trace_index'],'trigger_method':method,
            'reason':'Two completed retrieval turns produced zero new source windows; select an unread resolved risk site outside direct static neighbours.',
            'target_method_id':chosen['method_id'],'file':chosen['file'],'line':chosen['line'],
            'source_sha256':chosen['source_sha256'],'cwe_hypotheses':chosen['cwe_hypotheses'],
            'api_owner':chosen.get('api_owner'),'api_method':chosen.get('api_method'),
            'new_entities':[chosen['method_id']],'status':'SHADOW_PROPOSAL_NOT_EXECUTED',
            'budget_policy':'Replace a future A1 retrieval slot; do not increase its limit.',
            'fallback':'Original A1 queue remains untouched.'})
    return proposals


def completion_sidecar(sites, *, enabled=False):
    if not enabled:return []
    unresolved=[]
    for site in sites:
        if not site.get('already_read'):continue
        for h in site['cwe_hypotheses']:
            if any(c['cwe']==h['cwe'] and c['candidate_ids'] for c in site.get('coverage',[])):continue
            identity=hashlib.sha256(json.dumps([site['file'],site['line'],site.get('column'),
                site.get('api_owner'),site.get('api_method'),h['cwe'],site['source_sha256']],sort_keys=True).encode()).hexdigest()
            unresolved.append({'risk_site_id':'risk-'+identity[:24],'cwe':h['cwe'],
                **{k:site.get(k) for k in ['file','line','column','source_sha256','expression','arguments','api_owner','api_method','evidence_ids']},
                'status':'UNRESOLVED_HYPOTHESIS','candidate_created':False,
                'missing':['untrusted input association','context and guards'],
                'reason':'Resolved sensitive effect is not proof of exploitable input propagation.'})
    return unresolved
