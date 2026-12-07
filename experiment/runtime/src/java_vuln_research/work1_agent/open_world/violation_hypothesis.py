"""Potential contradiction is separate from behavior, invariant and assessment."""
from copy import deepcopy
from .behavior_model import neutral,refs_valid
from .standalone_common import digest

def validate_violation(value,behavior,invariant,vault):
    neutral(value);h=deepcopy(value)
    if h.get('behavior_id')!=behavior['behavior_id'] or h.get('invariant_id')!=invariant['invariant_id']:raise ValueError('Violation lineage mismatch')
    for key in ('claim','expected_behavior','observed_behavior','potential_violation'):
        if not isinstance(h.get(key),str) or not h[key].strip():raise ValueError('Missing falsifiable contradiction '+key)
    if not isinstance(h.get('required_conditions'),list) or not h.get('falsification_plan'):raise ValueError('Violation needs applicability and falsification plan')
    if not refs_valid(h.get('evidence_refs'),vault):raise ValueError('Violation must cite real behavior/source evidence')
    h['source_hash']=behavior['source_hash']
    from .research_identity import contradiction_key
    canonical=contradiction_key(h,invariant,behavior['source_hash'])
    if canonical:h['hypothesis_id']='violation-'+canonical[:32]
    h.setdefault('hypothesis_id','violation-'+digest([behavior['source_hash'],h['behavior_id'],h['invariant_id'],h['potential_violation']])[:32])
    from .uncertainty_protocol import retain_unknowns
    retention=retain_unknowns(invariant.get('unknowns',[]),h.get('unknowns',[]))
    h['unknowns']=retention['unknowns'];h['uncertainty_retention']=retention['audit']
    h['status']='LEAD';return h
