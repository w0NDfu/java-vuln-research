"""Conservative open-vocabulary identity; canonicalization never establishes proof."""
from copy import deepcopy
from difflib import SequenceMatcher
import re
from .standalone_common import digest

FIELDS=('protected_asset','subject_role','operation','required_property','boundary','scope')
def norm(v):
    if isinstance(v,dict):return {k:norm(v[k]) for k in sorted(v)}
    if isinstance(v,list):return sorted((norm(x) for x in v),key=lambda x:digest(x))
    return ' '.join(re.sub(r'[^\w]+',' ',str(v).casefold()).split())

def canonical_property_key(i,source_hash):
    c=i.get('canonical_property',{})
    # Missing model fields cannot collapse unrelated historical proposals.
    if any(not c.get(k) or norm(c[k])=='unknown' for k in FIELDS):return None
    return digest([source_hash,{k:norm(c[k]) for k in FIELDS},norm(i.get('applicability',{}).get('preconditions',i.get('preconditions',[])))])

def equivalence(a,b):
    ca,cb=a.get('canonical_property',{}),b.get('canonical_property',{})
    if not ca or not cb:return 'INSUFFICIENT_INFORMATION'
    if any(norm(c.get(k,'UNKNOWN'))=='unknown' for c in (ca,cb) for k in ('protected_asset','operation','scope')):return 'INSUFFICIENT_INFORMATION'
    if any(norm(ca.get(k,'UNKNOWN'))!=norm(cb.get(k,'UNKNOWN')) for k in ('protected_asset','operation')):return 'DISTINCT_PROPERTY'
    if norm(ca.get('scope'))!=norm(cb.get('scope')) or norm(a.get('applicability',{}).get('preconditions',a.get('preconditions',[])))!=norm(b.get('applicability',{}).get('preconditions',b.get('preconditions',[]))):return 'RELATED_BUT_DISTINCT_SCOPE'
    if canonical_property_key(a,a['source_hash'])==canonical_property_key(b,b['source_hash']) and canonical_property_key(a,a['source_hash']):return 'SAME_PROPERTY'
    if set(a.get('canonical_target_entities',[]))!=set(b.get('canonical_target_entities',[])):return 'DISTINCT_PROPERTY'
    similar=SequenceMatcher(None,str(norm(a.get('violation_predicate',{}))),str(norm(b.get('violation_predicate',{})))).ratio()
    return 'SEMANTIC_DUPLICATE_CANDIDATE' if similar>=0.8 else 'DISTINCT_PROPERTY'

def merge_variants(a,b):
    result=deepcopy(a)
    fields=('behavior_ids','evidence_refs','contract_refs','assumptions','unknowns','preconditions','required_relations','violation_conditions','falsification_conditions','evidence_plan')
    for key in fields:result[key]=list({digest(v):deepcopy(v) for v in a.get(key,[])+b.get(key,[])}.values())
    def variant(i):return {k:deepcopy(i.get(k)) for k in ('behavior_id','property_name','statement','scope','origin','contract_refs','evidence_refs','applicability','canonical_property')}
    result['source_variants']=list({digest(v):v for v in a.get('source_variants',[variant(a)])+b.get('source_variants',[variant(b)])}.values())
    result['origin_variants']=sorted({v['origin'] for v in result['source_variants']})
    result['scope_variants']=list({digest(v['scope']):v['scope'] for v in result['source_variants']}.values())
    result['project_contract_established']=False
    result['contract_applicability']='REQUIRES_INDEPENDENT_PROOF; origins remain distinct'
    return result

def register_invariant(registry,i):
    """Validate whole item first; register identities before creating any tasks."""
    i=deepcopy(i);key=canonical_property_key(i,i['source_hash'])
    identity='invariant-'+key[:32] if key else i['invariant_id']
    i.update(invariant_id=identity,canonical_invariant_id=identity)
    if key:i['semantic_key']=key
    if identity in registry:i=merge_variants(registry[identity],i)
    for old_id,old in list(registry.items()):
        if old_id==identity:continue
        relation=equivalence(old,i)
        if relation=='SEMANTIC_DUPLICATE_CANDIDATE':
            group='duplicate-'+digest(sorted([old_id,identity]))[:24]
            old['duplicate_group_id']=group;i['duplicate_group_id']=group
            i.setdefault('duplicate_candidates',[]).append({'invariant_id':old_id,'status':relation,'decision':'INSUFFICIENT_INFORMATION','auto_merged':False})
    registry[identity]=i
    return i

def investigation_groups(registry):
    """Share uncertain duplicate query work while retaining separate property IDs."""
    groups={}
    for i in registry.values():
        key=i.get('duplicate_group_id',i['invariant_id']);groups.setdefault(key,[]).append(i)
    result=[]
    for key,members in groups.items():
        members=sorted(members,key=lambda i:i['invariant_id']);combined=deepcopy(members[0])
        for i in members[1:]:combined=merge_variants(combined,i)
        combined['investigation_group_id']=key;combined['investigation_member_ids']=[i['invariant_id'] for i in members]
        combined['identity_merge_claimed']=len(members)==1
        result.append(combined)
    return result

def contradiction_key(h,invariant,source_hash):
    c=h.get('canonical_contradiction')
    if not isinstance(c,dict) or any(not c.get(k) or norm(c[k])=='unknown' for k in ('target_operation','expected_property','observed_behavior','violation_predicate')):return None
    return digest([source_hash,invariant.get('canonical_invariant_id',invariant['invariant_id']),norm(c),norm(h['required_conditions'])])

def register_violation(registry,h):
    old=registry.get(h['hypothesis_id'])
    if not old:registry[h['hypothesis_id']]=deepcopy(h);return h
    result=deepcopy(old)
    for field in ('evidence_refs','falsification_plan','unknowns','required_conditions'):
        a=old.get(field,[]);b=h.get(field,[])
        if not isinstance(a,list):a=[a]
        if not isinstance(b,list):b=[b]
        result[field]=list({digest(x):x for x in a+b}.values())
    result['text_variants']=list({digest(x):x for x in old.get('text_variants',[{k:old.get(k) for k in ('claim','potential_violation','expected_behavior','observed_behavior')}])+[{k:h.get(k) for k in ('claim','potential_violation','expected_behavior','observed_behavior')}]}.values())
    registry[h['hypothesis_id']]=result;return result
