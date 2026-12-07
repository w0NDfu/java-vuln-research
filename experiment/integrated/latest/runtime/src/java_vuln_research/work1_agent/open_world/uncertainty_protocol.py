"""Host-owned unresolved questions cannot be removed by a model summary."""
from copy import deepcopy
from .standalone_common import digest


def _questions(value):
    if not isinstance(value,list):raise ValueError('Unknown questions must be a JSON array')
    for item in value:
        if isinstance(item,str):
            if not item.strip():raise ValueError('Unknown question must not be empty')
        elif isinstance(item,dict):
            if not isinstance(item.get('question'),str) or not item['question'].strip():
                raise ValueError('Structured unknown needs a question')
            if item.get('status','OPEN') not in ('OPEN','UNKNOWN','PENDING') or item.get('resolved') is True or item.get('supports') is True:
                raise ValueError('A question cannot establish or resolve a claim')
        else:raise ValueError('Unknown question must be text or a question object')
    return value


def retain_unknowns(original,reported):
    """Retain every original occurrence verbatim; append distinct new questions.

    This does not resolve a gap, accept evidence or validate a model hypothesis.
    The original canonical questions remain authoritative and OPEN even when a
    model paraphrases, omits, or summarizes them.
    """
    original,reported=_questions(original),_questions(reported)
    combined=deepcopy(original);known={digest(v) for v in combined};added=[]
    for item in reported:
        if digest(item) not in known:
            known.add(digest(item));combined.append(deepcopy(item));added.append(deepcopy(item))
    ledger=[{'unknown_id':'unknown-'+digest([index,value])[:24],'original_index':index,
             'question':deepcopy(value),'status':'OPEN','origin':'HOST_ORIGINAL_UNRESOLVED_QUESTION',
             'is_program_evidence':False} for index,value in enumerate(original)]
    audit={'protocol':'host-owned-unknowns-v1','original_count':len(original),
           'model_reported_count':len(reported),'appended_count':len(added),
           'retained_original_occurrences':len(original),'original_prefix_equal':combined[:len(original)]==original,
           'original_questions_sha256':digest(original),'effective_questions_sha256':digest(combined),
           'resolved_questions':0,'gap_status_changes':0,'established_claims':0,
           'host_retention_is_not_model_evidence':True}
    return {'unknowns':combined,'original_unknown_ledger':ledger,'audit':audit}


def reconcile_reassessment(original,response):
    if not isinstance(response,dict):raise ValueError('Reassessment must be an object')
    additions=_questions(response.get('unknowns',[]))+_questions(response.get('new_unknowns',[]))
    retained=retain_unknowns(original,additions)
    effective=deepcopy(response);effective['unknowns']=retained['unknowns']
    effective['uncertainty_retention']=retained['audit']
    return effective,retained
