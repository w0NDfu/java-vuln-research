"""Late classification cannot supply proof or change upstream discovery objects."""
from .standalone_common import digest

CLASSIFY_PROMPT='Classify only the completed invariant violation argument. Return cwe (or CWE_UNCLASSIFIED), alternatives, mapping_reason, excluded_nearby_classes, evidence_refs and uncertainties. Classification cannot change any behavior, invariant, hypothesis or proof. Do not infer missing security evidence.'

def classify(assessment,invariant,response):
    import re
    if assessment['status']!='VIOLATION_ARGUMENT_COMPLETE':raise ValueError('Classification requires a completed assessment')
    code=response.get('cwe','CWE_UNCLASSIFIED');refs=response.get('evidence_refs',[])
    if code!='CWE_UNCLASSIFIED' and (not isinstance(code,str) or not re.fullmatch(r'CWE-[1-9][0-9]*',code)):raise ValueError('Invalid classification')
    if not refs or not set(refs)<=set(assessment['evidence_refs']) or not response.get('mapping_reason'):raise ValueError('CWE mapping must cite the completed proof')
    return {'classification_id':'classification-'+digest([assessment['assessment_id'],response])[:32],'assessment_id':assessment['assessment_id'],'invariant_id':invariant['invariant_id'],'cwe':code,'mapping_reason':response['mapping_reason'],'alternatives':response.get('alternatives',[]),'excluded_nearby_classes':response.get('excluded_nearby_classes',[]),'evidence_refs':refs,'uncertainties':response.get('uncertainties',[]),'status':'UNCLASSIFIED' if code=='CWE_UNCLASSIFIED' else 'MAPPED_CONDITIONAL_NOT_VERIFIED'}


# Preserved optional-tool API; not used by the behavior-first discovery loop.
def classify_after_evidence(hypothesis,proposal,*,evidence_sufficient=False):
 if not evidence_sufficient:return {'status':'INSUFFICIENT_EVIDENCE','classification':None}
 if proposal is None:return {'status':'UNCLASSIFIED','classification':None}
 code=proposal.get('cwe');refs=proposal.get('evidence_refs',[])
 import re
 if not isinstance(code,str) or not re.fullmatch(r'CWE-[1-9][0-9]*',code) or not refs or not set(refs)<=set(hypothesis['evidence_refs']):raise ValueError('classification requires source-bound evidence, any valid CWE supported')
 return {'status':'PROPOSED_CLASSIFICATION_NOT_VERIFIED','classification':dict(proposal)}
