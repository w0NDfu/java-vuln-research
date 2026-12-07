"""A scheduling gate only. The independent assessor and proof obligations stay unchanged."""
from .standalone_common import digest
from .proof_obligations import obligations,RELATION_REQUIREMENTS
def assessment_readiness(h,row,gaps,vault,*,family=None,cheaper_query=False):
    missing=[];family=family or h.get('proof_family')
    if not h.get('expected_behavior') or not h.get('observed_behavior') or h.get('expected_behavior')==h.get('observed_behavior'):missing.append('EXPLICIT_EXPECTED_OBSERVED_CONTRADICTION')
    if not row.get('delivered_sources'):missing.append('DELIVERED_BEHAVIOR_SOURCE')
    relevant=[]
    try:required=set(obligations(family))
    except ValueError:required=set();missing.append('PROOF_FAMILY_UNRESOLVED')
    for mapping in row.get('obligation_evidence',[]):
        ref=mapping.get('evidence_id');obligation=mapping.get('obligation')
        if ref not in row.get('evidence_ids',[]) or obligation not in required:continue
        record=vault.get(ref)
        if record.get('status')!='OK' or record.get('source_hash')!=h.get('source_hash'):continue
        permitted=RELATION_REQUIREMENTS.get(family,{}).get(obligation,set())
        edges=[r for r in record.get('relations',[]) if r.get('relation_id') in mapping.get('relation_ids',[]) and r.get('kind') in permitted and r.get('source_hash')==h.get('source_hash') and r.get('evidence_grade') in ('STATIC_RELATION','FRAMEWORK_MODELLED') and r.get('artifact_hash')]
        binding=record.get('role_constraint_match',{})
        if edges and binding.get('complete') and set(mapping.get('relation_ids',[]))<=set(binding.get('relation_ids',[])):relevant.append([ref,obligation,sorted(r['relation_id'] for r in edges)])
    # Non-relational proof families also make progress through already validated
    # atomic claims. The unchanged atomic validator, not a model status, creates
    # these receipts. Source-only facts cannot satisfy relational obligations.
    for g in gaps:
        obligation=g.get('proof_obligation')
        if obligation not in required:continue
        relational=obligation in RELATION_REQUIREMENTS.get(family,{})
        for identity,claim in g.get('atomic_claims',{}).items():
            if claim.get('status')!='ESTABLISHED':continue
            resolution=claim.get('resolution',{})
            if resolution.get('source_hash')!=h.get('source_hash'):continue
            if relational:continue # typed progress requires exact role matching above
            # Portfolio source deliveries are authoritative read receipts too;
            # they need not be returned again by a later deduplicated action.
            available=set(row.get('evidence_ids',[]))|set(row.get('delivered_sources',[]))
            refs=[r for r in resolution.get('evidence_refs',[]) if r in available and vault.get(r).get('source_hash')==h.get('source_hash') and vault.get(r).get('status','OK')=='OK']
            if refs:relevant.append([identity,obligation,sorted(refs)])
    signature=digest([h['hypothesis_id'],relevant])
    if not relevant:missing.append('NEW_VIOLATION_SPECIFIC_OBLIGATION_EVIDENCE')
    if signature in row.get('assessed_evidence_signatures',[]):missing.append('NO_NEW_OBLIGATION_RELEVANT_EVIDENCE')
    if cheaper_query:missing.append('CHEAPER_TARGETED_GAP_QUERY_AVAILABLE')
    status='NEEDS_TARGETED_INVESTIGATION' if missing else 'READY_FOR_ASSESS'
    open_gaps=[g for g in gaps if g.get('status')!='RESOLVED']
    if missing and open_gaps and all(g.get('answerability')=='EXTERNAL_MATERIAL_REQUIRED' for g in open_gaps):status='EXTERNAL_MATERIAL_REQUIRED'
    if h.get('refutation_evidence_refs') and not missing:status='REFUTED_CANDIDATE_REQUIRES_REVIEW'
    return {'status':status,'missing':missing,'evidence_signature':signature,'obligation_relevant_evidence':relevant,'does_not_establish_candidate':True}
