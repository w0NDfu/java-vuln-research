"""Strict evidence closure precedes classification and the original adapter."""
from copy import deepcopy

FACTS=('input_origin','input_control','trust_boundary','propagation','sensitive_effect','guard_review','counterevidence_review')
def build_claim(row,proposal,vault,model):
    h=row['hypothesis'];known=set(row['evidence_ids']);missing=[]
    if not isinstance(proposal,dict):return {'status':'LEAD','missing':['NO_VIOLATION_ARGUMENT']}
    if h['claim_scope']=='OTHER':missing.append('OBSERVATION_ONLY')
    if any(g['claim_impact']=='CRITICAL' and g['status']!='RESOLVED' for g in h['evidence_gaps']):missing.append('CRITICAL_GAPS_OPEN')
    if h['claim_scope']!='PROJECT_API_CONTRACT' and any(g.get('scope_review') and g['status']!='RESOLVED' for g in h['evidence_gaps']):missing.append('SCOPED_GAP_REQUIRES_REVIEW_FOR_CURRENT_CLAIM')
    if any(q not in {g['question'] for g in h['evidence_gaps'] if g['claim_impact']=='APPLICABILITY' or g['status']=='RESOLVED'} for q in h['unknowns']):missing.append('UNCLASSIFIED_UNKNOWN')
    if any(isinstance(f,dict) and f.get('effective') is True for f in h['protection_checks']):missing.append('EFFECTIVE_GUARD')
    for key,code in [('protection_checks','GUARD_UNCHECKED'),('counterevidence_to_check','COUNTEREVIDENCE_UNCHECKED')]:
        checks=h.get(key,[])
        if not checks or any(not isinstance(f,dict) or f.get('status')!='REVIEWED' or not f.get('evidence_refs') or not set(f['evidence_refs'])<=known for f in checks):missing.append(code)
    def valid(f):
        return (isinstance(f,dict) and f.get('supports') is True and isinstance(f.get('evidence_refs'),list) and bool(f['evidence_refs'])
            and all(isinstance(r,str) and r in known and vault.get(r).get('status') not in ('ERROR','FAILED','EMPTY') for r in f['evidence_refs'])
            and any(vault.get(r)['kind']=='SOURCE' for r in f['evidence_refs'])
            and all(vault.get(r)['kind']!='SOURCE' or r in row.get('visible_source_refs',[]) for r in f['evidence_refs']))
    if not proposal.get('violation_argument') or not proposal.get('security_property'):missing.append('NO_FALSIFIABLE_VIOLATION')
    required=('project_contract','implementation_behavior','counterexample','guard_review','counterevidence_review') if h['claim_scope']=='PROJECT_API_CONTRACT' else FACTS
    for key in required:
        if not valid(proposal.get('facts',{}).get(key)):missing.append('MISSING_'+key.upper())
    if h['claim_scope']=='PROJECT_API_CONTRACT':
        if proposal.get('facts',{}).get('project_contract',{}).get('origin_type')!='PROJECT_SOURCE_CONTRACT':missing.append('PROJECT_CONTRACT_ORIGIN_UNPROVEN')
        example=proposal.get('facts',{}).get('counterexample',{}).get('counterexample')
        if not isinstance(example,dict) or not all(k in example and example[k] is not None for k in ('inputs','expected','actual','reason')):missing.append('DETERMINISTIC_COUNTEREXAMPLE_REQUIRED')
        return {'status':'LEAD' if missing else 'CONTRACT_DEFECT_LEAD','missing':missing,'security_impact':'UNPROVEN','hypothesis_id':h['hypothesis_id'],'claim':deepcopy(proposal)}
    steps=proposal.get('steps',[])
    if not isinstance(steps,list) or not 2<=len(steps)<=12 or steps[0].get('role')!='SOURCE' or steps[-1].get('role')!='SINK':missing.append('NO_VIOLATION_PATH')
    else:
        for step in steps:
            ref=step.get('evidence_id')
            if ref not in known or ref not in row.get('visible_source_refs',[]) or vault.get(ref)['kind']!='SOURCE':missing.append('STEP_NOT_SOURCE_OBSERVED');continue
            p=vault.get(ref);first=step.get('line');last=step.get('end_line',first);expression=step.get('expression')
            if type(first)is not int or type(last)is not int or not p['start_line']<=first<=last<=p['end_line'] or not isinstance(expression,str) or not expression or expression not in '\n'.join(p['source'].splitlines()[first-p['start_line']:last-p['start_line']+1]):missing.append('INVALID_EXACT_STEP')
            if step.get('method_id')!=p['entity_id'] or model.entities[p['entity_id']]['kind'] not in ('METHOD','CONSTRUCTOR'):missing.append('NO_EXACT_METHOD')
        relations=[e for i in known for e in vault.get(i).get('relations',[]) if e['relation_id'] in h.get('program_relation_refs',[])]
        if not set(h.get('program_relation_refs',[]))<=set(row.get('visible_relation_refs',[])):missing.append('PROPAGATION_NOT_VISIBLE_TO_REASSESSMENT')
        for a,b in zip(steps,steps[1:]):
            def owner(identity):return model.owner(model.entities[identity]) if identity in model.entities else None
            valid_edges=[r for r in relations if r.get('kind')=='DATA_DEPENDENCY' and r.get('evidence_grade') in ('STATIC_RELATION','FRAMEWORK_MODELLED') and r.get('mapping_status') in ('EXACT','UNIQUE_RANGE_MATCH') and r.get('source_hash')==model.source_hash and r.get('artifact_hash') and owner(r['source'])==a.get('method_id') and owner(r['target'])==b.get('method_id')]
            if a.get('method_id')!=b.get('method_id') and not valid_edges:missing.append('CROSS_METHOD_PROPAGATION_UNPROVEN')
        if not any(r.get('kind')=='DATA_DEPENDENCY' and r.get('evidence_grade') in ('STATIC_RELATION','FRAMEWORK_MODELLED') and r.get('mapping_status') in ('EXACT','UNIQUE_RANGE_MATCH') and r.get('artifact_hash') and r.get('source_hash')==model.source_hash and r.get('query_id') for r in relations):missing.append('NO_DATA_PROPAGATION_RELATION')
    used={r for f in proposal.get('facts',{}).values() if isinstance(f,dict) for r in f.get('evidence_refs',[]) if isinstance(r,str)}
    used.update(s.get('evidence_id') for s in steps if isinstance(s,dict) and isinstance(s.get('evidence_id'),str))
    used.update(r for key in ('protection_checks','counterevidence_to_check') for f in h.get(key,[]) if isinstance(f,dict) for r in f.get('evidence_refs',[]))
    used.update(i for i in known if any(r['relation_id'] in h.get('program_relation_refs',[]) for r in vault.get(i).get('relations',[])))
    return {'status':'LEAD' if missing else 'CANDIDATE_READY','missing':sorted(set(missing)),'hypothesis_id':h['hypothesis_id'],'claim_scope':h['claim_scope'],'claim':deepcopy(proposal),'evidence_refs':sorted(used),'conditions':deepcopy(proposal.get('conditions',[])),'uncertainties':deepcopy(proposal.get('uncertainties',[]))}
