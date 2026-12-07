"""Fail-closed invariant assessment with source witnesses and typed relation evidence."""
from copy import deepcopy
from .proof_obligations import obligations,RELATION_REQUIREMENTS
from .standalone_common import digest
from .proof_status import is_derived_status

class InvariantAssessor:
    def __init__(self,model,vault):self.model=model;self.vault=vault
    def assess(self,behavior,invariant,hypothesis,argument,*,delivered_sources,delivered_relations,gaps,delivered_evidence=None):
        identity='assessment-'+digest([hypothesis['hypothesis_id'],argument])[:32]
        base={'assessment_id':identity,'behavior_id':behavior['behavior_id'],'invariant_id':invariant['invariant_id'],'hypothesis_id':hypothesis['hypothesis_id'],'evidence_refs':[],'argument':deepcopy(argument),'status':'UNRESOLVED','missing':[]}
        missing=base['missing']
        if any(g.get('status')=='RESOLVED' and g.get('atomic_claims') and any(c['status']!='ESTABLISHED' for c in g['atomic_claims'].values()) for g in gaps):missing.append('ATOMIC_GAP_CONTRACT_INCOMPLETE')
        if not isinstance(argument,dict):missing.append('NO_VIOLATION_ARGUMENT');return base
        family=argument.get('proof_family')
        try:required=obligations(family)
        except ValueError:missing.append('UNSUPPORTED_PROOF_CAPABILITY');return base
        if any(g['status']!='RESOLVED' and g['claim_impact']=='CRITICAL' and not is_derived_status(g) for g in gaps):missing.append('CRITICAL_GAPS_OPEN')
        if any(g['status']!='RESOLVED' and g['claim_impact']=='APPLICABILITY' for g in gaps):missing.append('APPLICABILITY_UNPROVEN')
        facts=argument.get('proof',{});used=set();observed_edges={}
        for record in self.vault.records.values():
            for r in record.get('relations',[]):
                if r.get('relation_id') in delivered_relations:observed_edges[r['relation_id']]=r
        def clause_valid(clause):
            if not isinstance(clause,dict) or not isinstance(clause.get('statement'),str) or not clause['statement'].strip() or clause.get('reviewed') is not True:return False
            refs=clause.get('evidence_refs',[]);witnesses=clause.get('source_witnesses',[])
            if not refs or not isinstance(refs,list) or any(r not in self.vault.records for r in refs) or not witnesses:return False
            for w in witnesses:
                if not isinstance(w,dict) or w.get('evidence_id') not in delivered_sources:return False
                p=self.vault.get(w['evidence_id']);line=w.get('line');expression=w.get('expression')
                if p['kind']!='SOURCE' or p['source_hash']!=self.model.source_hash or type(line)is not int or not p['start_line']<=line<=p['end_line'] or not isinstance(expression,str) or not expression or expression not in p['source'].splitlines()[line-p['start_line']]:return False
                if w['evidence_id'] not in refs:return False
            for r in refs:
                record=self.vault.get(r)
                if delivered_evidence is not None and r not in delivered_evidence:return False
                if record.get('kind')=='COUNTEREXAMPLE':
                    from .counterexample_runner import validate_counterexample
                    if not validate_counterexample(record,self.model):return False
                if record.get('status') in ('ERROR','FAILED','EMPTY'):return False
                if record.get('kind')=='SOURCE' and r not in delivered_sources:return False
            used.update(refs);return True
        for name in required:
            clause=facts.get(name) if isinstance(facts,dict) else None
            if not clause_valid(clause):missing.append('MISSING_'+name.upper());continue
            kinds=RELATION_REQUIREMENTS.get(family,{}).get(name)
            if kinds:
                edges=[observed_edges[r] for r in clause.get('relation_refs',[]) if r in observed_edges]
                if not edges or any(e['kind'] not in kinds or e.get('evidence_grade') not in ('STATIC_RELATION','FRAMEWORK_MODELLED') or e.get('source_hash')!=self.model.source_hash or not e.get('artifact_hash') for e in edges):missing.append('TYPED_RELATION_REQUIRED_'+name.upper())
                for e in edges:
                    if e['source'] not in self.model.entities or e['target'] not in self.model.entities:missing.append('UNMAPPED_RELATION_ENDPOINT')
            if name=='deterministic_counterexample':
                from .counterexample_runner import validate_counterexample
                records=[self.vault.get(r) for r in clause.get('evidence_refs',[])]
                methods={m for m in behavior.get('primary_entity_ids',[])+behavior.get('related_method_ids',[]) for m in self.model.equivalent_declarations(m)}
                if not any(r.get('scope')=='EXACT_SOURCE_METHOD' and r.get('entity_id') in methods and r.get('disagrees_with_expectation') is True and validate_counterexample(r,self.model) for r in records):missing.append('EXECUTED_COUNTEREXAMPLE_REQUIRED')
            if name=='platform_version' and family=='API_FRAMEWORK_CONTRACT':
                from .counterexample_runner import validate_counterexample
                if not any(self.vault.get(r).get('environment',{}).get('jdk_version') and validate_counterexample(self.vault.get(r),self.model) for r in clause.get('evidence_refs',[])):missing.append('EXECUTED_PLATFORM_BINDING_REQUIRED')
            if name=='platform_version' and invariant.get('framework_version')=='UNKNOWN':missing.append('FRAMEWORK_VERSION_UNKNOWN')
        if invariant['origin'] in ('SECURITY_PRINCIPLE','MODEL_INFERENCE') and not argument.get('applicability_basis'):missing.append('INFERRED_PROPERTY_APPLICABILITY_UNPROVEN')
        if family=='API_FRAMEWORK_CONTRACT' and invariant['origin'] not in ('EXPLICIT_CONTRACT','FRAMEWORK_PLATFORM_CONTRACT'):missing.append('CONTRACT_ORIGIN_UNPROVEN')
        guard=facts.get('protection',{}) if isinstance(facts,dict) else {}
        guard_edges=[observed_edges[r] for r in guard.get('relation_refs',[]) if r in observed_edges and observed_edges[r]['kind'] in ('CONTROL_DEPENDENCY','CFG','DATA_DEPENDENCY') and observed_edges[r].get('evidence_grade') in ('STATIC_RELATION','FRAMEWORK_MODELLED') and observed_edges[r].get('source_hash')==self.model.source_hash and observed_edges[r].get('artifact_hash') and observed_edges[r].get('source') in self.model.entities and observed_edges[r].get('target') in self.model.entities]
        if guard.get('effective') is True and clause_valid(guard) and guard_edges:base['status']='REFUTATION_READY_FOR_INDEPENDENT_REVIEW'
        elif guard.get('effective') is True:missing.append('GUARD_EFFECTIVENESS_UNPROVEN')
        elif not missing:base['status']='ARGUMENT_READY_FOR_INDEPENDENT_REVIEW'
        base.update(proof_family=family,evidence_refs=sorted(used),conditions=deepcopy(argument.get('conditions',[])),unknowns=deepcopy(argument.get('unknowns',[])))
        return base
    def review(self,assessment,review):
        result=deepcopy(assessment)
        if assessment['status'] not in ('ARGUMENT_READY_FOR_INDEPENDENT_REVIEW','REFUTATION_READY_FOR_INDEPENDENT_REVIEW'):raise ValueError('Cannot review an incomplete proof as complete')
        refs=review.get('evidence_refs',[])
        if not isinstance(refs,list) or not refs or not set(refs)<=set(assessment['evidence_refs']) or not isinstance(review.get('reason'),str) or len(review['reason'].strip())<8:raise ValueError('Independent review needs exact proof citations and explanation')
        if assessment['status']=='ARGUMENT_READY_FOR_INDEPENDENT_REVIEW' and review.get('verdict')=='SUPPORTED_CONDITIONAL' and review.get('unresolved_critical')==[]:
            result['status']='VIOLATION_ARGUMENT_COMPLETE'
        elif assessment['status']=='REFUTATION_READY_FOR_INDEPENDENT_REVIEW' and review.get('verdict')=='REFUTED_WITH_EVIDENCE' and review.get('unresolved_critical')==[]:
            result['status']='REFUTED_WITH_EVIDENCE';result['refutation_scope']='THIS_HYPOTHESIS_ONLY'
        else:
            result['status']='UNRESOLVED';result['missing'].append('INDEPENDENT_REVIEW_NOT_SUPPORTED')
        result['independent_review']=deepcopy(review);result['strictly_confirmed']=False;return result
