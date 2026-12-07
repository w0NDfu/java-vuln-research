"""Reuse original admission and review functions without creating/running A1."""
import hashlib,importlib.util,sys,json
from pathlib import Path
from types import SimpleNamespace
from .standalone_common import append,save,digest

def original_text_items(values):
    """Lossless boundary encoding; original list/string bounds remain binding."""
    if not isinstance(values,list) or len(values)>8:raise ValueError('Original adapter list bound exceeded; all items retained in assessment')
    encoded=[]
    for value in values:
        if isinstance(value,str):text=value
        elif isinstance(value,dict):
            text=json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False)
            if json.loads(text)!=value:raise ValueError('Structured adapter item is not losslessly JSON encodable')
        else:raise ValueError('Original adapter condition/uncertainty must be text or a structured question')
        if not 0<len(text)<=1200:raise ValueError('Original adapter string bound exceeded; no truncation allowed')
        encoded.append(text)
    return encoded

def encoding_registry():
    from .proof_obligations import FAMILIES
    return {family:{'original_adapter_supported':family=='DATA_INTERPRETER','encoding':'EXACT_SOURCE_SINK_PATH_WITH_ORIGINAL_ADMISSION' if family=='DATA_INTERPRETER' else None,
                    'unsupported_status':'OPEN_WORLD_CANDIDATE_UNSUPPORTED_BY_IRIS_ADAPTER','no_synthetic_taint_path':True} for family in FAMILIES}

def preserve_open_world_claim(assessment,invariant,classification):
    if assessment['status']!='VIOLATION_ARGUMENT_COMPLETE':raise ValueError('Incomplete observations are not Open-World candidates')
    return {'open_world_candidate_id':'ow-candidate-'+digest([assessment['assessment_id'],classification])[:32],
        'status':'OPEN_WORLD_CANDIDATE_UNSUPPORTED_BY_IRIS_ADAPTER','assessment':assessment,'invariant':invariant,'classification':classification,
        'conditions':assessment.get('conditions',assessment.get('argument',{}).get('conditions',[])),
        'uncertainties':assessment.get('unknowns',assessment.get('argument',{}).get('unknowns',[])),
        'iris_scoring_coverage':False,'iris_true_positive':None,'no_source_sink_invented':True}

class OriginalCandidateAdapter:
    def __init__(self,model,vault,root,core_path):
        from ..a1_resource_evidence import install
        if hashlib.sha256(Path(core_path).read_bytes()).hexdigest()!='f4bb22a4457742b99ae08ade40c079165ecc75aed8fb0cb483d1a529b7890034':raise ValueError('Original frozen adapter core changed')
        spec=importlib.util.spec_from_file_location('java_vuln_research.work1_agent._open_world_original_core_'+hashlib.sha256(str(core_path).encode()).hexdigest()[:12],core_path)
        core=importlib.util.module_from_spec(spec);sys.modules[spec.name]=core;spec.loader.exec_module(core);self.core=core;self.model=model;self.vault=vault;self.proofs={};self.root=Path(root)
        methods={i:SimpleNamespace(repository_relative_path=e['path'],start_line=model.method_span(i)['start_line'],end_line=model.method_span(i)['end_line']) for i,e in model.entities.items() if e['kind'] in ('METHOD','CONSTRUCTOR')}
        self.runner=SimpleNamespace(team=None,ask=lambda *a:None,review=lambda:None,tools=SimpleNamespace(index=SimpleNamespace(repository_root=model.root)),methods=methods,sources={p: (model.root/p).read_text().splitlines() for p in {e['path'] for e in model.entities.values()}},evidence=self.proofs,candidates={},reviews={},limits=SimpleNamespace(max_candidates=None,per_cwe=None,light_review=True),stop=None,request_headroom=lambda:1,checkpoint=lambda:None,event=lambda event,**kw:append(root/'original-adapter-events.jsonl',{'event':event,**kw}))
        install(self.runner,automatic=False,candidate_windows=lambda:self.proofs)
        self.checkpoint_path=root/'original-adapter-checkpoint.json'
        if self.checkpoint_path.exists():
            checkpoint=json.loads(self.checkpoint_path.read_text());expected=checkpoint.pop('checkpoint_hash')
            if digest(checkpoint)!=expected or checkpoint['source_hash']!=model.source_hash:raise ValueError('Adapter checkpoint binding mismatch')
            for identity,c in checkpoint['candidates'].items():
                self.expose(c['evidence_refs'])
                draft={k:c[k] for k in ('cwe','title','input_reason','effect_reason','guard_analysis','conditions','uncertainties')}
                draft['steps']=[{'evidence_id':n['evidence_id'],'method_id':n['entity_id'],'line':n['start_line'],'end_line':n['end_line'],'expression':n['expression'],'role':n['role']} for n in c['ordered_nodes']]
                restored=self.runner.candidate(draft)
                if restored!=identity or self.runner.candidates[identity]!=c:raise ValueError('Restored candidate differs from unchanged admission')
            for identity,review in checkpoint['reviews'].items():
                c=self.runner.candidates.get(identity);refs=review.get('evidence_refs')
                if c is None or review.get('candidate_path_id')!=identity or review.get('cwe')!=c['cwe'] or review.get('verdict') not in ('REJECTED','RETAIN_UNCONFIRMED') or not isinstance(refs,list) or not set(refs)<=set(c['evidence_refs']) or review.get('verdict')=='REJECTED' and not refs or not review.get('reason'):raise ValueError('Invalid persisted original review')
                self.runner.reviews[identity]=review
    def persist(self):
        value={'source_hash':self.model.source_hash,'candidates':self.runner.candidates,'reviews':self.runner.reviews}
        save(self.checkpoint_path,{**value,'checkpoint_hash':digest(value)})
    def expose(self,ids):
        for i in ids:
            r=self.vault.get(i)
            if r['kind']!='SOURCE':continue
            self.proofs[i]={'evidence_id':i,'file':r['path'],'method_id':r['entity_id'],'start_line':r['start_line'],'end_line':r['end_line'],
                'source':'\n'.join(f'{n} | {s}' for n,s in enumerate(r['source'].splitlines(),r['start_line'])),'content_sha256':hashlib.sha256(r['source'].encode()).hexdigest()}
    def submit(self,closed,classification):
        if closed['status']!='CANDIDATE_READY':raise ValueError('Original adapter requires closed claim')
        c=closed['claim'];self.expose(closed['evidence_refs'])
        draft={'cwe':classification['cwe'],'title':c.get('title',c['security_property']),
            'input_reason':c.get('input_reason',''),'effect_reason':c.get('effect_reason',''),'guard_analysis':c.get('guard_analysis',''),
            'conditions':original_text_items(closed['conditions']),'uncertainties':original_text_items(closed['uncertainties']),'steps':c['steps']}
        projection={'source_hash':self.model.source_hash,'hypothesis_id':closed['hypothesis_id'],
            'original_conditions':closed['conditions'],'original_uncertainties':closed['uncertainties'],
            'adapter_conditions':draft['conditions'],'adapter_uncertainties':draft['uncertainties'],
            'structured_items_encoded_as_complete_json':True,'no_items_removed_or_truncated':True}
        save(self.root/'original-adapter-projections'/('projection-'+digest(projection)+'.json'),projection)
        identity=self.runner.candidate(draft);self.persist();return identity
    def verify(self,ask):
        candidates=self.runner.candidates;evidence=self.runner.evidence
        pending={i:c for i,c in candidates.items() if i not in self.runner.reviews}
        if not pending:return
        refs={r for c in pending.values() for r in c['evidence_refs']}
        self.runner.candidates=pending;self.runner.evidence={i:self.proofs[i] for i in refs}
        def scoped_ask(role,payload):
            answer=ask(role,payload);visible={p['evidence_id'] for p in payload['source_evidence']}
            accepted=[]
            for review in answer.get('reviews',[]):
                citations=review.get('evidence_refs') if isinstance(review,dict) else None
                if isinstance(citations,list) and all(isinstance(i,str) and i in visible for i in citations):accepted.append(review)
                else:self.runner.event('review_protocol_error',reason='Review cited evidence outside its visible input')
            return {**answer,'reviews':accepted}
        self.runner.ask=scoped_ask
        try:return self.core.BenchmarkRun.review(self.runner)
        finally:
            self.runner.candidates=candidates;self.runner.evidence=evidence;self.persist()
    @property
    def verification_prompt(self):
        from ..a1_resource_evidence import VERIFICATION_ADDENDUM
        return self.core.PROMPTS['verification']+VERIFICATION_ADDENDUM
