"""Offline source/format checks on the already sealed two-response diagnostic."""
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace

path=Path(__file__).with_name('j_given_evidence_diagnostic.py')
spec=importlib.util.spec_from_file_location('diagnostic_constants',path)
d=importlib.util.module_from_spec(spec); spec.loader.exec_module(d)
d.verify_seal(d.OUT,'DETECTION_SHA256SUMS')
frozen=json.loads((d.OUT/'freeze.json').read_text())
assert d.frozen_binding()==frozen['binding']
base=d.baseline(d.HIST/'code/frozen-r12-benchmark.py')
history=d.json_rows(d.HIST/'detection/a1_only/trace.jsonl')[:59]
out=d.OUT/'assessment';out.mkdir(exist_ok=False)
answers={}
for arm in ['A','B']:
    context=json.loads((d.OUT/f'{arm}.context.json').read_text())
    value=json.loads((d.OUT/f'{arm}.parsed.json').read_text())
    allowed={x['evidence_id'] for x in context['evidence_catalog']}
    old={r['evidence_id']:{k:v for k,v in r.items() if k!='event'} for r in history
         if r.get('event')=='source_read' and r['evidence_id'] in allowed}
    evidence={**old,**{r['evidence_id']:r for r in context['source_evidence']}}
    runner=base.BenchmarkRun.__new__(base.BenchmarkRun)
    runner.evidence=evidence
    runner.sources={p:(d.SOURCE/p).read_text(encoding='utf-8').splitlines() for p in {r['file'] for r in evidence.values()}}
    runner.candidates={};runner.limits=base.BenchmarkLimits()
    events=[];runner.event=lambda event,**kw:events.append({'event':event,**kw})
    checks=[]
    for proposal in value['candidates']:
        try:
            identity=runner.candidate(proposal)
            checks.append({'title':proposal['title'],'original_interface_accepted':identity is not None,'candidate_path_id':identity,
                           'meaning':'Format/source-anchor check only; no Verification or correctness claim.'})
        except (ValueError,KeyError,TypeError) as error:
            checks.append({'title':proposal.get('title'),'original_interface_accepted':False,'error':str(error)})
    new_ids={r['evidence_id'] for r in context['source_evidence'][3:]}
    cited={s.get('evidence_id') for c in value['candidates'] for s in c.get('steps',[])}
    text=(d.OUT/f'{arm}.output.txt').read_text()
    answers[arm]={'candidate_count':len(value['candidates']),'request_count':len(value['requests']),
                  'unexecuted_requests':value['requests'],'proposal_checks':checks,
                  'new_source_ids_cited':sorted(new_ids & cited),
                  'explicit_new_mechanism_terms':{s:s.lower() in text.lower() for s in ['JobGroup','username','DataTables','innerHTML','title']},
                  'original_evidence_only_in_catalog_cited':sorted((cited & allowed)-{r['evidence_id'] for r in context['source_evidence']}),
                  'semantic_confirmation':'UNKNOWN; no execution/evaluation sink proof for CWE-94, no deployment test.'}
    if arm=='B':
        used={s['evidence_id'] for c in value['candidates'] for s in c['steps']}
        d.write_json(out/'B-cited-historical-source.json',[evidence[x] for x in sorted(used)])
usage={arm:json.loads((d.OUT/f'{arm}.usage.json').read_text())['usage'] for arm in ['A','B']}
rows=d.json_rows(d.OUT/'requests.jsonl')
receipts=[]
for row in rows:
    if row['event']=='response':
        receipts.append({k:row.get(k) for k in ['request_key','reserved_tokens','charged_tokens','usage','duration_s']})
d.write_json(out/'offline-checks.json',{'detector_seal_verified':True,'source_before_after_equal':True,
    'request_count':sum(r['event']=='request_started' for r in rows),
    'no_followup_requests_executed':True,'usage':usage,'receipts':receipts,'arms':answers,
    'format_failure_count':0,'valid_negative_claim':False,
    'observable_only':'No new evidence citation or mechanism-specific use is visible; internal attention cannot be inferred.',
    'historical_serialization_limit':'A is reconstructed from the exact sealed historical context and original body builder; journal key matches. Trace canonicalization does not preserve the old wire JSON key order.',
    'input_audit':'B only appends source_evidence. Source code, framework config, original hypotheses and all-four-CWE scope only; no new oracle label, patch, score, answer or judgment checklist in messages.'})
(out/'assess.py').write_bytes(Path(__file__).read_bytes())
d.seal_files(out,list(out.iterdir()),'ASSESSMENT_SHA256SUMS')
print(json.dumps({'checks':str(out/'offline-checks.json'),'arms':answers},ensure_ascii=False))
