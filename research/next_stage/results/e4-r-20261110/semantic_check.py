"""Offline observations and explicitly bounded human semantic assessment."""
from pathlib import Path
import csv,hashlib,json

base=Path('/home/dcj/java_vuln_work1/vecho-reproduction')
parent=base/'agentic-path-builder-20261109'
root=parent/'a1-e4-r-20261110/run-01'
proof=json.loads((root/'preflight.json').read_text())
audit=json.loads((root/'candidate-audit.json').read_text())
source=Path(proof['source'])
candidate=audit['new_candidates'][0]
nodes=candidate['ordered_nodes']
observed=[]
for node in nodes:
    raw=(source/node['repository_relative_path']).read_bytes()
    line=raw.decode().splitlines()[node['start_line']-1]
    assert node['expression'] in line
    observed.append({'file':node['repository_relative_path'],'line':node['start_line'],
                     'expression':node['expression'],'role':node['role'],
                     'source_file_sha256':hashlib.sha256(raw).hexdigest(),
                     'evidence_id':node['evidence_id'],'anchor_exact':True})
outcome=json.loads((parent/'fasttrack-a1-12-20261110/run-01/experiment/runs/case_k/outcome.json').read_text())
graph=Path(outcome['static']['graph'])
trace=[json.loads(line) for line in (parent/'fasttrack-a1-12-20261110/run-01/experiment/runs/case_k/attempt-0001/trace.jsonl').read_text().splitlines()]
windows={r['evidence_id']:r for r in trace[:71] if r['event']=='source_read'}
sink_window=windows[nodes[-1]['evidence_id']]
call_line=next(n['start_line'] for n in nodes if n['expression']=='encodeForJSString(literal)')
calls=[]
with graph.open(newline='',encoding='utf-8-sig') as stream:
    for row in csv.reader(stream):
        if len(row)!=8 or row[0] not in {'CODEQL_CALL','CODEQL_DIRECT_CALL','CODEQL_VIRTUAL_DISPATCH'}:
            continue
        if (row[1]==nodes[0]['repository_relative_path'] and row[2]==str(call_line)
                and row[4]==sink_window['file'] and sink_window['start_line']<=int(row[5])<=sink_window['end_line']):
            calls.append({'kind':row[0],'source':row[1:4],'target':row[4:7],'detail':row[7]})
assert calls,'The local project call must have coordinate-anchored static support'
automatic=json.loads((root/'sealed-input/automatic-contracts.json').read_text())
package=next(p for p in automatic['packages'] if ' forJavaScriptSource(' in p['method_signature'])
execution=json.loads((root/'execution/execution.json').read_text())
journal=[json.loads(line) for line in (root/'execution/request-journal.jsonl').read_text().splitlines()]
assert sum(r['event']=='request_started' for r in journal)==1
assert execution['new_model_tokens']==execution['usage']['prompt_tokens']+execution['usage']['completion_tokens']
result={'candidate_path_id':candidate['candidate_path_id'],'assessment_type':'OFFLINE_SOURCE_REVIEW_NOT_A_MODEL_VERDICT_OR_BENCHMARK_SCORE',
    'exact_source_anchors':observed,'project_call_edges':calls,'graph_sha256':hashlib.sha256(graph.read_bytes()).hexdigest(),
    'contract_evidence_id':package['evidence_id'],'contract_source_usage':'Explicit API/documentation and SOURCE-versus-script-block slash behavior in effect_reason.',
    'formal_contract_id_in_candidate_refs':package['evidence_id'] in candidate['evidence_refs'],
    'source_vs_block':'Correct on the stated HTML delimiter boundary; not a claim about every possible context.',
    'html_parser_vs_js_string':'Distinguishes an inline HTML script element delimiter from JavaScript string quoting.',
    'input_controllability':'UNKNOWN; public parameter existence does not establish untrusted input.',
    'production_consumer':'UNKNOWN; no actual HTML rendering consumer was supplied.',
    'local_value_relations':'Parameter use, substring and project call have source/static support, conditional on the quoted-literal branch.',
    'unverified_edges':['External attacker-controlled input to the public parameter',
                        'Encoded return value to an actual inline HTML script consumer and browser interpretation'],
    'sink_role_limitation':'The final SINK anchor is an encoding transformation, not an observed Web output operation.',
    'cwe_assessment':'CWE-79 is consistent with the stated conditional HTML-effect hypothesis; actual CWE correctness is UNCONFIRMED without a consumer.',
    'status':'UNCONFIRMED','semantic_TP':False,'benchmark_scored':False,'tools_dispatched':0,
    'runtime_dependency_mediation':'UNKNOWN; declared/pinned 1.1.1 is not proof of deployment classpath.',
    'admission_estimate':17654,'provider_actual_tokens':execution['new_model_tokens'],
    'estimate_undercount_tokens':execution['new_model_tokens']-17654,
    'actual_under_explicit_40000_cap':execution['new_model_tokens']<=40000}
with (root/'semantic-audit.json').open('x') as stream:json.dump(result,stream,ensure_ascii=False,indent=2);stream.write('\n')
print(json.dumps(result))
