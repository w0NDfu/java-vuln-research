import ast
from copy import deepcopy
import inspect
import json
from pathlib import Path
import textwrap

import pytest

from java_vuln_research.work1_agent.candidate_capacity import candidate,review_pending,bounded_archive_context
from java_vuln_research.work1_agent.candidate_capacity_recovery import make_runner,export_outputs,sealed_sources
from java_vuln_research.work1_agent.fasttrack import baseline
from java_vuln_research.work1_agent.harness import ModelTurn
from java_vuln_research.work1_agent.proposal.model import canonical_json


@pytest.fixture
def frozen():
    root=Path(__file__).resolve().parents[2]
    path=next((p for p in (root/'frozen-r12-benchmark.py',root/'.tmp/fasttrack-r12-benchmark.py') if p.exists()),None)
    if path is None:pytest.skip('Frozen A1 reference absent.')
    return baseline(path)


def test_only_count_guard_is_removed(frozen):
    original=ast.parse(textwrap.dedent(inspect.getsource(frozen.BenchmarkRun.candidate))).body[0]
    guards=[node for node in original.body if isinstance(node,ast.If) and any(
        isinstance(call,ast.Call) and isinstance(call.func,ast.Attribute) and call.func.attr=='event'
        and call.args and isinstance(call.args[0],ast.Constant) and call.args[0].value=='candidate_cap'
        for call in ast.walk(node))]
    assert len(guards)==1
    original.body.remove(guards[0])
    replacement=ast.parse(inspect.getsource(candidate)).body[0]
    assert ast.dump(original,include_attributes=False)==ast.dump(replacement,include_attributes=False)


def fixture_runner(frozen,tmp_path):
    import hashlib
    lines=[{'line':i,'text':'source(value);' if i==1 else 'sink(value);'} for i in range(1,28)]
    proof={'evidence_id':'proof','method_id':'method','file':'F.java','start_line':1,'end_line':27,
           'source':'\n'.join(f"{r['line']:>6} | {r['text']}" for r in lines),
           'content_sha256':hashlib.sha256(canonical_json(lines).encode()).hexdigest()}
    runner=make_runner(frozen,tmp_path,{'proof':proof},{},{})
    def draft(i):return {'cwe':'CWE-79','title':'Fixture source grounded candidate',
        'input_reason':'Caller supplies value.','effect_reason':'Value reaches a sink.',
        'guard_analysis':'Consumer context is unknown.','conditions':['HTML consuming caller'], 'uncertainties':[],
        'steps':[{'role':'SOURCE','method_id':'method','evidence_id':'proof','line':1,'expression':'source(value)'},
                 {'role':'SINK','method_id':'method','evidence_id':'proof','line':i+2,'expression':'sink(value)'}]}
    return runner,draft


def test_13th_total_5th_same_cwe_batching_checkpoint_and_export(frozen,tmp_path):
    runner,draft=fixture_runner(frozen,tmp_path)
    identities=[runner.candidate(draft(i)) for i in range(25)]
    assert len(set(identities))==25
    assert identities[4] in runner.candidates and identities[12] in runner.candidates
    assert runner.candidate(draft(12))==identities[12] and len(runner.candidates)==25
    old={i:deepcopy(runner.candidates[i]) for i in identities[:12]}
    old_bytes=''.join(json.dumps(c)+'\n' for c in old.values()).encode()
    calls=[];checkpoints=[]
    checkpoint=runner.checkpoint
    def recorded_checkpoint():
        checkpoint();checkpoints.append(len(json.loads((tmp_path/'checkpoint.json').read_bytes())['candidates']))
    runner.checkpoint=recorded_checkpoint
    def policy(context):
        calls.append(context)
        return ModelTurn(json.dumps({'reviews':[{'candidate_path_id':c['candidate_path_id'],
            'verdict':'RETAIN_UNCONFIRMED','reason':'Original rule retains missing context.','evidence_refs':['proof']}
            for c in context['candidates']]}),{'total_tokens':1})
    from dataclasses import replace
    runner.team=replace(runner.team,verification=policy)
    review_pending(runner,identities[12:])
    assert [len(c['candidates']) for c in calls]==[4,4,4,1]
    assert all(c['candidate_path_id'] not in old for call in calls for c in call['candidates'])
    assert checkpoints and set(checkpoints)=={25}
    assert len(runner.candidates)==25
    added,missing=export_outputs(tmp_path,old_bytes,runner,identities[12:],[])
    assert len(added)==13 and not missing
    merged=(tmp_path/'merged-candidates.jsonl').read_bytes()
    assert merged.startswith(old_bytes) and len(merged.splitlines())==25
    assert len((tmp_path/'candidate-archive.jsonl').read_bytes().splitlines())==25
    assert all(runner.candidates[i]==c for i,c in old.items())
    context=bounded_archive_context({'existing_candidates':list(runner.candidates.values())},25)
    assert len(context['existing_candidates'])==4 and context['candidate_archive']['total']==25
    assert len(runner.candidates)==25
    runner.trace.close()


def test_sealed_source_tamper_and_invalid_references_still_fail(frozen,tmp_path):
    runner,draft=fixture_runner(frozen,tmp_path)
    bad=draft(0);bad['steps'][0]['evidence_id']='missing'
    with pytest.raises(ValueError,match='cite a read source'):
        runner.candidate(bad)
    evidence=deepcopy(runner.evidence);evidence['proof']['source']=evidence['proof']['source'].replace('sink(value);','sink(other);')
    with pytest.raises(ValueError,match='hash mismatch'):
        sealed_sources(evidence)
    assert not runner.candidates
    runner.trace.close()
