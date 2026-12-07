"""Recover sealed capacity refusals; no repository tools or generation calls."""
from collections import Counter
from copy import deepcopy
import hashlib
import json
import math
import os
from pathlib import Path
import re
import signal
import sys
import time

from .candidate_capacity import install, review_pending
from .dag_harness import AgentTeam
from .experiment_policy import RequestJournal, audited_policy
from .fasttrack import baseline
from .fasttrack_supplement import json_rows, journal_totals, seal_files, sha, verify_seal, write_json
from .fasttrack_wide1 import RecordedTransport, Deadline
from .proposal.model import canonical_json
from .run_harness import OPENLUX_ENDPOINT


def sealed_sources(evidence):
    """Reconstruct only already archived lines, preserving the reader's hash."""
    covered = {}
    for proof in evidence.values():
        numbered = []
        for text in proof['source'].splitlines():
            match = re.fullmatch(r'\s*(\d+) \| (.*)', text)
            if match is None:
                raise ValueError('Sealed source numbering is invalid.')
            numbered.append({'line':int(match[1]), 'text':match[2]})
        if ([r['line'] for r in numbered] != list(range(proof['start_line'], proof['end_line']+1))
                or hashlib.sha256(canonical_json(numbered).encode()).hexdigest() != proof['content_sha256']):
            raise ValueError('Sealed source content hash mismatch.')
        lines = covered.setdefault(proof['file'], {})
        for row in numbered:
            if row['line'] in lines and lines[row['line']] != row['text']:
                raise ValueError('Sealed source windows disagree.')
            lines[row['line']] = row['text']
    # None is deliberately not invented source outside archived windows.
    return {file:[lines.get(i) for i in range(1,max(lines)+1)] for file,lines in covered.items()}


def recover_provenance(old):
    d = old/'detection'
    proposals = json.loads((d/'result.json').read_bytes())['candidate_proposals']
    responses = [r for r in json_rows(d/'requests.jsonl') if r['event']=='response']
    starts = [r for r in json_rows(d/'requests.jsonl') if r['event']=='request_started']
    inputs = json_rows(d/'transport-inputs.jsonl')
    assert len(responses)==len(starts)==len(inputs)==115
    ordinal, caps, known, submitted = 0, [], set(), []
    available = {}
    for line,event in enumerate(json_rows(d/'trace.jsonl'),1):
        if event['event']=='source_read':
            known.add(event['evidence_id'])
        elif event['event']=='model_response':
            ordinal += 1
            assert event['content']==responses[ordinal-1]['content']
            available[ordinal]=set(known)
        elif event['event']=='candidate_submitted':
            submitted.append(event['candidate'])
        elif event['event']=='candidate_cap':
            caps.append({'trace_line':line,'original_request':ordinal,'event':event,
                         'candidate_total':len(submitted),
                         'same_cwe_total':sum(c['cwe']==event['cwe'] for c in submitted),
                         'original_limits':{'total':12,'per_cwe':4}})
    offsets = Counter()
    result = []
    for proposal in proposals:
        request = proposal['request']; index = offsets[request]; offsets[request] += 1
        response = responses[request-1]
        draft = json.loads(response['content'])['candidates'][index]
        assert index<3 and draft==proposal['draft']
        if proposal['status']!='CAPACITY':
            continue
        cap = caps[len(result)]
        assert cap['original_request']==request and cap['event']['cwe']==draft['cwe']
        result.append({'recovery_index':len(result)+1, 'phase':proposal['phase'],
            'original_request':request,'original_request_key':response['request_key'],
            'original_candidate_index':index,'original_rejection':cap,
            'original_status':'CAPACITY','draft':deepcopy(draft),
            'raw_response_sha256':hashlib.sha256(response['content'].encode()).hexdigest(),
            'evidence_available_at_original_response':sorted(available[request])})
    assert len(result)==len(caps)==39
    assert sum(p['phase']=='initial' for p in result)==12
    return result,inputs,responses


def make_runner(base, output, evidence, original_candidates, original_reviews):
    runner=object.__new__(base.BenchmarkRun)
    runner.output=output; runner.trace=(output/'trace.jsonl').open('x',encoding='utf-8')
    runner.evidence=deepcopy(evidence);runner.sources=sealed_sources(evidence)
    runner.candidates=deepcopy(original_candidates);runner.reviews=deepcopy(original_reviews)
    runner.limits=base.BenchmarkLimits(max_candidates=None,per_cwe=None)
    runner.stop=runner.last_error=None
    runner.model_calls=runner.tool_calls=0
    runner.usage=Counter();runner.protocol_failures=Counter()
    runner.queue=[];runner.queued=set();runner.explored=set();runner.observations=[]
    runner.request_headroom=lambda:100;runner.token_headroom=lambda:sys.maxsize
    def forbidden(*_,**__):
        raise AssertionError('Recovery cannot invoke Discovery, Reasoning, source reads or tools.')
    runner.read=runner.request=runner.explore=forbidden
    runner.team=AgentTeam(forbidden,forbidden,forbidden)
    install(runner)
    return runner


def export_outputs(directory, original_bytes, runner, new_ids, proposals):
    added=[]; incomplete=[]
    for identity in new_ids:
        review=runner.reviews.get(identity)
        if review is None:
            incomplete.append(identity)
        elif review['verdict']!='REJECTED':
            added.append({**runner.candidates[identity],'filter_verdict':review['verdict']})
    added_bytes=''.join(json.dumps(c,ensure_ascii=False)+'\n' for c in added).encode()
    (directory/'original-candidates.jsonl').write_bytes(original_bytes)
    (directory/'added-candidates.jsonl').write_bytes(added_bytes)
    (directory/'merged-candidates.jsonl').write_bytes(original_bytes+added_bytes)
    (directory/'candidate-archive.jsonl').write_text(''.join(json.dumps(c,ensure_ascii=False)+'\n' for c in runner.candidates.values()),encoding='utf-8')
    write_json(directory/'proposals.json',proposals)
    write_json(directory/'reviews.json',list(runner.reviews.values()))
    return added,incomplete


def execute(old, output, *, policy_class=RecordedTransport):
    verify_seal(old,'RUN_SHA256SUMS');verify_seal(old,'code.sha256')
    verify_seal(old/'detection','SHA256SUMS')
    before={name:sha(old/name) for name in ('RUN_SHA256SUMS','code.sha256','detection/SHA256SUMS','analysis/SHA256SUMS')}
    output.mkdir(parents=True,exist_ok=False)
    base=baseline(old/'code/frozen-r12-benchmark.py')
    records,inputs,responses=recover_provenance(old)
    final=old/'detection/stages/batch-006'
    evidence={p['evidence_id']:p for p in json_rows(final/'source-evidence.jsonl')}
    originals={c['candidate_path_id']:c for c in json_rows(final/'candidates.jsonl')}
    original_reviews={r['candidate_path_id']:r for r in json_rows(final/'reviews.jsonl')}
    original_bytes=(final/'benchmark-candidates.jsonl').read_bytes()
    assert len(originals)==len(original_reviews)==12
    runner=make_runner(base,output,evidence,originals,original_reviews)
    new_ids=[]
    for record in records:
        try:
            if any(s.get('evidence_id') not in record['evidence_available_at_original_response'] for s in record['draft']['steps']):
                raise ValueError('Evidence was not available at the original response.')
            before_ids=set(runner.candidates)
            identity=runner.candidate(record['draft'])
            record['candidate_id']=identity
            if identity in before_ids:
                record['status']='DUPLICATE'
                record['duplicate_of_original']=identity in originals
            else:
                record['status']='VERIFICATION_PENDING';new_ids.append(identity)
        except (ValueError,TypeError,KeyError,AttributeError) as exc:
            record.update(status='REJECTED_VALIDATION',reason=str(exc))
    runner.checkpoint()
    write_json(output/'revalidated-proposals.json',records)
    original_requests=sorted({p['original_request'] for p in records})
    write_json(output/'origin-requests.json',[{'request':i,'input':inputs[i-1],'response':responses[i-1]} for i in original_requests])
    # Normal frozen review has one corrective turn per batch at most.
    config={'version':'candidate-capacity-recovery','source_run':str(old),'max_candidates':None,'per_cwe':None,
            'original_candidates':12,'capacity_refusals':39,'unique_new_candidates':len(new_ids),
            'verification_batch_size':4,'max_physical_requests':2*math.ceil(len(new_ids)/4),
            'max_seconds':7200,'completion_cap':4096,'read':180,'connect':15,'write':30,'pool':15,
            'transport_retries':0,'model':'gpt-6.1-sol','new_source_reads':0,'generation_requests':0,
            'old_manifest_hashes':before,'verification_prompt_sha256':hashlib.sha256(base.PROMPTS['verification'].encode()).hexdigest()}
    write_json(output/'config.json',config)
    seal_files(output,[output/'config.json',output/'revalidated-proposals.json',output/'origin-requests.json'],'plan.sha256')
    journal=RequestJournal(output/'requests.jsonl',max_requests=max(1,config['max_physical_requests']),
                           max_tokens=sys.maxsize,max_seconds=config['max_seconds'],binding=sha(output/'plan.sha256'))
    runner.request_headroom=lambda:journal.max_requests-journal.requests
    policy=policy_class(OPENLUX_ENDPOINT,config['model'],os.environ.get('OPENLUX_API_KEY',''),
        system_prompt=base.PROMPTS['verification'],timeout=180,max_output_tokens=4096,json_mode=True)
    policy.logdir=output;policy.phase=lambda:'verification-recovery'
    wrapped=journal.wrap(policy)
    def verification(context):
        if context.get('role')!='verification' or not 1<=len(context['candidates'])<=4:
            raise AssertionError('Only original bounded Verification is authorized.')
        if any(c['candidate_path_id'] in originals for c in context['candidates']):
            raise AssertionError('Original candidates must not be verified again.')
        started=journal.requests
        try:return wrapped(context)
        except Exception as exc:
            if journal.requests>started:
                journal.append({'event':'request_failed','error_type':type(exc).__name__,'error':str(exc),
                                'usage_unsettled':True,'automatic_retry':False})
            raise
    for attribute in ('system_prompt','model','endpoint','max_output_tokens'):
        setattr(verification,attribute,getattr(policy,attribute))
    def forbidden(_):raise AssertionError('Only Verification may run.')
    runner.team=AgentTeam(forbidden,forbidden,audited_policy(verification,
        lambda **r: __import__('java_vuln_research.work1_agent.fasttrack_wide1',fromlist=['append']).append(output/'receipts.jsonl',r),
        input_rate=.000002,output_rate=.000010,max_attempts=1,repair_in_harness=True))
    start=time.monotonic();error=None;handler=None
    def deadline(*_):raise Deadline('Capacity recovery run deadline reached.')
    try:
        if hasattr(signal,'setitimer'):
            handler=signal.signal(signal.SIGALRM,deadline);signal.setitimer(signal.ITIMER_REAL,config['max_seconds'])
        review_pending(runner,new_ids)
    except Exception as exc:error={'type':type(exc).__name__,'message':str(exc)}
    finally:
        if handler is not None:
            signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,handler)
        for record in records:
            if record['status']!='VERIFICATION_PENDING':continue
            review=runner.reviews.get(record['candidate_id'])
            record['status']=('VERIFICATION_INCOMPLETE' if review is None else
                              'REJECTED_VERIFICATION' if review['verdict']=='REJECTED' else 'RETAINED_UNCONFIRMED')
        added,incomplete=export_outputs(output,original_bytes,runner,new_ids,records)
        runner.checkpoint();runner.trace.close()
        verify_seal(old,'RUN_SHA256SUMS')
        assert all(sha(old/name)==h for name,h in before.items())
        assert all(runner.candidates[i]==c and runner.reviews[i]==original_reviews[i] for i,c in originals.items())
        result={'status':'COMPLETE' if not incomplete and not error and not runner.stop and not runner.last_error else 'PARTIAL',
                'resources':journal_totals(journal.path),'elapsed_seconds':time.monotonic()-start,
                'old_candidates_unchanged':True,'old_run_unchanged':True,'raw_recovered_proposals':39,
                'unique_new_candidates':len(new_ids),'retained_added':len(added),'retained_merged':12+len(added),
                'verification_incomplete':incomplete,'proposal_states':dict(Counter(r['status'] for r in records)),
                'error':error,'stop':runner.stop,'last_error':runner.last_error,'semantic_confirmed':0,
                'new_source_reads':0,'discovery_requests':0,'reasoning_requests':0,'connection_probes':0}
        write_json(output/'result.json',result)
        seal_files(output,[p for p in output.iterdir() if p.is_file()],'SHA256SUMS')
    return result
