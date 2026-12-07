"""Apply the frozen A1 candidate checks to sealed E1 responses, offline."""
import argparse
import json
from pathlib import Path

from prepare_k_e1 import TRACE_INDEX, TRACE_SHA256, jsonl
from seal_k_e1 import load, sha, verify, write


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('root', 'history', 'source'):
        parser.add_argument('--'+name, required=True, type=Path)
    parser.add_argument('--retry', action='store_true')
    args = parser.parse_args()
    from agentic_detection.validate import tree_hash
    from java_vuln_research.work1_agent.fasttrack import build_runner

    online, frozen = args.root/'e1-online-01', args.root/'e1-factorial-01'
    verify(online/'execution.sha256', online)
    verify(frozen/'frozen.sha256', frozen)
    if tree_hash(args.source) != load(frozen/'receipt.json')['source_tree_sha256']:
        raise ValueError('K source differs from the sealed inputs')
    job = args.history/'experiment/runs/case_k'
    trace = jsonl(job/'attempt-0001/trace.jsonl', TRACE_SHA256)
    outcome = load(job/'outcome.json')
    proofs = {event['evidence_id']: {k: v for k,v in event.items() if k != 'event'}
              for event in trace[:TRACE_INDEX] if event['event'] == 'source_read'}
    prior = {event['candidate']['candidate_path_id']: event['candidate']
             for event in trace[:TRACE_INDEX] if event['event'] == 'candidate_submitted'}
    if set(prior) != {row['candidate_path_id'] for row in trace[TRACE_INDEX]['context']['existing_candidates']}:
        raise ValueError('Frozen prior candidate set mismatch')
    retry = args.root/'e1-d-retry-01'
    if args.retry:
        verify(retry/'execution.sha256', retry)
    output = args.root/('e1-offline-audit-02' if args.retry else 'e1-offline-audit-01')
    output.mkdir(mode=0o700)
    result = []
    for arm in 'ABCD':
        if arm == 'A':
            content = load(frozen/'A.historical-response.json')['content']
        else:
            response_dir = retry if args.retry and arm=='D' else online
            path = response_dir/f'{arm}.provider-response.json'
            row = next(r for r in load(response_dir/'execution.json')['arms'] if r['arm'] == arm)
            if not path.is_file() or row['status'] != 'COMPLETED':
                result.append({'arm': arm, 'status': row['status']})
                continue
            content = load(path)['choices'][0]['message']['content']
        model = json.loads(content)
        # A1's validation state is reconstructed from events strictly before the selected request.
        directory = output/arm
        directory.mkdir()
        def forbidden(_):
            raise AssertionError('Candidate validation cannot call a model')
        from java_vuln_research.work1_agent.dag_harness import AgentTeam
        runner = build_runner(args.source, directory, AgentTeam(forbidden,forbidden,forbidden), strategy='A1',
                              r12_implementation=args.history/'experiment/code/frozen-r12-benchmark.py',
                              static_graph=Path(outcome['static']['graph']), static_report=Path(outcome['native']['report']))
        runner.activate_reads()
        runner.evidence = dict(proofs)
        runner.candidates = dict(prior)
        dispositions = []
        for candidate in model.get('candidates', [])[:3]:
            try:
                before = set(runner.candidates)
                identity = runner.candidate(candidate)
                dispositions.append({'candidate_path_id': identity,
                    'state': 'CAPPED' if identity is None else 'DUPLICATE' if identity in before else 'ACCEPTED_UNCONFIRMED'})
            except (ValueError, TypeError, KeyError, AttributeError) as error:
                dispositions.append({'state': 'REJECTED_BY_A1_PROTOCOL', 'reason': str(error)})
        runner.trace.close()
        result.append({'arm': arm, 'status': 'AUDITED', 'disposition': model.get('disposition'),
            'draft_count': len(model.get('candidates', [])), 'candidate_validation': dispositions,
            'proposed_tool_requests': model.get('requests', []), 'proposed_leads': model.get('leads', []),
            'tools_dispatched': 0})
    write(output/'candidate-audit.json', {'prior_candidate_ids': sorted(prior), 'prior_source_windows': len(proofs),
          'frozen_trace_sha256': TRACE_SHA256, 'cases': result, 'new_model_requests': 0})
    (output/'audit.sha256').write_text(''.join(f'{sha(f)}  {f.relative_to(output)}\n' for f in sorted(output.rglob('*')) if f.is_file()), encoding='utf-8')
    print((output/'candidate-audit.json').read_text())


if __name__ == '__main__':
    main()
