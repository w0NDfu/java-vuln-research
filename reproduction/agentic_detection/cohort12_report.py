"""Read only frozen outputs; summarize the CodeQL-conditioned A1 experiment."""
import argparse
import json
from pathlib import Path
import sys


def load(path):
    return json.loads(Path(path).read_text())


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--root', type=Path, required=True)
    args = p.parse_args()
    root = args.root.resolve()
    code = root / 'experiment/code'
    sys.path[:0] = [str(code / 'src'), str(code / 'reproduction')]
    from agentic_detection.r12_lab import verify, sha
    from agentic_detection.validate import write
    from vecho_experiment.evaluation import evaluate
    base = root.parents[2]
    parent = base / 'agentic-path-builder-20261109'
    frozen = parent / 'fasttrack-20261109/comparison-02'
    ef = parent / 'fasttrack-a1-ef-20261110/run-01'
    assert load(root / 'status.json')['status'] == 'COMPLETE'
    verify(root / 'selection.sha256', root)
    rows = {r['key']: r for r in load(root / 'twelve-case-results.json')['cases']}
    old = load(root / 'private/old-selection.json')
    new = load(root / 'experiment/private/selection.json')
    results, candidates = [], []
    for item in old + new:
        key, letter = item['key'], item['cohort_key']
        is_new = letter not in {'C', 'D', 'E', 'F'}
        exp = root / 'experiment' if is_new else Path(item['reuse_experiment'])
        if is_new:
            verify(root / ('frozen-' + key + '.sha256'), root)
        job = exp / 'runs' / key
        outcome = load(job / 'outcome.json')
        row = rows[key]
        status = row['status']
        record = {'case': letter, 'key': key, 'sample': item['sample'],
                  'repository': item['project']['github_username'] + '/' + item['project']['github_repository_name'],
                  'target_cwe': item['project']['cwe_id'], 'revision': item['project']['buggy_commit_id'],
                  'source_sha256': item['tree_sha256'], 'new_A1_run': is_new, 'status': status}
        native_audit = (root / 'private/screening-v3' / ('pool_' + str(item['sample']).zfill(4) + '.json')
                        if is_new else root / 'private/old-native' / (letter + '.json'))
        audit = load(native_audit)
        record.update(CodeQL_alerts=audit['native_alerts'], CodeQL_path_hit=audit['path_hit'],
                      CodeQL_main_location_hit=audit['main_location_hit'], CodeQL_gap_eligible=audit['eligible'],
                      label_methods_unresolved=audit['unresolved_targets'])
        journal = [json.loads(x) for x in (job / 'request-journal.jsonl').read_text().splitlines()] if (job / 'request-journal.jsonl').exists() else []
        started = sum(x['event'] == 'request_started' for x in journal)
        settled = [x for x in journal if x['event'] == 'response']
        record.update(physical_requests=started, actual_tokens=sum(x['charged_tokens'] for x in settled),
                      new_requests_this_run=started if is_new else 0,
                      new_tokens_this_run=sum(x['charged_tokens'] for x in settled) if is_new else 0,
                      unsettled=started - len(settled), journal_sha256=sha(job / 'request-journal.jsonl') if journal else None)
        if status == 'complete':
            output = Path(outcome['output'])
            trace = [json.loads(x) for x in (output / 'trace.jsonl').read_text().splitlines()]
            response = next(x for x in trace if x['event'] == 'model_response' and x['role'] == 'discovery')
            zero = (root / 'zero' / key if is_new else
                    frozen / 'zero/A1' / key if letter in {'C', 'D'} else ef / 'zero' / key)
            inventory = load(zero / 'static-candidates.json')['rows']
            fixes = [{'file': f, 'class': c, 'method': m} for f, c, m in row['metric']['targets']]
            records = [{'fingerprint': r['method_id'], 'tainted_data_flow': [[{
                'file_path': r['file'], 'line_number': r['start_line']}]]} for r in inventory]
            metric = evaluate(item['source'], records, fixes)
            hits = {d['fingerprint']: {tuple(t) for t in d['matched_methods']} for d in metric['details']}
            def recall(k):
                matched = set().union(*(hits[r['method_id']] for r in inventory[:k])) if inventory[:k] else set()
                return {'recalled': len(matched), 'total': len(row['metric']['targets'])}
            record.update(candidate_recall10=recall(10), candidate_recall30=recall(30),
                          actual_read=row['target_code_recall'], discovery_input_tokens=response['usage']['prompt_tokens'],
                          detected=row['metric']['recall'], f1=row['metric']['f1'],
                          fdr=1 - row['metric']['precision'] if row['metric']['paths'] else None,
                          cwe_aligned_detected=row['target_cwe_metric']['recall'],
                          retained=row['retained'], submitted=row['candidates'], strict_verified=row['strict_verified'],
                          read_failures=sum(t['event'] == 'retrieval_failed' for t in trace),
                          stop_reason=row['stop_reason'],
                          logical_requests=outcome['summary'].get('logical_requests', started),
                          logical_tokens=outcome['summary'].get('logical_tokens', record['actual_tokens']))
            record['scored_paths'] = row['metric']['paths']
            record['compatible_metric'] = row.get('compatible_metric')
            details = {d['fingerprint']: d for d in row['metric']['details']}
            for candidate in [json.loads(x) for x in (output / 'benchmark-candidates.jsonl').read_text().splitlines()]:
                candidates.append({'case': letter, 'candidate_path_id': candidate['candidate_path_id'],
                    'cwe': candidate['cwe'], 'title': candidate['title'], 'status': candidate['status'],
                    'filter_verdict': candidate.get('filter_verdict'), 'source': candidate['ordered_nodes'][0],
                    'sink': candidate['ordered_nodes'][-1],
                    'original_path_filtered': details[candidate['candidate_path_id']].get('original_filter_applied', False),
                    'benchmark_matched_methods': details[candidate['candidate_path_id']]['matched_methods']})
        else:
            record.update(error=outcome.get('error'), failure_class=outcome.get('failure_class'))
        results.append(record)
    whole = load(root / 'twelve-case-results.json')
    screened = [load(f) for f in sorted((root / 'private/screening-v3').glob('*.json'))]
    summary = {'scope': whole['scope'], 'configuration': whole['configuration'], 'cases': results,
               'aggregate': whole['aggregate'], 'new_eight_aggregate': whole['new_eight_aggregate'],
               'CWE_Aligned_Detected': whole['CWE_Aligned_Detected'],
               'new_requests': sum(r['new_requests_this_run'] for r in results),
               'new_tokens': sum(r['new_tokens_this_run'] for r in results),
               'unsettled': sum(r['unsettled'] for r in results if r['new_A1_run']),
               'CodeQL_gap_count': sum(bool(r['CodeQL_gap_eligible']) for r in results),
               'screened': [{k: r.get(k) for k in ['sample', 'eligible', 'native_alerts', 'path_hit', 'main_location_hit', 'reason', 'error']} for r in screened],
               'cohort_conditioned_on_CodeQL_outcomes': True,
               'A1_outcomes_used_to_select_or_replace': False,
               'scorer_checks': whole['scorer_checks'], 'A3_enabled': False, 'full_120_started': False}
    summary.update(primary_scoring=whole.get('primary_scoring'), compatible_aggregate=whole.get('compatible_aggregate'),
                   scorer_conformance_all_equal=whole.get('scorer_conformance_all_equal'),
                   scorer_mismatches=whole.get('scorer_mismatches'))
    assert len(results) == 12 and summary['CodeQL_gap_count'] == 12
    write(root / 'metrics.json', summary)
    write(root / 'candidate-summary.json', {'all_retained_candidates': candidates})
    print(json.dumps({k: summary[k] for k in ['aggregate', 'new_eight_aggregate', 'CWE_Aligned_Detected', 'new_requests', 'new_tokens', 'unsettled', 'CodeQL_gap_count']}, indent=2))


if __name__ == '__main__':
    main()
