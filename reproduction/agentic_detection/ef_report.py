"""Post-freeze metrics and receipts for the fixed four-project A1 cohort."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', required=True, type=Path)
    args = p.parse_args()
    root = args.root.resolve()
    import sys
    exp = root / 'experiment'
    sys.path[:0] = [str(exp / 'code/src'), str(exp / 'code/reproduction')]
    from agentic_detection.r12_lab import verify, sha
    from agentic_detection.validate import write, tree_hash, check_database
    from vecho_experiment.evaluation import evaluate
    base = root.parents[2]
    frozen = base / 'agentic-path-builder-20261109/fasttrack-20261109/comparison-02'
    assert json.loads((root / 'status.json').read_text())['status'] == 'COMPLETE'
    verify(root / 'frozen-case_e.sha256', root)
    verify(root / 'frozen-case_f.sha256', root)
    verify(exp / 'code.sha256', exp)
    verify(frozen / 'A1/frozen-diagnostic.sha256', frozen / 'A1')
    report = json.loads((root / 'four-case-results.json').read_text())
    selection = {r['key']: r for r in json.loads((exp / 'private/selection.json').read_text())}
    cases = []
    for row in report['cases']:
        key = row['key']
        if key in selection:
            item = selection[key]
            run = exp / 'runs' / key
            output = Path(json.loads((run / 'outcome.json').read_text())['output'])
            inventory = json.loads((root / 'zero' / key / 'static-candidates.json').read_text())['rows']
            rows = [json.loads(x) for x in (run / 'request-journal.jsonl').read_text().splitlines()]
            traces = [json.loads(x) for x in (output / 'trace.jsonl').read_text().splitlines()]
            discovery = next(t for t in traces if t['event'] == 'model_response' and t['role'] == 'discovery')
            targets = row['metric']['targets']
            fixes = [{'file': f, 'class': c, 'method': m} for f, c, m in targets]
            records = [{'fingerprint': r['method_id'], 'tainted_data_flow': [[{
                'file_path': r['file'], 'line_number': r['start_line']}]]} for r in inventory]
            coverage = evaluate(item['source'], records, fixes)
            hits = {d['fingerprint']: {tuple(t) for t in d['matched_methods']} for d in coverage['details']}
            def recall(k):
                matched = set().union(*(hits[r['method_id']] for r in inventory[:k])) if inventory[:k] else set()
                return {'recalled': len(matched), 'total': len(targets)}
            ends = [r for r in rows if r['event'] == 'response']
            starts = [r for r in rows if r['event'] == 'request_started']
            native = json.loads((exp / 'static' / key / 'native-receipt.json').read_text())
            static = json.loads((exp / 'static' / key / 'receipt.json').read_text())
            assert tree_hash(Path(item['source'])) == item['tree_sha256']
            check_database(Path(static['database']), Path(item['source']))
            assert sha(Path(static['graph'])) == static['graph_sha256']
            resource = json.loads((output / 'resource-summary.json').read_text())
            assert resource['physical_requests'] <= 28 and resource['charged_or_reserved_tokens'] <= 300000
            cases.append({'case': 'E' if key == 'case_e' else 'F', 'key': key,
                'sample': item['sample'], 'repository': item['project']['github_username'] + '/' + item['project']['github_repository_name'],
                'revision': item['project']['buggy_commit_id'], 'target_cwe': item['project']['cwe_id'],
                'source_sha256': item['tree_sha256'], 'candidate_recall10': recall(10), 'candidate_recall30': recall(30),
                'actual_read': row['target_code_recall'], 'discovery_input_tokens': discovery['usage']['prompt_tokens'],
                'detected': row['metric']['recall'], 'f1': row['metric']['f1'],
                'fdr': 1 - row['metric']['precision'] if row['metric']['paths'] else None,
                'cwe_aligned_detected': row['target_cwe_metric']['recall'],
                'submitted': row['candidates'], 'retained': row['retained'], 'strict_verified': row['strict_verified'],
                'physical_requests': len(starts), 'actual_tokens': sum(r['charged_tokens'] for r in ends),
                'unsettled': len(starts) - len(ends), 'prefix_reused_requests': 0,
                'read_failures': sum(t['event'] == 'retrieval_failed' for t in traces),
                'protocol_rejections': sum(t['event'] == 'candidate_rejected_protocol' for t in traces),
                'candidate_protocol_errors': [t for t in traces if t['event'] == 'candidate_rejected_protocol'],
                'stop_reason': row['stop_reason'], 'native_status': native['status'], 'native_alerts': native['alerts'],
                'native_queries': len(native['queries']), 'native_query_pack': native['query_pack'],
                'journal_sha256': sha(run / 'request-journal.jsonl'),
                'native_sarif_sha256': native['sarif_sha256'], 'graph_sha256': static['graph_sha256']})
    assert len(cases) == 2
    result = {'scope': report['scope'], 'configuration': report['configuration'],
        'E_F_cases': cases,
        'E_F_aggregate': json.loads((exp / 'benchmark-results.json').read_text())['aggregate'],
        'four_case_aggregate': report['aggregate'], 'four_case_CWE_Aligned_Detected': report['CWE_Aligned_Detected'],
        'new_requests': sum(r['physical_requests'] for r in cases), 'new_tokens': sum(r['actual_tokens'] for r in cases),
        'unsettled': sum(r['unsettled'] for r in cases), 'C_D_reused': True,
        'E_replaced': json.loads((root / 'e-replacement.json').read_text()),
        'old_E_snapshot_deleted': True, 'automatic_refinement': False, 'full_120_started': False}
    write(root / 'metrics.json', result)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
