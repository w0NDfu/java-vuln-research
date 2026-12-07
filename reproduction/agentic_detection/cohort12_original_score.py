"""Use the unmodified reference when finite scorer conformance fails.

Never change candidates, SARIF messages, reference code, or historical scores.
Both the existing compatible scores and the new original-reference scores stay.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import sys


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--root', required=True, type=Path)
    args = p.parse_args()
    root = args.root.resolve()
    exp = root / 'experiment'
    code = exp / 'code'
    sys.path[:0] = [str(code / 'src'), str(code / 'reproduction')]
    import pandas as pd
    from agentic_detection.r12_lab import verify, sha
    from agentic_detection.validate import write
    from agentic_detection.benchmark_track import aggregate
    from agentic_detection.scorer_conformance import REFERENCE_SHA256, declaration_ranges, to_sarif
    from vecho_experiment.evaluation import labels
    parent = root.parents[1]
    base = root.parents[2]
    ref = parent / 'r12-benchmark-first/scorer-reference/evaluation_pipeline.py'
    assert sha(ref) == REFERENCE_SHA256
    assert not (root / 'twelve-case-results.json').exists()
    verify(root / 'selection.sha256', root)
    old = json.loads((root / 'private/old-selection.json').read_text())
    new = json.loads((exp / 'private/selection.json').read_text())
    for row in new:
        verify(root / ('frozen-' + row['key'] + '.sha256'), root)
    spec = importlib.util.spec_from_file_location('cohort12_unmodified_iris', ref)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    ef = parent / 'fasttrack-a1-ef-20261110/run-01'
    compatible_rows = json.loads((ef / 'four-case-results.json').read_text())['cases'] + json.loads((exp / 'validation-results.json').read_text())
    by_key = {r['key']: r for r in compatible_rows}
    rows, dispositions = [], []
    for item in old + new:
        source_exp = exp if item in new else Path(item['reuse_experiment'])
        job = source_exp / 'runs' / item['key']
        outcome = json.loads((job / 'outcome.json').read_text())
        assert outcome['status'] == 'complete'
        candidates = [json.loads(x) for x in (Path(outcome['output']) / 'benchmark-candidates.jsonl').read_text().splitlines()]
        fixes, _ = labels(base / 'dataset', item['project'])
        classes, methods = declaration_ranges(Path(item['source']))
        directory = root / 'original-reference' / item['key']
        directory.mkdir(parents=True, exist_ok=False)
        columns = ['file', 'name', 'start_line', 'end_line']
        pd.DataFrame(classes, columns=columns).to_csv(directory / 'classes.csv', index=False)
        pd.DataFrame(methods, columns=columns).to_csv(directory / 'methods.csv', index=False)
        pipeline = module.EvaluationPipeline(pd.DataFrame(fixes), str(directory / 'classes.csv'),
                                             str(directory / 'methods.csv'), item['source'])
        class_frame, method_frame = pd.read_csv(directory / 'classes.csv'), pd.read_csv(directory / 'methods.csv')
        fixed_methods = {f"{r['file']}:{r['class']}:{r['method']}" for r in fixes if 'src/test' not in r['file']}
        def evaluate_original(values, name):
            payload = to_sarif(values)
            sarif_file = directory / (name + '.sarif')
            write(sarif_file, payload)
            raw = pipeline.evaluate_sarif_result(str(sarif_file))
            write(directory / (name + '.original.json'), raw)
            count, tp, recall = raw['num_paths'], raw['num_tp_paths_method'], int(raw['recall_method'])
            precision = tp / count if count else 0
            details = []
            for candidate, result in zip(values, payload['runs'][0]['results']):
                flow = result['codeFlows'][0]
                ignored = pipeline.ignore_code_flow(flow)
                hits = set(pipeline.extract_code_flow_passing_methods(class_frame, method_frame, flow)) & fixed_methods
                details.append({'fingerprint': candidate['candidate_path_id'], 'paths': int(not ignored),
                    'tp_paths': int(not ignored and bool(hits)), 'benchmark_hit': bool(not ignored and hits),
                    'matched_methods': sorted([s.rsplit(':', 2) for s in hits]) if not ignored else [],
                    'original_filter_applied': bool(ignored)})
                if name == 'retained':
                    dispositions.append({'case': item['cohort_key'], 'candidate_path_id': candidate['candidate_path_id'],
                        'ignored_by_unmodified_reference': bool(ignored),
                        'first_expression': candidate['ordered_nodes'][0]['expression'],
                        'last_expression': candidate['ordered_nodes'][-1]['expression']})
            assert sum(d['paths'] for d in details) == count
            assert sum(d['tp_paths'] for d in details) == tp
            return {'status': 'available', 'metric': 'Unmodified hash-pinned IRIS method-intersection evaluator; existing independent declaration-table adapter.',
                'recall': recall, 'precision': precision, 'f1': 2 * recall * precision / (recall + precision) if recall + precision else 0,
                'paths': count, 'tp_paths': tp, 'alerts': len(values), 'targets': by_key[item['key']]['metric']['targets'],
                'details': details, 'raw_original_result': raw, 'reference_sha256': REFERENCE_SHA256}
        metric = evaluate_original(candidates, 'retained')
        target = int(item['project']['cwe_id'].split('-')[1])
        typed = evaluate_original([c for c in candidates if int(c['cwe'].split('-')[1]) == target], 'target-cwe')
        original_row = by_key[item['key']]
        rows.append({**original_row, 'compatible_metric': original_row['metric'],
                     'compatible_target_cwe_metric': original_row['target_cwe_metric'],
                     'metric': metric, 'target_cwe_metric': typed})
    conformance = json.loads((root / 'scorer-final/conformance.json').read_text())
    report = {'scope': 'CODEQL_GAP_CONDITIONED_DEVELOPMENT_COHORT_NOT_FULL_BENCHMARK',
        'configuration': 'Frozen A1 code; three graph inputs have exhaustively checked equivalent A1 navigation views.',
        'primary_scoring': 'Unmodified original IRIS reference with existing declaration table adapter; no candidate or message edits.',
        'reference_sha256': REFERENCE_SHA256, 'cases': rows,
        'aggregate': aggregate([r['metric'] for r in rows]),
        'new_eight_aggregate': aggregate([r['metric'] for r in rows[4:]]),
        'compatible_aggregate': aggregate([r['compatible_metric'] for r in rows]),
        'compatible_new_eight_aggregate': aggregate([r['compatible_metric'] for r in rows[4:]]),
        'CWE_Aligned_Detected': sum(bool(r['target_cwe_metric']['recall']) for r in rows),
        'old_four_reused': True, 'scorer_checks': len(conformance['checks']),
        'scorer_conformance_all_equal': conformance['all_equal'],
        'scorer_mismatches': [r for r in conformance['checks'] if not r['equal']],
        'cause': 'Original ignore_code_flow skips flows whose first/last SARIF message contains toString or println. Compatible scorer lacks this rule.',
        'scorer_code_changed': False, 'detector_outputs_changed': False}
    write(root / 'twelve-case-results.json', report)
    write(root / 'original-filter-dispositions.json', dispositions)
    for row in new:
        verify(root / ('frozen-' + row['key'] + '.sha256'), root)
    assert sha(ref) == REFERENCE_SHA256
    write(root / 'status.json', {'status': 'COMPLETE', 'aggregate': report['aggregate'],
            'compatible_aggregate': report['compatible_aggregate'], 'compatibility_conformance_passed': False,
            'primary_scorer': 'Unmodified original reference', 'automatic_refinement': False, 'full_120': False})
    print(json.dumps({k: report[k] for k in ['aggregate', 'new_eight_aggregate', 'compatible_aggregate', 'CWE_Aligned_Detected']}, indent=2))


if __name__ == '__main__':
    main()
