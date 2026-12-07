"""Separate label-side A3 diagnostics, after collection has been hash frozen."""
from __future__ import annotations

import argparse
from pathlib import Path

from agentic_detection.a3_audit import load, sha, verify, write


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, required=True)
    p.add_argument('--audit', type=Path, required=True)
    args = p.parse_args()
    root, audit = args.root.resolve(), args.audit.resolve()
    if (root / 'a3-offline-gate.json').exists():
        raise ValueError('Gate already frozen. Do not overwrite an evaluation.')
    frozen = Path(load(audit / 'collection.json')['baseline'])
    verify(root / 'collection.sha256', root)
    # No label-side data are imported before verifying the collection seal.
    from vecho_experiment.evaluation import evaluate
    from agentic_detection.benchmark_track import predictions, aggregate
    from agentic_detection.scorer_conformance import check
    validation = {r['key']: r for r in load(frozen / 'A1/validation-results.json')}
    selection = {r['key']: r for r in load(frozen / 'A1/private/selection.json')}
    collection = load(audit / 'collection.json')
    rankings, protocol = [], []
    for item in collection['cases']:
        key = item['key']
        target = validation[key]['metric']['targets']
        fixes = [{'file': f, 'class': c, 'method': m} for f, c, m in target]
        ranking = load(audit / key / 'shadow-ranking.json')
        def coverage(rows):
            records = [{'fingerprint': r['method_id'], 'tainted_data_flow': [[
                {'file_path': r['file'], 'line_number': r['start_line']}]]} for r in rows]
            metric = evaluate(selection[key]['source'], records, fixes)
            assert metric['status'] == 'available'
            return sorted({tuple(t) for d in metric['details'] for t in d['matched_methods']})
        old, new = ranking['original'], ranking['shadow']
        old10, new10, old30, new30 = coverage(old[:10]), coverage(new[:10]), coverage(old), coverage(new)
        oldranks = {r['method_id']: i + 1 for i, r in enumerate(old)}
        newranks = {r['method_id']: i + 1 for i, r in enumerate(new)}
        assert set(oldranks) == set(newranks)
        ranks = []
        for t in target:
            methods = {r['method_id'] for r in old if tuple(t) in coverage([r])}
            ranks.append({'target': t, 'old': min((oldranks[m] for m in methods), default=None),
                          'shadow': min((newranks[m] for m in methods), default=None)})
        rankings.append({'key': key, 'total': len(target), 'original10': old10, 'shadow10': new10,
                         'original30': old30, 'shadow30': new30, 'target_ranks': ranks,
                         'coverage_not_worse': set(old10).issubset(new10) and set(old30).issubset(new30),
                         'rank_changes': [{'method_id': m, 'old': oldranks[m], 'shadow': newranks[m]}
                                          for m in oldranks if oldranks[m] != newranks[m]],
                         'actual_read': validation[key]['target_code_recall']})
        dedup = load(audit / key / 'dedup.json')
        original_metric = evaluate(selection[key]['source'], predictions(dedup['originals']), fixes)
        retained_metric = evaluate(selection[key]['source'], predictions(dedup['retained']), fixes)
        names = ['recall', 'precision', 'f1', 'paths', 'tp_paths']
        assert all(original_metric[n] == validation[key]['metric'][n] for n in names)
        assert all(original_metric[n] == retained_metric[n] for n in names)
        # Exact candidates passed through the existing Benchmark Track adapter unchanged.
        protocol.append({'key': key, 'adapter': 'agentic_detection.benchmark_track.predictions',
                         'originals': len(dedup['originals']), 'retained': len(dedup['retained']),
                         'merged': dedup['merged'], 'metric_equal_to_A1': True,
                         'predictions_unchanged': predictions(dedup['originals']) == predictions(dedup['retained']),
                         'metric': retained_metric})
    conformance = check(root.parents[1], [frozen / 'A1'],
                        root.parent / 'r12-benchmark-first/scorer-reference/evaluation_pipeline.py',
                        root / 'scorer-conformance')
    assert conformance['all_equal']
    write(root / 'shadow-evaluation.json', {'scope': 'FROZEN_OFFLINE_LABEL_DIAGNOSTIC_ONLY',
                                           'tuning_performed': False, 'cases': rankings,
                                           'enabled': False, 'reason': 'A3 routing admission failed; keep A1.'})
    write(root / 'dedup-evaluation.json', {'cases': protocol, 'scorer_conformance': conformance,
                                          'aggregate': aggregate([r['metric'] for r in protocol])})
    windows = load(audit / 'project_fresh_fixed/evidence-index.json')
    execution = next(w for w in windows if w['method_id'] == 'entity-0155d1c06bd5b3898332b4be')
    focused78 = [p for p in execution['projections'] if (p['focus'] or {}).get('cwe') == 'CWE-78']
    d = next(c for c in collection['cases'] if c['key'] == 'project_fresh_fixed')
    root_cause = {
        'scope': 'OBSERVED_A1_C_D_ONLY_NOT_DATASET_CAUSAL_PROOF',
        'baseline': str(frozen), 'evidence_id': execution['evidence_id'],
        'method_id': execution['method_id'], 'file': execution['file'],
        'start_line': execution['start_line'], 'end_line': execution['end_line'],
        'window_sha256': execution['content_sha256'], 'source_sha256': execution['source_sha256'],
        'original_branch': execution['original_branch'],
        'cwe78_delivered_contexts': focused78,
        'cwe78_full_window_contexts': sum(p['full_window'] for p in focused78),
        'cwe78_catalog_contexts': sum(p['catalog_entry'] for p in focused78),
        'cache_isolation_hypothesis_supported': False,
        'projection_gap_observed': True,
        'cache_implementation': {'file': 'frozen-r12-benchmark.py',
                                 'global_cache_lines': [104, 175, 184],
                                 'projection_lines': [329, 340, 341]},
        'confirmed_effects': [{'api': 'hudson.FilePath.readToString()', 'lines': [152, 199, 208],
                               'effect': 'FILE_READ_NOT_PROCESS_START'}],
        'framework_calls': [c for c in execution['actual_calls'] if c['name'] in {'checkout', 'createLauncher'}],
        'signature_limit': 'QL export supplies declaring type only; no guessed overload parameter types.',
        'new_cwe78_sink_count': d['sensitive_effect_counts'].get('CWE-78', 0),
        'stages': {'discovery_cwe78_leads': d['discovery_lead_cwes'].get('CWE-78', 0),
                   'reasoning_cwe78_drafts': d['draft_cwes'].get('CWE-78', 0),
                   'submitted_cwe78_candidates': d['submitted_cwes'].get('CWE-78', 0),
                   'conclusion': 'No CWE-78 hypothesis formed before submission; no evidence of ranking discarding one.'},
        'risk_chain_relation': 'The retained CWE-22 chain is step.path -> dir.child -> lexical guard -> checkout -> file.readToString. Checkout receives build/dir/listener/Launcher, not a visible command string. No step.path-to-command relation is established.',
        'unresolved': ['SCM checkout implementation lives outside current project/read windows.',
                       'Launcher creation does not establish process start or command arguments.',
                       'No proof that sharing this full window would improve CWE-aligned detection.',
                       'Dataset CWE label is not used to invent a sink or change a candidate.'],
        'decision': 'Do not wire new cross-branch injection or run a directed model call.'}
    write(root / 'a3-root-cause.json', root_cause)
    passed_tests = '333 passed' in (root / 'engineering-01.log').read_text()
    gate = {'status': 'STOPPED_KEEP_A1', 'engineering_passed': passed_tests,
            'baseline_preserved': collection['receipts']['diagnostic'] == collection['receipts']['diagnostic_after'],
            'all_source_windows_hash_verified': all(c['hashes_verified'] for c in collection['cases']),
            'new_supported_command_sinks': root_cause['new_cwe78_sink_count'],
            'new_input_to_command_links': 0, 'new_candidates': 0,
            'shared_index': 'READ_ONLY_AUDIT_VIEW_OF_A1_CACHE; NOT_INJECTED_ONLINE',
            'shadow_coverage_not_worse': all(r['coverage_not_worse'] for r in rankings),
            'shadow_enabled': False, 'dedup_enabled': False,
            'dedup_merged': sum(r['merged'] for r in protocol),
            'scorer_conformance_passed': conformance['all_equal'],
            'allow_directed_model': False, 'allow_full_comparison': False,
            'new_requests': 0, 'actual_tokens': 0, 'failed_model_requests': 0,
            'reasons': ['NO_NEW_RESOLVED_PROCESS_SINK', 'NO_INPUT_TO_COMMAND_RELATION',
                        'EXISTING_PROJECT_CACHE_ALREADY_SHARED', 'NO_NEW_ROUTED_CANDIDATE'],
            'baseline_metrics_reused': aggregate([r['metric'] for r in protocol]),
            'CWE_Aligned_Detected': sum(bool(validation[k]['target_cwe_metric']['recall']) for k in selection if k in {'project_1','project_fresh_fixed'}),
            'new_model_metrics': None, 'promote_A3': False,
            'label_use': 'Offline coverage/scoring after collection seal only; no tuning.'}
    assert passed_tests
    write(root / 'a3-offline-gate.json', gate)
    verify(root / 'collection.sha256', root)
    verify(frozen / 'A1/frozen-diagnostic.sha256', frozen / 'A1')
    print(gate)


if __name__ == '__main__':
    main()
