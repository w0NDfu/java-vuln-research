"""Read benchmark labels only after verifying the detector-side freeze."""
import argparse
from collections import Counter
from pathlib import Path

from agentic_detection.a1_risk_lab import load
from agentic_detection.r12_lab import verify
from agentic_detection.validate import write


STAGES = ('RISK_SITE_NOT_INDEXED', 'RISK_SITE_NOT_RETRIEVED', 'WRONG_CWE_HYPOTHESIS',
          'MISSING_INPUT_CONTEXT', 'CANDIDATE_NOT_CONSTRUCTED', 'INSUFFICIENT_EVIDENCE')


def diagnose_case(directory, score):
    facts = load(directory/'diagnosis-facts.json')
    sites = load(directory/'risk-site-index.json')
    routes = load(directory/'cwe-routing-suggestions.json')
    ranking = load(directory/'risk-ranking-diff.json')
    labels = {tuple(row) for row in score['metric']['targets']}
    target_cwe = score['target_cwe_metric']['targets']  # Verify both frozen metrics describe the same target declarations.
    assert {tuple(row) for row in target_cwe} == labels
    aliases = facts['aliases']
    methods = {m['method_id']: m for m in facts['methods']}
    target_methods = {}
    for method_id, method in methods.items():
        label = (method['file'], method['type'].rsplit('.', 1)[-1], method['name'].rsplit('.', 1)[-1])
        if label in labels:
            target_methods[method_id] = label

    def coverage(order):
        return {target_methods[key] for raw in order if (key := aliases.get(raw, raw)) in target_methods}

    read = set(facts['read_methods'])
    target_sites = [s for s in sites if s['canonical_callable_id'] in target_methods]
    endpoints = []
    for entry in facts['candidate_endpoints']:
        node = entry['endpoint']
        nearby = [s for s in sites if s['file'] == node['repository_relative_path'] and s['line'] <= node['start_line'] <= s['end_line']]
        exact = [s for s in nearby if any(c['candidate_path_id'] == entry['candidate_path_id'] for c in s['covered_by'])]
        alternative = sorted({c for s in exact for c in s['cwe_hypotheses'] if c != entry['cwe']})
        endpoints.append({**entry, 'actual_anchor_has_resolved_site': bool(exact),
            'exact_sites': [{'risk_site_id': s['risk_site_id'], 'effect': s['sink_semantics'],
                             'cwe_hypotheses': s['cwe_hypotheses'], 'receiver_type': s['receiver_type']} for s in exact],
            'alternative_semantic_hypotheses': alternative,
            'stage': 'WRONG_CWE_HYPOTHESIS' if alternative else 'INSUFFICIENT_EVIDENCE' if not exact else None,
            'same_line_sites_not_proven_equal': [s['risk_site_id'] for s in nearby if s not in exact]})
    unsupported_target = []
    for method_id, label in sorted(target_methods.items(), key=lambda item: item[1]):
        related = [s for s in target_sites if s['canonical_callable_id'] == method_id]
        recognized = [s for s in related if s['cwe_hypotheses']]
        read_sites = [s for s in recognized if s['source_evidence_ids']]
        if not recognized:
            stage = 'RISK_SITE_NOT_INDEXED'
        elif not read_sites:
            stage = 'RISK_SITE_NOT_RETRIEVED'
        elif not any(s['covered_by'] for s in read_sites):
            stage = 'MISSING_INPUT_CONTEXT' if not any(a['local_inbound_edges'] and not a['constant']
                for s in read_sites for a in s['argument_positions']) else 'CANDIDATE_NOT_CONSTRUCTED'
        else:
            stage = 'INSUFFICIENT_EVIDENCE'
        unsupported_target.append({'label': label, 'method_id': method_id, 'read_method': method_id in read,
            'stage': stage, 'risk_sites': [s['risk_site_id'] for s in related],
            'observed_read_site_ids': [s['risk_site_id'] for s in read_sites]})
    ranks = {aliases.get(i, i): rank for rank, i in reversed(list(enumerate(ranking['a1_original_order'], 1)))}
    entries = ranking['shadow_risk_site_order']
    beyond = [row for row in entries if row['executable_navigation'] and row['a1_rank'] and row['a1_rank'] > 30
              and not row['a1_read_site']]
    counts = Counter(row['stage'] for row in unsupported_target)
    return {'case': facts['case'], 'stage_vocabulary': STAGES, 'target_stage_counts': dict(counts),
        'target_methods': unsupported_target, 'label_count': len(labels), 'read_labels': len(coverage(read)),
        'method_coverage': {mode: {str(k): len(coverage(ranking[mode][:k])) for k in (10, 30)}
                            for mode in ('a1_original_order', 'shadow_method_order')},
        'target_method_a1_ranks': [{'label': label, 'rank': ranks.get(i)} for i, label in target_methods.items()],
        'target_risk_sites': target_sites, 'candidate_endpoints': endpoints,
        'a1_location_detected': score['metric']['recall'], 'a1_cwe_aligned': score['target_cwe_metric']['recall'],
        'unread_executable_site_outside_a1_top30_count': len(beyond),
        'unread_executable_site_outside_a1_top30_distinct_methods': len({x['canonical_callable_id'] for x in beyond}),
        'unread_outside_top30_examples': beyond[:5], 'routing_suggestions': len(routes),
        'routes_with_unread_local_targets': [row for row in routes if row['executable_navigation']],
        'definition': 'Stages describe static evidence and local A1 observations. A path/method benchmark hit alone does not validate its sink semantics.'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--frozen', type=Path, required=True)
    p.add_argument('--history', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    verified = verify(args.frozen/'detector-side.sha256', args.frozen)
    scores = {x['key']: x for x in load(args.history/'twelve-case-results.json')['cases']}
    cases = {}
    for directory in sorted(x for x in args.frozen.iterdir() if x.is_dir()):
        row = diagnose_case(directory, scores[directory.name])
        cases[row['case']] = row
    write(args.output, {'detector_side_verified_files_before_labels': verified,
                       'model_requests': 0, 'model_tokens': 0, 'cases': cases})


if __name__ == '__main__':
    main()
