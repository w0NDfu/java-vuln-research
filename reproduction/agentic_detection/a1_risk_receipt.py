"""Validate and export the sealed A1-Risk sidecars. Does not invoke a model."""
import argparse
from collections import Counter
import hashlib
from pathlib import Path

from agentic_detection.a1_risk_lab import curate, load
from agentic_detection.r12_lab import sha, verify
from agentic_detection.validate import read_jsonl, write


def observed_navigation(trace, aliases):
    """Explicit history exposures, excluding the general Discovery inventory."""
    known = set()
    for event in trace:
        if event['event'] != 'model_input' or event['role'] != 'reasoning':
            continue
        context = event['context']
        pending = [context.get('focus'), context.get('related_methods'), context.get('retrieval_results')]
        while pending:
            value = pending.pop()
            if isinstance(value, list):
                pending.extend(value)
            elif isinstance(value, dict):
                known.update(aliases.get(value[key], value[key]) for key in ('method_id', 'entity_id')
                             if isinstance(value.get(key), str))
                pending.extend(value.values())
    return known


def validate_sites(sites, source, proofs):
    cached = {}
    for site in sites:
        file = site['file']
        if file not in cached:
            data = (source/file).read_bytes()
            cached[file] = hashlib.sha256(data).hexdigest(), data.splitlines(keepends=True)
        source_hash, lines = cached[file]
        lo, hi = site['line']-1, site['end_line']-1
        start, end = site['column']-1, site['end_column_exclusive']-1
        actual = (lines[lo][start:end] if lo == hi else
                  lines[lo][start:] + b''.join(lines[lo+1:hi]) + lines[hi][:end])
        assert actual.decode() == site['expression'] and source_hash == site['source_hash'], site['risk_site_id']
        for identity in site['source_evidence_ids']:
            proof = proofs[identity]
            assert proof['file'] == file and proof['start_line'] <= site['line'] <= site['end_line'] <= proof['end_line']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, required=True)
    p.add_argument('--base', type=Path, required=True)
    args = p.parse_args()
    root, base = args.root, args.base
    frozen = root/'sealed'
    sealed_count = verify(frozen/'detector-side.sha256', frozen)
    history = base/'agentic-path-builder-20261109/fasttrack-a1-12-20261110/run-01'
    historical_count = verify(history/'frozen-all.sha256', history)
    diagnosis = load(root/'label-diagnosis-sealed.json')
    scorer = load(root/'scorer-check/scorer-differential.json')
    assert scorer['all_equal'] and len(scorer['checks']) == 48
    unit = (root/'unit-with-o200k.log').read_text()
    assert '358 passed' in unit and 'failed' not in unit.splitlines()[-1]
    totals, by_cwe, cases = Counter(), Counter(), []
    indexes, routings, rankings, novel, alternatives = {}, {}, {}, [], []
    for case in curate(history):
        directory = frozen/case['key']
        index = load(directory/'risk-site-index.json')
        routes = load(directory/'cwe-routing-suggestions.json')
        ranking = load(directory/'risk-ranking-diff.json')
        receipt = load(directory/'receipt.json')
        facts = load(directory/'diagnosis-facts.json')
        trace = read_jsonl(Path(case['frozen'])/'trace.jsonl')
        proofs = {proof['evidence_id']: proof for proof in read_jsonl(Path(case['frozen'])/'source-evidence.jsonl')}
        validate_sites(index, Path(case['source']), proofs)
        by_id = {site['risk_site_id']: site for site in index}
        known = observed_navigation(trace, facts['aliases'])
        all_routes, new_routes = [], []
        for route in routes:
            site = by_id[route['risk_site_id']]
            assert route['cwe_hypothesis'] in site['cwe_hypotheses'] and site['receiver_type'] and site['source_evidence_ids']
            assert route['source_evidence_ids'] == site['source_evidence_ids']
            undisclosed = [target for target in route['next_targets'] if target['callable_id'] not in known]
            audit = {**route, 'targets_not_explicitly_surfaced_in_a1_navigation': undisclosed,
                     'cross_focus_cwe': bool(route['origin_focus_cwes']) and route['cwe_hypothesis'] not in route['origin_focus_cwes']}
            all_routes.append(audit)
            if undisclosed:
                new_routes.append(audit)
                novel.append({'case': case['case'], **audit})
            if route['a1_exact_endpoint_other_hypotheses']:
                alternatives.append({'case': case['case'], 'api': site['resolved_api_signature'] or site['api_name'], **audit})
        key = case['case']
        indexes[key], routings[key], rankings[key] = index, all_routes, ranking
        by_cwe.update(receipt['cwe_counts'])
        totals.update({field: receipt[field] for field in ('sites', 'resolved_semantics', 'context_only', 'signature_exact',
                       'suggestions', 'executable_suggestions', 'queue_entries', 'unsupported_suggestions')})
        totals.update(receipt['census'])
        totals['native_corroborated_sites'] += sum(bool(s['confidence_basis']['native_sink_rules']) and bool(s['cwe_hypotheses']) for s in index)
        totals['frozen_requests_replayed'] += receipt['replay']['frozen_requests_replayed']
        totals['frozen_responses_reused'] += receipt['replay']['frozen_responses_reused']
        totals['replayed_events'] += receipt['replay']['events']
        totals['unseen_navigation_suggestions'] += len(new_routes)
        for k in (10, 30):
            original, shadow = ranking[f'a1_top{k}'], ranking[f'shadow_top{k}']
            receipt[f'top{k}_order_changed'] = original != shadow
            receipt[f'top{k}_new_members'] = len(set(shadow)-set(original))
        cases.append(receipt)
    assert len(cases) == 12 and all(all(r['replay']['checks'].values()) for r in cases)
    out = root/'deliverables'
    out.mkdir(exist_ok=False)
    for name, payload in [('risk-site-index.json', indexes), ('cwe-routing-suggestions.json', routings),
                          ('risk-ranking-diff.json', rankings), ('offline-label-diagnosis.json', diagnosis),
                          ('scorer-differential.json', scorer)]:
        write(out/name, payload)
    write(out/'offline-receipt.json', {'cases': cases, 'totals': dict(totals), 'cwe_counts': dict(by_cwe),
          'alternatives_on_existing_exact_endpoints': alternatives, 'unseen_navigation_suggestions': novel,
          'detector_side_manifest_sha256': sha(frozen/'detector-side.sha256'), 'detector_side_verified_files': sealed_count,
          'A1_history_verified_files': historical_count, 'scorer_checks': 48, 'unit_tests': 358,
          'collection': load(frozen/'collection.json'), 'model_requests': 0, 'model_tokens': 0})
    print(dict(totals), flush=True)


if __name__ == '__main__':
    main()
