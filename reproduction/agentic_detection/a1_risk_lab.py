"""Freeze label-blind A1 sidecars, then permit isolated offline diagnosis."""
import argparse
from collections import Counter
import json
from pathlib import Path
import time

from agentic_detection.r12_lab import sha, verify
from agentic_detection.validate import read_jsonl as jsonl, tree_hash, write
from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
from java_vuln_research.work1_agent.fasttrack import build_runner
from java_vuln_research.work1_agent.harness import ModelTurn, PolicyError
from java_vuln_research.work1_agent.native_discovery import canonical_sarif
from java_vuln_research.work1_agent.risk_shadow import build_index, queue_and_route


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def seal(root, name, paths):
    manifest = root / name
    with manifest.open('x', encoding='utf-8') as stream:
        for path in sorted(paths):
            stream.write(f'{sha(path)}  {path.relative_to(root).as_posix()}\n')
    return sha(manifest)


def curate(history):
    """Project metadata is private to this adapter. Yield only necessary input paths."""
    for row in load(history/'private/old-selection.json') + load(history/'experiment/private/selection.json'):
        experiment = Path(row.get('reuse_experiment', history/'experiment'))
        job = experiment/'runs'/row['key']
        outcome = load(job/'outcome.json')
        assert outcome['status'] == 'complete'
        assert tree_hash(Path(row['source'])) == outcome['static']['source_tree_sha256']
        graph, native = Path(outcome['static']['graph']), outcome['native']
        assert sha(graph) == outcome['static']['graph_sha256']
        if native['status'] == 'complete':
            assert sha(Path(native['report'])) == native['report_sha256']
        sarif = Path(native.get('sarif') or Path(native.get('report', '.')).with_name('native.sarif')) if native['status'] == 'complete' else None
        if sarif is not None and not sarif.is_file():
            sarif = None
        if sarif is not None:
            assert sha(sarif) == native['sarif_sha256']
        yield {'key': row['key'], 'case': row['cohort_key'], 'source': row['source'],
               'source_tree_sha256': outcome['static']['source_tree_sha256'],
               'graph': str(graph), 'graph_sha256': sha(graph), 'query_sha256': outcome['static']['query_sha256'],
               'native': native['report'] if native['status'] == 'complete' else None,
               'native_sha256': native.get('report_sha256'), 'native_sarif': sarif,
               'frozen': outcome['output'],
               'summary': outcome['summary']}


def replay(case, pinned, output, trace):
    """Call only a local cassette. A mismatched request cannot reach a provider."""
    pairs = []
    pending = None
    for event in trace:
        if event['event'] == 'model_input':
            pending = event
        elif event['event'] in {'model_response', 'model_error'} and pending is not None:
            assert pending['role'] == event['role']
            pairs.append((pending, event))
            pending = None
    cursor, used_tokens, successful = 0, 0, 0

    def frozen_policy(context):
        nonlocal cursor, used_tokens, successful
        expected, response = pairs[cursor]
        assert context == expected['context'], f'{case["key"]}: model input {cursor} changed'
        cursor += 1
        if response['event'] == 'model_error':
            if response['stop_reason'] == 'BENCHMARK_BUDGET_COMPLETE':
                raise BudgetExceeded(response['error'])
            error = PolicyError(response['error'])
            error.stop_reason = response['stop_reason']
            raise error
        used_tokens += response['usage']['total_tokens']
        successful += 1
        return ModelTurn(response['content'], response['usage'])

    output.mkdir()
    runner = build_runner(case['source'], output, AgentTeam(frozen_policy, frozen_policy, frozen_policy),
                          r12_implementation=pinned, strategy='A1', static_graph=Path(case['graph']),
                          static_report=Path(case['native']) if case['native'] else None,
                          request_headroom=lambda: 28-successful,
                          token_headroom=lambda: 300000-used_tokens)
    try:
        result = runner.run()
    finally:
        runner.trace.close()
    frozen = Path(case['frozen'])
    files = ('discovery-inventory.json', 'static-candidates.json', 'source-evidence.jsonl',
             'candidates.jsonl', 'benchmark-candidates.jsonl', 'reviews.jsonl')
    checks = {name: sha(output/name) == sha(frozen/name) for name in files}
    checks['trace_events'] = jsonl(output/'trace.jsonl') == trace
    checks['stop_reason'] = result['stop_reason'] == case['summary']['stop_reason']
    assert cursor == len(pairs) and all(checks.values()), (case['key'], checks)
    return runner, {'frozen_requests_replayed': cursor, 'frozen_responses_reused': successful,
                    'events': len(trace), 'provider_requests': 0, 'checks': checks}


def collect(base, output, flags):
    parent = base/'agentic-path-builder-20261109'
    history = parent/'fasttrack-a1-12-20261110/run-01'
    comparison = parent/'fasttrack-20261109/comparison-02'
    ef = parent/'fasttrack-a1-ef-20261110/run-01'
    verified = {'history': verify(history/'frozen-all.sha256', history),
                'A1_code': verify(comparison/'code.sha256', comparison),
                'CD': verify(comparison/'A1/frozen-diagnostic.sha256', comparison/'A1')}
    for key in ('case_e', 'case_f'):
        verified[key] = verify(ef/f'frozen-{key}.sha256', ef)
    pinned = comparison/'code/frozen-r12-benchmark.py'
    output.mkdir(exist_ok=False)
    started = time.monotonic()
    write(output/'configuration.json', {'flags': flags, 'defaults': dict.fromkeys(flags, False),
          'B1': False, 'provider_available': False, 'baseline_files_verified': verified,
          'pinned_r12_sha256': sha(pinned), 'method_order_definition': 'Risk methods first in queue order, then original A1 order with stable unique IDs.'})
    for case in curate(history):
        key = case['key']
        directory = output/key
        directory.mkdir()
        frozen = Path(case['frozen'])
        trace = jsonl(frozen/'trace.jsonl')
        proofs = jsonl(frozen/'source-evidence.jsonl')
        candidates = jsonl(frozen/'benchmark-candidates.jsonl')
        runner, receipt = replay(case, pinned, directory/'default-off-replay', trace)
        inventory = load(frozen/'static-candidates.json')['rows']
        assert build_index(None, None, None, None, None, None, None) == ([], {'enabled': False})
        off_routes, off_queue = queue_and_route([], inventory, runner.ast_ids, trace)
        assert not off_routes and off_queue['shadow_method_order'] == off_queue['a1_original_order']
        graph = Path(case['graph'])
        full_graph = graph
        graph_receipt = load(graph.parent/'receipt.json')
        if graph_receipt.get('full_graph'):
            full_graph = Path(graph_receipt['full_graph'])
            assert sha(full_graph) == graph_receipt['full_graph_sha256']
        report = load(case['native']) if case['native'] else {}
        if case['native_sarif']:
            report = canonical_sarif(load(case['native_sarif']), case['source'])
        sites, census = build_index(Path(case['source']), runner.ast, full_graph, report, proofs, trace, candidates,
                                    enabled=flags['index'], aliases=runner.ast_ids)
        suggestions, ranking = queue_and_route(sites, inventory, runner.ast_ids, trace,
                                               routing=flags['routing'], ranking=flags['ranking'])
        assert [r['method_id'] for r in inventory] == ranking['a1_original_order']
        assert len(set(r['risk_site_id'] for r in sites)) == len(sites)
        site_map = {r['risk_site_id']: r for r in sites}
        for suggestion in suggestions:
            site = site_map[suggestion['risk_site_id']]
            assert suggestion['cwe_hypothesis'] in site['cwe_hypotheses'] and site['source_evidence_ids']
            assert site['confidence_basis']['matched_owner_api_rule']
        write(directory/'risk-site-index.json', sites)
        write(directory/'cwe-routing-suggestions.json', suggestions)
        write(directory/'risk-ranking-diff.json', ranking)
        write(directory/'input-identity.json', {k: case[k] for k in ('source_tree_sha256','graph_sha256','query_sha256','native_sha256')} | {
              'analysis_graph_sha256': sha(full_graph), 'native_sarif_sha256': sha(case['native_sarif']) if case['native_sarif'] else None,
              'frozen_trace_sha256': sha(frozen/'trace.jsonl'),
              'frozen_inventory_sha256': sha(frozen/'static-candidates.json'),
              'frozen_candidates_sha256': sha(frozen/'benchmark-candidates.jsonl')})
        read_methods = {runner.ast_ids.get(p['method_id'], p['method_id']) for p in proofs}
        write(directory/'diagnosis-facts.json', {
            'case': case['case'], 'methods': [runner.ast.describe(m) for m in runner.ast.methods.values()],
            'a1_inventory': inventory, 'aliases': runner.ast_ids, 'read_methods': sorted(read_methods),
            'candidate_endpoints': [{'candidate_path_id': c['candidate_path_id'], 'cwe': c['cwe'],
                                     'title': c['title'], 'endpoint': c['ordered_nodes'][-1]} for c in candidates]})
        write(directory/'receipt.json', {'key': key, 'case': case['case'], 'replay': receipt, 'census': census,
              'sites': len(sites), 'resolved_semantics': sum(r['sink_semantics'] != 'UNKNOWN' for r in sites),
              'context_only': sum(bool(r['context_cwe']) for r in sites),
              'signature_exact': sum(bool(r['resolved_api_signature']) for r in sites),
              'cwe_counts': dict(Counter(c for r in sites for c in r['cwe_hypotheses'])),
              'suggestions': len(suggestions), 'executable_suggestions': sum(r['executable_navigation'] for r in suggestions),
              'queue_entries': len(ranking['shadow_risk_site_order']), 'unsupported_suggestions': 0})
        print(key, json.dumps(load(directory/'receipt.json')), flush=True)
    files = [p for p in output.rglob('*') if p.is_file()]
    write(output/'collection.json', {'cases': 12, 'new_model_requests': 0, 'new_model_tokens': 0,
          'provider_credentials_loaded': False, 'label_fields_used_by_index_router_or_ranking': False,
          'wall_seconds': round(time.monotonic()-started, 3), 'input_history_sha256': sha(history/'frozen-all.sha256')})
    seal(output, 'detector-side.sha256', files+[output/'collection.json'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    for name in ('index', 'routing', 'ranking'):
        parser.add_argument('--' + name, action='store_true')
    args = parser.parse_args()
    if (args.routing or args.ranking) and not args.index:
        parser.error('Routing and ranking require the risk index.')
    collect(args.base, args.output, {name: getattr(args, name) for name in ('index', 'routing', 'ranking')})


if __name__ == '__main__':
    main()
