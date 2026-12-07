"""Fixed A1 E/F continuation. No detector modifications or label-side tuning."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, required=True)
    p.add_argument('--stage', choices=['preflight', 'detect', 'score'], required=True)
    p.add_argument('--case', choices=['case_e', 'case_f'])
    args = p.parse_args()
    root = args.root.resolve()
    base = Path('/home/dcj/java_vuln_work1/vecho-reproduction')
    parent = base / 'agentic-path-builder-20261109'
    frozen = parent / 'fasttrack-20261109/comparison-02'
    exp = root / 'experiment'
    if not root.is_relative_to(parent / 'fasttrack-a1-ef-20261110'):
        raise ValueError('Use the independent E/F directory.')
    code = exp / 'code'
    sys.path[:0] = [str(code / 'src'), str(code / 'reproduction')]
    from agentic_detection.validate import write, tree_hash, check_database, detect
    from agentic_detection.r12_lab import verify, sha
    from java_vuln_research.work1_agent.fasttrack import build_runner
    from java_vuln_research.work1_agent.dag_harness import AgentTeam
    os.environ['PYTHONPATH'] = ':'.join(map(str, [code / 'src', code / 'reproduction',
        base / 'experiments/work1-m7-source-only-20261108/test-deps']))
    os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
    os.umask(0o077)
    verify(frozen / 'code.sha256', frozen)
    verify(frozen / 'A1/frozen-diagnostic.sha256', frozen / 'A1')
    verify(exp / 'code.sha256', exp)
    # All existing A1 source, prompt and scoring files must be byte identical.
    for file in (frozen / 'code').rglob('*'):
        if file.is_file() and '__pycache__' not in file.parts:
            assert sha(file) == sha(code / file.relative_to(frozen / 'code'))
    assert (exp / 'detector-config.json').read_bytes() == (frozen / 'A1/detector-config.json').read_bytes()
    selection = json.loads((exp / 'private/selection.json').read_text())
    assert {r['key'] for r in selection} == {'case_e', 'case_f'}
    if args.stage == 'preflight':
        results = []
        for row in selection:
            directory = exp / 'static' / row['key']
            receipt = json.loads((directory / 'receipt.json').read_text())
            native = json.loads((directory / 'native-receipt.json').read_text())
            assert tree_hash(Path(row['source'])) == row['tree_sha256'] == receipt['source_tree_sha256']
            check_database(Path(receipt['database']), Path(row['source']))
            assert sha(Path(receipt['graph'])) == receipt['graph_sha256']
            assert sha(code / 'codeql/work1_agent/RepositorySiteGraph.ql') == receipt['query_sha256']
            assert native['status'] == 'complete' and native['source_tree_sha256'] == row['tree_sha256']
            assert sha(Path(native['report'])) == native['report_sha256']
            assert sha(directory / 'native.sarif') == native['sarif_sha256']
            assert len(native['queries']) == 27
            assert all(sha(Path(q['path'])) == q['sha256'] for q in native['queries'])
            output = root / 'zero' / row['key']
            if output.exists():
                raise ValueError('Preflight already ran; do not overwrite.')
            output.mkdir(parents=True)
            def forbidden(_):
                raise AssertionError('Zero-model preflight cannot call a policy.')
            runner = build_runner(row['source'], output, AgentTeam(forbidden, forbidden, forbidden),
                                  r12_implementation=code / 'frozen-r12-benchmark.py', strategy='A1',
                                  static_report=Path(native['report']), static_graph=Path(receipt['graph']))
            try:
                inventory, _, _ = runner.inventory()
            finally:
                runner.trace.close()
            results.append({'key': row['key'], 'source_sha256': row['tree_sha256'],
                            'native_alerts': native['alerts'], 'native_queries': 27,
                            'inventory_methods': len(inventory), 'graph_sha256': receipt['graph_sha256']})
        controls = [r for r in json.loads((frozen / 'A1/validation-results.json').read_text()) if r['split'] == 'synthetic']
        assert len(controls) == 2 and all(r['passed'] for r in controls)
        write(root / 'offline-complete.json', {'status': 'PASSED', 'provider_requests': 0,
                'baseline_controls': 'Reused frozen A1 exact configuration; positive and negative passed.',
                'cases': results, 'online_A3_enabled': False})
    elif args.stage == 'detect':
        assert json.loads((root / 'offline-complete.json').read_text())['status'] == 'PASSED'
        assert args.case
        row = next(r for r in selection if r['key'] == args.case)
        write(root / ('status-' + args.case + '.json'), {'status': 'RUNNING', 'key': args.case})
        result = detect(row, base, exp, base.parent / 'experiment-output/tools/codeql-v2.26.4/codeql/codeql')
        write(root / ('status-' + args.case + '.json'), {'status': result['status'], 'key': args.case,
              'error': result.get('error'), 'summary': result.get('summary')})
        print(json.dumps({'key': args.case, 'status': result['status'], 'error': result.get('error')}), flush=True)
        if result['status'] != 'complete':
            raise SystemExit(2)
        job = exp / 'runs' / args.case
        files = sorted(f for f in job.rglob('*') if f.is_file() and f.suffix != '.lock')
        seal = root / ('frozen-' + args.case + '.sha256')
        if seal.exists():
            verify(seal, root)
        else:
            seal.write_text(''.join(sha(f) + '  ' + f.relative_to(root).as_posix() + '\n' for f in files))
    else:
        # Labels are imported only in this separate post-freeze scoring process.
        for row in selection:
            verify(root / ('frozen-' + row['key'] + '.sha256'), root)
            assert json.loads((exp / 'runs' / row['key'] / 'outcome.json').read_text())['status'] == 'complete'
        from agentic_detection.benchmark_track import audit, aggregate
        from agentic_detection.scorer_conformance import check
        report = audit(base, exp)
        write(exp / 'benchmark-results.json', report)
        write(exp / 'validation-results.json', report['cases'])
        conformance = check(base, [exp], parent / 'r12-benchmark-first/scorer-reference/evaluation_pipeline.py',
                            root / 'scorer-final')
        assert conformance['all_equal']
        cd = [r for r in json.loads((frozen / 'A1/validation-results.json').read_text()) if r['split'] == 'diagnostic']
        cases = cd + report['cases']
        write(root / 'four-case-results.json', {'scope': 'FOUR_PROJECT_DEVELOPMENT_COHORT_NOT_120_RESULT',
              'configuration': 'Frozen FastTrack A1; no A3 modules enabled.',
              'cases': cases, 'aggregate': aggregate([r['metric'] for r in cases]),
              'CWE_Aligned_Detected': sum(bool(r['target_cwe_metric']['recall']) for r in cases),
              'C_D': 'Reused frozen A1 results, no new requests.', 'E_F': 'New real model calls, no prefix reuse.',
              'scorer_checks': len(conformance['checks'])})
        for row in selection:
            verify(root / ('frozen-' + row['key'] + '.sha256'), root)
        write(root / 'status.json', {'status': 'COMPLETE', 'E_F_aggregate': report['aggregate'],
                                    'four_case_aggregate': aggregate([r['metric'] for r in cases])})


if __name__ == '__main__':
    main()
