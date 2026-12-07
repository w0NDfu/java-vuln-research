"""Verify the completed CodeQL inputs and instantiate both frozen arm configurations offline."""
from copy import deepcopy
import csv
import json
from pathlib import Path
import re
import argparse
from tempfile import TemporaryDirectory

from prepare_static_completion import CODEQL, OUT, db_identity, sha
from agentic_detection.validate import check_database, command, tree_hash, write
from vecho_experiment.inputs import sarif
from java_vuln_research.work1_agent import a1_resource_evidence, candidate_capacity
from java_vuln_research.work1_agent.a1_ceg import install_ceg
from java_vuln_research.work1_agent.codeql_evidence import CodeQLEvidenceProvider
from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.fasttrack import baseline, build_runner


def load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def artifact(path):
    return {'file': str(path), 'sha256': sha(path), 'bytes': path.stat().st_size}


def query_entry(query, pack):
    path = Path(query['path'])
    assert sha(path) == query['sha256']
    text = path.read_text()
    rule = re.search(r'^\s*\*\s*@id\s+(\S+)', text, re.M)
    kind = re.search(r'^\s*\*\s*@kind\s+(\S+)', text, re.M)
    return {**artifact(path), 'id': rule[1], 'kind': kind[1],
            'pack_relative_path': str(path.relative_to(pack))}


def bind_new(key, case, prior_evidence, nav, *, work):
    directory = work / 'static' / key
    graph_receipt = directory / 'receipt.json'
    graph = directory / 'graph.csv'
    bqrs = directory / 'graph.bqrs'
    graph_meta = load(graph_receipt)
    database = directory / 'database'
    source = work / 'sources' / key if key == 'pool_0061' else Path(case['source_root'])
    source_sha = case['source_tree_sha256']
    check_database(database, source)
    assert tree_hash(source) == source_sha == graph_meta['source_tree_sha256']
    assert graph_meta['database'] == str(database) and graph_meta['graph'] == str(graph)
    assert graph_meta['graph_sha256'] == sha(graph) and graph_meta['query_sha256'] == nav['sha256']
    extracted = db_identity(database, include_cache=False)
    if key != 'pool_0061':
        old = Path(graph_meta['original_database'])
        assert db_identity(old) == graph_meta['identical_database_before_native']
        assert db_identity(old, include_cache=False) == extracted
        assert sha(Path(prior_evidence['graph_csv']['file'])) == sha(graph)
        native_input = load(Path(prior_evidence['native_execution_receipt']['file']))
    else:
        peer = case['query_reference']
        assert sha(Path(peer['file'])) == peer['sha256']
        native_input = load(Path(peer['file']))
    queries, pack = native_input['queries'], native_input['query_pack']
    frozen_queries = [query_entry(q, Path(pack)) for q in queries]
    original_raw = directory / 'native.sarif'
    original_report = directory / 'native.canonical.json'
    original_log = directory / 'native.log'
    native_receipt = directory / 'native-receipt.json'
    native_command_ran_here = False
    if native_receipt.is_file() and load(native_receipt)['status'] == 'complete':
        producer = load(native_receipt)
        assert producer['database'] == str(database)
        assert producer['sarif_sha256'] == sha(original_raw)
        assert producer['report_sha256'] == sha(original_report)
        assert producer['queries'] == queries
        assert extracted == producer.get('database_extracted_identity_after', extracted)
        raw, report, log = original_raw, original_report, original_log
    elif key == 'pool_0061':
        # If the original producer could not certify its pre/post identity, run the
        # same analysis against the finalized database and bind the extracted tables.
        raw, report, log = (directory / ('bound-' + name)
                            for name in ('native.sarif', 'native.canonical.json', 'native.log'))
        if any(path.exists() for path in (raw, report, log)):
            raise ValueError('Independent Native binding paths already exist.')
        command([str(CODEQL), 'database', 'analyze', str(database), *[q['path'] for q in queries],
                 '--rerun', '--format=sarif-latest', f'--output={raw}', '--threads=2', '--ram=4096'],
                log, timeout=1200)
        assert extracted == db_identity(database, include_cache=False)
        native_command_ran_here = True
    else:
        # The first producer stopped after query execution because its hash included
        # mutable caches. An equal extracted-table fingerprint verifies the DB copy.
        raw, report, log = original_raw, original_report, original_log
        assert 'Exported results to SARIF' in log.read_text()
    document = load(raw)
    invocations = [inv for run in document['runs'] for inv in run.get('invocations', [])]
    assert invocations and all(inv.get('executionSuccessful') is True for inv in invocations)
    payload = {'vulnerabilities': sarif(document, 'CodeQL', str(source))}
    if report.exists():
        assert load(report) == payload
    else:
        write(report, payload)
    assert tree_hash(source) == source_sha and extracted == db_identity(database, include_cache=False)
    sealed = db_identity(database)
    native_rows = [r for run in document['runs'] for r in run.get('results', [])]
    with graph.open(newline='') as handle:
        graph_row_count = sum(1 for _ in csv.DictReader(handle))
    bound = directory / 'bound-native-receipt.json'
    native_path_results = sum(any(thread.get('locations') for flow in row.get('codeFlows', [])
                                  for thread in flow.get('threadFlows', [])) for row in native_rows)
    write(bound, {'status': 'complete', 'alerts': len(payload['vulnerabilities']), 'native_path_results': native_path_results,
                  'source_tree_sha256': source_sha, 'database': str(database), 'query_pack': pack, 'queries': queries,
                  'report': str(report), 'report_sha256': sha(report), 'sarif': str(raw), 'sarif_sha256': sha(raw),
                  'native_execution_log': artifact(log), 'database_extracted_identity': extracted,
                  'database_final_identity': sealed, 'graph_rows': graph_row_count, 'reran_during_finalization': native_command_ran_here})
    return {
        'source_root': str(source), 'source_tree_sha256': source_sha,
        'database': str(database), 'database_finalised': True,
        'database_metadata': artifact(database / 'codeql-database.yml'),
        'database_source_zip': artifact(database / 'src.zip'),
        'database_table_fingerprint': {'directory': str(database / 'db-java'), 'tree_sha256': sealed['table_sha256']},
        'query_execution_receipt': artifact(graph_receipt), 'graph_csv': artifact(graph), 'graph_bqrs': artifact(bqrs),
        'native_execution_receipt': artifact(bound), 'native_report': artifact(report), 'native_sarif': artifact(raw),
        'native_status': 'complete', 'native_queries': frozen_queries,
    }


def validate_arm_setup(root, pair, manifest, evidence, detector):
    shared = pair['arms']['A']
    impl = Path(shared['a1']['file'])
    assert sha(impl) == shared['a1']['sha256']
    original = baseline(impl)
    assert a1_resource_evidence.prompts(original.PROMPTS) == load(root / 'system-prompts.json')
    def offline_only(_):
        raise AssertionError('Policy dispatch is forbidden')

    roles = AgentTeam(offline_only, offline_only, offline_only)
    manifest_hash = sha(manifest)
    checked = {}
    with TemporaryDirectory(dir=OUT) as temporary:
        for key, item in evidence.items():
            provider = CodeQLEvidenceProvider(manifest, manifest_hash, key, item['source_root'])
            receipts = []
            for arm in ('A', 'B'):
                output = Path(temporary) / f'{key}-{arm}'
                output.mkdir()
                cfg = pair['arms'][arm]
                setup = cfg['a1_runner']
                runner = build_runner(
                    item['source_root'], output, roles, r12_implementation=impl, strategy='A1',
                    static_graph=Path(detector[key]['graph']['file']), static_report=Path(detector[key]['native_report']['file']),
                    limits=original.BenchmarkLimits(max_candidates=None, per_cwe=None,
                        **{k: setup[k] for k in ('max_focus', 'calls_per_focus', 'inventory_size', 'light_review')}),
                    tool_limit=cfg['resource_budget_per_arm']['tools'],
                    clip_source_windows=setup['clip_source_windows'], safe_read_repair=setup['safe_read_repair'])
                try:
                    candidate_capacity.install(runner)
                    a1_resource_evidence.install(runner, automatic=cfg['automatic_resource_collection'])
                    install_ceg(runner, provider if cfg['ceg_enabled'] else None)
                    assert runner.retrieval.graph.sha256 == provider.graph_sha256
                    assert runner.retrieval.static_sha256 == provider.report_sha256
                    assert runner.limits.max_candidates is runner.limits.per_cwe is None
                    receipts.append({'arm': arm, 'inventory': runner.inventory()[0]})
                finally:
                    runner.trace.close()
            assert receipts[0]['inventory'] == receipts[1]['inventory']
            checked[key] = {'arms_constructed': 2, 'initial_inventory_equal': True, 'provider_stats': provider.stats}
    return checked


def main(root, pool_work):
    roster = load(root / 'samples.json')
    previous = load(root / 'input-audit.json')
    manifest = load(root / 'codeql-evidence-manifest.json')
    pair = load(root / 'pair-config.json')
    checksums = load(root / 'runtime-files.json')
    for name, expected in checksums.items():
        assert sha(root / 'runtime' / name) == expected, name
    assert sha(root / 'samples.json') == pair['manifest']['sha256']
    nav, evidence = manifest['navigation_query'], manifest['projects']
    assert sha(Path(nav['file'])) == nav['sha256']
    assert sha(Path(pair['arms']['A']['iris']['file'])) == pair['arms']['A']['iris']['sha256']
    for key in ('pool_0055', 'pool_0062', 'pool_0061'):
        case = previous['cases'][key]
        if key == 'pool_0061':
            case = {**case, 'query_reference': evidence['pool_0064']['native_execution_receipt']}
        evidence[key] = bind_new(key, case, evidence.get(key), nav, work=pool_work if key == 'pool_0061' else OUT)
    assert set(evidence) == {row['pool_id'] for row in roster['projects']}
    expected_queries = None
    for item in evidence.values():
        native_execution = load(Path(item['native_execution_receipt']['file']))
        pack = Path(native_execution['query_pack'])
        item['native_queries'] = [query_entry(q, pack) for q in native_execution['queries']]
        query_ids = [(q['id'], q['sha256']) for q in item['native_queries']]
        assert expected_queries is None or query_ids == expected_queries
        expected_queries = query_ids
    final = OUT / 'freeze-01'
    final.mkdir(exist_ok=False)
    manifest_file = final / 'codeql-evidence-manifest.json'
    write(manifest_file, manifest)
    detector = {key: {**{k: item[k] for k in ('source_root', 'source_tree_sha256', 'database', 'native_report', 'native_sarif')},
                      'graph': item['graph_csv']} for key, item in evidence.items()}
    assert all(row['source_tree_sha256'] == detector[row['pool_id']]['source_tree_sha256'] for row in roster['projects'])
    detector_file = final / 'detector-inputs.json'
    write(detector_file, {'projects': detector})
    pair = deepcopy(pair)
    for arm in pair['arms'].values():
        arm.update(detector_inputs={'file': detector_file.name, 'sha256': sha(detector_file)},
                   ceg_manifest={'file': manifest_file.name, 'sha256': sha(manifest_file)})
    a, b = pair['arms']['A'], pair['arms']['B']
    assert {k for k in a if a[k] != b[k]} == {'ceg_enabled'}
    checked = validate_arm_setup(root, pair, manifest_file, evidence, detector)
    pair['ready_for_launch'] = False
    pair['static_preflight_complete'] = True
    write(final / 'pair-config.json', pair)
    for name in ('samples.json', 'selection-policy.json', 'selection.sha256', 'dataset-receipt.json',
                 'system-prompts.json', 'runtime-files.json'):
        (final / name).write_bytes((root / name).read_bytes())
    write(final / 'freeze-receipt.json', {
        'status': 'FROZEN_AWAITING_AUTHORIZATION', 'authorized_to_launch': False, 'blockers': [],
        'sample_count': len(evidence), 'planned_arms': len(evidence) * 2,
        'roster_sha256': sha(root / 'samples.json'), 'arm_configuration_difference': ['ceg_enabled'],
        'readiness_scope': 'Hash checks, CodeQL evidence provider load, and offline arm construction. No detector execution.',
        'offline_arm_checks': checked, 'live_model_requests': 0, 'detector_runs': 0, 'scoring_runs': 0,
        'recovered_inputs': {key: load(Path(evidence[key]['native_execution_receipt']['file']))
                             for key in ('pool_0055', 'pool_0062', 'pool_0061')},
    })
    (final / 'SHA256SUMS').write_text(''.join(f'{sha(file)}  {file.name}\n' for file in sorted(final.iterdir())))
    print(final, flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('staging', type=Path)
    parser.add_argument('--pool-work', type=Path, default=OUT)
    args = parser.parse_args()
    main(args.staging, args.pool_work)
