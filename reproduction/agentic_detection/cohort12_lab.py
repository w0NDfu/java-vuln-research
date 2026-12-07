"""Fixed A1 cohort expansion conditioned only on a frozen CodeQL miss.

Curator screening and post-detection scoring are separate stages. The detector
worker is the unchanged A1 executable and never receives private label records.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import xml.etree.ElementTree as ET


BASE = Path('/home/dcj/java_vuln_work1/vecho-reproduction')
PARENT = BASE / 'agentic-path-builder-20261109'
FROZEN = PARENT / 'fasttrack-20261109/comparison-02'
EF = PARENT / 'fasttrack-a1-ef-20261110/run-01'
CODEQL = BASE.parent / 'experiment-output/tools/codeql-v2.26.4/codeql/codeql'
# Fixed pre-model order: small production trees, unique repositories preferred.
POOLS = {22: [31, 26, 51, 3, 30, 19, 32, 38, 9, 14, 13, 5, 29], 78: [61, 59, 64, 68, 65, 60],
         79: [77, 82, 83, 87, 84, 98, 71, 72, 73, 74], 94: [111, 114, 106, 113]}
NEW_COUNTS = {22: 2, 78: 1, 79: 2, 94: 3}


def load(path):
    return json.loads(Path(path).read_text())


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n')
    tmp.replace(path)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def seal(path, root, files):
    if path.exists():
        raise ValueError('Do not overwrite a frozen manifest.')
    path.write_text(''.join(digest(f) + '  ' + f.relative_to(root).as_posix() + '\n' for f in sorted(files)))


def native_gap(metric, has_resolved_target):
    """Conservative: even a main-location-only hit excludes a sample."""
    return (has_resolved_target and metric.get('status') == 'available'
            and metric.get('recall') == 0
            and metric.get('location_match', {}).get('status') == 'available'
            and metric['location_match']['hit'] is False)


def version_matches(declared, actual, revision):
    if '.v' in declared:
        suffix = declared.split('.v', 1)[1].replace('_', '').lower()
        return bool(len(suffix) >= 7 and revision.startswith(suffix))
    clean = lambda x: re.sub(r'(?i)-SNAPSHOT$', '', (x or '').removeprefix('v'))
    return bool(actual and clean(declared) == clean(actual))


def environment(root):
    exp = root / 'experiment'
    code = exp / 'code'
    sys.path[:0] = [str(code / 'src'), str(code / 'reproduction')]
    os.environ['PYTHONPATH'] = ':'.join(map(str, [code / 'src', code / 'reproduction',
        BASE / 'experiments/work1-m7-source-only-20261108/test-deps']))
    os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
    return exp


def old_cases():
    a = {r['key']: r for r in load(FROZEN / 'A1/private/selection.json')}
    b = {r['key']: r for r in load(EF / 'experiment/private/selection.json')}
    return [{**a['project_1'], 'cohort_key': 'C', 'reuse_experiment': str(FROZEN / 'A1')},
            {**a['project_fresh_fixed'], 'cohort_key': 'D', 'reuse_experiment': str(FROZEN / 'A1')},
            {**b['case_e'], 'cohort_key': 'E', 'reuse_experiment': str(EF / 'experiment')},
            {**b['case_f'], 'cohort_key': 'F', 'reuse_experiment': str(EF / 'experiment')}]


def initialize(root):
    if (root / 'policy.json').exists():
        raise ValueError('Already initialized.')
    root.mkdir(parents=True, exist_ok=True)
    exp = root / 'experiment'
    exp.mkdir()
    shutil.copytree(FROZEN / 'code', exp / 'code', ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    screen = root / 'screen'
    screen.mkdir()
    (screen / 'code').symlink_to(exp / 'code', target_is_directory=True)
    (exp / 'detector-config.json').write_bytes((FROZEN / 'A1/detector-config.json').read_bytes())
    files = [f for f in (exp / 'code').rglob('*') if f.is_file()]
    seal(exp / 'code.sha256', exp, files)
    write(root / 'policy.json', {'status': 'PREDECLARED_BEFORE_NEW_MODEL_CALLS',
        'total': 12, 'old': 4, 'new': 8, 'per_cwe_total': 3,
        'selection': 'First two eligible entries per fixed CWE queue; distinct repositories across cohort.',
        'candidate_order': POOLS, 'max_production_java_files': 250,
        'CodeQL': '2.26.4, java-queries 1.11.9, same 27 queries for all four CWEs on every sample',
        'eligibility': 'Successful queries, all label methods resolve, no path OR main location intersects ANY target method, regardless of alert CWE.',
        'native_failure_is_miss': False, 'version_mismatch_excluded': True,
        'A1_outcomes_used_to_select': False, 'selection_frozen_before_new_A1': True,
        'model': 'gpt-6.1-sol', 'per_case_limits': {'requests': 28, 'tokens': 300000, 'seconds': 1200, 'tools': 128},
        'no_A3': True, 'independent_120_claim': False})
    write(root / 'private/old-selection.json', old_cases())
    os.chmod(root / 'private', 0o700)


def audit_native(item, native, output):
    # Runs only after the corresponding native artifacts have been frozen.
    from vecho_experiment.evaluation import labels, evaluate
    from java_vuln_research.work1_agent.repository.indexer import build_repository_index
    from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols
    source = Path(item['source'])
    assert native['status'] == 'complete' and native['source_tree_sha256'] == item['tree_sha256']
    assert digest(native['report']) == native['report_sha256']
    assert all(digest(q['path']) == q['sha256'] for q in native['queries'])
    fixes, label_source = labels(BASE / 'dataset', item['project'])
    targets = {(r['file'], r['class'], r['method']) for r in fixes if '/test/' not in '/' + r['file']}
    symbols = JavaSymbols(build_repository_index(source))
    declarations = {(m.repository_relative_path, (m.enclosing_type or '').rsplit('.', 1)[-1], m.simple_name)
                    for m in symbols.methods.values()}
    unresolved = sorted(targets - declarations)
    rows = load(native['report'])['vulnerabilities']
    records = [{**r, 'fingerprint': 'native-' + str(i)} for i, r in enumerate(rows)]
    metric = evaluate(source, records, fixes)
    valid = bool(targets & declarations)
    result = {'key': item['key'], 'sample': item['sample'], 'native_status': native['status'],
              'native_alerts': len(rows), 'all_targets_resolved': bool(targets) and not unresolved,
              'resolved_target_count': len(targets & declarations), 'total_target_count': len(targets),
              'unresolved_targets': unresolved,
              'label_source': label_source, 'path_hit': metric.get('recall'),
              'main_location_hit': metric.get('location_match', {}).get('hit'),
              'metric': metric, 'eligible': native_gap(metric, valid),
              'labels_are_private_curator_only': True}
    write(output, result)
    return result


def screen_one(root, sample):
    from agentic_detection.validate import tree_hash, static_analysis, native_analysis
    metadata = {int(r['id']): r for r in csv.DictReader((BASE / 'dataset/metadata/project_info.csv').open(encoding='utf-8-sig'))}
    project = metadata[sample]
    key = 'pool_' + str(sample).zfill(4)
    out = root / 'private/screening-v3' / (key + '.json')
    if out.exists():
        return load(out)
    previous = root / 'private/screening' / (key + '.json')
    if previous.exists():
        old = load(previous)
        item_path = root / 'private/pool-items' / (key + '.json')
        native_path = root / 'screen/static' / key / 'native-receipt.json'
        if item_path.exists() and native_path.exists() and load(native_path)['status'] == 'complete':
            result = audit_native(load(item_path), load(native_path), out)
            result.update(reassessed_from_frozen_native_artifacts=True,
                          declared_version=old.get('declared_version'), pom_version=old.get('pom_version'),
                          production_java_files=old.get('production_java_files'), source_sha256=old.get('source_sha256'))
        else:
            result = old
        write(out, result)
        return result
    item_path = root / 'private/pool-items' / (key + '.json')
    native_path = root / 'screen/static' / key / 'native-receipt.json'
    if item_path.exists() and native_path.exists() and load(native_path)['status'] == 'complete':
        result = audit_native(load(item_path), load(native_path), out)
        result['reassessed_from_frozen_native_artifacts'] = True
        return result
    upstream = BASE / 'dataset/project-sources' / project['project_slug']
    revision = project['buggy_commit_id']
    pom_result = subprocess.run(['git', '-C', str(upstream), 'show', revision + ':pom.xml'], text=True, capture_output=True)
    if pom_result.returncode:
        result = {'sample': sample, 'key': key, 'eligible': False,
                  'reason': 'VERSION_UNVERIFIED_NO_MAVEN_DESCRIPTOR', 'model_requests': 0}
        write(out, result)
        return result
    pom = pom_result.stdout
    xml = ET.fromstring(pom)
    prefix = xml.tag.split('}')[0] + '}' if '}' in xml.tag else ''
    actual = xml.findtext(prefix + 'version')
    if actual and actual.startswith('${'):
        actual = xml.findtext(prefix + 'properties/' + prefix + actual[2:-1]) or actual
    if not version_matches(project['github_tag'], actual, revision):
        result = {'sample': sample, 'key': key, 'eligible': False, 'reason': 'VERSION_MISMATCH_OR_UNVERIFIABLE',
                  'declared': project['github_tag'], 'pom_version': actual, 'revision': revision}
        write(out, result)
        return result
    source = root / 'sources' / key
    if source.exists():
        existing = load(item_path)
        assert tree_hash(source) == existing['tree_sha256'], 'Partial preparation source changed.'
    else:
        source.mkdir(parents=True)
        archive = root / 'private' / (key + '.tar')
        subprocess.run(['git', '-C', str(upstream), 'archive', '--format=tar', '-o', str(archive), revision], check=True)
        with tarfile.open(archive) as stream:
            stream.extractall(source, filter='data')
    files = [p for p in source.rglob('*.java') if '/src/main/java/' in '/' + p.relative_to(source).as_posix()]
    size_limit = 500 if sample in {84, 98, 71, 72, 73, 74} else 250
    minimum = 3 if sample == 32 else 5
    if not minimum <= len(files) <= size_limit:
        raise ValueError('Candidate outside the fixed production size limit.')
    item = {'key': key, 'sample': sample, 'project': project, 'source': str(source),
            'tree_sha256': tree_hash(source), 'split': 'development_codeql_gap',
            'production_java_files': len(files), 'production_java_lines': sum(len(p.read_text().splitlines()) for p in files)}
    write(root / 'private/pool-items' / (key + '.json'), item)
    try:
        from agentic_detection.validate import check_database, StaticDatabaseError
        database = root / 'screen/static' / key / 'database'
        if database.exists():
            try:
                check_database(database, source)
            except StaticDatabaseError:
                archived = database.with_name('database-interrupted-01')
                assert database.resolve().is_relative_to(root) and not archived.exists()
                database.rename(archived)
                write(root / 'static-resume' / (key + '.json'), {
                    'reason': 'Incomplete database from interrupted zero-model preparation preserved.',
                    'old_database': str(archived), 'new_database': str(database), 'source_hash_verified': True,
                    'model_requests': 0})
        static = static_analysis(item, root / 'screen', CODEQL)
        native = native_analysis(item, static, root / 'screen', CODEQL)
        if native['status'] != 'complete':
            result = {'sample': sample, 'key': key, 'eligible': False, 'reason': 'NATIVE_QUERY_FAILURE', 'native': native}
            write(out, result)
            return result
        directory = root / 'screen/static' / key
        seal(root / ('native-' + key + '.sha256'), root,
             [p for p in directory.iterdir() if p.is_file()])
        result = audit_native(item, native, out)
        result.update(declared_version=project['github_tag'], pom_version=actual,
                      production_java_files=len(files), source_sha256=item['tree_sha256'])
        write(out, result)
        return result
    except Exception as error:
        result = {'sample': sample, 'key': key, 'eligible': False, 'reason': 'STATIC_EXECUTION_FAILURE',
                  'error_type': type(error).__name__, 'error': str(error)}
        write(out, result)
        return result


def screen(root, jobs):
    old = load(root / 'private/old-selection.json')
    used = {r['project']['github_username'].lower() + '/' + r['project']['github_repository_name'].lower() for r in old}
    groups = {}
    for row in old:
        exp = Path(row['reuse_experiment'])
        outcome = load(exp / 'runs' / row['key'] / 'outcome.json')
        result = audit_native(row, outcome['native'], root / 'private/old-native' / (row['cohort_key'] + '.json'))
        assert result['eligible'], 'An old case does not satisfy the requested CodeQL-gap condition.'
    # Small rounds avoid evaluating an entire CWE family unnecessarily.
    positions = {c: 0 for c in POOLS}
    while True:
        chosen = {c: [] for c in POOLS}
        metadata = {int(r['id']): r for r in csv.DictReader((BASE / 'dataset/metadata/project_info.csv').open(encoding='utf-8-sig'))}
        round_samples = []
        claimed = set(used)
        for c, pool in POOLS.items():
            for sample in pool[:positions[c]]:
                path = root / 'private/screening-v3' / ('pool_' + str(sample).zfill(4) + '.json')
                if path.exists() and load(path)['eligible']:
                    r = metadata[sample]
                    repo = r['github_username'].lower() + '/' + r['github_repository_name'].lower()
                    if repo not in claimed and len(chosen[c]) < NEW_COUNTS[c]:
                        chosen[c].append(sample)
                        claimed.add(repo)
            needed = NEW_COUNTS[c] - len(chosen[c])
            while needed and positions[c] < len(pool):
                sample = pool[positions[c]]
                positions[c] += 1
                r = metadata[sample]
                repo = r['github_username'].lower() + '/' + r['github_repository_name'].lower()
                if repo in claimed:
                    continue
                round_samples.append(sample)
                needed -= 1
        if all(len(chosen[c]) == NEW_COUNTS[c] for c in POOLS):
            groups = chosen
            break
        if not round_samples:
            raise ValueError('Not enough eligible diverse repositories; retain all screening results and stop.')
        write(root / 'screen-status.json', {'status': 'SCREENING', 'samples': round_samples,
                                           'qualified': chosen, 'model_requests': 0})
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            futures = {pool.submit(screen_one, root, sample): sample for sample in round_samples}
            for future in as_completed(futures):
                result = future.result()
                print(json.dumps({k: result.get(k) for k in ['sample', 'eligible', 'native_alerts', 'reason', 'error']}), flush=True)
    selected = []
    for c in POOLS:
        for sample in groups[c]:
            item = load(root / 'private/pool-items' / ('pool_' + str(sample).zfill(4) + '.json'))
            letter = chr(ord('G') + len(selected))
            selected.append({**item, 'key': 'case_' + letter.lower(), 'cohort_key': letter,
                             'reuse_static': str(root / 'screen/static' / item['key'])})
    write(root / 'experiment/private/selection.json', selected)
    manifest = root / 'detector-manifest.jsonl'
    with manifest.open('x') as stream:
        for item in selected:
            static = load(Path(item['reuse_static']) / 'receipt.json')
            stream.write(json.dumps({'project': item['key'], 'revision': item['project']['buggy_commit_id'],
                                     'source_path': item['source'], 'codeql_db_path': static['database']}) + '\n')
            journal = root / 'baseline-journals' / item['key'] / 'request-journal.jsonl'
            journal.parent.mkdir(parents=True)
            journal.write_text('')
    files = [p for p in (root / 'private').rglob('*.json')]
    files += [root / 'detector-manifest.jsonl', *root.glob('policy*.json')]
    seal(root / 'selection.sha256', root, files)
    write(root / 'screen-status.json', {'status': 'SELECTION_FROZEN', 'groups': groups,
                                       'new_count': len(selected), 'old_count': len(old), 'model_requests': 0})


def verify_inputs(root):
    from agentic_detection.r12_lab import verify, sha
    from agentic_detection.validate import tree_hash, check_database
    exp = root / 'experiment'
    verify(root / 'selection.sha256', root)
    verify(exp / 'code.sha256', exp)
    verify(FROZEN / 'code.sha256', FROZEN)
    verify(FROZEN / 'A1/frozen-diagnostic.sha256', FROZEN / 'A1')
    verify(EF / 'frozen-case_e.sha256', EF)
    verify(EF / 'frozen-case_f.sha256', EF)
    for item in load(exp / 'private/selection.json'):
        assert tree_hash(Path(item['source'])) == item['tree_sha256']
        d = Path(item['reuse_static'])
        static, native = load(d / 'receipt.json'), load(d / 'native-receipt.json')
        check_database(Path(static['database']), Path(item['source']))
        assert sha(Path(static['graph'])) == static['graph_sha256']
        assert sha(exp / 'code/codeql/work1_agent/RepositorySiteGraph.ql') == static['query_sha256']
        assert native['status'] == 'complete' and len(native['queries']) == 27
        assert sha(Path(native['report'])) == native['report_sha256']
        assert sha(d / 'native.sarif') == native['sarif_sha256']
        assert all(sha(Path(q['path'])) == q['sha256'] for q in native['queries'])


def detect_all(root, jobs):
    from agentic_detection.validate import detect
    verify_inputs(root)
    exp = root / 'experiment'
    selection = load(exp / 'private/selection.json')
    write(root / 'status.json', {'status': 'DETECTING_FIXED_EIGHT', 'selected': [r['key'] for r in selection]})
    def worker(item):
        adapter = root / 'a1-input-adapter.json'
        if adapter.exists():
            from agentic_detection.r12_lab import verify
            verify(root / 'a1-inputs.sha256', root)
            directory = load(adapter)['adapters'].get(item['key'])
            if directory:
                item = {**item, 'reuse_static': directory}
        result = detect(item, BASE, exp, CODEQL)
        job = exp / 'runs' / item['key']
        manifest = root / ('frozen-' + item['key'] + '.sha256')
        if not manifest.exists():
            seal(manifest, root, [f for f in job.rglob('*') if f.is_file() and f.suffix != '.lock'])
        return result
    outcomes = []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = {pool.submit(worker, item): item['key'] for item in selection}
        for future in as_completed(futures):
            result = future.result()
            outcomes.append({'key': result['key'], 'status': result['status'], 'error': result.get('error')})
            print(json.dumps(outcomes[-1]), flush=True)
    write(root / 'status.json', {'status': 'DETECTION_FROZEN', 'cases': outcomes,
                                'failures': sum(x['status'] != 'complete' for x in outcomes)})


def score(root):
    from agentic_detection.r12_lab import verify
    exp = root / 'experiment'
    assert load(root / 'status.json')['status'] == 'DETECTION_FROZEN'
    for item in load(exp / 'private/selection.json'):
        verify(root / ('frozen-' + item['key'] + '.sha256'), root)
    # This process imports labels only after all eight detection outputs are sealed.
    from agentic_detection.benchmark_track import audit, aggregate
    from agentic_detection.scorer_conformance import check
    result = audit(BASE, exp)
    write(exp / 'benchmark-results.json', result)
    write(exp / 'validation-results.json', result['cases'])
    conformance = check(BASE, [exp], PARENT / 'r12-benchmark-first/scorer-reference/evaluation_pipeline.py', root / 'scorer-final')
    assert conformance['all_equal']
    old = load(EF / 'four-case-results.json')['cases']
    rows = old + result['cases']
    write(root / 'twelve-case-results.json', {'scope': 'CODEQL_GAP_CONDITIONED_DEVELOPMENT_COHORT_NOT_FULL_BENCHMARK',
            'configuration': 'Frozen FastTrack A1; no A3.', 'aggregate': aggregate([r.get('metric', {'status': 'failed'}) for r in rows]),
            'new_eight_aggregate': result['aggregate'], 'cases': rows,
            'CWE_Aligned_Detected': sum(bool(r.get('target_cwe_metric', {}).get('recall')) for r in rows),
            'old_four_reused': True, 'scorer_checks': len(conformance['checks'])})
    for item in load(exp / 'private/selection.json'):
        verify(root / ('frozen-' + item['key'] + '.sha256'), root)
    write(root / 'status.json', {'status': 'COMPLETE', 'aggregate': aggregate([r.get('metric', {'status': 'failed'}) for r in rows]),
                                'automatic_refinement': False, 'full_120': False})


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', required=True, type=Path)
    p.add_argument('--stage', choices=['init', 'screen', 'detect', 'score'], required=True)
    p.add_argument('--jobs', type=int, choices=range(1, 5), default=4)
    args = p.parse_args()
    root = args.root.resolve()
    if not root.is_relative_to(PARENT / 'fasttrack-a1-12-20261110'):
        raise ValueError('Independent cohort directory required.')
    os.umask(0o077)
    if args.stage == 'init':
        initialize(root)
        return
    environment(root)
    if args.stage == 'screen': screen(root, args.jobs)
    elif args.stage == 'detect': detect_all(root, args.jobs)
    else: score(root)


if __name__ == '__main__':
    main()
