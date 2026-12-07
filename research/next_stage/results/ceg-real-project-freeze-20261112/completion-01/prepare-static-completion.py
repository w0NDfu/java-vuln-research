"""Complete three static inputs on the lab host, using only the frozen CodeQL queries."""
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import time

from agentic_detection.validate import check_database, command, static_analysis, tree_hash, write
from vecho_experiment.inputs import sarif


LAB = Path('/home/dcj/java_vuln_work1')
BASE = LAB / 'vecho-reproduction'
OLD = BASE / 'agentic-path-builder-20261109/fasttrack-a1-12-20261110/run-01'
OUT = BASE / 'agentic-path-builder-20261109/ceg-real-project-freeze-20261112/static-completion-01'
CODEQL = LAB / 'experiment-output/tools/codeql-v2.26.4/codeql/codeql'
SCRIPT_ROOT = Path(__file__).resolve().parent


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def db_identity(db, *, include_cache=True):
    tables = db / 'db-java'
    digest = hashlib.sha256()
    for file in sorted(path for path in tables.rglob('*') if path.is_file()):
        relative = file.relative_to(tables).as_posix()
        if include_cache or not relative.startswith('default/cache/'):
            digest.update(relative.encode() + b'\0' + bytes.fromhex(sha(file)))
    return {'table_sha256': digest.hexdigest(), 'metadata_sha256': sha(db / 'codeql-database.yml'),
            'source_zip_sha256': sha(db / 'src.zip')}


def prepare(key, prior, queries, query_pack, *, work=OUT, verified_war=None):
    started = time.monotonic()
    directory = work / 'static' / key
    directory.mkdir(parents=True, exist_ok=False)
    database = directory / 'database'
    source = Path(prior['source_root'])
    expected_source_sha = prior['source_tree_sha256']
    assert tree_hash(source) == expected_source_sha
    if key == 'pool_0061':
        staged = work / 'sources' / key
        shutil.copytree(source, staged, symlinks=True)
        source = staged
        dependency_cache = work / 'dependency-cache' / key
        old_cache = (OUT / 'dependency-cache' / key if verified_war
                     else OLD / 'screen/static' / key / 'database/working/jars')
        shutil.copytree(old_cache, dependency_cache, symlinks=True,
                        ignore=shutil.ignore_patterns('*.tmp', '*.part', '*.lastUpdated'))
        if verified_war:
            expected = (verified_war.parent / 'jenkins-war-2.304.war.sha1').read_text().strip()
            with verified_war.open('rb') as stream:
                assert hashlib.file_digest(stream, 'sha1').hexdigest() == expected
            relative = Path('org/jenkins-ci/main/jenkins-war/2.304/jenkins-war-2.304.war')
            cached = dependency_cache / relative
            shutil.copyfile(verified_war, cached)
            cached.with_suffix('.war.sha1').write_text(expected)
            cached.with_name('_remote.repositories').write_text(f'{cached.name}>=\n')
            write(directory / 'dependency-recovery.json',
                  {'coordinate': 'org.jenkins-ci.main:jenkins-war:war:2.304',
                   'published_sha1': expected, 'sha256': sha(cached)})
        command([str(CODEQL), 'database', 'create', str(database), '--language=java', '--build-mode=none',
                 '--threads=2', '--ram=4096', f'--source-root={source}', '-O',
                 f'buildless_dependency_dir={dependency_cache}'], directory / 'database.log', timeout=1200)
        item = {'key': key, 'source': str(source), 'tree_sha256': expected_source_sha}
        static = static_analysis(item, work, CODEQL)
    else:
        graph = prior['codeql']
        old_database = Path(graph['database'])
        old_identity = db_identity(old_database)
        assert old_identity['table_sha256'] == graph['database_table_fingerprint']['tree_sha256']
        assert old_identity['metadata_sha256'] == graph['database_metadata']['sha256']
        assert old_identity['source_zip_sha256'] == graph['database_source_zip']['sha256']
        shutil.copytree(old_database, database)
        assert db_identity(database) == old_identity
        for name, field in [('graph.csv', 'graph_csv'), ('graph.bqrs', 'graph_bqrs')]:
            original = graph[field]
            shutil.copyfile(original['file'], directory / name)
            assert sha(directory / name) == original['sha256']
        previous_receipt = graph['query_execution_receipt']
        assert sha(Path(previous_receipt['file'])) == previous_receipt['sha256']
        static = json.loads(Path(previous_receipt['file']).read_text())
        static.update(graph=str(directory / 'graph.csv'), database=str(database),
                      original_graph_receipt=previous_receipt, original_database=str(old_database),
                      identical_database_before_native=old_identity)
        write(directory / 'receipt.json', static)
    check_database(database, source)
    assert tree_hash(source) == expected_source_sha
    before = db_identity(database, include_cache=False)
    raw = directory / 'native.sarif'
    command([str(CODEQL), 'database', 'analyze', str(database), *[row['path'] for row in queries],
             '--rerun', '--format=sarif-latest', f'--output={raw}', '--threads=2', '--ram=4096'],
            directory / 'native.log', timeout=1200)
    document = json.loads(raw.read_text())
    assert document['runs'] and all(
        inv.get('executionSuccessful', True)
        for run in document['runs'] for inv in run.get('invocations', []))
    findings = sarif(document, 'CodeQL', str(source))
    report = directory / 'native.canonical.json'
    write(report, {'vulnerabilities': findings})
    after = db_identity(database, include_cache=False)
    assert before == after and tree_hash(source) == expected_source_sha
    if key != 'pool_0061':
        assert db_identity(old_database) == old_identity
    write(directory / 'native-receipt.json',
          {'status': 'complete', 'alerts': len(findings), 'report': str(report), 'report_sha256': sha(report),
           'sarif': str(raw), 'sarif_sha256': sha(raw), 'source_tree_sha256': expected_source_sha,
           'database': str(database), 'database_extracted_identity_before': before,
           'database_extracted_identity_after': after, 'database_final_identity': db_identity(database),
           'query_pack': query_pack, 'queries': queries, 'forced_execution': True,
           'elapsed_seconds': round(time.monotonic() - started, 3)})
    return {'status': 'complete', 'source_root': str(source), 'source_tree_sha256': expected_source_sha,
            'graph_receipt': str(directory / 'receipt.json'), 'native_receipt': str(directory / 'native-receipt.json')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verified-war', type=Path)
    args = parser.parse_args()
    audit = json.loads((SCRIPT_ROOT / 'input-audit.json').read_text(encoding='utf-8-sig'))
    previous = audit['cases']
    native_inputs = [item['codeql'] for item in previous.values() if item['codeql']]
    references = [row['native_execution_receipt'] for row in native_inputs]
    native = [json.loads(Path(row['file']).read_text()) for row in references]
    queries = native[0]['queries']
    assert all(row['queries'] == queries for row in native)
    assert all(sha(Path(row['path'])) == row['sha256'] for row in queries)
    assert all(sha(Path(row['file'])) == row['sha256'] for row in references)
    work = OUT.with_name('static-completion-02') if args.verified_war else OUT
    work.mkdir(parents=True, exist_ok=False)
    shutil.copytree(OLD / 'screen/code/codeql', work / 'code/codeql')
    assert sha(work / 'code/codeql/work1_agent/RepositorySiteGraph.ql') == audit['navigation_query']['sha256']
    targets = ('pool_0061',) if args.verified_war else ('pool_0055', 'pool_0062', 'pool_0061')
    with ThreadPoolExecutor(max_workers=3) as workers:
        jobs = {key: workers.submit(prepare, key, previous[key], queries, native[0]['query_pack'],
                                   work=work, verified_war=args.verified_war)
                for key in targets}
        results = {}
        for key, job in jobs.items():
            try:
                results[key] = job.result()
            except Exception as error:
                results[key] = {'status': 'failed', 'error': str(error), 'type': type(error).__name__}
                print(key, type(error).__name__, str(error), flush=True)
            else:
                print(key, 'complete', flush=True)
            write(work / 'preparation-status.json', results)
    raise SystemExit(0 if all(row['status'] == 'complete' for row in results.values()) else 2)


if __name__ == '__main__':
    main()
