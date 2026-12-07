"""Read-only collector for the CEG roster. Run on the lab host with the published identity projection."""
import collections
import csv
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile


ROOT = Path('/home/dcj/java_vuln_work1/vecho-reproduction')
WORK = ROOT / 'agentic-path-builder-20261109'
OLD = WORK / 'fasttrack-a1-12-20261110/run-01'
ORIGINAL = dict(zip('CDEFGHIJKLMN', (55, 62, 81, 102, 30, 32, 64, 77, 87, 111, 114, 106)))
ADDITIONAL = (59, 61, 65, 68)
IDENTITY = ('project_slug', 'cwe_id', 'github_url', 'github_tag', 'buggy_commit_id')


def sha(file):
    with file.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def receipt(file):
    return {'file': str(file), 'sha256': sha(file), 'bytes': file.stat().st_size}


def read(file):
    return json.loads(file.read_text())


def compare_archive(data, root):
    digest = hashlib.sha256()
    expected = set()
    different = []
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in sorted(archive.getmembers(), key=lambda m: Path(m.name)):
            path = root / member.name
            if member.isfile():
                content = archive.extractfile(member).read()
            elif member.issym():
                if not path.is_symlink() or os.readlink(path) != member.linkname:
                    different.append(member.name)
                    continue
                if not path.is_file():
                    continue
                content = path.read_bytes()
            else:
                continue
            expected.add(member.name)
            digest.update(member.name.encode() + b'\0' + content)
            if not path.is_file() or path.read_bytes() != content:
                different.append(member.name)
    actual = {str(file.relative_to(root)) for file in root.rglob('*') if file.is_file()}
    return digest.hexdigest(), sorted(set(different) | (actual - expected))


def source_tree(root):
    digest = hashlib.sha256()
    files = sorted(file for file in root.rglob('*') if file.is_file())
    java = [file for file in files if file.suffix == '.java']
    for file in files:
        if not file.resolve().is_relative_to(root):
            raise ValueError('Source path escapes repository')
        digest.update(file.relative_to(root).as_posix().encode() + b'\0')
        with file.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(chunk)
    return digest.hexdigest(), len(java)


def database(path):
    meta = path / 'codeql-database.yml'
    tables = path / 'db-java'
    archive = path / 'src.zip'
    finalised = bool(re.search(r'^finalised: true$', meta.read_text(), re.M))
    result = {'path': str(path), 'metadata': receipt(meta), 'finalised': finalised,
              'source_archive_present': archive.is_file(), 'tables_present': tables.is_dir()}
    if not finalised:
        return result
    digest = hashlib.sha256()
    for file in sorted(file for file in tables.rglob('*') if file.is_file()):
        digest.update(file.relative_to(tables).as_posix().encode() + b'\0' + bytes.fromhex(sha(file)))
    result.update(table_fingerprint={'directory': str(tables), 'tree_sha256': digest.hexdigest()},
                  source_archive=receipt(archive))
    return result


def static(binding, source_sha):
    graph = Path(binding['static'].get('full_graph', binding['static']['graph']))
    report = Path(binding['native']['report'])
    graph_receipt = graph.with_name('receipt.json')
    native_receipt = report.with_name('native-receipt.json')
    sarif = report.with_name('native.sarif')
    g, n = read(graph_receipt), read(native_receipt)
    assert g['source_tree_sha256'] == n['source_tree_sha256'] == source_sha
    assert sha(graph) == g['graph_sha256'] and sha(report) == n['report_sha256']
    assert sha(sarif) == n['sarif_sha256'] and n['status'] == 'complete'
    native_db_receipt = report.with_name('receipt.json')
    native_db = Path(read(native_db_receipt)['database'])
    graph_db = Path(g['database'])
    db = database(graph_db)
    ndb = db if native_db == graph_db else database(native_db)
    assert db['finalised'] and ndb['finalised']
    with graph.open(newline='') as stream:
        graph_counts = dict(sorted(collections.Counter(row['kind'] for row in csv.DictReader(stream)).items()))
    native = read(sarif)
    results = [r for run in native['runs'] for r in run.get('results', [])]
    flows = [flow for r in results for flow in r.get('codeFlows', []) for flow in flow.get('threadFlows', [])
             if flow.get('locations')]
    queries = []
    for q in n['queries']:
        query = Path(q['path'])
        assert sha(query) == q['sha256']
        rule = re.search(r'^\s*\*\s*@id\s+(\S+)', query.read_text(), re.M)
        queries.append({**receipt(query), 'id': rule[1]})
    return {'database': str(graph_db), 'database_metadata': db['metadata'],
            'database_table_fingerprint': db['table_fingerprint'], 'database_source_zip': db['source_archive'],
            'database_finalised': True, 'native_database': ndb,
            'native_database_graph_receipt': receipt(native_db_receipt),
            'query_execution_receipt': receipt(graph_receipt), 'native_execution_receipt': receipt(native_receipt),
            'graph_csv': receipt(graph), 'graph_bqrs': receipt(graph.with_name('graph.bqrs')),
            'graph_counts': graph_counts, 'native_status': n['status'], 'native_queries': queries,
            'native_report': receipt(report), 'native_sarif': receipt(sarif),
            'native_path_results': sum(any(f.get('locations') for c in r.get('codeFlows', [])
                                           for f in c.get('threadFlows', [])) for r in results),
            'native_thread_flows': len(flows)}


def main(upstream):
    metadata = ROOT / 'dataset/metadata/project_info.csv'
    with metadata.open(newline='') as stream:
        rows = {int(row['id']): {key: row[key] for key in IDENTITY} for row in csv.DictReader(stream)}
    assert len(rows) == len(upstream) == 120
    identity_differences = sorted(idx for idx, row in rows.items()
                                  if row != {key: upstream[str(idx)][key] for key in IDENTITY})
    bindings = {row['case']: row for row in read(OLD / 'static-bindings.json')}
    native_receipts = collections.defaultdict(list)
    for file in sorted(ROOT.glob('*/**/native-receipt.json')):
        entry = read(file)
        if entry.get('status') == 'complete':
            native_receipts[entry.get('source_tree_sha256')].append(str(file))
    cases = {}
    for old_case, idx in itertools.chain(ORIGINAL.items(), ((None, i) for i in ADDITIONAL)):
        key = f'pool_{idx:04d}'
        published = upstream[str(idx)]
        assert rows[idx] == {k: published[k] for k in IDENTITY}, idx
        b = bindings[old_case] if old_case else None
        src = Path(b['source']) if b else OLD / 'sources' / key
        h, java = source_tree(src)
        entry = {'id': idx, 'old_case': old_case, 'pool_id': key, **published,
                 'source_root': str(src), 'source_tree_sha256': h, 'java_files': java}
        if b:
            assert h == b['source_sha256'], idx
        archive = OLD / 'private' / f'{key}.tar'
        if archive.is_file():
            data = archive.read_bytes()
            archive_commit = subprocess.check_output(['git', 'get-tar-commit-id'], input=data).decode().strip()
            entry['source_archive'] = receipt(archive)
        else:
            owner, name = published['github_url'].rstrip('/').rsplit('/', 2)[-2:]
            repository = ROOT / 'dataset/upstream-cache' / f'{owner}__{name}.git'
            archive_commit = published['buggy_commit_id']
            data = subprocess.check_output(['git', '-C', str(repository), 'archive', archive_commit])
        assert archive_commit == published['buggy_commit_id'], idx
        archive_sha, changed = compare_archive(data, src)
        entry['git_archive_source_sha256'] = archive_sha
        entry['archive_mismatches'] = changed
        entry['source_matches_buggy_commit'] = not changed and h == archive_sha
        if b:
            entry['codeql'] = static(b, h)
        else:
            pool_item = read(OLD / 'private/pool-items' / f'{key}.json')
            assert pool_item['tree_sha256'] == h
            db = OLD / 'screen/static' / key / 'database'
            entry.update(production_java_lines=pool_item['production_java_lines'],
                         historical_database=database(db), complete_native_receipts=native_receipts[h],
                         codeql=None)
        cases[key] = entry
    nav = receipt(OLD / 'screen/code/codeql/work1_agent/RepositorySiteGraph.ql')
    assert all(read(Path(x['codeql']['query_execution_receipt']['file']))['query_sha256'] == nav['sha256']
               for x in cases.values() if x['codeql'])
    print(json.dumps({'lab_project_info': receipt(metadata), 'lab_identity_differences': identity_differences,
                      'navigation_query': nav, 'cases': cases,
                      'a1': receipt(OLD / 'experiment/code/frozen-r12-benchmark.py'),
                      'iris': receipt(WORK / 'r12-benchmark-first/scorer-reference/evaluation_pipeline.py')},
                     ensure_ascii=True, sort_keys=True, indent=2))


if __name__ == '__main__':
    main(UPSTREAM)
