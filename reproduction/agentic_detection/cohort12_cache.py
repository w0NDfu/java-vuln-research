"""Reuse a verified source/database by copying the database before new queries."""
import argparse
import json
from pathlib import Path
import shutil
import sys


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--root', type=Path, required=True)
    p.add_argument('--previous', type=Path, required=True)
    p.add_argument('--key', required=True)
    args = p.parse_args()
    root, previous = args.root.resolve(), args.previous.resolve()
    code = root / 'experiment/code'
    sys.path[:0] = [str(code / 'src'), str(code / 'reproduction')]
    from agentic_detection.validate import check_database, tree_hash, static_analysis, command, write
    from agentic_detection.r12_lab import sha
    from vecho_experiment.inputs import sarif
    old = next(r for r in json.loads((previous / 'private/selection.json').read_text()) if r['key'] == args.key)
    original = previous / 'static' / args.key
    receipt = json.loads((original / 'receipt.json').read_text())
    native = json.loads((original / 'native-receipt.json').read_text())
    assert tree_hash(Path(old['source'])) == old['tree_sha256'] == receipt['source_tree_sha256']
    check_database(original / 'database', Path(old['source']))
    assert native['status'] == 'complete' and len(native['queries']) == 27
    assert all(sha(Path(q['path'])) == q['sha256'] for q in native['queries'])
    before = tree_hash(original / 'database')
    key = 'pool_' + str(old['sample']).zfill(4)
    item = {**old, 'key': key, 'split': 'development_codeql_gap', 'source_cache_reused': True}
    files = [f for f in Path(old['source']).rglob('*.java') if '/src/main/java/' in '/' + f.relative_to(old['source']).as_posix()]
    item.update(production_java_files=len(files), production_java_lines=sum(len(f.read_text().splitlines()) for f in files))
    directory = root / 'screen/static' / key
    directory.mkdir(parents=True, exist_ok=False)
    shutil.copytree(original / 'database', directory / 'database')
    codeql = Path('/home/dcj/java_vuln_work1/experiment-output/tools/codeql-v2.26.4/codeql/codeql')
    static_analysis(item, root / 'screen', codeql)
    raw = directory / 'native.sarif'
    command([str(codeql), 'database', 'analyze', str(directory / 'database'),
             *[q['path'] for q in native['queries']], '--rerun', '--format=sarif-latest',
             '--output=' + str(raw), '--threads=2', '--ram=4096'], directory / 'native.log', timeout=1200)
    report = directory / 'native.canonical.json'
    records = sarif(json.loads(raw.read_text()), 'CodeQL', item['source'])
    write(report, {'vulnerabilities': records})
    data = {**native, 'status': 'complete', 'alerts': len(records), 'report': str(report),
            'report_sha256': sha(report), 'sarif': str(raw), 'sarif_sha256': sha(raw),
            'source_tree_sha256': item['tree_sha256'], 'force_rerun': True,
            'database': str(directory / 'database'), 'original_database': str(original / 'database'),
            'original_database_before_sha256': before, 'original_database_after_sha256': tree_hash(original / 'database')}
    assert data['original_database_after_sha256'] == before
    write(directory / 'native-receipt.json', data)
    write(root / 'private/pool-items' / (key + '.json'), item)
    write(root / 'private/screening' / (key + '.json'), {'sample': old['sample'], 'key': key,
          'eligible': False, 'reason': 'REQUIRES_CURATOR_AUDIT_OF_FROZEN_NEW_QUERY_OUTPUT',
          'source_sha256': item['tree_sha256'], 'production_java_files': len(files),
          'declared_version': old['project']['github_tag'], 'pom_version': old['project']['github_tag']})
    manifest = root / ('native-' + key + '.sha256')
    manifest.write_text(''.join(sha(f) + '  ' + f.relative_to(root).as_posix() + '\n'
                                for f in sorted(directory.iterdir()) if f.is_file()))
    print(json.dumps({'sample': old['sample'], 'alerts': len(records), 'force_rerun': True,
                      'original_database_unchanged': True}), flush=True)


if __name__ == '__main__':
    main()
