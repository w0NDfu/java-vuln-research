"""Lab-only preparation of two CodeQL reports. Never calls model APIs."""
from pathlib import Path
import csv
import hashlib
import json
import os
import shutil
import subprocess
import traceback
import urllib.request
import zipfile
from datetime import datetime, timezone

ROOT = Path('/home/dcj/java_vuln_work1/vecho-reproduction')
WORK = ROOT / 'experiments/paper-two-20261019'
FRAMEWORK = ROOT / 'experiments/reconstruction-framework-20261019'
VERSION = '2.27.2'
ARCHIVE_SHA = 'ac0a4ea06843577ed3a1f5af145756c3085ebfd42e59a5aff1b66489f29d16dc'
ENV = dict(os.environ, HOME=str(WORK / 'home'), XDG_CACHE_HOME=str(WORK / 'cache'))
STATE = {'samples': [1, 2], 'model_requests_started': False,
         'status': 'preparing_codeql', 'coverity': 'missing_tool_license_or_reports',
         'notes': ['Historical CodeQL/Coverity versions and query policies were not published.',
                   'CodeQL version, extended query suite and no-build extraction are declared reconstruction choices.',
                   'LLM execution must wait for BOTH static producers, actual pricing and reconciled remaining budget.'],
         'reports': []}


def save():
    STATE['updated_at'] = datetime.now(timezone.utc).isoformat()
    tmp = WORK / 'static-preparation.json.tmp'
    tmp.write_text(json.dumps(STATE, indent=2) + '\n')
    tmp.replace(WORK / 'static-preparation.json')


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def run(args, log, cwd=None):
    STATE['active_command'] = list(map(str, args)); save()
    with log.open('ab') as f:
        subprocess.run(list(map(str, args)), cwd=cwd, env=ENV,
                       stdout=f, stderr=subprocess.STDOUT, check=True)


def main():
    for directory in ['home', 'cache', 'tools', 'logs', 'static', 'databases']:
        (WORK / directory).mkdir(parents=True, exist_ok=True)
    save()
    cfg = json.loads((FRAMEWORK / 'reproduction/vecho_experiment/configs/reconstruction.json').read_text())
    cfg.update(samples=[1, 2], workspace=str(WORK / 'run'), artifact=str(FRAMEWORK / 'upstream-clean'))
    for spec, name in zip(cfg['static_sources'], ['codeql.sarif', 'coverity.json']):
        spec['path'] = 'static/sample_{id}/' + name
    cfg['assumptions'].append('Only IDs 1 and 2 authorized. Await both static reports before any model execution.')
    (WORK / 'config.json').write_text(json.dumps(cfg, indent=2) + '\n')
    archive = WORK / 'tools/codeql-linux64.zip'
    if not archive.exists():
        url = f'https://github.com/github/codeql-cli-binaries/releases/download/v{VERSION}/codeql-linux64.zip'
        STATE['download_url'] = url; save()
        with urllib.request.urlopen(url, timeout=60) as response, archive.with_suffix('.part').open('wb') as f:
            shutil.copyfileobj(response, f, length=1024 * 1024)
        archive.with_suffix('.part').replace(archive)
    if sha(archive) != ARCHIVE_SHA:
        raise RuntimeError('CodeQL release checksum mismatch')
    STATE['archive_sha256'] = ARCHIVE_SHA; save()
    binary = WORK / 'tools/codeql/codeql'
    if not binary.exists():
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                target = (WORK / 'tools' / info.filename).resolve()
                if not target.is_relative_to((WORK / 'tools').resolve()):
                    raise RuntimeError('Unsafe archive member')
                z.extract(info, WORK / 'tools')
                mode = info.external_attr >> 16
                if mode and not target.is_dir(): target.chmod(mode & 0o777)
    run([binary, 'version', '--format=json'], WORK / 'logs/codeql-version.json')
    query_root = WORK / 'tools/queries'
    if not query_root.exists():
        run(['git', 'clone', '--depth=1', '--branch', f'codeql-cli/v{VERSION}',
             'https://github.com/github/codeql.git', query_root], WORK / 'logs/query-download.log')
    STATE['query_commit'] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=query_root, text=True).strip()
    suite = query_root / 'java/ql/src/codeql-suites/java-security-extended.qls'
    STATE['query_suite'] = str(suite); STATE['query_suite_sha256'] = sha(suite); save()
    run([binary, 'pack', 'install', query_root / 'java/ql/src'], WORK / 'logs/pack-install.log')
    with (ROOT / 'dataset/metadata/project_info.csv').open() as f:
        rows = {int(r['id']): r for r in csv.DictReader(f)}
    for sample in [1, 2]:
        row = rows[sample]
        source = ROOT / 'dataset/project-sources' / row['project_slug']
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip()
        if commit != row['buggy_commit_id'] or subprocess.check_output(['git', 'status', '--porcelain'], cwd=source, text=True).strip():
            raise RuntimeError(f'Sample {sample} checkout identity/cleanliness mismatch')
        db = WORK / 'databases' / f'sample_{sample}'
        out = WORK / 'static' / f'sample_{sample}'
        out.mkdir(exist_ok=True)
        run([binary, 'database', 'create', db, '--language=java', '--build-mode=none',
             '--source-root=' + str(source), '--threads=4', '--ram=8192'], WORK / f'logs/sample_{sample}-extract.log')
        report = out / 'codeql.sarif'
        run([binary, 'database', 'analyze', db, suite, '--format=sarifv2.1.0',
             '--output=' + str(report), '--threads=4', '--ram=8192', '--sarif-add-snippets'], WORK / f'logs/sample_{sample}-analyze.log')
        data = json.loads(report.read_text())
        provenance = {'sample': sample, 'source_commit': commit, 'source_root': str(source),
                      'tool': 'CodeQL', 'version': VERSION, 'query_commit': STATE['query_commit'],
                      'suite': str(suite), 'suite_sha256': sha(suite), 'build_mode': 'none',
                      'report_sha256': sha(report),
                      'alerts': sum(len(r.get('results', [])) for r in data['runs']),
                      'historical_author_input': False}
        (out / 'codeql-provenance.json').write_text(json.dumps(provenance, indent=2) + '\n')
        STATE['reports'].append(provenance); save()
    STATE.pop('active_command', None)
    STATE['status'] = 'codeql_complete_waiting_for_coverity'
    save()


if __name__ == '__main__':
    WORK.mkdir(parents=True, exist_ok=True)
    try:
        main()
    except Exception as exc:
        STATE['status'] = 'codeql_preparation_failed'
        STATE['error'] = type(exc).__name__ + ': ' + str(exc)
        save()
        traceback.print_exc()
        raise SystemExit(1)
