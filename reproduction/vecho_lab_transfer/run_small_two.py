"""One authorized lab pilot: CodeQL + vEcho, IDs 32/78; Coverity omitted."""
from pathlib import Path
import csv
import hashlib
import json
import os
import subprocess
import sys
import traceback
import urllib.request
from datetime import datetime, timezone

ROOT = Path('/home/dcj/java_vuln_work1/vecho-reproduction')
WORK = ROOT / 'experiments/small-two-20261019'
DRIVER = ROOT / 'experiments/reconstruction-framework-20261019'
CLI = Path('/home/dcj/java_vuln_work1/experiment-output/tools/codeql-v2.26.4/codeql/codeql')
PACK = CLI.parent / 'qlpacks/codeql/java-queries/1.11.9'
STATE = {'samples': [32, 78], 'status': 'preparing', 'model_requests_started': False,
         'coverity': 'omitted_with_user_authorization', 'completed_static_inputs': []}


def save():
    STATE['updated_at'] = datetime.now(timezone.utc).isoformat()
    p = WORK / 'pilot-status.json.tmp'
    p.write_text(json.dumps(STATE, indent=2) + '\n'); p.replace(WORK / 'pilot-status.json')


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def public_get(route, key=None):
    req = urllib.request.Request('https://api.openlux.ai' + route,
                                 headers={'Authorization': 'Bearer ' + key} if key else {})
    with urllib.request.urlopen(req, timeout=30) as f:
        response = json.load(f)
    if not response.get('success', True): raise RuntimeError('Provider read-only check failed')
    return response


def run(args, log, env, cwd=DRIVER, timeout=1800):
    STATE['active_command'] = list(map(str, args)); save()
    with (WORK / 'logs' / log).open('wb') as f:
        subprocess.run(list(map(str, args)), cwd=cwd, env=env, stdout=f,
                       stderr=subprocess.STDOUT, check=True, timeout=timeout)


def main():
    for name in ['logs', 'home', 'cache', 'static', 'databases']:
        (WORK / name).mkdir(parents=True, exist_ok=True)
    WORK.chmod(0o700)
    env = dict(os.environ, HOME=str(WORK / 'home'), XDG_CACHE_HOME=str(WORK / 'cache'),
               PYTHONDONTWRITEBYTECODE='1', PATH='/usr/local/go/bin:' + os.environ['PATH'])
    from dotenv import dotenv_values
    key = dotenv_values(ROOT / 'vEcho/.env')['OPENLUX_API_KEY']
    env['OPENLUX_API_KEY'] = key
    pricing = public_get('/api/pricing')
    status = public_get('/api/status')['data']
    usage = public_get('/api/usage/token/', key)['data']
    unit = status['quota_per_unit']
    if unit != 500000 or usage['unlimited_quota']:
        raise RuntimeError('Unexpected provider quota scale or unlimited token; reconcile before execution')
    cfg = json.loads((DRIVER / 'reproduction/vecho_experiment/configs/reconstruction.json').read_text())
    cfg.update(profile='ablation', samples=[32, 78], artifact=str(DRIVER / 'upstream-clean'), workspace=str(WORK / 'run'))
    cfg['scanner']['concurrency'] = 1
    cfg['memory']['scope'] = 'project'
    cfg['static_sources'] = [{
        'tool': 'CodeQL', 'version': '2.26.4', 'queries': 'codeql/java-queries@1.11.9:java-security-extended',
        'format': 'canonical', 'path': 'static/sample_{id}/codeql.canonical.json',
        'source_root': '', 'required': True,
        'query_files': [str(PACK / 'codeql-suites/java-security-extended.qls'), str(PACK / 'qlpack.yml')]}]
    cfg['require_static'] = True
    cfg['budget'] = {'limit_usd': min(15, usage['total_granted'] / unit),
                     'opening_spend_usd': usage['total_used'] / unit, 'max_requests': 1000}
    selected = {}
    for role, m in cfg['models'].items():
        p = next(p for p in pricing['data'] if p['model_name'] == m['model'])
        if p['quota_type'] != 0: raise RuntimeError('Unexpected per-request provider pricing')
        group_bound = max(pricing['group_ratio'][g] for g in p['enable_groups'])
        m['input_usd_per_million'] = p['model_ratio'] * 2 * group_bound
        m['output_usd_per_million'] = m['input_usd_per_million'] * p['completion_ratio'] if role != 'embedding' else 0
        selected[role] = {'public_pricing_row': p, 'group_ratio_upper_bound': group_bound,
                          'basis': '500000 quota units/USD; conservative maximum across enabled groups; no cache discount'}
    cfg['assumptions'] += [
        'User authorized omission of Coverity for this two-project pilot; this is not the full paper input condition.',
        'Pre-existing CodeQL 2.26.4 and Java query pack 1.11.9 security-extended; no-build extraction. Historical versions unknown.',
        'Separate empty knowledge per project so one failed sample cannot prevent attempting the other.',
        'Concurrency one avoids exhausting simultaneous full-context budget reservations on this small pilot.',
        'Opening spend is provider cumulative usage of the existing experiment token; token quota and account quota are unchanged.',
        'Prices conservatively use highest advertised enabled-group multiplier; relay model snapshot identity remains unverified.']
    (WORK / 'config.json').write_text(json.dumps(cfg, indent=2) + '\n')
    proof = {'checked_at': datetime.now(timezone.utc).isoformat(), 'quota_per_usd': unit,
             'token_usage': {k: usage[k] for k in ['total_granted', 'total_used', 'total_available', 'unlimited_quota']},
             'budget': cfg['budget'], 'prices': selected, 'no_quota_changes': True}
    (WORK / 'pricing-and-budget.json').write_text(json.dumps(proof, indent=2) + '\n')
    save()
    sys.path.insert(0, str(DRIVER))
    from reproduction.vecho_experiment import inputs
    with (ROOT / 'dataset/metadata/project_info.csv').open() as f:
        rows = {int(x['id']): x for x in csv.DictReader(f)}
    for sample in [32, 78]:
        row = rows[sample]; source = ROOT / 'dataset/project-sources' / row['project_slug']
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip()
        if commit != row['buggy_commit_id'] or subprocess.check_output(['git', 'status', '--porcelain'], cwd=source, text=True).strip():
            raise RuntimeError('Sample checkout identity or cleanliness mismatch')
        db = WORK / 'databases' / f'sample_{sample}'; out = WORK / 'static' / f'sample_{sample}'
        out.mkdir(parents=True, exist_ok=True)
        run([CLI, 'database', 'create', db, '--language=java', '--build-mode=none',
             '--source-root=' + str(source), '--threads=4', '--ram=8192'], f'{sample}-codeql-create.log', env)
        report = out / 'codeql.sarif'
        run([CLI, 'database', 'analyze', db, PACK / 'codeql-suites/java-security-extended.qls',
             '--format=sarifv2.1.0', '--output=' + str(report), '--threads=4', '--ram=8192',
             '--sarif-add-snippets'], f'{sample}-codeql-analyze.log', env)
        findings = inputs.sarif(json.loads(report.read_text()), 'CodeQL', str(source))
        canonical = out / 'codeql.canonical.json'
        canonical.write_text(json.dumps({'vulnerabilities': findings}, indent=2) + '\n')
        provenance = {'sample': sample, 'source_commit': commit, 'source_root': str(source),
                      'version': '2.26.4', 'query_pack': 'codeql/java-queries@1.11.9',
                      'suite_sha256': sha(PACK / 'codeql-suites/java-security-extended.qls'),
                      'sarif_sha256': sha(report), 'canonical_sha256': sha(canonical),
                      'findings': len(findings), 'build_mode': 'none', 'historical_author_report': False}
        (out / 'provenance.json').write_text(json.dumps(provenance, indent=2) + '\n')
        STATE['completed_static_inputs'].append(provenance); save()
    run([sys.executable, '-m', 'reproduction.vecho_experiment', 'prepare', '--config', WORK / 'config.json'], 'runtime-prepare.log', env)
    run([sys.executable, '-m', 'reproduction.vecho_experiment', 'preflight', '--config', WORK / 'config.json'], 'preflight.json', env)
    STATE.update(status='model_workflow_running', model_requests_started=True); save()
    run([sys.executable, '-u', '-m', 'reproduction.vecho_experiment', 'run', '--config', WORK / 'config.json', '--execute'], 'run.log', env, timeout=None)
    STATE.update(status='complete'); STATE.pop('active_command', None); save()


if __name__ == '__main__':
    WORK.mkdir(parents=True, exist_ok=True)
    if (WORK / 'pilot-status.json').exists(): raise SystemExit('Existing pilot; inspect receipts and explicitly resume instead')
    try:
        main()
    except Exception as exc:
        STATE.update(status='failed', error_type=type(exc).__name__)
        save(); traceback.print_exc(); raise SystemExit(1)
