"""Fresh two-project library-policy run; private credentials stay in environment."""
from pathlib import Path
from datetime import datetime, timezone
import json
import os
import sqlite3
import subprocess
import sys
import traceback
import urllib.request

ROOT = Path('/home/dcj/java_vuln_work1/vecho-reproduction')
DRIVER = ROOT / 'experiments/library-repair-20261019'
PREVIOUS = ROOT / 'experiments/small-two-recovery-20261019'
WORK = ROOT / 'experiments/library-two-20261019'
STATE = {'samples': [32, 78], 'status': 'preparing', 'model_requests_started': False}


def write(path, value):
    temp = path.with_suffix(path.suffix + '.tmp')
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    temp.replace(path)


def save():
    STATE['updated_at'] = datetime.now(timezone.utc).isoformat()
    write(WORK / 'pilot-status.json', STATE)


def command(action, env, **options):
    STATE['active_command'] = action
    save()
    args = [sys.executable, '-u', '-m', 'reproduction.vecho_experiment', action,
            '--config', str(WORK / 'config.json')]
    if action == 'run':
        args.append('--execute')
    with (WORK / 'logs' / (action + '.log')).open('wb') as stream:
        result = subprocess.run(args, cwd=DRIVER, env=env, stdout=stream,
                                stderr=subprocess.STDOUT, **options)
    if result.returncode:
        raise RuntimeError(f'{action} exited {result.returncode}; inspect stage receipts')


def main():
    sys.path.insert(0, str(DRIVER))
    from dotenv import dotenv_values
    from reproduction.vecho_experiment.io import file_hash, tree_hash, lock
    ready = json.loads((DRIVER / 'READY.json').read_text())
    assert ready['version'] == '1a11a6b5ac7fe4a1086cec057e28877edb495ca4'
    with lock(PREVIOUS / 'run/campaign.lock'):
        old = json.loads((PREVIOUS / 'config.json').read_text())
        assert json.loads((PREVIOUS / 'run/summary.json').read_text())['all_workflows_complete']
        with sqlite3.connect(PREVIOUS / 'run/budget.sqlite') as db:
            count, micros = db.execute('SELECT COUNT(*),COALESCE(SUM(charged),0) FROM requests').fetchone()
            assert db.execute("SELECT COUNT(*) FROM requests WHERE state='reserved'").fetchone()[0] == 0
        key = dotenv_values(ROOT / 'vEcho/.env')['OPENLUX_API_KEY']
        req = urllib.request.Request('https://api.openlux.ai/api/usage/token/',
                                     headers={'Authorization': 'Bearer ' + key})
        with urllib.request.urlopen(req, timeout=30) as response:
            usage = json.load(response)['data']
        cfg = json.loads((DRIVER / 'release-config.json').read_text())
        cfg['workspace'] = str(WORK / 'run')
        cfg['budget'] = {
            'limit_usd': 15,
            'opening_spend_usd': max(old['budget']['opening_spend_usd'] + micros / 1e6,
                                     usage['total_used'] / 500000),
            'max_requests': old['budget']['max_requests'] - count,
        }
        assert cfg['budget']['opening_spend_usd'] < 15 and cfg['budget']['max_requests'] > 0
        assert usage['total_available'] > 0
        cfg['assumptions'] = [
            'User explicitly authorized rerunning ONLY samples 32 and 78 with repaired library-v1 policy.',
            'GPT-4.1 model family follows paper; exact relay snapshot and unpublished historical sampling are unverified.',
            'CodeQL 2.26.4 java-queries 1.11.9 security-extended, build-mode none; reuse immutable canonical reports.',
            'Coverity omission explicitly authorized; this is an ablation, not exact paper reproduction.',
            'Fresh scans, verdicts and per-project empty knowledge; no prior model stages reused.',
            'Original scan/tool/turn budgets retained; final-save judge adapter within 10-turn cap.',
            'Library-boundary and read-implementation proof policy enabled; unknowns are not positive findings.',
            'Location overlap is reported separately from strict tainted-path recall.',
            'Budget carries all previous conservative spend; original USD15 total cap and provider quotas unchanged.',
            'Frozen conservative prices use highest advertised enabled-group multiplier verified before launch.',
            'Provider token available balance is shared; changes are not isolated experimental billing.',
            'Maximum 703 additional physical model requests, retaining previous cumulative request cap.',
        ]
        assert cfg['samples'] == [32, 78] and cfg['analysis_policy'] == 'library-v1'
        proof = {
            'created_at': datetime.now(timezone.utc).isoformat(),
            'code_version': ready['version'],
            'prior_manifest_sha256': file_hash(PREVIOUS / 'run/experiment.json'),
            'prior_projects_sha256': tree_hash(PREVIOUS / 'run/projects'),
            'prior_summary_sha256': file_hash(PREVIOUS / 'run/summary.json'),
            'prior_requests': count, 'prior_cost_usd': micros / 1e6,
            'budget': cfg['budget'],
            'provider_token_used_before_usd': usage['total_used'] / 500000,
            'provider_token_available_before_usd': usage['total_available'] / 500000,
            'provider_quota_modified': False,
            'model_stage_reuse': False,
            'pricing_per_million': {k: {p: v[p] for p in ['input_usd_per_million', 'output_usd_per_million']}
                                    for k, v in cfg['models'].items()},
        }
        write(WORK / 'config.json', cfg)
        write(WORK / 'launch-provenance.json', proof)
    env = dict(os.environ, OPENLUX_API_KEY=key, PYTHONDONTWRITEBYTECODE='1',
               PATH='/usr/local/go/bin:' + os.environ['PATH'])
    command('prepare', env)
    command('preflight', env)
    STATE.update(status='model_workflow_running', model_requests_started=True)
    save()
    command('run', env)
    STATE.update(status='complete')
    STATE.pop('active_command', None)
    save()


if __name__ == '__main__':
    if (WORK / 'pilot-status.json').exists():
        raise SystemExit('Existing experiment: inspect it; never overwrite or start duplicate run')
    (WORK / 'logs').mkdir(parents=True, exist_ok=True)
    WORK.chmod(0o700)
    try:
        main()
    except Exception as exc:
        STATE.update(status='failed', error_type=type(exc).__name__)
        save()
        traceback.print_exc()
        raise SystemExit(1)
