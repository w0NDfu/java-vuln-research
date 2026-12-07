"""Separate, auditable reliability variant; never edits first-pass evidence."""
from pathlib import Path
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import traceback
import urllib.request
from datetime import datetime, timezone

ROOT = Path('/home/dcj/java_vuln_work1/vecho-reproduction')
PREVIOUS = ROOT / 'experiments/small-two-20261019'
WORK = ROOT / 'experiments/small-two-recovery-20261019'
DRIVER = ROOT / 'experiments/reconstruction-framework-20261019'
STATE = {'samples': [32, 78], 'status': 'preparing_recovery', 'model_requests_started': False}


def save():
    STATE['updated_at'] = datetime.now(timezone.utc).isoformat()
    p = WORK / 'pilot-status.json.tmp'
    p.write_text(json.dumps(STATE, indent=2) + '\n'); p.replace(WORK / 'pilot-status.json')


def command(args, name, env):
    STATE['active_command'] = list(map(str, args)); save()
    with (WORK / 'logs' / name).open('wb') as f:
        subprocess.run(list(map(str, args)), cwd=DRIVER, env=env, stdout=f, stderr=subprocess.STDOUT, check=True)


def main():
    sys.path.insert(0, str(DRIVER))
    from dotenv import dotenv_values
    from reproduction.vecho_experiment.io import file_hash, tree_hash, lock
    assert json.loads((PREVIOUS / 'pilot-status.json').read_text())['status'] == 'failed'
    # Non-blocking OS lock confirms no old worker is still running.
    with lock(PREVIOUS / 'run/campaign.lock'):
        with sqlite3.connect(PREVIOUS / 'run/budget.sqlite') as db:
            old_count, old_micros = db.execute('SELECT COUNT(*),COALESCE(SUM(charged),0) FROM requests').fetchone()
            in_flight = db.execute("SELECT COUNT(*) FROM requests WHERE state='reserved'").fetchone()[0]
        if in_flight: raise RuntimeError('Old requests not yet settled')
        old = json.loads((PREVIOUS / 'config.json').read_text())
        manifest = json.loads((PREVIOUS / 'run/experiment.json').read_text())
        before = {'manifest_sha256': file_hash(PREVIOUS / 'run/experiment.json'),
                  'projects_sha256': tree_hash(PREVIOUS / 'run/projects'),
                  'request_count': old_count, 'charged_or_reserved_usd': old_micros / 1e6}
        (WORK / 'logs').mkdir(parents=True)
        cfg = json.loads(json.dumps(old))
        cfg['workspace'] = str(WORK / 'run')
        cfg['judge']['final_save_adapter'] = True
        key = dotenv_values(ROOT / 'vEcho/.env')['OPENLUX_API_KEY']
        req = urllib.request.Request('https://api.openlux.ai/api/usage/token/', headers={'Authorization': 'Bearer ' + key})
        with urllib.request.urlopen(req, timeout=30) as f:
            usage = json.load(f)['data']
        carried = old['budget']['opening_spend_usd'] + old_micros / 1e6
        cfg['budget'] = {'limit_usd': 15, 'opening_spend_usd': max(carried, usage['total_used'] / 500000),
                         'max_requests': old['budget']['max_requests'] - old_count}
        if cfg['budget']['opening_spend_usd'] >= 15 or usage['total_available'] <= 0:
            raise RuntimeError('No authorized/provider budget remaining')
        cfg['assumptions'] += [
            'Separate reliability variant after both native first-pass attempts finished. Original evidence remains unchanged.',
            'Final-turn save_result adapter enabled within original 10-turn judge cap; unknown permitted, no forced true verdict.',
            'Previously completed source/static/scan stages reused byte-for-byte; failed scan cases resumed from preserved checkpoints.',
            'Cumulative opening spend carries the maximum of prior conservative ledger total and current provider token usage.',
            'Budget uses previously authorized USD 15 cumulative ceiling; provider token/account quotas unchanged.']
        (WORK / 'config.json').write_text(json.dumps(cfg, indent=2) + '\n')
        shutil.copytree(PREVIOUS / 'static', WORK / 'static')
        reused = []
        for sample in [32, 78]:
            src = PREVIOUS / 'run/projects' / f'sample_{sample:04d}'
            dst = WORK / 'run/projects' / f'sample_{sample:04d}'
            for stage in ['snapshot', 'static-00', 'initial-scan']:
                source = src / 'stages' / stage
                target = dst / 'stages' / stage
                if source.exists():
                    shutil.copytree(source, target)
                    if tree_hash(source) != tree_hash(target): raise RuntimeError('Copied checkpoint mismatch')
                    reused.append({'sample': sample, 'stage': stage, 'tree_sha256': tree_hash(source),
                                   'status': json.loads((source / 'receipt.json').read_text())['status']})
        if before['projects_sha256'] != tree_hash(PREVIOUS / 'run/projects'):
            raise RuntimeError('Original evidence changed during reuse')
        proof = {'parent_experiment_identity': manifest['identity'], 'parent_evidence': before,
                 'reused': reused, 'budget': cfg['budget'],
                 'token_available_before': usage['total_available'] / 500000,
                 'provider_quota_modified': False, 'source_snapshots_remain_at_original_immutable_paths': True,
                 'judge_adapter': 'Explicit save_result on final permitted turn; 10-turn cap unchanged'}
        (WORK / 'recovery-provenance.json').write_text(json.dumps(proof, indent=2) + '\n')
    env = dict(os.environ, OPENLUX_API_KEY=key, PYTHONDONTWRITEBYTECODE='1', PATH='/usr/local/go/bin:' + os.environ['PATH'])
    save()
    command([sys.executable, '-m', 'reproduction.vecho_experiment', 'prepare', '--config', WORK / 'config.json'], 'runtime-prepare.log', env)
    command([sys.executable, '-m', 'reproduction.vecho_experiment', 'preflight', '--config', WORK / 'config.json'], 'preflight.json', env)
    STATE.update(status='model_workflow_running', model_requests_started=True); save()
    command([sys.executable, '-u', '-m', 'reproduction.vecho_experiment', 'run', '--config', WORK / 'config.json', '--execute', '--resume'], 'run.log', env)
    STATE.update(status='complete'); STATE.pop('active_command', None); save()


if __name__ == '__main__':
    WORK.mkdir(parents=True, exist_ok=True); WORK.chmod(0o700)
    if (WORK / 'pilot-status.json').exists(): raise SystemExit('Existing recovery; inspect state before resuming')
    try:
        main()
    except Exception as exc:
        STATE.update(status='failed', error_type=type(exc).__name__); save()
        traceback.print_exc(); raise SystemExit(1)
