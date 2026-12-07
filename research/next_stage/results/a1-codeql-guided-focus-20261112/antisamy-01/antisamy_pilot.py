"""One authorized historical A1 miss with the already-frozen Guided Focus method."""
import argparse
from copy import deepcopy
from pathlib import Path
import os

import experiment
from java_vuln_research.work1_agent.codeql_evidence import sha
from java_vuln_research.work1_agent.fasttrack_supplement import verify_seal, seal_files, write_json

ROOT = Path(__file__).resolve().parent
SAMPLE = 'pool_0081'


def freeze(guided, cohort):
    verify_seal(guided, 'SHA256SUMS')
    verify_seal(cohort, 'SHA256SUMS')
    runtime = experiment.load(guided/'runtime-files.json')
    for path, digest in runtime.items():
        if sha(ROOT/'runtime'/path) != digest:
            raise ValueError(f'Frozen Guided Focus runtime differs: {path}')
    for name in ('experiment.py', 'execute.py'):
        if sha(ROOT/name) != sha(guided/name):
            raise ValueError('The established Guided Focus implementation changed.')
    inputs = experiment.load(cohort/'codeql-evidence-manifest.json')
    parent_inputs = experiment.load(guided/'codeql-evidence-manifest.json')
    assert inputs['navigation_query']['sha256'] == parent_inputs['navigation_query']['sha256']
    item = inputs['projects'][SAMPLE]
    experiment.execute.check_static(item)
    write_json(ROOT/'codeql-evidence-manifest.json', {
        'navigation_query': inputs['navigation_query'], 'projects': {SAMPLE: item}})
    sample = next(s for s in experiment.load(cohort/'samples.json')['projects'] if s['pool_id'] == SAMPLE)
    sample = {k: v for k, v in sample.items() if k != 'cwe_id'}
    sample['split'] = 'historical_A1_miss_diagnostic'
    write_json(ROOT/'samples.json', {'projects': [sample]})
    (ROOT/'system-prompts.json').write_bytes((guided/'system-prompts.json').read_bytes())
    cfg = deepcopy(experiment.load(guided/'config.json'))
    cfg.update(parallelism=1, project_order=[SAMPLE], method_parent_config_sha256=sha(guided/'config.json'),
               selection='First original-cohort A1 miss in original order after excluding already-run J; outcome-selected diagnostic.',
               pilot_driver_sha256=sha(Path(__file__)))
    cfg['ceg_manifest']['sha256'] = sha(ROOT/'codeql-evidence-manifest.json')
    write_json(ROOT/'runtime-files.json', runtime)
    cfg['runtime_fingerprints']['sha256'] = sha(ROOT/'runtime-files.json')
    write_json(ROOT/'config.json', cfg)
    seal_files(ROOT, [ROOT/name for name in ('config.json', 'samples.json', 'runtime-files.json',
        'system-prompts.json', 'codeql-evidence-manifest.json', 'experiment.py', 'execute.py', 'antisamy_pilot.py')], 'SHA256SUMS')


def run(*, offline):
    verify_seal(ROOT, 'SHA256SUMS')
    experiment.ROOT = ROOT
    for path, expected in experiment.load(ROOT/'runtime-files.json').items():
        if sha(ROOT/'runtime'/path) != expected:
            raise ValueError('Frozen runtime changed before launch.')
    if not offline:
        receipt = experiment.load(ROOT/'offline-summary.json')
        assert receipt['checked'] == 1 and receipt['model_requests'] == 0
        from dotenv import dotenv_values
        key = os.environ.get('OPENLUX_API_KEY') or dotenv_values(ROOT.parents[2]/'vEcho/.env')['OPENLUX_API_KEY']
        os.environ['OPENLUX_API_KEY'] = key
    experiment.run(SAMPLE, offline=offline)
    directory = ROOT/('offline' if offline else 'runs')/SAMPLE
    verify_seal(directory, 'SHA256SUMS')
    finish = experiment.load(directory/'finished.json')
    if offline:
        assert finish['status'] == 'OFFLINE_CHECKED'
        write_json(ROOT/'offline-summary.json', {'checked': 1, 'model_requests': 0, 'runs': [finish]})
    else:
        write_json(ROOT/'batch-summary.json', {'runs': [finish], 'planned': 1, 'scoring': 'PENDING_OFFLINE'})
        seal_files(ROOT, [ROOT/'config.json', ROOT/'batch-summary.json'], 'batch.sha256')
    print(SAMPLE, finish['status'], flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('freeze', 'offline', 'start'))
    parser.add_argument('paths', nargs='*', type=Path)
    args = parser.parse_args()
    if args.mode == 'freeze':
        freeze(*args.paths)
    else:
        run(offline=args.mode == 'offline')
