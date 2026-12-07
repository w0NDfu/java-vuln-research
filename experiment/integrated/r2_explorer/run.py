"""Offline entry inspection for the independently preserved R2 Explorer branch."""
from __future__ import annotations

import argparse
import hashlib
import importlib
import importlib.metadata
import json
from pathlib import Path
import runpy
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT / 'runtime'
sys.path[:0] = [str(RUNTIME / 'src'), str(RUNTIME)]
ENTRY = 'java_vuln_research.work1_agent.r2_hecv_run'


def selfcheck():
    build = json.loads((ROOT / '_build.json').read_text(encoding='utf-8'))
    for relative, expected in build['files'].items():
        if hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() != expected:
            raise ValueError('Code changed: ' + relative)
    for name in build['python_modules']:
        module = importlib.import_module(name)
        if not Path(module.__file__).resolve().is_relative_to(RUNTIME):
            raise ValueError('Imported a different code directory: ' + name)
    for line in (ROOT / 'requirements.txt').read_text().splitlines():
        package, expected = line.split('==')
        if importlib.metadata.version(package) != expected:
            raise ValueError('Dependency version differs: ' + package)
    from java_vuln_research.work1_agent.fasttrack import baseline
    core = baseline(RUNTIME / 'frozen-r12-benchmark.py')
    if not callable(core.BenchmarkRun.explore):
        raise ValueError('Original Explorer core is unavailable')
    entry = importlib.import_module(ENTRY)
    if not callable(entry.build) or not callable(entry.run):
        raise ValueError('R2 entry is incomplete')
    return {'status': 'R2_IMPORTS_AND_CORE_READY', 'modules': len(build['python_modules']),
            'entry': str(Path(entry.__file__).resolve()), 'model_requests': 0,
            'end_to_end_acceptance': 'NOT_REVALIDATED'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['selfcheck', 'help'], nargs='?', default='selfcheck')
    args = parser.parse_args()
    if args.command == 'selfcheck':
        print(json.dumps(selfcheck(), ensure_ascii=False))
        return 0
    sys.argv = [ENTRY, '--help']
    runpy.run_module(ENTRY, run_name='__main__')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, ImportError) as exc:
        print(json.dumps({'status': 'ERROR', 'message': str(exc)}), file=sys.stderr)
        raise SystemExit(2)
