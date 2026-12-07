"""Single entry point for the consolidated Java static-analysis development code."""
from __future__ import annotations

import argparse
import hashlib
import importlib
import importlib.metadata
import json
import os
from pathlib import Path
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
RUNTIME = ROOT / 'runtime'
sys.path[:0] = [str(RUNTIME / 'src'), str(RUNTIME)]


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def selfcheck():
    build = read(ROOT / '_build.json')
    for relative, expected in build['files'].items():
        if sha(ROOT / relative) != expected:
            raise ValueError('Installed code changed: ' + relative)
    for name in build['python_modules']:
        imported = importlib.import_module(name)
        if not Path(imported.__file__).resolve().is_relative_to(RUNTIME):
            raise ValueError('An unrelated Python installation shadowed the runtime')
    versions = {}
    for line in (ROOT / 'requirements.txt').read_text().splitlines():
        package, expected = line.split('==')
        versions[package] = importlib.metadata.version(package)
        if versions[package] != expected:
            raise ValueError(f'Dependency version differs: {package}; install requirements.txt')
    return {'status': 'CODE_IMPORTS_READY', 'modules': len(build['python_modules']),
            'dependencies': versions, 'model_requests': 0,
            'acceptance': read(ROOT / 'STATUS.json')['validation']}


def inputs(config):
    from java_vuln_research.work1_agent.open_world.codeql_adapter import tree_hash, database_core_hash
    from java_vuln_research.work1_agent.codeql.executor import CodeQLExecutor
    from java_vuln_research.work1_agent.open_world.repository_model import RepositoryProgramModel
    from java_vuln_research.work1_agent.open_world.dependency_contracts import DependencyContracts
    source = Path(config['source_root'])
    graph_file = Path(config['graph_file'])
    if sha(graph_file) != config['graph_sha256']:
        raise ValueError('Static graph identity changed')
    graph = read(graph_file)
    if tree_hash(source) != config['source_hash'] or graph['source_hash'] != config['source_hash']:
        raise ValueError('Source and graph refer to different revisions')
    databases = set()
    for row in graph['raw_codeql_facts'].values():
        provenance = row['provenance']
        if provenance['source_hash'] != config['source_hash']:
            raise ValueError('Stale static producer')
        for filename, expected in [
            (provenance['command'][3], provenance['query_hash']),
            (provenance['query_path'], provenance['query_template_hash']),
            (provenance['csv_path'], provenance['result_hash']),
        ]:
            if sha(filename) != expected:
                raise ValueError('Static query/export binding changed')
        if not Path(provenance['result_path']).is_file():
            raise ValueError('Missing static producer result')
        databases.add((provenance['database_path'], provenance['database_hash']))
    for database, expected in databases:
        if not CodeQLExecutor._database_ready(Path(database)) or database_core_hash(database) != expected:
            raise ValueError('Static database is incomplete or belongs to another revision')
    if database_core_hash(config['database_root']) != config['database_core_hash']:
        raise ValueError('Configured database identity changed')
    if sha(config['cpg_file']) != config['cpg_sha256']:
        raise ValueError('CPG identity changed')
    model = RepositoryProgramModel(source, graph, config['toolchain_binding'])
    if model.graph_hash != config['graph_hash']:
        raise ValueError('Normalized graph identity changed')
    model.authorized_producers = {'SOURCE', 'STATIC_RELATION'}
    model.counterexample_inventory = None
    model.static_conditional_enabled = True
    model.static_classify_enabled = True
    materials = Path(config['dependency_workspace'])
    from freeze_integrity import snapshot
    if snapshot(materials) != read(materials / 'OUTPUT_FREEZE.json')['files']:
        raise ValueError('Version-bound dependency materials changed')
    catalog = read(config['dependency_catalog'])
    model.static_dependency_contracts = DependencyContracts(materials, catalog, graph)
    model.static_dependency_receipt = {
        'catalog_sha256': sha(config['dependency_catalog']),
        'dependency_manifest_sha256': sha(materials / 'OUTPUT_FREEZE.json'),
        'origin_binding': catalog['origin_binding'],
        'maven_inventory_sha256': catalog.get('maven_inventory_sha256'),
    }
    return model, {'status': 'INPUTS_READY', 'static_receipts': len(graph['raw_codeql_facts']),
                   'source_verified': True, 'database_verified': True,
                   'dependency_materials_verified': True, 'model_requests': 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['selfcheck', 'preflight', 'initialize', 'run'])
    parser.add_argument('--config', type=Path, default=ROOT / 'config.p1.lab.json')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.command == 'selfcheck':
        print(json.dumps(selfcheck(), ensure_ascii=False))
        return 0
    status = read(ROOT / 'STATUS.json')
    if args.command == 'run' and (status['model_operation'] == 'BLOCKED_FOR_HUMAN_REVIEW'
                                  or status['validation'] != 'PASSED'):
        print(json.dumps({'status': 'NOT_STARTED', 'model_requests': 0,
                          'reason': 'Existing model-operation hold and incomplete validation remain unresolved.'}))
        return 3
    config = read(args.config)
    if config.get('tokenizer_cache'):
        os.environ['TIKTOKEN_CACHE_DIR'] = config['tokenizer_cache']
    model, checked = inputs(config)
    if args.command == 'preflight':
        print(json.dumps(checked))
        return 0
    if args.output is None:
        parser.error('--output is required and must be a new directory outside the code tree')
    output = args.output.resolve()
    if output.is_relative_to(ROOT) or output.is_relative_to(model.root):
        parser.error('Run outputs must be outside code and source-input directories')
    output.mkdir(parents=True, exist_ok=False)
    from java_vuln_research.work1_agent.open_world.standalone_common import save, driver_exit_code
    from java_vuln_research.work1_agent.open_world.standalone_transport import OpenWorldModelClient
    from java_vuln_research.work1_agent.open_world.behavior_controller import BehaviorFirstRunController
    from freeze_integrity import freeze_new_output
    limits = status['limits']
    save(output / 'INPUT_BINDING.json', {**config, 'version': status['version'],
                                       'limits': limits, 'mode': args.command})
    if args.command == 'initialize':
        def no_model(*unused):
            raise RuntimeError('Initialization does not call a model')
        client = OpenWorldModelClient(output, test_responder=no_model,
                                     max_requests=limits['requests'], max_tokens=limits['tokens'],
                                     max_seconds=limits['seconds'], model=status['model'])
        controller = BehaviorFirstRunController(model, output, client, provider=None,
                                                 core_path=RUNTIME / 'frozen-r12-benchmark.py')
        result = {'status': 'CONTROLLER_INITIALIZED_ONLY', 'model_requests': client.requests,
                  'behaviors': len(controller.store.state['objects']['behaviors']),
                  'detection_executed': False, 'acceptance': 'NOT_ESTABLISHED'}
        save(output / 'INITIALIZATION.json', result)
        print(json.dumps(result))
        return 0
    token = os.environ.get('OPENLUX_API_KEY')
    if not token:
        raise ValueError('OPENLUX_API_KEY is required in the process environment')
    client = OpenWorldModelClient(output, token=token, model=status['model'],
                                 max_requests=limits['requests'], max_tokens=limits['tokens'],
                                 max_seconds=limits['seconds'])
    client.source_hash = model.source_hash
    token = None
    started = time.monotonic()
    result = None
    error = None
    try:
        controller = BehaviorFirstRunController(model, output, client, provider=None,
                                                 core_path=RUNTIME / 'frozen-r12-benchmark.py')
        result = controller.run()
    except BaseException as exc:
        error = type(exc).__name__
        result = {'status': 'INCOMPLETE_ERROR', 'stop_reason': 'DRIVER_EXCEPTION', 'error_type': error}
    finally:
        client.token = None
        client.refresh_accounting()
        result = result or {'status': 'INTERRUPTED', 'stop_reason': 'INTERRUPTED'}
        result.update(physical_requests=client.actual_model_requests, reported_tokens=client.tokens,
                      held_token_reservations=client.token_holds, unsettled_requests=client.unsettled,
                      driver_seconds=time.monotonic() - started, model=status['model'], release_gate_passed=False)
        save(output / 'DRIVER_RESULT.json', result)
        freeze_new_output(output, output, metadata={'scope': 'BOUNDED_STATIC_DEVELOPMENT',
                                                   'stop_reason': result['stop_reason']})
    print(json.dumps(result))
    return driver_exit_code(result, error,
                            {'unsettled_requests': client.unsettled, 'held_reservations': client.token_holds},
                            freeze_valid=True)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError, ImportError) as exc:
        print(json.dumps({'status': 'ERROR', 'error_type': type(exc).__name__, 'message': str(exc)}), file=sys.stderr)
        raise SystemExit(2)
