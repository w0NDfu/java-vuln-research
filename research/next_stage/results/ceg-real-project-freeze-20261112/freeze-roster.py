"""Lock the roster before joining any rows from fix_info.csv."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
PACKAGE = REPO / 'src/java_vuln_research'
sys.path.insert(0, str(REPO / 'src'))


def load(name):
    return json.loads((HERE / name).read_text(encoding='utf-8-sig'))


def save(name, value):
    data = json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n'
    (HERE / name).write_bytes(data.encode())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def artifact(name):
    return {'file': name, 'sha256': sha(HERE / name)}


def native_paths(case):
    return case['codeql']['native_path_results'] if case['codeql'] else None


def ready(case):
    return bool(case['source_matches_buggy_commit'] and case['codeql'])


def graph_rows(case):
    counts = case['codeql']['graph_counts']
    return counts.get('CODEQL_DIRECT_CALL', 0) + counts.get('CODEQL_LOCAL_FLOW', 0)


def freeze():
    audit, policy = load('input-audit.json'), load('selection-policy.json')
    cases = list(audit['cases'].values())
    original = [c for c in cases if c['id'] in policy['historical_case_ids']]
    contenders = [c for c in cases if c['id'] in policy['additional_cwe_078_ids_with_existing_staged_source']
                  and c['source_matches_buggy_commit']]
    assert len(original) == 12 and all(c['cwe_id'] == 'CWE-078' for c in contenders)
    contenders.sort(key=lambda c: (not ready(c), c['build']['status'] != 'success',
                                   c['production_java_lines'], c['id']))
    stratum = [c for c in original if c['cwe_id'] == 'CWE-094']
    stratum.sort(key=lambda c: (not ready(c), not bool(native_paths(c)), -graph_rows(c), c['id']))
    removed, added = stratum[-1], contenders[0]
    selected = sorted([c for c in original if c is not removed] + [added],
                      key=lambda c: (c['cwe_id'], c['id']))
    assert all(c['source_matches_buggy_commit'] for c in selected)
    assert Counter(c['cwe_id'] for c in selected) == policy['quota']
    assert len({c['github_url'] for c in selected}) == len(selected)
    roster = {'policy': artifact('selection-policy.json'), 'dataset': policy['release'],
              'added_pool_id': added['pool_id'], 'removed_pool_id': removed['pool_id'],
              'addition_rank': [c['pool_id'] for c in contenders], 'cwe_094_rank': [c['pool_id'] for c in stratum],
              'projects': [{k: c[k] for k in ('id', 'old_case', 'pool_id', 'project_slug', 'github_url',
                                              'github_tag', 'buggy_commit_id', 'source_tree_sha256',
                                              'cwe_id', 'java_files', 'build')}
                           | {'native_path_results': native_paths(c)} for c in selected]}
    save('samples.json', roster)
    (HERE / 'selection.sha256').write_bytes(
        ''.join(f"{sha(HERE / f)}  {f}\n" for f in ('selection-policy.json', 'samples.json')).encode())
    detector = {}
    evidence = {}
    fields = ('database', 'database_finalised', 'database_metadata', 'database_source_zip',
              'database_table_fingerprint', 'query_execution_receipt', 'native_execution_receipt',
              'graph_csv', 'native_report', 'native_sarif', 'native_queries', 'native_status')
    for c in selected:
        source = {k: c[k] for k in ('source_root', 'source_tree_sha256')}
        if c['codeql']:
            e = c['codeql']
            evidence[c['pool_id']] = {**source, **{k: e[k] for k in fields}}
            detector[c['pool_id']] = {**source, 'database': e['database'], 'graph': e['graph_csv'],
                                      'native_report': e['native_report'], 'native_sarif': e['native_sarif']}
        else:
            detector[c['pool_id']] = {**source, 'status': 'BLOCKED_MISSING_FINALIZED_CODEQL'}
    save('detector-inputs.json', {'projects': detector})
    save('codeql-evidence-manifest.json', {'navigation_query': audit['navigation_query'], 'projects': evidence})

    # Extract only the existing literal prompt suffixes. This stage does not import runner or transport code.
    import ast
    tree = ast.parse((PACKAGE / 'work1_agent/a1_resource_evidence.py').read_text(encoding='utf-8'))
    suffixes = {n.targets[0].id: ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                and isinstance(n.targets[0], ast.Name) and n.targets[0].id.endswith('_ADDENDUM')}
    original_prompts = load('a1-prompt-source.json')
    save('system-prompts.json', {**original_prompts,
                                'reasoning': original_prompts['reasoning'] + suffixes['REASONING_ADDENDUM'],
                                'verification': original_prompts['verification'] + suffixes['VERIFICATION_ADDENDUM']})
    files = sorted(PACKAGE.rglob('*.py'))
    scorer_adapter = REPO / 'reproduction/agentic_detection/scorer_conformance.py'
    runtime = {p.relative_to(REPO).as_posix(): sha(p) for p in [*files, scorer_adapter]}
    save('runtime-files.json', runtime)
    budget = {'model_requests': 28, 'token_limit': 300000, 'tools': 128, 'run_seconds': 1200,
              'completion_tokens_per_request': 4096}
    shared = {
        'strategy': 'A1', 'model': 'gpt-6.1-sol', 'json_mode': True,
        'endpoint': 'https://api.openlux.ai/v1/chat/completions',
        'transport': {'read_seconds': 180, 'connect_seconds': 15, 'write_seconds': 30,
                      'pool_seconds': 15, 'sdk_retries': 0, 'scheduler_retries': 0},
        'resource_budget_per_arm': budget,
        'max_candidates': None, 'max_candidates_per_cwe': None, 'verification_batch_size': 4,
        'automatic_resource_collection': False,
        'a1': audit['a1'], 'iris': audit['iris'], 'system_prompts': artifact('system-prompts.json'),
        'runtime_fingerprints': artifact('runtime-files.json'),
        'detector_inputs': artifact('detector-inputs.json'),
        'ceg_manifest': artifact('codeql-evidence-manifest.json'),
        'a1_runner': {'max_focus': 12, 'calls_per_focus': 2, 'inventory_size': 360, 'light_review': True,
                      'clip_source_windows': True, 'safe_read_repair': False},
        'adapter_install_order': ['fasttrack.build_runner', 'candidate_capacity.install',
                                  'a1_resource_evidence.install(automatic=False)', 'a1_ceg.install_ceg'],
        'ceg': {'max_facts': 8, 'max_fact_json_bytes': 12000, 'max_native_path_points': 8,
                'priorities': ['native path', 'direct call', 'declared call or possible dispatch',
                               'local value flow', 'same-field write/read', 'CFG successor'],
                'reference_validation': 'Exact active fact ID, type, artifact SHA-256 and both endpoints',
                'no_fact_exposure': 'Retain in main result; report separately from actual exposure'},
        'label_access': 'Separate scorer process only after all detection outputs are sealed',
        'output_isolation': 'Independent working directory, state, request ledger and candidate archive for each arm'
    }
    save('pair-config.json', {'arms': {'A': {**shared, 'ceg_enabled': False},
                                      'B': {**shared, 'ceg_enabled': True}},
                             'manifest': artifact('samples.json'),
                             'ready_for_launch': False})


def fix_identity(file):
    locked = (HERE / 'selection.sha256').read_text().splitlines()
    assert len(locked) == 2
    for line in locked:
        expected, name = line.split('  ')
        assert sha(HERE / name) == expected
    assert sha(file) == 'ae61bcafba7ceeec826c8a42ab887be69f6d319e588a5504f04c322ef297f26f'
    selected = {c['project_slug'] for c in load('samples.json')['projects']}
    with file.open(encoding='utf-8-sig', newline='') as stream:
        known = {row['project_slug'] for row in csv.DictReader(stream)}
    assert selected <= known
    project = HERE / 'project_info.csv'
    build = HERE / 'build_info.csv'
    original_release = load('selection-policy.json')['release']
    save('dataset-receipt.json', {
        'release': original_release, 'project_rows': 120, 'build_rows': 120,
        'original_distribution': {'CWE-022': 55, 'CWE-078': 13, 'CWE-079': 31, 'CWE-094': 21},
        'sha256': {p.name: sha(p) for p in (project, build, file)},
        'lab_project_info': load('input-audit.json')['lab_project_info'],
        'lab_projection_different_ids': load('input-audit.json')['lab_identity_differences'],
        'selected_build_identity_coverage': 12, 'selected_fix_slug_coverage': 12,
        'fix_info_access': 'Only project_slug membership, after checksum verification of locked policy and roster',
        'selection_lock': artifact('selection.sha256')
    })


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fix-info', type=Path)
    args = parser.parse_args()
    if args.fix_info is None:
        freeze()
    else:
        fix_identity(args.fix_info)
