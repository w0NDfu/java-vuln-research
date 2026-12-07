"""Offline engineering and prospective plans. No model transport is constructed."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace

from .budget import REQUESTS, TOKENS, SharedBudget, JournaledProvider
from .project_mapping import build_project
from .project_mapping.graph import CWES
from .workers import CoveragePlan, FOCUS, DiscoveryWorker
from .fusion import fuse_v2
from .rescan import EvidenceRescan
from .runtime import freeze, tree_hash, write
from research.next_stage.expansion_agent.react import BUDGET, ENDPOINT, MODEL, json_bytes, sha
from research.next_stage.expansion_agent.tool_contract import TOOL_CONTRACTS
from java_vuln_research.work1_agent.fasttrack import R12_SHA256


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def jsonl(path):
    return [json.loads(line) for line in Path(path).read_bytes().splitlines()]


def offline_case(case, output):
    source, export = Path(case['source']), Path(case['graph'])
    if tree_hash(source) != case['source_sha256'] or sha(export.read_bytes()) != case['graph_sha256']:
        raise ValueError('Frozen source/export binding mismatch')
    native = load(case['native']) if case.get('native') else {}
    if case.get('native') and sha(Path(case['native']).read_bytes()) != case['native_sha256']:
        raise ValueError('Native report hash mismatch')
    packages = load(case['contracts'])['packages'] if case.get('contracts') else []
    output.mkdir()
    graph, symbols = build_project(source, export, native, contracts=packages)
    graph.write(output)
    summary = graph.summary()
    write(output/'mapping.json', summary)
    coverage = CoveragePlan(graph)
    # This is a coverage audit. No simulated worker actions or model decisions.
    coverage_audit = {}
    for cwe in CWES:
        groups = coverage.inventory(cwe)
        coverage_audit[cwe] = {'groups': len(groups), 'entry_count': sum(g['entries'] for g in groups),
                               'partitions': len({g['partition'] for g in groups}),
                               'origins': sorted({g['origin'] for g in groups})}
    provider = JournaledProvider(output, SharedBudget(), None, 'offline-budget-admission')
    worker_reserves = {}
    for cwe in CWES:
        worker = DiscoveryWorker(cwe, SimpleNamespace(shared_runner=SimpleNamespace(tool_limit=128, tool_calls=0)),
                                 None, graph, coverage, provider)
        worker_reserves[cwe] = len(provider.request_bytes(worker.system(), worker.context()))+4096+512
    if sum(worker_reserves.values()) > TOKENS['exploration']:
        raise ValueError('Initial four-worker admission does not fit the declared shared allocation')
    original = jsonl(Path(case['a1_output'])/'benchmark-candidates.jsonl') if case.get('a1_output') else []
    fusion = fuse_v2(original, [], [])
    assert fusion['candidates'] == original
    write(output/'fusion-offline.json', fusion)
    rescan = EvidenceRescan(graph)
    explored = set()
    if case.get('a1_output'):
        for proof in jsonl(Path(case['a1_output'])/'source-evidence.jsonl'):
            matches = symbols.at(proof['file'], proof['start_line'])
            if len(matches) == 1:
                explored.add(matches[0].entity_id)
    for candidate in original:
        normalized = deepcopy(candidate)
        facts = []
        for node in normalized['ordered_nodes']:
            matches = symbols.at(node['repository_relative_path'], node['start_line'])
            if len(matches) != 1:
                continue
            node['entity_id'] = matches[0].entity_id
            for ref in graph.method_edges[node['entity_id']]:
                edge = graph.edges[ref]
                location = edge['source_location']
                if (edge['relation_type'] == 'security_operation' and edge['status'] == 'SUPPORTED'
                        and location['line'] == node['start_line']):
                    facts.append({'status': 'CONFIRMED', 'kind': 'operation', 'fact': 'Source-anchored operation',
                                  'evidence_ids': [ref], 'source_hash': location['source_sha256'],
                                  'file': location['file'], 'line': location['line']})
        rescan.generate(normalized, 'UNCONFIRMED', facts, explored)
    tasks = list(rescan.generator.tasks.values())
    write(output/'rescan-offline.json', tasks)
    plan = {
        'status': 'PREPARED_ONLY', 'sample_key': case['key'], 'model': MODEL, 'endpoint': ENDPOINT,
        'source_tree_sha256': case['source_sha256'], 'graph_sha256': case['graph_sha256'],
        'query_sha256': case.get('query_sha256'), 'pinned_a1_sha256': R12_SHA256,
        'arms': {'A0': 'Frozen original FastTrack A1',
                 'A1': 'A0 with Project Semantic Mapping in Discovery context',
                 'A2': 'Budgeted A1 seed pass and four independent CWE workers',
                 'A3': 'A2 plus mechanism fusion with preserved A1 originals',
                 'A4': 'A3 plus evidence-driven rescan through the same workers',
                 'A5': 'A4 plus original A1 Verification'},
        'stage_request_caps': REQUESTS, 'stage_token_caps': TOKENS, 'shared_budget': BUDGET,
        'initial_four_worker_admission_reserves': worker_reserves,
        'worker_focus': FOCUS, 'coverage': coverage_audit,
        'control_budgets': {'A0_A1': 'Full 28 requests and 300000 tokens shared across original roles',
                            'A2_A5': 'A1 seed pass capped by mapping allocation; all four workers share exploration allocation'},
        'runtime_request_hashing': 'Each actual request is frozen and journaled before its one send',
        'tool_contracts_sha256': sha(json_bytes(TOOL_CONTRACTS)),
        'reference_scorer_sha256': '9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404',
        'authorized_requests': 0, 'new_model_requests': 0, 'new_model_tokens': 0,
        'experimental_detection_metrics': None,
        'fairness_unit': 'One project and one ablation arm share the full budget; worker contexts never get independent budgets',
        'preflight_gate': ['Verify code, source, finalized database, query/export and original A1/scorer hashes',
                          'Run HTTP controls then J/K/D/M under separately granted requests',
                          'Freeze every arm output before independent scoring'],
    }
    write(output/'model-plan.json', plan)
    metrics = {'key': case['key'], 'mode': 'OFFLINE_ENGINEERING_NOT_MODEL_DETECTION',
               'mapping': summary, 'worker_coverage': coverage_audit, 'a1_originals_preserved': len(original),
               'fusion_new_candidates': None, 'rescan_tasks_generated': len(tasks),
               'rescan_tasks_executed': 0, 'worker_model_turns': dict.fromkeys(CWES, 0),
               'new_model_requests': 0, 'new_model_tokens': 0, 'detection_metrics': None}
    write(output/'offline.json', metrics)
    freeze(output)
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    cases = load(args.cases)
    expected = {'key', 'source', 'source_sha256', 'graph', 'graph_sha256', 'native', 'native_sha256',
                'query_sha256', 'a1_output', 'contracts'}
    if len(cases) != 6 or any(set(case)-expected for case in cases):
        raise ValueError('Use six allowlisted engineering cases')
    args.output.mkdir(parents=True, exist_ok=False)
    SharedBudget()
    results = [offline_case(case, args.output/case['key']) for case in cases]
    write(args.output/'offline-results.json', results)
    freeze(args.output)
    print(json.dumps([{'key': r['key'], 'files': r['mapping']['files'], 'nodes': r['mapping']['nodes'],
                       'edge_count': sum(r['mapping']['edges'].values()),
                       'entry_count': sum(r['mapping']['entries'].values()),
                       'a1_preserved': r['a1_originals_preserved'], 'rescan': r['rescan_tasks_generated']} for r in results]))


if __name__ == '__main__':
    main()
