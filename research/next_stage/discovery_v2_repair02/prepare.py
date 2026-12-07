"""Six-case offline preparation. This module never constructs a network transport."""
import argparse
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import shutil
from types import SimpleNamespace

from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.fasttrack import R12_SHA256, baseline
from java_vuln_research.work1_agent.harness import ModelTurn
from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
from research.next_stage.discovery_v2.project_mapping import build_project
from research.next_stage.discovery_v2.project_mapping.graph import CWES
from research.next_stage.discovery_v2.fusion import fuse_v2
from research.next_stage.discovery_v2.runtime import DiscoveryConfig, freeze, tree_hash, write
from research.next_stage.expansion_agent.react import MODEL, BUDGET, ENDPOINT, json_bytes, sha
from research.next_stage.expansion_agent.tool_contract import TOOL_CONTRACTS

from .budget import JournaledProvider, SharedBudget, REQUESTS, TOKENS
from .integrity import FrozenInputs, IntegrityFailure
from .runtime import build_control, run
from .workers import CoveragePlan, RepairWorker, MappedExplorer
from .tests.test_repair02 import Double, action, workers_for


def load(path):
    return json.loads(Path(path).read_bytes())


def file_hash(path):
    return sha(Path(path).read_bytes()) if path is not None else None


class CaptureFirstRequest(RuntimeError):
    pass


def tamper_checks(case, output, semantic_path):
    """Mutate isolated copies of actual case files. Keep historical inputs read-only."""
    directory = output/'integrity-tests'
    directory.mkdir()
    copied = directory/'source-copy'
    shutil.copytree(case['source'], copied)
    export = directory/'graph-copy.csv'
    shutil.copyfile(case['graph'], export)
    semantic = directory/'semantic-copy.jsonl'
    shutil.copyfile(semantic_path, semantic)
    expected = {'source': case['source_sha256'], 'static_graph': case['graph_sha256'],
                'semantic_graph': file_hash(semantic_path)}
    reports = []
    for target, kind in [('source', 'SOURCE_HASH_MISMATCH'), ('static_graph', 'STATIC_GRAPH_MISMATCH'),
                         ('semantic_graph', 'STATIC_GRAPH_MISMATCH'), ('candidate', 'EVIDENCE_PROVENANCE_INVALID')]:
        guard = FrozenInputs(copied, export, None, expected)
        guard.bind_semantic_graph(semantic, expected['semantic_graph'])
        before = guard.check()
        path = {'source': next(copied.rglob('*.java')), 'static_graph': export, 'semantic_graph': semantic}.get(target)
        raw = path.read_bytes() if path else None
        try:
            if path:
                path.write_bytes(raw+b'\n /* offline tamper */')
                guard.check()
            else:
                guard.check_candidate({'candidate': {'steps': [
                    {'evidence_id': 'forged-case-evidence', 'method_id': 'unknown'}]}}, set(), {})
            raise AssertionError('Integrity failure was not raised')
        except IntegrityFailure as failure:
            assert failure.kind == kind
            after = guard.snapshot()
            try:
                guard.check()
                raise AssertionError('Aborted integrity gate was reused')
            except IntegrityFailure as repeated:
                assert repeated is failure
            reports.append({'target': target, 'before': before, 'after': after, **failure.record(),
                            'sticky_abort_verified': True, 'network_requests': 0})
        finally:
            if path:
                path.write_bytes(raw)
    assert tree_hash(copied) == case['source_sha256']
    write(directory/'integrity-stop-tests.json', reports)
    return reports


def static_proof(case, output, pinned):
    source, export = Path(case['source']), Path(case['graph'])
    native = Path(case['native']) if case['native'] else None
    expected = {'source': case['source_sha256'], 'static_graph': case['graph_sha256'],
                'static_report': case['native_sha256']}
    guard = FrozenInputs(source, export, native, expected)
    guard.check()
    historical = load(Path(case['a1_output'])/'run.json') if case['a1_output'] else None
    if historical:
        assert historical['static_report_sha256'] == expected['static_report']
        assert historical['codeql_graph']['sha256'] == expected['static_graph']
    upstream = {}
    if native:
        receipt = load(native.with_name('native-receipt.json'))
        sarif = native.with_name('native.sarif')
        assert file_hash(sarif) == receipt['sarif_sha256']
        assert file_hash(native) == receipt['report_sha256']
        assert receipt['source_tree_sha256'] == expected['source']
        query_receipt = load(export.with_name('receipt.json'))
        assert query_receipt['source_tree_sha256'] == expected['source']
        assert query_receipt['graph_sha256'] == expected['static_graph']
        assert query_receipt['query_sha256'] == case['query_sha256']
        database = Path(query_receipt['database'])
        assert (database/'codeql-database.yml').is_file()
        metadata = (database/'codeql-database.yml').read_text()
        assert 'finalised: true' in metadata
        upstream = {p.name: file_hash(p) for p in (native.with_name('native-receipt.json'), sarif,
                    export.with_name('receipt.json'), export.with_name('graph.bqrs'))}
        upstream['query_sha256'] = case['query_sha256']
    arms, contexts = {}, {}
    for arm in ('A0', 'A5'):
        directory = output/arm
        directory.mkdir()
        captured = []
        def capture(context):
            captured.append(context)
            raise CaptureFirstRequest()
        runner = build_control(source, directory, AgentTeam(capture, capture, capture), pinned, export, native,
                               SharedBudget(), {'stage': 'mapping'}, arm=arm)
        try:
            runner.run()
        except CaptureFirstRequest:
            pass
        finally:
            runner.trace.close()
        arms[arm] = {'static_graph': runner.retrieval.graph.sha256,
                     'static_report': runner.retrieval.static_sha256, 'upstream': upstream}
        contexts[arm] = {'context': captured[0], 'legacy_for_ast': runner.legacy_for_ast}
    assert arms['A0'] == arms['A5']
    guard.check()
    return {'case': case['key'], 'same_static_inputs': True, 'historical_A1_matched': historical is not None,
            'A0': arms['A0'], 'A5': arms['A5'],
            'fixed_process_fixture': native is None, 'source': expected['source']}, contexts


def prepare_case(case, root, pinned, old_offline, budget_config):
    output = root/case['key']
    output.mkdir()
    proof, contexts = static_proof(case, output, pinned)
    source, export = Path(case['source']), Path(case['graph'])
    native = load(case['native']) if case['native'] else {}
    contracts = load(case['contracts'])['packages'] if case['contracts'] else []
    graph, symbols = build_project(source, export, native, contracts=contracts)
    semantic = output/'mapping'
    semantic.mkdir()
    graph.write(semantic)
    semantic_hash = file_hash(semantic/'semantic-graph.jsonl')
    assert semantic_hash == file_hash(old_offline/case['key']/'semantic-graph.jsonl')
    expected = {'source': case['source_sha256'], 'static_graph': case['graph_sha256'],
                'static_report': case['native_sha256'], 'semantic_graph': semantic_hash}
    integrity_tests = tamper_checks(case, output, semantic/'semantic-graph.jsonl')
    coverage = CoveragePlan(graph)
    provider = JournaledProvider(output, SharedBudget(**budget_config), None, 'offline-admission')
    requests = output/'prepared-requests'
    requests.mkdir()
    reservations = {}
    for cwe in CWES:
        worker = RepairWorker(cwe, SimpleNamespace(shared_runner=SimpleNamespace(tool_limit=128, tool_calls=0)),
                              None, graph, coverage, provider, integrity=None)
        body = provider.request_bytes(worker.system(), worker.context())
        path = requests/(cwe+'.request.json')
        path.write_bytes(body)
        reservations[cwe] = {'body_bytes': len(body), 'request_sha256': sha(body),
                             'reserved_tokens': provider.reserve_bytes(body)}
    held = {cwe: row['reserved_tokens'] for cwe, row in reservations.items()}
    budget = SharedBudget(**budget_config)
    budget.hold_worker_starts(held)
    initial_admission = []
    for cwe, reserve in held.items():
        budget.admission('exploration', reserve, cwe)
        # Worst-case simulation settles the full conservative reservation, never actual model usage.
        budget.settle('exploration', reserve, {'total_tokens': reserve}, cwe)
        initial_admission.append({'worker': cwe, 'reserve': reserve, 'budget': budget.snapshot()})

    # Run the actual scheduler on real source inventory, with explicit local response doubles.
    repeat_dir = output/'repeat-test'
    repeat, repeat_provider, _ = workers_for((source, export), repeat_dir, lambda _: action(), (CWES[0],),
                                            budget=SharedBudget(**budget_config))
    from .workers import run_workers
    repeated = run_workers(repeat, repeat_provider.budget, 'exploration')
    assert len(repeated) == len(repeat_provider.transport.calls) == 3
    assert [row['actual_tool_executions'] for row in repeated] == [1, 0, 0]
    assert repeat[0].stop_reason == 'STOPPED_NO_INFORMATION_GAIN'
    run_workers(repeat, repeat_provider.budget, 'rescan')
    assert len(repeat_provider.transport.calls) == 3
    write(output/'repeat-stop.json', repeated)

    a1 = baseline(pinned)
    first_requests = {}
    for arm in ('A0', 'A5'):
        context = contexts[arm]['context']
        if arm == 'A5':
            entries = [entry for cwe in CWES for entry in coverage.offer(cwe, 0, limit=4)]
            legacy = contexts[arm]['legacy_for_ast']
            entries = [{**entry, 'method_id': legacy.get(entry['method_id'], entry['method_id'])} for entry in entries]
            context = {**context, 'project_semantics': graph.summary(), 'partition_entries': entries}
        body = provider.request_bytes(a1.PROMPTS['discovery'], context)
        reserve, method = provider.reservation(body, 'A1_discovery')
        first_requests[arm] = {'body_bytes': len(body), 'reserved_tokens': reserve, 'reserve_method': method}
        (requests/(arm+'-A1-discovery.request.json')).write_bytes(body)
        first_requests[arm]['request_sha256'] = sha(body)

    simulations = {}
    for arm in ('A0', 'A5'):
        transport = Double(lambda context: {'action': 'finish'} if 'worker' in context else {})
        # A finite deterministic usage estimate permits full scheduling tests. It is recorded as simulated.
        def offline_transport(endpoint, body, timeout, wrapped=transport):
            turn = wrapped(endpoint, body, timeout)
            payload = json.loads(body)
            context = json.loads(payload['messages'][1]['content'])
            reserve, method = provider.reservation(body, 'A1_discovery')
            return ModelTurn(turn.content, {'total_tokens': max(1, reserve-4096)+200},
                             {'offline_test_double': True, 'usage_source': 'synthetic_conservative_input_estimate'})
        offline_transport.offline_test_double = True
        sim = output/('simulation-'+arm)
        result = run(source, export, case['native'], pinned, sim, expected=expected,
                     config=DiscoveryConfig(enabled=True, arm=arm), transport=offline_transport,
                     contracts=contracts, simulation=True, budget=SharedBudget(**budget_config))
        assert result['status'] == 'PREPARED_ONLY', result
        assert not result['eligible_for_scoring']
        rows = [json.loads(line) for line in (sim/'requests.jsonl').read_bytes().splitlines()]
        starts = [row for row in rows if row['event'] == 'request_started']
        simulations[arm] = {'result': result, 'request_counts_by_role': dict(Counter(row['role'] for row in starts)),
                            'physical_network_requests': 0, 'simulated_request_count': len(starts)}
        if arm == 'A5':
            assert all(any(row['role'] == cwe for row in starts) for cwe in CWES)
        for path in sim.glob('request-*.json'):
            assert any(row['request_key'] == file_hash(path) for row in starts)
        events = load(sim/'budget-events.json')
        denials = [row for row in events if row['event'] == 'admission_denied']
        simulations[arm]['admission_denials'] = denials
    original = [json.loads(line) for line in (Path(case['a1_output'])/'benchmark-candidates.jsonl').read_bytes().splitlines()
                ] if case['a1_output'] else []
    fusion = fuse_v2(original, [], [], enabled=True)
    assert fusion['original_a1'] == fusion['candidates'] == original
    write(output/'a1-preservation.json', {'original_count': len(original), 'retained_count': len(original),
                                         'equal': True, 'original_sha256': sha(json_bytes(original))})
    ready = simulations['A5']['request_counts_by_role'].get('A1_discovery', 0) > 0
    report = {'case': case['key'], 'status': 'PREPARED_ONLY', 'static_inputs': proof,
              'worker_start_reservations': reservations, 'worker_start_reserve_sum': sum(held.values()),
              'initial_admission_simulation': initial_admission, 'A1_first_request_estimate': first_requests,
              'entry_point_simulations': simulations, 'complete_A1_seed_admissible': ready,
              'actual_case_integrity_tests': integrity_tests,
              'all_workers_started': True, 'new_model_requests': 0, 'new_model_tokens': 0}
    write(output/'budget-admission.json', report)
    plan = {'status': 'PREPARED_ONLY', 'case': case['key'], 'arms': ['A0', 'A5'],
            'model': MODEL, 'endpoint': ENDPOINT, 'authorized_requests': 0, 'new_model_requests': 0,
            'new_model_tokens': 0, 'total_token_cap_per_arm': budget_config['token_limit'], 'request_cap_per_arm': 28,
            'tool_cap_per_arm': 128, 'wall_seconds_per_arm': 1200, 'request_timeout_seconds': 120,
            'completion_token_cap': 4096, 'retries': 0, 'A5_stage_tokens': budget_config['tokens'], 'A5_stage_requests': REQUESTS,
            'A0_pool': {'requests': 28, 'tokens': budget_config['token_limit']}, 'input_bindings': expected,
            'static_inputs': proof, 'worker_start_reservations': reservations, 'A1_seed_admissible': ready,
            'experimental_detection_metrics': None, 'pinned_A1_sha256': R12_SHA256,
            'tool_schema_sha256': sha(json_bytes(TOOL_CONTRACTS)),
            'stage_2_authorized': False}
    write(output/'request-plan.json', plan)
    freeze(output)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', type=Path, required=True)
    parser.add_argument('--old-offline', type=Path, required=True)
    parser.add_argument('--pinned', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--mapping-tokens', type=int, default=TOKENS['mapping'])
    parser.add_argument('--total-tokens', type=int, default=sum(TOKENS.values()))
    args = parser.parse_args()
    cases = load(args.cases)
    budget_config = {'tokens': {**TOKENS, 'mapping': args.mapping_tokens}, 'token_limit': args.total_tokens}
    SharedBudget(**budget_config)
    assert {case['key'] for case in cases} == {'J', 'K', 'D', 'M', 'negative_http', 'negative_fixed'}
    args.output.mkdir(parents=True, exist_ok=False)
    reports = []
    for case in cases:
        report = prepare_case(case, args.output, args.pinned, args.old_offline, budget_config)
        reports.append(report)
        print(json.dumps({'case': case['key'], 'worker_reserve': report['worker_start_reserve_sum'],
                          'A1_seed_admissible': report['complete_A1_seed_admissible']}), flush=True)
    write(args.output/'six-case-admission.json', reports)
    freeze(args.output)


if __name__ == '__main__':
    main()
