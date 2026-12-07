"""Repair-02 entry point using immutable A1 and Discovery V2 semantics."""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path

from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.fasttrack import baseline, build_runner
from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
from research.next_stage.discovery_v2.runtime import DiscoveryConfig, freeze, tree_hash, write
from research.next_stage.discovery_v2.project_mapping import build_project
from research.next_stage.discovery_v2.project_mapping.graph import CWES, production
from research.next_stage.discovery_v2.fusion import fuse_v2
from research.next_stage.discovery_v2.rescan import EvidenceRescan
from research.next_stage.expansion_agent.react import json_bytes, sha

from .budget import JournaledProvider, RequestFailed, SharedBudget
from .integrity import CheckedCandidateAdapter, FrozenInputs, IntegrityFailure
from .workers import CoveragePlan, RepairWorker, MappedExplorer, run_workers


def build_control(source, output, team, pinned, export, native, budget, current, *, arm):
    """The original A1 receives the exact same two static input paths in both arms."""
    base = baseline(pinned)
    limits = base.BenchmarkLimits()
    if arm == 'A5':
        limits = replace(limits, light_review=False)
    return build_runner(source, output, team, r12_implementation=pinned, strategy='A1',
                        static_graph=export, static_report=native, limits=limits, tool_limit=budget.tool_limit,
                        request_headroom=lambda: budget.remaining(current['stage']),
                        token_headroom=lambda: budget.tokens[current['stage']]-budget.used_tokens[current['stage']])


def run(source, export, native, pinned, output, *, expected, config=DiscoveryConfig(), budget=None,
        transport=None, contracts=(), contract_recovery=None, authorized=False, simulation=False):
    if not config.enabled:
        return {'status': 'disabled', 'new_model_requests': 0}
    if config.arm not in {'A0', 'A5'}:
        raise ValueError('Repair-02 prepares only the A0/A5 pilot')
    if transport is not None and not authorized:
        if not (simulation and getattr(transport, 'offline_test_double', False) is True):
            raise PermissionError('Real model execution requires explicit authorization')
    source, export, pinned, output = map(Path, (source, export, pinned, output))
    native = Path(native) if native is not None else None
    if output.resolve().is_relative_to(source.resolve()):
        raise ValueError('Outputs must stay outside frozen source')
    output.mkdir(parents=True, exist_ok=False)
    budget = budget or SharedBudget()
    if config.arm == 'A0':
        budget.requests = dict.fromkeys(budget.requests, 0) | {'exploration': sum(budget.requests.values())}
        budget.tokens = dict.fromkeys(budget.tokens, 0) | {'exploration': sum(budget.tokens.values())}
    guard = FrozenInputs(source, export, native, expected)
    runner = provider = graph = coverage = None
    workers = []
    result = {'arm': config.arm, 'status': 'PREPARED_ONLY' if transport is None or simulation else 'MODEL_EXECUTION',
              'simulation': simulation, 'eligible_for_scoring': False}
    before = guard.snapshot()
    try:
        guard.check()
        base = baseline(pinned)
        if config.arm == 'A5':
            native_payload = json.loads(native.read_bytes()) if native else {}
            graph, symbols = build_project(source, export, native_payload, contracts=contracts)
            graph.write(output)
            guard.bind_semantic_graph(output/'semantic-graph.jsonl', expected['semantic_graph'])
            guard.check()
            write(output/'mapping.json', graph.summary())
            coverage = CoveragePlan(graph)
        current = {'stage': 'exploration' if config.arm == 'A0' else 'mapping'}
        provider = JournaledProvider(output, budget, transport, sha(json_bytes(expected)), integrity=guard)

        def policy(role):
            def ask(context):
                payload = context
                if graph is not None and role == 'discovery':
                    entries = [e for cwe in CWES for e in coverage.offer(cwe, 0, limit=4)]
                    entries = [{**e, 'method_id': runner.legacy_for_ast.get(e['method_id'], e['method_id'])}
                               for e in entries]
                    payload = {**context, 'project_semantics': graph.summary(), 'partition_entries': entries}
                return provider.ask(current['stage'], 'A1_'+role, base.PROMPTS[role], payload)
            return ask

        team = AgentTeam(*(policy(role) for role in ('discovery', 'reasoning', 'verification')))
        validator_dir = output/'a1'
        validator_dir.mkdir()
        runner = build_control(source, validator_dir, team, pinned, export, native, budget, current, arm=config.arm)
        inputs = {'static_graph': runner.retrieval.graph.sha256, 'static_report': runner.retrieval.static_sha256}
        if inputs != {'static_graph': expected['static_graph'], 'static_report': expected.get('static_report')}:
            guard.abort('STATIC_GRAPH_MISMATCH', 'A1 did not load the frozen static input bytes',
                        expected=expected, actual=inputs)
        write(output/'a1-inputs.json', inputs)
        original_submit = runner.candidate

        def checked_a1_submit(draft):
            guard.check()
            for step in draft.get('steps', []):
                proof = runner.evidence.get(step.get('evidence_id'))
                if proof is None or proof['method_id'] != step.get('method_id'):
                    guard.abort('EVIDENCE_PROVENANCE_INVALID', 'A1 candidate cites unverified source evidence')
            return original_submit(draft)

        runner.candidate = checked_a1_submit
        if transport is None:
            return result
        runner.run()
        guard.check()
        if config.arm == 'A5' and budget.used_requests['mapping'] == 0 and not simulation:
            raise BudgetExceeded(f"The unchanged A1 seed request cannot enter the {budget.tokens['mapping']}-token mapping allocation")
        original = deepcopy(list(runner.candidates.values()))
        if config.arm == 'A5':
            runner.trace = (validator_dir/'trace.jsonl').open('a', encoding='utf-8')
            runner.stop = None
            runner.activate_reads()
            for identity, method in symbols.methods.items():
                if production(method.repository_relative_path) and identity not in runner.legacy_for_ast:
                    runner.methods[identity] = method
                    runner.ast_ids[identity] = identity
                    runner.sources.setdefault(method.repository_relative_path,
                                              (source/method.repository_relative_path).read_text(encoding='utf-8').splitlines())
            for cwe in CWES:
                tools = MappedExplorer(source, symbols, export, output/('cache-'+cwe),
                                       semantic_graph=graph, source_sha256=expected['source'],
                                       contract_recovery=contract_recovery)
                adapter = CheckedCandidateAdapter(runner, tools, guard)
                workers.append(RepairWorker(cwe, tools, adapter, graph, coverage, provider, integrity=guard))
            run_workers(workers, budget, 'exploration')
            current['stage'] = 'verification'
            runner.limits = replace(runner.limits, light_review=True)
            runner.review()
            guard.check()
            rescan = EvidenceRescan(graph)
            explored = {p['method_id'] for w in workers for p in w.tools.proofs.values()}
            explored.update(runner.ast_ids.get(p['method_id'], p['method_id']) for p in runner.evidence.values())
            for candidate in list(runner.candidates.values()):
                canonical = deepcopy(candidate)
                for node in canonical['ordered_nodes']:
                    node['entity_id'] = runner.ast_ids.get(node['entity_id'], node['entity_id'])
                facts = []
                for node in canonical['ordered_nodes']:
                    for ref in graph.method_edges[node['entity_id']]:
                        edge = graph.edges[ref]
                        if (edge['relation_type'] == 'security_operation' and edge['status'] == 'SUPPORTED'
                                and edge['source_location']['line'] == node['start_line']):
                            loc = edge['source_location']
                            facts.append({'status': 'CONFIRMED', 'kind': 'operation', 'fact': edge['relation_type'],
                                          'evidence_ids': [ref], 'source_hash': loc['source_sha256'],
                                          'file': loc['file'], 'line': loc['line']})
                for task in rescan.generate(canonical, 'UNCONFIRMED', facts, explored):
                    task['worker'] = candidate['cwe']
                    rescan.deliver(task, workers)
            run_workers(workers, budget, 'rescan')
            write(output/'rescan.json', list(rescan.generator.tasks.values()))
            if budget.remaining('verification') and set(runner.candidates)-set(runner.reviews):
                current['stage'] = 'verification'
                runner.review()
            additions = [c for i, c in runner.candidates.items()
                         if i not in {old['candidate_path_id'] for old in original}]
            fusion = fuse_v2(original, additions, [p for w in workers for p in w.proposals], enabled=True)
            write(output/'fusion.json', fusion)
            if fusion['original_a1'] != original:
                guard.abort('EVIDENCE_PROVENANCE_INVALID', 'Fusion changed original A1 candidates')
        guard.check()
        result['eligible_for_scoring'] = not simulation
        if not simulation:
            retained = [c for c in runner.candidates.values()
                        if runner.reviews.get(c['candidate_path_id'], {}).get('verdict') != 'REJECTED']
            (output/'benchmark-candidates.jsonl').write_bytes(b''.join(json_bytes(c)+b'\n' for c in retained))
    except IntegrityFailure as failure:
        result.update(failure.record())
    except (BudgetExceeded, RequestFailed, OSError, ValueError, SyntaxError) as error:
        result.update(status='STOPPED', error_type=type(error).__name__, reason=str(error))
    finally:
        try:
            guard.check()
        except IntegrityFailure as failure:
            result.update(failure.record(), eligible_for_scoring=False)
        if runner:
            if not runner.trace.closed:
                runner.trace.close()
            write(output/'candidates-audit.json', list(runner.candidates.values()))
            write(output/'reviews-audit.json', runner.reviews)
            if not result['eligible_for_scoring']:
                for path in (output/'benchmark-candidates.jsonl', output/'a1/benchmark-candidates.jsonl'):
                    if path.exists():
                        path.rename(path.with_name('candidates-quarantined.jsonl'))
        write(output/'integrity.json', {'before': before, 'after': guard.snapshot(),
                                       'failure': guard.failure.record() if guard.failure else None})
        write(output/'workers.json', [{'worker': w.cwe, 'decisions': w.ledger, 'done': w.done,
                                      'stop_reason': w.stop_reason} for w in workers])
        if coverage:
            write(output/'coverage.json', coverage.snapshot())
        write(output/'budget-events.json', budget.events)
        result.update(budget=budget.snapshot(), new_model_requests=0 if simulation or transport is None else
                      sum(budget.used_requests.values()), new_model_tokens=0 if simulation or transport is None else
                      sum(budget.actual_usage.values()))
        write(output/'run.json', result)
        freeze(output)
    return result
