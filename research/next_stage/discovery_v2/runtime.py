"""Independent Discovery V2 entry point. Disabled until explicitly configured."""
from dataclasses import dataclass, replace
from copy import deepcopy
import json
from pathlib import Path

from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.fasttrack import baseline, build_runner
from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
from research.next_stage.candidate_fusion.a1_adapter import A1CandidateAdapter
from research.next_stage.expansion_agent.react import json_bytes, sha
from .budget import JournaledProvider, SharedBudget
from .project_mapping import build_project
from .project_mapping.graph import CWES, production
from .workers import CoveragePlan, DiscoveryWorker, MappedExplorer, run_workers
from .fusion import fuse_v2
from .rescan import EvidenceRescan


@dataclass(frozen=True)
class DiscoveryConfig:
    enabled: bool = False
    arm: str = 'A5'

    def __post_init__(self):
        if type(self.enabled) is not bool:
            raise ValueError('enabled must be a boolean')
        if self.arm not in {'A0', 'A1', 'A2', 'A3', 'A4', 'A5'}:
            raise ValueError('Unknown ablation arm')


def tree_hash(root):
    import hashlib
    result = hashlib.sha256()
    for path in sorted(p for p in Path(root).rglob('*') if p.is_file()):
        if not path.resolve().is_relative_to(Path(root).resolve()):
            raise ValueError('Source snapshot contains an external link')
        result.update(path.relative_to(root).as_posix().encode()+b'\0')
        result.update(path.read_bytes())
    return result.hexdigest()


def freeze(output):
    paths = sorted(p for p in output.rglob('*') if p.is_file() and p.name != 'detector.sha256')
    (output/'detector.sha256').write_text(''.join(
        f'{sha(p.read_bytes())}  {p.relative_to(output).as_posix()}\n' for p in paths), encoding='utf-8')


def write(path, value):
    path.write_bytes(json_bytes(value)+b'\n')


def run(source, export, native, pinned, output, *, config=DiscoveryConfig(), budget=None,
        transport=None, contracts=(), contract_recovery=None, authorized=False):
    if not config.enabled:
        return {'status': 'disabled', 'new_model_requests': 0}
    if transport is not None and not authorized:
        raise PermissionError('Model execution requires an explicit grant for this arm and project')
    if output.resolve().is_relative_to(source.resolve()):
        raise ValueError('Outputs must stay outside source')
    output.mkdir(parents=True, exist_ok=False)
    budget = budget or SharedBudget()
    if config.arm not in {'A0', 'A1'} and budget.requests['exploration'] < len(CWES):
        raise ValueError('The exploration stage must allow an initial request for each of four workers')
    base = baseline(pinned)
    graph = symbols = None
    if config.arm != 'A0':
        try:
            graph, symbols = build_project(source, export, native, contracts=contracts)
        except (OSError, ValueError, SyntaxError) as error:
            result = {'status': 'MAPPING_FAILED', 'arm': config.arm, 'error_type': type(error).__name__,
                      'reason': str(error), 'new_model_requests': 0}
            write(output/'run.json', result)
            freeze(output)
            return result
        graph.write(output)
        write(output/'mapping.json', graph.summary())
    if transport is None:
        result = {'status': 'OFFLINE_MAPPING_ONLY', 'arm': config.arm,
                  'new_model_requests': 0, 'new_candidates': None, 'budget': budget.snapshot()}
        write(output/'run.json', result)
        freeze(output)
        return result
    provider = JournaledProvider(output, budget, transport, sha(json_bytes({
        'source': tree_hash(source), 'graph': sha(export.read_bytes()), 'arm': config.arm})))
    current = {'stage': 'exploration' if config.arm in {'A0', 'A1'} else 'mapping'}
    if config.arm in {'A0', 'A1'}:
        # The two controls keep the full original allowance.
        budget.requests = dict.fromkeys(budget.requests, 0) | {'exploration': sum(budget.requests.values())}
        budget.tokens = dict.fromkeys(budget.tokens, 0) | {'exploration': sum(budget.tokens.values())}

    def policy(role):
        def ask(context):
            payload = context
            if graph is not None and role == 'discovery':
                entries = [entry for cwe in CWES for entry in coverage.offer(cwe, 0, limit=4)]
                entries = [{**entry, 'method_id': runner.legacy_for_ast.get(entry['method_id'], entry['method_id'])}
                           for entry in entries]
                payload = {**context, 'project_semantics': graph.summary(), 'partition_entries': entries}
            return provider.ask(current['stage'], 'A1_'+role, base.PROMPTS[role], payload)
        return ask
    team = AgentTeam(*(policy(role) for role in ('discovery', 'reasoning', 'verification')))
    validator_dir = output/'a1'
    validator_dir.mkdir()
    limits = base.BenchmarkLimits() if config.arm in {'A0', 'A1'} else replace(base.BenchmarkLimits(), light_review=False)
    runner = build_runner(source, validator_dir, team, r12_implementation=pinned, strategy='A1',
                          static_graph=export, limits=limits, tool_limit=budget.tool_limit,
                          request_headroom=lambda: budget.remaining(current['stage']),
                          token_headroom=lambda: budget.tokens[current['stage']]-budget.used_tokens[current['stage']])
    workers = []
    coverage = CoveragePlan(graph) if graph else None
    result = {'arm': config.arm, 'status': 'MODEL_EXECUTION'}
    try:
        # Original A1 is a budgeted candidate stream within the mapping/attack-surface stage.
        # Its implementation stays pinned. V2 workers use the remaining shared allowance.
        runner.run()
        original = deepcopy(list(runner.candidates.values()))
        if config.arm not in {'A0', 'A1'}:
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
                                       semantic_graph=graph, source_sha256=tree_hash(source),
                                       contract_recovery=contract_recovery)
                workers.append(DiscoveryWorker(cwe, tools, A1CandidateAdapter(runner, tools), graph, coverage, provider))
            run_workers(workers, budget, 'exploration')
            if config.arm == 'A5':
                current['stage'] = 'verification'
                runner.limits = replace(runner.limits, light_review=True)
                runner.review()
            if config.arm in {'A4', 'A5'}:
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
                    tasks = rescan.generate(canonical, 'UNCONFIRMED', facts, explored)
                    for task in tasks:
                        task['worker'] = candidate['cwe']
                        rescan.deliver(task, workers)
                run_workers(workers, budget, 'rescan')
                write(output/'rescan.json', list(rescan.generator.tasks.values()))
                if (config.arm == 'A5' and budget.remaining('verification')
                        and set(runner.candidates)-set(runner.reviews)):
                    current['stage'] = 'verification'
                    runner.review()
            additions = [c for i, c in runner.candidates.items()
                         if i not in {old['candidate_path_id'] for old in original}]
            proposals = [p for w in workers for p in w.proposals]
            fusion = fuse_v2(original, additions, proposals, enabled=config.arm in {'A3', 'A4', 'A5'})
            write(output/'fusion.json', fusion)
            result['retained_candidates'] = len(fusion['candidates'])
            retained = [c for c in fusion['candidates']
                        if config.arm != 'A5' or runner.reviews.get(c['candidate_path_id'], {}).get('verdict') != 'REJECTED']
            (output/'benchmark-candidates.jsonl').write_bytes(b''.join(json_bytes(c)+b'\n' for c in retained))
    except (BudgetExceeded, OSError, ValueError) as error:
        result.update(status='STOPPED', error_type=type(error).__name__, reason=str(error), budget=budget.snapshot())
    finally:
        if not runner.trace.closed:
            runner.trace.close()
        write(output/'candidates.json', list(runner.candidates.values()))
        write(output/'reviews.json', runner.reviews)
        write(output/'source-evidence.json', list(runner.evidence.values()))
        if not (output/'benchmark-candidates.jsonl').exists():
            retained = [c for c in runner.candidates.values()
                        if runner.reviews.get(c['candidate_path_id'], {}).get('verdict') != 'REJECTED']
            (output/'benchmark-candidates.jsonl').write_bytes(b''.join(json_bytes(c)+b'\n' for c in retained))
        if workers:
            write(output/'workers.json', [{'worker': w.cwe, 'decisions': w.ledger, 'done': w.done} for w in workers])
            write(output/'coverage.json', coverage.snapshot())
        result.update(budget=budget.snapshot(), tool_calls=runner.tool_calls,
                      worker_decisions={w.cwe: len(w.ledger) for w in workers})
        write(output/'run.json', result)
        freeze(output)
    return result
