"""Offline-only CLI. Runtime requires a separate grant and explicit transport."""
import argparse
import json
from pathlib import Path
import tempfile

from agentic_detection.validate import tree_hash
from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.fasttrack import R12_SHA256, build_runner
from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols
from java_vuln_research.work1_agent.repository.tools import RepositoryTools
from research.next_stage.candidate_fusion.a1_adapter import A1CandidateAdapter
from research.next_stage.expansion_agent.explorer import Explorer
from research.next_stage.expansion_agent.react import (
    BUDGET, ReactiveExpansionAgent, freeze_startup, json_bytes, sha,
)


def checked_explorer(source, graph, query, pinned_a1, cache, *, source_hash, graph_hash, query_hash):
    actual = (tree_hash(source), sha(graph.read_bytes()), sha(query.read_bytes()),
              sha(pinned_a1.read_bytes()))
    if actual != (source_hash, graph_hash, query_hash, R12_SHA256):
        raise ValueError('Source, graph, query or frozen A1 hash mismatch')
    symbols = JavaSymbols(RepositoryTools.open(source).index)
    return Explorer(source, symbols, graph, cache, source_sha256=source_hash)


def run_prepared(source, graph, query, pinned_a1, prepared, output, *, grant, transport):
    """A separately authorized caller supplies the provider transport.

    transport(endpoint, body_bytes, timeout_seconds) sends the exact bytes once,
    without redirects or retries, and returns a ModelTurn. It must enforce the
    supplied deadline. This entry point never reads credentials or creates a
    transport. All unmodified A1 provider callbacks fail closed.
    """
    raw_plan = (prepared/'plan.json').read_bytes()
    if grant is None or grant.plan_sha256 != sha(raw_plan):
        raise PermissionError('An explicit grant for this exact plan is required')
    plan = json.loads(raw_plan)
    if plan['pinned_a1_sha256'] != R12_SHA256:
        raise ValueError('Plan does not identify the frozen A1 validator')
    if output.resolve().is_relative_to(source.resolve()):
        raise ValueError('Execution output must be outside the source snapshot')
    output.mkdir(parents=True, exist_ok=False)
    explorer = checked_explorer(source, graph, query, pinned_a1, output/'cache',
                                source_hash=plan['source_tree_sha256'],
                                graph_hash=plan['graph_sha256'], query_hash=plan['query_sha256'])

    def reject_a1_model(_):
        raise AssertionError('Only Expansion may request a response in this arm')

    validator_output = output/'a1-validator'
    validator_output.mkdir()
    runner = build_runner(source, validator_output, AgentTeam(*([reject_a1_model]*3)),
                          r12_implementation=pinned_a1, strategy='A1', static_graph=graph,
                          tool_limit=BUDGET['tool_calls'])
    try:
        runner.activate_reads()
        agent = ReactiveExpansionAgent(explorer, A1CandidateAdapter(runner, explorer),
                                       prepared, output/'execution', grant=grant, transport=transport)
        result = agent.run()
        (output/'candidates.json').write_bytes(json_bytes(list(runner.candidates.values()))+b'\n')
        (output/'receipt.json').write_bytes(json_bytes(result)+b'\n')
    finally:
        runner.trace.close()
    artifacts = sorted(p for p in output.rglob('*') if p.is_file())
    (output/'detector.sha256').write_text(
        ''.join(f'{sha(p.read_bytes())}  {p.relative_to(output).as_posix()}\n' for p in artifacts),
        encoding='utf-8')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'graph', 'query', 'pinned-a1', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    for name in ('source-sha256', 'graph-sha256', 'query-sha256'):
        parser.add_argument('--'+name, required=True)
    args = parser.parse_args()
    if args.output.resolve().is_relative_to(args.source.resolve()):
        raise ValueError('Preparation output must be outside the source snapshot')
    with tempfile.TemporaryDirectory() as cache:
        explorer = checked_explorer(args.source, args.graph, args.query, args.pinned_a1, cache,
                                    source_hash=args.source_sha256, graph_hash=args.graph_sha256,
                                    query_hash=args.query_sha256)
        plan = freeze_startup(explorer, args.output, query_sha256=args.query_sha256,
                              a1_sha256=R12_SHA256)
    print(json.dumps(plan, sort_keys=True))


if __name__ == '__main__':
    main()
