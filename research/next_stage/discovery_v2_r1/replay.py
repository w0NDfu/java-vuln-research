"""Offline replay of the three historical protocol failures against real tools."""
import argparse
import json
from pathlib import Path
from types import SimpleNamespace

from java_vuln_research.work1_agent.harness import ModelTurn
from research.next_stage.discovery_v2.project_mapping import build_project
from research.next_stage.discovery_v2.runtime import write, tree_hash, freeze
from research.next_stage.expansion_agent.react import sha
from .runtime import TOKENS
from .budget import SharedBudget, JournaledProvider
from .integrity import FrozenInputs
from .workers import CoveragePlan, MappedExplorer, R1Worker
from .protocol import parse_actions, ActionError


def main(args):
    cases = json.loads(args.cases.read_bytes())
    case = next(case for case in cases if case['key'] == 'negative_http')
    failures = json.loads(args.failures.read_bytes())
    args.output.mkdir(parents=True, exist_ok=False)
    source, export = Path(case['source']), Path(case['graph'])
    graph, symbols = build_project(source, export, json.loads(Path(case['native']).read_bytes()))
    reports = []
    for index, failure in enumerate(failures):
        assert sha(failure['content'].encode()) == failure['content_sha256']
        directory = args.output/str(index+1); directory.mkdir()
        budget = SharedBudget(tokens=TOKENS.copy(), token_limit=215000)
        def transport(*_):
            return ModelTurn(failure['content'], {'total_tokens': 0}, {'offline_replay': True})
        provider = JournaledProvider(directory, budget, transport, 'offline-replay')
        guard = FrozenInputs(source, export, case['native'], {'source': case['source_sha256'],
                            'static_graph': case['graph_sha256'], 'static_report': case['native_sha256']})
        tools = MappedExplorer(source, symbols, export, directory/'cache', semantic_graph=graph,
                               source_sha256=case['source_sha256'])
        tools.shared_runner = SimpleNamespace(tool_calls=0, tool_limit=128)
        worker = R1Worker(failure['worker'], tools, lambda _: None, graph, CoveragePlan(graph), provider, integrity=guard)
        try:
            actions = parse_actions(failure['content'])
            references = {ref for action in actions for ref in action.get('known_evidence', [])}
            assert references <= set(graph.edges), 'Historical references must still bind to the frozen static graph'
            worker.observed.update(references)
        except ActionError:
            actions = []
        row = worker.step('exploration')
        report = {'historical_request_key': failure['request_key'], 'historical_content_sha256': failure['content_sha256'],
                  'historical_reported_tokens': failure['historical_usage']['total_tokens'],
                  'offline_legal_recovery': row['accepted_response'], 'parsed_actions': len(actions),
                  'actual_readonly_tool_executions': row['actual_tool_executions'], 'cache_hits': row['cache_hits'],
                  'result': row['result'], 'new_model_requests': 0, 'new_model_tokens': 0,
                  'new_detected_vulnerabilities': 0}
        reports.append(report)
    assert [row['offline_legal_recovery'] for row in reports] == [False, False, True]
    assert [row['actual_readonly_tool_executions'] for row in reports] == [0, 0, 1]
    assert tree_hash(source) == case['source_sha256']
    write(args.output/'historical-replay.json', reports)
    freeze(args.output)
    print(json.dumps([{k:v for k,v in row.items() if k!='result'} for row in reports]))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', type=Path, required=True)
    parser.add_argument('--failures', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    main(parser.parse_args())
