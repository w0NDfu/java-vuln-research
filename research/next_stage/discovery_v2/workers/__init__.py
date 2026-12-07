"""Four independent logical workers reusing the Expansion action runtime."""
from collections import defaultdict
import json

from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
from research.next_stage.expansion_agent.agent import ExpansionConfig
from research.next_stage.expansion_agent.explorer import Explorer
from research.next_stage.expansion_agent.react import PROMPT, ReactiveExpansionAgent, evidence_ids, json_bytes, sha
from research.next_stage.expansion_agent.tool_contract import TOOL_CONTRACTS
from ..project_mapping.graph import CWES, ORIGINS, production


FOCUS = {
    'CWE-22': 'External path input, construction, canonicalization, directory boundaries, wrappers and filesystem effects.',
    'CWE-78': 'Process start, executable and argument construction, shell interpretation, wrappers and command provenance.',
    'CWE-79': 'Web input, HTML/JS contexts, renderers, template consumers, encoders, sanitizers and JSON consumed by HTML.',
    'CWE-94': 'Expression/script evaluation, dynamic compilation, reflection, native/class loading, and input influence on executable syntax.',
}


class CoveragePlan:
    def __init__(self, graph):
        self.groups = defaultdict(list)
        for entry in graph.entries.values():
            for cwe in entry['cwes']:
                self.groups[cwe, entry['partition'], entry['origin']].append(entry)
        self.groups = {key: sorted(items, key=lambda e: (e['file'], e['line'], e['column'], e['evidence_id']))
                       for key, items in self.groups.items()}
        self.cursors = defaultdict(int)
        self.offered = defaultdict(int)

    def offer(self, cwe, turn, limit=8, *, commit=True):
        keys = sorted((key for key in self.groups if key[0] == cwe),
                      key=lambda key: (key[1], ORIGINS.index(key[2])))
        if not keys:
            return []
        result = []
        for index in range(min(limit, len(keys))):
            key = keys[(turn*limit+index) % len(keys)]
            items = self.groups[key]
            cursor = self.cursors[key]
            result.append({**items[cursor % len(items)], 'group_total': len(items),
                           'group_cursor': cursor, 'group': list(key)})
            if commit:
                self.cursors[key] += 1
                self.offered[key] += 1
        return result

    def inventory(self, cwe):
        return [{'partition': p, 'origin': origin, 'entries': len(items)}
                for (worker, p, origin), items in self.groups.items() if worker == cwe]

    def snapshot(self):
        return [{'worker': cwe, 'partition': part, 'origin': origin, 'entries': len(items),
                 'offered': self.offered[cwe, part, origin]}
                for (cwe, part, origin), items in self.groups.items()]


class MappedExplorer(Explorer):
    def __init__(self, *args, semantic_graph, **kwargs):
        super().__init__(*args, **kwargs)
        self.semantic_graph = semantic_graph
        self.methods = {i: m for i, m in self.symbols.methods.items() if production(m.repository_relative_path)}

    def _method(self, method_id):
        if method_id not in self.methods:
            raise ValueError('A canonical production method ID is required')
        return self.methods[method_id]

    def inventory(self, **arguments):
        result = super().inventory(**arguments)
        result['semantic_partition_count'] = len(self.semantic_graph.partitions)
        return result


class DiscoveryWorker(ReactiveExpansionAgent):
    """Only responses from the shared provider can select tools or submit drafts."""
    def __init__(self, cwe, tools, submit, graph, coverage, provider):
        self.cwe, self.graph, self.coverage, self.provider = cwe, graph, coverage, provider
        self.tools, self.submit_candidate = tools, submit
        self.observed, self.candidates, self.tool_results = set(), [], {}
        self.ledger = []
        self.proposals = []
        self.config = ExpansionConfig(enabled=True, max_steps=28, max_tools=128)
        self.done = False
        self.tasks = []

    def context(self):
        turn = len(self.ledger)
        offered = self.coverage.offer(self.cwe, turn, limit=6, commit=False)
        return {'worker': self.cwe, 'focus': FOCUS[self.cwe],
                   'coverage_plan': self.coverage.inventory(self.cwe),
                   'semantic_entries': offered, 'tools': TOOL_CONTRACTS,
                   'turn': turn, 'observations': self.ledger[-4:],
                   'earlier_evidence': sorted(self.observed), 'rescan_tasks': self.tasks[:4],
                   'tools_remaining': self.tools.shared_runner.tool_limit-self.tools.shared_runner.tool_calls}

    def system(self):
        return PROMPT+'\nWorker focus: '+FOCUS[self.cwe]

    def step(self, stage):
        turn = len(self.ledger)
        context = self.context()
        response = self.provider.ask(stage, self.cwe, self.system(), context)
        offered = self.coverage.offer(self.cwe, turn, limit=6)
        self.observed.update(e['evidence_id'] for e in offered)
        try:
            action = json.loads(response.content)
            json_bytes(action)
            if not isinstance(action, dict):
                raise ValueError('Expected a JSON action object')
            if action.get('action') == 'finish':
                self.done = True
                result = {'status': 'finished'}
            elif action.get('action') == 'submit_candidate' and action.get('candidate', {}).get('cwe') != self.cwe:
                result = {'status': 'invalid_arguments', 'reason': 'This worker must preserve its own CWE hypothesis'}
            else:
                result = self._act(action)
        except BudgetExceeded:
            raise
        except (KeyError, TypeError, ValueError, OSError) as error:
            action = locals().get('action')
            result = {'status': 'invalid_or_unavailable', 'reason': str(error)}
        self.observed.update(evidence_ids(result))
        proof = result.get('evidence', {})
        if result.get('status') == 'supported' and proof.get('method_id'):
            for task in self.tasks:
                if proof['method_id'] in task['target_symbols']:
                    task['status'] = 'VISITED_NEW_TARGET'
                    task['result_evidence_id'] = proof['evidence_id']
        row = {'worker': self.cwe, 'stage': stage, 'turn': turn, 'action': action, 'result': result}
        self.ledger.append(row)
        self.provider.journal.append({'event': 'decision', **row})
        if result.get('candidate_id') and action.get('action') == 'submit_candidate':
            self.proposals.append({'candidate_id': result['candidate_id'], 'worker': self.cwe,
                                   'draft': action['candidate'], 'support_evidence': action['known_evidence'],
                                   'conditions': action['candidate']['conditions']})
        return row

    def enqueue_task(self, task):
        if task not in self.tasks:
            self.tasks.append(task)


def run_workers(workers, budget, stage):
    results = []
    if stage == 'exploration':
        reserves = {w.cwe: len(w.provider.request_bytes(w.system(), w.context()))+4096+512
                    for w in workers if not w.ledger}
        if len(reserves) > budget.remaining(stage) or sum(reserves.values()) > budget.tokens[stage]-budget.used_tokens[stage]:
            raise BudgetExceeded('Cannot admit all four first worker requests within the shared exploration allocation')
        budget.initial_worker_reserves = reserves
    # One initial turn per worker is protected from early worker budget dominance.
    while budget.remaining(stage) > 0:
        progressed = False
        for worker in workers:
            if worker.done or budget.remaining(stage) <= 0:
                continue
            if worker.tools.shared_runner.tool_calls >= budget.tool_limit:
                return results
            try:
                results.append(worker.step(stage))
                progressed = True
            except BudgetExceeded:
                continue
        if not progressed:
            break
    return results
