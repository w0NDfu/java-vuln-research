"""Worker admission, duplicate accounting, and integrity gates for Repair-02."""
from copy import deepcopy
import json

from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
from research.next_stage.discovery_v2.workers import CoveragePlan, DiscoveryWorker, MappedExplorer
from research.next_stage.expansion_agent.explorer import _scope
from research.next_stage.expansion_agent.react import evidence_ids, json_bytes, sha
from research.next_stage.expansion_agent.tool_contract import SOURCE_LINES, TOOL_CONTRACTS

from .integrity import IntegrityFailure


def compact_tool_contracts():
    """Share identical parameter definitions without changing any validation rule."""
    contracts = deepcopy(TOOL_CONTRACTS)
    definitions, signatures = {}, {}
    for contract in contracts.values():
        schema = contract['parameters']
        for branch in schema.get('oneOf', [schema]):
            for field, value in branch['properties'].items():
                signature = (field, json_bytes(value))
                if signature not in signatures:
                    name = format(len(definitions), 'x')
                    signatures[signature] = name
                    definitions[name] = value
                branch['properties'][field] = {'$ref': '#/$defs/'+signatures[signature]}
    return {'$defs': definitions, 'tools': contracts}


STARTUP_TOOLS = compact_tool_contracts()


class RepairWorker(DiscoveryWorker):
    def __init__(self, *args, integrity, **kwargs):
        super().__init__(*args, **kwargs)
        self.integrity = integrity
        self.stop_reason = None
        self.consecutive_duplicate_count = 0
        self.last_fingerprint = None
        self.action_receipt = {}

    def context(self):
        context = super().context()
        context['tool_contract'] = STARTUP_TOOLS
        del context['tools']
        inventory = context['coverage_plan']
        partitions = sorted({row['partition'] for row in inventory})
        origins = sorted({row['origin'] for row in inventory})
        context['coverage_plan'] = {'columns': ['partition_index', 'origin_index', 'entries'],
                                    'partitions': partitions, 'origins': origins,
                                    'groups': [[partitions.index(row['partition']), origins.index(row['origin']),
                                                row['entries']] for row in inventory]}
        if not self.ledger:
            context['semantic_entries'] = self.coverage.offer(self.cwe, 0, limit=2, commit=False)
        return context

    def _canonical_arguments(self, name, arguments):
        schema = TOOL_CONTRACTS[name]['parameters']
        if 'oneOf' in schema:
            key = 'resource' if name == 'inspect_template_binding' else 'evidence_id'
            schema = schema['oneOf'][int(key in arguments)]
        normalized = {key: rule['default'] for key, rule in schema['properties'].items() if 'default' in rule}
        normalized.update(arguments)
        if 'scope' in normalized:
            normalized['scope'] = _scope(normalized['scope']).rstrip('/')
        if name == 'inspect_method':
            method = self.tools.methods[normalized['method_id']]
            normalized.setdefault('start_line', method.start_line)
            normalized.setdefault('end_line', min(method.end_line, normalized['start_line']+SOURCE_LINES-1))
        return normalized

    def _act(self, action):
        self.integrity.check()
        if action.get('action') == 'submit_candidate':
            self.integrity.check_candidate(action, self.observed, self.tools.proofs)
        if action.get('action') != 'tool':
            return super()._act(action)

        self.action_receipt['tool_action_attempts'] = 1
        name, arguments = action.get('tool'), action.get('arguments')
        error = self.tools.validate_arguments(name, arguments)
        if error:
            return error
        normalized = self._canonical_arguments(name, arguments)
        fingerprint = sha(json_bytes([name, normalized]))
        self.action_receipt['tool_action_fingerprint'] = fingerprint
        before = self.tools.shared_runner.tool_calls
        try:
            result = super()._act({**action, 'arguments': normalized})
        finally:
            self.action_receipt['actual_tool_executions'] = self.tools.shared_runner.tool_calls-before
        self.integrity.check()
        fresh = sorted(set(evidence_ids(result))-self.observed)
        cached = bool(result.get('cached_observation'))
        if cached and not fresh:
            self.consecutive_duplicate_count = (self.consecutive_duplicate_count+1
                                                if self.last_fingerprint == fingerprint else 1)
        else:
            self.consecutive_duplicate_count = 0
        self.last_fingerprint = fingerprint
        if self.consecutive_duplicate_count >= 2:
            self.stop_reason = 'STOPPED_NO_INFORMATION_GAIN'
            self.done = True
        self.action_receipt.update(cache_hits=int(cached), new_evidence_ids=fresh)
        return result

    def step(self, stage):
        if self.done:
            raise RuntimeError('A stopped worker cannot receive another request')
        self.action_receipt = {'tool_action_attempts': 0, 'cache_hits': 0, 'actual_tool_executions': 0,
                               'new_evidence_ids': []}
        self.integrity.check()
        turn = len(self.ledger)
        context = self.context()
        try:
            response = self.provider.ask(stage, self.cwe, self.system(), context)
            self.integrity.check()
            offered = self.coverage.offer(self.cwe, turn, limit=2 if not self.ledger else 6)
            self.observed.update(entry['evidence_id'] for entry in offered)
            action = json.loads(response.content)
            json_bytes(action)
            if not isinstance(action, dict):
                raise ValueError('Expected a JSON action object')
            if action.get('action') == 'finish':
                self.done = True
                self.stop_reason = 'MODEL_FINISHED'
                result = {'status': 'finished'}
            elif action.get('action') == 'submit_candidate' and action.get('candidate', {}).get('cwe') != self.cwe:
                result = {'status': 'invalid_arguments', 'reason': 'Preserve this worker CWE hypothesis'}
            else:
                result = self._act(action)
        except IntegrityFailure as failure:
            self.provider.journal.append({'event': 'worker_integrity_failure', 'worker': self.cwe,
                                          'stage': stage, **failure.record(), **self.action_receipt})
            raise
        except BudgetExceeded:
            raise
        except (KeyError, TypeError, ValueError, OSError) as error:
            action = locals().get('action')
            result = {'status': 'SOURCE_UNAVAILABLE' if isinstance(error, OSError) else 'invalid_arguments',
                      'reason': str(error)}
        self.observed.update(evidence_ids(result))
        proof = result.get('evidence', {})
        if result.get('status') == 'supported' and proof.get('method_id'):
            for task in self.tasks:
                if proof['method_id'] in task['target_symbols']:
                    task.update(status='VISITED_NEW_TARGET', result_evidence_id=proof['evidence_id'])
        row = {'worker': self.cwe, 'stage': stage, 'turn': turn, 'action': action, 'result': result}
        row.update(self.action_receipt, model_requests=1, stop_reason=self.stop_reason,
                   consecutive_duplicate_count=self.consecutive_duplicate_count)
        self.ledger.append(row)
        self.provider.journal.append({'event': 'decision', **row})
        if result.get('candidate_id') and action.get('action') == 'submit_candidate':
            self.proposals.append({'candidate_id': result['candidate_id'], 'worker': self.cwe,
                                   'draft': action['candidate'], 'support_evidence': action['known_evidence'],
                                   'conditions': action['candidate']['conditions']})
        return row

    def enqueue_task(self, task):
        if self.stop_reason == 'STOPPED_NO_INFORMATION_GAIN':
            self.done = True
            return
        super().enqueue_task(task)


def run_workers(workers, budget, stage):
    if stage == 'exploration':
        reservations = {w.cwe: w.provider.reserve_bytes(w.provider.request_bytes(w.system(), w.context()))
                        for w in workers if not w.ledger and not w.done}
        budget.hold_worker_starts(reservations)
    results = []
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
