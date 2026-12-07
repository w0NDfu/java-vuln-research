"""Existing four workers with bounded parsing, recovery and closure scheduling."""
from copy import deepcopy

from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
from research.next_stage.discovery_v2_repair02.workers import CoveragePlan, MappedExplorer, RepairWorker
from research.next_stage.expansion_agent.react import ReactiveExpansionAgent, evidence_ids, json_bytes, sha
from research.next_stage.discovery_v2.workers import FOCUS
from .protocol import ActionError, PROTOCOL_PROMPT, parse_actions
from .integrity import IntegrityFailure


class R1Worker(RepairWorker):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.phase = 'exploration'
        self.protocol_errors = 0
        self.protocol_failure_tokens = 0
        self.want_synthesis = False
        self.raw_proposals = []
        self.effect_first = getattr(self.provider.budget, 'effect_first', False)
        self.a1_seed = None

    def system(self):
        if self.effect_first:
            from .protocol import EFFECT_FIRST_PROMPT
            return EFFECT_FIRST_PROMPT+'\nWorker focus: '+FOCUS[self.cwe]
        return PROTOCOL_PROMPT+'\nWorker focus: '+FOCUS[self.cwe]

    def context(self):
        context = super().context()
        context['phase'] = self.phase
        context['observations'] = [
            {'turn': row['turn'], 'actions': [{key: action[key] for key in
              ('action', 'tool', 'arguments', 'hypothesis') if key in action}
              for action in row.get('actions', [])],
             'result': row['result']} for row in self.ledger[-2:]]
        if self.effect_first:
            for observation in context['observations']:
                def omit_cached(result):
                    if result.get('cached_observation'):
                        return {'status':'cached_observation','evidence_ids':sorted(set(evidence_ids(result)))}
                    return result
                result = observation['result']
                observation['result'] = ({**result,'results':[omit_cached(item) for item in result['results']]}
                                         if result.get('status') == 'batch_results' else omit_cached(result))
            if not self.ledger and self.a1_seed is not None:
                context['current_a1_observations'] = self.a1_seed
        if self.phase == 'synthesis':
            context = {'worker': self.cwe, 'phase': 'synthesis', 'focus': FOCUS[self.cwe],
                       'allowed_actions': ['submit_candidate', 'finish'],
                       'observed_evidence_ids': sorted(self.tools.proofs),
                       'source_catalog': [{key: proof[key] for key in
                           ('evidence_id', 'method_id', 'file', 'start_line', 'end_line', 'source_hash')}
                           for proof in self.tools.proofs.values()],
                       'source_evidence': [], 'previous_error': self.ledger[-1]['result']
                           if self.protocol_errors and self.ledger else None}
            for proof in reversed(list(self.tools.proofs.values())):
                proposal = {**context, 'source_evidence': context['source_evidence']+[proof]}
                if len(json_bytes(proposal)) <= 10000:
                    context = proposal
        return context

    def _validate(self, actions):
        if len(actions) > 1 and any(action.get('action') != 'tool' for action in actions):
            raise ActionError('DEPENDENT_BATCH', 'Only independent read-only tools can share a response')
        for action in actions:
            kind = action.get('action')
            if kind == 'finish':
                continue
            if kind not in {'tool', 'submit_candidate'}:
                raise ActionError('ACTION_KIND', 'Select tool, submit_candidate or finish')
            for field in ('hypothesis', 'missing_fact', 'purpose', 'expected_evidence', 'next_decision'):
                if not isinstance(action.get(field), str) or not 1 <= len(action[field].strip()) <= 1600:
                    raise ActionError('ACTION_FIELD', 'Missing or oversized '+field)
            known = action.get('known_evidence')
            if not isinstance(known, list) or len(known) > 24 or any(ref not in self.observed for ref in known):
                raise ActionError('UNOBSERVED_EVIDENCE', 'Cite only evidence observed before this response')
            if kind == 'tool':
                if self.phase == 'synthesis':
                    raise ActionError('SYNTHESIS_READ', 'Synthesis accepts candidate or finish using existing facts')
                error = self.tools.validate_arguments(action.get('tool'), action.get('arguments'))
                if error:
                    raise ActionError('TOOL_ARGUMENTS', str(error['errors'])[:600])
                if (action['tool'] == 'inspect_dependency_contract' and 'evidence_id' in action['arguments']
                        and action['arguments']['evidence_id'] not in self.tools.contract_packages):
                    raise ActionError('UNOBSERVED_DEPENDENCY', 'Dependency evidence must predate this response')
            else:
                if not isinstance(action.get('candidate'), dict) or action['candidate'].get('cwe') != self.cwe:
                    raise ActionError('CANDIDATE_CWE', 'Preserve this worker CWE hypothesis')
                self.integrity.check_candidate(action, self.observed, self.tools.proofs)

    def _future_reserve(self, actions):
        projected = deepcopy(self.context())
        estimates, padding = [], 0
        for action in actions:
            args = action['arguments']
            if action['tool'] == 'inspect_method':
                method = self.tools.methods[args['method_id']]
                first = args.get('start_line', method.start_line)
                last = args.get('end_line', min(first+39, method.end_line))
                lines = self.graph.lines[method.repository_relative_path]
                estimates.append({'evidence': {'method_id': args['method_id'],
                                  'file': method.repository_relative_path, 'start_line': first, 'end_line': last,
                                  'source': '\n'.join(lines[first-1:last]), 'source_hash': 'f'*64,
                                  'evidence_id': 'expand-src-'+'f'*24},
                                  'callable': self.tools.symbols.describe(method)})
            else:
                padding += 1500*args.get('limit', 8) if action['tool'] != 'inspect_dependency_contract' else 32000
        projected['pending_observations'] = estimates
        reserve, _ = self.provider.reservation(self.provider.request_bytes(self.system(), projected), self.cwe)
        return reserve+padding

    def _execute(self, action):
        if action['action'] == 'finish':
            self.done, self.stop_reason = True, 'MODEL_FINISHED'
            return {'status': 'finished'}
        if action['action'] == 'submit_candidate':
            result = ReactiveExpansionAgent._act(self, action)
            if result.get('candidate_id'):
                self.proposals.append({'candidate_id': result['candidate_id'], 'worker': self.cwe,
                                       'draft': action['candidate'], 'support_evidence': action['known_evidence'],
                                       'conditions': action['candidate']['conditions']})
            if self.phase == 'synthesis':
                self.done, self.stop_reason = True, 'SYNTHESIS_SUBMITTED'
            return result
        key = sha(json_bytes([action['tool'], self._canonical_arguments(action['tool'], action['arguments'])]))
        cached = key in self.tool_results
        before = self.tools.shared_runner.tool_calls
        try:
            result = {**self.tool_results[key], 'cached_observation': True} if cached else self.tools.dispatch(
                action['tool'], action['arguments'].copy())
        finally:
            self.action_receipt['actual_tool_executions'] += self.tools.shared_runner.tool_calls-before
        if not cached and result.get('status') != 'invalid_arguments':
            self.tool_results[key] = result
        proof = result.get('evidence', {})
        if result.get('status') == 'supported' and proof.get('method_id'):
            for task in self.tasks:
                if proof['method_id'] in task['target_symbols']:
                    task.update(status='VISITED_NEW_TARGET', result_evidence_id=proof['evidence_id'])
        self.action_receipt['cache_hits'] += int(cached)
        fresh = set(evidence_ids(result))-self.observed
        self.action_receipt['new_evidence_ids'].extend(sorted(fresh))
        self.consecutive_duplicate_count = self.consecutive_duplicate_count+1 if (
            cached and not fresh and self.last_fingerprint == key) else 1 if cached and not fresh else 0
        self.last_fingerprint = key
        if self.consecutive_duplicate_count >= 2:
            self.want_synthesis = True
            self.stop_reason = 'STOPPED_NO_INFORMATION_GAIN'
        return result

    def step(self, stage):
        if self.done:
            raise RuntimeError('Stopped worker cannot restart')
        self.phase = 'synthesis' if stage == 'verification' else stage
        self.integrity.check()
        turn = len(self.ledger)
        context = self.context()
        response = self.provider.ask(stage, self.cwe, self.system(), context)
        self.integrity.check()
        if self.phase != 'synthesis':
            offered = self.coverage.offer(self.cwe, turn, limit=2 if not self.ledger else 6)
            self.observed.update(entry['evidence_id'] for entry in offered)
        self.action_receipt = {'tool_action_attempts': 0, 'actual_tool_executions': 0,
                               'cache_hits': 0, 'new_evidence_ids': []}
        actions, results, accepted = [], [], False
        try:
            actions = parse_actions(response.content)
            self.action_receipt['tool_action_attempts'] = sum(action.get('action') == 'tool' for action in actions)
            self.raw_proposals.extend(action['candidate'] for action in actions
                                      if action.get('action') == 'submit_candidate' and 'candidate' in action)
            self._validate(actions)
            tools = [action for action in actions if action['action'] == 'tool']
            if tools:
                remaining = self.tools.shared_runner.tool_limit-self.tools.shared_runner.tool_calls
                keys = {sha(json_bytes([action['tool'], self._canonical_arguments(action['tool'], action['arguments'])]))
                        for action in tools}
                needed = len(keys-set(self.tool_results))
                if needed > remaining:
                    raise BudgetExceeded('Insufficient tool budget for this complete batch')
                if not self.effect_first and not self.provider.budget.can_followup(stage, self.cwe, self._future_reserve(actions)):
                    self.want_synthesis = True
                    result = {'status': 'DEFERRED_FOR_SYNTHESIS', 'reason': 'Cannot fund consumption of another tool return',
                              'executed': False}
                else:
                    for action in actions:
                        if self.provider.budget.time_left() <= 0:
                            self.want_synthesis = True
                            break
                        self.integrity.check()
                        try:
                            item = self._execute(action)
                        except OSError as error:
                            item = {'status': 'SOURCE_UNAVAILABLE', 'reason': str(error)}
                        self.integrity.check()
                        self.observed.update(evidence_ids(item))
                        results.append(item)
                    result = results[0] if len(results) == 1 else {'status': 'batch_results', 'results': results}
            else:
                result = self._execute(actions[0])
            accepted = True
            self.protocol_errors = 0
        except IntegrityFailure:
            raise
        except BudgetExceeded as error:
            self.want_synthesis = True
            if stage == 'verification':
                self.done, self.stop_reason = True, 'SYNTHESIS_TOOL_OR_RESOURCE_LIMIT'
            result = {'status': 'DEFERRED_FOR_SYNTHESIS', 'reason': str(error), 'executed': False}
        except (ActionError, ValueError, KeyError, TypeError) as error:
            failure = error if isinstance(error, ActionError) else ActionError('ACTION_VALIDATION', str(error)[:600])
            result = failure.record()
            self.protocol_errors += 1
            total = response.usage.get('total_tokens')
            self.protocol_failure_tokens += total if type(total) is int and total >= 0 else 0
            if self.effect_first:
                result['recovery'] = ('Return one JSON object with action, tool, arguments and all required fields, '
                    'or exactly one {"actions":[ACTION,ACTION]} wrapper with action="tool" in each item. '
                    'Use a single submit_candidate or finish object during synthesis.')
            if self.protocol_errors >= (3 if self.effect_first else 2):
                self.done, self.stop_reason = True, 'STOPPED_PROTOCOL_REPEATED'
        row = {'worker': self.cwe, 'stage': stage, 'phase': self.phase, 'turn': turn, 'actions': actions,
               'result': result, 'accepted_response': accepted, 'raw_response': response.content,
               'usage': dict(response.usage), 'stop_reason': self.stop_reason, **self.action_receipt}
        self.ledger.append(row)
        self.provider.journal.append({'event': 'decision', **row})
        if self.effect_first:
            return row
        if self.done or self.want_synthesis or stage == 'verification':
            self.provider.budget.release_followup(self.cwe)
        else:
            try:
                next_reserve, _ = self.provider.reservation(self.provider.request_bytes(self.system(), self.context()), self.cwe)
                self.provider.budget.hold_followup(stage, self.cwe, next_reserve)
            except BudgetExceeded:
                self.want_synthesis = True
        return row

    def enqueue_task(self, task):
        if self.stop_reason == 'STOPPED_PROTOCOL_REPEATED':
            self.done = True
            return
        self.done = False
        self.want_synthesis = False
        if task not in self.tasks:
            self.tasks.append(task)


def run_workers(workers, budget, stage):
    active = [worker for worker in workers if not worker.done]
    for worker in active:
        worker.integrity.check()
    effect_first = getattr(budget, 'effect_first', False)
    if stage == 'exploration' and not effect_first:
        reserves = {}
        for worker in active:
            reserve, _ = worker.provider.reservation(worker.provider.request_bytes(worker.system(), worker.context()), worker.cwe)
            reserves[worker.cwe] = reserve
        shortfall = sum(reserves.values())-(budget.tokens[stage]-budget.used_tokens[stage])
        if shortfall > 0 and budget.idle_tokens('rescan'):
            budget.transfer('rescan', 'exploration', tokens=min(shortfall, budget.idle_tokens('rescan')),
                            requests=0, reason='Protect all four initial worker opportunities using idle allocation')
        budget.hold_worker_starts(reserves)
    if stage == 'verification':
        for worker in active:
            worker.phase = 'synthesis'
        # Return every idle exploration allocation before funding closure.
        if not effect_first:
            for role in list(budget.followups):
                budget.release_followup(role)
            budget.transfer('exploration', 'verification', reason='Exploration closed; consume existing evidence')
            budget.transfer('rescan', 'verification', reason='Rescan closed; no new reads after synthesis')
    rows = []
    while budget.remaining(stage) > 0:
        progressed = False
        for worker in active:
            if worker.done or (worker.want_synthesis and stage != 'verification'):
                continue
            try:
                if effect_first:
                    budget.exploration_slots_for_finalization = sum(
                        not w.done and (w.want_synthesis or any(r['new_evidence_ids'] for r in w.ledger))
                        for w in active)
                rows.append(worker.step(stage))
                progressed = True
            except BudgetExceeded as error:
                worker.want_synthesis = True
                worker.stop_reason = 'BUDGET_PROTECTED_CLOSURE' if stage != 'verification' else 'CLOSURE_ADMISSION_LIMIT'
                if not effect_first:
                    budget.release_followup(worker.cwe)
                if stage == 'verification':
                    worker.done = True
            if budget.time_left() <= 0:
                if effect_first:
                    return rows
                raise BudgetExceeded('Hard runtime allowance exhausted')
        if not progressed:
            break
    return rows
