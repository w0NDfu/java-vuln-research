"""One physical budget per arm and project."""
from dataclasses import dataclass, field
import json
import os
import time

from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded, RequestJournal
from research.next_stage.expansion_agent.react import BUDGET, ENDPOINT, MODEL, json_bytes, sha


STAGES = ('mapping', 'exploration', 'verification', 'rescan')
REQUESTS = dict(zip(STAGES, (7, 10, 8, 3)))
TOKENS = dict(zip(STAGES, (75_000, 105_000, 90_000, 30_000)))


@dataclass
class SharedBudget:
    requests: dict = field(default_factory=lambda: REQUESTS.copy())
    tokens: dict = field(default_factory=lambda: TOKENS.copy())
    tool_limit: int = BUDGET['tool_calls']
    wall_seconds: int = BUDGET['wall_seconds']
    started: float = field(default_factory=time.monotonic, init=False)
    used_requests: dict = field(default_factory=lambda: dict.fromkeys(STAGES, 0), init=False)
    used_tokens: dict = field(default_factory=lambda: dict.fromkeys(STAGES, 0), init=False)
    unsettled: int = field(default=0, init=False)
    overrun: bool = field(default=False, init=False)
    initial_worker_reserves: dict = field(default_factory=dict, init=False)

    def __post_init__(self):
        for allocation, maximum in ((self.requests, BUDGET['total_requests']), (self.tokens, BUDGET['tokens'])):
            if (set(allocation) != set(STAGES) or any(type(n) is not int or n < 0 for n in allocation.values())
                    or sum(allocation.values()) > maximum):
                raise ValueError('Invalid shared stage allocation')
        for value, maximum in ((self.tool_limit, BUDGET['tool_calls']), (self.wall_seconds, BUDGET['wall_seconds'])):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError('Invalid shared tool or wall budget')

    def remaining(self, stage):
        return min(self.requests[stage]-self.used_requests[stage],
                   sum(self.requests.values())-sum(self.used_requests.values()))

    def time_left(self):
        return self.wall_seconds-(time.monotonic()-self.started)

    def admission(self, stage, reserve):
        if (self.overrun or self.time_left() <= 0 or self.remaining(stage) <= 0
                or self.used_tokens[stage]+reserve > self.tokens[stage]
                or sum(self.used_tokens.values())+reserve > BUDGET['tokens']):
            raise BudgetExceeded(f'{stage} admission limit')
        self.used_requests[stage] += 1
        self.used_tokens[stage] += reserve

    def settle(self, stage, reserve, usage):
        total = usage.get('total_tokens')
        if type(total) is not int or total < 0:
            self.unsettled += 1
            return
        self.used_tokens[stage] += total-reserve
        self.overrun = (self.used_tokens[stage] > self.tokens[stage]
                        or sum(self.used_tokens.values()) > BUDGET['tokens'])

    def snapshot(self):
        return {'requests': dict(self.used_requests), 'charged_or_reserved_tokens': dict(self.used_tokens),
                'unsettled_requests': self.unsettled, 'provider_usage_overrun': self.overrun}


class JournaledProvider:
    def __init__(self, output, budget, transport, binding):
        self.output, self.budget, self.transport = output, budget, transport
        self.journal = RequestJournal(output/'requests.jsonl', max_requests=BUDGET['total_requests'],
                                      max_tokens=BUDGET['tokens'], max_seconds=budget.wall_seconds, binding=binding)

    def request_bytes(self, system, context):
        from .project_mapping.graph import label_neutral
        context = json.loads(label_neutral(json_bytes(context).decode()))
        return json_bytes({'model': MODEL, 'max_completion_tokens': BUDGET['completion_tokens'],
                           'response_format': {'type': 'json_object'}, 'messages': [
                               {'role': 'system', 'content': system},
                               {'role': 'user', 'content': json_bytes(context).decode('utf-8')}]})

    def ask(self, stage, role, system, context):
        if self.transport is None:
            raise PermissionError('No model transport in offline mode')
        body = self.request_bytes(system, context)
        reserve = len(body)+BUDGET['completion_tokens']+512
        if stage == 'exploration':
            held = sum(value for worker, value in self.budget.initial_worker_reserves.items() if worker != role)
            if self.budget.used_tokens[stage]+reserve+held > self.budget.tokens[stage]:
                raise BudgetExceeded('Other workers retain their first-request token allowance')
        self.budget.admission(stage, reserve)
        if stage == 'exploration':
            self.budget.initial_worker_reserves.pop(role, None)
        digest = sha(body)
        number = sum(self.budget.used_requests.values())
        path = self.output/f'request-{number:02d}.json'
        with path.open('xb') as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        self.journal.append({'event': 'request_started', 'stage': stage, 'role': role, 'request_key': digest,
                             'request_file': path.name, 'reserved_tokens': reserve})
        started = time.monotonic()
        try:
            turn = self.transport(ENDPOINT, body, max(0.001, min(self.budget.time_left(), 120)))
        except Exception as error:
            self.budget.unsettled += 1
            self.journal.append({'event': 'request_failed', 'stage': stage, 'role': role, 'request_key': digest,
                                 'error_type': type(error).__name__, 'elapsed_s': time.monotonic()-started})
            raise
        self.budget.settle(stage, reserve, turn.usage)
        total = turn.usage.get('total_tokens')
        self.journal.append({'event': 'response', 'stage': stage, 'role': role, 'request_key': digest,
                             'content': turn.content, 'usage': dict(turn.usage), 'metadata': dict(turn.metadata),
                             'reserved_tokens': reserve, 'charged_tokens': total if type(total) is int and total >= 0 else reserve,
                             'elapsed_s': time.monotonic()-started})
        if self.budget.overrun or self.budget.time_left() <= 0:
            raise BudgetExceeded('Provider response exhausted resource budget')
        return turn
