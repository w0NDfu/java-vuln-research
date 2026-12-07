"""Explicit per-arm caps, durable byte admission, and actual usage settlement."""
from dataclasses import dataclass, field
from types import SimpleNamespace
import json
import os
import time

from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded, RequestJournal, request_reserve
from research.next_stage.discovery_v2.project_mapping.graph import label_neutral
from research.next_stage.expansion_agent.react import BUDGET, ENDPOINT, MODEL, json_bytes, sha


STAGES = ('mapping', 'exploration', 'verification', 'rescan')
REQUESTS = dict(zip(STAGES, (7, 10, 8, 3)))
TOKENS = dict(zip(STAGES, (15_000, 65_000, 55_000, 15_000)))
TOTAL_TOKENS = 150_000


class RequestFailed(RuntimeError):
    """A physical failure ends this execution. Its reservation remains charged."""


@dataclass
class SharedBudget:
    requests: dict = field(default_factory=lambda: REQUESTS.copy())
    tokens: dict = field(default_factory=lambda: TOKENS.copy())
    tool_limit: int = 128
    wall_seconds: int = 1200
    token_limit: int = TOTAL_TOKENS
    started: float = field(default_factory=time.monotonic, init=False)
    used_requests: dict = field(default_factory=lambda: dict.fromkeys(STAGES, 0), init=False)
    used_tokens: dict = field(default_factory=lambda: dict.fromkeys(STAGES, 0), init=False)
    actual_usage: dict = field(default_factory=lambda: dict.fromkeys(STAGES, 0), init=False)
    unsettled_tokens: dict = field(default_factory=lambda: dict.fromkeys(STAGES, 0), init=False)
    worker_requests: dict = field(default_factory=dict, init=False)
    worker_usage: dict = field(default_factory=dict, init=False)
    initial_worker_reserves: dict = field(default_factory=dict, init=False)
    unsettled: int = field(default=0, init=False)
    overrun: bool = field(default=False, init=False)
    events: list = field(default_factory=list, init=False)

    def __post_init__(self):
        if type(self.token_limit) is not int or not 1 <= self.token_limit <= BUDGET['tokens']:
            raise ValueError('Invalid per-arm token cap')
        for allocation, maximum in ((self.requests, 28), (self.tokens, self.token_limit)):
            if (set(allocation) != set(STAGES) or any(type(n) is not int or n < 0 for n in allocation.values())
                    or sum(allocation.values()) > maximum):
                raise ValueError('Invalid shared stage allocation')
        if (type(self.tool_limit) is not int or type(self.wall_seconds) is not int
                or not 1 <= self.tool_limit <= 128 or not 1 <= self.wall_seconds <= 1200):
            raise ValueError('Invalid shared tool or wall budget')

    def remaining(self, stage):
        return min(self.requests[stage]-self.used_requests[stage],
                   sum(self.requests.values())-sum(self.used_requests.values()))

    def time_left(self):
        return self.wall_seconds-(time.monotonic()-self.started)

    def hold_worker_starts(self, reservations):
        if (len(reservations) > self.remaining('exploration')
                or sum(reservations.values())+self.used_tokens['exploration'] > self.tokens['exploration']):
            raise BudgetExceeded('All four worker starts must fit the shared exploration pool')
        self.initial_worker_reserves = dict(reservations)
        self.events.append({'event': 'worker_starts_reserved', 'reservations': dict(reservations)})

    def admission(self, stage, reserve, role=''):
        held = sum(value for worker, value in self.initial_worker_reserves.items() if worker != role)
        if (type(reserve) is not int or reserve < 0 or self.overrun or self.time_left() <= 0
                or self.remaining(stage) <= 0
                or self.used_tokens[stage]+reserve+(held if stage == 'exploration' else 0) > self.tokens[stage]
                or sum(self.used_tokens.values())+reserve > self.token_limit):
            self.events.append({'event': 'admission_denied', 'stage': stage, 'role': role, 'reserve': reserve})
            raise BudgetExceeded(f'{stage} admission limit')
        self.used_requests[stage] += 1
        self.used_tokens[stage] += reserve
        if stage == 'exploration' and role.startswith('CWE-'):
            self.worker_requests[role] = self.worker_requests.get(role, 0)+1
            self.initial_worker_reserves.pop(role, None)
        self.events.append({'event': 'admitted', 'stage': stage, 'role': role, 'reserved_tokens': reserve})

    def settle(self, stage, reserve, usage, role=''):
        total = usage.get('total_tokens')
        if type(total) is not int or total < 0:
            self.unsettled += 1
            self.unsettled_tokens[stage] += reserve
        else:
            self.actual_usage[stage] += total
            self.used_tokens[stage] += total-reserve
            self.worker_usage[role] = self.worker_usage.get(role, 0)+total
        self.overrun = self.used_tokens[stage] > self.tokens[stage] or sum(self.used_tokens.values()) > self.token_limit
        self.events.append({'event': 'settled', 'stage': stage, 'role': role, 'usage': dict(usage),
                            'charged_or_reserved': self.used_tokens[stage]})

    def snapshot(self):
        return {'stage_request_caps': self.requests.copy(), 'stage_token_caps': self.tokens.copy(),
                'total_token_cap': self.token_limit, 'requests': self.used_requests.copy(),
                'charged_or_reserved_tokens': self.used_tokens.copy(), 'actual_usage_tokens': self.actual_usage.copy(),
                'remaining_tokens': {s: self.tokens[s]-self.used_tokens[s] for s in STAGES},
                'initial_worker_reserves': self.initial_worker_reserves.copy(),
                'worker_requests': self.worker_requests.copy(), 'worker_usage_tokens': self.worker_usage.copy(),
                'unsettled_requests': self.unsettled, 'unsettled_reserved_tokens': self.unsettled_tokens.copy(),
                'provider_usage_overrun': self.overrun}


class JournaledProvider:
    def __init__(self, output, budget, transport, binding, *, integrity=None):
        self.output, self.budget, self.transport = output, budget, transport
        self.integrity, self.failed = integrity, False
        self.journal = RequestJournal(output/'requests.jsonl', max_requests=sum(budget.requests.values()),
                                      max_tokens=budget.token_limit, max_seconds=budget.wall_seconds, binding=binding)
        if self.journal.requests:
            raise ValueError('A prepared execution cannot be resumed or retried in place')

    def request_bytes(self, system, context):
        context = json.loads(label_neutral(json_bytes(context).decode('utf-8')))
        return json_bytes({'model': MODEL, 'max_completion_tokens': BUDGET['completion_tokens'],
                           'response_format': {'type': 'json_object'}, 'messages': [
                               {'role': 'system', 'content': system},
                               {'role': 'user', 'content': json_bytes(context).decode('utf-8')}]})

    @staticmethod
    def reserve_bytes(body):
        return len(body)+BUDGET['completion_tokens']+512

    def reservation(self, body, role):
        if role.startswith('A1_'):
            # Reuse A1's frozen estimator over the complete, serialized message bytes.
            payload = json.loads(body)
            system = payload['messages'][0]['content']
            context = json.loads(payload['messages'][1]['content'])
            return request_reserve(context, SimpleNamespace(system_prompt=system,
                                   max_output_tokens=payload['max_completion_tokens']))
        return self.reserve_bytes(body), 'utf8_bytes_plus_completion_and_512'

    def ask(self, stage, role, system, context):
        if self.transport is None:
            raise PermissionError('Offline preparation has no model transport')
        if self.failed:
            raise RequestFailed('Previous physical request failed. Automatic retry is disabled')
        if self.integrity:
            self.integrity.check()
        body = self.request_bytes(system, context)
        reserve, method = self.reservation(body, role)
        self.budget.admission(stage, reserve, role)
        digest = sha(body)
        path = self.output/f'request-{sum(self.budget.used_requests.values()):02d}.json'
        with path.open('xb') as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        self.journal.append({'event': 'request_started', 'stage': stage, 'role': role, 'request_key': digest,
                             'request_file': path.name, 'body_bytes': len(body),
                             'reserved_tokens': reserve, 'reserve_method': method})
        self.journal.requests += 1
        self.journal.tokens += reserve
        started = time.monotonic()
        try:
            turn = self.transport(ENDPOINT, body, max(0.001, min(self.budget.time_left(),
                                  getattr(self, 'read_timeout_seconds', 120))))
        except Exception as error:
            self.failed = True
            self.budget.settle(stage, reserve, {}, role)
            self.journal.append({'event': 'request_failed', 'stage': stage, 'role': role, 'request_key': digest,
                                 'error_type': type(error).__name__, 'reason': str(error),
                                 'usage_unsettled': True, 'charged_or_reserved_tokens': reserve,
                                 'elapsed_s': time.monotonic()-started})
            raise RequestFailed(str(error)) from error
        self.budget.settle(stage, reserve, turn.usage, role)
        total = turn.usage.get('total_tokens')
        charged = total if type(total) is int and total >= 0 else reserve
        self.journal.tokens += charged-reserve
        self.journal.append({'event': 'response', 'stage': stage, 'role': role, 'request_key': digest,
                             'content': turn.content, 'usage': dict(turn.usage), 'metadata': dict(turn.metadata),
                             'reserved_tokens': reserve, 'charged_tokens': charged,
                             'elapsed_s': time.monotonic()-started})
        if self.integrity:
            self.integrity.check()
        if self.budget.overrun or self.budget.time_left() <= 0:
            raise BudgetExceeded('Provider response exhausted resource budget')
        return turn
