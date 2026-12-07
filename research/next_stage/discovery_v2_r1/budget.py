"""Transfer idle allocations while protecting closure, in-flight usage and followups."""
import time

from research.next_stage.discovery_v2_repair02.budget import (
    SharedBudget as BudgetBase, JournaledProvider as ProviderBase, RequestFailed,
)
from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded


class SharedBudget(BudgetBase):
    def __post_init__(self):
        super().__post_init__()
        self.followups = {}
        self.closing_reserves = {}

    def held(self, stage, exclude=''):
        return sum(row['tokens'] for role, row in self.followups.items()
                   if row['stage'] == stage and role != exclude)

    def idle_tokens(self, stage):
        starters = self.initial_worker_reserves if stage == 'exploration' else self.closing_reserves if stage == 'verification' else {}
        return max(0, self.tokens[stage]-self.used_tokens[stage]-self.held(stage)-sum(starters.values()))

    def transfer(self, source, target, *, tokens=None, requests=None, reason):
        if source == 'verification' and target != 'verification':
            raise ValueError('Closure and verification allocation is protected')
        tokens = self.idle_tokens(source) if tokens is None else tokens
        requests = max(0, self.remaining(source)-sum(row['stage'] == source for row in self.followups.values())) if requests is None else requests
        if tokens < 0 or tokens > self.idle_tokens(source) or requests < 0 or requests > self.remaining(source):
            raise BudgetExceeded('Only unconsumed, unreserved allocations may be transferred')
        self.tokens[source] -= tokens
        self.tokens[target] += tokens
        self.requests[source] -= requests
        self.requests[target] += requests
        self.events.append({'event': 'allocation_transfer', 'source': source, 'target': target,
                            'tokens': tokens, 'requests': requests, 'trigger': reason})

    def release_followup(self, role):
        released = self.followups.pop(role, None)
        if released:
            self.events.append({'event': 'followup_released', 'worker': role, **released})
        return released

    def can_followup(self, stage, role, reserve):
        starters = self.initial_worker_reserves if stage == 'exploration' else {}
        held = self.held(stage, role)+sum(value for worker, value in starters.items() if worker != role)
        slots = sum(row['stage'] == stage for worker, row in self.followups.items() if worker != role)
        slots += sum(worker != role for worker in starters)
        accepted = (self.remaining(stage) > slots
                and sum(self.requests.values())-sum(self.used_requests.values()) > 2
                and self.used_tokens[stage]+reserve+held <= self.tokens[stage]
                and sum(self.used_tokens.values())+reserve+held <= self.token_limit)
        self.events.append({'event': 'followup_admission', 'stage': stage, 'worker': role,
            'accepted': accepted, 'requested_tokens': reserve, 'other_planning_holds': held,
            'other_request_slots': slots, 'reported_usage': dict(self.actual_usage),
            'unsettled_reservations': dict(self.unsettled_tokens),
            'inflight_reservations': {s: self.used_tokens[s]-self.actual_usage[s]-self.unsettled_tokens[s]
                                      for s in self.tokens},
            'stage_token_caps': dict(self.tokens), 'charged_or_reserved': dict(self.used_tokens),
            'stage_request_caps': dict(self.requests), 'used_requests': dict(self.used_requests),
            'startup_holds': dict(starters), 'followup_holds': {k:dict(v) for k,v in self.followups.items()},
            'protected_verification_tokens': self.tokens['verification'], 'protected_global_request_slots': 2})
        return accepted

    def hold_followup(self, stage, role, reserve):
        if not self.can_followup(stage, role, reserve):
            raise BudgetExceeded('No allocation to consume another tool observation')
        self.followups[role] = {'stage': stage, 'tokens': reserve}
        self.events.append({'event': 'followup_reserved', 'stage': stage, 'worker': role, 'tokens': reserve})

    def admission(self, stage, reserve, role=''):
        held = self.held(stage, role)
        closing = sum(value for worker, value in self.closing_reserves.items() if worker != role) if stage == 'verification' else 0
        if self.used_tokens[stage]+reserve+held+closing > self.tokens[stage]:
            raise BudgetExceeded('Other workers retain their next response allocation')
        if stage in {'exploration', 'rescan'} and not role.startswith('A1_'):
            if sum(self.requests.values())-sum(self.used_requests.values()) <= 2:
                raise BudgetExceeded('Two requests remain protected for closure and verification')
        if stage == 'verification' and role.startswith('CWE-') and self.remaining(stage) <= 1:
            raise BudgetExceeded('One remaining closure request is protected for A1 Verification')
        if stage == 'verification' and role.startswith('CWE-') and self.used_tokens[stage]+reserve+12000 > self.tokens[stage]:
            raise BudgetExceeded('Verification retains a 12000-token admission reserve during worker closure')
        super().admission(stage, reserve, role)
        self.release_followup(role)
        self.closing_reserves.pop(role, None)

    def snapshot(self):
        return {**super().snapshot(), 'followup_reservations': dict(self.followups),
                'closing_start_reserves': dict(self.closing_reserves)}


class JournaledProvider(ProviderBase):
    read_timeout_seconds = 180.0

    def reservation(self, body, role):
        estimate, method = super().reservation(body, role if role.startswith('A1_') else 'A1_'+role)
        if not role.startswith('A1_'):
            return max(estimate, self.reserve_bytes(body)), 'max_A1_estimate_and_utf8_byte_bound'
        return estimate, method


class EffectFirstBudget(BudgetBase):
    """One physical ledger, with the original A1 limits nested inside it."""

    effect_first = True
    token_cap = 1_500_000
    request_cap = 128
    a1_token_cap = 300_000
    a1_request_cap = 28

    def __init__(self, *, deadline=None):
        super().__init__(requests={'mapping':128,'exploration':0,'verification':0,'rescan':0},
                         tokens={'mapping':self.token_cap,'exploration':0,'verification':0,'rescan':0},
                         tool_limit=512,wall_seconds=7200,token_limit=self.token_cap)
        if deadline is not None:
            self.started = deadline-self.wall_seconds
        self.a1_deadline = None
        self.a1_active = False
        self.exploration_slots_for_finalization = 0

    def __post_init__(self):
        # Stage keys are telemetry buckets; only the global caps apply.
        pass

    def begin_a1(self):
        self.a1_active = True
        self.a1_deadline = time.monotonic()+1200

    def end_a1(self):
        self.a1_active = False

    def time_left(self):
        left = super().time_left()
        return min(left,self.a1_deadline-time.monotonic()) if self.a1_active else left

    def remaining(self, stage):
        left = self.request_cap-sum(self.used_requests.values())
        if self.a1_active:
            return min(left,self.a1_request_cap-self.used_requests['mapping'])
        return left

    def token_headroom(self):
        left = self.token_cap-sum(self.used_tokens.values())
        return min(left,self.a1_token_cap-self.used_tokens['mapping']) if self.a1_active else left

    def admission(self, stage, reserve, role=''):
        slots = self.exploration_slots_for_finalization if stage in {'exploration','rescan'} else 0
        if (type(reserve) is not int or reserve < 0 or self.overrun or self.time_left() <= 0
                or self.remaining(stage) <= slots or reserve > self.token_headroom()):
            self.events.append({'event':'admission_denied','stage':stage,'role':role,
                'requested_tokens':reserve,'available_tokens':self.token_headroom(),
                'request_headroom':self.remaining(stage),'finalization_request_slots':slots,
                'charged_or_reserved':dict(self.used_tokens),'unsettled_reservations':dict(self.unsettled_tokens)})
            raise BudgetExceeded('Complete request cannot enter the remaining shared allowance')
        self.used_requests[stage] += 1
        self.used_tokens[stage] += reserve
        if role.startswith('CWE-'):
            self.worker_requests[role] = self.worker_requests.get(role,0)+1
        self.events.append({'event':'admitted','stage':stage,'role':role,'reserved_tokens':reserve})

    def settle(self, stage, reserve, usage, role=''):
        total = usage.get('total_tokens')
        if type(total) is int and total >= 0:
            self.actual_usage[stage] += total
            self.used_tokens[stage] += total-reserve
            self.worker_usage[role] = self.worker_usage.get(role,0)+total
            if total > reserve:
                self.events.append({'event':'provider_usage_over_estimate','stage':stage,'role':role,
                    'reserved_tokens':reserve,'actual_tokens':total,'difference':total-reserve})
        else:
            self.unsettled += 1
            self.unsettled_tokens[stage] += reserve
        self.overrun = sum(self.used_tokens.values()) > self.token_cap
        self.events.append({'event':'settled','stage':stage,'role':role,'usage':dict(usage),
            'reserved_tokens':reserve,'charged_or_reserved':self.used_tokens[stage],
            'usage_unsettled':type(total) is not int or total < 0})

    def snapshot(self):
        return {'total_token_cap':self.token_cap,'total_request_cap':self.request_cap,'tool_limit':self.tool_limit,
            'wall_seconds':self.wall_seconds,'requests':dict(self.used_requests),
            'actual_usage_tokens':dict(self.actual_usage),'charged_or_reserved_tokens':dict(self.used_tokens),
            'remaining_global_tokens':max(0,self.token_cap-sum(self.used_tokens.values())),
            'remaining_global_requests':self.request_cap-sum(self.used_requests.values()),
            'unsettled_requests':self.unsettled,'unsettled_reserved_tokens':dict(self.unsettled_tokens),
            'inflight_reserved_tokens':{s:self.used_tokens[s]-self.actual_usage[s]-self.unsettled_tokens[s] for s in self.tokens},
            'worker_requests':dict(self.worker_requests),'worker_usage_tokens':dict(self.worker_usage),
            'provider_usage_overrun':self.overrun,'stage_partitions':None}


def openlux_sdk_transport(api_key, output, *, client=None, request_limit=28):
    """Use the proven SDK options; no probe, retry or alternate endpoint."""
    if not api_key or any(c in api_key for c in '\r\n'):
        raise ValueError('Credential must be supplied out of band')
    import httpx
    from openai import OpenAI
    from contextlib import contextmanager
    from research.next_stage.discovery_v2_r1_rerun.durable import write, write_bytes
    from research.next_stage.expansion_agent.react import ENDPOINT, MODEL, sha
    from java_vuln_research.work1_agent.harness import ModelTurn, PolicyError

    @contextmanager
    def configured():
        owned = client is None
        shared = client or OpenAI(api_key=api_key, base_url='https://api.openlux.ai/v1', max_retries=0,
                                 timeout=httpx.Timeout(180.0, connect=15.0, write=30.0, pool=15.0))
        if shared.max_retries != 0:
            raise ValueError('SDK retries must be zero')
        sequence = 0

        def send(endpoint, body, remaining):
            nonlocal sequence
            if endpoint != ENDPOINT or remaining <= 0:
                raise ValueError('Unexpected endpoint or expired deadline')
            sequence += 1
            if sequence > request_limit:
                raise ValueError('Physical request limit')
            timeout = httpx.Timeout(min(180.0, remaining), connect=min(15.0, remaining),
                                    write=min(30.0, remaining), pool=min(15.0, remaining))
            payload = __import__('json').loads(body)
            if payload['model'] != MODEL or payload['max_completion_tokens'] != 4096:
                raise ValueError('Frozen model configuration mismatch')
            prefix = output/f'{sequence:02d}'
            record = {'physical_request': sequence, 'base_url':'https://api.openlux.ai/v1',
                      'max_retries':0, 'timeout':timeout.as_dict(), 'provider_body_sha256':sha(body)}

            def capture_request(request):
                raw = request.content
                if api_key.encode() in raw:
                    raise PolicyError('Credential unexpectedly entered request content')
                write_bytes(prefix.with_suffix('.request.json'), raw)
                record.update(actual_request_sha256=sha(raw), effective_timeout=request.extensions.get('timeout'),
                              method=request.method, url=str(request.url))

            try:
                raw = shared.chat.completions.with_raw_response.create(**payload, timeout=timeout)
                response = raw.http_response
                capture_request(response.request)
                content = response.content
                if api_key.encode() in content:
                    raise PolicyError('Credential unexpectedly entered response content')
                write_bytes(prefix.with_suffix('.response.json'),content)
                record.update(http_status=response.status_code, request_id=response.headers.get('x-request-id'),
                              response_sha256=sha(content))
                envelope = __import__('json').loads(content)
                choice = envelope['choices'][0]
                text = choice['message']['content']
                usage = envelope.get('usage') or {}
                if (envelope.get('model') != MODEL or not isinstance(text,str)
                        or len(text.encode())>16384 or not isinstance(usage,dict)):
                    raise PolicyError('Unexpected model response fields')
                return ModelTurn(text,usage,{'finish_reason':choice.get('finish_reason'),
                                            'response_sha256':sha(content),'transport_record':prefix.name})
            except Exception as error:
                request = getattr(error,'request',None)
                if request is not None:
                    capture_request(request)
                response = getattr(error,'response',None)
                if response is not None:
                    content = response.content.replace(api_key.encode(),b'[REDACTED]')
                    write_bytes(prefix.with_suffix('.response.json'),content)
                    record.update(http_status=response.status_code,response_sha256=sha(content))
                record.update(error_type=type(error).__name__,error=str(error).replace(api_key,'[REDACTED]'))
                raise RuntimeError(type(error).__name__+': '+str(error).replace(api_key,'[REDACTED]')) from None
            finally:
                write(prefix.with_suffix('.transport.json'),record)

        try:
            yield send
        finally:
            if owned:
                shared.close()
    return configured()
