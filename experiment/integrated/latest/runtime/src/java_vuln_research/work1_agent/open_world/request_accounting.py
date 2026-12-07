"""Usage settlement is independent of accepting a model answer.

Failed known responses retain the unused part of their original reservation.
No historical ledger is edited; legacy FIFO response records remain supported.
"""
import json


def provider_usage(raw, max_bytes):
    if len(raw) > max_bytes:
        return None
    try:
        packet = json.loads(raw)
        usage = packet.get('usage')
        if not isinstance(usage, dict):
            return None
        values = [usage.get(k) for k in ('prompt_tokens', 'completion_tokens', 'total_tokens')]
        if any(type(v) is not int or v < 0 for v in values) or sum(values[:2]) != values[2]:
            return None
        return usage
    except (ValueError, TypeError, AttributeError):
        return None


def summarize(events):
    requests = []
    by_id = {}
    for event in events:
        kind = event['event']
        if kind == 'request_started':
            identity = event.get('request_id', 'legacy-' + str(len(requests)))
            if identity in by_id:
                raise ValueError('Duplicate physical request ID')
            reserve = event['reserved_tokens']
            if type(reserve) is not int or reserve < 0:
                raise ValueError('Invalid request reservation')
            row = dict(request_id=identity, reserve=reserve, role=event.get('role','LEGACY_UNSPECIFIED'), actual=None, response=False)
            requests.append(row)
            by_id[identity] = row
        elif kind in ('usage_settled', 'response', 'response_received'):
            identity = event.get('request_id')
            row = by_id.get(identity) if identity is not None else next((r for r in requests if not r['response']), None)
            if row is None:
                raise ValueError('Settlement/response without matching physical request')
            charged = event.get('charged_tokens', row['reserve'])
            if type(charged) is not int or charged < 0:
                raise ValueError('Invalid charged usage')
            if row['actual'] is not None and row['actual'] != charged:
                raise ValueError('Conflicting request usage settlement')
            if kind == 'response' and row['response']:
                raise ValueError('Duplicate accepted response')
            if kind!='response_received' or event.get('usage_known'):row['actual'] = charged
            if kind == 'response' or kind=='response_received' and event.get('usage_known'):
                row['response'] = True
    purpose = {}
    for row in requests:
        purpose[row['role']] = purpose.get(row['role'], 0) + (row['actual'] or 0)
    holds = sum(max(0, r['reserve'] - (r['actual'] or 0)) for r in requests if not r['response'])
    reported = sum(r['actual'] or 0 for r in requests)
    return dict(physical_requests=len(requests), successful_responses=sum(r['response'] for r in requests),
                reported_tokens=reported, held_reservations=holds, accounted_tokens=reported + holds,
                unsettled_requests=sum(not r['response'] for r in requests), purpose_usage=purpose)
