"""Run the three authorized, byte-for-byte E1 requests once, with a durable ledger."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from seal_k_e1 import load, sha, verify, write


MANIFEST_SHA = 'ce6ede60dca7f012b3541dac6541ecbceb6a6a6530b0b5c17577e17c52d79c78'
PLAN_SHA = 'a87320c66f158752dda2ff216df62f287edf343c85c15c522ea46271a245231f'
ENDPOINT = 'https://api.openlux.ai/v1/chat/completions'
MODEL = 'gpt-6.1-sol'
ARMS = {'B': 18668, 'C': 19934, 'D': 20119}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def append(path, value):
    with path.open('a', encoding='utf-8') as stream:
        stream.write(json.dumps(value, ensure_ascii=False) + '\n')
        stream.flush()
        os.fsync(stream.fileno())


def prepare(root):
    frozen, plan_path = root/'e1-factorial-01', root/'e1-execution-plan.json'
    manifest = frozen/'frozen.sha256'
    if sha(manifest) != MANIFEST_SHA or sha(plan_path) != PLAN_SHA:
        raise ValueError('Authorized manifest or plan differs')
    verify(manifest, frozen)
    plan = load(plan_path)
    assert plan['endpoint'] == ENDPOINT and plan['model'] == MODEL
    assert plan['max_new_requests'] == 3 and plan['total_admission_tokens_estimate'] == sum(ARMS.values())
    assert all(plan['arms'][arm]['max_new_requests'] == 1 and
               plan['arms'][arm]['admission_tokens_estimate'] == reserve for arm, reserve in ARMS.items())
    assert plan['shared_historical_prefix']['requests'] + 1 <= plan['per_arm_original_limits']['requests']
    assert plan['shared_historical_prefix']['tokens'] + max(ARMS.values()) <= plan['per_arm_original_limits']['tokens']
    assert plan['shared_historical_prefix']['provider_seconds'] + 120 <= plan['per_arm_original_limits']['seconds']
    bodies = {arm: (frozen/f'{arm}.request.json').read_bytes() for arm in ARMS}
    for body in bodies.values():
        payload = json.loads(body)
        assert payload['model'] == MODEL and payload['max_completion_tokens'] == 4096
        assert payload['response_format'] == {'type': 'json_object'}
        assert [row['role'] for row in payload['messages']] == ['system', 'user']
    return plan, bodies


def run(root, plan, bodies, env_file):
    from dotenv import dotenv_values
    key = os.environ.get('OPENLUX_API_KEY') or dotenv_values(env_file).get('OPENLUX_API_KEY')
    if not key:
        raise ValueError('Configured provider credential unavailable')
    # Exclusive creation prevents a resumed command from making a second paid request.
    output = root/'e1-online-01'
    output.mkdir(mode=0o700)
    journal = output/'request-journal.jsonl'
    write(output/'admission.json', {'endpoint': ENDPOINT, 'model': MODEL, 'body_manifest_sha256': MANIFEST_SHA,
          'plan_sha256': PLAN_SHA, 'runner_sha256': sha(Path(__file__)), 'authorized_new_requests': 3,
          'authorized_arms': ARMS, 'historical_A_reused': True, 'retry': False})
    opener = build_opener(NoRedirect)
    prefix = plan['shared_historical_prefix']['tokens']
    reserved_total = plan['total_admission_tokens_estimate']
    charged_total, result = 0, []
    for arm, body in bodies.items():
        reserve = ARMS[arm]
        if charged_total + reserve > reserved_total:
            result.append({'arm': arm, 'status': 'NOT_STARTED_AGGREGATE_ADMISSION_LIMIT'})
            continue
        record = {'arm': arm, 'body_sha256': hashlib.sha256(body).hexdigest(), 'reserved_tokens': reserve}
        request = Request(ENDPOINT, data=body, method='POST', headers={
            'Content-Type': 'application/json', 'Authorization': f'Bearer {key}'})
        append(journal, {'event': 'request_started', 'unix_time': time.time(), **record})
        started = time.monotonic()
        try:
            with opener.open(request, timeout=120) as reply:
                raw = reply.read(128*1024+1)
                status = reply.status
        except (HTTPError, URLError, OSError) as error:
            if isinstance(error, HTTPError):
                status = error.code
                error.close()
            else:
                status = None
            row = {'status': 'PROVIDER_FAILURE', 'error_type': type(error).__name__, 'http_status': status,
                   'charged_or_reserved_tokens': reserve, 'reported_tokens': None}
        else:
            (output/f'{arm}.provider-response.json').write_bytes(raw)
            row = {'status': 'RESPONSE_PROTOCOL_ERROR', 'http_status': status, 'reported_tokens': None,
                   'charged_or_reserved_tokens': reserve}
            try:
                if len(raw) > 128*1024:
                    raise ValueError('Response transport cap exceeded')
                response = json.loads(raw)
                usage = response['usage']
                tokens = usage['total_tokens']
                if type(tokens) is not int or tokens < 0:
                    raise ValueError('Token accounting is invalid')
                row.update(reported_tokens=tokens, charged_or_reserved_tokens=tokens, usage=usage)
                if response['model'] != MODEL:
                    raise ValueError('Unexpected provider model')
                choice = response['choices'][0]
                content = choice['message']['content']
                if not isinstance(content, str) or len(content.encode()) > 16384:
                    raise ValueError('Model output format or size differs')
                decoded = json.loads(content)
                if not isinstance(decoded, dict) or any(not isinstance(decoded.get(field, []), list)
                    for field in ('candidates', 'requests', 'leads')):
                    raise ValueError('A1 Reasoning output protocol mismatch')
                row.update(status='COMPLETED', finish_reason=choice.get('finish_reason'),
                           model=response['model'], reported_cost=response.get('cost'),
                           logical_branch_tokens=prefix+tokens)
                if prefix+tokens > plan['per_arm_original_limits']['tokens'] or charged_total+tokens > reserved_total:
                    row['status'] = 'REPORTED_USAGE_LIMIT_EXCEEDED'
            except (AttributeError, KeyError, IndexError, TypeError, ValueError) as error:
                row['error_type'] = type(error).__name__
        row.update(record, duration_s=round(time.monotonic()-started, 3))
        append(journal, {'event': 'response_or_stop', **row})
        charged_total += row['charged_or_reserved_tokens']
        result.append(row)
    write(output/'execution.json', {'new_requests': sum('body_sha256' in row for row in result),
          'reported_tokens': sum(row.get('reported_tokens') or 0 for row in result),
          'charged_or_reserved_tokens': charged_total, 'tools_dispatched': 0, 'arms': result})
    (output/'execution.sha256').write_text(''.join(f'{sha(f)}  {f.name}\n' for f in sorted(output.iterdir())), encoding='utf-8')
    print(json.dumps(load(output/'execution.json'), indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--credential-file', type=Path)
    args = parser.parse_args()
    plan, bodies = prepare(args.root)
    if args.credential_file is None:
        print('Authorization scope and three byte-exact request bodies verified. No provider calls.')
    else:
        run(args.root, plan, bodies, args.credential_file)


if __name__ == '__main__':
    main()
