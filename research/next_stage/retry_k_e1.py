"""One explicitly authorized D retry, retaining the timed-out attempt's ledger."""
import argparse
import hashlib
import json
import os
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener

from run_k_e1 import ENDPOINT, MODEL, NoRedirect, append, prepare
from seal_k_e1 import load, sha, verify, write


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--credential-file', type=Path, required=True)
    args = parser.parse_args()
    root = args.root
    plan, bodies = prepare(root)
    previous = root/'e1-online-01'
    verify(previous/'execution.sha256', previous)
    failure = next(row for row in load(previous/'execution.json')['arms'] if row['arm']=='D')
    assert failure['status']=='PROVIDER_FAILURE' and failure['error_type']=='TimeoutError'
    assert failure['reported_tokens'] is None
    body, reserve = bodies['D'], 20119
    assert plan['shared_historical_prefix']['tokens']+reserve <= 300000
    from dotenv import dotenv_values
    key = os.environ.get('OPENLUX_API_KEY') or dotenv_values(args.credential_file).get('OPENLUX_API_KEY')
    if not key:
        raise ValueError('Provider credential unavailable')
    output = root/'e1-d-retry-01'
    output.mkdir(mode=0o700)
    write(output/'admission.json', {'arm':'D','endpoint':ENDPOINT,'model':MODEL,
        'max_new_requests':1,'token_admission_cap':reserve,'timeout_seconds':120,
        'authorization':'User said 继续跑跑 after the D timeout; interpreted as one bounded retry of D.',
        'original_failure_preserved_sha256':sha(previous/'execution.sha256'),
        'body_sha256':hashlib.sha256(body).hexdigest(),'runner_sha256':sha(Path(__file__)),
        'original_failure_possible_charge_tokens':failure['charged_or_reserved_tokens'],
        'automatic_retries':0})
    journal = output/'request-journal.jsonl'
    request = Request(ENDPOINT,data=body,method='POST',headers={
        'Content-Type':'application/json','Authorization':f'Bearer {key}'})
    append(journal, {'event':'request_started','unix_time':time.time(),'reserved_tokens':reserve,
                    'arm':'D','body_sha256':hashlib.sha256(body).hexdigest()})
    started = time.monotonic()
    result = {'arm':'D','status':'PROVIDER_FAILURE','reported_tokens':None,'charged_or_reserved_tokens':reserve}
    try:
        with build_opener(NoRedirect).open(request,timeout=120) as reply:
            raw = reply.read(128*1024+1)
        (output/'D.provider-response.json').write_bytes(raw)
        result['status']='RESPONSE_PROTOCOL_ERROR'
        if len(raw)>128*1024:
            raise ValueError('Transport cap exceeded')
        payload=json.loads(raw)
        usage=payload['usage']
        tokens=usage['total_tokens']
        if type(tokens) is not int or tokens<0:
            raise ValueError('Missing valid provider usage')
        result.update(reported_tokens=tokens,charged_or_reserved_tokens=tokens,usage=usage)
        assert payload['model']==MODEL
        content=payload['choices'][0]['message']['content']
        if not isinstance(content,str) or len(content.encode())>16384:
            raise ValueError('Invalid model output')
        decoded=json.loads(content)
        if not isinstance(decoded,dict) or any(not isinstance(decoded.get(k,[]),list) for k in ('candidates','requests','leads')):
            raise ValueError('A1 protocol mismatch')
        result.update(status='COMPLETED',model=payload['model'],finish_reason=payload['choices'][0].get('finish_reason'),
                      logical_branch_tokens=plan['shared_historical_prefix']['tokens']+tokens)
        if tokens>reserve:
            result['status']='REPORTED_USAGE_LIMIT_EXCEEDED'
    except (HTTPError,URLError,OSError,ValueError,KeyError,TypeError,IndexError,AssertionError) as error:
        result.update(error_type=type(error).__name__)
        if isinstance(error,HTTPError):
            result['http_status']=error.code
            error.close()
    result['duration_s']=round(time.monotonic()-started,3)
    append(journal,{'event':'response_or_stop',**result})
    write(output/'execution.json',{'new_requests':1,'reported_tokens':result['reported_tokens'] or 0,
          'charged_or_reserved_tokens':result['charged_or_reserved_tokens'],'arms':[result],'tools_dispatched':0})
    (output/'execution.sha256').write_text(''.join(f'{sha(p)}  {p.name}\n' for p in sorted(output.iterdir())),encoding='utf-8')
    print(json.dumps(result,indent=2))


if __name__=='__main__':
    main()
