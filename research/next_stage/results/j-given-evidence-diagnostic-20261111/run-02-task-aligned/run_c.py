"""Submit the sealed C body once using the frozen A/B provider."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path


def load(path):
    return json.loads(path.read_bytes())


def main():
    out = Path(__file__).resolve().parent
    prior = out.parent / 'run-01'
    spec = importlib.util.spec_from_file_location('prior_diagnostic', prior/'diagnostic.py')
    d = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(d)
    d.verify_seal(prior, 'DETECTION_SHA256SUMS')
    assert d.frozen_binding() == load(prior/'freeze.json')['binding']
    b = load(prior/'B.request.json')
    c = load(out/'C.request.json')
    original, context = [json.loads(x['messages'][1]['content']) for x in (b,c)]
    assert context['source_evidence'] == original['source_evidence']
    assert (out/'judgment-checklist.json').read_bytes() == (prior/'judgment-checklist.json').read_bytes()
    assert b['messages'][0] == c['messages'][0]
    assert {k:v for k,v in b.items() if k!='messages'} == {k:v for k,v in c.items() if k!='messages'}
    assert hashlib.sha256((prior/'B.request.json').read_bytes()).hexdigest() == load(out/'preflight.json')['base_body_sha256']
    from dotenv import dotenv_values
    key = os.environ.get('OPENLUX_API_KEY') or dotenv_values(d.ROOT/'vEcho/.env').get('OPENLUX_API_KEY')
    if not key:
        raise ValueError('Existing credential source unavailable.')

    class Capture(d.OpenLuxChatPolicy):
        def response_turn(self, raw):
            (out/'C.raw-response.json').write_bytes(raw)
            return super().response_turn(raw)

    policy = d.policy(key,Capture)
    assert policy.request_body(context) == c
    with d.exclusive_run(out/'requests.lock'):
        with (out/'STARTED.json').open('x') as stream:
            json.dump({'attempt_limit':1,'retries':0},stream)
        d.seal_files(out, [p for p in out.iterdir() if p.is_file() and p.name != 'requests.lock'],
                     'PRE_REQUEST_SHA256SUMS')
        journal = d.RequestJournal(out/'requests.jsonl',max_requests=1,max_tokens=215000,
                                   max_seconds=1200,binding=d.sha(out/'PRE_REQUEST_SHA256SUMS'))
        try:
            turn = journal.wrap(policy)(context)
        except d.PolicyError as error:
            status = 'REQUEST_FAILED'
            journal.append({'event':'request_failed','error':str(error),'usage_unknown':True})
        else:
            (out/'C.output.txt').write_bytes(turn.content.encode())
            d.write_json(out/'C.usage.json',dict(usage=turn.usage,metadata=turn.metadata))
            try:
                result = json.loads(turn.content)
                if (not isinstance(result,dict) or not isinstance(result.get('disposition'),str)
                        or any(not isinstance(result.get(k),list) for k in ('candidates','requests','leads'))):
                    raise ValueError('Invalid Reasoning output shape.')
            except (ValueError,TypeError):
                status = 'FORMAT_ERROR'
            else:
                status = 'RECEIVED_JSON'
                d.write_json(out/'C.parsed.json',result)
        assert d.frozen_binding() == load(prior/'freeze.json')['binding']
        d.verify_seal(out,'PRE_REQUEST_SHA256SUMS')
        ledger = d.journal_totals(journal.path)
        d.write_json(out/'finished.json',dict(status=status,ledger=ledger,source_integrity_verified=True,
                     followup_requests_executed=0,scored=False))
        d.seal_files(out, [p for p in out.iterdir() if p.is_file() and p.name != 'requests.lock'],
                     'DETECTION_SHA256SUMS')
        print(json.dumps(dict(status=status,ledger=ledger)))


if __name__ == '__main__':
    main()
