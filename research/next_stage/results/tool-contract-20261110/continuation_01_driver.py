"""One authorized E5-R continuation, using the frozen request and local dispatcher."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import time
from urllib.error import HTTPError
from urllib.request import build_opener

from dotenv import dotenv_values
from java_vuln_research.work1_agent.dag_harness import AgentTeam
from java_vuln_research.work1_agent.experiment_policy import RequestJournal
from java_vuln_research.work1_agent.fasttrack import build_runner
from java_vuln_research.work1_agent.run_harness import _NoRedirect
from research.next_stage.candidate_fusion.a1_adapter import A1CandidateAdapter
from research.next_stage.expansion_agent.react import (
    BUDGET, ENDPOINT, MODEL, ReactiveExpansionAgent, evidence_ids, json_bytes, openlux_transport, sha,
)
from research.next_stage.expansion_agent.tool_contract import TOOL_CONTRACTS
from research.next_stage.prepare_e5_continuation import verify
from research.next_stage.prepare_e5_react import checked_explorer


REQUEST_SHA = '2a579c7aaa71059aed8a625e820c3144e0decb6c497dcfccafeb09723c957b94'
PLAN_SHA = '392b5c6d94d234e8d39c18679c0ce3dfcaccb7291dc44e06e709320272a63d15'


def write(path, value):
    with path.open('xb') as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())


def dump(path, value):
    write(path, json_bytes(value)+b'\n')


class LocalAction(ReactiveExpansionAgent):
    """Reuse the frozen action dispatcher with the empty evidence of turn 0."""

    def __init__(self, tools, submit_candidate):
        self.tools, self.submit_candidate = tools, submit_candidate
        self.observed, self.candidates, self.tool_results = set(), [], {}

    def run(self):
        raise RuntimeError('This driver only applies one received action')


class CaptureResponse:
    """Save the complete provider body before returning it to the frozen parser."""

    def __init__(self, path):
        self.path, self.status = path, None
        self.opener = build_opener(_NoRedirect)

    def open(self, request, *, timeout):
        try:
            reply = self.opener.open(request, timeout=timeout)
        except HTTPError as error:
            with closing(error):
                self.save(error)
            raise
        with reply:
            self.save(reply)
        return self.path.open('rb')

    def save(self, reply):
        self.status = reply.code
        with self.path.open('xb') as stream:
            shutil.copyfileobj(reply, stream)
            stream.flush()
            os.fsync(stream.fileno())


def preflight(code):
    repair = code.parent
    parent = repair.parent.parent
    sealed = repair/'continuation'
    prior = parent/'a1-e5-react-20261110/run-03'
    verify(sealed/'SHA256SUMS', sealed)
    code_files = verify(repair/'code.sha256', code)
    plan_bytes = (sealed/'plan.json').read_bytes()
    request = (sealed/'continuation.request.json').read_bytes()
    plan, body = json.loads(plan_bytes), json.loads(request)
    assert sha(plan_bytes) == PLAN_SHA and sha(request) == REQUEST_SHA == plan['request_body_sha256']
    assert sha((repair/'code.sha256').read_bytes()) == plan['code_manifest_sha256']
    assert plan['model'] == body['model'] == MODEL and plan['endpoint'] == ENDPOINT
    assert plan['proposed_new_continuation_requests'] == 1 and plan['retries'] == 0
    assert body['max_completion_tokens'] == plan['completion_tokens'] == BUDGET['completion_tokens']
    assert sha(json_bytes(TOOL_CONTRACTS)) == plan['tool_contracts_sha256']
    startup = prior/'prepared'
    detector = prior/'startup-01/detector'
    verify(startup/'SHA256SUMS', startup)
    historical_files = verify(detector/'detector.sha256', detector)
    assert sha((detector/'detector.sha256').read_bytes()) == plan['original_detector_manifest_sha256']
    old_request = (startup/'startup.request.json').read_bytes()
    old_journal = (detector/'execution/request-journal.jsonl').read_bytes()
    assert sha(old_request) == plan['original_request_sha256']
    assert sha(old_journal) == plan['original_journal_sha256']
    rows = [json.loads(line) for line in old_journal.splitlines()]
    assert sum(row['event'] == 'request_started' for row in rows) == 1
    response = next(row for row in rows if row['event'] == 'response')
    old_usage = response['usage']['total_tokens']
    assert old_usage == plan['historical_tokens'] == 7016
    assert body['messages'][:2] == json.loads(old_request)['messages']
    assert body['messages'][2] == {'role': 'assistant', 'content': response['content']}
    feedback = json.loads(body['messages'][3]['content'])
    assert len(body['messages']) == 4 and feedback['tool_contracts'] == TOOL_CONTRACTS
    assert feedback['validation_feedback']['status'] == 'invalid_arguments'
    assert plan['admission_reserve'] == len(request)+BUDGET['completion_tokens']+512
    assert plan['admission_reserve']+old_usage <= BUDGET['tokens']
    inputs = json.loads((startup/'plan.json').read_bytes())
    return plan, request, inputs, code_files, historical_files


def execute(code, output, plan, request, inputs, code_files, historical_files):
    start = time.monotonic()
    lab = code.parents[3]
    history = code.parent.parent.parent/'fasttrack-a1-12-20261110/run-01'
    source = history/'sources/pool_0077'
    graph = history/'screen/static/pool_0077/graph.csv'
    query, pinned = code/'codeql/work1_agent/RepositorySiteGraph.ql', code/'frozen-r12-benchmark.py'
    key = os.environ.get('OPENLUX_API_KEY') or dotenv_values(lab/'vEcho/.env').get('OPENLUX_API_KEY')
    capture = CaptureResponse(output/'provider-response.raw.json')
    send = openlux_transport(key, opener=capture)
    os.umask(0o077)
    output.mkdir(exist_ok=False)
    dump(output/'authorization.json', {
        'utc': datetime.now(timezone.utc).isoformat(), 'new_requests_authorized': 1,
        'request_body_sha256': REQUEST_SHA, 'plan_sha256': PLAN_SHA,
        'model': MODEL, 'endpoint': ENDPOINT, 'no_retries': True,
        'verified_code_files': code_files, 'verified_historical_detector_files': historical_files,
    })
    explorer = checked_explorer(source, graph, query, pinned, output/'cache',
                                source_hash=inputs['source_tree_sha256'],
                                graph_hash=inputs['graph_sha256'], query_hash=inputs['query_sha256'])

    def no_model(_):
        raise RuntimeError('A1 is available only as a local candidate validator')

    validator_output = output/'a1-validator'
    validator_output.mkdir()
    runner = build_runner(source, validator_output, AgentTeam(no_model, no_model, no_model),
                          r12_implementation=pinned, strategy='A1', static_graph=graph,
                          tool_limit=plan['remaining_tool_execution_budget'])
    action = result = None
    usage, metadata = {}, {}
    tool_seconds = None
    with closing(runner.trace):
        runner.activate_reads()
        local = LocalAction(explorer, A1CandidateAdapter(runner, explorer))
        write(output/'02.request.json', request)
        journal = RequestJournal(output/'request-journal.jsonl', max_requests=1,
                                 max_tokens=plan['remaining_shared_token_budget'],
                                 max_seconds=BUDGET['wall_seconds'], binding=PLAN_SHA)
        journal.append({'event': 'request_started', 'stage': 'continuation', 'request_number': 2,
                        'request_key': REQUEST_SHA, 'request_body_sha256': REQUEST_SHA,
                        'reserved_tokens': plan['admission_reserve']})
        provider_start = time.monotonic()
        try:
            turn = send(ENDPOINT, request, plan['request_timeout_seconds'])
        except Exception as error:
            journal.append({'event': 'request_failed', 'request_key': REQUEST_SHA,
                            'http_status': capture.status, 'error_type': type(error).__name__,
                            'usage_unsettled': True})
            stop = 'REQUEST_FAILED'
        else:
            usage, metadata = dict(turn.usage), dict(turn.metadata)
            journal.append({'event': 'response', 'request_key': REQUEST_SHA, 'content': turn.content,
                            'usage': usage, 'metadata': metadata, 'http_status': capture.status})
            stop = 'AUTHORIZED_REQUEST_LIMIT'
        provider_seconds = time.monotonic()-provider_start
        total = usage.get('total_tokens')
        settled = type(total) is int and total >= 0
        if stop == 'AUTHORIZED_REQUEST_LIMIT':
            tool_start = time.monotonic()
            try:
                action = json.loads(turn.content)
                json_bytes(action)
                if not isinstance(action, dict):
                    raise ValueError('Model action must be a JSON object')
                if not settled or total > plan['remaining_shared_token_budget']:
                    result = {'status': 'budget_unsettled_or_exceeded'}
                elif action.get('action') == 'finish':
                    result = {'status': 'finished'}
                else:
                    result = local._act(action)
            except Exception as error:
                result = {'status': 'invalid_or_unavailable', 'reason': str(error)}
            tool_seconds = time.monotonic()-tool_start
            journal.append({'event': 'decision', 'turn': 1, 'action': action,
                            'result': result, 'elapsed_s': round(tool_seconds, 3)})
            dump(output/'tool-result.json', {'action': action, 'result': result})
        proofs = [explorer.proofs[key] for key in dict.fromkeys(evidence_ids(result))
                  if key in explorer.proofs]
        dump(output/'source-evidence.json', proofs)
        dump(output/'candidates.json', list(runner.candidates.values()))
        receipt = {
            'stop_reason': stop, 'new_requests': 1, 'cumulative_requests': 2,
            'usage': usage, 'usage_unsettled': not settled,
            'historical_tokens': plan['historical_tokens'],
            'cumulative_tokens': plan['historical_tokens']+total if settled else None,
            'transport_seconds': round(provider_seconds, 3), 'tool_seconds': tool_seconds,
            'elapsed_seconds': round(time.monotonic()-start, 3), 'http_status': capture.status,
            'response_sha256': sha(capture.path.read_bytes()) if capture.path.exists() else None,
            'finish_reason': metadata.get('finish_reason'), 'request_body_sha256': REQUEST_SHA,
            'tool_action_attempts': int(isinstance(action, dict) and action.get('action') == 'tool'),
            'tool_executions': runner.tool_calls, 'source_windows': len(proofs),
            'new_candidates': len(runner.candidates),
            'tool_status': result.get('status') if result else None,
        }
        journal.append({'event': 'run_stopped', **receipt})
        dump(output/'receipt.json', receipt)
    files = sorted(p for p in output.rglob('*') if p.is_file())
    write(output/'detector.sha256', ''.join(
        f'{sha(p.read_bytes())}  {p.relative_to(output).as_posix()}\n' for p in files).encode())
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--send-authorized', action='store_true')
    args = parser.parse_args()
    code = Path.cwd()
    data = preflight(code)
    if args.send_authorized:
        print(json.dumps(execute(code, code.parent/'continuation-01', *data), sort_keys=True))
    else:
        print(json.dumps({'preflight': 'passed', 'request_sha256': REQUEST_SHA,
                          'verified_code_files': data[3], 'verified_historical_files': data[4],
                          'new_requests': 0}))


if __name__ == '__main__':
    main()
