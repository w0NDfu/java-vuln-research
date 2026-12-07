"""Offline continuation packaging from an immutable E5-R request journal."""
import argparse
from pathlib import Path
import json

from research.next_stage.expansion_agent.react import BUDGET, ENDPOINT, MODEL, json_bytes, sha
from research.next_stage.expansion_agent.tool_contract import TOOL_CONTRACTS, validate_tool_arguments


def verify(manifest, root):
    count = 0
    for line in manifest.read_text(encoding='utf-8').splitlines():
        expected, name = line.split('  ', 1)
        path = (root/name).resolve()
        if not path.is_relative_to(root.resolve()) or sha(path.read_bytes()) != expected:
            raise ValueError('Historical manifest mismatch')
        count += 1
    return count


def prepare(history, prepared, output, code_manifest):
    detector = history/'detector'
    verified = verify(detector/'detector.sha256', detector)
    verify(prepared/'SHA256SUMS', prepared)
    original = (prepared/'startup.request.json').read_bytes()
    if original != (detector/'execution/01.request.json').read_bytes():
        raise ValueError('Original startup bytes differ')
    events = [json.loads(line) for line in (detector/'execution/request-journal.jsonl').read_bytes().splitlines()]
    responses = [e for e in events if e['event'] == 'response']
    decisions = [e for e in events if e['event'] == 'decision']
    starts = [e for e in events if e['event'] == 'request_started']
    if len(responses) != 1 or len(decisions) != 1 or len(starts) != 1:
        raise ValueError('Expected exactly the preserved startup attempt')
    response, decision = responses[0], decisions[0]
    if starts[0]['request_key'] != sha(original):
        raise ValueError('Request hash does not match the original journal')
    action = json.loads(response['content'])
    if action != decision['action'] or action.get('action') != 'tool':
        raise ValueError('Original response and decision differ')
    feedback = validate_tool_arguments(action.get('tool'), action.get('arguments'))
    if not feedback or feedback['status'] != 'invalid_arguments':
        raise ValueError('This preparation requires a reproducible parameter error')
    usage = response['usage'].get('total_tokens')
    if type(usage) is not int or usage < 0 or usage != response['charged_tokens']:
        raise ValueError('Settled historical usage is required')
    body = json.loads(original)
    if body['model'] != MODEL:
        raise ValueError('Historical model differs')
    # Preserve original request messages and exact assistant content as history.
    correction = {
        'instruction': ('The previous tool arguments were invalid. No underlying tool executed and no '
                        'source evidence was obtained. project_inventory limit is 1–16, default 8. '
                        'Use the corrected tool schemas to choose your next exploration action.'),
        'tool_contracts': TOOL_CONTRACTS, 'original_observation': decision['result'],
        'validation_feedback': feedback, 'turn': 1, 'tools_remaining': BUDGET['tool_calls'],
    }
    body['messages'] = [*body['messages'],
                        {'role': 'assistant', 'content': response['content']},
                        {'role': 'user', 'content': json_bytes(correction).decode()}]
    request = json_bytes(body)
    reserve = len(request)+BUDGET['completion_tokens']+512
    if reserve+usage > BUDGET['tokens']:
        raise ValueError('Continuation admission exceeds the remaining shared token allowance')
    plan = {
        'status': 'PREPARED_ONLY', 'endpoint': ENDPOINT, 'model': MODEL,
        'original_request_sha256': sha(original),
        'original_journal_sha256': sha((detector/'execution/request-journal.jsonl').read_bytes()),
        'original_response_sha256': response.get('metadata', {}).get('response_sha256'),
        'original_assistant_content_sha256': sha(response['content'].encode()),
        'original_detector_manifest_sha256': sha((detector/'detector.sha256').read_bytes()),
        'verified_historical_detector_files': verified,
        'code_manifest_sha256': sha(code_manifest.read_bytes()),
        'tool_contracts_sha256': sha(json_bytes(TOOL_CONTRACTS)),
        'request_body_sha256': sha(request), 'historical_model_requests': 1, 'historical_tokens': usage,
        'historical_tool_calls_recorded': json.loads((detector/'receipt.json').read_bytes())['tool_calls'],
        'historical_actual_tool_executions': 0, 'historical_invalid_arguments': 1,
        'new_startup_requests': 0, 'proposed_new_continuation_requests': 1,
        'proposed_total_model_requests_including_history': 2,
        'remaining_shared_token_budget': BUDGET['tokens']-usage,
        'admission_reserve': reserve, 'completion_tokens': BUDGET['completion_tokens'],
        'remaining_tool_execution_budget': BUDGET['tool_calls'],
        'request_timeout_seconds': BUDGET['request_timeout_seconds'], 'retries': 0,
        'authorized_new_requests': 0, 'actual_new_requests': 0, 'actual_new_tokens': 0,
        'next_action_source': 'Only a future model response may select the next action',
    }
    output.mkdir(parents=True, exist_ok=False)
    (output/'continuation.request.json').write_bytes(request)
    (output/'plan.json').write_bytes(json_bytes(plan)+b'\n')
    (output/'SHA256SUMS').write_text(
        ''.join(f'{sha((output/name).read_bytes())}  {name}\n'
                for name in ('plan.json', 'continuation.request.json')), encoding='ascii')
    return plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('history', 'prepared', 'output', 'code-manifest'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.history, args.prepared, args.output, args.code_manifest), sort_keys=True))


if __name__ == '__main__':
    main()
