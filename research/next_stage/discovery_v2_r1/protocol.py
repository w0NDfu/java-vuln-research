"""Fully consumed, bounded action messages. No extraction or semantic repair."""
import json

from research.next_stage.expansion_agent.react import PROMPT


class ActionError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code

    def record(self):
        return {'status': 'action_validation_error', 'code': self.code, 'message': str(self),
                'executed': False, 'recovery': 'Return one corrected response within the remaining budget.'}


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ActionError('DUPLICATE_KEY', 'JSON object contains duplicate keys')
        result[key] = value
    return result


def _constant(value):
    raise ActionError('NONFINITE_JSON', 'Non-finite JSON values are not allowed')


def parse_actions(content):
    if not isinstance(content, str) or len(content.encode('utf-8')) > 16384:
        raise ActionError('RESPONSE_SIZE', 'Expected at most 16384 UTF-8 bytes')
    decoder = json.JSONDecoder(object_pairs_hook=_object, parse_constant=_constant)
    values, offset = [], 0
    try:
        while offset < len(content):
            while offset < len(content) and content[offset].isspace():
                offset += 1
            if offset == len(content):
                break
            value, offset = decoder.raw_decode(content, offset)
            values.append(value)
            if len(values) > 3:
                raise ActionError('ACTION_LIMIT', 'At most three actions are allowed')
    except json.JSONDecodeError as error:
        raise ActionError('INVALID_JSON', f'Complete JSON required at character {error.pos}') from error
    if len(values) == 1 and isinstance(values[0], dict) and set(values[0]) == {'actions'}:
        actions = values[0]['actions']
    elif len(values) == 1 and isinstance(values[0], list):
        actions = values[0]
    else:
        actions = values
    if not isinstance(actions, list) or not 1 <= len(actions) <= 3 or any(not isinstance(a, dict) for a in actions):
        raise ActionError('ACTION_SHAPE', 'Use one action object or one to three action objects in actions')
    if len(actions) > 1 and any(action.get('action') != 'tool' for action in actions):
        raise ActionError('DEPENDENT_BATCH', 'Multiple actions must all be independent read-only tool actions')
    return actions


PROTOCOL_PROMPT = PROMPT.replace(
    'Return one JSON object with action "tool", "submit_candidate", or "finish".',
    'Return only JSON. A single response is one action object with action "tool", "submit_candidate", or "finish".')
assert PROTOCOL_PROMPT != PROMPT
PROTOCOL_PROMPT += """
For two or three independent read-only tool actions use {"actions":[ACTION,ACTION]}.
One action object, a one-to-three tool action array, and one-to-three consecutive
JSON tool objects are accepted. The entire response must be JSON, without prose,
markdown fences, or unexplained content. Each tool action has all required fields.
Every action is validated before any tool in its batch executes. All method,
resource, dependency and evidence references must already be available before this
response. Do not make one action depend on another action's unexecuted result.
Candidate submission and finish must be single actions. Never submit a candidate
using evidence that has not yet been observed. A structured validation error permits
one correction in the next normally budgeted response. Two consecutive invalid
responses stop this worker. Do not assume the endpoint enforces JSON formatting.
When phase is synthesis, use only existing observed evidence. Return a source-grounded
submit_candidate action or finish with no candidate. Do not request tools in synthesis.
Each tool object, including EVERY member of actions, must explicitly contain
"action":"tool" together with tool, arguments, hypothesis, known_evidence,
missing_fact, purpose, expected_evidence and next_decision. Metadata cannot be a
separate JSON object. An actions wrapper occurs once; do not repeat wrappers.
For example the object shape is {"action":"tool","tool":"project_inventory",
"arguments":{"limit":1},"hypothesis":"A bounded inventory can locate source.",
"known_evidence":[],"missing_fact":"Available source directories.",
"purpose":"Read inventory.","expected_evidence":"Directory entries.",
"next_decision":"Select a returned directory or finish."}.
inspect_method line bounds are optional and repository-absolute within the named
method, not offsets starting at 1. Omit both bounds for the advertised default
window if bounds are unknown. The existing 40-line limit and source scope apply.
"""

EFFECT_FIRST_PROMPT = PROTOCOL_PROMPT.replace(
    'A structured validation error permits\none correction in the next normally budgeted response. Two consecutive invalid\nresponses stop this worker.',
    'A structured validation error permits up to two normally budgeted correction turns. '
    'Three consecutive invalid responses stop this worker.').replace(
    'One action object, a one-to-three tool action array, and one-to-three consecutive\nJSON tool objects are accepted.',
    'For one action use one action object. For multiple actions use one actions wrapper only.').replace(
    'Do not request tools in synthesis.', 'Do not request tools in synthesis.')
