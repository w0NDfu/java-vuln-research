"""Single source of truth for E5-R argument contracts."""
from jsonschema import Draft202012Validator, validators


PAGE_DEFAULT, PAGE_MAX = 8, 16
SOURCE_LINES, DEPENDENCY_LINES = 40, 160
QUERY_MAX = 160


def _object(properties, *required):
    return {'type': 'object', 'properties': properties, 'required': list(required),
            'additionalProperties': False}


_TEXT = {'type': 'string', 'minLength': 1, 'pattern': r'\S'}
_PATH = {'type': 'string', 'pattern': r'^(?!/|[A-Za-z]:)(?!(?:[^/]+/)*\.\.(?:/|$))[^\\\x00-\x1f]*$',
         'not': {'pattern': r'[\x00-\x1f]'}}
_SCOPE = {'scope': {**_PATH, 'default': '', 'description': 'Repository-relative POSIX directory. Empty or "." means root.'}}
_PAGE = {'offset': {'type': 'integer', 'minimum': 0, 'default': 0},
         'limit': {'type': 'integer', 'minimum': 1, 'maximum': PAGE_MAX, 'default': PAGE_DEFAULT}}
_METHOD = {'method_id': {**_TEXT, 'description': 'Exact indexed production method ID.'}}
_QUERY = {'query': {**_TEXT, 'maxLength': QUERY_MAX}}
_LINE = {'type': 'integer', 'minimum': 1}
_WINDOW = {'start_line': _LINE, 'end_line': _LINE}
_SLOT = _object({'kind': {'enum': ['parameter', 'return', 'field', 'local']},
                 'line': _LINE, 'column': {**_LINE, 'description': 'UTF-16 CodeQL column, one-based.'}},
                'kind', 'line', 'column')


def _relation(description, default, *, fixed=False, value_slot=False):
    direction = {'enum': [default] if fixed else ['forward', 'backward'], 'default': default}
    properties = {**_METHOD, **_PAGE, 'direction': direction}
    if value_slot:
        properties['slot'] = _SLOT
    return {'description': description, 'parameters': _object(
        properties, 'method_id', *(['slot'] if value_slot else []))}


TOOL_CONTRACTS = {
    'project_inventory': {
        'description': f'List Java directories and resource counts. Page limit is 1–{PAGE_MAX} (default {PAGE_DEFAULT}).',
        'parameters': _object({**_SCOPE, **_PAGE}),
    },
    'search_symbol': {
        'description': 'Search canonical IDs, qualified Java method names and signatures.',
        'parameters': _object({**_QUERY, **_SCOPE, **_PAGE}, 'query'),
    },
    'inspect_method': {
        'description': (f'Read at most {SOURCE_LINES} inclusive lines and 12 KB inside one Java method. '
                        f'Start defaults to method start and end to min(start + {SOURCE_LINES-1}, method end).'),
        'parameters': _object({**_METHOD, **_WINDOW}, 'method_id'),
    },
    'inspect_callers': _relation('Incoming calls only.', 'backward', fixed=True),
    'inspect_callees': _relation('Outgoing calls only.', 'forward', fixed=True),
    'inspect_dispatch': _relation('Possible virtual dispatch.', 'forward'),
    'inspect_field_relations': _relation('Field associations in one direction.', 'forward'),
    'inspect_consumers': _relation('Local and field relations for an exact value coordinate.', 'forward', value_slot=True),
    'inspect_local_dataflow': _relation('Local flow only, for an exact value coordinate.', 'forward', value_slot=True),
    'inspect_framework_bindings': {
        'description': ('Inspect declaration annotations and literal XML/properties/YAML references. '
                        'Omit query to list resources. Search reads up to 256,000 bytes per file and 8,000,000 total.'),
        'parameters': _object({**_METHOD, **_QUERY, **_SCOPE, **_PAGE}, 'method_id'),
    },
    'inspect_template_binding': {
        'description': (f'List or search templates (256,000 bytes per searched file, 8,000,000 total), '
                        f'or read an exact inclusive window of up to {SOURCE_LINES} lines and 12 KB. '
                        'A window takes neither query nor paging parameters.'),
        'parameters': {'oneOf': [
            _object({**_METHOD, **_QUERY, **_SCOPE, **_PAGE}, 'method_id'),
            _object({**_METHOD, **_SCOPE, **_WINDOW, 'resource': {**_PATH, 'minLength': 1}},
                    'method_id', 'resource', 'start_line', 'end_line'),
        ]},
    },
    'inspect_dependency_contract': {
        'description': ('Find an exact signature in a pinned dependency (use [] for no parameters), '
                        f'or read at most {DEPENDENCY_LINES} inclusive lines from a returned evidence entry.'),
        'parameters': {'oneOf': [
            _object({'coordinate': {'type': 'string', 'pattern': r'^[^:\s]+:[^:\s]+:[^:\s]+$', 'not': {'pattern': r'\s'}},
                     'class_name': {'type': 'string', 'pattern': r'^[\w.]+$', 'not': {'pattern': r'[^\w.]'}},
                     'method_name': {'type': 'string', 'pattern': r'^\w+$', 'not': {'pattern': r'\W'}},
                     'parameter_types': {'type': 'array', 'items': _TEXT}},
                    'coordinate', 'class_name', 'method_name', 'parameter_types'),
            _object({'evidence_id': _TEXT, 'entry': {**_PATH, 'minLength': 1}, **_WINDOW},
                    'evidence_id', 'entry', 'start_line', 'end_line'),
        ]},
    },
}


# JSON Schema considers 1.0 mathematically integral. Executor arguments use actual
# JSON integers without decimal notation, and bool must never match integer.
_Validator = validators.extend(Draft202012Validator, type_checker=Draft202012Validator.TYPE_CHECKER.redefine(
    'integer', lambda _, value: type(value) is int))
_VALIDATORS = {name: _Validator(spec['parameters']) for name, spec in TOOL_CONTRACTS.items()}


def invalid_arguments(tool, path, reason, constraint):
    return {'status': 'invalid_arguments', 'tool': tool if isinstance(tool, str) else None,
            'executed': False, 'recoverable': True,
            'errors': [{'path': path, 'reason': reason, 'constraint': constraint}],
            'hint': 'Choose valid arguments using the tool contract, or select another exploration action.'}


def validate_tool_arguments(tool, arguments):
    validator = _VALIDATORS.get(tool) if isinstance(tool, str) else None
    if validator is None:
        return invalid_arguments(tool, '/tool', 'Unknown tool name.', 'tool_name')
    # Use the appropriate branch for actionable field errors while enforcing oneOf.
    if isinstance(arguments, dict) and 'oneOf' in validator.schema:
        marker = {'inspect_template_binding': 'resource', 'inspect_dependency_contract': 'evidence_id'}[tool]
        branch = validator.schema['oneOf'][int(marker in arguments)]
        validator = validator.evolve(schema=branch)
    errors = sorted(validator.iter_errors(arguments), key=lambda error: (error.json_path, error.validator))
    if errors:
        error = errors[0]
        path = '/arguments' + ''.join(f'/{part}' for part in error.absolute_path)
        return invalid_arguments(tool, path, error.message, error.validator)
    if 'start_line' in arguments and 'end_line' in arguments:
        span = DEPENDENCY_LINES if tool == 'inspect_dependency_contract' else SOURCE_LINES
        if not 1 <= arguments['end_line'] - arguments['start_line'] + 1 <= span:
            return invalid_arguments(tool, '/arguments/end_line',
                                     f'Window must contain 1–{span} inclusive lines.', 'window_span')
    return None
