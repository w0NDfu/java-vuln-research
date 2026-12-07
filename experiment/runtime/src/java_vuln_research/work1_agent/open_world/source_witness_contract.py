"""Describe the existing exact-line validator using delivered source only."""
from copy import deepcopy

VERSION = 'EXACT_DELIVERED_SOURCE_LINE_V1'


def attach(context):
    examples = []
    seen = set()
    for window in context.get('source_windows', []):
        for offset, raw in enumerate(window['source'].splitlines()):
            expression = raw.strip()
            line = window['start_line'] + offset
            key = (window['evidence_id'], line)
            if (not expression or len(expression.encode('utf-8')) > 512 or key in seen
                    or line > window['end_line']):
                continue
            seen.add(key)
            examples.append({'evidence_id': window['evidence_id'], 'line': line, 'expression': expression})
            break
        if len(examples) == 3:
            break
    context['source_witness_contract'] = {
        'version': VERSION,
        'evidence_id': 'Copy an exact producer evidence_id from delivered source_windows; catalogs are not source.',
        'line': 'An absolute integer line number inside that delivered window.',
        'expression': ('Copy the ENTIRE source line at that line number, stripping only leading and trailing '
                       'whitespace. A method fragment, substring, paraphrase or internally reformatted line '
                       'is rejected. If multiple methods share one line, quote the entire line.'),
        'examples': deepcopy(examples),
        'example_scope': 'At most one short line per delivered window, at most three examples; not exhaustive.',
        'not_proof': 'A valid citation identifies source only; it does not establish applicability, flow or a violation.'}
