"""Full producer locations distinguish nested expressions sharing a start point."""
import re


def parse_native_id(value):
    match = re.fullmatch(r'([^@:/]+)@([^:]+):(\d+):(\d+)(?::(\d+):(\d+))?', value or '')
    if not match:
        raise ValueError('Unsupported native endpoint location identity')
    kind, path, line, column, end_line, end_column = match.groups()
    if '\\' in path or path.startswith('/') or '..' in path.split('/'):
        raise ValueError('Repository-relative native endpoint required')
    numbers = [int(n) if n is not None else None for n in (line, column, end_line, end_column)]
    if any(n is not None and n < 1 for n in numbers):
        raise ValueError('Invalid native endpoint coordinates')
    if end_line is not None and tuple(numbers[2:]) < tuple(numbers[:2]):
        raise ValueError('Invalid native endpoint span')
    return dict(zip(('native_type', 'path', 'start_line', 'start_column', 'end_line', 'end_column'),
                    (kind, path, *numbers)))


def exact_endpoint(model, native_id, entity_id=None, owner_path=None, owner_line=None):
    point = parse_native_id(native_id)
    def matches_point(entity):
        if entity.get('source_hash') != model.source_hash or not entity.get('raw_id'): return False
        try: raw = parse_native_id(entity['raw_id'])
        except ValueError: return False
        if any(raw[k] != point[k] for k in ('native_type','path','start_line','start_column')): return False
        if point['end_line'] is None: return entity['raw_id'] == native_id
        return all(entity.get(k) == point[k] and raw[k] in (None, point[k]) for k in ('end_line','end_column'))
    matches = [e for e in model.entities.values() if matches_point(e)]
    if entity_id is not None:
        matches = [e for e in matches if e['entity_id'] == entity_id]
    if len(matches) != 1:
        raise ValueError('Native endpoint is not uniquely mapped; explicit canonical selection required')
    entity = matches[0]
    for key in ('path', 'start_line', 'start_column'):
        if entity.get(key) != point[key]:
            raise ValueError('Native endpoint producer/canonical location mismatch')
    for key in ('end_line', 'end_column'):
        if type(entity.get(key)) is not int or entity[key] < 1:
            raise ValueError('Native endpoint requires complete canonical span')
        if point[key] is not None and point[key] != entity[key]:
            raise ValueError('Native endpoint producer/canonical end mismatch')
    owner = model.entities.get(model.owner(entity))
    if owner is None or owner.get('source_hash') != model.source_hash:
        raise ValueError('Native endpoint owner unavailable')
    if owner_path != owner['path'] or owner_line != owner['start_line']:
        raise ValueError('Native endpoint owner mismatch')
    # A legacy start-only native overlay does not carry a producer-proven end.
    if point['end_line'] is None and entity.get('kind') == 'NATIVE_PROGRAM_POINT' and not entity.get('native_span_verified'):
        raise ValueError('Native endpoint needs producer end coordinates')
    point.update(end_line=entity['end_line'], end_column=entity['end_column'])
    if (point['end_line'], point['end_column']) < (point['start_line'], point['start_column']):
        raise ValueError('Invalid canonical endpoint span')
    exact = ('{native_type}@{path}:{start_line}:{start_column}:{end_line}:{end_column}').format(**point)
    return exact
