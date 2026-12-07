"""Read exact delivered source expressions without a Native producer.

This returns a source-reader action only. It does not produce relations,
runtime evidence, applicability evidence or an assessment decision.
"""
import hashlib


def source_plan_action(model, plan):
    if plan.get('plan_type') != 'LOCAL_SEMANTIC_CHECK':
        return None
    # Current declared plans use SOURCE_OBSERVATION_ONLY; retain the older
    # compiler spelling for reproducible replay. Both permit source reads only.
    if plan.get('claim_effect') not in {'SOURCE_EXPRESSION_FACT_ONLY', 'SOURCE_OBSERVATION_ONLY'}:
        return None
    method = model.entities.get(plan.get('method_entity_id'), {})
    if method.get('kind') not in ('METHOD', 'CONSTRUCTOR') or method.get('source_hash') != model.source_hash:
        return None
    refs = plan.get('required_source_evidence_ids', [])
    selectors = [plan.get('source_expression_selector'), plan.get('target_expression_selector')]
    if not refs or not all(isinstance(s, dict) and s for s in selectors):
        return None
    raw = (model.root / method['path']).read_bytes()
    file_hash = hashlib.sha256(raw).hexdigest()
    if file_hash != method.get('file_hash'):
        return None
    lines = raw.splitlines(keepends=True)
    locations = []
    for selector in selectors:
        loc = selector.get('source_location', {})
        if not isinstance(loc, dict) or not isinstance(selector.get('expression'), str) or not selector['expression']:
            return None
        if (selector.get('source_hash') != model.source_hash or selector.get('file_hash') != file_hash
                or selector.get('evidence_id') not in refs or loc.get('path') != method['path']):
            return None
        values = [loc.get(k) for k in ('start_line', 'start_column', 'end_line', 'end_column')]
        if any(type(v) is not int or v < 1 for v in values):
            return None
        first, column, last, end_column = values
        if not method['start_line'] <= first <= last <= method['end_line'] <= len(lines):
            return None
        if column > len(lines[first - 1].rstrip(b'\r\n')) or end_column > len(lines[last - 1].rstrip(b'\r\n')):
            return None
        if first == last:
            if end_column < column:
                return None
            selected = lines[first - 1][column - 1:end_column]
        else:
            selected = b''.join([lines[first - 1][column - 1:], *lines[first:last - 1], lines[last - 1][:end_column]])
        try:
            expression = selected.decode('utf-8')
        except UnicodeDecodeError:
            return None
        if expression != selector.get('expression'):
            return None
        locations.append(loc)
    first = min(loc['start_line'] for loc in locations)
    last = max(loc['end_line'] for loc in locations)
    if last - first >= 80:
        return None
    return {'operation': 'read_source', 'entity_id': method['entity_id'], 'start_line': first, 'end_line': last}
