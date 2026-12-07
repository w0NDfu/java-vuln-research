"""Explicit local submission reviews; identities and scheduling are never proof."""
from copy import deepcopy
from .standalone_common import digest
from .proof_obligations import FAMILIES, obligations


def resolution_schema():
    from .assessment_contract_v2 import schema
    return deepcopy(schema()['properties']['gap_resolutions']['items'])


def review_schema():
    return {'type': 'object', 'additionalProperties': False,
        'required': ['gap_id', 'atomic_claim_id', 'disposition', 'reason', 'needed_evidence'],
        'properties': {'gap_id': {'type': 'string', 'minLength': 1},
            'atomic_claim_id': {'type': 'string', 'minLength': 1},
            'disposition': {'enum': ['PROPOSED', 'UNRESOLVED']},
            'reason': {'type': 'string', 'minLength': 8},
            'needed_evidence': {'type': 'array', 'items': {'type': 'string', 'minLength': 1}},
            'resolution_index': {'type': 'integer', 'minimum': 0}}}


def attach(ctl, task, context):
    if task['stage'] not in ('ASSESS', 'INVESTIGATE') or ctl.historical_replay:
        return
    candidates = []
    for g in context.get('unresolved_gap_catalog', []):
        for identity, claim in g.get('atomic_claims', {}).items():
            if claim['status'] != 'ESTABLISHED':
                candidates.append({'gap_id': g['gap_id'], 'atomic_claim_id': identity,
                    'kind': claim['kind'], 'question': g['question'],
                    'required_relation_kinds': claim.get('required_relation_kinds', []),
                    'required_material': g.get('required_material')})
    targets = []
    # One source, one relation and one remaining obligation before duplicates.
    for kind in ['SOURCE_FACT_ESTABLISHED', 'STATIC_RELATION_ESTABLISHED',
                 'APPLICABILITY_ESTABLISHED', 'AUTHORITY_ESTABLISHED',
                 'RUNTIME_FACT_ESTABLISHED', 'COUNTEREVIDENCE_ESTABLISHED']:
        item = next((c for c in candidates if c['kind'] == kind), None)
        if item is not None and len(targets) < 3:
            targets.append(item)
    context['atomic_submission_contract'] = {
        'version': 'atomic-submission-review-v1', 'targets': deepcopy(targets),
        'unreviewed_atomic_claim_count': len(candidates) - len(targets),
        'project_source_hash': ctl.model.source_hash,
        'instruction': 'Review every listed target in claim_reviews. If supported, propose only that atomic claim in gap_resolutions and reference its zero-based resolution_index. Otherwise return UNRESOLVED, a precise reason and needed_evidence. No positive result is mandatory. Missing reviews are recorded as incomplete, never proof.',
        'resolution_schema_path': 'response_schema.properties.gap_resolutions.items',
        'review_schema_path': 'response_schema.properties.claim_reviews.items',
        'source_catalog': [{k: s[k] for k in ('evidence_id', 'path', 'start_line', 'end_line')}
                           for s in context.get('source_windows', [])],
        'identity_is_not_evidence': True,
        'parent_rule': 'Local source observations never establish external applicability, authority, runtime behavior or an unproved relation.'}
    family = (context.get('violation_hypothesis') or {}).get('proof_family')
    if family in FAMILIES:
        h = context['violation_hypothesis']
        context['partial_argument_template'] = {
            'proof_family': family, 'applicability_basis': 'UNKNOWN',
            'conditions': deepcopy(h.get('required_conditions', [])),
            'unknowns': deepcopy(h.get('unknowns', [])),
            'proof': {name: None for name in obligations(family)}}
        context['partial_argument_rule'] = (
            'The template is not evidence. When a precise proof clause is supported, submit an argument draft with exact citations for that clause and null for unsupported clauses. Keep all unknowns. A draft is not a complete violation; only the unchanged assessor and independent review can complete it. If no clause is supported, argument:null remains valid, with explicit unresolved claim_reviews.')


def validate_review(value, context, response, accepted_items):
    import jsonschema
    jsonschema.Draft202012Validator(review_schema()).validate(value)
    identities = {(t['gap_id'], t['atomic_claim_id'])
                  for t in context.get('atomic_submission_contract', {}).get('targets', [])}
    if (value['gap_id'], value['atomic_claim_id']) not in identities:
        raise ValueError('Atomic review target was not delivered')
    if value['disposition'] == 'PROPOSED':
        index = value.get('resolution_index')
        proposals = response.get('gap_resolutions', [])
        admitted = {i['json_pointer'] for i in accepted_items if 'json_pointer' in i}
        if (type(index) is not int or index >= len(proposals)
                or '/gap_resolutions/' + str(index) not in admitted):
            raise ValueError('PROPOSED review requires an independently admitted atomic resolution')
        resolution = proposals[index]
        if any(resolution.get(k) != value[k] for k in ('gap_id', 'atomic_claim_id')):
            raise ValueError('Atomic review and resolution identities differ')
    elif not value['needed_evidence'] or 'resolution_index' in value:
        raise ValueError('UNRESOLVED review needs missing evidence and cannot claim a resolution')
    return deepcopy(value)


def consume(ctl, task, context, response):
    contract = context.get('atomic_submission_contract')
    if contract is None:
        return
    accepted = []
    for n, value in enumerate(response.get('claim_reviews', [])):
        def accept_review(value=value):
            checked = validate_review(value, context, response, ctl._response['accepted_items'])
            if any((r['gap_id'], r['atomic_claim_id']) == (checked['gap_id'], checked['atomic_claim_id']) for r in accepted):
                raise ValueError('Duplicate atomic review target; original review retained')
            return checked
        result = ctl.consume_item('/claim_reviews/' + str(n), value,
                                  accept_review)
        if result is not None:
            accepted.append(result)
    targets = {(t['gap_id'], t['atomic_claim_id']) for t in contract['targets']}
    covered = {(v['gap_id'], v['atomic_claim_id']) for v in accepted}
    report = {'task_id': task['task_id'], 'request_id': ctl._response['request_id'],
              'target_count': len(targets), 'review_count': len(accepted),
              'coverage_complete': covered == targets,
              'missing_target_ids': sorted(identity for _, identity in targets - covered),
              'proposed_reviews': sum(v['disposition'] == 'PROPOSED' for v in accepted),
              'argument_proposed': response.get('argument') is not None,
              'review_is_not_proof': True}
    ctl.store.state.setdefault('atomic_submission_reports', {})[
        digest([task['task_id'], ctl._response['request_id'], contract['targets']])] = report
    record = ctl.store.state.get('source_submission_reviews', {}).get(task.get('source_submission_review_id'))
    if record is not None:
        seen = set(record.get('delivered_source_ids', [])) | {s['evidence_id'] for s in context['source_windows']}
        record['delivered_source_ids'] = sorted(seen & set(record['source_ids']))
        if set(record['source_ids']) <= seen:
            record['status'] = 'DELIVERED'
        record['review_coverage_complete'] = report['coverage_complete']


def schedule_source_review(ctl, behavior, invariant, hypothesis):
    if ctl.historical_replay or hypothesis.get('proof_family') not in FAMILIES:
        return False
    if hypothesis.get('status') in ('ARGUMENT_COMPLETE', 'REFUTED_WITH_EVIDENCE'):
        return False
    row = ctl.row(behavior['behavior_id'], invariant['invariant_id'])
    primary = behavior.get('primary_source_refs') or behavior['evidence_refs']
    delivered = set(row.get('delivered_sources', []))
    sources = list(dict.fromkeys(e for e in primary if e in delivered
        and e in ctl.vault.records and ctl.vault.get(e)['kind'] == 'SOURCE'))[:2]
    gaps = [g for g in ctl.gaps(behavior['behavior_id'], invariant['invariant_id'])
            if g['status'] != 'RESOLVED' and any(a['kind'] == 'SOURCE_FACT_ESTABLISHED'
                and a['status'] != 'ESTABLISHED' for a in g.get('atomic_claims', {}).values())]
    if not sources or not gaps:
        return False
    key = digest([ctl.model.source_hash, hypothesis['hypothesis_id']])
    records = ctl.store.state.setdefault('source_submission_reviews', {})
    if key in records:
        return False
    records[key] = {'hypothesis_id': hypothesis['hypothesis_id'], 'source_ids': sources,
                    'status': 'PENDING', 'not_evidence_progress': True}
    tid = ctl.task(behavior['behavior_id'], invariant['invariant_id'], hypothesis['hypothesis_id'],
        'INVESTIGATE', focus_gap_id=gaps[0]['gap_id'], source_selection=sources,
        evidence_version=row['evidence_version'], after_query_action_id='source-submission-review-' + key,
        source_submission_review_id=key, trigger='SOURCE_SUBMISSION_REVIEW')
    records[key]['task_id'] = tid
    return True


def pending(ctl, task):
    record = ctl.store.state.get('source_submission_reviews', {}).get(task.get('source_submission_review_id'))
    return bool(record and record['status'] != 'DELIVERED')
