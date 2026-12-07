"""One rejected-action correction per hypothesis and producer evidence version."""
from copy import deepcopy
from .standalone_common import digest


def register(ctl, task, response):
    if ctl.historical_replay or task['stage'] not in ('ASSESS', 'INVESTIGATE') or not task.get('hypothesis_id'):
        return
    bid, iid, hid = (task[k] for k in ('behavior_id', 'invariant_id', 'hypothesis_id'))
    row = ctl.row(bid, iid)
    key = digest([bid, iid, hid, row['evidence_version']])
    records = ctl.store.state.setdefault('action_contract_repairs', {})
    if key in records:
        return
    rejected = []
    for diagnostic in ctl._response['rejected_items']:
        parts = diagnostic.get('json_pointer', '').split('/')
        if len(parts) != 3 or parts[1] != 'actions' or not parts[2].isdigit():
            continue
        n = int(parts[2])
        actions = response.get('actions', [])
        if n >= len(actions) or not isinstance(actions[n], dict):
            continue
        action = actions[n]
        gap = ctl.store.state['gaps'].get(action.get('gap_id'))
        if not gap or (gap['behavior_id'], gap['invariant_id']) != (bid, iid):
            continue
        rejected.append({'action': deepcopy(action), 'diagnostic': deepcopy(diagnostic)})
        if len(rejected) >= 3:
            break
    if not rejected:
        return
    records[key] = {'status': 'PENDING', 'parent_task_id': task['task_id'],
                    'request_id': ctl._response['request_id'], 'rejected_actions': rejected,
                    'evidence_version': row['evidence_version'], 'not_evidence': True}
    tid = ctl.task(bid, iid, hid, 'INVESTIGATE', persist=False,
                   evidence_version=row['evidence_version'], focus_gap_id=rejected[0]['action']['gap_id'],
                   after_query_action_id='action-contract-repair-' + key,
                   action_contract_repair_id=key)
    records[key]['task_id'] = tid


def pending(ctl, task):
    record = ctl.store.state.get('action_contract_repairs', {}).get(task.get('action_contract_repair_id'))
    return bool(record and record['status'] == 'PENDING')


def attach(ctl, task, context):
    if not pending(ctl, task):
        return
    record = ctl.store.state['action_contract_repairs'][task['action_contract_repair_id']]
    context['action_admission_feedback'] = deepcopy(record)
    operations=context.get('action_schema',{}).get('operations',{})
    context['rejected_action_parameter_contracts']={
        item['action']['operation']:deepcopy(operations[item['action']['operation']]['value_constraints'])
        for item in record['rejected_actions']
        if item['action'].get('operation') in operations and operations[item['action']['operation']].get('value_constraints')}
    context['action_admission_rule'] = (
        'These actions were rejected before execution. Correct their arguments using action_schema, '
        'or return no action if unavailable. No proposed action has been executed or established a fact. '
        'This is the single correction for this hypothesis and evidence version. '
        'Use the exact minimum, maximum and type in rejected_action_parameter_contracts; '
        'omit optional bounds to use their stated defaults rather than guessing a new number. '
        'Preserve all unresolved claims and unknowns; do not echo action_schema in the response.')


def acknowledge(ctl, task, delivery_id):
    if pending(ctl, task):
        ctl.store.state['action_contract_repairs'][task['action_contract_repair_id']].update(
            status='DELIVERED', delivery_id=delivery_id)
