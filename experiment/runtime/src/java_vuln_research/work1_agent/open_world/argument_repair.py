"""One typed-argument correction per hypothesis and producer evidence version."""
from copy import deepcopy
from .standalone_common import digest


def schema_diagnostic(error, pointer):
    """Select the declared family branch without accepting or coercing a value."""
    import jsonschema
    def leaves(current, prefix=()):
        path = prefix + tuple(current.absolute_path)
        choices = current.schema.get(current.validator, []) if current.validator in ('oneOf', 'anyOf') else []
        selected = []
        if isinstance(current.instance, dict):
            family = current.instance.get('proof_family')
            selected = [s for s in choices if family is not None
                        and s.get('properties', {}).get('proof_family', {}).get('const') == family]
            if not selected:
                selected = [s for s in choices if s.get('type') == 'object']
        if len(selected) == 1:
            errors = list(jsonschema.Draft202012Validator(selected[0]).iter_errors(current.instance))
            if errors:
                return [row for e in errors for row in leaves(e, path)]
        if current.validator == 'required' and isinstance(current.instance, dict):
            return [(path + (name,), current.schema.get('properties', {}).get(name, {}).get('type', 'required field'),
                     'missing', 'required') for name in current.validator_value if name not in current.instance]
        return [(path, current.schema.get('type', current.validator), type(current.instance).__name__, current.validator)]
    diagnostics = []
    for path, expected, actual, validator in leaves(error)[:4]:
        parts = [str(p).replace('~', '~0').replace('/', '~1') for p in path]
        diagnostics.append({'json_pointer': pointer + ''.join('/' + p for p in parts),
            'error_code':'INVALID_SCHEMA', 'expected_type':expected, 'actual_type':actual, 'validator':validator})
    first = diagnostics[0]
    if len(diagnostics) > 1:
        first['related_errors'] = diagnostics[1:]
    return first


def register(ctl, task):
    if ctl.historical_replay or task['stage'] not in ('ASSESS', 'INVESTIGATE') or not task.get('hypothesis_id'):
        return
    rejected = [deepcopy(d) for d in ctl._response['rejected_items']
                if d.get('json_pointer', '').split('/')[1:2] == ['argument']]
    if not rejected:
        return
    bid, iid, hid = (task[k] for k in ('behavior_id', 'invariant_id', 'hypothesis_id'))
    version = ctl.row(bid, iid)['evidence_version']
    key = digest([bid, iid, hid, version])
    records = ctl.store.state.setdefault('argument_contract_repairs', {})
    if key in records:
        return
    records[key] = {'status': 'PENDING', 'request_id': ctl._response['request_id'],
                    'parent_task_id': task['task_id'], 'evidence_version': version,
                    'diagnostics': rejected[:4], 'not_evidence': True}
    records[key]['task_id'] = ctl.task(bid, iid, hid, 'INVESTIGATE', persist=False,
        evidence_version=version, focus_gap_id=task.get('focus_gap_id'),
        after_query_action_id='argument-contract-repair-' + key, argument_contract_repair_id=key)


def pending(ctl, task):
    record = ctl.store.state.get('argument_contract_repairs', {}).get(task.get('argument_contract_repair_id'))
    return bool(record and record['status'] == 'PENDING')


def attach(ctl, task, context):
    if pending(ctl, task):
        context['argument_admission_feedback'] = deepcopy(
            ctl.store.state['argument_contract_repairs'][task['argument_contract_repair_id']])
        context['argument_admission_rule'] = (
            'The previous argument was rejected, not assessed or accepted as evidence. '
            'This is the single format correction for this hypothesis and evidence version. '
            'Follow argument_field_types and response_schema; regenerate only from delivered evidence. '
            'Keep unknowns and unsupported obligations explicit, or return argument:null. '
            'A corrected format does not establish applicability or a violation.')


def acknowledge(ctl, task, delivery_id):
    if pending(ctl, task):
        ctl.store.state['argument_contract_repairs'][task['argument_contract_repair_id']].update(
            status='DELIVERED', delivery_id=delivery_id)
