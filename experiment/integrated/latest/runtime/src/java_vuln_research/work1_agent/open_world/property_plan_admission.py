"""Keep property validation independent of unexecutable model plan proposals."""
from copy import deepcopy
from .standalone_common import digest


def separate_plan_validation(value):
    from .reference_protocol import require_object, require_list, validate_proposal, ProposalShapeError
    from .invariant_model import evidence_plan_schema
    import jsonschema
    require_object(value, '/invariant')
    if 'evidence_plan' not in value:
        raise ValueError('Explicit evidence_plan required')
    plans = require_list(value['evidence_plan'], '/invariant/evidence_plan')
    if len(plans) > 6:
        raise ValueError('At most six evidence plans per property')
    schema = evidence_plan_schema()['items']
    rejected = []
    for n, plan in enumerate(plans):
        pointer = '/evidence_plan/' + str(n)
        try:
            validate_proposal(plan, pointer)
            jsonschema.Draft202012Validator(schema).validate(plan)
        except (ValueError, TypeError, KeyError, jsonschema.ValidationError) as exc:
            if isinstance(exc, jsonschema.ValidationError):
                # Report the applicable variant's actual error, rather than an
                # entire anyOf registry that obscures the rejected field.
                variant = next((s for s in schema['anyOf']
                                if s.get('properties', {}).get('plan_type', {}).get('const') == plan.get('plan_type')), None)
                error = next(jsonschema.Draft202012Validator(variant).iter_errors(plan), exc) if variant else exc
                diagnostic = {'json_pointer': pointer + ''.join('/' + str(p) for p in error.absolute_path),
                              'error_code': 'INVALID_EVIDENCE_PLAN', 'reason': error.message[:500]}
            elif isinstance(exc, ProposalShapeError):
                diagnostic = exc.record()
                diagnostic['error_code'] = 'INVALID_EVIDENCE_PLAN'
            else:
                diagnostic = {'json_pointer': pointer, 'error_code': 'INVALID_EVIDENCE_PLAN', 'reason': str(exc)[:500]}
            rejected.append({'plan_index': n, 'diagnostic': diagnostic})
    core = deepcopy(value)
    if not rejected:
        return core, None
    # No surviving subset or AST fallback is executable until a separate repair
    # passes the unchanged plan schema and source-bound compiler.
    core['evidence_plan'] = []
    admission = {'status': 'REJECTED_REQUIRES_REPAIR', 'original_evidence_plan': deepcopy(plans),
                 'original_plan_sha256': digest(plans), 'rejected_plans': rejected,
                 'executable_plans': 0, 'property_is_not_proof': True}
    return core, admission
