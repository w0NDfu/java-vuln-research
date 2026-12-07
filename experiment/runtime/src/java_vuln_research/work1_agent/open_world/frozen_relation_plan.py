"""Select an existing exact local producer edge; never synthesize a relation."""
from .standalone_common import digest
from .static_source_plan import source_plan_action
from .evidence_role_binding import match_constraints


def frozen_plan_action(index, behavior, plan):
    if index is None or plan.get('plan_type') != 'TYPED_RELATION_PLAN':
        return None
    if plan.get('relation_kind') != 'DATA_DEPENDENCY' or plan.get('direction') != 'OUT':
        return None
    model = index.model
    if digest(model.graph) != model.graph_hash:
        return None
    # Reuse exact expression/source validation only. This does not change the
    # declared typed plan, create a source fallback, or establish an obligation.
    observation = {**plan, 'plan_type': 'LOCAL_SEMANTIC_CHECK', 'claim_effect': 'SOURCE_OBSERVATION_ONLY'}
    if source_plan_action(model, observation) is None:
        return None
    selected = []
    for key in ('source_expression_selector', 'target_expression_selector'):
        selector = plan[key]
        entity = model.entities.get(selector.get('entity_id'), {})
        location = selector.get('source_location', {})
        coordinates = ('path', 'start_line', 'start_column', 'end_line', 'end_column')
        if (not entity or entity.get('source_hash') != model.source_hash
                or entity.get('file_hash') != selector.get('file_hash')
                or any(location.get(k) is None or entity.get(k) != location[k] for k in coordinates)
                or model.owner(entity) != plan['method_entity_id']):
            return None
        selected.append(entity['entity_id'])
    declaration = {
        'goal': plan.get('expected_evidence', 'Read the declared exact local relation'),
        'claim_effect': plan['claim_effect'],
        'roles': {'source': {'entity_ids': [selected[0]]}, 'target': {'entity_ids': [selected[1]]}},
        'required_relations': [{'from_role': 'source', 'to_role': 'target',
                                'relation_kind': 'DATA_DEPENDENCY', 'direction': 'OUT'}],
    }
    compiled = index.compile_evidence_plan(behavior, declaration)
    if compiled.get('status') != 'ROLE_BOUND':
        return None
    # The unchanged matcher checks original producer identity, grade, hashes,
    # direction and exact endpoints. Only edges in the frozen export are used.
    if not match_constraints(model, compiled, model.graph['relations'])['complete']:
        return None
    return {'operation': 'program_fact_query', 'query_id': 'LOCAL_DATA_DEPENDENCY',
            'seeds': list(dict.fromkeys(selected)), 'direction': 'OUT',
            'max_depth': 1, 'max_nodes': 16, 'max_edges': 8, 'role_constraints': compiled,
            'lookup_scope': 'EXACT_BOUND_ENDPOINTS_V1'}
