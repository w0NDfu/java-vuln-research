"""Enumerate one exact local endpoint pair in the complete frozen export."""
from copy import deepcopy
import hashlib
from pathlib import Path
from .standalone_common import digest
from .evidence_role_binding import match_constraints

SCOPE = 'EXACT_BOUND_ENDPOINTS_V1'


def validate(action, model=None):
    if action.get('lookup_scope') != SCOPE or action.get('query_id') != 'LOCAL_DATA_DEPENDENCY':
        raise ValueError('Exact lookup requires the registered local dependency query')
    if action.get('direction') != 'OUT' or action.get('max_depth') != 1:
        raise ValueError('Exact lookup requires one directed local edge')
    compiled = action.get('role_constraints', {})
    requirements = compiled.get('required_relations', [])
    if compiled.get('status') != 'ROLE_BOUND' or len(requirements) != 1:
        raise ValueError('Exact lookup requires one bound relation')
    required = requirements[0]
    left, right = required.get('source_endpoint_ids', []), required.get('target_endpoint_ids', [])
    if (required.get('relation_kind') != 'DATA_DEPENDENCY' or required.get('direction') != 'OUT'
            or len(left) != 1 or len(right) != 1 or set(action.get('seeds', [])) != set(left + right)):
        raise ValueError('Exact lookup endpoints must equal the unique directed seeds')
    if model is not None:
        if compiled.get('source_hash') != model.source_hash or compiled.get('graph_hash') != model.graph_hash:
            raise ValueError('Exact lookup source/graph binding mismatch')
        if any(e not in model.entities for e in left + right):
            raise ValueError('Exact lookup endpoint outside current snapshot')
        owners = [model.owner(model.entities[e]) for e in left + right]
        if (not owners[0] or owners[0] != owners[1]
                or model.entities.get(owners[0], {}).get('kind') not in ('METHOD', 'CONSTRUCTOR')):
            raise ValueError('Exact lookup is restricted to a single method')
    return left + right


def execute(model, action):
    endpoints = validate(action, model)
    if digest(model.graph) != model.graph_hash:
        raise ValueError('Frozen graph changed after binding')
    for endpoint in endpoints:
        entity = model.entities[endpoint]
        file = (model.root / entity['path']).resolve()
        if not file.is_relative_to(model.root) or hashlib.sha256(file.read_bytes()).hexdigest() != entity['file_hash']:
            raise ValueError('Exact endpoint source file changed')
    # Match the unchanged producer registry against original graph rows. This is
    # an existence query for this pair, not traversal or a newly synthesized hop.
    match = match_constraints(model, action['role_constraints'], model.graph['relations'])
    ids = match['relation_ids']
    selected = ids[:action.get('max_edges', 8)]
    reasons = []
    if len(selected) < len(ids):
        reasons.append('EXACT_MATCH_EDGE_CAP')
    if len(set(endpoints)) > action.get('max_nodes', 16):
        reasons.append('EXACT_ENDPOINT_NODE_CAP')
    edges = {edge['relation_id']: edge for edge in model.graph['relations'] if edge['relation_id'] in selected}
    return {'status': 'PARTIAL' if reasons else 'OK' if ids else 'EMPTY',
            'entities': [deepcopy(model.entities[e]) for e in sorted(set(endpoints))][:action.get('max_nodes', 16)],
            'relations': [deepcopy(edges[e]) for e in selected], 'partial_reasons': reasons,
            'source_hash': model.source_hash, 'lookup_scope': SCOPE,
            'exact_pair_receipt': {'graph_hash': model.graph_hash, 'source_hash': model.source_hash,
                                   'source_endpoint_id': endpoints[0], 'target_endpoint_id': endpoints[1],
                                   'matching_relation_count': len(ids), 'returned_relation_count': len(selected),
                                   'complete_for_exact_pair': not reasons, 'whole_program_coverage': False,
                                   'producer_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                                   'producer_validation_unchanged': True, 'synthesized_relations': 0},
            'limitations': ['Only the exact directed local pair was enumerated; no runtime reachability, applicability, guard absence, or whole-program completeness is established. EMPTY is not proof of absence.']}
