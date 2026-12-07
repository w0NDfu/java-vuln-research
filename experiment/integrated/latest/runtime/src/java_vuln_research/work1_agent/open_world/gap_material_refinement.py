"""Preserve stricter material routing on an existing unresolved question."""
from copy import deepcopy
from .gap_classifier import EvidenceGapClassifier

MATERIALS = ('business_contract', 'framework_version', 'runtime_configuration')


def refine(current, proposed, behavior, invariant, request_id=None):
    material = proposed.get('required_material')
    if material is None:
        return False
    if material not in MATERIALS:
        raise ValueError('Unsupported required material; existing gap retained')
    previous = current.get('required_material')
    if previous == material:
        return False
    if previous is not None:
        raise ValueError('Conflicting material refinement; existing requirement retained')
    if current['status'] == 'RESOLVED':
        raise ValueError('Resolved gap material refinement requires a separate review; proof retained')
    updated = deepcopy(current)
    updated['required_material'] = material
    updated = EvidenceGapClassifier().classify(updated, behavior, invariant)
    updated.setdefault('material_refinements', []).append({
        'event':'EXPLICIT_MATERIAL_ROUTING_REFINEMENT', 'request_id':request_id,
        'previous_required_material':previous, 'required_material':material,
        'is_evidence':False, 'claim_status_changes':0, 'proof_progress':False})
    # Keep the existing object's identity, claims, proof references and impact.
    current.clear()
    current.update(updated)
    return True
