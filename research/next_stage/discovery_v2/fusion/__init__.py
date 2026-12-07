"""Conservative mechanism fusion preserving original A1 and worker sidecars."""
from copy import deepcopy
from collections import Counter

from research.next_stage.candidate_fusion.fusion import equivalent_key


def fuse_v2(original, additions, proposals, *, enabled=True, maximum=12, per_cwe=4):
    kept, raw = deepcopy(original), deepcopy(additions)
    counts = Counter(candidate['cwe'] for candidate in kept)
    identities = {candidate['candidate_path_id'] for candidate in kept}
    mechanisms = {equivalent_key(candidate): candidate['candidate_path_id'] for candidate in kept
                  if equivalent_key(candidate) is not None}
    provenance = []
    merged, deferred = [], []
    for candidate in original:
        origins = [deepcopy(p) for p in proposals if p['candidate_id'] == candidate['candidate_path_id']]
        if origins:
            provenance.append({'candidate_id': candidate['candidate_path_id'],
                               'worker_proposals': origins, 'original_a1_preserved': True,
                               'confidence_change_from_worker_votes': 0})
    for candidate in additions:
        identity = candidate['candidate_path_id']
        key = equivalent_key(candidate)
        prior = mechanisms.get(key) if enabled and key is not None else None
        origins = [deepcopy(p) for p in proposals if p['candidate_id'] == identity]
        provenance.append({'candidate_id': identity, 'worker_proposals': origins,
                           'value_relations': [n for n in candidate['ordered_nodes'] if n['role'] == 'PROPAGATION'],
                           'dangerous_effect': candidate['effect_reason'], 'counterevidence': candidate['guard_analysis'],
                           'conditions': candidate['conditions'], 'uncertainties': candidate['uncertainties'],
                           'confidence_change_from_worker_votes': 0})
        if prior or identity in identities:
            merged.append({'candidate_id': identity, 'retained': prior or identity,
                           'reason': 'same A1 endpoint identity' if identity in identities else 'exact mechanism and path'})
            continue
        if len(kept) >= maximum or counts[candidate['cwe']] >= per_cwe:
            deferred.append(deepcopy(candidate))
            continue
        kept.append(deepcopy(candidate))
        identities.add(identity)
        counts[candidate['cwe']] += 1
        if key is not None:
            mechanisms[key] = identity
    return {'original_a1': deepcopy(original), 'candidates': kept, 'raw_additions': raw,
            'provenance': provenance, 'merged': merged, 'deferred': deferred,
            'semantic_tp': [], 'benchmark_location_hits': 'INDEPENDENT_POST_FREEZE_SCORER_ONLY'}
