"""Preserve A1; merge only demonstrably identical complete hypotheses."""
from copy import deepcopy
from collections import Counter, defaultdict


def equivalent_key(candidate):
    fields=('cwe','input_reason','effect_reason','guard_analysis','conditions','uncertainties')
    if any(k not in candidate for k in fields) or not candidate.get('ordered_nodes'):
        # Missing mechanism evidence is not a license to merge.
        return None
    import json
    if any(not n.get('content_sha256') for n in candidate['ordered_nodes']):
        return None
    path=[(n.get('repository_relative_path'),n.get('entity_id'),n.get('start_line'),n.get('role'),n.get('expression'),n['content_sha256'])
          for n in candidate['ordered_nodes']]
    return json.dumps([[candidate[k] for k in fields],path],sort_keys=True,ensure_ascii=False)


def fuse(original, additions, *, enabled=False, max_candidates=12, per_cwe=4):
    if not enabled:
        return {'candidates':deepcopy(original),'raw_additions':deepcopy(additions),'deferred':[],
                'dedup_mapping':[],'method_groups':{},'enabled':False}
    kept=deepcopy(original)
    by_key={equivalent_key(c):c for c in kept if equivalent_key(c) is not None}
    origins={c['candidate_path_id']:['A1'] for c in original}
    mapping=[]
    deferred=[]
    counts=Counter(c['cwe'] for c in kept)
    # Priority is evidence completeness, not tool votes or CWE labels/ground truth.
    def completeness(candidate):
        nodes=candidate.get('ordered_nodes',[])
        # Different tool evidence IDs for the same source cannot add weight.
        anchors={(n.get('repository_relative_path'),n.get('start_line'),n.get('expression'),n.get('content_sha256'))
                 for n in nodes if n.get('content_sha256') and n.get('evidence_id')}
        distinct={(n.get('repository_relative_path'),n.get('start_line'),n.get('expression')) for n in nodes}
        return len(anchors)/max(1,len(distinct))
    ordered=sorted(enumerate(additions),key=lambda x:(-completeness(x[1]),x[0]))
    merged_evidence={}
    for _,candidate in ordered:
        key=equivalent_key(candidate)
        prior=by_key.get(key) if key is not None else None
        if prior is not None:
            retained=prior['candidate_path_id']
            mapping.append({'original':candidate['candidate_path_id'],'retained':retained,'reason':'EXACT_PATH_AND_MECHANISM'})
            merged_evidence.setdefault(retained,set()).update(candidate.get('evidence_refs',[]))
            origins.setdefault(retained,[]).append('Expansion')
            continue
        if len(kept)>=max_candidates or counts[candidate['cwe']]>=per_cwe:
            deferred.append(deepcopy(candidate))
            continue
        kept.append(deepcopy(candidate))
        counts[candidate['cwe']]+=1
        origins[candidate['candidate_path_id']]=['Expansion']
        if key is not None:
            by_key[key]=kept[-1]
    groups=defaultdict(list)
    for c in [*original,*additions]:
        for method in sorted({n['entity_id'] for n in c.get('ordered_nodes',[])}):
            groups[method].append({'candidate_id':c['candidate_path_id'],'cwe':c['cwe']})
    return {'candidates':kept,'raw_additions':deepcopy(additions),'deferred':deferred,'dedup_mapping':mapping,
            'method_groups':dict(groups),'provenance':origins,
            'merged_evidence':{k:sorted(v) for k,v in merged_evidence.items()},'enabled':True}
