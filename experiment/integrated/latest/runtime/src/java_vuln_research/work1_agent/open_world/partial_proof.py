"""Accumulate already submitted, source-bound clauses for the same hypothesis.

Retained clauses remain unconfirmed drafts. Complete-proof, joint-context and
independent-review requirements are unchanged.
"""
from copy import deepcopy
from .standalone_common import digest
from .assessment_contract_v2 import clause_errors
from .proof_obligations import obligations


def rehydrate(ctl,h,row):
    current=row.get('argument_draft')
    owned=any(a.get('hash')==digest(a['value']) and a.get('source_hash')==ctl.model.source_hash
        and a['value'].get('hypothesis_id')==h['hypothesis_id']
        and digest(a['value'].get('argument'))==digest(current)
        for a in ctl.store.state['objects']['assessments'].values())
    if not isinstance(current,dict) or not owned:return False
    combined=merge(ctl,h,row,current)
    changed=digest(combined)!=digest(current)
    row['argument_draft']=combined
    return changed


def merge(ctl,h,row,argument):
    if not isinstance(argument,dict):return argument
    family=argument.get('proof_family')
    if family!=h.get('proof_family'):return argument
    required=set(obligations(family))
    sources=[ctl.vault.get(r) for r in row.get('delivered_sources',[]) if r in ctl.vault.records and ctl.vault.get(r)['kind']=='SOURCE']
    refs=set(row.get('delivered_evidence_ids',[]))|{p['evidence_id'] for p in sources}
    records=[ctl.vault.get(r) for r in refs if r in ctl.vault.records]
    seen=set(row.get('delivered_relations',[]))
    context={'source_windows':sources,'query_results':[p for p in records if p['kind']=='PROGRAM_QUERY'],
        'tool_results':[p for p in records if p['kind']=='COUNTEREXAMPLE'],
        'relations':[r for p in records for r in p.get('relations',[]) if r['relation_id'] in seen],
        'graph_hash':ctl.model.graph_hash}
    candidates={};current=row.get('argument_draft');current_owned=False
    for identity,record in ctl.store.state['objects']['assessments'].items():
        old=record['value'];arg=old.get('argument')
        if (record.get('hash')!=digest(old) or old.get('hypothesis_id')!=h['hypothesis_id'] or not isinstance(arg,dict)
            or arg.get('proof_family')!=family or record.get('source_hash')!=ctl.model.source_hash):continue
        if digest(arg)==digest(current):current_owned=True
        for name,clause in arg.get('proof',{}).items():
            if name not in required or not isinstance(clause,dict) or clause.get('reviewed') is not True:continue
            if clause_errors(clause,ctl.model,ctl.vault,context,obligation=name,family=family):continue
            entry=candidates.setdefault(name,{}).setdefault(digest(clause),{'clause':clause,'assessment_ids':[]})
            entry['assessment_ids'].append(identity)
    result=deepcopy(argument);proof=result.setdefault('proof',{});retained={};ambiguous=[]
    for name,values in candidates.items():
        if isinstance(proof.get(name),dict):continue # A new explicit clause wins.
        current_clause=(current or {}).get('proof',{}).get(name) if current_owned else None
        selected=values.get(digest(current_clause)) if current_clause is not None else None
        if selected is None and len(values)==1:selected=next(iter(values.values()))
        if selected is None:ambiguous.append(name);continue
        proof[name]=deepcopy(selected['clause'])
        retained[name]={'assessment_ids':selected['assessment_ids'],'clause_sha256':digest(selected['clause'])}
    report={'hypothesis_id':h['hypothesis_id'],'proof_family':family,'retained_unconfirmed_clauses':retained,
        'ambiguous_prior_clauses_left_unknown':sorted(ambiguous),
        'input_argument_sha256':digest(argument),'effective_argument_sha256':digest(result),
        'unknowns_unchanged':result.get('unknowns')==argument.get('unknowns'),
        'conditions_unchanged':result.get('conditions')==argument.get('conditions'),
        'proof_status_not_advanced':True}
    row.setdefault('partial_argument_merge_history',[]).append(report)
    return result
