"""Literal citation handles for source that is already in the semantic Wire."""
import json

VERSION = 'DELIVERED_SOURCE_LITERAL_INDEX_V2'


def messages(context):
    sources=[]
    seen=set()
    for window in context.get('source_windows',[]):
        identity=window.get('evidence_id')
        alias=isinstance(identity,str) and identity in context.get('citation_aliases',{}).get('evidence',{})
        if not isinstance(identity,str) or not (identity.startswith('ow-evidence-') or alias) or window.get('kind','SOURCE')!='SOURCE':
            continue
        row={k:window[k] for k in ('evidence_id','path','start_line','end_line') if k in window}
        if window.get('entity_id') in (context.get('behavior') or {}).get('primary_entity_ids',[]):row['canonical_entity_id']=window['entity_id']
        signature=json.dumps(row,sort_keys=True)
        if signature in seen:continue
        seen.add(signature)
        sources.append(row)
    if not sources:return []
    value={'delivery_citation_index_version':VERSION,'delivered_source_citations':sources,
        'citation_rule':'These are original producer evidence IDs of source_windows actually delivered in the preceding lossless context. Copy these literal IDs for source evidence_refs; they are not catalog or metadata IDs. The full context and its source windows remain authoritative. This index proves no propagation, authority, runtime applicability or vulnerability; source shared across operations never establishes a relation.'}
    if context.get('static_conditional_contract') in ('STATIC_CONDITIONAL_V5','STATIC_CONDITIONAL_V6','STATIC_CONDITIONAL_V7'):
        groups=[]
        for window in context.get('source_windows',[]):
            lines=[{'line':window['start_line']+n,'expression':text.strip()} for n,text in enumerate(window.get('source','').splitlines()) if text.strip()]
            if len(lines)>80:continue
            groups.append({'evidence_id':window['evidence_id'],'canonical_method_id':window.get('entity_id'),
                'lines':lines})
        if context.get('static_conditional_contract')=='STATIC_CONDITIONAL_V7':
            for group in groups:
                for line in group['lines']:
                    alias={v:k for k,v in context['citation_aliases']['evidence'].items()}.get(group['evidence_id'],group['evidence_id'])
                    line['line_ref']=alias+':'+str(line['line'])
        if context.get('role')!='invariant_review':
            if context.get('static_conditional_contract')=='STATIC_CONDITIONAL_V7' and context.get('material_delivery') and len(context.get('source_windows',[]))>4:
                groups=[{k:v for k,v in group.items() if k!='lines'}|{'line_refs':[line['line_ref'] for line in group['lines']]} for group in groups]
                # These groups already give every literal evidence/method ID
                # and line handle. Do not repeat a second source directory;
                # all paths, ranges and text remain in source_windows.
                value.pop('delivered_source_citations',None)
                value['static_line_handle_rule']='Each handle names one exact delivered absolute source line. Complete source text remains in source_windows. Prefer line_ref steps and bare witness handles; handles create no evidence or relations.'
            value['static_exact_source_lines']=groups
        value['relation_producers']=[{'relation_id':r['relation_id'],
            'producer_evidence_ids':[q['evidence_id'] for q in context.get('query_results',[]) if r['relation_id'] in q.get('materialized_relation_ids',[])],
            'source':r['source'],'target':r['target']}
            for r in context.get('relations',[])]
        value['static_citation_rule']='Copy whole source lines exactly. Each STATIC_RELATION claim needs its producer_evidence_id in evidence_refs AND both endpoint source evidence IDs and source_witnesses; relation_refs alone is insufficient. This table creates no relations or semantic facts.'
        if context.get('static_conditional_contract') in ('STATIC_CONDITIONAL_V6','STATIC_CONDITIONAL_V7'):
            aliases=context['citation_aliases'];reverse={v:k for k,v in aliases['evidence'].items()}
            for row in sources:row['evidence_alias']=reverse.get(row['evidence_id'],row['evidence_id'])
            for row in groups:row['evidence_alias']=reverse.get(row['evidence_id'],row['evidence_id'])
            value['citation_rule']='Use the exact S/Q/D aliases from citation_aliases.evidence in this same frame. Canonical hashes are archive identities, not V6 submission names. Aliases only name existing evidence; they prove no facts.'
    submission=context.get('atomic_submission_contract')
    if isinstance(submission,dict) and submission.get('targets'):
        from copy import deepcopy
        value['atomic_submission_targets']=deepcopy(submission['targets'])
        value['atomic_identity_rule']=(
            'For claim_reviews and gap_resolutions copy gap_id and atomic_claim_id from the SAME target row, '
            'preserving its kind and question. Never pair a gap with an atom from another gap, swap SOURCE '
            'with APPLICABILITY, shorten IDs or use an unlisted gap in place of a listed target. '
            'A source observation proposes only the SOURCE target; external applicability remains UNRESOLVED '
            'unless independently established. These literal tuples identify obligations, never prove them.')
        lines=[];used_bytes=0
        for window in context.get('source_windows',[]):
            if window.get('kind','SOURCE')!='SOURCE':continue
            for offset,text in enumerate(window.get('source','').splitlines()):
                line=window['start_line']+offset;expression=text.strip()
                size=len(expression.encode('utf-8'))
                if (not expression or size>512 or used_bytes+size>4096
                        or len(lines)>=24 or line>window['end_line']):continue
                lines.append({'evidence_id':window['evidence_id'],'line':line,'expression':expression})
                used_bytes+=size
        value['delivered_exact_source_lines']=lines
        if context.get('obligation_review_contract') is not None:
            groups={}
            for row in lines:groups.setdefault(row['evidence_id'],[]).append({k:row[k] for k in ('line','expression')})
            value['delivered_exact_source_lines']=[{'evidence_id':ref,'lines':rows} for ref,rows in groups.items()]
            value['exact_source_line_format']='GROUPED_BY_EVIDENCE_ID; each inner row inherits only its containing evidence_id'
        value['exact_line_rule']=(
            'For source_witnesses copy evidence_id, line and the ENTIRE expression from the same literal '
            'row without reconstruction or reformatting. Only already delivered source is repeated here. '
            'This bounded index is not exhaustive and proves no semantic assertion or relation.')
    review=context.get('obligation_review_contract')
    if isinstance(review,dict):
        value['proof_obligation_targets']=review['targets']
        value['delivered_relation_ids_for_obligation_review']=review['delivered_relation_catalog']
        value['citation_rule']='Copy producer source evidence IDs literally. This index references delivered source only and proves no flow, authority, deployment or security property.'
        value['atomic_identity_rule']='Copy gap_id, atomic_claim_id and kind from the SAME target row. Source observations never close applicability or external material requirements.'
        value['exact_line_rule']='Copy the entire expression and absolute line from one source evidence group; preserve internal whitespace. This bounded index is not an absence proof.'
        value['source_steps_method_rule']='source_steps.method_id uses the source window canonical_entity_id, never its signature, method name or a native CodeQL ID.'
    snapshot=context.get('source_hash')
    if snapshot is None and isinstance(context.get('behavior'),dict):
        snapshot=context['behavior'].get('source_hash')
    if isinstance(snapshot,str) and snapshot and all(w.get('source_hash')==snapshot for w in context.get('source_windows',[])):
        value['project_source_snapshot_binding']={
            'source_hash':snapshot,
            'rule':'For gap_resolutions.source_hash copy this exact project snapshot hash literally. Do not compute a new hash or use file_hash, graph_hash, query_hash, an evidence ID or a metadata reference. Matching this hash identifies the snapshot only; all evidence and applicability checks still apply.'}
        if context.get('obligation_review_contract') is not None:
            value['project_source_snapshot_binding']['rule']='Copy this exact project source_hash, not a file, graph, query or evidence hash. Matching it is not proof.'
    return [{'role':'user','content':json.dumps(value,ensure_ascii=False,separators=(',',':'))}]


def validate_pinned(body,context):
    # Historical two-message bodies remain immutable replay inputs. Any new
    # sidecar must exactly match the current actually delivered source set.
    if len(body['messages'])>2 and body['messages'][2:]!=messages(context):
        raise ValueError('Pinned literal citation index differs from delivered source')
