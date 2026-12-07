"""Exact request-local citation aliases; no fuzzy repair or evidence creation."""
from copy import deepcopy
import re


def source_line(reference,context):
    match=re.fullmatch(r'([SD][1-9][0-9]*):([1-9][0-9]*)',reference)
    if match is None:raise ValueError('Invalid declared source line reference')
    alias,number=match[1],int(match[2]);identity=context['citation_aliases']['evidence'].get(alias)
    materials=context.get('source_windows',[])+context.get('tool_results',[])
    rows=[p for p in materials if p['evidence_id']==identity]
    if len(rows)!=1:raise ValueError('Source line reference is not delivered')
    row=rows[0]
    if not row['start_line']<=number<=row['end_line']:raise ValueError('Source line reference is outside delivered range')
    text=row['source'].splitlines()[number-row['start_line']]
    if alias.startswith('D'):
        prefix=str(number)+' | '
        if row.get('kind')!='DEPENDENCY_SOURCE_MATERIAL' or not text.startswith(prefix):raise ValueError('Source line reference has no verified dependency source')
        text=text[len(prefix):]
    elif row.get('kind','SOURCE')!='SOURCE':raise ValueError('Source line reference is not project source')
    if not text.strip():raise ValueError('Source line reference has no source expression')
    return {'evidence_id':identity,'line':number,'expression':text.strip()}


def bindings(context):
    evidence={};relations={}
    for key,prefix in [('source_windows','S'),('query_results','Q'),('tool_results','D')]:
        for n,row in enumerate(context.get(key,[]),1):
            evidence[prefix+str(n)]=row['evidence_id']
    for n,row in enumerate(context.get('relations',[]),1):relations['R'+str(n)]=row['relation_id']
    return {'evidence':evidence,'relations':relations}


def attach(context):
    context['citation_aliases']=bindings(context)


def compact_source_anchors(value,context):
    """Encode exact whole-line anchors without changing the canonical proposal."""
    aliases=bindings(context)
    if context.get('citation_aliases')!=aliases:raise ValueError('Citation aliases do not match this exact delivered frame')
    reverse={identity:alias for alias,identity in aliases['evidence'].items()}
    anchor={'evidence_id','line','expression'}
    allowed=anchor|{'method_id','role','end_line'}
    def walk(item):
        if isinstance(item,list):return [walk(v) for v in item]
        if not isinstance(item,dict):return deepcopy(item)
        if anchor<=set(item)<=allowed and type(item['line']) is int:
            alias=reverse.get(item['evidence_id'],'')
            reference=alias+':'+str(item['line'])
            try:exact=source_line(reference,context)
            except (ValueError,KeyError):exact=None
            if exact is not None and all(exact[k]==item[k] for k in anchor):
                return {'line_ref':reference,**{k:deepcopy(v) for k,v in item.items() if k not in anchor}}
        return {k:walk(v) for k,v in item.items()}
    encoded=walk(value)
    if translate(encoded,context)!=value:raise ValueError('Compact source anchors changed canonical proposal')
    return encoded


def translate(value,context,*,encode=False):
    """Only declared reference fields are translated; claims/quotes stay exact."""
    aliases=bindings(context)
    if context.get('citation_aliases')!=aliases:raise ValueError('Citation aliases do not match this exact delivered frame')
    evidence=aliases['evidence'];relations=aliases['relations']
    if encode:
        evidence={v:k for k,v in evidence.items()};relations={v:k for k,v in relations.items()}
    def walk(item):
        if isinstance(item,list):return [walk(v) for v in item]
        if not isinstance(item,dict):return deepcopy(item)
        if not encode and isinstance(item.get('line_ref'),str):
            if not set(item)<= {'line_ref','method_id','role','end_line'}:raise ValueError('Line reference cannot override its exact source anchor')
            result=source_line(item['line_ref'],context)
            result.update({k:deepcopy(v) for k,v in item.items() if k!='line_ref'})
            return result
        result={}
        for key,v in item.items():
            if not encode and key=='source_witnesses' and isinstance(v,list):
                result[key]=[source_line(w,context) if isinstance(w,str) else walk(w) for w in v]
            elif key=='evidence_id' and isinstance(v,str):result[key]=evidence.get(v,v)
            elif key=='relation_id' and isinstance(v,str):result[key]=relations.get(v,v)
            elif key in ('evidence_refs','relation_refs','materialized_relation_ids') and isinstance(v,list):
                table=relations if key in ('relation_refs','materialized_relation_ids') else evidence
                result[key]=[table.get(r,r) if isinstance(r,str) else deepcopy(r) for r in v]
            else:result[key]=walk(v)
        return result
    return walk(value)
