"""Reversible exact metadata references and explicitly estimated token attribution."""
import collections,hashlib,json
from java_vuln_research.work1_agent.experiment_policy import _token_encoding

def canonical(value):return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'))
def sha(value):return hashlib.sha256(canonical(value).encode()).hexdigest()

def factor_identifier_strings(context):
    """Use the existing exact metadata reference protocol for repeated long IDs.

    This is wire encoding only. No source, guard, gap, ordered occurrence or
    producer identity is selected out, and citations still resolve to the exact
    decoded context. Never factor source text or protected condition fields.
    """
    import re
    from copy import deepcopy
    pattern=re.compile(r'(?:[A-Za-z][A-Za-z0-9_-]*-)?[0-9a-f]{64}')
    counts=collections.Counter()
    def blocked(path):return any(k in PROTECTED or k in ('source','_metadata_serialization','_shared_source_lines','_source_line_serialization') for k in path)
    def scan(value,path=()):
        if blocked(path):return
        if isinstance(value,dict):
            for k,v in value.items():scan(v,(*path,k))
        elif isinstance(value,list):
            for n,v in enumerate(value):scan(v,(*path,n))
        elif isinstance(value,str) and pattern.fullmatch(value):counts[value]+=1
    scan(context)
    selected={v for v,n in counts.items() if n>=4}
    if not selected:return context,0
    def encode(value,path=()):
        if blocked(path):return deepcopy(value)
        if isinstance(value,str) and value in selected:return {'$metadata_ref':'metadata-'+sha(value)[:24]}
        if isinstance(value,dict):return {k:encode(v,(*path,k)) for k,v in value.items()}
        if isinstance(value,list):return [encode(v,(*path,n)) for n,v in enumerate(value)]
        return value
    output=encode(context);table=output.setdefault('_shared_metadata',{})
    for value in sorted(selected):table['metadata-'+sha(value)[:24]]=value
    output['_metadata_serialization']={'version':'exact-metadata-references-v1','reference_key':'$metadata_ref','table_key':'_shared_metadata','ordering':'Expand exact object, array and string values through _shared_metadata before interpreting or citing. Original arrays retain every ordered occurrence. Cite decoded evidence/relation IDs, never metadata reference IDs. No evidence or uncertainty is removed.'}
    if token_count(output)>=token_count(context):return context,0
    return output,len(selected)
PROTECTED={'conditions','uncertainties'}
KINDS=['inventory','relations_navigation','source','codeql','historical_observations','contract_material','other_and_framing']
def category(path):
    keys=[str(k).lower() for k in path]
    if any(k in {'_program_fact_tables','_program_fact_strings'} for k in keys):return 'relations_navigation'
    if '_shared_source_lines' in keys:return 'source'
    if any('contract' in k or 'documentation' in k for k in keys):return 'contract_material'
    if any(k in {'source_evidence','source','source_window'} for k in keys):return 'source'
    if any(k in {'recent_observations','existing_candidates','feedback','critical_evidence_closure'} for k in keys):return 'historical_observations'
    if any('codeql' in k or 'native_alert' in k or 'native_finding' in k for k in keys):return 'codeql'
    if any(k in {'web_surface_inventory','class_views','related_methods','resource_references','retrieval_results','guidance','callers','callees','navigation_facts','source_boundaries','caller_edges','investigation_tool_results'} for k in keys):return 'relations_navigation'
    if 'inventory' in keys:return 'inventory'
    return 'other_and_framing'

def pack(context):
    from java_vuln_research.work1_agent.open_world.source_line_pack import factor_source_lines,POOL,FORMAT
    from java_vuln_research.work1_agent.open_world.program_record_pack import factor_program_records
    if any(k in context for k in ('_shared_metadata','_metadata_serialization',POOL,FORMAT)):raise ValueError('Reserved serialization key conflict')
    original_context=context
    context,program_stats=factor_program_records(context)
    counts=collections.Counter();objects={}
    def scan(v,path=()):
        if any(k in PROTECTED for k in path):return
        if isinstance(v,dict):
            raw=canonical(v)
            if path and len(raw.encode())>=256:
                counts[raw]+=1;objects[raw]=v
            for k,x in v.items():scan(x,(*path,k))
        elif isinstance(v,list):
            raw=canonical(v)
            if path and len(raw.encode())>=256:
                counts[raw]+=1;objects[raw]=v
            for i,x in enumerate(v):scan(x,(*path,i))
    scan(context);selected={raw for raw,n in counts.items() if n>1};table={};owners={};replaced=[0]
    def encode(v,path=(),root=False):
        if any(k in PROTECTED for k in path):return v
        if isinstance(v,(dict,list)):
            raw=canonical(v)
            if not root and raw in selected:
                identity='metadata-'+hashlib.sha256(raw.encode()).hexdigest()[:24]
                if identity not in table:
                    table[identity]=None;owners[identity]=category(path)
                    table[identity]={k:encode(x,(*path,k)) for k,x in v.items()} if isinstance(v,dict) else [encode(x,(*path,i)) for i,x in enumerate(v)]
                replaced[0]+=1
                return {'$metadata_ref':identity}
            if isinstance(v,dict):return {k:encode(x,(*path,k)) for k,x in v.items()}
        if isinstance(v,list):return [encode(x,(*path,i)) for i,x in enumerate(v)]
        return v
    encoded=encode(context,root=True)
    if table:
        encoded={**encoded,'_shared_metadata':table,'_metadata_serialization':{'version':'exact-metadata-references-v1','reference_key':'$metadata_ref','table_key':'_shared_metadata','ordering':'Expand object/array references through _shared_metadata before reading fields. Original arrays retain every ordered occurrence. Cite original evidence/relation IDs from the expanded values, never metadata reference IDs.'}}
    if len(canonical(encoded).encode())>=len(canonical(context).encode()):encoded=context;table={};owners={};replaced[0]=0
    encoded,source_stats=factor_source_lines(encoded)
    encoded,identifier_count=factor_identifier_strings(encoded)
    assert canonical(unpack(encoded))==canonical(original_context),'Lossless semantic roundtrip failed'
    return encoded,{'semantic_sha256':sha(original_context),'roundtrip_sha256':sha(unpack(encoded)),'all_ordered_occurrences_preserved':True,'unique_records_preserved':True,
                    'shared_records':len(table),'references':replaced[0],'table_category_owners':owners,
                    'original_utf8_bytes':len(canonical(original_context).encode()),'serialized_utf8_bytes':len(canonical(encoded).encode()),
                    'removed_duplicate_utf8_bytes':len(canonical(original_context).encode())-len(canonical(encoded).encode()),
                    'protected_fields':sorted(PROTECTED),'shared_identifier_strings':identifier_count,'minimum_factored_record_bytes':256,**source_stats,**program_stats}

def unpack(context):
    from java_vuln_research.work1_agent.open_world.reassessment_pack import FORMAT,expand_reassessment
    if FORMAT in context:return expand_reassessment(context)
    from java_vuln_research.work1_agent.open_world.source_line_pack import expand_source_lines
    from java_vuln_research.work1_agent.open_world.program_record_pack import expand_program_records
    context=expand_source_lines(context)
    table=context.get('_shared_metadata',{})
    def decode(v,visiting=()):
        if isinstance(v,dict):
            if set(v)=={'$metadata_ref'}:
                identity=v['$metadata_ref']
                if identity in visiting or identity not in table:raise ValueError('Invalid/cyclic metadata reference')
                value=decode(table[identity],(*visiting,identity))
                if identity!='metadata-'+sha(value)[:24]:raise ValueError('Metadata identity/content mismatch')
                return value
            return {k:decode(x,visiting) for k,x in v.items()}
        if isinstance(v,list):return [decode(x,visiting) for x in v]
        return v
    return expand_program_records(decode({k:v for k,v in context.items() if k not in {'_shared_metadata','_metadata_serialization'}}))

def token_count(value):
    text=value if isinstance(value,str) else canonical(value);encoding=_token_encoding()
    return len(encoding.encode(text,disallowed_special=())) if encoding is not None else len(text.encode())

def component_estimates(context,owners=None):
    parts={k:[] for k in KINDS};owners=owners or {}
    def walk(v,path=(),forced=None):
        if isinstance(v,dict):
            for k,x in v.items():
                if k=='_shared_metadata':
                    for identity,record in x.items():walk(record,(*path,k,identity),owners.get(identity,'other_and_framing'))
                else:walk(x,(*path,k),forced)
        elif isinstance(v,list):
            for i,x in enumerate(v):walk(x,(*path,i),forced)
        else:parts[forced or category(path)].append({'path':list(path),'value':v})
    walk(context)
    return {'basis':'ESTIMATE_ONLY_o200k_base' if _token_encoding() is not None else 'ESTIMATE_ONLY_utf8_byte_upper_bound',
            'provider_per_component_usage_available':False,'components':{k:token_count(values) if values else 0 for k,values in parts.items()},
            'method':'Disjoint semantic leaf/path buckets, separately tokenized; diagnostic estimates include attribution-path framing and must not be summed with provider usage.',
            'whole_context_estimated_tokens':token_count(context)}
