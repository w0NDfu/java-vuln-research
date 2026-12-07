"""Preserve actual producer edges at source-bound native points; never derive AST flow."""
import re,hashlib
from .standalone_common import digest,save

KINDS={'CFG','DATA_DEPENDENCY','CONTROL_DEPENDENCY','CALL','FIELD_READ','FIELD_WRITE'}

def materialize_native_rows(model,record,overlay_path):
    provenance=record.get('producer_provenance',{}).get('provenance',{})
    if record.get('execution_mode')!='NATIVE_CODEQL_QUERY' or provenance.get('source_hash')!=model.source_hash or provenance.get('exit_code')!=0:return
    artifact=provenance.get('result_hash');query=provenance.get('query_hash')
    if not artifact or not query:return
    added={};edges=[]
    def point(raw,span=None):
        from .native_endpoint import parse_native_id
        try:point=parse_native_id(raw)
        except ValueError:return None
        native_type,path,line,column=(point[k] for k in ('native_type','path','start_line','start_column'));file=(model.root/path).resolve()
        if not file.is_relative_to(model.root) or not file.is_file() or not path.endswith('.java'):return None
        data=file.read_bytes();lines=data.decode('utf-8').splitlines()
        if not 1<=line<=len(lines) or not 1<=column<=len(lines[line-1])+1:return None
        verified_span=point['end_line'] is not None
        end_line=point['end_line'] or line;end_column=point['end_column'] or column
        if span is not None:
            if any(str(span.get(k))!=str(point[k]) for k in ('path','start_line','start_column')):return None
            if any(type(span.get(k)) is not int and not str(span.get(k,'')).isdigit() for k in ('end_line','end_column')):return None
            end_line=int(span['end_line']);end_column=int(span['end_column']);verified_span=True
            if point['end_line'] is not None and (end_line,end_column)!=(point['end_line'],point['end_column']):return None
        if (end_line,end_column)<(line,column):return None
        if not 1<=end_line<=len(lines) or not 1<=end_column<=len(lines[end_line-1])+1:return None
        filehash=hashlib.sha256(data).hexdigest()
        if not any(e['path']==path and e['file_hash']==filehash for e in model.entities.values()):return None
        identity='native-point-'+digest([model.source_hash,'CODEQL',raw])[:32]
        entity={'entity_id':identity,'kind':'NATIVE_PROGRAM_POINT','native_type':native_type,'raw_id':raw,'qualified_name':raw,'signature':None,'path':path,'start_line':line,'end_line':line,'start_column':column,'end_column':column,'file_hash':filehash,'source_hash':model.source_hash,'mapping_status':'NATIVE_SOURCE_LOCATION_BOUND','evidence_grade':'STATIC_RELATION','limitations':['Producer location identity; no unique AST node, runtime reachability or alias feasibility inferred']}
        entity.update(end_line=end_line,end_column=end_column,native_span_verified=verified_span)
        prior=model.entities.get(identity)
        if prior and prior.get('native_span_verified') and (prior['end_line'],prior['end_column'])!=(end_line,end_column):return None
        if verified_span:model.entities[identity]=entity
        else:model.entities.setdefault(identity,entity)
        added[identity]=entity;return identity
    for row in record.get('raw_nodes',[]):
        kind=row.get('kind')
        if record['query_id']=='EXPRESSION_FACTS' and row.get('source_id') and not row.get('target_id'):
            # A verified L0 native expression supplies an endpoint identity only.
            # No edge, flow, credential role or authority is inferred from it.
            point(row['source_id'],row if all(k in row for k in ('path','start_line','start_column','end_line','end_column')) else None)
            continue
        if kind not in KINDS:continue
        a=point(row.get('source_id'));b=point(row.get('target_id'))
        if not a or not b:continue
        composite=record['query_id'] in ('INTERPROCEDURAL_DATAFLOW','LOCAL_DATAFLOW_ENDPOINTS','INTERPROCEDURAL_DATAFLOW_ENDPOINTS') and row.get('signature') not in ('depth=1',)
        edge={'relation_id':'native-relation-'+digest([model.source_hash,query,row])[:32],'kind':'BOUNDED_DATA_REACHABILITY' if composite else kind,'propagation_granularity':'COMPOSITE_HOPS_UNEXPANDED' if composite else 'DIRECT_NATIVE_STEP','source':a,'target':b,'source_hash':model.source_hash,'artifact_hash':artifact,'source_tool':'CODEQL','query_id':record['query_id'],'evidence_grade':'STATIC_RELATION','raw_ids':{'source':row['source_id'],'target':row['target_id']},'source_location':{'path':row['path'],'start_line':int(row['start_line']),'end_line':int(row['end_line'])},'mapping_status':'NATIVE_SOURCE_LOCATION_BOUND','limitations':record.get('limitations',[])+['Static producer relation; execution context and alias compatibility remain unproved']}
        edges.append(edge)
    known_edges={e['relation_id']:e for e in record['relations']}
    for edge in edges:
        prior=known_edges.get(edge['relation_id'])
        if prior is not None and prior!=edge:raise ValueError('Native relation replay conflict')
        if prior is None:record['relations'].append(edge);known_edges[edge['relation_id']]=edge
    known={e.get('entity_id') for e in record['entities']}
    record['entities'].extend(e for i,e in added.items() if i not in known)
    if added and overlay_path is not None:
        prior={i:e for i,e in model.entities.items() if i.startswith('native-point-')};save(overlay_path,{'source_hash':model.source_hash,'entities':list(prior.values()),'derived_from_verified_native_rows_only':True})
