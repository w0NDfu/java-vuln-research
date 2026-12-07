"""Admit sealed Native facts to proof lookup without changing the frozen graph."""
from copy import copy,deepcopy
from pathlib import Path,PurePosixPath
import csv,hashlib,io,json,re
from .standalone_common import digest
from .codeql_adapter import COLUMNS,tree_hash
from ..codeql.executor import _ql_literal

SUPPORTED={'EXPRESSION_FACTS','LOCAL_DATAFLOW_ENDPOINTS'}

def require(value,reason):
    if not value:raise ValueError('NATIVE_REGISTRATION_REJECTED:'+reason)

class TrustedArtifacts:
    """An operator-supplied hash anchor, never a path supplied by the model."""
    def __init__(self,spec):
        self.root=Path(spec['root']).resolve();self.recorded_root=Path(spec.get('recorded_root',spec['root'])).resolve();self.name=spec['manifest'];self.sha256=spec['sha256']
        self._manifest()
    def _manifest(self):
        path=self.root/self.name
        require(path.resolve().is_relative_to(self.root),'MANIFEST_OUTSIDE_ROOT')
        raw=path.read_bytes();require(hashlib.sha256(raw).hexdigest()==self.sha256,'TRUST_ANCHOR_HASH')
        return json.loads(raw)['files']
    def blob(self,path):
        path=Path(path)
        if path.is_absolute():
            origin=self.root if path.resolve().is_relative_to(self.root) else self.recorded_root
            require(path.resolve().is_relative_to(origin),'ARTIFACT_OUTSIDE_ROOT')
            relative=path.resolve().relative_to(origin).as_posix()
        else:relative=path.as_posix()
        p=PurePosixPath(relative)
        require(not p.is_absolute() and '..' not in p.parts and '\\' not in relative,'ARTIFACT_PATH')
        actual=(self.root/relative).resolve();require(actual.is_relative_to(self.root),'ARTIFACT_SYMLINK_ESCAPE')
        expected=self._manifest().get(relative);require(expected is not None,'ARTIFACT_NOT_SEALED')
        raw=actual.read_bytes();require(hashlib.sha256(raw).hexdigest()==expected,'ARTIFACT_HASH:'+relative)
        return raw
    def record(self,identity):
        paths=[p for p in self._manifest() if p.endswith('/evidence/'+identity+'.json')]
        require(len(paths)==1,'EVIDENCE_NOT_UNIQUELY_SEALED')
        return json.loads(self.blob(paths[0]))

class NativeRelationRegistry:
    def __init__(self,model,trust_roots,query_root):
        self.model=model;self.roots=tuple(TrustedArtifacts(s) for s in trust_roots)
        self.query_root=Path(query_root);self._entries={}
    def _verify(self,record):
        require(record.get('kind')=='PROGRAM_QUERY' and record.get('execution_mode')=='NATIVE_CODEQL_QUERY','NOT_NATIVE_FACT')
        identity=record.get('evidence_id')
        require(identity=='ow-evidence-'+digest({k:v for k,v in record.items() if k!='evidence_id'}),'EVIDENCE_CONTENT_HASH')
        matches=[]
        for root in self.roots:
            try:sealed=root.record(identity)
            except ValueError as exc:
                if str(exc).endswith('EVIDENCE_NOT_UNIQUELY_SEALED'):continue
                raise
            require(sealed==record,'SEALED_RECORD_MISMATCH');matches.append(root)
        require(len(matches)==1,'NO_UNIQUE_TRUST_ANCHOR');root=matches[0]
        model=self.model
        require(digest(model.graph)==model.graph_hash,'BASE_GRAPH_CHANGED')
        require(tree_hash(model.root)==model.source_hash,'SOURCE_TREE_CHANGED')
        require(record.get('source_hash')==model.source_hash and record.get('graph_hash')==model.graph_hash,'SOURCE_GRAPH_BINDING')
        query=record.get('query_id');require(query in SUPPORTED,'UNSUPPORTED_NATIVE_TEMPLATE')
        action=deepcopy(record.get('executed_action'))
        require(action==record.get('query_action') and action.get('query_id')==query,'ACTION_BINDING')
        scratch=copy(model);scratch.entities={k:deepcopy(v) for k,v in model.entities.items() if v.get('kind')!='NATIVE_PROGRAM_POINT'}
        from .action_contract import normalize
        require(normalize(deepcopy(action),scratch,split_source=False)[0]==action,'EXACT_ACTION_CONTRACT')
        p=record['producer_provenance']['provenance'];native_db=record['producer_provenance']['native_database']
        core=model.binding.get('database_core_hash',model.binding.get('database_hash'))
        require(p.get('source_hash')==model.source_hash and p.get('database_hash')==core,'PRODUCER_SOURCE_DATABASE')
        require(native_db.get('input_preserved') is True and native_db.get('input_core_hash')==core and native_db.get('scratch_initial_core_hash')==core,'IMMUTABLE_DATABASE_RECEIPT')
        require(p.get('database_path')==native_db.get('scratch_database'),'SCRATCH_DATABASE_BINDING')
        require(p.get('exit_code')==0 and p.get('codeql_version')=='2.26.4','PRODUCER_EXIT_OR_VERSION')
        template=root.blob('pair/pinned-inputs/'+query+'.ql')
        require(template==(self.query_root/(query+'.ql')).read_bytes(),'INSTALLED_TEMPLATE_MISMATCH')
        require(hashlib.sha256(template).hexdigest()==p.get('query_template_hash'),'TEMPLATE_HASH')
        args=p['arguments'];values={'PATH':action['path'],'START_LINE':action['start_line'],'END_LINE':action['end_line'],'MAX_DEPTH':action['max_depth']}
        if query=='LOCAL_DATAFLOW_ENDPOINTS':
            c=action['endpoint_constraints'];require(c['database_hash']==core,'ENDPOINT_DATABASE')
            from .native_endpoint import parse_native_id
            for side in ('source','target'):
                point=parse_native_id(c[side+'_id']);prefix=side.upper()
                for key,name in [('native_type','TYPE'),('path','PATH'),('start_line','LINE'),('start_column','COLUMN'),('end_line','END_LINE'),('end_column','END_COLUMN')]:values[prefix+'_'+name]=point[key]
            for key in ('source_id','target_id','source_owner_path','source_owner_line','target_owner_path','target_owner_line'):values[key.upper()]=c[key]
        require(args==values,'RENDER_ARGUMENTS')
        text=template.decode('utf-8').replace('\r\n','\n').replace('\r','\n')
        for key,value in args.items():text=text.replace('{{'+key+'}}',_ql_literal(value))
        require(not re.search(r'\{\{[A-Z_]+\}\}',text),'UNRENDERED_ARGUMENT')
        command=p['command'];require(command[1:3]==['query','run'],'NOT_QUERY_EXECUTION')
        rendered=root.blob(command[3]);require(rendered==text.encode('utf-8'),'RENDERED_QUERY_BYTES')
        require(hashlib.sha256(rendered).hexdigest()==p['query_hash'],'RENDERED_QUERY_HASH')
        require('--database='+p['database_path'] in command and '--output='+p['result_path'] in command,'COMMAND_ARTIFACT_BINDING')
        root.blob(p['result_path']) # BQRS bytes are covered by the same anchor.
        receipt=p['isolated_execution_receipt'];raw_receipt=json.loads(root.blob(receipt['receipt_path']))
        require(raw_receipt=={k:v for k,v in receipt.items() if k!='receipt_path'},'EXECUTION_RECEIPT_BYTES')
        require(receipt.get('requested_command')==command and receipt.get('query_path')==command[3] and receipt.get('query_sha256')==p['query_hash'],'EXECUTION_QUERY_BINDING')
        require(receipt.get('process_started') is True and receipt.get('exit_code')==0 and receipt.get('failure') is None and receipt.get('compilation_only') is False,'EXECUTION_NOT_SUCCESSFUL')
        require(receipt.get('network')=='UNSHARED_NAMESPACE' and '--unshare-net' in receipt.get('sandbox_command',[]),'EXECUTION_ISOLATION')
        folder=Path(command[3]).parents[2]
        result=json.loads(root.blob(folder/'RESULT.json'))
        require(result.get('record')==record and result.get('original_input_preserved') is True and result.get('producer_validation') is True,'PRODUCTION_RESULT_RECEIPT')
        calls=json.loads(root.blob(folder/'CLI_CALLS.json'))
        require(len(calls)==2 and all(x.get('exit_code')==0 and x.get('status')=='COMPLETED' for x in calls),'QUERY_DECODE_RECEIPTS')
        require(calls[0]['command']==command and calls[1]['command']==[command[0],'bqrs','decode','--format=csv','--no-titles',p['result_path']],'DECODE_COMMAND_BINDING')
        csv_bytes=root.blob(p['csv_path']);require(csv_bytes==root.blob(folder/'decode.stdout'),'DECODE_OUTPUT_BYTES')
        require(hashlib.sha256(csv_bytes).hexdigest()==p['result_hash'],'CSV_HASH')
        csv_rows=[row for row in csv.reader(io.StringIO(csv_bytes.decode('utf-8'))) if row]
        require(all(len(row)==len(COLUMNS) for row in csv_rows),'CSV_SCHEMA')
        rows=[dict(zip(COLUMNS,row)) for row in csv_rows];selected=rows[:action['max_rows']]
        truncated=len(rows)>action['max_rows'];status='PARTIAL' if truncated else 'OK' if rows else 'EMPTY'
        require(record.get('status')==status and record.get('raw_nodes')==selected,'RAW_ROWS_STATUS_OR_BOUND')
        require(record['producer_provenance'].get('truncated')==truncated,'TRUNCATION_BINDING')
        provider=record['provenance'];plain={k:v for k,v in provider.items() if k not in ('open_world_receipt','program_evidence_ref')}
        require(digest(plain)==provider['open_world_receipt']['result_hash'],'PROVIDER_RESULT_HASH')
        if query=='LOCAL_DATAFLOW_ENDPOINTS':
            c=action['endpoint_constraints']
            require(all(r['source_id']==c['source_id'] and r['target_id']==c['target_id'] for r in selected),'ROW_ENDPOINT_BINDING')
        # Recompute via the existing normalizer, never infer an edge from syntax.
        from .native_row_mapping import materialize_native_rows
        regenerated=deepcopy(record);regenerated['entities']=deepcopy(selected);regenerated['relations']=[]
        materialize_native_rows(scratch,regenerated,None)
        require(regenerated['entities']==record['entities'] and regenerated['relations']==record['relations'],'NORMALIZED_RELATION_OR_POINT_MISMATCH')
        return root,regenerated
    def register(self,vault,identity):
        record=vault.get(identity);root,verified=self._verify(record)
        for edge in verified['relations']:
            require(edge['kind']=='DATA_DEPENDENCY' and edge['propagation_granularity']=='DIRECT_NATIVE_STEP','COMPOSITE_NOT_DIRECT_PROOF')
        prior=self._entries.get(identity)
        require(prior is None or prior['record_hash']==digest(record),'REGISTRATION_CONFLICT')
        # Only publish after every artifact and every derived item has validated.
        points={e['entity_id']:e for e in verified['entities'] if e.get('kind')=='NATIVE_PROGRAM_POINT'}
        for key,value in points.items():
            previous=self.model.entities.get(key)
            require(previous is None or previous==value,'NATIVE_POINT_CONFLICT')
        self.model.entities.update(deepcopy(points))
        self._entries[identity]={'vault':vault,'record_hash':digest(record),'anchor':root.sha256}
        return {'evidence_id':identity,'relations':len(verified['relations']),'source_points':len(points),'status':verified['status'],'anchor_sha256':root.sha256,'repeated':prior is not None}
    def relations(self):
        result={}
        for identity,entry in self._entries.items():
            record=entry['vault'].get(identity);require(digest(record)==entry['record_hash'],'REGISTERED_RECORD_CHANGED')
            _,verified=self._verify(record)
            for edge in verified['relations']:
                prior=result.get(edge['relation_id']);require(prior is None or prior==edge,'RELATION_ID_CONFLICT')
                result[edge['relation_id']]=deepcopy(edge)
        return result
    def contains_evidence(self,identity,record):
        entry=self._entries.get(identity)
        return entry is not None and record.get('evidence_id')==identity and digest(record)==entry['record_hash']
