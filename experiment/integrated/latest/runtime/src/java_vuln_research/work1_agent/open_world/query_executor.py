"""Source-bound queries with truthful execution modes and retained producer receipts."""
from copy import deepcopy
from .standalone_common import digest,append
from .relation_traversal import RelationTraversal

class OpenWorldQueryExecutor:
    def replay(self,action,record,expected_hash,gap_id=None):
        """Accept an exact locked historical receipt, without native execution."""
        if self.provider is not None:raise ValueError('Historical receipt replay requires no live provider')
        if digest(record)!=expected_hash or record.get('source_hash')!=self.model.source_hash:raise ValueError('Historical receipt/source mismatch')
        identity=self.vault.commit(record)
        append(self.log,{'action':deepcopy(action),'evidence_id':identity,'gap_id':gap_id,'execution_mode':'HISTORICAL_QUERY_REPLAY','original_execution_mode':record.get('execution_mode'),'status':record.get('status'),'native_execution_performed':False,'model_requests':0})
        return identity
    def __init__(self,model,vault,provider,mechanisms,log):
        self.model=model;self.vault=vault;self.provider=provider;self.mechanisms=mechanisms;self.log=log;self.cache={};self.operations=0;self.tool_operations=0
    def execute(self,action,evidence_version,gap_id=None):
        if not isinstance(action,dict):action={'invalid_raw_action':action}
        deadline=getattr(self,'hard_deadline',None)
        if deadline:deadline.admit()
        key=digest([self.model.source_hash,self.model.graph_hash,action])
        if key in self.cache:
            i=self.cache[key];r=self.vault.get(i);append(self.log,{'action':action,'cache_reuse':True,'native_execution_performed':False,'execution_mode':r['execution_mode'],'evidence_id':i,'evidence_version':evidence_version,'source_hash':self.model.source_hash});return i
        op=action.get('operation');result={};mode='';error=None
        try:
            from .action_contract import normalize
            action=normalize(action,self.model,split_source=False,allow_metadata=False)[0]
            self.tool_operations+=1
            if op=='deterministic_counterexample':
                mode='ISOLATED_DETERMINISTIC_EXECUTION'
                from .counterexample_runner import CounterexampleRunner
                if not getattr(self.model,'counterexample_inventory',None):raise ValueError('Pinned counterexample toolchain unavailable')
                record=CounterexampleRunner(self.model,self.log.parent/'counterexamples',self.model.counterexample_inventory).execute(action)
            elif op=='read_source':
                result=self.model.source(action['entity_id'],action.get('start_line'),action.get('end_line'));mode='SOURCE_READER'
                record={**result,'kind':'SOURCE','query_id':'read_source','execution_mode':mode}
            elif op=='search_source':
                mode='SOURCE_READER';needle=action.get('text');limit=action.get('max_results',8);prefix=action.get('path_prefix','')
                if not isinstance(needle,str) or not 1<=len(needle)<=256 or type(limit)is not int or not 1<=limit<=12 or not isinstance(prefix,str) or '..' in prefix or prefix.startswith('/'):raise ValueError('Bounded literal source search required')
                hits=[];found={};truncated=False
                for e in self.model.entities.values():
                    if e['kind'] not in ('RESOURCE','SOURCE_FILE') or not e['path'].startswith(prefix):continue
                    file=self.model.root/e['path'];raw=file.read_bytes()
                    import hashlib
                    if hashlib.sha256(raw).hexdigest()!=e['file_hash']:raise ValueError('Source changed during search')
                    lines=raw.decode('utf-8').splitlines()
                    for line_number,line in enumerate(lines,1):
                        if needle not in line:continue
                        if len(hits)>=limit:truncated=True;break
                        related=[m for m in self.model.entities.values() if m['path']==e['path'] and m['kind'] in ('METHOD','CONSTRUCTOR','FIELD','PARAMETER') and self.model.method_span(m['entity_id'])['start_line']<=line_number<=self.model.method_span(m['entity_id'])['end_line']]
                        for m in related[:4]:found[m['entity_id']]=m
                        proof=self.model.source(e['entity_id'],max(1,line_number-2),min(len(lines),line_number+2))
                        hits.append({'file_entity_id':e['entity_id'],'path':e['path'],'line':line_number,'source_window':proof,'canonical_entity_ids':[m['entity_id'] for m in related[:4]],'limitations':['Text occurrence does not establish binding, propagation or authority']})
                result={'status':'PARTIAL' if truncated else 'OK' if hits else 'EMPTY','entities':list(found.values())[:16],'relations':[],'source_locations':[{'path':h['path'],'start_line':h['line'],'end_line':h['line']} for h in hits],'limitations':['Bounded source search; empty is not proof of absence'],'search_hits':hits,'partial_reasons':['SEARCH_RESULT_CAP'] if truncated else []}
                record=self._program_record(result,{'operation':op,'query_id':'literal_source_search'},mode);record['search_hits']=hits
            elif op=='read_evidence':
                i=action['evidence_id'];append(self.log,{'action':action,'execution_mode':'EVIDENCE_STORE_READ','native_execution_performed':False,'source_hash':self.model.source_hash})
                return i if i in self.vault.records else None
            elif op=='program_fact_query':
                mode='FROZEN_UNIFIED_EXPORT_LOOKUP';query=action['query_id'];seeds=action.get('seeds',[])
                if not seeds or any(s not in self.model.entities for s in seeds):raise ValueError('Invalid canonical seeds')
                if action.get('lookup_scope'):
                    from .exact_frozen_endpoints import execute
                    result=execute(self.model,action)
                elif query in ('PATH_TRANSFORMATIONS','PATH_CONSUMERS','PROCESS_EXECUTION_SEMANTICS'):
                    owners=set(seeds)|{self.model.owner(self.model.entities[s]) for s in seeds}
                    sites=[s for s in self.mechanisms.records if s['owner_id'] in owners and (s['security_property'].startswith('PATH_') if query=='PATH_TRANSFORMATIONS' else s['security_property']=='PATH_CONSUMER' if query=='PATH_CONSUMERS' else s['security_property'] in ('SHELL_ARGUMENT_INTERPRETATION','PROCESS_CREATE'))]
                    ids=set(seeds)|{s['entity_id'] for s in sites}
                    result={'status':'OK' if sites else 'EMPTY','entities':[self.model.entities[i] for i in sorted(ids)],'relations':[],'semantic_sites':sites,'limitations':['API/syntax observations do not prove authority or propagation']}
                else:
                    aliases=sorted({a for s in seeds for a in self.model.equivalent_declarations(s)})
                    native_ids={e['entity_id'] for e in self.model.graph['entities']};native_aliases=[a for a in aliases if a in native_ids]
                    if native_aliases:result=RelationTraversal(self.model.graph).traverse(native_aliases[:3],query,direction=action.get('direction'),max_depth=action.get('max_depth',4),max_nodes=action.get('max_nodes',16),max_edges=action.get('max_edges',12))
                    else:result={'status':'PARTIAL','entities':[self.model.entities[s] for s in seeds],'relations':[],'partial_reasons':['SOURCE_ONLY_DECLARATION_NOT_COVERED_BY_NATIVE_RELATIONS'],'limitations':['Safe source reading available; no native relation or absence inferred']}
                    result['exact_source_declaration_aliases']=aliases
                    if len(aliases)>3:result.update(status='PARTIAL',partial_reasons=[*result.get('partial_reasons',[]),'DECLARATION_ALIAS_SEED_CAP'])
                record=self._program_record(result,action,mode)
                if action.get('role_constraints'):
                    from .evidence_role_binding import match_constraints
                    match=match_constraints(self.model,action['role_constraints'],record['relations']);record['role_constraint_match']=match
                    record['relations']=[r for r in record['relations'] if r['relation_id'] in match['relation_ids']]
                    if not record['relations'] and record['status']!='PARTIAL':record['status']='EMPTY'
            elif op in ('codeql_generic_facts','joern_query','dependency_contract'):
                mode={'codeql_generic_facts':'NATIVE_CODEQL_QUERY','joern_query':'NATIVE_JOERN_QUERY' if action.get('execution_mode')=='NATIVE' else 'FROZEN_UNIFIED_EXPORT_LOOKUP','dependency_contract':'DEPENDENCY_CONTRACT_LOOKUP'}[op]
                if self.provider is None:raise ValueError('Native/dependency provider unavailable')
                executed=deepcopy(action)
                if op=='codeql_generic_facts':
                    if deadline:deadline.admit(120)
                    executed.setdefault('max_rows',12)
                    if type(executed['max_rows']) is not int or not 1<=executed['max_rows']<=24:raise ValueError('Native evidence batch requires 1-24 rows')
                if op=='joern_query':
                    for name,value in [('max_nodes',16),('max_edges',12),('max_results',16),('max_depth',4)]:executed.setdefault(name,value)
                native_database=None
                facade=getattr(self.provider,'codeql',None)
                if op=='codeql_generic_facts' and facade is not None and hasattr(facade,'database'):
                    # CodeQL can extend its string pool outside the query-cache
                    # directory. Never execute against the source-bound input DB.
                    from pathlib import Path
                    import shutil,tempfile
                    from .codeql_adapter import database_core_hash
                    original=facade.database;before=database_core_hash(original)
                    if before!=facade.binding['database_hash']:raise ValueError('Native input database core changed')
                    base=Path(self.log).parent/'native-databases';base.mkdir(parents=True,exist_ok=True)
                    scratch=Path(tempfile.mkdtemp(prefix='query-',dir=base))/'database'
                    shutil.copytree(original,scratch,ignore=shutil.ignore_patterns('cache','*.lock'))
                    if database_core_hash(scratch)!=before:raise ValueError('Native scratch copy mismatch')
                    facade.database=scratch
                    native_executor=getattr(facade,'executor',None)
                    previous_timeout=getattr(native_executor,'timeout_seconds',None)
                    if native_executor is not None:
                        phase_cap=min(previous_timeout or 120,120) # preserve the original native cap; cold compilation is measured separately
                        native_executor.timeout_seconds=phase_cap
                    try:result=self.provider.execute(executed)
                    finally:
                        facade.database=original
                        if previous_timeout is not None:native_executor.timeout_seconds=previous_timeout
                    if database_core_hash(original)!=before:raise ValueError('Native query modified input database')
                    native_database={'input_database':str(original),'input_core_hash':before,'input_preserved':True,'scratch_database':str(scratch),'scratch_initial_core_hash':before,'scratch_final_core_hash':database_core_hash(scratch),'policy':'Fresh verified copy; scratch string-pool changes do not relax input identity'}
                else:result=self.provider.execute(executed)
                if result.get('status') not in ('ERROR','FAILED') and not self.provider.validate_program_result(result):raise ValueError('Unverified producer receipt')
                record=self._program_record(result,action,mode)
                record['executed_action']=executed
                if native_database:record['producer_provenance']['native_database']=native_database
                if op=='codeql_generic_facts' and record['status'] not in ('ERROR','FAILED'):
                    from .native_row_mapping import materialize_native_rows
                    materialize_native_rows(self.model,record,self.log.parent/'native-entity-map.json')
                    c=action.get('endpoint_constraints')
                    if c:
                        if any(row.get('source_id')!=c['source_id'] or row.get('target_id')!=c['target_id'] for row in record.get('raw_nodes',[])):raise ValueError('Native result violates exact endpoint constraints')
                        matched=[r['relation_id'] for r in record['relations'] if r.get('kind')=='DATA_DEPENDENCY' and r.get('raw_ids')=={'source':c['source_id'],'target':c['target_id']}]
                        record['role_constraint_match']={'complete':bool(matched) and record['status']=='OK','relation_ids':matched,'composite_hops_not_promoted':True}
            else:raise ValueError('Operation not allowlisted')
        except (ValueError,KeyError,TypeError,RuntimeError) as exc:
            error={'type':type(exc).__name__,'message':str(exc)}
            record={'kind':'PROGRAM_QUERY','status':'ERROR','entities':[],'relations':[],'execution_mode':mode or 'INVALID_REQUEST','query_id':action.get('query_id',op),'error':error,'limitations':['Failure is not negative evidence']}
        record.update(source_hash=self.model.source_hash,graph_hash=self.model.graph_hash,toolchain=deepcopy(self.model.binding),query_hash=key,seed_entity_ids=action.get('seeds',[action.get('entity_id')]),direction=action.get('direction'),query_action=deepcopy(action))
        identity=self.vault.commit(record);self.cache[key]=identity;self.operations+=1
        append(self.log,{'query_id':'query-'+digest([key,evidence_version,gap_id])[:32],'action':action,'evidence_version':evidence_version,'gap_id':gap_id,'evidence_id':identity,'execution_mode':record['execution_mode'],'native_execution_performed':mode=='NATIVE_CODEQL_QUERY' and error is None or bool(result.get('native_receipt',{}).get('executed')),'status':record.get('status','OK'),'error':error,'source_hash':self.model.source_hash})
        return identity
    def _program_record(self,result,action,mode):
        record={'kind':'PROGRAM_QUERY','status':result.get('status','OK'),'query_id':action.get('query_id',action.get('template_id',action['operation'])),'execution_mode':mode,'entities':deepcopy(result.get('entities',result.get('nodes',[]))),'relations':[], 'source_locations':deepcopy(result.get('source_locations',[])),'semantic_sites':deepcopy(result.get('semantic_sites',[])),
            'provenance':deepcopy(result),'limitations':result.get('limitations',['Static relations are not runtime reachability; empty is not absence']),
            'truncation_reasons':result.get('partial_reasons',result.get('excluded',[]))}
        # Native table/CPG nodes may have no canonical entity_id. Deliver them as
        # raw evidence, never silently omit them or fabricate canonical mappings.
        record['raw_nodes']=[deepcopy(n) for n in result.get('nodes',[]) if 'entity_id' not in n]
        record['raw_source_windows']=deepcopy(result.get('source_windows',[]))
        record['producer_provenance']={k:deepcopy(result[k]) for k in ('provenance','open_world_receipt','program_evidence_ref','cpg_hash','source_hash','truncated','warnings','failure','stop_reason','native_receipt') if k in result}
        if result.get('truncated'):
            record.update(status='PARTIAL',truncation_reasons=[*record['truncation_reasons'],'NATIVE_ROW_BOUND'])
        for edge in result.get('relations',result.get('edges',[])):
            edge=deepcopy(edge)
            # Raw native IDs remain raw. They cannot be silently promoted to canonical endpoints.
            edge.setdefault('relation_id','raw-'+digest(edge)[:24]);edge.setdefault('direction',action.get('direction'))
            edge.setdefault('query_id',record['query_id']);edge.setdefault('mapping_status','EXACT' if edge.get('source') in self.model.entities and edge.get('target') in self.model.entities else 'UNMAPPED')
            edge.setdefault('source_location',{});edge.setdefault('source_tool','UNRESOLVED');edge.setdefault('artifact_hash',result.get('cpg_hash'));edge.setdefault('evidence_grade','PROPOSED_UNVERIFIED');edge.setdefault('limitations',record['limitations'])
            record['relations'].append(edge)
        if record['status']=='PARTIAL' and not record['truncation_reasons']:record['truncation_reasons']=[result.get('stop_reason','PRODUCER_PARTIAL')]
        return record
