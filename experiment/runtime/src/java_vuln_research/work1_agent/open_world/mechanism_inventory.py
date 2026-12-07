"""General program semantics are inspection seeds, never vulnerability rules."""
from .effect_inventory import SecurityEffectInventory,walk,text,enclosing
from .standalone_common import digest

DIMENSIONS=('INPUT_BOUNDARIES','TRUST_BOUNDARIES','CONFIGURATION_ENTRY','IDENTITY_AND_AUTHORITY',
 'INTERPRETERS_AND_PARSERS','EXTERNAL_EFFECTS','PATH_AND_RESOURCE_TRANSFORMS','STATE_AND_PERSISTENCE',
 'ASYNC_AND_CONCURRENCY','PROTOCOL_AND_WORKFLOW','ERROR_AND_FALLBACK','FRAMEWORK_CONTRACTS',
 'DEPENDENCY_CONTRACTS','UNCLASSIFIED_SECURITY_RELEVANT_BEHAVIOR')
PATH_MODELS={('java.io.File','getCanonicalPath'):'CANONICAL_PATH',('java.io.File','getAbsolutePath'):'ABSOLUTE_PATH',
 ('java.nio.file.Path','normalize'):'NORMALIZED_PATH',('java.nio.file.Path','toRealPath'):'REAL_PATH',
 ('java.nio.file.Path','toAbsolutePath'):'ABSOLUTE_PATH',('java.nio.file.Path','startsWith'):'PATH_COMPONENT_PREFIX',
 ('java.lang.String','startsWith'):'STRING_PREFIX',('java.nio.file.Path','resolve'):'PATH_RESOLUTION'}
BINDINGS={'org.kohsuke.stapler.DataBoundConstructor','org.kohsuke.stapler.DataBoundSetter','org.kohsuke.stapler.QueryParameter'}

class RepositoryMechanismMap:
    def __init__(self,model):self.model=model;self.records=[];self.dimensions={d:[] for d in DIMENSIONS}
    def add(self,e,dimension,property,semantics,site_id=None):
        owner=self.model.owner(e);record={'site_id':site_id or 'mechanism-'+digest([self.model.source_hash,e['entity_id'],property,semantics])[:24],
            'entity_id':e['entity_id'],'owner_id':owner,'security_property':property,'dimension':dimension,
            'source_hash':self.model.source_hash,'source_location':{k:e.get(k) for k in ('path','start_line','end_line','file_hash','signature')},
            'mapping_status':self.model.mapping(e['entity_id']),'semantics':semantics,'status':'PROPOSED_UNVERIFIED','not_a_vulnerability':True}
        self.records.append(record);self.dimensions.setdefault(dimension,[]).append(record['site_id'])
    def build(self):
        for s in SecurityEffectInventory(self.model.root,self.model.graph,self.model.binding).build():
            prop='SHELL_ARGUMENT_INTERPRETATION' if 'SHELL_INTERPRETER' in s['categories'] else s['categories'][0]
            dim='INTERPRETERS_AND_PARSERS' if 'SHELL_INTERPRETER' in s['categories'] else 'CONFIGURATION_ENTRY' if 'CONFIGURATION_ENTRY' in s['categories'] else 'EXTERNAL_EFFECTS'
            self.add(self.model.entities[s['entity_id']],dim,prop,{**s['semantics'],'operation_phase':s['operation_phase'],'process_started':s['process_started']},s['site_id'])
        for e in self.model.entities.values():
            owner,name=e.get('qualified_name','').rsplit('.',1) if '.' in e.get('qualified_name','') else ('',e.get('qualified_name',''))
            if e['kind']=='CALL':
                semantic=PATH_MODELS.get((owner,name))
                if semantic:self.add(e,'PATH_AND_RESOURCE_TRANSFORMS','PATH_CONTAINMENT' if 'PREFIX' in semantic else 'PATH_TRANSFORMATION',{'fact_type':'PathComparisonFact' if 'PREFIX' in semantic else 'PathTransformFact','operation':semantic,'symlink_and_case_semantics':'UNRESOLVED','filesystem_access':False})
                if owner in ('java.nio.file.Files','java.io.FileInputStream','java.io.FileOutputStream','java.io.RandomAccessFile') and name in ('readAllBytes','newInputStream','newOutputStream','write','delete','move','copy','<init>'):
                    self.add(e,'EXTERNAL_EFFECTS','PATH_CONSUMER',{'fact_type':'PathConsumerRelation','operation':name,'requires_propagation_proof':True})
                if name in ('checkPermission','hasPermission') and owner.startswith(('hudson.','jenkins.')):
                    self.add(e,'IDENTITY_AND_AUTHORITY','AUTHORITY_CHECK',{'subject':'UNRESOLVED','resource':'UNRESOLVED','action':'REQUIRES_SOURCE_REVIEW','authority_established':False})
                if owner in ('javax.servlet.http.HttpServletRequest','jakarta.servlet.http.HttpServletRequest','java.lang.System') and name in ('getParameter','getHeader','getInputStream','getReader','getenv','getProperty'):
                    self.add(e,'INPUT_BOUNDARIES','INPUT_BOUNDARY',{'operation':name,'input_authority':'UNPROVEN','origin_type':'REQUEST_OR_ENVIRONMENT'})
                if name in ('parse','decode','resolve','serialize'):
                    self.add(e,'INTERPRETERS_AND_PARSERS','TRANSFORMATION_REVIEW',{'operation':name,'semantics':'PROPOSED_UNVERIFIED','overload':e.get('signature')})
            if e['kind']=='RESOURCE':
                self.add(e,'FRAMEWORK_CONTRACTS','CONFIGURATION_RESOURCE_REVIEW',{'source_file':e['path'],'authority':'UNPROVEN','binding':'SOURCE_RESOURCE_REQUIRES_REVIEW'})
            if e['kind'] in ('METHOD','CONSTRUCTOR'):
                # Keep coverage of ordinary transformations, state and error paths as well as APIs.
                self.add(e,'UNCLASSIFIED_SECURITY_RELEVANT_BEHAVIOR','OPEN_PROGRAM_BEHAVIOR',{'source_scope':'CALLABLE','open_vocabulary':True})
        self._syntax_bindings()
        transformed={s['owner_id'] for s in self.records if s['security_property']=='PATH_TRANSFORMATION'}
        for s in self.records:
            if s['semantics'].get('operation')=='STRING_PREFIX' and s['owner_id'] not in transformed:
                s['security_property']='STRING_COMPARISON';s['semantics']['fact_type']='StringComparisonFact';s['semantics']['path_relationship']='UNPROVEN'
        for r in self.model.graph['relations']:
            if r['kind'] in ('FIELD_WRITE','STATE_WRITE','ASYNC_HANDOFF','AUTHORITY_CHECK','FRAMEWORK_BINDING','CFG','CONTROL_DEPENDENCY'):
                e=self.model.entities.get(r['source'])
                if e:
                    dim='STATE_AND_PERSISTENCE' if 'WRITE' in r['kind'] else 'ASYNC_AND_CONCURRENCY' if r['kind']=='ASYNC_HANDOFF' else 'ERROR_AND_FALLBACK' if r['kind'] in ('CFG','CONTROL_DEPENDENCY') else 'FRAMEWORK_CONTRACTS'
                    # Group actual relations by owner/property downstream; do not repeat entire rows per seed.
                    self.add(e,dim,dim,{'relation_id':r['relation_id'],'kind':r['kind'],'evidence_grade':r['evidence_grade'],'source_tool':r['source_tool']})
        return self
    def _syntax_bindings(self):
        from tree_sitter import Language,Parser
        import tree_sitter_java
        parser=Parser(Language(tree_sitter_java.language()))
        for path in sorted({e['path'] for e in self.model.entities.values() if e['path'].endswith('.java')}):
            data=(self.model.root/path).read_bytes();tree=parser.parse(data)
            imports=[text(n,data).replace('import ','').strip().rstrip(';') for n in tree.root_node.named_children if n.type=='import_declaration']
            for node in walk(tree.root_node):
                if node.type not in ('marker_annotation','annotation'):continue
                short=text(node.child_by_field_name('name'),data);qualified=short if '.' in short else next((i for i in imports if i.rsplit('.',1)[-1]==short),None)
                if qualified not in BINDINGS:continue
                method=enclosing(node,('method_declaration','constructor_declaration'))
                at=method or node
                candidates=[e for e in self.model.entities.values() if e['path']==path and e['start_line']<=at.start_point.row+1<=e['end_line'] and e['kind'] in ('METHOD','CONSTRUCTOR','ANNOTATION','PARAMETER')]
                if not candidates:continue
                e=min(candidates,key=lambda x:x['end_line']-x['start_line'])
                parameters=[];writes=[]
                if method:
                    params=method.child_by_field_name('parameters')
                    parameters=[text(p.child_by_field_name('name'),data) for p in params.named_children if p.type=='formal_parameter'] if params else []
                    writes=[{'line':a.start_point.row+1,'expression':text(a,data),'semantics':'SYNTAX_ONLY_NOT_INTERPROCEDURAL_FLOW'} for a in walk(method) if a.type=='assignment_expression']
                self.add(e,'CONFIGURATION_ENTRY','CONFIGURATION_BINDING',{'binding':qualified,'parameters':parameters,'field_writes':writes,'authority':'UNPROVEN','version':'PROJECT_IMPORT_ONLY_NOT_FRAMEWORK_RUNTIME'})
    def to_dict(self):return {'repository':self.model.summary(),'dimensions':self.dimensions,'mechanisms':self.records,'open_vocabulary':True}
