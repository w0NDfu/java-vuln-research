"""Canonical program model and exact source access, with no legacy owner bridge."""
from pathlib import Path
from copy import deepcopy
import hashlib
from .standalone_common import digest
from .evidence_store import EvidenceStore
from .codeql_adapter import tree_hash

class RepositoryProgramModel:
    def configure_native_evidence(self,trust_roots,query_root):
        from .native_relation_registry import NativeRelationRegistry
        if getattr(self,'native_relation_registry',None) is not None:raise ValueError('Native trust already configured')
        self.native_relation_registry=NativeRelationRegistry(self,trust_roots,query_root)
    def register_native_evidence(self,vault,identity):
        registry=getattr(self,'native_relation_registry',None)
        if registry is None:raise ValueError('Explicit pinned Native artifact trust required')
        return registry.register(vault,identity)
    def proof_relations(self):
        result={r['relation_id']:deepcopy(r) for r in self.graph['relations']}
        registry=getattr(self,'native_relation_registry',None)
        if registry is not None:
            if digest(self.graph)!=self.graph_hash:raise ValueError('Frozen graph changed')
            for key,value in registry.relations().items():
                if key in result and result[key]!=value:raise ValueError('Native/frozen relation identity conflict')
                result[key]=value
        return result
    def __init__(self,root,graph,binding=None):
        self.root=Path(root).resolve();self.graph=graph;self.source_hash=tree_hash(self.root)
        if graph['source_hash']!=self.source_hash:raise ValueError('Graph source mismatch')
        self.graph_hash=digest(graph);self.binding=binding or {};self.entities={e['entity_id']:e for e in graph['entities']}
        for e in self.entities.values():
            if e['source_hash']!=self.source_hash:raise ValueError('Stale entity')
        if any(r.get('source_hash')!=self.source_hash for r in graph['relations']):raise ValueError('Stale relation')
        for path in sorted(self.root.rglob('*')):
            if not path.is_file() or '.git' in path.parts or path.suffix.lower() not in ('.java','.xml','.jelly','.json','.yaml','.yml','.properties','.md'):continue
            raw=path.read_bytes()
            if len(raw)>4*1024*1024:continue
            try:lines=raw.decode('utf-8').splitlines()
            except UnicodeDecodeError:continue
            if not lines:continue
            relative=path.relative_to(self.root).as_posix();identity='resource-'+digest([self.source_hash,relative,hashlib.sha256(raw).hexdigest()])[:32]
            self.entities[identity]={'entity_id':identity,'kind':'SOURCE_FILE' if path.suffix=='.java' else 'RESOURCE','qualified_name':relative,'signature':None,'path':relative,'start_line':1,'end_line':len(lines),'file_hash':hashlib.sha256(raw).hexdigest(),'source_hash':self.source_hash,'mapping_status':'SOURCE_BOUND_UNMAPPED','evidence_grade':'SOURCE_OBSERVED'}
        self.source_store=None;self._spans={};self._syntax_cache={}
        self.source_coverage={'java_files':[],'parse_errors':[],'source_only_callables':[],'packages':[]}
        self._index_source_callables()
    def _index_source_callables(self):
        from tree_sitter import Parser,Language
        import tree_sitter_java
        from .effect_inventory import walk,text,enclosing
        parser=Parser(Language(tree_sitter_java.language()))
        for file_entity in list(self.entities.values()):
            if file_entity['kind']!='SOURCE_FILE':continue
            path=file_entity['path'];data=(self.root/path).read_bytes();tree=parser.parse(data);self.source_coverage['java_files'].append(path)
            if tree.root_node.has_error:self.source_coverage['parse_errors'].append(path);continue
            package=next((text(n,data).removeprefix('package ').rstrip(';').strip() for n in tree.root_node.named_children if n.type=='package_declaration'),'')
            if package not in self.source_coverage['packages']:self.source_coverage['packages'].append(package)
            for node in walk(tree.root_node):
                if node.type not in ('method_declaration','constructor_declaration'):continue
                kind='CONSTRUCTOR' if node.type=='constructor_declaration' else 'METHOD';name=text(node.child_by_field_name('name'),data)
                present=any(e['kind']==kind and e['path']==path and node.start_point.row+1<=e['start_line']<=node.end_point.row+1 and e.get('qualified_name','').rsplit('.',1)[-1] in (name,'<init>' if kind=='CONSTRUCTOR' else name) for e in self.entities.values())
                if present:continue
                owner=enclosing(node.parent,('class_declaration','interface_declaration','enum_declaration','record_declaration'))
                owner_name=text(owner.child_by_field_name('name'),data) if owner else '<source-owner-unresolved>'
                parameters=node.child_by_field_name('parameters');types=[text(p.child_by_field_name('type'),data).replace(' ','') for p in parameters.named_children if p.type in ('formal_parameter','spread_parameter')] if parameters else []
                fingerprint=hashlib.sha256(data[node.start_byte:node.end_byte]).hexdigest();identity='source-callable-'+digest([self.source_hash,path,fingerprint,node.start_byte])[:32]
                self.entities[identity]={**file_entity,'entity_id':identity,'kind':kind,'qualified_name':'.'.join(x for x in (package,owner_name,name) if x),'signature':name+'('+','.join(types)+')','start_line':node.start_point.row+1,'end_line':node.end_point.row+1,'ast_fingerprint':fingerprint,'mapping_status':'SOURCE_BOUND_UNMAPPED','source_only':True,'limitations':['Parsed declaration only; no native call or dataflow relations inferred']}
                self.source_coverage['source_only_callables'].append(identity)
    def method_span(self,identity):
        if identity in self._spans:return self._spans[identity]
        e=self.entities[identity];span={'start_line':e['start_line'],'end_line':e['end_line'],'documentation_start':e['start_line'],'mapping_status':'SOURCE_BOUND_UNMAPPED'}
        if e['kind'] in ('METHOD','CONSTRUCTOR'):
            from tree_sitter import Parser,Language
            import tree_sitter_java
            from .effect_inventory import walk,text
            if e['path'] not in self._syntax_cache:
                data=(self.root/e['path']).read_bytes();tree=Parser(Language(tree_sitter_java.language())).parse(data)
                self._syntax_cache[e['path']]=(data,[n for n in walk(tree.root_node) if n.type in ('method_declaration','constructor_declaration')])
            data,callables=self._syntax_cache[e['path']]
            name=e.get('qualified_name','').rsplit('.',1)[-1]
            matches=[n for n in callables if n.start_point.row+1<=e['start_line']<=n.end_point.row+1 and (text(n.child_by_field_name('name'),data)==name or e['kind']=='CONSTRUCTOR' and name in ('<init>',text(n.child_by_field_name('name'),data)))]
            if len(matches)==1:
                n=matches[0];first=n.start_point.row+1;doc=first;previous=n.prev_named_sibling
                if previous is not None and previous.type=='block_comment' and data[previous.start_byte:previous.start_byte+3]==b'/**' and not data[previous.end_byte:n.start_byte].strip():doc=previous.start_point.row+1
                import re
                imports=re.findall(r'import\s+([\w.]+)\s*;',data.decode('utf-8'))
                bindings=[]
                for ann in walk(n):
                    if ann.type not in ('marker_annotation','annotation'):continue
                    short=text(ann.child_by_field_name('name'),data);qualified=short if '.' in short else next((i for i in imports if i.rsplit('.',1)[-1]==short),None)
                    if qualified in ('org.kohsuke.stapler.DataBoundConstructor','org.kohsuke.stapler.DataBoundSetter','org.kohsuke.stapler.QueryParameter'):bindings.append(qualified)
                span={'start_line':first,'end_line':n.end_point.row+1,'documentation_start':doc,'mapping_status':'UNIQUE_RANGE_MATCH','ast_fingerprint':hashlib.sha256(data[n.start_byte:n.end_byte]).hexdigest(),'framework_bindings':bindings,'framework_version_established':False}
            elif len(matches)>1:span['mapping_status']='AMBIGUOUS'
        self._spans[identity]=span;return span
    def source(self,identity,first=None,last=None):
        e=self.entities[identity];path=(self.root/e['path']).resolve()
        if not path.is_relative_to(self.root):raise ValueError('Source escape')
        if hashlib.sha256(path.read_bytes()).hexdigest()!=e['file_hash']:raise ValueError('Stale source')
        span=self.method_span(identity)
        first=span['documentation_start'] if first is None else first;last=min(span['end_line'],first+79) if last is None else last
        # Exact file hash permits reading adjacent documentation, including unbridged constructors.
        p=self.source_store.source(self.root,path=e['path'],start_line=first,end_line=last,source_hash=self.source_hash,expected_file_hash=e['file_hash'])
        return {**p,'entity_id':identity,'method_source_span':span,'mapping_status':self.mapping(identity),'signature':e.get('signature'),'limitations':['Source observation, not a call/dataflow or authority proof']}
    def mapping(self,identity):
        mappings=[m['mapping_status'] for m in self.graph.get('entity_mappings',[]) if m['entity_id']==identity]
        return 'EXACT' if 'EXACT' in mappings else 'UNIQUE_RANGE_MATCH' if 'UNIQUE_RANGE_MATCH' in mappings else 'AMBIGUOUS' if 'AMBIGUOUS' in mappings else 'SOURCE_BOUND_UNMAPPED'
    def owner(self,e):
        choices=[m for m in self.entities.values() if m['kind'] in ('METHOD','CONSTRUCTOR') and m['path']==e['path'] and self.method_span(m['entity_id'])['start_line']<=e['start_line']<=self.method_span(m['entity_id'])['end_line']]
        width=lambda m:self.method_span(m['entity_id'])['end_line']-self.method_span(m['entity_id'])['start_line']
        spans=sorted(choices,key=width)
        if spans and (len(spans)==1 or width(spans[0])<width(spans[1])):return spans[0]['entity_id']
        if spans:
            nearest=[m for m in spans if width(m)==width(spans[0])]
            fingerprints={self.method_span(m['entity_id']).get('ast_fingerprint') for m in nearest}
            if len(fingerprints)==1 and None not in fingerprints:
                return min(nearest,key=lambda m:(self.mapping(m['entity_id'])!='EXACT',m['entity_id']))['entity_id']
        return e['entity_id']
    def equivalent_declarations(self,identity):
        e=self.entities[identity]
        if e['kind'] not in ('METHOD','CONSTRUCTOR'):return [identity]
        fingerprint=self.method_span(identity).get('ast_fingerprint')
        if not fingerprint:return [identity]
        return sorted(m['entity_id'] for m in self.entities.values() if m['kind']==e['kind'] and m['path']==e['path'] and self.method_span(m['entity_id']).get('ast_fingerprint')==fingerprint)
    def summary(self):
        from collections import Counter
        return {'source_hash':self.source_hash,'graph_hash':self.graph_hash,'toolchain':self.binding,'entity_counts':dict(Counter(e['kind'] for e in self.entities.values())),'relation_counts':dict(Counter(r['kind'] for r in self.graph['relations'])),'packages':self.source_coverage['packages'],'source_inventory_coverage':self.source_coverage,'native_relation_coverage':'Only producer-receipted native graph; source-only declarations carry no invented native edges'}
