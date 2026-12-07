"""Source/hash-bound effect inventory, not vulnerability or authority inference."""
from pathlib import Path
import hashlib,json,re
from .entity_identity import digest

VERSION='effect-inventory-v1'
CATEGORIES=('PROCESS_CREATE','SHELL_INTERPRETER','FILESYSTEM_READ_WRITE',
 'NETWORK_CONNECT_OR_REQUEST','DESERIALIZATION','REFLECTION_OR_DYNAMIC_LOADING',
 'DATABASE_OR_PERSISTENCE','AUTHORIZATION_CHECK','CONFIGURATION_ENTRY',
 'ASYNC_HANDOFF','TEMPLATE_OR_EXPRESSION_EVALUATION')
MODELS=[
 ('java.lang.Runtime','exec(java.lang.String)','PROCESS_CREATE','COMMAND_STRING'),
 ('java.lang.Runtime','exec(java.lang.String[])','PROCESS_CREATE','ARGUMENT_VECTOR'),
 ('java.lang.ProcessBuilder','<init>(java.lang.String[])','PROCESS_CREATE','ARGUMENT_VECTOR'),
 ('java.lang.ProcessBuilder','<init>(java.util.List)','PROCESS_CREATE','ARGUMENT_VECTOR'),
 ('java.lang.ProcessBuilder','start()','PROCESS_CREATE','BUILDER_START'),
 ('java.nio.file.Files','readAllBytes(java.nio.file.Path)','FILESYSTEM_READ_WRITE','PATH'),
 ('java.nio.file.Files','write(java.nio.file.Path,byte[],java.nio.file.OpenOption[])','FILESYSTEM_READ_WRITE','PATH_AND_BYTES'),
 ('java.net.URL','openConnection()','NETWORK_CONNECT_OR_REQUEST','URL_RECEIVER'),
 ('java.net.Socket','<init>(java.lang.String,int)','NETWORK_CONNECT_OR_REQUEST','HOST_PORT'),
 ('java.io.ObjectInputStream','readObject()','DESERIALIZATION','STREAM_RECEIVER'),
 ('java.lang.Class','forName(java.lang.String)','REFLECTION_OR_DYNAMIC_LOADING','CLASS_NAME'),
 ('java.sql.Statement','execute(java.lang.String)','DATABASE_OR_PERSISTENCE','SQL'),
 ('hudson.model.Item','checkPermission(hudson.security.Permission)','AUTHORIZATION_CHECK','PERMISSION'),
 ('java.util.concurrent.Executor','execute(java.lang.Runnable)','ASYNC_HANDOFF','CALLBACK'),
 ('javax.script.ScriptEngine','eval(java.lang.String)','TEMPLATE_OR_EXPRESSION_EVALUATION','EXPRESSION')]
MODEL_HASH=digest([VERSION,MODELS,CATEGORIES])

def walk(node):
    yield node
    for child in node.named_children:yield from walk(child)

def text(node,data):return data[node.start_byte:node.end_byte].decode('utf-8') if node else ''

def enclosing(node,types):
    while node is not None and node.type not in types:node=node.parent
    return node

def visible_value(node,at,data,seen=()):
    """Only lexical local definitions; ambiguous/reassigned values stay unknown."""
    if node is None:return None
    if node.type=='identifier':
        name=text(node,data)
        if name in seen:return None
        method=enclosing(at,('method_declaration','constructor_declaration'))
        if method is None:return None
        defs=[]
        for d in walk(method):
            if d.type!='variable_declarator' or text(d.child_by_field_name('name'),data)!=name or d.end_byte>at.start_byte:continue
            block=enclosing(d,('block',))
            if block and block.start_byte<=at.start_byte<=block.end_byte:defs.append(d)
        if not defs:return None
        d=max(defs,key=lambda n:n.start_byte)
        if any(a.type=='assignment_expression' and text(a.child_by_field_name('left'),data)==name and d.end_byte<a.start_byte<at.start_byte for a in walk(method)):return None
        return visible_value(d.child_by_field_name('value'),d,data,(*seen,name))
    return node

def argument_vector(call,data):
    args=call.child_by_field_name('arguments')
    values=list(args.named_children) if args else []
    if len(values)==1:
        resolved=visible_value(values[0],call,data)
        if resolved is not None:
            if resolved.type=='array_creation_expression':resolved=next((n for n in resolved.named_children if n.type=='array_initializer'),resolved)
            if resolved.type=='array_initializer':return list(resolved.named_children)
            if resolved.type=='method_invocation':
                owner=text(resolved.child_by_field_name('object'),data)
                name=text(resolved.child_by_field_name('name'),data)
                root=resolved
                while root.parent is not None:root=root.parent
                imports=[text(n,data).replace('import ','').strip().rstrip(';') for n in root.named_children if n.type=='import_declaration']
                if (owner=='java.util.Arrays' or owner=='Arrays' and 'java.util.Arrays' in imports) and name=='asList' or (owner=='java.util.List' or owner=='List' and 'java.util.List' in imports) and name=='of':
                    args=resolved.child_by_field_name('arguments')
                    return list(args.named_children) if args else []
    return values

def literal(node,data):
    if node is None or node.type!='string_literal':return None
    try:return json.loads(text(node,data))
    except ValueError:return None

def process_semantics(call,role,data):
    target=call
    if role=='BUILDER_START':
        receiver=call.child_by_field_name('object')
        receiver=visible_value(receiver,call,data)
        while receiver is not None and receiver.type=='method_invocation':receiver=receiver.child_by_field_name('object')
        if receiver is None or receiver.type!='object_creation_expression':
            return {'argument_form':'UNKNOWN_BUILDER_STATE','explicit_shell':False,'unknowns':['Builder command, directory and environment require reaching-definition review']}
        target=receiver
    vector=argument_vector(target,data)
    if role=='COMMAND_STRING':
        value=literal(vector[0],data) if vector else None
        tokens=re.findall(r'\S+',value) if value is not None else []
        program=tokens[0].replace('\\','/').rsplit('/',1)[-1].lower() if tokens else None
        shell_flags={'bash':'-c','sh':'-c','cmd.exe':'/c','cmd':'/c','powershell.exe':'-command','pwsh':'-command'}
        shell=bool(len(tokens)>=3 and program in shell_flags and tokens[1].lower()==shell_flags[program])
        return {'argument_form':'COMMAND_STRING','arguments':[text(n,data) for n in vector],
                'jdk_whitespace_tokens':tokens,'tokenization':'JDK_STRINGTOKENIZER_NOT_SHELL_QUOTING',
                'explicit_shell':shell,'shell_kind':program if shell else None,
                'shell_command_expression':tokens[2] if shell else None,
                'command_sources':[], 'command_is_fixed_literal':bool(shell),
                'argument_roles':[{'index':i,'role':'SHELL_COMMAND_STRING' if shell and i==2 else 'PROCESS_ARGUMENT','source_expression':token} for i,token in enumerate(tokens)],
                'shell_invocation_status':'IDENTIFIED' if shell else 'NOT_IDENTIFIED' if tokens else 'UNRESOLVED',
                'unknowns':['Runtime.exec(String) tokenizes by whitespace without shell quote grouping; a dynamic executable is unresolved, not proven shell-free']}
    program=literal(vector[0],data) if vector else None
    switch=literal(vector[1],data) if len(vector)>1 else None
    base=(program or '').replace('\\','/').rsplit('/',1)[-1].lower()
    switches={'bash':'-c','sh':'-c','dash':'-c','zsh':'-c','cmd.exe':'/c','cmd':'/c','powershell':'-command','powershell.exe':'-command','pwsh':'-command'}
    shell=base in switches and isinstance(switch,str) and switch.lower()==switches[base] and len(vector)>=3
    command=vector[2] if shell else None
    return {'argument_form':'ARGUMENT_VECTOR','arguments':[text(n,data) for n in vector],
        'argument_roles':[{'index':i,'role':'SHELL_COMMAND_STRING' if shell and i==2 else 'INTERPRETER_SWITCH' if shell and i==1 else 'EXECUTABLE' if i==0 else 'PROCESS_ARGUMENT','source_expression':text(n,data)} for i,n in enumerate(vector)],
        'executable_literal':program,'explicit_shell':shell,'shell_kind':base if shell else None,
        'shell_command_expression':text(command,data) if command else None,
        'command_sources':sorted({text(n,data) for n in walk(command) if n.type=='identifier'}) if command else [],
        'command_is_fixed_literal':bool(command is not None and literal(command,data) is not None),
        'quoting_status':'REQUIRES_SOURCE_REVIEW','working_directory':'UNRESOLVED','environment':'UNRESOLVED',
        'unknowns':['Configuration authority and input constraints are not established','Quoting, executable trust, working directory and environment require review']}

class SecurityEffectInventory:
    def __init__(self,source_root,graph,binding=None):
        self.root=Path(source_root).resolve();self.graph=graph;self.binding=binding or {};self.graph_hash=digest(graph);self.entities={e['entity_id']:e for e in graph['entities']}
    def build(self):
        from tree_sitter import Language,Parser
        import tree_sitter_java
        parser=Parser(Language(tree_sitter_java.language()));parsed={};sites=[]
        for e in sorted(self.entities.values(),key=lambda e:(e['path'],e['start_line'],e['entity_id'])):
            if e['kind'] not in ('CALL','CONSTRUCTOR','METHOD','ANNOTATION'):continue
            path=(self.root/e['path']).resolve()
            if not path.is_relative_to(self.root) or not path.is_file():continue
            if e['path'] not in parsed:
                data=path.read_bytes();parsed[e['path']]=(data,parser.parse(data).root_node,hashlib.sha256(data).hexdigest())
            data,root,sha=parsed[e['path']]
            if sha!=e['file_hash'] or e['source_hash']!=self.graph['source_hash']:raise ValueError('stale inventory source')
            if root.has_error:continue
            # Exact qualified owner and signature, never API name substring.
            owner=e.get('qualified_name','').rsplit('.',1)[0]
            models=[m for m in MODELS if owner==m[0] and e.get('signature')==m[1] and e['kind']=='CALL']
            annotation=e['kind']=='ANNOTATION'
            if not models and not annotation:continue
            candidates=[n for n in walk(root) if n.start_point.row+1==e['start_line'] and n.type in ('method_invocation','object_creation_expression','marker_annotation','annotation')]
            if not candidates:continue
            node=next((n for n in candidates if n.start_point.column+1==e.get('start_column') and (n.type!='method_invocation' or text(n.child_by_field_name('name'),data)==e.get('signature','').split('(')[0])),None)
            if node is None:continue
            if annotation:
                name=text(node.child_by_field_name('name'),data)
                imports=[text(n,data).replace('import ','').strip().rstrip(';') for n in root.named_children if n.type=='import_declaration']
                qualified=name if '.' in name else next((i for i in imports if i.rsplit('.',1)[-1]==name),None)
                if qualified!='org.kohsuke.stapler.DataBoundConstructor':continue
                owner=qualified
            method=enclosing(node,('method_declaration','constructor_declaration'))
            mids=[m['entity_id'] for m in self.entities.values() if m['kind'] in ('METHOD','CONSTRUCTOR') and m['path']==e['path'] and m['start_line']<=e['start_line']<=m['end_line']]
            # Some CodeQL method rows carry declaration-line-only spans. Use
            # exact tree-sitter declaration name/range, not a guessed method.
            if not mids and method:
                name=text(method.child_by_field_name('name'),data)
                mids=[m['entity_id'] for m in self.entities.values() if m['kind'] in ('METHOD','CONSTRUCTOR') and m['path']==e['path'] and m.get('qualified_name','').rsplit('.',1)[-1]==name and method.start_point.row+1<=m['start_line']<=method.end_point.row+1]
            category='CONFIGURATION_ENTRY' if annotation else models[0][2]
            role='FRAMEWORK_BINDING' if annotation else models[0][3]
            semantics=process_semantics(node,role,data) if category=='PROCESS_CREATE' else {'argument_role':role,'unknowns':['Security relevance and authority require independent source review']}
            if annotation and method:
                params=method.child_by_field_name('parameters')
                semantics['configuration_parameters']=[text(n.child_by_field_name('name'),data) for n in params.named_children if n.type=='formal_parameter'] if params else []
                semantics['binding_model']='org.kohsuke.stapler.DataBoundConstructor'
                semantics['authority']='UNPROVEN'
            if category=='PROCESS_CREATE' and method:
                semantics['lexical_definitions']=[{'source':text(n,data),'line':n.start_point.row+1,'semantics':'SYNTAX_ONLY_NOT_PROVEN_PROPAGATION'} for n in walk(method) if n.type=='variable_declarator' and n.start_byte<node.start_byte and text(n.child_by_field_name('name'),data) in semantics.get('command_sources',[])]
            categories=[category]+(['SHELL_INTERPRETER'] if semantics.get('explicit_shell') else [])
            first=max(1,(method.start_point.row+1 if method else e['start_line']));last=min(first+79,(method.end_point.row+1 if method else e['end_line']))
            source='\n'.join(f'{i+1} | {line}' for i,line in enumerate(data.decode('utf-8').splitlines()) if first<=i+1<=last)
            provenance=[{k:r.get(k) for k in ('relation_id','source_tool','query_id','artifact_hash','source_hash','evidence_grade')} for r in self.graph['relations'] if e['entity_id'] in (r['source'],r['target']) and r['kind']!='AST'][:24]
            site={'site_id':'effect-'+digest([self.graph['source_hash'],e['entity_id'],categories,MODEL_HASH])[:24],
                'entity_id':e['entity_id'],'method_ids':sorted(set(mids)),'categories':categories,
                'exact_owner':owner,'signature':e.get('signature'),'semantics':semantics,
                'process_started':category=='PROCESS_CREATE' and not e.get('signature','').startswith('<init>'),
                'operation_phase':'BUILDER_CONFIGURATION' if owner=='java.lang.ProcessBuilder' and e.get('signature','').startswith('<init>') else 'INVOCATION',
                'source_location':{k:e[k] for k in ('path','start_line','end_line','file_hash')},
                'source':source,'source_hash':self.graph['source_hash'],'graph_hash':self.graph_hash,
                'toolchain_binding':self.binding,'call_relation_provenance':provenance,
                'model_version':VERSION,'model_hash':MODEL_HASH,
                'status':'PROPOSED_UNVERIFIED' if annotation or owner.startswith('hudson.') else 'REPOSITORY_VALIDATED',
                'validation_basis':'Exact hash-bound exported owner/signature and parsed source arguments; framework authority/deployed versions unproven',
                'framework_model_version':None,'trust_boundary':'UNPROVEN',
                'guard_status':'UNREVIEWED','vulnerability_candidate':False}
            sites.append(site)
        return sorted(sites,key=lambda s:('SHELL_INTERPRETER' not in s['categories'],'PROCESS_CREATE' not in s['categories'],s['site_id']))
