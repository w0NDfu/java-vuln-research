"""Bounded source-bound Java calls and fixed shell probes, in an empty-root sandbox."""
from pathlib import Path
import base64,hashlib,json,os,re,subprocess,sys
from .standalone_common import save,digest

def file_sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def parse_result(stdout):
    lines=[line for line in stdout.splitlines() if line.startswith('CODEX_RESULT=')]
    if len(lines)!=1:raise ValueError('One completed driver result required')
    result=json.loads(lines[0].split('=',1)[1])
    if result.get('encoding')=='BASE64_UTF8':return base64.b64decode(result['value'],validate=True).decode('utf-8')
    return result['value']

def literal(value,type_name):
    if type_name in ('String','java.lang.String'):
        if value is None:return 'null'
        if not isinstance(value,str) or len(value.encode())>512:raise ValueError('Bounded string input required')
        encoded=base64.b64encode(value.encode()).decode()
        return 'new String(java.util.Base64.getDecoder().decode("'+encoded+'"),java.nio.charset.StandardCharsets.UTF_8)'
    if type_name=='boolean' and type(value)is bool:return str(value).lower()
    if type_name in ('int','long') and type(value)is int and -(2**31)<=value<2**31:return str(value)+('L' if type_name=='long' else '')
    if type_name in ('int[]','String[]') and isinstance(value,list) and len(value)<=16:return 'new '+type_name+'{'+','.join(literal(v,type_name[:-2]) for v in value)+'}'
    raise ValueError('Unsupported invocation type or value: '+type_name)

class CounterexampleRunner:
    def __init__(self,model,root,java_inventory):
        self.model=model;self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True);self.inventory=dict(java_inventory)
        self.java_home=Path(self.inventory['java_home']).resolve()
    def sandbox(self,command,folder,stage):
        if sys.platform!='linux':raise RuntimeError('Linux empty-root sandbox required')
        args=['bwrap','--die-with-parent','--unshare-all','--new-session','--ro-bind',str(self.java_home),'/jdk','--ro-bind',str(self.model.root),'/source','--bind',str(folder),'/work','--proc','/proc','--dev','/dev','--tmpfs','/tmp','--setenv','PATH','/jdk/bin:/usr/bin:/bin','--setenv','HOME','/work','--setenv','LANG','C.UTF-8','--chdir','/work']
        for path in ('/usr/lib','/lib','/lib64','/usr/bin','/bin'):
            if Path(path).exists():args.extend(['--ro-bind',path,path])
        if Path('/etc/ld.so.cache').exists():args.extend(['--ro-bind','/etc/ld.so.cache','/etc/ld.so.cache'])
        args.extend(['--',*command]);stdout=folder/(stage+'.stdout');stderr=folder/(stage+'.stderr')
        def limits():
            import resource
            resource.setrlimit(resource.RLIMIT_CPU,(12,12));resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576))
        with stdout.open('wb') as out,stderr.open('wb') as err:
            try:completed=subprocess.run(args,stdout=out,stderr=err,timeout=20,env={'PATH':'/usr/bin:/bin'},preexec_fn=limits)
            except subprocess.TimeoutExpired as exc:raise RuntimeError('Bounded deterministic '+stage+' timed out; partial logs retained') from exc
        return {'command':command,'sandbox_command':args,'parent_environment_keys':['PATH'],'exit_code':completed.returncode,'stdout_path':str(stdout),'stdout_sha256':file_sha(stdout),'stderr_path':str(stderr),'stderr_sha256':file_sha(stderr)}
    def method(self,identity):
        from tree_sitter import Parser,Language
        import tree_sitter_java
        from .effect_inventory import walk,text
        e=self.model.entities[identity]
        if e['kind']!='METHOD':raise ValueError('Exact method declaration required')
        path=self.model.root/e['path'];raw=path.read_bytes()
        if file_sha(path)!=e['file_hash']:raise ValueError('Source hash changed')
        span=self.model.method_span(identity);tree=Parser(Language(tree_sitter_java.language())).parse(raw)
        nodes=[n for n in walk(tree.root_node) if n.type=='method_declaration' and hashlib.sha256(raw[n.start_byte:n.end_byte]).hexdigest()==span.get('ast_fingerprint')]
        if len(nodes)!=1:raise ValueError('Unambiguous source method required')
        node=nodes[0];body=node.child_by_field_name('body');params=node.child_by_field_name('parameters')
        if body is None:raise ValueError('Concrete source method body required')
        parameters=[(text(p.child_by_field_name('type'),raw).replace(' ',''),text(p.child_by_field_name('name'),raw)) for p in params.named_children if p.type=='formal_parameter']
        if len(parameters)!=len(params.named_children) or len(parameters)>8:raise ValueError('Bounded simple parameter list required')
        return e,raw,tree,node,body,parameters
    def execute(self,action):
        identity=action['entity_id'];e,raw,tree,node,body,parameters=self.method(identity)
        mode=action.get('fixture_mode','PURE_METHOD');arguments=action.get('arguments',[])
        from .effect_inventory import text
        if mode=='BASH_INTERPRETER':parameters=[]
        elif not re.search(r'\bstatic\b',text(next((n for n in node.children if n.type=='modifiers'),None),raw)):raise ValueError('Only static source methods can be invoked')
        if not isinstance(arguments,list) or len(arguments)!=len(parameters):raise ValueError('Argument count mismatch')
        values=[literal(v,t) for v,(t,n) in zip(arguments,parameters)]
        if 'expected' not in action or len(json.dumps(action['expected']))>2048:raise ValueError('Explicit bounded proposed expectation required')
        key=digest([self.model.source_hash,file_sha(__file__),action]);folder=self.root/key;folder.mkdir(exist_ok=False)
        java=self.java_home/'bin/java';javac=self.java_home/'bin/javac'
        if file_sha(java)!=self.inventory['binary_sha256']:raise ValueError('Pinned Java binary changed')
        from .effect_inventory import text
        name=text(node.child_by_field_name('name'),raw);return_type=text(node.child_by_field_name('type'),raw)
        if not re.fullmatch(r'[A-Za-z_$][\w$]*',name):raise ValueError('Method name invalid')
        java_code='';adaptations=[];scope='EXACT_SOURCE_METHOD';original_body=raw[body.start_byte:body.end_byte].decode()
        if mode=='PURE_METHOD':
            if any(v is None for v in arguments) and b'NonNull' in raw[node.start_byte:body.start_byte]:raise ValueError('Detached annotation adaptation requires non-null inputs')
            imports='\n'.join(text(n,raw) for n in tree.root_node.named_children if n.type=='import_declaration' and re.match(r'import\s+java\.',text(n,raw)))
            java_code=imports+'\nclass CounterexampleTarget { public static '+return_type+' '+name+'('+','.join(t+' '+n for t,n in parameters)+') throws Exception '+original_body+'\n}\n'
            target='CounterexampleTarget';(folder/'CounterexampleTarget.java').write_text(java_code);target_file='/work/CounterexampleTarget.java'
            adaptations=['Detached exact method body; reconstruct static signature using parsed types, no annotations; JDK imports only','Annotation-dependent inputs require explicit preconditions; no project caller or authority proof']
        elif mode=='SOURCE_UNIT':
            target=e['qualified_name'].rsplit('.',1)[0]
            if not re.fullmatch(r'[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*',target):raise ValueError('Source class identity invalid')
            target_file='/source/'+e['path']
        elif mode=='BASH_INTERPRETER':
            # A fixed benign semantic probe, never a user-selected shell program.
            from .effect_inventory import SecurityEffectInventory
            sites=[s for s in SecurityEffectInventory(self.model.root,self.model.graph,self.model.binding).build() if s['semantics'].get('shell_kind')=='bash' and s['semantics'].get('explicit_shell') and self.model.owner(self.model.entities[s['entity_id']]) in self.model.equivalent_declarations(identity)]
            if not sites:raise ValueError('Actual source must contain a resolved bash -c site')
            if arguments:raise ValueError('Interpreter probe has fixed inputs')
            java_code='class CounterexampleTarget { public static String probe() throws Exception { Process p=new ProcessBuilder("/bin/bash","-c","printf \'%s\' $(printf CODEX_LITERAL_PROBE)").start(); String s=new String(p.getInputStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8); if(p.waitFor()!=0)throw new IllegalStateException(); return s; } }'
            target='CounterexampleTarget';name='probe';parameters=[];values=[];target_file='/work/CounterexampleTarget.java';(folder/'CounterexampleTarget.java').write_text(java_code);scope='INTERPRETER_SEMANTICS_ONLY'
            adaptations=['Fixed benign command-substitution probe for observed bash -c semantics; does not execute the project command or establish configuration propagation/authority']
        else:raise ValueError('Unknown fixture mode')
        classes=','.join(('String' if t=='java.lang.String' else t)+'.class' for t,n in parameters)
        driver='''public class CounterexampleDriver {
 public static void main(String[] args) throws Exception {
  Object value;
  try { java.lang.reflect.Method method=Class.forName(TARGET).getDeclaredMethod(NAME, new Class<?>[]{TYPES}); method.setAccessible(true); value=method.invoke(null,new Object[]{VALUES}); }
  catch(java.lang.reflect.InvocationTargetException e) { System.out.println("CODEX_RESULT={\\"value\\":{\\"exception\\":\\""+e.getCause().getClass().getName()+"\\"}}");return; }
  if(value instanceof String)System.out.println("CODEX_RESULT={\\"encoding\\":\\"BASE64_UTF8\\",\\"value\\":\\""+java.util.Base64.getEncoder().encodeToString(((String)value).getBytes(java.nio.charset.StandardCharsets.UTF_8))+"\\"}");
  else if(value==null||value instanceof Boolean||value instanceof Number)System.out.println("CODEX_RESULT={\\"value\\":"+String.valueOf(value)+"}");
  else throw new IllegalArgumentException("Unsupported result type");
 }
}'''.replace('TARGET',json.dumps(target)).replace('NAME',json.dumps(name)).replace('TYPES',classes).replace('VALUES',','.join(values))
        (folder/'CounterexampleDriver.java').write_text(driver)
        stages=[]
        stages.append(self.sandbox(['/jdk/bin/javac','-encoding','UTF-8','-d','/work/classes',target_file,'/work/CounterexampleDriver.java'],folder,'compile'))
        actual=None
        if stages[-1]['exit_code']==0:
            stages.append(self.sandbox(['/jdk/bin/java','-Xmx128m','-cp','/work/classes','CounterexampleDriver'],folder,'run'))
            if stages[-1]['exit_code']==0:actual=parse_result(Path(stages[-1]['stdout_path']).read_text())
        if file_sha(self.model.root/e['path'])!=e['file_hash']:raise ValueError('Counterexample changed source')
        status='PASS' if len(stages)==2 and stages[-1]['exit_code']==0 else 'ERROR'
        artifacts={str(p):file_sha(p) for p in folder.rglob('*') if p.is_file()}
        record={'kind':'COUNTEREXAMPLE','execution_mode':'ISOLATED_DETERMINISTIC_EXECUTION','status':status,'source_hash':self.model.source_hash,'entity_id':identity,'path':e['path'],'file_hash':e['file_hash'],'start_line':node.start_point.row+1,'end_line':node.end_point.row+1,'method_body_sha256':hashlib.sha256(raw[body.start_byte:body.end_byte]).hexdigest(),'original_method_body':original_body,'fixture_mode':mode,'scope':scope,'arguments':arguments,'expected':action['expected'],'expectation_origin':'PROPOSED_EXPECTATION_NOT_PROJECT_CONTRACT','actual':actual,'disagrees_with_expectation':status=='PASS' and digest(actual)!=digest(action['expected']),'adaptations':adaptations,'environment':{'jdk_version':self.inventory['version'],'java_sha256':file_sha(java),'javac_sha256':file_sha(javac),'os':sys.platform,'network':'UNSHARED_NAMESPACE','filesystem':'EMPTY_ROOT_WITH_JDK_SYSTEM_LIBRARIES_READONLY_SOURCE_AND_FRESH_WRITABLE_SCRATCH','credentials_visible':False,'source_read_only':True},'receipt':{'stages':stages,'artifacts':artifacts,'receipt_id':key},'limitations':['Execution of bounded input is not exhaustive proof, caller applicability, attacker authority or application vulnerability']}
        record['runner_sha256']=file_sha(__file__);save(folder/'execution-receipt.json',record);return record

def validate_counterexample(record,model):
    if record.get('kind')!='COUNTEREXAMPLE' or record.get('status')!='PASS' or record.get('source_hash')!=model.source_hash:return False
    e=model.entities.get(record.get('entity_id'))
    if not e or record.get('file_hash')!=e['file_hash'] or file_sha(model.root/e['path'])!=e['file_hash']:return False
    try:
        receipt=record['receipt'];stages=receipt['stages'];environment=record['environment']
        if record['runner_sha256']!=file_sha(__file__) or len(stages)!=2 or any(s['exit_code']!=0 or '--unshare-all' not in s['sandbox_command'] or s.get('parent_environment_keys')!=['PATH'] for s in stages):return False
        if environment['credentials_visible'] is not False or environment['network']!='UNSHARED_NAMESPACE' or not environment['source_read_only']:return False
        if not receipt['artifacts'] or any(file_sha(p)!=h for p,h in receipt['artifacts'].items()):return False
        original=json.loads((Path(stages[-1]['stdout_path']).parent/'execution-receipt.json').read_text())
        if any(record.get(k)!=v for k,v in original.items()):return False
        if parse_result(Path(stages[-1]['stdout_path']).read_text())!=record['actual']:return False
        # Verify the body against the current exact source, not against a claimed hash alone.
        probe=object.__new__(CounterexampleRunner);probe.model=model
        _,raw,_,_,body,_=probe.method(record['entity_id'])
        return record['method_body_sha256']==hashlib.sha256(raw[body.start_byte:body.end_byte]).hexdigest() and record['original_method_body']==raw[body.start_byte:body.end_byte].decode()
    except (ValueError,KeyError,OSError,TypeError):return False
