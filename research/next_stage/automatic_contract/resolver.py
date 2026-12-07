"""Recover dependency contracts from build declarations, verified archives and javap.

No build scripts, annotation processors or dependency implementation are executed.
Unknown parents/BOMs, dynamic versions and ambiguous declarations remain unresolved.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile


VERSION = 'e4-automatic-contract-01'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(value):
    return sha(json.dumps(value, sort_keys=True, ensure_ascii=False).encode())


class DependencyResolver:
    def __init__(self, source):
        self.source = Path(source).resolve()

    def declarations(self):
        dependencies = []
        for path in sorted(self.source.rglob('pom.xml')):
            root = ET.fromstring(path.read_bytes())
            # Strip XML namespace, without executing Maven or downloading a parent.
            for node in root.iter():
                node.tag = node.tag.split('}')[-1]
            props = {n.tag: n.text or '' for n in root.findall('./properties/*')}
            for name in ('groupId', 'artifactId', 'version'):
                props['project.'+name] = root.findtext(name) or ''
                props['pom.'+name] = props['project.'+name]

            def expand(value):
                value = value or ''
                for _ in range(12):
                    updated = re.sub(r'\$\{([^}]+)\}', lambda m: props.get(m[1], m[0]), value)
                    if updated == value:
                        break
                    value = updated
                return value

            managed = {(expand(n.findtext('groupId')), expand(n.findtext('artifactId'))):
                       expand(n.findtext('version')) for n in root.findall('./dependencyManagement/dependencies/dependency')}
            for node in root.findall('./dependencies/dependency'):
                group, artifact = expand(node.findtext('groupId')), expand(node.findtext('artifactId'))
                version = expand(node.findtext('version')) or managed.get((group, artifact), '')
                dependencies.append(self._record(path, group, artifact, version, 'maven_declaration',
                                                 node.findtext('scope') or 'compile'))
        for name in ('build.gradle', 'build.gradle.kts'):
            for path in sorted(self.source.rglob(name)):
                # Literal coordinates only; no guessed Gradle variables or plugin evaluation.
                text = path.read_text(encoding='utf-8')
                text=re.sub(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|//[^\n]*|/\*[\s\S]*?\*/''',
                            lambda m: ' ' if m[0].startswith(('//','/*')) else m[0],text)
                for match in re.finditer(r'\b(implementation|api|compileOnly|runtimeOnly|testImplementation|compile)\s*\(?\s*[\'"]([^\'":]+):([^\'":]+):([^\'"]+)[\'"]', text):
                    dependencies.append(self._record(path, *match.group(2, 3, 4), 'gradle_literal', match[1]))
                for match in re.finditer(r"group\s*:\s*['\"]([^'\"]+)['\"]\s*,\s*name\s*:\s*['\"]([^'\"]+)['\"]\s*,\s*version\s*:\s*['\"]([^'\"]+)['\"]", text):
                    dependencies.append(self._record(path, *match.groups(), 'gradle_map_literal', 'declared'))
        return dependencies

    def _record(self, path, group, artifact, version, kind, scope):
        exact = bool(group and artifact and version and not re.search(r'[\[\](),+$*{}]|SNAPSHOT|latest|release', version, re.I))
        return {'group': group, 'artifact': artifact, 'version': version, 'scope': scope,
                'coordinate': ':'.join((group, artifact, version)),
                'version_status': 'EXACT_DECLARATION' if exact else 'UNRESOLVED',
                'origin': {'file': str(path), 'sha256': sha(path.read_bytes()), 'kind': kind},
                'limitations': ['Declared dependency; not a claim about the deployed classpath or transitive mediation.']}


class ContractRecovery:
    def __init__(self, repositories=(), *, enabled=False):
        self.repositories = tuple(Path(p).resolve() for p in repositories)
        self.enabled = enabled
        self.tool_calls = 0
        self.tool_ledger = []

    def locate(self, dependency):
        if dependency['version_status'] != 'EXACT_DECLARATION':
            return {'status': 'unknown', 'reason': 'DEPENDENCY_VERSION_UNRESOLVED'}
        group, artifact, version = (dependency[k] for k in ('group', 'artifact', 'version'))
        basename = f'{artifact}-{version}'
        matches = set()
        for root in self.repositories:
            for directory in (root, root/Path(*group.split('.'))/artifact/version):
                binary, sources = directory/(basename+'.jar'), directory/(basename+'-sources.jar')
                if binary.is_file() and sources.is_file():
                    matches.add((binary, sources))
        if len(matches) != 1:
            return {'status': 'unknown', 'reason': 'ARTIFACT_NOT_FOUND_OR_AMBIGUOUS', 'matches': len(matches)}
        binary, sources = next(iter(matches))
        metadata_path = f'META-INF/maven/{group}/{artifact}/pom.properties'
        with zipfile.ZipFile(binary) as archive:
            if metadata_path not in archive.namelist():
                return {'status': 'unknown', 'reason': 'BINARY_COORDINATE_UNVERIFIED'}
            metadata_raw=archive.read(metadata_path)
            metadata = dict(re.findall(r'^(\w+)=(.*)$', metadata_raw.decode(), re.M))
        if any(metadata.get(k, '').strip() != v for k, v in [('groupId', group), ('artifactId', artifact), ('version', version)]):
            return {'status': 'unknown', 'reason': 'BINARY_COORDINATE_MISMATCH'}
        checksums = []
        for path in (binary, sources):
            checksum = Path(str(path)+'.sha1')
            if not checksum.is_file() or hashlib.sha1(path.read_bytes()).hexdigest() != checksum.read_text().strip().split()[0]:
                return {'status': 'unknown', 'reason': 'ARCHIVE_CHECKSUM_MISSING_OR_MISMATCH'}
            checksums.append({'file': str(path), 'sha256': sha(path.read_bytes()),
                              'checksum_file': str(checksum), 'checksum_sha256': sha(checksum.read_bytes())})
        return {'status': 'supported', 'binary': binary, 'sources': sources, 'archives': checksums,
                'metadata_evidence':{'archive':str(binary),'entry':metadata_path,'source':metadata_raw.decode(),
                                     'source_hash':sha(metadata_raw)},
                'version_basis': 'Exact build coordinate + binary Maven metadata + adjacent archive checksums; selected method bytecode checked separately.'}

    def _run(self, args):
        self.tool_calls += 1
        started=time.monotonic()
        try:
            process = subprocess.run(args, capture_output=True, text=True, timeout=40, check=True)
        except (subprocess.SubprocessError,OSError) as error:
            self.tool_ledger.append({'command':args,'status':'failed','error_type':type(error).__name__,
                                     'elapsed_s':time.monotonic()-started})
            raise
        self.tool_ledger.append({'command':args,'status':'complete','stdout_sha256':sha(process.stdout.encode()),
                                 'stderr_sha256':sha(process.stderr.encode()),'elapsed_s':time.monotonic()-started})
        return process.stdout

    @staticmethod
    def _method_dump(dump, signature):
        lines = dump.splitlines()
        for i, line in enumerate(lines):
            if signature+';' in line.strip():
                result = []
                for following in lines[i+1:]:
                    if re.match(r'^  \S.*[;{]$', following):
                        break
                    if 'descriptor:' in following or re.match(r'\s*\d+:', following):
                        normalized = re.sub(r'#\d+', '#', following.strip())
                        result.append(normalized)
                return result
        return []

    @staticmethod
    def _class_dump(dump):
        # Different constant-pool layout can change ldc to ldc_w and subsequent
        # byte offsets. Compare symbolic operands and instruction-index targets.
        # Retain switch keys, exception ranges and literal string contents.
        lines=[line.strip() for line in dump.splitlines() if line.strip() and not line.startswith('Compiled from')]
        output=[]; index=0
        while index<len(lines):
            if lines[index]!='Code:':
                output.append(re.sub(r'\s+',' ',lines[index]));index+=1;continue
            end=index+1
            while end<len(lines) and not (lines[end].endswith(';') and '(' in lines[end]
                                          and not re.match(r'^\d+:',lines[end])
                                          and not lines[end].startswith('descriptor:')) and lines[end]!='static {};':
                end+=1
            body=lines[index+1:end]
            instructions=[re.match(r'^(\d+):\s+([a-z][\w]*)\b',line) for line in body]
            offsets={m[1]:str(i) for i,m in enumerate(m for m in instructions if m is not None)}
            max_offset=max(map(int,offsets),default=-1)
            def label(value):
                return offsets.get(value,'END' if int(value)>max_offset else 'INVALID:'+value)
            output.append('Code:')
            for line in body:
                instruction=re.match(r'^(\d+):\s+([a-z][\w]*)\s*(.*)$',line)
                if instruction:
                    offset,opcode,operand=instruction.groups()
                    if opcode=='ldc_w':
                        opcode='ldc'
                    before,sep,comment=operand.partition('//')
                    before=re.sub(r'\s+',' ',re.sub(r'#\d+','#',before)).strip()
                    if re.fullmatch(r'if\w+|goto(?:_w)?|jsr(?:_w)?',opcode):
                        before=label(before)
                    # Keep the actual constant text, including internal spaces.
                    output.append(offsets[offset]+': '+opcode+' '+before+(' // '+comment.strip() if sep else ''))
                elif (case:=re.match(r'^(default|-?\d+):\s*(\d+)$',line)):
                    output.append(case[1]+': '+label(case[2]))
                elif (exception:=re.match(r'^(\d+)\s+(\d+)\s+(\d+)\s+(.*)$',line)):
                    output.append(' '.join(label(exception[i]) for i in (1,2,3))+' '+exception[4])
                else:
                    output.append(re.sub(r'\s+',' ',line))
            index=end
        return output

    def recover(self, dependency, class_name, method_name, parameter_types):
        if not self.enabled:
            return {'status': 'disabled', 'relations': []}
        located = self.locate(dependency)
        if located['status'] != 'supported':
            return located
        if not re.fullmatch(r'[\w.]+', class_name) or not re.fullmatch(r'\w+', method_name):
            raise ValueError('Invalid class or method')
        entry = class_name.replace('.', '/')+'.java'
        with zipfile.ZipFile(located['sources']) as archive:
            if entry not in archive.namelist():
                return {'status': 'unknown', 'reason': 'EXACT_CLASS_SOURCE_NOT_FOUND'}
            raw = archive.read(entry)
            from tree_sitter import Language, Parser
            import tree_sitter_java
            parser = Parser(Language(tree_sitter_java.language()))
            root = parser.parse(raw).root_node
            if root.has_error:
                return {'status': 'unknown', 'reason': 'DEPENDENCY_AST_PARSE_ERROR'}
            imports = dict((n.rsplit('.', 1)[-1], n) for n in re.findall(r'import\s+([\w.]+);', raw.decode()))

            def qualified(text):
                text = re.sub(r'<.*>', '', text).replace('...', '[]')
                base = text.removesuffix('[]')
                resolved = imports.get(base, 'java.lang.'+base if base in {'String','Object','Boolean','Integer','CharSequence'} else base)
                return resolved+('[]' if text.endswith('[]') else '')

            found, context_contracts, stack = [], [], [root]
            while stack:
                node = stack.pop()
                if node.type == 'method_declaration':
                    name = node.child_by_field_name('name').text.decode()
                    parent = node.parent.parent
                    owner = parent.child_by_field_name('name') if parent else None
                    params = node.child_by_field_name('parameters')
                    types = [qualified(p.child_by_field_name('type').text.decode()) for p in params.named_children
                             if p.type == 'formal_parameter']
                    if name == method_name and owner and owner.text.decode() == class_name.rsplit('.',1)[-1] and types == list(parameter_types):
                        found.append(node)
                    previous = node.prev_named_sibling
                    documentation = previous.text.decode() if previous and previous.type=='block_comment' else ''
                    if types==['java.lang.String'] and re.search(r'JavaScript|JSON|HTML', documentation):
                        context_contracts.append({'method':name,'parameter_types':types,'documentation':documentation,
                                                  'implementation':node.text.decode(),'entry':entry,
                                                  'start_line':previous.start_point.row+1,'end_line':node.end_point.row+1,
                                                  'source_hash':sha(raw),'status':'SOURCE_DOCUMENTATION_NOT_SEPARATELY_BYTECODE_VERIFIED'})
                stack.extend(node.named_children)
            if len(found) != 1:
                return {'status': 'unknown', 'reason': 'EXACT_SIGNATURE_NOT_UNIQUE', 'matches': len(found)}
            node = found[0]
            returns = qualified(node.child_by_field_name('type').text.decode())
            signature = f'{returns} {method_name}('+', '.join(parameter_types)+')'
            binary_dump = self._run(['javap','-classpath',str(located['binary']),'-p','-s','-c',class_name])
            binary_method = self._method_dump(binary_dump, signature)
            if not binary_method:
                return {'status': 'unknown', 'reason': 'BINARY_SIGNATURE_NOT_FOUND'}
            # Compile verified source without processors. Compare selected method instructions,
            # including symbolic member targets, rather than trusting a sources filename.
            with tempfile.TemporaryDirectory(prefix='e4-contract-') as temporary:
                folder = Path(temporary)
                java_files = []
                for name in archive.namelist():
                    if not name.endswith('.java'):
                        continue
                    target = (folder/'source'/name).resolve()
                    if not target.is_relative_to(folder.resolve()):
                        raise ValueError('Unsafe archive entry')
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(archive.read(name))
                    java_files.append(str(target))
                classes = folder/'classes'
                classes.mkdir()
                try:
                    self._run(['javac','-proc:none','-g:none','-classpath',str(located['binary']),'-d',str(classes), *java_files])
                    compiled = self._run(['javap','-classpath',str(classes),'-p','-s','-c',class_name])
                except (subprocess.SubprocessError, OSError) as error:
                    return {'status': 'unknown', 'reason': 'SOURCE_BINARY_COMPARISON_UNAVAILABLE', 'error_type': type(error).__name__}
                if self._method_dump(compiled, signature) != binary_method:
                    return {'status': 'unknown', 'reason': 'SOURCE_BINARY_METHOD_MISMATCH'}
                # Verify implementation factories and encoders used by the wrapper,
                # including all classes in this small source archive. Larger or
                # externally dependent libraries must remain unknown rather than
                # claiming a match from a wrapper signature alone.
                class_names=sorted(p.relative_to(classes).as_posix().removesuffix('.class').replace('/','.')
                                   for p in classes.rglob('*.class'))
                if len(class_names)>64:
                    return {'status':'unknown','reason':'SOURCE_BINARY_COMPARISON_BOUND_EXCEEDED'}
                all_binary=self._run(['javap','-classpath',str(located['binary']),'-p','-s','-c',*class_names])
                all_sources=self._run(['javap','-classpath',str(classes),'-p','-s','-c',*class_names])
                if self._class_dump(all_binary)!=self._class_dump(all_sources):
                    return {'status':'unknown','reason':'SOURCE_BINARY_IMPLEMENTATION_MISMATCH'}
            comment = node.prev_named_sibling
            doc = comment.text.decode() if comment and comment.type == 'block_comment' and comment.text.startswith(b'/**') else ''
            first = comment.start_point.row+1 if doc else node.start_point.row+1
            anchor = {'archive': str(located['sources']), 'entry': entry, 'start_line': first,
                      'end_line': node.end_point.row+1, 'source_hash': sha(raw),
                      'source': '\n'.join(raw.decode().splitlines()[first-1:node.end_point.row+1])}
            # Preserve exact implementation dependencies (constants/mode/encode operations).
            references = set(re.findall(r'\b([A-Z]\w*)\.', node.text.decode()))
            support = []
            for ref in sorted(references):
                supporting = class_name.rsplit('.',1)[0].replace('.','/')+'/'+ref+'.java'
                if supporting in archive.namelist():
                    data = archive.read(supporting)
                    support.append({'archive': str(located['sources']), 'entry': supporting,
                                    'start_line': 1, 'end_line': len(data.splitlines()),
                                    'source_hash': sha(data), 'source': data.decode()})
            # Include implementation classes referenced by supporting factories, one bounded hop.
            refs2 = set(re.findall(r'new\s+(\w+)\(', '\n'.join(s['source'] for s in support)))
            for ref in sorted(refs2)[:16]:
                supporting = class_name.rsplit('.',1)[0].replace('.','/')+'/'+ref+'.java'
                if supporting in archive.namelist() and not any(s['entry']==supporting for s in support):
                    data = archive.read(supporting)
                    support.append({'archive': str(located['sources']), 'entry': supporting, 'start_line':1,
                                    'end_line':len(data.splitlines()), 'source_hash':sha(data),'source':data.decode()})
        contexts = {}
        for context, pattern in {'javascript_source':r'JavaScript|Javascript', 'javascript_block':r'block',
                                 'html_script_element':r'<script|HTML|XHTML', 'json':r'JSON',
                                 'html_attribute':r'attribute'}.items():
            contexts[context] = [line.strip(' *') for line in doc.splitlines() if re.search(pattern,line,re.I)]
        package = {'status':'supported','rule_version':VERSION,'coordinate':dependency['coordinate'],
                   'class_name':class_name,'method_signature':signature,'parameters':list(parameter_types),
                   'parameter_semantics':re.findall(r'@param\s+([^@]+)',doc),
                   'return_type':returns,'return_semantics':re.findall(r'@return\s+([^@]+)',doc),
                   'contract_text':doc,'implementation':node.text.decode(),'context_mentions':contexts,
                   'related_context_contracts':sorted(context_contracts,key=lambda x:x['start_line'])[:24],
                   'applicability':'Only the exact documented input/output context; caller quotes, transport and consumers require separate evidence.',
                   'security_status':'CONTRACT_ONLY_NOT_A_VULNERABILITY_OR_GLOBAL_SAFETY_CLAIM',
                   'version_basis':located['version_basis'],'binary_source_method_match':True,
                   'implementation_classes_verified':class_names,'implementation_bytecode_sha256':identity(self._class_dump(all_binary)),
                   'bytecode_sha256':identity(binary_method),'archives':located['archives'],
                   'declaration':dependency['origin'],'evidence':[anchor,*support],
                   'metadata_evidence':located['metadata_evidence'],
                   'unresolved':['Runtime classpath mediation','Actual consumer context','Attacker control and complete value relation']}
        package['evidence_id'] = 'contract-'+identity(package)[:24]
        return package
