"""Opt-in, bounded source catalog for exact observed analysis-JDK calls.

The pinned analysis JDK does not establish a project's deployed runtime.
No overload, inherited implementation, or unresolved target is guessed.
"""
from pathlib import Path
import hashlib
import json
import re
import shutil
import tarfile
import zipfile
from urllib.parse import urlsplit


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def distribution_binding(inventory, home):
    name = Path(urlsplit(inventory['url']).path).name
    distribution = Path(inventory.get('archive_path', home.parent.parent/name))
    if inventory.get('hash_verified') is not True or inventory['expected_sha256'] != inventory['sha256']:
        raise ValueError('Pinned JDK distribution receipt required')
    if sha(distribution) != inventory['sha256']:
        raise ValueError('Pinned JDK distribution hash mismatch')
    expected = {home.name+'/'+relative: sha(home/relative)
                for relative in ['bin/java', 'release', 'lib/src.zip']}
    verified = {}
    with tarfile.open(distribution, 'r:gz') as archive:
        for member in archive:
            if member.name not in expected:
                continue
            if member.name in verified or not member.isfile():
                raise ValueError('Ambiguous JDK distribution source member')
            stream = archive.extractfile(member)
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024*1024), b''):
                digest.update(chunk)
            if digest.hexdigest() != expected[member.name]:
                raise ValueError('Installed JDK source/binary differs from pinned distribution')
            verified[member.name] = digest.hexdigest()
    if set(verified) != set(expected):
        raise ValueError('JDK distribution source membership incomplete')
    return {'archive': str(distribution), 'archive_sha256': inventory['sha256'],
            'verified_members': verified}


def declaration_window(raw, method, parameter_types=(),*,known_types=None):
    from tree_sitter import Language, Parser
    import tree_sitter_java
    root = Parser(Language(tree_sitter_java.language())).parse(raw).root_node
    matches = []

    def walk(node):
        if node.type == 'method_declaration':
            name, parameters = node.child_by_field_name('name'), node.child_by_field_name('parameters')
            if name is not None and parameters is not None:
                if raw[name.start_byte:name.end_byte].decode() == method:
                    actual=[]
                    for p in parameters.named_children:
                        t=p.child_by_field_name('type')
                        actual.append(raw[t.start_byte:t.end_byte].decode() if t is not None else None)
                    def matches_type(text,canonical):
                        if text==canonical:return True
                        if text!=canonical.rsplit('.',1)[-1]:return False
                        base=canonical.removesuffix('[]')
                        source=raw.decode();short=base.rsplit('.',1)[-1]
                        implicit=base.startswith('java.lang.') and (bool(re.search(r'\bpackage\s+java\.lang\s*;',source)) or not re.search(r'\b(?:class|interface|enum|record)\s+'+re.escape(short)+r'\b',source))
                        if implicit or re.search(r'\bimport\s+'+re.escape(base)+r'\s*;',source):return True
                        if known_types is None:return False
                        imports=re.findall(r'\bimport\s+([\w.]+)\.\*\s*;',source)
                        package=re.search(r'\bpackage\s+([\w.]+)\s*;',source)
                        providers={p+'.'+short for p in imports+(['java.lang',package[1]] if package else ['java.lang']) if p+'.'+short in known_types}
                        local=re.search(r'\b(?:class|interface|enum|record)\s+'+re.escape(short)+r'\b',source)
                        return providers=={base} and not local
                    if len(actual)==len(parameter_types) and all(matches_type(a,b) for a,b in zip(actual,parameter_types)):matches.append(node)
        for child in node.named_children:
            walk(child)
    walk(root)
    if len(matches) != 1:
        return None, 'AMBIGUOUS_OR_UNAVAILABLE_EXACT_PARAMETER_DECLARATION' if parameter_types else 'AMBIGUOUS_OR_UNAVAILABLE_ZERO_ARGUMENT_DECLARATION'
    node = matches[0]
    first, last = node.start_point.row+1, node.end_point.row+1
    previous = node.prev_named_sibling
    if previous is not None and previous.type == 'block_comment':
        if raw[previous.start_byte:previous.start_byte+3] == b'/**' and not raw[previous.end_byte:node.start_byte].strip():
            first = previous.start_point.row+1
    if last-first >= 80:
        return None, 'OVERSIZE_COMPLETE_CONTRACT_SKIPPED'
    lines = raw.decode('utf-8').splitlines()
    # The AST has already selected one exact declaration. Calls to this name
    # inside its body are not additional method declarations or overloads.
    name=node.child_by_field_name('name')
    return {'start_line': first, 'end_line': last, 'declaration': lines[name.start_point.row]}, 'MATCHED_COMPLETE_SOURCE_WINDOW'


def signature_parameters(signature,method):
    if not isinstance(signature,str) or not signature.startswith(method+'(') or not signature.endswith(')'):raise ValueError('Exact method signature required')
    text=signature[len(method)+1:-1]
    if not text:return ()
    parts=tuple(x.strip() for x in text.split(','))
    primitives={'byte','short','int','long','char','float','double','boolean'}
    if len(parts)>8 or any(not re.fullmatch(r'[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(?:\[\])*',x) or ('.' not in x and x.removesuffix('[]') not in primitives) for x in parts):raise ValueError('Unsupported dependency parameter signature')
    return parts


def build_catalog(workspace, graph, java_inventory):
    workspace = Path(workspace).resolve()
    inventory = json.loads(Path(java_inventory).read_text())
    home = Path(inventory['java_home']).resolve()
    binary, release, archive = home/'bin/java', home/'release', home/'lib/src.zip'
    if sha(binary) != inventory['binary_sha256']:
        raise ValueError('Pinned analysis Java binary mismatch')
    distribution = distribution_binding(inventory, home)
    version = re.search(r'^JAVA_VERSION="([^"]+)"$', release.read_text(), re.M)
    if version is None:
        raise ValueError('Analysis JDK release version missing')
    version = version[1]
    target = workspace/'analysis/dependency-contracts'/graph['source_hash']
    target.mkdir(parents=True, exist_ok=True)
    inputs = {}
    for name, original in [('java', binary), ('release', release), ('src.zip', archive)]:
        destination = target/name
        digest = sha(original)
        if destination.exists():
            if sha(destination) != digest:
                raise ValueError('Preserve conflicting dependency source copy')
        else:
            shutil.copy2(original, destination)
        assert sha(destination) == digest
        inputs[name] = destination
    calls = sorted({(e['qualified_name'], e['signature']) for e in graph['entities']
                    if e['kind'] == 'CALL' and isinstance(e.get('qualified_name'), str)
                    and e['qualified_name'].startswith(('java.', 'javax.', 'com.sun.'))
                    and isinstance(e.get('signature'),str)})
    entries, outcomes = [], []
    with zipfile.ZipFile(inputs['src.zip']) as z:
        names = z.namelist()
        known_types={n.split('/',1)[1][:-5].replace('/','.') for n in names if '/' in n and n.endswith('.java')}
        for qualified, signature in calls:
            owner, method = qualified.rsplit('.',1)
            suffix = '/'+owner.replace('.', '/')+'.java'
            members = [n for n in names if n.endswith(suffix)]
            result = {'qualified_name': qualified, 'signature': signature}
            if len(members) != 1:
                outcomes.append({**result, 'status': 'UNIQUE_SOURCE_OWNER_NOT_AVAILABLE'})
                continue
            raw = z.read(members[0])
            try:params=signature_parameters(signature,method)
            except ValueError:
                outcomes.append({**result,'status':'UNSUPPORTED_EXACT_SIGNATURE'});continue
            span, status = declaration_window(raw, method,params,known_types=known_types)
            if span is not None and len(entries) >= 32:
                status, span = 'BOUNDED_CATALOG_CAP', None
            outcomes.append({**result, 'status': status})
            if span is not None:
                entries.append({**result, **span, 'member': members[0],
                                'member_sha256': hashlib.sha256(raw).hexdigest(),'parameter_types':list(params)})
    catalog = {'source_hash': graph['source_hash'], 'version': version,
               'java_binary': str(inputs['java']), 'java_binary_sha256': sha(inputs['java']),
               'java_release': str(inputs['release']), 'java_release_sha256': sha(inputs['release']),
               'archive': str(inputs['src.zip']), 'archive_sha256': sha(inputs['src.zip']),
               'entries': entries,
               'limitations': ['Exact observed calls with uniquely matched explicit parameter types only; unresolved types and overloads remain unknown.',
                               'Complete source windows at most 80 lines; no guard/body truncation to fit.',
                               'This is the hash-bound analysis JDK, not proof of the deployed runtime version. Claims depending on this version must state that condition.'],
               'selection_outcomes': outcomes,
               'origin_binding': {'java_home': str(home), 'original_binary_sha256': sha(binary),
                                  'original_source_archive_sha256': sha(archive),
                                  'java_inventory_sha256': sha(java_inventory),
                                  'verified_distribution': distribution}}
    output = target/'catalog.json'
    text = json.dumps(catalog, indent=2)+'\n'
    if output.exists() and output.read_text() != text:
        raise ValueError('Preserve prior dependency catalog')
    if not output.exists():
        output.write_text(text)
    return catalog


def enable(provider, workspace, java_inventory):
    from .dependency_contracts import DependencyContracts
    catalog = build_catalog(workspace, provider.graph, java_inventory)
    contracts = DependencyContracts(workspace, catalog, provider.graph)
    provider.enable_dependency_contracts(contracts)
    return catalog
