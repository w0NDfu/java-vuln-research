"""Offline lookup of declared Maven source; never asserts runtime dispatch."""
from pathlib import Path
import hashlib, json, re, shutil, xml.etree.ElementTree as ET, zipfile
from .jdk_contract_catalog import declaration_window


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def declarations(root):
    root = Path(root).resolve(); found = []; unresolved = []
    ns = {'m': 'http://maven.apache.org/POM/4.0.0'}
    for pom in sorted(root.rglob('pom.xml')):
        if pom.is_symlink():
            continue
        tree = ET.parse(pom); properties = tree.find('m:properties', ns)
        props = {e.tag.rsplit('}', 1)[-1]: e.text or '' for e in properties} if properties is not None else {}
        def resolve(value):
            for _ in range(8):
                if not value or not re.fullmatch(r'\$\{[\w.-]+\}', value):
                    return value
                value = props.get(value[2:-1])
            return None
        for dep in tree.findall('m:dependencies/m:dependency', ns):
            scope = dep.findtext('m:scope', default='compile', namespaces=ns)
            if scope == 'test':
                continue
            fields = {k: resolve(dep.findtext('m:' + k, namespaces=ns)) for k in ('groupId', 'artifactId', 'version')}
            row = {**fields, 'pom': pom.relative_to(root).as_posix(), 'pom_sha256': sha(pom), 'scope': scope}
            if any(not isinstance(x, str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*', x)
                   or '..' in x or x.endswith('-SNAPSHOT') for x in fields.values()):
                unresolved.append({**row, 'status': 'UNRESOLVED_DECLARED_COORDINATE'})
            else:
                found.append(row)
    return found, unresolved


def declaration_candidates(raw, method, arity):
    from tree_sitter import Language, Parser
    import tree_sitter_java
    root = Parser(Language(tree_sitter_java.language())).parse(raw).root_node
    result = []
    def visit(node):
        if node.type == 'method_declaration':
            name = node.child_by_field_name('name'); params = node.child_by_field_name('parameters')
            if name is not None and params is not None and raw[name.start_byte:name.end_byte].decode() == method:
                actual = [p for p in params.named_children if p.type in ('formal_parameter', 'spread_parameter')]
                if len(actual) == arity and all(p.type == 'formal_parameter' for p in actual):
                    first, last = node.start_point.row + 1, node.end_point.row + 1
                    previous = node.prev_named_sibling
                    if previous is not None and previous.type == 'block_comment' and raw[previous.start_byte:previous.start_byte+3] == b'/**' and not raw[previous.end_byte:node.start_byte].strip():
                        first = previous.start_point.row + 1
                    if last - first < 80:
                        result.append({'start_line': first, 'end_line': last,
                                       'declaration': raw.decode().splitlines()[name.start_point.row]})
        for child in node.named_children:
            visit(child)
    visit(root)
    return result


def extend_catalog(workspace, catalog, graph, source_root, inventory):
    """Use only an independently prefetched inventory and matching project POMs."""
    workspace = Path(workspace).resolve(); source_root = Path(source_root).resolve()
    declared, unresolved = declarations(source_root)
    supported = {(r['groupId'], r['artifactId'], r['version']): r for r in declared}
    artifacts = []; entries = []; outcomes = []
    assert len(inventory['artifacts']) <= 8
    for item in inventory['artifacts']:
        coordinate = tuple(item[k] for k in ('groupId', 'artifactId', 'version'))
        if coordinate not in supported:
            raise ValueError('Dependency source has no exact project declaration')
        decl = supported[coordinate]
        if item['pom_sha256'] != decl['pom_sha256']:
            raise ValueError('Dependency source declaration changed')
        expected_url = 'https://repo.maven.apache.org/maven2/' + coordinate[0].replace('.', '/') + '/' + coordinate[1] + '/' + coordinate[2] + '/' + coordinate[1] + '-' + coordinate[2] + '-sources.jar'
        if item['url'] != expected_url:
            raise ValueError('Dependency source origin differs from declared coordinate')
        original = Path(item['archive'])
        if sha(original) != item['archive_sha256']:
            raise ValueError('Prefetched dependency source changed')
        if hashlib.new(item['published_checksum_algorithm'], original.read_bytes()).hexdigest() != item['published_checksum']:
            raise ValueError('Published dependency source checksum mismatch')
        target = workspace / 'analysis/dependency-contracts' / graph['source_hash'] / 'maven'
        target.mkdir(parents=True, exist_ok=True)
        dest = target / (hashlib.sha256(':'.join(coordinate).encode()).hexdigest() + '.jar')
        if dest.exists() and sha(dest) != item['archive_sha256']:
            raise ValueError('Preserve conflicting dependency artifact')
        if not dest.exists(): shutil.copy2(original, dest)
        artifact = {**{k: item[k] for k in ('groupId', 'artifactId', 'version', 'url', 'archive_sha256', 'published_checksum_algorithm', 'published_checksum')},
                    'archive': str(dest), 'pom': str(source_root / decl['pom']), 'pom_sha256': decl['pom_sha256'],
                    'scope': 'DECLARED_MAVEN_SOURCE_NOT_DEPLOYED_BINARY',
                    'declaration_source_root': str(source_root), 'declaration_source_hash': graph['source_hash']}
        index = len(artifacts); artifacts.append(artifact)
        with zipfile.ZipFile(dest) as z:
            names = z.namelist()
            for call in graph['entities']:
                if call.get('kind') != 'CALL': continue
                qualified = call.get('qualified_name', '')
                unresolved_call = qualified.startswith('JOERN_SYNTHETIC_OR_UNRESOLVED:')
                if unresolved_call: qualified = qualified.split(':', 2)[-1]
                if '.' not in qualified: continue
                owner, method = qualified.rsplit('.', 1)
                member = owner.replace('.', '/') + '.java'
                if member not in names: continue
                signature = call.get('signature', '')
                key = (qualified, signature)
                if any((e['qualified_name'], e['signature']) == key for e in entries): continue
                raw = z.read(member)
                if unresolved_call:
                    match = re.fullmatch(re.escape(method) + r'\(([0-8])\)', signature)
                    spans = declaration_candidates(raw, method, int(match[1])) if match else []
                    span = spans[0] if len(spans) == 1 else None
                    binding = 'UNIQUE_OWNER_ARITY_SOURCE_LOOKUP_NOT_RESOLVED_DISPATCH'
                else:
                    from .jdk_contract_catalog import signature_parameters
                    try: span, _ = declaration_window(raw, method, signature_parameters(signature, method))
                    except ValueError: span = None
                    binding = 'EXACT_OBSERVED_STATIC_SIGNATURE_DECLARED_SOURCE'
                if span is None:
                    outcomes.append({'call_entity_id': call['entity_id'], 'status': 'AMBIGUOUS_OR_UNAVAILABLE_COMPLETE_DECLARATION'}); continue
                if sum(e['maven_artifact_index']==index for e in entries) >= 8:
                    outcomes.append({'call_entity_id': call['entity_id'], 'status': 'BOUNDED_CATALOG_CAP'}); continue
                entries.append({'qualified_name': key[0], 'signature': signature, **span, 'member': member,
                                'member_sha256': hashlib.sha256(raw).hexdigest(), 'maven_artifact_index': index,
                                'source_binding': binding, 'source_owner': owner})
                outcomes.append({'call_entity_id': call['entity_id'], 'status': binding})
    groups=[[e for e in entries if e['maven_artifact_index']==i] for i in range(len(artifacts))]
    selected=[]
    while any(groups) and len(selected)<8:
        for group in groups:
            if group and len(selected)<8:selected.append(group.pop(0))
    omitted=[{'qualified_name':e['qualified_name'],'signature':e['signature'],'status':'AVAILABLE_OMITTED_BY_SHARED_CATALOG_CAP'} for group in groups for e in group]
    combined = selected + catalog['entries'][:32-len(selected)]
    return {**catalog, 'entries': combined, 'maven_artifacts': artifacts,
            'jdk_entries_omitted_by_shared_catalog_cap': len(catalog['entries']) - (len(combined)-len(selected)),
            'maven_contracts_omitted_by_shared_cap':omitted,
            'maven_selection_outcomes': outcomes, 'unresolved_maven_declarations': unresolved,
            'maven_inventory_sha256': hashlib.sha256(json.dumps(inventory, sort_keys=True).encode()).hexdigest()}
