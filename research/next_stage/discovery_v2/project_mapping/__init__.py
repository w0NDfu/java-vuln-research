"""Project semantic mapping. Raw project metadata remains outside model context."""
import csv
from collections import defaultdict
from pathlib import Path
import re

from java_vuln_research.work1_agent.repository.java_symbols import DECLARATIONS, METHODS, JavaSymbols
from java_vuln_research.work1_agent.repository.tools import RepositoryTools
from java_vuln_research.work1_agent.risk_shadow import build_index, native_anchors
from research.next_stage.automatic_contract.resolver import DependencyResolver
from research.next_stage.expansion_agent.react import sha
from .graph import CWES, RESOURCE_TYPES, TEMPLATE_TYPES, ProjectGraph, production
from .bindings import resource_and_framework, call_bindings, config_bindings


CODEQL_TYPES = {
    'CODEQL_CALL': ('call', 'codeql', 'static_target', 'Runtime receiver can differ.'),
    'CODEQL_DIRECT_CALL': ('direct_call', 'codeql', 'static', 'Call execution remains unverified.'),
    'CODEQL_VIRTUAL_DISPATCH': ('virtual_dispatch', 'dispatch', 'possible', 'Requires a compatible runtime receiver.'),
    'CODEQL_FIELD_STATE': ('field_write_to_read', 'field', 'static', 'Receiver identity and write/read ordering are unknown.'),
    'CODEQL_LOCAL_FLOW': ('local_value_flow', 'local_flow', 'static', 'One local flow step. Path feasibility remains unverified.'),
    'CODEQL_RETURN_SITE': ('return_expression', None, 'static', 'The return statement must execute.'),
    'CODEQL_CALL_TARGET': ('declared_call_owner', None, 'static', 'Declared owner only.'),
    'CODEQL_CONSTANT_ARGUMENT': ('constant_argument', None, 'static', 'Compile-time constant at the callsite.'),
    'CODEQL_CFG': ('control_flow', None, 'static', 'CFG adjacency conveys no value transfer.'),
}

# Exact owners reported by CodeQL, in addition to the existing risk index.
EXTRA_OPERATIONS = {
    ('java.nio.file.Path', 'normalize'): ('CWE-22', 'PATH_NORMALIZATION'),
    ('java.nio.file.Path', 'toRealPath'): ('CWE-22', 'PATH_CANONICALIZATION'),
    ('java.nio.file.Path', 'startsWith'): ('CWE-22', 'PATH_BOUNDARY_CHECK'),
    ('java.io.File', 'getCanonicalPath'): ('CWE-22', 'PATH_CANONICALIZATION'),
    ('java.io.File', 'getCanonicalFile'): ('CWE-22', 'PATH_CANONICALIZATION'),
    ('java.lang.ProcessBuilder', 'command'): ('CWE-78', 'PROCESS_ARGUMENT_CONFIGURATION'),
    ('java.lang.ProcessBuilder', '<init>'): ('CWE-78', 'PROCESS_ARGUMENT_CONFIGURATION'),
    ('java.lang.Class', 'forName'): ('CWE-94', 'CLASS_LOADING'),
    ('java.lang.ClassLoader', 'loadClass'): ('CWE-94', 'CLASS_LOADING'),
    ('java.lang.ClassLoader', 'defineClass'): ('CWE-94', 'BYTECODE_DEFINITION'),
    ('java.lang.reflect.Method', 'invoke'): ('CWE-94', 'REFLECTIVE_INVOCATION'),
    ('javax.tools.JavaCompiler', 'getTask'): ('CWE-94', 'COMPILER_TASK_CONFIGURATION'),
    ('javax.servlet.http.HttpServletResponse', 'getWriter'): ('CWE-79', 'RESPONSE_WRITER_ACQUISITION'),
    ('jakarta.servlet.http.HttpServletResponse', 'getWriter'): ('CWE-79', 'RESPONSE_WRITER_ACQUISITION'),
}


def walk(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.named_children))


def point(graph, file, node):
    return graph.location(file, node.start_point.row+1, node.start_point.column+1)


def codeql_rows(path):
    with Path(path).open(encoding='utf-8-sig', newline='') as stream:
        for row in csv.reader(stream):
            if len(row) == 8 and row[0] in CODEQL_TYPES:
                kind, file, line, col, other, to_line, to_col, detail = row
                try:
                    yield kind, (file, int(line), int(col)), (other, int(to_line), int(to_col)), detail
                except ValueError:
                    continue


def owner_at(graph, symbols, file, line, col):
    if file not in graph.lines or not 1 <= line <= len(graph.lines[file]) or col < 1:
        return None
    units = graph.lines[file][line-1].encode('utf-16-le')
    if 2*(col-1) > len(units):
        return None
    try:
        prefix = units[:2*(col-1)].decode('utf-16-le')
    except UnicodeDecodeError:
        return None
    matches = symbols.at(file, line, len(prefix.encode())+1)
    return matches[0].entity_id if len(matches) == 1 else None


def codeql_mapping(graph, symbols, rows, export_hash):
    owners, calls = defaultdict(set), defaultdict(list)
    locations = {}
    for kind, start, end, detail in rows:
        positions = []
        for pos in (start, end):
            if pos not in locations:
                location = graph.location(*pos, encoding='utf16')
                method = owner_at(graph, symbols, *pos) if location else None
                locations[pos] = (location, method, graph.node('position', pos, method_id=method) if location else None)
            positions.append(locations[pos])
        (loc, method, left), (target, other, right) = positions
        if not loc or not target:
            graph.gaps['codeql_outside_indexed_source'] += 1
            continue
        relation, origin, confidence, condition = CODEQL_TYPES[kind]
        evidence = graph.edge(left, right, relation, loc, {'producer': 'CodeQL', 'export_sha256': export_hash,
                              'rule': kind}, confidence, [condition], target_location=target, detail=detail)
        if origin:
            graph.lead(origin, loc, evidence, method=method)
        if kind == 'CODEQL_CALL_TARGET':
            owners[start].add(detail)
        if kind in {'CODEQL_CALL', 'CODEQL_DIRECT_CALL'} and other:
            calls[start].append((other, evidence))
        if kind == 'CODEQL_FIELD_STATE':
            field = graph.node('field', detail)
            graph.edge(left, field, 'field_write', loc, {'producer': 'CodeQL', 'parent_evidence': evidence},
                       'static', ['Write side of the recorded field association.'])
            graph.edge(field, right, 'field_read', target, {'producer': 'CodeQL', 'parent_evidence': evidence},
                       'static', ['Read side of the recorded field association.'])
    return owners, calls


def java_mapping(graph, symbols, file, root, owners, calls, types_by_name, resources):
    provenance = {'producer': 'Java AST'}
    known_methods = {(symbols.ranges[m.entity_id][0]): m for m in symbols.by_file[file]}
    known_types = {(t.start_line, t.simple_name.split('$local@')[0]): t for t in types_by_name.values()
                   if t.repository_relative_path == file}
    for node in walk(root):
        loc = point(graph, file, node)
        name_node = node.child_by_field_name('name')
        name = name_node.text.decode() if name_node else ''
        if node.type in DECLARATIONS:
            cls = known_types.get((loc['line'], name)) if loc else None
            if cls:
                resource_and_framework(graph, file, node, cls, None, types_by_name)
            continue
        if node.type in METHODS:
            method = known_methods.get(node.start_point)
            if not method:
                graph.gaps['unmapped_ast_method'] += 1
                continue
            source = graph.node('method', method.entity_id, method_id=method.entity_id)
            params = node.child_by_field_name('parameters')
            for slot, param in enumerate(params.named_children if params else ()):
                if param.type not in {'formal_parameter', 'spread_parameter', 'receiver_parameter'}:
                    continue
                n = param.child_by_field_name('name')
                typ = param.child_by_field_name('type')
                dst = graph.node('parameter', (method.entity_id, slot), method_id=method.entity_id,
                                 name=n.text.decode() if n else None, type=typ.text.decode() if typ else None)
                graph.edge(source, dst, 'declares_parameter', point(graph, file, param), provenance, 'syntactic')
            if method.type_text:
                constructor = method.kind.value == 'CONSTRUCTOR'
                dst = graph.node('construction_result' if constructor else 'return', method.entity_id,
                                 method_id=method.entity_id, type=method.type_text)
                graph.edge(source, dst, 'constructs_type' if constructor else 'declares_return_type',
                           loc, provenance, 'syntactic')
            resource_and_framework(graph, file, node, types_by_name.get((method.enclosing_type, file)), method, types_by_name)
            body = node.child_by_field_name('body')
            if body and len(body.named_children) == 1:
                statement = body.named_children[0]
                inner = statement.named_children
                if statement.type in {'return_statement', 'expression_statement'} and len(inner) == 1 and inner[0].type == 'method_invocation':
                    call = codeql_position(graph, file, inner[0])
                    targets = calls.get(call, [])
                    if len({target for target, _ in targets}) == 1:
                        callee, ref = targets[0]
                        target = graph.node('method', callee, method_id=callee)
                        graph.edge(source, target, 'delegating_wrapper', point(graph, file, inner[0]),
                                   {**provenance, 'call_evidence': ref}, 'static',
                                   ['Delegation shape only. Argument and return continuity require value evidence.'])
        elif node.type == 'field_declaration':
            parent = node.parent
            while parent and parent.type not in DECLARATIONS:
                parent = parent.parent
            name_node = parent.child_by_field_name('name') if parent else None
            cls = known_types.get((parent.start_point.row+1, name_node.text.decode())) if name_node else None
            typ = node.child_by_field_name('type')
            if cls:
                for variable in node.named_children:
                    if variable.type == 'variable_declarator':
                        field = variable.child_by_field_name('name').text.decode()
                        dst = graph.node('field_declaration', (cls.entity_id, field),
                                         type=typ.text.decode() if typ else None)
                        ref = graph.edge(graph.node('type', cls.entity_id), dst, 'declares_field', loc,
                                         provenance, 'syntactic')
                        graph.lead('field', loc, ref, detail=field)
        elif node.type == 'return_statement':
            matched = symbols.at(file, loc['line'], loc['column']) if loc else []
            if len(matched) == 1:
                method = matched[0]
                dst = graph.node('ast_expression', (file, node.start_byte), method_id=method.entity_id)
                graph.edge(graph.node('method', method.entity_id), dst, 'returns_expression_ast', loc,
                           provenance, 'syntactic', ['Return expression syntax, not a caller-consumer value link.'])
        elif node.type in {'method_invocation', 'object_creation_expression'}:
            matched = symbols.at(file, loc['line'], loc['column']) if loc else []
            if len(matched) != 1:
                continue
            method = matched[0]
            pos = codeql_position(graph, file, node)
            call_bindings(graph, file, node, method, owners.get(pos, set()), resources)
            targets = owners.get(pos, set())
            if len(targets) != 1:
                continue
            owner = next(iter(targets))
            operation = EXTRA_OPERATIONS.get((owner, name or '<init>'))
            if operation:
                add_operation(graph, method.entity_id, loc, owner, name or '<init>', *operation,
                              producer='CodeQL owner and Java AST')


def codeql_position(graph, file, node):
    line, byte = node.start_point
    prefix = graph.lines[file][line].encode()[:byte].decode()
    return file, line+1, len(prefix.encode('utf-16-le'))//2+1


def add_operation(graph, method, location, owner, name, cwe, effect, *, producer, conditions=()):
    source = graph.node('method', method, method_id=method)
    target = graph.node('operation', (owner, name, effect), cwe_hypothesis=cwe, effect=effect)
    ref = graph.edge(source, target, 'security_operation', location, {'producer': producer},
                     'static' if effect != 'UNKNOWN' else 'unresolved',
                     [*conditions, 'Navigation evidence only. Input control and harmful effect require verification.'],
                     'SUPPORTED' if effect != 'UNKNOWN' else 'UNKNOWN')
    graph.lead('operation', location, ref, method=method, cwes=(cwe,) if cwe else CWES, detail=effect)


def build_project(source, export, native, *, contracts=()):
    graph = ProjectGraph(source)
    repo = RepositoryTools.open(source)
    symbols = JavaSymbols(repo.index)
    java = sorted(e.repository_relative_path for e in repo.index.entities if e.kind.value == 'FILE'
                  and production(e.repository_relative_path))
    for file in java:
        graph.register(file, 'java')
    resources = sorted(p.relative_to(graph.root).as_posix() for p in graph.root.rglob('*')
                       if p.is_file() and p.suffix.lower() in RESOURCE_TYPES
                       and p.resolve().is_relative_to(graph.root) and production(p.relative_to(graph.root)))
    for file in resources:
        graph.register(file, 'template' if Path(file).suffix.lower() in TEMPLATE_TYPES else 'config')
        if Path(file).suffix.lower() in TEMPLATE_TYPES:
            loc = graph.location(file, 1)
            origin = graph.node('file', file)
            target = graph.node('template_resource', file)
            ref = graph.edge(origin, target, 'declares_template_resource', loc, {'producer': 'Resource inventory'},
                             'syntactic', ['Actual Java consumers and model binding remain unknown.'])
            graph.lead('template', loc, ref, cwes=('CWE-79',), detail='Template resource; consumer UNKNOWN')
    types = {(t.qualified_name, t.repository_relative_path): t for t in symbols.types.values()
             if t.repository_relative_path in graph.files}
    for t in types.values():
        dst = graph.node('type', t.entity_id, qualified_name=t.qualified_name, file=t.repository_relative_path)
        loc = graph.location(t.repository_relative_path, t.start_line)
        file_node = graph.node('file', t.repository_relative_path)
        graph.edge(file_node, dst, 'declares_type', loc, {'producer': 'Java AST'}, 'syntactic')
        for parent in symbols.parents[t.qualified_name]:
            ref = graph.node('type_reference', parent)
            graph.edge(dst, ref, 'declares_inheritance', loc, {'producer': 'Java AST'}, 'syntactic',
                       ['Type spelling from source; runtime subtype instantiation is unverified.'])
    for m in symbols.methods.values():
        if m.repository_relative_path not in java:
            continue
        loc = graph.location(m.repository_relative_path, m.start_line)
        dst = graph.node('method', m.entity_id, method_id=m.entity_id, name=m.qualified_name,
                         signature=m.signature, file=m.repository_relative_path,
                         first=m.start_line, last=m.end_line)
        t = types.get((m.enclosing_type, m.repository_relative_path))
        origin = graph.node('type', t.entity_id) if t else graph.node('file', m.repository_relative_path)
        ref = graph.edge(origin, dst, 'declares_method', loc, {'producer': 'Java AST'}, 'syntactic')
        graph.partitions[graph.module(m.repository_relative_path)]['methods'] += 1
        graph.lead('symbol', loc, ref, method=m.entity_id, detail=m.qualified_name)
    export_hash = sha(Path(export).read_bytes())
    owners, calls = codeql_mapping(graph, symbols, codeql_rows(export), export_hash)
    for file in java:
        if graph.lines[file]:
            java_mapping(graph, symbols, file, symbols.parser.parse((graph.root/file).read_bytes()).root_node,
                         owners, calls, types, resources)
    sites, _ = build_index(graph.root, symbols, Path(export), native, [], [], [], enabled=True)
    for site in sites:
        if site['file'] not in graph.files:
            continue
        location = graph.location(site['file'], site['line'], site['column'])
        cwes = site['cwe_hypotheses'] or [site['context_cwe']]
        add_operation(graph, site['canonical_callable_id'], location, site['receiver_type'], site['api_name'],
                      cwes[0], site['sink_semantics'], producer='existing AST risk index',
                      conditions=site['unresolved_evidence'])
    for location, rules in native_anchors(native).items():
        loc = graph.location(*location, encoding='utf16')
        if not loc:
            continue
        method = owner_at(graph, symbols, *location)
        for rule in rules:
            label = re.search(r'CWE[-_/]0*(22|78|79|94)\b', str(rule), re.I)
            node = graph.node('position', location, method_id=method)
            dst = graph.node('native_rule', str(rule))
            ref = graph.edge(node, dst, 'native_alert', loc, {'producer': 'CodeQL native report'}, 'static',
                             ['Alert is a navigation prior.'])
            graph.lead('codeql', loc, ref, method=method, cwes=(f'CWE-{label[1]}',) if label else CWES)
    dependency_mapping(graph, sites, contracts)
    config_bindings(graph, types.values())
    graph.gaps['java_parse_error_files'] = sum(file in java for file in symbols.parse_errors)
    return graph, symbols


def dependency_mapping(graph, sites, contracts):
    declarations = []
    try:
        declarations = DependencyResolver(graph.root).declarations()
    except (OSError, ValueError, SyntaxError):
        graph.gaps['dependency_declaration_parse_error'] += 1
    for item in declarations:
        file = Path(item['origin']['file']).relative_to(graph.root).as_posix()
        if file not in graph.files or item['scope'] in {'test', 'testImplementation'}:
            continue
        lines = graph.lines[file]
        artifact = item['artifact']
        index = next((i for i, line in enumerate(lines, 1) if artifact and artifact in line), None)
        loc = graph.location(file, index) if index else None
        dst = graph.node('dependency', item['coordinate'], version_status=item['version_status'])
        ref = graph.edge(graph.node('file', file), dst, 'declares_dependency', loc,
                         {'producer': 'E4 DependencyResolver'}, 'syntactic',
                         ['Resolved deployment classpath remains unverified.'])
        graph.lead('dependency', loc, ref, detail=item['coordinate'])
    by_call = {(s['file'], s['line'], s['column']): s for s in sites}
    for package in contracts:
        anchor = package.get('project_callsite', {})
        file, line, column = (anchor.get(k) for k in ('file', 'line', 'column'))
        site = by_call.get((file, line, column))
        if (not site or anchor.get('source_hash') != graph.files[file]['sha256']
                or anchor.get('expression') != site['expression'] or package.get('status') != 'supported'
                or not package.get('binary_source_method_match')
                or any(sha(Path(a['file']).read_bytes()) != a['sha256'] for a in package['archives'])):
            raise ValueError('Dependency contract does not bind to the frozen callsite and archives')
        loc = graph.location(file, line, column)
        method = site['canonical_callable_id']
        dst = graph.node('dependency_contract', package['evidence_id'], coordinate=package['coordinate'],
                         signature=package['method_signature'])
        ref = graph.edge(graph.node('method', method), dst, 'dependency_api_contract', loc,
                         {'producer': 'E4 contract recovery', 'package_evidence_id': package['evidence_id'],
                          'archive_sha256': [a['sha256'] for a in package['archives']]}, 'static',
                         ['Exact library version and API. Actual consumers and deployment mediation remain unverified.'])
        graph.lead('dependency', loc, ref, method=method, detail=package['method_signature'])
