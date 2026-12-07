"""Conservative source relationships for frameworks, resources and callbacks."""
from pathlib import Path
import re

from .graph import TEMPLATE_TYPES


SPRING_MAPPINGS = {'RequestMapping', 'GetMapping', 'PostMapping', 'PutMapping', 'DeleteMapping', 'PatchMapping'}
SPRING_COMPONENTS = {'Controller', 'RestController', 'Component', 'Service', 'Configuration', 'Bean'}
FRAMEWORK_TYPES = {
    'javax.servlet.Servlet': 'servlet', 'javax.servlet.http.HttpServlet': 'servlet',
    'jakarta.servlet.Servlet': 'servlet', 'jakarta.servlet.http.HttpServlet': 'servlet',
    'javax.servlet.Filter': 'filter', 'jakarta.servlet.Filter': 'filter',
    'com.sun.net.httpserver.HttpHandler': 'handler', 'org.springframework.web.reactive.function.server.HandlerFunction': 'handler',
    'org.springframework.web.HttpRequestHandler': 'handler', 'hudson.ExtensionPoint': 'jenkins_extension',
    'hudson.model.RootAction': 'jenkins_extension',
}
REGISTRATION_APIS = {
    ('com.sun.net.httpserver.HttpServer', 'createContext'),
    ('java.lang.Runtime', 'addShutdownHook'),
    ('javax.servlet.ServletContext', 'addServlet'), ('javax.servlet.ServletContext', 'addFilter'),
    ('jakarta.servlet.ServletContext', 'addServlet'), ('jakarta.servlet.ServletContext', 'addFilter'),
    ('org.springframework.web.servlet.handler.AbstractHandlerMethodMapping', 'registerMapping'),
    ('org.springframework.web.reactive.function.server.RouterFunctions', 'route'),
}
TEMPLATE_APIS = {
    ('freemarker.template.Configuration', 'getTemplate'),
    ('org.apache.velocity.app.VelocityEngine', 'getTemplate'),
    ('org.apache.velocity.app.Velocity', 'getTemplate'),
    ('javax.servlet.ServletRequest', 'getRequestDispatcher'), ('javax.servlet.ServletContext', 'getRequestDispatcher'),
    ('jakarta.servlet.ServletRequest', 'getRequestDispatcher'), ('jakarta.servlet.ServletContext', 'getRequestDispatcher'),
    ('java.lang.Class', 'getResource'), ('java.lang.ClassLoader', 'getResource'),
}


def _literal(node):
    if node is not None and node.type == 'string_literal':
        value = node.text.decode()[1:-1]
        if '\\' not in value and '\n' not in value:
            return value
    return None


def _location(graph, file, node):
    return graph.location(file, node.start_point.row+1, node.start_point.column+1)


def _framework_kind(annotation):
    package, _, simple = annotation.rpartition('.')
    if package.startswith('org.springframework.') and simple in SPRING_MAPPINGS | SPRING_COMPONENTS:
        return 'spring'
    if annotation in {'javax.servlet.annotation.WebServlet', 'jakarta.servlet.annotation.WebServlet'}:
        return 'servlet'
    if annotation in {'javax.servlet.annotation.WebFilter', 'jakarta.servlet.annotation.WebFilter'}:
        return 'filter'
    if annotation in {'hudson.Extension', 'org.jenkinsci.Symbol'}:
        return 'jenkins_extension'
    if annotation in {'javax.inject.Inject', 'jakarta.inject.Inject',
                      'org.springframework.beans.factory.annotation.Autowired',
                      'javax.annotation.Resource', 'jakarta.annotation.Resource'}:
        return 'dependency_injection'
    return None


def _imports(root):
    imports = {}
    for node in root.named_children:
        if node.type == 'import_declaration':
            path = node.text.decode().removeprefix('import').strip().rstrip(';').strip()
            imports[path.rsplit('.', 1)[-1]] = path
    return imports


def _annotations(node, imports):
    modifiers = next((x for x in node.named_children if x.type == 'modifiers'), None)
    for annotation in modifiers.named_children if modifiers else ():
        if annotation.type in {'annotation', 'marker_annotation'}:
            name = annotation.child_by_field_name('name').text.decode()
            yield annotation, imports.get(name, name)


def _framework(graph, source, file, node, kind, relation, detail, method=None):
    loc = _location(graph, file, node)
    target = graph.node('framework', (kind, detail))
    ref = graph.edge(source, target, relation, loc, {'producer': 'Java AST'}, 'syntactic',
                     ['Framework, configuration and runtime lifecycle must activate the declaration.'],
                     'POSSIBLE_REGISTRATION' if kind else 'SOURCE_DECLARATION')
    if kind:
        graph.lead('framework', loc, ref, method=method, detail=kind)


def resource_and_framework(graph, file, node, cls, method, types_by_name):
    root = node
    while root.parent:
        root = root.parent
    imports = _imports(root)
    method_id = method.entity_id if method else None
    source = graph.node('method', method_id, method_id=method_id) if method else graph.node('type', cls.entity_id)
    for annotation, name in _annotations(node, imports):
        _framework(graph, source, file, annotation, _framework_kind(name), 'framework_annotation', name, method_id)
    if not method:
        for child in node.named_children:
            if child.type in {'superclass', 'super_interfaces', 'extends_interfaces'}:
                for name in re.findall(r'[\w.$]+', child.text.decode()):
                    kind = FRAMEWORK_TYPES.get(imports.get(name, name))
                    if kind:
                        _framework(graph, source, file, child, kind, 'framework_type_contract', name)
        body = node.child_by_field_name('body')
        for field in body.named_children if body else ():
            if field.type == 'field_declaration':
                for annotation, name in _annotations(field, imports):
                    if _framework_kind(name) == 'dependency_injection':
                        _framework(graph, source, file, annotation, 'dependency_injection', 'injects_field_declaration', name)
        return
    method_annotations = {name for _, name in _annotations(node, imports)}
    class_annotations = set()
    pending = [root]
    while pending and cls:
        declaration = pending.pop()
        named = declaration.child_by_field_name('name')
        if (declaration.type == 'class_declaration' and named and named.text.decode() == cls.simple_name
                and declaration.start_point.row+1 == cls.start_line):
            class_annotations = {name for _, name in _annotations(declaration, imports)}
            break
        pending.extend(declaration.named_children)
    response_body = 'org.springframework.web.bind.annotation.ResponseBody'
    rest_controller = 'org.springframework.web.bind.annotation.RestController'
    if (cls and 'org.springframework.stereotype.Controller' in class_annotations
            and not ({response_body, rest_controller} & (class_annotations | method_annotations))
            and any(_framework_kind(name) == 'spring' and name.rsplit('.', 1)[-1] in SPRING_MAPPINGS
                    for name in method_annotations)):
        spring_view_returns(graph, file, node, method, source)


def _same_module_templates(graph, file, name):
    return [p for p, record in graph.files.items() if record['kind'] == 'template'
            and record['module'] == graph.module(file) and (p == name or p.endswith('/'+name))]


def _template(graph, file, node, method, source, match, mechanism, references=(), *, resolver_known=True):
    loc = _location(graph, file, node)
    target = graph.node('file', match)
    ref = graph.edge(source, target, 'template_selection' if resolver_known else 'template_literal_reference', loc,
                     {'producer': 'Java AST and exact resource path', 'mechanism': mechanism,
                      'configuration_evidence': list(references)}, 'static' if resolver_known else 'possible',
                     ['Requires active view/loader configuration and execution of this call or return.',
                      'This relationship does not establish template variable values or rendering context.'],
                     'CONDITIONAL_BINDING' if resolver_known else 'UNKNOWN', target_location=graph.location(match, 1))
    graph.lead('template', loc, ref, method=method.entity_id, cwes=('CWE-79',), detail=match)


def spring_view_returns(graph, file, node, method, source):
    settings = {}
    for resource, metadata in graph.files.items():
        if metadata['module'] != graph.module(file) or not resource.endswith('/application.properties'):
            continue
        for line, text in enumerate(graph.lines[resource], 1):
            key, sep, value = text.partition('=')
            if sep and key.strip() in {'spring.freemarker.suffix', 'spring.freemarker.template-loader-path',
                                        'spring.mvc.view.prefix', 'spring.mvc.view.suffix'}:
                settings.setdefault(key.strip(), []).append((value.strip(), graph.location(resource, line)))
    body = node.child_by_field_name('body')
    if not body or not method.type_text or method.type_text.rsplit('.', 1)[-1] != 'String':
        return
    for statement in body.named_children:
        if statement.type != 'return_statement' or len(statement.named_children) != 1:
            continue
        view = _literal(statement.named_children[0])
        if not view or ':' in view or '..' in Path(view).parts:
            continue
        for prefix_key, suffix_key in (('spring.freemarker.template-loader-path', 'spring.freemarker.suffix'),
                                       ('spring.mvc.view.prefix', 'spring.mvc.view.suffix')):
            prefix, suffix = settings.get(prefix_key, []), settings.get(suffix_key, [])
            if len(prefix) != 1 or len(suffix) != 1:
                continue
            base = prefix[0][0].removeprefix('classpath:').strip('/')
            name = '/'.join(filter(None, (base, view+suffix[0][0])))
            matches = _same_module_templates(graph, file, name)
            if len(matches) == 1:
                _template(graph, file, statement, method, source, matches[0], 'Spring literal view and configured resolver',
                          (prefix[0][1], suffix[0][1]))


def call_bindings(graph, file, node, method, owners, resources):
    if len(owners) != 1:
        return
    name = node.child_by_field_name('name')
    if not name:
        return
    name = name.text.decode()
    owner = next(iter(owners))
    source = graph.node('method', method.entity_id, method_id=method.entity_id)
    if (owner, name) in REGISTRATION_APIS:
        _framework(graph, source, file, node, 'callback_registration', 'calls_registration_api',
                   owner+'#'+name, method.entity_id)
    if (owner, name) not in TEMPLATE_APIS:
        return
    args = node.child_by_field_name('arguments')
    text = _literal(args.named_children[0]) if args and args.named_children else None
    if not text or '..' in Path(text).parts or Path(text).suffix.lower() not in TEMPLATE_TYPES:
        return
    matches = _same_module_templates(graph, file, text.lstrip('/'))
    if len(matches) == 1:
        _template(graph, file, node, method, source, matches[0], owner+'#'+name, resolver_known=False)
    else:
        graph.gaps['ambiguous_or_missing_template_literal'] += 1


def config_bindings(graph, types):
    names = {}
    for typ in types:
        names.setdefault(typ.qualified_name, []).append(typ)
    # Exact class names in recognized XML registration syntax. Text mentions elsewhere
    # remain ordinary resource content.
    tag = re.compile(r'<(?:[\w-]+:)?(?:servlet-class|filter-class|listener-class)\s*>\s*([\w.$]+)\s*<'
                     r'|<(?:[\w-]+:)?(?:bean|extension)\b[^>]*\bclass\s*=\s*["\']([\w.$]+)["\']')
    for file, rows in graph.lines.items():
        if not file.endswith('.xml'):
            continue
        text = '\n'.join(rows)
        text = re.sub(r'<!--[\s\S]*?-->', lambda match: re.sub(r'[^\n]', ' ', match[0]), text)
        for match in tag.finditer(text):
            name = match[1] or match[2]
            targets = [t for t in names.get(name, [])
                       if graph.module(t.repository_relative_path) == graph.module(file)]
            if len(targets) != 1:
                continue
            target = targets[0]
            loc = graph.location(file, text.count('\n', 0, match.start())+1)
            dst = graph.node('type', target.entity_id)
            ref = graph.edge(graph.node('file', file), dst, 'configuration_registration', loc,
                             {'producer': 'XML registration declaration'}, 'syntactic',
                             ['The descriptor must be loaded in the deployed environment.'], 'POSSIBLE_REGISTRATION')
            graph.lead('framework', loc, ref, detail=name)
