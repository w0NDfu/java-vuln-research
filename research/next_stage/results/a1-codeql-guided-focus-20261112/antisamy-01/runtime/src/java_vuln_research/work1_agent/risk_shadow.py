"""Opt-in risk indexing over frozen A1 evidence. No detector or provider hooks."""
from collections import Counter, defaultdict
from dataclasses import dataclass
import csv
import hashlib
import json

from .dag_retrieval import test_source


@dataclass(frozen=True)
class Rule:
    cwe: str
    effect: str
    slots: tuple[int, ...]
    gap: str
    signature: str | None = None
    context_only: bool = False


RULES = {}


def register(owners, methods, rule):
    for owner in owners.split():
        for method in methods.split():
            RULES[owner, method] = rule


register('java.nio.file.Files', 'readString readAllBytes readAllLines newInputStream newOutputStream write writeString delete list',
         Rule('CWE-22', 'FILE_RESOURCE_ACCESS', (0,), 'Check input provenance, base directory and containment.'))
register('java.nio.file.Files', 'copy move',
         Rule('CWE-22', 'FILE_TRANSFER', (0, 1), 'Resolve overload and which operands are paths.'))
register('java.io.FileInputStream java.io.FileOutputStream java.io.RandomAccessFile', '<init>',
         Rule('CWE-22', 'FILE_OPEN', (0,), 'Distinguish pathname from descriptor and check containment.'))
register('java.nio.file.Path', 'resolve resolveSibling',
         Rule('CWE-22', 'PATH_RESOLUTION', (0,), 'Follow the returned path to an access operation and check absolute-path and parent-segment handling.'))
register('org.apache.sling.api.resource.ResourceResolver', 'getResource resolve',
         Rule('CWE-22', 'RESOURCE_RESOLUTION', (0, 1), 'Determine resource-path operand, resolver policy and authorization.'))
register('hudson.FilePath', 'child', Rule('CWE-22', 'PATH_RESOLUTION', (0,), 'Follow the derived FilePath to its use.', 'child(java.lang.String)'))
register('hudson.FilePath', 'read readToString write', Rule('CWE-22', 'FILE_RESOURCE_ACCESS', (), 'Trace the receiver path and applicable containment checks.'))
register('java.lang.Runtime', 'exec', Rule('CWE-78', 'OS_PROCESS_EXECUTION', (0,), 'Resolve command form, attacker control and any shell interpretation.'))
register('java.lang.ProcessBuilder', 'start', Rule('CWE-78', 'OS_PROCESS_EXECUTION', (), 'Locate receiver command initialization and input provenance.', 'start()'))
register('hudson.Launcher.ProcStarter', 'start', Rule('CWE-78', 'FRAMEWORK_PROCESS_EXECUTION', (), 'Locate command construction and launcher behavior.', 'start()'))
register('org.apache.commons.exec.Executor org.apache.commons.exec.DefaultExecutor', 'execute',
         Rule('CWE-78', 'FRAMEWORK_PROCESS_EXECUTION', (0,), 'Trace the CommandLine argument and executable selection.'))
register('javax.servlet.ServletOutputStream jakarta.servlet.ServletOutputStream javax.servlet.jsp.JspWriter jakarta.servlet.jsp.JspWriter',
         'write print println append', Rule('CWE-79', 'WEB_RESPONSE_OUTPUT', (0,), 'Determine media type, browser context and escaping.'))
register('org.springframework.ui.Model org.springframework.ui.ModelMap', 'addAttribute',
         Rule('CWE-79', 'TEMPLATE_MODEL_BINDING', (0, 1), 'Find the consuming template and check interpolation context and automatic escaping.'))
register('org.springframework.web.servlet.ModelAndView', 'addObject',
         Rule('CWE-79', 'TEMPLATE_MODEL_BINDING', (0, 1), 'Find the view and check actual rendering and escaping.'))
register('org.apache.velocity.Template', 'merge', Rule('CWE-79', 'TEMPLATE_RENDERING', (0, 1), 'Determine template expression context and escaping.'))
register('freemarker.template.Template', 'process', Rule('CWE-79', 'TEMPLATE_RENDERING', (0, 1), 'Check template output format and auto-escaping.'))
register('org.owasp.encoder.Encode', 'forJavaScriptSource forJavaScriptBlock forJavaScriptAttribute forHtml forHtmlAttribute forHtmlContent',
         Rule('CWE-79', 'CONTEXT_ENCODING', (0,), 'Check the encoder implementation and actual consumer context.', context_only=True))
register('org.owasp.validator.html.AntiSamy', 'scan',
         Rule('CWE-79', 'HTML_SANITIZATION', (0,), 'Identify the effective policy and whether the cleaned result is used.', context_only=True))
register('org.json.JSONWriter org.apache.sling.commons.json.io.JSONWriter', 'value',
         Rule('CWE-79', 'JSON_SERIALIZATION_CONTEXT', (0,), 'Check whether the JSON is embedded in HTML or script and inspect serializer escaping.', context_only=True))
register('javax.script.ScriptEngine', 'eval', Rule('CWE-94', 'SCRIPT_EXECUTION', (0,), 'Trace script text or reader and check engine restrictions.'))
register('groovy.lang.GroovyShell', 'evaluate', Rule('CWE-94', 'SCRIPT_EXECUTION', (0,), 'Trace the evaluated script and check sandboxing.'))
register('groovy.lang.GroovyShell groovy.lang.GroovyClassLoader', 'parse parseClass',
         Rule('CWE-94', 'DYNAMIC_COMPILATION', (0,), 'Trace source text and check compiler or subsequent invocation behavior.'))
register('org.springframework.expression.Expression', 'getValue',
         Rule('CWE-94', 'EXPRESSION_EVALUATION', (), 'Locate expression parsing and inspect the evaluation context and restrictions.'))
register('org.springframework.expression.ExpressionParser org.springframework.expression.spel.standard.SpelExpressionParser', 'parseExpression',
         Rule('CWE-94', 'EXPRESSION_PARSING', (0,), 'Follow the parsed expression to evaluation and inspect the context.'))
register('org.apache.commons.jexl3.JexlExpression', 'evaluate', Rule('CWE-94', 'EXPRESSION_EVALUATION', (), 'Locate expression creation and context restrictions.'))
register('org.apache.commons.jexl3.JexlScript', 'execute', Rule('CWE-94', 'SCRIPT_EXECUTION', (), 'Locate script creation and context restrictions.'))
register('java.lang.System java.lang.Runtime', 'load loadLibrary',
         Rule('CWE-94', 'NATIVE_CODE_LOADING', (0,), 'Check path or library selection, binary provenance, and whether attacker-controlled bytes can be loaded.', 'load(java.lang.String)'))

SIGNAL_NAMES = {method for _, method in RULES} | {'run', 'launch', 'loadClass', 'forName', 'getWriter'}
GRAPH_KINDS = {'CODEQL_CALL', 'CODEQL_DIRECT_CALL', 'CODEQL_VIRTUAL_DISPATCH', 'CODEQL_FIELD_STATE',
               'CODEQL_LOCAL_FLOW', 'CODEQL_CONSTANT_ARGUMENT', 'CODEQL_CALL_TARGET'}


def graph_facts(path):
    facts = defaultdict(lambda: defaultdict(set))
    with path.open(encoding='utf-8-sig', newline='') as stream:
        for row in csv.reader(stream):
            if len(row) != 8 or row[0] not in GRAPH_KINDS or not all(row[i].isdigit() for i in (2, 3, 5, 6)):
                continue
            kind, file, line, column, other, other_line, other_column, detail = row
            left, right = (file, int(line), int(column)), (other, int(other_line), int(other_column))
            facts[left][kind].add((left, right, detail))
            if kind != 'CODEQL_CALL_TARGET' and right != left:
                facts[right][kind].add((left, right, detail))
    return facts


def point(node):
    return node.start_point.row + 1, node.start_point.column + 1


def resolve_owner(node, name, options, coincident):
    """Handle a few closed Java API chains without guessing across shared starts."""
    if len(options) == 1 and coincident == 1:
        return options[0], 'UNIQUE_CODEQL_OWNER_AND_AST_START'
    receiver = node.child_by_field_name('object')
    if receiver is None or coincident != 2 or point(receiver) != point(node):
        return None, 'UNKNOWN'
    if receiver.type == 'object_creation_expression':
        type_node = receiver.child_by_field_name('type')
        if name == 'start' and options == ['java.lang.ProcessBuilder'] and type_node is not None and type_node.text in {
                b'ProcessBuilder', b'java.lang.ProcessBuilder'}:
            return options[0], 'CODEQL_OWNER_AND_PROCESS_BUILDER_CONSTRUCTOR_CHAIN'
        return None, 'UNKNOWN'
    if receiver.type != 'method_invocation':
        return None, 'UNKNOWN'
    accessor = receiver.child_by_field_name('name')
    args = receiver.child_by_field_name('arguments')
    if accessor is None or args is None or any(not a.is_extra for a in args.named_children):
        return None, 'UNKNOWN'
    accessor_owner = receiver.child_by_field_name('object')
    if (name == 'exec' and accessor.text == b'getRuntime' and options == ['java.lang.Runtime']
            and accessor_owner is not None and accessor_owner.text in {b'Runtime', b'java.lang.Runtime'}):
        return options[0], 'CODEQL_OWNER_AND_RUNTIME_GET_RUNTIME_CHAIN'
    response_owners = {'javax.servlet.ServletResponse', 'jakarta.servlet.ServletResponse',
                       'javax.servlet.http.HttpServletResponse', 'jakarta.servlet.http.HttpServletResponse'}
    if (name in {'write', 'print', 'println', 'append'} and accessor.text == b'getWriter'
            and len(options) == 2 and 'java.io.PrintWriter' in options and response_owners.intersection(options)):
        return 'java.io.PrintWriter', 'EXACT_SERVLET_WRITER_CHAIN'
    return None, 'UNKNOWN'


def source_signature(symbols, owner, name, call_edges, arity):
    matches = set()
    for _, target, _ in call_edges:
        for method in symbols.at(*target):
            if method.enclosing_type != owner or (name != '<init>' and method.simple_name != name):
                continue
            params = method.provenance.get('parameters', [])
            if len(params) == arity:
                matches.add(method.signature)
    return next(iter(matches)) if len(matches) == 1 else None


def native_anchors(report):
    anchors = defaultdict(list)
    for alert in report.get('vulnerabilities', []):
        locations = [flow[-1] for flow in alert.get('tainted_data_flow', []) if flow]
        for loc in locations:
            # Line-only reports are not sufficient to corroborate a specific call.
            column = loc.get('column', loc.get('start_column'))
            if type(column) is int and column > 0:
                key = (loc['file_path'], loc['line_number'], column)
                anchors[key].append(alert.get('rule_id', alert.get('category')))
    return anchors


def identity(*values):
    return hashlib.sha256(json.dumps(values, ensure_ascii=False, sort_keys=True).encode()).hexdigest()[:24]


def candidate_coverage(site, candidates, aliases):
    covered = []
    for candidate in candidates:
        sink = candidate['ordered_nodes'][-1]
        if sink['repository_relative_path'] != site['file'] or not site['line'] <= sink['start_line'] <= site['end_line']:
            continue
        method_id = sink.get('entity_id')
        if method_id and aliases.get(method_id, method_id) != site['canonical_callable_id']:
            continue
        expression = sink.get('expression', '').strip().removesuffix(';').strip()
        if expression and (expression == site['expression'] or expression == 'return ' + site['expression']):
            covered.append({'candidate_path_id': candidate['candidate_path_id'], 'cwe': candidate['cwe']})
    return covered


def build_index(source, symbols, graph, report, proofs, trace, candidates, *, enabled=False, aliases=None):
    if not enabled:
        return [], {'enabled': False}
    aliases = aliases or {}
    facts, native = graph_facts(graph), native_anchors(report)
    callers = defaultdict(set)
    for location, groups in facts.items():
        for kind in ('CODEQL_CALL', 'CODEQL_DIRECT_CALL', 'CODEQL_VIRTUAL_DISPATCH'):
            for edge in groups.get(kind, ()):
                if edge[1] != location or test_source(edge[0][0]):
                    continue
                targets = symbols.at(*location)
                if len(targets) == 1:
                    callers[targets[0].entity_id].add((kind, edge))
    proof_by_file = defaultdict(list)
    for proof in proofs:
        proof_by_file[proof['file']].append(proof)
    deliveries = defaultdict(list)
    pending = None
    for index, event in enumerate(trace):
        if event['event'] == 'model_input':
            pending = (index, event)
        elif event['event'] == 'model_response' and pending and pending[1]['role'] == event['role']:
            ctx = pending[1]['context']
            if event['role'] == 'reasoning':
                for item in ctx.get('source_evidence', []):
                    if item.get('source'):
                        deliveries[item['evidence_id']].append({'trace_index': pending[0], 'focus': ctx.get('focus')})
            pending = None
    sites, census = [], Counter()
    for file in sorted(symbols.by_file):
        if test_source(file):
            continue
        data = (source / file).read_bytes()
        source_hash = hashlib.sha256(data).hexdigest()
        root = symbols.parser.parse(data).root_node
        pending_nodes, calls = [root], []
        while pending_nodes:
            node = pending_nodes.pop()
            pending_nodes.extend(reversed(node.named_children))
            if node.type in {'method_invocation', 'object_creation_expression'}:
                calls.append(node)
        starts = Counter(point(node) for node in calls)
        for node in calls:
            name = node.child_by_field_name('name')
            name = name.text.decode() if name else '<init>'
            line, column = point(node)
            at = (file, line, column)
            methods = symbols.at(*at)
            if len(methods) != 1:
                continue
            census['callable_ast_calls'] += 1
            at_facts = facts.get(at, {})
            owner_options = sorted({r[2].replace('$', '.') for r in at_facts.get('CODEQL_CALL_TARGET', ())})
            owner, owner_basis = resolve_owner(node, name, owner_options, starts[point(node)])
            receiver = node.child_by_field_name('object')
            writer_origin = owner_basis == 'EXACT_SERVLET_WRITER_CHAIN'
            if owner:
                census['resolved_callable_ast_calls'] += 1
            rule = RULES.get((owner, name)) if not writer_origin else Rule('CWE-79', 'WEB_RESPONSE_OUTPUT', (0,),
                'Trace the servlet response media type and browser context, and verify escaping.')
            if not rule and (owner or name not in SIGNAL_NAMES or name == '<init>'):
                continue
            method = methods[0]
            end_line = node.end_point.row + 1
            args = node.child_by_field_name('arguments')
            args = [a for a in args.named_children if not a.is_extra] if args else []
            call_edges = set(at_facts.get('CODEQL_CALL', ())) | set(at_facts.get('CODEQL_DIRECT_CALL', ()))
            signature = source_signature(symbols, owner, name, call_edges, len(args)) if owner else None
            signature_basis = 'EXACT_CODEQL_CALLEE_COORDINATE_AND_AST_DECLARATION' if signature else None
            if rule and rule.signature and rule.signature.count(',') + int(not rule.signature.endswith('()')) == len(args):
                signature = name + rule.signature[rule.signature.index('('):]
                signature_basis = 'KNOWN_OWNER_API_AND_ARITY'
            # Slot semantics are explicit. A configured receiver can carry the value instead.
            arg_positions = []
            slots = rule.slots if rule else ()
            if rule and rule.effect == 'TEMPLATE_MODEL_BINDING':
                slots = (1,) if len(args) == 2 else (0,)
            for position in slots:
                if position >= len(args):
                    continue
                arg = args[position]
                position_key = (file, *point(arg))
                inbound = [edge for edge in sorted(facts.get(position_key, {}).get('CODEQL_LOCAL_FLOW', ())) if edge[1] == position_key]
                arg_positions.append({'index': position, 'expression': arg.text.decode(), 'line': point(arg)[0],
                    'column': point(arg)[1], 'constant': any(edge[2] == str(position) and edge[0] == at
                                                          for edge in at_facts.get('CODEQL_CONSTANT_ARGUMENT', ())),
                    'local_inbound_edges': inbound[:4]})
            evidence = [p['evidence_id'] for p in proof_by_file[file] if p['start_line'] <= line and end_line <= p['end_line']
                        and method.start_line <= p['start_line'] and p['end_line'] <= method.end_line
                        and (not p.get('method_id') or aliases.get(p['method_id'], p['method_id']) == method.entity_id)]
            expression = node.text.decode()
            navigation = []
            edges = {(kind, edge) for kind in ('CODEQL_CALL', 'CODEQL_DIRECT_CALL', 'CODEQL_VIRTUAL_DISPATCH', 'CODEQL_FIELD_STATE')
                     for edge in at_facts.get(kind, ())}
            edges.update(callers[method.entity_id])
            for kind, edge in sorted(edges):
                other = edge[1] if edge[0] == at else edge[0]
                targets = symbols.at(*other)
                if len(targets) == 1 and targets[0].entity_id != method.entity_id and not test_source(other[0]):
                    navigation.append({'kind': kind, 'callable_id': targets[0].entity_id, 'file': other[0],
                                       'line': other[1], 'column': other[2], 'edge': edge})
            hypotheses = [rule.cwe] if rule and not rule.context_only else []
            site = {'risk_site_id': 'risk-' + identity(source_hash, at, node.end_byte, method.entity_id),
                    'canonical_callable_id': method.entity_id, 'callable_name': method.qualified_name,
                    'callable_start_line': method.start_line, 'callable_end_line': method.end_line,
                    'file': file, 'line': line, 'column': column, 'end_line': end_line,
                    'end_column_exclusive': node.end_point.column + 1, 'expression': expression,
                    'receiver_expression': receiver.text.decode() if receiver else None,
                    'receiver_type': owner, 'receiver_type_basis': owner_basis,
                    'api_name': name, 'observed_arity': len(args), 'resolved_api_signature': f'{owner}#{signature}' if signature else None,
                    'signature_basis': signature_basis, 'argument_positions': arg_positions, 'cwe_hypotheses': hypotheses,
                    'context_cwe': rule.cwe if rule and rule.context_only else None,
                    'web_context': {'output_medium': rule.effect, 'rendered_content_type': 'UNKNOWN',
                                    'template_auto_escaping': 'UNKNOWN'} if rule and rule.cwe == 'CWE-79' else None,
                    'source_evidence_ids': evidence, 'reasoning_deliveries': [d for e in evidence for d in deliveries[e]],
                    'sink_semantics': rule.effect if rule else 'UNKNOWN',
                    'confidence_basis': {'codeql_owners_at_coordinate': owner_options, 'ast_calls_at_coordinate': starts[point(node)],
                                         'exact_servlet_writer_chain': writer_origin,
                                         'matched_owner_api_rule': bool(rule), 'native_sink_rules': native.get(at, [])},
                    'unresolved_evidence': [rule.gap, 'Untrusted input control and feasible exploit context are unverified.'] if rule
                                           else ['Resolve an unambiguous API target and effect.'],
                    'navigation_targets': navigation[:8], 'source_hash': source_hash}
            sites.append(site)
    overlaps = Counter((s['file'], s['line'], s['expression']) for s in sites)
    for site in sites:
        key = (site['file'], site['line'], site['expression'])
        site['covered_by'] = candidate_coverage(site, candidates, aliases) if overlaps[key] == 1 else []
    return sites, dict(census)


def queue_and_route(sites, inventory, aliases, trace, *, routing=False, ranking=False):
    """Only the sidecar has a queue. Both feature switches default to off."""
    original = [row['method_id'] for row in inventory]
    ranks = {}
    for rank, method_id in enumerate(original, 1):
        ranks.setdefault(aliases.get(method_id, method_id), rank)
    suggestions, queue = [], []
    read_ids = {aliases.get(event['method_id'], event['method_id']) for event in trace if event['event'] == 'source_read'}
    for site in sites:
        for cwe in site['cwe_hypotheses']:
            same = [c for c in site['covered_by'] if c['cwe'] == cwe]
            if same:
                continue
            method_id = site['canonical_callable_id']
            read = bool(site['source_evidence_ids'])
            rank = ranks.get(method_id)
            next_targets = [target for target in site['navigation_targets'] if target['callable_id'] not in read_ids]
            inputs = [a for a in site['argument_positions'] if a['local_inbound_edges'] and not a['constant']]
            feasible = bool(next_targets or (not read and method_id in ranks))
            row = {'risk_site_id': site['risk_site_id'], 'cwe_hypothesis': cwe, 'canonical_callable_id': method_id,
                   'file': site['file'], 'line': site['line'], 'column': site['column'], 'source_evidence_ids': site['source_evidence_ids'],
                   'a1_rank': rank, 'a1_read_site': read, 'a1_source_deliveries': site['reasoning_deliveries'],
                   'a1_exact_endpoint_other_hypotheses': site['covered_by'], 'unresolved_evidence': site['unresolved_evidence'],
                   'input_anchors': inputs, 'next_targets': next_targets,
                   'next_step': 'READ_STATICALLY_LINKED_CALLABLE' if next_targets else 'READ_RISK_WINDOW' if not read and feasible else 'CONTEXT_GAP_ONLY',
                   'executable_navigation': feasible,
                   'origin_focus_cwes': sorted({d['focus']['cwe'] for d in site['reasoning_deliveries'] if d.get('focus')}),
                   'status': 'SHADOW_HYPOTHESIS'}
            if routing and read:
                suggestions.append(row)
            if ranking:
                effects = site['sink_semantics']
                strongest = effects not in {'PATH_RESOLUTION', 'RESOURCE_RESOLUTION', 'TEMPLATE_MODEL_BINDING', 'EXPRESSION_PARSING'}
                row = {**row, 'ranking_features': [int(strongest), int(bool(inputs)), int(bool(next_targets)),
                                                   int(not read), int(feasible), int(bool(site['resolved_api_signature']))]}
                queue.append(row)
    queue.sort(key=lambda row: (tuple(-n for n in row['ranking_features']), row['a1_rank'] or len(original)+1,
                                row['file'], row['line'], row['column'], row['cwe_hypothesis']))
    for i, row in enumerate(queue, 1):
        row['shadow_rank'] = i
    original_by_canonical = {aliases.get(i, i): i for i in reversed(original)}
    ranked_methods = dict.fromkeys(original_by_canonical[row['canonical_callable_id']]
                                  for row in queue if row['canonical_callable_id'] in original_by_canonical)
    ranked_methods.update(dict.fromkeys(original))
    shadow_order = list(ranked_methods)
    return suggestions, {'a1_original_order': original, 'shadow_risk_site_order': queue,
                         'shadow_method_order': shadow_order, 'a1_top10': original[:10], 'a1_top30': original[:30],
                         'shadow_top10': shadow_order[:10], 'shadow_top30': shadow_order[:30]}
