"""Bounded, source-only tool views for the E5-R arm."""
from collections import Counter
from functools import lru_cache
import hashlib
from pathlib import Path
import re

from java_vuln_research.work1_agent.dag_retrieval import test_source
from research.next_stage.evidence_retrieval import RULE_VERSION, digest
from .agent import ExpansionTools
from .tool_contract import (
    PAGE_DEFAULT, PAGE_MAX, QUERY_MAX, SOURCE_LINES,
    TOOL_CONTRACTS, invalid_arguments, validate_tool_arguments,
)


CALLS = {'CODEQL_CALL', 'CODEQL_DIRECT_CALL', 'CODEQL_VIRTUAL_DISPATCH'}
RELATIONS = {
    'inspect_callers': (CALLS, 'backward'),
    'inspect_callees': (CALLS, 'forward'),
    'inspect_dispatch': ({'CODEQL_VIRTUAL_DISPATCH'}, 'forward'),
    'inspect_field_relations': ({'CODEQL_FIELD_STATE'}, 'forward'),
    'inspect_consumers': ({'CODEQL_LOCAL_FLOW', 'CODEQL_FIELD_STATE'}, 'forward'),
    'inspect_local_dataflow': ({'CODEQL_LOCAL_FLOW'}, 'forward'),
}
TEMPLATES = {'.ftl', '.ftlh', '.jsp', '.jspx', '.html', '.jelly', '.vm', '.mustache', '.hbs'}
ANNOTATIONS = re.compile(
    r'@(?:[\w$]+\.)*(?:RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|'
    r'PatchMapping|Path|GET|POST|PUT|DELETE|WebServlet|Component|Controller|RestController|Bean)\b'
)
TOOL_GUIDE = TOOL_CONTRACTS


def _page(items, key, offset=0, limit=PAGE_DEFAULT):
    if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= PAGE_MAX:
        raise ValueError(f'Use a nonnegative offset and a limit between 1 and {PAGE_MAX}')
    return {'status': 'supported' if items[offset:offset+limit] else 'unknown',
            key: items[offset:offset+limit], 'total': len(items), 'offset': offset,
            'next_offset': offset+limit if offset+limit < len(items) else None}


def _scope(scope):
    if not isinstance(scope, str):
        raise ValueError('Scope must be a repository-relative directory')
    path = Path(scope)
    if path.is_absolute() or path.drive or '..' in path.parts or '\\' in scope:
        raise ValueError('Use a repository-relative POSIX directory')
    return '' if scope in ('', '.') else path.as_posix().rstrip('/') + '/'


class Explorer(ExpansionTools):
    """Keep the historical tools intact and expose a separate E5-R view."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.source = self.source.resolve()
        self.methods = {key: m for key, m in self.symbols.methods.items()
                        if not test_source(m.repository_relative_path)}
        self.resources = []
        for path in self.source.rglob('*'):
            rel = path.relative_to(self.source)
            if (path.suffix.lower() in TEMPLATES | {'.xml', '.properties', '.yaml', '.yml'}
                    and path.is_file() and path.resolve().is_relative_to(self.source)
                    and not test_source(rel.as_posix())
                    and not any(part.startswith('.') or part in {'target', 'build', 'test', 'tests'}
                                for part in rel.parts)):
                self.resources.append(rel.as_posix())
        self.resources.sort()
        self._matches = lru_cache(maxsize=128)(self._matches)
        self._source_lines = lru_cache(maxsize=128)(self._source_lines)

    def _source_lines(self, file):
        path = (self.source/file).resolve()
        if not path.is_relative_to(self.source):
            raise ValueError('Source window outside snapshot')
        return path.read_text(encoding='utf-8').splitlines()

    def _owners(self, file, line, column):
        if file not in self.symbols.by_file or min(line, column) < 1:
            return []
        lines = self._source_lines(file)
        if line > len(lines):
            return []
        # CodeQL exports UTF-16 columns. Tree-sitter uses UTF-8 byte offsets.
        units = lines[line-1].encode('utf-16-le')
        if (column-1)*2 > len(units):
            return []
        try:
            prefix = units[:(column-1)*2].decode('utf-16-le')
        except UnicodeDecodeError:
            return []
        return self.symbols.at(file, line, len(prefix.encode('utf-8'))+1)

    def inventory(self, scope='', offset=0, limit=PAGE_DEFAULT):
        prefix = _scope(scope)
        scoped = [m for m in self.methods.values() if m.repository_relative_path.startswith(prefix)]
        files = {m.repository_relative_path for m in scoped}
        namespaces = sorted({m.enclosing_type.rpartition('.')[0] for m in scoped if '.' in m.enclosing_type})
        counts = Counter('/'.join(Path(file[len(prefix):]).parts[:-1][:3]) for file in files)
        resources = [f for f in self.resources if f.startswith(prefix)]
        page = _page([{'directory': (prefix+folder).rstrip('/') or '.', 'java_files': n}
                      for folder, n in sorted(counts.items(), key=lambda row: (-row[1], row[0]))],
                     'directories', offset, limit)
        return {**page, 'indexed_java_files': len(files), 'resource_files': len(resources),
                'template_files': sum(Path(f).suffix.lower() in TEMPLATES for f in resources),
                'namespace_preview': namespaces[:8], 'namespace_total': len(namespaces),
                'scope': prefix or '.', 'search_scope': 'All indexed production Java, independent of A1 ranking'}

    def _search(self, query, scope='', offset=0, limit=PAGE_DEFAULT):
        if not isinstance(query, str) or not 1 <= len(query.strip()) <= QUERY_MAX:
            raise ValueError('Use a bounded nonempty symbol query')
        prefix = _scope(scope)
        needle = query.strip().casefold()
        exact = {m.entity_id for m in self.symbols.resolve(query)}
        matches = [m for m in self.methods.values() if m.repository_relative_path.startswith(prefix)
                   and (m.entity_id in exact or needle in m.qualified_name.casefold()
                        or needle in m.signature.casefold())]
        matches.sort(key=lambda m: (m.entity_id not in exact, m.qualified_name,
                                    m.repository_relative_path, m.start_line, m.entity_id))
        return _page([self.symbols.describe(m) for m in matches], 'candidates', offset, limit)

    def _inspect(self, method_id, start_line=None, end_line=None):
        method = self._method(method_id)
        first = method.start_line if start_line is None else start_line
        if type(first) is not int or (end_line is not None and type(end_line) is not int):
            raise ValueError('Integer coordinates required')
        last = min(first+SOURCE_LINES-1, method.end_line) if end_line is None else end_line
        if last-first >= SOURCE_LINES:
            raise ValueError('Read at most 40 lines at a time')
        if not (self.source/method.repository_relative_path).resolve().is_relative_to(self.source):
            raise ValueError('Source window outside snapshot')
        result = self.inspect(method_id, first, last)
        if len(result['evidence']['source'].encode('utf-8')) > 12_000:
            self.proofs.pop(result['evidence']['evidence_id'], None)
            return {'status': 'unknown', 'reason': 'Source window exceeds byte limit',
                    'callable': result['callable'], 'suggestion': 'Request a narrower range'}
        result['next_start_line'] = last+1 if last < method.end_line else None
        return result

    def _matches(self, method_id, name, direction, coordinate):
        method = self._method(method_id)
        kinds, _ = RELATIONS[name]
        output = {}
        ambiguous = 0
        for kind, source, target, detail in self.rows:
            here, there = (source, target) if direction == 'forward' else (target, source)
            if (kind not in kinds or here[0] != method.repository_relative_path
                    or not method.start_line <= here[1] <= method.end_line
                    or (coordinate is not None and here[1:] != coordinate)):
                continue
            owners = self._owners(*here)
            if len(owners) != 1 or owners[0].entity_id != method_id:
                ambiguous += len(owners) != 1
                continue
            targets = [m for m in self._owners(*there) if m.entity_id in self.methods]
            other = self.symbols.describe(targets[0]) if len(targets) == 1 else None
            key = (kind, source, target, detail)
            output[key] = {'kind': kind, 'source': list(source), 'target': list(target), 'other_callable': other,
                           'detail': detail[:240], 'detail_truncated': len(detail) > 240,
                           'evidence_id': 'expand-edge-'+digest([self.graph_hash, key])[:24]}
        return [output[key] for key in sorted(output)], ambiguous

    def _relations(self, name, method_id, direction=None, slot=None, offset=0, limit=PAGE_DEFAULT):
        method = self._method(method_id)
        _, default = RELATIONS[name]
        direction = default if direction is None else direction
        if direction not in {'forward', 'backward'} or name in {'inspect_callers', 'inspect_callees'} and direction != default:
            raise ValueError('Invalid direction for this tool')
        coordinate = None
        if name in {'inspect_consumers', 'inspect_local_dataflow'}:
            if (not isinstance(slot, dict) or set(slot) != {'kind', 'line', 'column'}
                    or slot['kind'] not in {'parameter', 'return', 'field', 'local'}
                    or any(type(slot[k]) is not int or slot[k] < 1 for k in ('line', 'column'))):
                return {'status': 'unknown', 'reason': 'An exact value slot needs kind, line and column'}
            coordinate = (slot['line'], slot['column'])
            owners = self._owners(method.repository_relative_path, *coordinate)
            if len(owners) != 1 or owners[0].entity_id != method_id:
                return {'status': 'unknown', 'reason': 'Value coordinate has no unique owner in this method'}
        elif slot is not None:
            raise ValueError('This tool does not accept a value slot')
        def retrieve():
            rows, ambiguous = self._matches(method_id, name, direction, coordinate)
            page = _page(rows, 'relations', offset, limit)
            anchored = []
            for edge in page['relations']:
                previews = []
                for file, line, column in (edge['source'], edge['target']):
                    path = (self.source/file).resolve()
                    if path.is_relative_to(self.source) and path.is_file() and not test_source(file):
                        lines = self._source_lines(file)
                        if 1 <= line <= len(lines):
                            previews.append({'file': file, 'line': line, 'column': column,
                                             'source_preview': lines[line-1][:240],
                                             'preview_truncated': len(lines[line-1]) > 240})
                anchored.append({**edge, 'anchors': previews})
            page['relations'] = anchored
            return {**page, 'ambiguous_origin_rows': ambiguous, 'graph_sha256': self.graph_hash,
                    'column_encoding': 'utf16',
                    'direction': direction, 'slot': slot,
                    'unresolved': 'Static edges do not prove receiver identity, actual binding, or end-to-end value continuity.'}
        if coordinate is None:
            return retrieve()
        key = {'source_sha256': self.source_hash, 'dependencies': self.dependencies,
               'method_id': method_id, 'slot': slot,
               'context': {'graph_sha256': self.graph_hash, 'direction': direction,
                           'offset': offset, 'limit': limit},
               'query_type': name, 'rule_version': RULE_VERSION+'-e5r-01'}
        return self.cache.fetch(key, retrieve)

    def _binding(self, method_id, name, query=None, scope='', resource=None, start_line=None,
                 end_line=None, offset=0, limit=PAGE_DEFAULT):
        method = self._method(method_id)
        template = name == 'inspect_template_binding'
        prefix = _scope(scope)
        eligible = [f for f in self.resources if f.startswith(prefix)
                    and (Path(f).suffix.lower() in TEMPLATES) == template]
        if resource is not None:
            if not template or resource not in eligible or query is not None:
                raise ValueError('Use an eligible template path and an exact window')
            lines = self._source_lines(resource)
            if (type(start_line) is not int or type(end_line) is not int
                    or not 1 <= start_line <= end_line <= len(lines) or end_line-start_line >= SOURCE_LINES):
                raise ValueError('Use an exact template window of up to 40 lines')
            raw = (self.source/resource).read_bytes()
            proof = {'file': resource, 'start_line': start_line, 'end_line': end_line,
                     'source_sha256': hashlib.sha256(raw).hexdigest(),
                     'source': '\n'.join(lines[start_line-1:end_line])}
            if len(proof['source'].encode('utf-8')) > 12_000:
                return {'status': 'unknown', 'reason': 'Source window exceeds byte limit'}
            return {'status': 'supported', 'binding_status': 'unknown',
                    'evidence': {**proof, 'evidence_id': 'expand-resource-'+digest(proof)[:24]}}
        if start_line is not None or end_line is not None:
            raise ValueError('Resource path is required for a source window')
        result = {'binding_status': 'unknown', 'eligible_resources': len(eligible),
                  'unresolved': 'Literal references and annotations require an actual registration or model-value link.'}
        annotations = ' '.join(method.provenance.get('annotations', []))
        if not template and ANNOTATIONS.search(annotations):
            result['declaration'] = self._inspect(method_id, end_line=min(method.end_line, method.start_line+5))
        if query is None:
            result.update(_page([{'file': f} for f in eligible], 'resources', offset, limit))
            return result
        if not isinstance(query, str) or not 1 <= len(query.strip()) <= QUERY_MAX:
            raise ValueError('Use a nonempty literal of at most 160 characters')
        hits, skipped, scanned_bytes = [], 0, 0
        for file in eligible:
            size = (self.source/file).stat().st_size
            if size > 256_000 or scanned_bytes+size > 8_000_000:
                skipped += 1
                continue
            scanned_bytes += size
            try:
                lines = self._source_lines(file)
            except UnicodeDecodeError:
                skipped += 1
                continue
            file_hash = hashlib.sha256((self.source/file).read_bytes()).hexdigest()
            for number, line in enumerate(lines, 1):
                index = line.find(query)
                if index != -1:
                    hits.append({'file': file, 'line': number, 'column': index+1,
                                 'source_preview': line[max(0, index-32):index+len(query)+48],
                                 'line_length': len(line), 'source_sha256': file_hash,
                                 'evidence_id': 'expand-ref-'+digest([file, number, index, file_hash])[:24]})
        return {**result, **_page(hits, 'references', offset, limit), 'skipped_resources': skipped}

    def _dependency(self, **arguments):
        if self.contract_recovery is None:
            return {'status': 'unknown', 'reason': 'No pinned dependency artifact is configured'}
        if 'evidence_id' not in arguments:
            from research.next_stage.automatic_contract.resolver import DependencyResolver
            coordinate = arguments.pop('coordinate')
            declared = [d for d in DependencyResolver(self.source).declarations()
                        if d.get('coordinate') == coordinate and d.get('version_status') == 'EXACT_DECLARATION']
            if len(declared) != 1:
                self._charge_tool()
                return {'status': 'unknown', 'reason': 'Exact unambiguous project dependency declaration required'}
            arguments['dependency'] = declared[0]
        return super().dispatch('inspect_dependency_contract', arguments)

    def validate_arguments(self, name, arguments):
        error = validate_tool_arguments(name, arguments)
        if error:
            return error
        method_id = arguments.get('method_id')
        if method_id is not None and method_id not in self.methods:
            return invalid_arguments(name, '/arguments/method_id',
                                     'Use a known production method ID returned by search_symbol.', 'indexed_method')
        if name == 'inspect_method':
            method = self.methods[method_id]
            first = arguments.get('start_line', method.start_line)
            last = arguments.get('end_line', min(first+SOURCE_LINES-1, method.end_line))
            if not method.start_line <= first <= last <= method.end_line or last-first >= SOURCE_LINES:
                return invalid_arguments(name, '/arguments/end_line',
                                         'Window must stay inside this method and contain 1–40 lines.', 'method_bounds')
        if name in {'inspect_consumers', 'inspect_local_dataflow'}:
            slot = arguments['slot']
            owners = self._owners(self.methods[method_id].repository_relative_path, slot['line'], slot['column'])
            if len(owners) != 1 or owners[0].entity_id != method_id:
                return invalid_arguments(name, '/arguments/slot',
                                         'Value coordinate must belong uniquely to this method.', 'slot_bounds')
        if name == 'inspect_template_binding' and 'resource' in arguments:
            resource = arguments['resource']
            if (resource not in self.resources or Path(resource).suffix.lower() not in TEMPLATES
                    or not resource.startswith(_scope(arguments.get('scope', '')))):
                return invalid_arguments(name, '/arguments/resource',
                                         'Use a template listed in this source and scope.', 'indexed_resource')
            if arguments['end_line'] > len(self._source_lines(resource)):
                return invalid_arguments(name, '/arguments/end_line', 'Window exceeds the template.', 'resource_bounds')
        if name == 'inspect_dependency_contract' and 'evidence_id' in arguments and self.contract_recovery is not None:
            package = self.contract_packages.get(arguments['evidence_id'])
            if package is None:
                return invalid_arguments(name, '/arguments/evidence_id',
                                         'Use dependency evidence retrieved in this project.', 'retrieved_contract')
            anchor = next((e for e in package['evidence'] if e['entry'] == arguments['entry']), None)
            if anchor is None:
                return invalid_arguments(name, '/arguments/entry', 'Use a returned dependency entry.', 'contract_entry')
            import zipfile
            with zipfile.ZipFile(anchor['archive']) as archive:
                raw = archive.read(anchor['entry'])
            if (hashlib.sha256(raw).hexdigest() == anchor['source_hash']
                    and arguments['end_line'] > len(raw.splitlines())):
                return invalid_arguments(name, '/arguments/end_line', 'Window exceeds the pinned source.', 'dependency_bounds')
        return None

    def _charge_tool(self):
        if self.shared_runner is not None:
            from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
            if self.shared_runner.tool_calls >= self.shared_runner.tool_limit:
                raise BudgetExceeded('Shared A1 tool budget exhausted')
            self.shared_runner.tool_calls += 1

    def dispatch(self, name, arguments):
        error = self.validate_arguments(name, arguments)
        if error:
            return error
        if name == 'inspect_dependency_contract' and self.contract_recovery is not None:
            if self.shared_runner is not None and self.shared_runner.tool_calls >= self.shared_runner.tool_limit:
                from java_vuln_research.work1_agent.experiment_policy import BudgetExceeded
                raise BudgetExceeded('Shared A1 tool budget exhausted')
            return self._dependency(**arguments)
        self._charge_tool()
        if name in RELATIONS:
            return self._relations(name, **arguments)
        if name == 'inspect_dependency_contract':
            return self._dependency(**arguments)
        if name in {'inspect_framework_bindings', 'inspect_template_binding'}:
            return self._binding(name=name, **arguments)
        return {'project_inventory': self.inventory, 'search_symbol': self._search,
                'inspect_method': self._inspect}[name](**arguments)
