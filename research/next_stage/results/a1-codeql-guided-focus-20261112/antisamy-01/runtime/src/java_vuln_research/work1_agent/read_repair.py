"""Opt-in argument repair. Never infer identity from a requested line window."""
from __future__ import annotations

import re
from .dag_retrieval import test_source


class SafeReadRepair:
    def __init__(self, symbols, aliases=None, entities=None, graph=None):
        self.symbols = symbols
        self.aliases = aliases or {}
        self.entities = entities or {}
        self.graph = graph

    def normalize(self, request):
        original = dict(request)
        audit = {'original_request': original, 'action': dict(request), 'changed': False}
        if request.get('action') != 'inspect_entity':
            return {**audit, 'status': 'PASS_THROUGH'}
        query = request.get('entity_id') or request.get('canonical_callable_id') or request.get('query', '')
        query = self.aliases.get(query, query)
        if query not in self.symbols.methods and str(query).startswith('entity-'):
            explicit = request.get('canonical_callable_id') or request.get('qualified_name')
            if explicit:
                query = self.aliases.get(explicit, explicit)
        # A supplied opaque but invalid ID must not become an unrelated method at a line.
        if query in self.symbols.methods:
            found = [self.symbols.methods[query]]
        elif query in self.entities:
            entity = self.entities[query]
            if entity.kind.value in {'TYPE', 'FILE'}:
                found = [m for m in self.symbols.by_file.get(entity.repository_relative_path, [])
                         if entity.kind.value == 'FILE' or m.enclosing_type == entity.qualified_name]
                # Containers are choices, even if a file happens to have one method.
                return {**audit, 'status': 'AMBIGUOUS', 'candidates': [self.symbols.describe(m) for m in found if not test_source(m.repository_relative_path)],
                        'total_candidates': len(found), 'reason': 'Container ID is not a callable ID; choose an explicit declaration.'}
            elif entity.kind.value == 'METHOD':
                found = [m for m in self.symbols.by_file.get(entity.repository_relative_path, [])
                         if m.qualified_name == entity.qualified_name and m.signature == entity.signature]
            else:
                found = [m for m in self.symbols.at(entity.repository_relative_path, entity.start_line)
                         if entity.end_line <= m.end_line]
        elif isinstance(query, str) and not query.startswith('entity-') and not query.endswith('.java'):
            symbolic = query
            if '(' not in symbolic and request.get('signature'):
                symbolic += '(' + request['signature'].partition('(')[2]
            found = self.symbols.resolve(symbolic, file=request.get('file'))
        else:
            found = []
        found = [m for m in found if not test_source(m.repository_relative_path)]
        for field, value in [('file', request.get('file')), ('type', request.get('receiver_type')),
                             ('signature', request.get('signature'))]:
            if value:
                if field == 'type':
                    allowed = {candidate.entity_id for m in found
                               for candidate in self.symbols.resolve(value + '.' + m.simple_name)}
                    found = [m for m in found if m.entity_id in allowed]
                else:
                    found = [m for m in found if {'file': m.repository_relative_path,
                             'signature': m.signature}[field] == value]
        types = request.get('argument_types')
        arity = request.get('argument_count', len(types) if isinstance(types, list) else None)
        if type(arity) is int:
            found = [m for m in found if len(self._parameters(m.signature)) == arity]
        if isinstance(types, list):
            found = [m for m in found if self._parameters(m.signature) == types]
        site = request.get('call_site')
        if len(found) > 1 and isinstance(site, dict) and self.graph:
            targets = set()
            for edges in self.graph.by_entity.values():
                for edge in edges:
                    origin = edge['from']
                    if edge['kind'] in {'CODEQL_CALL', 'CODEQL_DIRECT_CALL', 'CODEQL_VIRTUAL_DISPATCH'} and (
                        origin.get('file'), origin.get('line'), origin.get('column')) == (
                            site.get('file'), site.get('line'), site.get('column')):
                        target = edge['to']['entity_id']
                        targets.add(self.aliases.get(target, target))
            if targets:
                found = [m for m in found if m.entity_id in targets]
        candidates = [self.symbols.describe(m) for m in found]
        if len(found) != 1:
            if not candidates:
                file = request.get('file') or (query if str(query).endswith('.java') else None)
                short = str(query).partition('(')[0].replace('#', '.').split('.')[-1]
                nearby = [m for m in self.symbols.methods.values() if not test_source(m.repository_relative_path)
                          and ((file and m.repository_relative_path == file) or
                               (not str(query).startswith('entity-') and short == m.simple_name))]
                candidates = [self.symbols.describe(m) for m in nearby[:16]]
            return {**audit, 'status': 'AMBIGUOUS' if found else 'NOT_FOUND',
                    'candidates': candidates, 'total_candidates': len(found),
                    'reason': 'Identity is not uniquely established; suggestions are not bindings.'}
        m = found[0]
        audit['selected_method'] = self.symbols.describe(m)
        start = request.get('start_line')
        end = request.get('end_line')
        first = m.start_line if start is None else start
        last = min(m.end_line, first + 159) if end is None and type(first) is int else end
        if any(type(x) is not int for x in (first, last)) or first > last:
            return {**audit, 'status': 'SAFE_REFUSAL', 'reason': 'Invalid ordered integer range.'}
        lo, hi = max(first, m.start_line), min(last, m.end_line)
        target = request.get('target_line')
        if lo > hi or (target is not None and (type(target) is not int or not lo <= target <= hi)):
            return {**audit, 'status': 'SAFE_REFUSAL', 'reason': 'No overlap or requested target would be lost.'}
        if hi - lo + 1 > 160:
            return {**audit, 'status': 'SAFE_REFUSAL', 'reason': 'Repair would exceed the existing 160-line read limit.'}
        changed = lo != first or hi != last
        if changed:
            lines = (self.symbols.index.repository_root / m.repository_relative_path).read_text().splitlines()[lo-1:hi]
            meaningful = [x for x in lines if x.strip() and not re.fullmatch(r'[\s{};]*', x)
                          and not x.lstrip().startswith(('//', '*', '/*', '@'))]
            if not meaningful:
                return {**audit, 'status': 'SAFE_REFUSAL', 'reason': 'Intersection has no meaningful source statement.'}
        action = {**request, 'entity_id': m.entity_id}
        # Keep omitted bounds and successful legacy IDs byte-for-byte whenever possible.
        if original.get('entity_id') in self.aliases:
            action['entity_id'] = original['entity_id']
        if changed:
            action.update(start_line=lo, end_line=hi)
        return {**audit, 'status': 'REPAIRED' if changed or action != original else 'UNCHANGED',
                'action': action, 'changed': changed or action != original,
                'returned_range': [lo, hi],
                'reason': 'Clipped only to uniquely resolved declaration; removed context is disclosed.' if changed else 'Unique identity and legal bounds.'}

    @staticmethod
    def _parameters(signature):
        body = signature.partition('(')[2].rstrip(')')
        # Do not guess arity for generic/array type syntax with nested commas.
        parts, depth, current = [], 0, ''
        for c in body:
            depth += (c == '<') - (c == '>')
            if c == ',' and depth == 0:
                parts.append(current.strip()); current = ''
            else: current += c
        if current.strip(): parts.append(current.strip())
        return parts
