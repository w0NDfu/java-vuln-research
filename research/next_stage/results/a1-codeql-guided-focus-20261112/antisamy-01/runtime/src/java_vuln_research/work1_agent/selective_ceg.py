"""On-demand CodeQL evidence over an unchanged FastTrack A1 lifecycle."""
from copy import deepcopy
import json

from .a1_ceg import INSTRUCTIONS
from .candidate_capacity import bounded_archive_context
from .codeql_evidence import sha, verify_fact_refs
from .proposal.model import canonical_json


CATALOG_PAGE_SIZE = 12
CEG_TOKEN_LIMIT = 30_000
SELECTIVE_INSTRUCTIONS = (
    INSTRUCTIONS + ' The codeql_catalog is a paginated index, not vulnerability risk. '
    'Use existing requests with exactly one of these forms: '
    '{"action":"codeql_catalog","cursor":12}, '
    '{"action":"codeql_fact","fact_id":"listed ID"}, '
    '{"action":"codeql_path","path_id":"listed ID"}, or '
    '{"action":"codeql_record","artifact_sha256":"listed hash","origin":{...exact listed origin...}}. '
    'Only current-focus listed identities are eligible. Full facts appear in codeql_facts on the next turn. '
    'Request only facts needed for your current hypothesis. A Native path is indivisible. '
    'Unrequested facts are not expanded. Existing source requests, candidates and finish behavior remain available.'
)


def token_estimate(policy, context, encoding):
    body = policy.request_body(context)
    material = json.dumps(body['messages'], ensure_ascii=False, separators=(',', ':'))
    count = (len(encoding.encode(material, disallowed_special=())) if encoding is not None
             else len(material.encode('utf-8')))
    reserve = count + max(512, count // 5) + policy.max_output_tokens
    return count, reserve, body


def ceg_input_tokens(context, encoding):
    keys = ('codeql_catalog', 'codeql_catalog_pages', 'codeql_facts', 'codeql_fact_instructions',
            'codeql_source_visibility')
    original = json.dumps(context, ensure_ascii=False)
    plain = json.dumps({k: v for k, v in context.items() if k not in keys}, ensure_ascii=False)
    if encoding is None:
        return max(0, len(original.encode()) - len(plain.encode()))
    return max(0, len(encoding.encode(original, disallowed_special=()))
               - len(encoding.encode(plain, disallowed_special=())))


class SelectiveCEG:
    """Expose a compact directory and serve exact frozen records on explicit requests."""

    def __init__(self, runner, provider, journal, admit):
        self.runner, self.provider, self.journal, self.admit = runner, provider, journal, admit
        self.focus = None
        self.available, self.delivered, self.pages = {}, {}, {}
        self.last_context = None
        self.exploration_closed = False
        self.ceg_closed = False
        self.stats = {'catalog_queries': 0, 'fact_requests': 0, 'path_requests': 0, 'record_requests': 0,
                      'returned_full_facts': 0, 'returned_native_paths': 0, 'duplicate_requests': 0,
                      'rejected_requests': 0, 'raw_proposals': 0, 'accepted_proposals': 0,
                      'duplicate_candidates': 0, 'source_requests_after_facts': 0}
        self.refs = []

    def event(self, name, **data):
        self.journal.append({'event': name, **data})
        self.runner.event(name, **data)

    def catalog(self, cursor=0):
        records = list(self.available.values())
        entries = []
        for fact in records[cursor:cursor + CATALOG_PAGE_SIZE]:
            entries.append({'fact_id': fact['fact_id'], 'type': fact['type'],
                            'ends': [[fact[k]['file'], fact[k]['line'], fact[k]['column']] for k in ('from', 'to')],
                            'origin': fact['origin'], 'artifact_sha256': fact['artifact']['sha256'],
                            **({'path_id': fact['fact_id'], 'path_points': len(fact['path_points'])}
                               if fact['type'] == 'NATIVE_TAINT_PATH' else {})})
        kinds = {kind: 0 for kind in ('NATIVE_TAINT_PATH', 'CODEQL_DIRECT_CALL', 'CODEQL_CALL',
                                      'CODEQL_VIRTUAL_DISPATCH', 'CODEQL_LOCAL_FLOW',
                                      'CODEQL_FIELD_STATE', 'CODEQL_CFG')}
        for fact in records:
            kinds[fact['type']] = kinds.get(fact['type'], 0) + 1
        return {'focus_method_id': self.focus, 'total': len(records), 'counts_by_type': kinds,
                'entries': entries, 'cursor': cursor,
                'next_cursor': cursor + len(entries) if cursor + len(entries) < len(records) else None,
                'page_size': CATALOG_PAGE_SIZE, 'catalog_is_index_only': True}

    def augment(self, context):
        result = bounded_archive_context(context, len(self.runner.candidates))
        if self.ceg_closed:
            return {**result, 'feedback': [*result.get('feedback', []), {'codeql_status': 'CEG_SUBBUDGET_EXHAUSTED'}]}
        visibility = {}
        source = context['source_evidence']
        for identity, fact in self.delivered.items():
            points = fact.get('path_points', [fact['from'], fact['to']])
            visibility[identity] = [
                {'file': point['file'], 'line': point['line'],
                 'source_visible': any(p['file'] == point['file'] and p['start_line'] <= point['line'] <= p['end_line']
                                       for p in source)}
                for point in points]
        return {**result, 'codeql_catalog': self.catalog(), 'codeql_catalog_pages': list(self.pages.values()),
                'codeql_facts': list(self.delivered.values()), 'codeql_fact_instructions': SELECTIVE_INSTRUCTIONS,
                'codeql_source_visibility': visibility}

    def can_supply(self, delivered, pages):
        old_d, old_p = self.delivered, self.pages
        self.delivered, self.pages = delivered, pages
        try:
            return self.admit(self.augment(self.last_context), reserve_verification=True, dry_run=True)
        finally:
            self.delivered, self.pages = old_d, old_p

    def install(self):
        runner = self.runner
        original_ask, original_request, original_candidate = runner.ask, runner.request, runner.candidate

        def ask(role, context):
            if role != 'reasoning':
                return original_ask(role, context)
            if self.exploration_closed:
                return {}
            focus = context['focus']['method_id']
            facts, stats = self.provider.pack(focus, context['source_evidence'], runner.methods)
            if focus != self.focus:
                self.focus, self.delivered, self.pages = focus, {}, {}
            self.available = {f['fact_id']: f for f in facts}
            self.last_context = deepcopy(context)
            body = self.augment(context)
            self.event('selective_catalog', focus=focus, available=stats['eligible'],
                       index_bytes=len(canonical_json(body.get('codeql_catalog', {})).encode())
                                   if 'codeql_catalog' in body else 0,
                       selected_full_fact_ids=list(self.delivered))
            admitted = self.admit(body, reserve_verification=True, dry_run=True)
            if not admitted and self.admit.last_denial == 'CEG_SUBBUDGET_EXHAUSTED':
                self.ceg_closed = True
                self.delivered, self.pages = {}, {}
                self.event('selective_ceg_closed', reason='CEG_SUBBUDGET_EXHAUSTED')
                body = self.augment(context)
                admitted = self.admit(body, reserve_verification=True, dry_run=True)
            if not admitted:
                self.exploration_closed = True
                self.event('selective_exploration_closed', reason='PROTECT_VERIFICATION_OR_RESOURCE_BUDGET', focus=focus)
                return {}
            return original_ask(role, body)

        def request(action):
            name = action.get('action')
            if name not in {'codeql_catalog', 'codeql_fact', 'codeql_path', 'codeql_record'}:
                if self.exploration_closed:
                    return {'status': 'NOT_ADMITTED', 'reason': 'EXPLORATION_CLOSED_FOR_VERIFICATION'}
                if self.delivered:
                    self.stats['source_requests_after_facts'] += 1
                    self.event('source_request_after_codeql', request=action, fact_ids=list(self.delivered))
                return original_request(action)
            try:
                return serve(action)
            except (ValueError, KeyError, TypeError) as error:
                self.stats['rejected_requests'] += 1
                self.event('codeql_request_rejected', request=action, reason=str(error))
                return {'status': 'INVALID_CODEQL_REQUEST', 'reason': str(error)}

        def serve(action):
            if self.last_context is None:
                raise ValueError('Current-focus source is not exposed.')
            if self.exploration_closed or self.ceg_closed or runner.tool_calls >= runner.tool_limit:
                return {'status': 'NOT_ADMITTED', 'reason': 'TOOL_OR_EXPLORATION_BUDGET'}
            name = action['action']
            if name == 'codeql_catalog':
                if set(action) != {'action', 'cursor'} or type(action['cursor']) is not int:
                    raise ValueError('Use an exact integer catalog cursor.')
                cursor = action['cursor']
                if cursor < 0 or cursor % CATALOG_PAGE_SIZE or cursor >= max(1, len(self.available)):
                    raise ValueError('Catalog cursor is outside the current directory.')
                self.stats['catalog_queries'] += 1
                if cursor == 0 or cursor in self.pages:
                    self.stats['duplicate_requests'] += 1
                    return {'status': 'ALREADY_VISIBLE', 'cursor': cursor}
                pages = {**self.pages, cursor: self.catalog(cursor)}
                if not self.can_supply(self.delivered, pages):
                    self.event('codeql_fact_not_admitted', request=action, reason='CEG_OR_GLOBAL_OR_VERIFICATION_BUDGET')
                    return {'status': 'NOT_ADMITTED', 'reason': 'CEG_OR_GLOBAL_OR_VERIFICATION_BUDGET'}
                runner.tool_calls += 1
                self.pages = pages
                self.event('codeql_catalog_returned', request=action, returned_entries=len(pages[cursor]['entries']))
                return {'status': 'AVAILABLE_NEXT_REASONING', 'cursor': cursor}
            if name in {'codeql_fact', 'codeql_path'}:
                key = 'path_id' if name == 'codeql_path' else 'fact_id'
                if set(action) != {'action', key} or not isinstance(action[key], str):
                    raise ValueError('Supply only the explicit listed fact/path ID.')
                fact = self.available.get(action[key])
                self.stats['path_requests' if name == 'codeql_path' else 'fact_requests'] += 1
                if fact is None or (name == 'codeql_path' and fact['type'] != 'NATIVE_TAINT_PATH'):
                    raise ValueError('Fact/path is outside the current project and focus scope.')
            else:
                if set(action) != {'action', 'artifact_sha256', 'origin'}:
                    raise ValueError('Original record requires artifact_sha256 and exact origin.')
                matches = [f for f in self.available.values()
                           if f['artifact']['sha256'] == action['artifact_sha256']
                           and canonical_json(f['origin']) == canonical_json(action['origin'])]
                self.stats['record_requests'] += 1
                if len(matches) != 1:
                    raise ValueError('Original record is unknown or ambiguous in the current focus.')
                fact = matches[0]
            identity = fact['fact_id']
            if identity in self.delivered:
                self.stats['duplicate_requests'] += 1
                self.event('codeql_duplicate_request', request=action, fact_id=identity)
                return {'status': 'ALREADY_VISIBLE', 'fact_id': identity}
            for path in (self.provider._artifacts['sarif' if fact['type'] == 'NATIVE_TAINT_PATH' else 'csv'],
                         self.provider._native_queries[fact['query']['rule_id']]
                         if fact['type'] == 'NATIVE_TAINT_PATH' else self.provider._graph_query):
                if sha(path['file']) != path['sha256']:
                    raise RuntimeError('Frozen CodeQL artifact or query integrity failure.')
            exposed = {**self.delivered, identity: fact}
            if not self.can_supply(exposed, self.pages):
                self.event('codeql_fact_not_admitted', request=action, fact_id=identity,
                           reason='CEG_OR_GLOBAL_OR_VERIFICATION_BUDGET')
                return {'status': 'NOT_ADMITTED', 'reason': 'CEG_OR_GLOBAL_OR_VERIFICATION_BUDGET', 'fact_id': identity}
            runner.tool_calls += 1
            self.delivered = exposed
            self.stats['returned_full_facts'] += 1
            self.stats['returned_native_paths'] += int(fact['type'] == 'NATIVE_TAINT_PATH')
            self.event('codeql_fact_returned', request=action, fact_id=identity, type=fact['type'],
                       path_points=len(fact.get('path_points', [])), origin=fact['origin'])
            return {'status': 'AVAILABLE_NEXT_REASONING', 'fact_id': identity, 'complete': True}

        def candidate(draft):
            self.stats['raw_proposals'] += 1
            refs = verify_fact_refs(draft.get('fact_refs', []), self.delivered)
            before = set(runner.candidates)
            identity = original_candidate(draft)
            if identity in before:
                self.stats['duplicate_candidates'] += 1
            elif identity is not None:
                self.stats['accepted_proposals'] += 1
            if identity is not None and refs:
                record = {'candidate_path_id': identity, 'fact_refs': refs}
                self.refs.append(record)
                with (runner.output/'codeql-fact-refs.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(canonical_json(record)+'\n')
                self.event('selective_fact_refs_accepted', **record)
            return identity

        runner.ask, runner.request, runner.candidate = ask, request, candidate
