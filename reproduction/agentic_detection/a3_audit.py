"""Offline A3 collection only. Labels are read by the separate a3_score process."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

from java_vuln_research.work1_agent.evidence_routing import (
    ReadOnlyEvidenceView, SinkSemanticRouter, conservative_dedup, shadow_rank,
)
from java_vuln_research.work1_agent.repository.indexer import build_repository_index
from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols
from java_vuln_research.work1_agent.repository.reader import read_file_range


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(path):
    return json.loads(Path(path).read_text())


def jsonl(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line]


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def verify(manifest, root):
    count = 0
    for line in Path(manifest).read_text().splitlines():
        expected, name = line.split('  ', 1)
        if sha(Path(root) / name) != expected:
            raise ValueError(f'Frozen hash mismatch: {name}')
        count += 1
    return count


def delivered_contexts(trace):
    """A logged input is delivered only when it has its corresponding response."""
    pending = None
    contexts = []
    for i, event in enumerate(trace):
        if event['event'] == 'model_input':
            pending = (i, event)
        elif event['event'] == 'model_response' and pending is not None:
            j, request = pending
            if request['role'] != event['role']:
                raise ValueError('Unpaired model response')
            contexts.append({'trace_index': j, 'response_index': i,
                             'context_sha256': request['context_sha256'],
                             'context': request['context'], 'response': event['content']})
            pending = None
    return contexts


def call_facts(source, symbols, graph):
    """Join by exact start coordinate; reject both QL and AST ambiguity."""
    owners, relations = defaultdict(set), []
    for row in csv.reader(Path(graph).open()):
        if len(row) != 8 or not row[2].isdigit() or not row[3].isdigit():
            continue
        if row[0] == 'CODEQL_CALL_TARGET':
            owners[(row[1], int(row[2]), int(row[3]))].add(row[7])
        if row[0] in {'CODEQL_LOCAL_FLOW', 'CODEQL_FIELD_STATE'}:
            relations.append({'kind': row[0], 'file': row[1], 'line': int(row[2]),
                              'column': int(row[3]), 'target_file': row[4],
                              'target_line': row[5], 'target_column': row[6],
                              'detail': row[7], 'status': 'STATIC_RELATION_ONLY_NOT_END_TO_END_FLOW'})
    calls = []
    for file in sorted(symbols.by_file):
        data = (source / file).read_bytes()
        tree = symbols.parser.parse(data)
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            stack.extend(reversed(node.named_children))
            if node.type not in {'method_invocation', 'object_creation_expression'}:
                continue
            name = node.child_by_field_name('name')
            args = node.child_by_field_name('arguments')
            line, column = node.start_point.row + 1, node.start_point.column + 1
            candidates = symbols.at(file, line)
            calls.append({'file': file, 'line': line, 'column': column,
                          'end_line': node.end_point.row + 1,
                          'name': name.text.decode() if name else '<init>',
                          'expression': node.text.decode(),
                          'arguments': [n.text.decode() for n in args.named_children] if args else [],
                          'method_id': candidates[0].entity_id if len(candidates) == 1 else None,
                          'source_sha256': hashlib.sha256(data).hexdigest(),
                          'resolved_owners': sorted(owners[(file, line, column)])})
    multiplicity = Counter((c['file'], c['line'], c['column']) for c in calls)
    for c in calls:
        c['ast_calls_at_coordinate'] = multiplicity[(c['file'], c['line'], c['column'])]
        if c['ast_calls_at_coordinate'] != 1:
            c['unassigned_codeql_owners'] = c['resolved_owners']
            c['resolved_owners'] = []
            c['resolution_gap'] = 'MULTIPLE_AST_CALLS_AT_CODEQL_START_COORDINATE'
    return calls, relations


def collect(frozen, output):
    if (output / 'collection.json').exists():
        raise ValueError('Collection already frozen; use another independent output.')
    receipts = {'code': verify(frozen / 'code.sha256', frozen),
                'diagnostic': verify(frozen / 'A1/frozen-diagnostic.sha256', frozen / 'A1')}
    # Selection here contains source/static locations, not scoring targets.
    selection = {r['key']: r for r in load(frozen / 'A1/private/selection.json')}
    router = SinkSemanticRouter()
    summary = []
    for key in ['project_1', 'project_fresh_fixed']:
        row = selection[key]
        source = Path(row['source'])
        run = frozen / 'A1/runs' / key / 'attempt-0001'
        outcome = load(run.parent / 'outcome.json')
        graph = Path(outcome['static']['graph'])
        assert sha(graph) == outcome['static']['graph_sha256']
        symbols = JavaSymbols(build_repository_index(source))
        calls, relations = call_facts(source, symbols, graph)
        trace = jsonl(run / 'trace.jsonl')
        contexts = delivered_contexts(trace)
        evidence = jsonl(run / 'source-evidence.jsonl')
        windows, routing, valid = [], [], True
        for proof in evidence:
            read = read_file_range(source, proof['file'], proof['start_line'], proof['end_line'], max_lines=1000)
            # Frozen r12 digest uses canonical JSON of the numbered lines.
            digest = hashlib.sha256(json.dumps(read['lines'], sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()
            valid &= read['text'] == proof['source'] and digest == proof['content_sha256']
            projections = []
            for ctx in contexts:
                c = ctx['context']
                full = any(p['evidence_id'] == proof['evidence_id'] for p in c.get('source_evidence', []))
                catalog = any(p['evidence_id'] == proof['evidence_id'] for p in c.get('evidence_catalog', []))
                if full or catalog:
                    projections.append({'trace_index': ctx['trace_index'], 'context_sha256': ctx['context_sha256'],
                                        'role': c['role'], 'focus': c.get('focus'),
                                        'full_window': full, 'catalog_entry': catalog,
                                        'supported_cwes': c.get('supported_cwes', [])})
            origin = next((p['focus'] for p in projections if p['full_window'] and p['focus']), None)
            relevant = [{**c, 'evidence_ids': [proof['evidence_id']]} for c in calls
                        if c['file'] == proof['file'] and proof['start_line'] <= c['line']
                        and c['end_line'] <= proof['end_line']]
            hypotheses = [router.route(c) for c in relevant]
            routing.extend(hypotheses)
            methods = symbols.at(proof['file'], proof['start_line'])
            windows.append({**proof, 'project_id': key, 'source_sha256': sha(source / proof['file']),
                            'confirmation_status': 'SOURCE_WINDOW_VERIFIED' if valid else 'HASH_MISMATCH',
                            'flow_status': 'NO_AUTOMATIC_FLOW_CONFIRMATION', 'original_branch': origin,
                            'normalized_method_ids': [m.entity_id for m in methods],
                            'method_descriptors': [m.to_dict() for m in methods],
                            'projections': projections, 'actual_calls': relevant,
                            'static_relations': [r for r in relations if r['file'] == proof['file']
                                                 and proof['start_line'] <= r['line'] <= proof['end_line']]})
        assert valid, 'Frozen source window differs from current source.'
        view = ReadOnlyEvidenceView(key, windows)
        assert len(view.records) == len(windows)
        inventory = load(frozen / 'zero/A1' / key / 'static-candidates.json')['rows']
        features = {}
        for item in inventory[:30]:
            methods = [m for m in symbols.at(item['file'], item['start_line'])
                       if m.start_line == item['start_line'] and m.end_line == item['end_line']
                       and m.signature == item['signature']]
            effects = [router.route(c) for c in calls if c['method_id'] == item['method_id']]
            features[item['method_id']] = {
                'resolved_sensitive_calls': sum(bool(x['cwe_hypotheses']) for x in effects),
                # Unproved parameter/field/lifecycle relations deliberately receive no bonus.
                'static_parameter_argument_links': 0, 'verified_field_transfers': 0,
                'verified_lifecycle_transfers': 0, 'known_static_input_sink_links': 0,
                'method_resolvable': int(len(methods) == 1),
                'evidence_complete': int(any(p['file'] == item['file'] and p['start_line'] <= item['start_line']
                                             and p['end_line'] >= item['end_line'] for p in evidence))}
        ranked = shadow_rank(inventory, features)
        candidates = jsonl(run / 'benchmark-candidates.jsonl')
        def sink_resolver(node):
            found = [c for c in calls if c['file'] == node['repository_relative_path']
                     and c['line'] == node['start_line'] and c['expression'] == node['expression']]
            if len(found) != 1 or len(found[0]['resolved_owners']) != 1:
                return None
            c = found[0]
            return [c['file'], c['line'], c['column'], c['resolved_owners'][0], c['name'], c['arguments']]
        retained, mapping = conservative_dedup(candidates, sink_resolver)
        all_drafts, discovery_leads = [], []
        for ctx in contexts:
            try:
                response = json.loads(ctx['response'])
            except json.JSONDecodeError:
                continue
            all_drafts.extend(response.get('candidates', []))
            if ctx['context']['role'] == 'discovery':
                discovery_leads.extend(response.get('leads', []))
        case = output / key
        write(case / 'evidence-index.json', windows)
        write(case / 'sink-hypotheses.json', routing)
        write(case / 'shadow-ranking.json', {'original': inventory[:30], 'shadow': ranked,
                                            'features': features, 'enabled': False,
                                            'policy': 'FIXED_LEXICOGRAPHIC_NO_LABEL_TUNING',
                                            'unsupported_relations_score': 0})
        write(case / 'dedup.json', {'originals': candidates, 'retained': retained, 'mapping': mapping,
                                    'enabled': False, 'merged': len(candidates) - len(retained)})
        write(case / 'context-audit.json', [{'trace_index': x['trace_index'], 'response_index': x['response_index'],
                                            'context_sha256': x['context_sha256'], 'context': x['context'],
                                            'response': x['response']} for x in contexts])
        summary.append({'key': key, 'source_windows': len(windows), 'hashes_verified': valid,
                        'candidate_count': len(candidates), 'dedup_count': len(retained),
                        'draft_cwes': dict(Counter(x.get('cwe') for x in all_drafts)),
                        'discovery_lead_cwes': dict(Counter(x.get('cwe') for x in discovery_leads)),
                        'submitted_cwes': dict(Counter(x.get('cwe') for x in candidates)),
                        'sensitive_effect_counts': dict(Counter(h['cwe'] for r in routing for h in r['cwe_hypotheses'])),
                        'source_hash': row['tree_sha256'], 'graph_sha256': sha(graph),
                        'delivered_model_contexts': len(contexts),
                        'read_failures': sum(x['event'] == 'retrieval_failed' for x in trace),
                        'outcome_usage': outcome['summary']})
    receipts['diagnostic_after'] = verify(frozen / 'A1/frozen-diagnostic.sha256', frozen / 'A1')
    receipts['code_after'] = verify(frozen / 'code.sha256', frozen)
    write(output / 'collection.json', {'baseline': str(frozen), 'receipts': receipts,
                                      'cases': summary, 'new_requests': 0, 'new_tokens': 0,
                                      'online_detector_changed': False, 'labels_loaded': False})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--frozen', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    collect(args.frozen.resolve(), args.output.resolve())


if __name__ == '__main__':
    main()
