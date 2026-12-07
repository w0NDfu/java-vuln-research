"""Offline accounting of sealed A1 inputs. No provider or scorer imports."""
from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict, deque
import hashlib
import json
from pathlib import Path


def load(path):
    return json.loads(path.read_bytes())


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def windows(value):
    """Only actual source text counts; inventory/catalog metadata does not."""
    if isinstance(value, dict):
        if (isinstance(value.get('source'), str) and value['source'].strip()
                and isinstance(value.get('file'), str) and type(value.get('start_line')) is int
                and type(value.get('end_line')) is int):
            yield {k: value.get(k) for k in ('file', 'start_line', 'end_line', 'method_id', 'evidence_id')} | {
                'kind': 'source_window', 'source_sha256': hashlib.sha256(value['source'].encode()).hexdigest()}
        location = value.get('location')
        if isinstance(value.get('snippet'), str) and value['snippet'].strip() and isinstance(location, dict):
            file, line = location.get('repository_relative_path'), location.get('line')
            if isinstance(file, str) and type(line) is int:
                # Search snippets are fragments of a single line, not complete method bodies.
                yield dict(file=file, start_line=line, end_line=line, kind='search_fragment',
                           source_sha256=hashlib.sha256(value['snippet'].encode()).hexdigest())
        for child in value.values():
            yield from windows(child)
    elif isinstance(value, list):
        for child in value:
            yield from windows(child)


def audit(bundle, output):
    if (output / 'SHA256SUMS').exists():
        raise ValueError('Refusing to overwrite a sealed audit.')
    output.mkdir(parents=True, exist_ok=True)
    trace = rows(bundle / 'a1/trace.jsonl')
    journal = rows(bundle / 'a1/requests.jsonl')
    reconstruction = load(bundle / 'reconstruction.json')
    assert reconstruction['trace_equal'] and reconstruction['checkpoint_equal']
    assert reconstruction['frozen_trace_sha256'] == hashlib.sha256((bundle / 'a1/trace.jsonl').read_bytes()).hexdigest()
    full = load(bundle / 'a1/static-candidates.json')['rows']
    inventory = load(bundle / 'a1/discovery-inventory.json')
    checkpoint = load(bundle / 'a1/checkpoint.json')
    methods = reconstruction['ast_methods']
    aliases = reconstruction['aliases']
    by_span = defaultdict(set)
    for i, row in methods.items():
        by_span[row['file'], row['start_line'], row['end_line']].add(i)
    entries = {}
    ids = {}
    for row in full:
        i = row['method_id']
        candidates = by_span[row['file'], row['start_line'], row['end_line']]
        canonical = aliases.get(i, next(iter(candidates)) if len(candidates) == 1 else i)
        ids[i] = canonical
        if canonical not in entries:
            entries[canonical] = {'canonical_id': canonical, 'declaration': methods.get(canonical, row),
                'indexed_ids': [], 'discovery_visible': False, 'enqueued': [], 'scheduled': [],
                'pending_at_stop': [], 'tool_source_returns': [], 'source_in_requests': [],
                'fragment_in_requests': [], 'observable_uses': [], 'tool_results': []}
        entries[canonical]['indexed_ids'].append(i)
    for i in entries:
        ids[i] = i
    for row in inventory['methods']:
        entries[ids[row['method_id']]]['discovery_visible'] = True
    for event in reconstruction['events']:
        i = ids.get(event['lead']['method_id'])
        if i and event['event'] == 'scheduled':
            entries[i]['scheduled'].append(event)
        elif i and event.get('inserted'):
            entries[i]['enqueued'].append(event)
    for lead in checkpoint['queued']:
        entries[ids[lead['method_id']]]['pending_at_stop'].append(lead)
    evidence = {}
    for line, row in enumerate(trace, 1):
        if row['event'] == 'source_read':
            evidence[row['evidence_id']] = row
            entries[ids[row['method_id']]]['tool_source_returns'].append({
                'trace_line': line, **{k: row[k] for k in ('evidence_id', 'file', 'start_line', 'end_line')}})
    prompts = next(ast.literal_eval(n.value) for n in ast.parse((bundle / 'frozen/benchmark.py').read_text(encoding='utf-8')).body
                   if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'PROMPTS' for t in n.targets))
    starts = defaultdict(deque)
    responses = defaultdict(deque)
    for row in journal:
        (starts if row['event'] == 'request_started' else responses)[row['request_key']].append(row)
    requests, denied = [], []
    for line, event in enumerate(trace, 1):
        if event['event'] != 'model_input':
            continue
        context, role = event['context'], event['role']
        key = hashlib.sha256(json.dumps(dict(context=context, system=prompts[role], model='gpt-6.1-sol',
            endpoint='https://api.openlux.ai/v1/chat/completions', output_limit=4096),
            ensure_ascii=False, sort_keys=True).encode()).hexdigest()
        if not starts[key]:
            denied.append(dict(trace_line=line, role=role, request_key=key, reason='NO_REQUEST_STARTED_RECEIPT'))
            continue
        start, response = starts[key].popleft(), responses[key].popleft()
        number = len(requests) + 1
        # Deduplicate physical occurrences of the same proof in nested input fields.
        unique = {json.dumps(w, sort_keys=True): w for w in windows(context)}
        full_methods, fragments, proof_ids = set(), set(), set()
        for window in unique.values():
            candidates = [ids.get(window.get('method_id'))] if window.get('method_id') else [
                i for i, e in entries.items() if e['declaration']['file'] == window['file']
                and e['declaration']['start_line'] <= window['start_line'] <= e['declaration']['end_line']]
            if window.get('evidence_id'):
                proof_ids.add(window['evidence_id'])
            for i in candidates:
                if i not in entries:
                    continue
                record = {'request': number, 'trace_line': line, **window}
                if window['kind'] == 'source_window':
                    entries[i]['source_in_requests'].append(record)
                    full_methods.add(i)
                else:
                    entries[i]['fragment_in_requests'].append(record)
                    fragments.add(i)
        value = json.loads(response['content'])
        uses = []
        for draft in value.get('candidates', []):
            for step in draft.get('steps', []):
                proof = evidence.get(step.get('evidence_id'))
                if proof is None:
                    continue
                # Explicit output citation is observable use, not semantic confirmation.
                i = ids[proof['method_id']]
                use = {'request': number, 'kind': 'candidate_step_citation', 'evidence_id': proof['evidence_id'],
                       'line': step.get('line'), 'expression': step.get('expression'),
                       'was_in_this_request': proof['evidence_id'] in proof_ids}
                entries[i]['observable_uses'].append(use)
                uses.append({'canonical_id': i, **use})
        requests.append({'request': number, 'trace_line': line, 'request_key': key, 'role': role,
            'usage': response['usage'], 'reserved_tokens': start['reserved_tokens'],
            'charged_tokens': response['charged_tokens'], 'unique_source_methods': sorted(full_methods),
            'unique_fragment_methods': sorted(fragments), 'windows': list(unique.values()),
            'observable_uses': uses, 'note': 'Usage belongs to the whole request; not allocated once per method.'})
    assert not any(starts.values()) and not any(responses.values())
    for entry in entries.values():
        entry['observable_use_status'] = 'EXPLICIT_CANDIDATE_CITATION' if entry['observable_uses'] else (
            'NOT_OBSERVED' if entry['source_in_requests'] or entry['fragment_in_requests'] else 'NOT_EXPOSED')
        decl = entry['declaration']
        entry['full_declaration_sent'] = any(w['start_line'] <= decl['start_line'] and w['end_line'] >= decl['end_line']
                                              for w in entry['source_in_requests'])
    tool_events = load(bundle / 'tool-events.json')
    assert sum(t['tool_delta'] for t in tool_events) == load(bundle / 'a1/run.json')['tool_calls']
    for tool_number, tool in enumerate(tool_events, 1):
        for window in {json.dumps(w, sort_keys=True): w for w in windows(tool.get('result'))}.values():
            candidates = [ids.get(window.get('method_id'))] if window.get('method_id') else [
                i for i, entry in entries.items() if entry['declaration']['file'] == window['file']
                and entry['declaration']['start_line'] <= window['start_line'] <= entry['declaration']['end_line']]
            for i in candidates:
                if i in entries:
                    subsequent = [w['request'] for w in entries[i]['source_in_requests'] + entries[i]['fragment_in_requests']
                                  if w['request'] > tool['after_request'] and w['source_sha256'] == window['source_sha256']]
                    entries[i]['tool_results'].append({'tool_record': tool_number, 'after_request': tool['after_request'],
                        **window, 'first_subsequent_source_request': min(subsequent, default=None)})
    summary = {'new_model_requests': 0, 'trace_equal': True, 'checkpoint_equal': True,
        'indexed_rows': len(full), 'canonical_entries': len(entries), 'discovery_visible_rows': inventory['visible_methods'],
        'canonical_discovery_visible': sum(e['discovery_visible'] for e in entries.values()),
        'enqueued_canonical': sum(bool(e['enqueued']) for e in entries.values()),
        'scheduled_canonical': sum(bool(e['scheduled']) for e in entries.values()),
        'pending_canonical': sum(bool(e['pending_at_stop']) for e in entries.values()),
        'source_tool_events': len(evidence), 'canonical_tool_read': sum(bool(e['tool_source_returns']) for e in entries.values()),
        'canonical_source_sent': sum(bool(e['source_in_requests']) for e in entries.values()),
        'canonical_fragment_sent': sum(bool(e['fragment_in_requests']) for e in entries.values()),
        'full_declaration_sent': sum(e['full_declaration_sent'] for e in entries.values()),
        'explicitly_cited_canonical': sum(bool(e['observable_uses']) for e in entries.values()),
        'actual_requests': len(requests), 'reported_tokens': sum(r['usage']['total_tokens'] for r in requests),
        'admission_denied_inputs': denied, 'total_tool_calls': load(bundle / 'a1/run.json')['tool_calls'],
        'coverage_definition': 'Indexed production callables, not a claim that every method is an external entry.',
        'use_definition': 'Explicit evidence-ID candidate step citations only. No absence-of-citation inference of non-use.',
        'all_entry_records': 'entries.json', 'per_request_records': 'requests.json'}
    summary['tool_charge_replay_equal'] = True
    summary['tool_records'] = len(tool_events)
    failures = []
    for line, event in enumerate(trace, 1):
        if event['event'] == 'retrieval_failed':
            chosen = event['result'].get('selected_method', {})
            i = ids.get(chosen.get('method_id'))
            sent = entries[i]['source_in_requests'] if i in entries else []
            failures.append({'trace_line': line, 'request': event['request'], 'result': event['result'],
                'canonical_id': i, 'first_source_request': min((w['request'] for w in sent), default=None),
                'first_source_trace_line': min((w['trace_line'] for w in sent), default=None),
                'source_previously_sent': any(w['trace_line'] < line for w in sent)})
    for name, data in [('summary.json', summary), ('entries.json', list(entries.values())),
                       ('requests.json', requests), ('read-failures.json', failures)]:
        (output / name).write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return summary


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.bundle, args.output), indent=2))
