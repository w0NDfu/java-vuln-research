"""Seal K's four request bodies and scoped evidence states without a provider."""
from collections import Counter
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zipfile

from prepare_k_e1 import (TRACE_INDEX, TRACE_SHA256, JOURNAL_SHA256, check_context,
                         get_prompts, jsonl, offline_encoder, prepared_body, request_key)


JAVA = 'src/main/java/org/apache/sling/xss/'
DIMENSIONS = ('controllability', 'value_relation', 'execution_effect', 'security_context', 'framework_contract')
MAVEN = 'https://repo.maven.apache.org/maven2/org/owasp/encoder/encoder/1.1.1/'


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(manifest, root):
    lines = manifest.read_text(encoding='utf-8').splitlines()
    for row in lines:
        expected, name = row.split('  ', 1)
        path = (root/name).resolve()
        if not path.is_relative_to(root.resolve()) or sha(path) != expected:
            raise ValueError(f'Freeze mismatch: {name}')
    return len(lines)


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')


def anchor(root, file, start, end, symbol, origin):
    path = root/file
    lines = path.read_text(encoding='utf-8').splitlines()
    if not 1 <= start <= end <= len(lines):
        raise ValueError(f'Invalid evidence range: {file}')
    return {'file': file, 'start_line': start, 'end_line': end, 'symbol': symbol,
            'source': '\n'.join(lines[start-1:end]), 'provenance': origin, 'file_sha256': sha(path)}


def state(proposition, status='unknown', evidence=()):
    if status not in {'supported', 'contradicted', 'unknown'} or status != 'unknown' and not evidence:
        raise ValueError('Known states require traceable evidence')
    return {'status': status, 'proposition': proposition, 'evidence': list(evidence)}


def evidence_states(source, contract, candidates):
    origin = 'frozen project source'
    impl = JAVA+'impl/XSSAPIImpl.java'
    api = JAVA+'XSSAPI.java'
    token = anchor(source, impl, 225, 239, 'XSSAPIImpl.getValidJSToken(String,String)', origin)
    comment = anchor(source, impl, 311, 316, 'XSSAPIImpl.getValidMultiLineComment(String,String)', origin)
    jsonutil = anchor(source, JAVA+'JSONUtil.java', 123, 127, 'JSONUtil.writeWithProtected(JSONWriter,String,String,XSSFilter)', origin)
    encoder = anchor(source, impl, 414, 416, 'XSSAPIImpl.encodeForJSString(String)', origin)
    encoder_doc = anchor(source, api, 195, 204, 'XSSAPI.encodeForJSString(String)', origin)
    contract_doc = anchor(contract, 'Encode.java', 1131, 1139, 'org.owasp.encoder.Encode.forJavaScriptSource(String)', MAVEN+'encoder-1.1.1-sources.jar')
    definitions = {
        'return defaultValue;': (token, 'The fallback returns defaultValue without an additional check.',
            'The fallback value is validated by this implementation.',
            anchor(source, api, 90, 99, 'XSSAPI.getValidJSToken(String,String)', origin),
            'The API describes accepted token kinds and a caller-supplied fallback.'),
        'return comment;': (comment, 'An accepted comment is returned unchanged.',
            'The local guard checks HTML script and style end tags.',
            anchor(source, api, 124, 132, 'XSSAPI.getValidMultiLineComment(String,String)', origin),
            'The API expressly names use in HTML script or style blocks.'),
        'writer.key(key).value(value)': (jsonutil, 'The original value is separately passed to JSONWriter.',
            'Filtering the companion field also filters the original field at this call site.',
            anchor(source, JAVA+'JSONUtil.java', 112, 127, 'JSONUtil.writeWithProtected(JSONWriter,String,String,XSSFilter)', origin),
            'The local API documents an original value and a separately protected companion field.'),
    }
    rows = []
    for candidate in candidates:
        end = candidate['ordered_nodes'][-1]
        expression = end['expression'].strip()
        snippet, relation, protection, doc, documented = definitions[expression]
        if end['repository_relative_path'] != snippet['file'] or not snippet['start_line'] <= end['start_line'] <= snippet['end_line']:
            raise ValueError('Candidate endpoint does not match the frozen method window')
        if expression not in snippet['source'].splitlines()[end['start_line']-snippet['start_line']]:
            raise ValueError('Candidate expression is not present on its recorded source line')
        rows.append({'hypothesis_id': candidate['candidate_path_id'], 'states': {
            'controllability': state('An actual production external input reaches this value.'),
            'value_relation': state(relation, 'supported', [snippet]),
            'execution_effect': state('A production consumer interprets the result in an executable browser context.'),
            'security_context': state(protection, 'contradicted', [snippet]),
            'framework_contract': state(documented, 'supported', [doc]),
        }})
    rows.append({'hypothesis_id': 'encoder-quoted-token-mechanism', 'states': {
        'controllability': state('An actual production external input reaches the token or encoder argument.'),
        'value_relation': state('The quoted branch sends its interior text to the Encoder source mode and restores its surrounding quote.', 'supported', [token, encoder]),
        'execution_effect': state('The returned value reaches a production inline HTML script consumer.'),
        'security_context': state('The versioned source-mode encoder provides protection in an HTML-embedded context.', 'contradicted', [contract_doc]),
        'framework_contract': state('The project documents JavaScript string content and delegates to a versioned dependency whose source mode is scoped to standalone JavaScript or JSON.', 'supported', [encoder_doc, contract_doc]),
    }})
    if any(tuple(row['states']) != DIMENSIONS for row in rows):
        raise ValueError('Evidence State dimensions differ')
    return rows


def request_context(body):
    return json.loads(body['messages'][1]['content'])


def supplements(source, contract, probe):
    coordinates = {'org/owasp/encoder/Encode.java': 'Encode.java',
                   'org/owasp/encoder/JavaScriptEncoder.java': 'JavaScriptEncoder.java'}
    with zipfile.ZipFile(contract/'encoder-1.1.1-sources.jar') as archive:
        for entry, name in coordinates.items():
            if archive.read(entry) != (contract/name).read_bytes():
                raise ValueError('Dependency source differs from pinned sources JAR')
    if not probe['source']['raw_closing_script'] or probe['block']['raw_closing_script'] or probe['ordinary']['outside_marker']:
        raise ValueError('Encoder probe controls differ from the recorded result')
    return {
        'dependency': {'coordinate': 'org.owasp.encoder:encoder:1.1.1',
            'jar_sha256': sha(contract/'encoder-1.1.1.jar'), 'sources_jar_sha256': sha(contract/'encoder-1.1.1-sources.jar')},
        'source_evidence': [anchor(source, 'pom.xml', 231, 235, 'org.owasp.encoder:encoder', 'frozen project dependency declaration'),
            anchor(contract, 'Encode.java', 1131, 1139, 'Encode.forJavaScriptSource(String) contract', MAVEN+'encoder-1.1.1-sources.jar'),
            anchor(contract, 'Encode.java', 1167, 1169, 'Encode.forJavaScriptSource(String) implementation', MAVEN+'encoder-1.1.1-sources.jar'),
            anchor(contract, 'JavaScriptEncoder.java', 135, 149, 'JavaScriptEncoder(Mode,boolean)', MAVEN+'encoder-1.1.1-sources.jar')],
        'observation': {'kind': 'offline dependency contract control with benign markup',
            'source_mode_preserved_raw_script_end': probe['source']['raw_closing_script'],
            'block_mode_preserved_raw_script_end': probe['block']['raw_closing_script'],
            'ordinary_text_created_outside_marker': probe['ordinary']['outside_marker'],
            'probe_result_sha256': sha(contract/'contract-results.json')},
        'scope': 'Dependency behavior in an isolated test, conditional on HTML embedding. No project consumer, external input, or application execution is implied. Dependency excerpts are context only; cite the existing project source windows for candidate steps.'}


def trace_cost(trace, journal, encoding):
    pairs = [(i, event, trace[i+1]) for i, event in enumerate(trace[:-1])
             if event['event'] == 'model_input' and trace[i+1]['event'] == 'model_response']
    responses = [r for r in journal if r['event'] == 'response']
    starts = [r for r in journal if r['event'] == 'request_started']
    assert len(pairs) == len(responses) == len(starts) == 28
    totals = Counter()
    seen_source, seen_statics, seen_history, seen_tools = set(), set(), set(), set()
    for _, event, reply in pairs:
        if event['role'] != 'reasoning':
            continue
        context = event['context']
        tokens = lambda x: len(encoding.encode(x if isinstance(x, str) else json.dumps(x, ensure_ascii=False, sort_keys=True), disallowed_special=()))
        for window in context.get('source_evidence', []):
            content = window['source']
            totals['source_repeat' if content in seen_source else 'source_new'] += tokens(content)
            seen_source.add(content)
        for item in context.get('retrieval_results', []):
            action = json.dumps(item['request'], ensure_ascii=False, sort_keys=True)
            totals['reported_tool_results'] += 1
            totals['repeated_reported_tool_actions'] += int(action in seen_tools)
            seen_tools.add(action)
            result = item.get('result') or {}
            if isinstance(result.get('source'), str):
                content = result['source']
                totals['source_repeat' if content in seen_source else 'source_new'] += tokens(content)
                seen_source.add(content)
            elif 'error' in result or result.get('status') in {'invalid_window', 'ambiguous', 'not_found'}:
                totals['tool_error_tokens'] += tokens(item)
        for field in ('related_methods', 'evidence_catalog', 'existing_candidates', 'recent_observations'):
            static = field in {'related_methods', 'evidence_catalog'}
            seen = seen_statics if static else seen_history
            bucket = 'static' if static else 'history'
            for value in context.get(field, []):
                item = json.dumps(value, ensure_ascii=False, sort_keys=True)
                totals[bucket+('_repeat' if item in seen else '_new')] += tokens(item)
                seen.add(item)
        for field in ('feedback', 'response_error'):
            if context.get(field):
                totals['feedback_and_recovery_prompt_tokens'] += tokens(context[field])
        try:
            candidates = json.loads(reply['content']).get('candidates', [])
        except (ValueError, AttributeError):
            totals['malformed_reasoning_response_tokens_reported'] += reply['usage']['completion_tokens']
            continue
        if candidates:
            totals['candidate_draft_tokens_estimated'] += tokens(candidates)
    prefix = [(i, r) for (i, _, _), r in zip(pairs, responses) if i < TRACE_INDEX]
    totals['no_new_source_focus_turns'] = sum(x['event']=='focus_turn' and x['new_sources']==0 for x in trace)
    totals['all_focus_turns'] = sum(x['event']=='focus_turn' for x in trace)
    totals['retrieval_failed_events'] = sum(x['event']=='retrieval_failed' for x in trace)
    return dict(totals), {'requests': len(prefix), 'tokens': sum(r['charged_tokens'] for _,r in prefix),
                          'provider_seconds': round(sum(r['duration_s'] for _,r in prefix), 3)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--history', required=True, type=Path)
    p.add_argument('--prior', required=True, type=Path)
    p.add_argument('--source', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    history, prior, source, out = (x.resolve() for x in (a.history, a.prior, a.source, a.output))
    if not out.is_relative_to(prior) or out.is_relative_to(history) or out.exists():
        raise ValueError('Use a fresh output directory inside the independent experiment')
    contract = prior/'contracts'
    for name in ('contract-results.sha256', 'dependency.sha256', 'source-jar.sha256'):
        verify(contract/name, contract)
    verify(prior/'e1/frozen.sha256', prior/'e1')
    verify(prior/'a1-role-usage.sha256', prior)
    job = history/'experiment/runs/case_k'
    run = job/'attempt-0001'
    trace = jsonl(run/'trace.jsonl', TRACE_SHA256)
    journal = jsonl(job/'request-journal.jsonl', JOURNAL_SHA256)
    outcome = load(job/'outcome.json')
    freeze = load(job/'frozen.json')
    candidates_path = run/'benchmark-candidates.jsonl'
    if sha(candidates_path) != freeze['sha256'][candidates_path.name]:
        raise ValueError('Frozen candidate file hash mismatch')
    candidates = jsonl(candidates_path, sha(candidates_path))
    from agentic_detection.validate import check_database, tree_hash
    static, native = outcome['static'], outcome['native']
    source_hash = tree_hash(source)
    assert source_hash == freeze['source_tree_sha256'] == static['source_tree_sha256'] == native['source_tree_sha256']
    check_database(Path(static['database']), source)
    check_database(Path(native['original_database']), source)
    assert static['database'] == native['database'] and static['database'] != native['original_database']
    assert tree_hash(Path(native['original_database'])) == native['original_database_before_sha256'] == native['original_database_after_sha256']
    assert sha(Path(static['graph'])) == static['graph_sha256']
    assert sha(history/'experiment/code/codeql/work1_agent/RepositorySiteGraph.ql') == static['query_sha256']
    assert sha(Path(native['report'])) == native['report_sha256'] and sha(Path(native['sarif'])) == native['sarif_sha256']
    assert len(native['queries']) == 27 and all(sha(Path(q['path'])) == q['sha256'] for q in native['queries'])
    selected = trace[TRACE_INDEX]
    check_context(selected)
    context = selected['context']
    prompt = get_prompts(history/'experiment/code/frozen-r12-benchmark.py')['reasoning']
    body_a, body_b = (load(prior/'e1'/f'{arm}.request.json') for arm in ('A', 'B'))
    assert body_a == prepared_body(context, prompt)
    baseline = load(prior/'e1/A.historical-response.json')
    historic = next(r for r in journal if r['event']=='response' and r['request_key']==request_key(context,prompt))
    assert baseline['usage']==historic['usage'] and baseline['content']==historic['content']
    b = request_context(body_b)
    assert {k: v for k,v in b.items() if k != 'e1_missing_evidence'} == context
    assert body_b == prepared_body(b,prompt)
    probe = load(contract/'contract-results.json')
    binary = contract/'encoder-1.1.1.jar'
    result = subprocess.run(['java', '-cp', f'{contract}:{binary}', 'EncoderContextProbe'], check=True, capture_output=True)
    assert result.stdout == (contract/'encoded.tsv').read_bytes(), 'Encoder dependency probe did not reproduce'
    supplemental = supplements(source, contract, probe)
    bodies = {'A': body_a, 'B': body_b,
              'C': prepared_body({**context, 'e1_supplemental_facts': supplemental}, prompt),
              'D': prepared_body({**b, 'e1_supplemental_facts': supplemental}, prompt)}
    taboo = re.compile(r'\bCVE-\d{4}-\d+\b|\b(?:sample_0087|case_k)\b|"(?:fix_info|fix_commit|target_cwe|ground_truth|vulnerable_locations)"\s*:', re.I)
    assert all(not taboo.search(body['messages'][1]['content']) for body in bodies.values())
    encoding = offline_encoder()
    if not encoding:
        raise ValueError('A pinned local o200k tokenizer cache is required')
    costs, prefix = trace_cost(trace, journal, encoding)
    caps = {}
    for arm, body in bodies.items():
        estimate = sum(len(encoding.encode(message['content'], disallowed_special=())) for message in body['messages'])
        # Policy estimate uses a cushion. Use observed A1 billed input as an additional floor.
        cushion = max(512, estimate//5)
        reserve = max(estimate+cushion, historic['usage']['prompt_tokens']+estimate+cushion-sum(
            len(encoding.encode(message['content'], disallowed_special=())) for message in body_a['messages'])) + body['max_completion_tokens']
        assert prefix['requests']+1 <= 28 and prefix['tokens']+reserve <= 300000
        caps[arm] = {'o200k_estimate': estimate, 'admission_reserve_estimate': reserve}
    out.mkdir(mode=0o700)
    for arm, body in bodies.items():
        write(out/f'{arm}.request.json', body)
    write(out/'A.historical-response.json', baseline)
    write(out/'evidence-state.json', evidence_states(source, contract, candidates))
    write(out/'evidence-cost.json', {'prefix': prefix, 'branch_estimates': caps, 'component_estimates': costs,
          'unit': 'o200k estimated component tokens unless explicitly reported by provider',
          'new_model_requests': 0, 'new_model_tokens': 0, 'historical_A_response_duration_s': historic['duration_s']})
    write(out/'receipt.json', {'source_tree_sha256': source_hash, 'graph_sha256': static['graph_sha256'],
          'graph_query_sha256': static['query_sha256'], 'native_sarif_sha256': native['sarif_sha256'],
          'native_alerts': native['alerts'], 'trace_sha256': TRACE_SHA256, 'journal_sha256': JOURNAL_SHA256,
          'historical_candidate_sha256': sha(candidates_path), 'candidate_count': len(candidates),
          'candidate_states_count': len(candidates)+1, 'trace_index': TRACE_INDEX, 'historical_request_key': historic['request_key'],
          'historical_context_sha256': selected['context_sha256'], 'model': body_a['model'],
          'binary_probe_reproduced': True, 'source_and_dependency_checks_passed': True,
          'model_requests': 0, 'model_tokens': 0, 'A': 'EXACT_HISTORICAL_CONTROL',
          'B_C_D': 'SEALED_PENDING_AUTHORIZATION', 'supplement_scope': 'Conditional dependency/context mechanism only'})
    (out/'frozen.sha256').write_text(''.join(f'{sha(f)}  {f.name}\n' for f in sorted(out.iterdir())), encoding='utf-8')
    print(json.dumps({'output': str(out), 'manifest_sha256': sha(out/'frozen.sha256'), 'cost': load(out/'evidence-cost.json')}, indent=2))


if __name__ == '__main__':
    main()
