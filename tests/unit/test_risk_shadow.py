import csv

from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols
from java_vuln_research.work1_agent.repository.tools import RepositoryTools
from java_vuln_research.work1_agent.risk_shadow import build_index, queue_and_route


def test_risk_index_distinguishes_boundaries_protections_and_unresolved_names(tmp_path):
    source = tmp_path / 'Example.java'
    source.write_text('''class Example {
  void check(Runtime runtime, String value, Other other, Writer out) {
    runtime.exec(value);
    other.execute(value);
    other.run(value);
    Class.forName(value);
    Encode.forJavaScriptSource(value);
    out.write(value);
  }
  void caller() { check(runtime, text, other, out); }
}''', encoding='utf-8')
    graph = tmp_path / 'graph.csv'
    with graph.open('w', newline='') as stream:
        writer = csv.writer(stream)
        for line, owner in [(3, 'java.lang.Runtime'), (4, 'example.Other'), (6, 'java.lang.Class'),
                            (7, 'org.owasp.encoder.Encode'), (8, 'java.io.PrintWriter')]:
            writer.writerow(['CODEQL_CALL_TARGET', 'Example.java', line, 5, 'Example.java', line, 5, owner])
        writer.writerow(['CODEQL_CALL', 'Example.java', 10, 19, 'Example.java', 2, 3, ''])
    symbols = JavaSymbols(RepositoryTools.open(tmp_path).index)
    proof = {'file': 'Example.java', 'start_line': 2, 'end_line': 9, 'evidence_id': 'proof'}
    candidate = {'cwe': 'CWE-22', 'candidate_path_id': 'old', 'ordered_nodes': [
        {'repository_relative_path': 'Example.java', 'start_line': 3, 'expression': 'runtime.exec(value)'}]}
    assert not build_index(tmp_path, symbols, graph, {}, [proof], [], [candidate])[0]
    native = {'vulnerabilities': [{'rule_id': 'java/test', 'tainted_data_flow': [[
        {'file_path': 'Example.java', 'line_number': 3, 'column': 5}]]}]}
    sites, _ = build_index(tmp_path, symbols, graph, native, [proof], [], [candidate], enabled=True)
    by_line = {s['line']: s for s in sites}
    assert set(by_line) == {3, 5, 7}
    assert by_line[3]['cwe_hypotheses'] == ['CWE-78']
    assert by_line[3]['argument_positions'][0]['expression'] == 'value'
    assert by_line[3]['confidence_basis']['native_sink_rules'] == ['java/test']
    assert by_line[3]['resolved_api_signature'] is None  # Runtime.exec overload unavailable in this export.
    assert by_line[5]['sink_semantics'] == 'UNKNOWN' and not by_line[5]['cwe_hypotheses']
    assert by_line[7]['sink_semantics'] == 'CONTEXT_ENCODING' and not by_line[7]['cwe_hypotheses']
    inventory = [{'method_id': m.entity_id} for m in reversed(list(symbols.methods.values()))]
    off, disabled = queue_and_route(sites, inventory, {}, [])
    assert off == [] and disabled['a1_original_order'] == disabled['shadow_method_order']
    suggestions, diff = queue_and_route(sites, inventory, {}, [], routing=True, ranking=True)
    assert len(suggestions) == 1 and suggestions[0]['cwe_hypothesis'] == 'CWE-78'
    assert suggestions[0]['a1_exact_endpoint_other_hypotheses'] == [{'cwe': 'CWE-22', 'candidate_path_id': 'old'}]
    assert suggestions[0]['executable_navigation'] and suggestions[0]['next_targets'][0]['line'] == 10
    assert diff['a1_original_order'] == [r['method_id'] for r in inventory]
    assert diff['shadow_method_order'][0] == by_line[3]['canonical_callable_id']


def test_ambiguous_nested_coordinates_are_not_routed(tmp_path):
    (tmp_path / 'Example.java').write_text('class Example { void f() { getRuntime().exec(x); } }')
    symbols = JavaSymbols(RepositoryTools.open(tmp_path).index)
    call = next(c for cs in symbols.calls.values() for c in cs if c['name'] == 'exec')
    at = f'Example.java,{call["line"]},{call["column"]}'
    graph = tmp_path/'graph.csv'
    graph.write_text(f'CODEQL_CALL_TARGET,{at},{at},java.lang.Runtime\n')
    sites, _ = build_index(tmp_path, symbols, graph, {}, [], [], [], enabled=True)
    assert len(sites) == 1 and sites[0]['sink_semantics'] == 'UNKNOWN'
    assert not sites[0]['cwe_hypotheses']


def test_runtime_chain_requires_exact_owner_and_recognized_structure(tmp_path):
    (tmp_path / 'Example.java').write_text('class Example { void f() { Runtime.getRuntime().exec(x); } }')
    symbols = JavaSymbols(RepositoryTools.open(tmp_path).index)
    call = next(c for cs in symbols.calls.values() for c in cs if c['name'] == 'exec')
    at = f'Example.java,{call["line"]},{call["column"]}'
    graph = tmp_path/'graph.csv'
    graph.write_text(f'CODEQL_CALL_TARGET,{at},{at},java.lang.Runtime\n')
    sites, _ = build_index(tmp_path, symbols, graph, {}, [], [], [], enabled=True)
    assert len(sites) == 1 and sites[0]['cwe_hypotheses'] == ['CWE-78']
    graph.write_text(f'CODEQL_CALL_TARGET,{at},{at},example.Runtime\n')
    sites, _ = build_index(tmp_path, symbols, graph, {}, [], [], [], enabled=True)
    assert len(sites) == 1 and sites[0]['sink_semantics'] == 'UNKNOWN'
