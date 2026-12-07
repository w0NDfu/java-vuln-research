from agentic_detection.a3_audit import delivered_contexts, call_facts
from java_vuln_research.work1_agent.repository.indexer import build_repository_index
from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols


def test_orphan_input_is_not_delivered_evidence():
    trace = [
        {'event': 'model_input', 'role': 'reasoning', 'context_sha256': 'a', 'context': {'source_evidence': []}},
        {'event': 'model_response', 'role': 'reasoning', 'content': '{}'},
        {'event': 'model_input', 'role': 'reasoning', 'context_sha256': 'b', 'context': {'source_evidence': ['not delivered']}},
    ]
    assert [c['context_sha256'] for c in delivered_contexts(trace)] == ['a']


def test_chained_ast_calls_cannot_take_an_unqualified_owner_row(tmp_path):
    file = tmp_path / 'Fixture.java'
    file.write_text('class Fixture { void use() { getRuntime().exec(command()); } }')
    symbols = JavaSymbols(build_repository_index(tmp_path))
    graph = tmp_path / 'graph.csv'
    column = file.read_text().index('getRuntime') + 1
    graph.write_text(f'CODEQL_CALL_TARGET,Fixture.java,1,{column},,0,0,java.lang.Runtime\n')
    calls, _ = call_facts(tmp_path, symbols, graph)
    ambiguous = [c for c in calls if c['column'] == column]
    assert len(ambiguous) == 2
    assert all(not c['resolved_owners'] and c['resolution_gap'] for c in ambiguous)
