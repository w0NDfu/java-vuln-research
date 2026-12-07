"""Prove an A1 navigation-only serialization fits the unchanged graph reader.

Full exports and every model-used navigation record remain preserved. The larger
reader exists only in this no-model reference process, never in a worker.
"""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import shutil
import sys


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--root', required=True, type=Path)
    args = p.parse_args()
    root = args.root.resolve()
    code = root / 'experiment/code'
    sys.path[:0] = [str(code / 'src'), str(code / 'reproduction')]
    import java_vuln_research.work1_agent.fasttrack as fasttrack
    from java_vuln_research.work1_agent.dag_harness import AgentTeam
    from agentic_detection.r12_lab import sha, verify
    from agentic_detection.validate import write
    verify(root / 'selection.sha256', root)
    verify(root / 'experiment/code.sha256', root / 'experiment')
    original_class = fasttrack.CodeQLGraphIndex
    original_file = code / 'src/java_vuln_research/work1_agent/graph_rag.py'
    text = original_file.read_text()
    assert text.count('16 * 1024 * 1024') == 2
    module_name = 'java_vuln_research.work1_agent._cohort12_offline_graph_reference'
    spec = importlib.util.spec_from_file_location(module_name, original_file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    exec(compile(text.replace('16 * 1024 * 1024', '128 * 1024 * 1024'),
                 str(original_file) + ':OFFLINE_REFERENCE_ONLY', 'exec'), module.__dict__)
    adapters, proofs = {}, []
    def forbidden(_):
        raise AssertionError('Graph equivalence audit must never call a model.')
    for row in json.loads((root / 'experiment/private/selection.json').read_text()):
        cached = Path(row['reuse_static'])
        static = json.loads((cached / 'receipt.json').read_text())
        full = Path(static['graph'])
        if full.stat().st_size <= 16 * 1024 * 1024:
            continue
        directory = root / 'a1-inputs' / row['key']
        directory.mkdir(parents=True, exist_ok=False)
        view = directory / 'graph.csv'
        total = retained = 0
        with full.open(newline='') as src, view.open('w', newline='') as dst:
            reader, writer = csv.reader(src), csv.writer(dst)
            writer.writerow(next(reader))
            for record in reader:
                total += 1
                if record[0] in {'CODEQL_CFG', 'CODEQL_LOCAL_FLOW'}:
                    continue
                writer.writerow(record)
                retained += 1
        assert view.stat().st_size <= 16 * 1024 * 1024
        runners = []
        try:
            for name, graph, cls in [('full-reference', full, module.CodeQLGraphIndex),
                                     ('unchanged-A1-view', view, original_class)]:
                output = root / 'graph-equivalence' / row['key'] / name
                output.mkdir(parents=True)
                fasttrack.CodeQLGraphIndex = cls
                runners.append(fasttrack.build_runner(row['source'], output,
                    AgentTeam(forbidden, forbidden, forbidden), r12_implementation=code / 'frozen-r12-benchmark.py',
                    strategy='A1', static_report=Path(json.loads((cached / 'native-receipt.json').read_text())['report']),
                    static_graph=graph))
            reference, bounded = runners
            assert reference.inventory() == bounded.inventory(), 'Model-visible A1 inventory changed.'
            ids = set(reference.methods) | set(bounded.methods) | set(reference.retrieval.graph.by_entity) | set(bounded.retrieval.graph.by_entity)
            for identity in ids:
                assert reference.neighbors(identity) == bounded.neighbors(identity), ('Model-visible neighbors changed', identity)
            for field in ['navigation', 'dispatch_sites', 'dispatch_fanout', 'field_pairs',
                          'constant_arguments', 'call_targets', 'receiver_value_calls']:
                assert getattr(reference.retrieval.graph, field) == getattr(bounded.retrieval.graph, field), field
        finally:
            fasttrack.CodeQLGraphIndex = original_class
            for runner in runners:
                runner.trace.close()
        (directory / 'database').symlink_to(cached / 'database', target_is_directory=True)
        shutil.copyfile(cached / 'native-receipt.json', directory / 'native-receipt.json')
        write(directory / 'receipt.json', {**static, 'graph': str(view), 'graph_sha256': sha(view),
              'full_graph': str(full), 'full_graph_sha256': sha(full),
              'serialization_view': 'Only omit CFG and LOCAL_FLOW; A1 inventory and every neighbor response proven equal.',
              'model_calls_in_equivalence_audit': 0})
        proof = {'key': row['key'], 'full_bytes': full.stat().st_size, 'view_bytes': view.stat().st_size,
                 'full_rows': total, 'view_rows': retained, 'full_sha256': sha(full), 'view_sha256': sha(view),
                 'inventory_exact_equal': True, 'all_neighbor_responses_equal': True, 'neighbor_ids_checked': len(ids),
                 'navigation_and_semantic_call_indexes_equal': True,
                 'audit_reference_only_read_limit': '128 MiB; model policy forbidden',
                 'actual_A1_worker_read_limit': 'Unchanged 16 MiB', 'frozen_detector_code_changed': False}
        proofs.append(proof)
        adapters[row['key']] = str(directory)
        print(json.dumps(proof), flush=True)
    write(root / 'a1-input-adapter.json', {'adapters': adapters, 'proofs': proofs,
          'cohort_and_original_selection_unchanged': True, 'labels_used_to_project': False,
          'new_model_calls': 0, 'full_exports_preserved': True})
    files = [f for f in (root / 'a1-inputs').rglob('*') if f.is_file() and 'database' not in f.parts]
    files.append(root / 'a1-input-adapter.json')
    (root / 'a1-inputs.sha256').write_text(''.join(sha(f) + '  ' + f.relative_to(root).as_posix() + '\n' for f in sorted(files)))
    verify(root / 'experiment/code.sha256', root / 'experiment')
    verify(root / 'selection.sha256', root)


if __name__ == '__main__':
    main()
