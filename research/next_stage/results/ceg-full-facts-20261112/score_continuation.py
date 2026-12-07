"""Score the sealed original pair and the separately sealed treatment continuation."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path

import pandas as pd
from java_vuln_research.work1_agent.codeql_evidence import sha, source_hash
from java_vuln_research.work1_agent.fasttrack_supplement import seal_files, verify_seal, write_json

from score_closed_pair import score

LABELS_SHA = 'ae61bcafba7ceeec826c8a42ab887be69f6d319e588a5504f04c322ef297f26f'
ADAPTER = 'reproduction/agentic_detection/scorer_conformance.py'


def load(path):
    return json.loads(path.read_bytes())


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def main(original, continuation, label_file, output):
    verify_seal(original, 'SHA256SUMS')
    verify_seal(continuation, 'SHA256SUMS')
    manifest = load(original/'codeql-evidence-manifest.json')
    original_batch = load(original/'batch-summary.json')
    extended_batch = load(continuation/'summary.json')
    original_arms = {(r['sample'], r['arm']): r for r in original_batch['arms']}
    extended_arms = {r['sample']: r for r in extended_batch['samples']}
    pair = load(original/'pair-config.json')
    sample_rows = load(original/'samples.json')['projects']
    assert len(original_arms) == 24 and len(extended_arms) == len(sample_rows) == 12
    reference = Path(pair['arms']['A']['iris']['file'])
    assert sha(reference) == pair['arms']['A']['iris']['sha256']
    adapter_file = original/'runtime'/ADAPTER
    assert sha(adapter_file) == load(original/'runtime-files.json')[ADAPTER]
    assert sha(label_file) == LABELS_SHA
    iris = module('pinned_original_iris', reference)
    adapter = module('pinned_iris_adapter', adapter_file)
    output.mkdir()
    with label_file.open(encoding='utf-8-sig', newline='') as stream:
        fixes = list(csv.DictReader(stream))
    results = {}
    for sample in sample_rows:
        key = sample['pool_id']
        source = Path(manifest['projects'][key]['source_root'])
        assert source_hash(source) == sample['source_tree_sha256']
        project_fixes = [r for r in fixes if r['project_slug'] == sample['project_slug']]
        assert project_fixes
        directory = output/key
        directory.mkdir()
        classes, methods = adapter.declaration_ranges(source)
        columns = ['file', 'name', 'start_line', 'end_line']
        class_frame, method_frame = pd.DataFrame(classes, columns=columns), pd.DataFrame(methods, columns=columns)
        class_file, method_file = directory/'classes.csv', directory/'methods.csv'
        class_frame.to_csv(class_file, index=False)
        method_frame.to_csv(method_file, index=False)
        pipeline = iris.EvaluationPipeline(pd.DataFrame(project_fixes), str(class_file), str(method_file), str(source))
        expected_cwe = f"CWE-{int(sample['cwe_id'].split('-')[-1])}"
        results[key] = {'project_slug': sample['project_slug'], 'arms': {}}
        for name, closure, run in [('A', original_arms[key, 'A'], original/'arms'/key/'A'),
                                   ('B', original_arms[key, 'B'], original/'arms'/key/'B'),
                                   ('B_continued', extended_arms[key], continuation/key)]:
            result = {'status': closure['status'], 'score': None}
            if closure['status'] == 'COMPLETE':
                members = verify_seal(run, 'SHA256SUMS')
                if 'benchmark-candidates.jsonl' not in members:
                    raise ValueError(f'Missing scoring output: {key} {name}')
                arm_dir = directory/name
                arm_dir.mkdir()
                result['score'] = score(run, arm_dir, pipeline, adapter, project_fixes, expected_cwe,
                                        class_frame, method_frame)
            results[key]['arms'][name] = result
        print(key, {a: v['score']['#Detected'] if v['score'] else None
                    for a, v in results[key]['arms'].items()}, flush=True)
    counts = {}
    for name in ('A', 'B', 'B_continued'):
        scored = [r['arms'][name]['score'] for r in results.values() if r['arms'][name]['score'] is not None]
        counts[name] = {'scored': len(scored), '#Detected': sum(s['#Detected'] for s in scored)}
    write_json(output/'summary.json', {'arms': counts, 'projects': results,
               'original_iris_sha256': sha(reference), 'continuation_is_separate_from_original_pair': True})
    seal_files(output, [path for path in output.rglob('*') if path.is_file()], 'SHA256SUMS')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('original', 'continuation', 'label_file', 'output'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    main(args.original, args.continuation, args.label_file, args.output)
