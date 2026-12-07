"""Score Selective-CEG only after the whole detection batch is sealed."""
import argparse
import importlib.util
import json
from pathlib import Path
from statistics import mean

import pandas as pd
from java_vuln_research.work1_agent.codeql_evidence import sha, source_hash
from java_vuln_research.work1_agent.fasttrack_supplement import seal_files, verify_seal, write_json
from score_closed_pair import score


def load(path):
    return json.loads(path.read_bytes())


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()] if path.is_file() else []


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def metrics(values):
    valid = [v for v in values if v is not None]
    defined = [v['FDR'] for v in valid if v['FDR'] is not None]
    return {'scored_projects': len(valid), '#Detected': sum(v['#Detected'] for v in valid),
            'macro_F1': mean(v['F1'] for v in valid) if valid else None,
            'macro_FDR_defined_only': mean(defined) if defined else None, 'FDR_denominator': len(defined),
            'paths': sum(v['scored_paths'] for v in valid),
            'CWE_consistent_projects': sum(bool(v['cwe_aligned_hits']) for v in valid)}


def main(root, historical_scores, label_file, output):
    verify_seal(root, 'SHA256SUMS')
    verify_seal(root, 'batch.sha256')
    verify_seal(historical_scores.parent, 'SHA256SUMS')
    history = load(historical_scores)
    cfg, roster = load(root/'config.json'), load(root/'samples.json')['projects']
    batch = load(root/'batch-summary.json')
    closures = {r['sample']: r for r in batch['runs']}
    assert len(closures) == 12 and set(closures) == {r['pool_id'] for r in roster}
    reference = Path(cfg['iris']['file'])
    if sha(reference) != cfg['iris']['sha256']:
        raise ValueError('Original IRIS reference hash mismatch.')
    adapter_file = root/'runtime/reproduction/agentic_detection/scorer_conformance.py'
    if sha(adapter_file) != load(root/'runtime-files.json')['reproduction/agentic_detection/scorer_conformance.py']:
        raise ValueError('Original scoring adapter hash mismatch.')
    for key in closures:
        if (root/'runs'/key/'finished.json').is_file():
            verify_seal(root/'runs'/key, 'SHA256SUMS')
    if sha(label_file) != 'ae61bcafba7ceeec826c8a42ab887be69f6d319e588a5504f04c322ef297f26f':
        raise ValueError('Original dataset label hash mismatch.')
    import csv
    with label_file.open(encoding='utf-8-sig', newline='') as handle:
        fixes = list(csv.DictReader(handle))
    iris, adapter = module('pinned_original_iris', reference), module('pinned_iris_adapter', adapter_file)
    manifest = load(root/'codeql-evidence-manifest.json')['projects']
    output.mkdir()
    results = []
    for row in roster:
        key = row['pool_id']
        finish = closures[key]
        directory = root/'runs'/key
        previous = history['projects'][key]['arms']
        assert history['projects'][key]['project_slug'] == row['project_slug']
        record = {'pool_id': key, 'project': row['github_url'].removeprefix('https://github.com/'),
                  'project_slug': row['project_slug'], 'version': row['github_tag'],
                  'split': 'development' if key == 'pool_0077' else 'main',
                  'status': finish['status'], 'ledger': finish.get('ledger', {}),
                  'seconds': finish.get('elapsed_seconds'), 'selective': finish.get('selective_stats', {}),
                  'verification_incomplete': finish.get('verification_incomplete'),
                  'history_A1': previous['A']['score'], 'history_Full_Facts': previous['B']['score'],
                  'Selective_CEG': None}
        if finish['status'] == 'COMPLETE':
            source = Path(manifest[key]['source_root'])
            assert source_hash(source) == row['source_tree_sha256']
            project_fixes = [r for r in fixes if r['project_slug'] == row['project_slug']]
            assert project_fixes
            dest = output/key
            dest.mkdir()
            classes, methods = adapter.declaration_ranges(source)
            columns = ['file', 'name', 'start_line', 'end_line']
            c, m = pd.DataFrame(classes, columns=columns), pd.DataFrame(methods, columns=columns)
            class_file, method_file = dest/'classes.csv', dest/'methods.csv'
            c.to_csv(class_file, index=False)
            m.to_csv(method_file, index=False)
            pipeline = iris.EvaluationPipeline(pd.DataFrame(project_fixes), str(class_file), str(method_file), str(source))
            record['Selective_CEG'] = score(directory, dest, pipeline, adapter, project_fixes,
                                            f"CWE-{int(row['cwe_id'].split('-')[-1])}", c, m)
        trace = rows(directory/'trace.jsonl')
        journal = rows(directory/'requests.jsonl')
        responses = {x['request_num']: x for x in journal if x['event'] == 'response'}
        started = [x for x in journal if x['event'] == 'request_started']
        response_count = len(responses)
        ceg_delivery = [x for x in trace if x['event'] == 'selective_catalog' and x.get('selected_full_fact_ids')]
        refs = rows(directory/'codeql-fact-refs.jsonl')
        reviews = rows(directory/'reviews.jsonl')
        cost = [r.get('metadata', {}).get('reported_cost') for r in responses.values()]
        record.update(
            directory_exposures=sum(x['event'] == 'selective_catalog' for x in trace),
            explicit_fact_deliveries_attempted=len(ceg_delivery),
            facts_in_successful_requests={},
            fact_ref_candidates=len({r['candidate_path_id'] for r in refs}),
            fact_refs=len({q['fact_id'] for r in refs for q in r['fact_refs']}),
            reference_rejections=sum(x['event'] == 'candidate_rejected_protocol' and 'fact' in x.get('reason', '').lower()
                                     for x in trace),
            review_verdicts={v: sum(x['verdict'] == v for x in reviews) for v in ('REJECTED', 'RETAIN_UNCONFIRMED')},
            accepted_candidates=len(rows(directory/'candidates.jsonl')),
            retained_candidates=len(rows(directory/'benchmark-candidates.jsonl')),
            scheduling_events=[x for x in trace if x['event'] in ('selective_exploration_closed', 'selective_ceg_closed')],
            reported_cost=sum(cost) if response_count and all(type(x) in (int, float) for x in cost) else None,
            cost_coverage={'responses': response_count, 'priced_responses': sum(type(x) in (int, float) for x in cost)})
        # The actual wire message establishes exposure, independently of local tool return.
        facts = {}
        for start in started:
            n = start['request_num']
            if n not in responses or start['role'] != 'reasoning':
                continue
            # Role-local filenames are monotonically numbered and recorded before every send.
            role_number = sum(x['role'] == 'reasoning' and x['request_num'] <= n for x in started)
            request = directory/'messages'/f'reasoning-{role_number:03d}.request.json'
            if request.is_file():
                context = json.loads(load(request)['messages'][1]['content'])
                for fact in context.get('codeql_facts', []):
                    facts[fact['fact_id']] = fact
        record['facts_in_successful_requests'] = {t: sum(f['type'] == t for f in facts.values())
                                                 for t in sorted({f['type'] for f in facts.values()})}
        record['native_paths_delivered'] = sum(f['type'] == 'NATIVE_TAINT_PATH' for f in facts.values())
        record['native_paths_referenced'] = len({q['fact_id'] for r in refs for q in r['fact_refs']
                                                if q['type'] == 'NATIVE_TAINT_PATH'})
        results.append(record)
        print(key, finish['status'], None if record['Selective_CEG'] is None else record['Selective_CEG']['#Detected'], flush=True)
    aggregate = {}
    for scope in ('main', 'all_12', 'development'):
        members = results if scope == 'all_12' else [r for r in results if r['split'] == scope]
        aggregate[scope] = {name: metrics([r[name] for r in members])
                            for name in ('history_A1', 'history_Full_Facts', 'Selective_CEG')}
    comparisons = {kind: [] for kind in ('gained', 'lost', 'both_hit', 'both_missed', 'unscored')}
    for r in results:
        if r['Selective_CEG'] is None:
            kind = 'unscored'
        else:
            before, after = r['history_A1']['#Detected'], r['Selective_CEG']['#Detected']
            kind = 'both_hit' if before and after else 'lost' if before else 'gained' if after else 'both_missed'
        comparisons[kind].append(r['project'])
    write_json(output/'summary.json', {'projects': results, 'aggregates': aggregate, 'comparison': comparisons,
               'historical_scores_sha256': sha(historical_scores), 'original_iris_sha256': sha(reference),
               'historical_baseline_is_reused': True, 'no_full_facts_supplements_in_comparison': True})
    seal_files(output, [p for p in output.rglob('*') if p.is_file()], 'SHA256SUMS')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('root', 'historical_scores', 'label_file', 'output'):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    main(args.root, args.historical_scores, args.label_file, args.output)
