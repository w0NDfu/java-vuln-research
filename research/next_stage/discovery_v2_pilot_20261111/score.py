"""Independent original-reference scoring, admitted only after detection freeze."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sys

from launcher import load, digest, verify, write, bootstrap, ORDER


def jsonl(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()] if path.exists() else []


def statistics(parent):
    output = parent/'detector'
    rows = jsonl(output/'requests.jsonl')
    starts = [row for row in rows if row['event'] == 'request_started']
    responses = [row for row in rows if row['event'] == 'response']
    settled = {row['request_key'] for row in responses if type(row.get('usage', {}).get('total_tokens')) is int}
    by_key = {row['request_key']: row for row in responses}
    unsettled = [row for row in starts if row['request_key'] not in settled]
    traces = jsonl(output/'a1/trace.jsonl')
    proofs = [row for row in traces if row['event'] == 'source_read']
    workers = load(output/'workers.json') if (output/'workers.json').exists() else []
    worker_stats = []
    for worker in workers:
        cwe = worker['worker']
        turns = worker['decisions']
        worker_starts = [row for row in starts if row['role'] == cwe]
        worker_responses = [row for row in responses if row['role'] == cwe]
        source = [row['result']['evidence'] for row in turns if isinstance(row['result'].get('evidence'), dict)
                  and row['result']['evidence'].get('method_id')]
        relations, consumers = set(), set()
        for row in turns:
            result = row['result']
            if result.get('cached_observation'):
                continue
            for relation in result.get('relations', []):
                identity = relation.get('evidence_id')
                if identity:
                    relations.add(identity)
                    if row['action'].get('tool') == 'inspect_consumers':
                        consumers.add(identity)
        worker_stats.append({'worker': cwe, 'starts': int(bool(worker_starts)), 'requests': len(worker_starts),
                             'reported_tokens': sum(row['usage'].get('total_tokens', 0) for row in worker_responses),
                             'tool_action_attempts': sum(row.get('tool_action_attempts', 0) for row in turns),
                             'actual_tool_executions': sum(row.get('actual_tool_executions', 0) for row in turns),
                             'cache_hits': sum(row.get('cache_hits', 0) for row in turns),
                             'invalid_actions_or_responses': sum(row['result'].get('status') == 'invalid_arguments'
                                                                 for row in turns),
                             'new_source_methods': sorted({proof['method_id'] for proof in source}),
                             'new_relation_evidence_ids': sorted(relations), 'new_consumer_evidence_ids': sorted(consumers),
                             'candidate_ids': sorted({row['result']['candidate_id'] for row in turns
                                                      if row['result'].get('candidate_id')}),
                             'stop_reason': worker.get('stop_reason') or 'SHARED_STAGE_ADMISSION_OR_REQUEST_CAP',
                             'done': worker['done']})
    runtime = load(output/'run.json') if (output/'run.json').exists() else {}
    a1 = load(output/'a1/run.json') if (output/'a1/run.json').exists() else {}
    receipt = load(parent/'receipt.json') if (parent/'receipt.json').exists() else {}
    fusion = load(output/'fusion.json') if (output/'fusion.json').exists() else {}
    candidates = load(output/'candidates-audit.json') if (output/'candidates-audit.json').exists() else []
    retained = jsonl(output/'benchmark-candidates.jsonl')
    old = {candidate['candidate_path_id'] for candidate in fusion.get('original_a1', [])}
    tool_calls = runtime.get('tool_calls')
    if tool_calls is None and not any(worker['candidate_ids'] for worker in worker_stats):
        tool_calls = a1.get('tool_calls', 0)+sum(worker['actual_tool_executions'] for worker in worker_stats)
    return {'physical_requests': len(starts), 'responses': len(responses),
            'reported_tokens': sum(row.get('usage', {}).get('total_tokens', 0) for row in responses),
            'unsettled_requests': len(unsettled),
            'unsettled_reserved_tokens': sum(row['reserved_tokens'] for row in unsettled),
            'charged_or_reserved_tokens': sum(
                by_key[row['request_key']]['charged_tokens'] if row['request_key'] in settled else row['reserved_tokens']
                for row in starts),
            'reported_prompt_tokens': sum(row.get('usage', {}).get('prompt_tokens', 0) for row in responses),
            'reported_completion_tokens': sum(row.get('usage', {}).get('completion_tokens', 0) for row in responses),
            'provider_finish_reasons': dict(Counter(row.get('metadata', {}).get('finish_reason') for row in responses)),
            'wall_seconds': receipt.get('elapsed_s'), 'model_wait_seconds': sum(row.get('elapsed_s', 0) for row in responses),
            'tool_calls': tool_calls, 'a1_stop_reason': a1.get('stop_reason'),
            'source_windows': len(proofs), 'source_methods': len({proof['method_id'] for proof in proofs}),
            'source_anchors': sorted({(p['file'], p['start_line'], p['end_line']) for p in proofs}),
            'worker_statistics': worker_stats, 'candidate_total': len(candidates), 'retained_candidates': len(retained),
            'new_validated_candidates_vs_seed': len({c['candidate_path_id'] for c in candidates}-old) if fusion else None,
            'candidate_status_counts': dict(Counter(c['status'] for c in retained)),
            'runtime_status': runtime.get('status'), 'stop_error': runtime.get('reason'),
            'stage_budget': runtime.get('budget'), 'monetary_cost_usd': None,
            'semantic_TP': None, 'semantic_review_status': 'NOT_ESTABLISHED',
            'rescan_tasks': load(output/'rescan.json') if (output/'rescan.json').exists() else []}


def main(args):
    status = load(args.root/'status.json')
    assert status['status'] in {'DETECTION_FROZEN', 'EXECUTION_STOPPED'}
    verify(args.root/'detection.sha256', args.root)
    auth = load(args.root/'authorization.json')
    code = bootstrap(Path(auth['snapshot']))
    verify(Path(auth['snapshot'])/'code.sha256', code)
    # Ground truth becomes available only in this separate, post-freeze process.
    import pandas as pd
    from agentic_detection.scorer_conformance import REFERENCE_SHA256, declaration_ranges, to_sarif
    from agentic_detection.benchmark_track import aggregate
    from vecho_experiment.evaluation import labels
    reference = args.base/'agentic-path-builder-20261109/r12-benchmark-first/scorer-reference/evaluation_pipeline.py'
    assert digest(reference) == REFERENCE_SHA256
    spec = importlib.util.spec_from_file_location('pilot_original_iris', reference)
    original = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(original)
    inputs = load(args.root/'detector-inputs.json')
    outcomes = load(args.root/'case-outcomes.json')
    args.output.mkdir(parents=True, exist_ok=False)
    result_rows = []
    selection = None
    for outcome in outcomes:
        key = outcome['case']
        item = inputs[key]
        if key in {'J', 'K'}:
            if selection is None:
                old = args.base/'agentic-path-builder-20261109/fasttrack-a1-12-20261110/run-01'
                selection = {item['key']: item for item in load(old/'experiment/private/selection.json')}
            project = selection['case_'+key.lower()]['project']
            fixes, _ = labels(args.base/'dataset', project)
            target = 'CWE-'+str(int(project['cwe_id'].split('-')[-1]))
        else:
            fixes, target = [], None
        classes, methods = declaration_ranges(Path(item['source']))
        directory = args.output/key
        directory.mkdir()
        columns = ['file', 'name', 'start_line', 'end_line']
        class_file, method_file = directory/'classes.csv', directory/'methods.csv'
        pd.DataFrame(classes, columns=columns).to_csv(class_file, index=False)
        pd.DataFrame(methods, columns=columns).to_csv(method_file, index=False)
        pipeline = original.EvaluationPipeline(pd.DataFrame(fixes, columns=['file', 'class', 'method']),
                                               str(class_file), str(method_file), item['source'])
        for arm_outcome in outcome['arms']:
            arm = arm_outcome['arm']
            parent = args.root/'runs'/key/arm
            stats = statistics(parent)
            row = {'case': key, 'arm': arm, 'negative_control': key.startswith('negative_'),
                   'execution_failure': arm_outcome['error'], 'statistics': stats}
            result_rows.append(row)
            if arm_outcome['error']:
                row['metric'] = {'status': 'failed'}
                continue
            retained = jsonl(parent/'detector/benchmark-candidates.jsonl')
            metrics = {}
            for subset, values in [('retained', retained),
                                   ('target-cwe', [c for c in retained if c['cwe'] == target])]:
                sarif = directory/(arm+'-'+subset+'.sarif')
                payload = to_sarif(values)
                write(sarif, payload)
                raw = pipeline.evaluate_sarif_result(str(sarif))
                paths, tp, recall = raw['num_paths'], raw['num_tp_paths_method'], int(raw['recall_method'])
                precision = tp/paths if paths else 0
                details = []
                for candidate, result in zip(values, payload['runs'][0]['results']):
                    flow = result['codeFlows'][0]
                    ignored = pipeline.ignore_code_flow(flow)
                    passing = pipeline.extract_code_flow_passing_methods(pd.read_csv(class_file), pd.read_csv(method_file), flow)
                    fixed = {f"{f['file']}:{f['class']}:{f['method']}" for f in fixes if 'src/test' not in f['file']}
                    hits = set(passing)&fixed
                    details.append({'candidate_id': candidate['candidate_path_id'], 'cwe': candidate['cwe'],
                                    'position_hit': bool(hits and not ignored),
                                    'matched_methods': sorted(hits) if not ignored else [],
                                    'ignored_by_original_reference': ignored})
                metrics[subset] = {'status': 'available', 'paths': paths, 'tp_paths': tp, 'recall': recall,
                                    'precision': precision, 'f1': 2*recall*precision/(recall+precision) if recall+precision else 0,
                                    'FDR': 1-precision if paths else None, 'alerts': len(values), 'raw_original': raw,
                                    'details': details}
            row.update(metric=metrics['retained'], target_cwe_metric=metrics['target-cwe'],
                       expected_cwe=target, false_alarm=bool(retained) if target is None else None,
                       non_target_cwe_candidates=sum(c['cwe'] != target for c in retained) if target else None,
                       wrong_cwe_position_hits=sum(d['position_hit'] and d['cwe'] != target
                                                  for d in metrics['retained']['details']) if target else None)
    aggregates = {arm: aggregate([row['metric'] for row in result_rows if row['arm'] == arm and not row['negative_control']])
                  for arm in ('A0', 'A5')}
    result = {'scope': 'FOUR_CASE_DEVELOPMENT_PILOT', 'reference_sha256': REFERENCE_SHA256,
              'cases': result_rows, 'J_K_aggregate': aggregates,
              'physical_requests': sum(row['statistics']['physical_requests'] for row in result_rows),
              'reported_tokens': sum(row['statistics']['reported_tokens'] for row in result_rows),
              'unsettled_reserved_tokens': sum(row['statistics']['unsettled_reserved_tokens'] for row in result_rows),
              'second_stage_started': False, 'full_120_started': False, 'monetary_cost_usd': None}
    verify(args.root/'detection.sha256', args.root)
    assert digest(reference) == REFERENCE_SHA256
    write(args.output/'results.json', result)
    files = sorted(path for path in args.output.rglob('*') if path.is_file())
    (args.output/'SHA256SUMS').write_text(''.join(
        f'{digest(path)}  {path.relative_to(args.output).as_posix()}\n' for path in files), encoding='utf-8')
    verify(args.output/'SHA256SUMS', args.output)
    print(json.dumps({'J_K_aggregate': aggregates, 'requests': result['physical_requests'],
                      'reported_tokens': result['reported_tokens']}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    main(parser.parse_args())
