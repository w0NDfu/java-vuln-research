"""Post-freeze scoring and accounting for the six R1 runs. No model transport."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sys


def load(path):
    return json.loads(Path(path).read_bytes())


def jsonl(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()] if path.exists() else []


def optional_json(path, default):
    return load(path) if path.exists() and path.stat().st_size else default


def observed_proofs(value):
    if isinstance(value, dict):
        if {'file', 'method_id', 'source', 'start_line', 'end_line'} <= set(value):
            yield value
        else:
            for item in value.values():
                yield from observed_proofs(item)
    elif isinstance(value, list):
        for item in value:
            yield from observed_proofs(item)


def measurements(parent, *, trusted=True):
    detector = parent/'detector'
    journal = jsonl(detector/'requests.jsonl')
    starts = [row for row in journal if row['event'] == 'request_started']
    responses = [row for row in journal if row['event'] == 'response']
    pending = []
    unsettled = 0
    charged = 0
    for row in journal:
        if row['event'] == 'request_started':
            pending.append(row)
        elif row['event'] == 'response':
            index = next(i for i, item in enumerate(pending) if item['request_key'] == row['request_key'])
            pending.pop(index)
            charged += row['charged_tokens']
            unsettled += int(type(row.get('usage', {}).get('total_tokens')) is not int)
    charged += sum(row['reserved_tokens'] for row in pending)
    unsettled += len(pending)
    runtime = optional_json(detector/'run.json', {}) if trusted else {}
    a1_summary = optional_json(detector/'a1/run.json', {}) if trusted else {}
    trace = jsonl(detector/'a1/trace.jsonl') if trusted else []
    proof_rows = [row for row in trace if row['event'] == 'source_read']
    worker_rows = optional_json(detector/'workers.json', []) if trusted else []
    workers, relations, consumers = [], set(), set()
    for worker in worker_rows:
        decisions = worker['decisions']
        local_proofs = []
        local_relations, local_consumers = set(), set()
        for row in decisions:
            local_proofs.extend(observed_proofs(row['result']))
            result_list = row['result'].get('results', [row['result']])
            for action, result in zip(row.get('actions', []), result_list):
                if action.get('action') != 'tool' or result.get('cached_observation'):
                    continue
                for relation in result.get('relations', []):
                    if relation.get('evidence_id'):
                        local_relations.add(relation['evidence_id'])
                        if action.get('tool') == 'inspect_consumers':
                            local_consumers.add(relation['evidence_id'])
        proof_rows.extend(local_proofs)
        relations.update(local_relations)
        consumers.update(local_consumers)
        responses_for_worker = [row for row in responses if row['role'] == worker['worker']]
        starts_for_worker = [row for row in starts if row['role'] == worker['worker']]
        failures_for_worker = [row for row in journal if row['event'] == 'request_failed'
                               and row['role'] == worker['worker']]
        workers.append({'worker': worker['worker'], 'starts': int(bool(starts_for_worker)),
                        'requests': len(starts_for_worker), 'responses': len(responses_for_worker),
                        'tokens': sum(row.get('usage', {}).get('total_tokens', 0) for row in responses_for_worker),
                        'legal_responses': sum(row['result'].get('status') != 'action_validation_error' for row in decisions),
                        'protocol_errors': sum(row['result'].get('status') == 'action_validation_error' for row in decisions),
                        'protocol_failure_tokens': worker.get('protocol_failure_tokens', 0),
                        'tool_action_attempts': sum(row.get('tool_action_attempts', 0) for row in decisions),
                        'actual_tool_executions': sum(row.get('actual_tool_executions', 0) for row in decisions),
                        'cache_hits': sum(row.get('cache_hits', 0) for row in decisions),
                        'source_anchors': sorted({(p['file'], p['start_line'], p['end_line']) for p in local_proofs}),
                        'relationship_evidence': sorted(local_relations), 'consumer_navigation_evidence': sorted(local_consumers),
                        'raw_proposals': worker.get('raw_proposals', []), 'stop_reason': worker.get('stop_reason'),
                        'transport_failures': failures_for_worker,
                        'execution_interruption': 'REQUEST_FAILED' if failures_for_worker else
                            'NOT_STARTED_AFTER_RUN_FAILURE' if not starts_for_worker and runtime.get('status') == 'PARTIAL' else None,
                        'closure_requests': sum(row.get('phase') == 'synthesis' for row in decisions)})
    raw_a1_proposals, a1_protocol_failure_tokens = [], 0
    for row in responses:
        if not row['role'].startswith('A1_'):
            continue
        try:
            parsed = json.loads(row['content'])
            if not isinstance(parsed, dict):
                raise ValueError('Expected object')
            fields = {'A1_discovery': ['leads'], 'A1_reasoning': ['candidates', 'requests', 'leads'],
                      'A1_verification': ['reviews']}[row['role']]
            if any(not isinstance(parsed.get(field, []), list) for field in fields):
                raise ValueError('Expected list')
            raw_a1_proposals.extend(parsed.get('candidates', []))
        except (ValueError, KeyError, TypeError):
            a1_protocol_failure_tokens += row.get('usage', {}).get('total_tokens', 0)
    candidates = optional_json(detector/'candidates-audit.json', []) if trusted else []
    retained = jsonl(detector/'benchmark-candidates.jsonl') if trusted else []
    budget_events = optional_json(detector/'budget-events.json', []) if trusted else []
    a1_closure_requests, a1_navigation = 0, {}
    for row in starts if trusted else []:
        if row['role'] != 'A1_reasoning':
            continue
        body = load(detector/row['request_file'])
        context = json.loads(body['messages'][1]['content'])
        a1_closure_requests += int(context.get('final_for_focus') is True)
        origin = context.get('focus', {}).get('method_id')
        offered = [(origin, neighbor) for neighbor in context.get('related_methods', [])]
        for retrieval in context.get('retrieval_results', []):
            offered.extend((retrieval.get('request', {}).get('entity_id'), neighbor)
                           for neighbor in retrieval.get('result', {}).get('neighbors', []))
        for source, neighbor in offered:
            if source and neighbor.get('method_id') and neighbor.get('relation'):
                relation = {'source_method_id': source, 'target_method_id': neighbor['method_id'],
                            'relation': neighbor['relation'], 'file': neighbor.get('file'),
                            'start_line': neighbor.get('start_line')}
                a1_navigation[json.dumps(relation, sort_keys=True)] = relation
    seed_tool_calls = a1_summary.get('tool_calls')
    validation_reads = None
    tool_attribution = 'a1_run_summary'
    if seed_tool_calls is None and runtime.get('tool_calls') is not None and not raw_a1_proposals and not any(w['raw_proposals'] for w in workers):
        # A seed exception can prevent A1's final summary. With no proposal there
        # were no candidate-validation reads; retain the shared execution total.
        seed_tool_calls = runtime['tool_calls']-sum(w['actual_tool_executions'] for w in workers)
        validation_reads = 0
        tool_attribution = 'shared_total_minus_worker_executions_no_candidate_proposals'
    elif seed_tool_calls is not None and runtime.get('tool_calls') is not None:
        validation_reads = runtime['tool_calls']-seed_tool_calls-sum(w['actual_tool_executions'] for w in workers)
    return {'runtime_status': runtime.get('status'), 'partial_reasons': runtime.get('partial_reasons', []),
            'a1_stop_reason': a1_summary.get('stop_reason'),
            'a1_final_for_focus_requests': a1_closure_requests if trusted else None,
            'a1_seed_tool_calls': seed_tool_calls,
            'tool_attribution_method': tool_attribution,
            'candidate_validation_source_reads': validation_reads,
            'runtime_reason': runtime.get('reason'), 'eligible_for_scoring': runtime.get('eligible_for_scoring', False),
            'requests': len(starts), 'responses': len(responses),
            'reported_tokens': sum(row.get('usage', {}).get('total_tokens', 0) for row in responses),
            'charged_or_reserved_tokens': charged, 'unsettled_requests': unsettled,
            'unsettled_reserved_tokens': sum(row['reserved_tokens'] for row in pending)+sum(
                row['charged_tokens'] for row in responses if type(row.get('usage', {}).get('total_tokens')) is not int),
            'protocol_failure_tokens': a1_protocol_failure_tokens+sum(w['protocol_failure_tokens'] for w in workers),
            'workers': workers, 'raw_a1_proposals': raw_a1_proposals,
            'raw_parseable_proposal_count': len(raw_a1_proposals)+sum(len(w['raw_proposals']) for w in workers),
            'artifact_trustworthy': trusted,
            'protocol_accepted_candidates': len(candidates) if trusted else None,
            'retained_candidates': len(retained) if trusted else None,
            'candidate_statuses': dict(Counter(c['status'] for c in retained)),
            'tool_calls': runtime.get('tool_calls'), 'source_anchors': sorted({(p['file'], p['start_line'], p['end_line'])
                                                                           for p in proof_rows}),
            'a1_submitted_navigation_relations': [a1_navigation[key] for key in sorted(a1_navigation)],
            'relationship_evidence': sorted(relations), 'consumer_navigation_evidence': sorted(consumers),
            'closure_requests': sum(w['closure_requests'] for w in workers),
            'verification_requests': sum(row['role'] == 'A1_verification' for row in starts),
            'allocation_transfers': [row for row in budget_events if row['event'] == 'allocation_transfer'],
            'final_budget': runtime.get('budget'), 'raw_candidates': candidates,
            'final_candidates': retained,
            'rescan_tasks': optional_json(detector/'rescan.json', []) if trusted else [],
            'monetary_cost_usd': None}


def main(args):
    code = args.snapshot/'code'
    sys.path[:0] = [str(code), str(code/'src'), str(code/'reproduction')]
    from research.next_stage.discovery_v2_pilot_20261111.launcher import verify, write, digest
    if (code/'research/next_stage/discovery_v2_r1_rerun/durable.py').exists():
        from research.next_stage.discovery_v2_r1_rerun.durable import verify, write
    status = load(args.root/'status.json')
    assert status['status'] in {'DETECTION_FROZEN', 'SHARED_DEFECT_PAUSE'}
    assert verify(args.root/'detection.sha256', args.root) > 0
    assert verify(args.snapshot/'code.sha256', code) > 0
    # Only this independent post-freeze process imports labels and original scoring.
    import pandas as pd
    from agentic_detection.scorer_conformance import REFERENCE_SHA256, declaration_ranges, to_sarif
    from agentic_detection.benchmark_track import aggregate
    from vecho_experiment.evaluation import labels
    reference = args.base/'agentic-path-builder-20261109/r12-benchmark-first/scorer-reference/evaluation_pipeline.py'
    assert digest(reference) == REFERENCE_SHA256
    spec = importlib.util.spec_from_file_location('r1_unmodified_iris', reference)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    inputs = load(args.root/'inputs.json')
    outcomes = load(args.root/'postmortem-outcomes.json') if (args.root/'postmortem-outcomes.json').exists() else load(args.root/'outcomes.json')
    args.output.mkdir(parents=True, exist_ok=False)
    original_set = args.base/'agentic-path-builder-20261109/fasttrack-a1-12-20261110/run-01'
    selection = {entry['key']: entry for entry in load(original_set/'experiment/private/selection.json')}
    result_rows = []
    for outcome in outcomes:
        key, arm = outcome['case'], outcome['arm']
        parent = args.root/'runs'/f"{outcome['index']:02d}-{key}-{arm}"
        trusted = outcome.get('artifact_trustworthy', True)
        stats = measurements(parent, trusted=trusted)
        item = inputs[key]
        control = key.startswith('negative_')
        row = {'index': outcome['index'], 'case': key, 'arm': arm, 'negative_control': control,
               'outcome': outcome, 'statistics': stats}
        result_rows.append(row)
        if not stats['eligible_for_scoring']:
            row['metric'] = {'status': 'unscorable', 'reason': 'No trustworthy final detector output'}
            continue
        fixes, target = [], None
        if not control:
            project = selection['case_'+key.lower()]['project']
            fixes, _ = labels(args.base/'dataset', project)
            target = 'CWE-'+str(int(project['cwe_id'].split('-')[-1]))
        directory = args.output/f"{outcome['index']:02d}-{key}-{arm}"; directory.mkdir()
        classes, methods = declaration_ranges(Path(item['source']))
        class_file, method_file = directory/'classes.csv', directory/'methods.csv'
        columns = ['file', 'name', 'start_line', 'end_line']
        pd.DataFrame(classes, columns=columns).to_csv(class_file, index=False)
        pd.DataFrame(methods, columns=columns).to_csv(method_file, index=False)
        pipeline = module.EvaluationPipeline(pd.DataFrame(fixes, columns=['file', 'class', 'method']),
                                             str(class_file), str(method_file), item['source'])
        fixed = {f"{f['file']}:{f['class']}:{f['method']}" for f in fixes if 'src/test' not in f['file']}
        for name, candidates in [('retained', stats['final_candidates']),
                                 ('target-cwe', [c for c in stats['final_candidates'] if c['cwe'] == target])]:
            payload = to_sarif(candidates)
            sarif = directory/(name+'.sarif'); write(sarif, payload)
            raw = pipeline.evaluate_sarif_result(str(sarif))
            paths, tp, recall = raw['num_paths'], raw['num_tp_paths_method'], int(raw['recall_method'])
            precision = tp/paths if paths else 0
            details = []
            for candidate, result in zip(candidates, payload['runs'][0]['results']):
                flow = result['codeFlows'][0]
                ignored = pipeline.ignore_code_flow(flow)
                passing = set(pipeline.extract_code_flow_passing_methods(pd.read_csv(class_file), pd.read_csv(method_file), flow))
                details.append({'candidate_id': candidate['candidate_path_id'], 'cwe': candidate['cwe'],
                                'position_hit': bool(passing&fixed and not ignored),
                                'matched_methods': sorted(passing&fixed) if not ignored else [],
                                'ignored_by_original_reference': ignored})
            metric = {'status': 'available', '#Detected': recall, 'recall': recall, 'paths': paths, 'tp_paths': tp,
                      'precision': precision, 'FDR': 1-precision if paths else None,
                      'f1': 2*precision*recall/(precision+recall) if precision+recall else 0,
                      'alerts': len(candidates), 'raw_original': raw, 'details': details}
            row['metric' if name == 'retained' else 'target_cwe_metric'] = metric
        # Coverage uses declarations and actual read ranges, independently of scored candidates.
        read_names, read_methods = set(), set()
        for file, first, last in stats['source_anchors']:
            matching = [m for m in methods if m['file'] == file and m['start_line'] <= first <= last <= m['end_line']]
            if not matching: continue
            method = min(matching, key=lambda m:m['end_line']-m['start_line'])
            read_methods.add((file, method['start_line'], method['end_line'], method['name']))
            owners = [c for c in classes if c['file'] == file and c['start_line'] <= method['start_line'] <= c['end_line']]
            if owners:
                owner = min(owners,key=lambda c:c['end_line']-c['start_line'])
                read_names.add(f"{file}:{owner['name']}:{method['name']}")
        row.update(expected_cwe=target, cwe_aligned_detected=row['target_cwe_metric']['recall'] if target else None,
                   target_method_count=len(fixed), target_methods_visited=sorted(read_names&fixed),
                   read_method_names=sorted(read_names), canonical_read_methods=sorted(read_methods),
                   wrong_cwe_position_hits=sum(d['position_hit'] and d['cwe'] != target for d in row['metric']['details']) if target else None,
                   negative_control_retained_candidates=stats['retained_candidates'] if control else None)
    pairs = []
    for key in ('J', 'K'):
        matches = {row['arm']: row for row in result_rows if row['case'] == key}
        if set(matches) != {'BASE', 'V2-R1'}:continue
        base, r1 = matches['BASE'], matches['V2-R1']
        if base['metric']['status'] != 'available' or r1['metric']['status'] != 'available':
            pairs.append({'case': key, 'comparison_available': False,
                          'new_target_hits': None, 'lost_target_hits': None,
                          'reason': 'A valid frozen paired detector output is unavailable'})
            continue
        base_hits = {m for d in base.get('metric', {}).get('details', []) for m in d['matched_methods']}
        r1_hits = {m for d in r1.get('metric', {}).get('details', []) for m in d['matched_methods']}
        pairs.append({'case': key, 'comparison_available': True, 'new_target_hits': sorted(r1_hits-base_hits),
                      'lost_target_hits': sorted(base_hits-r1_hits),
                      'new_read_methods': sorted(set(map(tuple,r1.get('canonical_read_methods', [])))-set(map(tuple,base.get('canonical_read_methods', [])))),
                      'lost_read_methods': sorted(set(map(tuple,base.get('canonical_read_methods', [])))-set(map(tuple,r1.get('canonical_read_methods', []))))})
    available_aggregate = {arm: aggregate([row['metric'] for row in result_rows if row['arm'] == arm
                                         and not row['negative_control']]) for arm in ('BASE', 'V2-R1')}
    paired_scorable = all(available_aggregate[arm]['scorable'] == 2 for arm in ('BASE', 'V2-R1'))
    paired_complete = paired_scorable and all(row['statistics']['runtime_status'] == 'COMPLETE'
                                             for row in result_rows if not row['negative_control'])
    result = {'scope': 'J_K_PAIRED_DIAGNOSTICS_WITH_SEPARATE_NEGATIVE_CONTROLS',
              'reference_sha256': REFERENCE_SHA256, 'cases': result_rows, 'paired_comparisons': pairs,
              'paired_benchmark_complete': paired_complete,
              'paired_outputs_scorable': paired_scorable,
              'valid_for_efficacy_comparison': paired_complete,
              'J_K_aggregate': available_aggregate if paired_complete else None,
              'available_case_aggregate': available_aggregate,
              'requests': sum(row['statistics']['requests'] for row in result_rows),
              'reported_tokens': sum(row['statistics']['reported_tokens'] for row in result_rows),
              'charged_or_reserved_tokens': sum(row['statistics']['charged_or_reserved_tokens'] for row in result_rows),
              'protocol_failure_tokens': sum(row['statistics']['protocol_failure_tokens'] for row in result_rows),
              'old_fees_included': False, 'offline_replay_included_as_new_detection': False,
              'second_stage_started': False, 'full_120_started': False, 'monetary_cost_usd': None}
    verify(args.root/'detection.sha256', args.root)
    assert digest(reference) == REFERENCE_SHA256
    write(args.output/'results.json', result)
    paths = sorted(path for path in args.output.rglob('*') if path.is_file())
    (args.output/'SHA256SUMS').write_text(''.join(f'{digest(path)}  {path.relative_to(args.output).as_posix()}\n' for path in paths))
    print(json.dumps({key: result[key] for key in ('J_K_aggregate', 'requests', 'reported_tokens', 'protocol_failure_tokens')}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--snapshot', type=Path, required=True)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    main(parser.parse_args())
