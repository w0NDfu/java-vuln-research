"""Apply the pinned original IRIS scorer after every detection arm has closed."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import time


ARMS = ('interface_only','automatic_resources')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()] if path.is_file() else []


def write(path, value):
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')


def verified(directory):
    manifest = directory/'SHA256SUMS'
    if not manifest.is_file():
        return set()
    names = set()
    for line in manifest.read_text(encoding='utf-8').splitlines():
        expected, name = line.split('  ',1)
        file = directory/name
        if (name in names or not file.resolve().is_relative_to(directory.resolve())
                or not file.is_file() or sha(file)!=expected):
            return set()
        names.add(name)
    return names


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name,path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def arm_summary(directory, closure, pair_hash, sample, arm):
    members = verified(directory)
    if closure is None:
        return {'status':'NOT_STARTED','ledger':{},'score':None}
    if not members or not {'arm.json','finished.json'}<=members:
        return {'status':'UNSEALED_OR_CORRUPT','ledger':closure.get('ledger',{}),'score':None}
    manifest, finish = read(directory/'arm.json'),read(directory/'finished.json')
    if (manifest['pair_sha256']!=pair_hash or manifest['sample']!=sample or manifest['arm']!=arm
            or not finish['inputs_unchanged']):
        return {'status':'INTEGRITY_FAILURE','ledger':finish['ledger'],'score':None}
    trace, journal = rows(directory/'trace.jsonl'),rows(directory/'requests.jsonl')
    response = [row for row in journal if row['event']=='response']
    reported_cost = [r.get('metadata',{}).get('reported_cost') for r in response]
    costs_complete = (len(response)==finish['ledger']['physical_requests']
                      and all(type(x) in (int,float) for x in reported_cost))
    exposure = read(directory/'resource-exposure.json')
    candidates = rows(directory/'candidates.jsonl')
    reviews = rows(directory/'reviews.jsonl')
    retained = rows(directory/'benchmark-candidates.jsonl')
    final_run = read(directory/'run.json') if 'run.json' in members else {}
    submitted_resource = sorted({c['candidate_path_id'] for c in candidates
                                 if any(n.get('location_kind')=='RESOURCE' for n in c['ordered_nodes'])})
    retained_resource = sorted({c['candidate_path_id'] for c in retained
                                if any(n.get('location_kind')=='RESOURCE' for n in c['ordered_nodes'])})
    status = finish['status']
    if status=='COMPLETE' and not {'benchmark-candidates.jsonl','candidates.jsonl','reviews.jsonl','run.json'}<=members:
        status = 'INCOMPLETE_OUTPUT'
    return {'status':status,'stop_reason':final_run.get('stop_reason') or finish.get('error'),
            'ledger':finish['ledger'],'elapsed_seconds':finish['elapsed_seconds'],
            'reported_model_cost':sum(reported_cost) if costs_complete else None,
            'prompt_tokens_reported':sum(r.get('usage',{}).get('prompt_tokens',0) for r in response),
            'completion_tokens_reported':sum(r.get('usage',{}).get('completion_tokens',0) for r in response),
            'tool_calls':final_run.get('tool_calls'),'resource_exposure':exposure,
            'resource_deliveries':[r for r in trace if r['event'] in ('resource_delivery','resource_delivery_unconfirmed')],
            'resource_candidates':submitted_resource,'retained_resource_candidates':retained_resource,
            'accepted':len(candidates) if 'candidates.jsonl' in members else None,
            'retained':len(retained) if 'benchmark-candidates.jsonl' in members else None,
            'candidate_validation_failures':sum(r['event']=='candidate_rejected_protocol' for r in trace),
            'reviews':{v:sum(r['verdict']==v for r in reviews) for v in ('REJECTED','RETAIN_UNCONFIRMED')},
            'unreviewed':len(candidates)-len(reviews) if 'candidates.jsonl' in members else None,
            'semantic_confirmed':None,'score':None}


def score(directory, output, pipeline, adapter, fixes, expected_cwe, class_frame, method_frame):
    candidates = rows(directory/'benchmark-candidates.jsonl')
    sarif = adapter.to_sarif(candidates)
    sarif_path = output/'retained.sarif'
    write(sarif_path,sarif)
    raw = pipeline.evaluate_sarif_result(str(sarif_path))
    targets = {':'.join([r['file'],r['class'],r['method']]) for r in fixes if 'src/test' not in r['file']}
    location, aligned = [], []
    for candidate,result in zip(candidates,sarif['runs'][0]['results'],strict=True):
        flow = result['codeFlows'][0]
        if pipeline.ignore_code_flow(flow):
            continue
        hits = sorted(set(pipeline.extract_code_flow_passing_methods(class_frame,method_frame,flow))&targets)
        if hits:
            hit = {'candidate_id':candidate['candidate_path_id'],'matched_methods':hits}
            location.append(hit)
            if candidate['cwe']==expected_cwe:
                aligned.append(hit)
    paths, tp, detected = raw['num_paths'],raw['num_tp_paths_method'],int(raw['recall_method'])
    precision = tp/paths if paths else 0
    result = {'original_iris':raw,'#Detected':detected,'FDR':1-precision if paths else None,
              'F1':2*precision*detected/(precision+detected) if precision+detected else 0,
              'scored_paths':paths,'position_hits':location,'cwe_aligned_hits':aligned,
              'semantic_confirmed':0,'semantic_basis':'A1 Verification retains unconfirmed candidates or rejects them.'}
    write(output/'original.json',result)
    return result


def main(root, batch):
    state = batch/'batch-status.json'
    while not state.is_file() or read(state)['status']=='RUNNING':
        time.sleep(15)
    closure = read(state)
    if closure['status'] not in ('DETECTION_CLOSED','HALTED_INTEGRITY'):
        raise ValueError('Detection batch has no closed receipt.')
    pair = read(root/'pair.json')
    pair_hash = sha(root/'pair.json')
    if pair_hash!=closure['pair_sha256']:
        raise ValueError('Closed batch manifest mismatch.')
    finished = {(r['sample'],r['arm']):r for r in closure['completed']}
    all_arms = {(s,a) for s in pair['sample_order'] for a in ARMS}
    if set(finished)|{(r['sample'],r['arm']) for r in closure['not_started']}!=all_arms:
        raise ValueError('Closure does not account for all frozen arms.')
    detection = batch/'detection'
    cases = {s:{'split':pair['samples'][s]['split'],
                **{a:arm_summary(detection/s/a,finished.get((s,a)),pair_hash,s,a) for a in ARMS}}
             for s in pair['sample_order']}
    output = batch/'offline-scoring'
    output.mkdir(exist_ok=False)
    lab = root.parents[1]
    code = root.parent/'fasttrack-a1-source-supplement-20261111/verification-timeout-fix-01/code/reproduction'
    sys.path[:0] = [str(root/'src'),str(code)]
    reference = Path(pair['scorer']['reference'])
    adapter_file = Path(pair['scorer']['adapter'])
    assert sha(reference)==pair['scorer']['sha256'] and sha(adapter_file)==pair['scorer']['adapter_sha256']
    if any(c[a]['status']=='COMPLETE' for c in cases.values() for a in ARMS):
        import pandas as pd
        from vecho_experiment.evaluation import labels
        from java_vuln_research.work1_agent.a1_resource_experiment import bindings
        adapter = load_module('frozen_iris_adapter',adapter_file)
        iris = load_module('original_iris',reference)
        for sample,case in cases.items():
            if not any(case[a]['status']=='COMPLETE' for a in ARMS):
                continue
            row = pair['samples'][sample]
            if bindings(row['inputs'])!=row['bindings']:
                for arm in ARMS:
                    case[arm]['status']='SCORING_INPUT_INTEGRITY_FAILURE'
                continue
            source = Path(row['inputs']['repository'])
            project_file = source.parent.parent/'private/pool-items'/(source.name+'.json')
            project = read(project_file)['project']
            fixes,_ = labels(lab/'dataset',project)
            if not fixes:
                for arm in ARMS:
                    if case[arm]['status']=='COMPLETE':
                        case[arm]['scoring_status']='LABELS_UNAVAILABLE'
                continue
            cwe = 'CWE-'+str(int(project['cwe_id'].split('-')[-1]))
            directory = output/sample
            directory.mkdir()
            columns = ['file','name','start_line','end_line']
            classes, methods = adapter.declaration_ranges(source)
            class_frame, method_frame = pd.DataFrame(classes,columns=columns),pd.DataFrame(methods,columns=columns)
            class_file, method_file = directory/'classes.csv',directory/'methods.csv'
            class_frame.to_csv(class_file,index=False)
            method_frame.to_csv(method_file,index=False)
            pipeline = iris.EvaluationPipeline(pd.DataFrame(fixes),str(class_file),str(method_file),str(source))
            for arm in ARMS:
                if case[arm]['status']=='COMPLETE':
                    (directory/arm).mkdir()
                    case[arm]['score'] = score(detection/sample/arm,directory/arm,pipeline,adapter,fixes,cwe,
                                               class_frame,method_frame)
                    case[arm]['semantic_confirmed'] = case[arm]['score']['semantic_confirmed']
                    assert verified(detection/sample/arm)
    groups = {'gained':[],'lost':[],'same':[],'not_paired':[]}
    for sample,case in cases.items():
        left,right = (case[a] for a in ARMS)
        left_score,right_score = left['score'],right['score']
        if case['split']=='comparison':
            if left_score is None or right_score is None:
                groups['not_paired'].append(sample)
            else:
                difference = right_score['#Detected']-left_score['#Detected']
                groups['gained' if difference>0 else 'lost' if difference<0 else 'same'].append(sample)
        if left_score is not None and right_score is not None:
            case['metric_delta'] = {k:right_score[k]-left_score[k]
                                    if left_score[k] is not None and right_score[k] is not None else None
                                    for k in ('#Detected','FDR','F1')}
    write(output/'results.json',{'pair_sha256':pair_hash,'batch_status':closure['status'],
                                'cases':cases,'comparison_groups':groups})
    print(json.dumps(groups))


if __name__=='__main__':
    main(*(Path(p).resolve() for p in sys.argv[1:]))
