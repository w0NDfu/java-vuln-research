"""All twelve frozen inputs, unchanged IRIS reference, zero inference calls."""
import argparse
import importlib.util
import json
from pathlib import Path
from agentic_detection.a3_audit import load, jsonl, write, sha, verify
from agentic_detection.scorer_conformance import REFERENCE_SHA256, to_sarif
from agentic_detection.benchmark_track import predictions, aggregate
from vecho_experiment.evaluation import labels, evaluate


def main():
    import pandas as pd
    p=argparse.ArgumentParser();p.add_argument('--base',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    args=p.parse_args();base=args.base;out=args.output
    parent=base/'agentic-path-builder-20261109';old=parent/'fasttrack-a1-12-20261110/run-01'
    ref=parent/'r12-benchmark-first/scorer-reference/evaluation_pipeline.py';assert sha(ref)==REFERENCE_SHA256
    spec=importlib.util.spec_from_file_location('readonly_original_iris',ref);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    items=load(old/'private/old-selection.json')+load(old/'experiment/private/selection.json')
    rows=[];metrics=[]
    for item in items:
        key=item['key'];experiment=Path(item.get('reuse_experiment',str(old/'experiment')))
        frozen=Path(load(experiment/'runs'/key/'outcome.json')['output'])
        fixes,_=labels(base/'dataset',item['project']);directory=out/'scorer'/key;directory.mkdir(parents=True)
        tables=old/'original-reference'/key
        pipeline=module.EvaluationPipeline(pd.DataFrame(fixes),str(tables/'classes.csv'),str(tables/'methods.csv'),item['source'])
        submitted=jsonl(frozen/'candidates.jsonl');retained=jsonl(frozen/'benchmark-candidates.jsonl')
        supported={r['candidate_path_id'] for r in jsonl(frozen/'reviews.jsonl') if r.get('verdict')=='SUPPORTED'}
        target='CWE-'+str(int(item['project']['cwe_id'].split('-')[-1]))
        subsets={'submitted':submitted,'retained':retained,'strict':[c for c in submitted if c['candidate_path_id'] in supported],
                 'target-cwe':[c for c in retained if c['cwe']==target]}
        for name,values in subsets.items():
            sarif=directory/(name+'.sarif');write(sarif,to_sarif(values))
            original=pipeline.evaluate_sarif_result(str(sarif));compatible=evaluate(item['source'],predictions(values),fixes)
            n=original['num_paths'];tp=original['num_tp_paths_method'];rec=int(original['recall_method']);precision=tp/n if n else 0
            expected={'alerts':len(values),'paths':n,'tp_paths':tp,'recall':rec,'precision':precision,
                      'FDR':1-precision if n else None,'f1':2*rec*precision/(rec+precision) if rec+precision else 0}
            actual={k:compatible[k] for k in expected if k!='FDR'};actual['FDR']=1-compatible['precision'] if compatible['paths'] else None
            row={'key':key,'subset':name,'original':expected,'compatible':actual,'equal':expected==actual,
                 'raw_original':original,'ignored_paths':compatible.get('ignored_paths',0),'frozen_candidate_sha256':sha(frozen/('benchmark-candidates.jsonl' if name in ('retained','target-cwe') else 'candidates.jsonl'))}
            rows.append(row)
            if name=='retained':metrics.append(compatible)
    assert sha(ref)==REFERENCE_SHA256
    result={'reference_sha256':sha(ref),'reference_modified':False,'cases':12,'checks':rows,
            'all_equal':all(r['equal'] for r in rows),'aggregate':aggregate(metrics),'model_requests':0,'model_tokens':0}
    write(out/'scorer-differential.json',result)
    print(json.dumps({k:v for k,v in result.items() if k!='checks'}))


if __name__=='__main__':main()
