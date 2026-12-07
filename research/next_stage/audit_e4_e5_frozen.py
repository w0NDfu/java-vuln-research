"""Post-freeze diagnostic adapter. Its label-bearing output never feeds a detector."""
import argparse
import json
from pathlib import Path

from agentic_detection.a1_risk_lab import curate
from agentic_detection.r12_lab import verify
from agentic_detection.a1_risk_receipt import validate_sites
from java_vuln_research.work1_agent.repository.tools import RepositoryTools
from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols
from research.next_stage.run_e4_e5_offline import load, rows, write, canonical_read


def main():
    p=argparse.ArgumentParser();p.add_argument('--base',type=Path,required=True)
    p.add_argument('--frozen',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    count=verify(args.frozen/'detector.sha256',args.frozen)
    history=args.base/'agentic-path-builder-20261109/fasttrack-a1-12-20261110/run-01'
    scores={r['key']:r for r in load(history/'twelve-case-results.json')['cases']}
    reports=[]
    for case in curate(history):
        if case['key'] not in {'case_j','case_k','project_fresh_fixed','case_m'}:
            continue
        directory=args.frozen/case['key']
        source=Path(case['source'])
        symbols=JavaSymbols(RepositoryTools.open(source).index)
        proofs=rows(Path(case['frozen'])/'source-evidence.jsonl')
        baseline,aliases=canonical_read(symbols,proofs)
        sites=load(directory/'risk-sites.json')['sites']
        validate_sites(sites,source,{r['evidence_id']:r for r in proofs})
        # Only here, after verifying the detector-side freeze, read target metadata.
        score=scores[case['key']]
        labels={tuple(t) for t in score['metric']['targets']}
        target_methods={}
        for m in symbols.methods.values():
            label=(m.repository_relative_path,m.enclosing_type.rsplit('.',1)[-1],m.simple_name)
            if label in labels:
                target_methods[m.entity_id]=label
        def covered(methods):
            return {target_methods[m] for m in methods if m in target_methods}
        arms=[]
        for arm in ('A0','A1','A2','A3'):
            metrics=load(directory/arm/'metrics.json')
            unread=set(metrics['A1_unread_method_ids'])
            navigation=load(directory/arm/'navigation.json')
            read=set(metrics['read_method_ids'])
            new=[]
            for method_id in sorted(unread):
                m=symbols.methods[method_id]
                new.append({'callable':symbols.describe(m),'risk_sites':[s['risk_site_id'] for s in sites
                            if s['canonical_callable_id']==method_id],
                            'matched_diagnostic_label':method_id in target_methods})
            arms.append({'arm':arm,'new_method_details':new,'new_labeled_methods':len(covered(unread)),
                         'target_method_reads':len(covered(baseline|read)),'target_total':len(labels),
                         'actual_model_target_reads':len(covered(baseline)),
                         'actual_model_target_reads_unchanged':True,
                         'offline_tool_read_is_not_model_context':True})
        contracts=load(directory/'automatic-contracts.json')
        reports.append({'key':case['key'],'baseline_primary':score['metric'],
                        'baseline_typed':score['target_cwe_metric'], 'baseline_requests':score['requests'],
                        'baseline_tokens':score['tokens'],'target_methods':[symbols.describe(symbols.methods[m]) for m in target_methods],
                        'baseline_target_reads':len(covered(baseline)),'target_total':len(labels),
                        'automatic_contracts':len(contracts['packages']), 'context_controls':contracts.get('context_controls'),
                        'arms':arms})
    write(args.output,{'detector_freeze_verified_files':count,'diagnostic_only':True,
                       'labels_not_used_by_detector':True,'cases':reports,'model_requests':0,'model_tokens':0})


if __name__=='__main__':main()
