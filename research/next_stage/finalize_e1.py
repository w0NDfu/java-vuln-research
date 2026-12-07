"""Seal E1 readout and offline prototypes after all authorized requests stop."""
import argparse
from pathlib import Path

from seal_k_e1 import load, sha, verify, write


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True)
    args=parser.parse_args();root=args.root
    frozen=root/'e1-factorial-01'
    verified={'input_files':verify(frozen/'frozen.sha256',frozen)}
    for name in ('e1-online-01','e1-d-retry-01'):
        verified[name]=verify(root/name/'execution.sha256',root/name)
    verified['candidate_audit']=verify(root/'e1-offline-audit-02/audit.sha256',root/'e1-offline-audit-02')
    for name in ('e2-e3-offline-02','e2-controls-and-package-01'):
        verified[name]=verify(root/name/'frozen.sha256',root/name)
    original=load(root/'e1-online-01/execution.json')
    retry=load(root/'e1-d-retry-01/execution.json')
    audit=load(root/'e1-offline-audit-02/candidate-audit.json')
    attempts=original['arms']+retry['arms']
    statuses={x['arm']:x for x in audit['cases']}
    assert [x['status'] for x in attempts]==['COMPLETED','COMPLETED','PROVIDER_FAILURE','COMPLETED']
    assert statuses['C']['candidate_validation'][0]['state']=='ACCEPTED_UNCONFIRMED'
    assert statuses['D']['candidate_validation'][0]['state']=='ACCEPTED_UNCONFIRMED'
    assert len(statuses['D']['proposed_tool_requests'])==1
    e2=load(root/'e2-e3-offline-02/results.json')
    for case in e2['cases']:
        key=case['key']
        assert load(root/f'e2-e3-offline-01/{key}/query-results.json')==load(root/f'e2-e3-offline-02/{key}/query-results.json')
    assert len(load(root/'e2-controls-and-package-01/negative-controls.json'))==2
    comparison={'status':'E1_COMPLETED_WITH_D_TIMEOUT_AND_EXPLICIT_RETRY','arm_A':'exact historical response reused',
        'successful_model_responses':3,'physical_new_requests':4,
        'provider_reported_tokens':sum(x.get('reported_tokens') or 0 for x in attempts),
        'provider_usage_unknown_requests':sum(x.get('reported_tokens') is None for x in attempts),
        'unknown_usage_reserved_tokens':sum(x['charged_or_reserved_tokens'] for x in attempts if x.get('reported_tokens') is None),
        'charged_or_reserved_tokens':sum(x['charged_or_reserved_tokens'] for x in attempts),
        'request_wait_seconds':round(sum(x['duration_s'] for x in attempts),3),
        'timeouts':1,'extra_retry_requests':1,'historical_prefix':load(frozen/'evidence-cost.json')['prefix'],
        'D_total_logical_requests_including_failed_request':19,'D_logical_tokens_including_failed_reserve':203543,
        'D_total_logical_provider_seconds_including_failure':445.928,
        'per_arm_original_request_token_budgets_respected':True,
        'A1_historical_case_k_cost':{'requests':28,'tokens':276557},
        'arm_outcomes':audit['cases'],'new_model_driven_tool_calls':0,
        'effect_readout':{'gap_list_only':'No new candidate observed',
            'dependency_supplement':'C and D explicitly used the pinned dependency fact and proposed a source-anchored conditional candidate',
            'gap_list_increment_over_supplement':'One unexecuted graph proposal in D. Stable benefit not established.',
            'causal_limitations':['One successful response per arm','D had a transport timeout and later independent retry',
                                 'Versioned source, documentation and probe observation were combined as one supplement'],
            'production_input_or_consumer_invented_on_manual_review':False,
            'known_detection_metrics_changed':False},
        'E2':{'queries':sum(x['query_count'] for x in e2['cases']),
              'production_framework_consumers_recovered':e2['production_framework_consumers_recovered'],
              'template_bindings_closed':e2['template_bindings_closed'],
              'full_new_navigation_semantic_truth_audited':False},
        'E3':{'cache_off_executions':sum(x['cache_off_executions'] for x in e2['cases']),
              'cache_on_executions':sum(x['cache_on_executions'] for x in e2['cases']),
              'cache_result_equality':all(x['cache_outputs_exactly_equal'] for x in e2['cases']),
              'model_token_saving_measured':False,'cache_graph_binding_version_outputs_equal':True,
              'active_package_estimate':load(root/'e2-controls-and-package-01/package-estimate.json')},
        'CWE':load(root/'e2-e3-offline-02/cwe-diagnosis.json'),
        'verified_artifact_counts':verified,
        'decision':'Retain A1; retain contract retrieval and cache as opt-in prototypes. Do not advance to 120 cases.'}
    assert comparison['provider_reported_tokens']==56227
    assert comparison['charged_or_reserved_tokens']==76346
    write(root/'e1-comparison.json',comparison)
    print({k:v for k,v in comparison.items() if k in ('status','physical_new_requests','provider_reported_tokens',
          'unknown_usage_reserved_tokens','charged_or_reserved_tokens','request_wait_seconds','decision')})


if __name__=='__main__':
    main()
