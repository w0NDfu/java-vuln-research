from java_vuln_research.work1_agent.optimization_shadow import OptimizationOptions, coverage_recovery, completion_sidecar


def site(method='other',cwe='CWE-78',read=False):
    return {'method_id':method,'file':'Other.java','line':4,'source_sha256':'abc',
            'api_owner':'java.lang.Runtime','api_method':'exec','already_read':read,
            'cwe_hypotheses':[{'cwe':cwe}],'coverage':[], 'expression':'runtime.exec(input)',
            'arguments':['input'],'evidence_ids':['read-1'] if read else []}


def test_explicit_flags_preserve_default_and_unchanged_inputs():
    assert OptimizationOptions.configuration('B0')==OptimizationOptions()
    assert OptimizationOptions.configuration('B1').read_repair
    assert not OptimizationOptions.configuration('B1').coverage_recovery
    assert OptimizationOptions.configuration('B3').candidate_completion
    assert coverage_recovery([], [site()], set())==[]
    assert completion_sidecar([site(read=True)])==[]


def test_two_zero_yield_turns_and_real_unread_distinct_target():
    turns=[{'method_id':'focus','trace_index':i,'new_sources':0} for i in range(5)]
    sites=[site()]
    proposals=coverage_recovery(turns,sites,set(),enabled=True)
    assert len(proposals)==1 and proposals[0]['trigger_trace_index']==1
    assert proposals[0]['new_entities']==['other']
    assert coverage_recovery(turns,sites,{'other'},enabled=True)==[]
    assert coverage_recovery(turns,sites,set(),enabled=True,related={'focus':['other']})==[]
    assert sites==[site()]
    assert coverage_recovery([{**t,'new_sources':1} for t in turns],sites,set(),enabled=True)==[]


def test_completion_requires_read_evidence_and_never_retags_or_synthesizes():
    s=site(read=True)
    records=completion_sidecar([s,site('unread')],enabled=True)
    assert len(records)==1 and records[0]['status']=='UNRESOLVED_HYPOTHESIS'
    assert not records[0]['candidate_created']
    assert records[0]['cwe']=='CWE-78'
    assert s==site(read=True)
    covered={**s,'coverage':[{'cwe':'CWE-78','candidate_ids':['old']} ]}
    assert completion_sidecar([covered],enabled=True)==[]
    different={**s,'coverage':[{'cwe':'CWE-22','candidate_ids':['old']} ]}
    assert len(completion_sidecar([different],enabled=True))==1
