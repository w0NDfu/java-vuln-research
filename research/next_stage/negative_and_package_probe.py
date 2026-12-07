"""Two source negative controls and an offline Active Evidence Package estimate."""
import argparse
import json
from pathlib import Path

from evidence_retrieval import EvidenceRetrieval
from prepare_k_e1 import offline_encoder
from seal_k_e1 import load, sha, write


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True)
    args=parser.parse_args()
    from java_vuln_research.work1_agent.repository.tools import RepositoryTools
    from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols
    root=args.root
    output=root/'e2-controls-and-package-01'
    output.mkdir(mode=0o700)
    source=output/'source'
    source.mkdir()
    (source/'Negative.java').write_text('''class Negative {
  void logOnly(String value) { System.out.println(value); }
  void modelOnly(Model model, String value) { model.addAttribute("message", value); }
}
''',encoding='utf-8')
    graph=output/'graph.csv'
    graph.write_text('kind,file,line,col,target_file,target_line,target_col,detail\n',encoding='utf-8')
    symbols=JavaSymbols(RepositoryTools.open(source).index)
    engine=EvidenceRetrieval(source,symbols,graph,enabled=True)
    controls=[]
    for method,kind in [('logOnly(String)','framework_consumer'),('modelOnly(Model,String)','template_binding')]:
        methods=symbols.resolve('Negative.'+method)
        assert len(methods)==1
        result=engine.query(method_id=methods[0].entity_id,query_type=kind)
        assert result['status']=='unknown' and result['relations']==[]
        controls.append({'method':symbols.describe(methods[0]),'query':kind,'result':result})
    write(output/'negative-controls.json',controls)
    original=json.loads(load(root/'e1-factorial-01/A.request.json')['messages'][1]['content'])
    package={
        'current_hypothesis':original['focus'],
        'source_evidence':original['source_evidence'],
        'existing_candidates':original['existing_candidates'],
        'confirmed_relations':[],
        'critical_conditions':['Actual production caller and browser interpretation context must be established independently.'],
        'unresolved_questions':json.loads(load(root/'e1-factorial-01/B.request.json')['messages'][1]['content'])['e1_missing_evidence'],
        'evidence_references':[p['evidence_id'] for p in original['source_evidence']],
        'history_binding':{'original_context_sha256':load(root/'e1-factorial-01/receipt.json')['historical_context_sha256'],
                          'trace_sha256':load(root/'e1-factorial-01/receipt.json')['trace_sha256']},
        'requires_source_request':True}
    assert package['source_evidence']==original['source_evidence']
    assert package['existing_candidates']==original['existing_candidates']
    encoding=offline_encoder()
    assert encoding
    estimate=lambda data:len(encoding.encode(json.dumps(data,ensure_ascii=False),disallowed_special=()))
    before,after=estimate(original),estimate(package)
    write(output/'active-evidence-package.json',package)
    write(output/'package-estimate.json',{'original_context_estimated_tokens':before,
        'package_estimated_tokens':after,'estimated_reduction_fraction':1-after/before,
        'all_original_source_windows_preserved':True,'candidate_summary_list_preserved':True,
        'new_model_requests':0,'observed_model_token_saving':None,'observed_detection_change':None,
        'status':'OFFLINE_INPUT_SIZE_ESTIMATE_ONLY',
        'limitation':'Recent observations and static navigation are replaced by archive references. A consumer model would need explicit on-demand retrieval and an authorized quality comparison.'})
    (output/'frozen.sha256').write_text(''.join(f'{sha(f)}  {f.relative_to(output)}\n' for f in sorted(output.rglob('*')) if f.is_file()),encoding='utf-8')
    print(json.dumps(load(output/'package-estimate.json'),indent=2))


if __name__=='__main__':
    main()
