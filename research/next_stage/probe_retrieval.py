"""Offline E2/E3 checks over read callables, without benchmark target locations."""
import argparse
from collections import Counter
import json
from pathlib import Path
import time

from evidence_retrieval import EvidenceCache, EvidenceRetrieval, RULE_VERSION, cwe_diagnostic
from seal_k_e1 import load, sha, verify, write


def read_jsonl(path):
    return [json.loads(row) for row in path.read_text().splitlines() if row]


def method_for_proof(symbols, proof):
    matches = [m for m in symbols.by_file[proof['file']] if
               m.start_line <= proof['start_line'] <= proof['end_line'] <= m.end_line]
    if not matches:
        return None
    smallest = min(m.end_line-m.start_line for m in matches)
    matches = [m for m in matches if m.end_line-m.start_line==smallest]
    return matches[0] if len(matches)==1 else None


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--base',type=Path,required=True)
    parser.add_argument('--output-name',default='e2-e3-offline-01')
    args=parser.parse_args()
    from agentic_detection.validate import tree_hash
    from java_vuln_research.work1_agent.repository.tools import RepositoryTools
    from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols
    root,base=args.root,args.base
    parent=base/'agentic-path-builder-20261109'
    history=parent/'fasttrack-a1-12-20261110/run-01'
    if not args.output_name.startswith('e2-e3-offline-') or Path(args.output_name).name!=args.output_name:
        raise ValueError('Use an independent offline output name')
    output=root/args.output_name
    output.mkdir(mode=0o700)
    items=load(history/'private/old-selection.json')+load(history/'experiment/private/selection.json')
    # Curator strips all project/label metadata before constructing analysis inputs.
    inputs=[]
    for opaque_key in ('case_j','case_k','project_fresh_fixed','case_m'):
        item=next(x for x in items if x['key']==opaque_key)
        experiment=Path(item.get('reuse_experiment',history/'experiment'))
        job=experiment/'runs'/opaque_key
        outcome=load(job/'outcome.json')
        source=Path(item['source'])
        source_sha=tree_hash(source)
        assert source_sha==outcome['static']['source_tree_sha256']
        graph=Path(outcome['static']['graph'])
        assert sha(graph)==outcome['static']['graph_sha256']
        inputs.append({'key':opaque_key,'source':source,'source_sha':source_sha,'graph':graph,
                       'frozen':Path(outcome['output'])})
    receipts=[]
    for item in inputs:
        started=time.monotonic()
        source,frozen=item['source'],item['frozen']
        symbols=JavaSymbols(RepositoryTools.open(source).index)
        proofs=read_jsonl(frozen/'source-evidence.jsonl')
        methods={m.entity_id:m for proof in proofs if (m:=method_for_proof(symbols,proof)) is not None}
        dependencies=[]
        if item['key']=='case_k':
            supplement=json.loads(load(root/'e1-factorial-01/C.request.json')['messages'][1]['content'])['e1_supplemental_facts']
            # This row is explicitly curated and version-pinned for mechanism diagnosis.
            caller=symbols.resolve('org.apache.sling.xss.impl.XSSAPIImpl.encodeForJSString(String)')
            assert len(caller)==1
            dependencies=[{'caller_method_id':caller[0].entity_id,'api_coordinate':'Encode.forJavaScriptSource',
                'source_text':next(p['source'] for p in proofs if 'Encode.forJavaScriptSource' in p['source']),
                'dependency':supplement['dependency'],'evidence':supplement['source_evidence']}]
        engine=EvidenceRetrieval(source,symbols,item['graph'],dependencies,enabled=True)
        dependency_binding={entry['dependency']['coordinate']:entry['dependency']['sources_jar_sha256'] for entry in dependencies}
        queries=[]
        for method in sorted(methods.values(),key=lambda m:(m.repository_relative_path,m.start_line)):
            context={'consumer':'unspecified','runtime_binding':'unknown'}
            for query_type in ('api_contract','dynamic_dispatch','framework_consumer','template_binding'):
                queries.append({'method_id':method.entity_id,'query_type':query_type,'context':context})
            # Return-site coordinate is a value-specific anchor, not merely a method name.
            node=engine._declaration(method)
            stack=[node] if node is not None else []
            while stack:
                current=stack.pop()
                if current.type=='return_statement' and current.named_children:
                    value=current.named_children[0]
                    queries.append({'method_id':method.entity_id,'query_type':'value_consumer','direction':'backward',
                        'slot':{'kind':'return','line':value.start_point.row+1,'column':value.start_point.column+1},'context':context})
                    break
                stack.extend(current.named_children)
            if len(queries)>=128:
                queries=queries[:128]
                break
        off=EvidenceCache(output/item['key']/'cache-off')
        on=EvidenceCache(output/item['key']/'cache-on',enabled=True)
        results=[]
        for query in queries:
            key={'source_sha256':item['source_sha'],'dependencies':dependency_binding,'method_id':query['method_id'],
                 'slot':query.get('slot'),'context':{'analysis':query['context'],
                    'direction':query.get('direction','forward'),'limit':query.get('limit',8),
                    'codeql_graph_sha256':engine.graph_hash},
                 'query_type':query['query_type'],'rule_version':RULE_VERSION}
            # Both cache modes receive identical queries twice and return identical full evidence objects.
            operation=lambda query=query:engine.query(**query)
            a,b=off.fetch(key,operation),on.fetch(key,operation)
            c,d=off.fetch(key,operation),on.fetch(key,operation)
            assert a==b==c==d
            results.append({'query':query,'result':a})
        target_ids=set()
        types=Counter()
        for row in results:
            for relation in row['result'].get('relations',[]):
                assert relation['evidence'] and relation['applicable_conditions'] and relation['provenance']['rule_version']==RULE_VERSION
                types[relation['relation_type']]+=1
                target=relation['target']
                method_id=target.get('method_id') or target.get('canonical_callable_id')
                if method_id and method_id not in methods:
                    target_ids.add(method_id)
        directory=output/item['key']
        directory.mkdir(exist_ok=True)
        write(directory/'query-results.json',results)
        record={'key':item['key'],'source_sha256':item['source_sha'],'graph_sha256':sha(item['graph']),
            'query_count':len(queries),'status_counts':dict(Counter(x['result']['status'] for x in results)),
            'relations_by_type':dict(types),'new_unread_methods':[symbols.describe(symbols.methods[mid]) for mid in sorted(target_ids)],
            'cache_off_executions':off.executions,'cache_on_executions':on.executions,'cache_hits':on.hits,
            'cache_outputs_exactly_equal':True,'method_queries_derived_from':'frozen source windows, not benchmark targets',
            'candidate_file_sha256_before_and_after':sha(frozen/'benchmark-candidates.jsonl'),
            'candidate_pool_changed':False,'model_requests':0,'model_tokens':0,
            'elapsed_seconds':round(time.monotonic()-started,3)}
        receipts.append(record)
        write(directory/'receipt.json',record)
    state=load(root/'e1-factorial-01/evidence-state.json')
    diagnoses=[{'hypothesis_id':entry['hypothesis_id'],**cwe_diagnostic(entry['states'],'unneutralized_web_context')} for entry in state]
    write(output/'cwe-diagnosis.json',diagnoses)
    write(output/'results.json',{'cases':receipts,'model_requests':0,'model_tokens':0,
        'production_framework_consumers_recovered':0,'template_bindings_closed':0,
        'limitation':'Framework and template queries are explicitly unknown until exact consumer or configuration evidence is available.'})
    (output/'frozen.sha256').write_text(''.join(f'{sha(p)}  {p.relative_to(output)}\n' for p in sorted(output.rglob('*')) if p.is_file()),encoding='utf-8')
    print(json.dumps(receipts,indent=2))


if __name__=='__main__':
    main()
