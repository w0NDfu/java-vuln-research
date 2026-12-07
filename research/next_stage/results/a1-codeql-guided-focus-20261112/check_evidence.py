"""Check delivered fact coordinates and whole paths, and index subsequent source exposure."""
import json
from pathlib import Path
import sys

from java_vuln_research.work1_agent.codeql_evidence import CodeQLEvidenceProvider, sha
from java_vuln_research.work1_agent.fasttrack_supplement import verify_seal, seal_files, write_json


def load(path):
    return json.loads(path.read_bytes())


def point(value):
    return value['file'],value['line'],value['column']


def main(root):
    summary=load(root/'offline-scoring/summary.json')
    manifest=root/'codeql-evidence-manifest.json'
    output=root/'evidence-check'
    output.mkdir()
    results=[]
    for project in summary['projects']:
        sample=project['sample']
        directory=root/'runs'/sample
        verify_seal(directory,'SHA256SUMS')
        item=load(manifest)['projects'][sample]
        provider=CodeQLEvidenceProvider(manifest,sha(manifest),sample,item['source_root'])
        by_origin={record.locator:i for i,record in enumerate(provider._records)}
        audited=load(root/'offline-scoring'/sample/'fact-use-trace.json')
        delivered={}
        changes=[]
        previous={}
        for row in audited:
            wire=load(Path(row['wire_file']))
            context=json.loads(wire['messages'][1]['content'])
            source={p['evidence_id']:{k:p[k] for k in ('method_id','file','start_line','end_line')}
                    for p in context.get('source_evidence',[]) if 'method_id' in p}
            if row['role']=='reasoning' and row['response_received']:
                focus=context['focus']['method_id']
                new=[{**value,'evidence_id':identity} for identity,value in source.items()
                     if identity not in previous.get(focus,{})]
                changes.append({'request_num':row['request_num'],'focus':focus,
                                'source_windows':list(source.values()),'newly_seen_windows_for_focus':new,
                                'explicitly_discussed_ids':row['explicit_fact_ids_in_disposition'],
                                'requested_actions':row['requested_actions'],
                                'fact_endpoint_requests':row['exact_fact_endpoint_requests']})
                previous[focus]=source
                for fact in row['provided_facts']:
                    origin=fact['origin']
                    locator=(('sarif',*(origin[k] for k in ('run','result','code_flow','thread_flow')))
                             if fact['type']=='NATIVE_TAINT_PATH' else ('csv_record',origin['csv_record']))
                    index=by_origin[locator]
                    raw=provider._fact(index)
                    for key in ('fact_id','type','query','database','artifact','origin','unknown'):
                        assert raw[key]==fact[key],(sample,fact['fact_id'],key)
                    assert point(raw['from'])==point(fact['from']) and point(raw['to'])==point(fact['to'])
                    if fact['type']=='NATIVE_TAINT_PATH':
                        assert not fact['omitted_path_points']
                        assert [(p['step'],point(p)) for p in raw['path_points']]==[
                            (p['step'],point(p)) for p in fact['path_points']]
                    delivered[fact['fact_id']]={'type':fact['type'],'origin':origin,
                        'path_points':len(fact.get('path_points',[])),'checked':True}
        write_json(output/(sample+'.json'),{'facts':delivered,'request_source_exposure':changes})
        results.append({'sample':sample,'unique_facts_checked':len(delivered),
                        'native_paths_checked':sum(f['type']=='NATIVE_TAINT_PATH' for f in delivered.values()),
                        'all_coordinates_and_origins_match':True})
    write_json(output/'summary.json',{'projects':results,'model_requests':0})
    seal_files(output,[p for p in output.rglob('*') if p.is_file()],'SHA256SUMS')
    print(results,flush=True)


if __name__=='__main__':
    main(Path(sys.argv[1]))
