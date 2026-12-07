"""Isolated offline E4/E5 preflight. No provider construction, labels or model calls.

Curator reads existing manifests solely to obtain source/static/run paths. Detector
functions receive stripped inputs. Scoring is a separate command after freezing.
"""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import time
import zipfile

from research.next_stage.automatic_contract import ContractRecovery, DependencyResolver
from research.next_stage.expansion_agent import ExpansionAgent, ExpansionTools, ExpansionConfig
from research.next_stage.evidence_rescan import RescanGenerator
from research.next_stage.candidate_fusion import fuse
from research.next_stage.evidence_retrieval import digest
from java_vuln_research.work1_agent.repository.tools import RepositoryTools
from java_vuln_research.work1_agent.repository.java_symbols import JavaSymbols
from java_vuln_research.work1_agent.risk_shadow import build_index
from agentic_detection.a1_risk_lab import curate, replay
from agentic_detection.validate import tree_hash


def load(path):
    return json.loads(Path(path).read_text())


def rows(path):
    return [json.loads(s) for s in Path(path).read_text().splitlines() if s.strip()]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path,value):
    Path(path).write_text(json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2)+'\n')


def freeze(path):
    files=sorted(p for p in path.rglob('*') if p.is_file() and p.name!='detector.sha256')
    manifest=path/'detector.sha256'
    manifest.write_text(''.join(f'{sha(p)}  {p.relative_to(path).as_posix()}\n' for p in files))
    return {'files':len(files),'sha256':sha(manifest)}


def canonical_read(symbols,proofs):
    output=set()
    aliases={}
    for proof in proofs:
        methods=[m for m in symbols.by_file[proof['file']] if m.start_line<=proof['start_line']<=proof['end_line']<=m.end_line]
        if methods:
            length=min(m.end_line-m.start_line for m in methods)
            smallest=[m for m in methods if m.end_line-m.start_line==length]
            if len(smallest)==1:
                output.add(smallest[0].entity_id)
                aliases[proof['method_id']]=smallest[0].entity_id
    return output,aliases


def verify_request_keys(case,pinned,trace):
    from java_vuln_research.work1_agent.fasttrack import baseline
    module=baseline(pinned)
    own_journal=Path(case['frozen']).parent/'request-journal.jsonl'
    journal=rows(own_journal) if own_journal.is_file() else []
    reuse_file=Path(case['frozen']).parent/'request-journal.reuse.jsonl'
    reuse=rows(reuse_file) if reuse_file.is_file() else []
    if reuse:
        origin=pinned.parents[3]/'r12-benchmark-first/refinement-02/runs'/Path(case['frozen']).parent.name/'request-journal.jsonl'
        reused_keys={r['request_key'] for r in reuse}
        journal.extend(r for r in rows(origin) if r.get('request_key') in reused_keys)
    receipts=[r for r in journal if r['event']=='response']
    starts=[r for r in journal if r['event']=='request_started']
    paired=[]
    pending=None
    for event in trace:
        if event['event']=='model_input':
            pending=event
        elif event['event']=='model_response':
            paired.append((pending,event));pending=None
        elif event['event']=='model_error':
            pending=None
    by_key={r['request_key']:r for r in receipts}
    assert len(paired)==len(receipts), (case['key'],len(paired),len(receipts))
    checks=[]
    for request,response in paired:
        # Assert the pinned original configuration against the complete request key.
        material={'context':request['context'],'system':module.PROMPTS[request['role']],
                  'model':'gpt-6.1-sol','endpoint':'https://api.openlux.ai/v1/chat/completions','output_limit':4096}
        key=digest(material)
        receipt=by_key[key]
        assert key==receipt['request_key']
        assert response['content']==receipt['content'] and response['usage']==receipt['usage']
        assert any(s['request_key']==key for s in starts)
        checks.append({'request_key':key,'full_input_sha256':digest(material),'equal':True})
    return {'successful_requests_checked':len(checks),'checks':checks,'external_requests':0,
            'prefix_only_reuse':False,'frozen_prompt_sha256':sha(pinned)}


def automatic_contracts(source,sites,recovery):
    dependencies=DependencyResolver(source).declarations()
    located=[]
    for dep in dependencies:
        result=recovery.locate(dep)
        if result['status']=='supported':
            located.append((dep,result))
    packages=[]; attempts=[]; seen=set()
    for site in sites:
        owner=site.get('receiver_type')
        if not owner or site['sink_semantics']=='UNKNOWN':
            continue
        applicable=[]
        for dep,artifact in located:
            module=Path(dep['origin']['file']).parent
            if not (Path(source)/site['file']).is_relative_to(module) or dep['scope'] in {'test','testImplementation'}:
                continue
            with zipfile.ZipFile(artifact['binary']) as jar:
                if owner.replace('.','/')+'.class' not in jar.namelist():
                    continue
            applicable.append((dep,artifact))
        if applicable:
            depth=max(len(Path(dep['origin']['file']).parts) for dep,_ in applicable)
            applicable=[(dep,artifact) for dep,artifact in applicable if len(Path(dep['origin']['file']).parts)==depth]
        if len(applicable)>1:
            attempts.append({'owner':owner,'status':'unknown','reason':'AMBIGUOUS_DECLARED_ARTIFACT_OWNER'})
            continue
        for dep,artifact in applicable:
            query=(dep['coordinate'],owner,site['api_name'],site['observed_arity'])
            if query in seen:
                continue
            seen.add(query)
            dump=recovery._run(['javap','-classpath',str(artifact['binary']),'-p',owner])
            signatures=re.findall(r'\b'+re.escape(site['api_name'])+r'\(([^)]*)\)',dump)
            signatures=[tuple(p.strip() for p in s.split(',')) if s else () for s in signatures]
            signatures=[s for s in signatures if len(s)==site['observed_arity']]
            if len(signatures)!=1:
                attempts.append({'query':query,'status':'unknown','reason':'OVERLOAD_NEEDS_ARGUMENT_TYPES'})
                continue
            package=recovery.recover(dep,owner,site['api_name'],signatures[0])
            attempts.append({'query':query,'status':package['status'],'reason':package.get('reason')})
            if package['status']=='supported':
                package['project_callsite']={k:site[k] for k in ('risk_site_id','file','line','column','expression','canonical_callable_id','source_hash')}
                packages.append(package)
    return {'dependencies':dependencies,'attempts':attempts,'packages':packages,
            'manual_E1_payloads_read':False,'tool_calls':recovery.tool_calls,'tool_ledger':recovery.tool_ledger}


def offline_explore(tools,entries,baseline_read):
    """Scripted evidence-dependent TOOL demonstration, not an LLM experiment.

    Prefer unvisited structural entries, then examine an actual caller and read a
    new caller if available. New seed choices do not use labels or a fixed A1 rank.
    """
    seeds=list(dict.fromkeys(e['method_id'] for e in entries))
    seeds=sorted(enumerate(seeds),key=lambda p:(p[1] in baseline_read,p[0]))
    pending=[('inspect_method',{'method_id':m}) for _,m in seeds]
    inspected=set()
    queried=set()

    def policy(context):
        observations=context['observations']
        if observations:
            last=observations[-1]
            action,result=last['action'],last['result']
            method_id=action['arguments'].get('method_id')
            if action['tool']=='inspect_method' and result.get('status')=='supported' and method_id not in queried:
                queried.add(method_id)
                pending.insert(0,('inspect_callers',{'method_id':method_id}))
            elif action['tool']=='inspect_callers':
                for relation in reversed(result.get('relations',[])):
                    target=relation['target_method_id']
                    if target not in inspected:
                        pending.insert(0,('inspect_method',{'method_id':target}))
        while pending:
            tool,arguments=pending.pop(0)
            method_id=arguments['method_id']
            if tool=='inspect_method':
                if method_id in inspected:
                    continue
                inspected.add(method_id)
            return {'action':'tool','tool':tool,'arguments':arguments,
                    'hypothesis':'A concrete operation or framework entry may have an unexamined caller/consumer.',
                    'missing_fact':'Exact implementation and static caller linkage; input and security context remain unknown.',
                    'purpose':'Read a distinct structural entry or follow a returned call relationship.',
                    'expected_evidence':'Source-hashed method window or coordinate-anchored CodeQL relation.'}
        return {'action':'finish'}

    def no_candidate(_):
        raise AssertionError('Offline navigation policy cannot invent a model candidate')
    agent=ExpansionAgent(tools,policy,no_candidate,config=ExpansionConfig(enabled=True,max_steps=12,max_tools=12))
    return agent.run({'mode':'OFFLINE_SCRIPTED_NAVIGATION','seed_count':len(entries),'native_alerts_required':False})


def offline_rescan(tools,candidates,sites,aliases,already):
    generator=RescanGenerator(enabled=True)
    tasks=[]; calls=0
    for candidate in candidates:
        if calls>=8:
            break
        canonical={aliases.get(n['entity_id'],n['entity_id']) for n in candidate['ordered_nodes']}
        facts=[]; targets=[]
        for site in sites:
            if site['canonical_callable_id'] not in canonical or site['sink_semantics']=='UNKNOWN':
                continue
            anchors=[n for n in candidate['ordered_nodes'] if n['repository_relative_path']==site['file']
                     and n['start_line']==site['line']]
            if not anchors:
                continue
            facts.append({'status':'CONFIRMED','kind':'operation','fact':{'api':site['resolved_api_signature'],
                         'expression':site['expression'],'semantics':site['sink_semantics']},
                          'evidence_ids':[n['evidence_id'] for n in anchors], 'source_hash':site['source_hash'],
                          'file':site['file'],'line':site['line']})
            result=tools.dispatch('inspect_callers',{'method_id':site['canonical_callable_id']});calls+=1
            for relation in result['relations']:
                if relation['target_method_id'] not in already:
                    targets.append({'method_id':relation['target_method_id'],'relation':relation['kind'],
                                    'evidence_ids':[relation['evidence_id']]})
            if calls>=8:
                break
        # A retained A1 candidate is UNCONFIRMED, never semantic TP by location score.
        normalized=deepcopy(candidate)
        for node in normalized['ordered_nodes']:
            node['entity_id']=aliases.get(node['entity_id'],node['entity_id'])
        produced=generator.generate(normalized,'UNCONFIRMED',facts,targets,budget=1)
        for task in produced:
            if calls>=8:
                break
            generator.execute(task,tools);calls+=1
            already.add(task['target_symbols'][0])
        tasks.extend(produced)
    return {'tasks':tasks,'tool_calls':calls,'new_candidates':[],
            'limitations':['Tool-only rescan; no semantic verdict or candidate synthesis was fabricated.']}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--contracts',type=Path,required=True)
    args=parser.parse_args()
    base,out=args.base.resolve(),args.output.resolve()
    out.mkdir(exist_ok=False)
    started=time.monotonic()
    parent=base/'agentic-path-builder-20261109'
    comparison=parent/'fasttrack-20261109/comparison-02'
    pinned=comparison/'code/frozen-r12-benchmark.py'
    cases=[c for c in curate(parent/'fasttrack-a1-12-20261110/run-01')
           if c['key'] in {'case_j','case_k','project_fresh_fixed','case_m'}]
    # Controlled negative 1 is the existing escaped HTTP fixture, same frozen run.
    selection=load(comparison/'A1/private/selection.json')
    negative=next(r for r in selection if r['key']=='http_fixture_2')
    outcome=load(comparison/'A1/runs/http_fixture_2/outcome.json')
    cases.append({'key':'negative_http','source':negative['source'],'graph':outcome['static']['graph'],
                  'native':outcome['native'].get('report'),'frozen':outcome['output'],'summary':outcome['summary'],
                  'source_tree_sha256':tree_hash(Path(negative['source']))})
    # Controlled negative 2: fixed OS command, constant operands, no external input.
    # Compiled and executed once as a local benign test, with real source and AST.
    fixture=out/'negative_fixed_source';fixture.mkdir()
    (fixture/'FixedCommand.java').write_text('''public class FixedCommand {
  public static void main(String[] ignored) throws Exception {
    new ProcessBuilder("printf", "%s", "e4e5-fixed-control").inheritIO().start().waitFor();
  }
}''')
    import subprocess
    compile_result=subprocess.run(['javac','-proc:none','FixedCommand.java'],cwd=fixture,capture_output=True,text=True,check=True)
    execution=subprocess.run(['java','-cp',str(fixture),'FixedCommand'],capture_output=True,text=True,check=True)
    assert execution.stdout=='e4e5-fixed-control'
    graph=fixture/'graph.csv';graph.write_text('kind,from_file,from_line,from_col,to_file,to_line,to_col,detail\n')
    cases.append({'key':'negative_fixed','source':str(fixture),'graph':str(graph),'native':None,'frozen':None,
                  'source_tree_sha256':tree_hash(fixture),'negative_execution_stdout_sha256':digest(execution.stdout)})
    summaries=[]
    for case in cases:
        directory=out/case['key'];directory.mkdir()
        source=Path(case['source']);frozen=Path(case['frozen']) if case['frozen'] else None
        assert tree_hash(source)==case['source_tree_sha256']
        symbols=JavaSymbols(RepositoryTools.open(source).index)
        proofs=rows(frozen/'source-evidence.jsonl') if frozen else []
        candidates=rows(frozen/'benchmark-candidates.jsonl') if frozen else []
        trace=rows(frozen/'trace.jsonl') if frozen else []
        baseline_read,aliases=canonical_read(symbols,proofs)
        if frozen:
            # For the neutral key, the replay helper only uses key for diagnostics.
            _,cassette=replay(case,pinned,directory/'A0-cassette',trace)
            cassette['request_identity']=verify_request_keys(case,pinned,trace)
        else:
            cassette={'status':'NO_HISTORICAL_MODEL_RUN','external_requests':0}
        write(directory/'A0-identity.json',cassette)
        sites,census=build_index(source,symbols,Path(case['graph']),{},proofs,trace,candidates,enabled=True,aliases=aliases)
        write(directory/'risk-sites.json',{'sites':sites,'census':census})
        recovery=ContractRecovery([args.contracts],enabled=True)
        automatic=automatic_contracts(source,sites,recovery)
        for package in automatic['packages']:
            if package['coordinate']=='org.owasp.encoder:encoder:1.1.1' and package['method_signature'].startswith('java.lang.String forJavaScriptSource('):
                from research.next_stage.tests.encoder_context_controls import run as controls
                automatic['context_controls']=controls(package,directory/'context-controls')
        write(directory/'automatic-contracts.json',automatic)
        arms=[]
        for arm in ('A0','A1','A2','A3'):
            arm_started=time.monotonic()
            arm_dir=directory/arm;arm_dir.mkdir()
            tools=ExpansionTools(source,symbols,case['graph'],arm_dir/'semantic-cache',
                                 source_sha256=case['source_tree_sha256'],cache_enabled=True,
                                 contract_recovery=recovery if arm=='A1' else None,
                                 dependencies=[{'coordinate':p['coordinate'],'archive_hashes':p['archives']} for p in automatic['packages']])
            entries,entry_receipt=tools.independent_entries() if arm in {'A2','A3'} else ([],{})
            navigation=offline_explore(tools,entries,baseline_read) if entries else {'ledger':[],'candidates':[],'tool_calls':0}
            after_discovery=set(tools.read_methods)
            rescan=offline_rescan(tools,candidates,sites,aliases,set(after_discovery)|baseline_read) if arm=='A3' else {'tasks':[],'tool_calls':0,'new_candidates':[]}
            fusion=fuse(candidates,[],enabled=arm!='A0')
            assert fusion['candidates']==candidates
            metrics={'key':case['key'],'arm':arm,'mode':'OFFLINE_NOT_MODEL_DETECTION',
                     'new_methods_read':len(tools.read_methods),'A1_unread_methods':len(tools.read_methods-baseline_read),
                     'new_consumers':0,'new_candidates':0,'new_validated_candidates':0,'new_benchmark_hits':None,
                     'candidate_dedup_ratio':0,'candidate_verification_rate':None,'new_wrong_cwe_candidates':0,
                     'Detected':None,'AvgFDR':None,'AvgF1':None,'CWE_aligned':None,
                     'original_candidate_count':len(candidates),'originals_preserved':True,
                     'model_requests':0,'model_tokens':0,'tool_calls':navigation['tool_calls']+rescan['tool_calls'],
                     'cache_hits':tools.cache.hits,'cache_executions':tools.cache.executions,
                     'contract_packages':len(automatic['packages']) if arm=='A1' else 0,
                     'rescan_tasks':len(rescan['tasks']),'rescan_executed':sum(t['status']=='EVIDENCE_RETRIEVED' for t in rescan['tasks']),
                     'rescan_new_methods':len(tools.read_methods-after_discovery-baseline_read),
                     'elapsed_s':time.monotonic()-arm_started, 'entry_count':len(entries),
                     'read_method_ids':sorted(tools.read_methods),'A1_unread_method_ids':sorted(tools.read_methods-baseline_read)}
            write(arm_dir/'entries.json',{'entries':entries,'receipt':entry_receipt})
            write(arm_dir/'navigation.json',navigation)
            write(arm_dir/'rescan.json',rescan)
            write(arm_dir/'fusion.json',fusion)
            write(arm_dir/'source-evidence.json',list(tools.proofs.values()))
            write(arm_dir/'metrics.json',metrics)
            arms.append(metrics)
        summaries.append({'key':case['key'],'source_tree_sha256':case['source_tree_sha256'],
                          'graph_sha256':sha(case['graph']),'baseline_read_methods':len(baseline_read),
                          'baseline_candidates':len(candidates),'contracts':len(automatic['packages']),
                          'contract_tool_calls':automatic['tool_calls'],'arms':arms,'cassette':{k:v for k,v in cassette.items() if k!='request_identity'}})
    result={'cases':summaries,'model_requests':0,'model_tokens':0,'manual_E1_inputs_read':False,
            'B1':False,'cache_policy':'E3 exact identity, enabled for every arm; no context compression change',
            'main_metrics':'NOT_MEASURED: no new model inference or synthesized project candidates',
            'elapsed_s':time.monotonic()-started}
    write(out/'offline-results.json',result)
    (out/'model-ledger.jsonl').write_text('')
    print(json.dumps({'cases':len(summaries),'model_requests':0,'model_tokens':0,'freeze':freeze(out),'elapsed_s':result['elapsed_s']}))


if __name__=='__main__':
    main()
