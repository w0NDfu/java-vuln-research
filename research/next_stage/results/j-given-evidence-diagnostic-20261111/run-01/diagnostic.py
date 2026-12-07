"""One directed A/B Reasoning diagnostic; prepare once, send once per arm."""
import argparse
import copy
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time

ROOT = Path('/home/dcj/java_vuln_work1/vecho-reproduction')
PARENT = ROOT / 'agentic-path-builder-20261109'
HIST = PARENT / 'fasttrack-a1-source-supplement-20261111/j0077-a1-supplement-01'
SOURCE = PARENT / 'fasttrack-a1-12-20261110/run-01/sources/pool_0077'
OUT = PARENT / 'j-given-evidence-diagnostic-20261111/run-01'
CODE = PARENT / 'fasttrack-a1-source-supplement-20261111/offline-coverage-audit-01/patched/code'
sys.path.insert(0, str(CODE / 'src'))
sys.path.insert(0, str(CODE))
from java_vuln_research.work1_agent.fasttrack import baseline
from java_vuln_research.work1_agent.fasttrack_supplement import (json_rows, seal_files, verify_seal, write_json, sha, request_key, journal_totals)
from java_vuln_research.work1_agent.run_harness import OpenLuxChatPolicy, OPENLUX_ENDPOINT
from java_vuln_research.work1_agent.experiment_policy import RequestJournal, exclusive_run
from reproduction.agentic_detection.validate import tree_hash

JAVA = 'xxl-job-admin/src/main/java/com/xxl/job/admin/'
RES = 'xxl-job-admin/src/main/resources/'
# Exact source windows only. Java identities are resolved against the existing frozen AST.
WINDOWS = [
    (JAVA+'controller/interceptor/WebMvcConfig.java',22,26,True),
    (JAVA+'controller/JobGroupController.java',25,39,False),
    (JAVA+'controller/JobGroupController.java',41,58,True),
    (JAVA+'controller/JobGroupController.java',60,88,True),
    (JAVA+'core/model/XxlJobGroup.java',43,45,True),
    (JAVA+'core/model/XxlJobGroup.java',47,49,True),
    (JAVA+'controller/UserController.java',28,46,False),
    (JAVA+'controller/UserController.java',48,65,True),
    (JAVA+'controller/UserController.java',67,100,True),
    (JAVA+'core/model/XxlJobUser.java',24,26,True),
    (JAVA+'core/model/XxlJobUser.java',28,30,True),
    (JAVA+'dao/XxlJobGroupDao.java',1,37,False),
    (JAVA+'dao/XxlJobUserDao.java',1,31,False),
    (RES+'mybatis-mapper/XxlJobGroupMapper.xml',1,38,False),
    (RES+'mybatis-mapper/XxlJobGroupMapper.xml',60,73,False),
    (RES+'mybatis-mapper/XxlJobUserMapper.xml',1,35,False),
    (RES+'mybatis-mapper/XxlJobUserMapper.xml',56,68,False),
    (RES+'application.properties',14,23,False),
    (RES+'static/js/jobgroup.index.1.js',1,111,False),
    (RES+'static/js/user.index.1.js',1,100,False),
    (RES+'templates/jobgroup/jobgroup.index.ftl',166,170,False),
    (RES+'templates/user/user.index.ftl',182,186,False),
    (RES+'static/adminlte/bower_components/datatables.net/js/jquery.dataTables.min.js',1,25,False),
    (RES+'static/adminlte/bower_components/datatables.net/js/jquery.dataTables.min.js',38,40,False),
    (RES+'static/adminlte/bower_components/datatables.net/js/jquery.dataTables.min.js',146,146,False),
]

def policy(key='', cls=OpenLuxChatPolicy):
    base = baseline(HIST/'code/frozen-r12-benchmark.py')
    return cls(OPENLUX_ENDPOINT,'gpt-6.1-sol',key,system_prompt=base.PROMPTS['reasoning'],
               max_output_tokens=4096,json_mode=True,timeout=180)

def frozen_binding():
    files=[HIST/'detection/a1_only/trace.jsonl',HIST/'main-requests.jsonl',
           HIST/'code/frozen-r12-benchmark.py', CODE/'src/java_vuln_research/work1_agent/run_harness.py',
           CODE/'src/java_vuln_research/work1_agent/experiment_policy.py',
           CODE/'src/java_vuln_research/work1_agent/fasttrack.py',
           CODE/'src/java_vuln_research/work1_agent/fasttrack_supplement.py',
           CODE/'reproduction/agentic_detection/validate.py']
    return {'source_tree_sha256':tree_hash(SOURCE),'files':{str(p):sha(p) for p in files}}

def prepare():
    OUT.mkdir(parents=True,exist_ok=False)
    binding=frozen_binding()
    receipt=json.loads((SOURCE.parents[1]/'screen/static/pool_0077/native-receipt.json').read_text())
    assert binding['source_tree_sha256']=='e27b93f00c91e274f122db86b8497296653605525623ede2421852becf08d098'
    assert binding['source_tree_sha256'] in json.dumps(receipt)
    # Verify the actual immutable main snapshot; delivery uses a different archive root.
    delivery=verify_seal(HIST/'detection/a1_only','SHA256SUMS')
    assert 'trace.jsonl' in delivery and 'request-journal.jsonl' in delivery
    assert sha(HIST/'main-requests.jsonl')==sha(HIST/'detection/a1_only/request-journal.jsonl')
    rows=json_rows(HIST/'detection/a1_only/trace.jsonl')
    chosen=rows[59]
    assert chosen['event']=='model_input' and chosen['role']=='reasoning'
    a=chosen['context']; p=policy(); key=request_key(a,p)
    starts=[r for r in json_rows(HIST/'main-requests.jsonl') if r['event']=='request_started']
    assert starts[11]['request_key']==key and starts[11]['role']=='reasoning'
    assert sum(r['request_key']==key for r in starts)==1
    # Use only pre-existing method identity mapping, not labels or new semantic rules.
    ast_path=PARENT/'fasttrack-a1-source-supplement-20261111/offline-coverage-audit-01/main-detailed-replay/reconstruction.json'
    ast=json.loads(ast_path.read_text())['ast_methods']
    proofs=[]; provenance=[]
    for file,first,last,is_method in WINDOWS:
        path=SOURCE/file; lines=path.read_text(encoding='utf-8').splitlines()
        assert 1<=first<=last<=len(lines) and last-first+1<=160
        raw=lines[first-1:last]
        assert not re.search(r'CVE-\d{4}-\d+', '\n'.join(raw),re.I)
        source='\n'.join(f'{i:6d} | {lines[i-1]}' for i in range(first,last+1))
        identifier='bsrc-'+hashlib.sha256(json.dumps([file,first,last,sha(path)]).encode()).hexdigest()[:24]
        proof=dict(evidence_id=identifier,file=file,start_line=first,end_line=last,
                   source=source,content_sha256=hashlib.sha256(json.dumps(raw,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest())
        if is_method:
            matches=[m for m in ast.values() if m['file']==file and m['start_line']==first and m['end_line']==last]
            assert len(matches)==1,(file,first,last,matches)
            proof['method_id']=matches[0]['method_id']
        # File-scope/resource excerpts are not given fabricated Java method IDs.
        proofs.append(proof)
        provenance.append(dict(evidence_id=identifier,file=file,file_sha256=sha(path),start_line=first,end_line=last,
                               file_total_lines=len(lines),is_complete_method=is_method,
                               omitted_ranges=([[1,first-1]] if first>1 else [])+([[last+1,len(lines)]] if last<len(lines) else []),
                               scope='exact raw excerpt; omitted code and deployment behavior not established'))
    b=copy.deepcopy(a); b['source_evidence']=b['source_evidence']+proofs
    assert {k:v for k,v in a.items() if k!='source_evidence'}=={k:v for k,v in b.items() if k!='source_evidence'}
    assert b['source_evidence'][:len(a['source_evidence'])]==a['source_evidence']
    for name,context in [('A',a),('B',b)]:
        write_json(OUT/f'{name}.context.json',context)
        write_json(OUT/f'{name}.request.json',p.request_body(context))
    (OUT/'input.diff').write_text(''.join(difflib.unified_diff((OUT/'A.request.json').read_text().splitlines(True),
                                  (OUT/'B.request.json').read_text().splitlines(True),fromfile='A.request.json',tofile='B.request.json')),encoding='utf-8')
    write_json(OUT/'evidence-manifest.json',provenance)
    (OUT/'added-source.txt').write_text('\n\n'.join(json.dumps({k:v for k,v in x.items() if k!='source'})+'\n'+x['source'] for x in proofs),encoding='utf-8')
    checklist={
        'purpose':'Directed evidence diagnostic, not blind evaluation or detection benefit; researcher only; never model input.',
        'precommitted_checks':[
            {'id':'input_permissions','check':'Distinguish stored group title and stored username from search filters. Group handlers require login by default; user add/pageList require adminuser=true. Do not claim unauthenticated/admin bypass.'},
            {'id':'storage_flow','check':'Controller save/add -> bound MyBatis inserts -> corresponding selected columns/result maps -> DAO pageList -> JSON data. Exact identity and field flow required; unknown runtime values stated.'},
            {'id':'consumer_context','check':'Templates load the local JS/library. Complete column configs use title/username without a text renderer. Bundled dataSrc/getter/create-cell code writes display values to innerHTML. JSON return alone is not HTML sink.'},
            {'id':'guards_encoding','check':'Shown server validation constrains length/nonempty; SQL parameter binding is not HTML encoding. Inspect complete shown column configuration and default mRender. Client regex does not establish server enforcement. Do not infer arbitrary script-tag execution.'},
            {'id':'known_unknown','check':'Static HTML interpretation can be supported; deployed CSP/browser behavior, payload execution, real user privileges/visits, global middleware not exhaustively read remain unknown. No runtime exploit or semantic confirmation.'},
            {'id':'output_integrity','check':'Separate valid JSON, original candidate step format/identity validity, mechanism accuracy, explicit gaps and requested evidence. Never treat malformed/no-candidate response as established safe.'}],
        'A_focus_confound':'Historical focus is PermissionInterceptor, CWE-94 hypothesis; unchanged in B. Prompt permits four families. Extra source changes breadth and size as well as completeness.',
        'resource_expression_limit':'Original candidate interface requires method_id per step. Resource/file-scope excerpts have no invented method IDs; mechanism descriptions and Java-only endpoints must not be mistaken for a fully representable JS sink path.',
        'unperformed':'No tools requested by outputs will execute; no Verification, Discovery, scoring, exploit, caller analysis or extra model calls.'}
    write_json(OUT/'judgment-checklist.json',checklist)
    write_json(OUT/'freeze.json',dict(run_id='j-given-evidence-diagnostic-01',purpose='DIRECTED_EVIDENCE_DIAGNOSTIC',
        binding=binding,historical_trace_line=60,historical_physical_request=12,historical_request_key=key,
        historical_focus=a['focus'],added_windows=len(proofs),added_source_utf8_bytes=sum(len(x['source'].encode()) for x in proofs),
        transport=dict(read=180,connect=15,write=30,pool=15,retries=0,total_deadline=1200),
        max_physical_requests=2,max_completion_tokens=4096,other_stages=False,labels_in_model_input=False,
        ast_identity_mapping_sha256=sha(ast_path),difference='Only append verified raw source_evidence; all other context/system/model/generation parameters identical.'))
    (OUT/'diagnostic.py').write_bytes(Path(__file__).read_bytes())
    (OUT/'frozen-reasoning-provider.py').write_bytes((CODE/'src/java_vuln_research/work1_agent/run_harness.py').read_bytes())
    (OUT/'frozen-a1-benchmark.py').write_bytes((HIST/'code/frozen-r12-benchmark.py').read_bytes())
    seal_files(OUT,[x for x in OUT.iterdir() if x.is_file()],'PRE_REQUEST_SHA256SUMS')
    print(json.dumps({'prepared':str(OUT),'windows':len(proofs),'source_hash':binding['source_tree_sha256'],'historical_request_key':key}))

def run():
    verify_seal(OUT,'PRE_REQUEST_SHA256SUMS')
    freeze=json.loads((OUT/'freeze.json').read_text())
    assert frozen_binding()==freeze['binding']
    # An exclusive one-shot marker forbids re-entry, restart and per-arm retries.
    with exclusive_run(OUT/'requests.lock'):
        with (OUT/'STARTED.json').open('x') as stream:
            json.dump({'started_at':time.time(),'max_requests':2,'retries':0},stream)
        from dotenv import dotenv_values
        key=os.environ.get('OPENLUX_API_KEY') or dotenv_values(ROOT/'vEcho/.env').get('OPENLUX_API_KEY')
        if not key:
            raise ValueError('Existing credential source unavailable; no request submitted.')
        journal=RequestJournal(OUT/'requests.jsonl',max_requests=2,max_tokens=215000,max_seconds=1200,
                               binding=sha(OUT/'PRE_REQUEST_SHA256SUMS'))
        results=[]
        for arm in ['A','B']:
            verify_seal(OUT,'PRE_REQUEST_SHA256SUMS')
            assert frozen_binding()==freeze['binding']
            class Capture(OpenLuxChatPolicy):
                def response_turn(self,raw):
                    (OUT/f'{arm}.raw-response.json').write_bytes(raw)
                    return super().response_turn(raw)
            p=policy(key,Capture); context=json.loads((OUT/f'{arm}.context.json').read_text())
            assert p.request_body(context)==json.loads((OUT/f'{arm}.request.json').read_text())
            started=time.monotonic()
            try:
                turn=journal.wrap(p)(context)
                (OUT/f'{arm}.output.txt').write_text(turn.content,encoding='utf-8')
                write_json(OUT/f'{arm}.usage.json',dict(usage=dict(turn.usage),metadata=dict(turn.metadata)))
                try:
                    parsed=json.loads(turn.content)
                    if not isinstance(parsed,dict) or any(not isinstance(parsed.get(k,[]),list) for k in ['candidates','requests','leads']):
                        raise ValueError('Original A1 list fields invalid')
                    write_json(OUT/f'{arm}.parsed.json',parsed)
                    status='RECEIVED_JSON'
                except (ValueError,TypeError) as error:
                    status='FORMAT_ERROR'; write_json(OUT/f'{arm}.format-error.json',{'error':str(error)})
                results.append(dict(arm=arm,status=status,usage=dict(turn.usage),elapsed_s=round(time.monotonic()-started,3)))
            except Exception as error:
                # Provider wrapper sanitizes failures; do not print arbitrary auth/SDK exception bodies.
                detail=str(error) if type(error).__name__ in {'PolicyError','BudgetExceeded'} else type(error).__name__
                journal.append({'event':'request_failed','arm':arm,'error':detail,'usage_unknown':True})
                results.append(dict(arm=arm,status='FAILED',error=detail,elapsed_s=round(time.monotonic()-started,3)))
            write_json(OUT/'progress.json',results)
        after=frozen_binding(); assert after==freeze['binding']
        write_json(OUT/'finished.json',{'status':'DIRECTED_DIAGNOSTIC_SEALED','arms':results,
                   'ledger':journal_totals(journal.path),'integrity_after':after,'ended_at':time.time(),
                   'not_scored':True,'no_followup_execution':True})
        files=[x for x in OUT.iterdir() if x.is_file() and x.name!='requests.lock']
        seal_files(OUT,files,'DETECTION_SHA256SUMS')
        print(json.dumps({'finished':str(OUT),'ledger':journal_totals(journal.path)}))

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('action',choices=['prepare','run']);args=parser.parse_args()
    prepare() if args.action=='prepare' else run()
