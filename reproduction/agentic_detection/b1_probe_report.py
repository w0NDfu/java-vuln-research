"""Post-call accounting and finite local comparison; never invokes a provider."""
import argparse
import hashlib
import json
from pathlib import Path
import time


def load(p):return json.loads(p.read_text())
def rows(p):return [json.loads(x) for x in p.read_text().splitlines() if x]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def digest(x):return hashlib.sha256(json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def write(p,x):p.write_text(json.dumps(x,ensure_ascii=False,indent=2)+'\n')


def verify(manifest,root):
    records=manifest.read_text().splitlines()
    for line in records:
        h,name=line.split('  ',1)
        assert sha(root/name)==h,name
    return len(records)


def main():
    p=argparse.ArgumentParser();p.add_argument('--root',type=Path,required=True);a=p.parse_args();root=a.root
    s=load(root/'selection.json');ready=load(root/'ready.json');execution=load(root/'real/execution.json')
    real=load(root/'real-response.json');baseline=load(root/'A1-reference-local-continuation.json')
    original=json.loads(baseline['response']['content']);response=json.loads(real['content'])
    before=load(root/'prepare/local-state.json');after=load(root/'real/local-state.json')
    context=load(root/'real/changed-model-input.json');proof=load(root/'real/repaired-proof.json')
    journal=rows(root/'provider-journal.jsonl');starts=[x for x in journal if x['event']=='request_started'];settled=[x for x in journal if x['event']=='response']
    assert len(starts)==len(settled)==execution['new_requests']==1
    assert real['metadata']['returned_model']==s['model']=='gpt-6.1-sol'
    assert digest(context)==ready['context_sha256']==load(root/'provider-admission.json')['context_sha256']
    assert context==load(root/'prepare/changed-model-input.json')
    assert proof in context['source_evidence'] and proof['source']==s['expected_repaired_source']['source']
    assert proof['content_sha256']==s['expected_repaired_source']['content_sha256']
    assert before['candidates']==after['candidates'] and before['queue']==after['queue']
    assert response['candidates']==response['requests']==response['leads']==[]
    tools=[x for x in rows(root/'real/continuation-tools.jsonl') if x['after_real_response']]
    assert tools==[]
    total=sum(x['charged_tokens'] for x in settled)
    assert total==execution['new_charged_or_reserved_tokens']==real['usage']['total_tokens']==12590
    assert total<=s['max_new_tokens'] and s['historical_total_tokens']+total<=300000
    assert s['historical_total_requests']+len(starts)<=28
    source=Path(s['source'])
    assert sha(source/s['method']['file'])==s['source_file_sha256']
    history=root.parents[1]/'fasttrack-a1-12-20261110/run-01'
    b1=root.parents[1]/'a1-optimization-20261110/run-01'
    verified={
        'selection_files':verify(root/'selection.sha256',root),
        'ready_files':verify(root/'ready.sha256',root),
        'A1_history_files':verify(history/'frozen-all.sha256',history),
        'B1_frozen_files':verify(b1/'frozen-optimization.sha256',b1)}
    old_journal=[x for x in rows(Path(s['job'])/'request-journal.jsonl') if x['event']=='response']
    old_next=old_journal[s['prefix_requests']]
    assert old_next['content']==baseline['response']['content']
    metrics={
        'status':'COMPLETE_NO_DEMONSTRATED_EXPLORATION_GAIN',
        'scope':'ONE_LOCAL_CONTINUATION_NOT_A_REDETECTION',
        'breakpoint':{'key':s['key'],'trace_index':s['trace_index'],'file':s['method']['file'],
                      'range':[proof['start_line'],proof['end_line']],'novel_lines':s['novel_lines']},
        'prefix':{'requests_reused_exactly':s['prefix_requests'],'tokens_reused':s['prefix_tokens'],
                  'events_equal':s['breakpoint_prefix_event_count']},
        'source_entered_actual_model_context':True,
        'source_explicitly_cited_by_model':False,
        'use_of_new_source':'NOT_DEMONSTRATED; package-prefix discussion was already supported by A1 source',
        'context_transport_diagnosis':'Exact prepared and sent context hashes match; proof present in source_evidence and retrieval_results; no missing-window or summary-only defect.',
        'interpretation_limit':'No explicit citation does not prove the model internally ignored the source. One stochastic response cannot establish causal gain.',
        'final_for_focus':context['final_for_focus'],
        'A1':{'requests_proposed':len(original['requests']),'leads_proposed':len(original['leads']),
              'candidates_proposed':len(original['candidates']),'usage':baseline['response']['usage'],
              'duration_s':old_next.get('duration_s')},
        'B1':{'requests_proposed':len(response['requests']),'leads_proposed':len(response['leads']),
              'candidates_proposed':len(response['candidates']),'usage':real['usage'],
              'duration_s':real['duration_s'],'local_execution_s':execution['elapsed_s']},
        'repeated_or_invalid_followup_requests':{'A1':0,'B1':0,'reduction_observed':False},
        'new_valid_navigation_targets':0,'new_source_grounded_candidates':0,
        'existing_candidates_unchanged':True,'queue_unchanged':True,
        'context_sha256':digest(context),'repaired_proof_id':proof['evidence_id'],
        'new_provider_requests':len(starts),'new_actual_tokens':total,
        'provider_failures':0,'provider_retries':0,'unsettled_requests':len(starts)-len(settled),
        'automatic_review_rejections_before_authorization':2,
        'reserved_tokens':starts[0]['reserved_tokens'],
        'actual_minus_reserved_tokens':total-starts[0]['reserved_tokens'],
        'delta_vs_A1_next_response':{
            'requests':0,'prompt_tokens':real['usage']['prompt_tokens']-baseline['response']['usage']['prompt_tokens'],
            'completion_tokens':real['usage']['completion_tokens']-baseline['response']['usage']['completion_tokens'],
            'total_tokens':total-baseline['response']['usage']['total_tokens']},
        'logical_branch_totals':{'requests':s['prefix_requests']+len(starts),'tokens':s['prefix_tokens']+total},
        'historical_paid_plus_probe_totals':{'requests':s['historical_total_requests']+len(starts),'tokens':s['historical_total_tokens']+total},
        'verified_frozen_file_counts':verified,'labels_or_scores_used':False,
        'twelve_case_detection_metrics_updated':False,
        'stop_reason':'Repaired source delivered, but no explicit use, new navigation, candidate, or follow-up efficiency improvement. Stop without more requests or code changes.',
        'next_experiment_recommended':False}
    write(root/'probe-comparison.json',metrics)
    write(root/'endpoint-authorization.json',{'status':'AUTHORIZED_AND_CONSUMED','endpoint':s['endpoint'],
        'model':s['model'],'user_reply':'授权此次发送，仅限上述请求',
        'authorized_requests':1,'authorized_token_cap':40000,'used_requests':1,'used_tokens':total,
        'remaining_authorized_requests':0,'scope':'Only the frozen B1 Reasoning request; no future campaign authorization.'})
    old=metrics['A1'];new=metrics['B1'];delta=metrics['delta_vs_A1_next_response']
    report=f'''# B1 Safe Read Repair：一次真实局部续推

本次真实请求已完成并停止。恢复源码正确进入模型上下文，但**未观察到明确的源码利用或后续探索收益**。不追加调用，不修改其他模块，不更新十二例检测指标。

## 断点与冻结选择

从37条失败按不透明用例键、trace index固定排序，仅依据恢复正确性、新增源码、现有结构关联和预算选择；未读取真实CWE、CVE元数据、标注方法或评分。较早两个可修复窗口已通过别的读取返回过，因此排除。

选择H的trace index77：`SecureObjectInputStream(InputStream, Set<String>, Set<String>)`，`{s['method']['file']}`。原范围1–68，恢复范围37–41，共5行此前未返回的源码。现有CodeQL字段关系连接构造器39行的classesWhitelist写入和当前resolveClass54行的读取；40行填充packagesWhitelist。该关系只证明当前程序结构关联，不是漏洞或完整传播证明。

模型调用前已冻结选择、控制器、源码哈希和变化后的上下文。19次模型输入/响应、77个状态/工具事件精确复用；本次从选定工具结果首次改变，前缀保持A1原样。legacy/AST方法ID映射也通过实际工具预演验证。仅启用B1；未启用B2/B3/A3，未改变Discovery、Prompt、候选上限或评分协议。

## 六项结果及原A1对照

| 项目 | 原A1对应局部响应 | 本次B1 |
| --- | --- | --- |
| 断点读取 | invalid_window，未返回新窗口 | 返回37–41行，源码与哈希准确 |
| 源码传递 | 无该窗口 | 实际请求含4个完整窗口，其中包含修复窗口；两个检索结果也包含修复结果 |
| 引用/利用新增源码 | 不适用 | 没有引用证据ID、构造器行或字段初始化语句，利用未证实 |
| 后续检索请求 | 0 | 0 |
| 重复/无效后续请求 | 0 | 0，未观察到减少 |
| 新有效导航目标 / leads | 0 | 0 |
| 新源码候选 | 0 | 0；已有3个候选逐字段不变，队列不变 |
| Prompt / completion Token | {old['usage']['prompt_tokens']} / {old['usage']['completion_tokens']} | {new['usage']['prompt_tokens']} / {new['usage']['completion_tokens']} |
| 实际Token | {old['usage']['total_tokens']} | {total}，增加{delta['total_tokens']} |
| 响应耗时 | {old['duration_s']}秒 | {new['duration_s']}秒；本次局部执行{new['local_execution_s']}秒 |

本次响应原文：

> {response['disposition']}

原A1响应还将“Package-whitelist initialization”列为缺失；B1响应未再列这一项，但没有说明从构造器得到什么事实。仅凭遗漏一个短语不能认定模型实际利用了新增证据。其余关于包前缀、类解析不等于执行、缺少输入来源/消费者/实际敏感效果的判断，原有源码已能支持。

## 上下文传递诊断与停止依据

准备上下文与实际调用上下文逐字段相同，SHA-256 `{metrics['context_sha256']}`。修复证据 `{proof['evidence_id']}` 同时出现在source_evidence和retrieval_results；源码不是只有目录条目或摘要。响应端模型身份为gpt-6.1-sol，finish_reason=stop。没有源码窗口丢失或传错方法的证据。

原A1和B1均为final_for_focus=True；本次响应明确据此记录缺口而不请求更多证据。恢复窗口补充白名单初始化，但并没有新增实际消费/执行效果。以上足以解释“传递成功但未发生导航”，不能证明模型内部完全忽略源码，也不能凭一次随机生成归因收益。按预设停止规则，本轮立即停止，不做第二次请求、不调Prompt、不改Harness。

## 成本与授权

实际新增1次请求，{total} Token，HTTP/模型失败0、重试0、未结算0。账本最初保留{metrics['reserved_tokens']} Token，按服务端实际用量结算{total}；没有只报告预留估计。与原A1下一响应相比，Prompt增加{delta['prompt_tokens']}、completion减少{-delta['completion_tokens']}、总Token增加{delta['total_tokens']}，没有效率收益实测。

本样本历史已实付27请求、244529 Token，因此将用户允许的最多2次进一步收紧为1次。逻辑分支为20请求、181530 Token；历史实付加本次共28请求、257119 Token，同时满足28/300000的原总预算及本次1/40000上限。19次冻结前缀复用未产生新付费请求，原完整历史成本并未隐藏。

调用前曾有两次自动审批拒绝，均未启动进程、未产生模型费用。用户随后明确授权仅将此次冻结请求发送到 `{s['endpoint']}`；本次严格使用该端点，授权次数已用完。早期等待授权报告和拒绝收据保留在approval-preflight，不作为当前结果。

## 冻结与决定

原A1历史31021个文件、冻结B1的1829个文件、选择及准备清单再次校验通过。未读取评分标签或重新评分；十二例#Detected、AvgF1、AvgFDR保持历史结果，本文不提供新的样本检出成绩。

结论：**B1的读取与上下文传递有效，但本断点未验证探索增益；保留A1，不建议基于此结果扩大真实模型实验。** 没有触发“明确正向导航/候选变化”的条件，因此不提出自动后续对照。

证据包括selection.json、ready.json、provider-admission.json、provider-journal.jsonl、real-response.json、real/trace.jsonl、real/continuation-tools.jsonl及probe-comparison.json。源码/查询/图/上下文哈希均保存在选择与收据；完整冻结哈希见frozen-probe.sha256。
'''
    (root/'B1_REAL_PROBE_REPORT.md').write_text(report)
    write(root/'final-receipt.json',{'status':metrics['status'],'model':s['model'],'endpoint':s['endpoint'],
        'new_requests':1,'new_tokens':total,'request_duration_s':new['duration_s'],
        'context_sha256':metrics['context_sha256'],'selection_manifest_sha256':sha(root/'selection.sha256'),
        'ready_manifest_sha256':sha(root/'ready.sha256'),'request_journal_sha256':sha(root/'provider-journal.jsonl'),
        'response_sha256':sha(root/'real-response.json'),'comparison_sha256':sha(root/'probe-comparison.json'),
        'report_sha256':sha(root/'B1_REAL_PROBE_REPORT.md'),'A1_originals_unchanged':True,'B1_code_unchanged':True,
        'model_reruns':0,'followup_campaigns_started':False,'authorization_remaining_requests':0,
        'verified_frozen_files':verified,'stop_reason':metrics['stop_reason']})
    files=sorted(x for x in root.rglob('*') if x.is_file() and x.name!='frozen-probe.sha256')
    manifest=root/'frozen-probe.sha256';assert not manifest.exists()
    manifest.write_text(''.join(sha(x)+'  '+x.relative_to(root).as_posix()+'\n' for x in files))
    print(json.dumps({'requests':1,'tokens':total,'files':len(files),'manifest_sha256':sha(manifest),
        'receipt_sha256':sha(root/'final-receipt.json'),'report_sha256':sha(root/'B1_REAL_PROBE_REPORT.md'),
        'source_use':'NOT_DEMONSTRATED','new_navigation':0,'new_candidates':0}))


if __name__=='__main__':main()
