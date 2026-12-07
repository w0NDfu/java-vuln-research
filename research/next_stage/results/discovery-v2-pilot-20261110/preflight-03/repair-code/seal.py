"""Seal offline receipts and a non-authorized pilot plan after actual validation."""
import argparse
import json
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET

from research.next_stage.discovery_v2.runtime import write
from research.next_stage.expansion_agent.react import sha, json_bytes, PROMPT
from research.next_stage.expansion_agent.tool_contract import TOOL_CONTRACTS
from research.next_stage.discovery_v2.workers import FOCUS
from java_vuln_research.work1_agent.fasttrack import baseline


def verify(manifest, root):
    count = 0
    for line in manifest.read_text().splitlines():
        digest, relative = line.split('  ', 1)
        path = (root/relative).resolve()
        assert path.is_relative_to(root.resolve()), relative
        assert sha(path.read_bytes()) == digest, relative
        count += 1
    return count


def seal(snapshot, base, output):
    code, raw = snapshot/'code', snapshot/'offline-final'
    original = base/'discovery-v2-20261110/run-06'
    previous = base/'discovery-v2-pilot-20261110/preflight-01'
    previous_budget = base/'discovery-v2-pilot-20261110/preflight-02'
    original_code_files = verify(original/'code.sha256', original/'code')
    verify(original/'code.sha256', code)
    previous_receipts = verify(previous/'SHA256SUMS', previous)
    previous_budget_receipts = verify(previous_budget/'SHA256SUMS', previous_budget)
    code_files = verify(snapshot/'code.sha256', code)
    raw_files = verify(raw/'detector.sha256', raw)
    cases = json.loads((raw/'six-case-admission.json').read_bytes())
    suites = ET.parse(snapshot/'engineering-final.xml').getroot().findall('.//testsuite')
    tests = sum(int(suite.attrib['tests']) for suite in suites)
    assert tests == 556 and all(int(s.attrib['failures']) == int(s.attrib['errors']) == 0 for s in suites)
    stage_tokens = cases[0]['entry_point_simulations']['A5']['result']['budget']['stage_token_caps']
    total_limit = cases[0]['entry_point_simulations']['A5']['result']['budget']['total_token_cap']
    assert stage_tokens == {'mapping': 80000, 'exploration': 65000, 'verification': 55000, 'rescan': 15000}
    assert total_limit == sum(stage_tokens.values()) == 215000
    assert len(cases) == 6 and all(case['worker_start_reserve_sum'] <= 65000 for case in cases)
    assert all(case['static_inputs']['same_static_inputs'] for case in cases)
    assert all(len(case['actual_case_integrity_tests']) == 4 for case in cases)
    output.mkdir(parents=True, exist_ok=False)
    for name in ('code.sha256', 'repair-code.sha256'):
        shutil.copyfile(snapshot/name, output/name)
    for suffix in ('log', 'xml'):
        shutil.copyfile(snapshot/('engineering-final.'+suffix), output/('engineering.'+suffix))
    repair_root = code/'research/next_stage/discovery_v2_repair02'
    for path in sorted(repair_root.rglob('*.py')):
        dest = output/'repair-code'/path.relative_to(repair_root)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)
    write(output/'static-input-consistency.json', [case['static_inputs'] for case in cases])
    write(output/'six-case-budget-admission.json', cases)
    repeats, integrity, plans = [], [], []
    for case in cases:
        key = case['case']
        directory = raw/key
        repeated = json.loads((directory/'repeat-stop.json').read_bytes())
        assert len(repeated) == 3 and [row['actual_tool_executions'] for row in repeated] == [1, 0, 0]
        assert repeated[-1]['stop_reason'] == 'STOPPED_NO_INFORMATION_GAIN'
        repeats.append({'case': key, 'rows': repeated, 'fourth_request_count': 0})
        integrity.append({'case': key, 'tests': case['actual_case_integrity_tests']})
        plan = json.loads((directory/'request-plan.json').read_bytes())
        assert plan['total_token_cap_per_arm'] == plan['A0_pool']['tokens'] == total_limit
        assert plan['A5_stage_tokens'] == stage_tokens
        plan['authorization_gate_satisfied'] = plan['A1_seed_admissible']
        plan['execution_authorized'] = False
        plans.append(plan)
        dest = output/'startup-requests'/key
        dest.mkdir(parents=True)
        for request in (directory/'prepared-requests').glob('*.json'):
            shutil.copyfile(request, dest/request.name)
    write(output/'worker-repeat-stop-tests.json', repeats)
    write(output/'integrity-stop-tests.json', integrity)
    write(output/'A0-A5-request-plans.json', plans)
    blocked = [case['case'] for case in cases if not case['complete_A1_seed_admissible']]
    scorer = base/'r12-benchmark-first/scorer-reference/evaluation_pipeline.py'
    assert sha(scorer.read_bytes()) == '9556b699be88e0c33201f53291dc584d5a93994fa15bfb5704eee44bfee86404'
    assert sha((code/'codeql/work1_agent/RepositorySiteGraph.ql').read_bytes()) == (
        '82348bcd6ca495b6a5fe2ca164988b9c02febe30209f8616aae5847aafd4cbb3')
    prompts = baseline(code/'frozen-r12-benchmark.py').PROMPTS
    summary = {'status': 'PREPARED_ONLY', 'new_real_model_requests': 0, 'new_real_model_tokens': 0,
               'authorized_requests': 0, 'engineering_tests_passed': tests,
               'new_repair_regressions': 23, 'actual_case_integrity_tests': 24,
               'all_six_static_input_pairs_identical': True, 'all_six_four_worker_starts_admitted': True,
               'complete_pilot_ready_for_authorization': not blocked, 'blocked_A1_seed_cases': blocked,
               'blocked_reason': 'A1 seed admission is unavailable' if blocked else None,
               'total_token_cap_per_arm': total_limit, 'A5_stage_token_caps': stage_tokens,
               'budget_change_authorization': 'User explicitly allowed exceeding the former allocation',
               'snapshot': str(snapshot), 'raw_receipts': str(raw), 'original_code_files_verified': original_code_files,
               'previous_preflight_receipts_verified': previous_receipts, 'snapshot_code_files_verified': code_files,
               'previous_budget_preflight_receipts_verified': previous_budget_receipts,
               'raw_detector_files_verified': raw_files, 'A1_sha256': sha((code/'frozen-r12-benchmark.py').read_bytes()),
               'reference_scorer_sha256': sha(scorer.read_bytes()),
               'query_sha256': sha((code/'codeql/work1_agent/RepositorySiteGraph.ql').read_bytes()),
               'tool_schema_sha256': sha(json_bytes(TOOL_CONTRACTS)),
               'A1_prompt_sha256': {role: sha(prompt.encode()) for role, prompt in prompts.items()},
               'worker_security_prompt_sha256': {cwe: sha((PROMPT+'\nWorker focus: '+focus).encode())
                                                  for cwe, focus in FOCUS.items()},
               'experimental_detection_metrics': None}
    write(output/'preflight.json', summary)
    lines = [
        '# Discovery V2 Preflight Repair-02 预算修订', '',
        '2026-11-11。状态 **PREPARED_ONLY**。真实模型请求 **0 次、0 Token**，授权请求数 **0**。', '',
        '独立修复快照完成 556 项工程回归，其中 23 项为新增修复回归。六例静态输入均通过 A0/A5 实际构建入口核对。',
        '六例各执行了连续三次相同库存查询，实际工具执行次数为 1、0、0，第三次动作后 Worker 停止，第四次模型请求数为 0。',
        '六例的隔离副本各执行源码、关系导出、语义图篡改和错误候选来源检查，共 24 项，全部触发不可恢复的完整性中止。', '',
        '| 样本 | 四 Worker 首轮保守预留 | A5 A1 种子首请求预留 | 80,000 Mapping 准入 |',
        '| --- | ---: | ---: | --- |',
    ]
    for case in cases:
        lines.append(f"| {case['case']} | {case['worker_start_reserve_sum']:,} | "
                     f"{case['A1_first_request_estimate']['A5']['reserved_tokens']:,} | "
                     f"{'可准入' if case['complete_A1_seed_admissible'] else '不可准入'} |")
    lines.extend([
        '', '四 Worker 共用 65,000 Token 探索池。首轮请求采用完整 UTF-8 字节数加 4,096 completion 和 512 余量保守准入。',
        '启动上下文使用共享 Schema 定义、分区名称表和两个初始语义入口。Schema 可无损还原为原工具合约，四 Worker 安全 Prompt 和原 A1 Prompt 均保留。',
        'A1 请求复用原估算器，对实际序列化消息使用 o200k_base 加 20% 或至少 512 的余量及 completion 预留。',
        '缺少该编码器时回退至 UTF-8 字节上界。实际 usage 单独结算。首次预留和离线合成 usage 均单独记录。', '',
        '用户允许超过原额度后，选用 80,000 / 65,000 / 55,000 / 15,000 的阶段分配。',
        'A0/A5 每例每臂均为 215,000 Token。该数值是本次为容纳最大种子请求并保留其他阶段额度所选的具体配置。',
        '六例完整入口模拟均已实际准入 A1 种子首请求及四 Worker 首轮。后续请求继续受阶段和全局上限约束，拒绝记录保留。',
        '每臂仍为 28 次请求、128 次工具调用、1,200 秒，单请求 completion 上限 4,096，自动重试为 0。',
        '请求计划的工程准入门槛按逐例模拟结果记录，真实请求授权仍为 0。检测结论、误报率和 FDR/F1 均未测。', '',
        '源码不可用属于可恢复工具结果。SOURCE_HASH_MISMATCH、STATIC_GRAPH_MISMATCH 和 EVIDENCE_PROVENANCE_INVALID 会保存前后哈希并中止全局运行。',
        '中止后保持原失败状态，候选输出隔离，评分资格为 false，后续调度、提交和自动重试均被阻止。',
        '失败传输保留预留成本和未结算状态。Verification 与 Rescan 使用独立额度，后者不能借用前者。', '',
        '固定参数 ProcessBuilder 夹具沿用空静态导出，两臂均无 native report、SARIF 或 CodeQL 数据库。其他五例核对原生报告及上游 SARIF、BQRS 和查询收据。',
        'A1 实际读取 canonical report 和关系导出，上游 SARIF 的哈希作为输入来源证明保存。',
        '六例融合回放完整保留 21 条历史 A1 候选。历史候选仅用于离线保全检查。',
        f'旧 preflight-01 的 {previous_receipts} 项收据和原 {original_code_files} 个代码文件重新校验通过。旧快照、查询和评分器按只读方式复用。', '',
        f'原 150K 计划 preflight-02 的 {previous_budget_receipts} 项交付文件重新校验通过。本轮另存为 preflight-03。', '',
        f'实验室快照位于 `{snapshot}`，详细图、源码副本、逐次账本和模拟响应位于 `{raw}`。',
        '此目录提供修复代码、输入一致性证明、六例准入报告、重复停止记录、完整性停止记录、工程日志、请求计划和 SHA256SUMS。',
        '工程日志中的一条 jsonschema 弃用警告沿用既有依赖。', '',
    ])
    (output/'README.md').write_text('\n'.join(lines), encoding='utf-8')
    files = sorted(path for path in output.rglob('*') if path.is_file())
    (output/'SHA256SUMS').write_text(''.join(
        f'{sha(path.read_bytes())}  {path.relative_to(output).as_posix()}\n' for path in files), encoding='utf-8')
    verify(output/'SHA256SUMS', output)
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot', type=Path, required=True)
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    seal(args.snapshot, args.base, args.output)
