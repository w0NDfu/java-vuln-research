"""Offline export and paired comparison after the fresh run exits."""
from pathlib import Path
from collections import Counter
import csv
import json
import sqlite3
import sys

ROOT = Path('/home/dcj/java_vuln_work1/vecho-reproduction')
WORK = ROOT / 'experiments/library-two-20261019'
OLD = ROOT / 'experiments/small-two-recovery-20261019'
DRIVER = ROOT / 'experiments/library-repair-20261019'
sys.path.insert(0, str(DRIVER))
from reproduction.vecho_experiment import evaluation, runtime
from reproduction.vecho_experiment.config import load
from reproduction.vecho_experiment.io import read, write, tree_hash, file_hash, lock


def main():
    if read(WORK / 'pilot-status.json')['status'] not in {'complete', 'failed'}:
        raise RuntimeError('Supervisor is still active')
    with lock(WORK / 'run/campaign.lock'):
        cfg = load(WORK / 'config.json')
        runtime.verify(cfg)
        proof = read(WORK / 'launch-provenance.json')
        assert file_hash(OLD / 'run/experiment.json') == proof['prior_manifest_sha256']
        assert file_hash(OLD / 'run/summary.json') == proof['prior_summary_sha256']
        assert tree_hash(OLD / 'run/projects') == proof['prior_projects_sha256']
        with sqlite3.connect(WORK / 'run/budget.sqlite') as db:
            by_role = db.execute('SELECT role,state,COUNT(*),SUM(charged)/1e6 FROM requests GROUP BY role,state').fetchall()
            count, cost = db.execute('SELECT COUNT(*),COALESCE(SUM(charged),0)/1e6 FROM requests').fetchone()
            reserved = db.execute("SELECT COUNT(*) FROM requests WHERE state='reserved'").fetchone()[0]
        out = WORK / 'delivery'
        out.mkdir(exist_ok=True)
        with (ROOT / 'dataset/metadata/project_info.csv').open() as f:
            rows = {int(x['id']): x for x in csv.DictReader(f)}
        assessments = []
        for sample in cfg['samples']:
            p = WORK / 'run/projects' / f'sample_{sample:04d}'
            result = read(p / 'result.json') if (p / 'result.json').exists() else {'status': 'not_run'}
            item = {'id': sample, 'project': rows[sample]['github_repository_name'],
                    'version': rows[sample]['github_tag'], 'workflow_status': result['status']}
            if result['status'] == 'complete':
                report = read(p / 'final-report.json')
                metric = read(p / 'evaluation.json')
                fixes, _ = evaluation.labels(cfg['dataset'], rows[sample])
                recalculated = evaluation.evaluate(ROOT / 'dataset/project-sources' / rows[sample]['project_slug'],
                                                  report['vulnerabilities'], fixes)
                assert json.loads(json.dumps(recalculated)) == {k: v for k, v in metric.items() if k != 'label_selection'}
                old_report = read(OLD / 'run/projects' / f'sample_{sample:04d}' / 'final-report.json')
                old_metric = evaluation.evaluate(ROOT / 'dataset/project-sources' / rows[sample]['project_slug'],
                                                 old_report['vulnerabilities'], fixes)
                item.update(evaluation=metric,
                            prior_location_match=old_metric['location_match'],
                            verdict_counts=dict(Counter(v['vuln_status'] for v in report['verdicts'])),
                            stop_reason=result['stop_reason'], scan_coverage=result['scan_coverage'])
            for name in ['result.json', 'final-report.json', 'evaluation.json']:
                if (p / name).exists(): write(out / f'sample_{sample}-{name}', read(p / name))
            cases = []
            for case in sorted((p / 'stages').glob('*/attempt-*/scan/contextaudit/cases/*/case.json')):
                data = read(case)
                cases.append({'path': str(case.relative_to(p)), 'case': data})
            write(out / f'sample_{sample}-case-audit.json', cases)
            assessments.append(item)
        summary = read(WORK / 'run/summary.json')
        paired = evaluation.compare(OLD / 'run/summary.json', WORK / 'run/summary.json')
        write(out / 'comparison.json', paired)
        verification = {'runtime_hashes_verified': True, 'prior_evidence_unchanged': True,
                        'completed_metrics_recomputed_and_equal': True,
                        'unsettled_requests': reserved, 'requests': count,
                        'declared_cost_or_reservation_usd': cost, 'request_states': by_role,
                        'opening_spend_usd': cfg['budget']['opening_spend_usd'],
                        'cumulative_declared_cost_or_reservation_usd': cfg['budget']['opening_spend_usd'] + cost,
                        'budget_limit_usd': cfg['budget']['limit_usd'], 'provider_quota_modified': False}
        write(out / 'verification.json', verification)
        write(out / 'assessment.json', {'samples': assessments, 'summary': summary, 'verification': verification,
                                       'analysis_policy': cfg['analysis_policy'], 'coverity_used': False})
        for name in ['config.json', 'launch-provenance.json', 'pilot-status.json', 'job.json']:
            write(out / name, read(WORK / name))
        lines = ['# library-v1 两项目重跑', '',
                 '扫描和复核使用 GPT-4.1；两个项目从头运行，知识库独立且初始为空。复用同版本 CodeQL 输入，缺少 Coverity。', '',
                 '| ID | 项目 | 流程 | 最终告警 | 严格路径 Recall | 位置命中 |',
                 '| --- | --- | --- | --- | --- | --- |']
        for item in assessments:
            m = item.get('evaluation', {})
            lines.append(f"| {item['id']} | {item['project']} {item['version']} | {item['workflow_status']} | {m.get('alerts', '—')} | {m.get('recall', '—')} | {m.get('location_match', {}).get('hit', '—')} |")
        lines += ['', '位置命中表示输出位置与标注方法重合，不等于验证完整漏洞路径；未决候选不算检出，流程失败不按漏报计分。', '',
                  f'本次物理请求 {count} 次，保守估算费用/保留预留 ${cost:.6f}；累计 ${verification["cumulative_declared_cost_or_reservation_usd"]:.6f}，总上限 $15。服务商账单可能低于保守价格，共享令牌余额变化不能全部归属于本次实验。', '',
                  '修复前基线：32 有 CodeQL 位置命中但严格路径 Recall 为 0；78 无最终告警，严格路径 Recall 为 0。配对比较见 comparison.json。', '',
                  '本次 32 的目标相关候选被复核为 unknown，未保留到最终告警，因此位置诊断从命中变为未命中；不能声称修复提高了效果。最终的其他告警尚未独立验证为真实漏洞，也不能仅因不匹配目标标注就直接判为假阳性。', '',
                  'library-v1 是公开方法上的修复变体；论文模型快照、历史参数与 Coverity 输入不齐，不能声称完整复现或超过作者实验。', '',
                  f'实验室完整记录：{WORK}', '']
        (out / 'report.md').write_text('\n'.join(lines))
        print(json.dumps({'delivery': str(out), 'samples': assessments, 'verification': verification,
                          'comparison': paired}, ensure_ascii=False))


if __name__ == '__main__':
    main()
