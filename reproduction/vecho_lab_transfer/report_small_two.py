"""Export scored results after the pilot finishes; labels stay out of workers."""
from pathlib import Path
import csv
import json
import sqlite3
import sys
from collections import Counter

ROOT = Path('/home/dcj/java_vuln_work1/vecho-reproduction')
OLD = ROOT / 'experiments/small-two-20261019'
WORK = ROOT / 'experiments/small-two-recovery-20261019'
DRIVER = ROOT / 'experiments/reconstruction-framework-20261019'
sys.path.insert(0, str(DRIVER))
from reproduction.vecho_experiment import evaluation, runtime
from reproduction.vecho_experiment.config import load
from reproduction.vecho_experiment.io import read, write, tree_hash, file_hash
from tree_sitter import Language, Parser
import tree_sitter_java


def ledger(root):
    with sqlite3.connect(root / 'run/budget.sqlite') as db:
        n, cost = db.execute('SELECT COUNT(*),COALESCE(SUM(charged),0)/1e6 FROM requests').fetchone()
        by_role = db.execute('SELECT role,state,COUNT(*),SUM(charged)/1e6 FROM requests GROUP BY role,state').fetchall()
    return {'requests': n, 'declared_cost_or_reservation_usd': cost, 'by_role_and_state': by_role}


def locate(tree, line):
    def visit(n, cls=None):
        if not n.start_point.row <= line - 1 <= n.end_point.row: return None
        if n.type in {'class_declaration', 'interface_declaration', 'enum_declaration', 'record_declaration'}:
            f = n.child_by_field_name('name')
            if f: cls = f.text.decode()
        for c in n.named_children:
            found = visit(c, cls)
            if found: return found
        if n.type in {'method_declaration', 'constructor_declaration'} and cls:
            f = n.child_by_field_name('name')
            if f: return cls, f.text.decode()
    return visit(tree.root_node)


def main():
    cfg = load(WORK / 'config.json')
    summary = read(WORK / 'run/summary.json')
    if not summary['all_workflows_complete']: raise RuntimeError('Both workflows must finish before delivery')
    runtime.verify(cfg)
    proof = read(WORK / 'recovery-provenance.json')
    assert tree_hash(OLD / 'run/projects') == proof['parent_evidence']['projects_sha256']
    assert file_hash(OLD / 'run/experiment.json') == proof['parent_evidence']['manifest_sha256']
    out = WORK / 'delivery'; out.mkdir(exist_ok=True)
    with (ROOT / 'dataset/metadata/project_info.csv').open() as f:
        rows = {int(x['id']): x for x in csv.DictReader(f)}
    with (DRIVER / 'upstream-clean/Result/vEcho_Result.csv').open() as f:
        author = {x['CVE']: x for x in csv.DictReader(f)}
    parser = Parser(Language(tree_sitter_java.language()))
    assessments = []
    for sample in [32, 78]:
        p = WORK / 'run/projects' / f'sample_{sample:04d}'
        result = read(p / 'result.json'); report = read(p / 'final-report.json'); metric = read(p / 'evaluation.json')
        row = rows[sample]; source = ROOT / 'dataset/project-sources' / row['project_slug']
        fixes, _ = evaluation.labels(cfg['dataset'], row)
        # Compare the persisted JSON representation (tuples serialize as arrays).
        verified = json.loads(json.dumps(evaluation.evaluate(source, report['vulnerabilities'], fixes)))
        assert verified == {k: v for k, v in metric.items() if k != 'label_selection'}
        targets = set(map(tuple, metric['targets'])); matches = []
        for record in report['vulnerabilities']:
            for affected in record['affected_files']:
                rel = affected['file_path']; path = source / rel
                if not path.is_file() or path.suffix != '.java': continue
                tree = parser.parse(path.read_bytes())
                if tree.root_node.has_error: raise RuntimeError('Secondary location parse failed')
                for line in affected['line_numbers']:
                    method = locate(tree, line)
                    if method and (rel, *method) in targets:
                        matches.append({'fingerprint': record['fingerprint'], 'file': rel, 'line': line,
                                        'class': method[0], 'method': method[1], 'source_scanner': record['source_scanner']})
        knowledge = WORK / 'run/knowledge' / f'sample_{sample:04d}'
        memory_activity = {'indexed_documents': len(list((knowledge / 'kb').rglob('*.md'))),
                           'admissions': len(list((knowledge / 'admissions').glob('*.json'))),
                           'saved_analysis_results': len(list((knowledge / 'analysis_outputs').rglob('*.json')))}
        item = {'id': sample, 'cve': row['cve_id'], 'project': row['github_repository_name'], 'tag': row['github_tag'],
                'source_commit': row['buggy_commit_id'], 'workflow_status': result['status'],
                'author_recall': int(author[row['cve_id']]['Recall']), 'strict_path_metric': metric,
                'secondary_location_hit': bool(matches), 'matched_locations': matches,
                'secondary_metric_note': 'Affected-file positions intersect labelled methods. These are not synthetic vulnerability paths and do not change strict path recall.',
                'judge_verdicts': dict(Counter(v['vuln_status'] for v in report['verdicts'])),
                'scan_coverage': result['scan_coverage'], 'stop_reason': result['stop_reason'], 'memory_activity': memory_activity}
        assessments.append(item)
        for name in ['result.json', 'final-report.json', 'evaluation.json']:
            write(out / f'sample_{sample}-{name}', read(p / name))
    initial_cost, recovery_cost = ledger(OLD), ledger(WORK)
    assessment = {'samples': assessments, 'initial_native_pass': read(OLD / 'run/summary.json'),
                  'recovery_summary': summary, 'first_pass_cost': initial_cost, 'recovery_cost': recovery_cost,
                  'pilot_total_declared_cost_usd': initial_cost['declared_cost_or_reservation_usd'] + recovery_cost['declared_cost_or_reservation_usd'],
                  'initial_evidence_unchanged': True, 'runtime_hashes_verified': True,
                  'strict_metrics_recomputed_and_equal': True, 'coverity_used': False,
                  'final_turn_save_adapter': True, 'judge_turn_cap': 10}
    write(out / 'assessment.json', assessment)
    write(out / 'config.json', read(WORK / 'config.json'))
    write(out / 'recovery-provenance.json', proof)
    lines = ['# vEcho 两个小项目试跑（2026-10-19）', '',
             '两条流程均完成；保留原始失败记录，恢复运行复用了已完成的扫描。扫描与复核均为 GPT-4.1。', '',
             '| ID | 项目 | CodeQL 告警 | 最终告警 | 严格路径 Recall | 位置与标注方法重合 | 作者 Recall |',
             '| --- | --- | --- | --- | --- | --- | --- |']
    for item in assessments:
        static = read(OLD / 'static' / f"sample_{item['id']}" / 'provenance.json')['findings']
        metric = item['strict_path_metric']
        lines.append(f"| {item['id']} | {item['project']} {item['tag']} | {static} | {metric['alerts']} | {metric['recall']} | {'是' if item['secondary_location_hit'] else '否'} | {item['author_recall']} |")
    lines += ['', '位置重合是单独的定位核对，未把单一位置伪造成漏洞路径，也未修改主评分。CureKit 的保留告警来自 CodeQL，经模型复核判真。', '',
              '本次缺少 Coverity，使用 CodeQL 2.26.4、Java 查询包 1.11.9 的 security-extended 查询集。不能据此声称重现完整论文输入和指标。', '',
              '原始首轮：CureKit 的原生复核用满 10 轮仍未保存；json-sanitizer 被本地完整上下文费用预留拦截。恢复运行在第 10 轮明确要求保存结论，允许 unknown，未增加轮次。', '',
              '恢复预算承接首轮和之前的累计费用，沿用此前授权的 $15 总上限；未修改服务商令牌或账户额度。', '',
              f"本轮两次尝试合计 {initial_cost['requests'] + recovery_cost['requests']} 次物理请求；按公开价格的保守分组上界估算 ${assessment['pilot_total_declared_cost_usd']:.4f}。这是网关估算，不是可单独归属的服务商账单。", '',
              '初始知识库为空，各项目独立；memory 模型沿用公开代码配置 GPT-3.5 Turbo / text-embedding-ada-002。实际知识入库次数记录在 assessment.json；未入库时不能据此声称验证了学习效果。历史模型快照、匿名化、停止参数及评分实现仍有公开材料缺口。', '',
              f'完整服务器记录：{WORK}', '', '验证：重新计算严格指标一致；运行时哈希通过；首轮项目输出及清单哈希未变化。', '']
    (out / 'report.md').write_text('\n'.join(lines))
    print(json.dumps({'delivery': str(out), 'results': [{k: x[k] for k in ['id', 'workflow_status', 'secondary_location_hit', 'judge_verdicts']} for x in assessments],
                      'pilot_total_declared_cost_usd': assessment['pilot_total_declared_cost_usd']}))


if __name__ == '__main__': main()
