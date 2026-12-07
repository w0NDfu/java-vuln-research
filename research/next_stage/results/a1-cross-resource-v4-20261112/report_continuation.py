"""Combine sealed pair summaries while retaining each sample's runtime provenance."""
import hashlib
import json
from pathlib import Path
import sys


ARMS = ('interface_only','automatic_resources')


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def num(value):
    if value is None:
        return '—'
    return f'{value:.3f}' if type(value) is float else f'{value:,}'


def metrics(arm):
    score = arm.get('score')
    if score is None:
        return '—'
    return ' / '.join(num(score[k]) for k in ('#Detected','FDR','F1'))


def counts(arm):
    score = arm.get('score')
    return '—' if score is None else ' / '.join(num(v) for v in (
        len(score['position_hits']),len(score['cwe_aligned_hits']),score['semantic_confirmed']))


def model_cost(arm):
    return arm.get('reported_model_cost')


def delta(left, right):
    return None if left is None or right is None else right-left


def render(results):
    lines = ['# A1 跨资源补证成对结果', '',
             'pool_0003 复用 v3 已封存的完整双臂，其余主比较样本使用 v4。每个样本内部使用同一版本。v4 的运行时代码差异是 CodeQL 关系 CSV 流式读取。J 单列，双臂使用 v5 的一次读取超时重试。',
             '', '表内顺序为对照臂 / 自动补证臂。成本使用提供方实报，缺失用 — 表示。', '']
    header = ('| 样本 | 完整性 | IRIS 检出 / FDR / F1 | 位置 / CWE / 语义 | 保留候选 / 计分路径 | '
              '处理臂新增资源窗口 | 实报 Token（处理减对照） | 实报费用差 |')
    separator = '|---|---|---|---|---|---|---|---|'
    cases = results['cases']

    def row(sample, case):
        a,b = (case[k] for k in ARMS)
        token = [arm.get('ledger',{}).get('reported_tokens') for arm in (a,b)]
        exposure = b.get('resource_exposure')
        delivered = ('—' if exposure is None else '未产生补证暴露' if not exposure.get('delivered')
                     else num(len(exposure['delivered'])))
        paths = [' / '.join([num(arm.get('retained')),num((arm.get('score') or {}).get('scored_paths'))])
                 for arm in (a,b)]
        return '| ' + ' | '.join((sample,f"{a['status']} / {b['status']}",
                                  f'{metrics(a)}；{metrics(b)}',f'{counts(a)}；{counts(b)}','；'.join(paths),
                                  delivered,f'{num(token[0])} / {num(token[1])}（{num(delta(*token))}）',
                                  num(delta(model_cost(a),model_cost(b))))) + ' |'

    lines += [header,separator,*[row(sample,c) for sample,c in cases.items() if c['split']=='comparison'],'',
              '## 开发案例', '', header, separator,
              *[row(sample,c) for sample,c in cases.items() if c['split']=='development'],'',
              '## 完整配对中的检出变化','']
    for key,label in [('gained','对照未命中、处理命中'),('lost','对照命中、处理丢失'),
                      ('same','两臂命中状态相同'),('not_paired','无完整配对')]:
        lines.append(f'- {label}：'+('、'.join(results['comparison_groups'][key]) or '无'))
    return '\n'.join(lines)+'\n'


def main(previous, current, development, previous_result, current_result, development_result, output):
    old_plan, new_plan, j_plan = (read(p) for p in (previous,current,development))
    assert old_plan['samples']==new_plan['samples']==j_plan['samples']
    assert old_plan['sample_order']==new_plan['sample_order']==j_plan['sample_order']
    old,new,j = (read(p) for p in (previous_result,current_result,development_result))
    assert all(score['pair_sha256']==digest(plan) for score,plan in
               zip((old,new,j),(previous,current,development),strict=True))
    reused = old_plan['sample_order'][0]
    assert all(old['cases'][reused][arm]['status']=='COMPLETE' and old['cases'][reused][arm]['score'] is not None
               and new['cases'][reused][arm]['status']=='NOT_STARTED' for arm in ARMS)
    cases = {}
    for sample in old_plan['sample_order']:
        source = old if sample==reused else j if old_plan['samples'][sample]['split']=='development' else new
        cases[sample] = dict(source['cases'][sample],pair_sha256=source['pair_sha256'])
    groups = {key:[] for key in ('gained','lost','same','not_paired')}
    for sample,case in cases.items():
        if case['split']!='comparison':
            continue
        left,right = (case[arm]['score'] for arm in ARMS)
        difference = delta(None if left is None else left['#Detected'],
                           None if right is None else right['#Detected'])
        group = 'not_paired' if difference is None else 'gained' if difference>0 else 'lost' if difference<0 else 'same'
        groups[group].append(sample)
    result = {'cases':cases,'comparison_groups':groups,'source_results':[
        {'path':str(p),'sha256':digest(p)} for p in (previous_result,current_result,development_result)]}
    output.mkdir(exist_ok=False)
    (output/'results.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    (output/'paired-report.md').write_text(render(result),encoding='utf-8')


if __name__=='__main__':
    main(*(Path(value).resolve() for value in sys.argv[1:]))
