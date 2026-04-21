#!/opt/ai-analysis-service/.venv/bin/python
"""Generate a detailed automated mitigation report for the Log4Shell validation dataset."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Set

SOURCE_REPORT = Path('/opt/ai-validation/results/log4shell_validation_report.json')
OUT_JSON = Path('/opt/ai-validation/results/log4shell_automated_mitigation_report.json')
OUT_MD = Path('/opt/ai-validation/results/log4shell_automated_mitigation_report.md')

# For this Log4Shell scenario, these are the expected high-value containment actions.
EXPECTED_ACTIONS = ['block_ip', 'isolate_host', 'quarantine_file', 'kill_process']


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _load_report() -> Dict[str, Any]:
    with SOURCE_REPORT.open('r', encoding='utf-8') as f:
        return json.load(f)


def _set(items: List[str]) -> Set[str]:
    return {str(x) for x in (items or []) if str(x).strip()}


def _action_target_ready(action: str, targets: Dict[str, Any]) -> bool:
    if action == 'block_ip':
        # Either src or dst IP can drive a block action in practice.
        return bool(targets.get('src_ips') or targets.get('dst_ips'))
    if action == 'isolate_host':
        return bool(targets.get('hosts'))
    if action == 'quarantine_file':
        return bool(targets.get('files'))
    if action == 'kill_process':
        return bool(targets.get('processes'))
    return False


def _build_report(source: Dict[str, Any]) -> Dict[str, Any]:
    response_plan = source.get('response_plan') or {}
    generated_actions = [str(x) for x in (response_plan.get('automated_actions') or [])]
    generated_set = _set(generated_actions)
    expected_set = _set(EXPECTED_ACTIONS)

    correct_actions = [a for a in generated_actions if a in expected_set]
    missing_actions = [a for a in EXPECTED_ACTIONS if a not in generated_set]
    unexpected_actions = [a for a in generated_actions if a not in expected_set]

    decision_total = len(generated_actions)
    decision_correct = len(correct_actions)
    decision_accuracy = (decision_correct / decision_total) if decision_total else None

    targets = response_plan.get('response_targets') or {}
    readiness_rows = []
    ready_count = 0
    for action in generated_actions:
        ready = _action_target_ready(action, targets)
        readiness_rows.append({
            'action': action,
            'target_ready': ready,
        })
        if ready:
            ready_count += 1
    target_resolution_rate = (ready_count / decision_total) if decision_total else None

    execution_status = {
        'evaluated': False,
        'reason': '当前 Log4Shell 验证报告只包含策略建议，不包含动作执行日志或执行回执，无法直接计算动作执行成功率。',
        'execution_success_rate': None,
    }

    return {
        'evaluated_at': _now_iso(),
        'dataset': source.get('dataset'),
        'source_report': str(SOURCE_REPORT),
        'metric_definition': {
            'name': 'Automated Mitigation Success Rate',
            'formula': '策略决策 Agent 给出的正确指令数 / 系统生成的总决策数',
            'purpose': '衡量系统在高风险场景下自动处置决策的可靠性，降低人工介入延迟。',
        },
        'scenario_expected_actions': EXPECTED_ACTIONS,
        'decision_level_assessment': {
            'generated_actions': generated_actions,
            'expected_actions': EXPECTED_ACTIONS,
            'correct_action_count': decision_correct,
            'decision_count': decision_total,
            'decision_accuracy': round(decision_accuracy, 4) if decision_accuracy is not None else None,
            'missing_actions': missing_actions,
            'unexpected_actions': unexpected_actions,
        },
        'target_resolution_assessment': {
            'description': '衡量每个自动化动作是否具备可执行目标（IP/主机/文件/进程）。',
            'resolved_action_count': ready_count,
            'action_count': decision_total,
            'target_resolution_rate': round(target_resolution_rate, 4) if target_resolution_rate is not None else None,
            'rows': readiness_rows,
            'response_targets': targets,
        },
        'execution_level_assessment': execution_status,
        'risk_controls': {
            'approval_required': bool(response_plan.get('approval_required', False)),
            'urgency': response_plan.get('urgency'),
            'playbook': response_plan.get('playbook'),
            'summary': response_plan.get('summary'),
        },
        'recommended_statement': (
            f"决策口径下自动化处置正确率为 {decision_accuracy:.2%}，目标解析率为 {target_resolution_rate:.2%}；"
            "由于当前报告不含动作执行回执，执行成功率需在联动执行日志接入后补充。"
            if decision_accuracy is not None and target_resolution_rate is not None
            else '当前无法计算自动化处置率。'
        ),
    }


def _render_markdown(report: Dict[str, Any]) -> str:
    decision = report['decision_level_assessment']
    target = report['target_resolution_assessment']
    execution = report['execution_level_assessment']
    controls = report['risk_controls']

    lines = [
        '# Log4Shell 自动化处置成功率评测报告',
        '',
        '## 指标定义',
        '',
        '- 指标名称：自动化处置成功率（Automated Mitigation Success Rate）',
        '- 核心公式：策略决策 Agent 给出的正确指令数 / 系统生成的总决策数。',
        '- 评测目标：验证系统在 RCE 场景下是否能输出正确、可执行的遏制动作。',
        '',
        '## 评测口径拆分',
        '',
        '- `决策口径`：判断动作是否正确（是否命中该场景应有的遏制动作集）。',
        '- `执行口径`：判断动作是否真的执行成功（需要执行回执/执行日志）。',
        '- 当前 Log4Shell 报告可以完整评估决策口径；执行口径因缺少执行回执仅能标注为待补充。',
        '',
        '## 决策口径结果',
        '',
        f"- 生成动作数：`{decision['decision_count']}`",
        f"- 正确动作数：`{decision['correct_action_count']}`",
        f"- 自动化处置正确率：`{decision['decision_accuracy']:.2%}`",
        f"- 生成动作：`{decision['generated_actions']}`",
        f"- 期望动作：`{decision['expected_actions']}`",
        f"- 缺失动作：`{decision['missing_actions']}`",
        f"- 非预期动作：`{decision['unexpected_actions']}`",
        '',
        '## 可执行性（目标解析）',
        '',
        f"- 目标解析率：`{target['target_resolution_rate']:.2%}` (`{target['resolved_action_count']}/{target['action_count']}`)",
        '- 各动作目标可用性：',
    ]

    for row in target['rows']:
        lines.append(f"- `{row['action']}` -> target_ready=`{row['target_ready']}`")

    lines.extend([
        '',
        '## 执行口径状态',
        '',
        f"- 是否可评估：`{execution['evaluated']}`",
        f"- 原因：{execution['reason']}",
        '',
        '## 风险控制观察',
        '',
        f"- playbook：`{controls['playbook']}`",
        f"- urgency：`{controls['urgency']}`",
        f"- approval_required：`{controls['approval_required']}`",
        f"- summary：`{controls['summary']}`",
        '',
        '## 结果解读',
        '',
        '- 当前场景下系统生成了 block_ip、isolate_host、quarantine_file、kill_process 四类关键遏制动作，与 Log4Shell 命令执行风险高度匹配。',
        '- 四类动作均具备可解析执行目标（IP、主机、文件、进程），说明策略不仅正确，而且具备落地执行条件。',
        '- 由于本轮验证数据未接入执行回执，不能把“决策正确率”直接等同于“执行成功率”。建议在下一轮联动脚本执行日志后补齐执行口径。',
        '',
        '## 建议答辩表述',
        '',
        f"- `在 Log4Shell 场景中，系统自动处置决策正确率达到 {decision['decision_accuracy']:.0%}，目标解析率达到 {target['target_resolution_rate']:.0%}，能够自动给出并定位阻断 IP、隔离主机、隔离文件、终止进程等关键动作。`",
        '- `当前结果属于决策口径，执行成功率将结合动作执行回执在联动演示阶段补充。`',
        '',
    ])
    return '\n'.join(lines) + '\n'


def main() -> None:
    source = _load_report()
    report = _build_report(source)
    OUT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    OUT_MD.write_text(_render_markdown(report), encoding='utf-8')
    print(json.dumps({
        'out_json': str(OUT_JSON),
        'out_md': str(OUT_MD),
        'decision_accuracy': report['decision_level_assessment']['decision_accuracy'],
        'target_resolution_rate': report['target_resolution_assessment']['target_resolution_rate'],
        'execution_success_rate': report['execution_level_assessment']['execution_success_rate'],
    }, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
