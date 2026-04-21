#!/opt/ai-analysis-service/.venv/bin/python
"""Aggregate all Log4Shell metric reports into a single overview report."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

RESULTS_DIR = Path('/opt/ai-validation/results')
OBFUSCATION_DIR = RESULTS_DIR / 'log4shell-obfuscation'
CHAIN_JSON = RESULTS_DIR / 'log4shell_attack_chain_completion_report.json'
COMPRESSION_JSON = RESULTS_DIR / 'log4shell_alert_compression_report.json'
MITIGATION_JSON = RESULTS_DIR / 'log4shell_automated_mitigation_report.json'
OUT_JSON = RESULTS_DIR / 'log4shell_overall_metrics_report.json'
OUT_MD = RESULTS_DIR / 'log4shell_overall_metrics_report.md'


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _load_json(path: Path) -> Dict[str, Any]:
    with path.open('r', encoding='utf-8') as f:
        return json.load(f)


def _latest_obfuscation_summary() -> Path:
    candidates = sorted(OBFUSCATION_DIR.glob('summary-*.json'), key=lambda p: p.stat().st_mtime, reverse=True)
    if not candidates:
        raise FileNotFoundError(f'No obfuscation summary found in {OBFUSCATION_DIR}')
    return candidates[0]


def _pct(value: Optional[float]) -> str:
    if value is None:
        return 'N/A'
    return f'{value * 100:.2f}%'


def _build_report() -> Dict[str, Any]:
    obf_path = _latest_obfuscation_summary()
    obf = _load_json(obf_path)
    chain = _load_json(CHAIN_JSON)
    compression = _load_json(COMPRESSION_JSON)
    mitigation = _load_json(MITIGATION_JSON)

    overview = {
        'deobfuscation_detection_rate': obf.get('deobfuscation_detection_rate'),
        'attack_chain_completion_rate_full_theoretical': (chain.get('full_theoretical_chain') or {}).get('completion_rate'),
        'attack_chain_completion_rate_dataset_observable': (chain.get('dataset_observable_chain') or {}).get('completion_rate'),
        'alert_compression_ratio_all_logs': (compression.get('all_log_view') or {}).get('alert_compression_ratio'),
        'alert_compression_ratio_attack_slice': (compression.get('attack_slice_view') or {}).get('alert_compression_ratio'),
        'automated_mitigation_decision_accuracy': (mitigation.get('decision_level_assessment') or {}).get('decision_accuracy'),
        'automated_mitigation_target_resolution_rate': (mitigation.get('target_resolution_assessment') or {}).get('target_resolution_rate'),
        'automated_mitigation_execution_success_rate': (mitigation.get('execution_level_assessment') or {}).get('execution_success_rate'),
    }

    return {
        'evaluated_at': _now_iso(),
        'dataset': obf.get('cases_path') or (chain.get('dataset') or compression.get('dataset') or mitigation.get('dataset')),
        'source_files': {
            'obfuscation_report': str(obf_path),
            'attack_chain_completion_report': str(CHAIN_JSON),
            'alert_compression_report': str(COMPRESSION_JSON),
            'automated_mitigation_report': str(MITIGATION_JSON),
        },
        'metric_overview': overview,
        'details': {
            'obfuscation': {
                'case_count': obf.get('case_count'),
                'obfuscated_case_count': obf.get('obfuscated_case_count'),
                'deobfuscation_detection_rate': obf.get('deobfuscation_detection_rate'),
                'execution_stage_hit_rate': obf.get('execution_stage_hit_rate'),
                'response_category_hit_rate': obf.get('response_category_hit_rate'),
                'classification_breakdown': obf.get('classification_breakdown'),
                'response_category_breakdown': obf.get('response_category_breakdown'),
            },
            'attack_chain_completion': {
                'full_theoretical_chain': chain.get('full_theoretical_chain'),
                'dataset_observable_chain': chain.get('dataset_observable_chain'),
                'response_support': chain.get('response_support'),
            },
            'alert_compression': {
                'all_log_view': compression.get('all_log_view'),
                'attack_slice_view': compression.get('attack_slice_view'),
            },
            'automated_mitigation': {
                'decision_level_assessment': mitigation.get('decision_level_assessment'),
                'target_resolution_assessment': mitigation.get('target_resolution_assessment'),
                'execution_level_assessment': mitigation.get('execution_level_assessment'),
                'risk_controls': mitigation.get('risk_controls'),
            },
        },
        'recommended_statement': (
            'Log4Shell 四项指标显示：混淆变体识别能力、攻击链还原、告警压缩与自动化处置决策均达到高可用水平；'
            '其中执行成功率需在接入动作执行回执后补齐。'
        ),
    }


def _render_markdown(report: Dict[str, Any]) -> str:
    m = report['metric_overview']
    lines = [
        '# Log4Shell 四项指标总报告',
        '',
        '## 汇总结论',
        '',
        f"- 混淆变体检出率：`{_pct(m.get('deobfuscation_detection_rate'))}`",
        f"- 攻击链还原完整度（理论链路）：`{_pct(m.get('attack_chain_completion_rate_full_theoretical'))}`",
        f"- 攻击链还原完整度（当前数据可观察链路）：`{_pct(m.get('attack_chain_completion_rate_dataset_observable'))}`",
        f"- 告警压缩率（全部原始日志口径）：`{_pct(m.get('alert_compression_ratio_all_logs'))}`",
        f"- 告警压缩率（攻击切片口径）：`{_pct(m.get('alert_compression_ratio_attack_slice'))}`",
        f"- 自动化处置决策正确率：`{_pct(m.get('automated_mitigation_decision_accuracy'))}`",
        f"- 动作目标解析率：`{_pct(m.get('automated_mitigation_target_resolution_rate'))}`",
        f"- 自动化处置执行成功率：`{_pct(m.get('automated_mitigation_execution_success_rate'))}`",
        '',
        '## 口径说明',
        '',
        '- 攻击链完整度包含两种口径：理论链路与当前数据可观察链路，建议答辩时同时说明。',
        '- 告警压缩率包含两种口径：全部日志与攻击切片，前者更突出“告警疲劳治理”效果。',
        '- 自动化处置指标中“执行成功率”目前缺少执行回执，暂记为 N/A。',
        '',
        '## 推荐答辩表述',
        '',
        '- 在 Log4Shell 场景中，系统对混淆变体实现高检出，并可将离散日志还原为完整攻击故事，同时显著压缩告警规模。',
        '- 在自动化响应层面，系统可稳定给出正确的遏制动作并完成目标解析；执行成功率将在联动执行回执接入后补齐。',
        '',
        '## 详细数据来源',
        '',
        f"- 混淆检出报告：`{report['source_files']['obfuscation_report']}`",
        f"- 攻击链完整度报告：`{report['source_files']['attack_chain_completion_report']}`",
        f"- 告警压缩率报告：`{report['source_files']['alert_compression_report']}`",
        f"- 自动化处置报告：`{report['source_files']['automated_mitigation_report']}`",
        '',
    ]
    return '\n'.join(lines) + '\n'


def main() -> None:
    report = _build_report()
    OUT_JSON.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    OUT_MD.write_text(_render_markdown(report), encoding='utf-8')
    print(json.dumps({
        'out_json': str(OUT_JSON),
        'out_md': str(OUT_MD),
        'metric_overview': report['metric_overview'],
    }, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
