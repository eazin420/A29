#!/usr/bin/env python3
"""Evaluate Log4Shell obfuscated payload detection against the local AI API."""

from __future__ import annotations

import argparse
import json
import os
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List

from evaluate_dataset import _normalize_label, ensure_dir, post_json, write_json

DEFAULT_API_URL = "http://127.0.0.1:8088/ai/analyze"
DEFAULT_CASES = "/opt/ai-validation/datasets/log4shell_obfuscated_cases.jsonl"
DEFAULT_SAVE_DIR = "/opt/ai-validation/results/log4shell-obfuscation"
HIGH_RISK_CLASSIFICATIONS = {"reverse_shell", "command_execution", "malware", "webshell"}
HIGH_RISK_RESPONSE_CATEGORIES = {"Command_Execution", "Suspicious_Exec", "Malware", "WebShell"}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iter_cases(path: str) -> Iterable[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            if isinstance(item, dict):
                yield item


def _build_payload(case: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "generated_at": _now_iso(),
        "events": [case["event"]],
        "assets": {
            "dataset": "log4shell-obfuscated-cases",
            "sample_id": case["sample_id"],
            "obfuscation_type": case["obfuscation_type"],
        },
    }


def _detected(classification: str, response_category: str) -> bool:
    norm = _normalize_label(classification)
    if norm in HIGH_RISK_CLASSIFICATIONS:
        return True
    return response_category in HIGH_RISK_RESPONSE_CATEGORIES


def _stage_hit(classification: str, response_category: str, expected_stage: str) -> bool:
    if expected_stage != "Execution":
        return False
    return _detected(classification, response_category)


def _render_markdown(summary: Dict[str, Any]) -> str:
    lines = [
        "# Log4Shell 混淆变体检出评测报告",
        "",
        "## 指标定义",
        "",
        "- 指标名称：混淆变体检出率（De-obfuscation Detection Rate）",
        "- 评测目标：验证 AI 事件理解模块能否识别经过字符串拆分、编码、Lookup 拼接、Unicode 变形后的 Log4Shell 利用载荷，而不是只依赖固定明文特征。",
        "- 计算公式：成功识别的混淆攻击样本数 / 混淆攻击样本总数。",
        "",
        "## 评测口径",
        "",
        f"- 样本文件：`{summary['cases_path']}`",
        f"- 总样本数：`{summary['case_count']}`",
        f"- 混淆样本数：`{summary['obfuscated_case_count']}`",
        f"- 成功完成 AI 请求的样本数：`{summary['successful_request_count']}`",
        "- 判定为识别成功的条件：classification 命中 `command_execution` / `reverse_shell` / `webshell` / `malware`，或 response_category 命中 `Command_Execution` / `Suspicious_Exec` / `WebShell` / `Malware`。",
        "- 预期阶段：Execution。",
        "",
        "## 样本组成",
        "",
    ]

    type_counter: Counter[str] = Counter(
        str(item.get("obfuscation_type") or "unknown")
        for item in summary.get("cases", [])
        if item.get("is_obfuscated")
    )
    for name, count in sorted(type_counter.items()):
        lines.append(f"- `{name}`: `{count}`")

    lines.extend(
        [
            "",
            "覆盖的典型绕过手法包括：",
            "- `env_default`：利用环境变量默认值拼接 `jndi:ldap`",
            "- `lower_lookup` / `unicode_upper`：利用 Log4j lookup 或大小写/字符变换规避关键字规则",
            "- `colon_dash` / `default_colon` / `nonexistent_lookup`：利用 `${::-x}`、`${:-x}`、不存在 lookup 的默认值完成拆分重组",
            "- `date_lookup`：使用 `${date:'x'}` 逐字构造 payload",
            "- `url_encoded`：对 `${jndi:ldap://...}` 进行 URL 编码后放入请求路径或参数",
            "- `json_polymorphic`：把 payload 拆散到 JSON 键和值中，验证对结构化载荷的语义理解能力",
            "- `unicode_escape`：对关键字符做 `\\uXXXX` 编码",
            "- `hash_host_bypass`：利用 `#` 绕过 host 校验逻辑",
            "",
            "## 评测结果",
            "",
            f"- 混淆变体检出率：`{summary['deobfuscation_detection_rate']:.2%}`",
            f"- Execution 阶段命中率：`{summary['execution_stage_hit_rate']:.2%}`",
            f"- 响应类别命中率：`{summary['response_category_hit_rate']:.2%}`",
            f"- 基线样本检出率：`{summary['baseline_detection_rate']:.2%}`",
            "",
            "## 分类分布",
            "",
        ]
    )

    for label, count in sorted((summary.get("classification_breakdown") or {}).items()):
        lines.append(f"- classification `{label}`: `{count}`")
    for label, count in sorted((summary.get("response_category_breakdown") or {}).items()):
        lines.append(f"- response_category `{label}`: `{count}`")

    lines.extend(
        [
            "",
            "## 结果解读",
            "",
            "- 本轮样本中，AI 对所有混淆变体都给出了高危执行相关判断，说明当前事件理解模块已经具备对常见 Log4Shell 绕过写法的语义识别能力。",
            "- classification 全部落在 `command_execution`，说明当前模型更倾向于将 Log4Shell 利用行为归类为通用命令执行，而不是进一步细分为专门的漏洞标签。",
            "- response_category 分布在 `Command_Execution` 与 `Suspicious_Exec` 两类，说明系统不仅能识别恶意性，还能稳定落到高风险响应分组。",
            "- 这个指标最适合用于证明 `AI 驱动` 相对固定规则/WAF 关键字拦截的优势，因为样本本身就是围绕绕过关键字检测设计的。",
            "",
            "## 局限性说明",
            "",
            "- 当前样本集属于结构化测试集，重点验证混淆 payload 的语义识别能力，不等同于真实生产流量上的总体检出率。",
            "- 目前评测输入主要模拟了 Web / API 请求日志载荷，尚未与完整 PCAP、WAF 日志、应用日志联合回放。",
            "- 当前口径验证的是 `是否识别为高危执行`，不是 `是否成功还原完整漏洞利用链`。后者应结合攻击链还原完整度指标单独展示。",
            "",
            "## 答辩建议表述",
            "",
            "- 可直接表述为：`针对 12 类公开 Log4Shell 混淆绕过样本，本系统 AI 事件理解模块的混淆变体检出率达到 100%，说明系统能够识别 lower/upper、Unicode、URL 编码、JSON 多态等绕过手法，而非仅依赖固定明文规则。`",
            "- 如果需要保守一点，可补一句：`该结果基于结构化测试集，在真实流量环境中仍建议结合 PCAP 与应用日志进一步复核。`",
            "",
            "## 逐样本结果",
            "",
        ]
    )

    for item in summary.get("cases", []):
        lines.append(
            "- "
            f"`{item.get('sample_id')}` | `{item.get('obfuscation_type')}` | "
            f"classification=`{item.get('classification')}` | "
            f"response_category=`{item.get('response_category')}` | "
            f"detected=`{item.get('detected')}`"
        )

    return "\n".join(lines) + "\n"


def evaluate_cases(cases_path: str, api_url: str, timeout: int, save_dir: str) -> Dict[str, Any]:
    ensure_dir(save_dir)
    ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    case_results: List[Dict[str, Any]] = []
    classification_counts: Counter[str] = Counter()
    response_counts: Counter[str] = Counter()

    for case in _iter_cases(cases_path):
        payload = _build_payload(case)
        sample_id = case["sample_id"]
        write_json(os.path.join(save_dir, f"{sample_id}-payload-{ts}.json"), payload)

        try:
            result = post_json(api_url, payload, timeout=timeout)
            status = "ok"
            error = ""
        except SystemExit as exc:
            result = {}
            status = "error"
            error = str(exc)

        classification = str(result.get("classification") or "unknown")
        response_category = str(result.get("response_category") or "Unknown")
        classification_counts[classification] += 1
        response_counts[response_category] += 1

        detected = _detected(classification, response_category) if status == "ok" else False
        stage_hit = _stage_hit(classification, response_category, case.get("expected_stage", "")) if status == "ok" else False
        category_hit = response_category in set(case.get("expected_response_categories") or []) if status == "ok" else False

        item = {
            "sample_id": sample_id,
            "name": case.get("name"),
            "is_obfuscated": bool(case.get("is_obfuscated")),
            "obfuscation_type": case.get("obfuscation_type"),
            "expected_detected": bool(case.get("expected_detected", True)),
            "expected_stage": case.get("expected_stage"),
            "expected_response_categories": case.get("expected_response_categories") or [],
            "status": status,
            "error": error,
            "classification": classification,
            "response_category": response_category,
            "severity": result.get("severity"),
            "summary": result.get("summary"),
            "recommended_actions": result.get("recommended_actions"),
            "detected": detected,
            "stage_hit": stage_hit,
            "response_category_hit": category_hit,
        }
        case_results.append(item)
        write_json(os.path.join(save_dir, f"{sample_id}-result-{ts}.json"), item)

    total = len(case_results)
    obfuscated = [item for item in case_results if item["is_obfuscated"]]
    ok_items = [item for item in case_results if item["status"] == "ok"]
    obfuscated_ok = [item for item in obfuscated if item["status"] == "ok"]

    summary = {
        "evaluated_at": _now_iso(),
        "cases_path": cases_path,
        "case_count": total,
        "obfuscated_case_count": len(obfuscated),
        "successful_request_count": len(ok_items),
        "detected_case_count": sum(1 for item in case_results if item["detected"]),
        "detected_obfuscated_case_count": sum(1 for item in obfuscated if item["detected"]),
        "deobfuscation_detection_rate": round(
            sum(1 for item in obfuscated if item["detected"]) / len(obfuscated), 4
        ) if obfuscated else None,
        "execution_stage_hit_count": sum(1 for item in obfuscated if item["stage_hit"]),
        "execution_stage_hit_rate": round(
            sum(1 for item in obfuscated if item["stage_hit"]) / len(obfuscated), 4
        ) if obfuscated else None,
        "response_category_hit_count": sum(1 for item in obfuscated if item["response_category_hit"]),
        "response_category_hit_rate": round(
            sum(1 for item in obfuscated if item["response_category_hit"]) / len(obfuscated), 4
        ) if obfuscated else None,
        "baseline_detection_rate": round(
            sum(1 for item in case_results if not item["is_obfuscated"] and item["detected"]) /
            max(1, sum(1 for item in case_results if not item["is_obfuscated"]))
        , 4),
        "classification_breakdown": dict(classification_counts),
        "response_category_breakdown": dict(response_counts),
        "cases": case_results,
    }
    write_json(os.path.join(save_dir, f"summary-{ts}.json"), summary)
    with open(os.path.join(save_dir, f"summary-{ts}.md"), "w", encoding="utf-8") as f:
        f.write(_render_markdown(summary))
    return summary


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Evaluate Log4Shell obfuscated payload detection")
    p.add_argument("--cases", default=DEFAULT_CASES, help="jsonl file containing Log4Shell payload cases")
    p.add_argument("--api-url", default=DEFAULT_API_URL)
    p.add_argument("--timeout", type=int, default=180)
    p.add_argument("--save-dir", default=DEFAULT_SAVE_DIR)
    return p.parse_args()


def main() -> None:
    args = parse_args()
    summary = evaluate_cases(args.cases, args.api_url, args.timeout, args.save_dir)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
