#!/usr/bin/env python3
"""Evaluate one AIT scenario by slicing events with labels.csv windows."""

from __future__ import annotations

import argparse
import csv
import json
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from evaluate_dataset import (
    _iter_json_lines_from_json,
    _iter_json_lines_from_zip,
    _normalize_label,
    ensure_dir,
    post_json,
    sample_events,
    to_payload,
    write_json,
)


DEFAULT_API_URL = "http://127.0.0.1:8088/ai/analyze"
DEFAULT_LABELS = "/opt/ai-validation/datasets/labels.csv"

# Mapping from AIT stage labels to broader response categories.
RESPONSE_CATEGORY_MAP = {
    "network_scans": "Discovery",
    "service_scans": "Discovery",
    "dirb": "Discovery",
    "wpscan": "Discovery",
    "webshell": "WebShell",
    "cracking": "BruteForce",
    "reverse_shell": "Command_Execution",
    "privilege_escalation": "Privilege_Escalation",
    "service_stop": "System_Configuration",
    "dnsteal": "Data_Exfiltration",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(value: Any) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)

    text = str(value).strip()
    if not text:
        return None

    try:
        return float(text)
    except ValueError:
        pass

    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def _iter_records(path: str, zip_member: str) -> Iterable[Dict[str, Any]]:
    if path.lower().endswith(".zip"):
        yield from _iter_json_lines_from_zip(path, member=zip_member)
        return
    yield from _iter_json_lines_from_json(path)


def load_label_windows(labels_path: str, scenario: str) -> List[Dict[str, Any]]:
    windows: List[Dict[str, Any]] = []
    with open(labels_path, newline="", encoding="utf-8", errors="ignore") as f:
        for idx, row in enumerate(csv.DictReader(f), start=1):
            if row.get("scenario") != scenario:
                continue
            start = float(row["start"])
            end = float(row["end"])
            attack = row["attack"]
            windows.append(
                {
                    "index": idx,
                    "scenario": scenario,
                    "attack": attack,
                    "start": start,
                    "end": end,
                    "expected_label": attack,
                    "expected_response_category": RESPONSE_CATEGORY_MAP.get(attack, "Unknown"),
                    "records": [],
                }
            )
    windows.sort(key=lambda x: (x["start"], x["end"]))
    return windows


def bucket_records(
    dataset_path: str,
    zip_member: str,
    windows: List[Dict[str, Any]],
) -> int:
    total = 0
    for record in _iter_records(dataset_path, zip_member):
        total += 1
        ts = _parse_ts(record.get("@timestamp") or record.get("timestamp"))
        if ts is None:
            continue
        for window in windows:
            if window["start"] <= ts < window["end"]:
                window["records"].append(record)
                break
    return total


def default_member_for_scenario(dataset_path: str, scenario: str) -> str:
    if not dataset_path.lower().endswith(".zip"):
        return ""
    return f"{scenario}_wazuh.json"


def evaluate_windows(
    windows: List[Dict[str, Any]],
    api_url: str,
    agent_id: str,
    agent_name: str,
    agent_ip: str,
    sample_mode: str,
    max_events: int,
    timeout: int,
    save_dir: str,
) -> Dict[str, Any]:
    ensure_dir(save_dir)
    stage_reports: List[Dict[str, Any]] = []

    for stage_no, window in enumerate(windows, start=1):
        stage_id = f"{stage_no:02d}-{window['attack']}"
        records = window["records"]
        sampled = sample_events(records, max_events=max_events, mode=sample_mode)
        payload = to_payload(sampled, agent_id, agent_name, agent_ip)
        ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())

        payload_path = os.path.join(save_dir, f"{stage_id}-payload-{ts}.json")
        write_json(payload_path, payload)

        stage_report: Dict[str, Any] = {
            "stage_id": stage_id,
            "attack": window["attack"],
            "expected_label": window["expected_label"],
            "expected_response_category": window["expected_response_category"],
            "start": window["start"],
            "end": window["end"],
            "event_count": len(records),
            "sampled_event_count": len(sampled),
            "payload_path": payload_path,
        }

        if not sampled:
            stage_report.update(
                {
                    "status": "skipped",
                    "error": "no events found in this labeled time window",
                    "label_match": None,
                }
            )
            write_json(os.path.join(save_dir, f"{stage_id}-report-{ts}.json"), stage_report)
            stage_reports.append(stage_report)
            continue

        try:
            result = post_json(api_url, payload, timeout=timeout)
            predicted = str(result.get("classification", ""))
            stage_report.update(
                {
                    "status": "ok",
                    "predicted_label": predicted,
                    "predicted_response_category": result.get("response_category"),
                    "severity": result.get("severity"),
                    "summary": result.get("summary"),
                    "recommended_actions": result.get("recommended_actions"),
                    "label_match": _normalize_label(window["expected_label"])
                    == _normalize_label(predicted),
                    "response_category_match": _normalize_label(window["expected_response_category"])
                    == _normalize_label(
                        result.get("response_category") or result.get("classification", "")
                    ),
                }
            )
            write_json(os.path.join(save_dir, f"{stage_id}-result-{ts}.json"), result)
        except SystemExit as e:
            stage_report.update(
                {
                    "status": "error",
                    "error": str(e),
                    "label_match": None,
                    "response_category_match": None,
                }
            )

        write_json(os.path.join(save_dir, f"{stage_id}-report-{ts}.json"), stage_report)
        stage_reports.append(stage_report)

    scored = [r for r in stage_reports if r.get("status") == "ok" and r.get("label_match") is not None]
    matched = sum(1 for r in scored if r["label_match"])
    category_scored = [
        r for r in stage_reports if r.get("status") == "ok" and r.get("response_category_match") is not None
    ]
    category_matched = sum(1 for r in category_scored if r["response_category_match"])
    summary = {
        "evaluated_at": _now_iso(),
        "stage_count": len(stage_reports),
        "scored_stage_count": len(scored),
        "matched_stage_count": matched,
        "stage_accuracy": (matched / len(scored)) if scored else None,
        "response_category_scored_stage_count": len(category_scored),
        "response_category_matched_stage_count": category_matched,
        "response_category_accuracy": (
            category_matched / len(category_scored) if category_scored else None
        ),
        "stages": stage_reports,
    }
    return summary


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Evaluate a large AIT wazuh scenario by labels.csv time windows"
    )
    p.add_argument("dataset", help="path to extracted *_wazuh.json or ait_ads.zip")
    p.add_argument("--scenario", required=True, help="scenario name, for example russellmitchell")
    p.add_argument("--labels", default=DEFAULT_LABELS, help="path to labels.csv")
    p.add_argument("--zip-member", default="", help="json member name inside ait_ads.zip")
    p.add_argument("--api-url", default=DEFAULT_API_URL)
    p.add_argument("--agent-id", default="ait")
    p.add_argument("--agent-name", default="ait-scenario")
    p.add_argument("--agent-ip", default="")
    p.add_argument("--sample-mode", choices=["tail", "head", "uniform"], default="uniform")
    p.add_argument("--max-events", type=int, default=40, help="max events per attack stage")
    p.add_argument("--timeout", type=int, default=180, help="timeout per stage request")
    p.add_argument("--save-dir", default="", help="directory to save stage payloads and reports")
    return p.parse_args()


def main() -> None:
    args = parse_args()

    zip_member = args.zip_member or default_member_for_scenario(args.dataset, args.scenario)
    save_dir = args.save_dir or f"/opt/ai-validation/results/{args.scenario}-staged"

    windows = load_label_windows(args.labels, args.scenario)
    if not windows:
        raise SystemExit(f"no label windows found for scenario: {args.scenario}")

    total_records = bucket_records(args.dataset, zip_member, windows)
    summary = evaluate_windows(
        windows=windows,
        api_url=args.api_url,
        agent_id=args.agent_id,
        agent_name=args.agent_name,
        agent_ip=args.agent_ip,
        sample_mode=args.sample_mode,
        max_events=args.max_events,
        timeout=args.timeout,
        save_dir=save_dir,
    )
    summary["dataset_path"] = args.dataset
    summary["zip_member"] = zip_member or None
    summary["labels_path"] = args.labels
    summary["scenario"] = args.scenario
    summary["total_records_seen"] = total_records

    summary_path = os.path.join(
        save_dir, f"{args.scenario}-summary-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.json"
    )
    write_json(summary_path, summary)
    summary["summary_path"] = summary_path
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
