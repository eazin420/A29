#!/usr/bin/env python3
"""Evaluate local security datasets against the AI analysis endpoint."""

from __future__ import annotations

import argparse
import io
import json
import os
import socket
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Sequence, Tuple


DEFAULT_API_URL = "http://127.0.0.1:8088/ai/analyze"


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_label(label: str) -> str:
    return (label or "").strip().lower().replace("-", "_").replace(" ", "_")


def _iter_json_lines_from_json(path: str) -> Iterable[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        raw = f.read().strip()

    if not raw:
        return

    if raw.startswith("["):
        data = json.loads(raw)
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    yield item
        return

    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            yield item


def _iter_json_lines_from_zip(path: str, member: str = "") -> Iterable[Dict[str, Any]]:
    with zipfile.ZipFile(path, "r") as zf:
        members = [n for n in zf.namelist() if n.lower().endswith(".json")]
        if not members:
            raise SystemExit(f"zip archive contains no json file: {path}")

        if member:
            if member not in members:
                raise SystemExit(
                    f"zip member not found: {member}. available members: {', '.join(members[:20])}"
                )
        else:
            member = members[0]

        with zf.open(member, "r") as f:
            wrapper = io.TextIOWrapper(f, encoding="utf-8", errors="ignore")
            first_non_empty = ""
            buffered: List[str] = []
            for line in wrapper:
                stripped = line.strip()
                if not stripped:
                    continue
                first_non_empty = stripped
                buffered.append(stripped)
                break

            if not first_non_empty:
                return

            if first_non_empty.startswith("["):
                content = "\n".join(buffered + [ln for ln in wrapper])
                data = json.loads(content)
                if isinstance(data, list):
                    for item in data:
                        if isinstance(item, dict):
                            yield item
                return

            for line in buffered:
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, dict):
                    yield item

            for line in wrapper:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    item = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, dict):
                    yield item


def load_dataset(path: str, zip_member: str = "") -> List[Dict[str, Any]]:
    if path.lower().endswith(".zip"):
        return list(_iter_json_lines_from_zip(path, member=zip_member))
    return list(_iter_json_lines_from_json(path))


def sample_events(
    records: Sequence[Dict[str, Any]],
    max_events: int,
    mode: str,
) -> List[Dict[str, Any]]:
    if max_events <= 0 or len(records) <= max_events:
        return list(records)

    if mode == "head":
        return list(records[:max_events])

    if mode == "uniform":
        if max_events == 1:
            return [records[-1]]
        idxs = []
        last = len(records) - 1
        for i in range(max_events):
            idx = round(i * last / (max_events - 1))
            idxs.append(idx)
        seen = set()
        out = []
        for idx in idxs:
            if idx not in seen:
                out.append(records[idx])
                seen.add(idx)
        return out

    return list(records[-max_events:])


def to_payload(
    records: Sequence[Dict[str, Any]],
    agent_id: str,
    agent_name: str,
    agent_ip: str,
) -> Dict[str, Any]:
    events: List[Dict[str, Any]] = []
    for idx, record in enumerate(records, start=1):
        if {
            "agent",
            "full_log",
            "location",
        }.issubset(record.keys()):
            event = dict(record)
            event.setdefault("manager", {"name": "ai-validation"})
            event.setdefault("decoder", {"name": "dataset"})
            event.setdefault("id", str(idx))
            event.setdefault("timestamp", record.get("@timestamp") or record.get("timestamp"))
            events.append(event)
            continue

        full_log = (
            record.get("Message")
            or record.get("message")
            or record.get("full_log")
            or json.dumps(record, ensure_ascii=False)
        )
        source_name = record.get("SourceName") or record.get("source") or record.get("Channel")
        location = record.get("Channel") or record.get("Category") or source_name or "dataset"
        timestamp = record.get("@timestamp") or record.get("EventTime") or record.get("UtcTime")
        event_id = (
            record.get("RecordNumber")
            or record.get("EventRecordID")
            or record.get("EventID")
            or idx
        )

        events.append(
            {
                "timestamp": timestamp,
                "agent": {"id": agent_id, "name": agent_name, "ip": agent_ip or None},
                "manager": {"name": "ai-validation"},
                "id": str(event_id),
                "full_log": full_log,
                "location": str(location),
                "decoder": {"name": str(source_name or "dataset")},
                "data": record,
            }
        )

    return {
        "generated_at": _now_iso(),
        "agent_id": agent_id,
        "agent_name": agent_name,
        "agent_ip": agent_ip or None,
        "events": events,
        "assets": {},
    }


def post_json(api_url: str, payload: Dict[str, Any], timeout: int) -> Dict[str, Any]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        api_url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="ignore")
        raise SystemExit(f"HTTP {e.code} calling {api_url}: {body}") from e
    except socket.timeout as e:
        raise SystemExit(
            f"request to {api_url} timed out after {timeout}s. "
            "Try smaller --max-events (20/40/80), use --sample-mode uniform, "
            "or increase --timeout."
        ) from e
    except urllib.error.URLError as e:
        raise SystemExit(f"failed to call {api_url}: {e}") from e

    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise SystemExit(f"non-json response from {api_url}: {raw[:500]}") from e


def ensure_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def write_json(path: str, data: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def build_report(
    dataset_path: str,
    zip_member: str,
    expected_label: str,
    sampled_count: int,
    total_count: int,
    result: Dict[str, Any],
) -> Dict[str, Any]:
    predicted = str(result.get("classification", ""))
    report = {
        "dataset_path": dataset_path,
        "zip_member": zip_member or None,
        "evaluated_at": _now_iso(),
        "expected_label": expected_label or None,
        "predicted_label": predicted,
        "response_category": result.get("response_category"),
        "label_match": None,
        "severity": result.get("severity"),
        "sampled_event_count": sampled_count,
        "total_event_count": total_count,
        "summary": result.get("summary"),
        "recommended_actions": result.get("recommended_actions"),
    }

    if expected_label:
        report["label_match"] = _normalize_label(expected_label) == _normalize_label(predicted)

    return report


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Evaluate a local json/jsonl/zip dataset with the AI analysis API"
    )
    p.add_argument("dataset", help="path to a local .json or .zip dataset")
    p.add_argument(
        "--zip-member",
        default="",
        help="json member name inside a zip archive, for example russellmitchell_wazuh.json",
    )
    p.add_argument("--expected-label", default="", help="ground-truth label for scoring")
    p.add_argument("--api-url", default=DEFAULT_API_URL, help="AI analysis endpoint")
    p.add_argument("--max-events", type=int, default=200, help="max events sent to the model")
    p.add_argument("--timeout", type=int, default=120, help="http timeout in seconds")
    p.add_argument(
        "--sample-mode",
        choices=["tail", "head", "uniform"],
        default="tail",
        help="how to sample when the dataset is too large",
    )
    p.add_argument("--agent-id", default="dataset")
    p.add_argument("--agent-name", default="dataset-host")
    p.add_argument("--agent-ip", default="")
    p.add_argument(
        "--save-dir",
        default="",
        help="optional directory to save the generated payload and the AI result",
    )
    return p.parse_args()


def main() -> None:
    args = parse_args()

    records = load_dataset(args.dataset, zip_member=args.zip_member)
    if not records:
        raise SystemExit(f"no valid events found in dataset: {args.dataset}")

    sampled = sample_events(records, args.max_events, args.sample_mode)
    payload = to_payload(sampled, args.agent_id, args.agent_name, args.agent_ip)
    ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())

    if args.save_dir:
        ensure_dir(args.save_dir)
        write_json(os.path.join(args.save_dir, f"payload-{ts}.json"), payload)

    try:
        result = post_json(args.api_url, payload, timeout=args.timeout)
    except SystemExit as e:
        if args.save_dir:
            error_doc = {
                "dataset_path": args.dataset,
                "zip_member": args.zip_member or None,
                "evaluated_at": _now_iso(),
                "sampled_event_count": len(sampled),
                "total_event_count": len(records),
                "error": str(e),
            }
            write_json(os.path.join(args.save_dir, f"error-{ts}.json"), error_doc)
        raise

    report = build_report(
        dataset_path=args.dataset,
        zip_member=args.zip_member,
        expected_label=args.expected_label,
        sampled_count=len(sampled),
        total_count=len(records),
        result=result,
    )

    if args.save_dir:
        write_json(os.path.join(args.save_dir, f"result-{ts}.json"), result)
        write_json(os.path.join(args.save_dir, f"report-{ts}.json"), report)

    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
