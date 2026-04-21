#!/usr/bin/env python3
"""Extract one labeled attack stage from AIT ADS dataset."""

from __future__ import annotations

import argparse
import csv
import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from evaluate_dataset import _iter_json_lines_from_json, _iter_json_lines_from_zip


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Extract records for one scenario+attack window")
    p.add_argument("--dataset", required=True, help="path to ait_ads.zip or extracted json")
    p.add_argument("--labels", required=True, help="path to labels.csv")
    p.add_argument("--scenario", required=True, help="scenario name, e.g. russellmitchell")
    p.add_argument("--attack", required=True, help="attack label, e.g. reverse_shell")
    p.add_argument("--zip-member", default="", help="zip member name, default: <scenario>_wazuh.json")
    p.add_argument("--output", required=True, help="output jsonl path")
    return p.parse_args()


def parse_ts(value: Any) -> Optional[float]:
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


def load_windows(labels: str, scenario: str, attack: str) -> List[Dict[str, float]]:
    windows: List[Dict[str, float]] = []
    with open(labels, "r", encoding="utf-8", errors="ignore", newline="") as f:
        for row in csv.DictReader(f):
            if row.get("scenario") != scenario:
                continue
            if row.get("attack") != attack:
                continue
            try:
                start = float(row["start"])
                end = float(row["end"])
            except (TypeError, ValueError, KeyError):
                continue
            windows.append({"start": start, "end": end})
    windows.sort(key=lambda x: (x["start"], x["end"]))
    return windows


def iter_records(dataset: str, zip_member: str):
    if dataset.lower().endswith(".zip"):
        yield from _iter_json_lines_from_zip(dataset, member=zip_member)
    else:
        yield from _iter_json_lines_from_json(dataset)


def in_windows(ts: float, windows: List[Dict[str, float]]) -> bool:
    for w in windows:
        if w["start"] <= ts < w["end"]:
            return True
    return False


def main() -> None:
    args = parse_args()
    zip_member = args.zip_member or (f"{args.scenario}_wazuh.json" if args.dataset.lower().endswith(".zip") else "")

    windows = load_windows(args.labels, args.scenario, args.attack)
    if not windows:
        raise SystemExit(f"no label windows found: scenario={args.scenario} attack={args.attack}")

    selected = 0
    total = 0
    with open(args.output, "w", encoding="utf-8") as out:
        for rec in iter_records(args.dataset, zip_member):
            total += 1
            ts = parse_ts(rec.get("@timestamp") or rec.get("timestamp"))
            if ts is None:
                continue
            if not in_windows(ts, windows):
                continue
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            selected += 1

    print(
        json.dumps(
            {
                "scenario": args.scenario,
                "attack": args.attack,
                "dataset": args.dataset,
                "zip_member": zip_member or None,
                "windows": len(windows),
                "records_scanned": total,
                "records_selected": selected,
                "output": args.output,
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
