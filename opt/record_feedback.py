#!/usr/bin/env python3
"""
Record an evaluated action outcome into ai-action-results-* (evaluated=true).
Used for tests or external approval workflows to close the feedback loop.
"""
from __future__ import annotations

import argparse
import os
import time
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
from ai_indexer import daily_index, post_document
from feedback_strategy import refresh_strategy_state

CONFIG_FILE = "/etc/ai-runner.conf"
_cfg = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "etc", "ai-runner.conf"))
if os.path.exists(_cfg):
    CONFIG_FILE = _cfg


def main() -> None:
    p = argparse.ArgumentParser(description="Record success/failure for strategy feedback")
    p.add_argument("--success", action="store_true", help="mark success")
    p.add_argument("--failure", action="store_true", help="mark failure")
    p.add_argument("--classification", default="Unknown")
    p.add_argument("--agent-id", default="")
    p.add_argument("--approval-id", default="")
    p.add_argument("--note", default="")
    args = p.parse_args()

    if args.success == args.failure:
        raise SystemExit("Specify exactly one of --success or --failure")

    doc = {
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "evaluated": True,
        "success": bool(args.success),
        "classification": args.classification,
        "agent_id": args.agent_id,
        "approval_id": args.approval_id,
        "note": args.note,
        "source": "record_feedback",
    }
    idx = daily_index("ai-action-results")
    res = post_document(idx, doc, config_path=CONFIG_FILE)
    # OpenSearch 可能存在可见性延迟；写入成功后稍等再刷新策略
    time.sleep(2)
    if res is None:
        print(f"post_document failed for index={idx} (approval_id={args.approval_id})", file=sys.stderr)
        sys.exit(2)
    refresh_strategy_state(CONFIG_FILE)
    print(idx, "ok")


if __name__ == "__main__":
    main()

