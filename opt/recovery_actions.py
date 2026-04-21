#!/usr/bin/env python3
"""
Recovery actions: service_restart | network_recovery | config_rollback
Each attempt is logged to ai-recovery-* for audit.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
from typing import Any, Dict, List, Optional

from ai_indexer import daily_index, post_document

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = "/etc/ai-runner.conf"
_cfg = os.path.normpath(os.path.join(SCRIPT_DIR, "..", "etc", "ai-runner.conf"))
if os.path.exists(_cfg):
    CONFIG_PATH = _cfg


def _simulate_shell(cmd: List[str]) -> Dict[str, Any]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        return {
            "returncode": p.returncode,
            "stdout": (p.stdout or "")[:2000],
            "stderr": (p.stderr or "")[:2000],
        }
    except Exception as e:
        return {"error": str(e)}


def run_recovery(
    recovery_type: str,
    agent_id: str = "",
    service_name: str = "",
    config_path: str = "",
    dry_run: bool = False,
) -> Dict[str, Any]:
    detail: Dict[str, Any] = {"type": recovery_type, "dry_run": dry_run}
    if dry_run:
        detail["simulated"] = True
        return detail

    if recovery_type == "service_restart":
        if not service_name:
            detail["note"] = "no service_name provided; no system command executed"
            return detail
        detail["exec"] = _simulate_shell(["sudo", "systemctl", "restart", service_name])
        return detail

    if recovery_type == "network_recovery":
        # Bring default route / interface up — environment-specific; keep as safe stub.
        detail["exec"] = _simulate_shell(["sudo", "bash", "-c", "ip link set lo up || true"])
        return detail

    if recovery_type == "config_rollback":
        if not config_path:
            detail["note"] = "no config_path provided; no rollback executed"
            return detail
        detail["exec"] = _simulate_shell(["sudo", "cp", f"{config_path}.bak", config_path])
        return detail

    detail["error"] = "unknown recovery type"
    return detail


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "recovery_type",
        choices=["service_restart", "network_recovery", "config_rollback"],
    )
    parser.add_argument("--agent-id", default="")
    parser.add_argument("--service", default="", help="systemd unit for service_restart")
    parser.add_argument("--config-path", default="", help="file to restore for config_rollback")
    parser.add_argument("--note", default="")
    parser.add_argument("--dry-run", action="store_true", help="only log to indexer, no shell")
    args = parser.parse_args()

    detail = run_recovery(
        args.recovery_type,
        agent_id=args.agent_id,
        service_name=args.service,
        config_path=args.config_path,
        dry_run=args.dry_run,
    )

    doc = {
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "recovery_type": args.recovery_type,
        "agent_id": args.agent_id,
        "note": args.note,
        "detail": detail,
    }
    idx = daily_index("ai-recovery")
    post_document(idx, doc, config_path=CONFIG_PATH)
    print(json.dumps({"index": idx, "logged": True, "detail": detail}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
