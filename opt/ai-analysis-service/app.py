import base64
import json
import os
import re
import shlex
import shutil
import sqlite3
import socket
import subprocess
import sys
import tarfile
from collections import deque
from copy import deepcopy
from datetime import datetime, timezone
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path
from threading import Lock
from typing import Any, Dict, List, Optional, Tuple

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel
from zhipuai import ZhipuAI

OPT_ROOT = Path(__file__).resolve().parent.parent
if str(OPT_ROOT) not in sys.path:
    sys.path.insert(0, str(OPT_ROOT))

try:
    from ai_indexer import daily_index, post_document
except Exception:
    daily_index = None
    post_document = None

from eval_chain_injector import inject_evaluation_summary, scan_evaluation_results


app = FastAPI(title="AI Analysis Service")

CHAIN_LOG_PATH = os.getenv(
    "AI_CHAIN_LOG_PATH",
    "/opt/ai-analysis-service/ai_attack_chains.log"
)
CHAIN_WAZUH_LOG_PATH = Path(
    os.getenv(
        "AI_CHAIN_WAZUH_LOG_PATH",
        "/opt/ai-analysis-service/ai_attack_chains_wazuh.log",
    )
)
CHAIN_STATE_PATH = Path(
    os.getenv(
        "AI_CHAIN_STATE_PATH",
        "/opt/ai-analysis-service/results/attack_chain_state.json",
    )
)
UI_PAGE_PATH = Path(__file__).with_name("static").joinpath("attack-chain-center.html")
RESULTS_DIR = Path("/opt/ai-analysis-service/results")
AI_LATEST_DIR = RESULTS_DIR / "ai-runner-latest"
QUARANTINE_DIR = Path("/opt/ai-analysis-service/quarantine")
ACTION_SCRIPT_DIR = Path("/opt/actions")
RUNNER_CONFIG_PATH = Path("/etc/ai-runner.conf")
WAZUH_DB_DIR = Path("/var/ossec/queue/db")
AI_CHAIN_LINK_MAX_GAP_MINUTES = int(os.getenv("AI_CHAIN_LINK_MAX_GAP_MINUTES", "120"))
AI_PRIORITY_FUSION = os.getenv("AI_PRIORITY_FUSION", "1").strip() not in {"0", "false", "False"}
CHAIN_STATE_LOCK = Lock()
LOCAL_ISOLATION_FLAG = "AI_ATTACK_CHAIN_ALLOW_LOCAL_ISOLATION"
SAFE_SERVICE_RESTART_ALLOWLIST = {
    "nginx": "nginx",
    "apache2": "apache2",
    "httpd": "httpd",
    "mysql": "mysql",
    "mysqld": "mysql",
    "mariadb": "mariadb",
    "mariadbd": "mariadb",
    "postgres": "postgresql",
    "postgresql": "postgresql",
    "redis": "redis-server",
    "redis_server": "redis-server",
    "redis-server": "redis-server",
    "docker": "docker",
    "containerd": "containerd",
    "cron": "cron",
    "crond": "crond",
}
ACTION_NAME_ALIASES = {
    "service_restart": "restart_service",
    "config_rollback": "rollback_config",
    "network_recovery": "restore_network",
}
LOCAL_ACCOUNT_ACTIONS_ALLOWLIST = {
    "tomcat",
    "www-data",
    "nginx",
    "apache",
    "mysql",
    "postgres",
    "redis",
    "ubuntu",
}
SAFE_CONFIG_PREFIXES = (
    "/etc/nginx/",
    "/etc/apache2/",
    "/etc/httpd/",
    "/etc/mysql/",
    "/etc/mariadb/",
    "/etc/postgresql/",
    "/etc/redis/",
    "/etc/systemd/system/",
    "/etc/ssh/",
)
SAFE_PERSISTENCE_PREFIXES = (
    "/etc/systemd/system/",
    "/etc/cron.d/",
    "/etc/cron.daily/",
    "/etc/cron.hourly/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/etc/profile.d/",
    "/etc/init.d/",
    "/var/spool/cron/",
    "/var/spool/cron/crontabs/",
    "/root/.config/autostart/",
)
SAFE_PERSISTENCE_EXACT = {
    "/etc/rc.local",
}
SAFE_QUARANTINE_PREFIXES = (
    "/var/www/",
    "/srv/www/",
    "/usr/share/nginx/",
    "/usr/local/nginx/",
    "/opt/tomcat/",
    "/var/lib/tomcat/",
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/home/",
    "/root/",
    "/opt/",
    "/var/lib/",
)
WEB_ROOT_PREFIXES = (
    "/var/www/",
    "/srv/www/",
    "/usr/share/nginx/",
    "/usr/local/nginx/",
    "/opt/tomcat/",
    "/var/lib/tomcat/",
)
SUSPICIOUS_FILE_EXTENSIONS = {
    ".exe",
    ".dll",
    ".ps1",
    ".bat",
    ".cmd",
    ".js",
    ".jar",
    ".php",
    ".jsp",
    ".asp",
    ".aspx",
    ".jspx",
    ".vbs",
    ".sh",
    ".py",
    ".pl",
    ".cgi",
    ".war",
}
WINDOWS_PROCESS_GENERIC_HINTS = {
    "cmd",
    "powershell",
    "pwsh",
    "conhost",
    "wscript",
    "cscript",
    "explorer",
    "svchost",
    "services",
    "lsass",
    "winlogon",
    "dwm",
}

VALID_CHAIN_STATUSES = {
    "open",
    "investigating",
    "pending_approval",
    "contained",
    "remediated",
    "recovered",
    "closed",
}

STATUS_PRIORITY = {
    "open": 0,
    "investigating": 1,
    "pending_approval": 2,
    "contained": 3,
    "remediated": 4,
    "recovered": 5,
    "closed": 6,
}

CONTAINMENT_ACTIONS = {
    "isolate_host",
    "block_ip",
    "block_attacker_ip",
    "disable_account",
    "terminate_process",
    "kill_process",
    "quarantine_host",
}

REMEDIATION_ACTIONS = {
    "quarantine_file",
    "delete_file",
    "remove_webshell",
    "remove_persistence",
    "rollback_config",
    "config_rollback",
}

RECOVERY_ACTIONS = {
    "restore_network",
    "restart_service",
    "recover_host_access",
    "re_enable_account",
    "network_recovery",
    "service_restart",
}

FORENSICS_ACTIONS = {
    "collect_logs",
    "preserve_samples",
    "export_attack_timeline",
    "dump_memory",
    "capture_evidence_bundle",
    "review_chain_context",
}

ACTION_GROUP_OVERRIDES = {
    "rollback_config": "recovery",
    "config_rollback": "recovery",
    "restart_service": "recovery",
    "service_restart": "recovery",
    "restore_network": "recovery",
    "network_recovery": "recovery",
    "recover_host_access": "recovery",
}

ACTION_TEXT_HINTS = (
    ("block_ip", ("block ip", "block attacker ip", "封禁ip", "阻断ip", "拦截ip", "封锁ip")),
    ("isolate_host", ("isolate host", "host isolation", "隔离主机", "主机隔离")),
    ("quarantine_file", ("quarantine file", "remove webshell", "delete file", "隔离文件", "删除文件", "移除webshell", "webshell")),
    ("kill_process", ("kill process", "terminate process", "结束进程", "终止进程")),
    ("disable_account", ("disable account", "lock account", "禁用账号", "禁用账户")),
    ("re_enable_account", ("re-enable account", "enable account", "恢复账号", "恢复账户")),
    ("remove_persistence", ("remove persistence", "清除持久化", "移除持久化")),
    ("collect_logs", ("collect logs", "日志采集", "收集日志")),
    ("preserve_samples", ("preserve sample", "样本保全", "保全样本")),
    ("capture_evidence_bundle", ("evidence bundle", "取证包", "证据包")),
    ("export_attack_timeline", ("attack timeline", "导出时间线", "攻击时间线")),
    ("review_chain_context", ("review context", "链路复核", "上下文复核")),
    ("rollback_config", ("rollback config", "config rollback", "配置回滚", "回滚配置")),
    ("restart_service", ("restart service", "服务重启", "重启服务")),
    ("restore_network", ("restore network", "network recovery", "网络恢复", "恢复网络")),
)

AI_CLASSIFICATION_DEFAULT_ACTIONS = {
    "webshell": ["quarantine_file", "isolate_host", "block_ip"],
    "command_execution": ["kill_process", "quarantine_file", "isolate_host"],
    "reverse_shell": ["kill_process", "isolate_host", "block_ip"],
    "malware": ["quarantine_file", "kill_process", "isolate_host"],
    "privilege_escalation": ["kill_process", "remove_persistence"],
    "credential_access": ["disable_account", "block_ip"],
    "brute_force": ["block_ip", "disable_account"],
    "cracking": ["block_ip", "disable_account"],
    "data_exfiltration": ["isolate_host", "block_ip"],
    "dnsteal": ["isolate_host", "block_ip"],
}


# --- 输入结构 ---
class Event(BaseModel):
    timestamp: Optional[str] = None
    agent: Optional[Dict[str, Any]] = None
    manager: Optional[Dict[str, Any]] = None
    id: Optional[str] = None
    full_log: Optional[str] = None
    location: Optional[str] = None
    decoder: Optional[Dict[str, Any]] = None
    data: Optional[Dict[str, Any]] = None


class InputPayload(BaseModel):
    generated_at: Optional[str] = None
    events: List[Event]
    assets: Dict[str, Any]


# --- 输出结构 ---
class AiAssessment(BaseModel):
    severity: str
    classification: str
    response_category: Optional[str] = None
    summary: str
    recommended_actions: List[str]


class StatusUpdatePayload(BaseModel):
    status: str
    operator: Optional[str] = "soc-analyst"
    comment: Optional[str] = None


class ApprovalPayload(BaseModel):
    approved: bool
    operator: Optional[str] = "soc-analyst"
    comment: Optional[str] = None


class ResponseActionPayload(BaseModel):
    action: str
    mode: Optional[str] = "manual"
    operator: Optional[str] = "soc-analyst"
    comment: Optional[str] = None
    execute: Optional[bool] = True
    target: Optional[str] = None


class EvaluationInjectPayload(BaseModel):
    summary_path: Optional[str] = None
    results_dir: Optional[str] = None


client = ZhipuAI(
    api_key=os.getenv("ZHIPUAI_API_KEY"),
    base_url=os.getenv("ZHIPUAI_BASE_URL", "https://open.bigmodel.cn/api/paas/v4/")
)


CLASSIFICATION_TO_RESPONSE_CATEGORY = {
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
    "malware": "Malware",
    "command_execution": "Command_Execution",
    "brute_force": "BruteForce",
    "credential_access": "Credential_Access",
    "collection": "Collection",
    "discovery": "Discovery",
    "benign": "Benign",
    "unknown": "Unknown",
    # Backward-compatible labels
    "webshell_legacy": "WebShell",
    "data_exfiltration": "Data_Exfiltration",
}
AI_CLASSIFICATION_TO_STAGE = {
    "network_scans": "Reconnaissance",
    "service_scans": "Reconnaissance",
    "dirb": "Reconnaissance",
    "wpscan": "Reconnaissance",
    "webshell": "Execution",
    "reverse_shell": "Execution",
    "command_execution": "Execution",
    "cracking": "Credential Access",
    "brute_force": "Credential Access",
    "credential_access": "Credential Access",
    "privilege_escalation": "Privilege Escalation",
    "malware": "Execution",
    "dnsteal": "Exfiltration",
    "data_exfiltration": "Exfiltration",
    "collection": "Collection",
    "discovery": "Discovery",
}
SEVERITY_ORDER = {
    "unknown": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _normalize_label(label: str) -> str:
    return (label or "").strip().lower().replace("-", "_").replace(" ", "_")


def _normalize_severity(value: Any, *, fallback: str = "low") -> str:
    text = str(value or "").strip().lower()
    if not text:
        return fallback
    if text.isdigit():
        numeric = int(text)
        if numeric >= 9:
            return "critical"
        if numeric >= 7:
            return "high"
        if numeric >= 4:
            return "medium"
        return "low"
    if text in {"critical", "high", "medium", "low", "unknown"}:
        return text
    if text in {"info", "informational"}:
        return "low"
    return fallback


def _severity_max(lhs: str, rhs: str) -> str:
    left = _normalize_severity(lhs, fallback="unknown")
    right = _normalize_severity(rhs, fallback="unknown")
    return left if SEVERITY_ORDER.get(left, 0) >= SEVERITY_ORDER.get(right, 0) else right


def _urgency_from_severity(severity: str, fallback: str = "medium") -> str:
    sev = _normalize_severity(severity, fallback="unknown")
    if sev in {"critical", "high"}:
        return "immediate"
    if sev == "medium":
        return "high"
    if sev == "low":
        return "medium"
    return fallback


def _stage_from_ai(classification: str, response_category: str, fallback: str) -> str:
    cls = _normalize_label(classification)
    if cls in AI_CLASSIFICATION_TO_STAGE:
        return AI_CLASSIFICATION_TO_STAGE[cls]
    category = _normalize_label(response_category)
    category_map = {
        "command_execution": "Execution",
        "credential_access": "Credential Access",
        "privilege_escalation": "Privilege Escalation",
        "data_exfiltration": "Exfiltration",
        "collection": "Collection",
        "discovery": "Discovery",
        "webshell": "Execution",
        "malware": "Execution",
    }
    if category in category_map:
        return category_map[category]
    return fallback


def _normalize_action_name(action: str) -> str:
    text = str(action or "").strip()
    if not text:
        return ""
    tail = (
        text.replace("\\", "/")
        .split("/")[-1]
        .strip()
        .strip("`\"'")
        .strip(",;:")
    )
    if tail.lower().endswith(".sh"):
        tail = tail[:-3]
    normalized = _normalize_label(tail)
    return ACTION_NAME_ALIASES.get(normalized, normalized)


def _available_action_scripts() -> Dict[str, str]:
    scripts: Dict[str, str] = {}
    try:
        for path in sorted(ACTION_SCRIPT_DIR.glob("*.sh")):
            key = _normalize_action_name(path.stem)
            if key:
                scripts[key] = path.name
    except OSError:
        return {}
    return scripts


def _known_action_names() -> set:
    names = set()
    names.update(CONTAINMENT_ACTIONS)
    names.update(REMEDIATION_ACTIONS)
    names.update(RECOVERY_ACTIONS)
    names.update(FORENSICS_ACTIONS)
    names.update(ACTION_GROUP_OVERRIDES.keys())
    names.update(ACTION_NAME_ALIASES.keys())
    names.update(ACTION_NAME_ALIASES.values())
    names.update(_available_action_scripts().keys())
    names.update(
        {
            "collect_memory_snapshot",
            "rotate_credentials",
            "review_privileged_sessions",
        }
    )
    return {
        _normalize_action_name(str(name or ""))
        for name in names
        if str(name or "").strip()
    }


def _extract_actions_from_text(text: str) -> List[str]:
    raw = str(text or "").strip()
    if not raw:
        return []

    lowered = raw.lower()
    normalized_text = _normalize_label(raw)
    compact_text = normalized_text.replace("_", "")
    known_actions = _known_action_names()
    detected: List[str] = []

    for token in re.findall(r"[A-Za-z][A-Za-z0-9_./-]{2,80}", raw):
        normalized_token = _normalize_action_name(token)
        if normalized_token in known_actions:
            detected.append(normalized_token)

    for action_name, hints in ACTION_TEXT_HINTS:
        normalized_action = _normalize_action_name(action_name)
        for hint in hints:
            hint_raw = str(hint or "").strip()
            if not hint_raw:
                continue
            hint_normalized = _normalize_label(hint_raw)
            hint_compact = hint_normalized.replace("_", "")
            if (
                hint_raw.lower() in lowered
                or (hint_normalized and hint_normalized in normalized_text)
                or (hint_compact and hint_compact in compact_text)
            ):
                detected.append(normalized_action)
                break

    return _collect_non_empty_strings(detected)


def _canonicalize_action_values(values: List[Any]) -> List[str]:
    known_actions = _known_action_names()
    canonical: List[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text:
            continue
        normalized = _normalize_action_name(text)
        if normalized in known_actions:
            canonical.append(normalized)
            continue
        canonical.extend(_extract_actions_from_text(text))
    return _collect_non_empty_strings(canonical)


def _infer_action_mode(action_name: str) -> str:
    normalized = _normalize_action_name(action_name)
    override = ACTION_GROUP_OVERRIDES.get(normalized)
    if override:
        return override
    if normalized in FORENSICS_ACTIONS or normalized == "collect_memory_snapshot":
        return "forensics"
    if normalized in RECOVERY_ACTIONS:
        return "recovery"
    if normalized in CONTAINMENT_ACTIONS or normalized in REMEDIATION_ACTIONS:
        return "automated"
    return "manual"


def _default_actions_from_ai_signals(ai_signals: Dict[str, Any]) -> List[str]:
    candidates: List[str] = []
    classification = _normalize_label(str(ai_signals.get("classification") or ""))
    response_category = _normalize_label(str(ai_signals.get("response_category") or ""))
    candidates.extend(AI_CLASSIFICATION_DEFAULT_ACTIONS.get(classification, []))
    candidates.extend(AI_CLASSIFICATION_DEFAULT_ACTIONS.get(response_category, []))
    return _canonicalize_action_values(candidates)


def _build_fused_action_plan(
    response_plan: Dict[str, Any],
    ai_signals: Dict[str, Any],
    asset_analysis: Dict[str, Any],
    *,
    include_ai_actions: bool,
) -> Dict[str, List[str]]:
    grouped = {
        "automated": [],
        "manual": [],
        "forensics": [],
        "recovery": [],
    }
    seen = set()

    def add(values: List[Any], preferred_mode: str = "") -> None:
        for action_name in _canonicalize_action_values(values):
            if action_name in seen:
                continue
            seen.add(action_name)
            mode = preferred_mode or _infer_action_mode(action_name)
            if mode not in grouped:
                mode = "manual"
            grouped[mode].append(action_name)

    add(list(response_plan.get("automated_actions") or []), "automated")
    add(list(response_plan.get("manual_actions") or []), "manual")
    add(list(response_plan.get("forensics_actions") or []), "forensics")
    add(list(response_plan.get("recovery_actions") or []), "recovery")

    if include_ai_actions:
        ai_values: List[Any] = []
        ai_values.extend(list(ai_signals.get("recommended_actions") or []))
        ai_summary = str(ai_signals.get("summary") or "").strip()
        if ai_summary:
            ai_values.append(ai_summary)
        ai_values.extend(_default_actions_from_ai_signals(ai_signals))
        add(ai_values)

    add(list(asset_analysis.get("recommended_actions") or []))

    return {
        "automated": grouped["automated"],
        "manual": grouped["manual"],
        "forensics": grouped["forensics"],
        "recovery": grouped["recovery"],
        "all": grouped["automated"] + grouped["recovery"] + grouped["forensics"] + grouped["manual"],
    }


def _render_actions_for_display(
    actions: List[Any],
    *,
    script_only: bool = False,
    fallback_to_keys: bool = True,
    limit: Optional[int] = None,
) -> List[str]:
    canonical = _canonicalize_action_values(actions)
    script_map = _available_action_scripts()
    rendered: List[str] = []
    for action_name in canonical:
        script_name = script_map.get(action_name)
        if script_name:
            rendered.append(script_name)
            continue
        if not script_only:
            rendered.append(action_name)
    rendered = _collect_non_empty_strings(rendered, limit=limit)
    if rendered:
        return rendered
    if script_only and fallback_to_keys:
        return _collect_non_empty_strings(canonical, limit=limit)
    return rendered


def _derive_response_category(classification: str, response_category: str = "") -> str:
    if response_category:
        return response_category.strip()
    norm = _normalize_label(classification)
    if norm == "webshell":
        return "WebShell"
    if norm == "data_exfiltration":
        return "Data_Exfiltration"
    if norm == "credential_access":
        return "Credential_Access"
    if norm == "command_execution":
        return "Command_Execution"
    if norm == "privilege_escalation":
        return "Privilege_Escalation"
    if norm == "system_configuration":
        return "System_Configuration"
    if norm == "bruteforce":
        return "BruteForce"
    if norm == "suspicious_exec":
        return "Suspicious_Exec"
    if norm == "malware":
        return "Malware"
    if norm == "discovery":
        return "Discovery"
    if norm == "collection":
        return "Collection"
    if norm == "benign":
        return "Benign"
    if norm == "unknown":
        return "Unknown"
    return CLASSIFICATION_TO_RESPONSE_CATEGORY.get(norm, "Unknown")


def _extract_json_text(content: str) -> str:
    text = (content or "").strip()

    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines).strip()

    if text.lower().startswith("json"):
        text = text[4:].strip()

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end >= start:
        return text[start : end + 1]

    return text


def _read_attack_chains(limit: Optional[int] = 50) -> List[Dict[str, Any]]:
    if not os.path.exists(CHAIN_LOG_PATH):
        return []

    records: List[Dict[str, Any]] = []

    with open(CHAIN_LOG_PATH, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    records = list(reversed(records))
    if limit is None:
        return records
    return records[:limit]


def _known_values(values: List[Any], limit: Optional[int] = None) -> List[str]:
    seen = set()
    items: List[str] = []
    for value in values:
        if value in {None, "", "unknown"}:
            continue
        text = str(value)
        if text in seen:
            continue
        seen.add(text)
        items.append(text)
    if limit is None:
        return items
    return items[:limit]


def _find_attack_chain_record(chain_id: str) -> Dict[str, Any]:
    records = _read_attack_chains(limit=None)
    for rec in records:
        if rec.get("attack_chain", {}).get("id") == chain_id:
            return rec
    raise HTTPException(status_code=404, detail=f"attack chain not found: {chain_id}")


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _normalize_operator(operator: Optional[str]) -> str:
    text = str(operator or "").strip()
    return text or "soc-analyst"


def _normalize_chain_status(status: str) -> str:
    normalized = str(status or "").strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "inprogress": "investigating",
        "in_progress": "investigating",
        "under_investigation": "investigating",
        "pendingapproval": "pending_approval",
        "awaiting_approval": "pending_approval",
        "containment": "contained",
        "mitigated": "remediated",
        "resolved": "closed",
    }
    normalized = aliases.get(normalized, normalized)
    if normalized not in VALID_CHAIN_STATUSES:
        raise HTTPException(status_code=400, detail=f"invalid chain status: {status}")
    return normalized


def _ensure_state_structure(state: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(state, dict):
        return {"chains": {}}
    chains = state.get("chains")
    if not isinstance(chains, dict):
        state["chains"] = {}
    return state


def _load_chain_state_unlocked() -> Dict[str, Any]:
    if not CHAIN_STATE_PATH.exists():
        return {"chains": {}}

    try:
        with open(CHAIN_STATE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError):
        return {"chains": {}}

    return _ensure_state_structure(data)


def _write_chain_state_unlocked(state: Dict[str, Any]) -> None:
    CHAIN_STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = CHAIN_STATE_PATH.with_suffix(".tmp")
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2, sort_keys=True)
    os.replace(tmp_path, CHAIN_STATE_PATH)


def _read_chain_overlay(chain_id: str) -> Dict[str, Any]:
    with CHAIN_STATE_LOCK:
        state = _load_chain_state_unlocked()
        return deepcopy(state.get("chains", {}).get(chain_id, {}))


def _approval_state(required: bool, overlay: Dict[str, Any]) -> Dict[str, Any]:
    approval_overlay = overlay.get("approval", {}) or {}
    approval_history = overlay.get("approval_history", []) or []

    state = approval_overlay.get("state")
    if required:
        if state not in {"pending", "approved", "rejected"}:
            if approval_overlay.get("approved") is True:
                state = "approved"
            elif approval_overlay.get("approved") is False and approval_overlay.get(
                "last_decision_at"
            ):
                state = "rejected"
            else:
                state = "pending"
    else:
        if state not in {"approved", "rejected"}:
            state = "not_required"

    return {
        "required": required,
        "state": state,
        "approved": state == "approved",
        "approved_by": approval_overlay.get("approved_by"),
        "approved_at": approval_overlay.get("approved_at"),
        "comment": approval_overlay.get("comment"),
        "requested_at": approval_overlay.get("requested_at"),
        "last_decision_at": approval_overlay.get("last_decision_at"),
        "history": approval_history,
    }


def _build_action_summary(actions: List[Dict[str, Any]]) -> Dict[str, int]:
    summary = {
        "total": len(actions),
        "planned": 0,
        "pending_approval": 0,
        "approved": 0,
        "executed": 0,
        "failed": 0,
        "rejected": 0,
    }
    for action in actions:
        action_status = str(action.get("status") or "").strip().lower()
        if action_status in summary:
            summary[action_status] += 1
    return summary


def _synthesize_planned_actions(
    rec: Dict[str, Any],
    overlay_actions: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    chain = rec.get("attack_chain", {}) or {}
    response_plan = chain.get("response_plan", {}) or {}
    if not response_plan:
        return []

    existing_names = {
        _normalize_action_name(str(action.get("name") or ""))
        for action in overlay_actions
        if str(action.get("name") or "").strip()
    }

    action_groups = [
        ("automated", response_plan.get("automated_actions", []) or []),
        ("manual", response_plan.get("manual_actions", []) or []),
        ("forensics", response_plan.get("forensics_actions", []) or []),
        ("recovery", response_plan.get("recovery_actions", []) or []),
    ]

    default_ts = (
        chain.get("last_seen")
        or chain.get("first_seen")
        or rec.get("timestamp")
        or _utc_now()
    )
    approval_required = bool(response_plan.get("approval_required", False))
    chain_id = _normalize_label(chain.get("id") or "chain")
    planned: List[Dict[str, Any]] = []
    seen = set()

    for mode, actions in action_groups:
        for raw in actions:
            name = str(raw or "").strip()
            if not name:
                continue
            normalized = _normalize_action_name(name)
            if not normalized:
                continue
            if normalized in existing_names or normalized in seen:
                continue
            seen.add(normalized)
            display_name = _render_actions_for_display([normalized], script_only=True, limit=1)
            planned.append(
                {
                    "id": f"planned-{chain_id}-{normalized}",
                    "name": display_name[0] if display_name else normalized,
                    "mode": mode,
                    "status": "planned",
                    "operator": "system",
                    "timestamp": default_ts,
                    "comment": "derived from response_plan",
                    "result": "awaiting manual trigger",
                    "approval_required": approval_required,
                    "target": "",
                    "detail": {"synthetic": True, "source": "response_plan"},
                }
            )

    return planned


def _effective_chain_status(
    base_status: str,
    overlay: Dict[str, Any],
    approval: Dict[str, Any],
) -> str:
    override = overlay.get("status")
    if override:
        return _normalize_chain_status(override)

    if approval.get("state") == "pending":
        for action in overlay.get("actions", []) or []:
            if action.get("status") == "pending_approval":
                return "pending_approval"

    try:
        return _normalize_chain_status(base_status or "open")
    except HTTPException:
        return "open"


def _status_from_action(action: str, mode: str) -> str:
    normalized_action = _normalize_action_name(action)
    normalized_mode = _normalize_label(mode)

    if normalized_action in CONTAINMENT_ACTIONS:
        return "contained"
    if normalized_action in REMEDIATION_ACTIONS:
        return "remediated"
    if normalized_action in RECOVERY_ACTIONS:
        return "recovered"
    if normalized_action in FORENSICS_ACTIONS:
        return "investigating"

    if normalized_mode == "automated":
        return "contained"
    if normalized_mode == "recovery":
        return "recovered"
    return "investigating"


def _append_status_history(
    overlay: Dict[str, Any],
    *,
    from_status: str,
    to_status: str,
    operator: str,
    comment: str = "",
    source: str = "manual",
    action: str = "",
) -> None:
    normalized_from = _normalize_chain_status(from_status or "open")
    normalized_to = _normalize_chain_status(to_status or normalized_from)
    if normalized_from == normalized_to:
        return

    history = overlay.setdefault("status_history", [])
    history.insert(
        0,
        {
            "timestamp": _utc_now(),
            "from": normalized_from,
            "to": normalized_to,
            "operator": operator,
            "comment": comment,
            "source": source,
            "action": action,
        },
    )
    overlay["status"] = normalized_to


def _advance_status_if_needed(
    overlay: Dict[str, Any],
    *,
    current_status: str,
    target_status: str,
    operator: str,
    comment: str = "",
    source: str = "automation",
    action: str = "",
) -> None:
    normalized_current = _normalize_chain_status(current_status or "open")
    normalized_target = _normalize_chain_status(target_status or normalized_current)

    if STATUS_PRIORITY[normalized_target] <= STATUS_PRIORITY[normalized_current]:
        return

    _append_status_history(
        overlay,
        from_status=normalized_current,
        to_status=normalized_target,
        operator=operator,
        comment=comment,
        source=source,
        action=action,
    )


def _apply_execution_status(
    overlay: Dict[str, Any],
    *,
    current_status: str,
    target_status: str,
    operator: str,
    comment: str = "",
    source: str = "automation",
    action: str = "",
) -> None:
    normalized_current = _normalize_chain_status(current_status or "open")
    normalized_target = _normalize_chain_status(target_status or normalized_current)

    if normalized_current == "pending_approval" and normalized_target != "pending_approval":
        _append_status_history(
            overlay,
            from_status=normalized_current,
            to_status=normalized_target,
            operator=operator,
            comment=comment,
            source=source,
            action=action,
        )
        return

    _advance_status_if_needed(
        overlay,
        current_status=normalized_current,
        target_status=normalized_target,
        operator=operator,
        comment=comment,
        source=source,
        action=action,
    )


def _merge_attack_chain_state(rec: Dict[str, Any], overlay: Dict[str, Any]) -> Dict[str, Any]:
    merged = deepcopy(rec)
    chain = merged.setdefault("attack_chain", {})
    response_plan = chain.setdefault("response_plan", {})

    approval = _approval_state(
        bool(response_plan.get("approval_required", False)),
        overlay,
    )
    actions = list(overlay.get("actions", []) or [])
    actions.extend(_synthesize_planned_actions(merged, actions))
    action_summary = _build_action_summary(actions)
    last_action = actions[0] if actions else None
    effective_status = _effective_chain_status(
        chain.get("status", "open"),
        overlay,
        approval,
    )

    workflow = {
        "status": effective_status,
        "status_history": overlay.get("status_history", []) or [],
        "approval": approval,
        "actions": actions,
        "action_summary": action_summary,
        "last_action": last_action,
        "updated_at": overlay.get("updated_at"),
    }

    chain["status"] = effective_status
    chain["workflow"] = workflow
    response_plan["approval_required"] = approval["required"]
    response_plan["approval_state"] = approval["state"]
    response_plan["action_summary"] = action_summary
    response_plan["last_action"] = last_action

    return merged


def _build_action_record(
    *,
    action: str,
    mode: str,
    operator: str,
    status: str,
    comment: str = "",
    result: str = "",
    approval_required: bool = False,
    target: str = "",
    detail: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    timestamp = _utc_now()
    return {
        "id": f"{_normalize_label(action) or 'action'}-{timestamp.replace(':', '').replace('-', '')}",
        "name": action,
        "mode": mode,
        "status": status,
        "operator": operator,
        "timestamp": timestamp,
        "comment": comment,
        "result": result,
        "approval_required": approval_required,
        "target": target,
        "detail": detail or {},
    }


def _upsert_chain_overlay(
    chain_id: str,
    updater,
) -> Dict[str, Any]:
    with CHAIN_STATE_LOCK:
        state = _load_chain_state_unlocked()
        chains = state.setdefault("chains", {})
        overlay = deepcopy(chains.get(chain_id, {}))
        updated_overlay = updater(overlay)
        updated_overlay["updated_at"] = _utc_now()
        chains[chain_id] = updated_overlay
        _write_chain_state_unlocked(state)
        return deepcopy(updated_overlay)


def _workflow_response(chain_id: str, rec: Dict[str, Any], message: str) -> Dict[str, Any]:
    merged = _merge_attack_chain_state(rec, _read_chain_overlay(chain_id))
    workflow = merged.get("attack_chain", {}).get("workflow", {})
    return {
        "ok": True,
        "message": message,
        "chain_id": chain_id,
        "status": workflow.get("status", "open"),
        "approval_state": (workflow.get("approval") or {}).get("state", "not_required"),
        "workflow": workflow,
    }


def _collect_non_empty_strings(values: List[Any], limit: Optional[int] = None) -> List[str]:
    items: List[str] = []
    seen = set()
    for value in values:
        text = str(value or "").strip()
        if not text or text.lower() == "unknown":
            continue
        if text in seen:
            continue
        seen.add(text)
        items.append(text)
        if limit is not None and len(items) >= limit:
            break
    return items


def _parse_iso_utc(value: Any) -> Optional[datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    normalized = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _agent_id_variants(value: Any) -> List[str]:
    text = str(value or "").strip()
    if not text:
        return []
    variants = [text]
    if text.isdigit():
        variants.append(text.zfill(3))
        variants.append(str(int(text)))
    return _collect_non_empty_strings(variants)


def _load_json_file(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _ai_latest_ip_for(agent_ids: List[str], agent_names: List[str]) -> str:
    id_set = {str(item or "").strip() for item in agent_ids if str(item or "").strip()}
    name_set = {str(item or "").strip().lower() for item in agent_names if str(item or "").strip()}
    if not AI_LATEST_DIR.exists():
        return ""

    for path in sorted(AI_LATEST_DIR.glob("latest-agent-*.json")):
        data = _load_json_file(path)
        if not data:
            continue
        data_agent_id = str(data.get("agent_id") or "").strip()
        data_agent_name = str(data.get("agent_name") or "").strip().lower()
        data_agent_ip = str(data.get("agent_ip") or "").strip()
        if not data_agent_ip or data_agent_ip.lower() in {"any", "unknown"}:
            continue
        try:
            normalized_ip = str(ip_address(data_agent_ip))
        except ValueError:
            continue
        if data_agent_id and data_agent_id in id_set:
            return normalized_ip
        if data_agent_name and data_agent_name in name_set:
            return normalized_ip
    return ""


def _ai_latest_asset_snapshot_for(agent_ids: List[str], agent_names: List[str]) -> Dict[str, Any]:
    id_set = {str(item or "").strip() for item in agent_ids if str(item or "").strip()}
    name_set = {str(item or "").strip().lower() for item in agent_names if str(item or "").strip()}
    if not AI_LATEST_DIR.exists():
        return {}

    for path in sorted(AI_LATEST_DIR.glob("latest-agent-*.json")):
        data = _load_json_file(path)
        if not data:
            continue
        data_agent_id = str(data.get("agent_id") or "").strip()
        data_agent_name = str(data.get("agent_name") or "").strip().lower()
        if data_agent_id and data_agent_id in id_set:
            snapshot = data.get("asset_snapshot")
            return snapshot if isinstance(snapshot, dict) else {}
        if data_agent_name and data_agent_name in name_set:
            snapshot = data.get("asset_snapshot")
            return snapshot if isinstance(snapshot, dict) else {}
    return {}


def _is_windows_hint(*values: str) -> bool:
    for value in values:
        text = str(value or "").strip().lower()
        if not text:
            continue
        if text.startswith("win") or "windows" in text:
            return True
    return False


def _extract_ip_targets_from_text(text: str, *, limit: int = 20) -> List[str]:
    tokens = re.findall(r"[0-9A-Fa-f:.%]+", str(text or ""))
    candidates: List[str] = []
    for token in tokens:
        candidate = token.strip().strip(",;:()[]{}<>\"'")
        if not candidate:
            continue
        if "%" in candidate:
            candidate = candidate.split("%", 1)[0]
        if candidate.count(":") == 1 and "." in candidate:
            host, port = candidate.rsplit(":", 1)
            if port.isdigit():
                candidate = host
        try:
            normalized = str(ip_address(candidate))
        except ValueError:
            continue
        if _is_valid_ip_target(normalized):
            candidates.append(normalized)
    return _collect_non_empty_strings(candidates, limit=limit)


def _normalize_ip_targets(values: List[Any], *, limit: Optional[int] = None) -> List[str]:
    normalized: List[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text or not _is_valid_ip_target(text):
            continue
        try:
            normalized.append(str(ip_address(text)))
        except ValueError:
            continue
    return _collect_non_empty_strings(normalized, limit=limit)


def _extract_file_paths_from_text(text: str, *, limit: int = 20) -> List[str]:
    matches = re.findall(r"/[A-Za-z0-9._@%+=:,~/-]{2,}", str(text or ""))
    paths: List[str] = []
    for raw in matches:
        candidate = raw.rstrip(".,;:!?)]}\"'")
        if not candidate or candidate == "/" or not candidate.startswith("/"):
            continue
        if len(candidate) > 512:
            continue
        paths.append(candidate)
    return _collect_non_empty_strings(paths, limit=limit)


def _extract_windows_file_paths_from_text(text: str, *, limit: int = 20) -> List[str]:
    matches = re.findall(r"[A-Za-z]:\\[^\"'\r\n\t]{2,260}", str(text or ""))
    paths: List[str] = []
    for raw in matches:
        candidate = str(raw or "").strip().rstrip(".,;:!?)]}\"'")
        if not candidate:
            continue
        if not re.match(r"^[A-Za-z]:\\", candidate):
            continue
        if len(candidate) > 512:
            continue
        paths.append(candidate)
    return _collect_non_empty_strings(paths, limit=limit)


def _extract_windows_file_name_hints_from_text(text: str, *, limit: int = 20) -> List[str]:
    hints: List[str] = []
    pattern = re.compile(
        r"\b([A-Za-z0-9][A-Za-z0-9._-]{0,120}\.(?:bat|cmd|ps1|vbs|js|jse|wsf|hta|exe|dll|scr|com))\b",
        flags=re.IGNORECASE,
    )
    for match in pattern.finditer(str(text or "")):
        value = str(match.group(1) or "").strip().strip("\"'")
        if value:
            hints.append(value)
    return _collect_non_empty_strings(hints, limit=limit)


def _extract_windows_process_hints_from_text(text: str, *, limit: int = 20) -> List[str]:
    hints: List[str] = []
    for match in re.finditer(r"\b([A-Za-z0-9._-]{1,120}\.exe)\b", str(text or ""), flags=re.IGNORECASE):
        value = str(match.group(1) or "").strip()
        if value:
            hints.append(value)
    return _collect_non_empty_strings(hints, limit=limit)


def _normalize_windows_process_hint(value: str) -> str:
    text = str(value or "").strip().strip("\"'")
    if not text:
        return ""
    text = text.replace("/", "\\")
    if re.match(r"^[A-Za-z]:\\", text):
        text = text.split("\\")[-1]
    text = text.split()[0]
    if text.lower().endswith(".exe"):
        text = text[:-4]
    text = text.strip().strip("\"'")
    if not text:
        return ""
    if not re.match(r"^[A-Za-z0-9._-]{1,128}$", text):
        return ""
    return text


def _extract_users_from_text(text: str, *, limit: int = 20) -> List[str]:
    users: List[str] = []
    patterns = [
        r"\buser\s+[\"']?([A-Za-z0-9._-]{1,64})[\"']?",
        r"\binvalid user\s+[\"']?([A-Za-z0-9._-]{1,64})[\"']?",
        r"\bauid[:=]\s*([0-9]{1,20})",
    ]
    for pattern in patterns:
        for match in re.finditer(pattern, str(text or ""), flags=re.IGNORECASE):
            value = str(match.group(1) or "").strip()
            if value:
                users.append(value)
    return _collect_non_empty_strings(users, limit=limit)


def _extract_command_hints_from_text(text: str, *, limit: int = 20) -> List[str]:
    commands: List[str] = []
    for match in re.finditer(r"cmd=([A-Za-z0-9._/:=-]{1,120})", str(text or ""), flags=re.IGNORECASE):
        value = str(match.group(1) or "").strip()
        if value:
            commands.append(value)
    for match in re.finditer(
        r"\bcommand\s*\(?[\"']([^\"'\n\r]{1,160})[\"']\)?",
        str(text or ""),
        flags=re.IGNORECASE,
    ):
        value = str(match.group(1) or "").strip()
        if value:
            commands.append(value)
    return _collect_non_empty_strings(commands, limit=limit)


def _chain_ai_signals(rec: Dict[str, Any]) -> Dict[str, Any]:
    chain = rec.get("attack_chain", {}) or {}
    timeline = chain.get("timeline") or []
    chain_ts = _parse_iso_utc(rec.get("timestamp") or chain.get("last_seen") or chain.get("first_seen"))

    raw_agent_ids: List[Any] = []
    raw_agent_ids.extend(chain.get("agent_ids") or [])
    raw_agent_ids.extend(event.get("agent_id") for event in timeline)
    raw_agent_ids.append((rec.get("agent") or {}).get("id"))

    agent_ids: List[str] = []
    for value in raw_agent_ids:
        agent_ids.extend(_agent_id_variants(value))
    agent_ids = _collect_non_empty_strings(agent_ids)

    agent_names = _collect_non_empty_strings(
        list(chain.get("involved_agents") or []) + [event.get("agent_name") for event in timeline]
    )

    assessments: List[Dict[str, Any]] = []
    loaded_paths = set()
    for agent_id in agent_ids:
        path = AI_LATEST_DIR / f"latest-agent-{agent_id}.json"
        if path in loaded_paths:
            continue
        data = _load_json_file(path)
        if data:
            assessments.append(data)
            loaded_paths.add(path)

    if AI_LATEST_DIR.exists():
        for path in sorted(AI_LATEST_DIR.glob("latest-agent-*.json")):
            if path in loaded_paths:
                continue
            data = _load_json_file(path)
            if not data:
                continue
            data_name = str(data.get("agent_name") or "").strip()
            data_id = str(data.get("agent_id") or "").strip()
            if data_name in agent_names or data_id in agent_ids:
                assessments.append(data)
                loaded_paths.add(path)

    if not assessments:
        return {
            "available": False,
            "source": "ai-runner-latest",
            "agent_ids": agent_ids,
            "agent_names": agent_names,
            "matched_count": 0,
            "matched_agent_ids": [],
            "matched_agent_names": [],
            "severity": "",
            "classification": "",
            "response_category": "",
            "summary": "",
            "timestamp": "",
            "src_ips": [],
            "dst_ips": [],
            "file_paths": [],
            "users": [],
            "commands": [],
            "recommended_actions": [],
            "fusion_eligible": False,
            "stale": False,
            "time_gap_minutes": None,
            "link_window_minutes": AI_CHAIN_LINK_MAX_GAP_MINUTES,
        }

    def score_assessment(item: Dict[str, Any]) -> Tuple[int, int, int]:
        item_ts = _parse_iso_utc(item.get("timestamp"))
        item_agent_id = str(item.get("agent_id") or "").strip()
        has_agent_match = 1 if item_agent_id and item_agent_id in agent_ids else 0
        if item_ts:
            if chain_ts:
                gap = int(abs((item_ts - chain_ts).total_seconds()))
                return (2, has_agent_match, -gap)
            return (1, has_agent_match, int(item_ts.timestamp()))
        return (0, has_agent_match, 0)

    primary = sorted(assessments, key=score_assessment, reverse=True)[0]

    text_chunks: List[str] = []
    src_ips: List[str] = []
    dst_ips: List[str] = []
    file_paths: List[str] = []
    users: List[str] = []
    commands: List[str] = []
    recommended_actions: List[str] = []
    matched_agent_ids: List[str] = []
    matched_agent_names: List[str] = []

    for item in assessments:
        agent_id = str(item.get("agent_id") or "").strip()
        agent_name = str(item.get("agent_name") or "").strip()
        if agent_id:
            matched_agent_ids.extend(_agent_id_variants(agent_id))
        if agent_name:
            matched_agent_names.append(agent_name)

        src_ips.append(item.get("src_ip"))
        dst_ips.append(item.get("dst_ip"))

        for key in ("file_path", "path", "target_file", "suspicious_file"):
            value = str(item.get(key) or "").strip()
            if value:
                file_paths.append(value)

        summary = str(item.get("summary") or "").strip()
        if summary:
            text_chunks.append(summary)

        item_actions = item.get("recommended_actions") or []
        if isinstance(item_actions, list):
            for action in item_actions:
                action_text = str(action or "").strip()
                if action_text:
                    recommended_actions.append(action_text)
                    text_chunks.append(action_text)
        elif item_actions:
            action_text = str(item_actions).strip()
            recommended_actions.append(action_text)
            text_chunks.append(action_text)

    merged_text = "\n".join(text_chunks)
    src_ips.extend(_extract_ip_targets_from_text(merged_text, limit=40))
    file_paths.extend(_extract_file_paths_from_text(merged_text, limit=40))
    file_paths.extend(_extract_windows_file_paths_from_text(merged_text, limit=40))
    users.extend(_extract_users_from_text(merged_text, limit=40))
    commands.extend(_extract_command_hints_from_text(merged_text, limit=40))

    primary_ts = _parse_iso_utc(primary.get("timestamp"))
    time_gap_minutes: Optional[float] = None
    stale = False
    fusion_eligible = False
    if chain_ts and primary_ts:
        gap_seconds = abs((primary_ts - chain_ts).total_seconds())
        time_gap_minutes = round(gap_seconds / 60.0, 2)
        stale = gap_seconds > AI_CHAIN_LINK_MAX_GAP_MINUTES * 60
        fusion_eligible = not stale

    return {
        "available": True,
        "source": "ai-runner-latest",
        "matched_count": len(assessments),
        "matched_agent_ids": _collect_non_empty_strings(matched_agent_ids),
        "matched_agent_names": _collect_non_empty_strings(matched_agent_names),
        "agent_ids": agent_ids,
        "agent_names": agent_names,
        "severity": str(primary.get("severity") or "").strip(),
        "classification": str(primary.get("classification") or "").strip(),
        "response_category": str(primary.get("response_category") or "").strip(),
        "summary": str(primary.get("summary") or "").strip(),
        "timestamp": str(primary.get("timestamp") or "").strip(),
        "recommended_actions": _collect_non_empty_strings(recommended_actions, limit=10),
        "src_ips": _collect_non_empty_strings(src_ips, limit=20),
        "dst_ips": _collect_non_empty_strings(dst_ips, limit=20),
        "file_paths": _collect_non_empty_strings(file_paths, limit=20),
        "users": _collect_non_empty_strings(users, limit=20),
        "commands": _collect_non_empty_strings(commands, limit=20),
        "fusion_eligible": fusion_eligible,
        "stale": stale,
        "time_gap_minutes": time_gap_minutes,
        "link_window_minutes": AI_CHAIN_LINK_MAX_GAP_MINUTES,
    }


def _local_identity() -> Dict[str, List[str]]:
    hostnames = {
        socket.gethostname(),
        socket.getfqdn(),
        os.uname().nodename,
        os.getenv("HOSTNAME", ""),
    }
    ips = {"127.0.0.1"}
    try:
        host_output = subprocess.run(
            ["hostname", "-I"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        ips.update(host_output.stdout.split())
    except Exception:
        pass

    return {
        "hostnames": sorted([item for item in hostnames if item]),
        "ips": sorted([item for item in ips if item]),
    }


def _load_env_file(path: Path) -> Dict[str, str]:
    if not path.exists():
        return {}

    config: Dict[str, str] = {}
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            config[key.strip()] = value.strip().strip('"').strip("'")
    return config


def _parse_host_map(raw: str) -> Dict[str, str]:
    mappings: Dict[str, str] = {}
    for chunk in str(raw or "").replace(";", ",").split(","):
        item = chunk.strip()
        if not item or "=" not in item:
            continue
        key, value = item.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if key and value:
            mappings[key] = value
    return mappings


def _map_candidate_keys(value: Any) -> List[str]:
    text = str(value or "").strip().lower()
    if not text:
        return []
    out: List[str] = [text]
    out.extend(_agent_id_variants(text))
    return _collect_non_empty_strings(out)


def _mapped_user_for(user_map: Dict[str, str], *values: Any) -> str:
    for value in values:
        for key in _map_candidate_keys(value):
            mapped = str(user_map.get(key) or "").strip()
            if mapped:
                return mapped
    return ""


def _format_unix_ts(value: Any) -> str:
    try:
        ts = int(value)
    except (TypeError, ValueError):
        return ""
    if ts <= 0:
        return ""
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


@lru_cache(maxsize=1)
def _load_global_agent_assets() -> Dict[str, Dict[str, Dict[str, Any]]]:
    registry: Dict[str, Dict[str, Dict[str, Any]]] = {
        "by_id": {},
        "by_name": {},
        "by_ip": {},
    }
    db_path = WAZUH_DB_DIR / "global.db"
    if not db_path.exists():
        return registry

    try:
        with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT
                    id,
                    name,
                    ip,
                    os_name,
                    os_version,
                    os_platform,
                    os_arch,
                    version,
                    manager_host,
                    last_keepalive,
                    connection_status,
                    status_code
                FROM agent
                """
            ).fetchall()
    except Exception:
        return registry

    for row in rows:
        raw_id = str(row["id"] or "").strip()
        padded_id = raw_id.zfill(3) if raw_id.isdigit() else raw_id
        name = str(row["name"] or "").strip()
        ip = str(row["ip"] or "").strip()
        entry: Dict[str, Any] = {
            "id": padded_id or raw_id,
            "name": name,
            "ip": ip,
            "os_name": str(row["os_name"] or "").strip(),
            "os_version": str(row["os_version"] or "").strip(),
            "os_platform": str(row["os_platform"] or "").strip(),
            "os_arch": str(row["os_arch"] or "").strip(),
            "agent_version": str(row["version"] or "").strip(),
            "manager_host": str(row["manager_host"] or "").strip(),
            "connection_status": str(row["connection_status"] or "").strip(),
            "status_code": row["status_code"],
            "last_keepalive": _format_unix_ts(row["last_keepalive"]),
        }

        for key in _map_candidate_keys(padded_id) + _map_candidate_keys(raw_id):
            registry["by_id"][key] = entry
        if name:
            registry["by_name"][name.lower()] = entry
        try:
            normalized_ip = str(ip_address(ip))
            registry["by_ip"][normalized_ip] = entry
        except ValueError:
            pass

    return registry


@lru_cache(maxsize=256)
def _load_agent_fim_stats(agent_id: str) -> Dict[str, Any]:
    normalized = str(agent_id or "").strip()
    if not normalized:
        return {}
    candidate_ids = _collect_non_empty_strings(_agent_id_variants(normalized))
    db_candidates = []
    for item in candidate_ids:
        if str(item).isdigit():
            db_candidates.append(str(item).zfill(3))
            db_candidates.append(str(int(item)))
        else:
            db_candidates.append(str(item))

    db_path = None
    for db_id in _collect_non_empty_strings(db_candidates):
        candidate = WAZUH_DB_DIR / f"{db_id}.db"
        if candidate.exists():
            db_path = candidate
            break
    if db_path is None:
        return {}

    try:
        with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt, MAX(date) AS last_event, MAX(mtime) AS last_mtime FROM fim_entry"
            ).fetchone()
    except Exception:
        return {}

    if not row:
        return {}
    tracked_entries = int(row[0] or 0)
    return {
        "tracked_entries": tracked_entries,
        "enabled": tracked_entries > 0,
        "last_event_time": _format_unix_ts(row[1]),
        "last_mtime": _format_unix_ts(row[2]),
    }


@lru_cache(maxsize=1)
def _runner_ssh_config() -> Dict[str, Any]:
    config = _load_env_file(RUNNER_CONFIG_PATH)
    return {
        "user": os.getenv("SSH_USER") or config.get("SSH_USER", ""),
        "user_map": _parse_host_map(
            os.getenv("SSH_USER_MAP")
            or config.get("SSH_USER_MAP", "")
        ),
        "key": os.getenv("SSH_KEY") or config.get("SSH_KEY", ""),
        "port": os.getenv("SSH_PORT") or config.get("SSH_PORT", "22"),
        "host_map": _parse_host_map(
            os.getenv("SSH_HOST_MAP")
            or config.get("SSH_HOST_MAP", "")
            or config.get("SSH_AGENT_MAP", "")
        ),
    }


@lru_cache(maxsize=1)
def _load_wazuh_agent_registry() -> Dict[str, Dict[str, Dict[str, str]]]:
    registry: Dict[str, Dict[str, Dict[str, str]]] = {
        "by_id": {},
        "by_name": {},
        "by_ip": {},
    }
    client_keys_path = Path("/var/ossec/etc/client.keys")
    if not client_keys_path.exists():
        return registry

    with open(client_keys_path, "r", encoding="utf-8", errors="ignore") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            parts = line.split()
            if len(parts) < 3:
                continue

            agent_id = parts[0]
            agent_name = parts[1]
            agent_ip = parts[2]
            entry = {
                "id": agent_id,
                "name": agent_name,
                "ip": agent_ip,
            }
            registry["by_id"][agent_id] = entry
            registry["by_name"].setdefault(agent_name, entry)
            if agent_ip not in {"any", "0.0.0.0", "::"}:
                registry["by_ip"].setdefault(agent_ip, entry)

    archives_path = Path("/var/ossec/logs/archives/archives.json")
    if archives_path.exists():
        recent_lines = deque(maxlen=4000)
        with open(archives_path, "r", encoding="utf-8", errors="ignore") as f:
            for raw_line in f:
                line = raw_line.strip()
                if line:
                    recent_lines.append(line)

        for line in recent_lines:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            agent = event.get("agent") or {}
            agent_id = str(agent.get("id") or "").strip()
            agent_name = str(agent.get("name") or "").strip()
            agent_ip = str(agent.get("ip") or "").strip()
            if not agent_id and not agent_name:
                continue

            entry = {
                "id": agent_id,
                "name": agent_name,
                "ip": agent_ip,
            }
            if agent_id:
                registry["by_id"].setdefault(agent_id, entry)
            if agent_name:
                registry["by_name"].setdefault(agent_name, entry)
            if agent_ip and agent_ip not in {"any", "0.0.0.0", "::"}:
                registry["by_ip"].setdefault(agent_ip, entry)

    return registry


def _resolve_chain_endpoint(rec: Dict[str, Any]) -> Dict[str, Any]:
    chain = rec.get("attack_chain", {}) or {}
    targets = _chain_targets(rec)
    registry = _load_wazuh_agent_registry()
    ssh = _runner_ssh_config()
    local = _local_identity()

    def mapped_ip_for(*values: str) -> str:
        host_map = ssh.get("host_map", {}) or {}
        for value in values:
            key = str(value or "").strip().lower()
            if key and key in host_map:
                mapped = str(host_map[key]).strip()
                try:
                    return str(ip_address(mapped))
                except ValueError:
                    continue
        return ""

    def map_candidate_keys(value: str) -> List[str]:
        out: List[str] = []
        raw = str(value or "").strip()
        if not raw:
            return out
        lowered = raw.lower()
        out.append(lowered)
        out.extend(_agent_id_variants(lowered))
        return _collect_non_empty_strings(out)

    def mapped_user_for(*values: str) -> str:
        user_map = ssh.get("user_map", {}) or {}
        for value in values:
            for key in map_candidate_keys(value):
                if key in user_map:
                    mapped = str(user_map[key]).strip()
                    if mapped:
                        return mapped
        return ""

    def build_endpoint(agent_id: str = "", host: str = "", ip: str = "") -> Dict[str, Any]:
        endpoint_host = host or ip or agent_id or "unknown"
        raw_ip = str(ip or "").strip()
        if raw_ip.lower() in {"any", "unknown"} or raw_ip in {"0.0.0.0", "::"}:
            raw_ip = ""
        endpoint_ip = (
            raw_ip
            or mapped_ip_for(host, agent_id)
            or _ai_latest_ip_for([agent_id], [host, endpoint_host])
        )
        resolved_ssh_user = (
            mapped_user_for(agent_id, host, endpoint_host, endpoint_ip)
            or str(ssh.get("user") or "").strip()
        )
        ssh_port = str(ssh.get("port") or "22")
        platform = "windows" if _is_windows_hint(host, agent_id) else "linux"
        is_local = False

        if agent_id == "000":
            is_local = True
        if host and host in local["hostnames"]:
            is_local = True
        if endpoint_ip and endpoint_ip in local["ips"]:
            is_local = True
        if endpoint_ip and _is_local_network_target(endpoint_ip):
            is_local = True

        if is_local:
            return {
                "mode": "local",
                "agent_id": agent_id,
                "host": host or endpoint_host,
                "ip": endpoint_ip,
                "display": host or endpoint_ip or agent_id or "local",
                "platform": platform,
            }

        if endpoint_ip and resolved_ssh_user and ssh.get("key") and Path(ssh["key"]).exists():
            return {
                "mode": "ssh",
                "agent_id": agent_id,
                "host": host or endpoint_host,
                "ip": endpoint_ip,
                "display": f"{host or agent_id or endpoint_ip} ({endpoint_ip})",
                "ssh_user": resolved_ssh_user,
                "ssh_key": ssh["key"],
                "ssh_port": ssh_port,
                "platform": platform,
            }

        reason = "missing SSH_USER/SSH_USER_MAP/SSH_KEY or target IP"
        if endpoint_ip and ssh.get("key") and not Path(ssh["key"]).exists():
            reason = f"ssh key not found: {ssh['key']}"
        elif endpoint_ip and not resolved_ssh_user:
            reason = "missing SSH_USER or SSH_USER_MAP entry for resolved remote target"
        elif endpoint_ip and not ssh.get("key"):
            reason = "missing SSH_KEY for resolved remote target"
        elif not endpoint_ip:
            reason = "target IP could not be resolved from Wazuh agent registry, SSH_HOST_MAP, or ai-runner-latest"
        return {
            "mode": "unresolved",
            "agent_id": agent_id,
            "host": host or endpoint_host,
            "ip": endpoint_ip,
            "display": host or endpoint_ip or agent_id or "unknown",
            "reason": reason,
            "ssh_port": ssh_port,
            "platform": platform,
        }

    host_candidates = _collect_non_empty_strings(targets["hosts"])
    agent_id_candidates = _collect_non_empty_strings(list(chain.get("agent_ids") or []))

    for host in host_candidates:
        if _is_local_network_target(host):
            return build_endpoint(host=host, ip=host if "." in host else "")

        try:
            ip_address(host)
            return build_endpoint(host=host, ip=host)
        except ValueError:
            pass

        if host in registry["by_name"]:
            entry = registry["by_name"][host]
            return build_endpoint(
                agent_id=entry.get("id", ""),
                host=entry.get("name", host),
                ip=entry.get("ip", "") or mapped_ip_for(entry.get("name", host), entry.get("id", "")),
            )

        mapped_ip = mapped_ip_for(host)
        if mapped_ip:
            return build_endpoint(host=host, ip=mapped_ip)

        try:
            resolved_ip = socket.gethostbyname(host)
            if resolved_ip:
                return build_endpoint(host=host, ip=resolved_ip)
        except socket.gaierror:
            pass

    for agent_id in agent_id_candidates:
        if agent_id in registry["by_id"]:
            entry = registry["by_id"][agent_id]
            return build_endpoint(
                agent_id=entry.get("id", agent_id),
                host=entry.get("name", ""),
                ip=entry.get("ip", "") or mapped_ip_for(entry.get("id", agent_id), entry.get("name", "")),
            )

        if agent_id == "000":
            return build_endpoint(agent_id=agent_id, host=socket.gethostname(), ip="127.0.0.1")

        mapped_ip = mapped_ip_for(agent_id)
        if mapped_ip:
            return build_endpoint(agent_id=agent_id, host=agent_id, ip=mapped_ip)

    if host_candidates:
        return build_endpoint(host=host_candidates[0])
    if agent_id_candidates:
        return build_endpoint(agent_id=agent_id_candidates[0])

    return {
        "mode": "unresolved",
        "host": "unknown",
        "ip": "",
        "display": "unknown",
        "reason": "chain has no host or agent target",
        "platform": "linux",
    }


def _is_local_network_target(target: str) -> bool:
    text = str(target or "").strip()
    if not text:
        return False

    identity = _local_identity()
    if text in set(identity["hostnames"]) | set(identity["ips"]):
        return True

    try:
        return ip_address(text).is_loopback
    except ValueError:
        return False


def _safe_artifact_name(value: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in {"-", "_", "."} else "_" for ch in value)
    return cleaned.strip("._") or "artifact"


def _timestamp_slug() -> str:
    return _utc_now().replace(":", "").replace("-", "")


def _protected_file_path(path: Path) -> bool:
    protected_prefixes = (
        "/etc/",
        "/bin/",
        "/sbin/",
        "/usr/",
        "/lib/",
        "/lib64/",
        "/boot/",
        "/dev/",
        "/proc/",
        "/sys/",
        "/run/",
        "/var/run/",
        "/snap/",
    )
    path_text = str(path)
    return path_text.startswith(protected_prefixes)


def _is_valid_ip_target(value: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    lowered = text.lower()
    if lowered in {"unknown", "?", "none", "null", "any"}:
        return False
    try:
        ip_address(text)
        return True
    except ValueError:
        return False


def _quarantine_candidate_score(path_text: str) -> Optional[int]:
    text = str(path_text or "").strip()
    if not text or not text.startswith("/"):
        return None

    path = Path(text)
    if _protected_file_path(path):
        return None

    # Restrict quarantine to known writable/attack-prone locations.
    if not text.startswith(SAFE_QUARANTINE_PREFIXES):
        return None

    suffix = path.suffix.lower()
    basename = path.name.lower()
    score = 0

    if text.startswith(WEB_ROOT_PREFIXES):
        score += 80
    if suffix in SUSPICIOUS_FILE_EXTENSIONS:
        score += 50
    if any(token in basename for token in ("shell", "webshell", "backdoor", "payload", "dropper", "cmd")):
        score += 40
    if text.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        score += 30

    # Skip low-confidence paths that are likely just normal files.
    if score < 50:
        return None
    return score


def _collect_actionable_file_targets(rec: Dict[str, Any], *, limit: int = 10) -> List[str]:
    targets = _chain_targets(rec)
    candidates = targets["files"]
    ai_files = set(targets.get("ai_files", []))
    ranked: List[Tuple[int, str]] = []
    for raw in candidates:
        text = str(raw or "").strip()
        score = _quarantine_candidate_score(text)
        if score is None:
            continue
        if text in ai_files:
            score += 120
        ranked.append((score, text))

    ranked.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return _collect_non_empty_strings([item[1] for item in ranked], limit=limit)


def _chain_targets(rec: Dict[str, Any]) -> Dict[str, List[str]]:
    chain = rec.get("attack_chain", {}) or {}
    response_plan = chain.get("response_plan", {}) or {}
    response_targets = response_plan.get("response_targets", {}) or {}
    timeline = chain.get("timeline") or []
    ai_signals = _chain_ai_signals(rec)
    ai_targets_enabled = bool(AI_PRIORITY_FUSION and ai_signals.get("fusion_eligible"))
    ai_hosts = list(ai_signals.get("matched_agent_names") or []) if ai_targets_enabled else []
    ai_src_ips = list(ai_signals.get("src_ips") or []) if ai_targets_enabled else []
    ai_dst_ips = list(ai_signals.get("dst_ips") or []) if ai_targets_enabled else []
    ai_files = list(ai_signals.get("file_paths") or []) if ai_targets_enabled else []
    ai_users = list(ai_signals.get("users") or []) if ai_targets_enabled else []
    ai_commands = list(ai_signals.get("commands") or []) if ai_targets_enabled else []

    src_ips = [event.get("src_ip") for event in timeline]
    dst_ips = [event.get("dst_ip") for event in timeline]

    return {
        "hosts": _collect_non_empty_strings(
            list(response_targets.get("hosts") or [])
            + list(chain.get("involved_agents") or [])
            + ai_hosts
        ),
        "src_ips": _normalize_ip_targets(
            ai_src_ips
            + list(response_targets.get("src_ips") or [])
            + list(chain.get("attacker_ips") or [])
            + src_ips
        ),
        "dst_ips": _normalize_ip_targets(
            ai_dst_ips + list(response_targets.get("dst_ips") or []) + dst_ips
        ),
        "files": _collect_non_empty_strings(
            ai_files
            + list(response_targets.get("files") or [])
            + list(chain.get("files") or [])
            + list((chain.get("impact_scope") or {}).get("files_touched") or [])
        ),
        "processes": _collect_non_empty_strings(
            list(response_targets.get("processes") or [])
            + list(chain.get("processes") or [])
            + list((chain.get("attacker_profile") or {}).get("top_processes") or [])
        ),
        "users": _collect_non_empty_strings(
            ai_users
            + list(response_targets.get("users") or [])
            + list(chain.get("target_users") or [])
        ),
        "commands": _collect_non_empty_strings(
            ai_commands + list(chain.get("commands_executed") or [])
        ),
        "ai_files": _collect_non_empty_strings(ai_files),
    }


def _chain_agent_assets(rec: Dict[str, Any]) -> List[Dict[str, Any]]:
    chain = rec.get("attack_chain", {}) or {}
    timeline = chain.get("timeline") or []
    ssh = _runner_ssh_config()
    user_map = ssh.get("user_map", {}) or {}
    default_user = str(ssh.get("user") or "").strip()
    wazuh_registry = _load_wazuh_agent_registry()
    global_registry = _load_global_agent_assets()

    raw_agent_ids: List[Any] = []
    raw_agent_ids.extend(chain.get("agent_ids") or [])
    raw_agent_ids.extend(event.get("agent_id") for event in timeline)
    raw_agent_ids.append((rec.get("agent") or {}).get("id"))
    agent_ids: List[str] = []
    for value in raw_agent_ids:
        agent_ids.extend(_agent_id_variants(value))
    agent_ids = _collect_non_empty_strings(agent_ids)

    agent_names = _collect_non_empty_strings(
        list(chain.get("involved_agents") or []) + [event.get("agent_name") for event in timeline]
    )

    agent_ips = _normalize_ip_targets([event.get("agent_ip") for event in timeline if event.get("agent_ip")])

    index: Dict[str, Dict[str, Any]] = {}

    def _ensure_asset(agent_id: str = "", agent_name: str = "", agent_ip: str = "") -> Dict[str, Any]:
        key = "|".join(
            [
                str(agent_id or "").strip(),
                str(agent_name or "").strip().lower(),
                str(agent_ip or "").strip(),
            ]
        )
        if key not in index:
            index[key] = {
                "id": str(agent_id or "").strip(),
                "name": str(agent_name or "").strip(),
                "ip": str(agent_ip or "").strip(),
                "os_name": "",
                "os_version": "",
                "os_platform": "",
                "os_arch": "",
                "agent_version": "",
                "connection_status": "",
                "status_code": None,
                "last_keepalive": "",
                "manager_host": "",
                "platform": "windows" if _is_windows_hint(agent_name, agent_id) else "linux",
                "ssh_user": "",
                "fim": {},
                "sources": [],
            }
        return index[key]

    def _merge_asset(base: Dict[str, Any], candidate: Dict[str, Any], source: str) -> None:
        for field in (
            "id",
            "name",
            "ip",
            "os_name",
            "os_version",
            "os_platform",
            "os_arch",
            "agent_version",
            "connection_status",
            "status_code",
            "last_keepalive",
            "manager_host",
        ):
            current = base.get(field)
            incoming = candidate.get(field)
            if (current is None or str(current).strip() == "") and incoming is not None and str(incoming).strip() != "":
                base[field] = incoming
        if source and source not in base["sources"]:
            base["sources"].append(source)

    for agent_id in agent_ids:
        _ensure_asset(agent_id=agent_id)
        for reg, source in (
            (global_registry.get("by_id", {}), "global_db"),
            (wazuh_registry.get("by_id", {}), "wazuh_registry"),
        ):
            entry = reg.get(agent_id)
            if entry:
                _merge_asset(_ensure_asset(agent_id=agent_id), entry, source)

    for agent_name in agent_names:
        _ensure_asset(agent_name=agent_name)
        for reg, source in (
            (global_registry.get("by_name", {}), "global_db"),
            (wazuh_registry.get("by_name", {}), "wazuh_registry"),
        ):
            entry = reg.get(str(agent_name).strip()) or reg.get(str(agent_name).strip().lower())
            if entry:
                _merge_asset(_ensure_asset(agent_name=agent_name), entry, source)

    for agent_ip in agent_ips:
        _ensure_asset(agent_ip=agent_ip)
        for reg, source in (
            (global_registry.get("by_ip", {}), "global_db"),
            (wazuh_registry.get("by_ip", {}), "wazuh_registry"),
        ):
            entry = reg.get(agent_ip)
            if entry:
                _merge_asset(_ensure_asset(agent_ip=agent_ip), entry, source)

    assets: List[Dict[str, Any]] = []
    for item in index.values():
        if not item.get("ip"):
            fallback_ip = _ai_latest_ip_for(
                _collect_non_empty_strings(_agent_id_variants(item.get("id"))),
                _collect_non_empty_strings([item.get("name")]),
            )
            if fallback_ip:
                item["ip"] = fallback_ip
                if "ai_runner_latest" not in item["sources"]:
                    item["sources"].append("ai_runner_latest")

        ai_snapshot = _ai_latest_asset_snapshot_for(
            _collect_non_empty_strings(_agent_id_variants(item.get("id"))),
            _collect_non_empty_strings([item.get("name")]),
        )
        if ai_snapshot:
            if not item.get("name"):
                item["name"] = str(ai_snapshot.get("hostname") or "").strip()
            if not item.get("os_name"):
                item["os_name"] = str(ai_snapshot.get("os_name") or "").strip()
            if not item.get("os_version"):
                item["os_version"] = str(ai_snapshot.get("os_version") or "").strip()
            if not item.get("os_platform"):
                item["os_platform"] = str(ai_snapshot.get("os_platform") or "").strip()
            if not item.get("os_arch"):
                item["os_arch"] = str(ai_snapshot.get("architecture") or "").strip()
            item["ai_asset_snapshot"] = ai_snapshot
            if "ai_runner_latest" not in item["sources"]:
                item["sources"].append("ai_runner_latest")

        item["platform"] = "windows" if _is_windows_hint(
            item.get("name"), item.get("id"), item.get("os_name"), item.get("os_platform")
        ) else "linux"
        item["ssh_user"] = (
            _mapped_user_for(user_map, item.get("id"), item.get("name"), item.get("ip")) or default_user
        )

        fim = _load_agent_fim_stats(str(item.get("id") or ""))
        if fim:
            item["fim"] = fim

        assets.append(item)

    dedup: Dict[str, Dict[str, Any]] = {}
    for item in assets:
        item_id = str(item.get("id") or "").strip()
        if item_id.isdigit():
            item_id = item_id.zfill(3)
            item["id"] = item_id
        dedup_key = "|".join(
            [
                item_id,
                str(item.get("name") or "").strip().lower(),
                str(item.get("ip") or "").strip(),
            ]
        )
        existing = dedup.get(dedup_key)
        if not existing:
            dedup[dedup_key] = item
            continue
        _merge_asset(existing, item, "")
        merged_sources = _collect_non_empty_strings(
            list(existing.get("sources") or []) + list(item.get("sources") or [])
        )
        existing["sources"] = merged_sources

    deduped_assets = list(dedup.values())
    deduped_assets.sort(
        key=lambda x: (
            str(x.get("id") or "zzz"),
            str(x.get("name") or ""),
            str(x.get("ip") or ""),
        )
    )
    return deduped_assets


def _analyze_chain_agent_assets(agent_assets: List[Dict[str, Any]]) -> Dict[str, Any]:
    total = len(agent_assets)
    platforms: List[str] = []
    disconnected: List[str] = []
    unknown_status: List[str] = []
    fim_enabled = 0
    fim_missing: List[str] = []

    def asset_label(item: Dict[str, Any]) -> str:
        return (
            str(item.get("name") or "").strip()
            or str(item.get("id") or "").strip()
            or str(item.get("ip") or "").strip()
            or "unknown"
        )

    for item in agent_assets:
        platform = str(item.get("platform") or "").strip().lower()
        if platform and platform not in platforms:
            platforms.append(platform)

        status = str(item.get("connection_status") or "").strip().lower()
        label = asset_label(item)
        if status in {"disconnected", "pending", "never_connected"}:
            disconnected.append(label)
        elif status in {"active", "connected"}:
            pass
        else:
            unknown_status.append(label)

        fim = item.get("fim") if isinstance(item.get("fim"), dict) else {}
        if fim.get("enabled"):
            fim_enabled += 1
        else:
            fim_missing.append(label)

    fim_coverage = round((fim_enabled / total), 2) if total else 0.0

    highlights: List[str] = []
    if total > 1:
        highlights.append(f"multi-agent scope ({total} agents)")
    if len(platforms) > 1:
        highlights.append("mixed platforms")
    if disconnected:
        highlights.append(f"disconnected agents: {', '.join(disconnected[:3])}")
    if fim_missing:
        highlights.append(f"fim missing/unknown: {', '.join(fim_missing[:3])}")

    recommended_actions: List[str] = []
    if disconnected:
        recommended_actions.append("Verify connectivity and heartbeat status for disconnected agents before auto-response.")
    if fim_missing:
        recommended_actions.append("Enable or verify file integrity monitoring baseline on involved agents.")
    if len(platforms) > 1:
        recommended_actions.append("Validate platform-specific response commands (Windows/Linux) before execution.")

    return {
        "agent_count": total,
        "platforms": platforms,
        "platform_mixed": len(platforms) > 1,
        "disconnected_agents": disconnected,
        "unknown_status_agents": unknown_status,
        "fim_enabled_count": fim_enabled,
        "fim_coverage": fim_coverage,
        "fim_missing_or_unknown_agents": fim_missing,
        "highlights": highlights,
        "recommended_actions": recommended_actions,
    }


def _build_chain_detail_snapshot(rec: Dict[str, Any]) -> Dict[str, Any]:
    return _chain_detail(rec, timeline_offset=0, timeline_limit=2000)


def _run_local_command(command: List[str], timeout: int = 60) -> Dict[str, Any]:
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return {
        "command": command,
        "returncode": completed.returncode,
        "stdout": (completed.stdout or "").strip()[:4000],
        "stderr": (completed.stderr or "").strip()[:4000],
        "ok": completed.returncode == 0,
    }


def _shell_result_text(result: Dict[str, Any], success_message: str) -> str:
    if result.get("ok"):
        suffix = result.get("stdout") or result.get("stderr") or success_message
        return str(suffix).strip() or success_message
    detail = result.get("stderr") or result.get("stdout") or "command failed"
    return f"{success_message}: {detail}"


def _ssh_base_command(endpoint: Dict[str, Any]) -> List[str]:
    return [
        "ssh",
        "-i",
        endpoint["ssh_key"],
        "-p",
        str(endpoint.get("ssh_port") or "22"),
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "ConnectTimeout=10",
        f"{endpoint['ssh_user']}@{endpoint['ip']}",
    ]


def _run_ssh_command(endpoint: Dict[str, Any], command: str, timeout: int = 90) -> Dict[str, Any]:
    shell_result = _run_local_command(_ssh_base_command(endpoint) + [command], timeout=timeout)
    shell_result["executor_mode"] = "ssh"
    shell_result["endpoint"] = endpoint.get("display")
    return shell_result


def _is_windows_endpoint(endpoint: Dict[str, Any]) -> bool:
    return str(endpoint.get("platform") or "").strip().lower() == "windows"


def _powershell_encoded_command(script: str) -> str:
    payload = str(script or "")
    encoded = base64.b64encode(payload.encode("utf-16le")).decode("ascii")
    return (
        "powershell.exe -NoProfile -NonInteractive "
        f"-ExecutionPolicy Bypass -EncodedCommand {encoded}"
    )


def _run_ssh_powershell(endpoint: Dict[str, Any], script: str, timeout: int = 90) -> Dict[str, Any]:
    shell_result = _run_ssh_command(
        endpoint,
        _powershell_encoded_command(script),
        timeout=timeout,
    )
    shell_result["executor_shell"] = "powershell"
    return shell_result


def _windows_remote_path_for_scp(path_text: str) -> str:
    text = str(path_text or "").strip().replace("\\", "/")
    if not text:
        return text
    if text.startswith("/"):
        return text
    if re.match(r"^[A-Za-z]:/", text):
        drive = text[0].upper()
        return f"/{drive}:{text[2:]}"
    return text


def _scp_to_remote(endpoint: Dict[str, Any], local_paths: List[str], remote_path: str, timeout: int = 90) -> Dict[str, Any]:
    remote_target = _windows_remote_path_for_scp(remote_path) if _is_windows_endpoint(endpoint) else remote_path
    command = [
        "scp",
        "-i",
        endpoint["ssh_key"],
        "-P",
        str(endpoint.get("ssh_port") or "22"),
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "ConnectTimeout=10",
        *local_paths,
        f"{endpoint['ssh_user']}@{endpoint['ip']}:{remote_target}",
    ]
    shell_result = _run_local_command(command, timeout=timeout)
    shell_result["executor_mode"] = "ssh"
    shell_result["endpoint"] = endpoint.get("display")
    return shell_result


def _scp_from_remote(endpoint: Dict[str, Any], remote_path: str, local_path: str, timeout: int = 90) -> Dict[str, Any]:
    remote_source = _windows_remote_path_for_scp(remote_path) if _is_windows_endpoint(endpoint) else remote_path
    command = [
        "scp",
        "-i",
        endpoint["ssh_key"],
        "-P",
        str(endpoint.get("ssh_port") or "22"),
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "ConnectTimeout=10",
        f"{endpoint['ssh_user']}@{endpoint['ip']}:{remote_source}",
        local_path,
    ]
    shell_result = _run_local_command(command, timeout=timeout)
    shell_result["executor_mode"] = "ssh"
    shell_result["endpoint"] = endpoint.get("display")
    return shell_result


def _ensure_remote_action_scripts(endpoint: Dict[str, Any]) -> Dict[str, Any]:
    if _is_windows_endpoint(endpoint):
        return {
            "ok": True,
            "result": f"windows endpoint {endpoint.get('display')} uses inline PowerShell executors",
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    scripts = sorted(ACTION_SCRIPT_DIR.glob("*.sh"))
    local_paths = [str(script) for script in scripts if script.exists()]
    if not local_paths:
        return {
            "ok": False,
            "result": f"no local executor scripts found in {ACTION_SCRIPT_DIR}",
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    remote_stage_dir = f"/tmp/ai-attack-actions-{_safe_artifact_name(endpoint.get('host') or endpoint.get('ip') or 'node')}"
    prepare = _run_ssh_command(
        endpoint,
        f"mkdir -p {shlex.quote(remote_stage_dir)} && sudo mkdir -p /opt/actions",
    )
    if not prepare.get("ok"):
        return {
            "ok": False,
            "result": _shell_result_text(prepare, "prepare remote action directory"),
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    copied = _scp_to_remote(endpoint, local_paths, f"{remote_stage_dir}/")
    if not copied.get("ok"):
        return {
            "ok": False,
            "result": _shell_result_text(copied, "copy remote action scripts"),
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    activate = _run_ssh_command(
        endpoint,
        (
            "sudo bash -lc "
            + shlex.quote(
                f"mv {remote_stage_dir}/*.sh /opt/actions/ && chmod 755 /opt/actions/*.sh"
            )
        ),
    )
    if not activate.get("ok"):
        return {
            "ok": False,
            "result": _shell_result_text(activate, "install remote action scripts"),
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    _run_ssh_command(endpoint, f"rm -rf {shlex.quote(remote_stage_dir)}")
    return {
        "ok": True,
        "result": f"remote action scripts synced to {endpoint.get('display')}",
        "executor_mode": "ssh",
        "endpoint": endpoint.get("display"),
    }


def _collect_remote_file_candidates(rec: Dict[str, Any]) -> List[str]:
    return _collect_actionable_file_targets(rec, limit=10)


def _ps_literal(value: str) -> str:
    text = str(value or "")
    return "'" + text.replace("'", "''") + "'"


def _collect_remote_windows_file_candidates(
    rec: Dict[str, Any],
    target_override: str = "",
    endpoint: Optional[Dict[str, Any]] = None,
) -> List[str]:
    targets = _chain_targets(rec)
    ai_signals = _chain_ai_signals(rec)
    candidates: List[str] = []
    preferred = str(target_override or "").strip()
    if preferred:
        candidates.append(preferred)
    candidates.extend(targets.get("files", []))
    candidates.extend(ai_signals.get("file_paths", []))

    merged_text = "\n".join(
        [
            "\n".join(str(item or "") for item in targets.get("commands", [])),
            "\n".join(str(item or "") for item in ai_signals.get("commands", [])),
            str(ai_signals.get("summary") or ""),
            "\n".join(str(item or "") for item in ai_signals.get("recommended_actions", [])),
        ]
    )
    candidates.extend(_extract_windows_file_paths_from_text(merged_text, limit=40))
    filename_hints = _extract_windows_file_name_hints_from_text(merged_text, limit=20)
    endpoint_user = str((endpoint or {}).get("ssh_user") or "").strip()
    for filename in filename_hints:
        if re.match(r"^[A-Za-z]:\\", filename):
            candidates.append(filename)
            continue
        if endpoint_user:
            candidates.append(f"C:\\Users\\{endpoint_user}\\AppData\\Local\\Temp\\{filename}")
            candidates.append(f"C:\\Users\\{endpoint_user}\\Downloads\\{filename}")
        candidates.append(f"C:\\Windows\\Temp\\{filename}")
        candidates.append(f"C:\\Temp\\{filename}")
        candidates.append(f"C:\\Users\\Public\\{filename}")

    normalized: List[str] = []
    for candidate in candidates:
        text = str(candidate or "").strip().strip("\"'")
        if not text:
            continue
        if re.match(r"^[A-Za-z]:\\", text):
            normalized.append(text)
    return _collect_non_empty_strings(normalized, limit=10)


def _remote_quarantine_file(
    chain_id: str,
    rec: Dict[str, Any],
    endpoint: Dict[str, Any],
    target_override: str = "",
) -> Dict[str, Any]:
    if _is_windows_endpoint(endpoint):
        attempted: List[str] = []
        for file_path in _collect_remote_windows_file_candidates(rec, target_override, endpoint)[:8]:
            attempted.append(file_path)
            script = (
                "$ErrorActionPreference='Stop';"
                f"$src={_ps_literal(file_path)};"
                "if(-not (Test-Path -LiteralPath $src)){ throw 'file not found' };"
                "$dir='C:\\ProgramData\\ai-quarantine';"
                "New-Item -ItemType Directory -Path $dir -Force | Out-Null;"
                "$name=[IO.Path]::GetFileName($src);"
                "$stamp=Get-Date -Format 'yyyyMMddHHmmss';"
                "$dest=Join-Path $dir ($stamp + '-' + $name);"
                "Move-Item -LiteralPath $src -Destination $dest -Force;"
                "Write-Output $dest"
            )
            shell_result = _run_ssh_powershell(endpoint, script, timeout=90)
            if shell_result.get("ok"):
                target = str(shell_result.get("stdout") or "").splitlines()[-1].strip() or file_path
                return {
                    "ok": True,
                    "result": _shell_result_text(
                        shell_result,
                        f"quarantined remote file on {endpoint.get('display')}",
                    ),
                    "target": target,
                    "executor_mode": "ssh",
                    "endpoint": endpoint.get("display"),
                }

        return {
            "ok": False,
            "result": (
                f"failed to quarantine remote file on {endpoint.get('display')}; "
                f"attempted {', '.join(attempted) or 'no file targets'}"
            ),
            "target": attempted[0] if attempted else "",
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    sync_result = _ensure_remote_action_scripts(endpoint)
    if not sync_result.get("ok"):
        return sync_result

    attempted = []
    preferred = str(target_override or "").strip()
    candidate_list = _collect_remote_file_candidates(rec)
    if preferred:
        score = _quarantine_candidate_score(preferred)
        if score is None:
            return {
                "ok": False,
                "result": f"unsafe or unsupported quarantine target: {preferred}",
                "target": preferred,
                "executor_mode": "ssh",
                "endpoint": endpoint.get("display"),
            }
        candidate_list = [preferred] + [item for item in candidate_list if item != preferred]

    for file_path in candidate_list[:5]:
        attempted.append(file_path)
        command = f"sudo /opt/actions/quarantine_file.sh {shlex.quote(file_path)}"
        shell_result = _run_ssh_command(endpoint, command, timeout=60)
        if shell_result.get("ok"):
            return {
                "ok": True,
                "result": _shell_result_text(
                    shell_result,
                    f"quarantined remote file on {endpoint.get('display')}",
                ),
                "target": file_path,
                "executor_mode": "ssh",
                "endpoint": endpoint.get("display"),
            }

    return {
        "ok": False,
        "result": (
            f"failed to quarantine remote file on {endpoint.get('display')}; "
            f"attempted {', '.join(attempted) or 'no file targets'}"
        ),
        "target": attempted[0] if attempted else "",
        "executor_mode": "ssh",
        "endpoint": endpoint.get("display"),
    }


def _remote_block_ip(rec: Dict[str, Any], endpoint: Dict[str, Any], target_override: str = "") -> Dict[str, Any]:
    targets = _chain_targets(rec)
    preferred_ip = str(target_override or "").strip()
    if preferred_ip:
        if not _is_valid_ip_target(preferred_ip) or _is_local_network_target(preferred_ip):
            return {
                "ok": False,
                "result": f"invalid or local block_ip target: {preferred_ip}",
                "target": preferred_ip,
                "executor_mode": "ssh",
                "endpoint": endpoint.get("display"),
            }
        candidate_ip = preferred_ip
    else:
        candidate_ip = next(
            (
                ip
                for ip in targets["src_ips"] + targets["dst_ips"]
                if _is_valid_ip_target(ip) and not _is_local_network_target(ip) and ip != endpoint.get("ip")
            ),
            "",
        )
    if not candidate_ip:
        return {
            "ok": False,
            "result": "no non-local attacker IP was resolved for remote block_ip",
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    if _is_windows_endpoint(endpoint):
        script = (
            "$ErrorActionPreference='Stop';"
            f"$ip={_ps_literal(candidate_ip)};"
            "$name='AI_Block_' + ($ip -replace '[^0-9A-Fa-f:.]','_');"
            "if(-not (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue)){"
            "New-NetFirewallRule -DisplayName $name -Direction Inbound -RemoteAddress $ip -Action Block | Out-Null;"
            "};"
            "Write-Output ('blocked ' + $ip)"
        )
        shell_result = _run_ssh_powershell(endpoint, script, timeout=60)
        return {
            "ok": shell_result.get("ok", False),
            "result": _shell_result_text(shell_result, f"block_ip {candidate_ip} on {endpoint.get('display')}"),
            "target": candidate_ip,
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    sync_result = _ensure_remote_action_scripts(endpoint)
    if not sync_result.get("ok"):
        return sync_result

    shell_result = _run_ssh_command(
        endpoint,
        f"sudo /opt/actions/block_ip.sh {shlex.quote(candidate_ip)}",
        timeout=60,
    )
    return {
        "ok": shell_result.get("ok", False),
        "result": _shell_result_text(shell_result, f"block_ip {candidate_ip} on {endpoint.get('display')}"),
        "target": candidate_ip,
        "executor_mode": "ssh",
        "endpoint": endpoint.get("display"),
    }


def _remote_isolate_host(endpoint: Dict[str, Any]) -> Dict[str, Any]:
    if _is_windows_endpoint(endpoint):
        script = (
            "$ErrorActionPreference='Stop';"
            "$allow='AI_Isolate_Allow_SSH';"
            "$inRule='AI_Isolate_Inbound_Block';"
            "$outRule='AI_Isolate_Outbound_Block';"
            "if(-not (Get-NetFirewallRule -DisplayName $allow -ErrorAction SilentlyContinue)){"
            "New-NetFirewallRule -DisplayName $allow -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow | Out-Null;"
            "};"
            "if(-not (Get-NetFirewallRule -DisplayName $inRule -ErrorAction SilentlyContinue)){"
            "New-NetFirewallRule -DisplayName $inRule -Direction Inbound -Action Block | Out-Null;"
            "};"
            "if(-not (Get-NetFirewallRule -DisplayName $outRule -ErrorAction SilentlyContinue)){"
            "New-NetFirewallRule -DisplayName $outRule -Direction Outbound -Action Block | Out-Null;"
            "};"
            "Write-Output 'host isolated with Windows firewall rules'"
        )
        shell_result = _run_ssh_powershell(endpoint, script, timeout=45)
        return {
            "ok": shell_result.get("ok", False),
            "result": _shell_result_text(shell_result, f"isolate_host {endpoint.get('display')}"),
            "target": endpoint.get("display"),
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    sync_result = _ensure_remote_action_scripts(endpoint)
    if not sync_result.get("ok"):
        return sync_result

    shell_result = _run_ssh_command(endpoint, "sudo /opt/actions/isolate_host.sh", timeout=30)
    return {
        "ok": shell_result.get("ok", False),
        "result": _shell_result_text(shell_result, f"isolate_host {endpoint.get('display')}"),
        "target": endpoint.get("display"),
        "executor_mode": "ssh",
        "endpoint": endpoint.get("display"),
    }


def _remote_kill_process(rec: Dict[str, Any], endpoint: Dict[str, Any]) -> Dict[str, Any]:
    targets = _chain_targets(rec)
    explicit_pid = next((item for item in targets["processes"] if str(item).isdigit()), "")
    pid = explicit_pid
    process_hint = ""

    if _is_windows_endpoint(endpoint):
        ai_signals = _chain_ai_signals(rec)
        merged_text = "\n".join(
            [
                "\n".join(str(item or "") for item in targets.get("processes", [])),
                "\n".join(str(item or "") for item in targets.get("commands", [])),
                "\n".join(str(item or "") for item in ai_signals.get("commands", [])),
                str(ai_signals.get("summary") or ""),
                "\n".join(str(item or "") for item in ai_signals.get("recommended_actions", [])),
            ]
        )

        process_candidates = list(targets.get("processes", []))
        process_candidates.extend(_extract_windows_process_hints_from_text(merged_text, limit=20))
        normalized_hints = _collect_non_empty_strings(
            [_normalize_windows_process_hint(item) for item in process_candidates],
            limit=20,
        )
        script_hints = _extract_windows_file_name_hints_from_text(merged_text, limit=10)
        script_hint = next((item for item in script_hints if not item.lower().endswith(".exe")), "")

        if not pid:
            for hint in normalized_hints:
                if hint.lower() in WINDOWS_PROCESS_GENERIC_HINTS and not script_hint:
                    continue
                process_hint = hint
                break

        if not pid and not process_hint and not script_hint:
            return {
                "ok": False,
                "result": "no remote windows process target was resolved for kill_process",
                "executor_mode": "ssh",
                "endpoint": endpoint.get("display"),
            }

        if pid:
            script = (
                "$ErrorActionPreference='Stop';"
                f"$pid=[int]{int(str(pid))};"
                "Stop-Process -Id $pid -Force;"
                "Write-Output ('killed pid ' + $pid)"
            )
            target = str(pid)
        else:
            script = (
                "$ErrorActionPreference='Stop';"
                f"$name={_ps_literal(process_hint)};"
                f"$hint={_ps_literal(script_hint)};"
                "$targets=@();"
                "if($hint){"
                "  $targets += Get-CimInstance Win32_Process | Where-Object {"
                "    ($_.CommandLine -and $_.CommandLine -like ('*' + $hint + '*')) -or "
                "    ($_.ExecutablePath -and $_.ExecutablePath -like ('*' + $hint + '*'))"
                "  };"
                "}"
                "if($name){"
                "  $exe = if($name -like '*.exe'){ $name } else { $name + '.exe' };"
                "  $targets += Get-CimInstance Win32_Process | Where-Object { $_.Name -ieq $name -or $_.Name -ieq $exe };"
                "}"
                "$targets = $targets | Sort-Object -Property ProcessId -Unique;"
                "if(-not $targets){ throw 'process not found' };"
                "$targets | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop };"
                "$pids = ($targets | ForEach-Object { $_.ProcessId }) -join ',';"
                "Write-Output ('killed pid(s) ' + $pids)"
            )
            target = process_hint or script_hint

        shell_result = _run_ssh_powershell(endpoint, script, timeout=30)
        return {
            "ok": shell_result.get("ok", False),
            "result": _shell_result_text(shell_result, f"kill_process {target} on {endpoint.get('display')}"),
            "target": target,
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    sync_result = _ensure_remote_action_scripts(endpoint)
    if not sync_result.get("ok"):
        return sync_result

    if not pid:
        for process in targets["processes"][:5]:
            query = _run_ssh_command(
                endpoint,
                f"pgrep -f -- {shlex.quote(process)}",
                timeout=20,
            )
            if not query.get("ok"):
                continue
            matches = [line.strip() for line in (query.get("stdout") or "").splitlines() if line.strip().isdigit()]
            if len(matches) == 1:
                pid = matches[0]
                process_hint = process
                break

    if not pid:
        return {
            "ok": False,
            "result": "no unique remote process PID could be resolved for kill_process",
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    shell_result = _run_ssh_command(
        endpoint,
        f"sudo /opt/actions/kill_process.sh {shlex.quote(str(pid))}",
        timeout=30,
    )
    target = process_hint or str(pid)
    return {
        "ok": shell_result.get("ok", False),
        "result": _shell_result_text(shell_result, f"kill_process {target} on {endpoint.get('display')}"),
        "target": target,
        "executor_mode": "ssh",
        "endpoint": endpoint.get("display"),
    }


def _remote_collect_logs(chain_id: str, rec: Dict[str, Any], endpoint: Dict[str, Any]) -> Dict[str, Any]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    work_dir = RESULTS_DIR / f"{_safe_artifact_name(chain_id)}-remote-{_timestamp_slug()}"
    work_dir.mkdir(parents=True, exist_ok=True)

    detail_path = work_dir / "chain-detail.json"
    with open(detail_path, "w", encoding="utf-8") as f:
        json.dump(_build_chain_detail_snapshot(rec), f, ensure_ascii=False, indent=2)

    if _is_windows_endpoint(endpoint):
        remote_archive = f"C:\\Windows\\Temp\\{_safe_artifact_name(chain_id)}-logs-{_timestamp_slug()}.zip"
        remote_stage_dir = f"C:\\Windows\\Temp\\ai-chain-{_safe_artifact_name(chain_id)}-{_timestamp_slug()}"
        build_script = (
            "$ErrorActionPreference='Stop';"
            f"$stage={_ps_literal(remote_stage_dir)};"
            f"$zip={_ps_literal(remote_archive)};"
            "New-Item -ItemType Directory -Path $stage -Force | Out-Null;"
            "wevtutil epl Security (Join-Path $stage 'security.evtx') 2>$null;"
            "wevtutil epl System (Join-Path $stage 'system.evtx') 2>$null;"
            "wevtutil epl Application (Join-Path $stage 'application.evtx') 2>$null;"
            "$items=Get-ChildItem -Path $stage -ErrorAction SilentlyContinue;"
            "if(-not $items){"
            "Set-Content -Path (Join-Path $stage 'collection.txt') -Value 'no event logs exported';"
            "};"
            "if(Test-Path -LiteralPath $zip){ Remove-Item -LiteralPath $zip -Force; };"
            "Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force;"
            "Write-Output $zip"
        )
        created = _run_ssh_powershell(endpoint, build_script, timeout=120)
        if not created.get("ok"):
            shutil.rmtree(work_dir, ignore_errors=True)
            return {
                "ok": False,
                "result": _shell_result_text(created, f"collect remote logs from {endpoint.get('display')}"),
                "executor_mode": "ssh",
                "endpoint": endpoint.get("display"),
            }

        remote_copy = work_dir / "agent-logs.zip"
        copied = _scp_from_remote(endpoint, remote_archive, str(remote_copy), timeout=120)
        cleanup_script = (
            "$ErrorActionPreference='SilentlyContinue';"
            f"Remove-Item -LiteralPath {_ps_literal(remote_archive)} -Force;"
            f"Remove-Item -LiteralPath {_ps_literal(remote_stage_dir)} -Recurse -Force"
        )
        _run_ssh_powershell(endpoint, cleanup_script, timeout=30)
        if not copied.get("ok"):
            shutil.rmtree(work_dir, ignore_errors=True)
            return {
                "ok": False,
                "result": _shell_result_text(copied, f"download remote logs from {endpoint.get('display')}"),
                "executor_mode": "ssh",
                "endpoint": endpoint.get("display"),
            }

        archive_path = RESULTS_DIR / f"{_safe_artifact_name(chain_id)}-logs-{_timestamp_slug()}.tar.gz"
        with tarfile.open(archive_path, "w:gz") as tar:
            tar.add(work_dir, arcname=work_dir.name)
        shutil.rmtree(work_dir, ignore_errors=True)

        return {
            "ok": True,
            "result": f"collected remote logs from {endpoint.get('display')} into {archive_path}",
            "artifact": str(archive_path),
            "target": endpoint.get("display"),
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    remote_archive = f"/tmp/{_safe_artifact_name(chain_id)}-logs-{_timestamp_slug()}.tar.gz"
    build_cmd = (
        "sudo bash -lc "
        + shlex.quote(
            "files=(); "
            "for f in /var/log/auth.log /var/log/syslog /var/log/messages /var/log/secure; do "
            "[ -f \"$f\" ] && files+=(\"$f\"); "
            "done; "
            "if [ ${#files[@]} -eq 0 ]; then exit 3; fi; "
            f"tar -czf {shlex.quote(remote_archive)} \"${{files[@]}}\" && chmod 0644 {shlex.quote(remote_archive)}"
        )
    )
    created = _run_ssh_command(endpoint, build_cmd, timeout=90)
    if not created.get("ok"):
        shutil.rmtree(work_dir, ignore_errors=True)
        return {
            "ok": False,
            "result": _shell_result_text(created, f"collect remote logs from {endpoint.get('display')}"),
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    remote_copy = work_dir / "agent-logs.tar.gz"
    copied = _scp_from_remote(endpoint, remote_archive, str(remote_copy), timeout=90)
    _run_ssh_command(endpoint, f"rm -f {shlex.quote(remote_archive)}", timeout=20)
    if not copied.get("ok"):
        shutil.rmtree(work_dir, ignore_errors=True)
        return {
            "ok": False,
            "result": _shell_result_text(copied, f"download remote logs from {endpoint.get('display')}"),
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    archive_path = RESULTS_DIR / f"{_safe_artifact_name(chain_id)}-logs-{_timestamp_slug()}.tar.gz"
    with tarfile.open(archive_path, "w:gz") as tar:
        tar.add(work_dir, arcname=work_dir.name)
    shutil.rmtree(work_dir, ignore_errors=True)

    return {
        "ok": True,
        "result": f"collected remote logs from {endpoint.get('display')} into {archive_path}",
        "artifact": str(archive_path),
        "target": endpoint.get("display"),
        "executor_mode": "ssh",
        "endpoint": endpoint.get("display"),
    }


def _remote_preserve_samples(chain_id: str, rec: Dict[str, Any], endpoint: Dict[str, Any]) -> Dict[str, Any]:
    destination_dir = QUARANTINE_DIR / "evidence" / chain_id
    destination_dir.mkdir(parents=True, exist_ok=True)
    copied: List[str] = []

    if _is_windows_endpoint(endpoint):
        candidates = _collect_remote_windows_file_candidates(rec)
        for idx, file_path in enumerate(candidates[:5], start=1):
            source_name = Path(file_path.replace("\\", "/")).name or f"sample-{idx}"
            staged_name = f"{_safe_artifact_name(source_name)}-{_timestamp_slug()}"
            remote_stage_path = f"C:\\Windows\\Temp\\{staged_name}"
            stage_script = (
                "$ErrorActionPreference='Stop';"
                f"$src={_ps_literal(file_path)};"
                f"$dst={_ps_literal(remote_stage_path)};"
                "if(-not (Test-Path -LiteralPath $src)){ throw 'sample not found' };"
                "Copy-Item -LiteralPath $src -Destination $dst -Force;"
                "Write-Output $dst"
            )
            staged = _run_ssh_powershell(endpoint, stage_script, timeout=60)
            if not staged.get("ok"):
                continue

            local_path = destination_dir / source_name
            copied_result = _scp_from_remote(endpoint, remote_stage_path, str(local_path), timeout=60)
            _run_ssh_powershell(
                endpoint,
                "$ErrorActionPreference='SilentlyContinue';"
                f"Remove-Item -LiteralPath {_ps_literal(remote_stage_path)} -Force",
                timeout=20,
            )
            if copied_result.get("ok"):
                copied.append(str(local_path))

        if not copied:
            return {
                "ok": False,
                "result": f"no remote file sample could be copied from {endpoint.get('display')}",
                "executor_mode": "ssh",
                "endpoint": endpoint.get("display"),
            }

        return {
            "ok": True,
            "result": f"preserved {len(copied)} remote sample(s) from {endpoint.get('display')} into {destination_dir}",
            "artifacts": copied,
            "target": endpoint.get("display"),
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    for file_path in _collect_remote_file_candidates(rec)[:5]:
        staged_name = f"{_safe_artifact_name(Path(file_path).name)}-{_timestamp_slug()}"
        remote_stage_path = f"/tmp/{staged_name}"
        stage_cmd = (
            "sudo bash -lc "
            + shlex.quote(
                f"test -f {shlex.quote(file_path)} && cp {shlex.quote(file_path)} {shlex.quote(remote_stage_path)} "
                f"&& chmod 0644 {shlex.quote(remote_stage_path)}"
            )
        )
        staged = _run_ssh_command(endpoint, stage_cmd, timeout=60)
        if not staged.get("ok"):
            continue

        local_path = destination_dir / Path(file_path).name
        copied_result = _scp_from_remote(endpoint, remote_stage_path, str(local_path), timeout=60)
        _run_ssh_command(endpoint, f"rm -f {shlex.quote(remote_stage_path)}", timeout=20)
        if copied_result.get("ok"):
            copied.append(str(local_path))

    if not copied:
        return {
            "ok": False,
            "result": f"no remote file sample could be copied from {endpoint.get('display')}",
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    return {
        "ok": True,
        "result": f"preserved {len(copied)} remote sample(s) from {endpoint.get('display')} into {destination_dir}",
        "artifacts": copied,
        "target": endpoint.get("display"),
        "executor_mode": "ssh",
        "endpoint": endpoint.get("display"),
    }


def _quarantine_file_targets(chain_id: str, rec: Dict[str, Any], target_override: str = "") -> Dict[str, Any]:
    preferred = str(target_override or "").strip()
    if preferred:
        score = _quarantine_candidate_score(preferred)
        if score is None:
            return {
                "ok": False,
                "result": f"unsafe or unsupported quarantine target: {preferred}",
                "target": preferred,
                "executor_mode": "local",
                "endpoint": "local",
            }
        path_candidates = [preferred] + [item for item in _collect_actionable_file_targets(rec, limit=10) if item != preferred]
    else:
        path_candidates = _collect_actionable_file_targets(rec, limit=10)

    candidates = [Path(path) for path in path_candidates]
    existing = [path for path in candidates if path.exists() and path.is_file()]
    if not existing:
        return {
            "ok": False,
            "result": "no safe existing file target was found for quarantine",
            "executor_mode": "local",
            "endpoint": "local",
        }

    destination_dir = QUARANTINE_DIR / chain_id
    destination_dir.mkdir(parents=True, exist_ok=True)

    moved = []
    copied = []
    for source in existing[:5]:
        dest = destination_dir / source.name
        if dest.exists():
            dest = destination_dir / f"{dest.stem}-{_timestamp_slug()}{dest.suffix}"

        should_move = not _protected_file_path(source)
        if should_move:
            shutil.move(str(source), str(dest))
            moved.append(str(dest))
        else:
            shutil.copy2(str(source), str(dest))
            copied.append(str(dest))

    summary_parts = []
    if moved:
        summary_parts.append(f"moved {len(moved)} file(s)")
    if copied:
        summary_parts.append(f"copied {len(copied)} file(s)")
    summary = ", ".join(summary_parts) or "no files processed"
    return {
        "ok": True,
        "result": f"{summary} to {destination_dir}",
        "artifacts": moved + copied,
        "target": str(destination_dir),
        "executor_mode": "local",
        "endpoint": "local",
    }


def _preserve_chain_samples(chain_id: str, rec: Dict[str, Any]) -> Dict[str, Any]:
    targets = _chain_targets(rec)
    candidates = [Path(path) for path in targets["files"]]
    existing = [path for path in candidates if path.exists() and path.is_file()]
    if not existing:
        return {
            "ok": False,
            "result": "no file sample was available to preserve",
            "executor_mode": "local",
            "endpoint": "local",
        }

    destination_dir = QUARANTINE_DIR / "evidence" / chain_id
    destination_dir.mkdir(parents=True, exist_ok=True)
    copied = []
    for source in existing[:10]:
        dest = destination_dir / source.name
        if dest.exists():
            dest = destination_dir / f"{dest.stem}-{_timestamp_slug()}{dest.suffix}"
        shutil.copy2(str(source), str(dest))
        copied.append(str(dest))

    return {
        "ok": True,
        "result": f"preserved {len(copied)} sample(s) in {destination_dir}",
        "artifacts": copied,
        "target": str(destination_dir),
        "executor_mode": "local",
        "endpoint": "local",
    }


def _export_chain_timeline(chain_id: str, rec: Dict[str, Any]) -> Dict[str, Any]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    output = RESULTS_DIR / f"{_safe_artifact_name(chain_id)}-timeline-{_timestamp_slug()}.json"
    with open(output, "w", encoding="utf-8") as f:
        json.dump(_build_chain_detail_snapshot(rec), f, ensure_ascii=False, indent=2)
    return {
        "ok": True,
        "result": f"exported attack chain timeline to {output}",
        "artifact": str(output),
        "target": str(output),
        "executor_mode": "local",
        "endpoint": "local",
    }


def _review_chain_context(chain_id: str, rec: Dict[str, Any]) -> Dict[str, Any]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    output = RESULTS_DIR / f"{_safe_artifact_name(chain_id)}-context-{_timestamp_slug()}.json"
    payload = {
        "generated_at": _utc_now(),
        "chain_id": chain_id,
        "summary": _chain_summary(rec),
        "detail": _build_chain_detail_snapshot(rec),
    }
    with open(output, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    return {
        "ok": True,
        "result": f"exported chain context review to {output}",
        "artifact": str(output),
        "target": str(output),
        "executor_mode": "local",
        "endpoint": "local",
    }


def _copy_action_artifacts_into_bundle(
    execution: Dict[str, Any],
    destination_dir: Path,
) -> List[str]:
    copied: List[str] = []
    artifact_values = []
    if execution.get("artifact"):
        artifact_values.append(execution["artifact"])
    artifact_values.extend(execution.get("artifacts") or [])

    for artifact in artifact_values:
        source = Path(str(artifact))
        if not source.exists():
            continue
        target = destination_dir / source.name
        if target.exists():
            target = destination_dir / f"{target.stem}-{_timestamp_slug()}{target.suffix}"
        if source.is_dir():
            shutil.copytree(source, target)
        else:
            shutil.copy2(source, target)
        copied.append(str(target))
    return copied


def _capture_evidence_bundle(chain_id: str, rec: Dict[str, Any], endpoint: Dict[str, Any]) -> Dict[str, Any]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    bundle_work_dir = RESULTS_DIR / f"{_safe_artifact_name(chain_id)}-evidence-work-{_timestamp_slug()}"
    bundle_work_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir = bundle_work_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    detail_path = bundle_work_dir / "chain-detail.json"
    with open(detail_path, "w", encoding="utf-8") as f:
        json.dump(_build_chain_detail_snapshot(rec), f, ensure_ascii=False, indent=2)

    artifact_results: Dict[str, Dict[str, Any]] = {}
    timeline_result = _export_chain_timeline(chain_id, rec)
    artifact_results["timeline"] = timeline_result
    copied_artifacts = _copy_action_artifacts_into_bundle(timeline_result, artifacts_dir)

    if endpoint["mode"] == "ssh":
        logs_result = _remote_collect_logs(chain_id, rec, endpoint)
        samples_result = _remote_preserve_samples(chain_id, rec, endpoint)
    elif endpoint["mode"] == "local":
        logs_result = _collect_chain_logs(chain_id, rec)
        samples_result = _preserve_chain_samples(chain_id, rec)
    else:
        unresolved_reason = endpoint.get("reason", "target unresolved")
        logs_result = {
            "ok": False,
            "result": f"collect_logs target is unresolved: {unresolved_reason}",
            "executor_mode": "unresolved",
            "endpoint": endpoint.get("display"),
        }
        samples_result = {
            "ok": False,
            "result": f"preserve_samples target is unresolved: {unresolved_reason}",
            "executor_mode": "unresolved",
            "endpoint": endpoint.get("display"),
        }

    artifact_results["logs"] = logs_result
    artifact_results["samples"] = samples_result
    copied_artifacts.extend(_copy_action_artifacts_into_bundle(logs_result, artifacts_dir))
    copied_artifacts.extend(_copy_action_artifacts_into_bundle(samples_result, artifacts_dir))

    manifest = {
        "generated_at": _utc_now(),
        "chain_id": chain_id,
        "endpoint": endpoint,
        "artifacts": artifact_results,
        "copied_artifacts": copied_artifacts,
    }
    with open(bundle_work_dir / "manifest.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    bundle_path = RESULTS_DIR / f"{_safe_artifact_name(chain_id)}-evidence-bundle-{_timestamp_slug()}.tar.gz"
    with tarfile.open(bundle_path, "w:gz") as tar:
        tar.add(bundle_work_dir, arcname=bundle_work_dir.name)
    shutil.rmtree(bundle_work_dir, ignore_errors=True)

    succeeded = [name for name, result in artifact_results.items() if result.get("ok")]
    failed = [name for name, result in artifact_results.items() if not result.get("ok")]
    status_text = f"succeeded={','.join(succeeded) or 'none'}"
    if failed:
        status_text += f"; failed={','.join(failed)}"

    return {
        "ok": True,
        "result": f"captured evidence bundle to {bundle_path} ({status_text})",
        "artifact": str(bundle_path),
        "target": str(bundle_path),
        "executor_mode": endpoint.get("mode", "local"),
        "endpoint": endpoint.get("display", "local"),
        "artifacts": copied_artifacts,
    }


def _collect_chain_logs(chain_id: str, rec: Dict[str, Any]) -> Dict[str, Any]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    work_dir = RESULTS_DIR / f"{_safe_artifact_name(chain_id)}-bundle-{_timestamp_slug()}"
    work_dir.mkdir(parents=True, exist_ok=True)

    detail_path = work_dir / "chain-detail.json"
    with open(detail_path, "w", encoding="utf-8") as f:
        json.dump(_build_chain_detail_snapshot(rec), f, ensure_ascii=False, indent=2)

    log_candidates = [
        Path("/var/log/auth.log"),
        Path("/var/log/syslog"),
        Path("/var/log/messages"),
        Path("/var/log/secure"),
    ]
    copied_logs = []
    for source in log_candidates:
        if source.exists() and source.is_file():
            dest = work_dir / source.name
            shutil.copy2(str(source), str(dest))
            copied_logs.append(str(dest))

    archive_path = RESULTS_DIR / f"{_safe_artifact_name(chain_id)}-logs-{_timestamp_slug()}.tar.gz"
    with tarfile.open(archive_path, "w:gz") as tar:
        tar.add(work_dir, arcname=work_dir.name)

    shutil.rmtree(work_dir, ignore_errors=True)
    return {
        "ok": True,
        "result": f"collected {len(copied_logs)} host log file(s) into {archive_path}",
        "artifact": str(archive_path),
        "target": str(archive_path),
        "executor_mode": "local",
        "endpoint": "local",
    }


def _block_chain_ip(rec: Dict[str, Any], target_override: str = "") -> Dict[str, Any]:
    targets = _chain_targets(rec)
    preferred_ip = str(target_override or "").strip()
    if preferred_ip:
        if not _is_valid_ip_target(preferred_ip) or _is_local_network_target(preferred_ip):
            return {
                "ok": False,
                "result": f"invalid or local block_ip target: {preferred_ip}",
                "target": preferred_ip,
                "executor_mode": "local",
                "endpoint": "local",
            }
        candidate_ip = preferred_ip
    else:
        candidate_ips = targets["src_ips"] + targets["dst_ips"]
        candidate_ip = next(
            (ip for ip in candidate_ips if _is_valid_ip_target(ip) and not _is_local_network_target(ip)),
            "",
        )
    if not candidate_ip:
        return {
            "ok": False,
            "result": "no non-local IP target was found for block_ip",
            "executor_mode": "local",
            "endpoint": "local",
        }

    script_path = ACTION_SCRIPT_DIR / "block_ip.sh"
    if not script_path.exists():
        return {
            "ok": False,
            "result": f"missing executor: {script_path}",
            "executor_mode": "local",
            "endpoint": "local",
        }

    shell_result = _run_local_command([str(script_path), candidate_ip])
    return {
        "ok": shell_result["ok"],
        "result": _shell_result_text(shell_result, f"block_ip {candidate_ip}"),
        "target": candidate_ip,
        "executor_mode": "local",
        "endpoint": "local",
    }


def _isolate_chain_host(rec: Dict[str, Any]) -> Dict[str, Any]:
    targets = _chain_targets(rec)
    hosts = targets["hosts"]
    if not hosts:
        return {
            "ok": False,
            "result": "no host target was found for isolate_host",
            "executor_mode": "local",
            "endpoint": "local",
        }

    allow_local_isolation = os.getenv(LOCAL_ISOLATION_FLAG, "").lower() in {"1", "true", "yes"}
    if any(_is_local_network_target(host) for host in hosts) and not allow_local_isolation:
        return {
            "ok": False,
            "result": (
                "local control-plane host isolation is blocked by safety guard; "
                f"set {LOCAL_ISOLATION_FLAG}=true to override"
            ),
            "executor_mode": "local",
            "endpoint": "local",
        }

    script_path = ACTION_SCRIPT_DIR / "isolate_host.sh"
    if not script_path.exists():
        return {
            "ok": False,
            "result": f"missing executor: {script_path}",
            "executor_mode": "local",
            "endpoint": "local",
        }

    shell_result = _run_local_command([str(script_path)], timeout=30)
    return {
        "ok": shell_result["ok"],
        "result": _shell_result_text(shell_result, f"isolate_host {'/'.join(hosts[:2])}"),
        "target": ",".join(hosts[:3]),
        "executor_mode": "local",
        "endpoint": "local",
    }


def _kill_chain_process(rec: Dict[str, Any]) -> Dict[str, Any]:
    targets = _chain_targets(rec)
    pid = next((item for item in targets["processes"] if str(item).isdigit()), "")
    if not pid:
        return {
            "ok": False,
            "result": "no numeric process target was found for kill_process",
            "executor_mode": "local",
            "endpoint": "local",
        }

    script_path = ACTION_SCRIPT_DIR / "kill_process.sh"
    if not script_path.exists():
        return {
            "ok": False,
            "result": f"missing executor: {script_path}",
            "executor_mode": "local",
            "endpoint": "local",
        }

    shell_result = _run_local_command([str(script_path), str(pid)])
    return {
        "ok": shell_result["ok"],
        "result": _shell_result_text(shell_result, f"kill_process {pid}"),
        "target": str(pid),
        "executor_mode": "local",
        "endpoint": "local",
    }


def _infer_restart_service_candidates(rec: Dict[str, Any]) -> List[str]:
    targets = _chain_targets(rec)
    candidates: List[str] = []

    def add_candidate(raw_value: Any) -> None:
        text = str(raw_value or "").strip()
        if not text:
            return
        basename = text.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
        basename = basename.replace(".exe", "")
        basename = basename.split(" ", 1)[0]
        if not basename:
            return
        mapped = SAFE_SERVICE_RESTART_ALLOWLIST.get(basename)
        if mapped:
            candidates.append(mapped)

    for value in targets["processes"] + targets["commands"]:
        add_candidate(value)

    return _collect_non_empty_strings(candidates)


def _infer_account_targets(rec: Dict[str, Any]) -> List[str]:
    targets = _chain_targets(rec)
    candidates: List[str] = []
    for value in targets["users"]:
        account = str(value or "").strip()
        if not account:
            continue
        lowered = account.lower()
        if lowered in LOCAL_ACCOUNT_ACTIONS_ALLOWLIST:
            candidates.append(account)
    return _collect_non_empty_strings(candidates)


def _filter_target_paths(
    values: List[str],
    *,
    prefixes: Tuple[str, ...] = (),
    exact: Optional[set] = None,
) -> List[str]:
    allowed_exact = exact or set()
    candidates: List[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text:
            continue
        if text in allowed_exact or text.startswith(prefixes):
            candidates.append(text)
    return _collect_non_empty_strings(candidates)


def _infer_config_targets(rec: Dict[str, Any]) -> List[str]:
    targets = _chain_targets(rec)
    return _filter_target_paths(
        targets["files"],
        prefixes=SAFE_CONFIG_PREFIXES,
    )


def _infer_persistence_targets(rec: Dict[str, Any]) -> List[str]:
    targets = _chain_targets(rec)
    return _filter_target_paths(
        targets["files"],
        prefixes=SAFE_PERSISTENCE_PREFIXES,
        exact=SAFE_PERSISTENCE_EXACT,
    )


def _execute_local_action_script(script_name: str, *args: str, timeout: int = 60) -> Dict[str, Any]:
    script_path = ACTION_SCRIPT_DIR / script_name
    if not script_path.exists():
        return {
            "ok": False,
            "result": f"missing executor: {script_path}",
            "executor_mode": "local",
            "endpoint": "local",
        }

    shell_result = _run_local_command([str(script_path), *args], timeout=timeout)
    return {
        "ok": shell_result.get("ok", False),
        "result": _shell_result_text(shell_result, f"{script_name} {' '.join(args)}".strip()),
        "executor_mode": "local",
        "endpoint": "local",
        "stdout": shell_result.get("stdout", ""),
        "stderr": shell_result.get("stderr", ""),
    }


def _execute_remote_action_script(
    endpoint: Dict[str, Any],
    script_name: str,
    *args: str,
    timeout: int = 60,
) -> Dict[str, Any]:
    if _is_windows_endpoint(endpoint):
        if script_name == "restore_network.sh":
            shell_result = _run_ssh_powershell(
                endpoint,
                (
                    "$ErrorActionPreference='Stop';"
                    "Get-NetFirewallRule -DisplayName 'AI_*' -ErrorAction SilentlyContinue "
                    "| Remove-NetFirewallRule -ErrorAction SilentlyContinue;"
                    "Write-Output 'removed AI firewall rules'"
                ),
                timeout=timeout,
            )
            return {
                "ok": shell_result.get("ok", False),
                "result": _shell_result_text(shell_result, "restore_network"),
                "executor_mode": "ssh",
                "endpoint": endpoint.get("display"),
                "stdout": shell_result.get("stdout", ""),
                "stderr": shell_result.get("stderr", ""),
            }
        return {
            "ok": False,
            "result": f"{script_name} is not mapped for Windows SSH executor yet",
            "action_status": "planned",
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    sync_result = _ensure_remote_action_scripts(endpoint)
    if not sync_result.get("ok"):
        return sync_result

    remote_script = f"/opt/actions/{script_name}"
    command_parts = [shlex.quote(remote_script), *[shlex.quote(arg) for arg in args]]
    shell_result = _run_ssh_command(
        endpoint,
        "sudo bash -lc " + shlex.quote(" ".join(command_parts)),
        timeout=timeout,
    )
    return {
        "ok": shell_result.get("ok", False),
        "result": _shell_result_text(shell_result, f"{script_name} {' '.join(args)}".strip()),
        "executor_mode": "ssh",
        "endpoint": endpoint.get("display"),
        "stdout": shell_result.get("stdout", ""),
        "stderr": shell_result.get("stderr", ""),
    }


def _run_local_candidate_script_action(
    script_name: str,
    candidates: List[str],
    *,
    timeout: int = 60,
) -> Dict[str, Any]:
    if not candidates:
        return {
            "ok": False,
            "result": f"no local candidate target was found for {script_name}",
            "executor_mode": "local",
            "endpoint": "local",
        }

    attempted: List[str] = []
    last_result: Dict[str, Any] = {}
    for candidate in candidates[:5]:
        attempted.append(candidate)
        execution = _execute_local_action_script(
            script_name,
            candidate,
            timeout=timeout,
        )
        last_result = execution
        if execution.get("ok"):
            return {
                "ok": True,
                "result": execution.get("result", ""),
                "target": candidate,
                "executor_mode": "local",
                "endpoint": "local",
            }

    return {
        "ok": False,
        "result": (
            last_result.get("result")
            or f"{script_name} failed for candidates: {', '.join(attempted)}"
        ),
        "target": attempted[0] if attempted else "",
        "executor_mode": "local",
        "endpoint": "local",
    }


def _run_remote_candidate_script_action(
    endpoint: Dict[str, Any],
    script_name: str,
    candidates: List[str],
    *,
    timeout: int = 60,
) -> Dict[str, Any]:
    if not candidates:
        return {
            "ok": False,
            "result": f"no remote candidate target was found for {script_name}",
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    attempted: List[str] = []
    last_result: Dict[str, Any] = {}
    for candidate in candidates[:5]:
        attempted.append(candidate)
        execution = _execute_remote_action_script(
            endpoint,
            script_name,
            candidate,
            timeout=timeout,
        )
        last_result = execution
        if execution.get("ok"):
            return {
                "ok": True,
                "result": execution.get("result", ""),
                "target": candidate,
                "executor_mode": "ssh",
                "endpoint": endpoint.get("display"),
            }

    return {
        "ok": False,
        "result": (
            last_result.get("result")
            or f"{script_name} failed for candidates: {', '.join(attempted)}"
        ),
        "target": attempted[0] if attempted else "",
        "executor_mode": "ssh",
        "endpoint": endpoint.get("display"),
    }


def _local_restart_service(rec: Dict[str, Any]) -> Dict[str, Any]:
    candidates = _infer_restart_service_candidates(rec)
    if not candidates:
        return {
            "ok": False,
            "result": "no safe service target could be inferred for restart_service",
            "executor_mode": "local",
            "endpoint": "local",
        }

    service = candidates[0]
    execution = _execute_local_action_script(
        "restart_service.sh",
        service,
        timeout=60,
    )
    return {
        "ok": execution.get("ok", False),
        "result": execution.get("result", f"restart_service {service}"),
        "target": service,
        "executor_mode": "local",
        "endpoint": "local",
    }


def _remote_restart_service(rec: Dict[str, Any], endpoint: Dict[str, Any]) -> Dict[str, Any]:
    candidates = _infer_restart_service_candidates(rec)
    if not candidates:
        return {
            "ok": False,
            "result": "no safe service target could be inferred for remote restart_service",
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    service = candidates[0]
    if _is_windows_endpoint(endpoint):
        shell_result = _run_ssh_powershell(
            endpoint,
            (
                "$ErrorActionPreference='Stop';"
                f"$name={_ps_literal(service)};"
                "Restart-Service -Name $name -Force -ErrorAction Stop;"
                "Write-Output ('restart_service ' + $name)"
            ),
            timeout=60,
        )
        return {
            "ok": shell_result.get("ok", False),
            "result": _shell_result_text(
                shell_result,
                f"restart_service {service} on {endpoint.get('display')}",
            ),
            "target": service,
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }

    shell_result = _run_ssh_command(
        endpoint,
        (
            "sudo bash -lc "
            + shlex.quote(
                f"systemctl restart {shlex.quote(service)} && systemctl is-active {shlex.quote(service)}"
            )
        ),
        timeout=60,
    )
    return {
        "ok": shell_result.get("ok", False),
        "result": _shell_result_text(
            shell_result,
            f"restart_service {service} on {endpoint.get('display')}",
        ),
        "target": service,
        "executor_mode": "ssh",
        "endpoint": endpoint.get("display"),
    }


def _local_disable_account(rec: Dict[str, Any]) -> Dict[str, Any]:
    candidates = _infer_account_targets(rec)
    if not candidates:
        return {
            "ok": False,
            "result": "no allowed local account target could be inferred for disable_account",
            "executor_mode": "local",
            "endpoint": "local",
        }

    account = candidates[0]
    execution = _execute_local_action_script(
        "disable_account.sh",
        account,
        timeout=30,
    )
    return {
        "ok": execution.get("ok", False),
        "result": execution.get("result", f"disable_account {account}"),
        "target": account,
        "executor_mode": "local",
        "endpoint": "local",
    }


def _local_re_enable_account(rec: Dict[str, Any]) -> Dict[str, Any]:
    candidates = _infer_account_targets(rec)
    if not candidates:
        return {
            "ok": False,
            "result": "no allowed local account target could be inferred for re_enable_account",
            "executor_mode": "local",
            "endpoint": "local",
        }

    account = candidates[0]
    execution = _execute_local_action_script(
        "re_enable_account.sh",
        account,
        timeout=30,
    )
    return {
        "ok": execution.get("ok", False),
        "result": execution.get("result", f"re_enable_account {account}"),
        "target": account,
        "executor_mode": "local",
        "endpoint": "local",
    }


def _local_restore_network() -> Dict[str, Any]:
    execution = _execute_local_action_script(
        "restore_network.sh",
        timeout=45,
    )
    return {
        "ok": execution.get("ok", False),
        "result": execution.get("result", "restore_network"),
        "target": "local-firewall",
        "executor_mode": "local",
        "endpoint": "local",
    }


def _remote_restore_network(endpoint: Dict[str, Any]) -> Dict[str, Any]:
    if _is_windows_endpoint(endpoint):
        shell_result = _run_ssh_powershell(
            endpoint,
            (
                "$ErrorActionPreference='Stop';"
                "Get-NetFirewallRule -DisplayName 'AI_*' -ErrorAction SilentlyContinue "
                "| Remove-NetFirewallRule -ErrorAction SilentlyContinue;"
                "Write-Output 'restored network rules'"
            ),
            timeout=45,
        )
        execution = {
            "ok": shell_result.get("ok", False),
            "result": _shell_result_text(shell_result, "restore_network"),
        }
    else:
        execution = _execute_remote_action_script(
            endpoint,
            "restore_network.sh",
            timeout=45,
        )
    return {
        "ok": execution.get("ok", False),
        "result": execution.get("result", "restore_network"),
        "target": endpoint.get("display", "remote-firewall"),
        "executor_mode": "ssh",
        "endpoint": endpoint.get("display"),
    }


def _local_rollback_config(rec: Dict[str, Any]) -> Dict[str, Any]:
    candidates = _infer_config_targets(rec)
    return _run_local_candidate_script_action(
        "rollback_config.sh",
        candidates,
        timeout=60,
    )


def _remote_rollback_config(rec: Dict[str, Any], endpoint: Dict[str, Any]) -> Dict[str, Any]:
    if _is_windows_endpoint(endpoint):
        return {
            "ok": False,
            "result": "rollback_config for windows is currently manual",
            "action_status": "planned",
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }
    candidates = _infer_config_targets(rec)
    return _run_remote_candidate_script_action(
        endpoint,
        "rollback_config.sh",
        candidates,
        timeout=60,
    )


def _local_remove_persistence(rec: Dict[str, Any]) -> Dict[str, Any]:
    candidates = _infer_persistence_targets(rec)
    return _run_local_candidate_script_action(
        "remove_persistence.sh",
        candidates,
        timeout=60,
    )


def _remote_remove_persistence(rec: Dict[str, Any], endpoint: Dict[str, Any]) -> Dict[str, Any]:
    if _is_windows_endpoint(endpoint):
        return {
            "ok": False,
            "result": "remove_persistence for windows is currently manual",
            "action_status": "planned",
            "executor_mode": "ssh",
            "endpoint": endpoint.get("display"),
        }
    candidates = _infer_persistence_targets(rec)
    return _run_remote_candidate_script_action(
        endpoint,
        "remove_persistence.sh",
        candidates,
        timeout=60,
    )


def _run_recovery_action(recovery_type: str, **kwargs: str) -> Dict[str, Any]:
    script_path = Path("/opt/recovery_actions.py")
    if not script_path.exists():
        return {"ok": False, "result": f"missing executor: {script_path}", "executor_mode": "local", "endpoint": "local"}

    command = [sys.executable, str(script_path), recovery_type]
    for key, value in kwargs.items():
        if not value:
            continue
        command.extend([f"--{key.replace('_', '-')}", value])

    shell_result = _run_local_command(command, timeout=120)
    return {
        "ok": shell_result["ok"],
        "result": _shell_result_text(shell_result, recovery_type),
        "executor_mode": "local",
        "endpoint": "local",
    }


def _build_failed_action_guidance(
    action: str,
    rec: Dict[str, Any],
    endpoint: Dict[str, Any],
    execution: Dict[str, Any],
) -> Dict[str, Any]:
    normalized = _normalize_action_name(action)
    guidance: Dict[str, Any] = {}
    targets = _chain_targets(rec)

    if execution.get("ok") or execution.get("action_status") == "planned":
        return guidance

    if normalized in {"restore_network", "recover_host_access"}:
        guidance = {
            "next_step": "review network-state backup or restore manually",
            "fallback_actions": ["review_chain_context", "collect_logs"],
        }
    elif normalized == "rollback_config":
        guidance = {
            "next_step": "verify target config path and adjacent backup files (.bak/.orig/.old/.save/~)",
            "fallback_actions": ["review_chain_context", "capture_evidence_bundle"],
            "candidate_targets": _infer_config_targets(rec),
        }
    elif normalized == "remove_persistence":
        guidance = {
            "next_step": "verify persistence file path is present in chain files and inside allowed persistence locations",
            "fallback_actions": ["review_chain_context", "capture_evidence_bundle"],
            "candidate_targets": _infer_persistence_targets(rec),
        }
    elif normalized in {"disable_account", "re_enable_account"}:
        guidance = {
            "next_step": "verify target user is in the local allowlist and present in chain scope",
            "fallback_actions": ["review_privileged_sessions", "review_chain_context"],
            "candidate_targets": _infer_account_targets(rec),
        }
    elif normalized == "restart_service":
        guidance = {
            "next_step": "verify service candidate is in the restart allowlist and can be inferred from process/command evidence",
            "fallback_actions": ["collect_logs", "review_chain_context"],
            "candidate_targets": _infer_restart_service_candidates(rec),
        }
    elif normalized in {"isolate_host", "block_ip", "kill_process", "quarantine_file"}:
        guidance = {
            "next_step": f"verify target resolution for endpoint {endpoint.get('display', 'unknown')}",
            "fallback_actions": ["collect_logs", "capture_evidence_bundle"],
            "resolved_hosts": targets.get("hosts", []),
            "resolved_files": targets.get("files", [])[:5],
            "resolved_ips": (targets.get("src_ips", []) + targets.get("dst_ips", []))[:5],
        }

    return guidance


def _execute_scripted_action(
    action: str,
    rec: Dict[str, Any],
    endpoint: Dict[str, Any],
    target_override: str = "",
) -> Optional[Dict[str, Any]]:
    normalized = _normalize_action_name(action)
    chain_id = rec.get("attack_chain", {}).get("id", "chain")

    local_handlers = {
        "block_ip": lambda: _block_chain_ip(rec, target_override),
        "block_attacker_ip": lambda: _block_chain_ip(rec, target_override),
        "isolate_host": lambda: _isolate_chain_host(rec),
        "kill_process": lambda: _kill_chain_process(rec),
        "terminate_process": lambda: _kill_chain_process(rec),
        "quarantine_file": lambda: _quarantine_file_targets(chain_id, rec, target_override),
        "remove_webshell": lambda: _quarantine_file_targets(chain_id, rec, target_override),
        "delete_file": lambda: _quarantine_file_targets(chain_id, rec, target_override),
    }
    remote_handlers = {
        "block_ip": lambda: _remote_block_ip(rec, endpoint, target_override),
        "block_attacker_ip": lambda: _remote_block_ip(rec, endpoint, target_override),
        "isolate_host": lambda: _remote_isolate_host(endpoint),
        "kill_process": lambda: _remote_kill_process(rec, endpoint),
        "terminate_process": lambda: _remote_kill_process(rec, endpoint),
        "quarantine_file": lambda: _remote_quarantine_file(chain_id, rec, endpoint, target_override),
        "remove_webshell": lambda: _remote_quarantine_file(chain_id, rec, endpoint, target_override),
        "delete_file": lambda: _remote_quarantine_file(chain_id, rec, endpoint, target_override),
    }

    if endpoint["mode"] == "ssh" and normalized in remote_handlers:
        return remote_handlers[normalized]()
    if endpoint["mode"] == "local" and normalized in local_handlers:
        return local_handlers[normalized]()
    return None


def _execute_forensics_action(
    action: str,
    rec: Dict[str, Any],
    endpoint: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    normalized = _normalize_action_name(action)
    chain_id = rec.get("attack_chain", {}).get("id", "chain")

    direct_handlers = {
        "export_attack_timeline": lambda: _export_chain_timeline(chain_id, rec),
        "review_chain_context": lambda: _review_chain_context(chain_id, rec),
        "capture_evidence_bundle": lambda: _capture_evidence_bundle(chain_id, rec, endpoint),
    }
    local_handlers = {
        "collect_logs": lambda: _collect_chain_logs(chain_id, rec),
        "preserve_samples": lambda: _preserve_chain_samples(chain_id, rec),
    }
    remote_handlers = {
        "collect_logs": lambda: _remote_collect_logs(chain_id, rec, endpoint),
        "preserve_samples": lambda: _remote_preserve_samples(chain_id, rec, endpoint),
    }

    if normalized in direct_handlers:
        return direct_handlers[normalized]()
    if endpoint["mode"] == "ssh" and normalized in remote_handlers:
        return remote_handlers[normalized]()
    if endpoint["mode"] == "local" and normalized in local_handlers:
        return local_handlers[normalized]()
    return None


def _execute_recovery_or_manual_action(
    action: str,
    rec: Dict[str, Any],
    endpoint: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    normalized = _normalize_action_name(action)

    if normalized == "restart_service":
        if endpoint["mode"] == "ssh":
            return _remote_restart_service(rec, endpoint)
        if endpoint["mode"] == "local":
            return _local_restart_service(rec)
        return {
            "ok": False,
            "result": f"restart_service target is unresolved: {endpoint.get('reason', '')}",
            "executor_mode": "unresolved",
            "endpoint": endpoint.get("display", "unknown"),
        }

    if normalized in {"restore_network", "recover_host_access"}:
        if endpoint["mode"] == "ssh":
            return _remote_restore_network(endpoint)
        if endpoint["mode"] == "local":
            return _local_restore_network()
        return {
            "ok": False,
            "result": f"restore_network target is unresolved: {endpoint.get('reason', '')}",
            "executor_mode": "unresolved",
            "endpoint": endpoint.get("display", "unknown"),
        }

    if normalized == "rollback_config":
        if endpoint["mode"] == "ssh":
            return _remote_rollback_config(rec, endpoint)
        if endpoint["mode"] == "local":
            return _local_rollback_config(rec)
        return {
            "ok": False,
            "result": f"rollback_config target is unresolved: {endpoint.get('reason', '')}",
            "executor_mode": "unresolved",
            "endpoint": endpoint.get("display", "unknown"),
        }

    if normalized in {
        "rotate_credentials",
        "review_privileged_sessions",
        "collect_memory_snapshot",
        "dump_memory",
    }:
        return {
            "ok": False,
            "result": f"{action} is recorded as a manual step; no automatic executor is mapped yet",
            "action_status": "planned",
        }

    if normalized == "remove_persistence":
        if endpoint["mode"] == "ssh":
            return _remote_remove_persistence(rec, endpoint)
        if endpoint["mode"] == "local":
            return _local_remove_persistence(rec)
        return {
            "ok": False,
            "result": f"remove_persistence target is unresolved: {endpoint.get('reason', '')}",
            "executor_mode": "unresolved",
            "endpoint": endpoint.get("display", "unknown"),
        }

    if normalized == "disable_account":
        if endpoint["mode"] != "local":
            return {
                "ok": False,
                "result": "disable_account is currently only supported for local targets",
                "action_status": "planned",
            }
        return _local_disable_account(rec)

    if normalized == "re_enable_account":
        if endpoint["mode"] != "local":
            return {
                "ok": False,
                "result": "re_enable_account is currently only supported for local targets",
                "action_status": "planned",
            }
        return _local_re_enable_account(rec)

    return None


def _write_action_result_to_index(rec: Dict[str, Any], action: str, execution: Dict[str, Any]) -> None:
    if not daily_index or not post_document:
        return

    chain = rec.get("attack_chain", {}) or {}
    targets = _chain_targets(rec)
    action_status = execution.get("action_status") or ("executed" if execution.get("ok") else "failed")
    doc = {
        "recorded_at": _utc_now(),
        "chain_id": chain.get("id"),
        "action": action,
        "status": action_status,
        "result": execution.get("result", ""),
        "target": execution.get("target"),
        "host_targets": targets["hosts"],
        "ip_targets": targets["src_ips"][:5] + targets["dst_ips"][:5],
        "file_targets": targets["files"][:5],
    }
    try:
        post_document(daily_index("ai-action-results"), doc)
    except Exception:
        return


def _execute_response_action_real(action: str, rec: Dict[str, Any], target_override: str = "") -> Dict[str, Any]:
    normalized = _normalize_action_name(action)
    endpoint = _resolve_chain_endpoint(rec)
    execution = (
        _execute_scripted_action(normalized, rec, endpoint, target_override)
        or _execute_forensics_action(normalized, rec, endpoint)
        or _execute_recovery_or_manual_action(normalized, rec, endpoint)
    )

    if execution is None:
        execution = {
            "ok": False,
            "result": f"no executor mapped for action: {action}",
        }

    guidance = _build_failed_action_guidance(normalized, rec, endpoint, execution)
    if guidance:
        execution = {
            **execution,
            "guidance": guidance,
        }

    _write_action_result_to_index(rec, action, execution)
    return execution


def _merge_records_with_state(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    with CHAIN_STATE_LOCK:
        state = _load_chain_state_unlocked()
        chains = state.get("chains", {})
    return [
        _merge_attack_chain_state(
            rec,
            deepcopy(chains.get(rec.get("attack_chain", {}).get("id"), {})),
        )
        for rec in records
    ]


def _chain_summary(rec: Dict[str, Any], *, include_agent_assets: bool = False) -> Dict[str, Any]:
    chain = rec.get("attack_chain", {})
    impact = chain.get("impact_scope", {})
    response_plan = chain.get("response_plan", {})
    mitre = chain.get("mitre", {})
    workflow = chain.get("workflow", {}) or {}
    approval = workflow.get("approval", {}) or {}
    action_summary = workflow.get("action_summary", {}) or {}
    last_action = workflow.get("last_action") or {}
    ai_signals = _chain_ai_signals(rec)

    base_severity = _normalize_severity(chain.get("severity"), fallback="low")
    base_stage = str(chain.get("current_stage") or "Unknown")
    base_urgency = str(response_plan.get("urgency") or "medium")
    base_response_summary = str(response_plan.get("summary") or "")

    ai_available = bool(ai_signals.get("available"))
    ai_fusion_eligible = bool(AI_PRIORITY_FUSION and ai_signals.get("fusion_eligible"))
    ai_severity = _normalize_severity(ai_signals.get("severity"), fallback="unknown")
    ai_classification = str(ai_signals.get("classification") or "").strip()
    ai_response_category = str(ai_signals.get("response_category") or "").strip()
    ai_summary = str(ai_signals.get("summary") or "").strip()
    agent_assets: List[Dict[str, Any]] = []
    asset_analysis: Dict[str, Any] = {}
    if include_agent_assets:
        agent_assets = _chain_agent_assets(rec)
        asset_analysis = _analyze_chain_agent_assets(agent_assets)

    severity = base_severity
    current_stage = base_stage
    response_urgency = base_urgency
    response_summary = base_response_summary
    action_plan = _build_fused_action_plan(
        response_plan,
        ai_signals,
        asset_analysis if include_agent_assets else {},
        include_ai_actions=False,
    )
    recommended_actions = _render_actions_for_display(
        action_plan.get("automated", []) + action_plan.get("recovery", []),
        script_only=True,
        limit=10,
    )
    fusion_mode = "disabled"

    if AI_PRIORITY_FUSION:
        fusion_mode = "no_ai"
        if ai_available and not ai_fusion_eligible:
            fusion_mode = "ai_available_but_not_eligible"
        if ai_fusion_eligible:
            fusion_mode = "ai_priority_max"
            severity = _severity_max(base_severity, ai_severity)
            current_stage = _stage_from_ai(ai_classification, ai_response_category, base_stage)
            response_urgency = _urgency_from_severity(severity, fallback=base_urgency)
            if ai_summary:
                response_summary = ai_summary
            action_plan = _build_fused_action_plan(
                response_plan,
                ai_signals,
                asset_analysis if include_agent_assets else {},
                include_ai_actions=True,
            )
            recommended_actions = _render_actions_for_display(
                action_plan.get("automated", []) + action_plan.get("recovery", []),
                script_only=True,
                limit=10,
            )
        else:
            action_plan = _build_fused_action_plan(
                response_plan,
                ai_signals,
                asset_analysis if include_agent_assets else {},
                include_ai_actions=False,
            )
            recommended_actions = _render_actions_for_display(
                action_plan.get("automated", []) + action_plan.get("recovery", []),
                script_only=True,
                limit=10,
            )

    if not recommended_actions:
        recommended_actions = _render_actions_for_display(
            action_plan.get("automated", []) + action_plan.get("recovery", []) + action_plan.get("forensics", []),
            script_only=False,
            limit=10,
        )

    highlights = list(asset_analysis.get("highlights") or []) if include_agent_assets else []
    if include_agent_assets and highlights:
        context_text = "; ".join(highlights[:2])
        if context_text and context_text not in response_summary:
            response_summary = (
                f"{response_summary} | Asset context: {context_text}"
                if response_summary
                else f"Asset context: {context_text}"
            )

    return {
        "id": chain.get("id"),
        "status": chain.get("status", "open"),
        "severity": severity,
        "confidence": chain.get("confidence", 0),
        "timestamp": rec.get("timestamp"),
        "first_seen": chain.get("first_seen"),
        "last_seen": chain.get("last_seen"),
        "event_count": chain.get("event_count", 0),
        "max_level": chain.get("max_level", 0),
        "description_summary": chain.get("description_summary", ""),
        "attack_stage_path": chain.get("attack_stage_path", []),
        "primary_stage_path": chain.get("primary_stage_path", []),
        "current_stage": current_stage,
        "involved_agents": chain.get("involved_agents", []),
        "agent_ids": chain.get("agent_ids", []),
        "agent_assets": agent_assets,
        "asset_analysis": asset_analysis if include_agent_assets else {},
        "attacker_ips": chain.get("attacker_ips", []),
        "target_users": chain.get("target_users", []),
        "case_labels": chain.get("case_labels", []),
        "mitre_tactics": mitre.get("tactics", []),
        "mitre_technique_ids": mitre.get("technique_ids", []),
        "mitre_coverage": mitre.get("coverage", 0),
        "host_count": impact.get("host_count", 0),
        "affected_user_count": impact.get("affected_user_count", 0),
        "risk_score": impact.get("risk_score", 0),
        "playbook": response_plan.get("playbook", ""),
        "approval_required": response_plan.get("approval_required", False),
        "approval_state": approval.get(
            "state",
            "pending" if response_plan.get("approval_required", False) else "not_required",
        ),
        "response_urgency": response_urgency,
        "recommended_actions": recommended_actions,
        "response_summary": response_summary,
        "action_summary": action_summary,
        "last_action": last_action,
        "fusion_mode": fusion_mode,
        "base_severity": base_severity,
        "base_current_stage": base_stage,
        "ai_available": ai_available,
        "ai_fusion_eligible": ai_fusion_eligible,
        "ai_time_gap_minutes": ai_signals.get("time_gap_minutes"),
        "ai_stale": ai_signals.get("stale", False),
        "ai_classification": ai_classification,
        "ai_response_category": ai_response_category,
        "ai_timestamp": ai_signals.get("timestamp", ""),
    }


def _timeline_overview(timeline: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "event_count": len(timeline),
        "agents": _known_values([event.get("agent_name") for event in timeline], limit=10),
        "users": _known_values([event.get("user") for event in timeline], limit=10),
        "src_ips": _known_values([event.get("src_ip") for event in timeline], limit=10),
        "dst_ips": _known_values([event.get("dst_ip") for event in timeline], limit=10),
        "processes": _known_values([event.get("process") for event in timeline], limit=10),
        "files": _known_values([event.get("file_path") for event in timeline], limit=10),
    }


def _timeline_event_detail(event: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "timestamp": event.get("timestamp"),
        "agent": {
            "id": event.get("agent_id"),
            "name": event.get("agent_name"),
        },
        "network": {
            "src_ip": event.get("src_ip"),
            "dst_ip": event.get("dst_ip"),
        },
        "subject": {
            "user": event.get("user"),
            "command": event.get("command"),
            "process": event.get("process"),
            "file_path": event.get("file_path"),
            "event_action": event.get("event_action"),
        },
        "rule": {
            "id": event.get("rule_id"),
            "level": event.get("rule_level"),
            "description": event.get("rule_description"),
            "decoder": event.get("decoder"),
            "location": event.get("location"),
        },
        "stage": {
            "primary": event.get("attack_stage", "Unknown"),
            "candidates": event.get("attack_stage_candidates", []),
            "confidence": event.get("stage_confidence", 0),
            "reason": event.get("stage_reason", ""),
            "score_map": event.get("stage_score_map", {}),
            "reasons": event.get("stage_reasons", {}),
        },
        "mitre": {
            "tactics": event.get("mitre_tactics", []),
            "techniques": event.get("mitre_techniques", []),
            "technique_ids": event.get("mitre_technique_ids", []),
            "reason": event.get("mitre_reason", ""),
        },
    }


def _derive_stage_agent_view(
    timeline: List[Dict[str, Any]],
) -> Dict[str, List[Dict[str, Any]]]:
    if not timeline:
        return {"stage_agent_map": [], "stage_transitions": []}

    stage_agent_counter: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    stage_transitions: List[Dict[str, Any]] = []
    last_stage = ""

    for event in timeline:
        stage = str(event.get("attack_stage") or "Unknown")
        agent_id = str(event.get("agent_id") or "").strip()
        agent_name = str(event.get("agent_name") or "").strip()
        timestamp = event.get("timestamp")
        reason = event.get("stage_reason") or ""

        key = (stage, agent_id, agent_name)
        current = stage_agent_counter.get(key)
        if not current:
            current = {
                "stage": stage,
                "agent_id": agent_id,
                "agent_name": agent_name,
                "event_count": 0,
                "last_seen": timestamp,
            }
            stage_agent_counter[key] = current
        current["event_count"] = int(current.get("event_count", 0)) + 1
        if timestamp:
            current["last_seen"] = timestamp

        if stage != last_stage:
            stage_transitions.append(
                {
                    "stage": stage,
                    "timestamp": timestamp,
                    "reason": reason,
                    "agent": {
                        "id": agent_id,
                        "name": agent_name,
                    },
                }
            )
            last_stage = stage

    stage_agent_map = sorted(
        stage_agent_counter.values(),
        key=lambda item: (
            -int(item.get("event_count", 0)),
            str(item.get("stage", "")),
            str(item.get("agent_id", "")),
            str(item.get("agent_name", "")),
        ),
    )
    return {
        "stage_agent_map": stage_agent_map,
        "stage_transitions": stage_transitions,
    }


def _chain_detail(rec: Dict[str, Any], *, timeline_offset: int = 0, timeline_limit: int = 200) -> Dict[str, Any]:
    chain = rec.get("attack_chain", {})
    impact = chain.get("impact_scope", {})
    response_plan = chain.get("response_plan", {})
    timeline = chain.get("timeline") or []
    paged_timeline = timeline[timeline_offset : timeline_offset + timeline_limit]
    mitre = chain.get("mitre", {})
    workflow = chain.get("workflow", {}) or {}
    stage_agent_view = _derive_stage_agent_view(timeline)
    stage_transitions = stage_agent_view.get("stage_transitions", []) or chain.get("stage_transitions", [])
    ai_signals = _chain_ai_signals(rec)
    resolved_targets = _chain_targets(rec)
    summary = _chain_summary(rec, include_agent_assets=True)
    agent_assets = _chain_agent_assets(rec)
    include_ai_actions = bool(AI_PRIORITY_FUSION and ai_signals.get("fusion_eligible"))
    detail_asset_analysis = summary.get("asset_analysis", {})
    if not isinstance(detail_asset_analysis, dict):
        detail_asset_analysis = {}
    action_plan = _build_fused_action_plan(
        response_plan,
        ai_signals,
        detail_asset_analysis,
        include_ai_actions=include_ai_actions,
    )
    automated_actions = _render_actions_for_display(
        action_plan.get("automated", []),
        script_only=True,
        limit=20,
    )
    recovery_actions = _render_actions_for_display(
        action_plan.get("recovery", []),
        script_only=True,
        limit=20,
    )
    if not automated_actions:
        automated_actions = _render_actions_for_display(
            action_plan.get("automated", []),
            script_only=False,
            limit=20,
        )
    if not recovery_actions:
        recovery_actions = _render_actions_for_display(
            action_plan.get("recovery", []),
            script_only=False,
            limit=20,
        )
    forensics_actions = _render_actions_for_display(
        action_plan.get("forensics", []),
        script_only=False,
        limit=20,
    )
    manual_actions = _render_actions_for_display(
        action_plan.get("manual", []),
        script_only=False,
        limit=20,
    )

    return {
        "id": chain.get("id"),
        "timestamp": rec.get("timestamp"),
        "summary": {
            **summary,
            "duration_sec": chain.get("duration_sec", 0),
        },
        "stages": {
            "attack_stage_path": chain.get("attack_stage_path", []),
            "primary_stage_path": chain.get("primary_stage_path", []),
            "current_stage": summary.get("current_stage", chain.get("current_stage", "Unknown")),
            "stage_hits": chain.get("stage_hits", {}),
            "stage_evidence_hits": chain.get("stage_evidence_hits", {}),
            "stage_transitions": stage_transitions,
            "stage_agent_map": stage_agent_view.get("stage_agent_map", []),
        },
        "scope": {
            "involved_agents": chain.get("involved_agents", []),
            "agent_ids": chain.get("agent_ids", []),
            "agent_assets": agent_assets,
            "asset_analysis": summary.get("asset_analysis", {}),
            "attacker_ips": chain.get("attacker_ips", []),
            "target_users": chain.get("target_users", []),
            "commands_executed": chain.get("commands_executed", []),
            "processes": chain.get("processes", []),
            "files": chain.get("files", []),
            "impact_scope": impact,
        },
        "mitre": {
            "tactics": mitre.get("tactics", []),
            "techniques": mitre.get("techniques", []),
            "technique_ids": mitre.get("technique_ids", []),
            "top_techniques": mitre.get("top_techniques", []),
            "mapped_event_count": mitre.get("mapped_event_count", 0),
            "coverage": mitre.get("coverage", 0),
        },
        "response": {
            "playbook": response_plan.get("playbook", ""),
            "urgency": summary.get("response_urgency", response_plan.get("urgency", "medium")),
            "approval_required": response_plan.get("approval_required", False),
            "approval_state": response_plan.get("approval_state", "not_required"),
            "automated_actions": automated_actions,
            "manual_actions": manual_actions,
            "forensics_actions": forensics_actions,
            "recovery_actions": recovery_actions,
            "response_targets": response_plan.get("response_targets", {}),
            "tags": response_plan.get("tags", []),
            "summary": summary.get("response_summary", response_plan.get("summary", "")),
            "rationale": response_plan.get("rationale", []),
            "action_summary": response_plan.get("action_summary", {}),
            "last_action": response_plan.get("last_action"),
            "resolved_targets": {
                "hosts": resolved_targets.get("hosts", []),
                "src_ips": resolved_targets.get("src_ips", []),
                "dst_ips": resolved_targets.get("dst_ips", []),
                "files": resolved_targets.get("files", []),
                "processes": resolved_targets.get("processes", []),
                "users": resolved_targets.get("users", []),
                "commands": resolved_targets.get("commands", []),
            },
        },
        "ai_assessment": {
            "available": ai_signals.get("available", False),
            "source": ai_signals.get("source", "ai-runner-latest"),
            "matched_count": ai_signals.get("matched_count", 0),
            "matched_agent_ids": ai_signals.get("matched_agent_ids", []),
            "matched_agent_names": ai_signals.get("matched_agent_names", []),
            "severity": ai_signals.get("severity", ""),
            "classification": ai_signals.get("classification", ""),
            "response_category": ai_signals.get("response_category", ""),
            "timestamp": ai_signals.get("timestamp", ""),
            "summary": ai_signals.get("summary", ""),
            "recommended_actions": ai_signals.get("recommended_actions", []),
            "fusion_eligible": ai_signals.get("fusion_eligible", False),
            "stale": ai_signals.get("stale", False),
            "time_gap_minutes": ai_signals.get("time_gap_minutes"),
            "link_window_minutes": ai_signals.get("link_window_minutes", AI_CHAIN_LINK_MAX_GAP_MINUTES),
            "resolved_targets": {
                "src_ips": ai_signals.get("src_ips", []),
                "dst_ips": ai_signals.get("dst_ips", []),
                "files": ai_signals.get("file_paths", []),
                "users": ai_signals.get("users", []),
                "commands": ai_signals.get("commands", []),
            },
        },
        "profile": chain.get("attacker_profile", {}),
        "workflow": workflow,
        "timeline": {
            "total": len(timeline),
            "offset": timeline_offset,
            "limit": timeline_limit,
            "has_more": timeline_offset + len(paged_timeline) < len(timeline),
            "overview": _timeline_overview(timeline),
            "items": [_timeline_event_detail(event) for event in paged_timeline],
        },
    }


@app.get("/attack-chains")
def list_attack_chains(limit: int = Query(50, ge=1, le=500)):
    records = _merge_records_with_state(_read_attack_chains(limit=limit))

    return {
        "total": len(records),
        "items": [_chain_summary(r) for r in records]
    }


@app.get("/attack-chain-center")
def attack_chain_center():
    if not UI_PAGE_PATH.exists():
        raise HTTPException(status_code=404, detail="attack chain ui not found")
    return FileResponse(UI_PAGE_PATH)


@app.get("/evaluation-results")
def list_evaluation_result_items(limit: int = Query(100, ge=1, le=1000)):
    items = scan_evaluation_results(
        chain_log=Path(CHAIN_LOG_PATH),
        limit=limit,
    )
    return {
        "total": len(items),
        "items": items,
    }


@app.post("/evaluation-results/inject")
def inject_evaluation_result(payload: EvaluationInjectPayload):
    if not payload.summary_path and not payload.results_dir:
        raise HTTPException(
            status_code=400,
            detail="summary_path or results_dir is required",
        )

    try:
        return inject_evaluation_summary(
            summary_path=payload.summary_path,
            results_dir=payload.results_dir,
            chain_log=Path(CHAIN_LOG_PATH),
            chain_wazuh_log=CHAIN_WAZUH_LOG_PATH,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/attack-chains/{chain_id}")
def get_attack_chain(chain_id: str):
    rec = _find_attack_chain_record(chain_id)
    return _merge_attack_chain_state(rec, _read_chain_overlay(chain_id))


@app.get("/attack-chains/{chain_id}/detail")
def get_attack_chain_detail(
    chain_id: str,
    timeline_offset: int = Query(0, ge=0),
    timeline_limit: int = Query(200, ge=1, le=2000),
):
    rec = _merge_attack_chain_state(
        _find_attack_chain_record(chain_id),
        _read_chain_overlay(chain_id),
    )
    return _chain_detail(
        rec,
        timeline_offset=timeline_offset,
        timeline_limit=timeline_limit,
    )


@app.get("/attack-chains/{chain_id}/timeline")
def get_attack_chain_timeline(
    chain_id: str,
    offset: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=2000),
):
    rec = _merge_attack_chain_state(
        _find_attack_chain_record(chain_id),
        _read_chain_overlay(chain_id),
    )
    chain = rec.get("attack_chain", {})
    timeline = chain.get("timeline") or []
    page = timeline[offset : offset + limit]
    return {
        "id": chain.get("id"),
        "total": len(timeline),
        "offset": offset,
        "limit": limit,
        "has_more": offset + len(page) < len(timeline),
        "items": [_timeline_event_detail(event) for event in page],
    }


@app.get("/attack-chains/{chain_id}/execution-target")
def get_attack_chain_execution_target(chain_id: str):
    rec = _find_attack_chain_record(chain_id)
    endpoint = _resolve_chain_endpoint(rec)
    ssh = _runner_ssh_config()
    return {
        "chain_id": chain_id,
        "endpoint": endpoint,
        "ssh_configured": bool(ssh.get("user") and ssh.get("key")),
        "ssh_key_exists": bool(ssh.get("key") and Path(ssh["key"]).exists()),
    }


@app.post("/attack-chains/{chain_id}/status")
def update_attack_chain_status(chain_id: str, payload: StatusUpdatePayload):
    rec = _find_attack_chain_record(chain_id)
    operator = _normalize_operator(payload.operator)
    next_status = _normalize_chain_status(payload.status)
    comment = str(payload.comment or "").strip()
    base_status = _merge_attack_chain_state(rec, _read_chain_overlay(chain_id)).get(
        "attack_chain", {}
    ).get("status", "open")

    def updater(overlay: Dict[str, Any]) -> Dict[str, Any]:
        _append_status_history(
            overlay,
            from_status=base_status,
            to_status=next_status,
            operator=operator,
            comment=comment,
            source="manual_status_update",
        )
        return overlay

    _upsert_chain_overlay(chain_id, updater)
    return _workflow_response(chain_id, rec, f"chain status updated to {next_status}")


@app.post("/attack-chains/{chain_id}/approve")
def approve_attack_chain(chain_id: str, payload: ApprovalPayload):
    rec = _find_attack_chain_record(chain_id)
    operator = _normalize_operator(payload.operator)
    comment = str(payload.comment or "").strip()
    base = _merge_attack_chain_state(rec, _read_chain_overlay(chain_id))
    current_status = base.get("attack_chain", {}).get("status", "open")
    requires_approval = bool(
        (base.get("attack_chain", {}).get("response_plan") or {}).get(
            "approval_required",
            False,
        )
    )

    def updater(overlay: Dict[str, Any]) -> Dict[str, Any]:
        approval = overlay.setdefault("approval", {})
        approval["required"] = requires_approval
        approval["state"] = "approved" if payload.approved else "rejected"
        approval["approved"] = bool(payload.approved)
        approval["approved_by"] = operator
        approval["approved_at"] = _utc_now() if payload.approved else None
        approval["comment"] = comment
        approval.setdefault("requested_at", _utc_now())
        approval["last_decision_at"] = _utc_now()

        approval_history = overlay.setdefault("approval_history", [])
        approval_history.insert(
            0,
            {
                "timestamp": _utc_now(),
                "operator": operator,
                "approved": bool(payload.approved),
                "state": approval["state"],
                "comment": comment,
            },
        )

        if payload.approved:
            promoted = False
            current_effective_status = current_status
            for action in overlay.get("actions", []) or []:
                if action.get("status") != "pending_approval":
                    continue
                execution = _execute_response_action_real(
                    action.get("name", ""),
                    rec,
                    str(action.get("target") or "").strip(),
                )
                action["status"] = execution.get("action_status") or (
                    "executed" if execution.get("ok") else "failed"
                )
                action["result"] = execution.get("result", "")
                action["executed_at"] = _utc_now()
                action["target"] = execution.get("target") or action.get("target", "")
                action["detail"] = execution
                if action["status"] == "executed":
                    promoted = True
                    target_status = _status_from_action(
                        action.get("name", ""),
                        action.get("mode", "manual"),
                    )
                    _apply_execution_status(
                        overlay,
                        current_status=current_effective_status,
                        target_status=target_status,
                        operator=operator,
                        comment=comment,
                        source="approval_execution",
                        action=action.get("name", ""),
                    )
                    current_effective_status = overlay.get("status", current_effective_status)

            if not promoted and current_status == "pending_approval":
                _append_status_history(
                    overlay,
                    from_status=current_status,
                    to_status="investigating",
                    operator=operator,
                    comment=comment,
                    source="approval_review",
                )
        else:
            for action in overlay.get("actions", []) or []:
                if action.get("status") == "pending_approval":
                    action["status"] = "rejected"
                    action["result"] = "execution rejected by operator"
                    action["executed_at"] = _utc_now()
            if current_status == "pending_approval":
                _append_status_history(
                    overlay,
                    from_status=current_status,
                    to_status="investigating",
                    operator=operator,
                    comment=comment or "approval rejected",
                    source="approval_review",
                )

        return overlay

    _upsert_chain_overlay(chain_id, updater)
    decision = "approved" if payload.approved else "rejected"
    return _workflow_response(chain_id, rec, f"approval {decision}")


@app.post("/attack-chains/{chain_id}/response-actions")
def execute_attack_chain_action(chain_id: str, payload: ResponseActionPayload):
    rec = _find_attack_chain_record(chain_id)
    base = _merge_attack_chain_state(rec, _read_chain_overlay(chain_id))
    operator = _normalize_operator(payload.operator)
    action = str(payload.action or "").strip()
    if not action:
        raise HTTPException(status_code=400, detail="action is required")
    mode = _normalize_label(payload.mode or "manual") or "manual"
    comment = str(payload.comment or "").strip()
    execute = bool(payload.execute if payload.execute is not None else True)
    requested_target = str(payload.target or "").strip()

    response_plan = (base.get("attack_chain", {}) or {}).get("response_plan", {}) or {}
    workflow = (base.get("attack_chain", {}) or {}).get("workflow", {}) or {}
    requires_approval = bool(response_plan.get("approval_required", False))
    approval_state = ((workflow.get("approval") or {}).get("state")) or (
        "pending" if requires_approval else "not_required"
    )
    current_status = base.get("attack_chain", {}).get("status", "open")

    def updater(overlay: Dict[str, Any]) -> Dict[str, Any]:
        nonlocal approval_state
        action_status = "planned"
        result = "response action recorded"
        action_target = requested_target
        execution_detail: Dict[str, Any] = {}

        approval = overlay.setdefault("approval", {})
        if requires_approval:
            approval.setdefault("required", True)
            approval.setdefault("requested_at", _utc_now())

        if execute:
            if requires_approval and approval_state != "approved":
                approval["state"] = "pending"
                approval["approved"] = False
                approval["approved_by"] = None
                approval["approved_at"] = None
                action_status = "pending_approval"
                result = "awaiting human approval before execution"
                if current_status != "pending_approval":
                    _append_status_history(
                        overlay,
                        from_status=current_status,
                        to_status="pending_approval",
                        operator=operator,
                        comment=comment or f"queued {action} for approval",
                        source="response_action_queue",
                        action=action,
                    )
            else:
                execution_detail = _execute_response_action_real(action, rec, requested_target)
                action_status = execution_detail.get("action_status") or (
                    "executed" if execution_detail.get("ok") else "failed"
                )
                result = execution_detail.get("result", "response action finished")
                action_target = execution_detail.get("target") or action_target
                if action_status == "executed":
                    target_status = _status_from_action(action, mode)
                    _apply_execution_status(
                        overlay,
                        current_status=current_status,
                        target_status=target_status,
                        operator=operator,
                        comment=comment,
                        source="response_action_execution",
                        action=action,
                    )
        else:
            action_status = "planned"
            result = "response action added to plan"

        record = _build_action_record(
            action=action,
            mode=mode,
            operator=operator,
            status=action_status,
            comment=comment,
            result=result,
            approval_required=requires_approval,
            target=action_target,
            detail=execution_detail,
        )
        overlay.setdefault("actions", []).insert(0, record)
        return overlay

    _upsert_chain_overlay(chain_id, updater)
    return _workflow_response(chain_id, rec, f"response action recorded: {action}")


@app.post("/ai/analyze", response_model=AiAssessment)
def analyze(payload: InputPayload):

    system_msg = (
        "You are a security analyst for Wazuh-style host, web, mail, auditd, and Suricata logs. "
        "Return ONLY valid JSON with keys: severity, classification, response_category, summary, recommended_actions. "
        "Use the most specific classification from this list: "
        "network_scans, service_scans, dirb, wpscan, webshell, cracking, reverse_shell, privilege_escalation, "
        "service_stop, dnsteal, malware, command_execution, credential_access, collection, discovery, benign, unknown. "
        "Then set response_category from this list: "
        "WebShell, Data_Exfiltration, Credential_Access, Collection, Discovery, Benign, Unknown, "
        "BruteForce, Malware, Command_Execution, Privilege_Escalation, System_Configuration, Suspicious_Exec. "
        "Classification guidance: "
        "network_scans = broad host discovery, port probing, IDS recon with no clear service fingerprinting; "
        "service_scans = service enumeration or banner/version probing; "
        "dirb = generic web directory/file brute forcing; "
        "wpscan = WordPress-focused scanning, especially WPScan user-agent or wp-content/wp-admin enumeration; "
        "webshell = webshell upload, placement, execution, suspicious php/asp/jsp command handling; "
        "cracking = repeated authentication failures, password guessing, credential brute force; "
        "reverse_shell = callback shell, interactive remote shell, outbound shell channel after compromise; "
        "privilege_escalation = sudo abuse, UAC bypass, token abuse, setuid abuse, service-based escalation; "
        "service_stop = intentional stopping/disabling of security or critical services; "
        "dnsteal = DNS-based data theft or clear exfiltration; "
        "command_execution = explicit shell/cmd/powershell/bash execution not better covered above; "
        "malware = malicious binary/script behavior not better covered above. "
        "Prefer benign only for clearly normal activity. Prefer unknown when evidence is suspicious but inconclusive."
    )

    classification_allowlist = {
        "network_scans",
        "service_scans",
        "dirb",
        "wpscan",
        "webshell",
        "cracking",
        "reverse_shell",
        "privilege_escalation",
        "service_stop",
        "dnsteal",
        "malware",
        "command_execution",
        "credential_access",
        "collection",
        "discovery",
        "benign",
        "unknown",
    }

    def _request_model(messages: List[Dict[str, str]], *, force_json: bool = False):
        request_kwargs = {
            "model": "glm-4.6",
            "messages": messages,
            "temperature": 0.1,
        }
        if force_json:
            try:
                return client.chat.completions.create(
                    **request_kwargs,
                    response_format={"type": "json_object"},
                )
            except Exception:
                # Some model versions may reject response_format. Fall back to
                # plain completion and continue with JSON repair logic below.
                pass
        return client.chat.completions.create(**request_kwargs)

    def _parse_model_json(raw_content: str) -> Optional[Dict[str, Any]]:
        content = _extract_json_text(raw_content or "")
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return None
        if not isinstance(data, dict):
            return None
        return data

    prompt_payload = json.dumps(payload.dict(), ensure_ascii=False)
    initial_messages = [
        {"role": "system", "content": system_msg},
        {"role": "user", "content": prompt_payload},
    ]

    try:
        first_resp = _request_model(initial_messages, force_json=True)
    except Exception as e:
        raise HTTPException(
            status_code=503,
            detail=f"upstream model request failed: {type(e).__name__}: {e}",
        ) from e

    raw_first_content = first_resp.choices[0].message.content or ""
    data = _parse_model_json(raw_first_content)

    if data is None:
        repair_messages = [
            {
                "role": "system",
                "content": (
                    "Convert the following security analysis text into strict JSON only. "
                    "Return a single JSON object with keys: "
                    "severity, classification, response_category, summary, recommended_actions."
                ),
            },
            {
                "role": "user",
                "content": (
                    "analysis_text:\n"
                    + str(raw_first_content)[:6000]
                    + "\n\noutput_rules:\n"
                    + "- classification must be one of: "
                    + ", ".join(sorted(classification_allowlist))
                    + "\n- recommended_actions must be a JSON array of strings."
                ),
            },
        ]
        try:
            second_resp = _request_model(repair_messages, force_json=True)
        except Exception as e:
            raise HTTPException(
                status_code=503,
                detail=f"upstream model retry failed: {type(e).__name__}: {e}",
            ) from e
        raw_second_content = second_resp.choices[0].message.content or ""
        data = _parse_model_json(raw_second_content)
        if data is None:
            raise HTTPException(
                status_code=502,
                detail=f"model returned invalid json: {_extract_json_text(raw_first_content)[:300]}",
            )

    ra = data.get("recommended_actions", [])
    if isinstance(ra, str):
        ra = [ra]
    elif not isinstance(ra, list):
        ra = [str(ra)]
    ra = [str(item).strip() for item in ra if str(item).strip()]

    classification = _normalize_label(str(data.get("classification", "unknown") or "unknown")) or "unknown"
    if classification not in classification_allowlist:
        classification = "unknown"
    response_category = _derive_response_category(
        classification=classification,
        response_category=str(data.get("response_category", "") or ""),
    )
    raw_severity = str(data.get("severity", "Unknown") or "Unknown").strip() or "Unknown"
    lowered_severity = raw_severity.lower()
    if lowered_severity.isdigit():
        numeric = int(lowered_severity)
        if numeric >= 9:
            severity = "Critical"
        elif numeric >= 7:
            severity = "High"
        elif numeric >= 4:
            severity = "Medium"
        else:
            severity = "Low"
    elif lowered_severity in {"critical", "high", "medium", "low"}:
        severity = lowered_severity.capitalize()
    elif lowered_severity in {"info", "informational"}:
        severity = "Low"
    else:
        severity = "Unknown"
    summary = str(data.get("summary", "") or "").strip()
    if not summary:
        summary = _extract_json_text(raw_first_content)[:500] or "No summary provided by model."
    if not ra:
        ra = ["Review chain context and collect key host logs before containment."]

    return AiAssessment(
        severity=severity,
        classification=classification,
        response_category=response_category,
        summary=summary,
        recommended_actions=ra,
    )
