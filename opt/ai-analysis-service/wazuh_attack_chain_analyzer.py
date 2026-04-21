import json
import os
import time
import ssl
import urllib.request
import base64
import ipaddress
import re
from typing import Any, Dict, List, Optional

import pandas as pd

# ==========================================
# Config
# ==========================================
LOG_PATH = r"/var/ossec/logs/alerts/alerts.json"
ARCHIVE_PATH = r"/var/ossec/logs/archives/archives.json"
OUTPUT_JSON = os.getenv(
    "AI_CHAIN_LOG_PATH",
    r"/opt/ai-analysis-service/ai_attack_chains.log",
)
OUTPUT_JSON_WAZUH = os.getenv(
    "AI_CHAIN_WAZUH_LOG_PATH",
    r"/opt/ai-analysis-service/ai_attack_chains_wazuh.log",
)
CONFIG_FILE = r"/etc/ai-runner.conf"
INDEX_PREFIX = "ai-attack-chains"
WRITE_TO_INDEXER = True
MAX_WAZUH_LINE = 60000
DEFAULT_TIMELINE_CHUNK = 20
TIME_WINDOW = 30  # minutes
SEED_LEVEL = 3    # seed if rule_level > SEED_LEVEL
MAX_CHAIN_SPAN_MINUTES = 20
ANCHOR_WINDOW_MINUTES = 8
LOW_SIGNAL_JOIN_WINDOW_MINUTES = 1
BACKGROUND_JOIN_WINDOW_MINUTES = 2
SEED_BREAK_WINDOW_MINUTES = 3
STAGE_REGRESSION_BREAK = 4
MAX_EVENTS_PER_CHAIN = 400

UNKNOWN = "unknown"
STAGE_UNKNOWN = "Unknown"
INTERNAL_IP_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
]
STAGE_ORDER = [
    "Reconnaissance",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Exfiltration",
    "Impact",
]
STAGE_ORDER_INDEX = {stage: idx for idx, stage in enumerate(STAGE_ORDER)}
GENERIC_NETWORK_DESCRIPTIONS = {
    "suricata dns event",
    "suricata http event",
    "suricata flow event",
}
SUSPICIOUS_NETWORK_MARKERS = (
    "dnsteal",
    "dns tunnel",
    "exfil",
    "data theft",
    "webshell",
    "exploit",
    "reverse_shell",
    "command execution",
    "malware",
    "brute force",
    "upload to",
    "http post",
)
COMMAND_HINT_TOKENS = (
    "/",
    "\\",
    ".exe",
    "powershell",
    "cmd.exe",
    "bash",
    "sh ",
    "python",
    "curl",
    "wget",
    "sudo",
    "ssh",
    "scp",
    "tar",
    "find",
    "cat ",
    "systemctl",
    "chmod",
    "chown",
    "nc ",
)
COMMAND_FROM_LOG_PATTERNS = (
    re.compile(r"\bCOMMAND=([^\r\n]+)", re.IGNORECASE),
    re.compile(r"\bCommandLine\s*[:=]\s*(\".*?\"|'.*?'|[^\r\n]+)", re.IGNORECASE),
    re.compile(r"\bcmd(?:line)?\s*[:=]\s*(\".*?\"|'.*?'|[^\r\n]+)", re.IGNORECASE),
    re.compile(r"\bprocess(?:\s+command\s+line)?\s*[:=]\s*(\".*?\"|'.*?'|[^\r\n]+)", re.IGNORECASE),
)


def severity_from_level(rule_level: int) -> str:
    if rule_level >= 12:
        return "critical"
    if rule_level >= 8:
        return "high"
    if rule_level >= 5:
        return "medium"
    return "low"


def event_text_blob(record: Dict[str, Any]) -> str:
    parts: List[str] = []
    for key in (
        "rule_description",
        "command",
        "process",
        "file_path",
        "event_action",
        "decoder",
        "location",
    ):
        value = record.get(key)
        if value and value != UNKNOWN:
            parts.append(str(value))
    for group in record.get("rule_groups") or []:
        parts.append(str(group))
    return " ".join(parts).lower()


def ordered_stage_list(stages: List[str]) -> List[str]:
    seen = set()
    ordered: List[str] = []
    for stage in sorted(
        [stage for stage in stages if stage and stage != STAGE_UNKNOWN],
        key=lambda item: STAGE_ORDER_INDEX.get(item, len(STAGE_ORDER)),
    ):
        if stage in seen:
            continue
        seen.add(stage)
        ordered.append(stage)
    return ordered


def stage_reason_for_event(event: Dict[str, Any], stage: str) -> str:
    stage_reasons = event.get("stage_reasons") or {}
    if isinstance(stage_reasons, dict):
        reasons = stage_reasons.get(stage) or []
        if isinstance(reasons, list) and reasons:
            return ", ".join(str(item) for item in reasons[:2])
        if reasons:
            return str(reasons)
    if stage == event.get("attack_stage"):
        return str(event.get("stage_reason") or "")
    return ""


def infer_attack_stage(record: Dict[str, Any]) -> Dict[str, Any]:
    text = event_text_blob(record)
    groups = {str(g).lower() for g in (record.get("rule_groups") or [])}
    file_path = str(record.get("file_path") or "").lower()
    event_action = str(record.get("event_action") or "").lower()
    dst_ip = str(record.get("dst_ip") or "")

    stage_scores: Dict[str, float] = {}
    stage_reasons: Dict[str, List[str]] = {}

    def matched_all(*patterns: str) -> List[str]:
        return [pattern for pattern in patterns if pattern in text]

    def add_stage_score(stage: str, score: float, reason: str) -> None:
        if not reason:
            return
        stage_scores[stage] = stage_scores.get(stage, 0.0) + score
        reasons = stage_reasons.setdefault(stage, [])
        if reason not in reasons:
            reasons.append(reason)

    for reason in matched_all("nmap", "masscan", "network scan", "service scan", "port scan"):
        add_stage_score("Reconnaissance", 2.1, reason)
    for reason in matched_all("dirb", "wpscan"):
        add_stage_score("Reconnaissance", 1.9, reason)
    if {"recon", "scan"} & groups:
        add_stage_score("Reconnaissance", 1.4, "rule_groups")

    for reason in matched_all("webshell", "exploit", "sql injection", "remote code execution", "rce"):
        add_stage_score("Initial Access", 2.0, reason)
    for reason in matched_all("upload",):
        add_stage_score("Initial Access", 1.4, reason)
    if "web" in groups:
        add_stage_score("Initial Access", 1.3, "web activity")

    web_roots = ("/var/www", "/srv/www", "htdocs", "/wwwroot", "\\inetpub\\wwwroot")
    web_exts = (".php", ".jsp", ".jspx", ".asp", ".aspx", ".war", ".cgi", ".pl")
    if any(root in file_path for root in web_roots) and file_path.endswith(web_exts):
        if "upload" in text or "webshell" in text or "write" in text:
            add_stage_score("Initial Access", 1.6, "web-root script write")
            add_stage_score("Persistence", 1.2, "web-root script write")

    for reason in matched_all(
        "cmd.exe",
        "powershell",
        "/bin/bash",
        "/bin/sh",
    ):
        add_stage_score("Execution", 2.2, reason)
    for reason in matched_all("process create", "reverse_shell", "command execution", "suspicious_exec"):
        add_stage_score("Execution", 1.8, reason)

    for reason in matched_all("cron", "scheduled task"):
        add_stage_score("Persistence", 2.0, reason)
    for reason in matched_all("startup", "autorun", "run key"):
        add_stage_score("Persistence", 1.8, reason)
    for reason in matched_all("service created", "wmi"):
        add_stage_score("Persistence", 1.7, reason)
    for reason in matched_all("webshell",):
        add_stage_score("Persistence", 1.7, reason)

    for reason in matched_all("sudo", "setuid", "uac", "token", "privilege escalation"):
        add_stage_score("Privilege Escalation", 2.1, reason)
    for reason in matched_all("administrator", "root"):
        add_stage_score("Privilege Escalation", 1.0, reason)
    if "sudo" in groups:
        add_stage_score("Privilege Escalation", 1.5, "sudo rule")

    for reason in matched_all("clear log",):
        add_stage_score("Defense Evasion", 2.0, reason)
    for reason in matched_all("disable", "tamper", "stop service", "service_stop", "defense evasion"):
        add_stage_score("Defense Evasion", 1.8, reason)

    for reason in matched_all("password", "credential", "login failed", "authentication failure", "brute force", "crack"):
        add_stage_score("Credential Access", 1.9, reason)
    if {"sshd", "authentication_failed"} & groups:
        add_stage_score("Credential Access", 1.4, "auth failure")

    for reason in matched_all("whoami",):
        add_stage_score("Discovery", 2.0, reason)
    for reason in matched_all("hostname", "ipconfig", "ifconfig", "net user", "netstat", "listened ports"):
        add_stage_score("Discovery", 1.6, reason)
    if "discovery" in groups:
        add_stage_score("Discovery", 1.3, "discovery rule")

    for reason in matched_all("psexec", "wmic", "winrm", "remote service", "smb", "rdp"):
        add_stage_score("Lateral Movement", 2.0, reason)
    for reason in matched_all("ssh "):
        add_stage_score("Lateral Movement", 1.8, reason)

    for reason in matched_all("archive", "zip", "tar"):
        add_stage_score("Collection", 1.8, reason)
    for reason in matched_all("collect", "screenshot", "dump"):
        add_stage_score("Collection", 1.5, reason)
    if "collection" in groups:
        add_stage_score("Collection", 1.3, "collection rule")

    for reason in matched_all("dnsteal", "exfil", "dns tunnel", "data theft"):
        add_stage_score("Exfiltration", 2.3, reason)
    for reason in matched_all("upload to", "http post"):
        add_stage_score("Exfiltration", 2.0, reason)
    if event_action in {"http post", "post"} and dst_ip not in {"", UNKNOWN} and not is_private_ip(dst_ip):
        add_stage_score("Exfiltration", 1.4, f"event_action:{event_action}")

    for reason in matched_all("encrypt", "ransom"):
        add_stage_score("Impact", 2.3, reason)
    for reason in matched_all("delete", "destroy", "shutdown", "wiper"):
        add_stage_score("Impact", 1.9, reason)

    if not stage_scores:
        return {
            "stage": STAGE_UNKNOWN,
            "confidence": 0.35,
            "reason": "insufficient context",
            "candidate_stages": [],
            "stage_scores": {},
            "stage_reasons": {},
        }

    ranked = sorted(
        stage_scores.items(),
        key=lambda item: (item[1], STAGE_ORDER_INDEX.get(item[0], -1)),
        reverse=True,
    )
    top_stage, top_score = ranked[0]
    second_score = ranked[1][1] if len(ranked) > 1 else 0.0
    candidate_threshold = max(1.25, top_score * 0.55)
    candidate_stages = ordered_stage_list(
        [stage for stage, score in ranked if score >= candidate_threshold]
    )

    base_confidence = 0.58 + min(0.24, top_score * 0.10)
    gap_bonus = min(0.12, max(0.0, top_score - second_score) * 0.08)
    crowding_penalty = min(0.08, max(0, len(candidate_stages) - 1) * 0.02)
    confidence = max(0.45, min(0.97, base_confidence + gap_bonus - crowding_penalty))

    return {
        "stage": top_stage,
        "confidence": round(confidence, 2),
        "reason": ", ".join(stage_reasons.get(top_stage, [])[:2]) or "score-based inference",
        "candidate_stages": candidate_stages,
        "stage_scores": {stage: round(score, 2) for stage, score in ranked},
        "stage_reasons": {stage: reasons[:3] for stage, reasons in stage_reasons.items()},
    }


def build_stage_summary(timeline: List[Dict[str, Any]]) -> Dict[str, Any]:
    stage_hits: Dict[str, int] = {}
    evidence_hits: Dict[str, int] = {}
    stage_path: List[str] = []
    primary_stage_path: List[str] = []
    stage_seen = set()
    primary_stage_seen = set()
    stage_transitions: List[Dict[str, Any]] = []
    confidences: List[float] = []
    current_stage = STAGE_UNKNOWN

    for event in timeline:
        stage = str(event.get("attack_stage") or STAGE_UNKNOWN)
        confidence = float(event.get("stage_confidence") or 0.0)
        confidences.append(confidence)
        stage_hits[stage] = stage_hits.get(stage, 0) + 1

        if stage != STAGE_UNKNOWN and stage not in primary_stage_seen:
            primary_stage_path.append(stage)
            primary_stage_seen.add(stage)

        candidate_stages = ordered_stage_list(event.get("attack_stage_candidates") or [stage])
        if not candidate_stages:
            continue

        current_stage = candidate_stages[-1]

        for candidate_stage in candidate_stages:
            evidence_hits[candidate_stage] = evidence_hits.get(candidate_stage, 0) + 1
            if candidate_stage not in stage_seen:
                stage_path.append(candidate_stage)
                stage_seen.add(candidate_stage)

            if not stage_transitions or stage_transitions[-1]["stage"] != candidate_stage:
                stage_transitions.append(
                    {
                        "stage": candidate_stage,
                        "timestamp": event.get("timestamp"),
                        "reason": stage_reason_for_event(event, candidate_stage),
                    }
                )

    if not stage_path:
        stage_path = [STAGE_UNKNOWN]
    if not primary_stage_path:
        primary_stage_path = [STAGE_UNKNOWN]

    avg_confidence = sum(confidences) / len(confidences) if confidences else 0.0
    return {
        "path": stage_path,
        "primary_path": primary_stage_path,
        "current_stage": current_stage,
        "hits": stage_hits,
        "evidence_hits": evidence_hits,
        "confidence": round(avg_confidence, 2),
        "transitions": stage_transitions,
    }


def infer_mitre_context(record: Dict[str, Any]) -> Dict[str, Any]:
    text = event_text_blob(record)
    groups = {str(g).lower() for g in (record.get("rule_groups") or [])}
    stage = str(record.get("attack_stage") or STAGE_UNKNOWN)
    stage_set = set(record.get("attack_stage_candidates") or [])
    if stage != STAGE_UNKNOWN:
        stage_set.add(stage)

    tactics: List[str] = []
    techniques: List[Dict[str, str]] = []
    technique_ids: List[str] = []
    reasons: List[str] = []

    def matched(*patterns: str) -> Optional[str]:
        for pattern in patterns:
            if pattern in text:
                return pattern
        return None

    def add_mapping(tactic_names: List[str], technique_id: str, technique_name: str, reason: str) -> None:
        for tactic in tactic_names:
            if tactic and tactic not in tactics:
                tactics.append(tactic)
        if technique_id and technique_id not in technique_ids:
            technique_ids.append(technique_id)
            techniques.append({"id": technique_id, "name": technique_name})
        if reason and reason not in reasons:
            reasons.append(reason)

    reason = matched("nmap", "masscan", "network scan", "service scan", "port scan", "dirb", "wpscan")
    if reason or {"recon", "scan"} & groups:
        add_mapping(["Reconnaissance"], "T1595", "Active Scanning", reason or "rule_groups")

    reason = matched("webshell")
    if reason:
        add_mapping(["Initial Access"], "T1190", "Exploit Public-Facing Application", reason)
        add_mapping(["Persistence"], "T1505.003", "Web Shell", reason)

    reason = matched("sql injection", "remote code execution", "rce", "exploit", "upload")
    if reason or "web" in groups:
        add_mapping(["Initial Access"], "T1190", "Exploit Public-Facing Application", reason or "web rule")

    reason = matched("powershell")
    if reason:
        add_mapping(["Execution"], "T1059.001", "PowerShell", reason)

    reason = matched("cmd.exe")
    if reason:
        add_mapping(["Execution"], "T1059.003", "Windows Command Shell", reason)

    reason = matched("/bin/bash", "/bin/sh")
    if reason:
        add_mapping(["Execution"], "T1059.004", "Unix Shell", reason)

    reason = matched("process create", "reverse_shell", "command execution", "suspicious_exec")
    if reason:
        add_mapping(["Execution"], "T1059", "Command and Scripting Interpreter", reason)

    reason = matched("cron", "scheduled task")
    if reason:
        add_mapping(["Persistence"], "T1053", "Scheduled Task/Job", reason)

    reason = matched("startup", "autorun", "run key")
    if reason:
        add_mapping(["Persistence"], "T1547.001", "Registry Run Keys / Startup Folder", reason)

    reason = matched("service created")
    if reason:
        add_mapping(["Persistence"], "T1543", "Create or Modify System Process", reason)

    reason = matched("wmi")
    if reason and "Persistence" in stage_set:
        add_mapping(["Persistence"], "T1546.003", "Windows Management Instrumentation Event Subscription", reason)

    reason = matched("sudo")
    if reason or "sudo" in groups:
        add_mapping(["Privilege Escalation"], "T1548.003", "Sudo and Sudo Caching", reason or "sudo rule")

    reason = matched("setuid")
    if reason:
        add_mapping(["Privilege Escalation"], "T1548.001", "Setuid and Setgid", reason)

    reason = matched("uac", "token", "privilege escalation", "administrator", "root")
    if reason and "Privilege Escalation" in stage_set:
        add_mapping(["Privilege Escalation"], "T1548", "Abuse Elevation Control Mechanism", reason)

    reason = matched("clear log")
    if reason:
        add_mapping(["Defense Evasion"], "T1070", "Indicator Removal on Host", reason)

    reason = matched("disable", "tamper", "stop service", "service_stop", "defense evasion")
    if reason:
        add_mapping(["Defense Evasion"], "T1562", "Impair Defenses", reason)

    reason = matched("password", "credential", "login failed", "authentication failure", "brute force", "crack")
    if reason or {"sshd", "authentication_failed"} & groups:
        add_mapping(["Credential Access"], "T1110", "Brute Force", reason or "auth failure")

    reason = matched("whoami")
    if reason:
        add_mapping(["Discovery"], "T1033", "System Owner/User Discovery", reason)

    reason = matched("net user")
    if reason:
        add_mapping(["Discovery"], "T1087", "Account Discovery", reason)

    reason = matched("hostname")
    if reason:
        add_mapping(["Discovery"], "T1082", "System Information Discovery", reason)

    reason = matched("ipconfig", "ifconfig")
    if reason:
        add_mapping(["Discovery"], "T1016", "System Network Configuration Discovery", reason)

    reason = matched("netstat", "listened ports")
    if reason:
        add_mapping(["Discovery"], "T1049", "System Network Connections Discovery", reason)

    reason = matched("psexec", "smb", "remote service")
    if reason:
        add_mapping(["Lateral Movement"], "T1021.002", "SMB/Windows Admin Shares", reason)

    reason = matched("rdp")
    if reason:
        add_mapping(["Lateral Movement"], "T1021.001", "Remote Desktop Protocol", reason)

    reason = matched("ssh ")
    if reason:
        add_mapping(["Lateral Movement"], "T1021.004", "SSH", reason)

    reason = matched("winrm")
    if reason:
        add_mapping(["Lateral Movement"], "T1021.006", "Windows Remote Management", reason)

    reason = matched("wmic")
    if reason:
        add_mapping(["Execution", "Lateral Movement"], "T1047", "Windows Management Instrumentation", reason)

    reason = matched("archive", "zip", "tar")
    if reason:
        add_mapping(["Collection"], "T1560", "Archive Collected Data", reason)

    reason = matched("screenshot")
    if reason:
        add_mapping(["Collection"], "T1113", "Screen Capture", reason)

    reason = matched("collect", "dump")
    if reason or "collection" in groups:
        add_mapping(["Collection"], "T1005", "Data from Local System", reason or "collection rule")

    reason = matched("dnsteal", "dns tunnel")
    if reason:
        add_mapping(["Exfiltration"], "T1048", "Exfiltration Over Alternative Protocol", reason)

    reason = matched("http post", "upload to", "data theft", "exfil")
    if reason:
        add_mapping(["Exfiltration"], "T1041", "Exfiltration Over C2 Channel", reason)

    reason = matched("encrypt", "ransom")
    if reason:
        add_mapping(["Impact"], "T1486", "Data Encrypted for Impact", reason)

    reason = matched("delete", "destroy", "wiper")
    if reason:
        add_mapping(["Impact"], "T1485", "Data Destruction", reason)

    reason = matched("shutdown")
    if reason:
        add_mapping(["Impact"], "T1529", "System Shutdown/Reboot", reason)

    if not technique_ids:
        stage_defaults = {
            "Reconnaissance": ("Reconnaissance", "T1595", "Active Scanning"),
            "Initial Access": ("Initial Access", "T1190", "Exploit Public-Facing Application"),
            "Execution": ("Execution", "T1059", "Command and Scripting Interpreter"),
            "Persistence": ("Persistence", "T1053", "Scheduled Task/Job"),
            "Privilege Escalation": ("Privilege Escalation", "T1548", "Abuse Elevation Control Mechanism"),
            "Defense Evasion": ("Defense Evasion", "T1562", "Impair Defenses"),
            "Credential Access": ("Credential Access", "T1110", "Brute Force"),
            "Discovery": ("Discovery", "T1082", "System Information Discovery"),
            "Lateral Movement": ("Lateral Movement", "T1021", "Remote Services"),
            "Collection": ("Collection", "T1005", "Data from Local System"),
            "Exfiltration": ("Exfiltration", "T1048", "Exfiltration Over Alternative Protocol"),
            "Impact": ("Impact", "T1485", "Data Destruction"),
        }
        default_mapping = stage_defaults.get(stage)
        if default_mapping:
            add_mapping([default_mapping[0]], default_mapping[1], default_mapping[2], "stage default")

    return {
        "tactics": tactics,
        "techniques": techniques,
        "technique_ids": technique_ids,
        "reason": ", ".join(reasons[:3]) if reasons else "stage-based inference",
    }


def build_chain_mitre_summary(timeline: List[Dict[str, Any]]) -> Dict[str, Any]:
    tactic_counts: Dict[str, int] = {}
    technique_counts: Dict[str, int] = {}
    technique_names: Dict[str, str] = {}
    mapped_events = 0

    for event in timeline:
        event_tactics = event.get("mitre_tactics") or []
        event_techniques = event.get("mitre_techniques") or []
        event_ids = event.get("mitre_technique_ids") or []

        if event_ids:
            mapped_events += 1

        for tactic in event_tactics:
            tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1

        for item in event_techniques:
            tech_id = item.get("id")
            tech_name = item.get("name")
            if tech_id and tech_name and tech_id not in technique_names:
                technique_names[tech_id] = tech_name

        for tech_id in event_ids:
            technique_counts[tech_id] = technique_counts.get(tech_id, 0) + 1

    top_techniques = [
        {
            "id": tech_id,
            "name": technique_names.get(tech_id, tech_id),
            "count": count,
        }
        for tech_id, count in sorted(technique_counts.items(), key=lambda item: (-item[1], item[0]))[:6]
    ]

    coverage = round(mapped_events / len(timeline), 2) if timeline else 0.0
    return {
        "tactics": list(tactic_counts.keys()),
        "techniques": [
            {"id": tech_id, "name": technique_names.get(tech_id, tech_id)}
            for tech_id in technique_counts.keys()
        ],
        "technique_ids": list(technique_counts.keys()),
        "top_techniques": top_techniques,
        "mapped_event_count": mapped_events,
        "coverage": coverage,
    }


def build_case_labels(
    *,
    stage_summary: Dict[str, Any],
    mitre_summary: Dict[str, Any],
    response_plan: Dict[str, Any],
    severity: str,
    lateral_movement: bool,
    attacker_ips: List[str],
    files: List[str],
) -> List[str]:
    labels: List[str] = []
    stage_to_label = {
        "Reconnaissance": "reconnaissance",
        "Initial Access": "initial_access",
        "Execution": "execution",
        "Persistence": "persistence",
        "Privilege Escalation": "privilege_escalation",
        "Defense Evasion": "defense_evasion",
        "Credential Access": "credential_access",
        "Discovery": "discovery",
        "Lateral Movement": "lateral_movement",
        "Collection": "collection",
        "Exfiltration": "exfiltration",
        "Impact": "impact",
    }

    for stage in stage_summary.get("path") or []:
        label = stage_to_label.get(stage)
        if label:
            labels.append(label)

    labels.extend(response_plan.get("tags") or [])

    technique_ids = set(mitre_summary.get("technique_ids") or [])
    if "T1190" in technique_ids:
        labels.append("public_facing_exploit")
    if "T1505.003" in technique_ids:
        labels.append("webshell")
    if "T1110" in technique_ids:
        labels.append("credential_abuse")
    if {"T1021", "T1021.001", "T1021.002", "T1021.004", "T1021.006"} & technique_ids:
        labels.append("remote_access")
    if {"T1041", "T1048"} & technique_ids:
        labels.append("data_exfiltration")
    if len(stage_summary.get("path") or []) >= 3 and stage_summary.get("path") != [STAGE_UNKNOWN]:
        labels.append("multi_stage_intrusion")
    if lateral_movement:
        labels.append("multi_host_intrusion")
    if attacker_ips:
        labels.append("external_source")
    if files:
        labels.append("file_artifact")
    if severity in {"high", "critical"}:
        labels.append("high_priority")

    return unique_preserve(labels)


def is_private_ip(value: str) -> bool:
    if not value or value == UNKNOWN:
        return False
    try:
        candidate = ipaddress.ip_address(str(value).strip())
        return any(candidate in network for network in INTERNAL_IP_RANGES)
    except ValueError:
        return False


def infer_lateral_movement(
    *,
    chain_records: List[Dict[str, Any]],
    stage_summary: Dict[str, Any],
    agent_ids: List[str],
    attacker_ips: List[str],
    dst_ips: List[str],
) -> bool:
    if "Lateral Movement" in set(stage_summary.get("path") or []):
        return True

    text = " ".join(event_text_blob(record) for record in chain_records)
    if any(marker in text for marker in ("psexec", "wmic", "winrm", "remote service", "smb", "rdp", "ssh ")):
        return True

    private_dst_ips = [ip for ip in dst_ips if is_private_ip(ip)]
    private_src_ips = [ip for ip in attacker_ips if is_private_ip(ip)]
    if len(agent_ids) > 1 and private_dst_ips:
        return True
    if len(set(private_dst_ips)) >= 2 and private_src_ips:
        return True

    return False


def normalize_entity_value(value: Any, max_len: int = 120) -> str:
    raw = normalize_scalar(value, default="")
    if not raw or raw == UNKNOWN:
        return ""
    normalized = " ".join(raw.lower().split())
    if len(normalized) > max_len:
        return normalized[:max_len]
    return normalized


def has_host_artifacts(record: Dict[str, Any]) -> bool:
    for key in ("user", "process", "file_path", "command"):
        if normalize_entity_value(record.get(key)):
            return True
    return False


def is_background_telemetry_record(record: Dict[str, Any]) -> bool:
    description = normalize_entity_value(record.get("rule_description"), max_len=200)
    event_action = normalize_entity_value(record.get("event_action"), max_len=50)
    decoder = normalize_entity_value(record.get("decoder"), max_len=80)
    text = event_text_blob(record)

    if has_host_artifacts(record):
        return False
    if any(marker in text for marker in SUSPICIOUS_NETWORK_MARKERS):
        return False

    looks_generic_network = (
        description in GENERIC_NETWORK_DESCRIPTIONS
        or event_action in {"dns", "http", "flow"}
        or "suricata" in decoder
    )
    if not looks_generic_network:
        return False

    src_ip = str(record.get("src_ip") or "")
    dst_ip = str(record.get("dst_ip") or "")
    has_network_context = src_ip not in {"", UNKNOWN} or dst_ip not in {"", UNKNOWN}
    if not has_network_context:
        return False

    if src_ip not in {"", UNKNOWN} and dst_ip not in {"", UNKNOWN}:
        if is_private_ip(src_ip) and is_private_ip(dst_ip):
            return True

    return description in GENERIC_NETWORK_DESCRIPTIONS


def build_entity_tokens(record: Dict[str, Any]) -> set:
    tokens = set()
    fields = (
        ("src_ip", "src"),
        ("dst_ip", "dst"),
        ("user", "user"),
        ("process", "proc"),
        ("file_path", "file"),
        ("command", "cmd"),
    )
    for key, prefix in fields:
        value = normalize_entity_value(record.get(key))
        if value:
            tokens.add(f"{prefix}:{value}")
            if key in {"process", "file_path"}:
                basename = value.replace("\\", "/").rsplit("/", 1)[-1]
                if basename and basename != value:
                    tokens.add(f"{prefix}_base:{basename}")
            if key == "command":
                executable = value.strip("\"'").split(" ", 1)[0]
                executable = executable.replace("\\", "/").rsplit("/", 1)[-1]
                if executable:
                    tokens.add(f"cmd_base:{executable}")
    return tokens


def has_meaningful_description(record: Dict[str, Any]) -> bool:
    description = normalize_entity_value(record.get("rule_description"), max_len=200)
    if not description:
        return False
    return description not in {"no description", "unknown problem somewhere in the system."}


def compute_signal_score(record: Dict[str, Any]) -> int:
    score = int(record.get("rule_level", 0))
    if record.get("attack_stage") != STAGE_UNKNOWN:
        score += 2
    if len(record.get("attack_stage_candidates") or []) >= 2:
        score += 1
    if has_meaningful_description(record):
        score += 2
    if record.get("src_ip") != UNKNOWN:
        score += 1
    if record.get("dst_ip") != UNKNOWN:
        score += 1
    if record.get("user") != UNKNOWN:
        score += 1
    if record.get("process") != UNKNOWN:
        score += 1
    if record.get("file_path") != UNKNOWN:
        score += 1
    if record.get("command") != UNKNOWN:
        score += 2
    if record.get("background_telemetry"):
        score = max(0, score - 2)
    return score


def is_low_signal_record(record: Dict[str, Any]) -> bool:
    if record.get("background_telemetry"):
        return True
    return (
        int(record.get("rule_level", 0)) <= 1
        and not has_meaningful_description(record)
        and not record.get("entity_tokens")
        and record.get("attack_stage") == STAGE_UNKNOWN
    )


def prepare_event_record(row: pd.Series) -> Dict[str, Any]:
    record = {
        "timestamp": row["timestamp"],
        "agent_id": row["agent_id"],
        "agent_name": row["agent_name"],
        "src_ip": row["src_ip"],
        "dst_ip": row["dst_ip"],
        "user": row["user"],
        "command": row["command"],
        "process": row["process"],
        "file_path": row["file_path"],
        "event_action": row["event_action"],
        "rule_id": row["rule_id"],
        "rule_level": int(row["rule_level"]),
        "rule_description": row["rule_description"],
        "decoder": row["decoder"],
        "location": row["location"],
        "rule_groups": row["rule_groups"],
    }
    stage_info = infer_attack_stage(record)
    record.update(
        {
            "attack_stage": stage_info["stage"],
            "stage_confidence": stage_info["confidence"],
            "stage_reason": stage_info["reason"],
            "attack_stage_candidates": stage_info["candidate_stages"],
            "stage_score_map": stage_info["stage_scores"],
            "stage_reasons": stage_info["stage_reasons"],
        }
    )
    mitre_info = infer_mitre_context(record)
    record.update(
        {
            "mitre_tactics": mitre_info["tactics"],
            "mitre_techniques": mitre_info["techniques"],
            "mitre_technique_ids": mitre_info["technique_ids"],
            "mitre_reason": mitre_info["reason"],
        }
    )
    record["background_telemetry"] = is_background_telemetry_record(record)
    record["entity_tokens"] = build_entity_tokens(record)
    record["signal_score"] = compute_signal_score(record)
    record["low_signal"] = is_low_signal_record(record)
    return record


def is_seed_candidate(record: Dict[str, Any]) -> bool:
    if record.get("background_telemetry"):
        return False
    if record.get("low_signal"):
        return False
    if int(record.get("rule_level", 0)) > SEED_LEVEL and record.get("signal_score", 0) >= 5:
        return True
    if record.get("attack_stage") != STAGE_UNKNOWN and record.get("signal_score", 0) >= 6:
        return True
    return False


def minutes_between(later: pd.Timestamp, earlier: pd.Timestamp) -> float:
    return (later - earlier).total_seconds() / 60.0


def shared_entity_counts(candidate_tokens: set, chain_tokens: set) -> Dict[str, int]:
    shared = candidate_tokens & chain_tokens
    strong_prefixes = (
        "src:",
        "dst:",
        "proc:",
        "file:",
        "cmd:",
        "proc_base:",
        "file_base:",
        "cmd_base:",
    )
    strong = sum(1 for token in shared if token.startswith(strong_prefixes))
    weak = sum(1 for token in shared if token.startswith("user:"))
    return {"strong": strong, "weak": weak, "total": len(shared)}


def stage_index(stage: str) -> int:
    if not stage or stage == STAGE_UNKNOWN:
        return -1
    return STAGE_ORDER_INDEX.get(stage, -1)


def current_chain_stage_index(state: Dict[str, Any]) -> int:
    stage_path = state.get("stage_path") or []
    for stage in reversed(stage_path):
        idx = stage_index(stage)
        if idx >= 0:
            return idx
    last_signal = state.get("last_signal_event") or {}
    return stage_index(str(last_signal.get("attack_stage") or STAGE_UNKNOWN))


def represents_new_chain_seed(
    candidate: Dict[str, Any],
    state: Dict[str, Any],
    shared: Dict[str, int],
) -> bool:
    if not is_seed_candidate(candidate):
        return False
    if shared["strong"] >= 1 or shared["total"] >= 2:
        return False

    last_signal = state.get("last_signal_event")
    signal_gap = (
        minutes_between(candidate["timestamp"], last_signal["timestamp"])
        if last_signal
        else 999
    )

    if candidate["agent_id"] not in state["agents"]:
        return True
    if signal_gap >= SEED_BREAK_WINDOW_MINUTES and candidate.get("signal_score", 0) >= 7:
        return True

    candidate_stage_idx = stage_index(candidate.get("attack_stage"))
    chain_stage_idx = current_chain_stage_index(state)
    if (
        candidate_stage_idx >= 0
        and chain_stage_idx >= 0
        and abs(candidate_stage_idx - chain_stage_idx) >= 3
        and signal_gap >= 1.5
    ):
        return True

    return False


def should_join_chain_event(candidate: Dict[str, Any], state: Dict[str, Any]) -> bool:
    last_event = state["last_event"]
    last_anchor = state.get("last_anchor_event") or last_event
    first_event = state.get("first_event") or last_event
    time_diff = minutes_between(candidate["timestamp"], last_event["timestamp"])
    if time_diff > TIME_WINDOW:
        return False
    anchor_gap = minutes_between(candidate["timestamp"], last_anchor["timestamp"])
    if anchor_gap > ANCHOR_WINDOW_MINUTES:
        return False
    chain_span = minutes_between(candidate["timestamp"], first_event["timestamp"])
    if chain_span > MAX_CHAIN_SPAN_MINUTES:
        return False

    same_agent = candidate["agent_id"] in state["agents"]
    shared = shared_entity_counts(candidate["entity_tokens"], state["entities"])
    same_rule = (
        candidate["rule_id"] not in {"0", UNKNOWN}
        and candidate["rule_id"] == last_event["rule_id"]
    )
    same_stage = (
        candidate["attack_stage"] != STAGE_UNKNOWN
        and candidate["attack_stage"] == last_event["attack_stage"]
    )

    if represents_new_chain_seed(candidate, state, shared):
        return False

    candidate_stage_idx = stage_index(candidate.get("attack_stage"))
    chain_stage_idx = current_chain_stage_index(state)
    if (
        shared["strong"] == 0
        and candidate_stage_idx >= 0
        and chain_stage_idx >= 0
        and chain_stage_idx - candidate_stage_idx >= STAGE_REGRESSION_BREAK
        and time_diff > 1
    ):
        return False

    if shared["strong"] >= 1:
        return True
    if shared["total"] >= 2 and time_diff <= TIME_WINDOW:
        return True
    if shared["weak"] >= 1 and same_agent and time_diff <= 5:
        return True

    last_signal = state.get("last_signal_event")
    last_signal_gap = minutes_between(candidate["timestamp"], last_signal["timestamp"]) if last_signal else 999

    if candidate.get("background_telemetry"):
        if shared["strong"] >= 1 and time_diff <= BACKGROUND_JOIN_WINDOW_MINUTES:
            return True
        if same_agent and same_rule and shared["total"] >= 1 and time_diff <= 1:
            return True
        return False

    if candidate["low_signal"]:
        if last_signal_gap > LOW_SIGNAL_JOIN_WINDOW_MINUTES:
            return False
        if shared["strong"] >= 1 and time_diff <= LOW_SIGNAL_JOIN_WINDOW_MINUTES:
            return True
        if same_agent and same_rule and time_diff <= 0.5:
            return True
        return False

    if same_agent and same_rule and time_diff <= 4:
        return True
    if same_agent and same_stage and time_diff <= 4 and candidate["signal_score"] >= 4 and shared["total"] >= 1:
        return True

    return False


def should_emit_chain(chain_records: List[Dict[str, Any]], stage_summary: Dict[str, Any]) -> bool:
    if not chain_records:
        return False

    max_signal = max(record.get("signal_score", 0) for record in chain_records)
    meaningful_events = sum(
        1
        for record in chain_records
        if not record.get("low_signal") and not record.get("background_telemetry")
    )
    known_stage_events = sum(1 for record in chain_records if record.get("attack_stage") != STAGE_UNKNOWN)
    entity_rich_events = sum(1 for record in chain_records if record.get("entity_tokens"))
    background_events = sum(1 for record in chain_records if record.get("background_telemetry"))

    if background_events == len(chain_records):
        return False
    if meaningful_events == 0:
        return False

    if known_stage_events == 0 and entity_rich_events == 0 and max_signal < 8:
        return False
    if meaningful_events < 2 and max_signal < 7:
        return False
    if stage_summary.get("path") == [STAGE_UNKNOWN] and entity_rich_events == 0:
        return False
    if stage_summary.get("path") == [STAGE_UNKNOWN] and max_signal < 9:
        return False
    if background_events / len(chain_records) > 0.75 and known_stage_events <= 1:
        return False

    return True


def unique_preserve(items: List[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for item in items:
        if not item or item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


def known_values(values: List[str], limit: int = 10) -> List[str]:
    out = []
    for value in values:
        if not value or value == UNKNOWN:
            continue
        out.append(str(value))
    return unique_preserve(out)[:limit]


def infer_chain_playbook(stage_path: List[str], lateral_movement: bool, risk_score: int) -> str:
    stage_set = set(stage_path)
    if "Exfiltration" in stage_set:
        return "playbook_exfiltration_containment"
    if lateral_movement:
        return "playbook_lateral_movement"
    if "Privilege Escalation" in stage_set:
        return "playbook_privilege_escalation"
    if "Execution" in stage_set or "Initial Access" in stage_set:
        return "playbook_malicious_execution"
    if risk_score >= 80:
        return "playbook_high_risk_investigation"
    return "playbook_triage_review"


def build_chain_response_plan(
    *,
    stage_summary: Dict[str, Any],
    severity: str,
    risk_score: int,
    lateral_movement: bool,
    involved_agents: List[str],
    attacker_ips: List[str],
    dst_ips: List[str],
    files: List[str],
    processes: List[str],
    affected_users: List[str],
) -> Dict[str, Any]:
    stage_path = stage_summary.get("path") or [STAGE_UNKNOWN]
    current_stage = stage_summary.get("current_stage") or STAGE_UNKNOWN
    stage_set = set(stage_path)

    containment: List[str] = []
    eradication: List[str] = []
    recovery: List[str] = []
    forensics: List[str] = []
    automated_actions: List[str] = []
    manual_actions: List[str] = []
    rationale: List[str] = []
    tags: List[str] = []

    if attacker_ips:
        containment.append("block_ip")
        rationale.append("external source indicators are present")
    if lateral_movement or "Exfiltration" in stage_set or risk_score >= 90:
        containment.append("isolate_host")
        rationale.append("risk is high enough to justify host isolation")
    if files and stage_set & {"Initial Access", "Execution", "Persistence", "Impact"}:
        eradication.append("quarantine_file")
        rationale.append("suspicious file artifacts were observed on the chain")
    if processes and stage_set & {"Execution", "Persistence", "Privilege Escalation", "Impact"}:
        eradication.append("kill_process")
        rationale.append("active process artifacts were observed on the chain")

    if stage_set & {"Credential Access", "Privilege Escalation"}:
        manual_actions.extend(["disable_account", "rotate_credentials", "review_privileged_sessions"])
        tags.append("credential_abuse")
    if "Persistence" in stage_set:
        manual_actions.extend(["review_persistence_points", "remove_startup_artifacts"])
        tags.append("persistence")
    if lateral_movement:
        manual_actions.extend(["scope_neighbor_hosts", "review_remote_access_paths"])
        tags.append("lateral_movement")
    if "Exfiltration" in stage_set:
        manual_actions.extend(["inspect_egress_channels", "preserve_network_artifacts"])
        tags.append("exfiltration")
    if "Execution" in stage_set:
        tags.append("execution")
    if "Initial Access" in stage_set:
        tags.append("initial_access")
    if "Privilege Escalation" in stage_set:
        tags.append("privilege_escalation")

    forensics.extend(
        [
            "review_chain_context",
            "export_attack_timeline",
            "collect_logs",
            "preserve_samples",
            "capture_evidence_bundle",
        ]
    )
    if severity in {"high", "critical"} or risk_score >= 80:
        forensics.append("collect_memory_snapshot")

    if "Impact" in stage_set:
        recovery.extend(["restart_service", "rollback_config"])
    if "Exfiltration" in stage_set or lateral_movement:
        recovery.append("restore_network")

    automated_actions = unique_preserve(containment + eradication)
    manual_actions = unique_preserve(manual_actions)
    recovery = unique_preserve(recovery)
    forensics = unique_preserve(forensics)
    tags = unique_preserve(tags)

    if not automated_actions and not manual_actions:
        manual_actions = ["review_chain_context", "collect_logs"]
        rationale.append("chain evidence is limited so analyst review is preferred")

    if "isolate_host" in automated_actions or risk_score >= 85 or lateral_movement or "Exfiltration" in stage_set:
        urgency = "immediate"
    elif severity in {"high", "critical"} or "Privilege Escalation" in stage_set or "Execution" in stage_set:
        urgency = "high"
    else:
        urgency = "medium"

    approval_required = bool({"isolate_host", "quarantine_file"} & set(automated_actions) or urgency == "immediate")
    playbook = infer_chain_playbook(stage_path, lateral_movement, risk_score)

    response_targets = {
        "hosts": known_values(involved_agents, limit=10),
        "src_ips": known_values(attacker_ips, limit=10),
        "dst_ips": known_values(dst_ips, limit=10),
        "files": known_values(files, limit=10),
        "processes": known_values(processes, limit=10),
        "users": known_values(affected_users, limit=10),
    }

    if automated_actions:
        summary = f"{urgency} containment recommended via {', '.join(automated_actions[:3])}"
    else:
        summary = f"{urgency} analyst review recommended for {current_stage.lower()} stage activity"

    return {
        "playbook": playbook,
        "urgency": urgency,
        "approval_required": approval_required,
        "automated_actions": automated_actions,
        "manual_actions": manual_actions,
        "forensics_actions": forensics,
        "recovery_actions": recovery,
        "response_targets": response_targets,
        "tags": tags,
        "summary": summary,
        "rationale": unique_preserve(rationale),
    }


def get_nested(d: Dict[str, Any], path: str, default: Optional[Any] = None) -> Optional[Any]:
    cur: Any = d
    for key in path.split("."):
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def coalesce(*vals: Any, default: str = UNKNOWN) -> Any:
    for v in vals:
        if v is None:
            continue
        if isinstance(v, str) and not v.strip():
            continue
        return v
    return default


def top_n(series: pd.Series, n: int = 5) -> List[str]:
    if series.empty:
        return []
    filtered = series[series != UNKNOWN]
    if filtered.empty:
        return []
    return filtered.value_counts().head(n).index.tolist()


def normalize_scalar(v: Any, default: str = UNKNOWN) -> str:
    if v is None:
        return default
    if isinstance(v, str):
        s = v.strip()
        return s if s else default
    if isinstance(v, (dict, list)):
        try:
            return json.dumps(v, ensure_ascii=False, sort_keys=True)
        except Exception:
            return default
    return str(v)


def _sanitize_command_text(value: Any) -> str:
    text = normalize_scalar(value, default="").strip()
    if not text:
        return ""
    text = " ".join(text.split())
    if not text:
        return ""
    lowered = text.lower()
    if lowered in {"unknown", "none", "null", "n/a", "na", "-", "(null)", "<empty>"}:
        return ""
    return text[:2048]


def _looks_like_command(text: str) -> bool:
    lowered = text.lower()
    if any(token in lowered for token in COMMAND_HINT_TOKENS):
        return True
    if " -" in lowered or " --" in lowered:
        return True
    return False


def _extract_command_from_full_log(full_log: Any) -> str:
    text = normalize_scalar(full_log, default="").strip()
    if not text:
        return ""

    for pattern in COMMAND_FROM_LOG_PATTERNS:
        match = pattern.search(text)
        if not match:
            continue
        candidate = _sanitize_command_text(match.group(1))
        if not candidate:
            continue
        candidate = candidate.strip("\"'")
        candidate = _sanitize_command_text(candidate)
        if candidate:
            return candidate
    return ""


def _extract_event_command(data: Dict[str, Any], alert: Dict[str, Any]) -> str:
    audit_execve = get_nested(data, "audit.execve")
    if isinstance(audit_execve, dict):
        try:
            argc = int(str(audit_execve.get("argc", "0")))
        except Exception:
            argc = 0
        if argc > 0:
            args: List[str] = []
            for i in range(min(argc, 32)):
                val = _sanitize_command_text(audit_execve.get(f"a{i}"))
                if val:
                    args.append(val)
            if args:
                assembled = " ".join(args)
                if len(args) >= 2 or _looks_like_command(args[0]) or "/" in args[0] or "\\" in args[0]:
                    return assembled

    # Prefer explicit command-line fields from structured logs.
    candidates = [
        data.get("command"),
        data.get("cmd"),
        data.get("command_line"),
        data.get("cmdline"),
        data.get("process_command_line"),
        get_nested(data, "win.eventdata.CommandLine"),
        get_nested(data, "win.eventdata.ParentCommandLine"),
        get_nested(data, "process.command_line"),
        get_nested(data, "process.cmdline"),
        get_nested(data, "audit.command"),
        get_nested(data, "audit.exe"),
        get_nested(data, "osquery.columns.cmdline"),
    ]

    cleaned = [_sanitize_command_text(value) for value in candidates if value is not None]
    cleaned = [value for value in cleaned if value]
    for value in cleaned:
        if _looks_like_command(value):
            return value
    if cleaned:
        return cleaned[0]

    # Fall back to parsing unstructured full_log/syslog text.
    full_log_command = _extract_command_from_full_log(
        coalesce(alert.get("full_log"), data.get("full_log"), default="")
    )
    if full_log_command:
        return full_log_command
    return UNKNOWN


def _extract_event_user(data: Dict[str, Any]) -> str:
    primary = _sanitize_command_text(
        coalesce(
            data.get("dstuser"),
            data.get("srcuser"),
            data.get("user"),
            get_nested(data, "win.eventdata.TargetUserName"),
            get_nested(data, "audit.acct"),
            default="",
        )
    )
    if primary:
        return primary

    # Fallback to numeric audit identities when username is absent.
    for key in ("auid", "uid", "euid", "suid"):
        value = _sanitize_command_text(get_nested(data, f"audit.{key}"))
        if value:
            return f"{key}:{value}"
    return UNKNOWN


def load_env_file(path: str) -> Dict[str, str]:
    if not os.path.exists(path):
        return {}
    env: Dict[str, str] = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def split_env_list(raw: str) -> List[str]:
    if not raw:
        return []
    return [item.strip() for item in re.split(r"[,\s]+", raw) if item.strip()]


def agent_id_variants(value: Any) -> List[str]:
    text = str(value or "").strip()
    if not text:
        return []
    out = [text]
    if text.isdigit():
        out.append(str(int(text)))
        out.append(text.zfill(3))
    return list(dict.fromkeys(out))


def load_target_agent_filter() -> List[str]:
    raw = (
        os.getenv("TARGET_AGENT_ID")
        or os.getenv("TARGET_AGENT_IDS")
        or os.getenv("AI_TARGET_AGENT_ID")
        or ""
    )
    selected: List[str] = []
    for token in split_env_list(raw):
        selected.extend(agent_id_variants(token))
    return list(dict.fromkeys(selected))


def load_since_filter() -> Optional[pd.Timestamp]:
    raw = (
        os.getenv("AI_SINCE")
        or os.getenv("SINCE")
        or os.getenv("CHAIN_SINCE")
        or ""
    ).strip()
    if not raw:
        return None
    try:
        return to_naive_dt(raw)
    except Exception:
        print(f"WARNING: invalid since value '{raw}', ignore filter")
        return None


def post_to_indexer_with_prefix(doc: Dict[str, Any], prefix: str = INDEX_PREFIX) -> Optional[str]:
    cfg = load_env_file(CONFIG_FILE)
    url = cfg.get("INDEXER_URL") or os.getenv("INDEXER_URL")
    user = cfg.get("INDEXER_USER") or os.getenv("INDEXER_USER")
    pwd = cfg.get("INDEXER_PASS") or os.getenv("INDEXER_PASS")
    if not url or not user or not pwd:
        return None

    index = f"{prefix}-{time.strftime('%Y.%m.%d', time.gmtime())}"
    target = f"{url.rstrip('/')}/{index}/_doc"

    data = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(target, data=data, method="POST")
    token = base64.b64encode(f"{user}:{pwd}".encode()).decode()
    req.add_header("Authorization", f"Basic {token}")
    req.add_header("Content-Type", "application/json")

    ctx = ssl._create_unverified_context()
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        return resp.read().decode("utf-8")


def to_naive_dt(ts: str) -> pd.Timestamp:
    dt = pd.to_datetime(ts)
    if getattr(dt, "tzinfo", None) is not None:
        return dt.tz_localize(None)
    return dt


def parse_alert_record(alert: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    data = alert.get("data", {})
    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    ts_str = alert.get("timestamp")
    if not ts_str:
        return None

    return {
        "timestamp": to_naive_dt(ts_str),
        "agent_id": agent.get("id", "000"),
        "agent_name": agent.get("name", "manager"),
        "src_ip": coalesce(
            data.get("srcip"),
            data.get("src_ip"),
            get_nested(data, "src.ip"),
        ),
        "dst_ip": coalesce(
            data.get("dstip"),
            data.get("dst_ip"),
            get_nested(data, "dst.ip"),
        ),
        "user": _extract_event_user(data),
        "command": _extract_event_command(data, alert),
        "process": coalesce(
            data.get("process"),
            data.get("process_name"),
            data.get("processname"),
            get_nested(data, "win.eventdata.Image"),
            get_nested(data, "audit.exe"),
            get_nested(data, "audit.command"),
        ),
        "file_path": coalesce(
            data.get("file"),
            data.get("filename"),
            data.get("path"),
            get_nested(data, "syscheck.path"),
            get_nested(data, "audit.file.name"),
            get_nested(data, "audit.file"),
            get_nested(data, "audit.cwd"),
        ),
        "event_action": coalesce(
            data.get("action"),
            data.get("event"),
            data.get("event_type"),
            get_nested(data, "syscheck.event"),
            get_nested(data, "audit.action"),
            get_nested(data, "audit.key"),
            get_nested(data, "audit.type"),
            alert.get("decoder", {}).get("name"),
        ),
        "rule_level": int(rule.get("level", 0)),
        "rule_description": rule.get("description", "No description"),
        "rule_id": coalesce(rule.get("id"), default="0"),
        "rule_groups": rule.get("groups") or [],
        "decoder": coalesce(alert.get("decoder", {}).get("name")),
        "location": coalesce(alert.get("location")),
    }


def parse_suricata_archive_record(alert: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if alert.get("location") != "/var/log/suricata/eve.json":
        return None

    data = alert.get("data", {})
    event_type = coalesce(data.get("event_type"), default="")
    if event_type not in {"dns", "http", "flow"}:
        return None
    if event_type == "flow":
        return None

    ts_str = alert.get("timestamp") or data.get("timestamp")
    if not ts_str:
        return None

    src_ip = coalesce(data.get("src_ip"), data.get("srcip"))
    dst_ip = coalesce(data.get("dest_ip"), data.get("dst_ip"), data.get("dstip"))
    if src_ip == UNKNOWN and dst_ip == UNKNOWN:
        return None
    if src_ip != UNKNOWN and dst_ip != UNKNOWN and is_private_ip(src_ip) and is_private_ip(dst_ip):
        return None

    level_map = {"http": 5, "dns": 4, "flow": 3}
    return {
        "timestamp": to_naive_dt(ts_str),
        "agent_id": alert.get("agent", {}).get("id", "000"),
        "agent_name": alert.get("agent", {}).get("name", "manager"),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "user": UNKNOWN,
        "command": UNKNOWN,
        "process": UNKNOWN,
        "file_path": UNKNOWN,
        "event_action": event_type,
        "rule_level": level_map.get(event_type, 3),
        "rule_description": f"Suricata {event_type} event",
        "rule_id": f"SURICATA_{event_type.upper()}",
        "rule_groups": ["suricata", event_type, "network"],
        "decoder": coalesce(alert.get("decoder", {}).get("name"), default="json"),
        "location": coalesce(alert.get("location")),
    }


def load_logs(
    target_agent_filter: Optional[List[str]] = None,
    since_filter: Optional[pd.Timestamp] = None,
) -> pd.DataFrame:
    alerts: List[Dict[str, Any]] = []
    if target_agent_filter is None:
        target_agent_filter = load_target_agent_filter()
    if since_filter is None:
        since_filter = load_since_filter()
    input_files = [LOG_PATH, ARCHIVE_PATH]
    existing = [p for p in input_files if os.path.exists(p)]
    if not existing:
        print(f"ERROR: no input logs found. checked: {input_files}")
        return pd.DataFrame()

    for path in existing:
        with open(path, "rb") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    decoded_line = line.decode("utf-8", errors="replace")
                    alert = json.loads(decoded_line)
                    record = parse_alert_record(alert)
                    if path == ARCHIVE_PATH:
                        suricata_record = parse_suricata_archive_record(alert)
                        if suricata_record:
                            alerts.append(suricata_record)
                            continue
                    if record:
                        alerts.append(record)
                except Exception:
                    # Skip corrupted lines.
                    continue

    df = pd.DataFrame(alerts)
    if not df.empty:
        raw_count = len(df)
        # Force key fields to scalar strings to avoid pandas unique/hash errors.
        scalar_cols = [
            "agent_id", "agent_name", "src_ip", "dst_ip", "user",
            "command", "process", "file_path", "event_action",
            "rule_id", "rule_description", "decoder", "location"
        ]
        for col in scalar_cols:
            if col in df.columns:
                df[col] = df[col].map(normalize_scalar)

        # De-duplicate mixed inputs (alerts + archives) by key fields.
        df["dedup_key"] = (
            df["timestamp"].astype(str) + "|" +
            df["agent_id"].astype(str) + "|" +
            df["src_ip"].astype(str) + "|" +
            df["dst_ip"].astype(str) + "|" +
            df["event_action"].astype(str) + "|" +
            df["location"].astype(str)
        )
        df = df.drop_duplicates(subset=["dedup_key"]).drop(columns=["dedup_key"])
        dedup_count = len(df)

        if target_agent_filter:
            selected = set(target_agent_filter)
            before_count = len(df)
            df = df[
                df["agent_id"].astype(str).map(
                    lambda value: any(v in selected for v in agent_id_variants(value))
                )
            ].reset_index(drop=True)
            print(
                f"Applied TARGET_AGENT_ID filter {sorted(selected)}: "
                f"{before_count} -> {len(df)}"
            )

        if since_filter is not None:
            before_count = len(df)
            df = df[df["timestamp"] >= since_filter].reset_index(drop=True)
            print(
                f"Applied SINCE filter {since_filter.isoformat()}: "
                f"{before_count} -> {len(df)}"
            )

        if df.empty:
            print(
                f"WARNING: no records after filtering (raw={raw_count}, dedup={dedup_count})"
            )
            return df

        df = df.sort_values("timestamp").reset_index(drop=True)
        print(
            f"Loaded {len(df)} valid alert records "
            f"(raw={raw_count}, dedup={dedup_count})"
        )
    else:
        print("WARNING: no valid records extracted; check SEED_LEVEL or file permissions")
    return df


def build_smart_chains(df: pd.DataFrame) -> List[Dict[str, Any]]:
    if df.empty:
        return []

    chains: List[Dict[str, Any]] = []
    used_indices = set()
    records = [prepare_event_record(df.iloc[i]) for i in range(len(df))]

    print(f"Max rule level: {df['rule_level'].max()}")

    for i, row in enumerate(records):
        if i in used_indices or not is_seed_candidate(row):
            continue

        current_chain_indices = [i]
        used_indices.add(i)

        state = {
            "entities": set(row["entity_tokens"]),
            "agents": {row["agent_id"]},
            "first_event": row,
            "last_event": row,
            "last_anchor_event": row if not row["low_signal"] and not row.get("background_telemetry") else row,
            "last_signal_event": row if not row["low_signal"] and not row.get("background_telemetry") else None,
            "stage_path": [row["attack_stage"]] if row["attack_stage"] != STAGE_UNKNOWN else [],
        }
        search_idx = i + 1

        while search_idx < len(records):
            if search_idx in used_indices:
                search_idx += 1
                continue

            if len(current_chain_indices) >= MAX_EVENTS_PER_CHAIN:
                break

            next_row = records[search_idx]

            time_diff = minutes_between(next_row["timestamp"], state["last_event"]["timestamp"])
            if time_diff > TIME_WINDOW:
                break

            if should_join_chain_event(next_row, state):
                current_chain_indices.append(search_idx)
                used_indices.add(search_idx)
                state["entities"].update(next_row["entity_tokens"])
                state["agents"].add(next_row["agent_id"])
                state["last_event"] = next_row
                if (
                    next_row["attack_stage"] != STAGE_UNKNOWN
                    and (not state["stage_path"] or state["stage_path"][-1] != next_row["attack_stage"])
                ):
                    state["stage_path"].append(next_row["attack_stage"])
                if not next_row["low_signal"] and not next_row.get("background_telemetry"):
                    state["last_anchor_event"] = next_row
                    state["last_signal_event"] = next_row

            search_idx += 1

        group = df.iloc[current_chain_indices]
        group = group.sort_values("timestamp").reset_index(drop=True)
        chain_records = [records[idx] for idx in current_chain_indices]

        timeline = []
        for event_record in chain_records:
            timeline.append({
                "timestamp": event_record["timestamp"].isoformat(),
                "agent_id": event_record["agent_id"],
                "agent_name": event_record["agent_name"],
                "src_ip": event_record["src_ip"],
                "dst_ip": event_record["dst_ip"],
                "user": event_record["user"],
                "command": event_record["command"],
                "process": event_record["process"],
                "file_path": event_record["file_path"],
                "event_action": event_record["event_action"],
                "rule_id": event_record["rule_id"],
                "rule_level": int(event_record["rule_level"]),
                "rule_description": event_record["rule_description"],
                "decoder": event_record["decoder"],
                "location": event_record["location"],
                "attack_stage": event_record["attack_stage"],
                "stage_confidence": event_record["stage_confidence"],
                "stage_reason": event_record["stage_reason"],
                "attack_stage_candidates": event_record["attack_stage_candidates"],
                "stage_score_map": event_record["stage_score_map"],
                "stage_reasons": event_record["stage_reasons"],
                "mitre_tactics": event_record["mitre_tactics"],
                "mitre_techniques": event_record["mitre_techniques"],
                "mitre_technique_ids": event_record["mitre_technique_ids"],
                "mitre_reason": event_record["mitre_reason"],
            })

        privileged_users = {"root", "administrator", "system", "nt authority\\system"}
        users_lower = {str(u).lower() for u in group["user"].unique() if u != UNKNOWN}
        likely_privilege = "privileged" if users_lower & privileged_users else "unknown"

        attacker_profile = {
            "primary_src_ips": top_n(pd.Series([r["src_ip"] for r in chain_records])),
            "target_users": top_n(pd.Series([r["user"] for r in chain_records])),
            "top_commands": top_n(pd.Series([r["command"] for r in chain_records])),
            "top_processes": top_n(pd.Series([r["process"] for r in chain_records])),
            "top_files": top_n(pd.Series([r["file_path"] for r in chain_records])),
            "likely_privilege": likely_privilege,
            "rule_groups": sorted({g for r in chain_records for g in (r.get("rule_groups") or [])}),
        }

        involved_agents = group["agent_name"].unique().tolist()
        agent_ids = group["agent_id"].unique().tolist()
        affected_users = [u for u in group["user"].unique() if u != UNKNOWN]
        attacker_ips = [ip for ip in group["src_ip"].unique() if ip != UNKNOWN]
        dst_ips = [ip for ip in group["dst_ip"].unique() if ip != UNKNOWN]
        processes = [p for p in group["process"].unique() if p != UNKNOWN]
        files = [p for p in group["file_path"].unique() if p != UNKNOWN]

        stage_summary = build_stage_summary(timeline)
        lateral_movement = infer_lateral_movement(
            chain_records=chain_records,
            stage_summary=stage_summary,
            agent_ids=agent_ids,
            attacker_ips=attacker_ips,
            dst_ips=dst_ips,
        )
        meaningful_event_count = sum(
            1
            for record in chain_records
            if not record.get("low_signal") and not record.get("background_telemetry")
        )
        supporting_event_count = len(chain_records) - meaningful_event_count
        risk_score = int(
            min(
                100,
                group["rule_level"].max() * 10
                + meaningful_event_count * 4
                + len(stage_summary.get("primary_path") or []) * 5
                + (10 if lateral_movement else 0),
            )
        )
        severity = severity_from_level(int(group["rule_level"].max()))

        if not should_emit_chain(chain_records, stage_summary):
            continue

        response_plan = build_chain_response_plan(
            stage_summary=stage_summary,
            severity=severity,
            risk_score=risk_score,
            lateral_movement=lateral_movement,
            involved_agents=involved_agents,
            attacker_ips=attacker_ips,
            dst_ips=dst_ips,
            files=files,
            processes=processes,
            affected_users=affected_users,
        )
        mitre_summary = build_chain_mitre_summary(timeline)
        case_labels = build_case_labels(
            stage_summary=stage_summary,
            mitre_summary=mitre_summary,
            response_plan=response_plan,
            severity=severity,
            lateral_movement=lateral_movement,
            attacker_ips=attacker_ips,
            files=files,
        )

        chain_entry = {
            "timestamp": row["timestamp"].isoformat(),
            "attack_chain": {
                "id": f"ATTACK_{row['timestamp'].strftime('%H%M%S')}_{row['agent_id']}",
                "status": "open",
                "severity": severity,
                "confidence": stage_summary["confidence"],
                "first_seen": group["timestamp"].min().isoformat(),
                "last_seen": group["timestamp"].max().isoformat(),
                "duration_sec": int((group["timestamp"].max() - group["timestamp"].min()).total_seconds()),
                "event_count": len(group),
                "meaningful_event_count": meaningful_event_count,
                "supporting_event_count": supporting_event_count,
                "max_level": int(group["rule_level"].max()),
                "involved_agents": involved_agents,
                "agent_ids": agent_ids,
                "attacker_ips": attacker_ips,
                "target_users": affected_users,
                "commands_executed": [c for c in group["command"].unique() if c != UNKNOWN],
                "processes": processes,
                "files": files,
                "description_summary": " -> ".join(group["rule_description"].unique()),
                "attack_stage_path": stage_summary["path"],
                "primary_stage_path": stage_summary["primary_path"],
                "current_stage": stage_summary["current_stage"],
                "stage_hits": stage_summary["hits"],
                "stage_evidence_hits": stage_summary["evidence_hits"],
                "stage_transitions": stage_summary["transitions"],
                "case_labels": case_labels,
                "mitre": mitre_summary,
                "timeline": timeline,
                "attacker_profile": attacker_profile,
                "response_plan": response_plan,
                "impact_scope": {
                    "host_count": len(agent_ids),
                    "affected_user_count": len(affected_users),
                    "affected_users": affected_users,
                    "dst_ips": dst_ips,
                    "files_touched": files,
                    "processes_touched": processes,
                    "lateral_movement": lateral_movement,
                    "risk_score": risk_score,
                },
            },
            "integration": "custom_attack_analyzer",
        }
        chains.append(chain_entry)

    return chains


def build_wazuh_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
    chain = entry.get("attack_chain", {})
    impact = chain.get("impact_scope", {})
    response_plan = chain.get("response_plan", {})
    mitre = chain.get("mitre", {})
    summary = (chain.get("description_summary") or "")[:200]
    return {
        "timestamp": entry.get("timestamp"),
        "integration": "custom_attack_analyzer",
        "record_type": "chain_summary",
        "attack_chain": {
            "id": chain.get("id"),
            "status": chain.get("status"),
            "severity": chain.get("severity"),
            "confidence": chain.get("confidence"),
            "first_seen": chain.get("first_seen"),
            "last_seen": chain.get("last_seen"),
            "duration_sec": chain.get("duration_sec"),
            "event_count": chain.get("event_count"),
            "max_level": chain.get("max_level"),
            "attack_stage_path": chain.get("attack_stage_path", [])[:8],
            "primary_stage_path": chain.get("primary_stage_path", [])[:8],
            "current_stage": chain.get("current_stage"),
            "involved_agents": (chain.get("involved_agents") or [])[:10],
            "attacker_ips": (chain.get("attacker_ips") or [])[:5],
            "target_users": (chain.get("target_users") or [])[:5],
            "case_labels": (chain.get("case_labels") or [])[:10],
            "description_summary": summary,
            "mitre": {
                "tactics": (mitre.get("tactics") or [])[:6],
                "technique_ids": (mitre.get("technique_ids") or [])[:8],
                "coverage": mitre.get("coverage", 0),
            },
            "impact_scope": {
                "host_count": impact.get("host_count"),
                "affected_user_count": impact.get("affected_user_count"),
                "lateral_movement": impact.get("lateral_movement"),
                "risk_score": impact.get("risk_score"),
            },
        },
        "response_plan": {
            "playbook": response_plan.get("playbook"),
            "urgency": response_plan.get("urgency"),
            "approval_required": response_plan.get("approval_required"),
            "automated_actions": (response_plan.get("automated_actions") or [])[:5],
            "manual_actions": (response_plan.get("manual_actions") or [])[:5],
            "summary": response_plan.get("summary", ""),
        },
    }


def shorten_text(v: Any, max_len: int = 256) -> str:
    s = normalize_scalar(v, default=UNKNOWN)
    if len(s) <= max_len:
        return s
    return s[: max_len - 3] + "..."


def timeline_event_compact(ev: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "timestamp": ev.get("timestamp"),
        "agent_id": shorten_text(ev.get("agent_id"), 64),
        "agent_name": shorten_text(ev.get("agent_name"), 128),
        "src_ip": shorten_text(ev.get("src_ip"), 64),
        "dst_ip": shorten_text(ev.get("dst_ip"), 64),
        "user": shorten_text(ev.get("user"), 128),
        "event_action": shorten_text(ev.get("event_action"), 128),
        "attack_stage": shorten_text(ev.get("attack_stage"), 64),
        "attack_stage_candidates": (ev.get("attack_stage_candidates") or [])[:4],
        "rule_id": shorten_text(ev.get("rule_id"), 64),
        "rule_level": ev.get("rule_level"),
        "rule_description": shorten_text(ev.get("rule_description"), 220),
        "mitre_tactics": (ev.get("mitre_tactics") or [])[:3],
        "mitre_technique_ids": (ev.get("mitre_technique_ids") or [])[:4],
    }


def chunked(lst: List[Dict[str, Any]], size: int) -> List[List[Dict[str, Any]]]:
    return [lst[i:i + size] for i in range(0, len(lst), size)]


def build_wazuh_timeline_parts(entry: Dict[str, Any], max_line: int) -> List[Dict[str, Any]]:
    chain = entry.get("attack_chain", {})
    chain_id = chain.get("id")
    timeline = chain.get("timeline") or []
    compact_events = [timeline_event_compact(ev) for ev in timeline]

    if not compact_events:
        return []

    parts: List[Dict[str, Any]] = []
    chunk_size = DEFAULT_TIMELINE_CHUNK
    chunks = chunked(compact_events, chunk_size)
    total = len(chunks)

    for idx, events in enumerate(chunks, start=1):
        part = {
            "timestamp": entry.get("timestamp"),
            "integration": "custom_attack_analyzer",
            "record_type": "chain_part",
            "attack_chain": {
                "id": chain_id,
                "part_no": idx,
                "part_total": total,
            },
            "events": events,
        }
        line = json.dumps(part, ensure_ascii=False, separators=(",", ":"))
        if len(line) <= max_line:
            parts.append(part)
            continue

        # Fallback: emit one compact event per part when chunk exceeds max size.
        for single_idx, single_ev in enumerate(events, start=1):
            single = {
                "timestamp": entry.get("timestamp"),
                "integration": "custom_attack_analyzer",
                "record_type": "chain_part",
                "attack_chain": {
                    "id": chain_id,
                    "part_no": f"{idx}.{single_idx}",
                    "part_total": f"{total}.x",
                },
                "events": [single_ev],
            }
            parts.append(single)
    return parts


def _record_chain_id(record: Dict[str, Any]) -> str:
    chain = record.get("attack_chain") or {}
    return str(chain.get("id") or "").strip()


def _parse_ts(raw: Any) -> Optional[pd.Timestamp]:
    if not raw:
        return None
    try:
        dt = pd.to_datetime(raw)
    except Exception:
        return None
    if getattr(dt, "tzinfo", None) is not None:
        return dt.tz_localize(None)
    return dt


def _record_timestamp(record: Dict[str, Any]) -> Optional[pd.Timestamp]:
    chain = record.get("attack_chain") or {}
    raw = (
        record.get("timestamp")
        or chain.get("last_seen")
        or chain.get("first_seen")
    )
    return _parse_ts(raw)


def _record_analysis_timestamp(record: Dict[str, Any]) -> Optional[pd.Timestamp]:
    return _parse_ts(record.get("analysis_run_at"))


def _record_sort_timestamp(record: Dict[str, Any]) -> pd.Timestamp:
    return (
        _record_analysis_timestamp(record)
        or _record_timestamp(record)
        or pd.Timestamp.min
    )


def _load_jsonl_records(path: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not os.path.exists(path):
        return out
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            text = line.strip()
            if not text:
                continue
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(data, dict):
                out.append(data)
    return out


def _merge_full_chain_records(
    new_records: List[Dict[str, Any]],
    existing_path: str,
) -> List[Dict[str, Any]]:
    existing = _load_jsonl_records(existing_path)
    if not existing:
        return sorted(new_records, key=lambda x: _record_sort_timestamp(x))

    merged = list(existing)
    chain_index: Dict[str, int] = {}
    for idx, rec in enumerate(merged):
        cid = _record_chain_id(rec)
        if cid:
            # Keep latest index so replacement updates one record without collapsing duplicates.
            chain_index[cid] = idx

    for rec in new_records:
        cid = _record_chain_id(rec)
        if cid and cid in chain_index:
            merged[chain_index[cid]] = rec
            continue
        merged.append(rec)
        if cid:
            chain_index[cid] = len(merged) - 1

    merged.sort(key=lambda x: _record_sort_timestamp(x))
    return merged


if __name__ == "__main__":
    target_agent_filter = load_target_agent_filter()
    since_filter = load_since_filter()
    raw_df = load_logs(target_agent_filter=target_agent_filter, since_filter=since_filter)
    if not raw_df.empty:
        results = build_smart_chains(raw_df)
        if not results:
            print(f"No attack chains found with SEED_LEVEL > {SEED_LEVEL}")
        else:
            analysis_run_at = pd.Timestamp.now().strftime("%Y-%m-%dT%H:%M:%S.%f")
            for record in results:
                if isinstance(record, dict):
                    record["analysis_run_at"] = analysis_run_at
            incremental_merge = bool(target_agent_filter)
            full_results = (
                _merge_full_chain_records(results, OUTPUT_JSON)
                if incremental_merge
                else results
            )
            # Write full output and a lightweight Wazuh-friendly output.
            written_wazuh = 0
            skipped_oversize = 0
            with open(OUTPUT_JSON, "w", encoding="utf-8", errors="ignore") as f_full, \
                 open(OUTPUT_JSON_WAZUH, "w", encoding="utf-8", errors="ignore") as f_wazuh:
                for entry in full_results:
                    json_record = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
                    f_full.write(json_record + "\n")

                    wazuh_entry = build_wazuh_entry(entry)
                    wazuh_record = json.dumps(wazuh_entry, ensure_ascii=False, separators=(",", ":"))
                    if len(wazuh_record) <= MAX_WAZUH_LINE:
                        f_wazuh.write(wazuh_record + "\n")
                        written_wazuh += 1
                    else:
                        # Last-resort compact record to ensure chain visibility in Wazuh.
                        compact = {
                            "timestamp": entry.get("timestamp"),
                            "integration": "custom_attack_analyzer",
                            "attack_chain": {
                                "id": (entry.get("attack_chain") or {}).get("id"),
                                "event_count": (entry.get("attack_chain") or {}).get("event_count"),
                                "max_level": (entry.get("attack_chain") or {}).get("max_level"),
                                "risk_score": ((entry.get("attack_chain") or {}).get("impact_scope") or {}).get("risk_score"),
                            },
                        }
                        compact_record = json.dumps(compact, ensure_ascii=False, separators=(",", ":"))
                        if len(compact_record) <= MAX_WAZUH_LINE:
                            f_wazuh.write(compact_record + "\n")
                            written_wazuh += 1
                        else:
                            skipped_oversize += 1

                    timeline_parts = build_wazuh_timeline_parts(entry, MAX_WAZUH_LINE)
                    for part in timeline_parts:
                        part_record = json.dumps(part, ensure_ascii=False, separators=(",", ":"))
                        if len(part_record) <= MAX_WAZUH_LINE:
                            f_wazuh.write(part_record + "\n")
                            written_wazuh += 1
                        else:
                            skipped_oversize += 1

                    if WRITE_TO_INDEXER:
                        try:
                            post_to_indexer_with_prefix(wazuh_entry, INDEX_PREFIX)
                        except Exception as e:
                            print(f"Indexer write failed: {e}")
            if incremental_merge:
                print(
                    f"Done. Generated {len(results)} filtered chains; merged total {len(full_results)} "
                    f"full chains at: {OUTPUT_JSON}"
                )
            else:
                print(f"Done. Generated {len(results)} full chains at: {OUTPUT_JSON}")
            print(f"Wazuh output: {written_wazuh} lines at: {OUTPUT_JSON_WAZUH} (skipped oversize: {skipped_oversize})")
    else:
        print("Cannot analyze: DataFrame is empty.")

