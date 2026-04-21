from __future__ import annotations

import glob
import json
import re
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

SUMMARY_GLOB = "*-summary-*.json"
RESULTS_ROOT = Path("/opt/ai-validation/results")
AI_SERVICE_DIR = Path("/opt/ai-analysis-service")
DEFAULT_CHAIN_LOG = AI_SERVICE_DIR / "ai_attack_chains.log"
DEFAULT_CHAIN_WAZUH_LOG = AI_SERVICE_DIR / "ai_attack_chains_wazuh.log"
UNKNOWN = "unknown"
MAX_WAZUH_LINE = 60000

EXPECTED_TO_STAGE = {
    "network_scans": "Reconnaissance",
    "service_scans": "Reconnaissance",
    "dirb": "Reconnaissance",
    "wpscan": "Reconnaissance",
    "webshell": "Initial Access",
    "cracking": "Credential Access",
    "reverse_shell": "Execution",
    "privilege_escalation": "Privilege Escalation",
    "service_stop": "Defense Evasion",
    "dnsteal": "Exfiltration",
}

EXPECTED_TO_MITRE = {
    "network_scans": ("T1595.001", "Active Scanning"),
    "service_scans": ("T1595.002", "Vulnerability Scanning"),
    "dirb": ("T1595.003", "Wordlist Scanning"),
    "wpscan": ("T1595.002", "Vulnerability Scanning"),
    "webshell": ("T1505.003", "Web Shell"),
    "cracking": ("T1110", "Brute Force"),
    "reverse_shell": ("T1059.004", "Unix Shell"),
    "privilege_escalation": ("T1068", "Exploitation for Privilege Escalation"),
    "service_stop": ("T1489", "Service Stop"),
    "dnsteal": ("T1048", "Exfiltration Over Alternative Protocol"),
}


def _load_json(path: Path) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return json.load(f)


def _normalize_severity(value: Any) -> Tuple[str, int]:
    text = str(value or "").strip().lower()
    if text.isdigit():
        level = int(text)
        if level >= 12:
            return "critical", level
        if level >= 8:
            return "high", level
        if level >= 5:
            return "medium", level
        return "low", level
    if text in {"critical", "high", "medium", "low"}:
        mapping = {"critical": 12, "high": 10, "medium": 7, "low": 3}
        return text, mapping[text]
    return "medium", 7


def _stage_confidence(report: Dict[str, Any]) -> float:
    if report.get("status") == "skipped":
        return 0.0
    if report.get("label_match") is True:
        return 0.95
    if report.get("status") == "ok":
        return 0.55
    return 0.2


def _extract_iocs(payload_path: Path) -> Dict[str, List[str]]:
    payload = _load_json(payload_path)
    src_ips: OrderedDict[str, None] = OrderedDict()
    dst_ips: OrderedDict[str, None] = OrderedDict()
    users: OrderedDict[str, None] = OrderedDict()
    commands: OrderedDict[str, None] = OrderedDict()
    processes: OrderedDict[str, None] = OrderedDict()
    files: OrderedDict[str, None] = OrderedDict()
    agents: OrderedDict[str, None] = OrderedDict()
    agent_ids: OrderedDict[str, None] = OrderedDict()

    for event in payload.get("events") or []:
        agent = event.get("agent") or {}
        if agent.get("name"):
            agents[str(agent["name"])] = None
        if agent.get("id"):
            agent_ids[str(agent["id"])] = None

        data = event.get("data") or {}
        subject_candidates = [
            ("src_ip", data.get("srcip") or data.get("src_ip")),
            ("dst_ip", data.get("dstip") or data.get("dst_ip") or data.get("dest_ip")),
            ("user", data.get("dstuser") or data.get("srcuser") or data.get("user")),
            ("command", data.get("command") or data.get("cmd")),
            ("process", data.get("process") or data.get("process_name") or data.get("processname")),
            ("file", data.get("file") or data.get("filename") or data.get("path")),
        ]
        for key, value in subject_candidates:
            if not value:
                continue
            text = str(value).strip()
            if not text or text == UNKNOWN:
                continue
            if key == "src_ip":
                src_ips[text] = None
            elif key == "dst_ip":
                dst_ips[text] = None
            elif key == "user":
                users[text] = None
            elif key == "command":
                commands[text] = None
            elif key == "process":
                processes[text] = None
            elif key == "file":
                files[text] = None

        full_log = str(event.get("full_log") or "")
        if full_log:
            for match in re.findall(r"/[A-Za-z0-9_./\\-]+", full_log):
                if len(match) > 4:
                    files[match] = None

    return {
        "agents": list(agents.keys()),
        "agent_ids": list(agent_ids.keys()),
        "src_ips": list(src_ips.keys()),
        "dst_ips": list(dst_ips.keys()),
        "users": list(users.keys()),
        "commands": list(commands.keys()),
        "processes": list(processes.keys()),
        "files": list(files.keys()),
    }


def _pick_actions(stage_path: List[str], src_ips: List[str], files: List[str]) -> Dict[str, Any]:
    automated: List[str] = []
    manual: List[str] = ["review_chain_context", "collect_logs"]
    forensics = ["review_chain_context", "export_attack_timeline", "collect_logs", "preserve_samples"]
    recovery = ["restore_network"] if "Exfiltration" in stage_path else []
    tags = ["dataset_replay", "evaluation_injected"]
    rationale = ["derived from staged AI evaluation outputs"]

    if src_ips:
        automated.append("block_ip")
        rationale.append("malicious source indicators were observed in replay payloads")
    if files:
        automated.append("quarantine_file")
        rationale.append("file artifacts were observed in replay payloads")
    if "Privilege Escalation" in stage_path:
        automated.append("isolate_host")
        manual.extend(["rotate_credentials", "review_privileged_sessions"])
        tags.append("privilege_escalation")
    if "Exfiltration" in stage_path:
        automated.append("isolate_host")
        manual.extend(["inspect_egress_channels", "preserve_network_artifacts"])
        tags.append("exfiltration")
    if "Initial Access" in stage_path:
        tags.append("webshell")
    if "Credential Access" in stage_path:
        tags.append("credential_access")

    automated = list(OrderedDict.fromkeys(automated))
    manual = list(OrderedDict.fromkeys(manual))
    return {
        "automated_actions": automated,
        "manual_actions": manual,
        "forensics_actions": list(OrderedDict.fromkeys(forensics)),
        "recovery_actions": list(OrderedDict.fromkeys(recovery)),
        "tags": list(OrderedDict.fromkeys(tags)),
        "rationale": rationale,
    }


def _summary_timestamp(summary: Dict[str, Any]) -> str:
    return str(summary.get("evaluated_at") or datetime.now(timezone.utc).isoformat())


def _summary_chain_id(summary: Dict[str, Any]) -> str:
    scenario = str(summary.get("scenario") or "scenario")
    evaluated_at = _summary_timestamp(summary)
    ts_slug = evaluated_at.replace("-", "").replace(":", "").replace("T", "_").replace("Z", "")
    return f"EVAL_{scenario}_{ts_slug}"


def _load_existing_chain_ids(chain_log: Path = DEFAULT_CHAIN_LOG) -> Set[str]:
    if not chain_log.exists():
        return set()
    chain_ids: Set[str] = set()
    with open(chain_log, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            chain_id = obj.get("attack_chain", {}).get("id")
            if chain_id:
                chain_ids.add(str(chain_id))
    return chain_ids


def scan_evaluation_results(
    results_root: Path = RESULTS_ROOT,
    chain_log: Path = DEFAULT_CHAIN_LOG,
    limit: Optional[int] = None,
) -> List[Dict[str, Any]]:
    chain_ids = _load_existing_chain_ids(chain_log)
    items: List[Dict[str, Any]] = []

    for summary_path in sorted(results_root.rglob(SUMMARY_GLOB)):
        try:
            summary = _load_json(summary_path)
        except (OSError, json.JSONDecodeError):
            continue

        stages = summary.get("stages") or []
        scenario = str(summary.get("scenario") or summary_path.name.split("-summary-")[0] or "scenario")
        evaluated_at = _summary_timestamp(summary)
        chain_id = _summary_chain_id(summary)
        items.append({
            "scenario": scenario,
            "evaluated_at": evaluated_at,
            "summary_path": str(summary_path),
            "results_dir": str(summary_path.parent),
            "chain_id": chain_id,
            "injected": chain_id in chain_ids,
            "stage_accuracy": float(summary.get("stage_accuracy") or 0.0),
            "response_category_accuracy": float(summary.get("response_category_accuracy") or 0.0),
            "matched_stage_count": int(summary.get("matched_stage_count") or 0),
            "scored_stage_count": int(summary.get("scored_stage_count") or 0),
            "stage_count": len(stages),
        })

    items.sort(key=lambda item: (item["evaluated_at"], item["summary_path"]), reverse=True)
    if limit is not None:
        return items[:limit]
    return items


def resolve_summary_path(
    summary_path: Optional[str] = None,
    results_dir: Optional[str] = None,
    results_root: Path = RESULTS_ROOT,
) -> Path:
    if summary_path:
        candidate = Path(summary_path)
        if candidate.exists() and candidate.is_file():
            return candidate
        raise FileNotFoundError(f"summary file not found: {summary_path}")

    if results_dir:
        candidate_dir = Path(results_dir)
        matches = sorted(glob.glob(str(candidate_dir / SUMMARY_GLOB)))
        if matches:
            return Path(matches[-1])
        raise FileNotFoundError(f"summary file not found under: {results_dir}")

    candidates = scan_evaluation_results(results_root=results_root, limit=1)
    if candidates:
        return Path(candidates[0]["summary_path"])
    raise FileNotFoundError("no evaluation summary found")


def build_chain(summary_path: Path) -> Dict[str, Any]:
    summary = _load_json(summary_path)
    scenario = str(summary.get("scenario") or "scenario")
    stages = summary.get("stages") or []
    if not stages:
        raise ValueError(f"summary has no stages: {summary_path}")

    evaluated_at = _summary_timestamp(summary)
    chain_id = _summary_chain_id(summary)

    stage_path: List[str] = []
    stage_hits: Dict[str, int] = {}
    stage_evidence_hits: Dict[str, int] = {}
    stage_transitions: List[Dict[str, Any]] = []
    timeline: List[Dict[str, Any]] = []
    tactics: OrderedDict[str, None] = OrderedDict()
    technique_ids: OrderedDict[str, None] = OrderedDict()
    techniques: List[Dict[str, str]] = []
    src_ips: OrderedDict[str, None] = OrderedDict()
    dst_ips: OrderedDict[str, None] = OrderedDict()
    users: OrderedDict[str, None] = OrderedDict()
    commands: OrderedDict[str, None] = OrderedDict()
    processes: OrderedDict[str, None] = OrderedDict()
    files: OrderedDict[str, None] = OrderedDict()
    agents: OrderedDict[str, None] = OrderedDict()
    agent_ids: OrderedDict[str, None] = OrderedDict()
    case_labels = ["dataset_eval", scenario]
    severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    max_severity = "low"
    max_level = 0
    meaningful = 0

    for report in stages:
        expected_label = str(report.get("expected_label") or report.get("attack") or "unknown")
        stage_name = EXPECTED_TO_STAGE.get(expected_label, "Unknown")
        if stage_name != "Unknown" and (not stage_path or stage_path[-1] != stage_name):
            stage_path.append(stage_name)

        stage_hits[stage_name] = stage_hits.get(stage_name, 0) + 1
        if report.get("status") == "ok":
            stage_evidence_hits[stage_name] = stage_evidence_hits.get(stage_name, 0) + 1
            meaningful += 1

        payload_path = Path(report["payload_path"])
        iocs = _extract_iocs(payload_path)
        for value in iocs["agents"]:
            agents[value] = None
        for value in iocs["agent_ids"]:
            agent_ids[value] = None
        for value in iocs["src_ips"]:
            src_ips[value] = None
        for value in iocs["dst_ips"]:
            dst_ips[value] = None
        for value in iocs["users"]:
            users[value] = None
        for value in iocs["commands"]:
            commands[value] = None
        for value in iocs["processes"]:
            processes[value] = None
        for value in iocs["files"]:
            files[value] = None

        predicted_label = str(report.get("predicted_label") or report.get("expected_label") or "unknown")
        response_category = str(report.get("predicted_response_category") or report.get("expected_response_category") or "Unknown")
        sev_text, sev_level = _normalize_severity(report.get("severity"))
        if severity_rank[sev_text] > severity_rank[max_severity]:
            max_severity = sev_text
        max_level = max(max_level, sev_level)

        mitre_id, mitre_name = EXPECTED_TO_MITRE.get(expected_label, ("", ""))
        if mitre_id:
            tactics[stage_name] = None
            technique_ids[mitre_id] = None
            techniques.append({"id": mitre_id, "name": mitre_name})

        summary_text = str(report.get("summary") or report.get("error") or "No summary")
        transition_reason = f"expected={expected_label}; predicted={predicted_label}; status={report.get('status')}"
        stage_transitions.append({
            "stage": stage_name,
            "timestamp": datetime.fromtimestamp(float(report["start"]), tz=timezone.utc).replace(tzinfo=None).isoformat(),
            "reason": transition_reason,
        })

        timeline.append({
            "timestamp": datetime.fromtimestamp(float(report["start"]), tz=timezone.utc).replace(tzinfo=None).isoformat(),
            "agent_id": iocs["agent_ids"][0] if iocs["agent_ids"] else "ait",
            "agent_name": iocs["agents"][0] if iocs["agents"] else scenario,
            "src_ip": iocs["src_ips"][0] if iocs["src_ips"] else UNKNOWN,
            "dst_ip": iocs["dst_ips"][0] if iocs["dst_ips"] else UNKNOWN,
            "user": iocs["users"][0] if iocs["users"] else UNKNOWN,
            "command": iocs["commands"][0] if iocs["commands"] else UNKNOWN,
            "process": iocs["processes"][0] if iocs["processes"] else UNKNOWN,
            "file_path": iocs["files"][0] if iocs["files"] else UNKNOWN,
            "event_action": expected_label,
            "rule_id": f"EVAL_STAGE_{report['stage_id']}",
            "rule_level": sev_level,
            "rule_description": f"{report['stage_id']} => {summary_text}",
            "decoder": "ai-evaluation",
            "location": str(payload_path),
            "attack_stage": stage_name,
            "stage_confidence": _stage_confidence(report),
            "stage_reason": transition_reason,
            "attack_stage_candidates": [stage_name, response_category],
            "stage_score_map": {stage_name: round(_stage_confidence(report) * 10, 2)},
            "stage_reasons": {stage_name: [transition_reason]},
            "mitre_tactics": [stage_name] if mitre_id else [],
            "mitre_techniques": [{"id": mitre_id, "name": mitre_name}] if mitre_id else [],
            "mitre_technique_ids": [mitre_id] if mitre_id else [],
            "mitre_reason": expected_label,
        })

    first_seen = datetime.fromtimestamp(float(stages[0]["start"]), tz=timezone.utc).replace(tzinfo=None).isoformat()
    last_seen = datetime.fromtimestamp(float(stages[-1]["end"]), tz=timezone.utc).replace(tzinfo=None).isoformat()
    response_bits = _pick_actions(stage_path, list(src_ips.keys()), list(files.keys()))
    scored = int(summary.get("scored_stage_count") or 0)
    matched = int(summary.get("matched_stage_count") or 0)
    accuracy = float(summary.get("stage_accuracy") or 0.0)
    risk_score = min(100, 50 + len(stage_path) * 6 + matched * 4 + (12 if "Exfiltration" in stage_path else 0))

    mitre_cov = round(len(technique_ids) / max(1, len([s for s in stages if s.get("status") == "ok"])), 2)
    top_techniques = []
    seen_top = set()
    for item in techniques:
        if item["id"] in seen_top:
            continue
        seen_top.add(item["id"])
        top_techniques.append({**item, "count": 1})

    response_targets = {
        "hosts": list(agents.keys())[:10],
        "src_ips": list(src_ips.keys())[:10],
        "dst_ips": list(dst_ips.keys())[:10],
        "files": list(files.keys())[:10],
        "processes": list(processes.keys())[:10],
        "users": list(users.keys())[:10],
    }

    chain = {
        "id": chain_id,
        "status": "open",
        "severity": max_severity,
        "confidence": round(max(accuracy, 0.5), 2),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "duration_sec": int(float(stages[-1]["end"]) - float(stages[0]["start"])),
        "event_count": len(timeline),
        "meaningful_event_count": meaningful,
        "supporting_event_count": max(0, len(stages) - meaningful),
        "max_level": max_level,
        "involved_agents": list(agents.keys()),
        "agent_ids": list(agent_ids.keys()),
        "attacker_ips": list(src_ips.keys()),
        "target_users": list(users.keys()),
        "commands_executed": list(commands.keys())[:20],
        "processes": list(processes.keys())[:20],
        "files": list(files.keys())[:20],
        "description_summary": (
            f"{scenario} 数据集回放：侦察 -> WebShell -> 提权 -> 外传。"
            f"AI分阶段命中 {matched}/{scored}，准确率 {accuracy:.0%}。"
        ),
        "attack_stage_path": stage_path,
        "primary_stage_path": stage_path,
        "current_stage": stage_path[-1] if stage_path else "Unknown",
        "stage_hits": stage_hits,
        "stage_evidence_hits": stage_evidence_hits,
        "stage_transitions": stage_transitions,
        "case_labels": case_labels,
        "mitre": {
            "tactics": list(tactics.keys()),
            "techniques": [{"id": item["id"], "name": item["name"]} for item in top_techniques],
            "technique_ids": list(technique_ids.keys()),
            "top_techniques": top_techniques,
            "mapped_event_count": len(top_techniques),
            "coverage": mitre_cov,
        },
        "timeline": timeline,
        "attacker_profile": {
            "primary_src_ips": list(src_ips.keys())[:5],
            "target_users": list(users.keys())[:5],
            "top_commands": list(commands.keys())[:5],
            "top_processes": list(processes.keys())[:5],
            "top_files": list(files.keys())[:5],
            "likely_privilege": "privileged" if {"root", "administrator", "jhall"} & {u.lower() for u in users.keys()} else "unknown",
            "rule_groups": ["dataset_eval", scenario, "manual_injection"],
        },
        "response_plan": {
            "playbook": "playbook_dataset_eval_replay",
            "urgency": "immediate" if "Exfiltration" in stage_path or "Privilege Escalation" in stage_path else "high",
            "approval_required": True,
            "automated_actions": response_bits["automated_actions"],
            "manual_actions": response_bits["manual_actions"],
            "forensics_actions": response_bits["forensics_actions"],
            "recovery_actions": response_bits["recovery_actions"],
            "response_targets": response_targets,
            "tags": response_bits["tags"],
            "summary": f"{scenario} 回放链建议立即封禁来源、隔离主机并保留样本；当前AI分阶段准确率 {accuracy:.0%}。",
            "rationale": response_bits["rationale"] + [
                f"scenario={scenario}",
                f"matched={matched}/{scored}",
            ],
        },
        "impact_scope": {
            "host_count": len(agents),
            "affected_user_count": len(users),
            "affected_users": list(users.keys()),
            "dst_ips": list(dst_ips.keys()),
            "files_touched": list(files.keys()),
            "processes_touched": list(processes.keys()),
            "lateral_movement": False,
            "risk_score": risk_score,
        },
    }

    return {
        "timestamp": evaluated_at,
        "attack_chain": chain,
        "integration": "manual_eval_injector",
    }


def _replace_or_append_jsonl(path: Path, chain_id: str, records: List[Dict[str, Any]]) -> None:
    existing: List[Dict[str, Any]] = []
    if path.exists():
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if obj.get("attack_chain", {}).get("id") == chain_id:
                    continue
                existing.append(obj)
    existing.extend(records)
    with open(path, "w", encoding="utf-8") as f:
        for obj in existing:
            f.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")


def _shorten_text(value: Any, limit: int = 256) -> str:
    text = str(value or UNKNOWN)
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _build_wazuh_entry(record: Dict[str, Any]) -> Dict[str, Any]:
    chain = record.get("attack_chain", {})
    impact = chain.get("impact_scope", {})
    response = chain.get("response_plan", {})
    mitre = chain.get("mitre", {})
    return {
        "timestamp": record.get("timestamp"),
        "integration": record.get("integration", "manual_eval_injector"),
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
            "attack_stage_path": (chain.get("attack_stage_path") or [])[:8],
            "primary_stage_path": (chain.get("primary_stage_path") or [])[:8],
            "current_stage": chain.get("current_stage"),
            "involved_agents": (chain.get("involved_agents") or [])[:10],
            "attacker_ips": (chain.get("attacker_ips") or [])[:5],
            "target_users": (chain.get("target_users") or [])[:5],
            "case_labels": (chain.get("case_labels") or [])[:10],
            "description_summary": _shorten_text(chain.get("description_summary"), 200),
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
            "playbook": response.get("playbook"),
            "urgency": response.get("urgency"),
            "approval_required": response.get("approval_required"),
            "automated_actions": (response.get("automated_actions") or [])[:5],
            "manual_actions": (response.get("manual_actions") or [])[:5],
            "summary": response.get("summary", ""),
        },
    }


def _build_wazuh_timeline_parts(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    timeline = (record.get("attack_chain") or {}).get("timeline") or []
    compact = []
    for event in timeline:
        compact.append({
            "timestamp": event.get("timestamp"),
            "agent_id": _shorten_text(event.get("agent_id"), 64),
            "agent_name": _shorten_text(event.get("agent_name"), 128),
            "src_ip": _shorten_text(event.get("src_ip"), 64),
            "dst_ip": _shorten_text(event.get("dst_ip"), 64),
            "user": _shorten_text(event.get("user"), 128),
            "event_action": _shorten_text(event.get("event_action"), 128),
            "attack_stage": _shorten_text(event.get("attack_stage"), 64),
            "attack_stage_candidates": (event.get("attack_stage_candidates") or [])[:4],
            "rule_id": _shorten_text(event.get("rule_id"), 64),
            "rule_level": event.get("rule_level"),
            "rule_description": _shorten_text(event.get("rule_description"), 220),
            "mitre_tactics": (event.get("mitre_tactics") or [])[:3],
            "mitre_technique_ids": (event.get("mitre_technique_ids") or [])[:4],
        })
    if not compact:
        return []

    chunks = [compact[i : i + 20] for i in range(0, len(compact), 20)]
    parts = []
    chain_id = (record.get("attack_chain") or {}).get("id")
    for idx, events in enumerate(chunks, start=1):
        part = {
            "timestamp": record.get("timestamp"),
            "integration": record.get("integration", "manual_eval_injector"),
            "record_type": "chain_part",
            "attack_chain": {
                "id": chain_id,
                "part_no": idx,
                "part_total": len(chunks),
            },
            "events": events,
        }
        line = json.dumps(part, ensure_ascii=False, separators=(",", ":"))
        if len(line) <= MAX_WAZUH_LINE:
            parts.append(part)
            continue
        for sub_idx, event in enumerate(events, start=1):
            parts.append({
                "timestamp": record.get("timestamp"),
                "integration": record.get("integration", "manual_eval_injector"),
                "record_type": "chain_part",
                "attack_chain": {
                    "id": chain_id,
                    "part_no": f"{idx}.{sub_idx}",
                    "part_total": f"{len(chunks)}.x",
                },
                "events": [event],
            })
    return parts


def inject_evaluation_summary(
    summary_path: Optional[str] = None,
    results_dir: Optional[str] = None,
    chain_log: Path = DEFAULT_CHAIN_LOG,
    chain_wazuh_log: Path = DEFAULT_CHAIN_WAZUH_LOG,
) -> Dict[str, Any]:
    resolved_summary = resolve_summary_path(summary_path=summary_path, results_dir=results_dir)
    existing_ids = _load_existing_chain_ids(chain_log)
    record = build_chain(resolved_summary)
    chain_id = record["attack_chain"]["id"]

    _replace_or_append_jsonl(chain_log, chain_id, [record])

    wazuh_records = [_build_wazuh_entry(record)]
    wazuh_records.extend(_build_wazuh_timeline_parts(record))
    _replace_or_append_jsonl(chain_wazuh_log, chain_id, wazuh_records)

    return {
        "chain_id": chain_id,
        "summary_path": str(resolved_summary),
        "results_dir": str(resolved_summary.parent),
        "chain_log": str(chain_log),
        "wazuh_log": str(chain_wazuh_log),
        "created": chain_id not in existing_ids,
        "timestamp": record.get("timestamp"),
    }
