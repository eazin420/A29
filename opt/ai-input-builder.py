import argparse
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ARCHIVES = Path("/var/ossec/logs/archives/archives.json")
ALERTS = Path("/var/ossec/logs/alerts/alerts.json")
DB_DIR = Path("/var/ossec/queue/db")

MAX_ARCHIVE_EVENTS = 12000
MAX_ALERT_EVENTS = 5000
MAX_PER_AGENT = 200

SUSPICIOUS_KEYWORDS = (
    "/beacon",
    "caldera",
    "reverse_shell",
    "webshell",
    "exploit",
    "malware",
    "dnsteal",
    "c2",
    "powershell",
    "cmd.exe",
    "/tmp/.",
    "curl ",
    "wget ",
    "nc ",
    "bash -c",
    "python -c",
    "cron",
    "crontab",
    # Windows Atomic / T1105 + T1204.002 related signals
    "invoke-webrequest",
    "downloadfile",
    "system.net.webclient",
    "start-process",
    "bitsadmin",
    "click-fix.bat",
    "click-fix-pid.txt",
    "atomic-license.txt",
)

NOISE_KEYWORDS = (
    "wazuh-agentd.state",
    "file_status.json",
    "comm=\"wazuh-agentd\"",
    "comm=\"wazuh-logcollec\"",
    "comm=\"wazuh-modulesd\"",
    "exe=\"/var/ossec/bin/wazuh-agentd\"",
    "exe=\"/var/ossec/bin/wazuh-logcollector\"",
    "exe=\"/var/ossec/bin/wazuh-modulesd\"",
    "key=\"file_write\"",
)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Build AI input payloads from Wazuh logs with high-signal prioritization."
    )
    parser.add_argument("--agent-id", default="", help="Only include this agent id (example: 002).")
    parser.add_argument(
        "--max-events",
        type=int,
        default=MAX_ARCHIVE_EVENTS,
        help=f"Max lines read from archives tail (default: {MAX_ARCHIVE_EVENTS}).",
    )
    parser.add_argument(
        "--max-alerts",
        type=int,
        default=MAX_ALERT_EVENTS,
        help=f"Max lines read from alerts tail (default: {MAX_ALERT_EVENTS}).",
    )
    parser.add_argument(
        "--max-per-agent",
        type=int,
        default=MAX_PER_AGENT,
        help=f"Max selected events for each agent payload (default: {MAX_PER_AGENT}).",
    )
    parser.add_argument(
        "--since",
        default="",
        help="Only include events whose timestamp is >= this UTC time (ISO-8601, example: 2026-04-20T09:20:00Z).",
    )
    return parser.parse_args()


def parse_iso_utc(value: str) -> Optional[datetime]:
    text = (value or "").strip()
    if not text:
        return None

    if text.endswith("Z"):
        text = text[:-1] + "+00:00"

    # Handle timezone formats like +0000 / -0800.
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_event_time(event: Dict[str, Any]) -> Optional[datetime]:
    # Preferred Wazuh-style fields.
    for key in ("@timestamp", "timestamp"):
        val = event.get(key)
        if isinstance(val, str):
            dt = parse_iso_utc(val)
            if dt:
                return dt

    # Some events only expose nested timestamps.
    data = event.get("data") or {}
    for key in ("timestamp",):
        val = data.get(key)
        if isinstance(val, str):
            dt = parse_iso_utc(val)
            if dt:
                return dt

    # Windows EventChannel logs often store event time here.
    # archives.json samples for agent 001 show this path while @timestamp is empty.
    win_data = data.get("win") if isinstance(data, dict) else None
    if isinstance(win_data, dict):
        system = win_data.get("system")
        if isinstance(system, dict):
            for key in ("systemTime", "systemtime"):
                val = system.get(key)
                if isinstance(val, str):
                    dt = parse_iso_utc(val)
                    if dt:
                        return dt

    # Some decoders may put `win` at top-level instead of under `data`.
    win_top = event.get("win")
    if isinstance(win_top, dict):
        system = win_top.get("system")
        if isinstance(system, dict):
            for key in ("systemTime", "systemtime"):
                val = system.get(key)
                if isinstance(val, str):
                    dt = parse_iso_utc(val)
                    if dt:
                        return dt

    # Fallback: predecoder timestamp (no year/timezone). Best effort only.
    predecoder = event.get("predecoder") or {}
    pre_ts = predecoder.get("timestamp")
    if isinstance(pre_ts, str):
        pre_ts = pre_ts.strip()
        now = datetime.now(timezone.utc)
        for fmt in ("%b %d %H:%M:%S", "%m/%d/%Y-%H:%M:%S.%f", "%m/%d/%Y-%H:%M:%S"):
            try:
                parsed = datetime.strptime(pre_ts, fmt)
                if fmt == "%b %d %H:%M:%S":
                    parsed = parsed.replace(year=now.year)
                return parsed.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def tail_json_lines(path: Path, max_lines: int) -> List[Dict[str, Any]]:
    lines: List[str] = []
    with path.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line:
                lines.append(line)

    out: List[Dict[str, Any]] = []
    for raw in lines[-max_lines:]:
        try:
            out.append(json.loads(raw))
        except json.JSONDecodeError:
            continue
    return out


def fetch_table(conn, table: str, limit: int = 50) -> List[Dict[str, Any]]:
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM {table} LIMIT {limit}")
    cols = [c[0] for c in cur.description]
    return [dict(zip(cols, row)) for row in cur.fetchall()]


def load_assets(agent_id: str) -> Dict[str, Any]:
    db_path = DB_DIR / f"{agent_id}.db"
    if not db_path.exists():
        return {}
    conn = sqlite3.connect(str(db_path))
    assets = {
        "sys_osinfo": fetch_table(conn, "sys_osinfo", 1),
        "sys_processes": fetch_table(conn, "sys_processes", 50),
        "sys_ports": fetch_table(conn, "sys_ports", 50),
        "sys_users": fetch_table(conn, "sys_users", 50),
    }
    conn.close()
    return assets


def agent_id_of(event: Dict[str, Any]) -> str:
    return str((event.get("agent") or {}).get("id") or "")


def agent_name_of(event: Dict[str, Any]) -> str:
    return str((event.get("agent") or {}).get("name") or "")


def agent_ip_of(event: Dict[str, Any]) -> str:
    return str((event.get("agent") or {}).get("ip") or "")


def event_level(event: Dict[str, Any]) -> int:
    rule = event.get("rule") or {}
    level = rule.get("level", 0)
    try:
        return int(level)
    except (TypeError, ValueError):
        return 0


def deep_get(data: Dict[str, Any], path: Tuple[str, ...]) -> Any:
    cur: Any = data
    for key in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
        if cur is None:
            return None
    return cur


def event_text(event: Dict[str, Any]) -> str:
    parts: List[str] = []
    full_log = event.get("full_log")
    if full_log:
        parts.append(str(full_log))
    previous_output = event.get("previous_output")
    if previous_output:
        parts.append(str(previous_output)[:2000])
    rule = event.get("rule") or {}
    if rule.get("description"):
        parts.append(str(rule["description"]))
    if rule.get("id"):
        parts.append(str(rule["id"]))
    groups = rule.get("groups") or []
    for g in groups:
        parts.append(str(g))

    data = event.get("data") or {}
    candidate_paths = (
        ("command",),
        ("command_line",),
        ("cmd",),
        ("process",),
        ("process_name",),
        ("process_path",),
        ("path",),
        ("file",),
        ("filename",),
        ("url",),
        ("message",),
        ("win", "eventdata", "commandLine"),
        ("win", "eventdata", "image"),
        ("win", "eventdata", "parentImage"),
        ("win", "eventdata", "targetFilename"),
        ("win", "eventdata", "details"),
    )
    for path in candidate_paths:
        value = deep_get(data, path)
        if value is None:
            continue
        if isinstance(value, (dict, list)):
            parts.append(json.dumps(value, ensure_ascii=False)[:600])
        else:
            parts.append(str(value))

    return " ".join(parts).lower()


def is_suspicious(text: str) -> bool:
    return any(token in text for token in SUSPICIOUS_KEYWORDS)


def is_noise(text: str) -> bool:
    return any(token in text for token in NOISE_KEYWORDS)


def event_key(event: Dict[str, Any]) -> str:
    return "|".join(
        [
            str(event.get("id") or ""),
            str(event.get("timestamp") or ""),
            str(event.get("location") or ""),
            str(event.get("full_log") or "")[:256],
        ]
    )


def score_event(event: Dict[str, Any], source: str) -> Tuple[int, bool, bool]:
    level = event_level(event)
    text = event_text(event)
    suspicious = is_suspicious(text)
    noisy = is_noise(text)

    score = 0
    if source == "alerts":
        score += 3
    if level >= 10:
        score += 10
    elif level >= 7:
        score += 7
    elif level >= 5:
        score += 4
    elif level >= 3:
        score += 2
    if suspicious:
        score += 8
    if "click-fix.bat" in text or "atomic-license.txt" in text:
        score += 12
    if "invoke-webrequest" in text or "downloadfile" in text or "bitsadmin" in text:
        score += 6
    if "/beacon" in text:
        score += 10
    if "cron" in text and "/tmp/" in text:
        score += 8
    if noisy and not suspicious:
        score -= 6
    return score, suspicious, noisy


def select_events(
    agent_events: List[Dict[str, Any]],
    max_per_agent: int,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    ranked: List[Tuple[int, int, Dict[str, Any], bool, bool]] = []
    for idx, wrapped in enumerate(agent_events):
        source = wrapped["_source"]
        event = wrapped["event"]
        score, suspicious, noisy = score_event(event, source)
        ranked.append((score, idx, event, suspicious, noisy))

    ranked.sort(key=lambda item: (item[0], item[1]), reverse=True)

    selected: List[Dict[str, Any]] = []
    seen = set()
    stats = {
        "selected_high_signal": 0,
        "selected_medium_signal": 0,
        "selected_context": 0,
        "noise_filtered": 0,
    }

    high_cap = int(max_per_agent * 0.7)
    medium_cap = int(max_per_agent * 0.2)

    for score, _, event, suspicious, noisy in ranked:
        key = event_key(event)
        if key in seen:
            continue
        if noisy and not suspicious and score < 3:
            stats["noise_filtered"] += 1
            continue
        if score >= 10 and len(selected) < high_cap:
            selected.append(event)
            seen.add(key)
            stats["selected_high_signal"] += 1
        if len(selected) >= max_per_agent:
            return selected, stats

    for score, _, event, suspicious, noisy in ranked:
        key = event_key(event)
        if key in seen:
            continue
        if noisy and not suspicious and score < 2:
            stats["noise_filtered"] += 1
            continue
        if 4 <= score < 10 and stats["selected_medium_signal"] < medium_cap:
            selected.append(event)
            seen.add(key)
            stats["selected_medium_signal"] += 1
        if len(selected) >= max_per_agent:
            return selected, stats

    for score, _, event, suspicious, noisy in ranked:
        key = event_key(event)
        if key in seen:
            continue
        if noisy and not suspicious and score <= 0:
            stats["noise_filtered"] += 1
            continue
        selected.append(event)
        seen.add(key)
        stats["selected_context"] += 1
        if len(selected) >= max_per_agent:
            break

    return selected, stats


def main():
    args = parse_args()
    target_agent_id = args.agent_id.strip()
    max_events = args.max_events if args.max_events > 0 else MAX_ARCHIVE_EVENTS
    max_alerts = args.max_alerts if args.max_alerts > 0 else MAX_ALERT_EVENTS
    max_per_agent = args.max_per_agent if args.max_per_agent > 0 else MAX_PER_AGENT
    since_utc = parse_iso_utc(args.since)

    archives = tail_json_lines(ARCHIVES, max_events)
    alerts = tail_json_lines(ALERTS, max_alerts)

    grouped: Dict[str, List[Dict[str, Any]]] = {}
    agent_names: Dict[str, str] = {}
    agent_ips: Dict[str, str] = {}
    source_stats: Dict[str, Dict[str, int]] = {}

    def ingest(event: Dict[str, Any], source: str):
        if since_utc:
            event_time = parse_event_time(event)
            # Under a strict time window, events without parsable timestamps
            # are dropped to avoid old/noisy records contaminating AI input.
            if event_time is None:
                return
            if event_time < since_utc:
                return
        aid = agent_id_of(event)
        if not aid:
            return
        if target_agent_id and aid != target_agent_id:
            return
        grouped.setdefault(aid, []).append({"_source": source, "event": event})
        if agent_name_of(event):
            agent_names[aid] = agent_name_of(event)
        if agent_ip_of(event):
            agent_ips[aid] = agent_ip_of(event)
        per_agent = source_stats.setdefault(aid, {"alerts_total": 0, "archives_total": 0})
        if source == "alerts":
            per_agent["alerts_total"] += 1
        else:
            per_agent["archives_total"] += 1

    for ev in alerts:
        ingest(ev, "alerts")
    for ev in archives:
        ingest(ev, "archives")

    payloads = []
    for aid, events in grouped.items():
        selected, selected_stats = select_events(events, max_per_agent=max_per_agent)
        stats = source_stats.get(aid, {})
        payloads.append(
            {
                "generated_at": datetime.utcnow().isoformat() + "Z",
                "agent_id": aid,
                "agent_name": agent_names.get(aid),
                "agent_ip": agent_ips.get(aid),
                "events": selected,
                "assets": load_assets(aid),
                "selection_stats": {
                    "alerts_total": stats.get("alerts_total", 0),
                    "archives_total": stats.get("archives_total", 0),
                    "selected_total": len(selected),
                    **selected_stats,
                },
            }
        )

    out = {"payloads": payloads}
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
