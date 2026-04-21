#!/usr/bin/env bash
set -euo pipefail

TARGET_AGENT_ID="${TARGET_AGENT_ID:-}"
AI_MAX_EVENTS="${AI_MAX_EVENTS:-}"
AI_MAX_ALERTS="${AI_MAX_ALERTS:-}"
AI_MAX_PER_AGENT="${AI_MAX_PER_AGENT:-}"
AI_SINCE="${AI_SINCE:-}"
AI_RETRIES="${AI_RETRIES:-}"

if [[ -z "${TARGET_AGENT_ID}" && -f /etc/ai-runner.conf ]]; then
  TARGET_AGENT_ID="$(awk -F= '/^TARGET_AGENT_ID=/{print $2}' /etc/ai-runner.conf | tail -n 1 | tr -d '[:space:]')"
fi
if [[ -z "${AI_MAX_EVENTS}" && -f /etc/ai-runner.conf ]]; then
  AI_MAX_EVENTS="$(awk -F= '/^AI_MAX_EVENTS=/{print $2}' /etc/ai-runner.conf | tail -n 1 | tr -d '[:space:]')"
fi
if [[ -z "${AI_MAX_ALERTS}" && -f /etc/ai-runner.conf ]]; then
  AI_MAX_ALERTS="$(awk -F= '/^AI_MAX_ALERTS=/{print $2}' /etc/ai-runner.conf | tail -n 1 | tr -d '[:space:]')"
fi
if [[ -z "${AI_MAX_PER_AGENT}" && -f /etc/ai-runner.conf ]]; then
  AI_MAX_PER_AGENT="$(awk -F= '/^AI_MAX_PER_AGENT=/{print $2}' /etc/ai-runner.conf | tail -n 1 | tr -d '[:space:]')"
fi
if [[ -z "${AI_SINCE}" && -f /etc/ai-runner.conf ]]; then
  AI_SINCE="$(awk -F= '/^AI_SINCE=/{print $2}' /etc/ai-runner.conf | tail -n 1 | tr -d '[:space:]')"
fi
if [[ -z "${AI_RETRIES}" && -f /etc/ai-runner.conf ]]; then
  AI_RETRIES="$(awk -F= '/^AI_RETRIES=/{print $2}' /etc/ai-runner.conf | tail -n 1 | tr -d '[:space:]')"
fi
if [[ -z "${AI_RETRIES}" ]]; then
  AI_RETRIES=2
fi

INPUT_BUILDER_ARGS=()
if [[ -n "${TARGET_AGENT_ID}" ]]; then
  INPUT_BUILDER_ARGS+=(--agent-id "${TARGET_AGENT_ID}")
fi
if [[ -n "${AI_MAX_EVENTS}" ]]; then
  INPUT_BUILDER_ARGS+=(--max-events "${AI_MAX_EVENTS}")
fi
if [[ -n "${AI_MAX_ALERTS}" ]]; then
  INPUT_BUILDER_ARGS+=(--max-alerts "${AI_MAX_ALERTS}")
fi
if [[ -n "${AI_MAX_PER_AGENT}" ]]; then
  INPUT_BUILDER_ARGS+=(--max-per-agent "${AI_MAX_PER_AGENT}")
fi
if [[ -n "${AI_SINCE}" ]]; then
  INPUT_BUILDER_ARGS+=(--since "${AI_SINCE}")
fi

# 1) 生成分组输入
python3 /opt/ai-input-builder.py "${INPUT_BUILDER_ARGS[@]}" > /tmp/ai-input.json

# 2) 逐个 agent 处理
AI_RUNNER_RETRIES="${AI_RETRIES}" python3 - <<'PY'
import base64
import ipaddress
import json
import os
import ssl
import subprocess
import tempfile
import time
import urllib.request
from typing import Any, Dict, List, Tuple

INPUT = "/tmp/ai-input.json"
CONFIG_FILE = "/etc/ai-runner.conf"
LATEST_DIR = "/opt/ai-analysis-service/results/ai-runner-latest"
os.makedirs(LATEST_DIR, exist_ok=True)


def load_env_file(path: str) -> Dict[str, str]:
    if not os.path.exists(path):
        return {}
    out: Dict[str, str] = {}
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            out[key.strip()] = value.strip().strip("'").strip('"')
    return out


def normalize_ip(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    lowered = text.lower()
    if lowered in {"unknown", "none", "null", "?", "any"}:
        return ""
    if "%" in text:
        text = text.split("%", 1)[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


def first_valid_ip(events: List[Dict[str, Any]], keys: List[str]) -> str:
    for event in events:
        data = event.get("data") or {}
        for key in keys:
            normalized = normalize_ip(data.get(key))
            if normalized:
                return normalized
    return ""


def normalize_recommended_actions(value: Any) -> List[str]:
    if isinstance(value, str):
        text = value.strip()
        return [text] if text else []
    if isinstance(value, list):
        out: List[str] = []
        for item in value:
            text = str(item or "").strip()
            if text:
                out.append(text)
        return out
    text = str(value or "").strip()
    return [text] if text else []


def is_valid_assessment(result: Dict[str, Any]) -> Tuple[bool, str]:
    required = ("severity", "classification", "response_category", "summary", "recommended_actions")
    if not isinstance(result, dict):
        return False, "assessment is not a json object"
    if any(key not in result for key in required):
        return False, "missing required fields"
    for key in ("severity", "classification", "response_category", "summary"):
        text = str(result.get(key) or "").strip()
        if not text:
            return False, f"empty required field: {key}"
    actions = normalize_recommended_actions(result.get("recommended_actions"))
    if not actions:
        return False, "recommended_actions is empty"
    result["recommended_actions"] = actions
    return True, ""


def request_ai(payload_path: str, output_path: str) -> Tuple[bool, str]:
    cmd = [
        "curl",
        "-sS",
        "-o",
        output_path,
        "-w",
        "%{http_code}",
        "-X",
        "POST",
        "http://127.0.0.1:8088/ai/analyze",
        "-H",
        "Content-Type: application/json",
        "-d",
        f"@{payload_path}",
    ]
    completed = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        return False, f"curl failed: {completed.stderr.strip() or completed.stdout.strip()}"
    status = (completed.stdout or "").strip()[-3:]
    if status != "200":
        body = ""
        if os.path.exists(output_path):
            with open(output_path, "r", encoding="utf-8", errors="ignore") as f:
                body = f.read(260).strip()
        return False, f"http_status={status} body={body}"
    return True, ""


CFG = load_env_file(CONFIG_FILE)
INDEXER_URL = os.getenv("INDEXER_URL") or CFG.get("INDEXER_URL", "")
INDEXER_USER = os.getenv("INDEXER_USER") or CFG.get("INDEXER_USER", "")
INDEXER_PASS = os.getenv("INDEXER_PASS") or CFG.get("INDEXER_PASS", "")
INDEXER_ENABLED = bool(INDEXER_URL and INDEXER_USER and INDEXER_PASS)
RETRIES = max(int(os.getenv("AI_RUNNER_RETRIES", "2") or "2"), 1)


def post_assessment(result: Dict[str, Any]) -> None:
    if not INDEXER_ENABLED:
        print("Indexer not configured; skip ai-assessments write")
        return
    index = f"ai-assessments-{time.strftime('%Y.%m.%d', time.gmtime())}"
    target = f"{INDEXER_URL.rstrip('/')}/{index}/_doc"
    payload = json.dumps(result, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(target, data=payload, method="POST")
    token = base64.b64encode(f"{INDEXER_USER}:{INDEXER_PASS}".encode()).decode()
    req.add_header("Authorization", f"Basic {token}")
    req.add_header("Content-Type", "application/json")
    ctx = ssl._create_unverified_context()
    with urllib.request.urlopen(req, context=ctx, timeout=10):
        return


with open(INPUT, "r", encoding="utf-8") as f:
    data = json.load(f)

payloads = data.get("payloads", [])
if not payloads:
    print("No payloads found")
    raise SystemExit(0)

for payload in payloads:
    fd, payload_path = tempfile.mkstemp(prefix="ai-in-", suffix=".json")
    os.close(fd)
    with open(payload_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False)

    output_path = payload_path.replace("ai-in-", "ai-out-")
    agent_tag = str(payload.get("agent_id") or "unknown")

    result: Dict[str, Any] = {}
    success = False
    last_error = ""

    for attempt in range(1, RETRIES + 1):
        ok, err = request_ai(payload_path, output_path)
        if not ok:
            last_error = err
            time.sleep(min(2 * attempt, 5))
            continue

        try:
            with open(output_path, "r", encoding="utf-8") as f:
                candidate = json.load(f)
        except json.JSONDecodeError as exc:
            last_error = f"ai output is not valid json: {exc}"
            time.sleep(min(2 * attempt, 5))
            continue

        valid, why = is_valid_assessment(candidate)
        if not valid:
            last_error = why
            time.sleep(min(2 * attempt, 5))
            continue

        result = candidate
        success = True
        break

    if not success:
        print(f"AI output invalid, skip agent={agent_tag}; reason={last_error}")
        os.remove(payload_path)
        continue

    result["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    result["agent_id"] = payload.get("agent_id")
    result["agent_name"] = payload.get("agent_name")
    result["agent_ip"] = payload.get("agent_ip")

    src = normalize_ip(result.get("src_ip")) or first_valid_ip(payload.get("events", []), ["src_ip", "srcip"])
    dst = normalize_ip(result.get("dst_ip")) or first_valid_ip(payload.get("events", []), ["dst_ip", "dstip"])
    result["src_ip"] = src or None
    result["dst_ip"] = dst or None

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False)

    latest_path = os.path.join(LATEST_DIR, f"latest-agent-{agent_tag}.json")
    with open(latest_path, "w", encoding="utf-8") as latest_out:
        json.dump(result, latest_out, ensure_ascii=False, indent=2)

    print(f"AI analyzed agent={agent_tag} output={output_path} latest={latest_path}")

    try:
        post_assessment(result)
    except Exception as exc:
        print(f"ai-assessments write failed for agent={agent_tag}: {exc}")

    plan_path = output_path.replace("ai-out-", "plan-")
    try:
        with open(plan_path, "w", encoding="utf-8") as plan_out:
            subprocess.run(["python3", "/opt/plan-actions.py", output_path], check=True, stdout=plan_out)
    except subprocess.CalledProcessError as exc:
        print(f"plan-actions failed for agent={agent_tag}: {exc}")
        os.remove(payload_path)
        continue

    try:
        subprocess.run(["sudo", "python3", "/opt/execute-actions.py", plan_path], check=True)
    except subprocess.CalledProcessError as exc:
        print(f"execute-actions failed for agent={agent_tag}: {exc}")

    os.remove(payload_path)
PY
