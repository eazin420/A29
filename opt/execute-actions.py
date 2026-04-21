#!/usr/bin/env python3
import json
import os
import sys
import time
import uuid
import ssl
import urllib.request
import base64
import subprocess, shlex

PENDING_DIR = "/var/lib/ai-runner/pending"
CONFIG_FILE = "/etc/ai-runner.conf"

def load_env_file(path):
    if not os.path.exists(path):
        return {}
    env = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def parse_map(raw: str):
    mappings = {}
    for chunk in str(raw or "").replace(";", ",").split(","):
        item = chunk.strip()
        if not item or "=" not in item:
            continue
        k, v = item.split("=", 1)
        key = k.strip().lower()
        value = v.strip()
        if key and value:
            mappings[key] = value
    return mappings


def map_keys(value):
    text = str(value or "").strip().lower()
    if not text:
        return []
    out = [text]
    if text.isdigit():
        out.append(str(int(text)))
        out.append(text.zfill(3))
    dedup = []
    for item in out:
        if item not in dedup:
            dedup.append(item)
    return dedup


def resolve_ssh_user(cfg: dict, plan: dict) -> str:
    user_map = parse_map(os.getenv("SSH_USER_MAP") or cfg.get("SSH_USER_MAP", ""))
    candidates = [
        plan.get("agent_id"),
        plan.get("agent_name"),
        plan.get("agent_ip"),
    ]
    for value in candidates:
        for key in map_keys(value):
            mapped = user_map.get(key, "").strip()
            if mapped:
                return mapped
    return (os.getenv("SSH_USER") or cfg.get("SSH_USER") or "").strip()
def run_remote(ip, user, key, cmd):
      base = [
          "ssh",
          "-i",
          key,
          "-o",
          "IdentitiesOnly=yes",
          "-o",
          "BatchMode=yes",
          "-o",
          "PreferredAuthentications=publickey",
          "-o",
          "PubkeyAuthentication=yes",
          "-o",
          "StrictHostKeyChecking=no",
          "-o",
          "ConnectTimeout=5",
          f"{user}@{ip}",
          cmd,
      ]
      return subprocess.check_output(base, text=True).strip()

def post_to_indexer(doc: dict):
    cfg = load_env_file(CONFIG_FILE)
    url = cfg.get("INDEXER_URL") or os.getenv("INDEXER_URL")
    user = cfg.get("INDEXER_USER") or os.getenv("INDEXER_USER")
    pwd = cfg.get("INDEXER_PASS") or os.getenv("INDEXER_PASS")
    if not url or not user or not pwd:
        return None

    index = f"ai-approvals-{time.strftime('%Y.%m.%d', time.gmtime())}"
    target = f"{url.rstrip('/')}/{index}/_doc"

    data = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(target, data=data, method="POST")
    token = base64.b64encode(f"{user}:{pwd}".encode()).decode()
    req.add_header("Authorization", f"Basic {token}")
    req.add_header("Content-Type", "application/json")

    ctx = ssl._create_unverified_context()
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        return resp.read().decode("utf-8")
def post_to_indexer_with_prefix(doc: dict, prefix: str):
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

def write_action_result_pending(plan: dict, approval_id: str):
    """
    将待审批的动作结果写入索引器。

    Args:
        plan (dict): AI 生成的计划字典
        approval_id (str): 对应审批 ID
    """
    doc = {
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "approval_id": approval_id,
        "agent_id": plan.get("agent_id"),
        "agent_ip": plan.get("agent_ip"),
        "classification": plan.get("classification"),
        "severity": plan.get("severity"),
        "actions": plan.get("actions", []),
        "evaluated": False,
        "success": None,
        "outcome": "pending_approval",
        "strategy_snapshot": {
            "action_mode": plan.get("action_mode"),
            "action_confidence": plan.get("action_confidence"),
            "strategy_reason": plan.get("strategy_reason"),
        },
    }
    # 写入索引器
    post_to_indexer_with_prefix(doc, "ai-action-results")


def write_case_record(plan: dict, approval_id: str):
    """
    将审批案件记录写入索引器。

    Args:
        plan (dict): AI 生成的计划字典
        approval_id (str): 对应审批 ID
    """
    doc = {
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "case_id": f"case-{approval_id}",
        "approval_id": approval_id,
        "agent_id": plan.get("agent_id"),
        "agent_ip": plan.get("agent_ip"),
        "event": {
            "summary": plan.get("summary", ""),
            "recommended_actions": plan.get("recommended_actions", []),
        },
        "decision": {
            "classification": plan.get("classification"),
            "severity": plan.get("severity"),
            "require_approval": plan.get("require_approval", True),
            "strategy": {
                "action_mode": plan.get("action_mode"),
                "action_confidence": plan.get("action_confidence"),
                "strategy_reason": plan.get("strategy_reason"),
            },
        },
        "actions": plan.get("actions", []),
        "result": {
            "status": "pending",
            "outcome": "pending_approval",
            "approval_id": approval_id,
        },
    }
    # 写入索引器
    post_to_indexer_with_prefix(doc, "ai-cases")
    
def main():
    if len(sys.argv) != 2:
        print("Usage: execute-actions.py <plan.json>", file=sys.stderr)
        sys.exit(1)

    plan_path = sys.argv[1]
    with open(plan_path, "r", encoding="utf-8") as f:
        plan = json.load(f)
    attack_classes = {
	        "WebShell",
	        "BruteForce",
	        "Malware",
	        "Suspicious_Exec",
	        "Data_Exfiltration",
    }
    trigger_sandbox = plan.get("classification") in attack_classes
    # === 静态沙箱分析（仅攻击类触发）===
    if trigger_sandbox:
        file_path = None

        # 1) 优先从 targets 里取
        targets = plan.get("targets") or {}
        file_path = targets.get("file_path")

        # 2) 如果没有，从 summary / recommended_actions 里简单提取路径
        if not file_path:
            import re
            text = (plan.get("summary") or "") + " " + " ".join(plan.get("recommended_actions") or [])
            m = re.search(r'(/[^ \n\t]+)', text)
            if m:
                file_path = m.group(1)
        if file_path:
            file_path = file_path.strip("'\" )")
        # 3) 生成沙箱结果
        sandbox_doc = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "agent_id": plan.get("agent_id"),
            "classification": plan.get("classification"),
            "sandbox_type": "static",
            "file_path": file_path,
        }

        # 4) 静态分析：file / sha256 / strings
        cfg = load_env_file(CONFIG_FILE)
        ssh_user = resolve_ssh_user(cfg, plan)
        ssh_key = cfg.get("SSH_KEY")
        agent_ip = plan.get("agent_ip")

        if file_path and agent_ip and ssh_user and ssh_key:
            qt = shlex.quote(file_path)
            try:
                file_type = run_remote(agent_ip, ssh_user, ssh_key, f"file -b {qt}")
            except Exception:
                file_type = ""
            try:
                sha256 = run_remote(agent_ip, ssh_user, ssh_key, f"sha256sum {qt} | awk '{{print $1}}'")
            except Exception:
                sha256 = ""
            try:
                strings = run_remote(agent_ip, ssh_user, ssh_key, f"strings -n 6 {qt} | head -n 20").splitlines()
            except Exception:
                strings = []

            sandbox_doc.update({
                "file_type": file_type,
                "sha256": sha256,
                "strings_sample": strings
            })
        else:
            sandbox_doc.update({
                "status": "not_found_or_no_ssh"
            })

        # 5) 写回 ai-sandbox-*
        try:
            cfg = load_env_file(CONFIG_FILE)
            url = cfg.get("INDEXER_URL") or os.getenv("INDEXER_URL")
            user = cfg.get("INDEXER_USER") or os.getenv("INDEXER_USER")
            pwd = cfg.get("INDEXER_PASS") or os.getenv("INDEXER_PASS")
            if url and user and pwd:
                index = f"ai-sandbox-{time.strftime('%Y.%m.%d', time.gmtime())}"
                target = f"{url.rstrip('/')}/{index}/_doc"
                data = json.dumps(sandbox_doc, ensure_ascii=False).encode("utf-8")
                req = urllib.request.Request(target, data=data, method="POST")
                token = base64.b64encode(f"{user}:{pwd}".encode()).decode()
                req.add_header("Authorization", f"Basic {token}")
                req.add_header("Content-Type", "application/json")
                ctx = ssl._create_unverified_context()
                urllib.request.urlopen(req, context=ctx, timeout=10).read()
        except Exception as e:
            print(f"Sandbox write failed: {e}", file=sys.stderr)
    os.makedirs(PENDING_DIR, exist_ok=True)

    approval = {
        "id": f"approval-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "status": "pending",
        "severity": plan.get("severity"),
        "classification": plan.get("classification"),
        "agent_id": plan.get("agent_id"),
        "agent_ip": plan.get("agent_ip"),
        "summary": plan.get("summary", ""),
        "recommended_actions": plan.get("recommended_actions", []),
        "actions": plan.get("actions", []),
        "targets": plan.get("targets", {}),
        "evidence": {
            "plan_path": plan_path
        }
    }

    out_path = os.path.join(PENDING_DIR, f"{approval['id']}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(approval, f, ensure_ascii=False, indent=2)

    # 写回 Indexer（可选）
    try:
        post_to_indexer(approval)
    except Exception as e:
        print(f"Indexer write failed: {e}", file=sys.stderr)
    try:
        write_action_result_pending(plan, approval["id"])
    except Exception as e:
        print(f"ai-action-results write failed: {e}", file=sys.stderr)

    try:
        write_case_record(plan, approval["id"])
    except Exception as e:
        print(f"ai-cases write failed: {e}", file=sys.stderr)
        
    print(out_path)

if __name__ == "__main__":
    main()
