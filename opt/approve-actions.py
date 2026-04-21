#!/usr/bin/env python3
import json, os, sys, time, ssl, base64, subprocess, shlex, urllib.request
import glob
CONFIG_FILE = "/etc/ai-runner.conf"
PENDING_DIR = "/var/lib/ai-runner/pending"
APPROVED_DIR = "/var/lib/ai-runner/approved"


def load_env_file(path):
    """读取配置文件，返回 key=value 字典"""
    env = {}
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"')
    return env


def post_to_indexer(doc, prefix):
    """将字典文档 post 到 Elasticsearch 或 Indexer"""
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


def run_remote(ip, user, key, cmd):
    """通过 SSH 在远程 agent 执行命令"""
    base = [
        "ssh",
        "-i", key,
        "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=5",
        f"{user}@{ip}",
        cmd
    ]
    return subprocess.check_output(base, text=True).strip()


def main():
    if len(sys.argv) != 2:
        print("Usage: approve-actions.py <approval.json>", file=sys.stderr)
        sys.exit(1)

    path = sys.argv[1]
    with open(path, "r", encoding="utf-8") as f:
        approval = json.load(f)

    cfg = load_env_file(CONFIG_FILE)
    ssh_user = cfg.get("SSH_USER")
    ssh_key = cfg.get("SSH_KEY")
    agent_ip = approval.get("agent_ip")
    actions = approval.get("actions", [])
    targets = approval.get("targets", {}) or {}
    if not agent_ip or not ssh_user or not ssh_key:
        raise Exception("missing agent_ip or ssh config")

    try:
        # 确保目标目录存在
        subprocess.check_call([
            "ssh","-i",ssh_key,
            "-o","StrictHostKeyChecking=no",
            "-o","ConnectTimeout=5",
            f"{ssh_user}@{agent_ip}",
            "sudo mkdir -p /opt/actions"
        ])
        files = glob.glob("/opt/actions/*.sh")
        if not files:
            raise Exception("no action scripts in /opt/actions")
        # scp 发送脚本到 /tmp
        subprocess.check_call([
            "scp","-i",ssh_key,
            "-o","StrictHostKeyChecking=no",
            "-o","ConnectTimeout=5"] + files + [f"{ssh_user}@{agent_ip}:/tmp/"])

        # 移动到 /opt/actions 并赋权
        subprocess.check_call([
            "ssh","-i",ssh_key,
            "-o","StrictHostKeyChecking=no",
            "-o","ConnectTimeout=5",
            f"{ssh_user}@{agent_ip}",
            "sudo mv /tmp/*.sh /opt/actions/ && sudo chmod +x /opt/actions/*.sh"
        ])
    except Exception as e:
        raise Exception(f"script sync failed: {e}")
    os.makedirs(APPROVED_DIR, exist_ok=True)

    # === 执行动作 ===
    for act in actions:
        status = "success"
        message = "ok"
        try:
            if act == "review_only":
                status = "skipped"
                message = "review_only"
                # 写回结果
                result_doc = {
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "agent_id": approval.get("agent_id"),
                    "agent_ip": agent_ip,
                    "classification": approval.get("classification"),
                    "action": act,
                    "status": status,
                    "message": message
                }
                try:
                    post_to_indexer(result_doc, "ai-action-results")
                except Exception as e:
                    print(f"result write failed: {e}", file=sys.stderr)
                continue
            if act == "block_ip":
                ip = targets.get("src_ip") or targets.get("dst_ip")
                if not ip:
                    raise Exception("missing src_ip/dst_ip")
                run_remote(agent_ip, ssh_user, ssh_key, f"/opt/actions/block_ip.sh {shlex.quote(ip)}")

            elif act == "isolate_host":
                run_remote(agent_ip, ssh_user, ssh_key, "/opt/actions/isolate_host.sh")

            elif act == "quarantine_file":
                fpath = targets.get("file_path")
                if not fpath:
                    raise Exception("missing file_path")
                fpath = fpath.strip("'\"")
                run_remote(agent_ip, ssh_user, ssh_key, f"/opt/actions/quarantine_file.sh {shlex.quote(fpath)}")
            elif act == "kill_process":
                pid = targets.get("pid")
                if not pid:
                    raise Exception("missing pid")
                run_remote(agent_ip, ssh_user, ssh_key, f"/opt/actions/kill_process.sh {shlex.quote(str(pid))}")
            else:
                raise Exception(f"unknown action {act}")

        except Exception as e:
            status = "fail"
            message = str(e)

        # 写回执行结果到 Indexer
        result_doc = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "agent_id": approval.get("agent_id"),
            "agent_ip": agent_ip,
            "classification": approval.get("classification"),
            "action": act,
            "status": status,
            "message": message,
            "evaluated": True,
            "success": (status == "success")
        }
        try:
            post_to_indexer(result_doc, "ai-action-results")
        except Exception as e:
            print(f"result write failed: {e}", file=sys.stderr)

    # === 标记审批完成 ===
    approval["status"] = "approved"
    approval["approved_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    # 移动 approval 文件到 APPROVED_DIR
    new_path = os.path.join(APPROVED_DIR, os.path.basename(path))
    with open(new_path, "w", encoding="utf-8") as f:
        json.dump(approval, f, ensure_ascii=False, indent=2)
    os.remove(path)

    print(new_path)


if __name__ == "__main__":
    main()
