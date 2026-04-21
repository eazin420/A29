#!/usr/bin/env bash
set -euo pipefail

# Atomic Red Team aligned simulation:
# T1110.004 - Brute Force: Credential Stuffing (SSH on Linux/Kylin)

SSH_USER="${SSH_USER:-ll666}"
TARGET_IP="${TARGET_IP:-10.21.184.130}"
TARGET_AGENT_ID="${TARGET_AGENT_ID:-003}"
START_TS_FILE="${START_TS_FILE:-/tmp/kylin_t1110_004_start_ts.txt}"
CREDS_FILE="${CREDS_FILE:-/tmp/kylin_t1110_004_creds.txt}"

echo "[1/3] 记录开始时间(UTC)..."
START_TS="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
echo "$START_TS" >"$START_TS_FILE"
echo "START_TS=$START_TS"
echo "START_TS_FILE=$START_TS_FILE"

echo "[2/3] 准备凭据列表(故意错误口令，用于产生失败认证日志)..."
cat >"$CREDS_FILE" <<EOF
${SSH_USER}:BadPass_001
${SSH_USER}:BadPass_002
${SSH_USER}:BadPass_003
${SSH_USER}:BadPass_004
${SSH_USER}:BadPass_005
${SSH_USER}:BadPass_006
${SSH_USER}:BadPass_007
${SSH_USER}:BadPass_008
EOF
echo "CREDS_FILE=$CREDS_FILE"

if ! command -v sshpass >/dev/null 2>&1; then
  echo "ERROR: 未安装 sshpass，请先安装: sudo apt-get update && sudo apt-get install -y sshpass"
  exit 1
fi

echo "[3/3] 执行 SSH 凭据爆破模拟到 ${SSH_USER}@${TARGET_IP} ..."
while IFS=: read -r user pass; do
  sshpass -p "$pass" ssh \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=5 \
    -o NumberOfPasswordPrompts=1 \
    -o PreferredAuthentications=password,keyboard-interactive \
    -o PubkeyAuthentication=no \
    "${user}@${TARGET_IP}" "echo AUTH_OK" >/dev/null 2>&1 || true
done <"$CREDS_FILE"

echo
echo "完成。"
echo "后续触发 AI（按编号过滤）:"
echo "  SINCE=\"\$(cat $START_TS_FILE)\""
echo "  sudo AI_SINCE=\"\$SINCE\" TARGET_AGENT_ID=$TARGET_AGENT_ID AI_MAX_EVENTS=30000 AI_MAX_PER_AGENT=500 /opt/ai-runner.sh"
echo
echo "后续触发攻击链（只分析该编号，且不覆盖前端主文件）:"
echo "  SINCE=\"\$(cat $START_TS_FILE)\""
echo "  sudo TARGET_AGENT_ID=$TARGET_AGENT_ID AI_SINCE=\"\$SINCE\" AI_CHAIN_LOG_PATH=/tmp/ai_attack_chains_${TARGET_AGENT_ID}.log AI_CHAIN_WAZUH_LOG_PATH=/tmp/ai_attack_chains_wazuh_${TARGET_AGENT_ID}.log /opt/ai-analysis-service/.venv/bin/python /opt/ai-analysis-service/wazuh_attack_chain_analyzer.py"
