#!/usr/bin/env bash

set -euo pipefail

PENDING_DIR="/var/lib/ai-runner/pending"
STRATEGY_STATE="/var/lib/ai-runner/strategy-state.json"
RUNNER="/opt/ai-runner.sh"
RECORD_FEEDBACK="/opt/record_feedback.py"
BASE_DIR="/opt"
export PYTHONPATH="${BASE_DIR}:${PYTHONPATH:-}"

die() { echo "ERROR: $*" >&2; exit 1; }

get_latest_pending_file() {
  local f
  f="$(ls -1t "${PENDING_DIR}"/approval-*.json 2>/dev/null | head -n 1 || true)"
  [[ -n "${f}" ]] || die "No pending approval files found in ${PENDING_DIR}"
  echo "${f}"
}

print_strategy_state() {
  if [[ ! -f "${STRATEGY_STATE}" ]]; then
    echo "strategy-state: (missing) ${STRATEGY_STATE}"
    return 0
  fi
  python3 - "${STRATEGY_STATE}" <<'PY'
import json, sys
path = sys.argv[1]
d = json.load(open(path, "r", encoding="utf-8"))
keys = ["action_mode", "action_confidence", "consecutive_failure", "consecutive_success", "strategy_reason", "updated_at"]
out = {k: d.get(k) for k in keys}
print("strategy-state:", out)
PY
}

print_pending_summary() {
  local file="$1"
  python3 - "${file}" <<'PY'
import json, sys
path = sys.argv[1]
d = json.load(open(path, "r", encoding="utf-8"))
print("pending:", {
  "file": path,
  "id": d.get("id"),
  "classification": d.get("classification"),
  "actions": d.get("actions"),
  "has_strategy": "strategy" in d,
  "strategy": d.get("strategy", None),
})
PY
  echo "----"
}

wait_for_strategy_mode() {
  local expected="$1"
  local timeout_s="${2:-20}"
  local mode=""
  for ((i=0; i<timeout_s; i++)); do
    # 反复刷新策略文件，避免 OpenSearch 写入可见性延迟导致等待不到
    sudo python3 - <<'PY' >/dev/null 2>&1 || true
from feedback_strategy import refresh_strategy_state
refresh_strategy_state("/etc/ai-runner.conf")
PY
    mode="$(python3 - <<PY
import json,os
path="${STRATEGY_STATE}"
if not os.path.exists(path):
    print("")
else:
    d=json.load(open(path,"r",encoding="utf-8"))
    print(d.get("action_mode",""))
PY
)"
    if [[ "${mode}" == "${expected}" ]]; then
      echo "strategy-state.action_mode reached: ${mode}"
      return 0
    fi
    sleep 1
  done
  echo "WARN: Timeout waiting for strategy-state.action_mode='${expected}', last='${mode}'" >&2
  return 1
}

wait_for_confidence_increase() {
  local base_conf="$1"
  local timeout_s="${2:-20}"
  local conf=""
  for ((i=0; i<timeout_s; i++)); do
    conf="$(python3 - <<PY
import json,os
path="${STRATEGY_STATE}"
if not os.path.exists(path):
    print("0")
else:
    d=json.load(open(path,"r",encoding="utf-8"))
    print(d.get("action_confidence", 0.0))
PY
)"
    # 用 python 做浮点比较更可靠（用退出码控制重试）
    if python3 - <<PY
base_conf=float("${base_conf}")
conf=float("${conf}")
import sys
sys.exit(0 if conf > base_conf else 1)
PY
    then
      echo "strategy-state.action_confidence reached > base: ${conf}"
      return 0
    fi
  done
  die "Timeout waiting for action_confidence > ${base_conf}, last='${conf}'"
}

print_latest_feedback_for_approval() {
  local approval_id="$1"
  sudo python3 - <<PY
from ai_indexer import search
approval_id="${approval_id}"
def run_query(approval_query):
  body = {
    "size": 10,
    "sort": [{"recorded_at": {"order": "desc"}}],
    "query": {"bool": {"must": [
      {"term": {"evaluated": True}},
      approval_query,
    ]}},
  }
  return search("ai-action-results-*", body) or {}

resp = run_query({"term": {"approval_id": approval_id}})
hits = (resp or {}).get("hits", {}).get("hits", [])
if not hits:
  # 如果 approval_id 映射为 text，term 可能匹配不到；退化到 match
  resp = run_query({"match": {"approval_id": approval_id}})
  hits = (resp or {}).get("hits", {}).get("hits", [])
print("latest evaluated docs for approval_id:", approval_id)
for h in hits:
  s = h.get("_source", {}) or {}
  print(" - recorded_at=", s.get("recorded_at"), "success=", s.get("success"), "classification=", s.get("classification"))
PY
  echo "----"
}

make_test_ai_out() {
  local out_path="$1"
  cat > "${out_path}" <<JSON
{
  "severity": "High",
  "classification": "Malware",
  "summary": "test",
  "recommended_actions": ["kill_process","quarantine_file"],
  "agent_id": "000",
  "agent_name": null
}
JSON
}

assert_plan_actions_review_only() {
  local ai_out="$1"
  local plan_out="/tmp/plan-test-$$.json"
  sudo python3 /opt/plan-actions.py "${ai_out}" > "${plan_out}"
  python3 - <<PY
import json
plan=json.load(open("${plan_out}","r",encoding="utf-8"))
print("plan.actions=", plan.get("actions"))
assert plan.get("actions") == ["review_only"], "Expected actions to be ['review_only']"
PY
  rm -f "${plan_out}"
}

assert_plan_actions_not_review_only() {
  local ai_out="$1"
  local plan_out="/tmp/plan-test-$$.json"
  sudo python3 /opt/plan-actions.py "${ai_out}" > "${plan_out}"
  python3 - <<PY
import json
plan=json.load(open("${plan_out}","r",encoding="utf-8"))
print("plan.actions=", plan.get("actions"))
assert plan.get("actions") != ["review_only"], "Expected actions to differ from ['review_only']"
PY
  rm -f "${plan_out}"
}

record_streak() {
  local ok="$1"  # "success" or "failure"
  local approval_id="$2"
  local classification="$3"
  local i
  for i in 1 2 3; do
    if [[ "${ok}" == "failure" ]]; then
      sudo python3 "${RECORD_FEEDBACK}" --failure --approval-id "${approval_id}" --classification "${classification}" >/dev/null
    else
      sudo python3 "${RECORD_FEEDBACK}" --success --approval-id "${approval_id}" --classification "${classification}" >/dev/null
    fi
    echo "record_feedback: ${ok} #${i} -> approval_id=${approval_id} class=${classification}"
    # 给 indexer/策略落盘一点时间
    sleep 1
  done
}

run_and_check() {
  sudo bash "${RUNNER}"
  sleep 2
  local latest
  latest="$(get_latest_pending_file)"
  print_pending_summary "${latest}"
  print_strategy_state
}

main() {
  echo "=== Step 0: baseline (latest pending + strategy) ==="
  local latest
  latest="$(get_latest_pending_file)"

  local approval_id classification
  approval_id="$(python3 - "${latest}" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], "r", encoding="utf-8"))
print(d.get("id", ""))
PY
)"
  # 为了让“normal 模式”下 actions 不只是 review_only，这里固定用 Malware
  classification="Malware"

  print_pending_summary "${latest}"
  print_strategy_state

  [[ -n "${approval_id}" ]] || die "Could not extract approval id from ${latest}"

  AI_OUT_TEST="/tmp/ai-out-test-$$.json"
  make_test_ai_out "${AI_OUT_TEST}"

  echo
  echo "=== Step 1: record 3 failures -> expect action_mode=review_only ==="
  local step1_ok="0"
  for attempt in 1 2 3; do
    echo "-- Step1 attempt ${attempt} --"
    record_streak failure "${approval_id}" "${classification}"
    print_latest_feedback_for_approval "${approval_id}"
    if wait_for_strategy_mode "review_only" 20; then
      step1_ok="1"
      break
    fi
  done
  [[ "${step1_ok}" == "1" ]] || die "Step1 failed to reach review_only after attempts"
  assert_plan_actions_review_only "${AI_OUT_TEST}"

  echo
  echo "=== Step 2: record 3 successes -> expect action_mode=normal ==="
  # 读取失败前 confidence，后面对比会用到
  base_conf="$(python3 - <<PY
import json,os
path="${STRATEGY_STATE}"
d=json.load(open(path,"r",encoding="utf-8")) if os.path.exists(path) else {}
print(d.get("action_confidence", 0.5))
PY
)"
  local step2_ok="0"
  for attempt in 1 2 3; do
    echo "-- Step2 attempt ${attempt} --"
    record_streak success "${approval_id}" "${classification}"
    print_latest_feedback_for_approval "${approval_id}"
    if wait_for_strategy_mode "normal" 20; then
      step2_ok="1"
      break
    fi
  done
  [[ "${step2_ok}" == "1" ]] || die "Step2 failed to reach normal after attempts"
  wait_for_confidence_increase "${base_conf}" 20
  assert_plan_actions_not_review_only "${AI_OUT_TEST}"

  echo
  echo "ALL TESTS PASSED."
}

main "$@"


