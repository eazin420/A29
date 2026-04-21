import json
import sys
import re
def extract_dst_ip(text: str):
    if not text:
        return None
    # 匹配 http://IP:PORT 或 https://IP:PORT
    m = re.search(r'https?://(\d+\.\d+\.\d+\.\d+)', text)
    return m.group(1) if m else None
def extract_file_path(text: str):
    if not text:
        return None
    m = re.search(r'(/[^ \n\t]+)', text)
    return m.group(1) if m else None

AI_OUT = sys.argv[1]
RULES = "/opt/action-map.json"

# 读取规则文件
with open(RULES, "r", encoding="utf-8") as f:
    rules = json.load(f)

# 读取AI输出文件
with open(AI_OUT, "r", encoding="utf-8") as f:
    ai = json.load(f)

# 分类字段约定：
# - classification_raw: 模型原始分类文本
# - response_category: 归一化后的响应类别
# - classification: 兼容旧字段，等同 response_category
classification_raw = ai.get("classification", "Unknown")
response_category = ai.get("response_category") or classification_raw
classification_detail = classification_raw
classification = response_category
severity = ai.get("severity", "Low")

from feedback_strategy import get_strategy_for_plan

CONFIG_FILE = "/etc/ai-runner.conf"
strategy = get_strategy_for_plan(CONFIG_FILE)
action_mode = strategy.get("action_mode", "normal")
action_confidence = float(strategy.get("action_confidence", 0.5))
strategy_reason = strategy.get("strategy_reason", "")


if action_mode == "review_only":
      actions = ["review_only"]
else:
      actions = rules.get(classification, rules.get("Unknown", ["review_only"]))
#require_approval = severity.lower() in ["high", "critical"]
require_approval = True
dst_ip = extract_dst_ip(ai.get("summary", "") + " " + " ".join(ai.get("recommended_actions", [])))
file_path = ai.get("file_path") or extract_file_path(
      (ai.get("summary") or "") + " " + " ".join(ai.get("recommended_actions") or [])
  )
if file_path:
    file_path = file_path.strip("'\" )")
# 创建计划字典
plan = {
    "severity": severity,
    "classification": classification,
    "classification_raw": classification_raw,
    "classification_detail": classification_detail,
    "response_category": response_category,
    "actions": actions,
    "summary": ai.get("summary", ""),
    "recommended_actions": ai.get("recommended_actions", []),
    "require_approval": require_approval,
    "agent_id": ai.get("agent_id"),
    "agent_ip":ai.get("agent_ip"),
    "action_mode": action_mode,
    "action_confidence": action_confidence,
    "strategy_reason": strategy_reason,
    "targets": {
          "src_ip": ai.get("src_ip"),
          "dst_ip": dst_ip,
          "file_path": file_path
    }
}

# 输出计划
print(json.dumps(plan, ensure_ascii=False, indent=2))
