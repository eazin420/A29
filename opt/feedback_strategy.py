#!/usr/bin/env python3
"""
Feedback from ai-action-results-* and minimal strategy rules:
- consecutive failures -> force review_only
- consecutive successes -> raise action_confidence (approval still required)
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple

from ai_indexer import get_indexer_credentials, search

STATE_PATH = "/var/lib/ai-runner/strategy-state.json"
FAILURE_STREAK_LIMIT = 3
SUCCESS_STREAK_LIMIT = 3
CONFIDENCE_STEP = 0.1
CONFIDENCE_MIN = 0.0
CONFIDENCE_MAX = 1.0
DEFAULT_CONFIDENCE = 0.5


def _default_state() -> Dict[str, Any]:
    return {
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "consecutive_failure": 0,
        "consecutive_success": 0,
        "action_confidence": DEFAULT_CONFIDENCE,
        "action_mode": "normal",
    }


def load_state(path: str = STATE_PATH) -> Dict[str, Any]:
    if not os.path.exists(path):
        return _default_state()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        for k, v in _default_state().items():
            data.setdefault(k, v)
        return data
    except Exception:
        return _default_state()


def save_state(state: Dict[str, Any], path: str = STATE_PATH) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    state["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(path, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)


def _hits_from_search(resp: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not resp or "hits" not in resp:
        return []
    hits = resp["hits"].get("hits") or []
    out = []
    for h in hits:
        src = h.get("_source") or {}
        out.append(src)
    return out


def fetch_evaluated_results(limit: int = 50, config_path: str = "/etc/ai-runner.conf") -> List[Dict[str, Any]]:
    """Documents with evaluated=true and explicit success boolean."""
    body = {
        "size": limit,
        "sort": [{"recorded_at": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"term": {"evaluated": True}},
                ]
            }
        },
    }
    resp = search("ai-action-results-*", body, config_path=config_path)
    if resp is None:
        return []
    hits = _hits_from_search(resp)
    # Oldest-first for streak computation
    return list(reversed(hits))


def recompute_streaks_from_results(results: List[Dict[str, Any]]) -> Tuple[int, int]:
    """Walk chronological evaluated results; update running streaks."""
    cf = 0
    cs = 0
    for r in results:
        if "success" not in r:
            continue
        ok = bool(r.get("success"))
        if ok:
            cs += 1
            cf = 0
        else:
            cf += 1
            cs = 0
    return cf, cs


def apply_rules(state: Dict[str, Any], cf: int, cs: int) -> Dict[str, Any]:
    confidence = float(state.get("action_confidence", DEFAULT_CONFIDENCE))
    mode = "normal"
    reason_parts = []

    if cf >= FAILURE_STREAK_LIMIT:
        mode = "review_only"
        reason_parts.append(f"连续失败≥{FAILURE_STREAK_LIMIT}，降级为仅复核")
        # optional: reset failure streak after policy application
        cf = 0

    if cs >= SUCCESS_STREAK_LIMIT and mode == "normal":
        confidence = min(CONFIDENCE_MAX, confidence + CONFIDENCE_STEP)
        reason_parts.append(f"连续成功≥{SUCCESS_STREAK_LIMIT}，提高动作置信度至 {confidence:.2f}")
        cs = 0

    state["consecutive_failure"] = cf
    state["consecutive_success"] = cs
    state["action_confidence"] = max(CONFIDENCE_MIN, min(CONFIDENCE_MAX, confidence))
    state["action_mode"] = mode
    state["strategy_reason"] = "; ".join(reason_parts) if reason_parts else "无额外策略调整"
    return state


def refresh_strategy_state(config_path: str = "/etc/ai-runner.conf") -> Dict[str, Any]:
    """Load file state; when indexer has evaluated results, recompute streaks and apply rules."""
    state = load_state()
    url, user, pwd = get_indexer_credentials(config_path)
    if not url or not user or not pwd:
        return state

    results = fetch_evaluated_results(limit=50, config_path=config_path)
    if not results:
        return state

    cf, cs = recompute_streaks_from_results(results)
    state = apply_rules(state, cf, cs)
    save_state(state)
    return state


def get_strategy_for_plan(config_path: str = "/etc/ai-runner.conf") -> Dict[str, Any]:
    return refresh_strategy_state(config_path)
