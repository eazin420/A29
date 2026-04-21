#!/usr/bin/env python3
"""Minimal OpenSearch/Elasticsearch helpers (Basic auth, TLS verify off)."""
from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.error
import urllib.request
from typing import Any, Dict, Optional, Tuple

DEFAULT_CONFIG = "/etc/ai-runner.conf"


def load_env_file(path: str) -> Dict[str, str]:
    env: Dict[str, str] = {}
    if not os.path.exists(path):
        return env
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def get_indexer_credentials(config_path: str = DEFAULT_CONFIG) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    cfg = load_env_file(config_path)
    url = cfg.get("INDEXER_URL") or os.getenv("INDEXER_URL")
    user = cfg.get("INDEXER_USER") or os.getenv("INDEXER_USER")
    pwd = cfg.get("INDEXER_PASS") or os.getenv("INDEXER_PASS")
    return url, user, pwd


def _basic_auth_header(user: str, pwd: str) -> str:
    token = base64.b64encode(f"{user}:{pwd}".encode()).decode()
    return f"Basic {token}"


def _request(
    method: str,
    url: str,
    user: str,
    pwd: str,
    body: Optional[bytes] = None,
    timeout: int = 30,
) -> Tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("Authorization", _basic_auth_header(user, pwd))
    if body is not None:
        req.add_header("Content-Type", "application/json")
    ctx = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            return resp.getcode(), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, TimeoutError, OSError):
        # Avoid crashing upper planning flow on transient indexer connectivity
        # issues; caller already treats non-200 as "no data".
        return 599, b""


def post_document(
    index_name: str,
    doc: Dict[str, Any],
    config_path: str = DEFAULT_CONFIG,
) -> Optional[Dict[str, Any]]:
    """POST a single document to index_name (full name including date suffix if desired)."""
    url, user, pwd = get_indexer_credentials(config_path)
    if not url or not user or not pwd:
        return None
    target = f"{url.rstrip('/')}/{index_name}/_doc"
    data = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    code, raw = _request("POST", target, user, pwd, data)
    if code not in (200, 201):
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def search(
    index_pattern: str,
    body: Dict[str, Any],
    config_path: str = DEFAULT_CONFIG,
) -> Optional[Dict[str, Any]]:
    """Search index_pattern e.g. ai-action-results-*"""
    url, user, pwd = get_indexer_credentials(config_path)
    if not url or not user or not pwd:
        return None
    target = f"{url.rstrip('/')}/{index_pattern}/_search"
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    code, raw = _request("POST", target, user, pwd, data)
    if code != 200:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def daily_index(prefix: str) -> str:
    import time

    return f"{prefix}-{time.strftime('%Y.%m.%d', time.gmtime())}"
