#!/usr/bin/env python3
import os
import subprocess
from fastapi import FastAPI, HTTPException

PENDING_DIR = "/var/lib/ai-runner/pending"

app = FastAPI()


@app.get("/approve")
def approve(id: str):
    """
    根据审批 ID 执行动作。
    """
    path = os.path.join(PENDING_DIR, id)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail=f"not found: {path}")

    # 调用审批执行器脚本
    r = subprocess.run(
        ["sudo", "python3", "/opt/approve-actions.py", path],
        capture_output=True,
        text=True
    )

    if r.returncode != 0:
        raise HTTPException(status_code=500, detail=r.stderr)

    return {"ok": True, "output": r.stdout.strip()}
