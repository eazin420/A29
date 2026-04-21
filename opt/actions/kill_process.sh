#!/usr/bin/env bash
set -euo pipefail
PID="$1"
if [[ -z "${PID}" ]]; then
    echo "missing pid" >&2
    exit 1
fi
sudo kill -9 "$PID"
echo "killed $PID"
