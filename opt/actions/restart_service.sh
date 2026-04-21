#!/usr/bin/env bash
set -euo pipefail

SERVICE="$1"

if [[ -z "${SERVICE}" ]]; then
  echo "missing service" >&2
  exit 1
fi

sudo systemctl restart "$SERVICE"
sudo systemctl is-active "$SERVICE"
