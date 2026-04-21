#!/usr/bin/env bash
set -euo pipefail

FILE="$1"
QUAR_DIR="/var/quarantine"

if [[ -z "${FILE}" ]]; then
  echo "missing file" >&2
  exit 1
fi

sudo mkdir -p "$QUAR_DIR"

if [[ -f "$FILE" ]]; then
  sudo mv "$FILE" "$QUAR_DIR"/
  echo "quarantined $FILE"
else
  echo "file not found"
  exit 2
fi
