#!/usr/bin/env bash
set -euo pipefail

ACCOUNT="$1"

if [[ -z "${ACCOUNT}" ]]; then
  echo "missing account" >&2
  exit 1
fi

sudo usermod -L "$ACCOUNT"
sudo passwd -S "$ACCOUNT"
