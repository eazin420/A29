#!/usr/bin/env bash
set -euo pipefail

IP="$1"

if [[ -z "${IP}" ]]; then
  echo "missing ip" >&2
  exit 1
fi

sudo iptables -I INPUT -s "$IP" -j DROP
echo "blocked $IP"
