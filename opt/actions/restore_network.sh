#!/usr/bin/env bash
set -euo pipefail

STATE_DIR="/var/quarantine/network-state"
IPT_BACKUP="${STATE_DIR}/iptables.rules"
IP6T_BACKUP="${STATE_DIR}/ip6tables.rules"

RESTORED=0

if [[ -f "${IPT_BACKUP}" ]] && command -v iptables-restore >/dev/null 2>&1; then
  sudo iptables-restore < "${IPT_BACKUP}"
  RESTORED=1
else
  sudo iptables -F || true
  sudo iptables -P INPUT ACCEPT || true
  sudo iptables -P OUTPUT ACCEPT || true
  sudo iptables -P FORWARD ACCEPT || true
fi

if [[ -f "${IP6T_BACKUP}" ]] && command -v ip6tables-restore >/dev/null 2>&1; then
  sudo ip6tables-restore < "${IP6T_BACKUP}" || true
fi

if [[ "${RESTORED}" -eq 1 ]]; then
  echo "network rules restored from backup"
else
  echo "network rules reset to ACCEPT defaults"
fi
