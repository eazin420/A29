#!/usr/bin/env bash
set -euo pipefail

STATE_DIR="/var/quarantine/network-state"
IPT_BACKUP="${STATE_DIR}/iptables.rules"
IP6T_BACKUP="${STATE_DIR}/ip6tables.rules"

sudo mkdir -p "${STATE_DIR}"

if command -v iptables-save >/dev/null 2>&1; then
  sudo iptables-save > "${IPT_BACKUP}"
fi

if command -v ip6tables-save >/dev/null 2>&1; then
  sudo ip6tables-save > "${IP6T_BACKUP}"
fi

sudo iptables -F
sudo iptables -P INPUT DROP
sudo iptables -P OUTPUT DROP
sudo iptables -P FORWARD DROP

sudo iptables -A INPUT -i lo -j ACCEPT
sudo iptables -A OUTPUT -o lo -j ACCEPT
sudo iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

sudo iptables -A INPUT -p tcp --dport 22 -j ACCEPT
sudo iptables -A OUTPUT -p tcp --sport 22 -j ACCEPT

echo "host isolated (ssh, loopback, established traffic only)"
