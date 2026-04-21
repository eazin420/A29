#!/usr/bin/env bash
set -euo pipefail

TARGET="$1"

if [[ -z "${TARGET}" ]]; then
  echo "missing target" >&2
  exit 1
fi

if [[ ! -e "${TARGET}" ]]; then
  echo "target not found" >&2
  exit 2
fi

case "${TARGET}" in
  /etc/systemd/system/*|/etc/cron.d/*|/etc/cron.daily/*|/etc/cron.hourly/*|/etc/cron.weekly/*|/etc/cron.monthly/*|/etc/profile.d/*|/etc/init.d/*|/etc/rc.local|/var/spool/cron/*|/var/spool/cron/crontabs/*|/root/.config/autostart/*|/home/*/.config/autostart/*)
    ;;
  *)
    echo "target is outside allowed persistence paths" >&2
    exit 3
    ;;
esac

QUAR_DIR="/var/quarantine/persistence"
STAMP="$(date +%Y%m%d%H%M%S)"
BASE="$(basename "${TARGET}")"

sudo mkdir -p "${QUAR_DIR}"

if [[ "${TARGET}" == /etc/systemd/system/*.service ]]; then
  SERVICE_NAME="$(basename "${TARGET}")"
  sudo systemctl disable --now "${SERVICE_NAME}" || true
fi

DEST="${QUAR_DIR}/${BASE}.${STAMP}"
sudo mv "${TARGET}" "${DEST}"

if [[ "${TARGET}" == /etc/systemd/system/*.service ]]; then
  sudo systemctl daemon-reload || true
fi

echo "removed persistence target ${TARGET} to ${DEST}"
