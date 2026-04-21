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

BACKUP=""
for candidate in \
  "${TARGET}.bak" \
  "${TARGET}.orig" \
  "${TARGET}.old" \
  "${TARGET}.save" \
  "${TARGET}~"
do
  if [[ -f "${candidate}" ]]; then
    BACKUP="${candidate}"
    break
  fi
done

if [[ -z "${BACKUP}" ]]; then
  echo "no backup candidate found" >&2
  exit 3
fi

ROLLBACK_DIR="/var/quarantine/config-rollback"
STAMP="$(date +%Y%m%d%H%M%S)"
BASE="$(basename "${TARGET}")"

sudo mkdir -p "${ROLLBACK_DIR}"
sudo cp -a "${TARGET}" "${ROLLBACK_DIR}/${BASE}.${STAMP}.pre-rollback"
sudo cp -a "${BACKUP}" "${TARGET}"

echo "rolled back ${TARGET} from ${BACKUP}"
