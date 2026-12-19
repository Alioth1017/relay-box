#!/usr/bin/env bash
set -euo pipefail

PROXY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_DIR="${PROXY_DIR}/certs"
SETTINGS_FILE="${PROXY_DIR}/settings.json"

if [[ -f "${CERT_DIR}/privkey.pem" ]]; then
  chmod 600 "${CERT_DIR}/privkey.pem"
fi
if [[ -f "${CERT_DIR}/fullchain.pem" ]]; then
  chmod 644 "${CERT_DIR}/fullchain.pem"
fi

LAUNCHD_PREFIX="com.$(id -un)"
if [[ -f "${SETTINGS_FILE}" ]]; then
  PARSED_PREFIX="$(/usr/bin/python3 - "${SETTINGS_FILE}" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1], encoding="utf-8"))
print(str(cfg.get("launchd_prefix") or "").strip())
PY
)"
  if [[ -n "${PARSED_PREFIX}" ]]; then
    LAUNCHD_PREFIX="${PARSED_PREFIX}"
  fi
fi

UID_NUM="$(id -u)"
SUB_LABEL="${LAUNCHD_PREFIX}.sing-box-sub"
if launchctl print "gui/${UID_NUM}/${SUB_LABEL}" >/dev/null 2>&1; then
  launchctl kickstart -k "gui/${UID_NUM}/${SUB_LABEL}"
fi
