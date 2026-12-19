#!/usr/bin/env bash
set -euo pipefail

PROXY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${PROXY_DIR}/alidns.env"
SETTINGS_FILE="${PROXY_DIR}/settings.json"
CERT_DIR="${PROXY_DIR}/certs"
ACME_BIN="${HOME}/.acme.sh/acme.sh"
PUBLIC_CFG="${PROXY_DIR}/public_inbound.json"

if [[ ! -f "${SETTINGS_FILE}" ]]; then
  echo "Error: ${SETTINGS_FILE} not found. Run ./relay.sh init first." >&2
  exit 1
fi

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "Error: ${ENV_FILE} not found. Copy alidns.env.example to alidns.env first." >&2
  exit 1
fi

# shellcheck source=/dev/null
source "${ENV_FILE}"

if [[ -z "${Ali_Key:-}" || -z "${Ali_Secret:-}" || "${Ali_Key}" == PASTE_YOUR_* || "${Ali_Secret}" == PASTE_YOUR_* ]]; then
  echo "Error: Please set real Ali_Key and Ali_Secret in ${ENV_FILE} first." >&2
  exit 1
fi

if [[ ! -x "${ACME_BIN}" ]]; then
  echo "Error: acme.sh not found at ${ACME_BIN}. Run ./relay.sh issue-cert to install automatically." >&2
  exit 1
fi

DOMAIN="$(/usr/bin/python3 - "${SETTINGS_FILE}" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1], encoding="utf-8"))
print(str(cfg["domain"]).strip())
PY
)"

if [[ -z "${DOMAIN}" ]]; then
  echo "Error: domain is empty in ${SETTINGS_FILE}" >&2
  exit 1
fi

DOMAIN_ARGS=(-d "${DOMAIN}")
if [[ "${1:-}" == "--wildcard" ]]; then
  DOT_COUNT="${DOMAIN//[^.]}"
  if [[ "${#DOT_COUNT}" -ge 2 ]]; then
    APEX_DOMAIN="${DOMAIN#*.}"
  else
    APEX_DOMAIN="${DOMAIN}"
  fi
  DOMAIN_ARGS+=(-d "*.${APEX_DOMAIN}")
elif [[ -n "${1:-}" ]]; then
  echo "Usage: $0 [--wildcard]" >&2
  exit 1
fi

mkdir -p -m 700 "${CERT_DIR}"

"${ACME_BIN}" --issue --dns dns_ali "${DOMAIN_ARGS[@]}" --server letsencrypt --keylength 2048
"${ACME_BIN}" --install-cert -d "${DOMAIN}" \
  --fullchain-file "${CERT_DIR}/fullchain.pem" \
  --key-file "${CERT_DIR}/privkey.pem" \
  --reloadcmd "${PROXY_DIR}/reload_tls.sh"

echo "=== Certificate Installed ==="
openssl x509 -in "${CERT_DIR}/fullchain.pem" -noout -subject -dates

if [[ -f "${PUBLIC_CFG}" ]]; then
  SUB_URL="$(/usr/bin/python3 - "${PUBLIC_CFG}" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1], encoding="utf-8"))
print(f"https://{cfg['domain']}:{cfg['sub_port']}/sub/{cfg['sub_token']}")
PY
)"
  echo "HTTPS subscription URL: ${SUB_URL}"
fi
