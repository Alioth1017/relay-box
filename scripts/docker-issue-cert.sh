#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="${REPO_DIR}/data"
SETTINGS_FILE="${DATA_DIR}/settings.json"
ENV_FILE="${DATA_DIR}/alidns.env"
CERTS_DIR="${DATA_DIR}/certs"
PUBLIC_CFG="${DATA_DIR}/public_inbound.json"

WILDCARD=0
if [[ "${1:-}" == "--wildcard" ]]; then
  WILDCARD=1
elif [[ -n "${1:-}" ]]; then
  echo "Usage: $0 [--wildcard]" >&2
  exit 1
fi

if [[ ! -f "${SETTINGS_FILE}" ]]; then
  echo "Error: ${SETTINGS_FILE} not found. Copy data/settings.example.json to data/settings.json first." >&2
  exit 1
fi

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "Error: ${ENV_FILE} not found. Copy data/alidns.env.example to data/alidns.env first." >&2
  exit 1
fi

# shellcheck source=/dev/null
source "${ENV_FILE}"

if [[ -z "${Ali_Key:-}" || -z "${Ali_Secret:-}" || "${Ali_Key}" == PASTE_YOUR_* || "${Ali_Secret}" == PASTE_YOUR_* ]]; then
  echo "Error: Please set real Ali_Key and Ali_Secret in ${ENV_FILE} first." >&2
  exit 1
fi

read -r DOMAIN EMAIL < <(python3 - "${SETTINGS_FILE}" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1], encoding="utf-8"))
domain = str(cfg["domain"]).strip()
email = str(cfg.get("acme_email") or "").strip() or f"admin@{domain}"
print(domain, email)
PY
)

if [[ -z "${DOMAIN}" ]]; then
  echo "Error: domain is empty in ${SETTINGS_FILE}" >&2
  exit 1
fi

DOMAIN_ARGS=(-d "${DOMAIN}")
if [[ "${WILDCARD}" -eq 1 ]]; then
  DOT_COUNT="${DOMAIN//[^.]}"
  if [[ "${#DOT_COUNT}" -ge 2 ]]; then
    APEX_DOMAIN="${DOMAIN#*.}"
  else
    APEX_DOMAIN="${DOMAIN}"
  fi
  DOMAIN_ARGS+=(-d "*.${APEX_DOMAIN}")
fi

mkdir -p -m 700 "${CERTS_DIR}" "${DATA_DIR}/acme"
chmod 600 "${ENV_FILE}"

cd "${REPO_DIR}"
docker compose --profile tls up -d --force-recreate acme

docker compose --profile tls exec -T acme \
  acme.sh --set-default-ca --server letsencrypt
docker compose --profile tls exec -T acme \
  acme.sh --register-account -m "${EMAIL}" || true
docker compose --profile tls exec -T acme \
  acme.sh --issue --dns dns_ali "${DOMAIN_ARGS[@]}" --server letsencrypt --keylength 2048
docker compose --profile tls exec -T acme \
  acme.sh --install-cert -d "${DOMAIN}" \
  --fullchain-file /certs/fullchain.pem \
  --key-file /certs/privkey.pem \
  --reloadcmd "chmod 644 /certs/fullchain.pem && chmod 600 /certs/privkey.pem"

echo "=== Certificate Installed ==="
openssl x509 -in "${CERTS_DIR}/fullchain.pem" -noout -subject -dates
echo "Note: sub_server auto-detects updated certs within ~5s (no container restart needed)."

if [[ -f "${PUBLIC_CFG}" ]]; then
  SUB_URL="$(python3 - "${PUBLIC_CFG}" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1], encoding="utf-8"))
print(f"https://{cfg['domain']}:{cfg['sub_port']}/sub/{cfg['sub_token']}")
PY
)"
  echo "HTTPS subscription URL: ${SUB_URL}"
fi
