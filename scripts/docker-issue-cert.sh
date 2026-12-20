#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="${REPO_DIR}/data"
PUBLIC_CFG="${DATA_DIR}/public_inbound.json"

ACME_ARGS=(--data-dir /data)
while [[ $# -gt 0 ]]; do
  case "$1" in
    --wildcard)
      ACME_ARGS+=(--wildcard)
      shift
      ;;
    --force)
      ACME_ARGS+=(--force)
      shift
      ;;
    --ca)
      if [[ $# -lt 2 ]]; then
        echo "Error: --ca requires 'letsencrypt' or 'zerossl'" >&2
        exit 1
      fi
      ACME_ARGS+=(--ca "$2")
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--wildcard] [--ca letsencrypt|zerossl] [--force]"
      exit 0
      ;;
    *)
      echo "Usage: $0 [--wildcard] [--ca letsencrypt|zerossl] [--force]" >&2
      exit 1
      ;;
  esac
done

cd "${REPO_DIR}"
if ! docker compose ps --status running relay | grep -q "relay"; then
  echo "Error: relay container is not running. Start it first with: docker compose up -d" >&2
  exit 1
fi

docker compose exec -T relay python3 -m app.acme_manager "${ACME_ARGS[@]}"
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
