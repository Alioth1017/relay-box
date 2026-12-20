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

if [[ -f "${PUBLIC_CFG}" ]]; then
  TLS_STATE="${DATA_DIR}/tls_state.json"
  python3 - "${PUBLIC_CFG}" "${TLS_STATE}" <<'PY'
import ipaddress, json, pathlib, sys
cfg = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
tls_path = pathlib.Path(sys.argv[2])
sub_https = False
if tls_path.is_file():
    try:
        sub_https = bool(json.loads(tls_path.read_text(encoding="utf-8")).get("sub_https", False))
    except Exception:
        sub_https = False
scheme = "https" if sub_https else "http"
host = str(cfg["domain"]).strip()
try:
    if isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address):
        host = f"[{host}]"
except ValueError:
    pass
print(f"Subscription URL ({scheme.upper()}): {scheme}://{host}:{cfg['sub_port']}/sub/{cfg['sub_token']}")
if sub_https:
    print("Note: sub_server auto-reloads updated certificates within ~5s (no container restart needed).")
else:
    print("Note: Subscription HTTPS is currently OFF. Enable it in Web Admin -> TLS & Logs if desired.")
PY
fi
