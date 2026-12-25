#!/usr/bin/env bash
set -euo pipefail

MODE=""
INSTALL_DIR="${RELAY_INSTALL_DIR:-./relay-box}"
NON_INTERACTIVE=false
RAW_BASE="https://raw.githubusercontent.com/Alioth1017/relay-box/main"

usage() {
  cat <<'EOF'
relay-box installer

Usage:
  ./scripts/install.sh [--mode docker|baremetal] [--dir <path>] [--non-interactive]

Options:
  --mode <mode>       Install mode: docker (default) or baremetal
  --dir <path>        Target directory for Docker deployment (default: ./relay-box)
  --non-interactive   Skip interactive prompts and use defaults
  -h, --help          Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --mode)
      MODE="${2:-}"
      shift 2
      ;;
    --dir)
      INSTALL_DIR="${2:-}"
      shift 2
      ;;
    --non-interactive)
      NON_INTERACTIVE=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ -z "$MODE" ]; then
  if [ "$NON_INTERACTIVE" = true ] || [ ! -t 0 ]; then
    MODE="docker"
  else
    read -r -p "Deployment mode [docker/baremetal] (default: docker): " MODE
    MODE="${MODE:-docker}"
  fi
fi

if [ "$MODE" = "baremetal" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [ -x "${SCRIPT_DIR}/baremetal.sh" ]; then
    exec "${SCRIPT_DIR}/baremetal.sh" install
  fi
  echo "Error: scripts/baremetal.sh not found. Run from a cloned relay-box repository." >&2
  exit 1
fi

if [ "$MODE" != "docker" ]; then
  echo "Error: invalid mode '${MODE}' (expected docker or baremetal)" >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: docker is not installed. Install Docker Engine first: https://docs.docker.com/engine/install/" >&2
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "Error: docker compose plugin (v2+) is required." >&2
  exit 1
fi

mkdir -p "${INSTALL_DIR}"
if [ "$(id -u)" -eq 0 ]; then
  mkdir -p "${INSTALL_DIR}/data"
  chmod 700 "${INSTALL_DIR}/data"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
COMPOSE_DEST="${INSTALL_DIR}/docker-compose.ghcr.yml"

if [ ! -f "$COMPOSE_DEST" ]; then
  if [ -f "${REPO_ROOT}/docker-compose.ghcr.yml" ]; then
    cp "${REPO_ROOT}/docker-compose.ghcr.yml" "$COMPOSE_DEST"
  else
    echo "Downloading docker-compose.ghcr.yml..."
    curl -fsSL "${RAW_BASE}/docker-compose.ghcr.yml" -o "$COMPOSE_DEST"
  fi
fi

ENV_DEST="${INSTALL_DIR}/.env"
if [ ! -f "$ENV_DEST" ]; then
  umask 077
  cat >"$ENV_DEST" <<'EOF'
# relay-box environment configuration
TZ=Asia/Shanghai
ADMIN_ENABLED=true
ADMIN_BIND_IP=127.0.0.1
ADMIN_PORT=20890
LAN_BIND_IP=127.0.0.1
LAN_PORT_RANGE=20810-20819
PUBLIC_VLESS_PORT=20820
SUB_PORT=20880
UPDATE_CHECK_ENABLED=true
# Optional: set a fixed Web Admin password (leave blank to auto-generate in ./data/admin_password.txt)
ADMIN_PASSWORD=
EOF
  chmod 600 "$ENV_DEST"
  echo "Created ${ENV_DEST} (0600)"
else
  echo "Keeping existing ${ENV_DEST}"
fi

echo "Pulling image and starting relay-box..."
docker compose -f "$COMPOSE_DEST" --env-file "$ENV_DEST" pull
docker compose -f "$COMPOSE_DEST" --env-file "$ENV_DEST" up -d

echo "Waiting for relay-box to become healthy..."
HEALTHY=false
for _ in $(seq 1 30); do
  if docker exec relay-box relay-cli healthcheck >/dev/null 2>&1; then
    HEALTHY=true
    break
  fi
  sleep 1
done

ADMIN_PORT_VAL="$(grep -E '^ADMIN_PORT=' "$ENV_DEST" | tail -n 1 | cut -d= -f2- || echo 20890)"
ADMIN_PORT_VAL="${ADMIN_PORT_VAL:-20890}"

echo ""
if [ "$HEALTHY" = true ]; then
  echo "relay-box is up and healthy!"
else
  echo "relay-box started (still warming up). Check logs with: docker logs -f relay-box"
fi
echo "  Web Admin UI : http://127.0.0.1:${ADMIN_PORT_VAL}"
echo "  Init Password: ${INSTALL_DIR}/data/admin_password.txt (if ADMIN_PASSWORD is empty)"
echo "  Install Dir  : ${INSTALL_DIR}"
