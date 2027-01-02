#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${RELAY_ENV_FILE:-${REPO_DIR}/data/baremetal.env}"
ENV_EXAMPLE="${REPO_DIR}/data/baremetal.env.example"
VENV_DIR="${VENV_DIR:-${REPO_DIR}/.venv}"

if [[ -f "${ENV_FILE}" ]]; then
  env_mode=""
  if command -v python3 >/dev/null 2>&1; then
    env_mode="$(python3 - "${ENV_FILE}" <<'PY'
import os, stat, sys
st = os.stat(sys.argv[1])
if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
    print("insecure")
PY
)"
  else
    oct_mode="$(stat -L -f '%Lp' "${ENV_FILE}" 2>/dev/null || stat -L -c '%a' "${ENV_FILE}" 2>/dev/null || true)"
    if [[ "${oct_mode}" =~ [2367][0-7]$ ]] || [[ "${oct_mode}" =~ [2367]$ ]]; then
      env_mode="insecure"
    fi
  fi
  if [[ "${env_mode}" == "insecure" ]]; then
    echo "Error: ${ENV_FILE} is group- or world-writable; run: chmod 600 '${ENV_FILE}'" >&2
    exit 1
  fi
  set -a
  # shellcheck disable=SC1090
  source "${ENV_FILE}"
  set +a
fi

DEFAULT_SING_BOX_VERSION="1.14.11"
SING_BOX_LOCK_FILE="${REPO_DIR}/sing-box.lock.json"

read_lockfile_singbox_version() {
  if [[ -f "${SING_BOX_LOCK_FILE}" ]] && command -v python3 >/dev/null 2>&1; then
    local parsed
    parsed="$(python3 - "${SING_BOX_LOCK_FILE}" <<'PY' 2>/dev/null || true
import json, re, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
    ver = data.get("version")
    if isinstance(ver, str) and re.match(r"^\d+\.\d+\.\d+$", ver):
        print(ver)
except Exception:
    pass
PY
)"
    if [[ -n "${parsed}" ]]; then
      echo "${parsed}"
      return 0
    fi
  fi
  echo "${DEFAULT_SING_BOX_VERSION}"
}

resolve_lockfile_singbox_sha256() {
  local target_ver="$1"
  local platform_key="$2"
  if [[ -f "${SING_BOX_LOCK_FILE}" ]] && command -v python3 >/dev/null 2>&1; then
    python3 - "${SING_BOX_LOCK_FILE}" "${target_ver}" "${platform_key}" <<'PY' 2>/dev/null || true
import json, re, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
    if data.get("version") == sys.argv[2]:
        entry = (data.get("archives") or {}).get(sys.argv[3]) or {}
        sha = entry.get("sha256", "")
        if isinstance(sha, str) and re.match(r"^[0-9a-f]{64}$", sha):
            print(sha)
except Exception:
    pass
PY
  fi
}

RELAY_DATA_DIR="${RELAY_DATA_DIR:-${REPO_DIR}/data}"
RELAY_RUNTIME_DIR="${RELAY_RUNTIME_DIR:-${RELAY_DATA_DIR}/.runtime}"
SING_BOX_BIN="${SING_BOX_BIN:-${REPO_DIR}/bin/sing-box}"
SING_BOX_VERSION="${SING_BOX_VERSION:-$(read_lockfile_singbox_version)}"
ACME_SH_VERSION="${ACME_SH_VERSION:-3.1.0}"
ACME_SH_HOME="${ACME_SH_HOME:-${REPO_DIR}/bin/acme.sh}"
UPDATE_CHECK_ENABLED="${UPDATE_CHECK_ENABLED:-true}"
ADMIN_ENABLED="${ADMIN_ENABLED:-true}"
ADMIN_HOST="${ADMIN_HOST:-127.0.0.1}"
ADMIN_PORT="${ADMIN_PORT:-20890}"

export RELAY_DATA_DIR RELAY_RUNTIME_DIR SING_BOX_BIN ACME_SH_HOME UPDATE_CHECK_ENABLED ADMIN_ENABLED ADMIN_HOST ADMIN_PORT
export PYTHONPATH="${REPO_DIR}"
export PYTHONUNBUFFERED=1

OS_NAME="$(uname -s)"
ARCH_RAW="$(uname -m)"

usage() {
  cat <<'EOF'
Usage: ./scripts/baremetal.sh <command> [args]

Cross-platform bare-metal deployment manager for relay-box (macOS launchd / Linux systemd).

Commands:
  install [--force]    Create .venv, install requirements.txt, download sing-box, init dirs
  upgrade-singbox [ver] [--force] [--restart]
                       Verify, test config with, and atomically upgrade sing-box binary
  run                  Run supervisor in the foreground
  install-service      Install and start launchd agents (macOS) or systemd unit (Linux)
  uninstall-service    Stop and remove installed service definition
  start                Start installed service
  stop                 Stop installed service
  restart              Restart installed service
  sync [args...]       Run `app.cli sync` (supports --no-reload, --force-reload)
  status               Run `app.cli status`
  doctor               Run `app.cli doctor`
  healthcheck          Run `app.cli healthcheck`
  unlock-admin         Clear persisted Web Admin login lockout state
  logs [lines]         Tail runtime relay.log (default: 100 lines)
EOF
}

resolve_python() {
  if [[ -x "${VENV_DIR}/bin/python3" ]]; then
    echo "${VENV_DIR}/bin/python3"
  elif command -v python3 >/dev/null 2>&1; then
    command -v python3
  else
    echo "Error: python3 not found in PATH." >&2
    exit 1
  fi
}

xml_escape() {
  local s="$1"
  s="${s//&/&amp;}"
  s="${s//</&lt;}"
  s="${s//>/&gt;}"
  s="${s//\"/&quot;}"
  s="${s//\'/&apos;}"
  printf '%s' "${s}"
}

detect_platform() {
  case "${OS_NAME}" in
    Darwin) PLATFORM_OS="darwin" ;;
    Linux) PLATFORM_OS="linux" ;;
    *)
      echo "Error: Unsupported OS: ${OS_NAME}" >&2
      exit 1
      ;;
  esac

  case "${ARCH_RAW}" in
    x86_64|amd64) PLATFORM_ARCH="amd64" ;;
    arm64|aarch64) PLATFORM_ARCH="arm64" ;;
    *)
      echo "Error: Unsupported CPU architecture: ${ARCH_RAW}" >&2
      exit 1
      ;;
  esac
}

ensure_dirs() {
  mkdir -p "${RELAY_DATA_DIR}" "${REPO_DIR}/bin"
  mkdir -p -m 700 "${RELAY_DATA_DIR}/cache" "${RELAY_DATA_DIR}/certs" "${RELAY_DATA_DIR}/acme" "${RELAY_RUNTIME_DIR}"
  chmod 700 "${RELAY_DATA_DIR}/cache" "${RELAY_DATA_DIR}/certs" "${RELAY_DATA_DIR}/acme" "${RELAY_RUNTIME_DIR}"
}

verify_sha256_optional() {
  local file_path="$1"
  local expected="${2:-}"
  if [[ -z "${expected}" ]]; then
    echo "Warning: No SHA-256 digest pinned for $(basename "${file_path}"); skipping integrity check." >&2
    return 0
  fi
  local actual=""
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "${file_path}" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "${file_path}" | awk '{print $1}')"
  else
    echo "Error: sha256sum/shasum not found to verify ${file_path}" >&2
    return 1
  fi
  if [[ "${actual}" != "${expected}" ]]; then
    echo "Error: SHA-256 mismatch for ${file_path} (expected ${expected}, got ${actual})" >&2
    return 1
  fi
}

install_sing_box() {
  local force="$1"
  if [[ "${force}" != "true" ]] && [[ -x "${SING_BOX_BIN}" ]]; then
    if "${SING_BOX_BIN}" version 2>/dev/null | grep -q "sing-box version"; then
      echo "Preserved existing sing-box at ${SING_BOX_BIN}:"
      "${SING_BOX_BIN}" version | head -n 2
      return 0
    fi
  fi

  detect_platform
  local archive="sing-box-${SING_BOX_VERSION}-${PLATFORM_OS}-${PLATFORM_ARCH}.tar.gz"
  local url="https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/${archive}"
  local tmp_dir extracted

  tmp_dir="$(mktemp -d)"
  _RELAY_TMP_DIR="${tmp_dir}"
  trap 'rm -rf "${_RELAY_TMP_DIR:-}"; unset _RELAY_TMP_DIR' EXIT

  local expected_sha="${SING_BOX_SHA256:-}"
  if [[ -z "${expected_sha}" ]]; then
    expected_sha="$(resolve_lockfile_singbox_sha256 "${SING_BOX_VERSION}" "${PLATFORM_OS}-${PLATFORM_ARCH}")"
  fi
  echo "Downloading ${url} ..."
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "${tmp_dir}/${archive}" "${url}"
  verify_sha256_optional "${tmp_dir}/${archive}" "${expected_sha}"
  tar -xzf "${tmp_dir}/${archive}" -C "${tmp_dir}"
  extracted="${tmp_dir}/sing-box-${SING_BOX_VERSION}-${PLATFORM_OS}-${PLATFORM_ARCH}/sing-box"
  if [[ ! -f "${extracted}" ]]; then
    extracted="$(find "${tmp_dir}" -type f -name sing-box | head -n 1 || true)"
  fi
  if [[ -z "${extracted}" ]] || [[ ! -f "${extracted}" ]]; then
    echo "Error: Could not find sing-box binary inside ${archive}" >&2
    exit 1
  fi

  mkdir -p "$(dirname "${SING_BOX_BIN}")"
  local staged_bin
  staged_bin="$(dirname "${SING_BOX_BIN}")/.sing-box.install.$$"
  cp "${extracted}" "${staged_bin}"
  chmod 755 "${staged_bin}"
  if [[ "${PLATFORM_OS}" == "darwin" ]]; then
    xattr -d com.apple.quarantine "${staged_bin}" 2>/dev/null || true
  fi
  "${staged_bin}" version | head -n 2
  mv -f "${staged_bin}" "${SING_BOX_BIN}"
  rm -rf "${tmp_dir}"
  trap - EXIT
  unset _RELAY_TMP_DIR
  echo "Installed sing-box at ${SING_BOX_BIN}"
}

install_acme_sh() {
  local force="$1"
  if [[ "${force}" != "true" ]] && [[ -f "${ACME_SH_HOME}/acme.sh" ]] && [[ -f "${ACME_SH_HOME}/dnsapi/dns_ali.sh" ]]; then
    echo "Preserved existing acme.sh at ${ACME_SH_HOME}/acme.sh"
    return 0
  fi

  local url="https://github.com/acmesh-official/acme.sh/archive/refs/tags/${ACME_SH_VERSION}.tar.gz"
  local tmp_dir extracted
  tmp_dir="$(mktemp -d)"
  _RELAY_TMP_DIR="${tmp_dir}"
  trap 'rm -rf "${_RELAY_TMP_DIR:-}"; unset _RELAY_TMP_DIR' EXIT

  echo "Downloading acme.sh ${ACME_SH_VERSION} from ${url} ..."
  if ! curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "${tmp_dir}/acme.tar.gz" "${url}"; then
    echo "Warning: failed to download acme.sh (skipping; Web UI AliDNS issuance will be unavailable)." >&2
    rm -rf "${tmp_dir}"
    trap - EXIT
    unset _RELAY_TMP_DIR
    return 0
  fi
  verify_sha256_optional "${tmp_dir}/acme.tar.gz" "${ACME_SH_SHA256:-}"

  tar -xzf "${tmp_dir}/acme.tar.gz" -C "${tmp_dir}"
  extracted="${tmp_dir}/acme.sh-${ACME_SH_VERSION}"
  if [[ ! -f "${extracted}/acme.sh" ]] || [[ ! -d "${extracted}/dnsapi" ]]; then
    echo "Warning: unexpected acme.sh archive layout (skipping)." >&2
    rm -rf "${tmp_dir}"
    trap - EXIT
    unset _RELAY_TMP_DIR
    return 0
  fi

  rm -rf "${ACME_SH_HOME}"
  mkdir -p "${ACME_SH_HOME}"
  cp "${extracted}/acme.sh" "${ACME_SH_HOME}/acme.sh"
  cp -R "${extracted}/dnsapi" "${ACME_SH_HOME}/dnsapi"
  chmod +x "${ACME_SH_HOME}/acme.sh"

  rm -rf "${tmp_dir}"
  trap - EXIT
  unset _RELAY_TMP_DIR
  echo "Installed acme.sh at ${ACME_SH_HOME}/acme.sh"
}

cmd_install() {
  local force="false"
  if [[ "${1:-}" == "--force" ]]; then
    force="true"
  fi

  ensure_dirs

  if [[ ! -f "${ENV_FILE}" ]] && [[ -f "${ENV_EXAMPLE}" ]]; then
    umask 077
    cp "${ENV_EXAMPLE}" "${ENV_FILE}"
    chmod 600 "${ENV_FILE}"
    echo "Created ${ENV_FILE} from template (defaults: ADMIN_HOST=127.0.0.1, ADMIN_PORT=20890)."
  fi

  local sys_python
  sys_python="$(command -v python3 || true)"
  if [[ -z "${sys_python}" ]]; then
    echo "Error: python3 is required." >&2
    exit 1
  fi

  if [[ ! -x "${VENV_DIR}/bin/python3" ]]; then
    echo "Creating Python virtual environment at ${VENV_DIR} ..."
    "${sys_python}" -m venv "${VENV_DIR}"
  fi

  echo "Installing Python dependencies from requirements.txt ..."
  "${VENV_DIR}/bin/python3" -m pip install --upgrade pip >/dev/null
  "${VENV_DIR}/bin/python3" -m pip install -r "${REPO_DIR}/requirements.txt"

  install_sing_box "${force}"
  install_acme_sh "${force}"

  echo "Done. Next steps:"
  echo "  - Foreground test:   ./scripts/baremetal.sh run"
  echo "  - Install service:   ./scripts/baremetal.sh install-service"
  echo "  - Web Admin console: http://${ADMIN_HOST}:${ADMIN_PORT}"
}

cmd_run() {
  ensure_dirs
  local py
  py="$(resolve_python)"
  exec "${py}" -m app.supervisor
}

# --- macOS launchd helpers ---
macos_label() {
  local user_name
  user_name="$(id -un)"
  echo "com.${user_name}.relay-box"
}

macos_plist_path() {
  echo "${HOME}/Library/LaunchAgents/$(macos_label).plist"
}

macos_caffeinate_label() {
  echo "$(macos_label)-caffeinate"
}

macos_caffeinate_plist_path() {
  echo "${HOME}/Library/LaunchAgents/$(macos_caffeinate_label).plist"
}

macos_install_service() {
  ensure_dirs
  local label plist caff_label caff_plist py uid
  label="$(macos_label)"
  plist="$(macos_plist_path)"
  caff_label="$(macos_caffeinate_label)"
  caff_plist="$(macos_caffeinate_plist_path)"
  py="$(resolve_python)"
  uid="$(id -u)"

  mkdir -p "${HOME}/Library/LaunchAgents"

  cat > "${plist}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$(xml_escape "${label}")</string>
  <key>ProgramArguments</key>
  <array>
    <string>$(xml_escape "${REPO_DIR}/scripts/baremetal.sh")</string>
    <string>run</string>
  </array>
  <key>WorkingDirectory</key>
  <string>$(xml_escape "${REPO_DIR}")</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>$(xml_escape "${RELAY_RUNTIME_DIR}/launchd.out.log")</string>
  <key>StandardErrorPath</key>
  <string>$(xml_escape "${RELAY_RUNTIME_DIR}/launchd.err.log")</string>
</dict>
</plist>
EOF

  cat > "${caff_plist}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$(xml_escape "${caff_label}")</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/caffeinate</string>
    <string>-s</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
EOF

  plutil -lint "${plist}"
  plutil -lint "${caff_plist}"

  launchctl bootout "gui/${uid}/${label}" 2>/dev/null || true
  launchctl bootout "gui/${uid}/${caff_label}" 2>/dev/null || true

  if launchctl bootstrap "gui/${uid}" "${plist}" 2>/dev/null; then
    launchctl bootstrap "gui/${uid}" "${caff_plist}" 2>/dev/null || true
  else
    launchctl load -w "${plist}"
    launchctl load -w "${caff_plist}" || true
  fi

  echo "Installed macOS LaunchAgents:"
  echo "  - ${plist} (using ${py})"
  echo "  - ${caff_plist} (prevents idle sleep)"
}

macos_uninstall_service() {
  local label plist caff_label caff_plist uid
  label="$(macos_label)"
  plist="$(macos_plist_path)"
  caff_label="$(macos_caffeinate_label)"
  caff_plist="$(macos_caffeinate_plist_path)"
  uid="$(id -u)"

  launchctl bootout "gui/${uid}/${label}" 2>/dev/null || launchctl unload -w "${plist}" 2>/dev/null || true
  launchctl bootout "gui/${uid}/${caff_label}" 2>/dev/null || launchctl unload -w "${caff_plist}" 2>/dev/null || true
  rm -f "${plist}" "${caff_plist}"
  echo "Removed macOS LaunchAgents (${label}, ${caff_label})."
}

# --- Linux systemd helpers ---
systemd_is_system() {
  [[ "$(id -u)" -eq 0 ]]
}

systemd_unit_path() {
  if systemd_is_system; then
    echo "/etc/systemd/system/relay-box.service"
  else
    echo "${HOME}/.config/systemd/user/relay-box.service"
  fi
}

systemd_ctl() {
  if systemd_is_system; then
    systemctl "$@"
  else
    systemctl --user "$@"
  fi
}

linux_install_service() {
  ensure_dirs
  if ! command -v systemctl >/dev/null 2>&1; then
    echo "Error: systemctl not found. Use './scripts/baremetal.sh run' or your init system." >&2
    exit 1
  fi

  local unit_path
  unit_path="$(systemd_unit_path)"
  mkdir -p "$(dirname "${unit_path}")"

  cat > "${unit_path}" <<EOF
[Unit]
Description=relay-box (sing-box multi-region relay & Web Admin)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${REPO_DIR}
ExecStart="${REPO_DIR}/scripts/baremetal.sh" run
NoNewPrivileges=true
UMask=0077
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=$(if systemd_is_system; then echo multi-user.target; else echo default.target; fi)
EOF

  systemd_ctl daemon-reload
  systemd_ctl enable --now relay-box.service
  echo "Installed and started systemd unit: ${unit_path}"
  if ! systemd_is_system; then
    echo "Tip: to keep user services running after logout, run: loginctl enable-linger $(id -un)"
  fi
}

linux_uninstall_service() {
  if ! command -v systemctl >/dev/null 2>&1; then
    echo "Error: systemctl not found." >&2
    exit 1
  fi
  local unit_path
  unit_path="$(systemd_unit_path)"
  systemd_ctl disable --now relay-box.service 2>/dev/null || true
  rm -f "${unit_path}"
  systemd_ctl daemon-reload
  echo "Removed systemd unit: ${unit_path}"
}

cmd_install_service() {
  case "${OS_NAME}" in
    Darwin) macos_install_service ;;
    Linux) linux_install_service ;;
    *)
      echo "Error: Unsupported OS for service installation: ${OS_NAME}" >&2
      exit 1
      ;;
  esac
}

cmd_uninstall_service() {
  case "${OS_NAME}" in
    Darwin) macos_uninstall_service ;;
    Linux) linux_uninstall_service ;;
    *)
      echo "Error: Unsupported OS: ${OS_NAME}" >&2
      exit 1
      ;;
  esac
}

cmd_service_action() {
  local action="$1"
  case "${OS_NAME}" in
    Darwin)
      local uid label plist
      uid="$(id -u)"
      label="$(macos_label)"
      plist="$(macos_plist_path)"
      case "${action}" in
        start)
          launchctl bootstrap "gui/${uid}" "${plist}" 2>/dev/null || launchctl kickstart -k "gui/${uid}/${label}"
          ;;
        stop)
          launchctl bootout "gui/${uid}/${label}" 2>/dev/null || launchctl unload "${plist}" 2>/dev/null || true
          ;;
        restart)
          launchctl kickstart -k "gui/${uid}/${label}" 2>/dev/null || {
            launchctl bootout "gui/${uid}/${label}" 2>/dev/null || true
            launchctl bootstrap "gui/${uid}" "${plist}"
          }
          ;;
      esac
      ;;
    Linux)
      systemd_ctl "${action}" relay-box.service
      ;;
    *)
      echo "Error: Unsupported OS: ${OS_NAME}" >&2
      exit 1
      ;;
  esac
}

cmd_cli() {
  local py
  py="$(resolve_python)"
  exec "${py}" -m app.cli "$@"
}

cmd_logs() {
  local lines="${1:-100}"
  if [[ ! "${lines}" =~ ^[0-9]+$ ]] || [[ "${lines}" -lt 1 ]]; then
    echo "Error: log line count must be a positive integer." >&2
    exit 1
  fi
  local log_file="${RELAY_RUNTIME_DIR}/relay.log"
  if [[ -f "${log_file}" ]]; then
    tail -n "${lines}" -f "${log_file}"
  else
    echo "Log file not found yet: ${log_file}" >&2
    if [[ "${OS_NAME}" == "Linux" ]]; then
      echo "If running via systemd, check: journalctl $(if ! systemd_is_system; then echo '--user '; fi)-u relay-box.service -n ${lines} -f" >&2
    elif [[ "${OS_NAME}" == "Darwin" ]]; then
      echo "If running via launchd, check: tail -n ${lines} -f ${RELAY_RUNTIME_DIR}/launchd.err.log" >&2
    fi
    exit 1
  fi
}

cmd_upgrade_singbox() {
  local target_ver=""
  local force="false"
  local do_restart="false"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --force) force="true" ;;
      --restart) do_restart="true" ;;
      -h|--help|help)
        echo "Usage: ./scripts/baremetal.sh upgrade-singbox [version] [--force] [--restart]"
        return 0
        ;;
      -*)
        echo "Error: Unknown option for upgrade-singbox: $1" >&2
        exit 1
        ;;
      *)
        if [[ -n "${target_ver}" ]]; then
          echo "Error: Too many positional arguments for upgrade-singbox" >&2
          exit 1
        fi
        target_ver="${1#v}"
        ;;
    esac
    shift
  done

  if [[ -z "${target_ver}" ]]; then
    target_ver="$(read_lockfile_singbox_version)"
  fi
  if [[ ! "${target_ver}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Error: Invalid sing-box version '${target_ver}' (expected X.Y.Z)" >&2
    exit 1
  fi

  if [[ "${force}" != "true" ]] && [[ -x "${SING_BOX_BIN}" ]]; then
    local cur_line
    cur_line="$("${SING_BOX_BIN}" version 2>/dev/null | head -n 1 || true)"
    if [[ "${cur_line}" == *"${target_ver}"* ]]; then
      echo "sing-box is already at v${target_ver}: ${cur_line}"
      return 0
    fi
  fi

  detect_platform
  local archive="sing-box-${target_ver}-${PLATFORM_OS}-${PLATFORM_ARCH}.tar.gz"
  local url="https://github.com/SagerNet/sing-box/releases/download/v${target_ver}/${archive}"
  local expected_sha="${SING_BOX_SHA256:-}"
  if [[ -z "${expected_sha}" ]]; then
    expected_sha="$(resolve_lockfile_singbox_sha256 "${target_ver}" "${PLATFORM_OS}-${PLATFORM_ARCH}")"
  fi

  local tmp_dir extracted staged_bin
  tmp_dir="$(mktemp -d)"
  staged_bin=""
  _RELAY_TMP_DIR="${tmp_dir}"
  trap 'rm -rf "${_RELAY_TMP_DIR:-}"; [[ -n "${_RELAY_STAGED_BIN:-}" ]] && rm -f "${_RELAY_STAGED_BIN}"; unset _RELAY_TMP_DIR _RELAY_STAGED_BIN' EXIT

  echo "Downloading ${url} ..."
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "${tmp_dir}/${archive}" "${url}"
  if [[ -n "${expected_sha}" ]]; then
    verify_sha256_optional "${tmp_dir}/${archive}" "${expected_sha}"
    echo "SHA-256 verified (${PLATFORM_OS}-${PLATFORM_ARCH})."
  else
    echo "Warning: No pinned SHA-256 for v${target_ver} (${PLATFORM_OS}-${PLATFORM_ARCH}); proceeding without digest verification." >&2
  fi

  tar -xzf "${tmp_dir}/${archive}" -C "${tmp_dir}"
  extracted="${tmp_dir}/sing-box-${target_ver}-${PLATFORM_OS}-${PLATFORM_ARCH}/sing-box"
  if [[ ! -f "${extracted}" ]]; then
    extracted="$(find "${tmp_dir}" -type f -name sing-box | head -n 1 || true)"
  fi
  if [[ -z "${extracted}" ]] || [[ ! -f "${extracted}" ]]; then
    echo "Error: Could not find sing-box binary inside ${archive}" >&2
    exit 1
  fi

  mkdir -p "$(dirname "${SING_BOX_BIN}")"
  staged_bin="$(dirname "${SING_BOX_BIN}")/.sing-box.upgrade.$$"
  _RELAY_STAGED_BIN="${staged_bin}"
  cp "${extracted}" "${staged_bin}"
  chmod 755 "${staged_bin}"
  if [[ "${PLATFORM_OS}" == "darwin" ]]; then
    xattr -d com.apple.quarantine "${staged_bin}" 2>/dev/null || true
  fi

  if ! "${staged_bin}" version >/dev/null 2>&1; then
    echo "Error: Downloaded sing-box binary failed version self-check; keeping existing binary." >&2
    exit 1
  fi

  if [[ -f "${RELAY_DATA_DIR}/config.json" ]]; then
    echo "Validating existing config ${RELAY_DATA_DIR}/config.json with sing-box v${target_ver} ..."
    if ! "${staged_bin}" check -c "${RELAY_DATA_DIR}/config.json"; then
      echo "Error: Config check failed with sing-box v${target_ver}; aborted and kept existing binary." >&2
      exit 1
    fi
  fi

  mv -f "${staged_bin}" "${SING_BOX_BIN}"
  unset _RELAY_STAGED_BIN
  rm -rf "${tmp_dir}"
  unset _RELAY_TMP_DIR
  trap - EXIT

  echo "Upgraded sing-box at ${SING_BOX_BIN}:"
  "${SING_BOX_BIN}" version | head -n 2
  if [[ "${do_restart}" == "true" ]]; then
    cmd_service_action restart
  else
    echo "Run './scripts/baremetal.sh restart' to apply the upgraded binary."
  fi
}

main() {
  local cmd="${1:-}"
  if [[ -z "${cmd}" ]]; then
    usage
    exit 1
  fi
  shift || true

  case "${cmd}" in
    install) cmd_install "$@" ;;
    upgrade-singbox) cmd_upgrade_singbox "$@" ;;
    run) cmd_run ;;
    install-service) cmd_install_service ;;
    uninstall-service) cmd_uninstall_service ;;
    start|stop|restart) cmd_service_action "${cmd}" ;;
    sync|status|doctor|healthcheck|unlock-admin) cmd_cli "${cmd}" "$@" ;;
    logs) cmd_logs "$@" ;;
    -h|--help|help) usage ;;
    *)
      echo "Unknown command: ${cmd}" >&2
      usage
      exit 1
      ;;
  esac
}

main "$@"
