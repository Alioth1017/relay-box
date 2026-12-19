#!/usr/bin/env bash
set -euo pipefail

PROXY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${PROXY_DIR}/bin"
LOGS_DIR="${PROXY_DIR}/logs"
CERTS_DIR="${PROXY_DIR}/certs"
SING_BOX_BIN="${BIN_DIR}/sing-box"
SETTINGS_FILE="${PROXY_DIR}/settings.json"
SETTINGS_EXAMPLE="${PROXY_DIR}/settings.example.json"
ENV_FILE="${PROXY_DIR}/alidns.env"
ENV_EXAMPLE="${PROXY_DIR}/alidns.env.example"
AUTH_FILE="${PROXY_DIR}/auth.json"
PUBLIC_FILE="${PROXY_DIR}/public_inbound.json"
CONFIG_FILE="${PROXY_DIR}/config.json"
LAUNCH_AGENTS_DIR="${HOME}/Library/LaunchAgents"

usage() {
  cat <<'EOF'
Usage: ./relay.sh <command> [options]

Commands:
  init                 Initialize directories, settings.json, and alidns.env templates
  install-sing-box     Install darwin-amd64 / darwin-arm64 sing-box into ./bin/sing-box
  sync [--reload]      Sync v2rayN anytls nodes -> config.json & subscription files
  install-services     Generate, lint, and bootstrap macOS LaunchAgents
  uninstall-services   Unload and remove LaunchAgents from ~/Library/LaunchAgents
  issue-cert [--wildcard]
                       Install acme.sh (if needed) and issue/install Let's Encrypt cert
  restart              Restart sing-box-relay and sing-box-sub LaunchAgents
  status               Show service states, ports, TLS cert status, and subscription URLs
  doctor               Run end-to-end config, service, TLS, and proxy health checks
EOF
}

require_settings() {
  if [[ ! -f "${SETTINGS_FILE}" ]]; then
    echo "Error: ${SETTINGS_FILE} not found. Run ./relay.sh init first." >&2
    exit 1
  fi
}

get_setting() {
  local expr="$1"
  /usr/bin/python3 - "${SETTINGS_FILE}" "${expr}" <<'PY'
import getpass, json, sys
cfg = json.load(open(sys.argv[1], encoding="utf-8"))
key = sys.argv[2]
if key == "launchd_prefix":
    val = str(cfg.get("launchd_prefix") or "").strip() or f"com.{getpass.getuser()}"
    print(val)
elif key == "acme_email":
    val = str(cfg.get("acme_email") or "").strip() or f"admin@{cfg['domain']}"
    print(val)
elif key == "all_ports":
    ports = [int(cfg["lan_auto_port"])]
    ports.extend(int(r["lan_port"]) for r in cfg.get("regions", []))
    ports.extend([int(cfg["public_vless_port"]), int(cfg["sub_port"])])
    print(",".join(str(p) for p in ports))
else:
    print(cfg[key])
PY
}

detect_lan_ip() {
  local iface ip
  for iface in en0 en1 en2 en3; do
    ip="$(ipconfig getifaddr "${iface}" 2>/dev/null || true)"
    if [[ -n "${ip}" ]]; then
      echo "${ip}"
      return 0
    fi
  done
  echo "127.0.0.1"
}

cmd_init() {
  mkdir -p "${BIN_DIR}" "${LOGS_DIR}"
  mkdir -p -m 700 "${CERTS_DIR}"
  chmod 700 "${CERTS_DIR}"

  if [[ ! -f "${SETTINGS_FILE}" ]]; then
    cp "${SETTINGS_EXAMPLE}" "${SETTINGS_FILE}"
    echo "Created ${SETTINGS_FILE} from settings.example.json (please review domain/regions/ports)."
  else
    echo "Preserved existing ${SETTINGS_FILE}."
  fi

  if [[ ! -f "${ENV_FILE}" ]]; then
    umask 077
    cp "${ENV_EXAMPLE}" "${ENV_FILE}"
    chmod 600 "${ENV_FILE}"
    echo "Created ${ENV_FILE} from alidns.env.example (fill Ali_Key/Ali_Secret before issue-cert)."
  else
    chmod 600 "${ENV_FILE}"
    echo "Preserved existing ${ENV_FILE}."
  fi
}

cmd_install_sing_box() {
  local raw_arch arch v2rayn_bin sys_bin dl_url tmp_dir extracted
  raw_arch="$(uname -m)"
  case "${raw_arch}" in
    x86_64) arch="amd64" ;;
    arm64) arch="arm64" ;;
    *)
      echo "Error: Unsupported macOS architecture: ${raw_arch}" >&2
      exit 1
      ;;
  esac

  mkdir -p "${BIN_DIR}"
  v2rayn_bin="${HOME}/Library/Application Support/v2rayN/bin/sing_box/sing-box"
  if [[ -x "${v2rayn_bin}" ]] && "${v2rayn_bin}" version 2>/dev/null | grep -q "darwin/${arch}"; then
    cp "${v2rayn_bin}" "${SING_BOX_BIN}"
    chmod +x "${SING_BOX_BIN}"
    xattr -d com.apple.quarantine "${SING_BOX_BIN}" 2>/dev/null || true
    echo "Installed sing-box (darwin/${arch}) from local v2rayN:"
    "${SING_BOX_BIN}" version | head -n 3
    return 0
  fi

  sys_bin="$(command -v sing-box 2>/dev/null || true)"
  if [[ -n "${sys_bin}" && "${sys_bin}" != "${SING_BOX_BIN}" ]] && "${sys_bin}" version 2>/dev/null | grep -q "darwin/${arch}"; then
    cp "${sys_bin}" "${SING_BOX_BIN}"
    chmod +x "${SING_BOX_BIN}"
    xattr -d com.apple.quarantine "${SING_BOX_BIN}" 2>/dev/null || true
    echo "Installed sing-box (darwin/${arch}) from ${sys_bin}:"
    "${SING_BOX_BIN}" version | head -n 3
    return 0
  fi

  echo "Downloading latest sing-box darwin-${arch} release from GitHub..."
  dl_url="$(curl -fsSL https://api.github.com/repos/SagerNet/sing-box/releases/latest | /usr/bin/python3 -c '
import json, sys
arch = sys.argv[1]
data = json.load(sys.stdin)
suffix = f"-darwin-{arch}.tar.gz"
for asset in data.get("assets", []):
    name = asset.get("name", "")
    if name.endswith(suffix):
        print(asset["browser_download_url"])
        sys.exit(0)
sys.exit(1)
' "${arch}")"

  if [[ -z "${dl_url}" ]]; then
    echo "Error: Could not find darwin-${arch} release archive on GitHub." >&2
    exit 1
  fi

  tmp_dir="$(mktemp -d /tmp/sing-box-dl.XXXXXX)"
  trap 'rm -rf "${tmp_dir}"' RETURN
  curl -fsSL "${dl_url}" -o "${tmp_dir}/sing-box.tar.gz"
  tar -xzf "${tmp_dir}/sing-box.tar.gz" -C "${tmp_dir}"
  extracted="$(find "${tmp_dir}" -type f -name sing-box | head -n 1)"
  if [[ -z "${extracted}" ]]; then
    echo "Error: sing-box binary not found inside downloaded archive." >&2
    exit 1
  fi
  cp "${extracted}" "${SING_BOX_BIN}"
  chmod +x "${SING_BOX_BIN}"
  xattr -d com.apple.quarantine "${SING_BOX_BIN}" 2>/dev/null || true
  echo "Installed sing-box (darwin/${arch}) from GitHub:"
  "${SING_BOX_BIN}" version | head -n 3
}

cmd_sync() {
  require_settings
  /usr/bin/python3 "${PROXY_DIR}/sync_from_v2rayn.py" "$@"
}

write_plist() {
  local path="$1"
  local content="$2"
  printf '%s\n' "${content}" > "${path}"
  plutil -lint "${path}" >/dev/null
}

bootstrap_plist() {
  local path="$1"
  local uid_num="$2"
  launchctl bootout "gui/${uid_num}" "${path}" 2>/dev/null || true
  launchctl bootstrap "gui/${uid_num}" "${path}"
}

cmd_install_services() {
  require_settings
  mkdir -p "${LOGS_DIR}" "${LAUNCH_AGENTS_DIR}"

  local prefix uid_num
  prefix="$(get_setting launchd_prefix)"
  uid_num="$(id -u)"

  local p_relay p_sub p_caff p_acme
  p_relay="${LAUNCH_AGENTS_DIR}/${prefix}.sing-box-relay.plist"
  p_sub="${LAUNCH_AGENTS_DIR}/${prefix}.sing-box-sub.plist"
  p_caff="${LAUNCH_AGENTS_DIR}/${prefix}.sing-box-caffeinate.plist"
  p_acme="${LAUNCH_AGENTS_DIR}/${prefix}.acme-renew.plist"

  write_plist "${p_relay}" "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
  <key>Label</key>
  <string>${prefix}.sing-box-relay</string>
  <key>ProgramArguments</key>
  <array>
    <string>${SING_BOX_BIN}</string>
    <string>run</string>
    <string>-c</string>
    <string>${CONFIG_FILE}</string>
  </array>
  <key>WorkingDirectory</key>
  <string>${PROXY_DIR}</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${LOGS_DIR}/sing-box-relay.log</string>
  <key>StandardErrorPath</key>
  <string>${LOGS_DIR}/sing-box-relay.err.log</string>
</dict>
</plist>"

  write_plist "${p_sub}" "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
  <key>Label</key>
  <string>${prefix}.sing-box-sub</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/python3</string>
    <string>${PROXY_DIR}/sub_server.py</string>
  </array>
  <key>WorkingDirectory</key>
  <string>${PROXY_DIR}</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${LOGS_DIR}/sub-server.log</string>
  <key>StandardErrorPath</key>
  <string>${LOGS_DIR}/sub-server.err.log</string>
</dict>
</plist>"

  write_plist "${p_caff}" "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
  <key>Label</key>
  <string>${prefix}.sing-box-caffeinate</string>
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
</plist>"

  write_plist "${p_acme}" "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
  <key>Label</key>
  <string>${prefix}.acme-renew</string>
  <key>ProgramArguments</key>
  <array>
    <string>${HOME}/.acme.sh/acme.sh</string>
    <string>--cron</string>
    <string>--home</string>
    <string>${HOME}/.acme.sh</string>
  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key>
    <integer>3</integer>
    <key>Minute</key>
    <integer>30</integer>
  </dict>
  <key>StandardOutPath</key>
  <string>${LOGS_DIR}/acme-renew.log</string>
  <key>StandardErrorPath</key>
  <string>${LOGS_DIR}/acme-renew.err.log</string>
</dict>
</plist>"

  bootstrap_plist "${p_relay}" "${uid_num}"
  bootstrap_plist "${p_sub}" "${uid_num}"
  bootstrap_plist "${p_caff}" "${uid_num}"
  if [[ -x "${HOME}/.acme.sh/acme.sh" ]]; then
    bootstrap_plist "${p_acme}" "${uid_num}"
  else
    echo "Note: ${HOME}/.acme.sh/acme.sh not installed yet; wrote ${p_acme} (will activate once issue-cert runs)."
  fi

  echo "Installed and started LaunchAgents with prefix: ${prefix}"
}

cmd_uninstall_services() {
  require_settings
  local prefix uid_num svc path
  prefix="$(get_setting launchd_prefix)"
  uid_num="$(id -u)"
  for svc in sing-box-relay sing-box-sub sing-box-caffeinate acme-renew; do
    path="${LAUNCH_AGENTS_DIR}/${prefix}.${svc}.plist"
    if [[ -f "${path}" ]]; then
      launchctl bootout "gui/${uid_num}" "${path}" 2>/dev/null || true
      rm -f "${path}"
      echo "Removed ${path}"
    fi
  done
}

cmd_issue_cert() {
  require_settings
  local acme_bin="${HOME}/.acme.sh/acme.sh"
  if [[ ! -x "${acme_bin}" ]]; then
    local email tmp_dir
    email="$(get_setting acme_email)"
    tmp_dir="$(mktemp -d /tmp/acme.sh-install.XXXXXX)"
    trap 'rm -rf "${tmp_dir}"' RETURN
    git clone --depth 1 https://github.com/acmesh-official/acme.sh.git "${tmp_dir}"
    (cd "${tmp_dir}" && ./acme.sh --install --nocron -m "${email}")
    "${acme_bin}" --set-default-ca --server letsencrypt
  fi

  "${PROXY_DIR}/issue_cert.sh" "$@"

  local prefix uid_num p_acme
  prefix="$(get_setting launchd_prefix)"
  uid_num="$(id -u)"
  p_acme="${LAUNCH_AGENTS_DIR}/${prefix}.acme-renew.plist"
  if [[ -f "${p_acme}" ]] && ! launchctl print "gui/${uid_num}/${prefix}.acme-renew" >/dev/null 2>&1; then
    launchctl bootstrap "gui/${uid_num}" "${p_acme}"
  fi
}

cmd_restart() {
  require_settings
  local prefix uid_num svc target
  prefix="$(get_setting launchd_prefix)"
  uid_num="$(id -u)"
  for svc in sing-box-relay sing-box-sub; do
    target="gui/${uid_num}/${prefix}.${svc}"
    if launchctl print "${target}" >/dev/null 2>&1; then
      launchctl kickstart -k "${target}"
      echo "Restarted ${target}"
    else
      echo "Skipped ${target} (not loaded)"
    fi
  done
}

cmd_status() {
  require_settings
  local prefix uid_num lan_ip all_ports svc target state_line pid_line
  prefix="$(get_setting launchd_prefix)"
  uid_num="$(id -u)"
  lan_ip="$(detect_lan_ip)"
  all_ports="$(get_setting all_ports)"

  echo "=== LaunchAgents (${prefix}.*) ==="
  for svc in sing-box-relay sing-box-sub sing-box-caffeinate acme-renew; do
    target="gui/${uid_num}/${prefix}.${svc}"
    if launchctl print "${target}" >/dev/null 2>&1; then
      state_line="$(launchctl print "${target}" | sed -n 's/^[[:space:]]*state = //p' | head -n 1)"
      pid_line="$(launchctl print "${target}" | awk '/pid =/ {print $3; exit}')"
      echo "  ${svc}: state=${state_line:-unknown} pid=${pid_line:--}"
    else
      echo "  ${svc}: not loaded"
    fi
  done

  echo "=== Listening Ports (${all_ports}) ==="
  lsof -nP -iTCP:"${all_ports}" -sTCP:LISTEN 2>/dev/null || echo "  (none listening)"

  echo "=== TLS Certificate ==="
  if [[ -f "${CERTS_DIR}/fullchain.pem" && -f "${CERTS_DIR}/privkey.pem" ]]; then
    openssl x509 -in "${CERTS_DIR}/fullchain.pem" -noout -subject -dates | sed 's/^/  /'
  else
    echo "  Not installed (subscription server running in HTTP mode)"
  fi

  echo "=== Anti-Sleep Assertion ==="
  pmset -g assertions | grep -i caffeinate | sed 's/^/  /' || echo "  (no caffeinate assertion active)"

  if [[ -f "${PUBLIC_FILE}" ]]; then
    local scheme="http"
    if [[ -s "${CERTS_DIR}/fullchain.pem" && -s "${CERTS_DIR}/privkey.pem" ]]; then
      scheme="https"
    fi
    echo "=== Subscription URLs ==="
    /usr/bin/python3 - "${PUBLIC_FILE}" "${scheme}" "${lan_ip}" "${AUTH_FILE}" <<'PY'
import json, sys
from pathlib import Path
pub = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
scheme, lan_ip, auth_path = sys.argv[2], sys.argv[3], Path(sys.argv[4])
print(f"  Public : {scheme}://{pub['domain']}:{pub['sub_port']}/sub/{pub['sub_token']}")
print(f"  LAN    : {scheme}://{lan_ip}:{pub['sub_port']}/sub/{pub['sub_token']}")
if auth_path.exists():
    users = json.loads(auth_path.read_text(encoding="utf-8")).get("users", [])
    names = ", ".join(u["username"] for u in users)
    print(f"  LAN mixed auth users: {names} (see {auth_path})")
PY
  fi
}

cmd_doctor() {
  require_settings
  local prefix uid_num failures=0
  prefix="$(get_setting launchd_prefix)"
  uid_num="$(id -u)"

  echo "=== [1/6] sing-box config check ==="
  if [[ -x "${SING_BOX_BIN}" && -f "${CONFIG_FILE}" ]] && "${SING_BOX_BIN}" check -c "${CONFIG_FILE}"; then
    echo "OK: ${CONFIG_FILE} passed sing-box check"
  else
    echo "FAIL: sing-box check failed" >&2
    failures=$((failures + 1))
  fi

  echo "=== [2/6] LaunchAgent states ==="
  local svc target state_val
  for svc in sing-box-relay sing-box-sub sing-box-caffeinate; do
    target="gui/${uid_num}/${prefix}.${svc}"
    state_val="$(launchctl print "${target}" 2>/dev/null | awk '/state =/ {print $3; exit}' || true)"
    if [[ "${state_val}" == "running" ]]; then
      echo "OK: ${svc} is running"
    else
      echo "FAIL: ${svc} state is '${state_val:-not loaded}'" >&2
      failures=$((failures + 1))
    fi
  done

  echo "=== [3/6] TLS certificate check ==="
  local scheme="http"
  if [[ -s "${CERTS_DIR}/fullchain.pem" && -s "${CERTS_DIR}/privkey.pem" ]]; then
    scheme="https"
    if openssl x509 -in "${CERTS_DIR}/fullchain.pem" -noout -checkend 86400 >/dev/null 2>&1; then
      echo "OK: certificate valid for >24h ($(openssl x509 -in "${CERTS_DIR}/fullchain.pem" -noout -enddate))"
    else
      echo "FAIL: certificate expires within 24h or is invalid" >&2
      failures=$((failures + 1))
    fi
  else
    echo "WARN: certs not found; checking subscription server over HTTP"
  fi

  echo "=== [4/6] Subscription endpoint check ==="
  if [[ -f "${PUBLIC_FILE}" ]]; then
    local domain sub_port sub_token sub_url root_url code_root code_sub
    read -r domain sub_port sub_token < <(/usr/bin/python3 - "${PUBLIC_FILE}" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1], encoding="utf-8"))
print(cfg["domain"], cfg["sub_port"], cfg["sub_token"])
PY
)
    local resolve_args=()
    if [[ "${scheme}" == "https" ]]; then
      resolve_args=(--resolve "${domain}:${sub_port}:127.0.0.1")
      root_url="https://${domain}:${sub_port}/"
      sub_url="https://${domain}:${sub_port}/sub/${sub_token}"
    else
      root_url="http://127.0.0.1:${sub_port}/"
      sub_url="http://127.0.0.1:${sub_port}/sub/${sub_token}"
    fi
    code_root="$(curl -sS --noproxy '*' "${resolve_args[@]}" -o /dev/null -w "%{http_code}" --max-time 5 "${root_url}" || echo "000")"
    code_sub="$(curl -sS --noproxy '*' "${resolve_args[@]}" -o /dev/null -w "%{http_code}" --max-time 5 "${sub_url}" || echo "000")"
    if [[ "${code_root}" == "404" && "${code_sub}" == "200" ]]; then
      echo "OK: ${scheme} subscription endpoint returned 404 on / and 200 on /sub/<token>"
    else
      echo "FAIL: subscription endpoint returned root=${code_root}, sub=${code_sub}" >&2
      failures=$((failures + 1))
    fi
  else
    echo "FAIL: ${PUBLIC_FILE} missing" >&2
    failures=$((failures + 1))
  fi

  echo "=== [5/6] LAN mixed inbound auth rejection check ==="
  local auto_port
  auto_port="$(get_setting lan_auto_port)"
  if env -u all_proxy -u http_proxy -u https_proxy -u ALL_PROXY -u HTTP_PROXY -u HTTPS_PROXY \
    curl -4 -sS --max-time 5 -x "socks5h://127.0.0.1:${auto_port}" https://ifconfig.me >/dev/null 2>&1; then
    echo "FAIL: unauthenticated SOCKS5 on port ${auto_port} was unexpectedly accepted" >&2
    failures=$((failures + 1))
  else
    echo "OK: unauthenticated SOCKS5 on port ${auto_port} rejected"
  fi

  echo "=== [6/6] Authenticated proxy egress check ==="
  if [[ -f "${AUTH_FILE}" ]]; then
    local auth_u auth_p egress_ip="" direct_ip=""
    read -r auth_u auth_p < <(/usr/bin/python3 - "${AUTH_FILE}" <<'PY'
import json, sys
u = json.load(open(sys.argv[1], encoding="utf-8"))["users"][0]
print(u["username"], u["password"])
PY
)
    direct_ip="$(curl -4 -sS --noproxy '*' --max-time 5 https://ifconfig.me 2>/dev/null || true)"
    local ep
    for ep in https://ifconfig.me https://api.ipify.org; do
      egress_ip="$(env -u all_proxy -u http_proxy -u https_proxy -u ALL_PROXY -u HTTP_PROXY -u HTTPS_PROXY \
        curl -4 -sS --max-time 15 -x "socks5h://${auth_u}:${auth_p}@127.0.0.1:${auto_port}" "${ep}" 2>/dev/null || true)"
      if [[ -n "${egress_ip}" ]]; then
        if [[ -n "${direct_ip}" && "${egress_ip}" == "${direct_ip}" ]]; then
          echo "FAIL: proxy egress IP (${egress_ip}) matches direct public IP" >&2
          failures=$((failures + 1))
        else
          echo "OK: authenticated SOCKS5 via ${ep} -> ${egress_ip}"
        fi
        break
      fi
    done
    if [[ -z "${egress_ip}" ]]; then
      echo "FAIL: authenticated SOCKS5 on port ${auto_port} failed to reach egress test endpoints" >&2
      failures=$((failures + 1))
    fi
  else
    echo "FAIL: ${AUTH_FILE} missing" >&2
    failures=$((failures + 1))
  fi

  if [[ "${failures}" -ne 0 ]]; then
    echo "DOCTOR FAILED (${failures} check(s) failed)" >&2
    return 1
  fi
  echo "DOCTOR PASSED: all checks healthy"
}

main() {
  local cmd="${1:-}"
  if [[ -z "${cmd}" ]]; then
    usage
    exit 1
  fi
  shift || true

  case "${cmd}" in
    init) cmd_init "$@" ;;
    install-sing-box) cmd_install_sing_box "$@" ;;
    sync) cmd_sync "$@" ;;
    install-services) cmd_install_services "$@" ;;
    uninstall-services) cmd_uninstall_services "$@" ;;
    issue-cert) cmd_issue_cert "$@" ;;
    restart) cmd_restart "$@" ;;
    status) cmd_status "$@" ;;
    doctor) cmd_doctor "$@" ;;
    -h|--help|help) usage ;;
    *)
      echo "Unknown command: ${cmd}" >&2
      usage
      exit 1
      ;;
  esac
}

main "$@"
