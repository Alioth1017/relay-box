"""Container CLI (`relay-cli`) for sync, status, doctor, and healthcheck operations."""

from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import sys
from pathlib import Path
from typing import Any

from app.platform_compat import (
    default_runtime_dir,
    is_pid_alive,
    subprocess_kwargs,
)
from app.supervisor_control import notify_supervisor


def get_data_dir(cli_override: Path | None = None) -> Path:
    if cli_override is not None:
        return cli_override.expanduser().resolve()
    env_dir = os.environ.get("RELAY_DATA_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    docker_default = Path("/data")
    if docker_default.exists():
        return docker_default
    return (Path(__file__).resolve().parent.parent / "data").resolve()


def get_admin_enabled() -> bool:
    val = os.environ.get("ADMIN_ENABLED", "true").strip().lower()
    return val not in {"0", "false", "no", "off"}


def get_admin_port() -> int:
    raw = os.environ.get("ADMIN_PORT", "20890").strip() or "20890"
    port = int(raw)
    if not (1 <= port <= 65535):
        raise ValueError(f"ADMIN_PORT must be between 1 and 65535, got {port}")
    return port


def get_runtime_dir() -> Path:
    env_dir = os.environ.get("RELAY_RUNTIME_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    return default_runtime_dir()


def get_pid_file() -> Path:
    return get_runtime_dir() / "relay-supervisor.pid"


def get_state_file() -> Path:
    return get_runtime_dir() / "relay-state.json"


def _is_https_toggle_active(data_dir: Path, toggle_key: str) -> bool:
    if not _has_tls_certs(data_dir):
        return False
    state_path = data_dir / "tls_state.json"
    if not state_path.is_file():
        return False
    try:
        raw = json.loads(state_path.read_text(encoding="utf-8"))
        return bool(isinstance(raw, dict) and raw.get(toggle_key, False))
    except (OSError, json.JSONDecodeError):
        return False


def _read_supervisor_pid() -> int | None:
    pid_file = get_pid_file()
    if not pid_file.is_file():
        return None
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
    except (ValueError, OSError):
        return None
    return pid if is_pid_alive(pid) else None


def _read_state() -> dict[str, Any]:
    state_file = get_state_file()
    if not state_file.is_file():
        return {}
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _has_tls_certs(data_dir: Path) -> bool:
    cert = data_dir / "certs" / "fullchain.pem"
    key = data_dir / "certs" / "privkey.pem"
    return cert.is_file() and key.is_file() and cert.stat().st_size > 0 and key.stat().st_size > 0


def _is_setup_mode(data_dir: Path) -> bool:
    return not (data_dir / "settings.json").is_file() or not (data_dir / "config.json").is_file()


def _tcp_open(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _http_status(url: str, *, insecure: bool = False, timeout: float = 5.0) -> int:
    if not url or "\x00" in url or any(ch.isspace() for ch in url):
        return 0
    is_https = url.startswith("https://")
    if not is_https and not url.startswith("http://"):
        return 0
    rest = url.split("://", 1)[1]
    authority, sep, path_part = rest.partition("/")
    path = f"/{path_part}" if sep else "/"
    path = path.split("#", 1)[0] or "/"
    if authority.startswith("["):
        end_b = authority.find("]")
        if end_b == -1:
            return 0
        host = authority[1:end_b]
        after = authority[end_b + 1 :]
        port = int(after[1:]) if after.startswith(":") else (443 if is_https else 80)
        host_hdr = authority
    elif ":" in authority:
        host, port_s = authority.rsplit(":", 1)
        try:
            port = int(port_s)
        except ValueError:
            return 0
        host_hdr = authority
    else:
        host = authority
        port = 443 if is_https else 80
        host_hdr = host
    if not host or not (1 <= port <= 65535):
        return 0

    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        if is_https:
            ctx = ssl._create_unverified_context() if insecure else ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("latin-1")
        sock.sendall(req)
        data = sock.recv(512)
        if not data:
            return 0
        first_line = data.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
        parts = first_line.split()
        if len(parts) >= 2 and parts[0].startswith("HTTP/") and parts[1].isdigit():
            return int(parts[1])
        return 0
    except OSError:
        return 0
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def run_doctor_checks(
    data_dir: Path,
    sing_box_bin: Path,
    *,
    lang: str = "zh-CN",
) -> list[dict[str, Any]]:
    """Execute the 7-step relay health check and return structured results."""
    import subprocess

    from app.acme_manager import is_sub_https_active
    from app.settings import check_tun_environment, curl_escape, load_settings

    is_en = lang.lower().startswith("en")

    def _msg(zh: str, en: str) -> str:
        return en if is_en else zh

    config_path = data_dir / "config.json"
    pub_path = data_dir / "public_inbound.json"
    auth_path = data_dir / "auth.json"
    settings_path = data_dir / "settings.json"
    checks: list[dict[str, Any]] = []

    if _is_setup_mode(data_dir):
        detail = (
            _msg(
                "当前处于 Web 初始化引导模式（尚未创建 settings.json），请先在「地区与订阅」完成配置。",
                "Currently in Web Setup Mode (settings.json not created yet). Configure subscriptions under Regions & Subs.",
            )
            if not settings_path.is_file()
            else _msg(
                "当前处于 Web 初始化引导模式（settings.json 存在但尚未生成有效的 config.json），请在「地区与订阅」保存有效配置。",
                "Currently in Web Setup Mode (settings.json exists but no valid config.json yet). Save a valid configuration under Regions & Subs.",
            )
        )
        return [
            {
                "step": 1,
                "name": _msg("settings.json 配置", "settings.json configuration"),
                "status": "warn",
                "detail": detail,
            }
        ]

    try:
        settings = load_settings(settings_path)
    except Exception as exc:
        return [
            {
                "step": 1,
                "name": _msg("settings.json 配置", "settings.json configuration"),
                "status": "fail",
                "detail": _msg(f"配置校验失败: {exc}", f"Configuration validation failed: {exc}"),
            }
        ]

    # Step 1: sing-box config check
    step1_name = _msg("sing-box 配置语法校验", "sing-box config syntax check")
    if sing_box_bin.exists() and config_path.is_file():
        try:
            proc = subprocess.run(
                [str(sing_box_bin), "check", "-c", str(config_path)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                **subprocess_kwargs(),
            )
            step1_rc = proc.returncode
            step1_err = (proc.stderr or proc.stdout).strip() or f"exit {proc.returncode}"
        except subprocess.TimeoutExpired:
            step1_rc = -1
            step1_err = _msg("sing-box check 超时（15s）", "sing-box check timed out (15s)")
        if step1_rc == 0:
            checks.append(
                {
                    "step": 1,
                    "name": step1_name,
                    "status": "ok",
                    "detail": f"{config_path} passed sing-box check",
                }
            )
        else:
            checks.append(
                {
                    "step": 1,
                    "name": step1_name,
                    "status": "fail",
                    "detail": step1_err,
                }
            )
    else:
        checks.append(
            {
                "step": 1,
                "name": step1_name,
                "status": "fail",
                "detail": _msg(
                    "sing-box 二进制或 config.json 缺失",
                    "sing-box binary or config.json is missing",
                ),
            }
        )

    # Step 2: Process & local ports
    pid = _read_supervisor_pid()
    auto_port = int(settings["lan_auto_port"])
    vless_port = int(settings["public_vless_port"])
    sub_port = int(settings["sub_port"])
    sub_server_enabled = bool(settings.get("sub_server_enabled", True))
    lan_auth_enabled = bool(settings.get("lan_auth_enabled", True))
    step2_errors: list[str] = []
    step2_notes: list[str] = []
    if pid is not None:
        step2_notes.append(f"supervisor pid={pid}")
    else:
        step2_errors.append(_msg("supervisor 未运行", "supervisor is not running"))
    port_checks: list[tuple[str, int]] = [("in-auto", auto_port)]
    if settings.get("public_vless_enabled", True):
        port_checks.append(("in-vless-public", vless_port))
    if sub_server_enabled:
        port_checks.append(("sub_server", sub_port))
    else:
        step2_notes.append(_msg("sub_server 已禁用", "sub_server disabled"))
    for label, port in port_checks:
        if _tcp_open("127.0.0.1", port, timeout=2.0):
            step2_notes.append(f"{label} :{port} OK")
        else:
            step2_errors.append(_msg(f"{label} :{port} 未监听", f"{label} :{port} not listening"))
    checks.append(
        {
            "step": 2,
            "name": _msg("进程与本地端口", "Processes & local ports"),
            "status": "fail" if step2_errors else "ok",
            "detail": "; ".join(step2_errors + step2_notes),
        }
    )

    # Step 3: TLS cert check
    step3_name = _msg("TLS 证书有效期", "TLS certificate validity")
    has_certs = _has_tls_certs(data_dir)
    scheme = "https" if is_sub_https_active(data_dir) else "http"
    if has_certs:
        cert_path = data_dir / "certs" / "fullchain.pem"
        cert_proc: subprocess.CompletedProcess[str] | None
        try:
            cert_proc = subprocess.run(
                ["openssl", "x509", "-in", str(cert_path), "-noout", "-checkend", "86400"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                **subprocess_kwargs(),
            )
        except subprocess.TimeoutExpired:
            cert_proc = None
        if cert_proc is not None and cert_proc.returncode == 0:
            try:
                end_proc = subprocess.run(
                    ["openssl", "x509", "-in", str(cert_path), "-noout", "-enddate"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                    **subprocess_kwargs(),
                )
                end_text = end_proc.stdout.strip()
            except subprocess.TimeoutExpired:
                end_text = ""
            checks.append(
                {
                    "step": 3,
                    "name": step3_name,
                    "status": "ok",
                    "detail": _msg(
                        f"有效期超过 24 小时 ({end_text})",
                        f"Valid for more than 24 hours ({end_text})",
                    ),
                }
            )
        else:
            checks.append(
                {
                    "step": 3,
                    "name": step3_name,
                    "status": "fail",
                    "detail": _msg(
                        "证书将在 24 小时内过期或文件无效",
                        "Certificate expires within 24 hours or is invalid",
                    ),
                }
            )
    else:
        checks.append(
            {
                "step": 3,
                "name": step3_name,
                "status": "warn",
                "detail": _msg(
                    "尚未安装证书，订阅服务当前以 HTTP 模式运行",
                    "No certificate installed; sub_server is currently running in HTTP mode",
                ),
            }
        )

    # Step 4: Subscription endpoint check
    step4_name = _msg("订阅端点鉴权", "Subscription endpoint auth")
    if not sub_server_enabled:
        checks.append(
            {
                "step": 4,
                "name": step4_name,
                "status": "ok",
                "detail": _msg(
                    "订阅服务已禁用（桌面客户端模式）",
                    "sub_server disabled (desktop client mode)",
                ),
            }
        )
    elif pub_path.is_file():
        pub = json.loads(pub_path.read_text(encoding="utf-8"))
        root_code = _http_status(f"{scheme}://127.0.0.1:{sub_port}/", insecure=True)
        sub_code = _http_status(
            f"{scheme}://127.0.0.1:{sub_port}/sub/{pub['sub_token']}", insecure=True
        )
        if root_code == 404 and sub_code == 200:
            checks.append(
                {
                    "step": 4,
                    "name": step4_name,
                    "status": "ok",
                    "detail": _msg(
                        f"{scheme.upper()} / 返回 404，/sub/<token> 返回 200",
                        f"{scheme.upper()} / returned 404, /sub/<token> returned 200",
                    ),
                }
            )
        else:
            checks.append(
                {
                    "step": 4,
                    "name": step4_name,
                    "status": "fail",
                    "detail": _msg(
                        f"异常状态码: /={root_code}, /sub/<token>={sub_code}",
                        f"Unexpected status codes: /={root_code}, /sub/<token>={sub_code}",
                    ),
                }
            )
    else:
        checks.append(
            {
                "step": 4,
                "name": step4_name,
                "status": "fail",
                "detail": _msg(f"{pub_path} 缺失", f"{pub_path} is missing"),
            }
        )

    # Step 5: Unauthenticated SOCKS5 rejection
    step5_name = _msg("局域网未鉴权拦截", "Unauthenticated LAN proxy rejection")
    if not lan_auth_enabled:
        checks.append(
            {
                "step": 5,
                "name": step5_name,
                "status": "ok",
                "detail": _msg(
                    f"本地回环模式已按配置禁用 SOCKS5 鉴权 (:{auto_port})",
                    f"LAN auth disabled on loopback as configured (:{auto_port})",
                ),
            }
        )
    else:
        try:
            unauth = subprocess.run(
                [
                    "curl",
                    "-4",
                    "-sS",
                    "--max-time",
                    "5",
                    "-x",
                    f"socks5h://127.0.0.1:{auto_port}",
                    "https://ifconfig.me",
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                **subprocess_kwargs(),
            )
            unauth_ok = unauth.returncode == 0
        except subprocess.TimeoutExpired:
            unauth_ok = False
        if unauth_ok:
            checks.append(
                {
                    "step": 5,
                    "name": step5_name,
                    "status": "fail",
                    "detail": _msg(
                        f"端口 :{auto_port} 意外接受了未认证 SOCKS5 连接",
                        f"Port :{auto_port} unexpectedly accepted an unauthenticated SOCKS5 connection",
                    ),
                }
            )
        else:
            checks.append(
                {
                    "step": 5,
                    "name": step5_name,
                    "status": "ok",
                    "detail": _msg(
                        f"端口 :{auto_port} 已拒绝未认证 SOCKS5 连接",
                        f"Port :{auto_port} rejected unauthenticated SOCKS5 connection",
                    ),
                }
            )

    # Step 6: Authenticated proxy egress
    step6_name = _msg("认证代理出口连通性", "Authenticated proxy egress")
    if not lan_auth_enabled or auth_path.is_file():
        proxy_url = f"socks5h://127.0.0.1:{auto_port}"
        proxy_user_line = ""
        if lan_auth_enabled:
            user = json.loads(auth_path.read_text(encoding="utf-8"))["users"][0]
            raw_user = str(user["username"])
            raw_pass = str(user["password"])
            proxy_user_line = f'proxy-user = "{curl_escape(f"{raw_user}:{raw_pass}")}"'
        egress_ip = ""
        used_ep = ""
        for ep in ("https://ifconfig.me", "https://api.ipify.org"):
            cfg_lines = [
                "ipv4",
                "silent",
                "show-error",
                "max-time = 15",
                f'proxy = "{curl_escape(proxy_url)}"',
            ]
            if proxy_user_line:
                cfg_lines.append(proxy_user_line)
            cfg_lines.append(f'url = "{curl_escape(ep)}"')
            try:
                proc = subprocess.run(
                    ["curl", "-K", "-"],
                    input="\n".join(cfg_lines) + "\n",
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                    **subprocess_kwargs(),
                )
            except (OSError, subprocess.TimeoutExpired):
                continue
            if proc.returncode == 0 and proc.stdout.strip():
                egress_ip = proc.stdout.strip()
                used_ep = ep
                break
        if egress_ip:
            checks.append(
                {
                    "step": 6,
                    "name": step6_name,
                    "status": "ok",
                    "detail": _msg(
                        f"SOCKS5 经 {used_ep} 返回出口 IP: {egress_ip}",
                        f"SOCKS5 via {used_ep} returned egress IP: {egress_ip}",
                    ),
                }
            )
        else:
            checks.append(
                {
                    "step": 6,
                    "name": step6_name,
                    "status": "fail",
                    "detail": _msg(
                        f"端口 :{auto_port} SOCKS5 无法访问出口测试地址",
                        f"SOCKS5 on :{auto_port} could not reach egress test endpoints",
                    ),
                }
            )
    else:
        checks.append(
            {
                "step": 6,
                "name": step6_name,
                "status": "fail",
                "detail": _msg(f"{auth_path} 缺失", f"{auth_path} is missing"),
            }
        )

    # Step 7: TUN environment check
    step7_name = _msg("TUN 透明网关环境", "TUN transparent gateway environment")
    tun_enabled = bool(settings.get("tun_enabled", False))
    tun_env = check_tun_environment()
    ip_forward_path = Path("/proc/sys/net/ipv4/ip_forward")
    if ip_forward_path.is_file():
        try:
            ip_forward_val = ip_forward_path.read_text(encoding="utf-8").strip()
        except OSError:
            ip_forward_val = "unreadable"
    else:
        ip_forward_val = "unavailable"
    ip_forward_ok = ip_forward_val == "1"

    dev_str = "OK" if tun_env["dev_tun_ok"] else "MISSING"
    cap_str = "OK" if tun_env["cap_net_admin_ok"] else "MISSING"
    fwd_str = "1" if ip_forward_ok else ip_forward_val
    detail_parts = [
        f"/dev/net/tun={dev_str}",
        f"CAP_NET_ADMIN={cap_str}",
        f"ip_forward={fwd_str}",
    ]
    if tun_env["reason"]:
        detail_parts.append(str(tun_env["reason"]))
    if tun_enabled:
        if not tun_env["capable"]:
            step7_status = "fail"
        elif not ip_forward_ok:
            step7_status = "warn"
            detail_parts.append(
                _msg(
                    "建议执行: sudo sysctl -w net.ipv4.ip_forward=1",
                    "Recommended: sudo sysctl -w net.ipv4.ip_forward=1",
                )
            )
        else:
            step7_status = "ok"
    else:
        step7_status = "ok" if (tun_env["capable"] and ip_forward_ok) else "warn"
        detail_parts.append(_msg("TUN 当前未启用", "TUN mode currently disabled"))
    checks.append(
        {
            "step": 7,
            "name": step7_name,
            "status": step7_status,
            "detail": "; ".join(detail_parts),
        }
    )

    return checks


def cmd_sync(args: argparse.Namespace) -> int:
    from app.builder import print_summary, sync_once
    from app.settings import get_sing_box_bin

    data_dir = get_data_dir(args.data_dir)
    sing_box_bin = get_sing_box_bin()
    result = sync_once(data_dir, sing_box_bin)
    print_summary(result)

    if args.no_reload:
        return 0

    if result.changed or args.force_reload:
        notified = notify_supervisor(
            "reload_singbox",
            runtime_dir=get_runtime_dir(),
            pid_file=get_pid_file(),
        )
        if notified:
            print("Notified supervisor to restart sing-box.")
        else:
            print("Supervisor is not running; skipping reload signal.")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    import subprocess

    from app.acme_manager import is_admin_https_active, is_sub_https_active
    from app.settings import format_url_host, load_settings

    data_dir = get_data_dir(args.data_dir)
    state = _read_state()
    pid = _read_supervisor_pid()
    settings_path = data_dir / "settings.json"
    admin_enabled = get_admin_enabled()
    admin_port = get_admin_port()

    print("=== Supervisor ===")
    setup_mode = bool(state.get("setup_mode")) or _is_setup_mode(data_dir)
    mode_label = "setup" if setup_mode else "active"
    print(f"  status: {'running (pid=' + str(pid) + ', mode=' + mode_label + ')' if pid else 'not running'}")

    print("=== Web Admin Console ===")
    if admin_enabled:
        a_state = "open" if _tcp_open("127.0.0.1", admin_port, timeout=1.0) else "closed"
        a_scheme = "https" if is_admin_https_active(data_dir) else "http"
        print(f"  admin_server       :{admin_port:<6} {a_state} ({a_scheme})")
        pw_file = data_dir / "admin_password.txt"
        if os.environ.get("ADMIN_PASSWORD", "").strip():
            print("  password source    : ADMIN_PASSWORD env var")
        elif pw_file.is_file():
            print(f"  password source    : {pw_file}")
    else:
        print("  disabled (ADMIN_ENABLED=false)")

    if _is_setup_mode(data_dir):
        print("=== Setup Mode ===")
        if not settings_path.is_file():
            print(f"  {settings_path} not found yet. Complete setup in the Web Admin console.")
        else:
            print("  config.json not generated yet. Fix settings/subscription in the Web Admin console.")
        return 0

    settings = load_settings(settings_path)
    print("=== Ports ===")
    ports = [("in-auto", int(settings["lan_auto_port"]))]
    for r in settings["regions"]:
        ports.append((str(r["inbound_tag"]), int(r["lan_port"])))
    if settings.get("public_vless_enabled", True):
        ports.append(("in-vless-public", int(settings["public_vless_port"])))
    if settings.get("sub_server_enabled", True):
        ports.append(("sub_server", int(settings["sub_port"])))
    for label, port in ports:
        state_str = "open" if _tcp_open("127.0.0.1", port, timeout=1.0) else "closed"
        print(f"  {label:<18} :{port:<6} {state_str}")
    if not settings.get("sub_server_enabled", True):
        print("  sub_server         disabled")

    config_path = data_dir / "config.json"
    if config_path.is_file():
        print("=== Active Upstreams (from config.json) ===")
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
        for ob in cfg.get("outbounds", []):
            if ob.get("type") in {"urltest", "direct", "block"}:
                continue
            print(
                f"  {ob.get('tag', '-'):<14} {ob.get('type', '-'):<12} "
                f"{ob.get('server', '-')}:{ob.get('server_port', '-')}"
            )

    print("=== TLS Certificate ===")
    cert_path = data_dir / "certs" / "fullchain.pem"
    if _has_tls_certs(data_dir):
        try:
            proc = subprocess.run(
                ["openssl", "x509", "-in", str(cert_path), "-noout", "-subject", "-dates"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                **subprocess_kwargs(),
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    print(f"  {line}")
            else:
                print(f"  Error reading cert: {proc.stderr.strip()}")
        except subprocess.TimeoutExpired:
            print("  Error reading cert: openssl timed out after 10s")
    else:
        print("  Not installed (subscription server running in HTTP mode)")

    pub_path = data_dir / "public_inbound.json"
    if pub_path.is_file():
        pub = json.loads(pub_path.read_text(encoding="utf-8"))
        scheme = "https" if is_sub_https_active(data_dir) else "http"
        print("=== Subscription URL ===")
        print(
            f"  Public: {scheme}://{format_url_host(pub['domain'])}:{pub['sub_port']}/sub/{pub['sub_token']}"
        )
        auth_path = data_dir / "auth.json"
        if auth_path.is_file():
            users = json.loads(auth_path.read_text(encoding="utf-8")).get("users", [])
            names = ", ".join(u["username"] for u in users)
            print(f"  LAN mixed auth users: {names} (see {auth_path})")
    return 0


def _parse_port_fast(val: Any) -> int | None:
    if isinstance(val, (bool, float)):
        return None
    try:
        port = int(val)
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def cmd_healthcheck(args: argparse.Namespace) -> int:
    data_dir = get_data_dir(args.data_dir)
    settings_path = data_dir / "settings.json"
    admin_enabled = get_admin_enabled()
    admin_port = get_admin_port()

    # In Setup Mode (settings.json or config.json missing), healthy if supervisor & admin UI are up.
    if _is_setup_mode(data_dir):
        if not admin_enabled or _read_supervisor_pid() is None:
            return 1
        a_scheme = "https" if _is_https_toggle_active(data_dir, "admin_https") else "http"
        code = _http_status(
            f"{a_scheme}://127.0.0.1:{admin_port}/api/me",
            insecure=(a_scheme == "https"),
            timeout=3.0,
        )
        return 0 if code == 200 else 1

    try:
        raw_settings = json.loads(settings_path.read_text(encoding="utf-8"))
        if not isinstance(raw_settings, dict):
            return 1
        auto_port = _parse_port_fast(raw_settings.get("lan_auto_port"))
        vless_enabled = bool(raw_settings.get("public_vless_enabled", True))
        vless_port = _parse_port_fast(raw_settings.get("public_vless_port"))
        sub_enabled = bool(raw_settings.get("sub_server_enabled", True))
        sub_port = _parse_port_fast(raw_settings.get("sub_port"))
        if auto_port is None:
            return 1
        if vless_enabled and vless_port is None:
            return 1
        if sub_enabled and sub_port is None:
            return 1
    except Exception:
        return 1

    if not _tcp_open("127.0.0.1", auto_port, timeout=2.0):
        return 1
    if vless_enabled and vless_port is not None and not _tcp_open("127.0.0.1", vless_port, timeout=2.0):
        return 1

    if sub_enabled and sub_port is not None:
        scheme = "https" if _is_https_toggle_active(data_dir, "sub_https") else "http"
        code = _http_status(f"{scheme}://127.0.0.1:{sub_port}/", insecure=True, timeout=3.0)
        if code != 404:
            return 1

    if admin_enabled:
        a_scheme = "https" if _is_https_toggle_active(data_dir, "admin_https") else "http"
        a_code = _http_status(
            f"{a_scheme}://127.0.0.1:{admin_port}/api/me",
            insecure=(a_scheme == "https"),
            timeout=3.0,
        )
        if a_code != 200:
            return 1

    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    from app.settings import get_sing_box_bin

    data_dir = get_data_dir(args.data_dir)
    sing_box_bin = get_sing_box_bin()
    checks = run_doctor_checks(data_dir, sing_box_bin)
    failures = 0
    for item in checks:
        print(f"=== [{item['step']}/{len(checks)}] {item['name']} ===")
        prefix = item["status"].upper()
        stream = sys.stderr if item["status"] == "fail" else sys.stdout
        print(f"{prefix}: {item['detail']}", file=stream)
        if item["status"] == "fail":
            failures += 1

    if failures:
        print(f"DOCTOR FAILED ({failures} check(s) failed)", file=sys.stderr)
        return 1
    print("DOCTOR PASSED: all checks healthy")
    return 0


def cmd_unlock_admin(args: argparse.Namespace) -> int:
    from app.admin_auth import clear_admin_lockout

    data_dir = get_data_dir(args.data_dir)
    removed = clear_admin_lockout(data_dir)
    if removed:
        print(f"Cleared admin login lockout state in {data_dir}")
    else:
        print(f"No active admin login lockout file in {data_dir}")
    return 0


def cmd_reset_2fa(args: argparse.Namespace) -> int:
    from app.totp import reset_totp

    data_dir = get_data_dir(args.data_dir)
    removed = reset_totp(data_dir)
    if removed:
        print(f"Disabled and cleared TOTP 2FA state in {data_dir}")
    else:
        print(f"No active TOTP 2FA state file in {data_dir}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="relay-cli", description="Manage the relay-box container.")
    parser.add_argument("--data-dir", type=Path, default=None, help="Override runtime data directory")
    sub = parser.add_subparsers(dest="command", required=True)

    p_sync = sub.add_parser("sync", help="Fetch subscriptions, validate config, and reload sing-box")
    p_sync.add_argument("--no-reload", action="store_true", help="Do not signal supervisor to restart sing-box")
    p_sync.add_argument("--force-reload", action="store_true", help="Restart sing-box even if config unchanged")
    p_sync.set_defaults(func=cmd_sync)

    p_status = sub.add_parser("status", help="Show supervisor, ports, active upstreams, and cert status")
    p_status.set_defaults(func=cmd_status)

    p_doctor = sub.add_parser("doctor", help="Run 7-step end-to-end health check")
    p_doctor.set_defaults(func=cmd_doctor)

    p_hc = sub.add_parser("healthcheck", help="Fast Docker HEALTHCHECK command")
    p_hc.set_defaults(func=cmd_healthcheck)

    p_unlock = sub.add_parser("unlock-admin", help="Clear persisted Web Admin login lockout state")
    p_unlock.set_defaults(func=cmd_unlock_admin)

    p_reset2fa = sub.add_parser("reset-2fa", help="Emergency disable/reset Web Admin TOTP 2FA")
    p_reset2fa.set_defaults(func=cmd_reset_2fa)

    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
