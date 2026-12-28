"""Bearer-protected Prometheus text exposition renderer for relay-box."""

from __future__ import annotations

import hmac
import json
import secrets
from pathlib import Path
from typing import Any

from app import __version__
from app.acme_manager import parse_cert_info
from app.builder import write_secure_file
from app.health_guard import load_failover_state
from app.quota_store import get_all_sub_usage, get_recent_samples
from app.settings import get_state_file

METRICS_TOKEN_FILENAME = "metrics_token.json"


def _esc_label(value: Any) -> str:
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace('"', '\\"')
    )


def _fmt_labels(labels: dict[str, Any]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{_esc_label(v)}"' for k, v in labels.items())
    return "{" + inner + "}"


def load_or_create_metrics_token(data_dir: Path) -> str:
    path = data_dir / METRICS_TOKEN_FILENAME
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            tok = str(raw.get("token") or "").strip() if isinstance(raw, dict) else ""
            if len(tok) >= 24:
                return tok
        except (OSError, json.JSONDecodeError):
            pass
    return rotate_metrics_token(data_dir)


def rotate_metrics_token(data_dir: Path) -> str:
    tok = secrets.token_urlsafe(32)
    write_secure_file(data_dir / METRICS_TOKEN_FILENAME, json.dumps({"token": tok}, indent=2) + "\n")
    return tok


def verify_metrics_token(data_dir: Path, auth_header: str) -> bool:
    raw = str(auth_header or "").strip()
    if not raw.lower().startswith("bearer "):
        return False
    provided = raw[7:].strip()
    if not provided:
        return False
    expected = load_or_create_metrics_token(data_dir)
    return hmac.compare_digest(provided, expected)


def render_prometheus_metrics(
    data_dir: Path,
    *,
    clash_state: dict[str, Any] | None = None,
    sub_online_ips: dict[str, dict[str, Any]] | None = None,
) -> str:
    """Render Prometheus 0.0.4 plain-text metrics."""
    lines: list[str] = []

    def _emit_header(name: str, mtype: str, help_text: str) -> None:
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {mtype}")

    def _emit_sample(name: str, value: float, labels: dict[str, Any] | None = None) -> None:
        lines.append(f"{name}{_fmt_labels(labels or {})} {value}")

    _emit_header("relay_box_info", "gauge", "Static relay-box build information.")
    _emit_sample("relay_box_info", 1, {"version": __version__})

    _emit_header("relay_box_up", "gauge", "Whether relay-box admin endpoint is serving.")
    _emit_sample("relay_box_up", 1)

    state_file = get_state_file()
    last_sync_ok = 0
    if state_file.is_file():
        try:
            rt = json.loads(state_file.read_text(encoding="utf-8"))
            last_sync_ok = 1 if rt.get("last_sync_ok") else 0
        except (OSError, json.JSONDecodeError):
            pass
    _emit_header("relay_box_last_sync_ok", "gauge", "Whether the last subscription sync succeeded.")
    _emit_sample("relay_box_last_sync_ok", last_sync_ok)

    active_conns = 0
    up_bps = 0
    down_bps = 0
    if clash_state:
        active_conns = int(clash_state.get("active_conns") or 0)
        up_bps = int(clash_state.get("up_bps") or 0)
        down_bps = int(clash_state.get("down_bps") or 0)
    else:
        recent = get_recent_samples(data_dir, limit=1)
        if recent:
            active_conns = int(recent[0].get("active_conns") or 0)
            up_bps = int(recent[0].get("up_bps") or 0)
            down_bps = int(recent[0].get("down_bps") or 0)

    _emit_header("relay_box_active_connections", "gauge", "Number of active proxied connections.")
    _emit_sample("relay_box_active_connections", active_conns)
    _emit_header("relay_box_traffic_up_bps", "gauge", "Current upstream bytes per second.")
    _emit_sample("relay_box_traffic_up_bps", up_bps)
    _emit_header("relay_box_traffic_down_bps", "gauge", "Current downstream bytes per second.")
    _emit_sample("relay_box_traffic_down_bps", down_bps)

    fo_state = load_failover_state(data_dir)
    raw_groups = fo_state.get("groups")
    groups: dict[str, Any] = raw_groups if isinstance(raw_groups, dict) else {}
    _emit_header("relay_box_region_delay_ms", "gauge", "Latest probed latency in ms per region selector.")
    _emit_header(
        "relay_box_region_failover_consecutive_failures",
        "gauge",
        "Consecutive health probe failures per region selector.",
    )
    for gname, ginfo in sorted(groups.items()):
        if not isinstance(ginfo, dict):
            continue
        rtag = str(ginfo.get("region") or gname)
        labels = {"region": rtag, "group": str(gname)}
        delay = ginfo.get("last_delay_ms")
        if isinstance(delay, (int, float)) and delay > 0:
            _emit_sample("relay_box_region_delay_ms", int(delay), labels)
        _emit_sample(
            "relay_box_region_failover_consecutive_failures",
            int(ginfo.get("consecutive_failures") or 0),
            labels,
        )

    usage_map = get_all_sub_usage(data_dir)
    pub_path = data_dir / "public_inbound.json"
    sub_limits: dict[str, int] = {}
    if pub_path.is_file():
        try:
            pub = json.loads(pub_path.read_text(encoding="utf-8"))
            for sub in pub.get("subscriptions") or []:
                if isinstance(sub, dict) and sub.get("id"):
                    lim_gb = float(sub.get("traffic_limit_gb") or 0.0)
                    sub_limits[str(sub["id"])] = int(lim_gb * 1024 * 1024 * 1024) if lim_gb > 0 else 0
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass
    all_sub_ids = sorted(set(usage_map.keys()) | set(sub_limits.keys()))
    _emit_header("relay_box_subscription_used_bytes", "gauge", "Monthly subscription traffic used in bytes.")
    _emit_header("relay_box_subscription_limit_bytes", "gauge", "Monthly subscription traffic limit in bytes (0=unlimited).")
    _emit_header("relay_box_subscription_online_ips", "gauge", "Current unique online source IPs per subscription.")
    for sid in all_sub_ids:
        u = usage_map.get(sid) or {}
        used = int(u.get("upload_bytes") or 0) + int(u.get("download_bytes") or 0)
        _emit_sample("relay_box_subscription_used_bytes", used, {"sub_id": sid})
        _emit_sample("relay_box_subscription_limit_bytes", int(sub_limits.get(sid, 0)), {"sub_id": sid})
        online_count = int((sub_online_ips or {}).get(sid, {}).get("online_ip_count") or 0)
        _emit_sample("relay_box_subscription_online_ips", online_count, {"sub_id": sid})

    cert = parse_cert_info(data_dir)
    if cert.get("installed") and isinstance(cert.get("days_left"), int):
        _emit_header("relay_box_tls_cert_days_remaining", "gauge", "Days until installed TLS certificate expires.")
        _emit_sample("relay_box_tls_cert_days_remaining", int(cert["days_left"]))

    return "\n".join(lines) + "\n"
