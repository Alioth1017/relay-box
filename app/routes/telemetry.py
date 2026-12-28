"""Telemetry, failover, Clash selector/delay, live connections, and Prometheus metrics routes."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from app.audit_log import record_audit_event
from app.builder import SUB_ID_RE, load_or_create_clash_api_secret
from app.clash_client import close_connection as clash_close_connection
from app.clash_client import extract_region_selectors, summarize_subscription_ips
from app.clash_client import summarize_connections as clash_summarize_connections
from app.federation import BearerFailureRateLimiter
from app.health_guard import load_failover_state
from app.prometheus_metrics import (
    load_or_create_metrics_token,
    render_prometheus_metrics,
    rotate_metrics_token,
    verify_metrics_token,
)
from app.quota_store import (
    get_all_sub_usage,
    get_recent_samples,
    get_sub_daily_usage,
)
from app.settings import load_settings

from ._base import _RouteMixinBase


class TelemetryRoutesMixin(_RouteMixinBase):
    """Telemetry, failover, Clash selector/delay, live connections, and Prometheus metrics routes."""

    def _get_clash_api_conn(self) -> tuple[int, str, list[str]]:
        settings_path = self.state.data_dir / "settings.json"
        if not settings_path.is_file():
            return (0, "", [])
        s = load_settings(settings_path)
        c_port = int(s.get("clash_api_port", 0) or 0)
        tags = [str(r["tag"]) for r in s["regions"] if r.get("enabled", True)]
        if c_port <= 0:
            return (0, "", tags)
        secret = load_or_create_clash_api_secret(self.state.data_dir)
        return (c_port, secret, tags)

    def _build_failover_summary(self) -> dict[str, Any]:
        enabled = False
        interval_s = 60
        threshold = 3
        timeout_ms = 5000
        settings_path = self.state.data_dir / "settings.json"
        if settings_path.is_file():
            try:
                s = load_settings(settings_path)
                enabled = bool(s.get("failover_enabled", False))
                interval_s = int(s.get("failover_interval_seconds", 60))
                threshold = int(s.get("failover_threshold", 3))
                timeout_ms = int(s.get("failover_timeout_ms", 5000))
            except Exception:
                pass
        return {
            "enabled": enabled,
            "interval_seconds": interval_s,
            "threshold": threshold,
            "timeout_ms": timeout_ms,
            "state": load_failover_state(self.state.data_dir),
        }

    def _augment_online_ips(self, raw_map: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
        import json as _json

        limits: dict[str, int] = {}
        pub_path = self.state.data_dir / "public_inbound.json"
        if pub_path.is_file():
            try:
                pub = _json.loads(pub_path.read_text(encoding="utf-8"))
                for sub in pub.get("subscriptions") or []:
                    if isinstance(sub, dict) and sub.get("id"):
                        limits[str(sub["id"])] = int(sub.get("max_online_ips") or 0)
            except (OSError, ValueError, TypeError):
                pass
        out: dict[str, dict[str, Any]] = {}
        for sid, info in raw_map.items():
            max_ips = limits.get(sid, 0)
            cnt = int(info.get("online_ip_count") or 0)
            out[sid] = {
                "online_ips": list(info.get("online_ips") or []),
                "online_ip_count": cnt,
                "active_conns": int(info.get("active_conns") or 0),
                "max_online_ips": max_ips,
                "exceeded": bool(max_ips > 0 and cnt > max_ips),
            }
        return out

    def _handle_get_telemetry(self) -> None:
        sub_usage = get_all_sub_usage(self.state.data_dir)
        failover_summary = self._build_failover_summary()
        try:
            c_port, c_secret, tags = self._get_clash_api_conn()
        except Exception:
            c_port, c_secret, tags = (0, "", [])
        if c_port <= 0 or self.state.is_setup_mode():
            self._send_json(
                200,
                {
                    "available": False,
                    "clash_api_port": c_port,
                    "up_bps": 0,
                    "down_bps": 0,
                    "active_conns": 0,
                    "history": get_recent_samples(self.state.data_dir, limit=30),
                    "regions": {},
                    "sub_usage": sub_usage,
                    "sub_online_ips": {},
                    "failover": failover_summary,
                },
            )
            return
        try:
            conns_payload = self._srv().clash_get_connections(c_port, c_secret)
            proxies_payload = self._srv().clash_get_proxies(c_port, c_secret)
            snap = self.state.collector.compute_live_rates(conns_payload)
            regions_info = extract_region_selectors(proxies_payload, tags)
            sub_usage = get_all_sub_usage(self.state.data_dir)
            sub_online_ips = self._augment_online_ips(summarize_subscription_ips(conns_payload))
            self._send_json(
                200,
                {
                    "available": True,
                    "clash_api_port": c_port,
                    "up_bps": snap["up_bps"],
                    "down_bps": snap["down_bps"],
                    "active_conns": snap["active_conns"],
                    "total_up": snap["total_up"],
                    "total_down": snap["total_down"],
                    "history": get_recent_samples(self.state.data_dir, limit=30),
                    "regions": regions_info,
                    "sub_usage": sub_usage,
                    "sub_online_ips": sub_online_ips,
                    "failover": failover_summary,
                },
            )
        except Exception:
            self._send_json(
                200,
                {
                    "available": False,
                    "clash_api_port": c_port,
                    "up_bps": 0,
                    "down_bps": 0,
                    "active_conns": 0,
                    "history": get_recent_samples(self.state.data_dir, limit=30),
                    "regions": {},
                    "sub_usage": sub_usage,
                    "sub_online_ips": {},
                    "failover": failover_summary,
                },
            )

    def _handle_get_telemetry_daily(self, qs: dict[str, list[str]]) -> None:
        sub_id = str((qs.get("sub_id") or [""])[0]).strip()
        if sub_id and sub_id != "default" and not SUB_ID_RE.match(sub_id):
            raise ValueError(
                self._msg(
                    f"无效的订阅标识: {sub_id}",
                    f"Invalid subscription id: {sub_id}",
                )
            )
        try:
            days = int((qs.get("days") or ["30"])[0])
        except ValueError:
            days = 30
        days = max(1, min(90, days))
        series = get_sub_daily_usage(self.state.data_dir, sub_id=sub_id or None, days=days)
        subscriptions: list[dict[str, str]] = [
            {"id": "default", "name": self._msg("默认全量订阅", "Default (All Regions)")}
        ]
        pub_path = self.state.data_dir / "public_inbound.json"
        if pub_path.is_file():
            try:
                pub = json.loads(pub_path.read_text(encoding="utf-8"))
                for sub in pub.get("subscriptions") or []:
                    if isinstance(sub, dict) and sub.get("id"):
                        sid = str(sub["id"])
                        subscriptions.append(
                            {"id": sid, "name": str(sub.get("name") or sid)}
                        )
            except (OSError, ValueError, TypeError):
                pass
        self._send_json(
            200,
            {
                "sub_id": sub_id,
                "days": days,
                "series": series,
                "subscriptions": subscriptions,
            },
        )

    def _handle_failover_check(self) -> None:
        self._drain_optional_body()
        if self.state.is_setup_mode():
            raise ValueError(
                self._msg(
                    "尚未完成初始化配置，无法执行健康巡检",
                    "Setup not complete yet; unable to run failover check",
                )
            )
        settings_path = self.state.data_dir / "settings.json"
        settings = load_settings(settings_path)
        c_port, c_secret, _ = self._get_clash_api_conn()
        if c_port <= 0:
            raise ValueError(
                self._msg(
                    "内部 clash_api 已禁用（clash_api_port=0）",
                    "Internal clash_api is disabled (clash_api_port=0)",
                )
            )
        if not settings.get("failover_enabled"):
            raise ValueError(
                self._msg(
                    "请先在「全局与认证」中启用自动故障转移",
                    "Enable Auto-Failover in Global & Auth settings first",
                )
            )
        fo_state = self.state.health_guard.check_once(self.state.data_dir, settings, c_secret)
        self._send_json(
            200,
            {
                "ok": True,
                "state": fo_state,
            },
        )

    def _handle_proxies_delay(self) -> None:
        body = self._read_json_body()
        c_port, c_secret, tags = self._get_clash_api_conn()
        if c_port <= 0:
            raise ValueError(
                self._msg(
                    "内部 clash_api 已禁用（clash_api_port=0）",
                    "Internal clash_api is disabled (clash_api_port=0)",
                )
            )
        req_tag = str(body.get("tag") or "").strip().lower()
        req_candidate = str(body.get("candidate") or "").strip()
        if req_candidate:
            if req_tag and req_tag not in tags:
                raise ValueError(
                    self._msg(f"未知或未启用的地区: {req_tag}", f"Unknown or disabled region: {req_tag}")
                )
            if any(
                ch.isspace() or ch in {"/", "\\", "?"} or ord(ch) < 32 or ord(ch) == 127
                for ch in req_candidate
            ):
                raise ValueError(
                    self._msg(f"无效的候选节点标识: {req_candidate}", f"Invalid candidate: {req_candidate}")
                )
            scoped_tags = [req_tag] if req_tag else tags
            allowed_candidates: set[str] = set()
            proxies_payload = self._srv().clash_get_proxies(c_port, c_secret)
            selectors = extract_region_selectors(proxies_payload, scoped_tags)
            for rtag in scoped_tags:
                allowed_candidates.add(rtag)
                rinfo = selectors.get(rtag)
                if isinstance(rinfo, dict):
                    sel_group = str(rinfo.get("selector_group") or "").strip()
                    if sel_group:
                        allowed_candidates.add(sel_group)
                    for cand in rinfo.get("all") or []:
                        if isinstance(cand, str) and cand.strip():
                            allowed_candidates.add(cand.strip())
            if req_candidate not in allowed_candidates:
                raise ValueError(
                    self._msg(
                        f"未知或未启用的候选节点: {req_candidate}",
                        f"Unknown or disabled candidate: {req_candidate}",
                    )
                )
            delay = self._srv().clash_measure_delay(c_port, c_secret, req_candidate)
            self._send_json(
                200,
                {
                    "ok": True,
                    "candidate": req_candidate,
                    "delay_ms": delay,
                    "delays": {req_candidate: delay},
                },
            )
            return
        targets = [req_tag] if req_tag else tags
        for t in targets:
            if t not in tags:
                raise ValueError(
                    self._msg(f"未知或未启用的地区: {t}", f"Unknown or disabled region: {t}")
                )
        delays: dict[str, int | None] = {}
        with ThreadPoolExecutor(max_workers=max(1, min(4, len(targets)))) as pool:
            futs = {t: pool.submit(self._srv().clash_measure_delay, c_port, c_secret, t) for t in targets}
            for t, fut in futs.items():
                delays[t] = fut.result()
        self._send_json(200, {"ok": True, "delays": delays})

    def _handle_proxies_select(self) -> None:
        body = self._read_json_body()
        group = str(body.get("group") or "").strip().lower()
        candidate = str(body.get("candidate") or "").strip()
        c_port, c_secret, tags = self._get_clash_api_conn()
        if c_port <= 0:
            raise ValueError(
                self._msg(
                    "内部 clash_api 已禁用（clash_api_port=0）",
                    "Internal clash_api is disabled (clash_api_port=0)",
                )
            )
        allowed_groups = set(tags) | {f"{t}-hop" for t in tags}
        if group not in allowed_groups:
            raise ValueError(
                self._msg(f"未知或未启用的地区组: {group}", f"Unknown or disabled region group: {group}")
            )
        self._srv().clash_select_proxy(c_port, c_secret, group, candidate)
        self._send_json(200, {"ok": True, "group": group, "candidate": candidate})

    def _handle_get_connections(self, qs: dict[str, list[str]]) -> None:
        query = str((qs.get("q") or [""])[0]).strip().lower()
        sub_filter = str((qs.get("sub_id") or [""])[0]).strip()
        try:
            c_port, c_secret, _ = self._get_clash_api_conn()
        except Exception:
            c_port, c_secret = (0, "")
        if c_port <= 0 or self.state.is_setup_mode():
            self._send_json(200, {"available": False, "connections": []})
            return
        try:
            raw_conns = self._srv().clash_get_connections(c_port, c_secret)
            rows = clash_summarize_connections(raw_conns, limit=200)
            if sub_filter:
                rows = [r for r in rows if r["sub_id"] == sub_filter]
            if query:
                rows = [
                    r
                    for r in rows
                    if query in r["host"].lower()
                    or query in r["sub_id"].lower()
                    or query in str(r.get("source_ip") or "").lower()
                    or query in " ".join(r["chains"]).lower()
                ]
            self._send_json(200, {"available": True, "connections": rows})
        except Exception:
            self._send_json(200, {"available": False, "connections": []})

    def _handle_close_connection(self, conn_id: str) -> None:
        c_port, c_secret, _ = self._get_clash_api_conn()
        if c_port <= 0:
            raise ValueError(
                self._msg(
                    "内部 clash_api 已禁用（clash_api_port=0）",
                    "Internal clash_api is disabled (clash_api_port=0)",
                )
            )
        clash_close_connection(c_port, c_secret, conn_id)
        record_audit_event(self.state.data_dir, "connection_close", self._audit_actor(), f"closed {conn_id}")
        self._send_json(200, {"ok": True, "id": conn_id})

    def _is_metrics_enabled(self) -> bool:
        sp = self.state.data_dir / "settings.json"
        if not sp.is_file():
            return False
        try:
            return bool(load_settings(sp).get("metrics_enabled", False))
        except Exception:
            return False

    def _handle_prometheus_metrics(self) -> None:
        if not self._is_metrics_enabled():
            self._send_json(404, {"error": "Metrics endpoint disabled"}, compress=False)
            return
        limiter = getattr(self.state, "metrics_rate_limiter", None)
        if limiter is None:
            limiter = BearerFailureRateLimiter()
            self.state.metrics_rate_limiter = limiter
        client_ip_fn = getattr(self, "_effective_client_ip", None)
        client_ip = client_ip_fn() if callable(client_ip_fn) else self.client_address[0]
        blocked, retry_after = limiter.check(client_ip)
        if blocked:
            self._send_json(
                429,
                {"error": "Too many invalid bearer token attempts"},
                extra_headers=[("Retry-After", str(retry_after))],
                compress=False,
            )
            return
        auth_hdr = self.headers.get("Authorization", "")
        if not verify_metrics_token(self.state.data_dir, auth_hdr):
            now_blocked, retry_after = limiter.record_failure(client_ip)
            if now_blocked:
                self._send_json(
                    429,
                    {"error": "Too many invalid bearer token attempts"},
                    extra_headers=[("Retry-After", str(retry_after))],
                    compress=False,
                )
            else:
                self._send_json(
                    401,
                    {"error": "Unauthorized"},
                    extra_headers=[("WWW-Authenticate", "Bearer")],
                    compress=False,
                )
            return
        limiter.reset(client_ip)
        clash_state = None
        sub_online_ips = None
        try:
            c_port, c_secret, _ = self._get_clash_api_conn()
            if c_port > 0:
                snap = self._srv().clash_get_connections(c_port, c_secret)
                clash_state = self.state.collector.compute_live_rates(snap)
                sub_online_ips = summarize_subscription_ips(snap)
        except Exception:
            pass
        text = render_prometheus_metrics(
            self.state.data_dir,
            clash_state=clash_state,
            sub_online_ips=sub_online_ips,
        ).encode("utf-8")
        self.send_response(200)
        self._security_headers()
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(text)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(text)

    def _handle_get_metrics_config(self) -> None:
        self._send_json(
            200,
            {
                "enabled": self._is_metrics_enabled(),
                "token": load_or_create_metrics_token(self.state.data_dir),
            },
            compress=False,
        )

    def _handle_rotate_metrics_token(self) -> None:
        self._drain_optional_body()
        tok = rotate_metrics_token(self.state.data_dir)
        record_audit_event(self.state.data_dir, "metrics_token_rotate", self._audit_actor(), "Rotated /metrics bearer token")
        self._send_json(200, {"ok": True, "token": tok}, compress=False)
