"""Federation management routes for the relay-box embedded Web Admin server."""

from __future__ import annotations

import json
from typing import Any

from app.acme_manager import is_sub_https_active
from app.audit_log import record_audit_event
from app.federation import (
    build_federation_export_urls,
    get_federation_sync_status,
    is_allow_private_enabled,
    load_federation_config,
    load_federation_state,
    mask_federation_config,
    rotate_fed_token,
    save_federation_config,
    start_federation_sync_async,
    test_federation_peer,
)
from app.settings import format_url_host

from ._base import _RouteMixinBase


class FederationRoutesMixin(_RouteMixinBase):
    """Admin API routes for multi-node federation configuration, sync, test, and token rotation."""

    def _federation_base_host(self) -> tuple[str, str]:
        data_dir = self.state.data_dir
        scheme = "https" if is_sub_https_active(data_dir) else "http"
        pub_path = data_dir / "public_inbound.json"
        if not pub_path.is_file():
            return scheme, ""
        try:
            pub = json.loads(pub_path.read_text(encoding="utf-8"))
            domain = str(pub.get("domain") or "").strip()
            sub_port = int(pub.get("sub_port") or 0)
            if not domain or not (1 <= sub_port <= 65535):
                return scheme, ""
            return scheme, f"{format_url_host(domain)}:{sub_port}"
        except (OSError, ValueError, TypeError):
            return scheme, ""

    def _build_federation_response(
        self,
        cfg: dict[str, Any] | None = None,
        state: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        data_dir = self.state.data_dir
        eff_cfg = cfg if cfg is not None else load_federation_config(data_dir)
        eff_state = state if state is not None else load_federation_state(data_dir)
        sync_status = get_federation_sync_status(data_dir)
        scheme, base_host = self._federation_base_host()
        export_info = build_federation_export_urls(
            data_dir,
            eff_cfg,
            scheme=scheme,
            base_host=base_host,
        )
        statuses: dict[str, dict[str, Any]] = {}
        raw_peers = eff_state.get("peers")
        if isinstance(raw_peers, dict):
            last_sync_at = eff_state.get("last_sync_at")
            for pid, pinfo in raw_peers.items():
                if not isinstance(pinfo, dict):
                    continue
                raw_ps = pinfo.get("peer_status")
                ps: dict[str, Any] = raw_ps if isinstance(raw_ps, dict) else {}
                statuses[str(pid)] = {
                    "ok": bool(pinfo.get("ok", False)),
                    "online": bool(ps.get("up", False)) if ps else bool(pinfo.get("ok", False)),
                    "version": str(ps.get("version") or ""),
                    "node_count": int(pinfo.get("node_count") or 0),
                    "active_conns": int(ps.get("active_conns") or 0),
                    "up_bps": int(ps.get("up_bps") or 0),
                    "down_bps": int(ps.get("down_bps") or 0),
                    "cert_days_left": ps.get("cert_days_left"),
                    "failover_degraded": bool(ps.get("failover_degraded", False)),
                    "cached": bool(pinfo.get("used_cache", False)),
                    "last_sync_at": pinfo.get("fetched_at") or last_sync_at,
                    "error": str(pinfo.get("error") or pinfo.get("status_error") or ""),
                    "status_format": str(pinfo.get("status_format") or ""),
                }
        return {
            **mask_federation_config(eff_cfg),
            "allow_private": is_allow_private_enabled(),
            "sync_running": bool(sync_status["sync_running"]),
            "sync_status": sync_status,
            "truncated": bool(eff_state.get("truncated", False)),
            "state": eff_state,
            "statuses": statuses,
            "merged_node_count": int(eff_state.get("total_nodes") or 0),
            "urls": export_info["urls"],
            "deep_links": export_info["deep_links"],
            "qr_svgs": export_info["qr_svgs"],
            "portal_url": export_info["portal_url"],
        }

    def _handle_get_federation(self) -> None:
        self._send_json(200, self._build_federation_response())

    def _handle_put_federation(self) -> None:
        body = self._read_json_body()
        with self.state.mutation_lock:
            cfg = save_federation_config(self.state.data_dir, body)
        sync_started = False
        if cfg.get("enabled", False):
            launch = start_federation_sync_async(self.state.data_dir, allow_empty=True)
            sync_started = bool(launch.get("started", False))
        record_audit_event(
            self.state.data_dir,
            "federation_update",
            self._audit_actor(),
            f"enabled={cfg['enabled']}, peers={len(cfg['peers'])}, expose_status={cfg['expose_status']}",
        )
        resp = self._build_federation_response(cfg)
        self._send_json(
            200,
            {
                **resp,
                "ok": True,
                "sync_started": sync_started,
                "sync_running": bool(resp.get("sync_running", False) or sync_started),
            },
        )

    def _handle_federation_sync(self) -> None:
        self._drain_optional_body()
        data_dir = self.state.data_dir
        cfg = load_federation_config(data_dir)
        launch = start_federation_sync_async(data_dir, allow_empty=True)
        record_audit_event(
            data_dir,
            "federation_sync",
            self._audit_actor(),
            f"started={launch['started']}, sync_running={launch['sync_running']}",
        )
        resp = self._build_federation_response(cfg)
        self._send_json(
            202,
            {
                **resp,
                "ok": True,
                "started": bool(launch["started"]),
                "sync_running": bool(launch["sync_running"]),
            },
        )

    def _handle_federation_test(self) -> None:
        body = self._read_json_body()
        sub_url = str(body.get("sub_url") or "").strip()
        if not sub_url:
            raise ValueError(
                self._msg("sub_url 不能为空", "sub_url is required")
            )
        status_url = str(body.get("status_url") or "").strip()
        metrics_token = str(body.get("metrics_token") or "").strip()
        prefix = str(body.get("prefix") or "").strip()
        peer_id = str(body.get("peer_id") or "").strip()
        res = test_federation_peer(
            self.state.data_dir,
            sub_url=sub_url,
            status_url=status_url,
            metrics_token=metrics_token,
            prefix=prefix,
            peer_id=peer_id,
        )
        self._send_json(200, res)

    def _handle_federation_rotate(self) -> None:
        self._drain_optional_body()
        with self.state.mutation_lock:
            cfg = rotate_fed_token(self.state.data_dir)
        record_audit_event(
            self.state.data_dir,
            "federation_rotate",
            self._audit_actor(),
            "Rotated federation subscription token",
        )
        self._send_json(200, {"ok": True, **self._build_federation_response(cfg)})
