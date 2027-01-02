"""Status, settings, preview, sync, core reload, probe, logs, SSE, version, and audit routes."""

from __future__ import annotations

import json
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from app.acme_manager import (
    is_sub_https_active,
    load_tls_state,
    update_auto_renew_config,
)
from app.admin_auth import verify_session_claims
from app.admin_helpers import detect_sub_format as _detect_sub_format
from app.admin_helpers import probe_single_region as _probe_single_region
from app.admin_helpers import redact_config_obj as _redact_config_obj
from app.admin_helpers import tcp_open_many as _tcp_open_many
from app.audit_log import list_audit_events, record_audit_event
from app.builder import (
    CLASH_API_FILENAME,
    inspect_region_nodes,
    select_node_for_region,
    select_nodes_for_region,
    sync_once,
    write_secure_file,
)
from app.clash_client import extract_region_selectors
from app.clash_client import get_proxies as clash_get_proxies
from app.config_history import (
    diff_settings_snapshot,
    list_settings_history,
    load_settings_snapshot,
    record_settings_snapshot,
)
from app.fetcher import fetch_text, load_region_cache, save_region_cache
from app.geo_assets import (
    get_geo_assets_status,
    refresh_geo_assets_if_stale,
    seed_bundled_geo_assets,
)
from app.health_guard import load_failover_state
from app.parsers import parse_subscription
from app.rulesets import ALLOWED_RULE_SET_SOURCES, BUILTIN_RULE_SETS
from app.settings import (
    DEFAULT_EXCLUDE_REGEX,
    DEFAULT_PROTOCOLS,
    MAX_REGEX_LENGTH,
    check_tun_activation_allowed,
    check_tun_environment,
    default_settings_template,
    get_log_file,
    get_state_file,
    load_settings,
    normalize_protocol_name,
    validate_proxy_url,
    validate_settings_dict,
)
from app.version import check_latest_release

from ._base import _RouteMixinBase


class SettingsRoutesMixin(_RouteMixinBase):
    """Status, settings, preview, sync, core reload, probe, logs, SSE, version, and audit routes."""

    def _handle_status(self) -> None:
        runtime: dict[str, Any] = {}
        state_file = get_state_file()
        if state_file.is_file():
            try:
                runtime = json.loads(state_file.read_text(encoding="utf-8"))
            except Exception:
                runtime = {}

        sup_pid = self._srv()._read_supervisor_pid()
        setup_mode = self.state.is_setup_mode() or bool(runtime.get("setup_mode"))
        cert_info = self._srv()._parse_cert_info(self.state.data_dir)
        tls_state = load_tls_state(self.state.data_dir)
        cert_warning = ""
        if cert_info.get("installed") and cert_info.get("error"):
            cert_warning = "error"
        elif (
            cert_info.get("installed")
            and cert_info.get("days_left") is not None
            and int(cert_info["days_left"]) <= 7
        ):
            cert_warning = "expiring"
        elif tls_state["last_job"].get("state") == "failed":
            cert_warning = "job_failed"

        ports: list[dict[str, Any]] = []
        upstreams: list[dict[str, Any]] = []
        region_count = 0
        enabled_region_count = 0
        sync_interval_minutes = 60

        loaded_settings: dict[str, Any] | None = None
        settings_path = self.state.data_dir / "settings.json"
        if settings_path.is_file():
            try:
                loaded_settings = load_settings(settings_path)
                all_regions = loaded_settings["regions"]
                active_regions = [r for r in all_regions if r.get("enabled", True)]
                region_count = len(all_regions)
                enabled_region_count = len(active_regions)
                sync_interval_minutes = int(loaded_settings.get("sync_interval_minutes", 60))
                port_defs = [("in-auto", int(loaded_settings["lan_auto_port"]), "lan")]
                for r in active_regions:
                    port_defs.append((str(r["inbound_tag"]), int(r["lan_port"]), "lan"))
                if loaded_settings.get("public_vless_enabled", True):
                    port_defs.append(("in-vless-public", int(loaded_settings["public_vless_port"]), "public"))
                if loaded_settings.get("sub_server_enabled", True):
                    port_defs.append(("sub_server", int(loaded_settings["sub_port"]), "subscription"))
                open_map = _tcp_open_many(
                    "127.0.0.1",
                    [p for _, p, _ in port_defs],
                    timeout=0.35,
                )
                for label, port, kind in port_defs:
                    ports.append(
                        {
                            "label": label,
                            "port": port,
                            "kind": kind,
                            "open": open_map.get(port, False),
                        }
                    )
                if loaded_settings.get("public_hy2_enabled"):
                    ports.append(
                        {
                            "label": "in-hy2-public (UDP)",
                            "port": int(loaded_settings["public_hy2_port"]),
                            "kind": "public",
                            "open": bool(runtime.get("sing_box_pid")),
                        }
                    )
                if loaded_settings.get("public_ws_enabled"):
                    ws_port = int(loaded_settings.get("public_ws_port", 20822))
                    ws_mode = str(loaded_settings.get("public_ws_mode") or "tls")
                    ws_open_map = _tcp_open_many("127.0.0.1", [ws_port], timeout=0.35)
                    ports.append(
                        {
                            "label": f"in-vless-ws ({'TLS' if ws_mode == 'tls' else 'proxy'})",
                            "port": ws_port,
                            "kind": "public",
                            "open": ws_open_map.get(ws_port, False),
                        }
                    )
                if loaded_settings.get("public_anytls_enabled"):
                    at_port = int(loaded_settings.get("public_anytls_port", 20823))
                    at_open_map = _tcp_open_many("127.0.0.1", [at_port], timeout=0.35)
                    ports.append(
                        {
                            "label": "in-anytls-public",
                            "port": at_port,
                            "kind": "public",
                            "open": at_open_map.get(at_port, False),
                        }
                    )
                if loaded_settings.get("public_tuic_enabled"):
                    ports.append(
                        {
                            "label": "in-tuic-public (UDP)",
                            "port": int(loaded_settings.get("public_tuic_port", 20824)),
                            "kind": "public",
                            "open": bool(runtime.get("sing_box_pid")),
                        }
                    )
            except Exception:
                pass

        config_path = self.state.data_dir / "config.json"
        if config_path.is_file():
            cfg_key = (self._srv()._file_sig(config_path), self._srv()._file_sig(settings_path))
            cached_upstreams: list[dict[str, Any]] | None = None
            with self.state.cache_lock:
                if (
                    self.state.config_upstreams_cache is not None
                    and self.state.config_upstreams_cache[0] == cfg_key
                ):
                    cached_upstreams = self.state.config_upstreams_cache[1]
            if cached_upstreams is not None:
                upstreams = cached_upstreams
            else:
                try:
                    cfg = json.loads(config_path.read_text(encoding="utf-8"))
                    remark_map: dict[str, str] = {}
                    port_map: dict[str, int] = {}
                    detour_map: dict[str, str] = {}
                    if loaded_settings is not None:
                        for r in loaded_settings["regions"]:
                            r_tag = str(r["tag"])
                            remark_map[r_tag] = str(r["remark"])
                            port_map[r_tag] = int(r["lan_port"])
                            detour_map[r_tag] = str(r.get("detour_exit") or "")
                    outbounds_list = cfg.get("outbounds", [])
                    outbounds_by_tag = {
                        str(item.get("tag") or ""): item
                        for item in outbounds_list
                        if isinstance(item, dict) and item.get("tag")
                    }
                    parsed_upstreams: list[dict[str, Any]] = []
                    for ob in outbounds_list:
                        if not isinstance(ob, dict):
                            continue
                        ob_type = str(ob.get("type") or "")
                        if ob_type in {"urltest", "direct", "block"}:
                            continue
                        tag = str(ob.get("tag") or "")
                        if tag not in remark_map:
                            continue
                        proto_label = ob_type
                        server = str(ob.get("server") or "")
                        server_port = ob.get("server_port")
                        if ob_type == "selector":
                            cands = ob.get("outbounds") if isinstance(ob.get("outbounds"), list) else []
                            default_tag = str(ob.get("default") or (cands[0] if cands else ""))
                            cand_ob = outbounds_by_tag.get(default_tag)
                            if isinstance(cand_ob, dict):
                                cand_type = str(cand_ob.get("type") or "")
                                proto_label = f"{cand_type} (selector)" if cand_type else "selector"
                                server = str(cand_ob.get("server") or "")
                                server_port = cand_ob.get("server_port")
                        parsed_upstreams.append(
                            {
                                "tag": tag,
                                "remark": remark_map.get(tag, tag),
                                "lan_port": port_map.get(tag),
                                "protocol": proto_label,
                                "server": server,
                                "server_port": server_port,
                                "detour_exit": detour_map.get(tag, ""),
                            }
                        )
                    for ep in cfg.get("endpoints", []) or []:
                        if not isinstance(ep, dict):
                            continue
                        tag = str(ep.get("tag") or "")
                        if tag not in remark_map:
                            continue
                        peers = ep.get("peers") if isinstance(ep.get("peers"), list) else []
                        p0 = peers[0] if peers and isinstance(peers[0], dict) else {}
                        ep_type = str(ep.get("type") or "wireguard")
                        parsed_upstreams.append(
                            {
                                "tag": tag,
                                "remark": remark_map.get(tag, tag),
                                "lan_port": port_map.get(tag),
                                "protocol": f"{ep_type} (endpoint)",
                                "server": str(p0.get("address") or ""),
                                "server_port": p0.get("port"),
                                "detour_exit": detour_map.get(tag, ""),
                            }
                        )
                    upstreams = parsed_upstreams
                    with self.state.cache_lock:
                        self.state.config_upstreams_cache = (cfg_key, parsed_upstreams)
                except Exception:
                    pass

        tun_env = check_tun_environment()
        tun_enabled = (
            bool(loaded_settings.get("tun_enabled", False))
            if loaded_settings is not None
            else False
        )
        tun_interface_name = (
            str(loaded_settings.get("tun_interface_name") or "rb-tun0")
            if loaded_settings is not None
            else "rb-tun0"
        )
        self._send_json(
            200,
            {
                "setup_mode": setup_mode,
                "supervisor_pid": sup_pid,
                "sing_box_pid": runtime.get("sing_box_pid"),
                "sub_server_pid": runtime.get("sub_server_pid"),
                "admin_server_pid": os.getpid(),
                "last_sync_at": runtime.get("last_sync_at"),
                "last_sync_ok": runtime.get("last_sync_ok"),
                "last_sync_error": runtime.get("last_sync_error", ""),
                "sync_interval_minutes": sync_interval_minutes,
                "cache_fallback_tags": runtime.get("cache_fallback_tags", []),
                "region_count": region_count,
                "enabled_region_count": enabled_region_count,
                "ports": ports,
                "upstreams": upstreams,
                "cert": cert_info,
                "cert_warning": cert_warning,
                "sub_https": is_sub_https_active(self.state.data_dir),
                "tls_auto_renew": bool(tls_state["auto_renew"]),
                "tls_last_job_state": str(tls_state["last_job"].get("state") or "idle"),
                "tun_capable": bool(tun_env["capable"]),
                "tun_reason": str(tun_env["reason"]),
                "tun_enabled": tun_enabled,
                "tun_interface_name": tun_interface_name,
                "sub_server_enabled": (
                    bool(loaded_settings.get("sub_server_enabled", True))
                    if loaded_settings is not None
                    else True
                ),
                "desktop_client_mode": (
                    bool(loaded_settings.get("desktop_client_mode", False))
                    if loaded_settings is not None
                    else False
                ),
            },
        )

    def _handle_get_settings(self) -> None:
        settings_path = self.state.data_dir / "settings.json"
        geo_dir = self.state.data_dir / "cache" / "geo"
        if not settings_path.is_file():
            tpl = default_settings_template()
            if self._req_lang() == "en":
                tpl["lan_auto_remark"] = "relay-auto"
            self._send_json(
                200,
                {
                    "is_default": True,
                    "settings": tpl,
                    "builtin_rule_sets": list(BUILTIN_RULE_SETS),
                    "rule_set_sources": list(ALLOWED_RULE_SET_SOURCES),
                    "geo_status": get_geo_assets_status(
                        geo_dir,
                        default_source=str(tpl.get("rule_set_source") or "sagernet"),
                    ),
                },
                compress=False,
            )
            return
        settings = load_settings(settings_path)
        self._send_json(
            200,
            {
                "is_default": False,
                "settings": settings,
                "builtin_rule_sets": list(BUILTIN_RULE_SETS),
                "rule_set_sources": list(ALLOWED_RULE_SET_SOURCES),
                "geo_status": get_geo_assets_status(
                    geo_dir,
                    default_source=str(settings.get("rule_set_source") or "sagernet"),
                ),
            },
            compress=False,
        )

    def _handle_geo_refresh(self) -> None:
        content_len = int(self.headers.get("Content-Length") or 0)
        body = self._read_json_body() if content_len > 0 else {}
        settings_path = self.state.data_dir / "settings.json"
        settings = load_settings(settings_path) if settings_path.is_file() else default_settings_template()
        raw_source = body.get("source") if isinstance(body, dict) else ""
        source = str(raw_source or settings.get("rule_set_source") or "sagernet").strip().lower()
        if source not in ALLOWED_RULE_SET_SOURCES:
            raise ValueError(f"rule_set_source must be one of {ALLOWED_RULE_SET_SOURCES}, got {source!r}")

        geo_dir = self.state.data_dir / "cache" / "geo"
        seed_bundled_geo_assets(geo_dir)
        proxy_url = str(settings.get("fetch_proxy") or "").strip()
        if not proxy_url and not settings.get("lan_auth_enabled", True):
            proxy_url = f"http://127.0.0.1:{int(settings['lan_auto_port'])}"
        results = refresh_geo_assets_if_stale(
            geo_dir,
            source=source,
            proxy_url=proxy_url,
            force=True,
            timeout=15,
        )
        updated_count = sum(1 for v in results.values() if v)
        total_count = len(results)
        reloaded = self._srv()._signal_supervisor("reload_singbox") if updated_count > 0 else False
        self._send_json(
            200,
            {
                "ok": updated_count == total_count,
                "updated_count": updated_count,
                "total_count": total_count,
                "reloaded": reloaded,
                "geo_status": get_geo_assets_status(geo_dir, default_source=source),
            },
        )

    def _handle_put_settings(self) -> None:
        body = self._read_json_body()
        raw_settings = body.get("settings") if isinstance(body.get("settings"), dict) else body
        validated = validate_settings_dict(raw_settings, source_label="settings payload")

        tun_ok, tun_zh, tun_en = check_tun_activation_allowed(validated)
        if not tun_ok:
            self._send_json(400, {"error": self._msg(tun_zh, tun_en)})
            return

        with self.state.mutation_guard():
            settings_path = self.state.data_dir / "settings.json"
            pub_path = self.state.data_dir / "public_inbound.json"
            config_path = self.state.data_dir / "config.json"
            had_old = settings_path.is_file()
            had_pub = pub_path.is_file()
            had_config = config_path.is_file()
            runtime_setup = False
            state_file = get_state_file()
            if state_file.is_file():
                try:
                    runtime_setup = bool(json.loads(state_file.read_text(encoding="utf-8")).get("setup_mode"))
                except Exception:
                    runtime_setup = False

            old_bytes = settings_path.read_bytes() if had_old else None
            old_pub_bytes = pub_path.read_bytes() if had_pub else None
            old_sub_port: int | None = None
            old_sync_interval: int | None = None
            old_urls_by_tag: dict[str, str] = {}
            if had_old:
                try:
                    old_raw = json.loads(old_bytes.decode("utf-8"))  # type: ignore[union-attr]
                    old_sub_port = int(old_raw.get("sub_port"))
                    old_sync_interval = int(old_raw.get("sync_interval_minutes", 60))
                    for r in old_raw.get("regions", []):
                        if isinstance(r, dict) and r.get("tag"):
                            old_urls_by_tag[str(r["tag"]).strip().lower()] = str(r.get("sub_url") or "").strip()
                except Exception:
                    pass

            strict_tags = {
                str(r["tag"])
                for r in validated["regions"]
                if r.get("enabled", True)
                and old_urls_by_tag.get(str(r["tag"])) != str(r["sub_url"]).strip()
            }

            write_secure_file(settings_path, json.dumps(validated, indent=2, ensure_ascii=False) + "\n")
            try:
                result = sync_once(self.state.data_dir, self.state.sing_box_bin, strict_tags=strict_tags)
            except Exception as exc:
                # Roll back settings.json and public_inbound.json atomically so running relay is untouched.
                if had_old and old_bytes is not None:
                    write_secure_file(settings_path, old_bytes.decode("utf-8"))
                else:
                    settings_path.unlink(missing_ok=True)
                if had_pub and old_pub_bytes is not None:
                    write_secure_file(pub_path, old_pub_bytes.decode("utf-8"))
                else:
                    pub_path.unlink(missing_ok=True)
                self._send_json(
                    400,
                    {
                        "error": self._msg(
                            f"校验或拉取订阅失败（已回滚，原配置未受影响）: {self._srv()._redact(str(exc))}",
                            f"Validation or subscription fetch failed (rolled back; previous config unchanged): {self._srv()._redact(str(exc))}",
                        )
                    },
                )
                return

            exited_setup = (not had_old) or (not had_config) or runtime_setup
            sub_port_changed = old_sub_port is not None and old_sub_port != int(validated["sub_port"])
            sync_interval_changed = (
                old_sync_interval is not None
                and old_sync_interval != int(validated["sync_interval_minutes"])
            )
            skip_reload = bool(body.get("skip_reload", False))
            if not skip_reload:
                if exited_setup or sub_port_changed:
                    self._srv()._signal_supervisor("full_reload")
                elif result.changed or sync_interval_changed:
                    self._srv()._signal_supervisor("reload_singbox")
            elif exited_setup:
                self._srv()._signal_supervisor("full_reload")

            try:
                update_auto_renew_config(self.state.data_dir, acme_email=validated["acme_email"])
            except Exception:
                pass

            try:
                if had_old and old_bytes is not None:
                    old_parsed = json.loads(old_bytes.decode("utf-8"))
                    if isinstance(old_parsed, dict):
                        record_settings_snapshot(
                            self.state.data_dir,
                            old_parsed,
                            source="pre_change",
                            actor_ip=self._audit_actor(),
                        )
                record_settings_snapshot(
                    self.state.data_dir,
                    validated,
                    source="put_settings",
                    actor_ip=self._audit_actor(),
                )
            except Exception:
                pass

            record_audit_event(
                self.state.data_dir,
                "settings_save",
                self._audit_actor(),
                f"domain={validated['domain']} regions={len(result.regions)}",
            )

            regions_synced = [
                {
                    "tag": str(r["tag"]),
                    "lan_port": int(r["lan_port"]),
                    "protocol": result.selected_nodes[str(r["tag"])].protocol,
                    "remark": result.selected_nodes[str(r["tag"])].remark,
                    "server": str(result.selected_nodes[str(r["tag"])].outbound["server"]),
                    "server_port": int(result.selected_nodes[str(r["tag"])].outbound["server_port"]),
                    "cached": str(r["tag"]) in result.cache_fallback_tags,
                }
                for r in result.regions
            ]
            self._send_json(
                200,
                {
                    "ok": True,
                    "changed": result.changed,
                    "exited_setup_mode": exited_setup,
                    "cache_fallback_tags": result.cache_fallback_tags,
                    "regions_synced": regions_synced,
                },
            )

    def _handle_get_settings_history(self) -> None:
        self._send_json(200, {"items": list_settings_history(self.state.data_dir)})

    def _handle_get_settings_history_diff(self, rev_id: str) -> None:
        settings_path = self.state.data_dir / "settings.json"
        current: dict[str, Any] | None = None
        if settings_path.is_file():
            try:
                current = load_settings(settings_path)
            except Exception:
                current = None
        self._send_json(200, diff_settings_snapshot(self.state.data_dir, rev_id, current))

    def _handle_rollback_settings_history(self, rev_id: str) -> None:
        self._drain_optional_body()
        with self.state.mutation_guard():
            snap = load_settings_snapshot(self.state.data_dir, rev_id)
            validated = validate_settings_dict(snap["settings"], source_label=f"history/{rev_id}")
            tun_ok, tun_zh, tun_en = check_tun_activation_allowed(validated)
            if not tun_ok:
                self._send_json(400, {"error": self._msg(tun_zh, tun_en)})
                return
            settings_path = self.state.data_dir / "settings.json"
            pub_path = self.state.data_dir / "public_inbound.json"
            had_old = settings_path.is_file()
            had_pub = pub_path.is_file()
            old_bytes = settings_path.read_bytes() if had_old else None
            old_pub_bytes = pub_path.read_bytes() if had_pub else None
            old_sub_port: int | None = None
            old_parsed: dict[str, Any] | None = None
            if had_old and old_bytes is not None:
                try:
                    maybe_old = json.loads(old_bytes.decode("utf-8"))
                    if isinstance(maybe_old, dict):
                        old_parsed = maybe_old
                        raw_sub_port = maybe_old.get("sub_port")
                        if raw_sub_port is not None:
                            old_sub_port = int(raw_sub_port)
                except Exception:
                    pass

            write_secure_file(settings_path, json.dumps(validated, indent=2, ensure_ascii=False) + "\n")
            try:
                result = sync_once(self.state.data_dir, self.state.sing_box_bin)
            except Exception as exc:
                if had_old and old_bytes is not None:
                    write_secure_file(settings_path, old_bytes.decode("utf-8"))
                else:
                    settings_path.unlink(missing_ok=True)
                if had_pub and old_pub_bytes is not None:
                    write_secure_file(pub_path, old_pub_bytes.decode("utf-8"))
                else:
                    pub_path.unlink(missing_ok=True)
                self._send_json(
                    400,
                    {
                        "error": self._msg(
                            f"回滚失败（已恢复原配置）: {self._srv()._redact(str(exc))}",
                            f"Rollback failed (previous config kept): {self._srv()._redact(str(exc))}",
                        )
                    },
                )
                return

            if old_sub_port is not None and old_sub_port != int(validated["sub_port"]):
                self._srv()._signal_supervisor("full_reload")
            else:
                self._srv()._signal_supervisor("reload_singbox")

            try:
                update_auto_renew_config(self.state.data_dir, acme_email=validated["acme_email"])
            except Exception:
                pass
            try:
                if old_parsed is not None:
                    record_settings_snapshot(
                        self.state.data_dir,
                        old_parsed,
                        source="pre_rollback",
                        actor_ip=self._audit_actor(),
                    )
                record_settings_snapshot(
                    self.state.data_dir,
                    validated,
                    source="rollback",
                    actor_ip=self._audit_actor(),
                )
            except Exception:
                pass
            record_audit_event(
                self.state.data_dir,
                "settings_rollback",
                self._audit_actor(),
                f"Rolled back settings to {rev_id}",
            )
            self._send_json(
                200,
                {
                    "ok": True,
                    "rolled_back_to": rev_id,
                    "regions_count": len(result.regions),
                },
            )

    def _handle_get_region_nodes(self, region_tag: str, qs: dict[str, list[str]]) -> None:
        settings_path = self.state.data_dir / "settings.json"
        if not settings_path.is_file():
            raise FileNotFoundError(self._msg("尚未创建配置文件", "settings.json not found"))
        settings = load_settings(settings_path)
        tag = str(region_tag or "").strip().lower()
        region = next((r for r in settings["regions"] if str(r.get("tag") or "").lower() == tag), None)
        if region is None:
            raise FileNotFoundError(self._msg(f"未找到地区: {tag}", f"Region not found: {tag}"))
        refresh = str((qs.get("refresh") or ["0"])[0]).strip().lower() in {"1", "true", "yes"}
        cache_dir = self.state.data_dir / "cache"
        nodes = []
        from_cache = False
        if not refresh:
            cached_nodes = load_region_cache(cache_dir, tag)
            if cached_nodes is not None:
                nodes = cached_nodes
                from_cache = True
        if not from_cache:
            raw_text = fetch_text(
                str(region["sub_url"]),
                timeout=int(settings.get("fetch_timeout_seconds", 15)),
                user_agent=str(settings.get("fetch_user_agent", "v2rayN/7.0")),
                proxy_url=str(settings.get("fetch_proxy") or ""),
                allowed_file_root=self.state.data_dir,
            )
            nodes = parse_subscription(raw_text, source_url=str(region["sub_url"]))
            if nodes:
                save_region_cache(cache_dir, tag, nodes)
        items = inspect_region_nodes(nodes, region)

        detour_exit_id = str(region.get("detour_exit") or "").strip().lower()
        hop_tag = f"{tag}-hop" if detour_exit_id else tag
        try:
            ordered_selected = select_nodes_for_region(nodes, region)
        except RuntimeError:
            ordered_selected = []
        candidate_tag_by_id: dict[int, str] = {}
        if len(ordered_selected) > 1:
            candidate_tag_by_id = {
                id(node): f"{hop_tag}#{idx}" for idx, node in enumerate(ordered_selected, start=1)
            }
        elif len(ordered_selected) == 1:
            candidate_tag_by_id = {id(ordered_selected[0]): hop_tag}
        valid_candidate_tags = set(candidate_tag_by_id.values())

        failover_state = load_failover_state(self.state.data_dir)
        raw_groups = failover_state.get("groups")
        groups_map: dict[str, Any] = raw_groups if isinstance(raw_groups, dict) else {}
        g_state: dict[str, Any] = {}
        for g_key in (hop_tag, tag):
            cand_g = groups_map.get(g_key)
            if isinstance(cand_g, dict):
                g_state = cand_g
                break
        if not g_state:
            for cand_g in groups_map.values():
                if isinstance(cand_g, dict) and str(cand_g.get("region") or "").strip().lower() == tag:
                    g_state = cand_g
                    break

        sel_info: dict[str, Any] = {}
        clash_port = int(settings.get("clash_api_port", 0) or 0)
        clash_api_path = self.state.data_dir / CLASH_API_FILENAME
        if clash_port > 0 and clash_api_path.is_file() and not self.state.is_setup_mode():
            try:
                clash_meta = json.loads(clash_api_path.read_text(encoding="utf-8"))
                clash_secret = str(clash_meta.get("secret") or "") if isinstance(clash_meta, dict) else ""
                if clash_secret:
                    proxies_payload = clash_get_proxies(clash_port, clash_secret, timeout=0.8)
                    sel_info = extract_region_selectors(proxies_payload, [tag]).get(tag) or {}
            except Exception:
                sel_info = {}

        cand_remarks_raw = g_state.get("candidate_remarks")
        candidate_remarks: dict[str, str] = (
            {str(k): str(v) for k, v in cand_remarks_raw.items()}
            if isinstance(cand_remarks_raw, dict)
            else {}
        )
        raw_cand_delays = sel_info.get("candidate_delays")
        cand_delays: dict[str, int | None] = (
            dict(raw_cand_delays) if isinstance(raw_cand_delays, dict) else {}
        )
        active_cand = str(sel_info.get("now") or g_state.get("active_candidate") or "")
        if not active_cand and ordered_selected:
            active_cand = candidate_tag_by_id.get(id(ordered_selected[0]), "")

        last_delay_raw = g_state.get("last_delay_ms")
        last_delay_ms = (
            int(last_delay_raw)
            if isinstance(last_delay_raw, (int, float)) and not isinstance(last_delay_raw, bool) and last_delay_raw > 0
            else None
        )
        if active_cand and cand_delays.get(active_cand) is None and last_delay_ms is not None:
            cand_delays[active_cand] = last_delay_ms

        active_matches_pool = bool(active_cand and active_cand in valid_candidate_tags)
        active_remark = str(candidate_remarks.get(active_cand) or "")
        for node, item in zip(nodes, items, strict=True):
            c_tag = candidate_tag_by_id.get(id(node), "")
            delay_val = cand_delays.get(c_tag) if c_tag else None
            delay_int = (
                int(delay_val)
                if isinstance(delay_val, (int, float)) and not isinstance(delay_val, bool) and delay_val > 0
                else None
            )
            item["candidate_tag"] = c_tag
            if active_matches_pool:
                item["selected"] = bool(c_tag and c_tag == active_cand)
            item["delay_ms"] = delay_int
            if c_tag and c_tag == active_cand and not active_remark:
                active_remark = str(item.get("remark") or "")

        active_delay_raw = cand_delays.get(active_cand) if active_cand else None
        active_delay_ms = (
            int(active_delay_raw)
            if isinstance(active_delay_raw, (int, float)) and not isinstance(active_delay_raw, bool) and active_delay_raw > 0
            else last_delay_ms
        )
        region_events: list[dict[str, Any]] = []
        for ev in failover_state.get("recent_events") or []:
            if not isinstance(ev, dict):
                continue
            ev_region = str(ev.get("region") or "").strip().lower()
            ev_group = str(ev.get("group") or "").strip().lower()
            if ev_region != tag and ev_group not in {tag, hop_tag}:
                continue
            from_c = str(ev.get("from_candidate") or "")
            to_c = str(ev.get("to_candidate") or "")
            ev_delay = ev.get("delay_ms")
            region_events.append(
                {
                    "ts": str(ev.get("ts") or ""),
                    "region": str(ev.get("region") or tag),
                    "group": str(ev.get("group") or hop_tag),
                    "from_candidate": from_c,
                    "to_candidate": to_c,
                    "from_remark": str(ev.get("from_remark") or candidate_remarks.get(from_c) or ""),
                    "to_remark": str(ev.get("to_remark") or candidate_remarks.get(to_c) or ""),
                    "delay_ms": (
                        int(ev_delay)
                        if isinstance(ev_delay, (int, float)) and not isinstance(ev_delay, bool)
                        else None
                    ),
                }
            )
        failover_info = {
            "enabled": bool(settings.get("failover_enabled", False)),
            "group": str(g_state.get("group") or sel_info.get("selector_group") or hop_tag),
            "active_candidate": active_cand,
            "active_remark": active_remark,
            "consecutive_failures": int(g_state.get("consecutive_failures") or 0),
            "last_delay_ms": active_delay_ms,
            "last_check_at": str(g_state.get("last_check_at") or failover_state.get("last_check_at") or ""),
            "last_error": str(g_state.get("last_error") or ""),
            "candidate_remarks": candidate_remarks,
            "recent_events": region_events,
        }
        self._send_json(
            200,
            {
                "tag": tag,
                "remark": str(region.get("remark") or tag),
                "from_cache": from_cache,
                "total": len(items),
                "pinned_nodes": list(region.get("pinned_nodes") or []),
                "blocked_nodes": list(region.get("blocked_nodes") or []),
                "failover": failover_info,
                "nodes": items,
            },
        )

    def _handle_put_region_nodes(self, region_tag: str) -> None:
        body = self._read_json_body()
        tag = str(region_tag or "").strip().lower()
        with self.state.mutation_guard():
            settings_path = self.state.data_dir / "settings.json"
            if not settings_path.is_file():
                raise FileNotFoundError(self._msg("尚未创建配置文件", "settings.json not found"))
            old_bytes = settings_path.read_bytes()
            old_raw = json.loads(old_bytes.decode("utf-8"))
            if not isinstance(old_raw, dict):
                raise ValueError("Invalid settings.json")
            raw_regions = old_raw.get("regions")
            regions: list[Any] = raw_regions if isinstance(raw_regions, list) else []
            target = next((r for r in regions if isinstance(r, dict) and str(r.get("tag") or "").lower() == tag), None)
            if target is None:
                raise FileNotFoundError(self._msg(f"未找到地区: {tag}", f"Region not found: {tag}"))
            if "pinned_nodes" in body:
                target["pinned_nodes"] = body["pinned_nodes"]
            if "blocked_nodes" in body:
                target["blocked_nodes"] = body["blocked_nodes"]
            validated = validate_settings_dict(old_raw, source_label=f"regions/{tag}/nodes")
            write_secure_file(settings_path, json.dumps(validated, indent=2, ensure_ascii=False) + "\n")
            try:
                result = sync_once(self.state.data_dir, self.state.sing_box_bin)
            except Exception as exc:
                write_secure_file(settings_path, old_bytes.decode("utf-8"))
                self._send_json(
                    400,
                    {
                        "error": self._msg(
                            f"更新节点置顶/屏蔽失败（已回滚）: {self._srv()._redact(str(exc))}",
                            f"Failed to update node pin/block overrides (rolled back): {self._srv()._redact(str(exc))}",
                        )
                    },
                )
                return
            if result.changed:
                self._srv()._signal_supervisor("reload_singbox")
            try:
                record_settings_snapshot(
                    self.state.data_dir,
                    json.loads(old_bytes.decode("utf-8")),
                    source="pre_change",
                    actor_ip=self._audit_actor(),
                )
                record_settings_snapshot(
                    self.state.data_dir,
                    validated,
                    source="node_pins",
                    actor_ip=self._audit_actor(),
                )
            except Exception:
                pass
            record_audit_event(
                self.state.data_dir,
                "region_nodes_update",
                self._audit_actor(),
                f"Updated pin/block overrides for {tag}",
            )
            updated_region = next(r for r in validated["regions"] if r["tag"] == tag)
            sel_node = result.selected_nodes.get(tag)
            self._send_json(
                200,
                {
                    "ok": True,
                    "tag": tag,
                    "pinned_nodes": list(updated_region.get("pinned_nodes") or []),
                    "blocked_nodes": list(updated_region.get("blocked_nodes") or []),
                    "selected": sel_node.remark if sel_node is not None else "",
                },
            )

    def _handle_preview(self) -> None:
        body = self._read_json_body()
        sub_url = str(body.get("sub_url") or "").strip()
        if not sub_url:
            raise ValueError(self._msg("请输入订阅链接 sub_url", "Please enter a subscription URL (sub_url)"))

        raw_protos = body.get("protocols")
        if isinstance(raw_protos, list) and raw_protos:
            protocols = [normalize_protocol_name(str(p)) for p in raw_protos if str(p).strip()]
        else:
            protocols = list(DEFAULT_PROTOCOLS)

        node_regex = str(body.get("node_regex") or "")
        if "exclude_regex" in body and body["exclude_regex"] is not None:
            exclude_regex = str(body["exclude_regex"])
        else:
            exclude_regex = DEFAULT_EXCLUDE_REGEX

        for label, pat in (("node_regex", node_regex), ("exclude_regex", exclude_regex)):
            if pat:
                if len(pat) > MAX_REGEX_LENGTH:
                    raise ValueError(
                        self._msg(
                            f"{label} 正则长度不能超过 {MAX_REGEX_LENGTH}",
                            f"{label} regex exceeds maximum length ({MAX_REGEX_LENGTH})",
                        )
                    )
                try:
                    re.compile(pat)
                except re.error as exc:
                    raise ValueError(
                        self._msg(f"{label} 正则无效: {exc}", f"Invalid {label} regex: {exc}")
                    ) from exc

        try:
            raw_timeout = int(body.get("fetch_timeout_seconds") or 15)
        except (TypeError, ValueError) as exc:
            raise ValueError(self._msg("拉取超时必须是整数", "fetch_timeout_seconds must be an integer")) from exc
        timeout = max(1, min(60, raw_timeout))
        user_agent = str(body.get("fetch_user_agent") or "v2rayN/7.0").strip()
        proxy_url = validate_proxy_url(str(body.get("fetch_proxy") or "").strip(), "fetch_proxy")

        raw_text = fetch_text(
            sub_url,
            timeout=timeout,
            user_agent=user_agent,
            proxy_url=proxy_url,
            allowed_file_root=self.state.data_dir,
        )
        detected_format = _detect_sub_format(raw_text)
        nodes = parse_subscription(raw_text, source_url=sub_url)

        exclude_re = re.compile(exclude_regex) if exclude_regex else None
        include_re = re.compile(node_regex) if node_regex else None

        filtered_nodes = [
            n
            for n in nodes
            if not (exclude_re and exclude_re.search(n.remark))
            and (not include_re or include_re.search(n.remark))
        ]

        selected_node = None
        selection_error = ""
        try:
            chosen = select_node_for_region(
                nodes,
                {
                    "tag": "preview",
                    "protocols": protocols,
                    "node_regex": node_regex,
                    "exclude_regex": exclude_regex,
                },
            )
            selected_node = {
                "protocol": chosen.protocol,
                "remark": chosen.remark,
                "server": chosen.outbound.get("server"),
                "server_port": chosen.outbound.get("server_port"),
            }
        except Exception as exc:
            selection_error = str(exc)

        candidates = []
        for n in nodes[:100]:
            excluded = bool(exclude_re and exclude_re.search(n.remark))
            included = True if include_re is None else bool(include_re.search(n.remark))
            is_selected = (
                selected_node is not None
                and n.remark == selected_node["remark"]
                and n.protocol == selected_node["protocol"]
                and n.outbound.get("server") == selected_node["server"]
                and n.outbound.get("server_port") == selected_node["server_port"]
            )
            candidates.append(
                {
                    "protocol": n.protocol,
                    "remark": n.remark,
                    "server": n.outbound.get("server"),
                    "server_port": n.outbound.get("server_port"),
                    "matched": (not excluded) and included and (n.protocol in protocols),
                    "excluded": excluded,
                    "selected": is_selected,
                }
            )

        self._send_json(
            200,
            {
                "ok": selected_node is not None,
                "format": detected_format,
                "total_nodes": len(nodes),
                "filtered_count": len(filtered_nodes),
                "selected_node": selected_node,
                "selection_error": selection_error,
                "candidates": candidates,
            },
        )

    def _handle_sync(self) -> None:
        if self.state.is_setup_mode():
            raise ValueError(
                self._msg(
                    "尚未完成初始化配置，请先在「地区与订阅」保存配置",
                    "Setup not complete yet; please save configuration under Regions & Subs first",
                )
            )
        body = self._read_json_body()
        force = bool(body.get("force_reload", False))
        with self.state.mutation_guard():
            result = sync_once(self.state.data_dir, self.state.sing_box_bin)
            reloaded = False
            if result.changed or force:
                reloaded = self._srv()._signal_supervisor("reload_singbox")
            self._send_json(
                200,
                {
                    "ok": True,
                    "changed": result.changed,
                    "reloaded": reloaded,
                    "cache_fallback_tags": result.cache_fallback_tags,
                    "regions_count": len(result.regions),
                },
            )

    def _handle_config_preview(self) -> None:
        config_path = self.state.data_dir / "config.json"
        if not config_path.is_file():
            self._send_json(200, {"ready": False, "config_json": ""})
            return
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
        redacted = _redact_config_obj(cfg)
        self._send_json(
            200,
            {
                "ready": True,
                "config_json": json.dumps(redacted, indent=2, ensure_ascii=False) + "\n",
            },
        )

    def _handle_reload(self) -> None:
        body = self._read_json_body()
        full = bool(body.get("full", False))
        action = "full_reload" if full else "reload_singbox"
        signaled = self._srv()._signal_supervisor(action)
        self._send_json(200, {"ok": True, "full": full, "signaled": signaled})

    def _handle_probe(self) -> None:
        if self.state.is_setup_mode():
            raise ValueError(
                self._msg(
                    "尚未完成初始化配置，无法测速",
                    "Setup not complete yet; unable to probe",
                )
            )
        body = self._read_json_body()
        settings_path = self.state.data_dir / "settings.json"
        settings = load_settings(settings_path)
        active_regions = [r for r in settings["regions"] if r.get("enabled", True)]

        req_tags = body.get("tags")
        if isinstance(req_tags, list) and req_tags:
            wanted = {str(t).strip().lower() for t in req_tags if str(t).strip()}
            targets = [r for r in active_regions if str(r["tag"]).lower() in wanted]
        else:
            targets = active_regions

        if not targets:
            self._send_json(200, {"results": {}})
            return

        auth_path = self.state.data_dir / "auth.json"
        username = ""
        password = ""
        if auth_path.is_file():
            users = json.loads(auth_path.read_text(encoding="utf-8")).get("users", [])
            if isinstance(users, list) and users and isinstance(users[0], dict):
                username = str(users[0].get("username") or "")
                password = str(users[0].get("password") or "")

        results: dict[str, Any] = {}
        max_workers = max(1, min(8, len(targets)))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [
                pool.submit(
                    _probe_single_region,
                    str(r["tag"]),
                    int(r["lan_port"]),
                    username,
                    password,
                )
                for r in targets
            ]
            for fut in futures:
                res = fut.result()
                results[str(res["tag"])] = {
                    "ok": res["ok"],
                    "latency_ms": res["latency_ms"],
                    "egress_ip": res["egress_ip"],
                    "error": res["error"],
                }
        self._send_json(200, {"results": results})

    def _handle_probe_sni(self) -> None:
        body = self._read_json_body()
        sni = str(body.get("sni") or "").strip()
        if not sni:
            raise ValueError(self._msg("请输入要检测的 SNI 域名", "Please enter an SNI hostname to probe"))
        res = self._srv()._probe_reality_sni(sni, timeout=5.0)
        self._send_json(200, res)

    def _handle_get_version(self, qs: dict[str, list[str]]) -> None:
        raw_force = str((qs.get("force") or [""])[0]).strip().lower()
        force = raw_force in {"1", "true", "yes"}
        info = check_latest_release(self.state.data_dir, self.state.sing_box_bin, force=force)
        self._send_json(200, info)

    def _handle_get_logs(self, qs: dict[str, list[str]]) -> None:
        try:
            tail = int((qs.get("tail") or ["200"])[0])
        except ValueError:
            tail = 200
        tail = max(10, min(1000, tail))
        query = str((qs.get("q") or [""])[0]).strip().lower()

        log_file = get_log_file()
        log_sig = self._srv()._file_sig(log_file)
        if log_sig is None:
            self._send_json(200, {"lines": []})
            return
        cache_key = (log_sig, tail, query)
        with self.state.cache_lock:
            cached_logs = self.state.logs_cache.get(cache_key)
        if cached_logs is not None:
            self._send_preencoded_json(200, cached_logs[0], cached_logs[1])
            return

        max_log_bytes = 512 * 1024
        size = log_sig[1]
        with open(log_file, "rb") as fh:
            if not query and size > 65536:
                chunk = min(size, max(65536, tail * 512))
                offset = max(0, size - chunk)
                fh.seek(offset, os.SEEK_SET)
                raw_bytes = fh.read(chunk)
                text = raw_bytes.decode("utf-8", errors="replace")
                lines = text.splitlines()
                if offset > 0 and lines:
                    lines = lines[1:]
                if len(lines) < tail and chunk < max_log_bytes and offset > 0:
                    offset = max(0, size - max_log_bytes)
                    fh.seek(offset, os.SEEK_SET)
                    raw_bytes = fh.read(max_log_bytes)
                    text = raw_bytes.decode("utf-8", errors="replace")
                    lines = text.splitlines()
                    if offset > 0 and lines:
                        lines = lines[1:]
            else:
                offset = max(0, size - max_log_bytes)
                fh.seek(offset, os.SEEK_SET)
                raw_bytes = fh.read(max_log_bytes)
                text = raw_bytes.decode("utf-8", errors="replace")
                lines = text.splitlines()
                if offset > 0 and lines:
                    lines = lines[1:]
        if query:
            lines = [ln for ln in lines if query in ln.lower()]
        sliced = [self._srv()._redact(ln) for ln in lines[-tail:]]
        raw_body, gz_body = self._srv()._encode_json_pair({"lines": sliced})
        with self.state.cache_lock:
            if len(self.state.logs_cache) >= 8:
                self.state.logs_cache.clear()
            self.state.logs_cache[cache_key] = (raw_body, gz_body)
        self._send_preencoded_json(200, raw_body, gz_body)

    def _handle_logs_stream(self) -> None:
        if not self.state.sse_sem.acquire(blocking=False):
            self._send_json(
                429,
                {"error": self._msg("实时日志连接数已达上限", "Too many active log streams")},
                compress=False,
            )
            return
        cookie_val = self._get_session_cookie_value()
        self.close_connection = True
        try:
            self.send_response(200)
            self._security_headers()
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache, no-store")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            log_file = get_log_file()
            offset = 0
            if log_file.is_file():
                offset = log_file.stat().st_size
            deadline = time.monotonic() + 300.0
            last_ping = time.monotonic()
            while time.monotonic() < deadline:
                if cookie_val and (
                    self.state.is_session_revoked(cookie_val)
                    or verify_session_claims(self.state.session_secret, cookie_val) is None
                ):
                    break
                sent = False
                if log_file.is_file():
                    size = log_file.stat().st_size
                    if size < offset:
                        offset = 0
                    if size > offset:
                        with open(log_file, "rb") as fh:
                            fh.seek(offset, os.SEEK_SET)
                            chunk = fh.read(min(65536, size - offset))
                            offset += len(chunk)
                        for line in chunk.decode("utf-8", errors="replace").splitlines():
                            payload = json.dumps({"line": self._srv()._redact(line)}, ensure_ascii=False)
                            self.wfile.write(f"data: {payload}\n\n".encode())
                            sent = True
                        self.wfile.flush()
                if not sent and (time.monotonic() - last_ping) >= 15.0:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                    last_ping = time.monotonic()
                time.sleep(0.5)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, OSError):
            pass
        finally:
            self.state.sse_sem.release()

    def _handle_get_audit(self, qs: dict[str, list[str]]) -> None:
        action = str((qs.get("action") or [""])[0]).strip()
        try:
            limit = int((qs.get("limit") or ["100"])[0])
        except ValueError:
            limit = 100
        self._send_json(200, {"events": list_audit_events(self.state.data_dir, action=action, limit=limit)})
