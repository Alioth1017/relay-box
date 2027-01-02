"""Downstream subscription export, custom subscription CRUD, and key rotation routes."""

from __future__ import annotations

import base64
import json
import secrets
import uuid
from typing import Any
from urllib.parse import (
    quote,
    unquote,
    urlsplit,
)

from app.acme_manager import is_sub_https_active
from app.admin_helpers import make_qr_svg as _make_qr_svg
from app.audit_log import record_audit_event
from app.builder import (
    generate_hy2_password,
    generate_reality_keypair,
    generate_sub_token,
    sync_once,
    write_secure_file,
)
from app.quota_store import (
    METRICS_DB_FILENAME,
    current_month_key,
    get_all_sub_usage,
    normalize_expires_at,
    normalize_traffic_limit_gb,
)
from app.settings import (
    TAG_RE,
    format_url_host,
    load_settings,
)

from ._base import _RouteMixinBase


class SubscriptionRoutesMixin(_RouteMixinBase):
    """Downstream subscription export, custom subscription CRUD, and key rotation routes."""

    def _validate_route_rule_ids(self, raw_rr: Any) -> list[str] | None:
        if raw_rr is None:
            return None
        if not isinstance(raw_rr, list):
            raise ValueError(
                self._msg(
                    "route_rule_ids 必须是数组或 null",
                    "route_rule_ids must be a list or null",
                )
            )
        if len(raw_rr) > 50:
            raise ValueError(
                self._msg(
                    "route_rule_ids 最多支持 50 条规则",
                    "route_rule_ids cannot exceed 50 entries",
                )
            )
        out: list[str] = []
        seen: set[str] = set()
        for item in raw_rr:
            if not isinstance(item, str):
                raise ValueError(
                    self._msg(
                        "route_rule_ids 必须仅包含字符串 ID",
                        "route_rule_ids must contain only string IDs",
                    )
                )
            rid = item.strip().lower()
            if not rid or len(rid) > 32 or not TAG_RE.match(rid):
                raise ValueError(
                    self._msg(
                        f"无效的规则 ID: {item!r}",
                        f"Invalid route rule ID: {item!r}",
                    )
                )
            if rid not in seen:
                seen.add(rid)
                out.append(rid)
        return out

    def _extract_route_rule_ids(self, raw_rr: Any) -> list[str] | None:
        if raw_rr is None:
            return None
        if not isinstance(raw_rr, list):
            return None
        out: list[str] = []
        seen: set[str] = set()
        for item in raw_rr:
            if not isinstance(item, str):
                continue
            rid = item.strip().lower()
            if rid and len(rid) <= 32 and TAG_RE.match(rid) and rid not in seen:
                seen.add(rid)
                out.append(rid)
        return out

    def _format_subscription_item(
        self,
        *,
        sub_id: str,
        is_default: bool,
        name: str,
        token: str,
        enabled: bool,
        include_auto: bool,
        selected_regions: list[str],
        scheme: str,
        pub: dict[str, Any],
        active_tags: set[str],
        expires_at: str = "",
        traffic_limit_gb: float = 0.0,
        max_online_ips: int = 0,
        disabled_reason: str = "",
        usage: dict[str, int] | None = None,
        route_rule_ids: list[str] | None = None,
        enabled_route_rule_ids: set[str] | None = None,
    ) -> dict[str, Any]:
        base_url = f"{scheme}://{format_url_host(pub['domain'])}:{pub['sub_port']}/sub/{token}"
        portal_url = (
            f"{scheme}://{format_url_host(pub['domain'])}:{pub['sub_port']}/portal/{token}"
            if bool(pub.get("portal_enabled", False))
            else ""
        )
        urls = {
            "v2rayn": base_url,
            "shadowrocket": f"{base_url}?format=shadowrocket",
            "clash": f"{base_url}?format=clash",
            "singbox": f"{base_url}?format=singbox",
            "surge": f"{base_url}?format=surge",
            "loon": f"{base_url}?format=loon",
        }
        sr_b64 = base64.urlsafe_b64encode(urls["shadowrocket"].encode("utf-8")).decode("ascii").rstrip("=")
        enc_name = quote(name, safe="")
        deep_links = {
            "relaybox": f"relaybox://import?url={quote(urls['singbox'], safe='')}&name={enc_name}",
            "clash": f"clash://install-config?url={quote(urls['clash'], safe='')}&name={enc_name}",
            "singbox": f"sing-box://import-remote-profile?url={quote(urls['singbox'], safe='')}#{enc_name}",
            "shadowrocket": f"shadowrocket://add/sub://{sr_b64}?remark={enc_name}",
            "surge": f"surge:///install-config?url={quote(urls['surge'], safe='')}",
            "loon": f"loon://import?sub={quote(urls['loon'], safe='')}",
        }
        qr_svgs = {k: _make_qr_svg(v) for k, v in urls.items()}
        urls["relaybox"] = deep_links["relaybox"]
        qr_svgs["relaybox"] = _make_qr_svg(deep_links["relaybox"])
        active_list = [t for t in selected_regions if t in active_tags]
        inactive_list = [t for t in selected_regions if t not in active_tags]
        inactive_rule_ids = (
            [rid for rid in route_rule_ids if rid not in enabled_route_rule_ids]
            if route_rule_ids is not None and enabled_route_rule_ids is not None
            else []
        )
        return {
            "id": sub_id,
            "is_default": is_default,
            "name": name,
            "enabled": enabled,
            "include_auto": include_auto,
            "regions": selected_regions,
            "active_regions": active_list,
            "inactive_regions": inactive_list,
            "route_rule_ids": route_rule_ids,
            "inactive_route_rule_ids": inactive_rule_ids,
            "expires_at": expires_at,
            "traffic_limit_gb": traffic_limit_gb,
            "max_online_ips": max_online_ips,
            "disabled_reason": disabled_reason,
            "usage": usage or {"upload_bytes": 0, "download_bytes": 0, "total_bytes": 0},
            "portal_url": portal_url,
            "urls": urls,
            "deep_links": deep_links,
            "qr_svgs": qr_svgs,
        }

    def _validate_custom_sub_payload(
        self,
        body: dict[str, Any],
        all_region_tags: set[str],
    ) -> tuple[str, bool, bool, list[str], str, float, int, list[str] | None]:
        name = str(body.get("name") or "").strip()
        if not name or len(name) > 60:
            raise ValueError(
                self._msg(
                    "订阅名称不能为空且不能超过 60 个字符",
                    "Subscription name must be 1 to 60 characters",
                )
            )
        include_auto = body.get("include_auto", False)
        if not isinstance(include_auto, bool):
            raise ValueError(self._msg("include_auto 必须是布尔值", "include_auto must be a boolean"))
        enabled = body.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError(self._msg("enabled 必须是布尔值", "enabled must be a boolean"))
        raw_regions = body.get("regions")
        if raw_regions is None:
            raw_regions = []
        if not isinstance(raw_regions, list):
            raise ValueError(self._msg("regions 必须是数组", "regions must be a list"))
        regions: list[str] = []
        seen: set[str] = set()
        for item in raw_regions:
            tag = str(item or "").strip().lower()
            if not tag:
                continue
            if tag not in all_region_tags:
                raise ValueError(
                    self._msg(f"未知的地区标识: {tag}", f"Unknown region tag: {tag}")
                )
            if tag not in seen:
                seen.add(tag)
                regions.append(tag)
        if not include_auto and not regions:
            raise ValueError(
                self._msg(
                    "请至少选择 1 个地区或勾选包含 auto 节点",
                    "Select at least 1 region or enable include_auto",
                )
            )
        expires_at = normalize_expires_at(body.get("expires_at", ""))
        traffic_limit_gb = normalize_traffic_limit_gb(body.get("traffic_limit_gb", 0))
        raw_max_ips = body.get("max_online_ips", 0)
        if raw_max_ips is None or raw_max_ips == "":
            max_online_ips = 0
        elif isinstance(raw_max_ips, bool) or not isinstance(raw_max_ips, int):
            raise ValueError(
                self._msg(
                    "max_online_ips 必须是 0~100 的整数",
                    "max_online_ips must be an integer between 0 and 100",
                )
            )
        elif not (0 <= raw_max_ips <= 100):
            raise ValueError(
                self._msg(
                    "max_online_ips 必须在 0~100 之间",
                    "max_online_ips must be between 0 and 100",
                )
            )
        else:
            max_online_ips = raw_max_ips
        route_rule_ids = self._validate_route_rule_ids(body.get("route_rule_ids"))
        return (
            name,
            enabled,
            include_auto,
            regions,
            expires_at,
            traffic_limit_gb,
            max_online_ips,
            route_rule_ids,
        )

    def _handle_export(self) -> None:
        pub_path = self.state.data_dir / "public_inbound.json"
        auth_path = self.state.data_dir / "auth.json"
        settings_path = self.state.data_dir / "settings.json"
        links_path = self.state.data_dir / "share_links.txt"

        if not pub_path.is_file() or not settings_path.is_file():
            self._send_json(
                200,
                {
                    "ready": False,
                    "public_sub_url": "",
                    "public_sub_qr_svg": None,
                    "public_sub_urls": {"v2rayn": "", "clash": "", "singbox": ""},
                    "public_sub_qr_svgs": {"v2rayn": None, "clash": None, "singbox": None},
                    "available_regions": [],
                    "available_route_rules": [],
                    "subscriptions": [],
                    "lan_proxies": [],
                    "share_links": [],
                    "public_info": None,
                },
            )
            return

        lang = self._req_lang()
        export_key = (
            self._srv()._file_sig(pub_path),
            self._srv()._file_sig(settings_path),
            self._srv()._file_sig(auth_path),
            self._srv()._file_sig(links_path),
            self._srv()._file_sig(self.state.data_dir / "tls_state.json"),
            self._srv()._file_sig(self.state.data_dir / "certs" / "fullchain.pem"),
            self._srv()._file_sig(self.state.data_dir / "certs" / "privkey.pem"),
            self._srv()._file_sig(self.state.data_dir / METRICS_DB_FILENAME),
            self._srv()._file_sig(self.state.data_dir / f"{METRICS_DB_FILENAME}-wal"),
            current_month_key(),
            lang,
        )
        with self.state.cache_lock:
            cached_export = self.state.export_cache.get(export_key)
        if cached_export is not None:
            self._send_preencoded_json(200, cached_export[0], cached_export[1])
            return

        pub = json.loads(pub_path.read_text(encoding="utf-8"))
        settings = load_settings(settings_path)
        all_regions = settings["regions"]
        active_regions = [r for r in all_regions if r.get("enabled", True)]
        active_tags = {str(r["tag"]) for r in active_regions}
        available_route_rules: list[dict[str, Any]] = [
            {
                "id": str(r["id"]),
                "name": str(r.get("name") or r["id"]),
                "outbound": str(r.get("outbound") or ""),
                "enabled": bool(r.get("enabled", True)),
            }
            for r in (settings.get("route_rules") or [])
            if isinstance(r, dict) and r.get("id")
        ]
        enabled_route_rule_ids: set[str] = {str(r["id"]) for r in available_route_rules if r["enabled"]}
        scheme = "https" if is_sub_https_active(self.state.data_dir) else "http"
        usage_map = get_all_sub_usage(self.state.data_dir)
        default_item = self._format_subscription_item(
            sub_id="default",
            is_default=True,
            name=self._msg("默认全量订阅", "Default (All Regions)"),
            token=str(pub["sub_token"]),
            enabled=True,
            include_auto=True,
            selected_regions=[str(r["tag"]) for r in active_regions],
            scheme=scheme,
            pub=pub,
            active_tags=active_tags,
            usage=usage_map.get("default"),
            route_rule_ids=None,
            enabled_route_rule_ids=enabled_route_rule_ids,
        )
        public_sub_url = default_item["urls"]["v2rayn"]
        public_sub_urls = {**default_item["urls"], "relaybox": default_item["deep_links"]["relaybox"]}
        public_sub_qr_svgs = default_item["qr_svgs"]

        subscriptions = [default_item]
        for sub in pub.get("subscriptions") or []:
            if not isinstance(sub, dict) or not sub.get("id") or not sub.get("token"):
                continue
            sub_id_str = str(sub["id"])
            subscriptions.append(
                self._format_subscription_item(
                    sub_id=sub_id_str,
                    is_default=False,
                    name=str(sub.get("name") or sub_id_str),
                    token=str(sub["token"]),
                    enabled=bool(sub.get("enabled", True)),
                    include_auto=bool(sub.get("include_auto", False)),
                    selected_regions=[str(t) for t in (sub.get("regions") or [])],
                    scheme=scheme,
                    pub=pub,
                    active_tags=active_tags,
                    expires_at=str(sub.get("expires_at") or ""),
                    traffic_limit_gb=float(sub.get("traffic_limit_gb") or 0.0),
                    max_online_ips=int(sub.get("max_online_ips") or 0),
                    disabled_reason=str(sub.get("disabled_reason") or ""),
                    usage=usage_map.get(sub_id_str),
                    route_rule_ids=self._extract_route_rule_ids(sub.get("route_rule_ids")),
                    enabled_route_rule_ids=enabled_route_rule_ids,
                )
            )

        available_regions = [
            {
                "tag": str(r["tag"]),
                "remark": str(r["remark"]),
                "enabled": bool(r.get("enabled", True)),
            }
            for r in all_regions
        ]

        auth_users = []
        if auth_path.is_file():
            auth_users = json.loads(auth_path.read_text(encoding="utf-8")).get("users", [])
        u0 = auth_users[0] if auth_users else {"username": "", "password": ""}

        lan_proxies = [
            {
                "tag": "auto",
                "remark": str(settings["lan_auto_remark"]),
                "port": int(settings["lan_auto_port"]),
                "username": str(u0.get("username") or ""),
                "password": str(u0.get("password") or ""),
            }
        ]
        for r in active_regions:
            lan_proxies.append(
                {
                    "tag": str(r["tag"]),
                    "remark": str(r["remark"]),
                    "port": int(r["lan_port"]),
                    "username": str(u0.get("username") or ""),
                    "password": str(u0.get("password") or ""),
                }
            )

        user_order = ["auto", *(str(r["tag"]) for r in active_regions)]
        remark_map = {"auto": str(settings["lan_auto_remark"])}
        for r in active_regions:
            remark_map[str(r["tag"])] = str(r["remark"])
        tag_by_remark = {v: k for k, v in remark_map.items()}

        raw_links: list[str] = []
        if links_path.is_file():
            raw_links = [
                line.strip()
                for line in links_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        share_links = []
        for idx, uri in enumerate(raw_links):
            low = uri.lower()
            is_hy2 = low.startswith(("hysteria2://", "hy2://"))
            is_anytls = low.startswith("anytls://")
            is_tuic = low.startswith("tuic://")
            frag = unquote(urlsplit(uri).fragment).strip()
            is_ws = (not is_hy2 and not is_anytls and not is_tuic) and frag.endswith(" [WS]")
            if is_hy2 and frag.endswith(" [Hy2]"):
                base_remark = frag[:-6]
            elif is_anytls and frag.endswith(" [AnyTLS]"):
                base_remark = frag[:-9]
            elif is_tuic and frag.endswith(" [TUIC]"):
                base_remark = frag[:-7]
            elif is_ws:
                base_remark = frag[:-5]
            else:
                base_remark = frag
            matched_tag = tag_by_remark.get(base_remark)
            if matched_tag is None:
                fallback_tag = user_order[idx] if idx < len(user_order) else f"node-{idx}"
                matched_tag = fallback_tag if not frag else f"node-{idx}"
            display_remark = frag or remark_map.get(matched_tag, matched_tag)
            proto = (
                "hysteria2"
                if is_hy2
                else ("anytls" if is_anytls else ("tuic" if is_tuic else ("vless-ws" if is_ws else "vless")))
            )
            share_links.append(
                {
                    "tag": matched_tag,
                    "remark": display_remark,
                    "protocol": proto,
                    "uri": uri,
                    "qr_svg": _make_qr_svg(uri),
                }
            )

        # NEVER expose private_key or raw custom subscription UUIDs!
        users_map = pub.get("users") if isinstance(pub.get("users"), dict) else {}
        export_payload = {
            "ready": True,
            "public_sub_url": public_sub_url,
            "public_sub_qr_svg": public_sub_qr_svgs["v2rayn"],
            "public_sub_urls": public_sub_urls,
            "public_sub_qr_svgs": public_sub_qr_svgs,
            "available_regions": available_regions,
            "available_route_rules": available_route_rules,
            "subscriptions": subscriptions,
            "lan_proxies": lan_proxies,
            "share_links": share_links,
            "public_info": {
                "domain": pub["domain"],
                "vless_port": pub["vless_port"],
                "sub_port": pub["sub_port"],
                "sni": pub["sni"],
                "short_id": pub["short_id"],
                "public_key": pub["public_key"],
                "hy2_enabled": bool(settings.get("public_hy2_enabled", False)),
                "hy2_port": int(settings.get("public_hy2_port", 20821)),
                "hy2_mport_enabled": bool(settings.get("public_hy2_mport_enabled", False)),
                "hy2_mport_start": int(settings.get("public_hy2_mport_start", 20000)),
                "hy2_mport_end": int(settings.get("public_hy2_mport_end", 30000)),
                "hy2_hop_interval": int(settings.get("public_hy2_hop_interval", 30)),
                "ws_enabled": bool(settings.get("public_ws_enabled", False)),
                "ws_mode": str(settings.get("public_ws_mode") or "tls"),
                "ws_port": int(settings.get("public_ws_port", 20822)),
                "ws_path": str(settings.get("public_ws_path") or "/ws"),
                "ws_host": str(settings.get("public_ws_host") or ""),
                "ws_public_port": int(settings.get("public_ws_public_port", 443)),
                "anytls_enabled": bool(settings.get("public_anytls_enabled", False)),
                "anytls_port": int(settings.get("public_anytls_port", 20823)),
                "tuic_enabled": bool(settings.get("public_tuic_enabled", False)),
                "tuic_port": int(settings.get("public_tuic_port", 20824)),
                "tuic_congestion": str(settings.get("public_tuic_congestion") or "bbr"),
                "users": [u for u in user_order if u in users_map],
            },
        }
        raw_body, gz_body = self._srv()._encode_json_pair(export_payload)
        with self.state.cache_lock:
            if len(self.state.export_cache) >= 4:
                self.state.export_cache.clear()
            self.state.export_cache[export_key] = (raw_body, gz_body)
        self._send_preencoded_json(200, raw_body, gz_body)

    def _handle_create_subscription(self) -> None:
        if self.state.is_setup_mode():
            raise ValueError(self._msg("尚未完成初始化配置", "Setup not complete yet"))
        body = self._read_json_body()
        pub_path = self.state.data_dir / "public_inbound.json"
        settings_path = self.state.data_dir / "settings.json"
        settings = load_settings(settings_path)
        all_region_tags = {str(r["tag"]) for r in settings["regions"]}
        active_tags = {str(r["tag"]) for r in settings["regions"] if r.get("enabled", True)}
        enabled_route_rule_ids = {
            str(r["id"])
            for r in (settings.get("route_rules") or [])
            if isinstance(r, dict) and r.get("id") and r.get("enabled", True)
        }
        (
            name,
            enabled,
            include_auto,
            regions,
            expires_at,
            traffic_limit_gb,
            max_online_ips,
            route_rule_ids,
        ) = self._validate_custom_sub_payload(body, all_region_tags)

        with self.state.mutation_guard():
            old_text = pub_path.read_text(encoding="utf-8")
            pub = json.loads(old_text)
            subs = pub.get("subscriptions") if isinstance(pub.get("subscriptions"), list) else []
            if len(subs) >= self._srv()._MAX_CUSTOM_SUBS:
                raise ValueError(
                    self._msg(
                        f"自定义订阅数量已达上限（{self._srv()._MAX_CUSTOM_SUBS}）",
                        f"Maximum number of custom subscriptions reached ({self._srv()._MAX_CUSTOM_SUBS})",
                    )
                )
            existing_ids = {str(s.get("id") or "") for s in subs if isinstance(s, dict)}
            existing_tokens = {str(pub.get("sub_token") or "")} | {
                str(s.get("token") or "") for s in subs if isinstance(s, dict)
            }
            sub_id = f"sub_{secrets.token_hex(4)}"
            while sub_id in existing_ids:
                sub_id = f"sub_{secrets.token_hex(4)}"
            token = generate_sub_token()
            while token in existing_tokens:
                token = generate_sub_token()
            targets = (["auto"] if include_auto else []) + regions
            new_sub: dict[str, Any] = {
                "id": sub_id,
                "name": name,
                "token": token,
                "enabled": enabled,
                "include_auto": include_auto,
                "regions": regions,
                "users": {t: str(uuid.uuid4()) for t in targets},
                "hy2_users": {t: generate_hy2_password() for t in targets},
                "anytls_users": {t: generate_hy2_password() for t in targets},
                "tuic_users": {t: generate_hy2_password() for t in targets},
                "expires_at": expires_at,
                "traffic_limit_gb": traffic_limit_gb,
                "max_online_ips": max_online_ips,
                "disabled_reason": "",
                "route_rule_ids": route_rule_ids,
            }
            subs.append(new_sub)
            pub["subscriptions"] = subs
            write_secure_file(pub_path, json.dumps(pub, indent=2, ensure_ascii=False) + "\n")
            try:
                sync_once(self.state.data_dir, self.state.sing_box_bin)
            except Exception as exc:
                write_secure_file(pub_path, old_text)
                raise RuntimeError(
                    self._msg(
                        f"创建自定义订阅失败（已回滚）: {exc}",
                        f"Failed to create custom subscription (rolled back): {exc}",
                    )
                ) from exc
            reloaded = self._srv()._signal_supervisor("reload_singbox") if enabled else False
            record_audit_event(
                self.state.data_dir,
                "sub_create",
                self._audit_actor(),
                f"id={sub_id} name={name}",
            )
            scheme = "https" if is_sub_https_active(self.state.data_dir) else "http"
            self._send_json(
                201,
                {
                    "ok": True,
                    "reloaded": reloaded,
                    "subscription": self._format_subscription_item(
                        sub_id=sub_id,
                        is_default=False,
                        name=name,
                        token=token,
                        enabled=enabled,
                        include_auto=include_auto,
                        selected_regions=regions,
                        scheme=scheme,
                        pub=pub,
                        active_tags=active_tags,
                        expires_at=expires_at,
                        traffic_limit_gb=traffic_limit_gb,
                        max_online_ips=max_online_ips,
                        disabled_reason="",
                        route_rule_ids=route_rule_ids,
                        enabled_route_rule_ids=enabled_route_rule_ids,
                    ),
                },
            )

    def _handle_update_subscription(self, sub_id: str) -> None:
        if sub_id == "default":
            raise ValueError(
                self._msg("内置默认订阅不可编辑", "The built-in default subscription cannot be edited")
            )
        if self.state.is_setup_mode():
            raise ValueError(self._msg("尚未完成初始化配置", "Setup not complete yet"))
        body = self._read_json_body()
        pub_path = self.state.data_dir / "public_inbound.json"
        settings_path = self.state.data_dir / "settings.json"
        settings = load_settings(settings_path)
        all_region_tags = {str(r["tag"]) for r in settings["regions"]}
        active_tags = {str(r["tag"]) for r in settings["regions"] if r.get("enabled", True)}
        enabled_route_rule_ids = {
            str(r["id"])
            for r in (settings.get("route_rules") or [])
            if isinstance(r, dict) and r.get("id") and r.get("enabled", True)
        }

        with self.state.mutation_guard():
            old_text = pub_path.read_text(encoding="utf-8")
            pub = json.loads(old_text)
            subs = pub.get("subscriptions") if isinstance(pub.get("subscriptions"), list) else []
            target_sub = next((s for s in subs if isinstance(s, dict) and s.get("id") == sub_id), None)
            if target_sub is None:
                raise FileNotFoundError(
                    self._msg(f"未找到订阅: {sub_id}", f"Subscription not found: {sub_id}")
                )
            merged = {
                "name": body.get("name", target_sub.get("name")),
                "enabled": body.get("enabled", target_sub.get("enabled", True)),
                "include_auto": body.get("include_auto", target_sub.get("include_auto", False)),
                "regions": body.get("regions", target_sub.get("regions", [])),
                "expires_at": body.get("expires_at", target_sub.get("expires_at", "")),
                "traffic_limit_gb": body.get("traffic_limit_gb", target_sub.get("traffic_limit_gb", 0)),
                "max_online_ips": body.get("max_online_ips", target_sub.get("max_online_ips", 0)),
                "route_rule_ids": (
                    body["route_rule_ids"]
                    if "route_rule_ids" in body
                    else target_sub.get("route_rule_ids")
                ),
            }
            (
                name,
                enabled,
                include_auto,
                regions,
                expires_at,
                traffic_limit_gb,
                max_online_ips,
                route_rule_ids,
            ) = self._validate_custom_sub_payload(merged, all_region_tags)
            raw_old_users = target_sub.get("users")
            old_users: dict[str, Any] = raw_old_users if isinstance(raw_old_users, dict) else {}
            raw_old_hy2 = target_sub.get("hy2_users")
            old_hy2: dict[str, Any] = raw_old_hy2 if isinstance(raw_old_hy2, dict) else {}
            raw_old_anytls = target_sub.get("anytls_users")
            old_anytls: dict[str, Any] = raw_old_anytls if isinstance(raw_old_anytls, dict) else {}
            raw_old_tuic = target_sub.get("tuic_users")
            old_tuic: dict[str, Any] = raw_old_tuic if isinstance(raw_old_tuic, dict) else {}
            new_targets = (["auto"] if include_auto else []) + regions
            new_users = {
                t: (str(old_users[t]) if old_users.get(t) else str(uuid.uuid4()))
                for t in new_targets
            }
            new_hy2 = {
                t: (str(old_hy2[t]) if old_hy2.get(t) else generate_hy2_password())
                for t in new_targets
            }
            new_anytls = {
                t: (str(old_anytls[t]) if old_anytls.get(t) else generate_hy2_password())
                for t in new_targets
            }
            new_tuic = {
                t: (str(old_tuic[t]) if old_tuic.get(t) else generate_hy2_password())
                for t in new_targets
            }
            disabled_reason = "" if enabled else str(target_sub.get("disabled_reason") or "")
            target_sub["name"] = name
            target_sub["enabled"] = enabled
            target_sub["include_auto"] = include_auto
            target_sub["regions"] = regions
            target_sub["users"] = new_users
            target_sub["hy2_users"] = new_hy2
            target_sub["anytls_users"] = new_anytls
            target_sub["tuic_users"] = new_tuic
            target_sub["expires_at"] = expires_at
            target_sub["traffic_limit_gb"] = traffic_limit_gb
            target_sub["max_online_ips"] = max_online_ips
            target_sub["disabled_reason"] = disabled_reason
            target_sub["route_rule_ids"] = route_rule_ids

            write_secure_file(pub_path, json.dumps(pub, indent=2, ensure_ascii=False) + "\n")
            try:
                res = sync_once(self.state.data_dir, self.state.sing_box_bin)
            except Exception as exc:
                write_secure_file(pub_path, old_text)
                raise RuntimeError(
                    self._msg(
                        f"更新自定义订阅失败（已回滚）: {exc}",
                        f"Failed to update custom subscription (rolled back): {exc}",
                    )
                ) from exc
            reloaded = self._srv()._signal_supervisor("reload_singbox") if res.changed else False
            record_audit_event(
                self.state.data_dir,
                "sub_update",
                self._audit_actor(),
                f"id={sub_id} enabled={enabled}",
            )
            scheme = "https" if is_sub_https_active(self.state.data_dir) else "http"
            usage_map = get_all_sub_usage(self.state.data_dir)
            self._send_json(
                200,
                {
                    "ok": True,
                    "reloaded": reloaded,
                    "subscription": self._format_subscription_item(
                        sub_id=sub_id,
                        is_default=False,
                        name=name,
                        token=str(target_sub["token"]),
                        enabled=enabled,
                        include_auto=include_auto,
                        selected_regions=regions,
                        scheme=scheme,
                        pub=pub,
                        active_tags=active_tags,
                        expires_at=expires_at,
                        traffic_limit_gb=traffic_limit_gb,
                        max_online_ips=max_online_ips,
                        disabled_reason=disabled_reason,
                        usage=usage_map.get(sub_id),
                        route_rule_ids=route_rule_ids,
                        enabled_route_rule_ids=enabled_route_rule_ids,
                    ),
                },
            )

    def _handle_delete_subscription(self, sub_id: str) -> None:
        if sub_id == "default":
            raise ValueError(
                self._msg("内置默认订阅不可删除", "The built-in default subscription cannot be deleted")
            )
        if self.state.is_setup_mode():
            raise ValueError(self._msg("尚未完成初始化配置", "Setup not complete yet"))
        pub_path = self.state.data_dir / "public_inbound.json"
        with self.state.mutation_guard():
            old_text = pub_path.read_text(encoding="utf-8")
            pub = json.loads(old_text)
            subs = pub.get("subscriptions") if isinstance(pub.get("subscriptions"), list) else []
            new_subs = [s for s in subs if not (isinstance(s, dict) and s.get("id") == sub_id)]
            if len(new_subs) == len(subs):
                raise FileNotFoundError(
                    self._msg(f"未找到订阅: {sub_id}", f"Subscription not found: {sub_id}")
                )
            pub["subscriptions"] = new_subs
            write_secure_file(pub_path, json.dumps(pub, indent=2, ensure_ascii=False) + "\n")
            try:
                res = sync_once(self.state.data_dir, self.state.sing_box_bin)
            except Exception as exc:
                write_secure_file(pub_path, old_text)
                raise RuntimeError(
                    self._msg(
                        f"删除自定义订阅失败（已回滚）: {exc}",
                        f"Failed to delete custom subscription (rolled back): {exc}",
                    )
                ) from exc
            reloaded = self._srv()._signal_supervisor("reload_singbox") if res.changed else False
            record_audit_event(
                self.state.data_dir,
                "sub_delete",
                self._audit_actor(),
                f"id={sub_id}",
            )
            self._send_json(200, {"ok": True, "deleted": sub_id, "reloaded": reloaded})

    def _handle_rotate_subscription(self, sub_id: str) -> None:
        if self.state.is_setup_mode():
            raise ValueError(self._msg("尚未完成初始化配置", "Setup not complete yet"))
        body = self._read_json_body()
        target = str(body.get("target") or "token").strip().lower()
        if target not in {"token", "uuids", "both"}:
            raise ValueError(
                self._msg(
                    "target 必须为 token、uuids 或 both",
                    "target must be token, uuids, or both",
                )
            )
        pub_path = self.state.data_dir / "public_inbound.json"
        with self.state.mutation_guard():
            old_text = pub_path.read_text(encoding="utf-8")
            pub = json.loads(old_text)
            subs = pub.get("subscriptions") if isinstance(pub.get("subscriptions"), list) else []
            existing_tokens = {str(pub.get("sub_token") or "")} | {
                str(s.get("token") or "") for s in subs if isinstance(s, dict)
            }

            def _fresh_token() -> str:
                tok = generate_sub_token()
                while tok in existing_tokens:
                    tok = generate_sub_token()
                existing_tokens.add(tok)
                return tok

            need_sb_reload = False
            if sub_id == "default":
                if target in {"token", "both"}:
                    pub["sub_token"] = _fresh_token()
                if target in {"uuids", "both"}:
                    users_map = pub.get("users")
                    if isinstance(users_map, dict):
                        for k in list(users_map.keys()):
                            users_map[k] = str(uuid.uuid4())
                    hy2_map = pub.get("hy2_users")
                    if isinstance(hy2_map, dict):
                        for k in list(hy2_map.keys()):
                            hy2_map[k] = generate_hy2_password()
                    for map_key in ("anytls_users", "tuic_users"):
                        pw_map = pub.get(map_key)
                        if isinstance(pw_map, dict):
                            for k in list(pw_map.keys()):
                                pw_map[k] = generate_hy2_password()
                    need_sb_reload = True
            else:
                target_sub = next((s for s in subs if isinstance(s, dict) and s.get("id") == sub_id), None)
                if target_sub is None:
                    raise FileNotFoundError(
                        self._msg(f"未找到订阅: {sub_id}", f"Subscription not found: {sub_id}")
                    )
                if target in {"token", "both"}:
                    target_sub["token"] = _fresh_token()
                if target in {"uuids", "both"}:
                    raw_sub_users = target_sub.get("users")
                    sub_users: dict[str, Any] = raw_sub_users if isinstance(raw_sub_users, dict) else {}
                    for k in list(sub_users.keys()):
                        sub_users[k] = str(uuid.uuid4())
                    target_sub["users"] = sub_users
                    raw_sub_hy2 = target_sub.get("hy2_users")
                    sub_hy2: dict[str, Any] = raw_sub_hy2 if isinstance(raw_sub_hy2, dict) else {}
                    for k in list(sub_hy2.keys()):
                        sub_hy2[k] = generate_hy2_password()
                    target_sub["hy2_users"] = sub_hy2
                    for map_key in ("anytls_users", "tuic_users"):
                        raw_pw_map = target_sub.get(map_key)
                        sub_pw_map: dict[str, Any] = raw_pw_map if isinstance(raw_pw_map, dict) else {}
                        for k in list(sub_pw_map.keys()):
                            sub_pw_map[k] = generate_hy2_password()
                        target_sub[map_key] = sub_pw_map
                    need_sb_reload = bool(target_sub.get("enabled", True))

            write_secure_file(pub_path, json.dumps(pub, indent=2, ensure_ascii=False) + "\n")
            try:
                res = sync_once(self.state.data_dir, self.state.sing_box_bin)
            except Exception as exc:
                write_secure_file(pub_path, old_text)
                raise RuntimeError(
                    self._msg(
                        f"轮换失败（已回滚）: {exc}",
                        f"Rotation failed (rolled back): {exc}",
                    )
                ) from exc

            reloaded = False
            if sub_id == "default" and target in {"token", "both"}:
                reloaded = self._srv()._signal_supervisor("full_reload")
            elif need_sb_reload and res.changed:
                reloaded = self._srv()._signal_supervisor("reload_singbox")
            record_audit_event(
                self.state.data_dir,
                "sub_rotate",
                self._audit_actor(),
                f"id={sub_id} target={target}",
            )
            self._send_json(200, {"ok": True, "id": sub_id, "target": target, "reloaded": reloaded})

    def _handle_rotate(self) -> None:
        if self.state.is_setup_mode():
            raise ValueError(self._msg("尚未完成初始化配置", "Setup not complete yet"))
        pub_path = self.state.data_dir / "public_inbound.json"
        if not pub_path.is_file():
            raise ValueError(
                self._msg(
                    "public_inbound.json 尚未生成",
                    "public_inbound.json has not been generated yet",
                )
            )
        body = self._read_json_body()
        target = str(body.get("target") or "").strip()
        with self.state.mutation_guard():
            old_text = pub_path.read_text(encoding="utf-8")
            pub = json.loads(old_text)

            if target == "sub_token":
                alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
                pub["sub_token"] = "".join(secrets.choice(alphabet) for _ in range(32))
            elif target == "reality_keypair":
                priv, pub_key = generate_reality_keypair(self.state.sing_box_bin)
                pub["private_key"] = priv
                pub["public_key"] = pub_key
                pub["short_id"] = secrets.token_hex(4)
            elif target == "user_uuid":
                user = str(body.get("user") or "").strip()
                users_map = pub.get("users")
                if not isinstance(users_map, dict) or user not in users_map:
                    raise ValueError(
                        self._msg(
                            f"未知的地区/用户标识: {user!r}",
                            f"Unknown region/user identifier: {user!r}",
                        )
                    )
                users_map[user] = str(uuid.uuid4())
                hy2_map = pub.get("hy2_users")
                if isinstance(hy2_map, dict) and user in hy2_map:
                    hy2_map[user] = generate_hy2_password()
            else:
                raise ValueError(
                    self._msg(
                        "target 必须为 sub_token、reality_keypair 或 user_uuid",
                        "target must be sub_token, reality_keypair, or user_uuid",
                    )
                )

            write_secure_file(pub_path, json.dumps(pub, indent=2, ensure_ascii=False) + "\n")
            try:
                sync_once(self.state.data_dir, self.state.sing_box_bin)
            except Exception as exc:
                write_secure_file(pub_path, old_text)
                raise RuntimeError(
                    self._msg(
                        f"轮换失败（已回滚）: {exc}",
                        f"Rotation failed (rolled back): {exc}",
                    )
                ) from exc

            # Full reload so sub_server refreshes sub_token and sing-box refreshes keys/UUIDs.
            reloaded = self._srv()._signal_supervisor("full_reload")
            record_audit_event(
                self.state.data_dir,
                "key_rotate",
                self._audit_actor(),
                f"target={target}",
            )
            self._send_json(200, {"ok": True, "target": target, "reloaded": reloaded})
