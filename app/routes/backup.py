"""Configuration snapshot export, encrypted backup sync, and restore routes."""

from __future__ import annotations

import json
import signal
import uuid
from datetime import (
    UTC,
    datetime,
)
from typing import Any

from app.acme_manager import (
    has_tls_certs,
    is_placeholder_acme_email,
    load_tls_state,
    update_auto_renew_config,
)
from app.admin_helpers import validate_lan_credential as _validate_lan_credential
from app.audit_log import record_audit_event
from app.backup_sync import (
    push_encrypted_backup,
    save_backup_sync_config,
)
from app.builder import (
    SUB_ID_RE,
    sync_once,
    write_secure_file,
)
from app.config_history import record_settings_snapshot
from app.quota_store import (
    normalize_expires_at,
    normalize_traffic_limit_gb,
)
from app.settings import (
    _parse_port,
    _validate_hostname,
    validate_settings_dict,
)
from app.version import get_current_version


class BackupRoutesMixin:
    """Configuration snapshot export, encrypted backup sync, and restore routes."""

    def _build_backup_snapshot(self) -> dict[str, Any]:
        settings_path = self.state.data_dir / "settings.json"
        auth_path = self.state.data_dir / "auth.json"
        pub_path = self.state.data_dir / "public_inbound.json"
        tls_st = load_tls_state(self.state.data_dir)
        return {
            "schema_version": 1,
            "exported_at": datetime.now(UTC)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "app_version": get_current_version(),
            "settings": (
                json.loads(settings_path.read_text(encoding="utf-8"))
                if settings_path.is_file()
                else None
            ),
            "auth": (
                json.loads(auth_path.read_text(encoding="utf-8"))
                if auth_path.is_file()
                else None
            ),
            "public_inbound": (
                json.loads(pub_path.read_text(encoding="utf-8"))
                if pub_path.is_file()
                else None
            ),
            "tls_prefs": {
                "auto_renew": bool(tls_st["auto_renew"]),
                "renew_before_days": int(tls_st["renew_before_days"]),
                "ca": str(tls_st["ca"]),
                "wildcard": bool(tls_st["wildcard"]),
                "sub_https": bool(tls_st["sub_https"]),
                "admin_https": bool(tls_st["admin_https"]),
                "acme_email": str(tls_st.get("acme_email") or ""),
            },
        }

    def _handle_backup(self) -> None:
        payload = self._build_backup_snapshot()
        self._send_json(
            200,
            payload,
            extra_headers=[
                ("Content-Disposition", 'attachment; filename="relay-box-backup.json"')
            ],
            compress=False,
        )

    def _handle_put_backup_sync(self) -> None:
        body = self._read_json_body()
        saved = save_backup_sync_config(self.state.data_dir, body)
        record_audit_event(
            self.state.data_dir,
            "backup_sync_update",
            self.client_address[0],
            f"target={saved['target']} enabled={saved['enabled']}",
        )
        self._send_json(200, saved)

    def _handle_backup_sync_now(self) -> None:
        self._drain_optional_body()
        res = push_encrypted_backup(self.state.data_dir, self._build_backup_snapshot())
        record_audit_event(
            self.state.data_dir,
            "backup_sync_push",
            self.client_address[0],
            f"target={res['target']} bytes={res['bytes']}",
        )
        self._send_json(200, res)

    def _handle_backup_restore(self) -> None:
        body = self._read_json_body()
        backup = body.get("backup") if isinstance(body.get("backup"), dict) else body
        if backup.get("schema_version") != 1:
            raise ValueError(
                self._msg(
                    "不支持的备份格式或 schema_version",
                    "Unsupported backup format or schema_version",
                )
            )
        raw_settings = backup.get("settings")
        if not isinstance(raw_settings, dict):
            raise ValueError(
                self._msg("备份中缺少 settings 字段", "Backup is missing 'settings'")
            )
        validated_settings = validate_settings_dict(raw_settings, source_label="backup settings")

        clean_auth: dict[str, Any] | None = None
        raw_auth = backup.get("auth")
        if raw_auth is not None:
            if not isinstance(raw_auth, dict) or not isinstance(raw_auth.get("users"), list) or not raw_auth["users"]:
                raise ValueError(
                    self._msg("备份中的 auth.users 无效", "Invalid auth.users in backup")
                )
            auth_users_clean: list[dict[str, str]] = []
            seen_users: set[str] = set()
            for idx, entry in enumerate(raw_auth["users"]):
                if not isinstance(entry, dict):
                    raise ValueError(
                        self._msg(f"备份中的 auth.users[{idx}] 无效", f"Invalid auth.users[{idx}] in backup")
                    )
                raw_u = str(entry.get("username") or "")
                u = raw_u.strip()
                p = str(entry.get("password") or "")
                if not u or not p or u in seen_users or _validate_lan_credential(raw_u, p) is not None:
                    raise ValueError(
                        self._msg(
                            f"备份中的 auth.users[{idx}] 无效",
                            f"Invalid auth.users[{idx}] in backup",
                        )
                    )
                seen_users.add(u)
                auth_users_clean.append({"username": u, "password": p})
            clean_auth = {"users": auth_users_clean}

        clean_pub: dict[str, Any] | None = None
        raw_pub = backup.get("public_inbound")
        if raw_pub is not None:
            if not isinstance(raw_pub, dict):
                raise ValueError(
                    self._msg("备份中的 public_inbound 无效", "Invalid public_inbound in backup")
                )
            for key in ("sub_token", "private_key", "public_key", "short_id", "users"):
                if key not in raw_pub or not raw_pub[key]:
                    raise ValueError(
                        self._msg(
                            f"备份中的 public_inbound 缺少字段: {key}",
                            f"Backup public_inbound missing field: {key}",
                        )
                    )
            default_tok = str(raw_pub["sub_token"]).strip()
            if not self._srv()._SUB_TOKEN_VALUE_RE.match(default_tok):
                raise ValueError(
                    self._msg(
                        "备份中的 public_inbound.sub_token 格式无效",
                        "Invalid public_inbound.sub_token format in backup",
                    )
                )
            if not isinstance(raw_pub["users"], dict):
                raise ValueError(
                    self._msg(
                        "备份中的 public_inbound.users 必须是对象",
                        "Backup public_inbound.users must be an object",
                    )
                )
            clean_pub_users: dict[str, str] = {}
            for k, v in raw_pub["users"].items():
                if not isinstance(k, str) or not isinstance(v, str) or not v:
                    continue
                try:
                    uuid.UUID(v)
                except ValueError:
                    raise ValueError(
                        self._msg(
                            f"备份中的 public_inbound.users[{k!r}] UUID 格式无效",
                            f"Invalid UUID in backup public_inbound.users[{k!r}]",
                        )
                    ) from None
                clean_pub_users[k] = v
            if not clean_pub_users:
                raise ValueError(
                    self._msg(
                        "备份中的 public_inbound.users 不能为空",
                        "Backup public_inbound.users cannot be empty",
                    )
                )
            pub_domain = _validate_hostname(
                str(raw_pub.get("domain") or validated_settings["domain"]),
                "public_inbound.domain",
            )
            pub_sni = _validate_hostname(
                str(raw_pub.get("sni") or validated_settings["sni"]),
                "public_inbound.sni",
            )
            pub_vless_port = _parse_port(
                raw_pub.get("vless_port") or validated_settings["public_vless_port"],
                "public_inbound.vless_port",
            )
            pub_sub_port = _parse_port(
                raw_pub.get("sub_port") or validated_settings["sub_port"],
                "public_inbound.sub_port",
            )
            pub_short_id = str(raw_pub["short_id"]).strip()
            if not self._srv()._SHORT_ID_RE.match(pub_short_id):
                raise ValueError(
                    self._msg(
                        "备份中的 public_inbound.short_id 格式无效",
                        "Invalid public_inbound.short_id format in backup",
                    )
                )
            pub_priv_key = str(raw_pub["private_key"])
            pub_pub_key = str(raw_pub["public_key"])
            for kname, kval in (("private_key", pub_priv_key), ("public_key", pub_pub_key)):
                if (
                    not kval
                    or len(kval) > 128
                    or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in kval)
                ):
                    raise ValueError(
                        self._msg(
                            f"备份中的 public_inbound.{kname} 格式无效",
                            f"Invalid public_inbound.{kname} format in backup",
                        )
                    )
            clean_pub_hy2 = self._srv()._validate_secret_map(
                raw_pub.get("hy2_users"), "public_inbound.hy2_users", self._msg
            )
            clean_pub_anytls = self._srv()._validate_secret_map(
                raw_pub.get("anytls_users"), "public_inbound.anytls_users", self._msg
            )
            clean_pub_tuic = self._srv()._validate_secret_map(
                raw_pub.get("tuic_users"), "public_inbound.tuic_users", self._msg
            )
            clean_subs: list[dict[str, Any]] = []
            if "subscriptions" in raw_pub:
                if not isinstance(raw_pub["subscriptions"], list):
                    raise ValueError(
                        self._msg(
                            "备份中的 public_inbound.subscriptions 必须是数组",
                            "Backup public_inbound.subscriptions must be a list",
                        )
                    )
                if len(raw_pub["subscriptions"]) > self._srv()._MAX_CUSTOM_SUBS:
                    raise ValueError(
                        self._msg(
                            f"备份中的自定义订阅数量超过上限（{self._srv()._MAX_CUSTOM_SUBS}）",
                            f"Backup custom subscriptions exceed limit ({self._srv()._MAX_CUSTOM_SUBS})",
                        )
                    )
                seen_ids: set[str] = set()
                seen_tokens: set[str] = {default_tok}
                for idx, s in enumerate(raw_pub["subscriptions"]):
                    sid = str(s.get("id") or "").strip().lower() if isinstance(s, dict) else ""
                    sname = str(s.get("name") or "").strip() if isinstance(s, dict) else ""
                    stok = str(s.get("token") or "").strip() if isinstance(s, dict) else ""
                    if (
                        not isinstance(s, dict)
                        or not SUB_ID_RE.match(sid)
                        or sid in seen_ids
                        or not sname
                        or len(sname) > 60
                        or not self._srv()._SUB_TOKEN_VALUE_RE.match(stok)
                        or stok in seen_tokens
                        or not isinstance(s.get("regions"), list)
                        or not isinstance(s.get("users"), dict)
                    ):
                        raise ValueError(
                            self._msg(
                                f"备份中的 public_inbound.subscriptions[{idx}] 无效",
                                f"Invalid public_inbound.subscriptions[{idx}] in backup",
                            )
                        )
                    seen_ids.add(sid)
                    seen_tokens.add(stok)
                    sub_users_clean: dict[str, str] = {}
                    for uk, uv in s["users"].items():
                        if not isinstance(uk, str) or not isinstance(uv, str) or not uv:
                            continue
                        try:
                            uuid.UUID(uv)
                        except ValueError:
                            raise ValueError(
                                self._msg(
                                    f"备份中的 public_inbound.subscriptions[{idx}].users[{uk!r}] UUID 格式无效",
                                    f"Invalid UUID in backup public_inbound.subscriptions[{idx}].users[{uk!r}]",
                                )
                            ) from None
                        sub_users_clean[uk] = uv
                    sub_hy2_clean = self._srv()._validate_secret_map(
                        s.get("hy2_users"),
                        f"public_inbound.subscriptions[{idx}].hy2_users",
                        self._msg,
                    )
                    sub_anytls_clean = self._srv()._validate_secret_map(
                        s.get("anytls_users"),
                        f"public_inbound.subscriptions[{idx}].anytls_users",
                        self._msg,
                    )
                    sub_tuic_clean = self._srv()._validate_secret_map(
                        s.get("tuic_users"),
                        f"public_inbound.subscriptions[{idx}].tuic_users",
                        self._msg,
                    )
                    raw_max_ips = s.get("max_online_ips", 0)
                    if isinstance(raw_max_ips, bool) or not isinstance(raw_max_ips, int) or not (0 <= raw_max_ips <= 100):
                        raise ValueError(
                            self._msg(
                                f"备份中的 public_inbound.subscriptions[{idx}].max_online_ips 无效",
                                f"Invalid max_online_ips in backup public_inbound.subscriptions[{idx}]",
                            )
                        )
                    sub_expires = normalize_expires_at(s.get("expires_at", ""))
                    sub_limit_gb = normalize_traffic_limit_gb(s.get("traffic_limit_gb", 0))
                    sub_reason = str(s.get("disabled_reason") or "").strip()
                    if sub_reason not in self._srv()._ALLOWED_DISABLED_REASONS:
                        raise ValueError(
                            self._msg(
                                f"备份中的 public_inbound.subscriptions[{idx}].disabled_reason 无效",
                                f"Invalid disabled_reason in backup public_inbound.subscriptions[{idx}]",
                            )
                        )
                    clean_subs.append(
                        {
                            "id": sid,
                            "name": sname,
                            "token": stok,
                            "enabled": bool(s.get("enabled", True)),
                            "include_auto": bool(s.get("include_auto", False)),
                            "regions": [str(r).strip().lower() for r in s["regions"] if str(r).strip()],
                            "users": sub_users_clean,
                            "hy2_users": sub_hy2_clean,
                            "anytls_users": sub_anytls_clean,
                            "tuic_users": sub_tuic_clean,
                            "expires_at": sub_expires,
                            "traffic_limit_gb": sub_limit_gb,
                            "max_online_ips": raw_max_ips,
                            "disabled_reason": sub_reason,
                        }
                    )
            clean_pub = {
                "domain": pub_domain,
                "vless_port": pub_vless_port,
                "sub_port": pub_sub_port,
                "sub_token": default_tok,
                "sni": pub_sni,
                "private_key": pub_priv_key,
                "public_key": pub_pub_key,
                "short_id": pub_short_id,
                "users": clean_pub_users,
                "hy2_users": clean_pub_hy2,
                "anytls_users": clean_pub_anytls,
                "tuic_users": clean_pub_tuic,
                "subscriptions": clean_subs,
            }

        raw_prefs = backup.get("tls_prefs")
        if raw_prefs is not None and not isinstance(raw_prefs, dict):
            raise ValueError(
                self._msg("备份中的 tls_prefs 无效", "Invalid tls_prefs in backup")
            )

        with self.state.mutation_guard():
            snapshot_names = (
                "settings.json",
                "auth.json",
                "public_inbound.json",
                "config.json",
                "tls_state.json",
            )
            snapshots: dict[str, bytes | None] = {}
            for name in snapshot_names:
                p = self.state.data_dir / name
                snapshots[name] = p.read_bytes() if p.is_file() else None

            old_urls_by_tag: dict[str, str] = {}
            if snapshots["settings.json"] is not None:
                try:
                    old_raw = json.loads(snapshots["settings.json"].decode("utf-8"))  # type: ignore[union-attr]
                    for r in old_raw.get("regions", []):
                        if isinstance(r, dict) and r.get("tag"):
                            old_urls_by_tag[str(r["tag"]).strip().lower()] = str(r.get("sub_url") or "").strip()
                except Exception:
                    pass
            strict_tags = {
                str(r["tag"])
                for r in validated_settings["regions"]
                if r.get("enabled", True)
                and old_urls_by_tag.get(str(r["tag"])) != str(r["sub_url"]).strip()
            }

            try:
                write_secure_file(
                    self.state.data_dir / "settings.json",
                    json.dumps(validated_settings, indent=2, ensure_ascii=False) + "\n",
                )
                if clean_auth is not None:
                    write_secure_file(
                        self.state.data_dir / "auth.json",
                        json.dumps(clean_auth, indent=2, ensure_ascii=False) + "\n",
                    )
                if clean_pub is not None:
                    write_secure_file(
                        self.state.data_dir / "public_inbound.json",
                        json.dumps(clean_pub, indent=2, ensure_ascii=False) + "\n",
                    )
                result = sync_once(self.state.data_dir, self.state.sing_box_bin, strict_tags=strict_tags)
                if isinstance(raw_prefs, dict):
                    prefs_email = str(raw_prefs.get("acme_email") or "").strip()
                    if not prefs_email or is_placeholder_acme_email(prefs_email):
                        prefs_email = validated_settings["acme_email"]
                    update_auto_renew_config(
                        self.state.data_dir,
                        auto_renew=raw_prefs.get("auto_renew")
                        if isinstance(raw_prefs.get("auto_renew"), bool)
                        else None,
                        renew_before_days=raw_prefs.get("renew_before_days")
                        if isinstance(raw_prefs.get("renew_before_days"), int)
                        and not isinstance(raw_prefs.get("renew_before_days"), bool)
                        else None,
                        ca=str(raw_prefs["ca"]) if raw_prefs.get("ca") else None,
                        wildcard=raw_prefs.get("wildcard")
                        if isinstance(raw_prefs.get("wildcard"), bool)
                        else None,
                        sub_https=(
                            bool(raw_prefs["sub_https"])
                            if isinstance(raw_prefs.get("sub_https"), bool)
                            and has_tls_certs(self.state.data_dir)
                            else None
                        ),
                        admin_https=(
                            bool(raw_prefs["admin_https"])
                            if isinstance(raw_prefs.get("admin_https"), bool)
                            and has_tls_certs(self.state.data_dir)
                            else None
                        ),
                        acme_email=prefs_email,
                    )
                else:
                    update_auto_renew_config(
                        self.state.data_dir, acme_email=validated_settings["acme_email"]
                    )
            except Exception as exc:
                for name, raw_bytes in snapshots.items():
                    p = self.state.data_dir / name
                    if raw_bytes is not None:
                        write_secure_file(p, raw_bytes.decode("utf-8"))
                    else:
                        p.unlink(missing_ok=True)
                raise ValueError(
                    self._msg(
                        f"恢复备份失败（已回滚，原配置未受影响）: {self._srv()._redact(str(exc))}",
                        f"Backup restore failed (rolled back; previous config unchanged): {self._srv()._redact(str(exc))}",
                    )
                ) from exc

            try:
                old_settings_bytes = snapshots.get("settings.json")
                if old_settings_bytes is not None:
                    old_parsed = json.loads(old_settings_bytes.decode("utf-8"))
                    if isinstance(old_parsed, dict):
                        record_settings_snapshot(
                            self.state.data_dir,
                            old_parsed,
                            source="pre_restore",
                            actor_ip=self.client_address[0],
                        )
                record_settings_snapshot(
                    self.state.data_dir,
                    validated_settings,
                    source="backup_restore",
                    actor_ip=self.client_address[0],
                )
            except Exception:
                pass

            was_tls_active = self.server.is_tls_active()
            admin_https_active = self.server.set_admin_https(
                bool(load_tls_state(self.state.data_dir).get("admin_https", False))
            )
            if bool(admin_https_active) != bool(was_tls_active):
                self.close_connection = True
            reloaded = self._srv()._signal_supervisor(signal.SIGUSR2)
            self._send_json(
                200,
                {
                    "ok": True,
                    "reloaded": reloaded,
                    "regions_count": len(result.regions),
                    "admin_https_active": bool(admin_https_active),
                },
            )
