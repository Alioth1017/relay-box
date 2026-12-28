"""TLS certificate lifecycle, DNS provider credentials, and notification routes."""

from __future__ import annotations

import ssl
import tempfile
from pathlib import Path

from app.acme_manager import (
    SUPPORTED_CAS,
    compute_wildcard_domain,
    find_acme_sh,
    is_placeholder_acme_email,
    is_sub_https_active,
    load_tls_state,
    parse_alidns_env,
    resolve_effective_acme_email,
    start_acme_job_async,
    update_auto_renew_config,
    validate_issuable_domain,
)
from app.admin_helpers import mask_secret as _mask_secret
from app.audit_log import record_audit_event
from app.builder import write_secure_file
from app.dns_providers import (
    get_dns_status_payload,
    save_dns_credentials,
)
from app.notifier import (
    get_notifications_public_config,
    save_notifications_config,
    send_test_notification,
)
from app.platform_compat import secure_chmod_path
from app.settings import load_settings

from ._base import _RouteMixinBase


class TlsRoutesMixin(_RouteMixinBase):
    """TLS certificate lifecycle, DNS provider credentials, and notification routes."""

    def _handle_get_tls(self) -> None:
        ali_key, ali_secret, configured = parse_alidns_env(self.state.data_dir)
        domain = ""
        acme_email = ""
        sub_port = 20880
        settings_path = self.state.data_dir / "settings.json"
        if settings_path.is_file():
            try:
                s = load_settings(settings_path)
                domain = str(s["domain"])
                acme_email = str(s["acme_email"])
                sub_port = int(s["sub_port"])
            except Exception:
                pass

        tls_state = load_tls_state(self.state.data_dir)
        mirrored_email = str(tls_state.get("acme_email") or "").strip()
        if is_placeholder_acme_email(acme_email) and mirrored_email and not is_placeholder_acme_email(mirrored_email):
            acme_email = mirrored_email
        domain_issuable, domain_issue_reason = validate_issuable_domain(domain)
        email_placeholder = is_placeholder_acme_email(acme_email)
        effective_email = (
            resolve_effective_acme_email(acme_email, domain)[0] if domain_issuable else ""
        )

        self._send_json(
            200,
            {
                "cert": self._srv()._parse_cert_info(self.state.data_dir),
                "domain": domain,
                "acme_email": acme_email,
                "acme_email_placeholder": email_placeholder,
                "effective_acme_email": effective_email,
                "acme_available": find_acme_sh() is not None,
                "domain_issuable": domain_issuable,
                "domain_issue_reason": domain_issue_reason,
                "wildcard_preview": compute_wildcard_domain(domain) if domain_issuable else "",
                "auto_renew": tls_state["auto_renew"],
                "renew_before_days": tls_state["renew_before_days"],
                "ca": tls_state["ca"],
                "wildcard": tls_state["wildcard"],
                "sub_https": bool(tls_state["sub_https"]),
                "sub_https_active": is_sub_https_active(self.state.data_dir),
                "sub_port": sub_port,
                "admin_https": bool(tls_state["admin_https"]),
                "admin_https_active": bool(self.server.is_tls_active()),
                "admin_port": int(self.server.server_address[1]),
                "supported_cas": list(SUPPORTED_CAS),
                "last_auto_check_at": tls_state["last_auto_check_at"],
                "job": tls_state["last_job"],
                "dns": get_dns_status_payload(self.state.data_dir),
                "alidns": {
                    "configured": configured,
                    "ali_key_masked": _mask_secret(ali_key),
                    "ali_secret_masked": _mask_secret(ali_secret),
                },
                "issue_command": "./scripts/docker-issue-cert.sh",
                "issue_wildcard_command": "./scripts/docker-issue-cert.sh --wildcard",
            },
        )

    def _handle_issue_tls(self) -> None:
        body = self._read_json_body()
        ca_raw = body.get("ca")
        ca = str(ca_raw).strip().lower() if ca_raw is not None and str(ca_raw).strip() else None
        wildcard_raw = body.get("wildcard")
        wildcard = bool(wildcard_raw) if wildcard_raw is not None else None
        force = bool(body.get("force", False))
        action = "renew" if force else "issue"
        job = start_acme_job_async(
            self.state.data_dir,
            ca=ca,
            wildcard=wildcard,
            force=force,
            action=action,
        )
        self._send_json(202, {"ok": True, "job": job})

    def _handle_put_auto_renew(self) -> None:
        body = self._read_json_body()
        auto_renew = body.get("auto_renew") if "auto_renew" in body else None
        renew_before_days = body.get("renew_before_days") if "renew_before_days" in body else None
        ca = body.get("ca") if "ca" in body else None
        wildcard = body.get("wildcard") if "wildcard" in body else None
        sub_https = body.get("sub_https") if "sub_https" in body else None
        admin_https = body.get("admin_https") if "admin_https" in body else None
        st = update_auto_renew_config(
            self.state.data_dir,
            auto_renew=auto_renew,
            renew_before_days=renew_before_days,
            ca=ca,
            wildcard=wildcard,
            sub_https=sub_https,
            admin_https=admin_https,
        )
        if admin_https is not None:
            active = self.server.set_admin_https(bool(st["admin_https"]))
            self.close_connection = True
        else:
            active = self.server.is_tls_active()
        self._send_json(
            200,
            {
                "ok": True,
                "auto_renew": st["auto_renew"],
                "renew_before_days": st["renew_before_days"],
                "ca": st["ca"],
                "wildcard": st["wildcard"],
                "sub_https": bool(st["sub_https"]),
                "sub_https_active": is_sub_https_active(self.state.data_dir),
                "admin_https": bool(st["admin_https"]),
                "admin_https_active": bool(active),
                "admin_port": int(self.server.server_address[1]),
            },
        )

    def _handle_put_alidns(self) -> None:
        body = self._read_json_body()
        with self.state.mutation_guard():
            ali_key = str(body.get("ali_key") or "").strip()
            ali_secret = str(body.get("ali_secret") or "").strip()
            try:
                dns_status = save_dns_credentials(
                    self.state.data_dir,
                    "alidns",
                    {"Ali_Key": ali_key, "Ali_Secret": ali_secret},
                )
            except ValueError as exc:
                raise ValueError(
                    self._msg(
                        f"AliDNS 凭据无效: {exc}",
                        f"Invalid AliDNS credentials: {exc}",
                    )
                ) from exc
            new_key, new_secret, configured = parse_alidns_env(self.state.data_dir)
            self._send_json(
                200,
                {
                    "ok": True,
                    "configured": configured,
                    "ali_key_masked": _mask_secret(new_key),
                    "ali_secret_masked": _mask_secret(new_secret),
                    "dns": dns_status,
                },
            )

    def _handle_put_dns(self) -> None:
        body = self._read_json_body()
        provider = str(body.get("provider") or "").strip().lower()
        credentials = body.get("credentials")
        if not isinstance(credentials, dict):
            raise ValueError(
                self._msg(
                    "credentials 必须是对象",
                    "credentials must be an object",
                )
            )
        with self.state.mutation_guard():
            dns_status = save_dns_credentials(self.state.data_dir, provider, credentials)
            ali_key, ali_secret, ali_cfg = parse_alidns_env(self.state.data_dir)
            self._send_json(
                200,
                {
                    "ok": True,
                    "dns": dns_status,
                    "alidns": {
                        "configured": ali_cfg,
                        "ali_key_masked": _mask_secret(ali_key),
                        "ali_secret_masked": _mask_secret(ali_secret),
                    },
                },
            )

    def _handle_upload_tls(self) -> None:
        body = self._read_json_body()
        fullchain_pem = str(body.get("fullchain_pem") or "").strip()
        privkey_pem = str(body.get("privkey_pem") or "").strip()
        if "BEGIN CERTIFICATE" not in fullchain_pem:
            raise ValueError(
                self._msg(
                    "fullchain.pem 内容无效（缺少 BEGIN CERTIFICATE）",
                    "Invalid fullchain.pem (missing BEGIN CERTIFICATE)",
                )
            )
        if "PRIVATE KEY" not in privkey_pem:
            raise ValueError(
                self._msg(
                    "privkey.pem 内容无效（缺少 PRIVATE KEY）",
                    "Invalid privkey.pem (missing PRIVATE KEY)",
                )
            )

        with self.state.mutation_guard():
            certs_dir = self.state.data_dir / "certs"
            certs_dir.mkdir(parents=True, exist_ok=True)
            secure_chmod_path(certs_dir, 0o700, is_dir=True)

            with tempfile.TemporaryDirectory() as tmp:
                tmp_cert = Path(tmp) / "fullchain.pem"
                tmp_key = Path(tmp) / "privkey.pem"
                tmp_cert.write_text(fullchain_pem + "\n", encoding="utf-8")
                tmp_key.write_text(privkey_pem + "\n", encoding="utf-8")
                secure_chmod_path(tmp_key, 0o600)
                try:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                    ctx.load_cert_chain(certfile=str(tmp_cert), keyfile=str(tmp_key))
                except Exception as exc:
                    raise ValueError(
                        self._msg(
                            f"证书与私钥校验失败（不匹配或格式错误）: {exc}",
                            f"Certificate/key validation failed (mismatch or invalid format): {exc}",
                        )
                    ) from exc

                dest_cert = certs_dir / "fullchain.pem"
                dest_key = certs_dir / "privkey.pem"
                write_secure_file(dest_key, privkey_pem + "\n")
                write_secure_file(dest_cert, fullchain_pem + "\n")
                secure_chmod_path(dest_cert, 0o644)
                secure_chmod_path(dest_key, 0o600)

            self._send_json(
                200,
                {
                    "ok": True,
                    "cert": self._srv()._parse_cert_info(self.state.data_dir),
                    "message": self._msg(
                        "证书已校验并安装，可在下方按需单独开启订阅链接 HTTPS 或管理端 HTTPS",
                        "Certificate verified and installed; you can now independently enable HTTPS for subscriptions or the Admin Console below",
                    ),
                },
            )

    def _handle_get_notifications(self) -> None:
        self._send_json(200, get_notifications_public_config(self.state.data_dir))

    def _handle_put_notifications(self) -> None:
        body = self._read_json_body()
        with self.state.mutation_guard():
            cfg = save_notifications_config(self.state.data_dir, body)
            record_audit_event(
                self.state.data_dir,
                "notifications_save",
                self._audit_actor(),
                f"enabled={cfg['enabled']}",
            )
            self._send_json(200, {"ok": True, "notifications": cfg})

    def _handle_test_notifications(self) -> None:
        results = send_test_notification(self.state.data_dir)
        if not results:
            self._send_json(
                200,
                {
                    "ok": False,
                    "results": {},
                    "message": self._msg(
                        "没有已启用的通知渠道，请先配置并启用至少一个渠道",
                        "No enabled notification channels; enable at least one channel first",
                    ),
                },
            )
            return
        all_ok = all(bool(v.get("ok")) for v in results.values())
        self._send_json(200, {"ok": all_ok, "results": results})
