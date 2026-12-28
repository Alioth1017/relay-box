"""Authentication, session, password, TOTP 2FA, and LAN credential routes."""

from __future__ import annotations

import hmac
import json
import signal
import sys
import time
from typing import Any

from app.admin_auth import (
    SESSION_TTL_SECONDS,
    SSO_LOGGED_OUT_COOKIE_NAME,
    acquire_auth_slot,
    change_admin_password,
    issue_session,
    verify_password,
)
from app.admin_helpers import format_wait_duration as _format_wait_duration
from app.admin_helpers import make_qr_svg as _make_qr_svg
from app.admin_helpers import validate_lan_credential as _validate_lan_credential
from app.audit_log import record_audit_event
from app.builder import (
    sync_once,
    write_secure_file,
)
from app.notifier import dispatch_event_async
from app.totp import (
    disable_totp,
    enable_totp,
    get_totp_status,
    start_totp_setup,
    verify_totp_or_recovery,
)

from ._base import _RouteMixinBase


class AuthRoutesMixin(_RouteMixinBase):
    """Authentication, session, password, TOTP 2FA, and LAN credential routes."""

    def _send_rate_limited(self, retry_after: int, scope: str) -> None:
        wait_str = _format_wait_duration(retry_after, self._req_lang())
        if scope == "global":
            msg = self._msg(
                f"全局登录失败次数过多，已临时锁定，请 {wait_str} 后再试",
                f"Too many failed attempts globally; login locked for {wait_str}",
            )
        else:
            msg = self._msg(
                f"失败次数过多，已触发防暴力破解锁定，请 {wait_str} 后再试",
                f"Too many failed attempts; please try again in {wait_str}",
            )
        self._send_json(
            429,
            {
                "error": msg,
                "retry_after": retry_after,
                "locked_scope": scope,
            },
            extra_headers=[("Retry-After", str(retry_after))],
        )

    def _handle_login(self) -> None:
        if not self._is_password_login_enabled():
            self._send_json(
                403,
                {
                    "error": self._msg(
                        "已禁用本地密码登录，请使用 SSO 登录",
                        "Password login is disabled; please sign in with SSO",
                    )
                },
            )
            return
        client_ip = self._effective_client_ip()
        blocked, retry_after, scope = self.state.rate_limiter.check_block(client_ip)
        if blocked:
            self._send_rate_limited(retry_after, scope)
            return
        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})
            return
        password = str(body.get("password") or "")
        info: dict[str, Any] = {}
        ok = False
        with acquire_auth_slot(timeout=2.0) as acquired:
            if not acquired:
                self._send_json(
                    429,
                    {
                        "error": self._msg(
                            "认证请求过于频繁，请稍后再试",
                            "Too many concurrent authentication attempts; please retry shortly",
                        ),
                        "retry_after": 2,
                        "locked_scope": "busy",
                    },
                    extra_headers=[("Retry-After", "2")],
                )
                return
            blocked, retry_after, scope = self.state.rate_limiter.check_block(client_ip)
            if blocked:
                self._send_rate_limited(retry_after, scope)
                return
            ok = verify_password(self.state.data_dir, password, _acquire_slot=False)
            totp_status = get_totp_status(self.state.data_dir)
            totp_code_in = str(body.get("totp_code") or "").strip()
            if ok and totp_status["enabled"]:
                if not totp_code_in:
                    self._send_json(
                        200,
                        {"authenticated": False, "totp_required": True},
                        compress=False,
                    )
                    return
                ok = verify_totp_or_recovery(self.state.data_dir, totp_code_in)
            if ok:
                self.state.rate_limiter.record_success(client_ip)
            else:
                info = self.state.rate_limiter.record_failure(client_ip)

        if not ok:
            if info["locked"]:
                sys.stdout.write(
                    f"[admin] Auth lockout triggered from {client_ip} "
                    f"(scope={info['scope']}, retry_after={info['retry_after']}s, strikes={info['strikes']})\n"
                )
                dispatch_event_async(
                    self.state.data_dir,
                    "admin_lockout",
                    "Admin console login locked",
                    f"Brute-force protection engaged from {client_ip} (scope={info['scope']}, retry_after={info['retry_after']}s).",
                    dedupe_key=f"{client_ip}:{info['scope']}",
                )
            else:
                sys.stdout.write(
                    f"[admin] Failed login from {client_ip} "
                    f"(ip_fails={info['ip_failures']}/{self.state.rate_limiter.max_failures}, "
                    f"global_fails={info['global_failures']}/{self.state.rate_limiter.global_max_failures})\n"
                )
            sys.stdout.flush()
            if info["delay_seconds"] > 0:
                time.sleep(info["delay_seconds"])
            if info["locked"]:
                wait_str = _format_wait_duration(info["retry_after"], self._req_lang())
                self._send_json(
                    401,
                    {
                        "error": self._msg(
                            f"密码错误，已触发防暴力破解保护，请 {wait_str} 后再试",
                            f"Incorrect password; login locked for {wait_str}",
                        ),
                        "remaining_attempts": 0,
                        "retry_after": info["retry_after"],
                        "locked_scope": info["scope"],
                    },
                    extra_headers=[("Retry-After", str(info["retry_after"]))],
                )
            else:
                rem = min(info["ip_remaining"], info["global_remaining"])
                self._send_json(
                    401,
                    {
                        "error": self._msg(
                            f"密码错误（还可尝试 {rem} 次）",
                            f"Incorrect password ({rem} attempt(s) remaining)",
                        ),
                        "remaining_attempts": rem,
                    },
                )
            return
        cookie_val, csrf_token = issue_session(self.state.session_secret, SESSION_TTL_SECONDS)
        record_audit_event(self.state.data_dir, "login", client_ip, "Web Admin sign-in")
        eff_https = self._is_effective_https()
        cookie_header = (
            f"{self._srv().SESSION_COOKIE_NAME}={cookie_val}; HttpOnly; SameSite=Strict; "
            f"Path=/; Max-Age={SESSION_TTL_SECONDS}"
        )
        extra_headers: list[tuple[str, str]] = []
        if self._is_sso_logged_out():
            clear_sso_logout = f"{SSO_LOGGED_OUT_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            if eff_https:
                clear_sso_logout += "; Secure"
            extra_headers.append(("Set-Cookie", clear_sso_logout))
        if eff_https:
            cookie_header += "; Secure"
        extra_headers.append(("Set-Cookie", cookie_header))
        self._send_json(
            200,
            {
                "authenticated": True,
                "setup_mode": self.state.is_setup_mode(),
                "csrf_token": csrf_token,
            },
            extra_headers=extra_headers,
        )

    def _handle_sso_login(self) -> None:
        self._drain_optional_body()
        sso_cfg = self.state.sso_config
        ctx = self._resolve_proxy_context()
        if not sso_cfg.enabled:
            self._send_json(
                403,
                {
                    "error": self._msg(
                        "SSO 登录未启用",
                        "SSO authentication is not enabled",
                    )
                },
            )
            return
        if not ctx.trusted_peer:
            self._send_json(
                403,
                {
                    "error": self._msg(
                        "请求来源不在可信代理列表中",
                        "Request did not originate from a trusted proxy",
                    )
                },
            )
            return
        if not ctx.sso_user:
            self._send_json(
                401,
                {
                    "error": self._msg(
                        "缺少 SSO 身份请求头",
                        "Missing SSO identity header",
                    )
                },
            )
            return
        if not ctx.sso_allowed:
            self._send_json(
                403,
                {
                    "error": self._msg(
                        "当前 SSO 用户不在允许登录列表中",
                        "SSO user is not in the allowlist",
                    )
                },
            )
            return
        cookie_val, csrf_token = issue_session(
            self.state.session_secret,
            SESSION_TTL_SECONDS,
            auth_method="sso",
            subject=ctx.sso_user,
        )
        record_audit_event(
            self.state.data_dir,
            "login",
            f"sso:{ctx.sso_user}@{ctx.effective_client_ip}",
            "Web Admin SSO sign-in",
        )
        eff_https = self._is_effective_https()
        cookie_header = (
            f"{self._srv().SESSION_COOKIE_NAME}={cookie_val}; HttpOnly; SameSite=Strict; "
            f"Path=/; Max-Age={SESSION_TTL_SECONDS}"
        )
        clear_sso_logout = f"{SSO_LOGGED_OUT_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        if eff_https:
            cookie_header += "; Secure"
            clear_sso_logout += "; Secure"
        self._send_json(
            200,
            {
                "authenticated": True,
                "setup_mode": self.state.is_setup_mode(),
                "csrf_token": csrf_token,
                "auth_mode": "sso",
                "sso_user": ctx.sso_user,
            },
            extra_headers=[
                ("Set-Cookie", clear_sso_logout),
                ("Set-Cookie", cookie_header),
            ],
        )

    def _handle_logout(self) -> None:
        cookie_val = self._get_session_cookie_value()
        claims = self._get_session_claims()
        if claims is not None:
            csrf = str(claims["csrf"])
            provided = self.headers.get("X-CSRF-Token", "")
            if not provided or not hmac.compare_digest(provided, csrf):
                self._send_json(
                    403,
                    {
                        "error": self._msg(
                            "CSRF 校验失败，请刷新页面重试",
                            "CSRF validation failed; please refresh and try again",
                        )
                    },
                )
                return
            self.state.revoke_session_token(cookie_val, exp=claims.get("exp"))
            client_ip = self._effective_client_ip()
            actor = (
                f"sso:{claims['sub']}@{client_ip}"
                if claims["auth"] == "sso" and claims["sub"]
                else client_ip
            )
            record_audit_event(self.state.data_dir, "logout", actor, "Web Admin sign-out")
        try:
            self._read_json_body()
        except Exception:
            pass
        eff_https = self._is_effective_https()
        cookie_header = f"{self._srv().SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        if eff_https:
            cookie_header += "; Secure"
        extra_headers: list[tuple[str, str]] = [("Set-Cookie", cookie_header)]
        if (claims is not None and claims["auth"] == "sso") or self.state.sso_config.enabled:
            sso_logout_hdr = (
                f"{SSO_LOGGED_OUT_COOKIE_NAME}=1; HttpOnly; SameSite=Strict; "
                f"Path=/; Max-Age={SESSION_TTL_SECONDS}"
            )
            if eff_https:
                sso_logout_hdr += "; Secure"
            extra_headers.append(("Set-Cookie", sso_logout_hdr))
        self._send_json(
            200,
            {"authenticated": False},
            extra_headers=extra_headers,
        )

    def _handle_change_password(self) -> None:
        if not self._is_password_login_enabled():
            self._send_json(
                403,
                {
                    "error": self._msg(
                        "当前已禁用本地密码登录（纯 SSO 模式），无法修改本地密码",
                        "Password login is disabled (SSO-only mode); local password cannot be changed",
                    )
                },
            )
            return
        client_ip = self._effective_client_ip()
        blocked, retry_after, scope = self.state.rate_limiter.check_block(client_ip)
        if blocked:
            self._send_rate_limited(retry_after, scope)
            return
        body = self._read_json_body()
        current_password = str(body.get("current_password") or "")
        new_password = str(body.get("new_password") or "")
        info: dict[str, Any] = {}
        new_secret = ""
        wrong_current = False
        with acquire_auth_slot(timeout=2.0) as acquired:
            if not acquired:
                self._send_json(
                    429,
                    {
                        "error": self._msg(
                            "认证请求过于频繁，请稍后再试",
                            "Too many concurrent authentication attempts; please retry shortly",
                        ),
                        "retry_after": 2,
                        "locked_scope": "busy",
                    },
                    extra_headers=[("Retry-After", "2")],
                )
                return
            blocked, retry_after, scope = self.state.rate_limiter.check_block(client_ip)
            if blocked:
                self._send_rate_limited(retry_after, scope)
                return
            try:
                new_secret = change_admin_password(
                    self.state.data_dir,
                    current_password,
                    new_password,
                    _acquire_slot=False,
                )
            except PermissionError:
                wrong_current = True
                info = self.state.rate_limiter.record_failure(client_ip)
            else:
                self.state.rate_limiter.record_success(client_ip)

        if wrong_current:
            if info["locked"]:
                sys.stdout.write(
                    f"[admin] Auth lockout triggered on password change from {client_ip} "
                    f"(scope={info['scope']}, retry_after={info['retry_after']}s, strikes={info['strikes']})\n"
                )
            else:
                sys.stdout.write(
                    f"[admin] Failed password change verification from {client_ip} "
                    f"(ip_fails={info['ip_failures']}/{self.state.rate_limiter.max_failures}, "
                    f"global_fails={info['global_failures']}/{self.state.rate_limiter.global_max_failures})\n"
                )
            sys.stdout.flush()
            if info["delay_seconds"] > 0:
                time.sleep(info["delay_seconds"])
            if info["locked"]:
                wait_str = _format_wait_duration(info["retry_after"], self._req_lang())
                self._send_json(
                    403,
                    {
                        "error": self._msg(
                            f"当前密码不正确，已触发防暴力破解保护，请 {wait_str} 后再试",
                            f"Current password is incorrect; locked for {wait_str}",
                        ),
                        "remaining_attempts": 0,
                        "retry_after": info["retry_after"],
                        "locked_scope": info["scope"],
                    },
                    extra_headers=[("Retry-After", str(info["retry_after"]))],
                )
            else:
                rem = min(info["ip_remaining"], info["global_remaining"])
                self._send_json(
                    403,
                    {
                        "error": self._msg(
                            f"当前密码不正确（还可尝试 {rem} 次）",
                            f"Current password is incorrect ({rem} attempt(s) remaining)",
                        ),
                        "remaining_attempts": rem,
                    },
                )
            return
        self.state.session_secret = new_secret
        self.state.clear_revoked_sessions()
        cookie_val, csrf_token = issue_session(self.state.session_secret, SESSION_TTL_SECONDS)
        record_audit_event(
            self.state.data_dir,
            "password_change",
            self._audit_actor(),
            "Changed Web Admin password",
        )
        cookie_header = (
            f"{self._srv().SESSION_COOKIE_NAME}={cookie_val}; HttpOnly; SameSite=Strict; "
            f"Path=/; Max-Age={SESSION_TTL_SECONDS}"
        )
        if self._is_effective_https():
            cookie_header += "; Secure"
        self._send_json(
            200,
            {"ok": True, "csrf_token": csrf_token},
            extra_headers=[("Set-Cookie", cookie_header)],
        )

    def _handle_2fa_setup(self) -> None:
        self._drain_optional_body()
        setup = start_totp_setup(self.state.data_dir)
        qr_svg = _make_qr_svg(setup["otpauth_uri"])
        self._send_json(200, {**setup, "qr_svg": qr_svg}, compress=False)

    def _handle_2fa_enable(self) -> None:
        body = self._read_json_body()
        code = str(body.get("code") or "").strip()
        recovery_codes = enable_totp(self.state.data_dir, code)
        record_audit_event(self.state.data_dir, "2fa_enable", self._audit_actor(), "Enabled TOTP 2FA")
        self._send_json(200, {"ok": True, "recovery_codes": recovery_codes}, compress=False)

    def _handle_2fa_disable(self) -> None:
        if not self._is_password_login_enabled():
            raise PermissionError(
                self._msg(
                    "当前已禁用本地密码登录（纯 SSO 模式），无法通过密码关闭 2FA；请使用 relay-cli 管理",
                    "Password login is disabled (SSO-only mode); cannot disable 2FA with a password. Use relay-cli instead",
                )
            )
        body = self._read_json_body()
        cur_pw = str(body.get("password") or "")
        if not verify_password(self.state.data_dir, cur_pw):
            raise PermissionError(self._msg("当前密码错误", "Current password is incorrect"))
        disable_totp(self.state.data_dir)
        record_audit_event(self.state.data_dir, "2fa_disable", self._audit_actor(), "Disabled TOTP 2FA")
        self._send_json(200, {"ok": True})

    def _handle_get_auth(self) -> None:
        auth_path = self.state.data_dir / "auth.json"
        if not auth_path.is_file():
            self._send_json(200, {"users": []}, compress=False)
            return
        payload = json.loads(auth_path.read_text(encoding="utf-8"))
        self._send_json(200, {"users": payload.get("users", [])}, compress=False)

    def _handle_put_auth(self) -> None:
        body = self._read_json_body()
        raw_users = body.get("users")
        if not isinstance(raw_users, list) or not raw_users:
            raise ValueError(
                self._msg(
                    "至少需要保留 1 个局域网认证账号",
                    "Keep at least 1 LAN authentication account",
                )
            )
        cleaned: list[dict[str, str]] = []
        seen: set[str] = set()
        for idx, entry in enumerate(raw_users):
            if not isinstance(entry, dict):
                raise ValueError(
                    self._msg(f"users[{idx}] 格式无效", f"Invalid format for users[{idx}]")
                )
            raw_u = str(entry.get("username") or "")
            u = raw_u.strip()
            p = str(entry.get("password") or "")
            if not u or not p:
                raise ValueError(
                    self._msg(
                        f"users[{idx}] 用户名和密码不能为空",
                        f"Username and password cannot be empty for users[{idx}]",
                    )
                )
            if u in seen:
                raise ValueError(self._msg(f"重复的用户名: {u}", f"Duplicate username: {u}"))
            cred_err = _validate_lan_credential(raw_u, p)
            if cred_err == "invalid_username":
                raise ValueError(
                    self._msg(
                        f"users[{idx}] 用户名不能包含 ':' 或控制字符且长度不超过 128",
                        f"Username for users[{idx}] must be <=128 chars without ':' or control characters",
                    )
                )
            if cred_err == "invalid_password":
                raise ValueError(
                    self._msg(
                        f"users[{idx}] 密码不能包含控制字符且长度不超过 256",
                        f"Password for users[{idx}] must be <=256 chars without control characters",
                    )
                )
            seen.add(u)
            cleaned.append({"username": u, "password": p})

        with self.state.mutation_guard():
            auth_path = self.state.data_dir / "auth.json"
            had_old = auth_path.is_file()
            old_text = auth_path.read_text(encoding="utf-8") if had_old else ""
            write_secure_file(auth_path, json.dumps({"users": cleaned}, indent=2, ensure_ascii=False) + "\n")

            reloaded = False
            if not self.state.is_setup_mode():
                try:
                    res = sync_once(self.state.data_dir, self.state.sing_box_bin)
                    if res.changed:
                        reloaded = self._srv()._signal_supervisor(signal.SIGUSR1)
                except Exception as exc:
                    if had_old:
                        write_secure_file(auth_path, old_text)
                    else:
                        auth_path.unlink(missing_ok=True)
                    raise RuntimeError(
                        self._msg(
                            f"应用新账号失败（已回滚）: {exc}",
                            f"Failed to apply updated accounts (rolled back): {exc}",
                        )
                    ) from exc

            record_audit_event(
                self.state.data_dir,
                "auth_save",
                self._audit_actor(),
                f"Updated {len(cleaned)} LAN auth account(s)",
            )
            self._send_json(200, {"ok": True, "reloaded": reloaded, "users": cleaned})
