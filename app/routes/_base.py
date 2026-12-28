"""Typing-only base mixin declaring shared AdminHandler attributes and helpers for route mixins."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, BinaryIO

if TYPE_CHECKING:
    from http.client import HTTPMessage

    from app.admin_server import AdminState, ReusableThreadingHTTPServer, _ProxyContext

    class _RouteMixinBase:
        """Static type contract for mixins composed into AdminHandler (zero runtime cost)."""

        state: AdminState
        server: ReusableThreadingHTTPServer
        headers: HTTPMessage
        client_address: tuple[str, int]
        close_connection: bool
        wfile: BinaryIO

        @staticmethod
        def _srv() -> Any: ...

        def _resolve_proxy_context(self) -> _ProxyContext: ...

        def _is_trusted_proxy_peer(self) -> bool: ...

        def _is_effective_https(self) -> bool: ...

        def _effective_client_ip(self) -> str: ...

        def _is_password_login_enabled(self) -> bool: ...

        def _is_sso_logged_out(self) -> bool: ...

        def _audit_actor(self) -> str: ...

        def _security_headers(self) -> None: ...

        def _send_preencoded_json(
            self,
            status: int,
            raw_body: bytes,
            gz_body: bytes | None,
            *,
            extra_headers: list[tuple[str, str]] | None = None,
        ) -> None: ...

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            *,
            extra_headers: list[tuple[str, str]] | None = None,
            compress: bool = True,
        ) -> None: ...

        def _read_json_body(self, *, max_bytes: int = ...) -> dict[str, Any]: ...

        def _drain_optional_body(self) -> None: ...

        def _get_session_cookie_value(self) -> str: ...

        def _get_session_claims(self) -> dict[str, Any] | None: ...

        def _get_session_csrf(self) -> str | None: ...

        def _req_lang(self) -> str: ...

        def _msg(self, zh: str, en: str) -> str: ...

        def _require_auth(self, *, check_csrf: bool = False) -> str | None: ...

        def send_response(self, code: int, message: str | None = None) -> None: ...

        def send_header(self, keyword: str, value: str) -> None: ...

        def end_headers(self) -> None: ...

else:

    class _RouteMixinBase:
        """Zero-overhead runtime base class for route mixins."""
