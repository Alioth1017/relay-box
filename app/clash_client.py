"""Internal loopback-only client for sing-box clash_api (never exposed directly to browsers)."""

from __future__ import annotations

import atexit
import http.client
import ipaddress
import json
import threading
import time
import urllib.error
from typing import Any
from urllib.parse import quote, urlencode

from app.http_utils import set_tcp_nodelay

DEFAULT_CLASH_API_PORT = 20891
MAX_API_BYTES = 2 * 1024 * 1024  # 2 MB
REQUEST_TIMEOUT_SECONDS = 3.0
_MAX_IDLE_PER_PORT = 4
_IDLE_TTL_SECONDS = 30.0
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "PUT"})

_POOL_LOCK = threading.Lock()
_IDLE_CONNS: dict[int, list[tuple[http.client.HTTPConnection, float]]] = {}


def _safe_close(conn: http.client.HTTPConnection) -> None:
    try:
        conn.close()
    except OSError:
        pass


def _close_all_conns() -> None:
    with _POOL_LOCK:
        buckets = list(_IDLE_CONNS.values())
        _IDLE_CONNS.clear()
    for bucket in buckets:
        for conn, _ in bucket:
            _safe_close(conn)


atexit.register(_close_all_conns)


def _acquire_conn(port: int, timeout: float) -> tuple[http.client.HTTPConnection, bool]:
    now = time.monotonic()
    expired: list[http.client.HTTPConnection] = []
    chosen: http.client.HTTPConnection | None = None
    with _POOL_LOCK:
        bucket = _IDLE_CONNS.get(port)
        while bucket:
            conn, idle_since = bucket.pop()
            if (now - idle_since) < _IDLE_TTL_SECONDS and conn.sock is not None:
                chosen = conn
                break
            expired.append(conn)
        if bucket is not None and not bucket:
            _IDLE_CONNS.pop(port, None)
    for conn in expired:
        _safe_close(conn)
    if chosen is not None:
        chosen.timeout = timeout
        try:
            chosen.sock.settimeout(timeout)
            set_tcp_nodelay(chosen.sock)
        except OSError:
            _safe_close(chosen)
            return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout), False
        return chosen, True
    return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout), False


def _release_conn(port: int, conn: http.client.HTTPConnection) -> None:
    if conn.sock is None:
        _safe_close(conn)
        return
    set_tcp_nodelay(conn.sock)
    with _POOL_LOCK:
        bucket = _IDLE_CONNS.setdefault(port, [])
        if len(bucket) >= _MAX_IDLE_PER_PORT:
            close_it = True
        else:
            bucket.append((conn, time.monotonic()))
            close_it = False
    if close_it:
        _safe_close(conn)


def _request_json(
    port: int,
    secret: str,
    method: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    timeout: float = REQUEST_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    port_num = int(port)
    if not (1 <= port_num <= 65535):
        raise ValueError(f"Invalid clash_api port: {port!r}")
    if not path.startswith("/"):
        raise ValueError("clash_api path must start with '/'")

    headers: dict[str, str] = {"Accept": "application/json", "Connection": "keep-alive"}
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
    body: bytes | None = None
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"

    url = f"http://127.0.0.1:{port_num}{path}"
    method_upper = method.upper()
    last_exc: Exception | None = None
    for attempt in range(2):
        conn, reused = _acquire_conn(port_num, timeout)
        should_release = False
        try:
            conn.request(method_upper, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_API_BYTES + 1)
            if len(raw) > MAX_API_BYTES:
                raise ValueError("clash_api response exceeded maximum size")
            if 300 <= resp.status < 400:
                raise urllib.error.HTTPError(
                    url,
                    resp.status,
                    "Redirects are disallowed on internal clash_api calls",
                    resp.headers,
                    None,
                )
            if not resp.will_close:
                should_release = True
            if resp.status >= 400:
                raise urllib.error.HTTPError(
                    url,
                    resp.status,
                    resp.reason or f"HTTP {resp.status}",
                    resp.headers,
                    None,
                )
            if not raw:
                return {}
            parsed = json.loads(raw.decode("utf-8", errors="replace"))
            return parsed if isinstance(parsed, dict) else {}
        except (
            http.client.RemoteDisconnected,
            http.client.BadStatusLine,
            http.client.CannotSendRequest,
            http.client.ResponseNotReady,
            BrokenPipeError,
            ConnectionResetError,
        ) as exc:
            should_release = False
            last_exc = exc
            if attempt == 0 and (reused or method_upper in _IDEMPOTENT_METHODS):
                continue
            raise
        except urllib.error.HTTPError:
            raise
        except Exception:
            should_release = False
            raise
        finally:
            if should_release:
                _release_conn(port_num, conn)
            else:
                _safe_close(conn)
    assert last_exc is not None
    raise last_exc


def get_proxies(port: int, secret: str, *, timeout: float = REQUEST_TIMEOUT_SECONDS) -> dict[str, Any]:
    return _request_json(port, secret, "GET", "/proxies", timeout=timeout)


def get_connections(port: int, secret: str, *, timeout: float = REQUEST_TIMEOUT_SECONDS) -> dict[str, Any]:
    return _request_json(port, secret, "GET", "/connections", timeout=timeout)


def close_connection(port: int, secret: str, conn_id: str, *, timeout: float = REQUEST_TIMEOUT_SECONDS) -> None:
    """Close an active connection by ID via clash_api DELETE /connections/{id}."""
    cid = str(conn_id or "").strip()
    if not cid or len(cid) > 128 or any(ch.isspace() or ch in {"/", "\\"} or ord(ch) < 32 or ord(ch) == 127 for ch in cid):
        raise ValueError("Invalid connection id")
    _request_json(port, secret, "DELETE", f"/connections/{quote(cid, safe='')}", timeout=timeout)


def _normalize_src_ip(raw_ip: Any) -> str:
    val = str(raw_ip or "").strip().split("%", 1)[0]
    if val.startswith("[") and val.endswith("]"):
        val = val[1:-1]
    if not val:
        return ""
    try:
        addr = ipaddress.ip_address(val)
    except ValueError:
        if val.lower().startswith("::ffff:") and "." in val:
            return val[7:]
        return val
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return ipaddress.IPv6Network(f"{addr}/64", strict=False).compressed
    return str(addr)


def summarize_subscription_ips(conn_payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Aggregate unique active source IPs and connection counts per subscription ID."""
    import re as _re

    sub_re = _re.compile(r"^(sub_[a-f0-9]{8}):")
    raw_conns = conn_payload.get("connections")
    if not isinstance(raw_conns, list):
        return {}
    buckets: dict[str, dict[str, Any]] = {}
    for item in raw_conns:
        if not isinstance(item, dict):
            continue
        raw_meta = item.get("metadata")
        meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
        sub_id = "default"
        for cand in (
            str(meta.get("user") or ""),
            str(item.get("rulePayload") or ""),
            str(meta.get("inboundUser") or ""),
        ):
            m = sub_re.match(cand.strip())
            if m:
                sub_id = m.group(1)
                break
        src_ip = _normalize_src_ip(meta.get("sourceIP"))
        bucket = buckets.setdefault(sub_id, {"ips": set(), "active_conns": 0})
        bucket["active_conns"] += 1
        if src_ip:
            bucket["ips"].add(src_ip)
    return {
        sid: {
            "online_ips": sorted(b["ips"]),
            "online_ip_count": len(b["ips"]),
            "active_conns": int(b["active_conns"]),
        }
        for sid, b in sorted(buckets.items())
    }


def summarize_connections(conn_payload: dict[str, Any], *, limit: int = 100) -> list[dict[str, Any]]:
    """Extract normalized active connection rows sorted by total transferred bytes descending."""
    import re as _re

    sub_re = _re.compile(r"^(sub_[a-f0-9]{8}):")
    raw_conns = conn_payload.get("connections")
    if not isinstance(raw_conns, list):
        return []
    rows: list[dict[str, Any]] = []
    for item in raw_conns:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("id") or "").strip()
        if not cid:
            continue
        raw_meta = item.get("metadata")
        meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
        sub_id = "default"
        for cand in (
            str(meta.get("user") or ""),
            str(item.get("rulePayload") or ""),
            str(meta.get("inboundUser") or ""),
        ):
            m = sub_re.match(cand.strip())
            if m:
                sub_id = m.group(1)
                break
        host = str(meta.get("host") or meta.get("destinationIP") or "").strip()
        port_raw = meta.get("destinationPort")
        try:
            dest_port = int(port_raw) if port_raw is not None and str(port_raw).isdigit() else 0
        except (TypeError, ValueError):
            dest_port = 0
        raw_chains = item.get("chains")
        chains: list[Any] = raw_chains if isinstance(raw_chains, list) else []
        rows.append(
            {
                "id": cid,
                "sub_id": sub_id,
                "source_ip": _normalize_src_ip(meta.get("sourceIP")),
                "host": host,
                "port": dest_port,
                "network": str(meta.get("network") or "").lower(),
                "rule": str(item.get("rule") or ""),
                "chains": [str(c) for c in chains[:5]],
                "upload": max(0, int(item.get("upload") or 0)),
                "download": max(0, int(item.get("download") or 0)),
                "start": str(item.get("start") or ""),
            }
        )
    rows.sort(key=lambda r: r["upload"] + r["download"], reverse=True)
    return rows[: max(1, min(500, int(limit)))]


def measure_delay(
    port: int,
    secret: str,
    outbound_tag: str,
    *,
    url: str = "https://www.gstatic.com/generate_204",
    timeout_ms: int = 4000,
) -> int | None:
    """Measure outbound latency via clash_api; returns milliseconds or None on timeout/error."""
    tag = str(outbound_tag or "").strip()
    if not tag:
        raise ValueError("outbound_tag cannot be empty")
    qs = urlencode({"url": url, "timeout": str(max(500, min(15000, int(timeout_ms))))})
    path = f"/proxies/{quote(tag, safe='')}/delay?{qs}"
    try:
        res = _request_json(port, secret, "GET", path, timeout=(timeout_ms / 1000.0) + 1.5)
    except Exception:
        return None
    delay = res.get("delay")
    if isinstance(delay, int) and delay >= 0:
        return delay
    if isinstance(delay, float) and delay >= 0:
        return round(delay)
    return None


def select_proxy(
    port: int,
    secret: str,
    group_tag: str,
    candidate_tag: str,
) -> None:
    """Switch active candidate inside a Selector outbound (validating membership first)."""
    group = str(group_tag or "").strip()
    candidate = str(candidate_tag or "").strip()
    if not group or not candidate:
        raise ValueError("group and candidate cannot be empty")

    proxies_data = get_proxies(port, secret)
    proxies_map = proxies_data.get("proxies")
    if not isinstance(proxies_map, dict) or group not in proxies_map:
        raise ValueError(f"Proxy group {group!r} not found")
    group_obj = proxies_map[group]
    if not isinstance(group_obj, dict):
        raise ValueError(f"Invalid proxy group payload for {group!r}")
    if str(group_obj.get("type") or "").lower() != "selector":
        raise ValueError(f"Proxy group {group!r} is not selectable (enable top_n > 1 for this region)")
    candidates = group_obj.get("all")
    if not isinstance(candidates, list) or candidate not in candidates:
        raise ValueError(f"Candidate {candidate!r} is not a member of group {group!r}")

    _request_json(
        port,
        secret,
        "PUT",
        f"/proxies/{quote(group, safe='')}",
        payload={"name": candidate},
    )


def _latest_delay_ms(proxy_obj: dict[str, Any]) -> int | None:
    history = proxy_obj.get("history")
    if not isinstance(history, list) or not history:
        return None
    last = history[-1]
    if not isinstance(last, dict):
        return None
    delay = last.get("delay")
    if isinstance(delay, (int, float)) and delay > 0:
        return round(delay)
    return None


def extract_region_selectors(
    proxies_payload: dict[str, Any],
    region_tags: list[str],
) -> dict[str, dict[str, Any]]:
    """Extract normalized selector/outbound state for active region tags."""
    proxies_map = proxies_payload.get("proxies")
    if not isinstance(proxies_map, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for tag in region_tags:
        obj = proxies_map.get(tag)
        if not isinstance(obj, dict):
            continue
        p_type = str(obj.get("type") or "")
        sel_tag = tag
        sel_obj = obj
        # When a region uses detour_exit + top_n > 1, the Selector sits on f"{tag}-hop".
        if p_type.lower() != "selector":
            hop_tag = f"{tag}-hop"
            hop_obj = proxies_map.get(hop_tag)
            if isinstance(hop_obj, dict) and str(hop_obj.get("type") or "").lower() == "selector":
                sel_tag = hop_tag
                sel_obj = hop_obj
                p_type = str(hop_obj.get("type") or "")
        all_items = [str(x) for x in (sel_obj.get("all") or [])] if isinstance(sel_obj.get("all"), list) else []
        now = str(sel_obj.get("now") or "") if sel_obj.get("now") else ""
        underlying_now = ""
        if now.endswith("-auto") and now in proxies_map and isinstance(proxies_map[now], dict):
            u_val = proxies_map[now].get("now")
            if u_val:
                underlying_now = str(u_val)
        delay_ms = _latest_delay_ms(obj)
        if delay_ms is None and sel_obj is not obj:
            delay_ms = _latest_delay_ms(sel_obj)
        if delay_ms is None and underlying_now and underlying_now in proxies_map and isinstance(proxies_map[underlying_now], dict):
            delay_ms = _latest_delay_ms(proxies_map[underlying_now])
        if delay_ms is None and now and now in proxies_map and isinstance(proxies_map[now], dict):
            delay_ms = _latest_delay_ms(proxies_map[now])
        candidate_delays: dict[str, int | None] = {}
        for item in all_items:
            if item in proxies_map and isinstance(proxies_map[item], dict):
                candidate_delays[item] = _latest_delay_ms(proxies_map[item])
        out[tag] = {
            "type": p_type,
            "selector_group": sel_tag,
            "selectable": p_type.lower() == "selector" and len(all_items) > 1,
            "now": now or sel_tag,
            "resolved_now": underlying_now or now or sel_tag,
            "all": all_items,
            "delay_ms": delay_ms,
            "candidate_delays": candidate_delays,
        }
    return out
