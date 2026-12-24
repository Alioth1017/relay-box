"""Internal loopback-only client for sing-box clash_api (never exposed directly to browsers)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import quote, urlencode

DEFAULT_CLASH_API_PORT = 20891
MAX_API_BYTES = 2 * 1024 * 1024  # 2 MB
REQUEST_TIMEOUT_SECONDS = 3.0


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redirects are disallowed on internal clash_api calls",
            headers,
            fp,
        )


def _request_json(
    port: int,
    secret: str,
    method: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    timeout: float = REQUEST_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    if not (1 <= int(port) <= 65535):
        raise ValueError(f"Invalid clash_api port: {port!r}")
    if not path.startswith("/"):
        raise ValueError("clash_api path must start with '/'")

    url = f"http://127.0.0.1:{int(port)}{path}"
    headers: dict[str, str] = {"Accept": "application/json"}
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(_NoRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(MAX_API_BYTES)
    if not raw:
        return {}
    parsed = json.loads(raw.decode("utf-8", errors="replace"))
    return parsed if isinstance(parsed, dict) else {}


def get_proxies(port: int, secret: str, *, timeout: float = REQUEST_TIMEOUT_SECONDS) -> dict[str, Any]:
    return _request_json(port, secret, "GET", "/proxies", timeout=timeout)


def get_connections(port: int, secret: str, *, timeout: float = REQUEST_TIMEOUT_SECONDS) -> dict[str, Any]:
    return _request_json(port, secret, "GET", "/connections", timeout=timeout)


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
        return int(round(delay))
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
        return int(round(delay))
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
        delay_ms = _latest_delay_ms(obj)
        if delay_ms is None and sel_obj is not obj:
            delay_ms = _latest_delay_ms(sel_obj)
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
            "all": all_items,
            "delay_ms": delay_ms,
            "candidate_delays": candidate_delays,
        }
    return out
