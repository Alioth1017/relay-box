"""Active health guard and stable auto-failover controller using loopback clash_api."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.builder import select_nodes_for_region, write_secure_file_if_changed
from app.clash_client import extract_region_selectors
from app.clash_client import get_proxies as clash_get_proxies
from app.clash_client import measure_delay as clash_measure_delay
from app.clash_client import select_proxy as clash_select_proxy
from app.fetcher import load_region_cache
from app.notifier import dispatch_event_async

FAILOVER_STATE_FILENAME = "failover_state.json"
_MAX_RECENT_EVENTS = 20


def _iso_utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _default_state() -> dict[str, Any]:
    return {
        "last_check_at": "",
        "groups": {},
        "recent_events": [],
    }


def _resolve_candidate_remarks(
    data_dir: Path,
    region: dict[str, Any] | None,
    group_name: str,
    candidates: list[str],
) -> dict[str, str]:
    """Map selector candidate tags (e.g. 'jp#1', 'jp-hop#2') to upstream node remarks."""
    if region is None or not candidates:
        return {}
    region_tag = str(region.get("tag") or "").strip().lower()
    if not region_tag:
        return {}
    cached_nodes = load_region_cache(data_dir / "cache", region_tag)
    if not cached_nodes:
        return {}
    try:
        ordered = select_nodes_for_region(cached_nodes, region)
    except RuntimeError:
        return {}
    mapping: dict[str, str] = {}
    for cand in candidates:
        if "#" in cand:
            _, suffix = cand.rsplit("#", 1)
            if suffix.isdigit():
                idx = int(suffix) - 1
                if 0 <= idx < len(ordered):
                    mapping[cand] = str(ordered[idx].remark)
        elif cand == group_name and ordered:
            mapping[cand] = str(ordered[0].remark)
    return mapping


def load_failover_state(data_dir: Path) -> dict[str, Any]:
    """Load persisted failover health state from `data_dir/failover_state.json`."""
    path = data_dir / FAILOVER_STATE_FILENAME
    if not path.is_file():
        return _default_state()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return _default_state()
        groups = raw.get("groups")
        events = raw.get("recent_events")
        return {
            "last_check_at": str(raw.get("last_check_at") or ""),
            "groups": groups if isinstance(groups, dict) else {},
            "recent_events": events[:_MAX_RECENT_EVENTS] if isinstance(events, list) else [],
        }
    except (OSError, json.JSONDecodeError):
        return _default_state()


def _save_failover_state(data_dir: Path, state: dict[str, Any]) -> None:
    path = data_dir / FAILOVER_STATE_FILENAME
    write_secure_file_if_changed(path, json.dumps(state, indent=2, ensure_ascii=False) + "\n")


class HealthGuard:
    """Periodically probe active selector candidates and failover cleanly without flapping."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state: dict[str, Any] | None = None

    def _ensure_loaded(self, data_dir: Path) -> dict[str, Any]:
        if self._state is None:
            self._state = load_failover_state(data_dir)
        return self._state

    def check_once(
        self,
        data_dir: Path,
        settings: dict[str, Any],
        clash_secret: str,
        *,
        log_fn: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Run a single health check cycle across multi-candidate selector groups."""
        clash_port = int(settings.get("clash_api_port", 0) or 0)
        enabled = bool(settings.get("failover_enabled", False))
        threshold = max(1, int(settings.get("failover_threshold", 3) or 3))
        timeout_ms = max(500, int(settings.get("failover_timeout_ms", 5000) or 5000))

        with self._lock:
            state = self._ensure_loaded(data_dir)
            if not enabled or clash_port <= 0 or not clash_secret:
                return json.loads(json.dumps(state))

            active_regions = [r for r in (settings.get("regions") or []) if r.get("enabled", True)]
            regions_by_tag = {str(r["tag"]).strip().lower(): r for r in active_regions if r.get("tag")}
            region_tags = [str(r["tag"]) for r in active_regions]
            proxies_payload = clash_get_proxies(clash_port, clash_secret)
            selectors = extract_region_selectors(proxies_payload, region_tags)

            now_iso = _iso_utc_now()
            state["last_check_at"] = now_iso
            groups_map: dict[str, Any] = state.setdefault("groups", {})
            recent_events: list[dict[str, Any]] = state.setdefault("recent_events", [])

            active_group_names: set[str] = set()
            for region_tag, info in selectors.items():
                candidates = [str(c) for c in (info.get("all") or []) if str(c)]
                if not info.get("selectable") or len(candidates) <= 1:
                    continue
                group_name = str(info.get("selector_group") or region_tag)
                active_group_names.add(group_name)
                current = str(info.get("now") or candidates[0])
                cand_remarks = _resolve_candidate_remarks(
                    data_dir,
                    regions_by_tag.get(str(region_tag).strip().lower()),
                    group_name,
                    candidates,
                )
                g_state = groups_map.get(group_name)
                if not isinstance(g_state, dict):
                    g_state = {
                        "region": region_tag,
                        "group": group_name,
                        "active_candidate": current,
                        "candidate_remarks": {},
                        "consecutive_failures": 0,
                        "last_delay_ms": None,
                        "last_check_at": "",
                        "last_error": "",
                    }
                g_state["region"] = region_tag
                g_state["group"] = group_name
                g_state["active_candidate"] = current
                g_state["last_check_at"] = now_iso
                existing_remarks = g_state.get("candidate_remarks")
                if cand_remarks:
                    g_state["candidate_remarks"] = cand_remarks
                elif not isinstance(existing_remarks, dict):
                    g_state["candidate_remarks"] = {}

                delay_ms = clash_measure_delay(clash_port, clash_secret, current, timeout_ms=timeout_ms)
                if delay_ms is not None and delay_ms > 0:
                    g_state["consecutive_failures"] = 0
                    g_state["last_delay_ms"] = int(delay_ms)
                    g_state["last_error"] = ""
                    groups_map[group_name] = g_state
                    continue

                fails = int(g_state.get("consecutive_failures") or 0) + 1
                g_state["consecutive_failures"] = fails
                g_state["last_delay_ms"] = None
                g_state["last_error"] = "health probe timeout"

                if fails >= threshold:
                    best_cand = ""
                    best_delay: int | None = None
                    for cand in candidates:
                        if cand == current:
                            continue
                        cand_delay = clash_measure_delay(
                            clash_port, clash_secret, cand, timeout_ms=timeout_ms
                        )
                        if cand_delay is not None and cand_delay > 0 and (
                            best_delay is None or cand_delay < best_delay
                        ):
                            best_cand = cand
                            best_delay = int(cand_delay)

                    if best_cand:
                        clash_select_proxy(clash_port, clash_secret, group_name, best_cand)
                        effective_remarks = (
                            g_state["candidate_remarks"]
                            if isinstance(g_state.get("candidate_remarks"), dict)
                            else {}
                        )
                        event = {
                            "ts": now_iso,
                            "region": region_tag,
                            "group": group_name,
                            "from_candidate": current,
                            "to_candidate": best_cand,
                            "from_remark": str(effective_remarks.get(current) or ""),
                            "to_remark": str(effective_remarks.get(best_cand) or ""),
                            "delay_ms": best_delay,
                        }
                        recent_events.insert(0, event)
                        del recent_events[_MAX_RECENT_EVENTS:]
                        g_state["active_candidate"] = best_cand
                        g_state["consecutive_failures"] = 0
                        g_state["last_delay_ms"] = best_delay
                        g_state["last_error"] = ""
                        msg = (
                            f"[health_guard] Failover {group_name}: {current} -> {best_cand} "
                            f"({best_delay}ms) after {fails} consecutive failure(s)"
                        )
                        if log_fn is not None:
                            log_fn(msg)
                        from app.audit_log import record_audit_event

                        record_audit_event(
                            data_dir,
                            "node_failover",
                            "system",
                            f"{group_name}: {current} -> {best_cand} ({best_delay}ms)",
                        )
                        dispatch_event_async(
                            data_dir,
                            "node_failover",
                            f"Node failover triggered ({region_tag})",
                            f"Switched {group_name} from {current} to {best_cand} ({best_delay}ms) after {fails} consecutive failed probes.",
                            dedupe_key=f"{group_name}:{best_cand}",
                        )
                    else:
                        g_state["last_error"] = "no healthy backup candidate available"
                        if log_fn is not None:
                            log_fn(
                                f"[health_guard] {group_name} failed {fails}x on {current}; no healthy candidate found"
                            )

                groups_map[group_name] = g_state

            for stale in [k for k in list(groups_map.keys()) if k not in active_group_names]:
                groups_map.pop(stale, None)

            _save_failover_state(data_dir, state)
            return json.loads(json.dumps(state))
