"""Unified subscription parser auto-detecting Base64, plain URI, sing-box JSON, and Clash YAML."""

from __future__ import annotations

import json
import re
import sys

from app.parsers.clash_yaml import parse_clash_yaml
from app.parsers.models import ParsedNode, decode_base64_flexible
from app.parsers.singbox_json import parse_singbox_json
from app.parsers.uri import SUPPORTED_URI_SCHEMES, parse_uri_line

CLASH_PROXIES_RE = re.compile(r"(?m)^proxies\s*:")


def _try_parse_plain(text: str) -> list[ParsedNode] | None:
    """Attempt to parse already-decoded text as JSON, Clash YAML, or URI lines.

    Returns list of nodes when format matches, or None if text does not resemble any plain format.
    """
    stripped = text.lstrip("\ufeff").strip()
    if not stripped:
        return None

    # 1. Native sing-box JSON
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            return None
        if isinstance(data, dict) and isinstance(data.get("outbounds"), list):
            return parse_singbox_json(data)
        return None

    # 2. Clash / Mihomo YAML
    if CLASH_PROXIES_RE.search(stripped):
        return parse_clash_yaml(stripped)

    # 3. Plain-text share-link URIs
    lines = [line.strip() for line in stripped.splitlines() if line.strip()]
    has_supported_scheme = any(
        line.lower().startswith(SUPPORTED_URI_SCHEMES) for line in lines
    )
    if has_supported_scheme:
        nodes: list[ParsedNode] = []
        for idx, line in enumerate(lines, start=1):
            if not line.lower().startswith(SUPPORTED_URI_SCHEMES):
                continue
            try:
                node = parse_uri_line(line)
            except Exception as exc:
                print(
                    f"[parser] Warning: skipped malformed URI line #{idx}: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
                continue
            if node is not None:
                nodes.append(node)
        return nodes

    return None


def parse_subscription(raw_text: str, source_url: str = "") -> list[ParsedNode]:
    """Auto-detect subscription format and return all valid ParsedNode objects."""
    cleaned = raw_text.lstrip("\ufeff").strip()
    if not cleaned:
        raise ValueError("Subscription response is empty")

    nodes = _try_parse_plain(cleaned)
    if nodes is None:
        # Attempt Base64 decode and re-dispatch through plain format detection.
        try:
            decoded_text = decode_base64_flexible(cleaned).decode("utf-8", errors="replace")
        except ValueError as exc:
            raise ValueError(
                f"Unrecognized subscription format (not JSON, Clash YAML, URI list, or Base64): {exc}"
            ) from exc
        nodes = _try_parse_plain(decoded_text)
        if nodes is None:
            raise ValueError(
                "Base64-decoded subscription did not match JSON, Clash YAML, or supported URI schemes"
            )

    if not nodes:
        raise ValueError("No valid proxy nodes found in subscription")

    if source_url:
        for node in nodes:
            node.source_url = source_url
    return nodes
