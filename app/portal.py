"""Zero-JS read-only Guest Subscription Portal rendered strictly from subscription metadata."""

from __future__ import annotations

import base64
import html
import io
from urllib.parse import quote


def _fmt_bytes(n: int) -> str:
    val = float(max(0, int(n)))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.2f} TB"


def _qr_data_uri(text: str) -> str:
    try:
        import segno

        buf = io.BytesIO()
        segno.make(text, error="m").save(buf, kind="svg", xmldecl=False, border=2, scale=4)
        svg = buf.getvalue().decode("utf-8")
        return "data:image/svg+xml;charset=utf-8," + quote(svg, safe="")
    except Exception:
        return ""


def render_portal_html(
    *,
    name: str,
    enabled: bool,
    disabled_reason: str,
    upload_bytes: int,
    download_bytes: int,
    limit_bytes: int,
    expires_at: str,
    base_sub_url: str,
    lang: str = "en",
) -> str:
    """Render a self-contained, zero-JS HTML guest subscription status page."""
    is_zh = str(lang or "").lower().startswith("zh")
    t = (
        {
            "title": "订阅状态",
            "active": "正常可用",
            "paused": "已暂停",
            "reason_expired": "已过期",
            "reason_quota": "流量已用尽",
            "usage": "本月已用流量",
            "unlimited": "不限量",
            "expiry": "到期时间",
            "never": "长期有效",
            "feeds": "客户端订阅地址",
            "quick_import": "一键导入客户端",
            "qr_hint": "使用代理客户端扫码导入（RelayBox / Clash / v2rayN / sing-box / Shadowrocket / Surge / Loon）",
            "footer": "只读访客视图 · 仅展示当前订阅状态",
        }
        if is_zh
        else {
            "title": "Subscription Status",
            "active": "Active",
            "paused": "Paused",
            "reason_expired": "Expired",
            "reason_quota": "Quota exceeded",
            "usage": "Monthly Usage",
            "unlimited": "Unlimited",
            "expiry": "Expires",
            "never": "Never",
            "feeds": "Subscription Feeds",
            "quick_import": "Quick Import",
            "qr_hint": "Scan with your proxy client (RelayBox / Clash / v2rayN / sing-box / Shadowrocket / Surge / Loon)",
            "footer": "Read-only guest view · Shows only this subscription",
        }
    )

    used_total = max(0, int(upload_bytes)) + max(0, int(download_bytes))
    if limit_bytes > 0:
        pct = min(100.0, (used_total / float(limit_bytes)) * 100.0)
        usage_summary = f"{_fmt_bytes(used_total)} / {_fmt_bytes(limit_bytes)} ({pct:.1f}%)"
    else:
        pct = 0.0
        usage_summary = f"{_fmt_bytes(used_total)} / {t['unlimited']}"

    status_label = t["active"] if enabled else t["paused"]
    if not enabled and disabled_reason == "expired":
        status_label = f"{t['paused']} · {t['reason_expired']}"
    elif not enabled and disabled_reason == "quota_exceeded":
        status_label = f"{t['paused']} · {t['reason_quota']}"

    status_cls = "ok" if enabled else "warn"
    expiry_display = expires_at or t["never"]
    urls = [
        ("v2rayN / Universal", base_sub_url),
        ("Shadowrocket", f"{base_sub_url}?format=shadowrocket"),
        ("Clash / Mihomo", f"{base_sub_url}?format=clash"),
        ("sing-box", f"{base_sub_url}?format=singbox"),
        ("Surge 5+", f"{base_sub_url}?format=surge"),
        ("Loon", f"{base_sub_url}?format=loon"),
    ]
    sr_b64 = base64.urlsafe_b64encode(f"{base_sub_url}?format=shadowrocket".encode()).decode("ascii").rstrip("=")
    enc_name = quote(name, safe="")
    quick_links = [
        ("RelayBox", f"relaybox://import?url={quote(base_sub_url + '?format=singbox', safe='')}&name={enc_name}"),
        ("Clash", f"clash://install-config?url={quote(base_sub_url + '?format=clash', safe='')}&name={enc_name}"),
        ("sing-box", f"sing-box://import-remote-profile?url={quote(base_sub_url + '?format=singbox', safe='')}#{enc_name}"),
        ("Shadowrocket", f"shadowrocket://add/sub://{sr_b64}?remark={enc_name}"),
        ("Surge", f"surge:///install-config?url={quote(base_sub_url + '?format=surge', safe='')}"),
        ("Loon", f"loon://import?sub={quote(base_sub_url + '?format=loon', safe='')}"),
    ]
    quick_html = "".join(
        f'<a class="qbtn" href="{html.escape(href, quote=True)}">{html.escape(label)}</a>'
        for label, href in quick_links
    )
    qr_uri = _qr_data_uri(base_sub_url)
    qr_block = (
        f'<div class="qr"><img src="{html.escape(qr_uri, quote=True)}" alt="Subscription QR" width="180" height="180"><p>{html.escape(t["qr_hint"])}</p></div>'
        if qr_uri
        else ""
    )
    feeds_html = "".join(
        f'<div class="feed"><span class="lbl">{html.escape(label)}</span><code>{html.escape(url)}</code></div>'
        for label, url in urls
    )
    bar_html = (
        f'<div class="bar"><div class="fill" style="width:{pct:.1f}%"></div></div>'
        if limit_bytes > 0
        else ""
    )

    return f"""<!doctype html>
<html lang="{'zh-CN' if is_zh else 'en'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(name)} · {html.escape(t['title'])}</title>
<style>
:root{{color-scheme:light dark;--bg:#f4f7f8;--card:#fff;--text:#112229;--muted:#5b7179;--border:#d8e3e6;--accent:#0b847a;--ok:#0f766e;--warn:#b45309;--code:#eef3f4}}
@media(prefers-color-scheme:dark){{:root{{--bg:#0d1519;--card:#142127;--text:#e6f0f2;--muted:#8fa5ad;--border:#243841;--accent:#2dd4bf;--ok:#2dd4bf;--warn:#fbbf24;--code:#0f1a1f}}}}
*{{box-sizing:border-box}}
body{{margin:0;padding:24px 16px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.5}}
.card{{max-width:600px;margin:0 auto;background:var(--card);border:1px solid var(--border);border-radius:14px;padding:24px;box-shadow:0 8px 28px rgba(0,0,0,.06)}}
.head{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:18px}}
h1{{margin:0;font-size:1.25rem}}
.badge{{padding:4px 10px;border-radius:999px;font-size:.82rem;font-weight:600;border:1px solid currentColor}}
.badge.ok{{color:var(--ok)}}.badge.warn{{color:var(--warn)}}
.grid{{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:18px}}
@media(max-width:480px){{.grid{{grid-template-columns:1fr}}}}
.stat{{padding:12px;border:1px solid var(--border);border-radius:10px}}
.lbl{{display:block;font-size:.78rem;color:var(--muted);margin-bottom:4px}}
.val{{font-weight:600;font-size:.95rem;word-break:break-word}}
.bar{{margin-top:8px;height:7px;background:var(--code);border-radius:999px;overflow:hidden}}
.fill{{height:100%;background:var(--accent)}}
.qr{{text-align:center;margin:16px 0;padding:14px;border:1px solid var(--border);border-radius:10px;background:#fff;color:#334}}
.qr img{{display:block;margin:0 auto}}.qr p{{margin:8px 0 0;font-size:.8rem}}
h2{{font-size:.95rem;margin:18px 0 10px}}
.feed{{margin-bottom:10px}}
.feed code{{display:block;padding:8px 10px;border-radius:8px;background:var(--code);font-size:.78rem;word-break:break-all;border:1px solid var(--border)}}
.qrow{{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px}}
.qbtn{{display:inline-flex;align-items:center;padding:6px 12px;border-radius:8px;border:1px solid var(--border);background:var(--code);color:var(--text);text-decoration:none;font-size:.82rem;font-weight:600}}
.qbtn:hover{{border-color:var(--accent);color:var(--accent)}}
footer{{margin-top:18px;font-size:.76rem;color:var(--muted);text-align:center}}
</style>
</head>
<body>
<main class="card">
  <div class="head">
    <h1>{html.escape(name)}</h1>
    <span class="badge {status_cls}">{html.escape(status_label)}</span>
  </div>
  <div class="grid">
    <div class="stat">
      <span class="lbl">{html.escape(t['usage'])}</span>
      <span class="val">{html.escape(usage_summary)}</span>
      {bar_html}
    </div>
    <div class="stat">
      <span class="lbl">{html.escape(t['expiry'])}</span>
      <span class="val">{html.escape(expiry_display)}</span>
    </div>
  </div>
  {qr_block}
  <h2>{html.escape(t['quick_import'])}</h2>
  <div class="qrow">{quick_html}</div>
  <h2>{html.escape(t['feeds'])}</h2>
  {feeds_html}
  <footer>{html.escape(t['footer'])}</footer>
</main>
</body>
</html>
"""
