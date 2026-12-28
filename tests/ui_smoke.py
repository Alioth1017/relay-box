#!/usr/bin/env python3
"""Isolated Playwright headless Chromium UI regression suite for relay-box (zero outbound network)."""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import time
import uuid

ADMIN_PASSWORD = "UiSmokePassword123!"
WG_CONF_SAMPLE = """[Interface]
PrivateKey = oA6e6rY2wK1Q0yT+v7N2p9r5S3u1W8x0Z4b6d8f2h0k=
Address = 172.16.0.2/32

[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
Endpoint = 198.51.100.77:2408
"""


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_healthcheck(container_name: str, timeout_s: float = 25.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        proc = subprocess.run(
            ["docker", "exec", container_name, "relay-cli", "healthcheck"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if proc.returncode == 0:
            return
        time.sleep(0.5)
    logs = subprocess.run(
        ["docker", "logs", "--tail", "40", container_name],
        capture_output=True,
        text=True,
        check=False,
    )
    raise RuntimeError(f"healthcheck timed out after {timeout_s}s\n{logs.stdout}\n{logs.stderr}")


def run_ui_smoke(image: str) -> None:
    from playwright.sync_api import expect, sync_playwright

    admin_port = _pick_free_port()
    sub_port = _pick_free_port()
    while sub_port == admin_port:
        sub_port = _pick_free_port()
    container_name = f"rb-ui-smoke-{uuid.uuid4().hex[:8]}"
    base_url = f"http://127.0.0.1:{admin_port}"

    try:
        subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                container_name,
                "--cap-drop=ALL",
                "--security-opt",
                "no-new-privileges:true",
                "-e",
                f"ADMIN_PASSWORD={ADMIN_PASSWORD}",
                "-e",
                "UPDATE_CHECK_ENABLED=false",
                "-e",
                "ADMIN_HOST=0.0.0.0",
                "--tmpfs",
                "/data:rw,mode=0700",
                "-p",
                f"127.0.0.1:{admin_port}:20890",
                "-p",
                f"127.0.0.1:{sub_port}:20880",
                image,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        _wait_healthcheck(container_name, timeout_s=25.0)

        subprocess.run(
            ["docker", "exec", "-i", container_name, "sh", "-c", "cat > /data/up.txt"],
            input="anytls://p1@192.0.2.10:443?sni=a.example.com#US-1\n",
            text=True,
            check=True,
        )

        page_errors: list[str] = []
        console_errors: list[str] = []
        bad_responses: list[str] = []
        probe_bodies: list[object] = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context()
            page = context.new_page()

            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )

            def _on_response(resp) -> None:
                # Ignore initial unauthenticated /api/me 401 probe before login
                if resp.status == 401 and resp.url.endswith("/api/me"):
                    return
                if resp.status >= 400:
                    bad_responses.append(f"{resp.status} {resp.url}")

            page.on("response", _on_response)

            # Intercept SNI probe so no outbound network is required while asserting request body shape.
            def _mock_probe(route) -> None:
                raw_body = route.request.post_data or ""
                try:
                    probe_bodies.append(json.loads(raw_body))
                except json.JSONDecodeError:
                    probe_bodies.append(raw_body)
                route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps(
                        {
                            "ok": True,
                            "sni": "www.apple.com",
                            "tls_version": "TLSv1.3",
                            "alpn": "h2",
                            "latency_ms": 11.2,
                            "redirect": False,
                        }
                    ),
                )

            page.route("**/api/probe/sni", _mock_probe)

            # 1. Login
            page.goto(base_url, wait_until="domcontentloaded")
            expect(page.locator("#login-view")).to_be_visible()
            page.fill("#login-password", ADMIN_PASSWORD)
            page.click("#login-submit")
            expect(page.locator("#login-view")).to_be_hidden()

            # 2. Switch language & theme
            page.click('#btn-lang-toggle [data-set-lang="en"]')
            expect(page.locator("html")).to_have_attribute("lang", "en")
            page.click('#btn-lang-toggle [data-set-lang="zh-CN"]')
            expect(page.locator("html")).to_have_attribute("lang", "zh-CN")
            page.click('[data-set-theme="dark"]')
            page.click('[data-set-theme="light"]')

            # 3. Regions -> add region using local fixture & Save to transition Setup -> Active
            page.click('[data-tab="regions"]')
            expect(page.locator("#tab-regions")).to_be_visible()
            setup_domain = page.locator("#setup-domain")
            if setup_domain.is_visible():
                setup_domain.fill("198.51.100.10")
            sub_input = page.locator('input[data-field="sub_url"]').first
            if sub_input.count() == 0:
                page.click("#btn-add-region")
            sub_input.fill("file:///data/up.txt")
            with page.expect_response(
                lambda r: r.url.endswith("/api/settings") and r.request.method == "PUT"
            ) as save_resp:
                page.click("#btn-save-regions")
            assert save_resp.value.status == 200, f"PUT /api/settings failed: {save_resp.value.status}"
            expect(page.locator("#regions-save-error")).to_be_hidden()

            # 4. Global tab: SNI probe (verify non-double-stringified JSON object) & WG .conf import
            page.click('[data-tab="global"]')
            expect(page.locator("#tab-global")).to_be_visible()
            with page.expect_request("**/api/probe/sni") as probe_req:
                page.click("#btn-probe-sni")
            _ = probe_req.value
            assert probe_bodies, "SNI probe request was not sent"
            assert isinstance(probe_bodies[0], dict), f"Double-stringified SNI body: {probe_bodies[0]!r}"

            # Enable Auto-Failover and save so Step 6 failover check returns 200
            page.locator("#global-advanced-details > summary").click()
            page.check("#g-failover-enabled")
            with page.expect_response(
                lambda r: r.url.endswith("/api/settings") and r.request.method == "PUT"
            ) as save_global_resp:
                page.click('#global-form button[type="submit"]')
            assert save_global_resp.value.status == 200, (
                f"PUT /api/settings (global) failed: {save_global_resp.value.status}"
            )

            page.locator("#exit-nodes-disclosure > summary").click()
            page.click("#btn-import-wg")
            expect(page.locator("#wg-import-dialog")).to_be_visible()
            page.fill("#wg-import-text", WG_CONF_SAMPLE)
            page.click("#btn-wg-import-submit")
            expect(page.locator("#wg-import-dialog")).to_be_hidden()
            expect(page.locator('#exit-nodes-list input[value="198.51.100.77"]')).to_be_visible()

            # 5. Export tab & format switch (discard unsaved WG import changes from Step 4)
            page.click('[data-tab="export"]')
            expect(page.locator("#confirm-dialog")).to_be_visible()
            expect(page.locator("#confirm-dialog-ok")).to_have_text("放弃更改")
            page.click("#confirm-dialog-ok")
            expect(page.locator("#tab-export")).to_be_visible()
            page.click('[data-export-format="clash"]')
            page.click('[data-export-format="singbox"]')

            # 6. TLS tab then Dashboard (verify SVG topology has no foreignObject + failover check)
            page.click('[data-tab="tls"]')
            expect(page.locator("#tab-tls")).to_be_visible()
            page.click('[data-tab="dashboard"]')
            expect(page.locator("#topology-svg")).to_be_visible()
            has_fo = page.locator("#topology-svg foreignObject").count()
            assert has_fo == 0, "Topology SVG must not contain <foreignObject>"
            with page.expect_response(
                lambda r: r.url.endswith("/api/failover/check") and r.request.method == "POST"
            ) as fo_resp:
                page.click("#btn-failover-check")
            assert fo_resp.value.status == 200, f"POST /api/failover/check failed: {fo_resp.value.status}"

            # 7. Logout
            page.click("#btn-logout")
            expect(page.locator("#login-view")).to_be_visible()

            context.close()
            browser.close()

        assert not page_errors, f"pageerror(s): {page_errors}"
        assert not console_errors, f"console.error(s): {console_errors}"
        assert not bad_responses, f"unexpected HTTP >= 400: {bad_responses}"
        print("UI_SMOKE_PASSED")
    finally:
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run isolated Playwright UI smoke test.")
    parser.add_argument("--image", default="relay-box:ci", help="Docker image tag to test")
    args = parser.parse_args()
    run_ui_smoke(args.image)
    return 0


if __name__ == "__main__":
    sys.exit(main())
