#!/usr/bin/env python3
"""Isolated live-container E2E smoke test for relay-box (stdlib only)."""

from __future__ import annotations

import argparse
import gzip
import http.client
import json
import socket
import subprocess
import sys
import time
import uuid

ADMIN_PASSWORD = "SmokeTestPass123!"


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


def _http_req(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    body: str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return int(resp.status), raw, hdrs
    finally:
        conn.close()


def run_smoke(image: str) -> None:
    admin_port = _pick_free_port()
    sub_port = _pick_free_port()
    while sub_port == admin_port:
        sub_port = _pick_free_port()
    container_name = f"rb-smoke-{uuid.uuid4().hex[:8]}"

    try:
        # 1. Start hardened isolated container in Setup Mode (container-owned tmpfs avoids host UID mismatch under --cap-drop=ALL)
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

        # 2. Setup Mode healthcheck
        _wait_healthcheck(container_name, timeout_s=25.0)
        print("[smoke] Setup Mode healthcheck OK")

        # 3. Security guards: DNS rebinding (421) + cross-origin login (403)
        st_reb, _, _ = _http_req(
            "127.0.0.1", admin_port, "GET", "/api/me", headers={"Host": "evil.example.com"}
        )
        assert st_reb == 421, f"expected 421 for disallowed Host, got {st_reb}"
        st_csrf, _, _ = _http_req(
            "127.0.0.1",
            admin_port,
            "POST",
            "/api/login",
            body=json.dumps({"password": ADMIN_PASSWORD}),
            headers={"Content-Type": "application/json", "Origin": "https://evil.example.com"},
        )
        assert st_csrf == 403, f"expected 403 for cross-origin login, got {st_csrf}"
        print("[smoke] Security guards (Host 421 / Origin 403) OK")

        # 4. Login and verify hardened headers
        st_login, raw_login, h_login = _http_req(
            "127.0.0.1",
            admin_port,
            "POST",
            "/api/login",
            body=json.dumps({"password": ADMIN_PASSWORD}),
            headers={"Content-Type": "application/json"},
        )
        assert st_login == 200, (st_login, raw_login)
        login_data = json.loads(raw_login.decode("utf-8"))
        assert login_data.get("authenticated") is True
        assert "frame-ancestors 'none'" in h_login.get("content-security-policy", "")
        assert h_login.get("permissions-policy")
        cookie = h_login["set-cookie"].split(";", 1)[0]
        csrf = login_data["csrf_token"]
        auth_hdr = {"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json"}

        # 5. Exit Setup Mode via PUT /api/settings (2 regions, metrics + portal + failover enabled)
        upstream_content = (
            "anytls://p1@192.0.2.10:443?sni=a.example.com#US-1\n"
            "anytls://p2@192.0.2.20:443?sni=b.example.com#JP-1\n"
        )
        subprocess.run(
            ["docker", "exec", "-i", container_name, "sh", "-c", "cat > /data/up.txt"],
            input=upstream_content,
            text=True,
            check=True,
        )
        settings = {
            "domain": "127.0.0.1",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "metrics_enabled": True,
            "portal_enabled": True,
            "failover_enabled": True,
            "regions": [
                {
                    "tag": "us",
                    "enabled": True,
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": "file:///data/up.txt",
                    "protocols": ["anytls"],
                    "node_regex": "US-",
                },
                {
                    "tag": "jp",
                    "enabled": True,
                    "remark": "relay-JP",
                    "lan_port": 20812,
                    "sub_url": "file:///data/up.txt",
                    "protocols": ["anytls"],
                    "node_regex": "JP-",
                },
            ],
        }
        st_put, raw_put, _ = _http_req(
            "127.0.0.1",
            admin_port,
            "PUT",
            "/api/settings",
            body=json.dumps({"settings": settings}),
            headers=auth_hdr,
        )
        assert st_put == 200, (st_put, raw_put)
        assert json.loads(raw_put.decode("utf-8")).get("exited_setup_mode") is True

        # 6. Active Mode healthcheck
        _wait_healthcheck(container_name, timeout_s=25.0)
        print("[smoke] Active Mode healthcheck OK")

        # 7. Check core APIs, Prometheus /metrics, /sub gzip+ETag, and /portal
        for ep in ("/api/status", "/api/export", "/api/telemetry", "/api/audit"):
            st_e, _, _ = _http_req("127.0.0.1", admin_port, "GET", ep, headers={"Cookie": cookie})
            assert st_e == 200, f"{ep} -> {st_e}"

        _, raw_exp, _ = _http_req("127.0.0.1", admin_port, "GET", "/api/export", headers={"Cookie": cookie})
        exp = json.loads(raw_exp.decode("utf-8"))
        sub_url = exp["subscriptions"][0]["urls"]["v2rayn"]
        sub_tok = sub_url.rsplit("/sub/", 1)[1].split("?", 1)[0]

        st_mc, raw_mc, h_mc = _http_req(
            "127.0.0.1", admin_port, "GET", "/api/metrics/config", headers={"Cookie": cookie}
        )
        assert st_mc == 200 and "content-encoding" not in h_mc
        m_tok = json.loads(raw_mc.decode("utf-8"))["token"]
        st_m, raw_m, _ = _http_req(
            "127.0.0.1", admin_port, "GET", "/metrics", headers={"Authorization": f"Bearer {m_tok}"}
        )
        assert st_m == 200 and b"relay_box_up 1" in raw_m, (st_m, raw_m[:200])

        st_sub, raw_sub, h_sub = _http_req(
            "127.0.0.1",
            sub_port,
            "GET",
            f"/sub/{sub_tok}?format=clash",
            headers={"Accept-Encoding": "gzip"},
        )
        assert st_sub == 200, st_sub
        assert h_sub.get("content-encoding") == "gzip"
        assert h_sub.get("x-content-type-options") == "nosniff"
        assert "proxies:" in gzip.decompress(raw_sub).decode("utf-8")
        etag = h_sub["etag"]
        st_304, _, _ = _http_req(
            "127.0.0.1",
            sub_port,
            "GET",
            f"/sub/{sub_tok}?format=clash",
            headers={"Accept-Encoding": "gzip", "If-None-Match": etag},
        )
        assert st_304 == 304, st_304

        st_p, raw_p, h_p = _http_req("127.0.0.1", sub_port, "GET", f"/portal/{sub_tok}?lang=en")
        assert st_p == 200, st_p
        assert "default-src 'none'" in h_p.get("content-security-policy", "")
        assert b"Subscription Feeds" in raw_p

        # 7b. /fed-status disabled (404) by default, Bearer auth + JSON when enabled
        st_fed_off, _, _ = _http_req("127.0.0.1", sub_port, "GET", "/fed-status")
        assert st_fed_off == 404, f"expected 404 when expose_status disabled, got {st_fed_off}"
        st_fput, raw_fput, _ = _http_req(
            "127.0.0.1",
            admin_port,
            "PUT",
            "/api/federation",
            body=json.dumps({"enabled": False, "expose_status": True, "peers": []}),
            headers=auth_hdr,
        )
        assert st_fput == 200, (st_fput, raw_fput)
        # Wait briefly for SubRegistryReloader (2s interval) to notice federation.json change
        fed_status_code = 404
        for _ in range(15):
            st_unauth, _, _ = _http_req("127.0.0.1", sub_port, "GET", "/fed-status")
            if st_unauth == 401:
                fed_status_code = st_unauth
                break
            time.sleep(0.3)
        assert fed_status_code == 401, f"expected 401 without Bearer token, got {fed_status_code}"
        st_fed_ok, raw_fed_ok, _ = _http_req(
            "127.0.0.1",
            sub_port,
            "GET",
            "/fed-status",
            headers={"Authorization": f"Bearer {m_tok}"},
        )
        assert st_fed_ok == 200, (st_fed_ok, raw_fed_ok)
        fed_json = json.loads(raw_fed_ok.decode("utf-8"))
        assert fed_json.get("up") is True and "region_count" in fed_json

        # 7c. Encrypted backup dry_run preview & wrong-passphrase 400 check
        enc_pw = "SmokeBackupPass99!"
        enc_proc = subprocess.run(
            [
                "docker",
                "exec",
                "-i",
                container_name,
                "python3",
                "-c",
                (
                    "import json, sys; from pathlib import Path; "
                    "from app.backup_sync import build_backup_snapshot, encrypt_backup_bytes; "
                    "snap = build_backup_snapshot(Path('/data')); "
                    f"sys.stdout.buffer.write(encrypt_backup_bytes(json.dumps(snap).encode('utf-8'), {enc_pw!r}))"
                ),
            ],
            capture_output=True,
            check=True,
        )
        enc_env = json.loads(enc_proc.stdout.decode("utf-8"))
        st_bad_pw, _, _ = _http_req(
            "127.0.0.1",
            admin_port,
            "POST",
            "/api/backup/restore",
            body=json.dumps({"backup": enc_env, "passphrase": "WrongPassword!"}),
            headers=auth_hdr,
        )
        assert st_bad_pw == 400, f"expected 400 for wrong backup passphrase, got {st_bad_pw}"
        st_dry, raw_dry, _ = _http_req(
            "127.0.0.1",
            admin_port,
            "POST",
            "/api/backup/restore",
            body=json.dumps({"backup": enc_env, "passphrase": enc_pw, "dry_run": True}),
            headers=auth_hdr,
        )
        assert st_dry == 200, (st_dry, raw_dry)
        dry_json = json.loads(raw_dry.decode("utf-8"))
        assert dry_json.get("dry_run") is True and dry_json.get("encrypted") is True
        assert dry_json.get("summary", {}).get("region_count") == 2
        print("[smoke] APIs, /metrics, /sub (gzip+304), /portal, /fed-status, and encrypted backup dry_run OK")

        # 8. HTTP/1.1 keep-alive regression: POST /api/logout ("{}") -> GET /api/settings (401, never 501)
        ka = http.client.HTTPConnection("127.0.0.1", admin_port, timeout=10)
        try:
            ka.request("POST", "/api/logout", body="{}", headers=auth_hdr)
            r_out = ka.getresponse()
            r_out.read()
            assert r_out.status == 200, r_out.status
            ka.request("GET", "/api/settings", headers={"Cookie": cookie})
            r_after = ka.getresponse()
            r_after.read()
            assert r_after.status == 401, f"expected 401 after logout, got {r_after.status}"
        finally:
            ka.close()
        print("[smoke] HTTP/1.1 keep-alive logout regression OK")
    finally:
        subprocess.run(["docker", "rm", "-f", container_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def run_hardened_smoke(image: str) -> None:
    """Verify non-root (10001:10001) read-only hardened deployment & revocation persistence across restart."""
    admin_port = _pick_free_port()
    sub_port = _pick_free_port()
    while sub_port == admin_port:
        sub_port = _pick_free_port()
    suffix = uuid.uuid4().hex[:8]
    container_name = f"rb-hardened-{suffix}"
    volume_name = f"rb-hardened-vol-{suffix}"

    try:
        # Prepare a dedicated named volume chowned to 10001:10001 (mirrors docker-compose.hardened.yml migration).
        subprocess.run(["docker", "volume", "create", volume_name], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--user",
                "0:0",
                "--entrypoint",
                "sh",
                "-v",
                f"{volume_name}:/data",
                image,
                "-c",
                "mkdir -p /data/cache /data/certs /data/acme && chown -R 10001:10001 /data && chmod 700 /data /data/cache /data/certs /data/acme",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )

        # 1. Start non-root read-only hardened container
        subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                container_name,
                "--user",
                "10001:10001",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,nodev,size=64m",
                "-e",
                "HOME=/tmp",
                "-e",
                f"ADMIN_PASSWORD={ADMIN_PASSWORD}",
                "-e",
                "UPDATE_CHECK_ENABLED=false",
                "-e",
                "ADMIN_HOST=0.0.0.0",
                "-v",
                f"{volume_name}:/data",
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
        print("[hardened] Non-root read-only Setup Mode healthcheck OK")

        # 2. Verify in-process libcrypto works (no CLI -K fallback)
        lc = subprocess.run(
            [
                "docker",
                "exec",
                container_name,
                "python3",
                "-c",
                "from app.backup_sync import _load_libcrypto; assert _load_libcrypto() is not None",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert lc.returncode == 0, f"libcrypto unavailable in hardened container: {lc.stdout}{lc.stderr}"
        print("[hardened] libcrypto EVP available OK")

        # 2b. Verify tg_bot_offset.json is writable with 0600 and /js/wg_import.mjs is served (200)
        off_proc = subprocess.run(
            [
                "docker",
                "exec",
                container_name,
                "python3",
                "-c",
                (
                    "import os, stat; from pathlib import Path; "
                    "from app.tg_bot import save_tg_bot_offset, load_tg_bot_offset; "
                    "p = save_tg_bot_offset(Path('/data'), 42); "
                    "assert p == Path('/data/cache/tg_bot_offset.json'), p; "
                    "assert load_tg_bot_offset(Path('/data'))['offset'] == 42; "
                    "print(oct(stat.S_IMODE(os.stat(p).st_mode)))"
                ),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert off_proc.returncode == 0, f"tg_bot_offset write failed: {off_proc.stdout}{off_proc.stderr}"
        assert off_proc.stdout.strip() == "0o600", f"expected 0o600, got {off_proc.stdout.strip()}"
        st_wg, _, _ = _http_req("127.0.0.1", admin_port, "GET", "/js/wg_import.mjs")
        assert st_wg == 200, f"expected 200 for /js/wg_import.mjs, got {st_wg}"
        print("[hardened] tg_bot_offset.json (0600) & /js/wg_import.mjs (200) OK")

        # 3. Login -> logout -> verify revoked_sessions.json (0600)
        st_login, raw_login, h_login = _http_req(
            "127.0.0.1",
            admin_port,
            "POST",
            "/api/login",
            body=json.dumps({"password": ADMIN_PASSWORD}),
            headers={"Content-Type": "application/json"},
        )
        assert st_login == 200, (st_login, raw_login)
        cookie = h_login["set-cookie"].split(";", 1)[0]
        csrf = json.loads(raw_login.decode("utf-8"))["csrf_token"]
        st_out, _, _ = _http_req(
            "127.0.0.1",
            admin_port,
            "POST",
            "/api/logout",
            body="{}",
            headers={"Cookie": cookie, "X-CSRF-Token": csrf, "Content-Type": "application/json"},
        )
        assert st_out == 200, st_out
        perm_proc = subprocess.run(
            [
                "docker",
                "exec",
                container_name,
                "python3",
                "-c",
                "import os, stat; print(oct(stat.S_IMODE(os.stat('/data/revoked_sessions.json').st_mode)))",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        assert perm_proc.stdout.strip() == "0o600", f"expected 0o600, got {perm_proc.stdout.strip()}"
        print("[hardened] revoked_sessions.json persisted with 0600 OK")

        # 4. Restart container with the same /data volume and verify revoked cookie stays 401
        subprocess.run(["docker", "restart", container_name], check=True, stdout=subprocess.DEVNULL)
        _wait_healthcheck(container_name, timeout_s=25.0)
        st_replay, _, _ = _http_req(
            "127.0.0.1", admin_port, "GET", "/api/settings", headers={"Cookie": cookie}
        )
        assert st_replay == 401, f"expected 401 after restart replay, got {st_replay}"
        print("[hardened] Revoked session replay blocked (401) across restart OK")

        # 5. Exit Setup Mode and verify sing-box starts cleanly under non-root read-only FS
        st_l2, raw_l2, h_l2 = _http_req(
            "127.0.0.1",
            admin_port,
            "POST",
            "/api/login",
            body=json.dumps({"password": ADMIN_PASSWORD}),
            headers={"Content-Type": "application/json"},
        )
        assert st_l2 == 200, (st_l2, raw_l2)
        c2 = h_l2["set-cookie"].split(";", 1)[0]
        csrf2 = json.loads(raw_l2.decode("utf-8"))["csrf_token"]
        subprocess.run(
            ["docker", "exec", "-i", container_name, "sh", "-c", "cat > /data/up.txt"],
            input="anytls://p1@192.0.2.10:443?sni=a.example.com#US-1\n",
            text=True,
            check=True,
        )
        settings = {
            "domain": "127.0.0.1",
            "sni": "www.apple.com",
            "public_vless_port": 20820,
            "sub_port": 20880,
            "lan_auto_port": 20810,
            "lan_auto_remark": "relay-auto",
            "regions": [
                {
                    "tag": "us",
                    "enabled": True,
                    "remark": "relay-US",
                    "lan_port": 20811,
                    "sub_url": "file:///data/up.txt",
                    "protocols": ["anytls"],
                }
            ],
        }
        st_put, raw_put, _ = _http_req(
            "127.0.0.1",
            admin_port,
            "PUT",
            "/api/settings",
            body=json.dumps({"settings": settings}),
            headers={"Cookie": c2, "X-CSRF-Token": csrf2, "Content-Type": "application/json"},
        )
        assert st_put == 200, (st_put, raw_put)
        _wait_healthcheck(container_name, timeout_s=25.0)
        logs = subprocess.run(
            ["docker", "logs", container_name],
            capture_output=True,
            text=True,
            check=False,
        )
        combined = logs.stdout + logs.stderr
        assert "FATAL" not in combined and "PermissionError" not in combined, combined
        print("[hardened] Active Mode sing-box healthy under 10001:10001 read-only FS OK")
    finally:
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        subprocess.run(
            ["docker", "volume", "rm", "-f", volume_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run isolated live-container E2E smoke test.")
    parser.add_argument("--image", default="relay-box:ci", help="Docker image tag to test")
    args = parser.parse_args()
    run_smoke(args.image)
    run_hardened_smoke(args.image)
    print("E2E_SMOKE_PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
