"""Stdlib-only high-performance HTTP server pool and compression/ETag helpers."""

from __future__ import annotations

import gzip
import queue
import socket
import socketserver
import threading
from http.server import HTTPServer
from typing import Any


def set_tcp_nodelay(sock: socket.socket) -> None:
    """Disable Nagle's algorithm on a TCP socket to avoid 40ms Delayed-ACK stalls."""
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


def compress_gzip_bytes(data: bytes, compresslevel: int = 5) -> bytes:
    return gzip.compress(data, compresslevel=compresslevel)


def accepts_gzip(header_value: str | None) -> bool:
    """Return True iff Accept-Encoding allows gzip with a positive quality factor."""
    if not header_value:
        return False
    gzip_q: float | None = None
    star_q: float | None = None
    for part in header_value.split(","):
        item = part.strip()
        if not item:
            continue
        segs = [s.strip() for s in item.split(";")]
        enc = segs[0].lower()
        if enc not in {"gzip", "*"}:
            continue
        q = 1.0
        for param in segs[1:]:
            k, eq, v = param.partition("=")
            if eq and k.strip().lower() == "q":
                try:
                    q = float(v.strip())
                except ValueError:
                    q = 0.0
                break
        if enc == "gzip":
            gzip_q = q
        else:
            star_q = q
    if gzip_q is not None:
        return 0.0 < gzip_q <= 1.0
    if star_q is not None:
        return 0.0 < star_q <= 1.0
    return False


def etag_matches(inm_header: str | None, etag: str) -> bool:
    """Check If-None-Match against a strong ETag (supporting weak W/ prefix and '*')."""
    if not inm_header or not etag:
        return False
    raw = inm_header.strip()
    if raw == "*":
        return True
    target = etag.strip()
    if target.startswith(("W/", "w/")):
        target = target[2:].strip()
    for part in raw.split(","):
        token = part.strip()
        if token == "*":
            return True
        if token.startswith(("W/", "w/")):
            token = token[2:].strip()
        if token == target:
            return True
    return False


class PooledHTTPServer(HTTPServer):
    """HTTPServer backed by a bounded lazy daemon worker pool, large backlog, and TCP_NODELAY."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: Any,
        *,
        max_concurrent: int = 64,
        worker_prefix: str = "http",
    ) -> None:
        self._max_concurrent = max(1, int(max_concurrent))
        self._conn_sem = threading.BoundedSemaphore(self._max_concurrent)
        self._task_queue: queue.SimpleQueue[tuple[Any, Any] | None] = queue.SimpleQueue()
        self._pool_lock = threading.Lock()
        self._workers: list[threading.Thread] = []
        self._idle_workers = 0
        self._closed = False
        self._worker_prefix = worker_prefix
        super().__init__(server_address, RequestHandlerClass)

    def server_bind(self) -> None:
        """Bind the listening socket without blocking on reverse DNS (socket.getfqdn)."""
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host or "127.0.0.1")
        self.server_port = int(port)

    def _worker_loop(self) -> None:
        while True:
            with self._pool_lock:
                self._idle_workers += 1
            try:
                item = self._task_queue.get()
            finally:
                with self._pool_lock:
                    self._idle_workers -= 1
            if item is None:
                return
            request, client_address = item
            try:
                self.finish_request(request, client_address)
                self.shutdown_request(request)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
                self.shutdown_request(request)
            except Exception:
                self.handle_error(request, client_address)
                self.shutdown_request(request)
            finally:
                self._conn_sem.release()

    def process_request(self, request: Any, client_address: Any) -> None:
        set_tcp_nodelay(request)
        if not self._conn_sem.acquire(blocking=False):
            try:
                request.settimeout(0.25)
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return

        with self._pool_lock:
            if self._closed:
                self._conn_sem.release()
                self.shutdown_request(request)
                return
            if self._idle_workers == 0 and len(self._workers) < self._max_concurrent:
                idx = len(self._workers) + 1
                t = threading.Thread(
                    target=self._worker_loop,
                    name=f"{self._worker_prefix}-worker-{idx}",
                    daemon=True,
                )
                self._workers.append(t)
                t.start()
            self._task_queue.put((request, client_address))

    def server_close(self) -> None:
        with self._pool_lock:
            self._closed = True
            worker_count = len(self._workers)
        for _ in range(worker_count):
            self._task_queue.put(None)
        super().server_close()
