"""Loopback HTTP(S) server used by adapter tests. Never reaches the internet."""

from __future__ import annotations

import socket
import ssl
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from domscan.adapters.netguard import AddressPolicy

DATA = Path(__file__).parent / "data"
LOOPBACK = "127.0.0.1"
DRIP_SECONDS = 5.0
DRIP_INTERVAL = 0.05


class LoopbackOnlyPolicy(AddressPolicy):
    """Permits 127.0.0.0/8 only, so the public-address rules still apply to everything else."""

    def permits(self, address: str) -> bool:
        return address.startswith("127.")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass

    def _send(self, status: int, headers: list[tuple[str, str]], body: bytes = b"") -> None:
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _drip(self, prefix: bytes) -> None:
        """Send ``prefix``, then one byte every DRIP_INTERVAL for DRIP_SECONDS."""
        end = time.monotonic() + DRIP_SECONDS
        try:
            # Send each byte at once; Nagle plus delayed ACK can hold them for 200 ms.
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.wfile.write(prefix)
            while time.monotonic() < end:
                self.wfile.write(b"a")
                time.sleep(DRIP_INTERVAL)
        except OSError:
            pass
        self.close_connection = True

    def _redirect(self, location: str) -> None:
        self._send(302, [("Location", location)])

    def do_GET(self) -> None:
        port: int = self.server.server_port  # type: ignore[attr-defined]
        path = self.path
        routes = {
            "/ok": lambda: self._send(
                200, [("Content-Type", "text/plain"), ("X-Host-Seen", self.headers["Host"])], b"ok"
            ),
            "/big": lambda: self._send(200, [], b"x" * (2 * 1024 * 1024)),
            "/loop-a": lambda: self._redirect("/loop-b"),
            "/loop-b": lambda: self._redirect("/loop-a"),
            "/to-file": lambda: self._redirect("file:///etc/passwd"),
            "/to-metadata": lambda: self._redirect("http://169.254.169.254/latest/meta-data/"),
            "/to-internal": lambda: self._redirect(f"http://internal.test:{port}/ok"),
            "/to-userinfo": lambda: self._redirect(f"http://user:pw@site.test:{port}/ok"),
            "/to-ok": lambda: self._redirect(f"http://site.test:{port}/ok"),
            "/many-headers": lambda: self._send(200, [(f"X-H{i}", "v") for i in range(150)]),
            "/fat-headers": lambda: self._send(200, [(f"X-F{i}", "v" * 15000) for i in range(3)]),
            "/drip-headers": lambda: self._drip(b"HTTP/1.1 200 OK\r\nX-Slow: "),
            "/drip-body": lambda: self._drip(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n"
            ),
            "/evil-header": lambda: self._send(200, [("X-Evil", "nginx/1.0 \x1b]0;pwned\x07")]),
        }
        if path.startswith("/chain/"):
            n = int(path.rsplit("/", 1)[1])
            self._redirect(f"/chain/{n + 1}")
        elif path in routes:
            routes[path]()
        else:
            self._send(404, [], b"not found")


@contextmanager
def serve(tls: bool = False) -> Iterator[int]:
    """Run the loopback server; yields its port."""
    server = ThreadingHTTPServer((LOOPBACK, 0), Handler)
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(DATA / "test_server_cert.pem", DATA / "test_server_key.pem")
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
