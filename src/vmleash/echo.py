"""Test-only HTTPS server for `vmleash selftest`. Runs inside the Lima VM on
127.0.0.1:443 for the fake hosts *.vmleash.test. It tells the caller whether
the Authorization header held the expected secret, without ever sending the
header or the secret back, so the guest learns nothing from the reply."""

from __future__ import annotations

import hmac
import json
import os
import ssl
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CA_DIR = Path(os.environ.get("VL_HOME", "/var/lib/vmleash")) / "test-ca"


def ensure_certs() -> tuple[Path, Path, Path]:
    ca_key, ca_crt = CA_DIR / "ca.key", CA_DIR / "ca.pem"
    key, crt = CA_DIR / "server.key", CA_DIR / "server.pem"
    if crt.exists():
        return ca_crt, crt, key
    CA_DIR.mkdir(parents=True, exist_ok=True)
    run = lambda *a: subprocess.run(a, check=True, capture_output=True)  # noqa: E731
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
        "-subj", "/CN=vmleash test CA", "-keyout", str(ca_key), "-out", str(ca_crt))
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=api.vmleash.test",
        "-keyout", str(key), "-out", str(CA_DIR / "server.csr"))
    ext = CA_DIR / "ext.cnf"
    ext.write_text("subjectAltName=DNS:api.vmleash.test,DNS:other.vmleash.test\n")
    run("openssl", "x509", "-req", "-in", str(CA_DIR / "server.csr"), "-CA", str(ca_crt), "-CAkey", str(ca_key),
        "-CAcreateserial", "-days", "3650", "-extfile", str(ext), "-out", str(crt))
    return ca_crt, crt, key


class Handler(BaseHTTPRequestHandler):
    expected = ""

    def _answer(self) -> None:
        got = self.headers.get("Authorization", "")
        body = json.dumps({
            "method": self.command,
            "path": self.path,
            "host": self.headers.get("Host", ""),
            "auth_present": bool(got),
            "auth_is_real_secret": bool(self.expected) and hmac.compare_digest(got, f"Bearer {self.expected}"),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _answer

    def log_message(self, *args) -> None:
        pass


def main() -> int:
    ca, crt, key = ensure_certs()
    if len(sys.argv) > 1 and sys.argv[1] == "--ca-path":
        print(ca)
        return 0
    Handler.expected = os.environ.get("VMLEASH_ECHO_SECRET", "")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv = ThreadingHTTPServer(("127.0.0.1", 443), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
