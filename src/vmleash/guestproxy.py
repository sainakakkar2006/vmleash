"""mitmproxy addon that sits between a microVM and the internet.

Started by runner.py as:
    mitmdump -s guestproxy.py  (with VMLEASH_PROXY_CONFIG pointing at a JSON file)

The JSON file holds the task's policy, the placeholder tokens the guest was
given, the real secrets, and where to write the audit log. It lives on a
tmpfs that only root can read, and runner.py deletes it when the task ends.
Every decision goes to the audit log, with the real secret never written.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mitmproxy import http  # noqa: E402

from vmleash import broker  # noqa: E402
from vmleash.policy import Credential, Limits, Policy  # noqa: E402

ALLOWED_PORTS = {80, 443}


def _policy_from_dict(d: dict) -> Policy:
    creds = tuple(
        Credential(c["name"], c["host"], c["header"], c["scheme"], tuple(c["methods"]), tuple(c["paths"]))
        for c in d.get("credentials", [])
    )
    return Policy(tuple(d.get("allow", [])), creds, Limits(**d.get("limits", {})))


class Leash:
    def __init__(self) -> None:
        cfg = json.loads(Path(os.environ["VMLEASH_PROXY_CONFIG"]).read_text())
        self.policy = _policy_from_dict(cfg["policy"])
        self.tokens: dict[str, str] = cfg["tokens"]
        self.secrets: dict[str, str] = cfg["secrets"]
        self.audit = open(cfg["audit"], "a", buffering=1)

    def _log(self, **entry) -> None:
        entry["t"] = round(time.time(), 3)
        line = json.dumps(entry)
        for real in self.secrets.values():
            if real:
                line = line.replace(real, "[secret]")
        self.audit.write(line + "\n")

    def http_connect(self, flow: http.HTTPFlow) -> None:
        host, port = flow.request.host, flow.request.port
        if port not in ALLOWED_PORTS:
            self._log(event="connect", host=host, port=port, action="block", reason=f"port {port} is not allowed")
            flow.response = http.Response.make(403, b"vmleash: port not allowed\n")
            return
        if not self.policy.host_allowed(host):
            self._log(event="connect", host=host, port=port, action="block", reason="host is not on the allowlist")
            flow.response = http.Response.make(403, b"vmleash: host not allowed\n")

    def request(self, flow: http.HTTPFlow) -> None:
        if flow.response is not None:  # already blocked at CONNECT
            return
        r = flow.request
        req = broker.Request(
            method=r.method,
            host=r.pretty_host,
            path=r.path,
            headers={k: v for k, v in r.headers.items()},
            body=r.raw_content or b"",
        )
        d = broker.decide(req, self.policy, self.tokens, self.secrets)
        self._log(
            event="request",
            method=r.method,
            host=r.pretty_host,
            path=r.path.split("?", 1)[0],
            action=d.action,
            reason=d.reason,
            credential=d.credential,
        )
        if d.action == broker.BLOCK:
            flow.response = http.Response.make(403, f"vmleash: {d.reason}\n".encode())
        elif d.action == broker.SWAP:
            for key, value in d.headers.items():
                r.headers[key] = value


addons = [Leash()]
