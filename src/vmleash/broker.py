"""Decisions the egress proxy makes for each request, kept free of mitmproxy
so they can be tested on their own. guestproxy.py wires them into mitmproxy.

The rule set, in order:
1. A host that is not on the allowlist (and has no credential rule) is blocked.
2. A request that carries any placeholder token is checked against the rule
   for that token. If the token is going to a different host than its rule
   names, or the method or path is outside the rule, the request is blocked.
   That is how a stolen placeholder stays useless.
3. If the token sits in the header its rule names, the proxy swaps it for the
   real secret. A placeholder anywhere else (URL, body, another header) is
   blocked, because a well-behaved client never puts it there.
4. Everything else on an allowed host passes unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .policy import Credential, Policy, normalize_host

ALLOW, BLOCK, SWAP = "allow", "block", "swap"


@dataclass
class Request:
    method: str
    host: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""


@dataclass
class Decision:
    action: str
    reason: str
    headers: dict[str, str] | None = None  # set when action == SWAP
    credential: str | None = None


def find_placeholders(req: Request, tokens: dict[str, str]) -> list[tuple[str, str]]:
    """Return (credential name, where) for every placeholder found.
    `tokens` maps credential name -> placeholder string."""
    found = []
    for name, token in tokens.items():
        if token in req.path:
            found.append((name, "url"))
        for key, value in req.headers.items():
            if token in value:
                found.append((name, f"header:{key.lower()}"))
        if token.encode() in req.body:
            found.append((name, "body"))
    return found


def decide(req: Request, policy: Policy, tokens: dict[str, str], secrets: dict[str, str]) -> Decision:
    host = normalize_host(req.host)
    if not policy.host_allowed(host):
        return Decision(BLOCK, f"host {host} is not on the allowlist")

    hits = find_placeholders(req, tokens)
    if not hits:
        return Decision(ALLOW, "allowed host, no credential")

    names = {name for name, _ in hits}
    if len(names) > 1:
        return Decision(BLOCK, f"request carries several placeholders: {sorted(names)}")
    name = names.pop()
    cred: Credential | None = policy.credential(name)
    if cred is None:
        return Decision(BLOCK, f"placeholder for unknown credential {name}")
    if host != cred.host:
        return Decision(BLOCK, f"placeholder for {name} sent to {host}, but it only works on {cred.host}", credential=name)
    expected = f"header:{cred.header.lower()}"
    stray = [where for _, where in hits if where != expected]
    if stray:
        return Decision(BLOCK, f"placeholder for {name} found in {', '.join(stray)}; only the {cred.header} header is allowed", credential=name)
    if not cred.allows(req.method, req.path):
        return Decision(BLOCK, f"{req.method} {req.path.split('?', 1)[0]} is outside the {name} rule", credential=name)
    real = secrets.get(name)
    if not real:
        return Decision(BLOCK, f"no secret on file for {name}", credential=name)

    new_headers = dict(req.headers)
    for key in list(new_headers):
        if key.lower() == cred.header.lower():
            new_headers[key] = f"{cred.scheme} {real}".strip() if cred.scheme else real
    return Decision(SWAP, f"swapped {name} placeholder for the real secret", headers=new_headers, credential=name)
