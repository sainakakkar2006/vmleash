"""Task policy: which hosts a task may reach, and which credentials the proxy
may use on its behalf.

A policy lives in vmleash.toml at the root of the repo you run a task on:

    [network]
    allow = ["pypi.org", "files.pythonhosted.org", "*.github.com"]

    [[credential]]
    name = "github"
    host = "api.github.com"
    header = "Authorization"
    scheme = "Bearer"
    methods = ["GET"]
    paths = ["/repos/sainakakkar2006/vmleash"]

    [limits]
    timeout_seconds = 600
    memory_mib = 512
    vcpus = 1

The real secret for "github" never appears here. It lives on the Mac in
~/.config/vmleash/secrets.toml and only the proxy reads it.
"""

from __future__ import annotations

import re
import secrets as _secrets
from dataclasses import dataclass, field

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore

_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_HOST = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Credential:
    name: str
    host: str
    header: str = "Authorization"
    scheme: str = "Bearer"
    methods: tuple[str, ...] = ("GET",)
    paths: tuple[str, ...] = ("/",)

    def allows(self, method: str, path: str) -> bool:
        if method.upper() not in self.methods:
            return False
        clean = path.split("?", 1)[0]
        return any(_path_under(clean, p) for p in self.paths)


@dataclass(frozen=True)
class Limits:
    timeout_seconds: int = 600
    memory_mib: int = 512
    vcpus: int = 1


@dataclass(frozen=True)
class Policy:
    allow: tuple[str, ...] = ()
    credentials: tuple[Credential, ...] = ()
    limits: Limits = field(default_factory=Limits)

    def host_allowed(self, host: str) -> bool:
        host = normalize_host(host)
        return any(host_matches(pattern, host) for pattern in self.allow) or any(
            host == c.host for c in self.credentials
        )

    def credential(self, name: str) -> Credential | None:
        return next((c for c in self.credentials if c.name == name), None)


def normalize_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if host.startswith("[") and "]" in host:
        return host[1 : host.index("]")]
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def host_matches(pattern: str, host: str) -> bool:
    """'example.com' matches only itself. '*.example.com' matches any
    subdomain but not example.com itself, and never 'badexample.com'."""
    pattern = pattern.lower()
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return host.endswith(suffix) and len(host) > len(suffix)
    return host == pattern


def _path_under(path: str, prefix: str) -> bool:
    if prefix == "/":
        return path.startswith("/")
    prefix = prefix.rstrip("/")
    return path == prefix or path.startswith(prefix + "/")


def parse(text: str) -> Policy:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise PolicyError(f"vmleash.toml is not valid TOML: {e}") from e

    unknown = set(data) - {"network", "credential", "limits"}
    if unknown:
        raise PolicyError(f"unknown section(s): {', '.join(sorted(unknown))}")

    allow = data.get("network", {}).get("allow", [])
    if not isinstance(allow, list) or not all(isinstance(h, str) for h in allow):
        raise PolicyError("network.allow must be a list of host names")
    for h in allow:
        if h == "*" or not _HOST.match(h.lower()):
            raise PolicyError(f"bad host pattern {h!r} (use 'example.com' or '*.example.com'; '*' alone is not allowed)")

    creds = []
    seen = set()
    for raw in data.get("credential", []):
        name = raw.get("name", "")
        if not _NAME.match(name):
            raise PolicyError(f"bad credential name {name!r}")
        if name in seen:
            raise PolicyError(f"credential {name!r} is defined twice")
        seen.add(name)
        host = raw.get("host", "").lower()
        if not host or host.startswith("*.") or not _HOST.match(host):
            raise PolicyError(f"credential {name!r} needs one exact host, no wildcards")
        methods = tuple(m.upper() for m in raw.get("methods", ["GET"]))
        if not methods or set(methods) - METHODS:
            raise PolicyError(f"credential {name!r} has bad methods {methods}")
        paths = tuple(raw.get("paths", ["/"]))
        if not paths or not all(isinstance(p, str) and p.startswith("/") for p in paths):
            raise PolicyError(f"credential {name!r} paths must start with '/'")
        creds.append(
            Credential(
                name=name,
                host=host,
                header=raw.get("header", "Authorization"),
                scheme=raw.get("scheme", "Bearer"),
                methods=methods,
                paths=paths,
            )
        )

    lim = data.get("limits", {})
    limits = Limits(
        timeout_seconds=int(lim.get("timeout_seconds", 600)),
        memory_mib=int(lim.get("memory_mib", 512)),
        vcpus=int(lim.get("vcpus", 1)),
    )
    if not (10 <= limits.timeout_seconds <= 6 * 3600):
        raise PolicyError("limits.timeout_seconds must be between 10 and 21600")
    if not (128 <= limits.memory_mib <= 4096):
        raise PolicyError("limits.memory_mib must be between 128 and 4096")
    if not (1 <= limits.vcpus <= 4):
        raise PolicyError("limits.vcpus must be between 1 and 4")

    return Policy(tuple(h.lower() for h in allow), tuple(creds), limits)


def load(path) -> Policy:
    with open(path, "rb") as f:
        return parse(f.read().decode())


def placeholder(name: str, task_id: str) -> str:
    """The fake token the agent sees. Long and random so it cannot be
    guessed, and tagged so the proxy can spot it anywhere in a request."""
    return f"vmleash-{name}-{task_id}-{_secrets.token_hex(12)}"


def to_dict(p: Policy) -> dict:
    """Plain-JSON form, passed to the VM side and the proxy."""
    return {
        "allow": list(p.allow),
        "credentials": [
            {"name": c.name, "host": c.host, "header": c.header, "scheme": c.scheme,
             "methods": list(c.methods), "paths": list(c.paths)}
            for c in p.credentials
        ],
        "limits": {"timeout_seconds": p.limits.timeout_seconds, "memory_mib": p.limits.memory_mib,
                   "vcpus": p.limits.vcpus},
    }
