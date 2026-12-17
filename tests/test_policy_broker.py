import pytest

from vmleash import broker
from vmleash.policy import PolicyError, host_matches, normalize_host, parse, placeholder, to_dict

GOOD = """
[network]
allow = ["pypi.org", "*.github.com"]

[[credential]]
name = "gh"
host = "api.github.com"
methods = ["GET", "post"]
paths = ["/repos/me/app"]

[limits]
timeout_seconds = 60
memory_mib = 256
"""


@pytest.fixture
def pol():
    return parse(GOOD)


def test_parse_good(pol):
    assert pol.allow == ("pypi.org", "*.github.com")
    gh = pol.credential("gh")
    assert gh.methods == ("GET", "POST")
    assert pol.limits.timeout_seconds == 60 and pol.limits.vcpus == 1


@pytest.mark.parametrize("pattern,host,ok", [
    ("example.com", "example.com", True),
    ("example.com", "www.example.com", False),
    ("*.example.com", "api.example.com", True),
    ("*.example.com", "a.b.example.com", True),
    ("*.example.com", "example.com", False),
    ("*.example.com", "badexample.com", False),
    ("*.example.com", "example.com.evil.io", False),
])
def test_host_matches(pattern, host, ok):
    assert host_matches(pattern, host) is ok


@pytest.mark.parametrize("raw,clean", [
    ("API.GitHub.com", "api.github.com"),
    ("api.github.com:443", "api.github.com"),
    ("api.github.com.", "api.github.com"),
    ("[::1]:8080", "::1"),
])
def test_normalize_host(raw, clean):
    assert normalize_host(raw) == clean


def test_credential_host_is_allowed_without_listing(pol):
    assert pol.host_allowed("api.github.com")
    assert pol.host_allowed("raw.github.com")
    assert not pol.host_allowed("github.com")
    assert not pol.host_allowed("evil.io")


@pytest.mark.parametrize("bad,msg", [
    ('[network]\nallow = ["*"]\n', "not allowed"),
    ('[network]\nallow = ["exa mple.com"]\n', "bad host"),
    ('[[credential]]\nname = "x"\nhost = "*.github.com"\n', "exact host"),
    ('[[credential]]\nname = "x"\nhost = "a.com"\nmethods = ["FETCH"]\n', "bad methods"),
    ('[[credential]]\nname = "x"\nhost = "a.com"\npaths = ["repos"]\n', "start with"),
    ('[[credential]]\nname = "x"\nhost = "a.com"\n[[credential]]\nname = "x"\nhost = "b.com"\n', "twice"),
    ('[limits]\ntimeout_seconds = 1\n', "timeout"),
    ('[limits]\nmemory_mib = 99999\n', "memory"),
    ('[extra]\n', "unknown section"),
    ('not toml = = =', "not valid TOML"),
])
def test_parse_rejects(bad, msg):
    with pytest.raises(PolicyError, match=msg):
        parse(bad)


def test_path_rules(pol):
    gh = pol.credential("gh")
    assert gh.allows("GET", "/repos/me/app")
    assert gh.allows("GET", "/repos/me/app/pulls?state=open")
    assert not gh.allows("GET", "/repos/me/app-evil")
    assert not gh.allows("GET", "/repos/other")
    assert not gh.allows("DELETE", "/repos/me/app")


def test_placeholder_is_unique_and_tagged():
    a, b = placeholder("gh", "t1"), placeholder("gh", "t1")
    assert a != b and a.startswith("vmleash-gh-t1-")


def test_to_dict_round_trip(pol):
    d = to_dict(pol)
    assert d["credentials"][0]["paths"] == ["/repos/me/app"]
    assert d["limits"]["memory_mib"] == 256


# --------------------------------------------------------------- broker

TOK = {"gh": "vmleash-gh-t1-abc"}
SEC = {"gh": "ghp_REALSECRET"}


def req(method="GET", host="api.github.com", path="/repos/me/app", headers=None, body=b""):
    return broker.Request(method, host, path, headers or {}, body)


def test_unlisted_host_blocked(pol):
    d = broker.decide(req(host="evil.io"), pol, TOK, SEC)
    assert d.action == broker.BLOCK and "allowlist" in d.reason


def test_allowed_host_without_token_passes(pol):
    assert broker.decide(req(host="pypi.org", path="/simple/"), pol, TOK, SEC).action == broker.ALLOW


def test_swap_in_named_header(pol):
    d = broker.decide(req(headers={"Authorization": "Bearer vmleash-gh-t1-abc", "Accept": "x"}), pol, TOK, SEC)
    assert d.action == broker.SWAP
    assert d.headers["Authorization"] == "Bearer ghp_REALSECRET"
    assert d.headers["Accept"] == "x"


def test_header_name_case_does_not_matter(pol):
    d = broker.decide(req(headers={"authorization": "Bearer vmleash-gh-t1-abc"}), pol, TOK, SEC)
    assert d.action == broker.SWAP and d.headers["authorization"].endswith("REALSECRET")


def test_token_to_other_allowed_host_blocked(pol):
    d = broker.decide(req(host="raw.github.com", headers={"Authorization": "Bearer vmleash-gh-t1-abc"}), pol, TOK, SEC)
    assert d.action == broker.BLOCK and "only works on api.github.com" in d.reason


@pytest.mark.parametrize("where", ["url", "body", "other-header"])
def test_token_outside_its_header_blocked(pol, where):
    kw = {"headers": {"Authorization": "Bearer vmleash-gh-t1-abc"}}
    if where == "url":
        kw = {"path": "/repos/me/app?t=vmleash-gh-t1-abc"}
    elif where == "body":
        kw = {"method": "POST", "body": b'{"t": "vmleash-gh-t1-abc"}'}
    else:
        kw = {"headers": {"X-Debug": "vmleash-gh-t1-abc"}}
    d = broker.decide(req(**kw), pol, TOK, SEC)
    assert d.action == broker.BLOCK


def test_method_and_path_outside_rule_blocked(pol):
    h = {"Authorization": "Bearer vmleash-gh-t1-abc"}
    assert broker.decide(req(method="DELETE", headers=h), pol, TOK, SEC).action == broker.BLOCK
    assert broker.decide(req(path="/user/keys", headers=h), pol, TOK, SEC).action == broker.BLOCK


def test_missing_secret_blocks(pol):
    d = broker.decide(req(headers={"Authorization": "Bearer vmleash-gh-t1-abc"}), pol, TOK, {})
    assert d.action == broker.BLOCK and "no secret" in d.reason


def test_two_placeholders_blocked():
    p = parse(GOOD + '\n[[credential]]\nname = "pip"\nhost = "pypi.org"\n')
    toks = {"gh": "vmleash-gh-t1-abc", "pip": "vmleash-pip-t1-def"}
    d = broker.decide(req(headers={"Authorization": "Bearer vmleash-gh-t1-abc", "X": "vmleash-pip-t1-def"}), p, toks, SEC)
    assert d.action == broker.BLOCK and "several" in d.reason
