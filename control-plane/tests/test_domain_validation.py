"""A tenant domain is interpolated into Traefik router rules, nginx and mail
configuration, container environment and `dig` arguments, so anything that is
not a plain DNS name is an injection into one of those. create_tenant() is the
single choke point shared by the operator UI, the CLI, the REST API and the MCP
server; it must refuse a bad domain before building anything.
"""

import pytest

from vhsp_ctl import provisioner

GOOD = [
    ("example.com", "example.com"),
    ("Example.COM", "example.com"),
    ("  example.com  ", "example.com"),
    ("sub.example.co.uk", "sub.example.co.uk"),
    ("my-site.example.org", "my-site.example.org"),
    ("xn--bcher-kva.example", "xn--bcher-kva.example"),
    ("a.b", "a.b"),
    ("123.example.com", "123.example.com"),
    ("a" * 63 + ".com", "a" * 63 + ".com"),
    ("a.com\r\n", "a.com"),   # surrounding whitespace is stripped, never kept
]

BAD = [
    # injection into a Traefik Host(`...`) rule
    "evil.com`) || Host(`victim.com",
    "a.com`)",
    "a.com`",
    # config / log injection
    "a.com\nserver_name evil;",
    "a\n.com",              # `$` would match before this newline
    "a.com\n.org",
    "evil\n.example.com",
    "a\r.com",
    "a.com;rm",
    "a.com\"",
    "a.com'",
    "a.com $(id)",
    "a.com|b",
    "a.com&b",
    "a b.com",
    "a.com/path",
    "a.com:8080",
    "user@a.com",
    "*.a.com",
    "a_b.com",
    # option injection into dig and friends
    "-f/etc/passwd",
    "-x.com",
    "a.-b.com",
    "a-.com",
    "--version.com",
    # structure
    "", "   ", ".", "..", "a..com", ".a.com", "a.com.", "localhost", "com",
    "1.2.3.4", "999.999.999.999", "::1", "[::1]", "0x7f.1",
    "a" * 64 + ".com",
    ("a" * 60 + ".") * 5 + "com",
    "ünicode.example",
    "a.com\x00",
    None,
]


@pytest.mark.parametrize("raw,expected", GOOD)
def test_accepts_and_normalises_a_real_domain(raw, expected):
    assert provisioner.validate_domain(raw) == expected


@pytest.mark.parametrize("raw", BAD, ids=repr)
def test_rejects_anything_that_is_not_a_plain_dns_name(raw):
    with pytest.raises(provisioner.ProvisioningError, match="not a valid domain"):
        provisioner.validate_domain(raw)


def test_create_tenant_validates_before_touching_docker_or_the_registry(monkeypatch):
    """Nothing may be built, or even looked up, from an invalid domain."""
    touched = []
    monkeypatch.setattr(provisioner.registry, "get_tenant", lambda d: touched.append(("registry", d)))
    monkeypatch.setattr(provisioner, "_client", lambda: touched.append("docker"))
    with pytest.raises(provisioner.ProvisioningError):
        provisioner.create_tenant("evil.com`) || Host(`victim.com")
    assert touched == []


def test_create_tenant_uses_the_normalised_domain(monkeypatch):
    seen = []

    def lookup(domain):
        seen.append(domain)
        return object()          # "already exists" -- stops before any Docker work

    monkeypatch.setattr(provisioner.registry, "get_tenant", lookup)
    with pytest.raises(provisioner.ProvisioningError, match="already exists"):
        provisioner.create_tenant("  Example.COM ")
    assert seen == ["example.com"]
