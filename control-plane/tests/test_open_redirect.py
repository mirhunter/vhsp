"""`next` on the login pages must only ever send a user to a path on the same site.

Without this, a link like /login?next=https://evil.example/ authenticates
the person and then forwards them to a page of the attacker's choosing,
which can pose as "session expired, log in again" and collect the password
they just proved they know. Covers the operator UI end to end (the real
login view) and the tenant-admin app's copy of the helper, which lives in a
container image that cannot be imported here.
"""

import ast
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from vhsp_ctl import web

REPO = Path(__file__).resolve().parent.parent

EVIL = [
    "https://evil.example/",
    "http://evil.example/",
    "//evil.example/",
    "///evil.example/",
    "/\\evil.example/",
    "\\\\evil.example/",
    "javascript:alert(1)",
    "evil.example",
    "https:evil.example",
    "/ok\r\nSet-Cookie: x=1",
    "/ok\nLocation: https://evil.example/",
    "/ok\x00",
    "/a\\b",
    "",
    None,
]
GOOD = ["/", "/tenants", "/tenants/example.com?tab=dns", "/account#keys"]


@pytest.fixture
def client(monkeypatch):
    web.app.config["TESTING"] = True
    monkeypatch.setattr(web.auth, "check", lambda u, p: True)
    monkeypatch.setattr(web.webauthn, "has_credentials", lambda u: False)
    monkeypatch.setattr(web.totp, "has_totp", lambda u: False)
    monkeypatch.setattr(web.login_throttle, "is_locked", lambda u: False)
    monkeypatch.setattr(web.login_throttle, "record_success", lambda u: None)
    monkeypatch.setattr(web.audit, "log_action", lambda *a, **k: None)
    return web.app.test_client()


def _login(client, next_value):
    with client.session_transaction() as s:
        s["csrf_token"] = "t"
    url = "/login" if next_value is None else "/login?" + __import__("urllib.parse").parse.urlencode({"next": next_value})
    return client.post(url, data={"username": "op", "password": "pw", "csrf_token": "t"})


@pytest.mark.parametrize("target", EVIL, ids=repr)
def test_login_never_redirects_off_site(client, target):
    r = _login(client, target)
    assert r.status_code == 302
    loc = r.headers["Location"]
    parts = urlsplit(loc)
    assert not parts.scheme and not parts.netloc, f"left the site: {loc!r}"
    assert not loc.startswith("//") and "\\" not in loc and "\n" not in loc and "\r" not in loc
    assert loc == "/", f"expected the index fallback, got {loc!r}"


@pytest.mark.parametrize("target", GOOD)
def test_login_still_honours_a_same_site_next(client, target):
    r = _login(client, target)
    assert r.status_code == 302 and r.headers["Location"] == target


def test_the_2fa_handoff_does_not_launder_an_evil_next(monkeypatch, client):
    monkeypatch.setattr(web.totp, "has_totp", lambda u: True)
    r = _login(client, "https://evil.example/")
    assert r.status_code == 302
    assert "evil.example" not in r.headers["Location"]
    assert r.headers["Location"].startswith("/login/2fa") or "2fa" in r.headers["Location"]


def _load_helper(path: Path):
    """Compile just `_safe_next` out of a module that can't be imported."""
    tree = ast.parse(path.read_text())
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_safe_next")
    ns = {"url_for": lambda endpoint, **kw: "/", "urlsplit": urlsplit}
    exec(compile(ast.Module([fn], []), str(path), "exec"), ns)
    return ns["_safe_next"]


@pytest.mark.parametrize("path", [
    REPO / "vhsp_ctl" / "web.py",
    REPO / "images" / "tenant-admin" / "app.py",
], ids=lambda p: p.parent.name)
class TestHelperInBothApps:
    @pytest.mark.parametrize("target", EVIL, ids=repr)
    def test_rejects(self, path, target):
        assert _load_helper(path)(target) == "/"

    @pytest.mark.parametrize("target", GOOD)
    def test_accepts(self, path, target):
        assert _load_helper(path)(target) == target


@pytest.mark.parametrize("path", [
    REPO / "vhsp_ctl" / "web.py",
    REPO / "images" / "tenant-admin" / "app.py",
], ids=lambda p: p.parent.name)
def test_no_login_path_redirects_to_a_raw_next(path):
    """Every use of the `next` query parameter goes through _safe_next()."""
    text = path.read_text()
    assert 'redirect(request.args.get("next")' not in text
    assert 'request.args.get("next") or' not in text
    for line in text.splitlines():
        if 'args.get("next")' in line and "def _safe_next" not in line:
            assert "_safe_next(" in line, line.strip()
