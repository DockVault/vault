"""A web sign-in through an identity provider belongs to the browser that started it (app/core/sign_in_browser.py), and
a window the page opened is not the page's to read once it has been at the provider (Cross-Origin-Opener-Policy)."""
from __future__ import annotations

import base64
import hashlib
import json
from urllib.parse import parse_qs

import pytest

from app.core import sign_in_browser, sign_in_codes, sso_state
from app.services import sso_sign_in as sso
from tests.test_sso_sign_in import Harness, _call as _asked, _h, _identity, _provider, _user

pytestmark = pytest.mark.unit


def _call(S, method, url, body=None, headers=None):
    return _asked(S, method, url, body, {"Host": "vault.example.test", **(headers or {})})


@pytest.fixture()
def known(monkeypatch):
    alice, p = _user(), _provider()
    h = Harness(monkeypatch, [alice], [p], [_identity(alice, p)])
    return h, p, alice


def _started(h, p, headers=None):
    status, out, answer = _call(h.S, "POST", f"/auth/sso/{p.id}/start", {"verifier_hash": _h("tab-verifier")}, headers)
    assert status == 200, out
    return h.state_of(out["authorization_url"])[0], answer.get("set-cookie", "")


def _pair(set_cookie):
    return set_cookie.partition(";")[0]


def _back(h, p, state, cookie=None):
    status, _body, headers = _call(h.S, "GET", f"/auth/sso/{p.id}/callback?state={state}&code=c0de",
                                   headers={"Cookie": cookie} if cookie else None)
    assert status == 302
    return headers["location"]


def _finish(h, location, **headers):
    code = parse_qs(location.split("#", 1)[1])["sso"][0]
    return _call(h.S, "POST", "/auth/finish", {"code": code, "verifier": "tab-verifier"}, headers)


def test_the_start_gives_the_browser_a_cookie_no_script_reads(known):
    h, p, _ = known
    state, cookie = _started(h, p)
    name, value = _pair(cookie).split("=", 1)
    attributes = {part.strip().lower() for part in cookie.split(";")[1:]}
    assert name == "__Host-Http-dv_sign_in" and len(value) == 43
    assert {"httponly", "secure", "path=/", "samesite=lax"} <= attributes
    assert f"max-age={sign_in_browser.TTL_SECONDS}" in attributes
    assert not any(a.startswith("domain") for a in attributes)
    assert sign_in_browser.TTL_SECONDS > sso_state.STATE_TTL_SECONDS
    record = h.redis.rows["sso:state:" + state]
    assert value not in str(record)                    # the state keeps its hash alone


def test_a_second_tab_s_start_keeps_the_first_s(known):
    h, p, _ = known
    first, cookie = _started(h, p)
    nonce = h.nonce
    second, again = _started(h, p, {"Cookie": _pair(cookie)})
    assert first != second and _pair(again) == _pair(cookie)
    h.nonce = nonce                                # the provider answers the first one now
    assert "#sso=" in _back(h, p, first, _pair(again))


def test_a_value_that_is_not_ours_is_replaced(known):
    h, p, _ = known
    _state, cookie = _started(h, p, {"Cookie": "__Host-Http-dv_sign_in=x"})
    assert _pair(cookie) != "__Host-Http-dv_sign_in=x"


@pytest.mark.parametrize("cookie", [None, "__Host-Http-dv_sign_in=" + "A" * 43, "dv_sign_in={value}",
                                    "__Host-Http-dv_sign_in_8443={value}"])
def test_a_sign_in_that_comes_back_to_another_browser_makes_no_code(known, cookie):
    h, p, _ = known
    state, given = _started(h, p)
    value = _pair(given).split("=", 1)[1]
    location = _back(h, p, state, cookie.format(value=value) if cookie else None)
    assert location == f"/#sso-error={sso.OTHER_BROWSER}"
    assert sso.reason_text(sso.OTHER_BROWSER) != sso.reason_text("nothing-of-the-kind")
    assert not [key for key in h.redis.rows if key.startswith(sign_in_codes.KEY_PREFIX)]


def test_the_page_redeems_the_code_into_its_cookie(known):
    h, p, _ = known
    state, given = _started(h, p)
    location = _back(h, p, state, _pair(given))
    status, body, headers = _finish(h, location, Cookie=_pair(given), **{"X-DV-Client": "page"})
    assert status == 200 and body["session"].startswith("session.") and "access_token" not in body
    assert "dv_session" in headers["set-cookie"]


@pytest.mark.parametrize("sent", ["elsewhere", "as_the_page_elsewhere", "without_the_page_s_header"])
def test_the_code_and_the_verifier_open_nothing_without_the_browser(known, sent):
    """What a script on the page could carry away: the code and a verifier of its own making."""
    h, p, _ = known
    state, given = _started(h, p)
    location = _back(h, p, state, _pair(given))
    headers = {"elsewhere": {}, "as_the_page_elsewhere": {"X-DV-Client": "page"},
               "without_the_page_s_header": {"Cookie": _pair(given)}}[sent]
    status, body, answer = _finish(h, location, **headers)
    assert status == 401 and "access_token" not in str(body) and "dv_session" not in answer.get("set-cookie", "")
    assert _finish(h, location, Cookie=_pair(given), **{"X-DV-Client": "page"})[0] == 401     # and the code is spent


def test_the_desktop_app_s_way_takes_no_cookie(known):
    h, p, _ = known
    verifier = "v" * 50
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    status, out, answer = _call(h.S, "POST", f"/auth/sso/{p.id}/start", {"code_challenge": challenge})
    assert status == 200 and "set-cookie" not in answer
    location = _back(h, p, h.state_of(out["authorization_url"])[0])
    code = parse_qs(location.split("#", 1)[1])["sso"][0]
    status, body, _ = _call(h.S, "POST", "/auth/finish", {"code": code, "code_verifier": verifier})
    assert status == 200 and body["access_token"]


def _addressed(monkeypatch, allowed_hosts):
    """ALLOWED_HOSTS as given, read as the vault reads it (the harness stands in for that otherwise)."""
    from app.core import public_url
    from app.core.config import settings
    monkeypatch.setattr(settings, "allowed_hosts", allowed_hosts)
    monkeypatch.setattr(public_url, "public_base_url", public_url._configured)


@pytest.mark.parametrize("address", ["https://vault.example.test", "vault.example.test"])
def test_the_opener_policy_goes_wherever_the_vault_s_address_reads_as_https(known, monkeypatch, address):
    """A bare name in ALLOWED_HOSTS and a proxy that ends HTTPS and does not say so: the request looks like plain
    HTTP, a sign-in through a provider works, and its window must not be the page's to read."""
    from app.core import session_cookie
    h, _, _ = known
    _addressed(monkeypatch, address)
    monkeypatch.setattr(session_cookie, "taken_as_https", lambda conn: False)
    assert _call(h.S, "GET", "/health")[2]["cross-origin-opener-policy"] == "same-origin"


def test_the_cookie_carries_the_port_of_the_vault_s_address(known):
    """Two vaults on one host name: each has a cookie of its own, as the session's is."""
    h, p, _ = known
    _state, cookie = _started(h, p, {"Host": "vault.example.test:8443"})
    assert _pair(cookie).split("=", 1)[0] == "__Host-Http-dv_sign_in_8443"


@pytest.mark.parametrize("with_cookie", [True, False])
def test_a_sign_in_tied_to_no_browser_is_refused(known, with_cookie):
    """A start kept from before the vault tied sign-ins to a browser: nobody can say whose it was."""
    h, p, _ = known
    state, given = _started(h, p)
    key = "sso:state:" + state
    kept = json.loads(h.redis.rows[key])
    assert kept.pop("browser_hash")
    h.redis.rows[key] = json.dumps(kept)
    location = _back(h, p, state, _pair(given) if with_cookie else None)
    assert location == f"/#sso-error={sso.OTHER_BROWSER}"


@pytest.mark.parametrize("value", ["A" * 43 + "x", "A" * 43 + "%0A", "A" * 42])
def test_a_value_of_another_length_is_not_the_browser_s(value):
    from starlette.requests import HTTPConnection
    conn = HTTPConnection({"type": "http", "scheme": "http", "path": "/", "query_string": b"",
                           "server": ("localhost", 8000),
                           "headers": [(b"host", b"localhost:8000"), (b"cookie", b"")]})
    name = sign_in_browser.cookie_name(conn)
    conn._cookies = {name: "A" * 43}
    assert sign_in_browser.held_hash(conn)
    conn._cookies = {name: value}
    assert sign_in_browser.held_hash(conn) is None


@pytest.mark.parametrize("host,sent", [("localhost:8000", True), ("192.0.2.7:8000", False)])
def test_the_opener_policy_goes_where_a_browser_acts_on_it(known, monkeypatch, host, sent):
    """On a vault without an https address: over HTTPS and on this computer. Anywhere else a browser reports the
    header as a mistake of the page."""
    from app.core import session_cookie
    h, _, _ = known
    _addressed(monkeypatch, "")
    monkeypatch.setattr(session_cookie, "taken_as_https", lambda conn: False)
    headers = _call(h.S, "GET", "/health", headers={"Host": host})[2]
    assert headers.get("cross-origin-opener-policy") == ("same-origin" if sent else None)
    monkeypatch.setattr(session_cookie, "taken_as_https", lambda conn: True)
    assert _call(h.S, "GET", "/health", headers={"Host": host})[2]["cross-origin-opener-policy"] == "same-origin"
