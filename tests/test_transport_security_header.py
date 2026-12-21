"""When the vault sends Strict-Transport-Security, through the middleware that sets it. Offline.

It always sent the header when its own scheme was https: its own TLS, or X-Forwarded-Proto from a proxy that
TRUSTED_PROXIES names. Behind a proxy nobody named it saw plain HTTP and sent none, though the browser used HTTPS.

Now the header also follows the rule that makes the session cookie Secure, when the browser used the host name of
the vault's configured address (ALLOWED_HOSTS; ADMIN_SURFACE_URL where only the administration is served):
- an address written with https:// sends it always;
- a bare name sends it when the request's X-Forwarded-Proto says https, whoever sent it.
A browser ignores the header on an answer received over plain HTTP, and a client that makes the forwarded header up
reaches its own browser only. On these two the value names this host alone (no includeSubDomains): nothing of a
neighbour's is pinned on the word of an address or of a header. No value carries preload.
"""
from types import SimpleNamespace

import pytest
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.requests import Request

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.core import net_utils  # noqa: E402
from app.core import session_cookie as sc  # noqa: E402
from app.core import surfaces  # noqa: E402

pytestmark = pytest.mark.unit

AS_ALWAYS = "max-age=31536000; includeSubDomains"      # the value the vault has always sent
THIS_HOST = "max-age=31536000"
PROXY = "172.18.0.1"                                   # a peer TRUSTED_PROXIES does not name, unless a test says so
HTTPS, HTTP = {"X-Forwarded-Proto": "https"}, {"X-Forwarded-Proto": "http"}


@pytest.fixture(autouse=True)
def deployment(monkeypatch):
    """Set the deployment's addresses, the surface served and the proxies trusted; nothing of either by default."""
    def set_to(allowed="", admin_url="", surface=surfaces.COMBINED, trusted=""):
        real = sc._settings()
        stand_in = SimpleNamespace(allowed_hosts=allowed, admin_surface_url=admin_url,
                                   jwt_secret_key=real.jwt_secret_key, jwt_algorithm=real.jwt_algorithm)
        monkeypatch.setattr(sc, "_settings", lambda: stand_in)
        monkeypatch.setattr(surfaces, "current_surface", lambda: surface)
        monkeypatch.setattr(net_utils.settings, "trusted_proxies", trusted)
        monkeypatch.setattr(net_utils.settings, "trust_all_proxies", False)
        net_utils._trusted_networks.cache_clear()
    set_to()
    yield set_to
    monkeypatch.undo()
    net_utils._trusted_networks.cache_clear()


def _sent(host, headers=None, scheme="http", path="/users/me", answer=None):
    """The Strict-Transport-Security header of the middleware's answer to one request (None for none), and that
    the answer was the route's own."""
    raw = [(b"host", host.encode("latin-1"))]
    raw += [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    request = Request({"type": "http", "method": "GET", "path": path, "raw_path": path.encode(), "query_string": b"",
                       "headers": raw, "scheme": scheme, "server": ("10.0.0.5", 8000), "client": (PROXY, 50000)})
    route = answer or JSONResponse({"ok": True})

    async def call_next(_request):
        return route

    response = run_coroutine(api.SecurityHeadersMiddleware(app=None).dispatch(request, call_next))
    assert response is route and response.headers["x-frame-options"] == "DENY"
    return response.headers.get("strict-transport-security")


# --------------------------------------------------------------------------- as it always was

def test_the_vaults_own_tls_sends_it_as_always():
    assert _sent("vault.example.com", scheme="https") == AS_ALWAYS


def test_a_trusted_proxy_that_says_https_sends_it_as_always(deployment):
    deployment(trusted=PROXY)
    assert _sent("vault.example.com", HTTPS) == AS_ALWAYS
    # ... and the configured address changes nothing of that value.
    deployment(trusted=PROXY, allowed="https://vault.example.com")
    assert _sent("vault.example.com", HTTPS) == AS_ALWAYS


def test_with_no_configured_address_nothing_but_the_vaults_own_scheme_sends_it(deployment):
    assert _sent("vault.example.com") is None
    assert _sent("vault.example.com", HTTPS) is None, "a proxy nobody named was believed"
    deployment(trusted=PROXY)
    assert _sent("vault.example.com", HTTP) is None


# --------------------------------------------------------------------------- by the configured address

def test_an_address_written_with_https_sends_it_always(deployment):
    deployment(allowed="https://vault.example.com")
    for headers in (None, HTTPS, HTTP):
        assert _sent("vault.example.com", headers) == THIS_HOST, headers
    assert _sent("vault.example.com:8443") == THIS_HOST          # the port a proxy passes on changes nothing


def test_a_bare_name_sends_it_when_the_request_says_https_whoever_sent_it(deployment):
    deployment(allowed="vault.example.com")
    assert _sent("vault.example.com", HTTPS) == THIS_HOST


def test_a_bare_name_over_plain_http_with_no_header_gets_none(deployment):
    deployment(allowed="vault.example.com")
    assert _sent("vault.example.com") is None
    assert _sent("vault.example.com", HTTP) is None
    assert _sent("vault.example.com", {"X-Forwarded-Proto": "wss"}) is None


def test_an_address_written_with_http_never_sends_it_on_a_strangers_word(deployment):
    deployment(allowed="http://vault.example.com")
    assert _sent("vault.example.com") is None
    assert _sent("vault.example.com", HTTPS) is None


def test_another_host_name_than_the_configured_one_gets_none(deployment):
    deployment(allowed="https://vault.example.com,other.example.com")
    assert _sent("203.0.113.9", HTTPS) is None                   # the address, not the name
    assert _sent("elsewhere.example.com", HTTPS) is None
    assert _sent("other.example.com") is None                    # a bare name, and no sign of HTTPS
    assert _sent("other.example.com", HTTPS) == THIS_HOST


def test_where_only_the_administration_is_served_its_address_decides(deployment):
    deployment(allowed="vault.example.com", admin_url="https://admin.example.com:8444", surface=surfaces.ADMIN)
    assert _sent("admin.example.com:8444") == THIS_HOST
    assert _sent("vault.example.com", HTTPS) is None, "the other surface's address was used"


# --------------------------------------------------------------------------- what the value pins

def test_the_configured_address_pins_this_host_name_alone_and_nothing_is_preloaded():
    assert api.TRANSPORT_SECURITY == AS_ALWAYS and api.TRANSPORT_SECURITY_THIS_HOST == THIS_HOST
    for value in (api.TRANSPORT_SECURITY, api.TRANSPORT_SECURITY_THIS_HOST):
        assert "preload" not in value.lower() and value.startswith("max-age=31536000")
    assert "includesubdomains" not in api.TRANSPORT_SECURITY_THIS_HOST.lower()


def test_a_page_gets_the_same_header_and_no_upgrade_directive_of_its_own(deployment):
    """The page's content policy asks the browser to upgrade requests only when the vault's own scheme is https:
    that did not change."""
    deployment(allowed="https://vault.example.com")
    page = HTMLResponse("<!doctype html>")
    assert _sent("vault.example.com", path="/", answer=page) == THIS_HOST
    assert "upgrade-insecure-requests" not in page.headers["content-security-policy"]
    own = HTMLResponse("<!doctype html>")
    assert _sent("vault.example.com", scheme="https", path="/", answer=own) == AS_ALWAYS
    assert "upgrade-insecure-requests" in own.headers["content-security-policy"]


def test_a_request_the_rule_cannot_read_gets_none(monkeypatch):
    def broken(_conn):
        raise RuntimeError("no settings")

    monkeypatch.setattr(sc, "_plan", broken)
    assert sc.taken_as_https(object()) is False
    assert _sent("vault.example.com", HTTPS) is None
    assert _sent("vault.example.com", scheme="https") == AS_ALWAYS
