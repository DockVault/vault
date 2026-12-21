"""The session cookie's name and its Secure come from the vault's configured address, not from what a request says
of itself. Offline.

A browser keeps cookies by host and sends them to every port of it, so each vault names its cookie with its port and
reads only that name. The name used to carry the port of the request's Host header: behind a proxy that drops the
port, two vaults on one host name both named it dv_session, and signing in to one ended the session of the other.
And the cookie was Secure only when the vault knew the browser used HTTPS, which behind a proxy that TRUSTED_PROXIES
does not name it never did.

Now both come from the address configuration gives the vault (ALLOWED_HOSTS; ADMIN_SURFACE_URL where only the
administration is served) when the browser used that address's host name:
- the name carries the configured port, whatever port the Host header names;
- the cookie is Secure, with the __Host- prefix, always when the address was written with https://, and for a
  bare name (which reads as https) when the request's X-Forwarded-Proto says https, whoever sent it: that word
  can only make the cookie stricter.
A deployment that names no address for the host keeps the request's port, and a Host header still cannot put
anything but digits into the name.
"""
import re
from types import SimpleNamespace

import pytest
from fastapi.responses import Response
from starlette.requests import Request

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import allowed_hosts  # noqa: E402
from app.core import session_cookie as sc  # noqa: E402
from app.core import surfaces  # noqa: E402

pytestmark = pytest.mark.unit

PROXY = "172.18.0.1"          # the peer the request arrives from: a proxy TRUSTED_PROXIES does not name
HTTPS = {"X-Forwarded-Proto": "https"}


def _request(host, headers=None, cookies=None, scheme="http", client=PROXY):
    raw = [(b"host", host.encode("latin-1"))] if host is not None else []
    raw += [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    if cookies:
        raw.append((b"cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()).encode("latin-1")))
    return Request({"type": "http", "method": "POST", "path": "/x", "raw_path": b"/x", "query_string": b"",
                    "headers": raw, "scheme": scheme, "server": ("10.0.0.5", 8000), "client": (client, 50000)})


@pytest.fixture
def configured(monkeypatch):
    """Set the deployment's addresses and the surface this process serves."""
    def set_to(allowed="", admin_url="", surface=surfaces.COMBINED):
        real = sc._settings()
        stand_in = SimpleNamespace(allowed_hosts=allowed, admin_surface_url=admin_url,
                                   jwt_secret_key=real.jwt_secret_key, jwt_algorithm=real.jwt_algorithm)
        monkeypatch.setattr(sc, "_settings", lambda: stand_in)
        monkeypatch.setattr(surfaces, "current_surface", lambda: surface)
    return set_to


def _set(request):
    """The Set-Cookie line of a sign-in through `request`."""
    response = Response()
    sc.set_session_cookie(response, request, "tok", {"exp": 4102444800})
    lines = [v.decode("latin-1") for k, v in response.raw_headers if k == b"set-cookie"]
    assert len(lines) == 1
    return lines[0]


# --------------------------------------------------------------------------- the name

@pytest.mark.parametrize("host", [
    "vault.example.com",                 # a proxy that drops the port
    "vault.example.com:8443",            # one that keeps it
    "vault.example.com:8000",            # one that passes the port it connects to
    "vault.example.com:1", "vault.example.com:65535", "VAULT.Example.COM:9",   # a request that makes one up
])
def test_the_name_carries_the_configured_port_whatever_port_the_host_header_names(configured, host):
    configured("vault.example.com:8443")
    assert sc.cookie_name(_request(host)) == "dv_session_8443"
    assert sc.cookie_name(_request(host, HTTPS)) == "__Host-dv_session_8443"
    configured("https://vault.example.com:8443")
    assert sc.cookie_name(_request(host)) == "__Host-dv_session_8443"


def test_two_vaults_on_one_host_name_keep_two_names_behind_a_proxy_that_drops_the_port(configured):
    through_the_proxy = _request("vault.example.com")        # no port, and no word of the scheme either
    configured("https://vault.example.com:8785")
    first = sc.cookie_name(through_the_proxy)
    configured("https://vault.example.com:8787")
    second = sc.cookie_name(through_the_proxy)
    assert (first, second) == ("__Host-dv_session_8785", "__Host-dv_session_8787")
    # Each reads only its own: the other's cookie, which the browser sends too, is not its session.
    both = {first: "token-of-the-first", second: "token-of-the-second"}
    assert sc.cookie_token(_request("vault.example.com", HTTPS, cookies=both)) == "token-of-the-second"


@pytest.mark.parametrize("entry, name", [
    ("vault.example.com", "dv_session"),                    # a bare name is https on its own port: no port in the name
    ("https://vault.example.com", "__Host-dv_session"),
    ("https://vault.example.com:443", "__Host-dv_session"),
    ("http://vault.example.com:80", "dv_session"),
    ("vault.example.com:8443", "dv_session_8443"),
    ("http://vault.example.com:8200", "dv_session_8200"),
])
def test_the_schemes_own_port_is_not_named_and_any_other_is(configured, entry, name):
    configured(entry)
    assert sc.cookie_name(_request("vault.example.com:8000")) == name


def test_among_several_addresses_of_one_host_name_the_requests_port_picks_and_no_other_port_can(configured):
    configured("http://localhost:8200, http://localhost:9000, vault.example.com")
    assert sc.cookie_name(_request("localhost:8200")) == "dv_session_8200"
    assert sc.cookie_name(_request("localhost:9000")) == "dv_session_9000"
    # A port configuration does not give is not taken: the first address of that host name stands.
    assert sc.cookie_name(_request("localhost:7777")) == "dv_session_8200"
    assert sc.cookie_name(_request("localhost")) == "dv_session_8200"
    assert sc.cookie_name(_request("vault.example.com:9000")) == "dv_session"


def test_a_host_name_configuration_does_not_give_keeps_the_requests_port(configured):
    configured("vault.example.com, *")
    assert sc.cookie_name(_request("localhost:8200")) == "dv_session_8200"
    assert sc.cookie_name(_request("localhost")) == "dv_session"
    configured("")
    assert sc.cookie_name(_request("vault.example.com:8443")) == "dv_session_8443"
    configured("*.example.com")                              # a wildcard is no address
    assert sc.cookie_name(_request("vault.example.com:8443")) == "dv_session_8443"


HOSTILE = ["vault.example.com;Domain=example.com", "vault.example.com:80;Domain=example.com", "a,b", "a=b:1",
           "a/b:2", "user@vault.example.com:3", "vault example.com", "vault.example.com:%0d%0aSet-Cookie:x=1",
           "vault.example.com:+80", "vault.example.com:-1", "vault.example.com:99999",
           "vault.example.com:" + "9" * 4000,
           "vault.example.com:80\r\nSet-Cookie: x=1", "vault.example.com:8\x000", "", ":", "[::1", "[::1]:8443",
           "vault.example.com:0x50", "vault.example.com:８０"]


@pytest.mark.parametrize("allowed", ["", "vault.example.com:8443", "https://vault.example.com:8443"])
@pytest.mark.parametrize("host", HOSTILE)
def test_a_crafted_host_header_puts_nothing_but_a_port_number_into_the_name(configured, allowed, host):
    configured(allowed)
    for headers in ({}, HTTPS):
        request = _request(host.encode("utf-8").decode("latin-1"), headers)
        name = sc.cookie_name(request)
        assert re.fullmatch(r"(__Host-)?dv_session(_[0-9]{1,5})?", name), name
        line = _set(request)
        assert line.startswith(name + "=tok; ") and line.count("=tok") == 1
        attributes = {part.split("=")[0].strip().lower() for part in line.split(";")[1:]}
        assert attributes <= {"httponly", "max-age", "path", "samesite", "secure"}, line
        assert "Path=/" in line and "SameSite=strict" in line and "domain" not in line.lower()


def test_no_host_header_at_all_names_the_plain_cookie(configured):
    configured("https://vault.example.com:8443")
    assert sc.cookie_name(_request(None)) == "dv_session_8000"       # starlette reads the server's own address then


# --------------------------------------------------------------------------- Secure

def test_behind_a_proxy_trusted_proxies_does_not_name_the_cookie_is_secure_under_the_configured_https_address(
        configured, capsys):
    sc._unsecured_warned.clear()
    configured("vault.example.com")
    request = _request("vault.example.com", HTTPS)
    assert sc.is_https(request) is False                     # the proxy's word is still not taken for anything else
    line = _set(request)
    assert line.startswith("__Host-dv_session=tok; ") and "; Secure" in line and "HttpOnly" in line
    assert "WARNING" not in capsys.readouterr().err
    # Read back under that name alone: a cookie of the plain name, which a neighbouring host name could set, is not it.
    assert sc.cookie_token(_request("vault.example.com", HTTPS, cookies={"__Host-dv_session": "mine"})) == "mine"
    assert sc.cookie_token(_request("vault.example.com", HTTPS, cookies={"dv_session": "tossed"})) is None


NO_SIGN = ({}, {"X-Forwarded-Proto": "http"}, {"X-Forwarded-Proto": "http, https"})


def test_under_a_bare_name_with_no_sign_of_https_the_cookie_is_plain_and_the_log_says_so_once(configured, capsys):
    """A bare name reads as https, but a vault opened over plain HTTP under it must still get a cookie its browser
    keeps."""
    sc._unsecured_warned.clear()
    try:
        configured("vault.example.com")
        for headers in NO_SIGN:
            line = _set(_request("vault.example.com:8200", headers))
            assert line.startswith("dv_session=tok; ") and "secure" not in line.lower(), line
        said = capsys.readouterr().err
        assert said.count("WARNING") == 1 and "'vault.example.com'" in said and "shows no sign of HTTPS" in said
        assert all(way in said for way in ("https:// in ALLOWED_HOSTS", "TRUSTED_PROXIES", "X-Forwarded-Proto: https"))
    finally:
        sc._unsecured_warned.clear()


@pytest.mark.parametrize("entry, name", [("https://vault.example.com", "__Host-dv_session"),
                                         ("HTTPS://Vault.Example.com:8443/", "__Host-dv_session_8443")])
def test_an_address_written_with_https_is_secure_whatever_the_request_says(configured, capsys, entry, name):
    """The deployment said the vault is reached over HTTPS: a proxy that sends no X-Forwarded-Proto, or a wrong
    one, does not make the cookie weaker."""
    sc._unsecured_warned.clear()
    configured(entry)
    for headers in NO_SIGN + (HTTPS,):
        request = _request("vault.example.com", headers)
        line = _set(request)
        assert line.startswith(name + "=tok; ") and "; Secure" in line and "HttpOnly" in line, line
        assert sc.cookie_token(_request("vault.example.com", headers, cookies={name: "mine"})) == "mine"
        assert sc.cookie_token(_request("vault.example.com", headers, cookies={name[len("__Host-"):]: "x"})) is None
    assert capsys.readouterr().err == ""
    # Another address of the same name, written as plain http, is still its own.
    configured(entry + ", http://vault.example.com:8200")
    line = _set(_request("vault.example.com:8200"))
    assert line.startswith("dv_session_8200=tok; ") and "secure" not in line.lower()
    sc._unsecured_warned.clear()


def test_an_http_address_is_not_made_secure_by_a_proxy_nobody_trusts_and_the_log_names_both_ways_out(
        configured, capsys):
    sc._unsecured_warned.clear()
    try:
        configured("http://vault.example.com:8200")
        line = _set(_request("vault.example.com", HTTPS))
        assert line.startswith("dv_session_8200=tok; ") and "secure" not in line.lower()
        said = capsys.readouterr().err
        assert said.count("WARNING") == 1 and "TRUSTED_PROXIES" in said and "ALLOWED_HOSTS" in said and PROXY in said
        # A host name configuration does not give: the same, even beside an address written with https.
        sc._unsecured_warned.clear()
        configured("https://vault.example.com")
        line = _set(_request("other.example.com", HTTPS))
        assert line.startswith("dv_session=tok; ") and "secure" not in line.lower()
        assert capsys.readouterr().err.count("WARNING") == 1
    finally:
        sc._unsecured_warned.clear()


def test_https_the_vault_knows_of_is_secure_whatever_the_configured_scheme(configured):
    configured("http://vault.example.com:8200")
    line = _set(_request("vault.example.com", scheme="https"))
    assert line.startswith("__Host-dv_session_8200=tok; ") and "; Secure" in line


def test_signing_out_removes_both_names_of_the_configured_port(configured):
    configured("https://vault.example.com:8443")
    response = Response()
    sc.clear_session_cookie(response, _request("vault.example.com", HTTPS))
    removed = [v.decode("latin-1") for k, v in response.raw_headers if k == b"set-cookie"]
    assert [line.split("=")[0] for line in removed] == ["__Host-dv_session_8443", "dv_session_8443"]
    assert all("Max-Age=0" in line for line in removed)


# --------------------------------------------------------------------------- the administration's own surface

def test_where_only_the_administration_is_served_its_own_address_names_the_cookie(configured):
    # The administration on its own port of the host the user surface is on: the two keep two cookies.
    configured("http://localhost:8200", admin_url="", surface=surfaces.ADMIN)
    assert sc.cookie_name(_request("localhost:8001")) == "dv_session_8001"
    configured("http://localhost:8200", admin_url="", surface=surfaces.USER)
    assert sc.cookie_name(_request("localhost:8200")) == "dv_session_8200"
    # With an address of its own, that address names it; ALLOWED_HOSTS does not.
    configured("admin.example.com:8443, vault.example.com", admin_url="https://admin.example.com:9443",
               surface=surfaces.ADMIN)
    assert sc.cookie_name(_request("admin.example.com")) == "__Host-dv_session_9443"   # written with https
    assert sc.cookie_name(_request("vault.example.com:8001")) == "dv_session_8001"
    # On a combined deployment ALLOWED_HOSTS names it, the administration's address nothing.
    configured("admin.example.com:8443", admin_url="https://admin.example.com:9443", surface=surfaces.COMBINED)
    assert sc.cookie_name(_request("admin.example.com")) == "dv_session_8443"


# --------------------------------------------------------------------------- the reader of the addresses

@pytest.mark.parametrize("raw, found", [
    ("", []),
    ("*", []),
    ("vault.example.com", [("https", "vault.example.com", None, False)]),
    ("Vault.Example.com:8443, http://LOCALHOST:8200/, *.example.com, https://*.example.com",
     [("https", "vault.example.com", 8443, False), ("http", "localhost", 8200, True)]),
    ("https://a.example:443, http://b.example:80, http://c.example:443",
     [("https", "a.example", None, True), ("http", "b.example", None, True), ("http", "c.example", 443, True)]),
    ("ftp://files.example, https://bad.example:99999, https://ok.example", [("https", "ok.example", None, True)]),
])
def test_every_address_the_entries_give_is_read_with_its_scheme_and_port(raw, found):
    assert allowed_hosts.origins(raw) == found


@pytest.mark.parametrize("raw", [
    "vault.example.com", "vault.example.com:8443", "*, http://localhost:8200, a.example",
    "https://vault.example.com:443", "*.example.com, HTTPS://Vault.Example.com/x", "*", ""])
def test_the_first_address_is_the_one_emailed_links_are_built_on(raw):
    from urllib.parse import urlsplit
    base = allowed_hosts.link_base(raw)
    first = (allowed_hosts.origins(raw) or [None])[0]
    if not base:
        assert first is None
        return
    parts = urlsplit(base)
    own = {"https": 443, "http": 80}[parts.scheme]
    assert first[:3] == (parts.scheme, parts.hostname, None if parts.port in (None, own) else parts.port)
    assert first[3] is ("://" in next(e for e in allowed_hosts.entries(raw) if "*" not in e))
