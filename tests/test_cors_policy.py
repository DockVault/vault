"""Which origins a browser may call the API from, and which may send credentials (app/api/api_server.py,
_cors_policy). No origin may send credentials unless the operator named it in CORS_ALLOW_ORIGINS: a development
build's localhost dev origin is let in without them, and so is every origin a "*" lets in."""
import pytest
from starlette.middleware.cors import CORSMiddleware

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("configured, environment, origins, credentials", [
    ("https://ui.example.com", "production", ["https://ui.example.com"], True),
    (" https://a.example.com , https://b.example.com ,", "development",
     ["https://a.example.com", "https://b.example.com"], True),
    ("http://localhost:3000", "development", ["http://localhost:3000"], True),
    ("*", "production", ["*"], False),
    (" * ", "development", ["*"], False),
    ("https://ui.example.com, *", "production", ["*"], False),
    ("", "development", ["http://localhost:3000"], False),
    ("  ", "development", ["http://localhost:3000"], False),
    ("", "production", [], False),
    (None, "production", [], False),
])
def test_only_origins_the_operator_named_may_send_credentials(configured, environment, origins, credentials):
    assert api._cors_policy(configured, environment) == (origins, credentials)


def _preflight(origins, credentials, origin):
    """The headers a preflight from ``origin`` is answered with, by the CORS layer the API adds."""
    async def inner(scope, receive, send):
        raise AssertionError("a preflight never reaches the application")
    layer = CORSMiddleware(inner, allow_origins=origins, allow_credentials=credentials,
                           allow_methods=["*"], allow_headers=["*"])
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)
    scope = {"type": "http", "method": "OPTIONS", "path": "/vaults", "raw_path": b"/vaults", "query_string": b"",
             "headers": [(b"origin", origin.encode()), (b"access-control-request-method", b"GET"),
                         (b"access-control-request-headers", b"authorization")],
             "scheme": "http", "server": ("testserver", 80), "client": ("192.0.2.1", 1234), "root_path": "",
             "http_version": "1.1"}
    run_coroutine(layer(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    return start["status"], {k.decode().lower(): v.decode() for k, v in start["headers"]}


def test_the_development_origin_is_let_in_without_credentials():
    status, headers = _preflight(*api._cors_policy("", "development"), "http://localhost:3000")
    assert status == 200 and headers["access-control-allow-origin"] == "http://localhost:3000", headers
    assert "access-control-allow-credentials" not in headers, headers
    # The bearer token the web app sends is a header the preflight allows: the dev origin still signs in.
    assert "authorization" in headers["access-control-allow-headers"].lower(), headers


def test_an_origin_the_operator_named_still_sends_credentials():
    status, headers = _preflight(*api._cors_policy("https://ui.example.com", "production"), "https://ui.example.com")
    assert status == 200 and headers["access-control-allow-credentials"] == "true", headers
    status, headers = _preflight(*api._cors_policy("https://ui.example.com", "production"), "http://localhost:3000")
    assert status == 400 and "access-control-allow-origin" not in headers, headers


def test_every_origin_let_in_by_a_wildcard_is_let_in_without_credentials():
    """CORS_ALLOW_ORIGINS=* lets any page call the API, and so never with the browser's credentials: the answer is
    the wildcard itself, with no credentials header, not the asking origin echoed back with credentials allowed."""
    for configured in ("*", "https://ui.example.com,*"):
        status, headers = _preflight(*api._cors_policy(configured, "production"), "https://anywhere.example.net")
        assert status == 200 and headers["access-control-allow-origin"] == "*", headers
        assert "access-control-allow-credentials" not in headers, headers
    # The same layer with credentials allowed, as before: the asking origin is echoed, credentials and all.
    status, headers = _preflight(["*"], True, "https://anywhere.example.net")
    assert headers["access-control-allow-origin"] == "https://anywhere.example.net", headers
    assert headers["access-control-allow-credentials"] == "true", headers


def test_the_api_adds_its_cors_layer_by_the_policy():
    layers = [m for m in api.app.user_middleware if m.cls is CORSMiddleware]
    assert len(layers) == 1
    origins, credentials = api._cors_policy(api.os.getenv("CORS_ALLOW_ORIGINS", ""), api.settings.environment)
    assert layers[0].kwargs["allow_origins"] == origins
    assert layers[0].kwargs["allow_credentials"] is credentials
