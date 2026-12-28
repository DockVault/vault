"""The vault serves no HTML document but the pages its signed list of web files names (.github/scripts/web_manifest.py).

The list says so (``"documents": "listed-only"``), and a browser that checks the vault's web code then treats any other
document from the vault's address as changed, whatever it holds: a page that came from anywhere else would run on the
same origin as the real ones. So an error is JSON, never a page, and a route that has something to say to a person
sends the browser to a listed page. The development server's API reference pages (``/docs``, ``/redoc``) are made only
with ENVIRONMENT=development, which no release runs with.

``/__dv_sink__/`` is the other address the list names: the page's own service worker answers it (static/js/download-sw.js)
and the server never does, so a request that reaches the server finds nothing there.
"""
import importlib.util
import re
import sys
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as S  # noqa: E402
from _route_walk import served_routes  # noqa: E402
from test_link_routes_refuse_head import _call  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location("web_manifest_documents", ROOT / ".github" / "scripts" / "web_manifest.py")
WM = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = WM
_SPEC.loader.exec_module(WM)

DOCUMENT_TYPES = ("text/html", "application/xhtml+xml", "image/svg+xml")


def _type(headers):
    return dict(headers).get("content-type", "")


def test_every_page_route_of_the_list_serves_its_listed_file():
    for route, target in WM.ROUTES.items():
        status, headers, body = _call("GET", route.replace("*", "sample-token"))
        assert status == 200 and body == (ROOT / target.lstrip("/")).read_bytes(), route
        assert ("text/html" in _type(headers)) == target.endswith(".html"), route


def test_no_route_makes_a_page_of_its_own():
    """No answer of the app is built as HTML, and every HTML file it opens by name is one the list names."""
    listed = {target.rsplit("/", 1)[1] for target in WM.ROUTES.values() if target.endswith(".html")}
    opened = set()
    for path in sorted((ROOT / "app").rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        assert "HTMLResponse" not in source, path.name
        assert not re.search(r"""(media_type|content[-_]type)["']?\s*[=:]\s*["'](text/html|application/xhtml)""", source,
                             re.IGNORECASE), path.name
        opened |= set(re.findall(r"""["']([\w-]+\.html)["']\s*\)""", source))
    assert opened == listed


@pytest.mark.parametrize("method, path, status", [
    ("GET", "/no-such-page", 404),
    ("GET", "/p/sample-token/more", 404),
    ("GET", "/static/no-such-file.html", 404),
    ("GET", "/static/", 404),
    ("POST", "/l/sample-token", 405),
    ("POST", "/p/sample-token", 400),       # a terminal's request, answered in plain text
    ("POST", "/u/sample-token", 400),
    ("GET", "/public-links/sample-token/download/not-an-id", 422),
    ("GET", "/vaults", (401, 403)),
])
def test_an_error_is_never_a_page(method, path, status):
    for asked in ({}, {"accept": "text/html,application/xhtml+xml,*/*;q=0.8"}):         # and not for a browser either
        got, headers, body = _call(method, path, **asked)
        assert got in (status if isinstance(status, tuple) else (status,)), (path, got)
        assert not any(t in _type(headers) for t in DOCUMENT_TYPES), (path, headers)
        assert b"<html" not in body.lower()


@pytest.mark.parametrize("name, data, kind, saved", [
    ("logo.0a1b2c3d.svg", b'<svg xmlns="http://www.w3.org/2000/svg"/>', "image/svg+xml", True),
    ("logo.0a1b2c3d.png", b"\x89PNG\r\n\x1a\n", "image/png", False),
    ("favicon.0a1b2c3d.ico", b"\x00\x00\x01\x00", "image/x-icon", False),
])
def test_an_uploaded_svg_opened_by_itself_is_saved_not_shown(monkeypatch, tmp_path, name, data, kind, saved):
    """An SVG is a document when it is opened by itself ("Open image in new tab"), and no list can name one an
    administrator uploaded. So it is sent as a file to save; the pages show it as a picture, where a browser does not
    look at that header. The other pictures are no documents and open as before."""
    monkeypatch.setattr(S, "BRAND_ASSET_DIR", str(tmp_path))
    (tmp_path / name).write_bytes(data)
    status, headers, body = _call("GET", f"/brand-assets/{name}")
    headers = dict(headers)
    assert status == 200 and body == data and _type(headers).startswith(kind)
    assert headers.get("content-disposition") == ("attachment" if saved else None)
    assert "sandbox" in headers["content-security-policy"] and headers["x-content-type-options"] == "nosniff"


def test_the_api_reference_pages_are_made_only_in_development():
    source = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    for name, path in (("docs_url", "/docs"), ("redoc_url", "/redoc"), ("openapi_url", "/openapi.json")):
        assert f'{name}="{path}" if settings.environment == "development" else None' in source


@pytest.mark.parametrize("method", ["GET", "HEAD", "POST"])
def test_the_server_answers_nothing_under_the_download_sink(method):
    for path in ("/__dv_sink__/", "/__dv_sink__/0b6c", "/__dv_sink__/0b6c/more", "/__dv_sink__"):
        status, headers, body = _call(method, path, accept="text/html")
        assert status == 404 and not any(t in _type(headers) for t in DOCUMENT_TYPES), (method, path, status)
        assert b"<" not in body
    assert not [p for p, _route in served_routes(S.app.routes) if p.startswith(("/{", "/__dv_sink__"))]
