"""A link's page answers HEAD as it answers GET, without the body; no other anonymous link route answers HEAD.

A HEAD is what a link checker, a crawler or a chat app's preview sends to learn about a URL without
fetching it. A link's page (/l/, /p/, /u/) is the same file for every token: it reads no link and spends
nothing, so a HEAD to it gets the page's answer and headers with no body, as HTTP asks. A HEAD must never
reach a link's redeem, its download or the upload link's routes: a HEAD that ran the download would use up
the grant the person's own click is about to need. FastAPI answers HEAD on a route declared for GET alone
with 405 (Starlette's own Route would add HEAD to it), so this holds as long as no other link route is
declared with HEAD, or through a route class that adds it. Pinned here for every route under the anonymous
link families, found from the app's own route table (included routers followed, tests/_route_walk.py), and
run against the app offline; the live half (each route, with a real token and grant, answering as here and
spending nothing) is in tests/test_api_link_routes_refuse_head.py.
"""
import asyncio
import uuid

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as S  # noqa: E402
from app.core.log_redaction import SECRET_PATH_ROUTES  # noqa: E402
from app.core.rate_limiter import classify_api_rate_limit, is_opening, is_page  # noqa: E402
from _route_walk import served_routes  # noqa: E402

pytestmark = pytest.mark.unit

LINK_FAMILIES = ("/l/", "/p/", "/u/", "/public-links/", "/note-links/", "/receivers/")

# The pages a link's address opens: the only link routes a HEAD reaches.
PAGES = ("/l/{token}", "/p/{token}", "/u/{token}")
# Those of them that also answer one command of curl or wget, with a POST.
TERMINAL = ("/p/{token}", "/u/{token}")

# Set per request by the rate limiter: the time a window resets moves between two requests.
PER_REQUEST = {"x-ratelimit-reset", "x-ratelimit-remaining"}


def _link_routes():
    """The routes that take an anonymous link's token, as (full path, route): a family's prefix followed by
    {token}, the routes of included routers among them."""
    return [(path, route) for path, route in served_routes(S.app.routes)
            if any(path.startswith(prefix + "{token}") for prefix in LINK_FAMILIES)]


def _sample(path):
    """``path`` with a value in each of its parameters."""
    while "{" in path:
        start = path.index("{")
        end = path.index("}", start)
        name = path[start + 1:end].split(":")[0]
        value = "7" if name.endswith("index") else (str(uuid.uuid4()) if name.endswith("id") else "sample-token")
        path = path[:start] + value + path[end + 1:]
    return path


def _call(method, path, **headers):
    """One request to the app in raw ASGI (the suite has no HTTP test client): (status, headers, body)."""
    sent = []

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path,
                 "raw_path": path.encode(), "query_string": b"", "root_path": "",
                 "headers": [(b"host", b"testserver"), *((k.encode(), v.encode()) for k, v in headers.items())],
                 "client": ("192.0.2.10", 1234), "server": ("testserver", 80), "scheme": "http"}
        answered = asyncio.Event()
        handed = False

        async def receive():
            # The body once, then nothing until the client leaves, as a server does: a file response
            # waits on receive() for that disconnect while it streams.
            nonlocal handed
            if not handed:
                handed = True
                return {"type": "http.request", "body": b"", "more_body": False}
            await answered.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            sent.append(message)
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                answered.set()

        await S.app(scope, receive, send)

    run_coroutine(drive(), timeout=30)
    start = next(m for m in sent if m["type"] == "http.response.start")
    headers = sorted((k.decode().lower(), v.decode()) for k, v in start.get("headers", []))
    return start["status"], headers, b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")


def test_the_link_families_are_the_ones_the_access_log_masks():
    masked = {prefix for prefix, _follow in SECRET_PATH_ROUTES}
    assert set(LINK_FAMILIES) == masked - {"/invites/", "/reset/", "/shares/"}


def test_every_link_route_is_found():
    paths = {path for path, _route in _link_routes()}
    for expected in ("/l/{token}", "/p/{token}", "/u/{token}", "/public-links/{token}/redeem",
                     "/public-links/{token}/download/{file_id}", "/note-links/{token}/redeem"):
        assert expected in paths, expected
    assert any(p.startswith("/receivers/{token}/") for p in paths), paths


def test_only_a_links_page_answers_head():
    answering = sorted(path for path, route in _link_routes() if "HEAD" in (getattr(route, "methods", None) or ()))
    assert answering == sorted(PAGES), f"a HEAD would reach these: {answering}"


def test_a_page_answers_head_with_its_get_handler_which_reads_no_link():
    """The HEAD of a page runs the very handler its GET runs, and that handler takes the token and nothing else:
    no database, no request, no dependency, so it can count no use, redeem nothing and write no row."""
    for page in PAGES:
        handlers = {}
        for path, route in _link_routes():
            if path == page:
                for method in route.methods:
                    handlers[method] = route
        # A file link's page and an upload link's answer curl and wget too: with POST alone, by their own functions.
        terminal = handlers.pop("POST", None)
        assert (terminal is not None) == (page in TERMINAL), page
        assert terminal is None or terminal.endpoint is not handlers["GET"].endpoint, page
        assert set(handlers) == {"GET", "HEAD"}, (page, set(handlers))
        assert handlers["HEAD"].endpoint is handlers["GET"].endpoint, page
        for route in handlers.values():
            assert route.dependant.dependencies == [], page
            assert [p.name for p in route.dependant.path_params] == ["token"], page
            assert not (route.dependant.query_params or route.dependant.body_params
                        or route.dependant.header_params or route.dependant.cookie_params), page
            assert route.dependant.request_param_name is None, page


def test_head_on_a_page_answers_what_get_does_without_a_body():
    for page in PAGES:
        url = _sample(page)
        got_status, got_headers, got_body = _call("GET", url)
        head_status, head_headers, head_body = _call("HEAD", url)
        assert got_status == 200 and got_body.startswith(b"<!DOCTYPE html>"), (url, got_status)
        assert head_status == got_status, (url, head_status)
        assert head_body == b"", url
        assert ([h for h in head_headers if h[0] not in PER_REQUEST]
                == [h for h in got_headers if h[0] not in PER_REQUEST]), url
        assert ("content-length", str(len(got_body))) in head_headers, url
        assert ("x-robots-tag", "noindex, nofollow") in head_headers, url
        assert any(k == "cache-control" and "no-store" in v for k, v in head_headers), url


def _the_same_each_time(headers):
    return [(name, value) for name, value in headers if name not in PER_REQUEST]


@pytest.mark.parametrize("page", PAGES)
def test_a_page_is_the_same_file_whatever_stands_for_the_token_and_repeats_none_of_it(page):
    """Nobody's opening of a page is counted (app/core/rate_limiter.py, is_page), so nothing a caller writes there may
    cost more or come back."""
    _status, plain, body = _call("GET", _sample(page))
    for odd in ("t" * 4096, "odd%00token", "odd\x00token", "odd<script>token", "odd token"):
        status, headers, got = _call("GET", page.replace("{token}", odd))
        assert status == 200 and got == body, odd[:20]
        assert _the_same_each_time(headers) == _the_same_each_time(plain), odd[:20]
    for no_page in (page.replace("{token}", "odd/token"), page.replace("{token}", "")):
        status, headers, got = _call("GET", no_page)
        assert status == 404 and b"odd" not in got and "x-ratelimit-limit" in dict(headers), no_page


def test_every_route_that_looks_at_a_links_token_is_counted_as_before():
    """Only the pages, which look at no token, are not counted. What redeems, downloads or uploads is counted by
    address among the requests without a sign-in, before the limits those routes keep for a link."""
    counted = {(method, path): classify_api_rate_limit(method, _sample(path))
               for path, route in _link_routes() for method in route.methods if not is_page(method, _sample(path))}
    assert not {key for key in counted if is_opening(key[0], _sample(key[1]))}
    assert set(counted.values()) == {"default"}
    assert {path for method, path in counted if method != "GET"} >= {
        "/note-links/{token}/redeem", "/public-links/{token}/redeem", "/p/{token}", "/u/{token}",
        "/receivers/{token}/upload-session", "/receivers/{token}/upload-session/{session_id}/chunks/{chunk_index}"}
    assert {path for method, path in counted if method == "GET"} >= {
        "/public-links/{token}/download/{file_id}", "/receivers/{token}/page"}
    assert {path for path, route in _link_routes() for method in route.methods
            if is_page(method, _sample(path))} == set(PAGES)


def test_head_on_every_other_link_route_answers_405():
    others = sorted({path for path, _route in _link_routes() if path not in PAGES})
    assert len(others) >= 6, others
    for path in others:
        status, _headers, _body = _call("HEAD", _sample(path))
        assert status == 405, (path, status)


def test_the_route_class_adds_no_head_to_a_get_route():
    # The behaviour the rule above rests on: a route declared for GET alone keeps exactly GET, so a page's HEAD
    # is a route of its own, declared, and every other link route that takes GET refuses HEAD.
    from fastapi import FastAPI

    probe = FastAPI()

    @probe.get("/p/{token}")
    def page(token: str):
        return {}

    [route] = [r for r in probe.routes if getattr(r, "path", "") == "/p/{token}"]
    assert route.methods == {"GET"}
    for path, route in _link_routes():
        if "GET" in route.methods:
            assert route.methods == {"GET"}, (path, route.methods)
        if "HEAD" in route.methods:
            assert route.methods == {"HEAD"} and path in PAGES, (path, route.methods)
