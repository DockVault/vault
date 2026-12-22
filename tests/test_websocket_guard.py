"""A WebSocket costs little before anyone knows who opened it.

/ws/monitor accepts anyone and parses the first message to learn who is calling. With uvicorn's
defaults (16 MiB messages, per-message compression on) about 16 KB on the wire became a 16 MiB message
parsed on the event loop: a second of event loop and 400 MiB for one message, and the HTTP rate
limiter never saw the socket. These drive app.core.websocket_guard directly with ASGI messages, then
the real application's socket route, and pin that the server is started with the small limits.
tests/test_websocket_guard_live.py checks the deployed stack.
"""
import ast
import json
import re
import time
import tracemalloc
from pathlib import Path

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env
from app.core import websocket_guard as wg

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
KiB = 1024


# --------------------------------------------------------------------------- an ASGI harness

class _Socket:
    """An application that accepts, then reads messages until the client goes away, answering each."""

    def __init__(self):
        self.calls = 0
        self.read = []
        self.sent_after_close = 0

    async def __call__(self, scope, receive, send):
        self.calls += 1
        assert (await receive())["type"] == "websocket.connect"
        await send({"type": "websocket.accept"})
        while True:
            message = await receive()
            self.read.append(message)
            if message["type"] == "websocket.disconnect":
                await send({"type": "websocket.close", "code": 1000})   # the finally of a real handler
                return
            await send({"type": "websocket.send", "text": "ok"})


def _drive(app, messages, *, allow=True, limit=wg.WS_MESSAGE_LIMIT, client=("198.51.100.7", 4000)):
    """Run the guard over `app` with the client sending `messages`; return what the server was sent."""
    queue = [{"type": "websocket.connect"}] + [
        {"type": "websocket.receive", **({"bytes": m} if isinstance(m, bytes) else {"text": m})}
        for m in messages] + [{"type": "websocket.disconnect", "code": 1000}]
    sent, sources = [], []

    async def receive():
        return queue.pop(0)

    async def send(message):
        sent.append(message)

    def allow_connect(source):
        sources.append(source)
        if isinstance(allow, Exception):
            raise allow
        return allow

    scope = {"type": "websocket", "path": "/ws/monitor", "headers": [], "client": client}
    mw = wg.WebSocketGuardMiddleware(app, allow_connect=allow_connect,
                                     source=lambda s: s["client"][0], message_limit=limit)
    run_coroutine(mw(scope, receive, send))
    return sent, sources


def _auth(size):
    """A sign-in message of exactly `size` bytes."""
    head = '{"type":"auth","token":"'
    return head + "t" * (size - len(head) - 2) + '"}'


# --------------------------------------------------------------------------- messages

def test_a_first_message_over_the_limit_is_closed_with_1009_and_never_reaches_the_application():
    app = _Socket()
    sent, _ = _drive(app, [_auth(wg.WS_MESSAGE_LIMIT + 1)])
    closes = [m for m in sent if m["type"] == "websocket.close"]
    assert closes and closes[0]["code"] == wg.CLOSE_TOO_BIG
    assert [m["type"] for m in app.read] == ["websocket.disconnect"], "the application read the message"
    assert not [m for m in sent if m["type"] == "websocket.send"], "the application answered it"
    assert len(closes) == 1, "the application's own close after the guard's went out"


def test_a_message_at_the_limit_is_read_and_the_socket_stays_open():
    app = _Socket()
    message = _auth(wg.WS_MESSAGE_LIMIT)
    sent, _ = _drive(app, [message, json.dumps({"type": "ping"})])
    assert [m.get("text") for m in app.read[:2]] == [message, '{"type": "ping"}']
    assert [m["type"] for m in sent].count("websocket.send") == 2
    assert [m["code"] for m in sent if m["type"] == "websocket.close"] == [1000]


def test_after_the_guard_closes_the_application_reads_nothing_more_from_the_client():
    read = []

    async def keeps_reading(scope, receive, send):
        await receive()
        await send({"type": "websocket.accept"})
        for _ in range(3):
            read.append(await receive())

    sent, _ = _drive(keeps_reading, ["x" * (wg.WS_MESSAGE_LIMIT + 1), '{"type":"ping"}', '{"type":"ping"}'])
    assert [m["type"] for m in read] == ["websocket.disconnect"] * 3, read
    assert [m.get("code") for m in sent if m["type"] == "websocket.close"] == [wg.CLOSE_TOO_BIG]


def test_a_later_message_over_the_limit_is_closed_too():
    app = _Socket()
    sent, _ = _drive(app, ['{"type":"ping"}', "x" * (wg.WS_MESSAGE_LIMIT + 1)])
    assert [m.get("text") for m in app.read] == ['{"type":"ping"}', None]
    assert [m["code"] for m in sent if m["type"] == "websocket.close"] == [wg.CLOSE_TOO_BIG]


@pytest.mark.parametrize("message,over", [
    ("é" * (2 * KiB), False),           # 2048 two-byte characters: exactly 4 KiB
    ("é" * (2 * KiB) + "x", True),      # one byte more
    ("\U0001F600" * KiB, False),             # 1024 four-byte characters: exactly 4 KiB
    ("\U0001F600" * KiB + "x", True),
    ("x" * (4 * KiB), False),
    ("x" * (4 * KiB + 1), True),
    (b"x" * (4 * KiB), False),
    (b"x" * (4 * KiB + 1), True),
])
def test_the_limit_counts_bytes_not_characters(message, over):
    key = "bytes" if isinstance(message, bytes) else "text"
    assert wg.over_limit({"type": "websocket.receive", key: message}, 4 * KiB) is over
    app = _Socket()
    sent, _ = _drive(app, [message], limit=4 * KiB)
    assert (wg.CLOSE_TOO_BIG in [m.get("code") for m in sent]) is over


# --------------------------------------------------------------------------- connects

def test_a_connect_over_the_address_limit_is_closed_before_it_is_accepted():
    app = _Socket()
    sent, sources = _drive(app, [_auth(100)], allow=False)
    assert sent == [{"type": "websocket.close", "code": wg.CLOSE_POLICY}]
    assert app.calls == 0, "the application ran for a refused connect"
    assert sources == ["198.51.100.7"]


def test_a_connect_within_the_limit_reaches_the_application_and_is_counted_once():
    app = _Socket()
    sent, sources = _drive(app, [_auth(100)])
    assert app.calls == 1 and sent[0]["type"] == "websocket.accept"
    assert sources == ["198.51.100.7"]


def test_the_connect_limit_fails_open_when_it_cannot_be_checked():
    app = _Socket()
    sent, _ = _drive(app, [_auth(100)], allow=RuntimeError("redis down"))
    assert app.calls == 1 and sent[0]["type"] == "websocket.accept"


def test_http_and_lifespan_pass_through_untouched():
    seen = []

    async def app(scope, receive, send):
        seen.append((scope["type"], receive, send))

    marker_receive, marker_send = object(), object()
    mw = wg.WebSocketGuardMiddleware(app, allow_connect=lambda s: pytest.fail("counted a non-socket"))
    for kind in ("http", "lifespan"):
        run_coroutine(mw({"type": kind, "path": "/", "headers": []}, marker_receive, marker_send))
    assert seen == [("http", marker_receive, marker_send), ("lifespan", marker_receive, marker_send)]


def test_connect_allowed_counts_per_address_in_its_own_bucket_and_fails_open(monkeypatch):
    set_bare_api_env()
    from app.core import rate_limiter as rl
    from app.core.config import settings
    calls = []

    def check(identifier, limit, window, prefix="rate_limit", fail_open=True):
        calls.append((identifier, limit, window, prefix, fail_open))
        return (len(calls) <= 2), 0, 0

    monkeypatch.setattr(rl.rate_limiter, "check_rate_limit", check)
    monkeypatch.setattr(settings, "rate_limit_ws_connect", 2, raising=False)
    monkeypatch.setattr(settings, "rate_limit_ws_connect_window", 30, raising=False)
    assert [wg.connect_allowed("203.0.113.9") for _ in range(3)] == [True, True, False]
    assert calls[0] == ("ip:203.0.113.9", 2, 30, "rate_limit:ws_connect", True)
    monkeypatch.setattr(settings, "rate_limit_ws_connect", 0, raising=False)
    calls.clear()
    assert wg.connect_allowed("203.0.113.9") and not calls, "a limit of 0 still counted"


CALL_PATH = "/chat/group-calls/11111111-2222-3333-4444-555555555555/media/rtc"


@pytest.fixture
def connects(monkeypatch):
    """``connects(cookie, path)``: which of the two counts of the address one connect took, and nothing else asked."""
    from datetime import timedelta
    set_bare_api_env()
    from app.core import rate_limiter as rl
    from app.core.config import settings
    from app.core.security import create_access_token
    from app.core.session_cookie import cookie_name
    from starlette.requests import HTTPConnection
    monkeypatch.setattr(settings, "rate_limit_ws_connect", 120, raising=False)
    monkeypatch.setattr(wg, "_ENDED", {})
    counted, refuse = [], set()

    def check(who, limit, window, prefix="rate_limit", fail_open=True):
        counted.append((prefix, limit))
        return prefix not in refuse, 0, 0
    monkeypatch.setattr(rl.rate_limiter, "check_rate_limit", check)

    def cookie(session="st-1", minutes=5):
        return create_access_token({"sub": "u-1", "username": "ann", "session_token": session},
                                   expires_delta=timedelta(minutes=minutes))

    def scope(token, path=CALL_PATH):
        made = {"type": "websocket", "path": path, "headers": [(b"host", b"localhost")], "query_string": b"",
                "scheme": "ws", "client": ("198.51.100.7", 1), "server": ("localhost", 80)}
        name = cookie_name(HTTPConnection(made))
        if token:
            made["headers"].append((b"cookie", f"{name}={token}".encode()))
        return made

    def connect(token, path=CALL_PATH):
        counted.clear()
        came = run_coroutine(wg.WebSocketGuardMiddleware(None)._admitted(scope(token, path)))
        return came, list(counted)
    connect.cookie, connect.scope, connect.refuse, connect.counted = cookie, scope, refuse, counted
    return connect


USUAL, LOOSE = [("rate_limit:ws_connect", 120)], [("rate_limit:ws_connect_call", 1200)]


def test_a_connect_to_a_call_with_a_session_has_a_loose_count_for_its_address(connects):
    """An office of fifty that lost its call at once stays below it (14 tries a minute each); a flood does not."""
    good = connects.cookie()
    assert connects(good) == (True, LOOSE) and 50 * 14 < LOOSE[0][1]
    connects.refuse.add(LOOSE[0][0])
    assert connects(good) == (False, LOOSE)
    assert connects(good, "/ws/monitor") == (True, USUAL)                       # every other socket as before
    assert connects(good, CALL_PATH + "/more") == (True, USUAL)


def test_a_cookie_that_opens_nothing_counts_as_none(connects):
    good = connects.cookie()
    head, _, sign = good.rpartition(".")
    for bad in (None, "x", head + "." + ("A" if sign[0] != "A" else "B") + sign[1:], connects.cookie(minutes=-5)):
        assert connects(bad) == (True, USUAL), bad


def test_an_ended_session_counts_for_its_address_from_then_on(connects, monkeypatch):
    from app.core.session_cookie import session_id
    ended, other = connects.cookie("st-1"), connects.cookie("st-2")
    assert connects(ended) == (True, LOOSE)
    wg.session_ended(connects.scope(ended), session_id("st-1"))
    assert connects.counted == LOOSE + USUAL                                    # this one too, after all
    connects.refuse.add(USUAL[0][0])
    assert connects(ended) == (False, USUAL)                                    # refused before its session is asked
    assert connects(other) == (True, LOOSE)
    now = time.monotonic()
    monkeypatch.setattr(wg.time, "monotonic", lambda: now + wg._ENDED_SECONDS + 1)
    assert connects(ended) == (True, LOOSE)
    monkeypatch.setattr(wg, "_ENDED_KEPT", 20)
    for n in range(100):
        wg.session_ended(connects.scope(None), f"s{n}")
    assert len(wg._ENDED) <= 20 and "s99" in wg._ENDED


def test_the_shipped_default_leaves_room_for_many_tabs_behind_one_address():
    set_bare_api_env()
    from app.core.config import Settings
    fields = Settings.model_fields
    # A tab's tries in a row wait at least 1 s, 2 s, 4 s, 8 s, 16 s and then 30 s (static/js/app.js
    # appSocketRetryDelay; tests/test_app_socket_retry.py): at most six in a minute, fewer than the twelve the limit
    # was first sized for (one every 5 s), so the default still leaves room for ten tabs behind one address.
    assert fields["rate_limit_ws_connect"].default >= 10 * 12
    assert fields["rate_limit_ws_connect_window"].default == 60
    app_js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    reconnect = app_js.split("function scheduleAppSocketReconnect(refused)", 1)[1].split("\n}", 1)[0]
    assert "const wait = appSocketRefused ? 60000 : appSocketRetryDelay(appSocketRetries, Math.random());" in reconnect
    assert "}, wait);" in reconnect
    assert "const APP_SOCKET_RETRY_FIRST_MS = 2000;" in app_js and "const APP_SOCKET_RETRY_MAX_MS = 60000;" in app_js


def _js_function(app_js, head):
    return app_js.split(head, 1)[1].split("\n}", 1)[0]


def test_a_socket_refused_for_too_many_connections_waits_a_minute_and_nothing_opens_it_sooner():
    # The server closes a socket past the account's limit with 4429 (app/core/monitor_feed.py). The tab then
    # schedules its one retry a minute away; any other close waits as its back-off says.
    set_bare_api_env()
    from app.core.monitor_feed import SOCKET_REFUSED_CLOSE
    app_js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert f"const APP_SOCKET_REFUSED_CLOSE = {SOCKET_REFUSED_CLOSE};" in app_js
    connect = _js_function(app_js, "function connectAppSocket() {")
    opened = _js_function(app_js, "function openAppSocket() {")
    onclose = opened.split("ws.onclose = (event) => {", 1)[1].split("\n    };", 1)[0]
    assert "scheduleAppSocketReconnect(!!event && event.code === APP_SOCKET_REFUSED_CLOSE);" in onclose
    assert "const counts = () => ws === appSocket || ws === appSocketNext;" in opened
    assert onclose.index("if (!counts()) return;") < onclose.index("scheduleAppSocketReconnect(")
    reconnect = _js_function(app_js, "function scheduleAppSocketReconnect(refused) {")
    assert "appSocketRefused = refused === true;" in reconnect
    timer = reconnect.split("setTimeout(() => {", 1)[1]
    assert timer.index("appSocketRefused = false;") < timer.index("tryAppSocket();")
    # Navigation (ensureAppSocket) does not open it while the minute runs, nor while any other wait runs; signing
    # out, or a direct connect at sign-in, clears the wait.
    ensure = _js_function(app_js, "function ensureAppSocket() {")
    assert ensure.lstrip().startswith("if (!authToken || appSocketRefused || appSocketReconnectTimer !== null) return;")
    assert "appSocketRefused = false;" in _js_function(app_js, "function closeAppSocket() {")
    assert connect.index("appSocketRefused = false;") < connect.index("openAppSocket();")
    # The only other call (a socket that could not be made) schedules the backed-off retry.
    calls = [c.split(")", 1)[0] for c in app_js.split("scheduleAppSocketReconnect(")[1:]]
    assert sorted(calls) == sorted(["refused", "", "!!event && event.code === APP_SOCKET_REFUSED_CLOSE"]), calls


@pytest.mark.parametrize("client,source", [
    ("198.51.100.7", "198.51.100.7"),
    ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"),
    ("2001:db8:1:2:ffff::1", "2001:db8:1:2::/64"),
    ("::ffff:198.51.100.7", "198.51.100.7"),
])
def test_a_connect_is_counted_under_the_client_address_with_ipv6_by_its_64(client, source):
    set_bare_api_env()
    scope = {"type": "websocket", "path": "/ws/monitor", "headers": [], "client": (client, 1)}
    assert wg.connect_source(scope) == source


def test_a_forwarded_address_counts_only_behind_a_trusted_proxy():
    set_bare_api_env()
    from app.core import net_utils
    scope = {"type": "websocket", "path": "/ws/monitor", "client": ("10.0.0.2", 1),
             "headers": [(b"x-forwarded-for", b"203.0.113.50")]}
    before = net_utils.settings.trusted_proxies
    try:
        for trusted, source in (("", "10.0.0.2"), ("10.0.0.0/8", "203.0.113.50")):
            net_utils.settings.trusted_proxies = trusted
            net_utils._trusted_networks.cache_clear()
            assert wg.connect_source(scope) == source, trusted
    finally:
        net_utils.settings.trusted_proxies = before
        net_utils._trusted_networks.cache_clear()


# --------------------------------------------------------------------------- the real application

def _server():
    set_bare_api_env()
    import app.api.api_server as S
    return S


def _run_socket(S, messages):
    """Drive the real application's /ws/monitor; return (seconds, [(type, code)] sent, peak bytes)."""
    queue = [{"type": "websocket.connect"}] + [{"type": "websocket.receive", "text": m} for m in messages]
    out = []

    async def run():
        import asyncio
        done = asyncio.Event()

        async def receive():
            if queue:
                return queue.pop(0)
            await asyncio.wait_for(done.wait(), 10)
            return {"type": "websocket.disconnect", "code": 1000}

        async def send(message):
            out.append((message["type"], message.get("code")))
            if message["type"] == "websocket.close":
                done.set()

        scope = {"type": "websocket", "asgi": {"version": "3.0"}, "http_version": "1.1",
                 "path": "/ws/monitor", "raw_path": b"/ws/monitor", "query_string": b"", "root_path": "",
                 "scheme": "ws", "server": ("localhost", 80), "client": ("198.51.100.77", 1234),
                 "headers": [(b"host", b"localhost")], "subprotocols": []}
        await S.app(scope, receive, send)

    tracemalloc.start()
    started = time.perf_counter()
    try:
        run_coroutine(run())
        seconds = time.perf_counter() - started
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    return seconds, out, peak


def test_the_real_socket_route_refuses_a_large_first_message_without_parsing_it(monkeypatch):
    S = _server()
    monkeypatch.setattr(wg, "connect_allowed", lambda source: True)
    _run_socket(S, [json.dumps({"type": "auth", "token": "x"})])   # the first call builds the app
    # 1 MiB of empty objects, the costliest shape to parse: about 20 MiB to parse, nothing to refuse.
    pad = "[" + ",".join(["{}"] * (1024 * KiB // 3)) + "]"
    message = '{"type":"auth","token":"x","pad":' + pad + "}"
    seconds, out, peak = _run_socket(S, [message])
    assert ("websocket.close", wg.CLOSE_TOO_BIG) in out, out
    assert peak < 1024 * KiB, f"refusing the message allocated {peak / KiB:.0f} KiB"
    # The memory above is what tells a parse from a refusal; this only catches a refusal that hangs, on a host as
    # loaded as a full test run across every CPU (under tracemalloc, which slows every allocation).
    assert seconds < 20, f"refusing the message took {seconds:.1f} s"


def test_the_real_socket_route_still_reads_a_sign_in_message(monkeypatch):
    """A well-formed sign-in of an ordinary size gets through the guard to the handler, which answers
    it (here with its own refusal of a token it cannot verify)."""
    S = _server()
    monkeypatch.setattr(wg, "connect_allowed", lambda source: True)
    seconds, out, _ = _run_socket(S, [json.dumps({"type": "auth", "token": "not-a-token"})])
    assert ("websocket.accept", None) in out
    assert ("websocket.send", None) in out, "the handler never answered the sign-in message"
    assert ("websocket.close", 1008) in out and ("websocket.close", wg.CLOSE_TOO_BIG) not in out


def test_the_real_socket_route_refuses_a_connect_over_the_address_limit(monkeypatch):
    S = _server()
    monkeypatch.setattr(wg, "connect_allowed", lambda source: False)
    _, out, _ = _run_socket(S, [json.dumps({"type": "auth", "token": "x"})])
    assert out == [("websocket.close", wg.CLOSE_POLICY)]


def test_the_guard_is_installed_on_the_application():
    S = _server()
    classes = [m.cls for m in S.app.user_middleware]
    assert classes.count(wg.WebSocketGuardMiddleware) == 1


# --------------------------------------------------------------------------- the server's own limits

def test_the_server_options_are_small_messages_without_compression():
    options = wg.server_options()
    assert options == {"ws_max_size": wg.WS_MAX_SIZE, "ws_per_message_deflate": False, "ws": wg.GuardedSocket}
    assert wg.WS_MESSAGE_LIMIT <= wg.WS_MAX_SIZE <= 64 * KiB


def test_the_largest_sign_in_message_the_page_sends_fits_twice_over():
    """The page signs in with {"type": "auth", "session": <the session's id>} and the names of this socket and of the
    ones it replaces (static/js/app.js openAppSocket: the token is in the cookie, which the socket's handshake
    carries); another client sends
    {"type": "auth", "token": ...}, and the largest token carries the longest username a sign-in accepts and every
    claim a sign-in adds. The page's one other message is the ping with which it asks whether the line still answers
    (pingAppSocket)."""
    set_bare_api_env()
    import secrets
    import uuid
    from app.core.security import create_access_token
    token = create_access_token({"sub": str(uuid.uuid4()), "username": "u" * 254,
                                 "session_token": secrets.token_urlsafe(32), "is_temporary": True,
                                 "amr": ["pwd", "recovery"], "mfa_at": 4_102_444_800})
    message = json.dumps({"type": "auth", "token": token})
    assert 2 * len(message.encode()) <= wg.WS_MESSAGE_LIMIT <= 8 * KiB, len(message)
    from app.core.live_feed import LINES_NAMED
    page = json.dumps({"type": "auth", "session": "0" * 32, "line": "0" * 32, "replaces": ["0" * 32] * LINES_NAMED})
    assert 2 * len(page.encode()) <= wg.WS_MESSAGE_LIMIT
    app_js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert app_js.count("ws.send(") == 2
    assert ("ws.send(JSON.stringify({ type: 'auth', session: sessionIdOf(authToken), line, replaces: appSocketsLeft }))"
            in app_js)
    assert f"const APP_SOCKET_LEFT_MOST = {LINES_NAMED};" in app_js, "the server reads as many names as the page sends"
    assert "ws.send(JSON.stringify({ type: 'ping' }))" in app_js


def _calls(path, name):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [node for node in ast.walk(tree) if isinstance(node, ast.Call) and ast.unparse(node.func) == name]


def test_the_server_is_started_with_them():
    """The two places the web app's server starts pass the options to uvicorn, through the one helper that holds
    them: the web process (run_combined.py and every compose file run `python -m app.api.api_server`, whose one
    uvicorn.run spreads it) and the administration's own process on demand (app/api/admin_server.py, whose one
    uvicorn.Config spreads it)."""
    api_server = ROOT / "app" / "api" / "api_server.py"
    (helper,) = [node for node in ast.walk(ast.parse(api_server.read_text(encoding="utf-8")))
                 if isinstance(node, ast.FunctionDef) and node.name == "uvicorn_options"]
    (built,) = [node for node in ast.walk(helper) if isinstance(node, ast.Call) and ast.unparse(node.func) == "dict"]
    spread = [ast.unparse(k.value) for k in built.keywords if k.arg is None]
    assert "websocket_guard.server_options()" in spread, spread
    named = {k.arg for k in built.keywords if k.arg}
    assert not named & {"ws_max_size", "ws_per_message_deflate"}, "set in two places"
    starts = {api_server: ("uvicorn.run", "uvicorn_options(host=settings.api_host, port=settings.api_port)"),
              ROOT / "app" / "api" / "admin_server.py": (
                  "uvicorn.Config", "api.uvicorn_options(host=LISTEN_HOST, port=settings.admin_api_port)")}
    for path, (how, options) in starts.items():
        runs = _calls(path, how)
        assert len(runs) == 1, f"expected exactly one {how} in {path.name}"
        assert options in [ast.unparse(k.value) for k in runs[0].keywords if k.arg is None], path.name
        named = {k.arg for k in runs[0].keywords if k.arg}
        assert not named & {"ws_max_size", "ws_per_message_deflate", "proxy_headers", "server_header"}, \
            "set in two places"
    # Nothing starts the server another way, which would miss the options.
    starts_uvicorn = re.compile(r'uvicorn\.run\(|uvicorn\.Config\(|-m",?\s*"?uvicorn|\buvicorn\s+app[.:]|\["uvicorn"')
    entries = [ROOT / name for name in ("run_combined.py", "Dockerfile", "docker-entrypoint.py",
                                         "deploy/docker-compose.yml", "deploy/docker-compose.secure.yml")]
    entries += [p for p in (ROOT / "app").rglob("*.py") if p.name not in ("api_server.py", "admin_server.py")]
    for path in entries:
        assert not starts_uvicorn.search(path.read_text(encoding="utf-8")), path
    assert '_spawn("app.api.api_server", "web")' in (ROOT / "run_combined.py").read_text(encoding="utf-8")
