"""What a WebSocket may cost before anyone knows who opened it.

The app's socket (/ws/monitor) is opened by anyone and learns who is calling from its first message,
which it then parses. Three bounds keep that cheap, for every WebSocket route:

- The server's limits (server_options, passed to uvicorn.run): a message is at most WS_MAX_SIZE bytes
  and per-message compression is off. uvicorn's defaults are 16 MiB and on, so about 16 KB of
  compressed bytes on the wire became a 16 MiB message that was parsed on the event loop before the
  caller was checked (about a second of event loop and 400 MiB, for one message).
- WebSocketGuardMiddleware closes the socket with 1009 (message too big) on any message over
  WS_MESSAGE_LIMIT, before the application reads it. A route that has checked who is there may raise both
  for its one connection (larger_messages; the media server's passage does). The page sends one message, its sign-in
  {"type": "auth", "token": ...} with a token well under 1 KiB, and the server answers a ping; nothing
  a client legitimately sends comes near the limit.
- What one socket may make the server keep or do (GuardedSocket, uvicorn's own protocol with these bounds): the
  frames that came are read a little at a time, and no further while a message waits for the application or while
  the client does not take what was written to it. So pings whose answers nobody reads stop being read, and
  thousands of messages in one read wait as the bytes they came in. A message comes in at most WS_FRAGMENTS pieces:
  empty ones count for nothing against its size, and had no end.
- It also limits how often one address may open a socket: RATE_LIMIT_WS_CONNECT per
  RATE_LIMIT_WS_CONNECT_WINDOW seconds, an IPv6 address counted as its /64 (0 turns it off). The HTTP
  rate limiter never sees a WebSocket. A refused connect is closed before it is accepted, which the
  client sees as an HTTP 403. The page reconnects no faster than every 5 seconds, so one tab stays
  far below the default.

Kept free of the application's imports at module level (the rate limiter and the client address are
imported only when first needed) so it is unit-testable offline.
"""
import re
import threading
import time
from typing import Callable, Optional

from uvicorn.protocols.websockets.websockets_sansio_impl import WebSocketsSansIOProtocol

KiB = 1024
# Where the guard keeps, in a connection's scope, what it allows; larger_messages changes it.
_LIMITS = "vault.message_limits"
# The one route that counts its connects itself, for each session and each account (app/api/media_passage_router.py):
# an office behind one address comes back to a call together. Here its address is only held to CALL_TIMES the usual
# number. Without the cookie of a session that stands it is counted as any other. Which of the two applies is decided
# from the cookie's signature and its end alone, before anything is asked of Redis or the database.
_COUNTS_ITSELF = re.compile(r"/chat/group-calls/[0-9a-fA-F-]{36}/media/rtc")

# The largest message the server accepts on any WebSocket. The application's own limit below is
# smaller; this is the backstop the server applies before a message reaches the application at all.
WS_MAX_SIZE = 16 * KiB
# The largest message the application reads: the page's sign-in message is under 1 KiB.
WS_MESSAGE_LIMIT = 4 * KiB

# The pieces of one message. Browsers send a small message whole.
WS_FRAGMENTS = 64
# What waits for a client to take it, before nothing more is read from it or written to it.
WS_WRITE_BUFFER = 64 * KiB
# Frames are read this much at a time, and this much in one turn of the event loop: a frame may be 6 bytes long.
WS_PIECE = 1 * KiB
WS_A_TURN = 16 * KiB

CLOSE_POLICY = 1008      # policy violation: a connect refused before it is accepted
CLOSE_TOO_BIG = 1009     # message too big

CONNECT_PREFIX = "rate_limit:ws_connect"
CALL_PREFIX = "rate_limit:ws_connect_call"
# Fifty people who lost a call try some 14 times a minute each: 700. The usual 120 times this is 1,200.
CALL_TIMES = 10

# Sessions the route found ended, by their id, for a while: their cookies are still signed and not yet past their end,
# and without this each connect with one would cost the look at the session again.
_ENDED_SECONDS, _ENDED_KEPT = 600.0, 10_000
_ENDED = {}
_ENDED_LOCK = threading.Lock()


def server_options() -> dict:
    """uvicorn's WebSocket settings: small messages, no per-message compression, and the protocol below."""
    return {"ws_max_size": WS_MAX_SIZE, "ws_per_message_deflate": False, "ws": GuardedSocket}


class GuardedSocket(WebSocketsSansIOProtocol):
    """See the module docstring. tests/test_websocket_guard_protocol.py says loudly when a new uvicorn changes what
    this leans on."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.spoke = False           # a whole message has come (app/core/request_guard.py asks)
        self._rest = b""             # what came and was not read yet, from _at on
        self._at = 0
        self._stopped = False        # nothing is taken from the network because of it
        self._soon = None

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        transport.set_write_buffer_limits(high=WS_WRITE_BUFFER)

    def handle_connect(self, event) -> None:
        super().handle_connect(event)
        scope = getattr(self, "scope", None)
        if scope is not None:
            scope[_LIMITS] = {"server": self._take_larger}

    def _take_larger(self, limit: int) -> None:
        """One route takes larger messages on its one connection, once it knows who is there (larger_messages). Every
        other connection keeps WS_MAX_SIZE, before its sign-in and after."""
        self.conn.max_message_size = limit

    def data_received(self, data) -> None:
        self._rest = self._rest[self._at:] + data if self._rest else data
        self._at = 0
        self._go_on()

    def _go_on(self) -> None:
        """Read what came, until something is in the way."""
        if self._soon is not None:
            self._soon.cancel()
            self._soon = None
        turn = 0
        while self._rest and not self.read_paused and self.writable.is_set():
            if self.transport.is_closing():
                self._rest = b""
                return
            if turn >= WS_A_TURN:
                self._soon = self.loop.call_soon(self._go_on)
                break
            piece = self._rest[self._at:self._at + WS_PIECE]
            self._at += WS_PIECE
            turn += WS_PIECE
            if self._at >= len(self._rest):
                self._rest, self._at = b"", 0
            super().data_received(piece)
        if self.transport.is_closing():
            return
        if self._rest or not self.writable.is_set():
            self._stopped = True
            self.transport.pause_reading()       # each time: uvicorn may have begun to read again
        elif self._stopped:
            self._stopped = False
            if not self.read_paused:
                self.transport.resume_reading()

    async def receive(self):
        message = await super().receive()
        self._go_on()
        return message

    async def send(self, message) -> None:
        await super().send(message)
        if self.close_sent:
            self._go_on()                        # to the client's own word that it closes

    def pause_writing(self) -> None:
        super().pause_writing()
        self._go_on()

    def resume_writing(self) -> None:
        super().resume_writing()
        self._go_on()

    def handle_cont(self, event) -> None:
        if len(self.frames) >= WS_FRAGMENTS:
            if not self.close_sent:
                self.conn.send_close(CLOSE_TOO_BIG, "Message in too many pieces")
                self.handle_parser_exception()
            return
        super().handle_cont(event)

    def send_receive_event_to_app(self) -> None:
        self.spoke = True
        super().send_receive_event_to_app()

    def connection_lost(self, exc) -> None:
        if self._soon is not None:
            self._soon.cancel()
            self._soon = None
        self._rest, self._at = b"", 0
        super().connection_lost(exc)


def larger_messages(scope, limit: int) -> None:
    """From now this one connection takes messages of up to ``limit`` bytes. For a route that has checked who is
    there."""
    limits = scope.get(_LIMITS) or {}
    limits["app"] = limit
    if "server" in limits:
        limits["server"](limit)


def over_limit(message: dict, limit: int) -> bool:
    """Whether a websocket.receive message carries more than `limit` bytes, measured without
    copying a message that is plainly too long or plainly short enough."""
    text = message.get("text")
    if text is not None:
        if len(text) > limit:
            return True            # every character is at least one byte
        if 4 * len(text) <= limit:
            return False           # and at most four
        return len(text.encode("utf-8", "surrogatepass")) > limit
    return len(message.get("bytes") or b"") > limit


def connect_source(scope) -> str:
    """What a connect is counted under, in the cache: the client address the HTTP side would record
    (trusted-proxy aware), with an IPv6 address grouped to its /64; in a vault that keeps no addresses, the
    place's stand-in (app/core/addresses.py)."""
    from starlette.requests import HTTPConnection
    from app.core.addresses import throttle_subject
    from app.core.net_utils import client_ip
    return throttle_subject(client_ip(HTTPConnection(scope)))


def connect_allowed(source: str, times: int = 1, prefix: str = CONNECT_PREFIX) -> bool:
    """Count one connect from `source`; False when it is over RATE_LIMIT_WS_CONNECT (`times` it) in the window.
    Fails open on a Redis error, like the general API limiter: a Redis outage must not end every
    live page's socket."""
    from app.core.config import settings
    limit = int(getattr(settings, "rate_limit_ws_connect", 120) or 0)
    if limit <= 0:
        return True
    window = max(1, int(getattr(settings, "rate_limit_ws_connect_window", 60) or 60))
    from app.core.rate_limiter import rate_limiter
    allowed, _remaining, _reset = rate_limiter.check_rate_limit(
        f"ip:{source}", limit * times, window, prefix=prefix, fail_open=True)
    return bool(allowed)


def call_connect_allowed(source: str) -> bool:
    """Count one connect to a call from `source`, with a session's cookie: the loose count."""
    return connect_allowed(source, CALL_TIMES, CALL_PREFIX)


def session_ended(scope, sid: Optional[str]) -> None:
    """The route found the session ``sid`` ended: this connect counts for its address as any other after all, and so
    does every later one with that cookie, before the session is looked at. Blocking (Redis)."""
    now = time.monotonic()
    if sid:
        with _ENDED_LOCK:
            if len(_ENDED) >= _ENDED_KEPT:
                for old in [s for s, until in _ENDED.items() if until <= now] or list(_ENDED)[:_ENDED_KEPT // 10]:
                    del _ENDED[old]
            _ENDED[sid] = now + _ENDED_SECONDS
    connect_allowed(connect_source(scope))


class WebSocketGuardMiddleware:
    """Pure ASGI: limit WebSocket connects per address and the size of every message the application
    reads (see the module docstring). HTTP and lifespan pass through untouched."""

    def __init__(self, app, allow_connect: Optional[Callable[[str], bool]] = None,
                 source: Callable = connect_source, message_limit: int = WS_MESSAGE_LIMIT,
                 allow_call_connect: Optional[Callable[[str], bool]] = None):
        self.app = app
        self.allow_connect = allow_connect   # None: connect_allowed, looked up when used
        self.allow_call_connect = allow_call_connect   # None: call_connect_allowed
        self.source = source
        self.message_limit = message_limit

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "websocket":
            await self.app(scope, receive, send)
            return
        if not await self._admitted(scope):
            message = await receive()
            if message.get("type") == "websocket.connect":
                await send({"type": "websocket.close", "code": CLOSE_POLICY})
            return

        closed = False
        limits = scope.setdefault(_LIMITS, {})

        async def guarded_receive():
            nonlocal closed
            if closed:
                return {"type": "websocket.disconnect", "code": CLOSE_TOO_BIG}
            message = await receive()
            limit = limits.get("app", self.message_limit)
            if message.get("type") == "websocket.receive" and over_limit(message, limit):
                closed = True
                await send({"type": "websocket.close", "code": CLOSE_TOO_BIG, "reason": "Message too big"})
                return {"type": "websocket.disconnect", "code": CLOSE_TOO_BIG}
            return message

        async def guarded_send(message):
            if closed:
                return   # this layer closed the socket; whatever the application says goes nowhere
            await send(message)

        await self.app(scope, guarded_receive, guarded_send)

    async def _admitted(self, scope) -> bool:
        from starlette.concurrency import run_in_threadpool
        try:
            allow = self.allow_connect or connect_allowed
            if _COUNTS_ITSELF.fullmatch(scope.get("path") or "") and _has_a_session(scope):
                allow = self.allow_call_connect or call_connect_allowed
            source = self.source(scope)
            return bool(await run_in_threadpool(allow, source))
        except Exception:  # noqa: BLE001 -- fail open, as connect_allowed does on a Redis error
            return True


def _has_a_session(scope) -> bool:
    """Whether the connection came with the cookie of a session this server signed, not past its end and not one the
    route found ended (session_ended). Read from the cookie and this process's memory; the route asks the rest."""
    from starlette.requests import HTTPConnection
    from app.core.security import verify_access_token
    from app.core.session_cookie import cookie_token, session_id
    token = cookie_token(HTTPConnection(scope))
    claims = verify_access_token(token) if token else None
    sid = session_id(claims.get("session_token")) if isinstance(claims, dict) else None
    if not sid:
        return False
    with _ENDED_LOCK:
        until = _ENDED.get(sid)
    return until is None or until <= time.monotonic()
