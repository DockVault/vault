"""What a connection may cost before the application sees a request on it.

Every limit the application has (app/core/body_limit.py, the rate limits, the sign-in's) starts once a request's head
is whole. uvicorn, below it, had four things without an end: how long a head may be, how many requests one read may
bring, how many connections there may be, and how long one may stay without a word. Each of them cost memory, or the
files the process may open, for anyone who can reach the port. RequestGuard is uvicorn's own protocol with these
bounds, and Door stands before it, so that a TLS handshake that never ends counts too (server_options puts both in
place, for the web server and for the administration's own process).

One connection:

- A request's head, its first line and headers together, is at most HEAD_LIMIT bytes and HEAD_LINES lines (nginx
  takes 32 KiB as shipped, Apache 100 lines). Over it the answer is 431 and the connection is closed. The same count
  runs on for what comes between the pieces of a body sent in chunks and for the lines after it.
- A head is whole within HEAD_SECONDS, counted from the connection's start or the head's first byte, and so is a TLS
  handshake: past it the connection is closed.
- One request is answered at a time. The next one is read only as far as its headers, and what comes after it stays
  unread until its turn (no browser and no common proxy sends a second request before the first one's answer).
- An answer waits in memory for its reader up to WRITE_BUFFER, with TLS as without it.
- Where the answer comes before the request's body is whole (a refusal, often), what came of the body is let go, and
  the connection is closed once the rest stops coming. The client has the answer by then: closed while it still sends,
  it could lose it. A body sent in chunks does not say how long it is, so its rest may go on, but not as chunks of a
  few bytes each.
- A body in small chunks is the one thing that takes far more work than it has bytes. It is read for TURN_SECONDS at a
  time, and then the others have their turn.

All of them together (Connections): as many as the memory and the open files this process may have leave room for (it
raises its own limit on open files first), and of those that have sent no request yet no more than half as many. When
a new one comes and there is no place, room is made in this order, a few at a time:

  1. one that has sent no request at all, or opened a WebSocket and said nothing on it, unless it did so just now;
  2. one that keeps a request open without going on with it: a body that comes too slowly, or that was answered
     already, and a reader that has taken nothing for a while. A slow reader that takes something now and then is not
     one of them;
  3. one of the first kind that came just now;
  4. one whose requests are all answered.

Within each, those of the address that holds the most places first, then the oldest. One address has three quarters of
all places at most, so that others find one whatever it does. The address of a trusted proxy or of this container's
gateway stands for everybody behind it, so it says nothing and does not count. A request that is being answered is
never ended for another: when there is nothing else, the new connection is refused.

The number is made for connections alone. While so little memory is free that a password check might soon not fit (files
on their way, previews, the checks themselves), one address has only TIGHT places, its open pages apart, and what stands
still has less time. Everybody else has what they had: turned away for a stranger they would be no better off.

This leans on uvicorn's own class. tests/test_request_guard.py says loudly when a new uvicorn changes what it leans on.
"""
import asyncio
import collections
import logging
import time
from functools import lru_cache
from typing import Optional

from uvicorn.protocols.http.flow_control import FlowControl
from uvicorn.protocols.http.httptools_impl import STATUS_LINE, HttpToolsProtocol

KiB = 1024
MiB = 1024 * KiB

HEAD_LIMIT = 32 * KiB
HEAD_LINES = 128
HEAD_SECONDS = 30.0
LEAVE_SECONDS = 1.0
# Less than one piece of an answer (64 KiB), so that one waits here and not two; below TLS as much again.
WRITE_BUFFER = 32 * KiB
# The parser is given no more than this at once, but for a body whose length is known.
PIECE = 16 * KiB
# Every head ends with these four bytes, and so does every body sent in chunks: the parser refuses any other line end.
END = b"\r\n\r\n"
# In a body sent in chunks, whose bytes may hold those four anywhere, they are looked for only from here on.
IN_CHUNKS = 256
CHUNKS_PIECE = 4 * KiB
TURN_SECONDS = 0.002

# What one connection may hold with TLS while it is served: its buffers, the head or the short body on its way, the
# answer that waits, the file it is read from. Measured on a container of 512 MiB with all of its places taken: 350 KiB
# for a body that is refused or not whole, 640 for a reader that reads nothing, what the system holds for it included;
# an open page's WebSocket 75, which is why four of those have one place.
PER_CONNECTION = 640 * KiB
SOCKETS_A_PLACE = 4
LEAST, MOST = 64, 4096
TIGHT = 24
# Memory is short this much before a password check might not fit: what a crowd took is not given back at once.
SHORT_BEFORE = 16 * MiB
FREE_FOR_SECONDS = 0.2           # how long the answer to how much is free is kept
FILES_KEPT = 256                  # files left for storage, the database, Redis and the log
FILES_WANTED = 4 * MOST

JUST_NOW_SECONDS = 2.0
STILL_SECONDS = 30.0              # a reader that took nothing for this long,
STILL_OF_MANY_SECONDS = 5.0       # and one of an address that holds half of all places, or with little memory free;
STILL_OF_BOTH_SECONDS = 2.0       # and one of which both is true
LOOK_SECONDS = 1.0                # whether it takes anything is looked at this often
SLOW_AFTER_SECONDS = 10.0         # a body is not looked at before; no more of it for as long is a stop, and
SLOW_BYTES_A_SECOND = 1 * KiB
REST_SECONDS = 5.0                # the rest of a body that was answered already is looked at this often
SAY_AGAIN_SECONDS = 60.0

logger = logging.getLogger("uvicorn.error")


# ---- how many ----------------------------------------------------------------------------------------------------

def most_for(limit: Optional[int], taken: int, files: Optional[int]) -> int:
    """How many connections have a place with ``limit`` bytes, ``taken`` of them spoken for, and ``files`` for them
    (None: unknown)."""
    most = MOST if limit is None else max(LEAST, min(MOST, (limit - taken) // PER_CONNECTION))
    return most if files is None else max(1, min(most, files))


def _files() -> Optional[int]:
    """The files there are for connections. The process's own limit is raised first, as far as it may be: in a
    container it is 1,024 as a rule, and the one it may be raised to is far higher."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        endless = resource.RLIM_INFINITY
        if soft != endless and soft < FILES_WANTED:
            wanted = FILES_WANTED if hard == endless else min(hard, FILES_WANTED)
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
                soft = wanted
            except (OSError, ValueError):
                pass
        # However few there are, the larger part of them is for connections.
        return None if soft == endless else max(soft - FILES_KEPT, soft // 2)
    except (ImportError, OSError, ValueError):
        return None


@lru_cache(maxsize=1024)
def _source(host: str) -> Optional[str]:
    """What an address is counted under; None where it stands for many people."""
    from app.core import net_utils
    from app.core.sign_in_lockout import source_of
    if net_utils.stands_for_many(host):
        return None
    return source_of(host)


class Place:
    """One connection, from its accept to its end."""
    __slots__ = ("raw", "source", "since", "http", "_book")

    def __init__(self, book, raw, source, now):
        self.raw, self.source, self.since, self.http, self._book = raw, source, now, None, book

    def gone(self) -> None:
        self._book.leave(self)

    def asked(self) -> None:
        """Its first request has come."""
        self._book.silent.discard(self)

    def upgraded(self) -> None:
        if self in self._book.places:
            self._book.sockets.add(self)


class Connections:
    """The connections of this process, and who goes when there is no place. ``most``: how many have one; ``files``:
    how many there may be at all, open pages included (None: no matter); ``little_free``: says whether memory is
    short."""

    def __init__(self, most: int, files: Optional[int] = None, little_free=None, clock=time.monotonic):
        self.most, self.files, self.little_free, self.clock = most, files, little_free, clock
        self.tight, self._asked = False, None
        self.places = set()
        self.silent = set()               # those of them that have sent no request yet
        self.sockets = set()              # and those that are a WebSocket now
        self.of = collections.Counter()
        self.ended = self.refused = 0
        self._said = None

    def _ask_what_is_free(self) -> None:
        now = self.clock()
        if self.little_free is None or len(self.places) < TIGHT:
            return                              # it makes no difference to so few
        if self._asked is None or now - self._asked >= FREE_FOR_SECONDS:
            self.tight, self._asked = self.little_free(), now

    def come(self, raw, source: Optional[str]) -> Optional[Place]:
        self._ask_what_is_free()
        if self._full() or 2 * len(self.silent) >= self.most:
            self._make_room(self.places if self._full() else self.silent)
            if self._full():
                return self._refuse()
        too_many = self._too_many_of(source)
        if too_many:
            self._make_room([place for place in self.places if place.source == source], too_many)
            if self._too_many_of(source):
                return self._refuse()
        place = Place(self, raw, source, self.clock())
        self.places.add(place)
        self.silent.add(place)
        if source is not None:
            self.of[source] += 1
        return place

    def _refuse(self) -> None:
        self.refused += 1
        self._say()

    def _full(self) -> bool:
        if len(self.places) < self.most:
            return False
        if self.files is not None and len(self.places) >= self.files:
            return True
        return self._taken(len(self.places), self._open_pages(self.sockets)) >= self.most

    def _too_many_of(self, source: Optional[str]) -> int:
        """How many of this address would have to go for one more of it."""
        most, places = self.most - self.most // 4, self.of.get(source, 0)
        if source is None or places < min(most, TIGHT):
            return 0
        open_pages = self._open_pages(place for place in self.sockets if place.source == source)
        too_many = self._taken(places, open_pages) - most + 1
        return max(0, too_many, places - open_pages - TIGHT + 1 if self.tight else 0)

    @staticmethod
    def _open_pages(sockets) -> int:
        return sum(1 for place in sockets if place.http.spoke())

    @staticmethod
    def _taken(places: int, open_pages: int) -> int:
        return places - open_pages + open_pages // SOCKETS_A_PLACE

    def leave(self, place: Place) -> None:
        place.http = None
        if place not in self.places:
            return
        self.places.discard(place)
        self.silent.discard(place)
        self.sockets.discard(place)
        if place.source is not None:
            self.of[place.source] -= 1
            if self.of[place.source] <= 0:
                del self.of[place.source]

    def _turn(self, place: Place, now: float) -> Optional[int]:
        """When this one goes, 0 first; None: not for another."""
        http = place.http
        if place in self.silent or place in self.sockets and not http.spoke():
            return 0 if now - place.since >= JUST_NOW_SECONDS else 2
        if http.answered():
            return 1 if http.unread() else 3
        many = 2 * self.of.get(place.source, 0) >= (TIGHT if self.tight else self.most)
        within = (STILL_OF_BOTH_SECONDS if many and self.tight else STILL_OF_MANY_SECONDS if many or self.tight
                  else STILL_SECONDS)
        return 1 if http.stands_still(now, within) else None

    def _make_room(self, among, too_many: int = 1) -> None:
        now = self.clock()
        can_go = []
        for place in among:
            turn = self._turn(place, now)
            if turn is not None:
                can_go.append((turn, -self.of.get(place.source, 0), place.since, id(place), place))
        # A few at a time, so that a crowd does not have every one of its connections looked at for each that comes,
        # or all that are too many since memory is short; but never one of a later kind for more room than is needed.
        can_go.sort()
        first = can_go[0][0] if can_go else None
        for turn, *_, place in can_go[:max(1, self.most // 16, too_many)]:
            if turn != first:
                break
            self.ended += 1
            self.leave(place)
            place.raw.abort()
        self._say()

    def _say(self) -> None:
        now = self.clock()
        if self._said is not None and now - self._said < SAY_AGAIN_SECONDS:
            return
        if self.ended or self.refused:
            self._said = now
            logger.warning("All %d connections this server has room for are taken: %d that did nothing were ended, "
                           "%d new ones were refused.", self.most, self.ended, self.refused)
            self.ended = self.refused = 0


def _connections_here(at_most: int) -> Connections:
    from app.core import forms_in_memory, hash_slots, memory_limit
    a_hash = hash_slots.PER_HASH_BYTES + hash_slots.BESIDE_A_HASH_BYTES

    def little_free() -> bool:
        free = memory_limit.free_now()
        return free is not None and free < a_hash + SHORT_BEFORE
    files = _files()
    taken = hash_slots.at_rest(administration=False) + forms_in_memory.GROWN_SINCE_THE_START + a_hash
    most = most_for(hash_slots.turns().limit, taken, files)
    return Connections(min(at_most, most), files, little_free)


# ---- the door ----------------------------------------------------------------------------------------------------

def _tls_protocol(loop):
    """The loop's own TLS, as its servers use it. Its public start_tls would lose what a client sends at once: uvloop
    begins to read before start_tls is ready for it."""
    if type(loop).__module__.partition(".")[0] == "uvloop":
        from uvloop.loop import SSLProtocol
    else:
        from asyncio.sslproto import SSLProtocol
    return SSLProtocol


class Door(asyncio.Protocol):
    """A connection as it is accepted: it takes its place, then its TLS handshake, if there is one, and goes on to
    uvicorn's protocol."""

    def __init__(self, loop, make, context, connections: Connections):
        self.loop, self.context, self.connections = loop, context, connections
        self.http = make()
        self.place = self.raw = None

    def connection_made(self, raw) -> None:
        self.raw = raw
        raw.set_write_buffer_limits(high=WRITE_BUFFER)
        peer = raw.get_extra_info("peername")
        host = peer[0] if isinstance(peer, (tuple, list)) and peer else None
        self.place = self.http.place = self.connections.come(raw, _source(host) if host else None)
        if self.place is None:
            self._end()
            return
        if self.context is None:
            raw.set_protocol(self.http)
            self.http.connection_made(raw)
            return
        self.http.connections.add(self)           # so that the server's stop ends it
        waiter = self.loop.create_future()
        waiter.add_done_callback(self._shaken)
        tls = _tls_protocol(self.loop)(self.loop, self.http, self.context, waiter, server_side=True,
                                       ssl_handshake_timeout=HEAD_SECONDS)
        raw.set_protocol(tls)
        tls.connection_made(raw)

    def _shaken(self, waiter) -> None:
        """The handshake is over: uvicorn's protocol has its transport, or there was none (not TLS, too slow, gone)."""
        self.http.connections.discard(self)
        if not waiter.cancelled():
            waiter.exception()
        if self.http.transport is None:
            self.place.gone()
            self._end()

    def _end(self) -> None:
        self.raw.abort()
        self.http.parser = self.http.place = None   # its parser points back at it

    def shutdown(self) -> None:
        self.raw.abort()


def _with_door(loop, at_most: int):
    """``loop``, whose servers have a Door before every connection."""
    create_server = loop.create_server
    connections = None

    async def guarded(protocol_factory, *args, ssl=None, **kwargs):
        nonlocal connections
        if connections is None:
            connections = loop.connections = _connections_here(at_most)
        return await create_server(lambda: Door(loop, protocol_factory, ssl, connections), *args, **kwargs)

    loop.create_server = guarded
    return loop


def new_loop():
    """The web server's event loop: uvicorn's own choice, with the door."""
    from uvicorn.loops.auto import auto_loop_factory
    return _with_door(auto_loop_factory()(), MOST)


def new_asyncio_loop():
    """The event loop of the administration's own process, with the door. It runs beside the web server and answers a
    few people for some minutes, so it has the least places."""
    return _with_door(asyncio.new_event_loop(), LEAST)


def server_options() -> dict:
    """uvicorn's settings for the above."""
    return {"http": RequestGuard, "loop": f"{__name__}:new_loop"}


# ---- one connection ----------------------------------------------------------------------------------------------

class _Flow(FlowControl):
    """uvicorn's, which reads nothing more while something already read waits, and knows how long it read nothing: the
    sender has no part in that."""
    held = False
    paused_at = resumed_at = paused_for = 0.0

    def pause_reading(self) -> None:
        if not self.read_paused:
            self.paused_at = time.monotonic()
        super().pause_reading()

    def resume_reading(self) -> None:
        if not self.held:
            if self.read_paused:
                self.resumed_at = time.monotonic()
                self.paused_for += self.resumed_at - self.paused_at
            super().resume_reading()


class _Line:
    """What the requests of one connection write to. A request goes on after its connection ended, and one that is over
    may lie about until the garbage collector comes by: cut, this holds nothing of the connection for them, which with
    TLS is a quarter of a MiB each."""

    def __init__(self, transport):
        self.write, self.close, self.is_closing = transport.write, transport.close, transport.is_closing
        self.resume_reading, self.pause_reading = transport.resume_reading, transport.pause_reading

    def cut(self) -> None:
        self.write = self.close = self.resume_reading = self.pause_reading = lambda *_: None
        self.is_closing = lambda: True


class RequestGuard(HttpToolsProtocol):
    place: Optional[Place] = None

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._rest = None               # (data, from where) that waits for the request before it
        self._loose = 0                 # bytes since the last thing that was whole
        self._left = 0                  # of a body whose length is known
        self._chunks = False            # in a body sent in chunks
        self._beside = 0                # what came beside the body's own bytes in one that is answered already
        self._came = 0                  # of the last request's body, and when the last of it did
        self._came_at = 0.0
        self._parts = []                # of a body sent in chunks: what one piece brought
        self._upgraded = False
        self._line = None
        self._waits_for = None          # "head" or "rest", and the timer for it
        self._head_timer = None
        self._still_timer = None
        self._leave_timer = None
        self._still = None              # what waited for the reader at the last look, and since when

    # what comes in

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        if self.place is not None:
            self.place.http, self.place.since = self, time.monotonic()
        self._line = _Line(transport)
        self.flow = _Flow(self._line)
        transport.set_write_buffer_limits(high=WRITE_BUFFER)
        self._watch()

    def data_received(self, data) -> None:
        if self._rest is not None:
            waiting, at = self._rest
            self._rest = (waiting[at:] + data, 0)
            return
        self._take(data, 0)

    def _take(self, data, at: int) -> None:
        size, until = len(data), time.monotonic() + TURN_SECONDS
        while at < size:
            if self.pipeline:
                self._keep(data, at)
                break
            to = self._piece(data, at, size)
            if not self._left:
                if self._loose + to - at > HEAD_LIMIT:
                    self._too_large()
                    return
                self._loose += to - at
                if self._chunks and self.answered():
                    self._beside += to - at
            super().data_received(data if to - at == size else data[at:to])
            self._hand_over()
            if self._upgraded or self.parser is None or self.transport.is_closing():
                return
            if self.headers is not None and len(self.headers) > HEAD_LINES:      # and the head is not whole yet
                self._too_large()
                return
            if self.parser.should_upgrade():
                break                   # an upgrade that is not taken: uvicorn drops what came with it
            if self._beside > HEAD_LIMIT + self._came // 16:
                self._leave()
                return
            at = to
            if self._chunks and at < size and time.monotonic() >= until:
                self._keep(data, at)
                self.loop.call_soon(self._go_on)
                break
        self._watch()

    def _keep(self, data, at: int) -> None:
        """What came is not taken further for now, and nothing more is read."""
        self._rest = (data, at)
        self.flow.held = True
        self.flow.pause_reading()

    def _go_on(self) -> None:
        """What was kept is taken, unless it is a request that waits for the answer to the one before."""
        if self._rest is None or self.pipeline or self.transport.is_closing():
            return
        (data, at), self._rest = self._rest, None
        self.flow.held = False
        self.flow.resume_reading()          # and paused again at once where the application has more than it reads
        self._take(data, at)

    def _piece(self, data, at: int, size: int) -> int:
        """Where the next piece ends: with the body, or with the first whole head, so that a piece brings the parser
        one request. Only what comes within IN_CHUNKS after a body sent in chunks may bring it a few."""
        if self._left:
            return min(size, at + self._left)
        most = min(size, at + (CHUNKS_PIECE if self._chunks else PIECE))
        found = data.find(END, at + IN_CHUNKS if self._chunks else at, most)
        return most if found < 0 else found + len(END)

    def _too_large(self) -> None:
        if self.cycle is None or self.cycle.response_complete:
            words = b"The request's headers are too large."
            self.transport.write(b"".join([
                STATUS_LINE[431], b"content-type: text/plain; charset=utf-8\r\ncontent-length: ",
                str(len(words)).encode(), b"\r\nconnection: close\r\n\r\n", words]))
        self._leave()

    def send_400_response(self, msg: str) -> None:
        if self.headers is not None and len(self.headers) > HEAD_LINES:
            self._too_large()
        else:
            super().send_400_response(msg)

    def _leave(self) -> None:
        """Close, and wait for the other side's part of it only while it still takes what was written."""
        if not self.transport.is_closing():
            self.transport.close()
        if self._leave_timer is None:
            self._leave_timer = self.loop.call_later(LEAVE_SECONDS, self._left_yet, None, 0)

    def _left_yet(self, before, still: int) -> None:
        waits = _waiting(self._raw())
        still = still + 1 if waits == before else 0
        if any(waits) and still < 5:
            self._leave_timer = self.loop.call_later(LEAVE_SECONDS, self._left_yet, waits, still)
        else:
            self._cut()

    def _raw(self):
        # Below TLS, where there is a place: asyncio's TLS forgets how to abort once it was closed twice.
        return self.place.raw if self.place is not None else self.transport

    def _cut(self) -> None:
        self._raw().abort()

    def shutdown(self) -> None:
        super().shutdown()
        if self.answered():
            self._leave()

    # what the parser found

    def on_headers_complete(self) -> None:
        if len(self.headers) > HEAD_LINES:
            raise ValueError("too many lines")      # to the parser an error: send_400_response, above
        self._loose = self._came = self._beside = 0
        self.flow.paused_for = 0.0
        for name, value in self.headers:
            if name == b"content-length":
                self._left = int(value)
            elif name == b"transfer-encoding":
                self._chunks = True
        super().on_headers_complete()
        if self.cycle is not None:
            self.cycle.transport = self._line
        if self.place is not None:
            self.place.since = time.monotonic()
            self.place.asked()

    def on_body(self, body) -> None:
        self._loose = 0
        self._came += len(body)
        self._came_at = time.monotonic()
        if self._left:
            self._left -= len(body)
            super().on_body(body)
        else:
            self._parts.append(body)
            if self._beside:
                self._beside -= len(body)

    def _hand_over(self) -> None:
        """The chunks of one piece, as one: uvicorn copies all that waits for each part it is given, and a chunk may be
        a single byte."""
        if self._parts:
            body, self._parts = b"".join(self._parts), []
            super().on_body(body)

    def on_message_complete(self) -> None:
        self._hand_over()
        self._loose = self._left = self._beside = 0
        self._chunks = False
        super().on_message_complete()

    def handle_websocket_upgrade(self) -> None:
        self._upgraded = True
        self._stop_timers()
        super().handle_websocket_upgrade()
        if self.place is not None:
            _follow(self.transport.get_protocol(), self.place)
        self.parser = self.cycle = None         # which point back here

    # the next request, once an answer is whole

    def on_response_complete(self) -> None:
        if self.cycle is not None and self.cycle.response_complete:         # else it is the next one, which waits
            self.cycle.body = b""                   # what came and was not read
        super().on_response_complete()
        if self.place is not None:
            self.place.since = time.monotonic()
        if self._rest is not None and not self.pipeline and not self.transport.is_closing():
            self._go_on()
            return
        if self.unread() and self.answered():
            self._watch()

    # time

    def answered(self) -> bool:
        return self.cycle is None or self.cycle.response_complete

    def unread(self) -> bool:
        """Of a request that is answered: whether some of its body has not come."""
        return bool(self._left or self._chunks)

    def _watch(self) -> None:
        """While no request is being answered, a head has HEAD_SECONDS to be whole, and what is left of a body whose
        request is answered already goes on coming."""
        waits_for = None if not self.answered() else "rest" if self._left or self._chunks else "head"
        if waits_for == self._waits_for:
            return
        self._waits_for = waits_for
        if self._head_timer is not None:
            self._head_timer.cancel()
            self._head_timer = None
        if waits_for == "head":
            self._head_timer = self.loop.call_later(HEAD_SECONDS, self._cut)
        elif waits_for == "rest":
            self._head_timer = self.loop.call_later(REST_SECONDS, self._rest_comes, self._came)

    def _rest_comes(self, before: int) -> None:
        """The answer is out and the body was not whole. Once hardly anything more of it comes, the connection ends."""
        if self._came - before >= REST_SECONDS * SLOW_BYTES_A_SECOND:
            self._head_timer = self.loop.call_later(REST_SECONDS, self._rest_comes, self._came)
        else:
            self._head_timer = None
            self._leave()

    def _stop_timers(self) -> None:
        for timer in (self._head_timer, self._still_timer, self._leave_timer):
            if timer is not None:
                timer.cancel()
        self._head_timer = self._still_timer = self._leave_timer = None

    def connection_lost(self, exc) -> None:
        super().connection_lost(exc)
        self._stop_timers()
        self._unset_keepalive_if_required()     # uvicorn's own, which it leaves running for a client that went abruptly
        if self.place is not None:
            self.place.gone()
        self._line.cut()
        self.transport, self.place = self._line, None       # a request that still runs has hold of this object, too
        self._rest = self.cycle = None          # and nothing here points at itself any more
        self._parts = []
        self.pipeline.clear()

    # what goes out

    def pause_writing(self) -> None:
        super().pause_writing()
        self._still = None
        if self._still_timer is None:
            self._look()

    def _look(self) -> None:
        """Whether the reader takes anything while an answer waits for it."""
        self._still_timer = None
        if not self.flow.write_paused or self.transport.is_closing():
            return
        waits = _waiting(self.transport)
        if self._still is None or self._still[0] != waits:
            self._still = (waits, time.monotonic())
        self._still_timer = self.loop.call_later(LOOK_SECONDS, self._look)

    def stands_still(self, now: float, within: float) -> bool:
        """Whether the request being answered goes on neither way: the reader took nothing for so long, or no more of
        the body comes."""
        if self.flow.write_paused:
            return (self._still is not None and now - self._still[1] >= within
                    and self._still[0] == _waiting(self.transport))
        if (self.cycle.more_body and self.place is not None and not self.flow.read_paused
                and not self.cycle.waiting_for_100_continue):       # else it is the server that has not read on
            age = now - self.place.since - self.flow.paused_for
            return (now - max(self._came_at, self.place.since, self.flow.resumed_at) >= min(within, SLOW_AFTER_SECONDS)
                    or age >= SLOW_AFTER_SECONDS and self._came < age * SLOW_BYTES_A_SECOND)
        return False


def _waiting(transport) -> tuple:
    """What was written and not taken yet: here, and in the system, which takes far more and says how much of it the
    other side has not confirmed. Any change of either is a reader that reads."""
    here = transport.get_write_buffer_size()
    try:
        import fcntl
        import struct
        import termios
        number = transport.get_extra_info("socket").fileno()
        return here, struct.unpack("i", fcntl.ioctl(number, termios.TIOCOUTQ, b"\0" * 4))[0]
    except (ImportError, AttributeError, OSError, ValueError):
        return here, None


class _Socket:
    """An upgraded connection as Connections sees it: a request that is being answered for as long as it is open, once
    something was said on it. A protocol that cannot tell (``spoke``) is taken for one that did."""
    __slots__ = ("protocol",)

    def __init__(self, protocol):
        self.protocol = protocol

    def answered(self) -> bool:
        return False

    def spoke(self) -> bool:
        return getattr(self.protocol, "spoke", True)

    def stands_still(self, _now: float, _within: float) -> bool:
        return False


def _follow(protocol, place: Place) -> None:
    """The place goes with the connection to the WebSocket's protocol, and is given back when that ends."""
    place.http, place.since = _Socket(protocol), time.monotonic()
    place.upgraded()
    lost = protocol.connection_lost

    def connection_lost(exc) -> None:
        del protocol.connection_lost
        place.gone()
        lost(exc)

    protocol.connection_lost = connection_lost
