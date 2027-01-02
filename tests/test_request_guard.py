"""What a connection may cost before the application sees a request on it (app/core/request_guard.py).

Most of these run a real uvicorn with the vault's settings for it, on both event loops it is served on (the web
server's and the administration's own), with and without TLS, and speak to it in bytes. The last ones hold what the
guard leans on in uvicorn: a new uvicorn that changes any of it fails there, by name.

The server runs on Linux. Those marked ``counted`` are skipped on Windows and run in the Ubuntu lanes.
"""
import asyncio
import base64
import contextlib
import gc
import hashlib
import inspect
import os
import re
import socket
import ssl
import struct
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import _guarded_server as gs
from _async_run import run_coroutine
from app.core import request_guard as rg
from app.core import response_tripwire, websocket_guard

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
KiB = 1024
GET = b"GET /a HTTP/1.1\r\nHost: localhost\r\n\r\n"
LAST = b"GET /a HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
HOW = [pytest.param(dict(tls=t, stock=s), id=f"{'tls' if t else 'plain'}-{'asyncio' if s else 'uvloop'}")
       for t in (False, True) for s in (False, True)]

counted = pytest.mark.skipif(os.name == "nt", reason="Windows does not say what it still holds of an answer, nor how "
                                                     "much has come on a connection (TIOCOUTQ and TCP_INFO, on Linux)")


@pytest.fixture(params=HOW)
def server(request, monkeypatch):
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(64))
    with gs.Server(rg.server_options(), **request.param) as s:
        yield s


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(rg, "HEAD_SECONDS", 1.0)
    monkeypatch.setattr(rg, "HANDSHAKE_SECONDS", 1.0)


def _head(path=b"/a", more=b"", method=b"GET"):
    return method + b" " + path + b" HTTP/1.1\r\nHost: localhost\r\n" + more + b"\r\n"


def _statuses(said):
    return [int(x) for x in re.findall(rb"HTTP/1\.1 (\d{3})", said)]


def _bodies(said):
    return [x.decode() for x in re.findall(rb"\r\n\r\n(/\w+ \d+)", said)]


# ---- what goes on as before ----------------------------------------------------------------------------------------

def test_requests_one_after_the_other_on_one_connection(server):
    with server.connect() as c:
        for k in range(5):
            c.sendall(_head(b"/r%d" % k))
            assert _bodies(gs.heard(c, until=b"/r%d 0" % k)) == [f"/r{k} 0"]


@pytest.mark.parametrize("size", [0, 1, 4 * KiB, 65535, 300 * KiB, 3 * 1024 * KiB])
def test_a_body_is_read_whole_whatever_is_in_it(server, size):
    # The four bytes that end a head, and whole requests, in the body: none of it is looked at.
    body = (b"\r\n\r\n" + GET + b"\0\xff0\r\n\r\n" * 30)
    body = (body * (size // len(body) + 1))[:size]
    known = _head(b"/known", b"Content-Length: %d\r\n" % size, b"POST") + body
    pieces = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in
                      (body[i:i + 7000] for i in range(0, size, 7000))) + b"0\r\n\r\n"
    chunks = _head(b"/chunks", b"Transfer-Encoding: chunked\r\n", b"POST") + pieces
    with server.connect() as c:
        for data, name in ((known, "known"), (chunks, "chunks"), (known, "known")):
            c.sendall(data)
            assert _bodies(gs.heard(c, until=f"/{name} {size}".encode(), quiet=5)) == [f"/{name} {size}"]


def test_every_byte_on_its_own(server):
    data = (_head(b"/one", b"Transfer-Encoding: chunked\r\n", b"POST") + b"3;x=y\r\nabc\r\n0\r\nLast: line\r\n\r\n"
            + _head(b"/two", b"Content-Length: 5\r\n", b"POST") + b"\r\n\r\n!" + GET)
    with server.connect() as c:
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for k in range(len(data)):
            c.sendall(data[k:k + 1])
        assert _bodies(gs.heard(c, until=b"/a 0", quiet=10)) == ["/one 3", "/two 5", "/a 0"]


def test_an_answer_that_waits_for_the_word_to_go_on(server):
    with server.connect() as c:
        c.sendall(_head(b"/later", b"Content-Length: 3\r\nExpect: 100-continue\r\n", b"POST"))
        assert b"100 Continue" in gs.heard(c, until=b"\r\n\r\n")
        c.sendall(b"abc")
        assert _bodies(gs.heard(c, until=b"/later 3")) == ["/later 3"]


def test_an_upgrade_the_server_does_not_know_is_answered_as_a_request(server):
    said = server.ask(_head(b"/a", b"Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMA\r\n"))
    assert _bodies(said) == ["/a 0"]


def test_a_request_that_is_none_is_refused_as_before(server):
    assert _statuses(server.ask(b"\x16\x03\x01 nothing\r\n\r\n")) == [400]


# ---- heads ---------------------------------------------------------------------------------------------------------

def _cookie(size, lines=1):
    each = (size - 60) // lines
    return b"".join(b"Cookie: " + b"c" * (each - 10) + b"\r\n" for _ in range(lines))


@pytest.mark.parametrize("lines", [1, 8])
def test_a_large_head_is_taken_and_a_larger_one_refused(server, lines):
    within, over = _cookie(rg.HEAD_LIMIT - 200, lines), _cookie(rg.HEAD_LIMIT + 200, lines)
    assert _statuses(server.ask(_head(more=within))) == [200]
    said = server.ask(_head(more=over))
    assert _statuses(said) == [431] and b"connection: close" in said
    assert server.app.seen == ["/a"]


def test_a_long_name_in_the_first_line(server):
    # A file name of 255 letters of three bytes each, written as a link does, with a query as long again.
    name = b"%E3%81%82" * 255
    assert _statuses(server.ask(b"GET /%s?name=%s HTTP/1.1\r\nHost: localhost\r\n\r\n" % (name, name))) == [200]
    assert _statuses(server.ask(b"GET /%s HTTP/1.1\r\nHost: localhost\r\n\r\n" % (b"a" * 40 * KiB))) == [431]


def test_the_number_of_lines(server):
    assert _statuses(server.ask(_head(more=b"a: b\r\n" * (rg.HEAD_LINES - 1)))) == [200]
    assert _statuses(server.ask(_head(more=b"a: b\r\n" * (rg.HEAD_LINES + 1)))) == [431]


def test_the_lines_are_counted_before_the_head_is_whole(server):
    """In short lines a head within its length takes twenty times as much memory as it is long."""
    with server.connect() as c:
        c.sendall(b"GET /a HTTP/1.1\r\nHost: localhost\r\n" + b"a: b\r\n" * (rg.HEAD_LINES + 1))
        assert _statuses(gs.heard(c, quiet=5)) == [431]


@pytest.mark.parametrize("without_end", [b"x: " + b"a" * 1000 + b"\r\n", b"a" * 1000, b"\r\n" * 500],
                         ids=["lines", "one line", "nothing at all"])
def test_a_head_without_an_end_is_cut_off(server, without_end):
    start = b"" if without_end.startswith(b"\r") else b"GET /a HTTP/1.1\r\nx: "
    with server.connect() as c:
        c.sendall(start)
        assert _cut_off(c, without_end), "the server read on"
    assert server.app.seen == []


def _cut_off(c, more, within=8):
    """Whether the server ends the connection while ``more`` is sent again and again."""
    c.settimeout(within)
    end = time.monotonic() + within
    try:
        while time.monotonic() < end:
            c.sendall(more * 50)
    except OSError:
        return time.monotonic() < end
    return False


@pytest.mark.parametrize("without_end", [b"x: " + b"a" * 1000 + b"\r\n", b"x: " + b"a" * 1000],
                         ids=["lines", "one line"])
def test_the_lines_after_a_body_in_chunks_have_the_same_bounds(server, without_end):
    start = _head(b"/a", b"Transfer-Encoding: chunked\r\n", b"POST") + b"1\r\na\r\n0\r\n"
    assert _bodies(server.ask(start + b"One: line\r\n\r\n" + GET)) == ["/a 1", "/a 0"]
    with server.connect() as c:
        c.sendall(start)
        assert _cut_off(c, without_end), "the server read on"
    assert gs.wait_for(lambda: server.app.ended == ["/a"]), "the application was not told"


def test_what_comes_between_the_chunks_is_bounded(server):
    start = _head(b"/a", b"Transfer-Encoding: chunked\r\n", b"POST")
    assert _bodies(server.ask(start + b"1;name=value\r\na\r\n" * 5000 + b"0\r\n\r\n")) == ["/a 5000"]
    assert _bodies(server.ask(start + b"1;" + b"n" * 40 * KiB + b"\r\na\r\n0\r\n\r\n")) == []


# ---- time ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("first", [b"", b"GET /a HT", b"GET /a HTTP/1.1\r\nHost: local"])
def test_a_head_that_never_ends_has_its_time(quick, server, first):
    with server.connect() as c:
        c.sendall(first)
        t = time.monotonic()
        assert gs.closed(c, 30)
        assert 0.5 < time.monotonic() - t
    assert gs.wait_for(lambda: not server.connections.places)


def test_a_head_that_drips_has_no_more(quick, server):
    with server.connect() as c:
        t = time.monotonic()
        with pytest.raises(OSError):
            for byte in GET[:-2] + b"X-Slow: " + b"x" * 1200:    # a right head, so nothing but the time ends it
                c.sendall(bytes([byte]))
                time.sleep(0.05)
        assert time.monotonic() - t < 30                     # the whole head would take a minute


def test_a_handshake_has_a_time_of_its_own(monkeypatch):
    monkeypatch.setattr(rg, "HANDSHAKE_SECONDS", 1.0)
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(64))
    for stock in (False, True):
        with gs.Server(rg.server_options(), tls=True, stock=stock) as s:
            for first in (b"", b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03"):
                with s.bare() as c:
                    c.sendall(first)
                    assert gs.closed(c, 5), f"{stock}: {first!r}"
            with s.bare() as c:
                c.sendall(GET)              # not TLS at all
                assert gs.closed(c, 5)
            assert gs.wait_for(lambda: not s.connections.places)
            assert _bodies(s.ask(GET)) == ["/a 0"]


def test_a_slow_answer_and_a_kept_connection_are_not_ended_by_it(quick, server):
    with server.connect() as c:
        c.sendall(_head(b"/slow"))
        time.sleep(2)
        server.app.go.set()
        assert _bodies(gs.heard(c, until=b"/slow 0")) == ["/slow 0"]
        time.sleep(2)                                   # uvicorn's own time for a kept connection is 5 s
        c.sendall(GET)
        assert _bodies(gs.heard(c, until=b"/a 0")) == ["/a 0"]


def test_the_rest_of_a_body_answered_early_may_take_its_time(quick, server, monkeypatch):
    """The answer is there at once, the client goes on sending, slowly, and then uses the connection again."""
    monkeypatch.setattr(rg, "REST_SECONDS", 1.0)
    with server.connect() as c:
        c.sendall(_head(b"/early", b"Content-Length: 40000\r\n", b"POST"))
        assert _bodies(gs.heard(c, until=b"/early 0")) == ["/early 0"]
        for _ in range(20):
            c.sendall(b"a" * 2000)
            time.sleep(0.2)
        c.sendall(GET)
        assert _bodies(gs.heard(c, until=b"/a 0")) == ["/a 0"]


@pytest.mark.parametrize("body", [b"Content-Length: 65536\r\n\r\n" + b"a" * 65535,
                                  b"Transfer-Encoding: chunked\r\n\r\nffff\r\n" + b"a" * 65535],
                         ids=["known", "chunks"])
def test_a_body_that_stops_after_its_answer_ends_the_connection(server, monkeypatch, body):
    monkeypatch.setattr(rg, "REST_SECONDS", 0.7)
    with server.connect() as c:
        c.sendall(b"POST /early HTTP/1.1\r\nHost: localhost\r\n" + body)
        t = time.monotonic()
        said = gs.heard(c, quiet=6)              # the answer first, then the end
        assert _bodies(said) == ["/early 0"]
        assert time.monotonic() - t < 5 and gs.closed(c, 1)
    assert gs.wait_for(lambda: not server.connections.places)


def test_nor_does_the_rest_of_a_refused_body_drip(server, monkeypatch):
    monkeypatch.setattr(rg, "REST_SECONDS", 0.7)
    with server.connect() as c:
        c.sendall(_head(b"/early", b"Content-Length: 65536\r\n", b"POST"))
        assert _bodies(gs.heard(c, until=b"/early 0")) == ["/early 0"]
        end = time.monotonic() + 6
        with pytest.raises(OSError):
            while time.monotonic() < end:
                c.sendall(b"a" * 5)
                time.sleep(0.05)
    assert gs.wait_for(lambda: not server.connections.places)


def test_the_answer_to_a_body_that_was_refused_is_read_to_its_end_however_slowly(server, monkeypatch):
    """The rest of the body never comes and the connection ends, but not before the reader has the answer, and not
    for a reader that takes nothing."""
    monkeypatch.setattr(rg, "REST_SECONDS", 0.3)
    monkeypatch.setattr(rg, "LEAVE_SECONDS", 0.3)
    refused = _head(b"/refused", b"Content-Length: 65536\r\n", b"POST") + b"a" * 100
    with _narrow(server, 128 * KiB) as c:
        c.sendall(refused)
        said, t = b"", time.monotonic()
        while said.count(b"x") < server.app.MUCH:
            until = min(len(said) + 256 * KiB, server.app.MUCH)
            while len(said) < until or said.count(b"x") < server.app.MUCH <= until:
                more = c.recv(256 * KiB)
                assert more, f"cut off after {len(said)} bytes"
                said += more
            time.sleep(0.12)
        assert time.monotonic() - t > 1.5, "it was not slow"
    monkeypatch.setattr(rg, "ANSWER_PIECE", 100 * MiB)          # all of it is written, as a smaller answer would be
    with _narrow(server, 128 * KiB) as c:
        c.sendall(refused)
        assert gs.wait_for(lambda: server.connections.places)
        assert gs.wait_for(lambda: not server.connections.places, 6), "one that reads nothing is kept"


HEAD_OF_CHUNKS = b"POST %s HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"


def test_after_an_answer_a_body_does_not_go_on_in_tiny_chunks(server):
    """It has no length of its own, and every chunk is work: a few MiB a second kept a processor busy."""
    with server.connect() as c:
        c.sendall(HEAD_OF_CHUNKS % b"/early")
        assert _statuses(gs.heard(c, until=b"/early 0")) == [200]
        assert _cut_off(c, b"1\r\na\r\n" * 100), "the server read on"


def test_after_an_answer_the_rest_of_an_ordinary_body_in_chunks_is_taken(server):
    with server.connect() as c:
        c.sendall(HEAD_OF_CHUNKS % b"/early")
        assert _statuses(gs.heard(c, until=b"/early 0")) == [200]
        for size in (8 * KiB, 200):
            c.sendall((b"%x\r\n" % size + b"a" * size + b"\r\n") * (2 * 1024 * KiB // size))
        c.sendall(b"0\r\n\r\n" + _head(b"/next"))
        assert b"/next 0" in gs.heard(c, until=b"/next 0")


def test_a_body_in_tiny_chunks_lets_the_others_have_their_turn(server, monkeypatch):
    assert rg.TURN_SECONDS <= 0.005
    monkeypatch.setattr(rg, "TURN_SECONDS", 0.0)
    turns = []
    go_on = rg.RequestGuard._go_on
    monkeypatch.setattr(rg.RequestGuard, "_go_on", lambda self: (turns.append(self), go_on(self))[1])
    tiny = b"1\r\na\r\n" * 50000
    got = server.ask(HEAD_OF_CHUNKS % b"/a" + tiny + b"0\r\n\r\n" + _head(b"/b") + _head(b"/c"))
    assert _statuses(got) == [200] * 3 and b"/a 50000" in got and b"/b 0" in got and b"/c 0" in got
    assert len(turns) >= len(tiny) // rg.CHUNKS_PIECE // 2


def test_a_body_in_tiny_chunks_waits_unread_while_the_application_does_not_read(server, monkeypatch):
    monkeypatch.setattr(rg, "TURN_SECONDS", 0.0)
    with server.connect() as c:
        c.sendall(HEAD_OF_CHUNKS % b"/unread")
        c.settimeout(1.0)
        with pytest.raises(OSError):
            while True:
                c.sendall(b"1\r\na\r\n" * 10000)
        place = _place(server)
        assert len(place.http.cycle.body) < 256 * KiB


def test_what_came_of_a_body_nobody_read_is_let_go(server):
    with server.connect() as c:
        c.sendall(_head(b"/early", b"Content-Length: 65536\r\n", b"POST") + b"a" * 65535)
        assert _bodies(gs.heard(c, until=b"/early 0")) == ["/early 0"]
        (place,) = server.connections.places
        assert gs.wait_for(lambda: place.http._left == 1 and not place.http.cycle.body)


# ---- requests that wait --------------------------------------------------------------------------------------------

def _count_waiting(monkeypatch):
    most = [0]
    inner = rg.HttpToolsProtocol.on_headers_complete

    def counted(self):
        inner(self)
        most[0] = max(most[0], len(self.pipeline))
    monkeypatch.setattr(rg.HttpToolsProtocol, "on_headers_complete", counted)
    return most


CHUNKS = _head(b"/c", b"Transfer-Encoding: chunked\r\n", b"POST") + b"1\r\na\r\n0\r\n\r\n"


@pytest.mark.parametrize("before", [b"", CHUNKS], ids=["requests", "after chunks"])
def test_a_thousand_requests_at_once_wait_unread_and_are_all_answered(server, monkeypatch, before):
    most = _count_waiting(monkeypatch)
    small = b"GET /a HTTP/1.1\r\n\r\n"
    with server.connect() as c:
        c.sendall(before + small * 1000)
        said = gs.heard(c, quiet=3)
    assert len(_bodies(said)) == 1000 + bool(before)
    assert most[0] <= (rg.IN_CHUNKS // len(small) + 1 if before else 1)


def test_what_waits_is_not_read_on(server):
    """A first request that is not answered: of the rest no more is taken than the system had read already."""
    with server.connect() as c:
        c.sendall(_head(b"/slow"))
        assert gs.wait_for(lambda: server.app.seen == ["/slow"])
        c.settimeout(2)
        sent = 0
        with pytest.raises((TimeoutError, ssl.SSLWantWriteError)):
            while sent < 256 * 1024 * KiB:
                c.sendall(GET * 1000)
                sent += len(GET) * 1000
        assert server.app.seen == ["/slow"]
        held = [len(p.http._rest[0]) for p in list(server.connections.places) if p.http._rest]
        assert held and held[0] <= 1024 * KiB


def test_the_body_of_a_request_that_waits_is_not_read_either(server):
    """Where the first one's answer waits for something, the application listens meanwhile whether the client is still
    there, and uvicorn reads on for that."""
    monitored = threading.Event()

    async def listens(scope, receive, send):
        while (await receive()).get("more_body"):
            pass
        if scope["path"] == "/first":
            gone = asyncio.ensure_future(receive())
            while not monitored.is_set():
                await asyncio.sleep(0.01)
            gone.cancel()
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"2")]})
        await send({"type": "http.response.body", "body": b"ok"})
    with gs.Server(rg.server_options(), tls=server.tls, around=lambda _app: listens) as s, s.connect() as c:
        c.sendall(_head(b"/first") + _head(b"/second", b"Content-Length: 4194304\r\n", b"POST"))
        c.settimeout(1)
        try:
            c.sendall(b"x" * 4194304)
        except OSError:
            pass                            # nor does the system take all of it, where it has less room
        try:
            place = _place(s)               # the system may have taken it all before the server's side of the handshake
            assert gs.wait_for(lambda: place.http._rest), "the second request has come"
            data, at = place.http._rest
            paused = place.http.flow.read_paused
        finally:
            monitored.set()                 # else the server never stops, and the tests after this one count its rest
        assert paused and len(data) - at <= 256 * KiB, "it was read on"


def test_a_body_of_the_second_request_comes_whole(server):
    post = _head(b"/b", b"Content-Length: 700000\r\n", b"POST") + b"z" * 700000
    with server.connect() as c:
        c.sendall(_head(b"/slow") + post[:100 * KiB])
        time.sleep(0.3)
        server.app.go.set()
        c.sendall(post[100 * KiB:] + GET)
        assert _bodies(gs.heard(c, quiet=3, until=b"/a 0")) == ["/slow 0", "/b 700000", "/a 0"]


# ---- WebSockets ----------------------------------------------------------------------------------------------------

def _upgrade(c):
    c.sendall(_head(b"/ws", b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                            b"Sec-WebSocket-Key: " + base64.b64encode(b"k" * 16) + b"\r\n"))
    return gs.heard(c, until=b"\r\n\r\n")


def test_a_websocket_opens_and_gives_its_place_back(quick, server):
    with server.connect() as c:
        assert b" 101 " in _upgrade(c)
        time.sleep(1.5)                                  # longer than a head may take
        c.sendall(b"\x81\x82\0\0\0\0hi")
        assert gs.heard(c, until=b"\x81\x011") == b"\x81\x011"
        assert len(server.connections.places) == 1
    assert gs.wait_for(lambda: not server.connections.places)
    assert gs.wait_for(lambda: server.app.ended == ["socket"])


def test_an_open_page_counts_for_a_quarter(monkeypatch):
    """With the vault's own WebSocket: one on which nothing was said is a silent one, and one on which something was
    said is never ended."""
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(8))
    monkeypatch.setattr(rg, "JUST_NOW_SECONDS", 0.3)
    for stock in (False, True):
        with gs.Server({**websocket_guard.server_options(), **rg.server_options()}, stock=stock) as s:
            silent = s.connect()
            assert b" 101 " in _upgrade(silent)
            pages = [s.connect() for _ in range(23)]
            for k, c in enumerate(pages):
                assert b" 101 " in _upgrade(c), k
                c.sendall(b"\x81\x82\0\0\0\0hi")
                assert b"\x81" in gs.heard(c, until=b"\x81")
            assert len(s.connections.sockets) == len(pages) + (not gs.closed(silent, 0.1))
            assert _bodies(s.ask(LAST)) == ["/a 0"]
            time.sleep(0.4)
            crowd = [s.connect() for _ in range(12)]
            for c in crowd:
                c.sendall(LAST)
            assert [_bodies(gs.heard(c)) for c in crowd] == [["/a 0"]] * 12
            for c in pages:
                c.sendall(b"\x81\x82\0\0\0\0hi")
                assert b"\x81" in gs.heard(c, until=b"\x81"), "an open page was ended"
                c.close()


# ---- the reader that reads nothing ---------------------------------------------------------------------------------

def _place(server):
    """The place of the only connection, once its request is being answered."""
    assert gs.wait_for(lambda: [p for p in list(server.connections.places) if p.http is not None and p.http.cycle])
    (place,) = server.connections.places
    return place


def test_an_answer_waits_in_little_memory(server):
    with server.connect() as c:
        c.sendall(_head(b"/large"))
        place = _place(server)
        assert gs.wait_for(lambda: place.http.flow.write_paused)
        assert place.http.transport.get_write_buffer_size() < 3 * rg.WRITE_BUFFER
        said = gs.heard(c, quiet=5)
        assert said.count(b"x") >= 400 * 65536


@pytest.mark.parametrize("stock", [False, True], ids=["uvloop", "asyncio"])
def test_a_body_waits_in_little_memory_below_tls(monkeypatch, stock):
    """Whoever sends faster than the application reads: what is read at once and what stands there undeciphered are
    part of what a place counts. Nothing of the body is lost by it."""
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(64))
    monkeypatch.setattr(rg, "SIPS_FROM", 0)
    size, stands = 8 * MiB, [-1, -2]
    with gs.Server(rg.server_options(), tls=True, stock=stock) as s, s.connect() as c:
        c.sendall(_head(b"/unread", b"Content-Length: %d\r\n" % size, b"POST"))
        place = _place(s)
        sender = threading.Thread(target=c.sendall, args=(b"a" * size,), daemon=True)
        sender.start()

        def comes_no_further():
            time.sleep(0.2)
            stands.append(place.http.transport.get_read_buffer_size())
            return stands[-1] == stands[-2] > 0
        assert gs.wait_for(comes_no_further)
        assert rg.UNREAD <= stands[-1] <= rg.UNREAD + rg.SIP
        assert len(place.http.cycle.body) <= 64 * KiB + rg.UNREAD + rg.SIP
        assert len(place.raw.get_protocol().get_buffer(4 * MiB)) <= rg.SIP
        s.app.go.set()
        assert _bodies(gs.heard(c, until=b"/unread %d" % size)) == [f"/unread {size}"]
        sender.join(5)


@pytest.mark.parametrize("stock", [False, True], ids=["uvloop", "asyncio"])
def test_only_the_first_few_are_read_in_large_pieces(monkeypatch, stock):
    """However they come and go: whoever comes while there are so many already is read in small ones."""
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(64))
    with gs.Server(rg.server_options(), tls=True, stock=stock) as s, contextlib.ExitStack() as all_of_them:
        def comes():
            before = set(s.connections.places)
            c = all_of_them.enter_context(s.connect())
            c.sendall(GET)
            assert _bodies(gs.heard(c, until=b"/a 0")) == ["/a 0"]
            (place,) = s.connections.places - before
            return c, len(place.raw.get_protocol().get_buffer(MiB)) > rg.SIP
        those = [comes() for _ in range(rg.SIPS_FROM + 3)]
        assert [large for _c, large in those] == [True] * rg.SIPS_FROM + [False] * 3
        those[0][0].close()
        assert gs.wait_for(lambda: len(s.connections.places) == rg.SIPS_FROM + 2)
        assert not comes()[1]


@pytest.mark.skipif(not hasattr(socket, "SO_REUSEPORT"), reason="the system's own bounds, on Linux")
def test_a_reader_that_was_fast_and_stops_costs_little_while_memory_is_short(server):
    """What the system holds for it goes with how fast it was: 4 MiB each, which nobody else counts."""
    def stops(short):
        server.connections.little_free = lambda: short
        with server.connect() as c:
            c.sendall(_head(b"/large"))
            for _ in range(60):
                got = 0
                while got < 128 * KiB:
                    got += len(c.recv(128 * KiB))
            place = _place(server)
            assert gs.wait_for(lambda: place.http.stands_still(time.monotonic(), 1.2), 8)
            return sum(place.http._waits())
    free, soon = stops(False), stops("soon")
    assert not server.connections.tight
    short = stops(True)
    assert server.connections.tight
    assert max(short, soon) < 512 * KiB < free, (short, soon, free)
    server.connections._narrow_until = 0.0
    assert stops(False) > 512 * KiB, "for ever after"


@counted
def test_a_reader_that_takes_a_little_now_and_then_does_not_stand_still(server, monkeypatch):
    monkeypatch.setattr(rg, "LOOK_SECONDS", 0.2)
    with server.connect() as c:
        c.sendall(_head(b"/large"))
        place = _place(server)
        assert gs.wait_for(lambda: place.http.stands_still(time.monotonic(), 1.2), 8), "one that reads nothing"
        c.settimeout(5)
        for _ in range(12):
            c.recv(64 * KiB)
            time.sleep(0.25)
            still = place.http.stands_still(time.monotonic(), 1.2)
        assert not still, "one that reads a little"


def test_a_reader_that_takes_hardly_anything_stands_still_too(server, monkeypatch):
    monkeypatch.setattr(rg, "LOOK_SECONDS", 0.1)
    monkeypatch.setattr(rg, "SLOW_AFTER_SECONDS", 1.0)
    monkeypatch.setattr(rg, "SLOW_WITHIN_SECONDS", 2.0)
    monkeypatch.setattr(rg, "SLOW_BYTES_A_SECOND", 1024 * KiB)
    with server.connect() as c:
        c.sendall(_head(b"/large"))
        place = _place(server)
        c.settimeout(5)

        def reads(size, seconds):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                left = size
                while left > 0:
                    left -= len(c.recv(left))
                time.sleep(0.05)
            return place.http.stands_still(time.monotonic(), 30)
        assert not reads(4 * KiB, 0.7), "before its time"
        assert reads(4 * KiB, 3.5), "80 KiB a second where 1,024 are asked for"
        assert not reads(200 * KiB, 4), "4,000 are enough, whatever came before"


def test_one_that_asks_often_and_reads_nothing_stands_still_as_well(server, monkeypatch):
    """The end of one answer still waits for the reader when the next begins: its time goes on."""
    monkeypatch.setattr(rg, "LOOK_SECONDS", 0.1)
    monkeypatch.setattr(rg, "SLOW_AFTER_SECONDS", 1.0)
    # With TLS 41 KiB still go from one system's buffers to the other's after the count began, though nobody reads
    # (measured, both loops): more than the 1.5 KiB that a reader must take in the second and a half below. At this
    # speed it must take 600 KiB, which no buffer here holds; the answers are 8 MiB. More would prove no more.
    monkeypatch.setattr(rg, "SLOW_BYTES_A_SECOND", 400 * KiB)
    with server.connect() as c:
        c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * KiB)
        c.sendall(_head(b"/short") * 40)
        place = _place(server)
        assert gs.wait_for(lambda: place.http.flow.write_paused and not place.http.answered(), 10)
        time.sleep(1.5)
        assert place.http.stands_still(time.monotonic(), 30), "by what it took, not by how long it took nothing"


@counted
def test_what_waits_below_tls_is_taken_too(server, monkeypatch):
    """Two pieces of 5 MiB wait with TLS, one in it and one below: who takes the lower one was seen to take nothing."""
    monkeypatch.setattr(rg, "ANSWER_PIECE", 100 * MiB)
    monkeypatch.setattr(rg, "LOOK_SECONDS", 0.1)
    monkeypatch.setattr(rg, "SLOW_AFTER_SECONDS", 1.0)
    monkeypatch.setattr(rg, "SLOW_BYTES_A_SECOND", 200 * KiB)
    with _narrow(server, 16 * KiB) as c:
        c.sendall(_head(b"/blocks"))
        http = _place(server).http
        assert gs.wait_for(lambda: http.flow.write_paused and http.stands_still(time.monotonic(), 0.5), 8)
        assert sum(http._waits()) > (9 if server.tls else 4) * MiB, "all that was written and nobody has taken"
        c.settimeout(5)
        for _ in range(12):
            left = 200 * KiB
            while left > 0:
                left -= len(c.recv(left))
            time.sleep(0.2)
            assert not http.stands_still(time.monotonic(), 30), "some 800 KiB a second where 200 are asked for"


def test_an_answer_goes_out_in_small_pieces_whatever_it_comes_in(server):
    with _narrow(server, 16 * KiB) as c:
        c.sendall(_head(b"/blocks"))
        http = _place(server).http
        assert gs.wait_for(lambda: http.flow.write_paused and http.stands_still(time.monotonic(), 1.2), 8)
        assert 0 < http._waits()[0] < 2 * rg.ANSWER_PIECE + 64 * KiB
        c.settimeout(10)
        got = b""
        while len(got) < len(server.app.BLOCKS):
            got += c.recv(1 * MiB)
        head, _, body = got.partition(b"\r\n\r\n")
        while len(body) < len(server.app.BLOCKS):
            body += c.recv(1 * MiB)
        assert body == server.app.BLOCKS and head.startswith(b"HTTP/1.1 200")
        c.sendall(LAST)
        assert _bodies(gs.heard(c)) == ["/a 0"], "and the connection goes on"


def test_only_the_time_in_which_an_answer_waits_counts_for_how_fast_it_is_read(server):
    with server.connect() as c:
        c.sendall(_head(b"/large"))
        place = _place(server)
        http = place.http
        # The system takes some of the answer by itself, which on a busy computer goes on for a while: looked at is only
        # what comes after that.
        assert gs.wait_for(lambda: http.flow.write_paused and http._still and time.monotonic() - http._still[1] > 1.5)
        now, waits = time.monotonic(), http._waits()
        http._took, http._waited, http._waits_since = http._taken(waits), 0.0, now
        assert not http._too_slow(waits, now + rg.SLOW_AFTER_SECONDS - 5)
        assert http._too_slow(waits, now + rg.SLOW_AFTER_SECONDS + 5)
        http._slow = False
        http._waits_since += 10
        assert not http._too_slow(waits, now + rg.SLOW_AFTER_SECONDS + 5)


def _narrow(server, size):
    """A connection whose side of the system holds little, so that the server's holds the rest."""
    raw = socket.socket()
    raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
    raw.settimeout(10)
    raw.connect(("127.0.0.1", server.port))
    if not server.tls:
        return raw
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    return context.wrap_socket(raw)


ASKS_AND_LEAVES = _head(b"/short", b"Connection: close\r\n")


@pytest.fixture
def short_goodbye(monkeypatch):
    assert rg.GOODBYE_SECONDS == 30
    monkeypatch.setattr(rg, "GOODBYE_SECONDS", 0.5)


def _closed_and_held(server, many=1):
    """As many connections that the server is done with, whose answers only the system still holds."""
    held = [_narrow(server, 4 * KiB) for _ in range(many)]
    for c in held:
        c.sendall(ASKS_AND_LEAVES)
    assert gs.wait_for(lambda: sum(isinstance(place.http, rg._Rest) for place in server.connections.places) == many, 8)
    assert gs.wait_for(lambda: not server.server.server_state.connections)
    return held


@counted
def test_a_place_is_given_back_when_the_system_has_let_go(server, short_goodbye):
    (c,) = _closed_and_held(server)
    time.sleep(1)
    (place,) = server.connections.places
    left = rg._left(place.http)
    assert left > 32 * KiB
    said = b""
    while more := c.recv(65536):
        said += more
    assert said.count(b"x") == server.app.SHORT, "the end of the answer was lost"
    assert gs.wait_for(lambda: not server.connections.places)
    c.close()


@counted
def test_and_at_once_when_the_other_side_has_gone(server, short_goodbye):
    held = _closed_and_held(server, 3)
    for c in held:
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        c.close()
    assert gs.wait_for(lambda: not server.connections.places)


@counted
def test_or_when_nothing_was_taken_for_a_minute(server, short_goodbye, monkeypatch):
    assert rg.REST_STILL_SECONDS == 60
    monkeypatch.setattr(rg, "REST_STILL_SECONDS", 1.5)
    (c,) = _closed_and_held(server)
    assert gs.wait_for(lambda: not server.connections.places, 6)
    assert _lost(c), "it was let go of, and the system still sends"
    c.close()


def _lost(c):
    """Whether the other side dropped what it had for this one: it does not come whole."""
    said = b""
    try:
        while more := c.recv(65536):
            said += more
    except OSError:
        pass
    return said.count(b"x") < gs.App.SHORT


@counted
@pytest.mark.parametrize("path", [b"/short", b"/large"])
def test_what_the_system_holds_of_one_that_is_ended_for_another_is_dropped(server, short_goodbye, monkeypatch, path):
    """Else each reader that reads nothing leaves its part behind, and the next one brings another."""
    monkeypatch.setattr(rg, "STILL_SECONDS", 0.5)
    monkeypatch.setattr(rg, "LOOK_SECONDS", 0.1)
    server.connections.most = server.connections.fewest = 4
    held = [_narrow(server, 4 * KiB) for _ in range(3)]             # as many as one address may have
    for c in held:
        c.sendall(_head(path, b"Connection: close\r\n" if path == b"/short" else b""))
    assert gs.wait_for(lambda: len(server.connections.places) == 3 and all(
        place.http is not None and (rg._left(place.http if path == b"/short" else place.raw) or 0) > 16 * KiB
        for place in server.connections.places))
    dropped = []
    monkeypatch.setattr(rg, "_drop", lambda own, real=rg._drop: (dropped.append(rg._left(own)), real(own)))
    assert [_bodies(server.ask(LAST)) for _ in range(4)] == [["/a 0"]] * 4
    assert dropped and all(dropped)
    assert path == b"/large" or any([_lost(c) for c in held])
    for c in held:
        c.close()


@counted
def test_an_idle_connection_whose_answer_is_still_on_its_way_is_a_reader(server):
    """A telephone on a poor line takes the end of an answer long after the server wrote it."""
    with _narrow(server, 4 * KiB) as c:
        c.sendall(_head(b"/short"))
        place = _place(server)
        assert gs.wait_for(place.http.answered)
        assert place.http.owed()
        now = time.monotonic()
        assert not place.http.stands_still(now, 5)
        assert server.connections._turn(place, now + 4) is None
        assert place.http.stands_still(now + 6, 5)
        taken = 0
        while taken < 8 * KiB:          # with TLS the first piece is the headers alone, too little to make room
            taken += len(c.recv(65536))
        assert gs.wait_for(lambda: not place.http.stands_still(now + 7, 5))
        gs.heard(c)
        assert gs.wait_for(lambda: not place.http.owed())


def test_the_end_of_an_answer_has_a_least_speed_as_well():
    tail = rg._Tail()
    assert not tail.stands_still(100 * KiB, 0.0, 30)
    assert not tail.stands_still(99 * KiB, 9.0, 30)
    assert tail.stands_still(98 * KiB, 10.0, 30), "two in ten seconds"
    assert not tail.stands_still(50 * KiB, 20.0, 30)
    assert not tail.stands_still(30 * KiB, 60.0, 30)
    assert not tail.stands_still(29 * KiB, 65.0, 30), "a new minute"
    assert tail.stands_still(29 * KiB, 95.0, 30)


def test_who_took_much_at_first_may_not_drip_ever_after(server):
    """Of the last minute's speed, not of all the time since the answer began."""
    tail = rg._Tail()
    for left, now in ((900 * MiB, 0.0), (500 * MiB, 30.0), (100 * MiB, 60.0)):
        assert not tail.stands_still(left, now, 30)
    assert tail.stands_still(100 * MiB - 900, 75.0, 30)
    with server.connect() as c:
        c.sendall(_head(b"/large"))
        http = _place(server).http
        assert gs.wait_for(lambda: http.flow.write_paused)
        said = []

        def reads():
            now, waits = http._waits_since, http._waits()
            http._line.written += 800 * MiB             # so much more was taken, for the count
            said.append(http._too_slow(waits, now + 60))
            said.append(http._too_slow(waits, now + 75))
        server.loop.call_soon_threadsafe(reads)
        assert gs.wait_for(lambda: len(said) == 2) and said == [False, True]


def test_the_end_of_an_earlier_answer_does_not_count_for_the_next(server):
    with server.connect() as c:
        c.sendall(GET)
        assert gs.heard(c, until=b"/a 0")
        http = _place(server).http
        assert not http.stands_still(time.monotonic() - 20, 30)
        c.sendall(_head(b"/short"))
        assert gs.wait_for(lambda: server.app.seen[-1] == "/short" and http.answered())
        real = http._waits
        http._waits = lambda: (0, 100 * KiB)            # its reader has just begun
        try:
            assert not http.stands_still(time.monotonic(), 30)
        finally:
            http._waits = real


# ---- how many ------------------------------------------------------------------------------------------------------

MiB = 1024 * KiB


@pytest.mark.parametrize("limit,taken,files,most", [
    (None, 398 * MiB, None, rg.MOST), (448 * MiB, 398 * MiB, None, 80), (300 * MiB, 398 * MiB, None, rg.LEAST),
    (512 * MiB, 398 * MiB, 768, 182), (600 * MiB, 398 * MiB, 16128, 323), (4096 * MiB, 398 * MiB, 768, 768),
    (4096 * MiB, 398 * MiB, 7936, rg.MOST), (4096 * MiB, 398 * MiB, 60, 60), (4096 * MiB, 398 * MiB, 0, 1),
])
def test_how_many_connections(limit, taken, files, most):
    assert rg.most_for(limit, taken, files) == most


def test_this_process_has_a_number():
    here = rg._connections_here(rg.MOST)
    assert here.most >= 1 and (here.files is None or here.files >= here.most)


def _here(monkeypatch, limit, *, files=16128, at_most=None):
    """The connections of a web server with its SFTP server beside it, in ``limit`` MiB."""
    from app.core import hash_slots
    turns = hash_slots._Turns(hash_slots.turns_for(limit * MiB, 318 * MiB), None, limit * MiB)
    monkeypatch.setattr(hash_slots, "turns", lambda: turns)
    monkeypatch.setenv(hash_slots.COMBINED_SFTP_ENV, "on")
    monkeypatch.setattr(rg, "_files", lambda: files)
    return rg._connections_here(rg.MOST if at_most is None else at_most), turns


def test_the_administrations_own_process_has_few_places(monkeypatch):
    _here(monkeypatch, 2048)
    with_door = rg._with_door

    async def opened(at_most):
        loop = with_door(asyncio.get_running_loop(), at_most)
        server = await loop.create_server(asyncio.Protocol, "127.0.0.1", 0)
        server.close()
        return loop.connections.most
    monkeypatch.setattr(rg, "_with_door", lambda loop, at_most, listeners=1: (loop.close(), at_most)[1])
    web, administration = (run_coroutine(opened(make())) for make in (rg.new_loop, rg.new_asyncio_loop))
    assert web > 1000 and administration == rg.LEAST


@pytest.mark.parametrize("limit,most,fewest", [
    (448, 64, 64), (512, 137, 137), (600, 278, 176), (768, 547, 137), (1024, 956, 240), (4096, 4096, 4096)])
def test_a_vault_of_each_size(limit, most, fewest, monkeypatch):
    """These stand in docs/resource-budgets.md."""
    here, _ = _here(monkeypatch, limit)
    assert (here.most, here.fewest, here.may_wait, here.may_be_own) == (most, fewest, 1024, 4)


@pytest.mark.parametrize("limit", [512, 600, 768, 1024, 1536, 2048])
def test_every_password_check_that_may_run_fits_beside_the_places_there_are_while_memory_is_short(limit, monkeypatch):
    """What came at once is not given back at once, and a vault takes more after a while than right after its start."""
    from app.core import forms_in_memory, hash_slots, memory_limit
    here, turns = _here(monkeypatch, limit)
    together = (318 * MiB + forms_in_memory.GROWN_SINCE_THE_START + hash_slots.BESIDE_A_HASH_BYTES
                + turns.count * hash_slots.PER_HASH_BYTES + here.fewest * rg.PER_CONNECTION)
    assert together <= limit * MiB
    # And it is short as soon as those that may still begin would not fit, with 16 MiB to spare.
    for running in range(turns.count + 1):
        turns._held = set(range(running))
        needs = (turns.count - running) * 64 + 16 + 16
        soon = needs * MiB + here.fewest * rg.PER_CONNECTION // 2
        for free, little in ((soon, False), (soon - 1, "soon"), (needs * MiB, "soon"), (needs * MiB - 1, True),
                             (None, False)):
            monkeypatch.setattr(memory_limit, "free_now", lambda: free)
            assert here.little_free() == little


def test_few_open_files_are_shared_by_those_that_wait(monkeypatch):
    here, _ = _here(monkeypatch, 4096, files=768)
    assert (here.most, here.files, here.may_wait) == (576, 576, 192)
    here, _ = _here(monkeypatch, 4096, files=1)
    assert (here.most, here.files, here.may_wait) == (1, 1, 1)


def test_the_bounds_leave_room_for_ordinary_people():
    """Each in figures: one made so small that people are turned away, or so large that it is none, fails here."""
    assert rg.HEAD_LIMIT == 32 * KiB and rg.HEAD_LINES == 128
    assert rg.HEAD_SECONDS == 30 and rg.HANDSHAKE_SECONDS == rg.LINE_SECONDS == 60
    assert rg.NEW_NARROW == 8 * KiB, "a browser's first word is 1.8 KiB"
    assert rg.JUST_NOW_SECONDS == 2 and 2 <= rg.STILL_OF_BOTH_SECONDS <= rg.STILL_OF_MANY_SECONDS == 5
    assert rg.STILL_SECONDS == 30 and rg.REST_SECONDS == 5 and rg.LEAVE_SECONDS == 1
    assert rg.SLOW_AFTER_SECONDS == 10 and rg.SLOW_BYTES_A_SECOND == 1 * KiB and rg.SLOW_WITHIN_SECONDS == 60
    assert rg.PER_CONNECTION == 640 * KiB and rg.SOCKETS_A_PLACE == 4 and rg.TIGHT == 24
    assert response_tripwire.HELD_TOGETHER == 8 * MiB
    assert rg.FILES_KEPT == 256, "for storage, the database, Redis and the log"
    assert rg.LINE_BYTES == 4 * MiB and rg.LINE_LOOK_SECONDS <= 0.2 and rg.LINE_PAUSE_SECONDS >= 0.05


def test_open_pages_have_a_file_each():
    crowd = _Crowd(100, files=150)
    pages = [crowd.come("office", "page") for _ in range(150)]
    assert crowd.come("office", "busy").waits and not any(p.ended for p in pages)


def test_the_limit_on_open_files_is_raised_as_far_as_it_may_be():
    resource = pytest.importorskip("resource")
    was = resource.getrlimit(resource.RLIMIT_NOFILE)
    if was[1] != resource.RLIM_INFINITY and was[1] <= 1024:
        pytest.skip("it may not be raised here")
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (1024, was[1]))
        wanted = rg.FILES_WANTED if was[1] == resource.RLIM_INFINITY else min(was[1], rg.FILES_WANTED)
        assert rg._files() == wanted - rg.FILES_KEPT and wanted == resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        assert resource.getrlimit(resource.RLIMIT_NOFILE)[1] == was[1]
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, was)


class _Raw:
    ended = closing = False
    unread = 0
    begun = False

    def abort(self):
        self.ended = True

    def is_closing(self):
        return self.closing


@pytest.fixture(autouse=True)
def _what_a_crowd_sent(monkeypatch):
    real = rg._unread
    monkeypatch.setattr(rg, "_unread", lambda raw: raw.unread if isinstance(raw, _Raw) else real(raw))
    begun = rg._has_begun
    monkeypatch.setattr(rg, "_has_begun", lambda raw: raw.begun if isinstance(raw, _Raw) else begun(raw))


class _Http:
    def __init__(self, kind):
        self.kind = kind

    def answered(self):
        return self.kind in ("answered", "unread")

    def unread(self):
        return self.kind == "unread"

    def owed(self):
        return False

    def stands_still(self, _now, within):
        word, _, most = self.kind.partition(" ")
        return word == "still" and (not most or within <= int(most))

    def spoke(self):
        return self.kind == "page"


class _Came:
    """One connection of a crowd; ``kind``: what it does once it has its place."""

    def __init__(self, crowd, source, kind, age):
        self.crowd, self.source, self.kind, self.age = crowd, source, kind, age
        self.raw, self.place, self.early, self.loopback = _Raw(), None, b"", source == "itself"

    def go(self, place):
        self.place, self.raw.unread = place, 0
        self.crowd.order.append(self)
        place.http = _Http(self.kind) if self.kind != "handshake" else None
        place.since = self.crowd.now - self.age
        if self.kind not in ("silent", "handshake"):
            place.asked()
        if self.kind in ("page", "opened"):
            place.upgraded()

    def turned_away(self):
        self.raw.ended = True

    @property
    def ended(self):
        return self.raw.ended

    @property
    def waits(self):
        return self.place is None and not self.ended


class _Crowd:
    def __init__(self, most, files=None, **more):
        self.now, self.short, self.order, self.calls = 1000.0, False, [], []
        self.book = rg.Connections(most, files, lambda: self.short, clock=lambda: self.now, later=self._later, **more)

    def _later(self, seconds, call):
        entry = [self.now + seconds, call]
        self.calls.append(entry)
        return types.SimpleNamespace(cancel=lambda: entry in self.calls and self.calls.remove(entry))

    def goes_on(self, seconds):
        """So much time passes."""
        end = self.now + seconds
        while True:
            entry = min(self.calls, key=lambda e: e[0], default=None)
            if entry is None or entry[0] > end:
                break
            self.calls.remove(entry)
            self.now = max(self.now, entry[0])
            entry[1]()
        self.now = end

    def come(self, source, kind="silent", age=0.0, says=517):
        """``says``: what it sends at once."""
        door = _Came(self, source, kind, age)
        door.raw.unread = says
        self.book.come(door)
        self.goes_on(0.05)
        return door


@pytest.mark.parametrize("short", [False, True])
def test_the_containers_own_question_has_a_place_beside_all_the_others(short):
    """Four of loopback, and more of them wait like anybody else. None of the others goes for them."""
    crowd = _Crowd(8, files=8, own=4)
    held = [crowd.come(f"{k}", "answered" if k < 4 else "busy", age=20) for k in range(8)]
    crowd.short = short
    waits = crowd.come("another", "busy", says=0)
    own = [crowd.come("itself", "answered", age=20) for _ in range(4)]
    crowd.goes_on(3)
    assert all(door.place for door in own) and waits.waits and not any(door.ended for door in held)
    fifth = crowd.come("itself", says=0)
    crowd.goes_on(3)
    assert fifth.waits and not any(door.ended for door in held + own)
    crowd.book.leave(own[0].place)
    assert crowd.come("itself").place
    # Whoever says something has a place made for it, one for one, and not among those of the container itself.
    waits.raw.unread = 517
    crowd.goes_on(1)
    assert waits.place and [door.ended for door in held].count(True) == 1 and not any(door.ended for door in own)
    more = [crowd.come(f"another {k}", "busy") for k in range(4)]
    crowd.goes_on(3)
    assert [bool(door.place) for door in more].count(True) == 3 and not any(door.ended for door in own), (
        "nor when none of the others may go")


def test_the_containers_own_question_is_answered_in_a_full_house(monkeypatch):
    """Over a real connection, while everybody who has a place is being answered and others wait."""
    itself = [False]
    monkeypatch.setattr(rg, "_is_loopback", lambda _host: itself[0])
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(1, own=1))
    for how in HOW:
        itself[0] = False
        with gs.Server(rg.server_options(), **how.values[0]) as s, s.connect() as busy:
            busy.sendall(_head(b"/slow"))
            assert gs.wait_for(lambda: s.app.seen == ["/slow"])
            others = [s.bare() for _ in range(3)]
            others[0].sendall(b"G")
            assert gs.wait_for(lambda: s.connections.waiting == 3)
            itself[0] = True
            for _ in range(3):
                assert _bodies(s.ask(LAST)) == ["/a 0"], how.id
                assert gs.wait_for(lambda: not s.connections.own)
            assert s.connections.waiting == 3 and not s.app.go.is_set()
            for c in others:
                c.close()
            s.app.go.set()
            assert _bodies(gs.heard(busy, until=b"/slow 0")) == ["/slow 0"]


@pytest.mark.parametrize("host, is_it", [("127.0.0.1", True), ("127.8.8.8", True), ("::1", True), ("10.0.0.1", False),
                                         ("::ffff:127.0.0.1", True), ("::ffff:10.0.0.1", False), ("nobody", False)])
def test_what_loopback_is(host, is_it):
    assert rg._is_loopback(host) is is_it


def test_little_memory_alone_does_not_end_a_reader_that_pauses():
    """A telephone's download stops for ten seconds. Only an address with many has less time than half a minute."""
    crowd = _Crowd(64, fewest=16)
    crowd.short = True
    held = [crowd.come(f"{k}", "still 10", age=20) for k in range(16)]
    last = crowd.come("another")
    crowd.goes_on(1)
    assert last.place is None and not any(door.raw.ended for door in held)
    held[0].place.http.kind = "still 30"
    crowd.goes_on(1)
    assert last.place is not None and [door.raw.ended for door in held] == [True] + [False] * 15


def test_who_goes_first_and_who_never_does():
    crowd = _Crowd(9)
    kinds = [("answered", 4), ("silent", 0), ("still", 60), ("silent", 9), ("busy", 900), ("unread", 50),
             ("answered", 0), ("unread", 1), ("still 10", 900)]
    held = {k: crowd.come(f"{k}", *k) for k in kinds}
    gone = []
    for _ in range(4):
        assert crowd.come("b", "busy").place
        gone += [k for k, one in held.items() if one.ended and k not in gone]
    assert gone == [("silent", 9), ("still", 60), ("unread", 50), ("answered", 4)]
    new = crowd.come("c", "busy")
    assert new.waits and not any(held[k].ended for k in kinds if k not in gone), "one that came just now was ended"
    crowd.goes_on(2)
    assert new.place and [k for k in kinds if held[k].ended and k not in gone] == [("unread", 1)]


def test_a_handshake_that_has_begun_goes_after_those_with_nothing_to_do_and_not_before_ten_seconds():
    """A telephone on a poor line is longer than a moment in its handshake."""
    crowd = _Crowd(5)
    held = [crowd.come("phone", "handshake", age=8), crowd.come("a", "answered", age=3), crowd.come("b", age=3),
            crowd.come("c", "handshake", age=3), crowd.come("d", "still 5", age=90)]
    held[0].raw.begun = True
    gone = []
    for _ in range(4):
        came = crowd.come("new", "busy")
        gone += [k for k, one in enumerate(held) if one.ended and k not in gone]
    assert gone == [2, 3, 1] or gone == [3, 2, 1], "one that sent nothing is like any other silent one"
    assert came.waits
    crowd.goes_on(2.5)
    assert came.place and held[0].ended and not held[4].ended


def test_a_handshake_older_than_ten_seconds_still_goes_after_those_with_nothing_to_do():
    crowd = _Crowd(3)
    held = [crowd.come("phone", "handshake", age=20), crowd.come("a", "answered", age=3), crowd.come("b", age=3)]
    held[0].raw.begun = held[2].raw.begun = True       # the last is through with it, and says nothing
    for left in ([held[0], held[1]], [held[0]], []):
        assert crowd.come("new", "busy").place
        assert [one for one in held if not one.ended] == left


@counted
@pytest.mark.parametrize("stock", [False, True], ids=["uvloop", "asyncio"])
def test_of_six_the_idle_go_before_a_handshake_that_has_begun(monkeypatch, stock):
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(6))
    monkeypatch.setattr(rg, "_source", lambda _host: None)
    monkeypatch.setattr(rg, "_is_loopback", lambda _host: False)
    monkeypatch.setattr(rg, "JUST_NOW_SECONDS", 0.3)
    monkeypatch.setattr(rg, "BEGUN_SECONDS", 5.0)
    with gs.Server(rg.server_options(), tls=True, stock=stock) as s, contextlib.ExitStack() as held:
        def one(data=None):
            c = held.enter_context(s.connect())
            c.sendall(data)
            return c
        idle = [one(GET) for _ in range(3)]
        for c in idle:
            gs.heard(c, until=b"/a 0")
        begun, silent = (held.enter_context(s.bare()) for _ in range(2))
        t = time.monotonic()
        begun.sendall(b"\x16\x03\x01\x02\x00\x01")
        one(_head(b"/slow"))
        assert gs.wait_for(lambda: len(s.connections.places) == 6 and "/slow" in s.app.seen)
        time.sleep(0.5)
        one(_head(b"/slow"))
        assert gs.closed(silent, 3) and not any(gs.closed(c, 0.05) for c in (*idle, begun))
        for _ in range(3):
            one(_head(b"/slow"))
        assert all(gs.closed(c, 3) for c in idle) and not gs.closed(begun, 0.05)
        last = held.enter_context(s.bare())             # nobody else may go: it waits for the handshake's time
        last.sendall(b"\x16")
        assert gs.closed(begun, 8) and time.monotonic() - t >= 5
        assert s.app.seen.count("/slow") == 5
        s.app.go.set()


def test_one_that_has_sent_something_is_not_ended_before_it_is_read():
    crowd = _Crowd(2)
    held = [crowd.come("a", age=60), crowd.come("b", "answered", age=60)]
    for one in held:
        one.raw.unread = 100
    new = crowd.come("c", "busy")
    crowd.goes_on(5)
    assert new.waits and not any(one.ended for one in held)
    held[1].raw.unread = 0
    crowd.goes_on(0.3)
    assert new.place and held[1].ended and not held[0].ended


def test_the_address_with_the_most_pays_first_and_one_goes_for_one():
    crowd = _Crowd(64)
    mine = [crowd.come("office", age=100) for _ in range(3)]
    many = [crowd.come("stranger", age=5) for _ in range(45)]
    mine += [crowd.come(f"{k}", age=900) for k in range(16)]
    assert len(crowd.book.silent) == 64, "all of them may be silent while nobody needs their places"
    for k in range(1, 9):
        crowd.come("new", "busy")
        assert sum(one.ended for one in many) == k and not any(one.ended for one in mine)


def test_of_two_addresses_with_as_many_both_pay():
    crowd = _Crowd(40)
    held = [crowd.come(f"stranger {k % 2}", age=5) for k in range(40)]
    new = [_Came(crowd, "new", "busy", 0) for _ in range(20)]
    crowd.now += 1
    for door in new:
        door.raw.unread = 1
        crowd.book.come(door)
    crowd.goes_on(0.05)
    assert all(door.place for door in new)
    assert [sum(one.ended for one in held[k::2]) for k in (0, 1)] == [10, 10]


def test_four_open_pages_have_one_place():
    crowd = _Crowd(100)
    pages = [crowd.come(f"office {k % 2}", "page") for k in range(399)]
    assert crowd.come("a", "busy").place, "the last place"
    assert crowd.come("b", "busy").waits and not any(p.ended for p in pages)


@pytest.mark.parametrize("kind", ["page", "silent"])
def test_one_that_is_closed_is_neither_an_open_page_nor_silent(kind):
    """It has a whole place, and is judged by how its reader takes the rest."""
    crowd = _Crowd(4)
    held = [crowd.come(f"{k}", kind, age=60) for k in range(4)]
    for one in held:
        crowd.book.closed(one.place, _Http("still 5"))
    new = crowd.come("new", "busy")
    assert new.waits and not any(one.ended for one in held)


def test_who_waits_goes_before_a_newcomer_of_the_same_address():
    crowd = _Crowd(4)
    held = [crowd.come(f"{k}", "busy") for k in range(4)]
    first = crowd.come("a", "busy")
    assert first.waits
    held[0].place.gone()
    second = _Came(crowd, "a", "busy", 0)
    crowd.book.come(second)
    assert second.waits
    crowd.goes_on(0.2)
    assert first.place and second.waits


def test_the_order_follows_the_addresses_as_they_lose_places():
    crowd = _Crowd(20)
    many, fewer = ([crowd.come(source, age=5) for _ in range(n)] for source, n in (("a", 12), ("b", 8)))
    new = [_Came(crowd, f"new {k}", "busy", 0) for k in range(8)]
    crowd.now += 1
    for door in new:
        door.raw.unread = 1
        crowd.book.come(door)
    crowd.goes_on(0.05)
    assert all(door.place for door in new)
    assert [sum(one.ended for one in held) for held in (many, fewer)] == [6, 2]


def test_a_socket_on_which_nothing_was_said_is_a_silent_one():
    crowd = _Crowd(100)
    pages = [crowd.come(f"{k}", "page") for k in range(200)]
    silent = [crowd.come(f"s{k}", "opened") for k in range(300)]
    crowd.goes_on(15)
    assert all(one.place for one in silent), "sockets that say nothing kept a newcomer out"
    assert sum(not one.ended for one in silent) == 50 and not any(p.ended for p in pages)


def test_a_place_is_given_back_once():
    """The server ends one connection for another; that it was lost comes later and says so again."""
    crowd = _Crowd(4)
    held = [crowd.come("a", age=9) for _ in range(3)]
    crowd.come("b", "busy")
    crowd.come("b", "busy")
    [gone] = [one for one in held if one.ended]
    gone.place.gone()
    gone.place.upgraded()
    assert crowd.book.of == {"a": 2, "b": 2} and len(crowd.book.places) == 4 and not crowd.book.sockets
    for k in range(50):
        crowd.come(f"{k}", "answered", age=9)
    crowd.goes_on(3)
    for place in list(crowd.book.places):
        place.gone()
    assert not crowd.book.of and not crowd.book.line and not crowd.book.waiting, "an address stays that has left"


# ---- the line ------------------------------------------------------------------------------------------------------

def test_an_office_that_arrives_at_once_has_all_its_pages():
    """Sixty people, six connections each, sixteen places: every one of them is answered, and none is ended."""
    crowd = _Crowd(16, line=1024)
    people = [_Came(crowd, "office", "busy", 0) for _ in range(360)]
    for one in people:
        one.raw.unread = 517
        crowd.book.come(one)
    for _ in range(400):
        crowd.goes_on(0.05)
        for one in people:                          # each is answered and goes
            if one.place in crowd.book.places:
                one.place.gone()
    assert all(one.place for one in people) and not any(one.ended for one in people)
    assert crowd.order == people, "one was served before those that came before it"


def test_the_line_is_served_one_address_after_the_other():
    crowd = _Crowd(2)
    held = [crowd.come(f"{k}", "busy") for k in range(2)]
    many = [crowd.come("many", "busy") for _ in range(50)]
    few = [crowd.come("few", "busy") for _ in range(2)] + [crowd.come("one", "busy")]
    crowd.order.clear()
    for _ in range(4):
        held.pop().place.gone()
        crowd.goes_on(0.3)
        held += crowd.order[-1:]
    assert crowd.order[:4] == [many[0], few[0], few[2], many[1]]


def test_one_that_says_nothing_waits_for_a_free_place_and_nobody_goes_for_it():
    crowd = _Crowd(2)
    idle, busy = crowd.come("a", "answered", age=60), crowd.come("b", "busy")
    silent = crowd.come("c", "busy", says=0)
    crowd.goes_on(5)
    assert silent.waits and not idle.ended
    speaks = crowd.come("c", "busy")
    assert speaks.place and idle.ended and silent.waits, "the one that says something is first"
    busy.place.gone()
    crowd.goes_on(0.3)
    assert silent.place, "there was a free place"


def test_a_line_that_is_full_loses_one_of_the_address_with_the_most():
    crowd = _Crowd(1, line=10)
    crowd.come("a", "busy")
    mine = [crowd.come("few", "busy") for _ in range(4)]
    silent = [crowd.come("many", "busy", says=0) for _ in range(2)]
    many = [crowd.come("many", "busy") for _ in range(4)]
    more = [crowd.come("many", "busy") for _ in range(2)]
    assert all(one.ended for one in silent) and all(one.waits for one in many + more), "the silent ones first"
    last = crowd.come("many", "busy")
    assert last.ended and all(one.waits for one in many + more), "then the last"
    new = crowd.come("few", "busy")
    assert new.waits and more[-1].ended and all(one.waits for one in mine), "and never the others'"
    assert crowd.book.waiting == 10 == sum(map(len, crowd.book.line.values()))


def test_of_two_that_wait_the_one_with_more_places_loses_first():
    """Whoever comes to a full house has at least one connection, before others have their sixth."""
    crowd = _Crowd(5, line=3)
    for _ in range(3):
        crowd.come("early", "busy")
    for k in range(2):
        crowd.come(f"{k}", "busy")
    sixth, one, two = crowd.come("early", "busy"), crowd.come("a", "busy"), crowd.come("b", "busy")
    three = crowd.come("c", "busy")
    assert sixth.ended and one.waits and two.waits and three.waits


def test_nobody_waits_for_ever():
    crowd = _Crowd(1)
    crowd.come("a", "busy")
    new = crowd.come("b", "busy")
    crowd.goes_on(rg.LINE_SECONDS - 1)
    assert new.waits
    crowd.goes_on(1.5)
    assert new.ended and not crowd.book.waiting


def test_one_that_goes_while_it_waits_is_forgotten():
    crowd = _Crowd(1)
    held = crowd.come("a", "busy")
    gone, closing, new = (crowd.come("b", "busy") for _ in range(3))
    assert crowd.book.left_the_line(gone) and not crowd.book.left_the_line(gone)
    closing.raw.closing = True
    held.place.gone()
    crowd.goes_on(0.3)
    assert new.place and gone.place is None and closing.place is None and not crowd.book.waiting


def test_what_those_that_wait_have_sent_is_bounded_together():
    crowd = _Crowd(1)
    crowd.come("a", "busy")
    small = [crowd.come("b", "busy", says=2 * KiB) for _ in range(100)]
    large = [crowd.come("b", "busy", says=64 * KiB) for _ in range(100)]
    crowd.goes_on(0.3)
    kept = sum(one.raw.unread for one in small + large if one.waits)
    assert rg.LINE_BYTES - 64 * KiB < kept <= rg.LINE_BYTES and all(one.waits for one in small)


# ---- one address, and little memory --------------------------------------------------------------------------------

def test_one_address_leaves_a_quarter_to_the_others():
    crowd = _Crowd(100, line=500)
    came = [crowd.come("one", "busy") for _ in range(200)]
    assert sum(one.place is not None for one in came) == 75 and not any(one.ended for one in came)
    assert all(crowd.come(f"{k}", "busy").place for k in range(25)), "others found no place"
    crowd = _Crowd(100)
    assert all(crowd.come(None, "busy").place for _ in range(100)), "a proxy is no one address"
    crowd = _Crowd(100)
    pages = [crowd.come("office", "page") for _ in range(299)]
    assert all(p.place for p in pages) and crowd.come("office", "busy").place


def test_what_is_too_many_of_one_address_costs_nobody_else():
    crowd = _Crowd(100)
    others = [crowd.come(f"{k}", "answered", age=99) for k in range(10)]
    own = [crowd.come("one", "answered" if k < 5 else "busy", age=50) for k in range(75)]
    new = [crowd.come("one", "busy") for _ in range(8)]
    assert [bool(one.place) for one in new] == [True] * 5 + [False] * 3
    assert all(one.ended for one in own[:5]) and not any(one.ended for one in others + own[5:])
    others[0].place.gone()
    crowd.goes_on(1)
    assert new[5].waits, "a place that is free is not for an address that has as many as it may"


def test_a_reader_that_paused_goes_last_and_only_where_one_address_holds_half_of_all():
    crowd = _Crowd(100)
    held = [crowd.come("one" if k < 49 else f"{k}", "still 10", age=20) for k in range(100)]
    assert crowd.come("new").waits and not any(one.ended for one in held)
    crowd = _Crowd(100)
    held = [crowd.come("one" if k < 50 else f"{k}", "still 10", age=20) for k in range(99)]
    idle = crowd.come("two", "answered", age=3)
    assert crowd.come("new", "busy").place and idle.ended and not any(one.ended for one in held)
    assert crowd.come("new", "busy").place
    assert [k < 50 for k, one in enumerate(held) if one.ended] == [True]


def test_with_little_memory_free_one_address_has_few_places_until_there_is_more():
    crowd = _Crowd(100)
    held = [crowd.come("one", "busy" if k < 10 else "still 2") for k in range(70)]
    assert not any(one.ended for one in held)
    crowd.short, crowd.now = True, crowd.now + 1
    assert crowd.come("one", "busy").place, "room was made"
    assert not any(one.ended for one in held[:10]), "nothing that goes on"
    assert sum(not one.ended for one in held) + 1 == rg.TIGHT
    here = [crowd.come("one", "busy") for _ in range(20)]
    assert [bool(one.place) for one in here] == [True] * 13 + [False] * 7, "those that stood still went, one for one"
    crowd.short = False
    crowd.goes_on(1)
    assert all(one.place for one in here)


def test_with_little_memory_free_nobody_else_waits():
    crowd = _Crowd(100)
    held = [crowd.come("one", "busy") for _ in range(70)]
    crowd.short, crowd.now = True, crowd.now + 1
    assert crowd.come("one", "busy").waits
    assert all(crowd.come(f"{k}", "busy").place for k in range(20))
    assert all(crowd.come(None, "busy").place for _ in range(10)), "nor one whose address says nothing"
    assert not any(one.ended for one in held)


def test_with_little_memory_free_an_office_keeps_its_open_pages():
    crowd = _Crowd(100)
    pages = [crowd.come("office", "page") for _ in range(200)]
    crowd.short, crowd.now = True, crowd.now + 1
    assert all(crowd.come("office", "busy").place for _ in range(rg.TIGHT))
    assert crowd.come("office", "busy").waits
    assert crowd.come("office at home", "busy").place and not any(p.ended for p in pages)


def test_one_that_went_with_another_is_not_counted_as_room_made():
    crowd = _Crowd(100, fewest=8)
    held = [crowd.come(f"{max(k, 2)}", "answered", age=60 - k) for k in range(12)]        # three of one address
    first, second = held[0].place, held[1].place
    held[0].raw.abort = lambda: crowd.book.leave(second)
    crowd.book._make_room(2)
    assert first not in crowd.book.places and [one.ended for one in held[2:]] == [True] + [False] * 9


def test_with_little_memory_free_there_are_fewer_places_and_what_is_over_goes():
    crowd = _Crowd(200, fewest=50)
    held = [crowd.come(f"{k}", "answered" if k % 2 else "busy", age=9) for k in range(150)]
    crowd.goes_on(5)
    assert not any(one.ended for one in held)
    crowd.short = True
    crowd.goes_on(1.5)                               # though nobody comes
    assert [k % 2 for k, one in enumerate(held) if one.ended] == [1] * 75
    assert crowd.come("new", "busy").waits
    for one in held[:52:2]:
        one.place.gone()
    crowd.goes_on(0.3)
    assert len(crowd.book.places) == 50
    crowd.short = False
    crowd.goes_on(0.3)
    assert all(crowd.come("new", "busy").place for _ in range(100))


def test_how_much_is_free_is_asked_while_there_are_some_and_not_all_day_for_a_few():
    crowd, asked = _Crowd(100), []
    crowd.book.little_free = lambda: asked.append(crowd.now)
    held = [crowd.come(f"{k}", "busy") for k in range(rg.WATCHED_FROM - 1)]
    asked.clear()
    crowd.goes_on(60)
    assert not asked
    held.append(crowd.come("a", "busy"))
    asked.clear()
    crowd.goes_on(60)
    assert 250 < len(asked) <= 301
    held.pop().place.gone()
    crowd.goes_on(1)
    assert not crowd.calls


def test_while_memory_is_short_the_system_holds_little_for_each(monkeypatch):
    crowd, held = _Crowd(100), {}
    monkeypatch.setattr(rg, "_buffers", lambda raw, size: held.update({raw: size}))
    before = [crowd.come(f"{k}", "busy") for k in range(20)]
    assert not held
    crowd.short = True
    crowd.goes_on(0.3)
    after = crowd.come("a", "busy")
    assert held == {one.raw: rg.NARROW for one in before + [after]}
    crowd.short = False
    crowd.goes_on(4)
    assert set(held.values()) == {rg.NARROW}, "for a moment it is not"
    crowd.short = True
    crowd.goes_on(4)
    assert set(held.values()) == {rg.NARROW}
    crowd.short = False
    crowd.goes_on(6)
    assert held == {one.raw: None for one in before + [after]}
    held.clear()
    crowd.come("b", "busy")
    assert not held


def test_the_system_holds_little_for_each_at_once_when_most_places_are_taken(monkeypatch):
    """What many send in one moment stands there before memory is seen to be short. An open page is a quarter of one."""
    crowd, held, new = _Crowd(30), {}, []
    crowd.book.listening = [types.SimpleNamespace(narrow=new.append)]
    monkeypatch.setattr(rg, "_buffers", lambda raw, size: held.update({raw: size}))
    monkeypatch.setattr(crowd, "goes_on", lambda _seconds: None)            # all of them come in one moment
    pages = [crowd.come("office", "page") for _ in range(8)]
    before = [crowd.come(f"{k}", "busy") for k in range(13)]
    assert not held, "half and no more"
    before += [crowd.come(f"{k}", "busy") for k in range(13, 16)]
    assert held == {one.raw: rg.NARROW for one in pages + before} and not crowd.book.tight
    monkeypatch.undo()
    monkeypatch.setattr(rg, "_buffers", lambda raw, size: held.update({raw: size}))
    crowd.goes_on(9)
    assert set(held.values()) == {rg.NARROW} and new == [True], "for as long as there are so many"
    for one in before[:4]:
        one.place.gone()
    crowd.goes_on(6)
    assert {held[one.raw] for one in pages + before[4:]} == {None} and new == [True, False]


def test_new_ones_start_small_while_somebody_waits_or_memory_is_soon_short():
    crowd, said = _Crowd(16, files=8, fewest=8), []
    crowd.book.listening = [types.SimpleNamespace(narrow=said.append)]
    before = [crowd.come(f"{k}", "busy") for k in range(8)]
    assert said == []
    crowd.come("a"), crowd.come("b")
    assert said == [True]
    before[0].place.gone()
    crowd.goes_on(0.3)
    assert said == [True], "one still waits"
    before[1].place.gone()
    crowd.goes_on(0.3)
    assert said == [True, False]
    crowd.short = "soon"
    crowd.goes_on(0.3)
    assert said == [True, False, True]
    crowd.short = False
    crowd.goes_on(6)
    assert said == [True, False] * 2


# ---- what the log says ---------------------------------------------------------------------------------------------

@pytest.fixture
def log(caplog):
    caplog.set_level("WARNING", "uvicorn.error")
    return lambda: [r.getMessage() for r in caplog.records if r.module == "request_guard"]


def test_the_log_says_when_somebody_waits_and_then_what_each_minute_brought(log, monkeypatch):
    monkeypatch.setattr(rg, "LINE_SECONDS", 30.0)
    crowd = _Crowd(6, line=5)
    for kind, age in (("silent", 9), ("still", 60), ("answered", 4), ("busy", 0), ("busy", 0), ("busy", 0)):
        crowd.come(kind, kind, age)
    assert log() == []
    came = [crowd.come(f"{k}", "busy") for k in range(3)]
    assert log() == [], "they get one at once"
    came += [crowd.come(f"{k}", "busy") for k in range(7)]
    assert log() == ["All 6 connections this server has room for are taken. New ones wait for a place."], "two do not"
    crowd.goes_on(10)
    came[0].place.gone()
    crowd.goes_on(50)
    assert log()[1:] == [
        "Connections in the last minute: 10 new connections had to wait for a place, the longest 30.2 s; 4 got one and "
        "0 still wait; 1 that had sent no request was ended for others; 1 that did not go on with their request was "
        "ended for others; 1 that had nothing more to do was ended for others; 2 were turned away because too many "
        "waited; 4 were turned away after 30 s of waiting."]
    crowd.goes_on(300)
    assert len(log()) == 2 and not crowd.calls, "a quiet minute is not told"
    crowd.come("a", "busy")
    crowd.goes_on(60)
    assert len(log()) == 4


def test_the_log_says_whether_it_is_one_address_or_little_memory(log):
    crowd = _Crowd(40)
    for _ in range(31):
        crowd.come("203.0.113.9", "busy")
    crowd.goes_on(0.8)
    assert log() == []
    crowd.goes_on(0.4)
    assert log() == ["203.0.113.9 has 30 connections, as many as one address may have. New ones wait for a place."]
    crowd = _Crowd(60, fewest=30)
    held = [crowd.come(f"{k}", "busy") for k in range(29)] + [crowd.come("a", "busy")]
    crowd.short = True
    crowd.goes_on(1)
    crowd.come("b", "busy")
    crowd.goes_on(1.2)
    assert log()[1:] == ["Little memory is free, and all 30 connections this server has room for then are taken. New "
                         "ones wait for a place."] and not any(one.ended for one in held)


def test_the_log_says_nothing_of_what_nobody_noticed(log):
    """All places are taken by idle ones: a new one has its place in a moment, as often as one comes."""
    crowd = _Crowd(6)
    for k in range(6):
        crowd.come(f"{k}", "answered", 9)
    for k in range(200):
        assert not crowd.come(f"new {k}", "answered").ended
        crowd.goes_on(3)
    assert log() == []
    crowd.goes_on(120)
    assert not crowd.calls


def test_the_log_says_that_a_request_was_ended_for_another_and_counts_one_minute(log):
    crowd = _Crowd(6)
    for k in range(6):
        crowd.come(f"{k}", "answered", 9)
    crowd.come("a", "busy")
    crowd.goes_on(100)
    for one in list(crowd.book.places):
        one.http.kind = "still"
    crowd.come("b", "busy")
    crowd.goes_on(60)
    assert log() == ["Connections in the last minute: 1 new connection had to wait for a place, the longest 0.0 s; "
                     "1 got one and 0 still wait; 1 that did not go on with their request was ended for others."]


def test_the_log_names_the_size_of_a_head_that_was_refused(server, log, monkeypatch):
    monkeypatch.setattr(rg, "SAY_AGAIN_SECONDS", 1.5)
    server.ask(_head(more=_cookie(40 * KiB)))
    server.ask(_head(more=b"a: b\r\n" * (rg.HEAD_LINES + 1)))
    assert gs.wait_for(lambda: len(log()) == 2, 5)
    first, minute = log()
    assert re.fullmatch(r"A request from 127\.0\.0\.1 was refused \(431\): its headers have at least (3[3-9]|40) KiB\. "
                        r"At most 32 KiB and 128 lines are taken\.", first), first
    assert re.fullmatch(r"Connections in the last minute: 2 requests were refused for the size of their headers "
                        r"\(431\), the largest with at least (3[3-9]|40) KiB, the most lines at least 1(29|30)\.",
                        minute), minute


# ---- bodies and readers that stop -----------------------------------------------------------------------------------

def test_a_body_that_stops_stands_still_and_one_that_comes_does_not(server):
    with server.connect() as c:
        c.sendall(_head(b"/a", b"Content-Length: 400000\r\n", b"POST") + b"a" * 300000)
        assert gs.wait_for(lambda: any(getattr(p.http, "_came", 0) == 300000 for p in server.connections.places))
        (place,) = server.connections.places
        for _ in range(8):
            time.sleep(0.2)
            c.sendall(b"a" * 5000)
            assert not place.http.stands_still(time.monotonic(), 1.0)
        assert gs.wait_for(lambda: place.http.stands_still(time.monotonic(), 1.0), 3)
        c.sendall(b"a" * 60000)
        assert _bodies(gs.heard(c, until=b"/a 400000")) == ["/a 400000"]


def test_the_time_in_which_the_server_does_not_read_is_not_the_senders(server):
    with server.connect() as c:
        c.sendall(_head(b"/unread", b"Content-Length: 900000\r\n", b"POST"))
        sender = threading.Thread(target=c.sendall, args=(b"a" * 800000,), daemon=True)
        sender.start()
        assert gs.wait_for(lambda: any(p.http is not None and p.http.flow is not None and p.http.flow.read_paused
                                       for p in server.connections.places))
        (place,) = server.connections.places
        time.sleep(1.5)
        assert not place.http.stands_still(time.monotonic(), 1.0)
        server.app.go.set()
        assert gs.wait_for(lambda: not place.http.flow.read_paused)
        assert not place.http.stands_still(place.http.flow.resumed_at + 0.9, 1.0) and place.http.flow.paused_for > 1.4
        sender.join(10)
        assert gs.wait_for(lambda: place.http.stands_still(time.monotonic(), 1.0), 5)       # now it is the sender


def test_nor_is_a_body_still_that_waits_for_the_servers_word(server):
    with server.connect() as c:
        c.sendall(_head(b"/unread", b"Content-Length: 5\r\nExpect: 100-continue\r\n", b"POST"))
        place = _place(server)
        assert not place.http.stands_still(time.monotonic() + 3600, 1.0)
        server.app.go.set()
        assert b" 100 " in gs.heard(c, until=b"\r\n\r\n")
        assert gs.wait_for(lambda: place.http.stands_still(time.monotonic() + 3600, 1.0))


def test_nor_does_that_time_count_for_how_fast_a_body_comes(server):
    with server.connect() as c:
        c.sendall(_head(b"/a", b"Content-Length: 900000\r\n", b"POST") + b"a" * 5000)
        assert gs.wait_for(lambda: any(p.http is not None and p.http._came == 5000 for p in server.connections.places))
        (place,) = server.connections.places
        later = place.since + rg.SLOW_AFTER_SECONDS + 1         # by then 5,000 bytes are too few,
        place.http._came_at = later - 1
        assert place.http.stands_still(later, rg.STILL_SECONDS)
        place.http.flow.paused_for = 7.0                        # but not where the server read for four seconds of it
        assert not place.http.stands_still(later, rg.STILL_SECONDS)
        place.http._came_at = place.since                       # nor has it stopped
        assert place.http.stands_still(later, rg.STILL_SECONDS)
        place.http.flow.resumed_at = later - 1                  # where the server reads again for a second only
        assert not place.http.stands_still(later, rg.STILL_SECONDS)


FORM = (b"POST", b"/vaults/6f1c9f39-0f5b-4c5c-9d0e-3b8f4b1f2a11/files",
        b"Authorization: Bearer x\r\nContent-Type: multipart/form-data; boundary=b\r\n", 300000)
SHORT = (b"POST", b"/auth/login", b"Content-Type: application/json\r\n", 40000)


@pytest.mark.parametrize("request_", [SHORT, FORM], ids=["a short body", "a form"])
def test_the_time_a_body_has_begins_when_its_request_does(request_, monkeypatch):
    """What waits behind a slow answer is not read on; the body limit's clocks do not run for it meanwhile."""
    from app.core import body_limit, forms_in_memory, live_session

    async def caller(_authorization):
        return live_session.LIVE

    async def largest():
        return 64 * MiB
    monkeypatch.setattr(body_limit, "SHORT_BODY_SECONDS", 1.0)
    monkeypatch.setattr(body_limit, "_SLOW_LOOK_SECONDS", 0.1)
    monkeypatch.setattr(forms_in_memory, "STILL_SECONDS", 1.0)
    method, path, more, size = request_
    head = _head(path, more + b"Content-Length: %d\r\n" % size, method)
    whole = f"{path.decode()} {size}".encode()

    def around(app):
        return body_limit.BodyLimitMiddleware(app, caller=caller, largest_file=largest)
    with gs.Server(rg.server_options(), around=around) as s:
        with s.connect() as c:
            c.sendall(_head(b"/slow") + head)
            sender = threading.Thread(target=c.sendall, args=(b"a" * size,), daemon=True)
            sender.start()
            time.sleep(2.5)
            s.app.go.set()
            assert gs.heard(c, until=whole).endswith(whole)
        with s.connect() as c:                       # the clock does run: the same body, held back by its sender
            c.sendall(head + b"a" * (size // 2))
            assert b" 408 " in gs.heard(c, until=b" 408 ")


def test_an_office_of_two_hundred_behind_one_address_is_not_ended_for_the_silent():
    crowd = _Crowd(700)
    office = [crowd.come("office", kind, age=50) for _ in range(200) for kind in ("busy", "answered")]
    for k in range(3000):
        crowd.come(f"stranger {k % 7}", says=0)
    assert not any(one.ended for one in office)
    assert len(crowd.book.places) <= 700 and crowd.book.waiting <= rg.LINE


def test_behind_a_proxy_the_address_says_nothing():
    crowd = _Crowd(64)
    proxied = [crowd.come(None, age=5) for _ in range(62)]
    alone = [crowd.come("one", age=9), crowd.come("one", age=8)]
    crowd.come(None)
    crowd.come(None)
    # Counted as an address of its own, the proxy would be the one with the most and pay for the other two.
    assert all(one.ended for one in alone) and not any(one.ended for one in proxied)


@pytest.mark.parametrize("host,source", [
    ("203.0.113.9", "203.0.113.9"), ("::ffff:203.0.113.9", "203.0.113.9"), ("2001:db8:1:2:3::9", "2001:db8:1:2::/64"),
    ("10.7.0.3", None), ("172.30.0.1", None), ("not an address", None),
])
def test_what_an_address_is_counted_under(host, source, monkeypatch):
    import ipaddress
    from app.core import net_utils
    trust = net_utils._Trust((ipaddress.ip_network("10.7.0.0/24"),), False, (ipaddress.ip_address("172.30.0.1"),))
    monkeypatch.setattr(net_utils, "_trusted_networks", lambda: trust)
    rg._source.cache_clear()
    try:
        assert rg._source(host) == source
    finally:
        rg._source.cache_clear()


def test_silent_connections_do_not_keep_a_request_out(server):
    silent = [server.bare() for _ in range(150)]
    try:
        said = [server.ask(GET) for _ in range(5)]
        assert [_bodies(x) for x in said] == [["/a 0"]] * 5
        assert len(server.connections.places) <= 64
    finally:
        for c in silent:
            c.close()
    assert gs.wait_for(lambda: not server.connections.places), "places were not given back"


def test_an_ended_connection_leaves_nothing_for_the_garbage_collector(server):
    """What is left in a circle stays until the collector comes by: a crowd of ended ones filled the memory so."""
    def one(data, until):
        with server.connect() as c:
            c.sendall(data)
            if until:
                gs.heard(c, until=until)
    gc.collect()
    gc.disable()
    try:
        for _ in range(5):
            one(_head()[:-2], None)
            one(GET, b"/a 0")
            one(_head(b"/early", b"Content-Length: 65536\r\n", b"POST") + b"a" * 65535, b"/early 0")
            with server.connect() as c:
                _upgrade(c)
            server.bare().close()
            with server.connect() as c:         # which goes with the answer unread
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                c.sendall(GET)
                time.sleep(0.2)
        assert gs.wait_for(lambda: not server.connections.places)
        assert gs.wait_for(lambda: not [x for x in gc.get_objects() if type(x) is rg.RequestGuard], 3)
    finally:
        gc.enable()


def test_a_request_does_not_hold_the_connection_it_came_on(server):
    """One that still runs, and one that is over and that something points at."""
    def of_connections():
        kinds = ("SSLProtocol", "TCPTransport")           # asyncio leaves its own closed sockets in a circle
        return sum(type(x).__name__ in kinds for x in gc.get_objects())
    gc.collect()
    before = of_connections()
    gc.disable()
    try:
        for data in (GET, _head(b"/slow"), GET + _head(b"/slow")):
            with server.connect() as c:
                c.sendall(data)
                assert gs.wait_for(lambda: server.app.sends)
                time.sleep(0.2)
        assert gs.wait_for(lambda: not server.connections.places)
        assert gs.wait_for(lambda: of_connections() <= before, 3)
        assert len(server.app.sends) == 4
    finally:
        gc.enable()
        server.app.go.set()
    assert _bodies(server.ask(GET)) == ["/a 0"]


def test_a_request_being_answered_outlives_a_crowd(server):
    with server.connect() as c:
        c.sendall(_head(b"/slow"))
        assert gs.wait_for(lambda: server.app.seen == ["/slow"])
        for _ in range(3):
            crowd = [server.bare() for _ in range(80)]
            for x in crowd:
                x.close()
        server.app.go.set()
        assert _bodies(gs.heard(c, until=b"/slow 0")) == ["/slow 0"]


def test_many_handshakes_at_once_all_come_through(monkeypatch):
    """A client's first bytes are there as the connection is accepted; none of them may be lost."""
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(512))
    for stock in (False, True):
        with gs.Server(rg.server_options(), tls=True, stock=stock) as s:
            with ThreadPoolExecutor(16) as pool:
                said = list(pool.map(lambda _: _bodies(s.ask(LAST)), range(400)))
            assert said == [["/a 0"]] * 400
            assert gs.wait_for(lambda: not s.connections.places)


def test_a_crowd_that_finds_no_place_waits_and_is_answered(monkeypatch):
    """Eight places and two hundred at once, a body of each among its first words; none is ended or loses a byte."""
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(8, line=512))
    body = _head(b"/a", b"Content-Length: 20000\r\nConnection: close\r\n", b"POST") + b"a" * 20000

    def ask(s):
        """Waits long for the first word: places come free after some three seconds, and a busy computer adds to it."""
        with s.connect(within=30) as c:
            c.sendall(body)
            return _bodies(gs.heard(c, quiet=30, until=b"/a 20000"))
    for how in HOW:
        with gs.Server(rg.server_options(), **how.values[0]) as s:
            held = [s.bare() for _ in range(8)]                 # say nothing, and give way after a while
            assert gs.wait_for(lambda: len(s.connections.places) == 6), "one address has three quarters"
            with ThreadPoolExecutor(200) as pool:
                said = list(pool.map(ask, [s] * 200))
            assert said == [["/a 20000"]] * 200, how.id
            for c in held:
                c.close()
            assert gs.wait_for(lambda: not s.connections.places and not s.connections.waiting), how.id
            assert gs.wait_for(lambda: not s.server.server_state.connections)


@pytest.mark.skipif(not hasattr(socket, "SO_REUSEPORT"), reason="the system's own bounds, on Linux")
def test_the_system_holds_little_of_what_new_ones_send_while_somebody_waits(monkeypatch):
    """1,024 that wait and had sent 64 KiB each took 66 MiB, and as many may stand before the server's door."""
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(1))
    body = _head(b"/a", b"Content-Length: 3000000\r\nConnection: close\r\n", b"POST") + b"a" * 3000000
    for how in HOW[:2]:
        with gs.Server(rg.server_options(), **how.values[0]) as s, s.connect() as busy, ThreadPoolExecutor(3) as pool:
            def size():
                return s.server.servers[0].sockets[0].getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            usual, waits = size(), []
            busy.sendall(_head(b"/slow"))
            assert gs.wait_for(lambda: s.app.seen == ["/slow"])
            for k in range(3):
                waits.append(pool.submit(s.ask, body))
                assert gs.wait_for(lambda: s.connections.waiting == k + 1)
            time.sleep(1)
            assert size() == 2 * rg.NEW_NARROW < usual
            (first, *others), = s.connections.line.values()
            assert 0 < max(rg._unread(door.raw) for door in others) <= 2 * rg.NEW_NARROW < rg._unread(first.raw)
            s.app.go.set()
            assert _statuses(gs.heard(busy, until=b"/slow 0")) == [200]
            busy.close()
            assert [_bodies(one.result(20)) for one in waits] == [["/a 3000000"]] * 3
            assert gs.wait_for(lambda: size() == usual), "for ever after"


@pytest.mark.skipif(not hasattr(socket, "SO_REUSEPORT"), reason="the system's own bounds, on Linux")
def test_an_older_system_gets_the_most_that_may_be_asked_for_after_little(monkeypatch):
    with socket.socket() as a:
        raw = types.SimpleNamespace(get_extra_info=lambda _: a)
        rg._buffers(raw, rg.NARROW)
        narrow = a.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)
        monkeypatch.setattr(rg, "SO_BUF_LOCK", 9999)
        rg._buffers(raw, None)
        assert narrow == 2 * rg.NARROW < a.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)
        # And a listener is left alone there: what new ones start with would stay so.
        listening, usual = rg._Listening(a), a.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        listening.narrow(True)
        assert a.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) == usual


@pytest.mark.skipif(not hasattr(socket, "SO_REUSEPORT"), reason="the system's own bounds, on Linux")
def test_what_new_ones_start_with_is_the_systems_to_change():
    """Not held where it was set: a new one may take more at once as it goes on."""
    with socket.socket() as a:
        try:
            a.setsockopt(socket.SOL_SOCKET, rg.SO_BUF_LOCK, 0)
        except OSError:
            pytest.skip("this system cannot say so")
        listening = rg._Listening(a)
        for narrow in (True, False):
            listening.narrow(narrow)
            assert a.getsockopt(socket.SOL_SOCKET, rg.SO_BUF_LOCK) == 0


def test_one_that_goes_while_it_waits_leaves_nothing(monkeypatch):
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(1))
    for how in HOW:
        with gs.Server(rg.server_options(), **how.values[0]) as s, s.connect() as busy:
            busy.sendall(_head(b"/slow"))
            assert gs.wait_for(lambda: s.app.seen == ["/slow"])
            silent, spoke, stays = s.bare(), s.bare(), s.bare()
            spoke.sendall(b"\x16\x03\x01")
            stays.sendall(b"G")
            assert gs.wait_for(lambda: s.connections.waiting == 3)
            silent.close()
            assert gs.wait_for(lambda: s.connections.waiting == 2), "it was gone, and nobody noticed"
            spoke.close()
            s.app.go.set()
            assert _statuses(gs.heard(busy, until=b"/slow 0")) == [200]
            busy.close()
            assert gs.wait_for(lambda: not s.connections.waiting)
            stays.close()
            assert gs.wait_for(lambda: not s.connections.places)


def test_the_server_stops_while_some_wait(monkeypatch):
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(1))
    for how in HOW:
        s = gs.Server(rg.server_options(), **how.values[0])
        with s:
            held = [s.bare() for _ in range(5)]
            held[2].sendall(b"\x16\x03\x01")
            assert gs.wait_for(lambda: s.connections.waiting == 4)
            t = time.monotonic()
            s.stop()
            assert time.monotonic() - t < 5 and all(gs.closed(c, 1) for c in held), how.id
            for c in held:
                c.close()


def test_the_stop_does_not_wait_for_a_client_that_keeps_its_side_open(server):
    """The answer under way when it began goes out whole. Docker waits ten seconds for all of it."""
    with server.connect() as c:
        c.sendall(_head(b"/slow"))
        assert gs.wait_for(lambda: "/slow" in server.app.seen)
        server.server.should_exit = True
        time.sleep(0.5)
        assert server.thread.is_alive()
        server.app.go.set()
        assert _bodies(gs.heard(c, until=b"/slow 0")) == ["/slow 0"]
        server.thread.join(6)
        assert not server.thread.is_alive()


def test_the_server_stops_with_handshakes_and_silent_ones_open(monkeypatch):
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(64))
    for stock in (False, True):
        s = gs.Server(rg.server_options(), tls=True, stock=stock)
        with s:
            held = [s.bare(), s.bare(), s.connect()]
            assert gs.wait_for(lambda: len(s.connections.places) == 3)
            t = time.monotonic()
            s.stop()
            assert time.monotonic() - t < 5
            for c in held:
                c.close()


def test_asyncios_tls_closed_twice_does_not_keep_the_server_from_its_stop(monkeypatch):
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(64))
    s = gs.Server(rg.server_options(), tls=True, stock=True)
    with s, s.connect() as c:
        c.sendall(_head())
        assert gs.heard(c, until=b"/a 0")
        http = _place(s).http

        def twice():
            http.transport.close()
            http.transport.close()
            http._leave()
        s.loop.call_soon_threadsafe(twice)
        assert gs.wait_for(lambda: not s.connections.places, 5)
        t = time.monotonic()
        s.stop()
        assert time.monotonic() - t < 5


@pytest.mark.parametrize("stopping", [False, True], ids=["running", "stopping"])
def test_an_answer_that_ends_after_its_connection_waits_for_nothing(server, monkeypatch, log, stopping):
    """The first of two requests that came together goes on when the connection has gone, and the body of the second was
    not whole: the time for the rest of it, and for the end, is not begun for a connection that is over."""
    monkeypatch.setattr(rg, "REST_SECONDS", 0.2)
    monkeypatch.setattr(rg, "LEAVE_SECONDS", 0.2)
    c = server.connect()
    c.sendall(_head(b"/slow", b"Transfer-Encoding: chunked\r\n", b"POST") + b"1\r\na\r\n0\r\n\r\n"
              + _head(b"/next", b"Content-Length: 50\r\n", b"POST") + b"abc")
    assert gs.wait_for(lambda: "/slow" in server.app.seen)
    http = _place(server).http
    assert gs.wait_for(lambda: http.pipeline and http.unread()), "the second request did not come with the first"
    if stopping:
        server.loop.call_soon_threadsafe(http.shutdown)
        assert gs.wait_for(lambda: http._stopping)
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()
    assert gs.wait_for(lambda: http.transport is http._line)
    done = server.server.server_state.total_requests
    server.app.go.set()
    assert gs.wait_for(lambda: server.server.server_state.total_requests > done), "it did not go on"
    assert http._head_timer is http._leave_timer is http.timeout_keep_alive_task is None
    time.sleep(1.5)
    assert log() == []


def _a_step(owner, name):
    return pytest.param(owner, name, id=f"{owner.__name__}.{name}")


@pytest.mark.parametrize("how", HOW)
@pytest.mark.parametrize("owner,name", [
    _a_step(rg.RequestGuard, "answered"), _a_step(rg.RequestGuard, "_leave"), _a_step(rg.RequestGuard, "_waits"),
    _a_step(rg.RequestGuard, "_stop_timers"), _a_step(rg.Place, "gone"), _a_step(rg.Place, "end"),
    _a_step(rg.Connections, "leave")])
def test_a_step_of_the_stop_that_goes_wrong_costs_that_connection_alone(monkeypatch, log, how, owner, name):
    """The others are told, an answer under way is waited for, and the application closes in its own time."""
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(64))
    monkeypatch.setattr(rg, "LEAVE_SECONDS", 0.3)
    real, victim, hits = getattr(owner, name), set(), []

    def step(*args, **more):
        if any(id(x) in victim for x in args):
            hits.append(name)
            _wrong()
        return real(*args, **more)
    monkeypatch.setattr(owner, name, step)
    s = gs.Server(rg.server_options(), **how)
    with s, s.connect() as one:
        one.sendall(GET)
        assert gs.heard(one, until=b"/a 0")
        place = _place(s)
        other, slow = s.connect(), s.connect()
        other.sendall(GET)
        assert gs.heard(other, until=b"/a 0")
        slow.sendall(_head(b"/slow"))
        assert gs.wait_for(lambda: "/slow" in s.app.seen)
        victim.update((id(place), id(place.http)))
        closing, ends = [], s.server.lifespan.shutdown

        async def closes():
            closing.append(time.monotonic())
            await ends()
        s.server.lifespan.shutdown = closes
        t = time.monotonic()
        s.server.should_exit = True
        assert gs.closed(other, 3), "the others are not told"
        time.sleep(0.7)
        assert s.thread.is_alive() and not closing, "it does not wait for the answer under way"
        s.app.go.set()
        assert _bodies(gs.heard(slow, until=b"/slow 0")) == ["/slow 0"]
        s.thread.join(8)
        assert not s.thread.is_alive() and closing and time.monotonic() - t < 8
        assert hits or not s.tls and name in ("_waits", "end"), "never reached"     # plain ones are over once closed
        other.close()
        slow.close()
        assert [line for line in log() if "wrong" in line][:1] in ([], [
            "Something went wrong with a connection. It was ended, and the others go on."])


# ---- what goes wrong with one connection ---------------------------------------------------------------------------

def _wrong(*_, **__):
    raise TypeError("something nobody thought of")


@pytest.mark.parametrize("how", HOW)
def test_a_connection_whose_end_goes_wrong_gives_its_place_back(monkeypatch, how):
    monkeypatch.setattr(rg.RequestGuard, "_stop_timers", _wrong)
    with gs.Server(rg.server_options(), **how) as s:
        with s.connect() as one:
            one.sendall(GET)
            assert gs.heard(one, until=b"/a 0")
        assert gs.wait_for(lambda: not s.connections.places and not s.connections.of, 5)


def _a_place_goes_wrong(crowd, held, _waits):
    held.place.http.answered = _wrong


def _a_reader_goes_wrong(crowd, held, _waits):
    held.place.http.stands_still = _wrong


def _an_end_goes_wrong(crowd, held, _waits):
    held.place.http.kind, held.raw.abort = "still", _wrong


def _an_open_page_goes_wrong(crowd, held, _waits):
    held.place.upgraded()
    held.place.http.spoke = _wrong


def _one_that_waits_goes_wrong(crowd, _held, waits):
    waits.raw.is_closing = _wrong


def _what_it_sent_goes_wrong(crowd, _held, waits):
    waits.early = None


def _its_way_in_goes_wrong(crowd, _held, waits):
    waits.go = _wrong


def _its_refusal_goes_wrong(crowd, _held, waits):
    waits.came, waits.turned_away = crowd.now - 1000, _wrong


@pytest.mark.parametrize("wrong", [
    _a_place_goes_wrong, _a_reader_goes_wrong, _an_end_goes_wrong, _an_open_page_goes_wrong,
    _one_that_waits_goes_wrong, _what_it_sent_goes_wrong, _its_way_in_goes_wrong, _its_refusal_goes_wrong])
def test_what_goes_wrong_with_one_connection_costs_that_one_alone(log, wrong):
    crowd = _Crowd(4)
    held = [crowd.come(f"203.0.113.{n}", "busy", 60) for n in range(4)]
    first, second = (crowd.come(f"198.51.100.{n}", "busy") for n in range(2))
    assert first.waits and second.waits and not log()[1:]
    wrong(crowd, held[0], first)
    crowd.goes_on(3)
    held[1].place.gone()
    held[2].place.gone()
    crowd.goes_on(3)
    assert second.place in crowd.book.places and not second.ended and not held[3].ended
    assert (first if held[0].place in crowd.book.places else held[0]).place not in crowd.book.places
    assert crowd.book.waiting == 0
    said = [line for line in log() if "wrong" in line]
    assert said == ["Something went wrong with a connection. It was ended, and the others go on."]
    assert not any(address in line for line in log()[1:] for address in ("203.0.113", "198.51.100"))
    third = [crowd.come(f"192.0.2.{n}", "busy") for n in range(4)]
    held[3].place.gone()
    second.place.gone()
    crowd.goes_on(3)
    assert sum(1 for one in third if one.place) >= 3, "the line goes on"


def test_nor_does_it_when_the_system_is_asked_to_hold_less_for_each(log, monkeypatch):
    crowd = _Crowd(4)
    held = [crowd.come(f"{n}", "busy") for n in range(3)]
    asked = []
    monkeypatch.setattr(rg, "_buffers", lambda raw, _size: _wrong() if raw is held[0].raw else asked.append(raw))
    crowd.short = True
    crowd.goes_on(2)
    assert crowd.come("d", "busy").place
    assert held[0].ended and held[0].place not in crowd.book.places
    assert {held[1].raw, held[2].raw} <= set(asked) and not held[1].ended and len(log()) == 1


def test_nor_does_it_go_unseen_when_the_line_itself_goes_wrong(log, monkeypatch):
    crowd = _Crowd(1)
    held, waits = crowd.come("a", "busy"), crowd.come("b", "busy")
    monkeypatch.setattr(crowd.book, "_look_at_the_line", _wrong)
    crowd.goes_on(3)
    monkeypatch.undo()
    monkeypatch.setattr(rg, "_unread", lambda raw: raw.unread)
    held.place.gone()
    crowd.goes_on(3)
    assert waits.place in crowd.book.places
    assert sum("could not all be looked at" in line for line in log()) == 1


def test_nor_when_nobody_can_say_how_much_memory_is_free(log):
    crowd = _Crowd(2)
    crowd.book.little_free = _wrong
    crowd.come("a", "answered", 60)
    crowd.come("b", "busy")
    assert crowd.come("c", "busy").place and not crowd.book.tight
    assert log() == ["How much memory is free could not be read."]


# ---- between two requests ------------------------------------------------------------------------------------------

def test_an_idle_connection_outlasts_the_one_a_proxy_keeps():
    """A proxy sends the next request on a connection it kept. Where the server closes first, the two may cross, and the
    proxy has nothing to answer but 502. As shipped, Caddy keeps one for 120 seconds, longer than the others."""
    assert rg.server_options()["timeout_keep_alive"] > 120


@pytest.mark.parametrize("how", HOW)
def test_an_idle_connection_is_kept_for_the_time_that_is_stated(monkeypatch, how):
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(64))
    monkeypatch.setattr(rg, "IDLE_SECONDS", 1.5)
    with gs.Server(rg.server_options(), **how) as s, s.connect() as c:
        for _ in range(2):                      # and it is counted from the last answer, not from the first
            c.sendall(GET)
            assert _bodies(gs.heard(c, until=b"/a 0")) == ["/a 0"]
            assert not gs.closed(c, 0.9)
        assert gs.closed(c, 5)


REST = {"known": (b"Content-Length: 9\r\n", b"123456789"),
        "chunks": (b"Transfer-Encoding: chunked\r\n", b"9\r\n123456789\r\n0\r\n\r\n")}


@pytest.mark.parametrize("sent", REST)
@pytest.mark.parametrize("how", HOW)
def test_so_it_is_after_an_answer_that_came_before_the_body(monkeypatch, how, sent):
    """A refusal is often out while the body is still on its way. When the rest of that has come, the connection is an
    idle one like any other: the time for a head begins with the next one's first byte."""
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(64))
    monkeypatch.setattr(rg, "IDLE_SECONDS", 3)
    monkeypatch.setattr(rg, "HEAD_SECONDS", 1.0)
    header, body = REST[sent]
    with gs.Server(rg.server_options(), **how) as s:
        with s.connect() as silent:
            assert gs.closed(silent, 2.5), "one that never had an answer has the time of a head from its start"
        with s.connect() as c, s.connect() as begun:
            for one in (c, begun):
                one.sendall(_head(b"/early", header, b"POST"))
                assert _bodies(gs.heard(one, until=b"/early 0")) == ["/early 0"]
                one.sendall(body)
            assert gs.wait_for(lambda: [p.http._waits_for for p in s.connections.places] == ["next"] * 2), "both bodies"
            begun.sendall(GET[:10])
            t = time.monotonic()
            assert gs.closed(begun, 2.5), "and so has the next head, from its first byte"
            assert not gs.closed(c, max(0.1, 2.0 - (time.monotonic() - t)))
            assert gs.closed(c, 5), "but it is not kept for ever"


# ---- both servers of the app use it --------------------------------------------------------------------------------

def test_a_file_goes_out_in_small_pieces():
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from starlette.responses import FileResponse
    from app.api import api_server  # noqa: F401 -- sets it
    assert FileResponse.chunk_size == 16 * KiB


def test_both_servers_are_started_with_it():
    api = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    options = api[api.index("def uvicorn_options("):]
    assert "**request_guard.server_options()," in options[:options.index("\n    )\n")]
    admin = (ROOT / "app" / "api" / "admin_server.py").read_text(encoding="utf-8")
    assert "**api.uvicorn_options(" in admin
    assert "asyncio.run(_serve(server, run), loop_factory=request_guard.new_asyncio_loop)" in admin


# ---- what it leans on in uvicorn -----------------------------------------------------------------------------------

# Read each of these again, and the guard beside it, before a hash is changed here.
LEANS_ON = {
    "HttpToolsProtocol.data_received": "010a7ae59a5d3b1a",
    "HttpToolsProtocol.handle_websocket_upgrade": "d5da377bfc77e588",
    "HttpToolsProtocol.on_message_begin": "96d377fdc7c2baef",
    "HttpToolsProtocol.on_headers_complete": "2b1bb82f15ff0910",
    "HttpToolsProtocol.on_body": "dba9c32aeba35b6a",
    "HttpToolsProtocol.on_message_complete": "1fbad42dc31fc01f",
    "HttpToolsProtocol.on_response_complete": "64e254f28e389e76",
    "HttpToolsProtocol.connection_made": "6efb565ff3d36b91",
    "HttpToolsProtocol.connection_lost": "c91a4c9bf2e29c55",
    "HttpToolsProtocol.shutdown": "d7351fa33f00d430",
    "HttpToolsProtocol.timeout_keep_alive_handler": "8b53bf5f2e202970",
    "HttpToolsProtocol._unset_keepalive_if_required": "00a6a4e47214e68e",
    "RequestResponseCycle.receive": "8124ae006be71184",
    "FlowControl": "126debcdaa894c83",
}


def _hash(name):
    from uvicorn.protocols.http import flow_control, httptools_impl
    first, _, rest = name.partition(".")
    what = getattr(httptools_impl, first, None) or getattr(flow_control, first)
    what = getattr(what, rest) if rest else what
    return hashlib.sha256(inspect.getsource(what).encode()).hexdigest()[:16]


def test_uvicorn_is_the_one_the_guard_was_written_for():
    changed = {name: _hash(name) for name, was in LEANS_ON.items() if _hash(name) != was}
    assert not changed, ("uvicorn changed what app/core/request_guard.py leans on. Read these again beside the guard, "
                         f"then put the new hashes here: {changed}")
