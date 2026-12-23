"""What a connection may cost before the application sees a request on it (app/core/request_guard.py).

Most of these run a real uvicorn with the vault's settings for it, on both event loops it is served on (the web
server's and the administration's own), with and without TLS, and speak to it in bytes. The last ones hold what the
guard leans on in uvicorn: a new uvicorn that changes any of it fails there, by name.
"""
import asyncio
import base64
import gc
import hashlib
import inspect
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

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
KiB = 1024
GET = b"GET /a HTTP/1.1\r\nHost: localhost\r\n\r\n"
LAST = b"GET /a HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
HOW = [pytest.param(dict(tls=t, stock=s), id=f"{'tls' if t else 'plain'}-{'asyncio' if s else 'uvloop'}")
       for t in (False, True) for s in (False, True)]


@pytest.fixture(params=HOW)
def server(request, monkeypatch):
    monkeypatch.setattr(rg, "_connections_here", lambda _most: rg.Connections(64))
    with gs.Server(rg.server_options(), **request.param) as s:
        yield s


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(rg, "HEAD_SECONDS", 1.0)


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
        assert gs.closed(c, 5)
        assert 0.5 < time.monotonic() - t < 3
    assert gs.wait_for(lambda: not server.connections.places)


def test_a_head_that_drips_has_no_more(quick, server):
    with server.connect() as c:
        t = time.monotonic()
        with pytest.raises(OSError):
            for byte in GET[:-2] * 10:
                c.sendall(bytes([byte]))
                time.sleep(0.05)
        assert time.monotonic() - t < 3


def test_a_handshake_has_the_same_time(quick, monkeypatch):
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
        [place] = server.connections.places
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


def test_the_administrations_own_process_has_few_places(monkeypatch):
    from app.core import hash_slots
    monkeypatch.setattr(hash_slots, "turns", lambda: types.SimpleNamespace(limit=2048 * MiB))
    monkeypatch.setattr(rg, "_files", lambda: 16128)

    with_door = rg._with_door

    async def opened(at_most):
        loop = with_door(asyncio.get_running_loop(), at_most)
        server = await loop.create_server(asyncio.Protocol, "127.0.0.1", 0)
        server.close()
        return loop.connections.most
    monkeypatch.setattr(rg, "_with_door", lambda loop, at_most: (loop.close(), at_most)[1])
    web, administration = (run_coroutine(opened(make())) for make in (rg.new_loop, rg.new_asyncio_loop))
    assert web > 1000 and administration == rg.LEAST


def test_what_a_crowd_takes_leaves_a_password_check_its_memory(monkeypatch):
    """What came at once is not given back at once, and a vault takes more after a while than right after its start."""
    from app.core import hash_slots, memory_limit
    for limit, most in ((448, 64), (512, 137), (600, 278)):
        monkeypatch.setattr(hash_slots, "turns", lambda: types.SimpleNamespace(limit=limit * MiB))
        monkeypatch.setenv(hash_slots.COMBINED_SFTP_ENV, "on")
        monkeypatch.setattr(rg, "_files", lambda: 16128)
        assert rg._connections_here(rg.MOST).most == most
    for free, little in ((100 * MiB, False), (95 * MiB, True), (None, False)):
        monkeypatch.setattr(memory_limit, "free_now", lambda: free)
        assert rg._connections_here(rg.MOST).little_free() is little


def test_open_pages_have_a_file_each():
    crowd = _Crowd(100, files=150)
    pages = [crowd.come("office", "page")[0] for _ in range(150)]
    assert crowd.come("office", "busy")[1] is None and not any(r.ended for r in pages)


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
    ended = False

    def abort(self):
        self.ended = True


class _Http:
    def __init__(self, kind):
        self.kind = kind

    def answered(self):
        return self.kind in ("answered", "unread")

    def unread(self):
        return self.kind == "unread"

    def stands_still(self, _now, within):
        word, _, most = self.kind.partition(" ")
        return word == "still" and (not most or within <= int(most))

    def spoke(self):
        return self.kind == "page"


class _Crowd:
    def __init__(self, most, files=None):
        self.now, self.short = 1000.0, False
        self.book = rg.Connections(most, files, lambda: self.short, clock=lambda: self.now)

    def come(self, source, kind="silent", age=0.0):
        raw = _Raw()
        place = self.book.come(raw, source)
        if place is not None:
            place.http = _Http(kind)
            place.since = self.now - age
            if kind != "silent":
                place.asked()
            if kind in ("page", "opened"):
                place.upgraded()
        return raw, place


def test_the_silent_go_first_then_those_that_stand_still_then_the_newest_then_the_answered():
    crowd = _Crowd(6)
    kinds = [("answered", 4), ("silent", 0), ("still", 60), ("silent", 9), ("busy", 900), ("unread", 50)]
    held = {k: crowd.come(f"{k}", *k)[0] for k in kinds}
    gone = []
    for _ in range(5):
        crowd.come("b", "busy")
        gone += [k for k, raw in held.items() if raw.ended and k not in gone]
    assert gone == [("silent", 9), ("still", 60), ("unread", 50), ("silent", 0), ("answered", 4)]
    raw, place = crowd.come("c", "busy")
    assert place is None and not held[("busy", 900)].ended, "one being answered was ended for a newcomer"


def test_the_address_with_the_most_silent_ones_pays_first():
    crowd = _Crowd(128)
    mine = [crowd.come("office", age=100)[0] for _ in range(3)]
    many = [crowd.come("stranger", age=5)[0] for _ in range(61)]
    crowd.come("new")
    assert sum(r.ended for r in many) == 8 and not any(r.ended for r in mine)


def test_for_one_place_nobody_goes_who_would_have_been_later():
    crowd = _Crowd(128)
    silent = [crowd.come(f"{k}", age=100)[0] for k in range(3)]
    kept = [crowd.come(f"{k}", "answered")[0] for k in range(125)]
    crowd.come("new", "busy")
    assert all(r.ended for r in silent) and not any(r.ended for r in kept)


def test_four_open_pages_have_one_place():
    crowd = _Crowd(100)
    pages = [crowd.come(f"office {k % 2}", "page")[0] for k in range(399)]
    assert crowd.come("a", "busy")[1], "the last place"
    assert crowd.come("b", "busy")[1] is None and not any(r.ended for r in pages)


def test_a_socket_on_which_nothing_was_said_is_a_silent_one():
    crowd = _Crowd(100)
    for k in range(1000):
        raw, place = crowd.come(f"{k}", "opened")
        assert place, "sockets that say nothing kept a newcomer out"
    pages = [crowd.come(f"{k}", "page")[0] for k in range(300)]
    assert not any(r.ended for r in pages)


def test_one_address_leaves_a_quarter_to_the_others():
    crowd = _Crowd(100)
    came = [crowd.come("one", "busy")[1] for _ in range(500)]
    assert sum(map(bool, came)) == 75
    assert all(crowd.come(f"{k}", "busy")[1] for k in range(25)), "others found no place"
    crowd = _Crowd(100)
    came = [crowd.come("one", "answered")[1] for _ in range(500)]
    assert all(came), "what it had done with goes for its next one"
    crowd = _Crowd(100)
    assert all(crowd.come(None, "busy")[1] for _ in range(100)), "a proxy is no one address"
    crowd = _Crowd(100)
    pages = [crowd.come("office", "page")[1] for _ in range(299)]
    assert all(pages) and crowd.come("office", "busy")[1]


def test_a_reader_that_stands_still_has_less_time_where_one_address_holds_half_of_all():
    crowd = _Crowd(100)
    held = [crowd.come("one" if k < 49 else f"{k}", "still 10")[0] for k in range(100)]
    assert crowd.come("new")[1] is None and not any(r.ended for r in held)
    crowd = _Crowd(100)
    held = [crowd.come("one" if k < 50 else f"{k}", "still 10")[0] for k in range(100)]
    assert crowd.come("new")[1] is not None
    assert all(k < 50 for k, r in enumerate(held) if r.ended) and any(r.ended for r in held)


def test_with_little_memory_free_one_address_has_few_places_until_there_is_more():
    crowd = _Crowd(100)
    held = [crowd.come("one", "busy" if k < 10 else "still 2")[0] for k in range(70)]
    assert not any(r.ended for r in held)
    crowd.short, crowd.now = True, crowd.now + 1
    assert crowd.come("one", "busy")[1], "room was made"
    assert not any(r.ended for r in held[:10]), "nothing that goes on"
    assert sum(not r.ended for r in held) + 1 == rg.TIGHT
    here = [crowd.come("one", "busy")[1] for _ in range(20)]
    assert [bool(p) for p in here] == [True] * 13 + [False] * 7, "the ones that stood still went, one for one"
    crowd.short, crowd.now = False, crowd.now + 1
    assert crowd.come("one", "busy")[1]


def test_with_little_memory_free_nobody_else_is_turned_away():
    crowd = _Crowd(100)
    held = [crowd.come("one", "busy")[0] for _ in range(70)]
    crowd.short, crowd.now = True, crowd.now + 1
    assert crowd.come("one", "busy")[1] is None
    assert all(crowd.come(f"{k}", "busy")[1] for k in range(20))
    assert all(crowd.come(None, "busy")[1] for _ in range(10)), "nor one whose address says nothing"
    assert not any(r.ended for r in held)


def test_with_little_memory_free_an_office_keeps_its_open_pages():
    crowd = _Crowd(100)
    pages = [crowd.come("office", "page")[0] for _ in range(200)]
    crowd.short, crowd.now = True, crowd.now + 1
    assert all(crowd.come("office", "busy")[1] for _ in range(rg.TIGHT))
    assert crowd.come("office", "busy")[1] is None
    assert crowd.come("office at home", "busy")[1] and not any(r.ended for r in pages)


def test_with_few_connections_nobody_asks_what_is_free():
    crowd = _Crowd(100)
    crowd.book.little_free = lambda: pytest.fail("asked")
    for k in range(rg.TIGHT):
        assert crowd.come(f"{k}", "busy")[1]


def test_the_silent_ones_have_half_the_places_at_most():
    crowd = _Crowd(128)
    for k in range(1000):
        crowd.come(f"{k}")
        assert len(crowd.book.silent) == len(crowd.book.places) <= 64
    assert all(crowd.come("a", "busy")[1] for _ in range(64)), "a request found no place"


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
    office = [crowd.come("office", kind, age=50)[0] for _ in range(200) for kind in ("busy", "answered")]
    for _ in range(3000):
        crowd.now += 0.01
        crowd.come(f"stranger {_ % 7}")
    assert not any(r.ended for r in office)
    assert len(crowd.book.places) <= 700


def test_behind_a_proxy_the_address_says_nothing():
    crowd = _Crowd(128)
    proxied = [crowd.come(None, age=5)[0] for _ in range(62)]
    alone = [crowd.come("one", age=9)[0], crowd.come("one", age=8)[0]]
    crowd.come(None)
    # Counted as an address of its own, the proxy would be the one with the most and pay for the other two.
    assert all(r.ended for r in alone) and sum(r.ended for r in proxied) == 6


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
