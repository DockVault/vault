"""What one WebSocket may make the server keep or do (app/core/websocket_guard.py: GuardedSocket).

A real uvicorn with the vault's settings for WebSockets, on both event loops it is served on, with and without TLS,
spoken to in bytes. The last test holds what the class leans on in uvicorn: a new uvicorn that changes any of it fails
there, by name.
"""
import base64
import hashlib
import inspect
import time

import pytest

import _guarded_server as gs
from app.core import websocket_guard as wg

pytestmark = pytest.mark.unit

KiB = 1024
HOW = [pytest.param(dict(tls=t, stock=s), id=f"{'tls' if t else 'plain'}-{'asyncio' if s else 'uvloop'}")
       for t in (False, True) for s in (False, True)]
TEXT, BINARY, PING, CLOSE = 1, 2, 9, 8


@pytest.fixture(params=HOW)
def server(request, monkeypatch):
    made = []
    inner = wg.GuardedSocket.__init__

    def init(self, *args, **kwargs):
        inner(self, *args, **kwargs)
        made.append(self)
    monkeypatch.setattr(wg.GuardedSocket, "__init__", init)
    with gs.Server(wg.server_options(), **request.param) as s:
        s.sockets = made
        yield s


def frame(kind, data=b"", last=True):
    assert len(data) < 126
    return bytes([kind | (0x80 if last else 0), 0x80 | len(data)]) + b"\0\0\0\0" + data


def opened(server):
    c = server.connect()
    c.sendall(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + base64.b64encode(b"k" * 16) + b"\r\n\r\n")
    assert b" 101 " in gs.heard(c, until=b"\r\n\r\n")
    return c


def said(k):
    """The application's answer to the k-th message."""
    text = str(k).encode()
    return bytes([0x81, len(text)]) + text


def test_messages_are_read_and_answered_one_after_the_other(server):
    with opened(server) as c:
        for k in range(1, 6):
            c.sendall(frame(TEXT, b"hello"))
            assert gs.heard(c, until=said(k)) == said(k)
        for byte in frame(TEXT, b"by") + frame(PING, b"p"):
            c.sendall(bytes([byte]))
        assert gs.heard(c, until=b"p") in (said(6) + b"\x8a\x01p", b"\x8a\x01p" + said(6), b"\x8a\x01p")
    assert gs.wait_for(lambda: server.app.ended == ["socket"])


def test_thousands_of_messages_at_once_wait_unread_and_are_all_answered(server):
    many, most = 5000, 0
    with opened(server) as c:
        c.sendall(frame(TEXT, b"wait") + frame(TEXT) * many)
        assert gs.wait_for(lambda: server.app.seen == ["wait"])
        (socket,) = server.sockets
        for _ in range(20):
            most = max(most, socket.queue.qsize())
            time.sleep(0.02)
        assert most <= wg.WS_PIECE // len(frame(TEXT)) + 1
        server.app.go.set()
        heard = gs.heard(c, until=said(many + 1), quiet=20)
        assert heard == b"".join(said(k) for k in range(1, many + 2))


def test_pings_whose_answers_nobody_reads_are_read_no_further(server):
    ping = frame(PING, b"a" * 125)
    with opened(server) as c:
        c.settimeout(1.5)
        sent = 0
        try:
            while sent < 200 * 1024 * KiB:
                sent += c.send(ping * 100)
        except OSError:
            pass
        assert sent < 100 * 1024 * KiB, "the server read on"
        (socket,) = server.sockets
        assert socket.transport.get_write_buffer_size() < 3 * wg.WS_WRITE_BUFFER
        assert len(socket._rest) < 1024 * KiB
        # Somebody who reads again gets every answer: the connection was not ended for it.
        if not server.tls:                   # with TLS the piece that was cut off cannot be sent again
            whole = sent // len(ping)
            got = gs.heard(c, quiet=3)
            assert got.count(b"\x8a\x7d") == whole


def test_pings_are_answered_while_nothing_else_is_said(server):
    """A proxy's, or a client's of its own, every so often."""
    with opened(server) as c:
        for k in range(8):
            c.sendall(frame(PING, b"%d" % k))
            assert gs.heard(c, until=b"%d" % k) == b"\x8a\x01%d" % k
            time.sleep(0.1)
        c.sendall(frame(TEXT, b"hello"))
        assert gs.heard(c, until=said(1)) == said(1)


def test_a_message_has_so_many_pieces_at_most(server):
    with opened(server) as c:
        most = [frame(TEXT, b"a", False)] + [frame(0, b"a", False)] * (wg.WS_FRAGMENTS - 2) + [frame(0, b"a")]
        c.sendall(b"".join(most))
        assert gs.heard(c, until=said(1)) == said(1)
        assert server.app.seen == ["a" * wg.WS_FRAGMENTS]
        c.sendall(frame(TEXT, b"", False) + frame(0, b"", False) * 100)
        got = gs.heard(c)
        assert got[:1] == b"\x88" and int.from_bytes(got[2:4], "big") == wg.CLOSE_TOO_BIG
    assert gs.wait_for(lambda: server.app.ended == ["socket"])


def test_a_close_is_heard_behind_what_was_not_read(server):
    """The application closes while messages wait: they are passed over, and the client's own close ends it at once."""
    with opened(server) as c:
        c.sendall(frame(TEXT, b"bye") + frame(TEXT, b"x" * 100) * 200 + frame(CLOSE, b"\x03\xe8"))
        t = time.monotonic()
        assert gs.heard(c, until=b"\x88") and gs.closed(c, 8)
        assert time.monotonic() - t < 5
        assert server.app.seen == ["bye"]


def test_a_long_read_does_not_keep_the_others_waiting(server):
    """No turn of the event loop reads more than so much of one socket."""
    turns = []
    inner = wg.GuardedSocket._go_on

    def counted(self):
        at = len(self._rest) - self._at
        inner(self)
        turns.append(at - (len(self._rest) - self._at))
    wg.GuardedSocket._go_on = counted
    try:
        with opened(server) as c:
            c.sendall(frame(0xA) * 30000)
            c.sendall(frame(PING, b"end"))
            assert gs.heard(c, until=b"end", quiet=20).endswith(b"end")
        assert max(turns) <= wg.WS_A_TURN + wg.WS_PIECE
    finally:
        wg.GuardedSocket._go_on = inner


# Read each of these again, and the class beside it, before a hash is changed here.
LEANS_ON = {
    "connection_made": "f533ec93747c2cbf",
    "connection_lost": "d0f4179c028b3303",
    "data_received": "d6884fcae2995115",
    "handle_events": "b2c9351a5d13493f",
    "handle_cont": "d96fe1479da61beb",
    "handle_text": "6ae523180cf04a01",
    "handle_ping": "41bcf345d372c55c",
    "handle_parser_exception": "ff5cf13c764fb332",
    "send_receive_event_to_app": "a2b10de91477dc1d",
    "pause_writing": "4830f7e0d81f877d",
    "resume_writing": "ef79384e5fff077c",
    "receive": "1dc0e715390021a1",
    "send": "3b8afeb81b9b9ae8",
}


def test_uvicorn_is_the_one_the_class_was_written_for():
    from uvicorn.protocols.websockets.auto import AutoWebSocketsProtocol
    from uvicorn.protocols.websockets.websockets_sansio_impl import WebSocketsSansIOProtocol
    assert AutoWebSocketsProtocol is WebSocketsSansIOProtocol, "uvicorn chooses another class of its own now"
    now = {name: hashlib.sha256(inspect.getsource(getattr(WebSocketsSansIOProtocol, name)).encode()).hexdigest()[:16]
           for name in LEANS_ON}
    changed = {name: is_ for name, is_ in now.items() if is_ != LEANS_ON[name]}
    assert not changed, ("uvicorn changed what GuardedSocket (app/core/websocket_guard.py) leans on. Read these again "
                         f"beside it, then put the new hashes here: {changed}")
