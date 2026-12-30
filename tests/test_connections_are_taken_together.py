"""New connections are taken several at a time, however long a round of the event loop takes (app/core/request_guard.py
LISTENERS). uvloop takes one from a listening socket each time it comes round."""
import asyncio
import errno
import os
import socket
import struct
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from _guarded_server import Server, heard
from _own_names import own_names
from app.core import request_guard as rg

pytestmark = pytest.mark.unit
uvloop = pytest.importorskip("uvloop")
ASK = b"GET /a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"


def _open(server, many):
    """``many`` connections, opened while the loop is held."""
    held, go = threading.Event(), threading.Event()
    server.loop.call_soon_threadsafe(lambda: (held.set(), go.wait(20)))
    assert held.wait(20)
    try:
        return [server.bare() for _ in range(many)]
    finally:
        server.loop.call_soon_threadsafe(_rounds, server)
        go.set()


def _rounds(server):
    """Count how often the loop comes round, a little slowly, until it has nothing new."""
    server.rounds = getattr(server, "rounds", 0) + 1
    time.sleep(0.005)
    if server.rounds < 400:
        server.loop.call_soon(_rounds, server)


@pytest.fixture
def came(monkeypatch):
    """At which ``rounds`` of ``server`` each connection was taken."""
    seen, come = SimpleNamespace(server=None, rounds=[]), rg.Connections.come

    def comes(self, door):
        seen.rounds.append(getattr(seen.server, "rounds", 0))
        return come(self, door)
    monkeypatch.setattr(rg.Connections, "come", comes)
    return seen


@pytest.mark.parametrize("tls", (False, True), ids=("plain", "tls"))
@pytest.mark.parametrize("stock", (False, True), ids=("the web server", "the administration's own process"))
def test_many_are_taken_each_time_the_loop_comes_round(came, tls, stock):
    """(one a round: a sign-in stands behind each connection that came before it, a round for each)"""
    with Server(rg.server_options(), tls=tls, stock=stock) as server:
        came.server = server
        opened = _open(server, 40)
        end = time.monotonic() + 20
        while len(came.rounds) < 40 and time.monotonic() < end:
            time.sleep(0.01)
        for one in opened:
            one.close()
    assert len(came.rounds) == 40 and came.rounds[-1] - came.rounds[0] <= 40 // rg.LISTENERS + 2


def test_each_address_it_listens_on_is_listened_on_as_often():
    """(only the first one's connections are taken together: a vault that listens on IPv6 too waits there as before)"""
    async def go():
        try:
            server = await asyncio.get_running_loop().create_server(asyncio.Protocol, host=["127.0.0.1", "::1"], port=0)
        except OSError:
            pytest.skip("no IPv6 here")
        try:
            return [one.getsockname()[:2] for one in server.sockets], \
                [one.getsockname()[:2] for each in (server._first, *server._others) for one in each.sockets]
        finally:
            server.close()
    with Server(rg.server_options()) as running:                    # its loop is the one the vault runs on
        addresses, all_of_them = asyncio.run_coroutine_threadsafe(go(), running.loop).result(20)
    assert len(addresses) == 2 and sorted(all_of_them) == sorted(addresses * rg.LISTENERS)


@pytest.mark.parametrize("tls", (False, True), ids=("plain", "tls"))
def test_after_a_stop_nobody_listens_and_what_goes_on_is_answered(tls):
    """(one listener left open: the port is taken when the vault starts again, and who connects waits for nobody)"""
    server = Server(rg.server_options(), tls=tls)
    with server:
        port = server.port
        slow = server.connect()
        slow.sendall(ASK.replace(b"/a", b"/slow"))
        end = time.monotonic() + 10
        while "/slow" not in server.app.seen and time.monotonic() < end:
            time.sleep(0.01)
        server.server.should_exit = True
        while time.monotonic() < end:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=5).close()
                time.sleep(0.01)
            except OSError as exc:
                refused = exc.errno
                if refused != errno.ECONNRESET:     # that one had been taken in at the moment the listeners closed
                    break
        assert refused == errno.ECONNREFUSED and server.thread.is_alive()
        with socket.socket() as again:
            again.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            again.bind(("127.0.0.1", port))
            again.listen(1)
        server.app.go.set()
        assert b"/slow 0" in heard(slow)
        slow.close()


@pytest.mark.parametrize("made", (0, 3))
def test_a_listener_that_cannot_be_opened_is_said_and_the_server_listens_once(monkeypatch, capfd, made):
    """(a server that does not start, or says nothing; one that keeps those that were opened: where files run out, they
    have taken the last ones, and every connection is reset)"""
    monkeypatch.setattr(rg, "LISTENERS", 8)
    dup, calls = os.dup, []

    def fails(fd):
        calls.append(fd)
        if len(calls) > made:
            raise OSError(errno.EMFILE, "Too many open files")
        return dup(fd)

    class Os:
        def __getattr__(self, name):
            return fails if name == "dup" else getattr(os, name)
    monkeypatch.setattr(rg, "os", Os())
    server = Server(rg.server_options())
    with server:
        monkeypatch.undo()
        assert b"/a 0" in server.ask(ASK) and len(_listening(server)) == 1
    said = [line for line in capfd.readouterr().out.splitlines() if "New connections" in line]
    assert said == ["New connections are taken more slowly while the server has much to do: it could not listen 8 times "
                    "(OSError)"]


def _listening(server):
    """The queue of each socket this process listens with on the server's port (TCP_INFO of a listening socket)."""
    port, found = server.server.servers[0].sockets[0].getsockname()[1], []
    for name in os.listdir("/proc/self/fd"):
        try:
            one = socket.socket(fileno=os.dup(int(name)))
        except OSError:
            continue
        with one:
            try:
                if one.getsockname()[1] == port and one.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
                    found.append(struct.unpack_from("I", one.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104), 28)[0])
            except (OSError, IndexError):
                pass
    return found


def test_the_queue_of_the_port_is_as_long_as_before():
    """A socket's queue is the one asked for last. (the second listener with asyncio's own 100: when many come at once,
    the system turns the others away)"""
    with Server(rg.server_options()) as server:
        most = int(Path("/proc/sys/net/core/somaxconn").read_text())
        assert _listening(server) == [min(2048, most)] * rg.LISTENERS


def test_a_listener_that_the_loop_refuses_leaves_no_file_open(monkeypatch):
    """(the copy of the socket left behind)"""
    made = []

    class Copy(socket.socket):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            made.append(self)

    async def go():
        loop = asyncio.get_running_loop()
        create_server = loop.create_server

        async def refuses(*args, sock=None, **kwargs):
            if sock is not None:
                raise OSError(errno.EADDRNOTAVAIL, "no")
            return await create_server(*args, **kwargs)
        monkeypatch.setattr(loop, "create_server", refuses, raising=False)
        for module in (asyncio.base_events, rg):
            own_names(monkeypatch, module, "socket", socket=Copy)
        try:
            server = await rg._with_door(loop, 8, 2).create_server(asyncio.Protocol, "127.0.0.1", 0)
        finally:
            monkeypatch.undo()
        server.close()
        await server.wait_closed()
    run_coroutine(go())
    assert len(made) == 2 and {one.fileno() for one in made} == {-1}          # the server's own, and the copy of it


def test_the_administrations_own_process_listens_once():
    with Server({**rg.server_options(), "loop": f"{rg.__name__}:new_asyncio_loop"}) as server:
        assert len(_listening(server)) == 1


def test_there_are_as_many_places_as_before():
    """(each listener with places of its own: twice as many connections as the memory is for)"""
    with Server(rg.server_options()) as server:
        listeners = [server.server.servers[0]._first, *server.server.servers[0]._others]
        assert len(listeners) == rg.LISTENERS == 2
        opened = [server.connect() for _ in range(24)]
        for one in opened:
            one.sendall(ASK.replace(b"Connection: close\r\n", b""))
            assert b"/a 0" in heard(one, until=b"/a 0")
        assert len(server.connections.places) == 24
        for one in opened:
            one.close()
