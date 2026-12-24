"""What an SSH connection may make this server keep before it has signed in (app/sftp/packet_guard.py).

The real connection handler, or its transport, over a real loopback connection, with paramiko's own client or bytes at
the other end.
"""
import socket
import struct
import threading
import time

import paramiko
import pytest
from paramiko.common import cMSG_IGNORE

from app.sftp import packet_guard as pg
from app.sftp import sftp_server as mod
from test_sftp_probe_log import connect, host_key  # noqa: F401 -- fixtures

pytestmark = pytest.mark.unit

KiB = 1024
HELLO = b"SSH-2.0-Test\r\n"


def _send_until_closed(sock, data, most=64 * 1024 * KiB):
    """``data``, again and again, until the server ends the connection."""
    sock.settimeout(10)
    try:
        for _ in range(most // len(data)):
            sock.sendall(data)
    except OSError:
        pass


class _Counted:
    """The server's end of a connection; ``read`` gets the size of all that is read from it."""

    def __init__(self, sock, read):
        self._sock, self._read = sock, read

    def recv(self, n):
        data = self._sock.recv(n)
        self._read.append(len(data))
        return data

    def __getattr__(self, name):
        return getattr(self._sock, name)


@pytest.mark.parametrize("start, most", [
    (HELLO + struct.pack(">I", 0x7ffffff4) + b"\0" * 4, KiB),
    (HELLO + struct.pack(">I", pg.PACKET_BEFORE + 12) + b"\0" * 4, KiB),
    (b"", pg.LINE + 128), (b"no such line\r\n" * 10 + b"SSH-2.0-", pg.LINE + 128),     # paramiko reads 128 at a time
], ids=["the longest packet", "a little too long", "a line", "a line after others"])
def test_what_has_no_end_is_not_read_on(connect, monkeypatch, start, most):  # noqa: F811
    """Counted where the server reads: how much the other end could send says little, since the systems hold megabytes
    of it for a connection that nobody reads (Windows did 64 MB)."""
    read, begin = [], pg.PacketGuard.__init__
    monkeypatch.setattr(pg.PacketGuard, "__init__", lambda guard, sock: begin(guard, _Counted(sock, read)))

    def client(sock):
        sock.sendall(start)
        _send_until_closed(sock, b"a" * 64 * KiB)
    connect(client)
    assert 0 < sum(read) <= most


@pytest.mark.parametrize("others", [b"", b"hello\r\n" * 5], ids=["the first", "after others"])
def test_a_line_is_not_kept_beyond_its_length(others):
    ours, theirs = socket.socketpair()
    with ours, theirs:
        ours.settimeout(0.1)                        # as the transport does
        guard = pg.PacketGuard(ours)
        theirs.sendall(others + b"a" * (pg.LINE + 1024))
        for _ in others.splitlines():
            assert guard.readline(5) == "hello"
        with pytest.raises(paramiko.SSHException, match="first line"):
            guard.readline(5)


def test_the_first_line_has_one_time_for_all_of_it(connect):  # noqa: F811
    """A byte now and then began it anew each time, and so did each line that is no greeting."""
    took = []

    def client(sock):
        sock.settimeout(10)
        t = time.monotonic()
        try:
            while time.monotonic() - t < 12:
                sock.sendall(b"a" if len(took) % 7 else b"\r\n")
                took.append(1)
                time.sleep(0.1)
        except OSError:
            pass
        took[:] = [time.monotonic() - t]
    connect(client)                                # the time is 2 s there
    assert 1.5 < took[0] < 6


class _Anyone(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED


@pytest.fixture
def pair(host_key):  # noqa: F811
    """The server's transport and a client's, their keys agreed."""
    ours, theirs = socket.socketpair()
    server = mod._Transport(ours, peer=("203.0.113.9", 4242))
    server.add_server_key(host_key)
    server.start_server(event=threading.Event(), server=_Anyone())
    client = paramiko.Transport(theirs)
    client.start_client(timeout=20)
    yield server, client
    client.close()
    server.close()


def _ignored(size):
    message = paramiko.Message()
    message.add_byte(cMSG_IGNORE)
    message.add_string(b"a" * size)
    return message


def _too_long(client, size):
    """The server may end the connection while the packet is still on its way."""
    try:
        client._send_user_message(_ignored(size))
    except (EOFError, OSError):
        pass


def _ends(transport, within=10):
    end = time.monotonic() + within
    while transport.is_active() and time.monotonic() < end:
        time.sleep(0.02)
    return not transport.is_active()


def test_a_packet_may_be_long_only_after_the_sign_in(pair):
    server, client = pair
    client._send_user_message(_ignored(50 * KiB))
    client.auth_password("somebody", "x")
    client._send_user_message(_ignored(200 * KiB))
    client._send_user_message(_ignored(256 * KiB))
    assert client.open_session(timeout=10) and server.is_authenticated()
    _too_long(client, 300 * KiB)
    assert _ends(server)


def test_before_the_sign_in_a_long_packet_ends_the_connection(pair):
    server, client = pair
    _too_long(client, 70 * KiB)
    assert _ends(server)


def test_a_signed_in_client_sends_what_it_likes_through_its_channel(pair):
    """In pieces of 256 KiB, as rclone and FileZilla write: the library cuts them as the server asked."""
    server, client = pair
    client.auth_password("somebody", "x")
    channel = client.open_session(timeout=10)
    there = server.accept(10)
    data, got = b"0123456789abcdef" * 16 * KiB, bytearray()

    def read():
        while len(got) < 8 * len(data):
            got.extend(there.recv(1 << 20))
    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    for _ in range(8):
        channel.sendall(data)
    reader.join(30)
    assert bytes(got) == data * 8
