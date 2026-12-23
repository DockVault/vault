"""The channels of one SFTP connection: each is kept while it is open, and there are at most CHANNELS_MAX.

paramiko holds a channel only weakly until a request for SFTP has come on it. Where nobody else holds it, it is closed
at once, and a program that opens a second one and is a few milliseconds slow to say what it is for (rclone does)
loses its connection. These run the real connection handler with paramiko's real transport on both ends.
"""
import gc
import socket
import threading
import time
import weakref

import paramiko
import pytest

from app.sftp import sftp_server as mod

pytestmark = pytest.mark.unit


class _Files(paramiko.SFTPServerInterface):
    def stat(self, path):
        found = paramiko.SFTPAttributes()
        found.st_size = len(path)
        return found


@pytest.fixture
def connection(monkeypatch, tmp_path):
    """A client's transport, signed in, and the server's own for the same connection."""
    from app.sftp.host_key import generate_ed25519_host_key, load_host_key
    path = tmp_path / "host_key"
    generate_ed25519_host_key(path)
    monkeypatch.setattr(mod, "_connection_admission", mod._ConnectionAdmission(0, 0))
    monkeypatch.setattr(mod, "SFTPServerInterface", _Files)
    monkeypatch.setattr(mod.SFTPServer, "check_auth_password", lambda *_: paramiko.AUTH_SUCCESSFUL)
    servers = []

    class Transport(mod._Transport):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            servers.append(self)

    monkeypatch.setattr(mod, "_Transport", Transport)
    with socket.create_server(("127.0.0.1", 0)) as listener:
        near = socket.create_connection(listener.getsockname())
        far, _ = listener.accept()
    handler = threading.Thread(target=mod.handle_sftp_client, args=(far, ("203.0.113.9", 4242), load_host_key(path)),
                               daemon=True)
    handler.start()
    client = paramiko.Transport(near)
    client.connect(username="u", password="p")
    yield client, servers[0]
    client.close()
    handler.join(10)
    assert not handler.is_alive(), "the connection was never closed"


def _wait_for(what, within=10):
    end = time.monotonic() + within
    while not what() and time.monotonic() < end:
        gc.collect()
        time.sleep(0.02)
    return what()


def _works(channel):
    channel.invoke_subsystem("sftp")
    return paramiko.SFTPClient(channel).stat("/abc").st_size == 4


def test_a_second_channel_may_take_its_time_to_say_what_it_is_for(connection):
    client, _ = connection
    first = client.open_session()
    with pytest.raises(paramiko.SSHException):
        first.exec_command("echo ${ShellId}%ComSpec%")       # as rclone does; there is no shell here
    first.close()
    second = client.open_session()
    time.sleep(1.5)                                          # longer than the server waits for a channel at a time
    gc.collect()
    assert not second.closed and _works(second)


def test_several_that_wait_side_by_side_are_all_there_later(connection):
    client, _ = connection
    waiting = [client.open_session() for _ in range(mod.CHANNELS_MAX)]
    time.sleep(1.5)
    gc.collect()
    assert all(_works(channel) for channel in reversed(waiting))


def test_there_are_so_many_and_one_that_closes_makes_room(connection):
    client, server = connection
    channels = [client.open_session() for _ in range(mod.CHANNELS_MAX)]
    with pytest.raises(paramiko.ChannelException) as refused:
        client.open_session()
    assert refused.value.code == paramiko.common.OPEN_FAILED_RESOURCE_SHORTAGE
    assert _works(channels[0]), "the others go on"
    channels.pop().close()
    assert _wait_for(lambda: len(server._channels) < mod.CHANNELS_MAX)
    assert _works(client.open_session())


def test_nothing_is_kept_of_a_closed_one(connection):
    client, server = connection
    channels = [client.open_session() for _ in range(5)]
    assert _works(channels[0]) and _works(channels[1])
    kept = [weakref.ref(channel) for channel in server._channels.values()]
    assert len(kept) == 5
    for channel in channels:
        channel.close()
    # paramiko's own thread has hold of the last one it had something for, until something comes for another.
    another = client.open_session()
    assert _works(another)
    assert _wait_for(lambda: not any(ref() for ref in kept)), "a closed channel was still held"


def test_it_is_as_many_as_the_common_server_allows():
    assert mod.CHANNELS_MAX == 10
