"""A client that takes a long answer too slowly loses its connection, and the log says so in a line a minute at most
(app/core/long_lists.py, _PutOut and NotForTheSlow), under a real uvicorn: it writes every exception that ends an answer
with its whole traceback. A failure while an answer is being made keeps its own."""
import asyncio
import logging
import socket
import threading
import time

import pytest
import uvicorn

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from fastapi import FastAPI  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import long_lists as ll  # noqa: E402
from app.core.true_end import TrueEndMiddleware  # noqa: E402

pytestmark = pytest.mark.unit
PIECES = [b"x" * ll.PIECE_BYTES] * 32          # far more than the system takes for a client that reads nothing


class _Slowly(ll.InPieces):
    """As the long lists answer, but for the room: a hundred at once would wait for it."""

    async def __call__(self, scope, receive, send):
        await super().__call__(scope, receive, send, ll.GoingOut(ll.Lists(), "ada", 1))


class _Fails(ll.InPieces):
    async def __call__(self, scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": self.raw_headers})
        await send({"type": "http.response.body", "body": b"x", "more_body": True})
        raise ValueError("this one is a failure")


@pytest.fixture
def served(monkeypatch, caplog):
    app = FastAPI()
    app.add_api_route("/slow", lambda: _Slowly(list(PIECES)))
    app.add_api_route("/fails", lambda: _Fails(list(PIECES)))
    app.add_middleware(TrueEndMiddleware, dispatch=_as_it_is)          # as every middleware of the vault
    monkeypatch.setattr(ll, "STILL_SECONDS", 0.5)
    monkeypatch.setattr(ll, "_LOOK_SECONDS", 0.05)
    monkeypatch.setattr(ll, "_put_out", ll._PutOut())
    log = logging.getLogger("uvicorn.error")
    monkeypatch.setattr(log, "filters", [])
    api._install_access_log_redaction()
    api._install_access_log_redaction()
    assert sum(isinstance(one, ll.NotForTheSlow) for one in log.filters) == 1
    caplog.set_level("INFO", "uvicorn.error")
    listening = socket.socket()
    listening.bind(("127.0.0.1", 0))
    listening.listen(256)
    server = uvicorn.Server(uvicorn.Config(app, log_config=None, lifespan="off", timeout_graceful_shutdown=2))
    runs = threading.Thread(target=server.run, kwargs={"sockets": [listening]}, daemon=True)
    runs.start()
    yield listening.getsockname()
    server.should_exit = True
    runs.join(20)
    listening.close()


async def _as_it_is(request, call_next):
    return await call_next(request)


def _ask(address, path):
    client = socket.create_connection(address, 10)
    client.sendall(f"GET {path} HTTP/1.1\r\nHost: vault\r\n\r\n".encode())
    return client


def _until(done, seconds=30):
    end = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < end, "not within the time"
        time.sleep(0.05)


def _lines(caplog):
    return [record for record in caplog.records if "too slowly" in record.getMessage()]


def test_a_hundred_slow_readers_are_two_lines_and_no_traceback(served, monkeypatch, caplog):
    """Mutations: the filter not put on the log; a line for each of them; the number left out: each caught."""
    monkeypatch.setattr(ll, "SAY_AGAIN_SECONDS", 4.0)
    clients = [_ask(served, "/slow") for _ in range(100)]
    _until(lambda: len(_lines(caplog)) == 2)
    time.sleep(0.3)
    first, second = (record.getMessage() for record in _lines(caplog))
    assert "A client took a long answer too slowly" in first and second.endswith(" in the last minute: 99.")
    assert not any(record.exc_info for record in caplog.records) and "Traceback" not in caplog.text
    assert "/slow" not in caplog.text and "127.0.0.1" not in caplog.text
    for client in clients:                       # and each of them has lost its connection before the whole answer
        got, client_gone = 0, False
        client.settimeout(10)
        while not client_gone:
            try:
                piece = client.recv(1 << 20)
            except ConnectionError:
                piece = b""
            got, client_gone = got + len(piece), not piece
        assert got < sum(map(len, PIECES))
        client.close()


def test_a_failure_while_an_answer_is_made_keeps_its_traceback(served, caplog):
    """(every ConnectionError, or every exception, kept from the log)"""
    client = _ask(served, "/fails")
    _until(lambda: any(record.exc_info for record in caplog.records))
    client.close()
    assert "Traceback" in caplog.text and "ValueError: this one is a failure" in caplog.text
    log = logging.getLogger("uvicorn.error")
    for wrong in (ConnectionError("the database is gone"), OSError("the line is cut")):
        log.error("Exception in ASGI application\n", exc_info=wrong)
        assert str(wrong) in caplog.text


def test_the_minutes_go_on_while_there_are_more_and_end_with_the_loop(monkeypatch, caplog):
    """(counted on for ever after a loop that ended; a line for a minute without any)

    A minute is over here when the test says so, not by the clock: on a busy machine a short one ends too early."""
    caplog.set_level("INFO", "uvicorn.error")
    said = ll._PutOut()

    async def go():
        minutes = []
        monkeypatch.setattr(asyncio.get_running_loop(), "call_later",
                            lambda seconds, over, *its: minutes.append((seconds, over, its)), raising=False)

        def the_minute_is_over():
            [(seconds, over, its)] = minutes
            minutes.clear()
            assert seconds == ll.SAY_AGAIN_SECONDS
            over(*its)
        for count in (4, 2, 0):
            for _ in range(count):
                said.one()
            the_minute_is_over()
        assert not minutes, "a minute without any is the last one"
        said.one()                                          # the next one is a first one again
        assert len(minutes) == 1

    async def cut_short():
        said.one()
        said.one()
    run_coroutine(go())
    lines = [record.getMessage() for record in _lines(caplog)]
    assert ["A client took" in line for line in lines] == [True, False, False, True]
    assert [int(line.rstrip(".").rpartition(" ")[2]) for line in lines[1:3]] == [3, 2]
    caplog.clear()
    run_coroutine(cut_short())
    run_coroutine(cut_short())
    assert ["A client took" in record.getMessage() for record in _lines(caplog)] == [True, True]
