"""The harness makes each coroutine's event loop before the body's clock starts, and a loop it cannot make does not
hang the run (tests/_async_run.py, _thread_with_a_loop).

On Windows an event loop's self-pipe is the standard library's stand-in for socket.socketpair(): a non-blocking
connect to a loopback listener of its own, then accept() with no timeout. A connect that never reaches that
listener leaves accept() waiting in C, where nothing can stop it. A request of the route walk failed the Windows
lane after 30 s with "its thread could not be stopped" and nothing else, the error this wait gives (a body blocked in
C on its loop's thread gives it too; the error now says where the thread waits, which tells the two apart). Here the
stand-in is used on every system, and its connect is sent to a listener the test owns, so its own listener never sees
it, as on Windows.

A thread that waits past its timeout also says where it waits, so the next hang names its line."""
import asyncio
import gc
import inspect
import socket
import threading
import time

import pytest

import _async_run
from _async_run import run_coroutine

pytestmark = pytest.mark.unit


class _LostHandshakes:
    """The socketpair stand-in, with the first ``count`` of its connects made in the harness's threads sent to a
    decoy listener: the stand-in's accept() then waits. ``release()`` connects to each listener left waiting, so its
    accept() returns, the stand-in's own check refuses that peer, and the thread ends."""

    def __init__(self, monkeypatch, count):
        self.count = count
        self.left = []
        self.decoy = socket.socket()
        self.decoy.bind(("127.0.0.1", 0))
        self.decoy.listen(64)
        self._real = socket.socket.connect
        lock = threading.Lock()

        def connect(sock, address):
            if (threading.current_thread().name.startswith("test-") and isinstance(address, tuple)
                    and address[0] == "127.0.0.1"):
                with lock:
                    lose = self.count > 0
                    if lose:
                        self.count -= 1
                        self.left.append(address)
                if lose:
                    return self._real(sock, self.decoy.getsockname())
            return self._real(sock, address)

        monkeypatch.setattr(socket, "socketpair", socket._fallback_socketpair)
        monkeypatch.setattr(socket.socket, "connect", connect)

    def release(self):
        for address in self.left:
            s = socket.socket()
            try:
                self._real(s, address)
            except OSError:
                pass
            finally:
                s.close()
        self.decoy.close()


def _stuck_threads(name="test-coroutine"):
    return [t for t in threading.enumerate() if t.name == name and t.is_alive()]


def _ends(threads, within=10.0):
    end = time.monotonic() + within
    for t in threads:
        t.join(max(0.0, end - time.monotonic()))
    return not any(t.is_alive() for t in threads)


# Once released, a given-up attempt's socketpair refuses its peer and the half-made loop's __del__ complains in
# CPython (no _ssock): collected here, inside the test, so the warning never lands in a later one.
_HALF_MADE_LOOP = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")


def _ends_and_is_collected(threads):
    ended = _ends(threads)
    gc.collect()
    return ended


@_HALF_MADE_LOOP
def test_a_loop_whose_self_pipe_never_connects_is_made_again_and_the_body_runs_once(monkeypatch):
    monkeypatch.setattr(_async_run, "MAKE_GRACE", 1.0, raising=False)
    before = set(_stuck_threads())
    lost = _LostHandshakes(monkeypatch, count=1)
    ran = []

    async def body():
        ran.append(threading.current_thread().name)
        return "answered"
    try:
        started = time.monotonic()
        assert run_coroutine(body(), timeout=5) == "answered"
        assert time.monotonic() - started < 5
        assert len(ran) == 1 and lost.left, (ran, lost.left)
        waiting = [t for t in _stuck_threads() if t not in before]
        assert len(waiting) == 1, waiting                 # the first attempt, still in accept()
    finally:
        lost.release()
    assert _ends_and_is_collected(waiting), "the given-up attempt ends once its accept() returns"


@_HALF_MADE_LOOP
def test_when_no_loop_can_be_made_the_error_says_where_and_the_body_never_runs(monkeypatch):
    monkeypatch.setattr(_async_run, "MAKE_GRACE", 0.5, raising=False)
    monkeypatch.setattr(_async_run, "MAKE_ATTEMPTS", 2, raising=False)
    before = set(_stuck_threads())
    lost = _LostHandshakes(monkeypatch, count=99)
    ran = []

    async def body():
        ran.append(True)
    never = body()
    try:
        with pytest.raises(TimeoutError) as refused:
            run_coroutine(never, timeout=5)
        said = str(refused.value)
        assert said.startswith("no event loop could be made in 2 attempts of 0.5 s each"), said
        assert "_fallback_socketpair" in said and "accept" in said, said
        assert not ran
        assert inspect.getcoroutinestate(never) == "CORO_CLOSED"    # closed, so never "never awaited"
        waiting = [t for t in _stuck_threads() if t not in before]
        assert len(waiting) == 2, waiting
    finally:
        lost.release()
    assert _ends_and_is_collected(waiting)


def test_a_loop_made_after_its_attempt_was_given_up_is_closed(monkeypatch):
    # What this pins is that the late loop is closed. That the late attempt does not run the body is pinned by
    # the next test: a coroutine run a second time fails in the left thread, unseen, so it cannot show it here.
    monkeypatch.setattr(_async_run, "MAKE_GRACE", 0.3, raising=False)
    real = asyncio.new_event_loop
    late = []

    def slow_first():
        loop = real()
        if not late:
            late.append(loop)
            time.sleep(1.0)
        return loop
    monkeypatch.setattr(asyncio, "new_event_loop", slow_first)
    ran = []

    async def body():
        ran.append(True)
        return 7
    with pytest.warns(RuntimeWarning):
        assert run_coroutine(body(), timeout=5) == 7
    end = time.monotonic() + 5
    while not late[0].is_closed() and time.monotonic() < end:
        time.sleep(0.05)
    assert late[0].is_closed() and ran == [True]


def test_an_attempt_given_up_before_one_that_made_its_loop_is_reported_with_where_it_waits(monkeypatch):
    # The run passes on the second attempt, so the first one's lost seconds and the thread it left would
    # otherwise leave no trace: a transient in CI would pass with its cause unknown.
    monkeypatch.setattr(_async_run, "MAKE_GRACE", 0.3, raising=False)
    real = asyncio.new_event_loop
    late = []

    def slow_first():
        loop = real()
        if not late:
            late.append(loop)
            time.sleep(1.0)
        return loop
    monkeypatch.setattr(asyncio, "new_event_loop", slow_first)

    async def body():
        return 7
    with pytest.warns(RuntimeWarning) as said:
        assert run_coroutine(body(), timeout=5) == 7
    texts = [str(w.message) for w in said]
    assert len(texts) == 1, texts
    assert texts[0].startswith("making an event loop: attempt 1 of "), texts
    assert "slow_first" in texts[0] and "time.sleep(1.0)" in texts[0], texts   # where it waits


def test_a_function_whose_loop_came_too_late_is_called_once(monkeypatch):
    # A coroutine can only run once, so this is the rule's real test: a plain function given to
    # call_with_a_running_loop_in_a_worker would run twice if a given-up attempt went on to call it.
    monkeypatch.setattr(_async_run, "MAKE_GRACE", 0.3, raising=False)
    real = asyncio.new_event_loop
    late = []

    def slow_first():
        loop = real()
        if not late:
            late.append(loop)
            time.sleep(1.0)
        return loop
    monkeypatch.setattr(asyncio, "new_event_loop", slow_first)
    calls = []
    assert _async_run.call_with_a_running_loop_in_a_worker(lambda: calls.append(1) or "done", timeout=5) == "done"
    end = time.monotonic() + 5
    while not late[0].is_closed() and time.monotonic() < end:
        time.sleep(0.05)
    time.sleep(0.2)                                        # past the late attempt's close, where a call would be
    assert late[0].is_closed() and calls == [1], calls


def test_a_loop_made_after_the_last_attempt_was_given_up_calls_nothing(monkeypatch):
    monkeypatch.setattr(_async_run, "MAKE_GRACE", 0.3, raising=False)
    monkeypatch.setattr(_async_run, "MAKE_ATTEMPTS", 1, raising=False)
    real = asyncio.new_event_loop
    late = []

    def slow():
        time.sleep(1.0)
        loop = real()
        late.append(loop)
        return loop
    monkeypatch.setattr(asyncio, "new_event_loop", slow)
    calls = []
    with pytest.raises(TimeoutError, match="no event loop could be made in 1 attempts"):
        _async_run.call_with_a_running_loop_in_a_worker(lambda: calls.append(1), timeout=5)
    end = time.monotonic() + 5
    while not (late and late[0].is_closed()) and time.monotonic() < end:
        time.sleep(0.05)
    time.sleep(0.2)
    assert late and late[0].is_closed() and calls == [], calls


def test_a_loop_that_cannot_be_made_gives_its_own_error_at_once(monkeypatch):
    monkeypatch.setattr(_async_run, "MAKE_GRACE", 60.0, raising=False)

    def refuse():
        raise OSError("no sockets left")
    monkeypatch.setattr(asyncio, "new_event_loop", refuse)

    async def body():
        return 1
    coro = body()
    started = time.monotonic()
    with pytest.raises(OSError, match="no sockets left"):
        run_coroutine(coro, timeout=5)
    assert time.monotonic() - started < 30, "the error comes back, not a wait for the grace and a retry"
    assert inspect.getcoroutinestate(coro) == "CORO_CLOSED"
    with pytest.raises(OSError, match="no sockets left"):
        _async_run.call_with_a_running_loop_in_a_worker(lambda: 1, timeout=5)


def test_a_body_stuck_on_its_loops_thread_says_where_it_waits(monkeypatch):
    monkeypatch.setattr(_async_run, "CANCEL_GRACE", 0.2)
    monkeypatch.setattr(_async_run, "STOP_GRACE", 0.2)
    stuck = threading.Lock()
    stuck.acquire()

    async def body():
        stuck.acquire()                                    # the line the error names
    before = set(_stuck_threads())
    try:
        with pytest.raises(TimeoutError) as refused:
            run_coroutine(body(), timeout=0.5)
        said = str(refused.value)
        assert "could not be stopped" in said and "it waits here:" in said, said
        assert "stuck.acquire()" in said and "test_async_run_makes_its_loop.py" in said, said
        waiting = [t for t in _stuck_threads() if t not in before]
    finally:
        stuck.release()
    assert _ends(waiting)
