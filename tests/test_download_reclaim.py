"""A download over a link that stands in send, waiting on a client that will not read, gives its transfer place up
when somebody waits for one -- and does it the way the rest of the server ends a too-slow answer.

Two halves. The gate half drives transfer_admission by hand (_live.add, the send-clock set back):
- a link download stuck in send is asked to give its place up, but only while somebody waits for one;
- when nobody waits, nobody is asked;
- a download that keeps taking its parts (not standing in send) is left alone;
- a signed-in download (not a link) is never asked;
- the one stuck longest goes first, as many as there are waiters, and no more while those asked have not let go;
- the count rises by one each time.

The response half drives the real response class with a fake socket:
- a send the client never reads is ended, as TooSlow, with the file closed first;
- a body that fails on its own raises out (the task of its own does not swallow it);
- a cancel from outside closes the file before it propagates.
"""
import asyncio
import time

import pytest

from app.core.transfer_admission import TransferAdmission, IDLE_RECLAIM_SECONDS
from app.api import api_server
from app.core import long_lists

from _async_run import run_coroutine


def _gate(limit=4, kept=0):
    return TransferAdmission(limit=limit, max_waiting=8, wait_seconds=5, kept=kept)


def _reg(gate, is_link=True, stuck=False):
    """Register a download; if ``stuck``, make it stand in send, waiting on its client, past the threshold."""
    token = object()
    gate._live.add(token)
    d = gate.register_download(token, is_link, asyncio.Event())
    if stuck:
        d.sending_since = time.monotonic() - IDLE_RECLAIM_SECONDS - 1
    return token, d


def test_a_stuck_link_download_is_asked_when_someone_waits():
    gate = _gate()
    _, stuck = _reg(gate, stuck=True)
    _, moving = _reg(gate, stuck=False)          # not standing in send -> not stuck
    gate._reclaim_stalled(budget=1)
    assert stuck.reclaim.is_set()
    assert not moving.reclaim.is_set()
    # The ask only sets the event; the count is made when a place is actually given up (the response decides that).
    assert gate.stats()["reclaimed_idle"] == 0


def test_the_count_is_made_when_a_place_is_actually_given_up():
    gate = _gate()
    _, stuck = _reg(gate, stuck=True)
    gate._reclaim_stalled(budget=1)
    assert gate.stats()["reclaimed_idle"] == 0       # asked, not yet given up
    gate.reclaimed_happened()                        # the response ended it because the ask took hold
    assert gate.stats()["reclaimed_idle"] == 1


def test_nobody_waits_nobody_loses():
    gate = _gate()
    _, stuck = _reg(gate, stuck=True)

    async def run():
        gate._waiting = 0
        await gate._sweep()

    run_coroutine(run())
    assert not stuck.reclaim.is_set()
    assert gate.stats()["reclaimed_idle"] == 0


def test_a_download_that_keeps_taking_its_parts_stays():
    gate = _gate()
    # One between parts (the server reads/decrypts the next): not waiting on the client.
    _, between = _reg(gate, stuck=True)
    between.taken()
    # One mid-part but only recently handed off: waiting on the client, but not for long.
    _, recent = _reg(gate, stuck=True)
    recent.sending_since = time.monotonic() - (IDLE_RECLAIM_SECONDS / 2)
    gate._reclaim_stalled(budget=5)
    assert not between.reclaim.is_set()
    assert not recent.reclaim.is_set()


def test_a_signed_in_download_is_never_asked():
    gate = _gate()
    _, account = _reg(gate, is_link=False, stuck=True)
    gate._reclaim_stalled(budget=5)
    assert not account.reclaim.is_set()


def test_the_one_stuck_longest_goes_first_as_many_as_waiters():
    gate = _gate()
    now = time.monotonic()
    marks = []
    for age in (90, 80, 70):                     # stuck longest first after the sort
        _, d = _reg(gate)
        d.sending_since = now - age
        marks.append(d)
    gate._reclaim_stalled(budget=2)              # two waiters -> the two stuck longest
    assert marks[0].reclaim.is_set() and marks[1].reclaim.is_set()
    assert not marks[2].reclaim.is_set()


def test_no_more_are_asked_while_those_asked_have_not_let_go():
    """One waiter, several stuck downloads: the sweeper asks for one and, until it lets its place go, asks for no
    other -- a burst of waiters must not evict far more than ever wait."""
    async def run():
        gate = _gate()
        toks = []
        now = time.monotonic()
        for age in (90, 80, 70):
            t, d = _reg(gate)
            d.sending_since = now - age
            toks.append((t, d))
        gate._waiting = 1
        task = asyncio.create_task(gate._sweep())
        await asyncio.sleep(0.05)                # first pass asks for one (the shortfall)
        asked = [d for _, d in toks if d.reclaim.is_set()]
        assert len(asked) == 1 and asked[0] is toks[0][1]
        await asyncio.sleep(2.1)                 # a second pass, the asked one not yet gone
        assert sum(1 for _, d in toks if d.reclaim.is_set()) == 1   # still only one
        gate.release(toks[0][0])                 # it lets its place go
        gate._waiting = 0
        await asyncio.sleep(2.1)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    run_coroutine(run())


def test_the_sweeper_frees_a_place_for_a_waiter_end_to_end():
    async def run():
        gate = TransferAdmission(limit=1, max_waiting=4, wait_seconds=5, kept=0)
        t1 = await gate.acquire("L1", link=True)
        d1 = gate.register_download(t1, True, asyncio.Event())
        d1.sending_since = time.monotonic() - IDLE_RECLAIM_SECONDS - 1

        waiter = asyncio.create_task(gate.acquire("A2", link=False))
        await asyncio.sleep(0.1)
        assert d1.reclaim.is_set()
        assert not waiter.done()
        gate.release(t1)                         # the response, seeing reclaim, ends and releases
        t2 = await asyncio.wait_for(waiter, 2)
        assert t2 is not None
        gate.release(t2)
    run_coroutine(run())


# --- the real response class, with a fake socket -------------------------------------------------------------------

_SCOPE = {"type": "http", "method": "GET", "headers": []}


async def _never_recv():
    await asyncio.Event().wait()


def _resp(body_iter, closed, reclaim, reclaimed):
    return api_server._ClosingStreamingResponse(
        body_iter, media_type="application/octet-stream",
        on_close=lambda: closed.append(True), reclaim=reclaim,
        on_reclaim=lambda: reclaimed.append(True))


def test_reclaim_ends_a_never_read_send_as_tooslow_and_closes_the_file():
    async def run():
        closed, reclaimed, reclaim = [], [], asyncio.Event()

        async def body():
            yield b"x" * 100

        async def never_send(msg):
            if msg["type"] == "http.response.body":
                await asyncio.Event().wait()     # the client never reads

        resp = _resp(body(), closed, reclaim, reclaimed)
        task = asyncio.create_task(resp(_SCOPE, _never_recv, never_send))
        await asyncio.sleep(0.05)
        reclaim.set()
        with pytest.raises(long_lists.TooSlow):
            await task
        assert reclaimed == [True]
        assert closed == [True]                  # the file was closed before it raised

    run_coroutine(run())


def test_a_failing_body_raises_out_not_swallowed():
    async def run():
        closed, reclaimed, reclaim = [], [], asyncio.Event()

        class Boom(Exception):
            pass

        async def body():
            yield b"x" * 10
            raise Boom("a checksum that did not match")

        sent = []

        async def send(msg):
            sent.append(msg["type"])

        resp = _resp(body(), closed, reclaim, reclaimed)
        with pytest.raises(Boom):
            await resp(_SCOPE, _never_recv, send)
        assert closed == [True]
        assert reclaimed == []                   # it ended on its own, not reclaimed

    run_coroutine(run())


def test_a_cancel_from_outside_closes_the_file_before_it_propagates():
    async def run():
        closed, reclaimed, reclaim = [], [], asyncio.Event()

        async def body():
            yield b"x" * 100

        async def never_send(msg):
            if msg["type"] == "http.response.body":
                await asyncio.Event().wait()

        resp = _resp(body(), closed, reclaim, reclaimed)
        task = asyncio.create_task(resp(_SCOPE, _never_recv, never_send))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert closed == [True]                  # closed even though cancelled from outside
        assert not reclaim.is_set() and reclaimed == []

    run_coroutine(run())


def test_the_no_reclaim_path_still_closes():
    # Without a reclaim watch the class must still keep its promise: on_close runs once, whatever happens.
    async def run():
        closed = []
        sent = []

        async def body():
            yield b"x" * 10

        async def send(msg):
            sent.append(msg["type"])

        resp = api_server._ClosingStreamingResponse(
            body(), media_type="application/octet-stream",
            on_close=lambda: closed.append(True), reclaim=None)
        await resp(_SCOPE, _never_recv, send)
        assert closed == [True]
        assert "http.response.body" in sent      # the body did go out

    run_coroutine(run())


def test_a_body_that_finishes_on_its_own_is_honoured_not_counted_as_reclaimed():
    # The reclaim-watching path must not harm a download that is being read: it finishes on its own, on_close runs
    # once, and it is never counted as a place given up -- the decision is "did the cancel take hold", not the event.
    async def run():
        closed, reclaimed, reclaim = [], [], asyncio.Event()
        sent = []

        async def body():
            yield b"x" * 10
            yield b"y" * 10

        async def send(msg):
            sent.append(msg["type"])          # the client reads at once: the body completes

        resp = _resp(body(), closed, reclaim, reclaimed)
        await resp(_SCOPE, _never_recv, send)
        assert closed == [True]
        assert reclaimed == []                 # finished on its own -> not a reclaim
        assert sent.count("http.response.body") >= 1

    run_coroutine(run())
