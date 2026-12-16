"""Blocking work on stored bytes runs off the event loop, to its end (app/core/off_loop.py), offline.

The web server answers every request from one event loop, so blocking work inside a handler held every other
request until it ended: finishing a large upload froze the server for seconds. run_to_end runs such work in a
thread of its own pool and waits for it there, so the loop answers others meanwhile; and the work always runs
to its end, whatever happens to the request, so a file and its row are written whole or not at all. Work on the
request's database session that fails is rolled back in that thread, so a row lock it took is not held while the
request handles the error. The removal of a whole directory (a deleted vault's) runs the same way, in a lane of
its own (run_removal_to_end). These run the helpers on a real event loop (tests/_async_run.py) against work that
blocks for a set time.
"""
import asyncio
import concurrent.futures
import contextvars
import gc
import logging
import threading
import time

import anyio
import pytest

from _async_run import run_coroutine
from app.core import off_loop

pytestmark = pytest.mark.unit

BLOCK = 2.0           # how long the work blocks
TICK = 0.02           # how often the other request asks
# The longest another request may wait for its turn while one call's work runs. A loop held by the work waits
# as long as it is held, BLOCK at least; a loop that is free waits only for the machine to schedule it, which, with
# the pool's threads started and the garbage collected before the measurement, took a few hundredths of a second
# here, and longer on a host as loaded as a full test run across every CPU makes it. Half the work's length, as for
# each step of the loop below (STEP_LIMIT).
ONE_CALL_ANSWERS_WITHIN = BLOCK / 2
# While more calls than the pool has threads run, another request's wait for its turn is a poor measure on its own:
# the loop hands every call to the pool in one turn, with each step reported (asyncio's debug mode, below), and on a
# machine with more busy processes than cores that one turn took up to 2.6 s with nothing wrong, the machine having
# taken the loop's thread away in the middle of a few of its steps (up to 1.4 s of it in the test's own step that
# makes the calls, which is the test's cost and is never counted). So the proof is per call and per step, and then
# per turn and per wait against a calibration:
# - every call's work ran on one of the pool's threads, never on the loop's;
# - no step of the loop holds it for half the work's length (STEP_LIMIT): one in which a call ran its work, or waited
#   there for it, takes at least BLOCK, and a shorter one that long would keep another request waiting as long. On
#   the busiest machine here no such step took more than 0.15 s;
# - the step in which a call hands its work to the pool takes well under a millisecond, and one that held the loop
#   for even STEP_WITHIN would show in every call. A busy machine made many of those steps longer than STEP_WITHIN
#   (up to 33 of 36), so the check fails a burst only when MOST of them are;
# - the turn in which the calls hand their work over holds the loop, in all, no longer than as many plain hand-overs
#   did, plus half the work's length (BURST_MARGIN), and never HELD_BY_THE_WORK: calls that each held the loop for
#   less than STEP_LIMIT there keep another request waiting for all of them together;
# - another request's wait for its turn while the work runs, from the turn after the hand-over to the last result, is
#   no longer than with the plain calls, plus BURST_MARGIN, and never HELD_BY_THE_WORK, which a call that held the
#   loop for its work always passes.
# The calibration is taken just before each burst, on the same loop and the same machine, as busy as it is then: as
# many calls with work too short to matter (CAL_WORK), each handed in a step of its own to a plain pool of the same
# size (the loop's own run_in_executor). It shows what it costs the loop to hand that many calls over and to have
# their results come back. The loop's first reports of its steps are the slowest, so a burst that is not counted
# comes first.
# A busy machine only ever adds time, and for a moment it can make an honest turn or wait long, or most hand-over
# steps slow (on two cores shared with three busy processes and another test run, another request waited up to
# 1.86 s in one burst and 0.3 s in the next). So the burst, after its own calibration, is run up to ATTEMPTS times,
# and each of those three timing checks must pass in at least one of them. What no busy machine made an honest burst
# do must hold in every burst, or a call that holds the loop in some bursts only would pass: the results, the work's
# thread, one hand-over per call, the longest step, and a turn or a wait as long as HELD_BY_THE_WORK beyond its
# calibration.
STEP_WITHIN = 0.008
MOST = 3 / 4
STEP_LIMIT = BLOCK / 2
HELD_BY_THE_WORK = BLOCK * 0.9
CAL_WORK = 0.05
BURST_MARGIN = BLOCK / 2
ATTEMPTS = 5
TIMING_CHECKS = frozenset({"hand-over", "turn", "wait"})


def _blocking(seconds=BLOCK, done=None):
    time.sleep(seconds)
    if done is not None:
        done.append(threading.get_ident())
    return "stored"


async def _quiet():
    """What is not the work's to measure, done before the measurement: the pool's threads are started (a pool
    starts each thread at the call that first needs it, on the calling thread, which here is the loop's; on a busy
    machine 36 of them held it 1.3 s), and the garbage left by earlier tests is collected (a full collection holds
    every thread)."""
    await asyncio.gather(*(off_loop.run_to_end(time.sleep, 0.05) for _ in range(off_loop.pool_size())))
    gc.collect()


class _Steps(logging.Handler):
    """The loop's own report of each step it ran and how long it took: (seconds, what ran)."""

    def __init__(self):
        super().__init__(logging.WARNING)
        self.steps = []

    def emit(self, record):
        if record.msg == "Executing %s took %.3f seconds":
            self.steps.append((record.args[1], str(record.args[0])))


async def _timing_every_step():
    """Have the running loop report every step it runs (debug mode, with no step too short to report); call
    ``undo`` on the result to stop."""
    loop = asyncio.get_running_loop()
    loop.slow_callback_duration = 0
    loop.set_debug(True)
    steps = _Steps()
    log = logging.getLogger("asyncio")
    level, propagate = log.level, log.propagate
    log.setLevel(logging.WARNING)
    log.propagate = False                               # hundreds of reports, none of them a problem
    log.addHandler(steps)

    def undo():
        loop.set_debug(False)
        log.removeHandler(steps)
        log.setLevel(level)
        log.propagate = propagate
    steps.undo = undo
    return steps


async def _ticker(stop, gaps):
    """Another request on the same loop: notes the longest it waited for its next turn."""
    last = time.monotonic()
    while not stop.is_set():
        await asyncio.sleep(TICK)
        now = time.monotonic()
        gaps.append(now - last)
        last = now


async def _handed_plainly(pool, seconds):
    """A call that hands work of ``seconds`` to ``pool`` in a step of its own, as plainly as the loop can: the
    calibration's."""
    return await asyncio.get_running_loop().run_in_executor(pool, _blocking, seconds)


async def _burst(n, call, steps):
    """``n`` calls made at once, each by ``call()``: what they returned, the loop's steps from the test's step that
    made them on (``steps`` is the list ``_timing_every_step`` fills), and the longest another request on the loop
    waited for its turn while their work ran."""
    steps.clear()
    calls = [asyncio.ensure_future(call()) for _ in range(n)]
    await asyncio.sleep(0)          # the calls' first steps, which hand their work to a pool, run before this one
    stop, gaps = asyncio.Event(), []
    ticker = asyncio.create_task(_ticker(stop, gaps))
    results = await asyncio.gather(*calls)
    stop.set()
    await ticker
    return results, list(steps), max(gaps, default=0.0)   # none: every result was back before its first turn


def _the_tests_own(what):
    """A step of the test itself, which makes the calls and gathers them. In debug mode the loop notes where each task
    was made, which is the test's cost, and a busy machine made that step the longest; it is never counted."""
    return ".scenario()" in what


def _handing_over(steps):
    """The steps after which a call was still running: each handed its work to the pool and now waits for it."""
    return sorted(took for took, what in steps if "coro=<run_to_end() running at" in what)


def _longest(steps):
    """The longest step the loop ran, not counting the test's own: (seconds, what ran)."""
    return max((took, what) for took, what in steps if not _the_tests_own(what))


def _turn(steps):
    """How long the loop was held, in all, in the turn in which the calls hand their work over: every step it ran
    between the test's step that made the calls and the test's next step, which another request would wait for
    together."""
    own = [i for i, (_, what) in enumerate(steps) if _the_tests_own(what)]
    assert len(own) >= 2 and own[0] == 0, f"the test's own steps were not where they are made: {own}"
    return sum(took for took, _ in steps[own[0] + 1:own[1]])


def _against_the_calibration(burst, calibration):
    """The burst's turn and wait, each with its calibration's: {check: (seconds, plain seconds, what)}. The burst and
    its calibration are each (the loop's steps, the longest another request waited)."""
    (steps, worst), (plain_steps, plain_worst) = burst, calibration
    turn, plain_turn = _turn(steps), _turn(plain_steps)
    return {"turn": (turn, plain_turn, f"the calls held the loop {turn:.3f} s in all as they handed their work to "
                                       f"the pool ({plain_turn:.3f} s handed plainly)"),
            "wait": (worst, plain_worst, f"another request waited {worst:.3f} s for its turn while the work ran "
                                         f"({plain_worst:.3f} s with work too short to matter)")}


def _wrong(n, results, done, burst, calibration, loop_thread):
    """What one burst of ``n`` calls did wrong that no busy machine made an honest burst do: [what]; empty when
    nothing was."""
    steps = burst[0]
    wrong = []
    if results != ["stored"] * n:
        wrong.append(f"the calls returned {results}")
    if len(done) != n:
        wrong.append(f"the work of {len(done)} of {n} calls ran")
    if loop_thread in done:
        wrong.append("a call's work ran on the loop's own thread")
    if len(_handing_over(steps)) < n:
        wrong.append(f"the loop reported {len(_handing_over(steps))} steps of {n} calls")
    longest, what = _longest(steps)
    if longest >= STEP_LIMIT:
        wrong.append(f"one step held the loop {longest:.3f} s: {what}")
    for took, plain, what in _against_the_calibration(burst, calibration).values():
        if took - plain >= HELD_BY_THE_WORK:
            wrong.append(what)
    return wrong


def _late(n, burst, calibration):
    """What one burst of ``n`` calls did too slowly, by timing check: {check: what}; empty when nothing was."""
    late = {}
    handing_over = _handing_over(burst[0])
    held = [took for took in handing_over if took > STEP_WITHIN]
    if len(held) >= n * MOST:
        middle = handing_over[len(handing_over) // 2]
        late["hand-over"] = (f"{len(held)} of {n} calls held the loop longer than {STEP_WITHIN} s as they handed "
                             f"their work to the pool (the middle one took {middle:.4f} s)")
    for check, (took, plain, what) in _against_the_calibration(burst, calibration).items():
        if took >= min(plain + BURST_MARGIN, HELD_BY_THE_WORK):
            late[check] = what
    return late


def test_the_loop_answers_others_while_the_work_blocks():
    async def scenario():
        await _quiet()
        stop, gaps, done = asyncio.Event(), [], []
        ticker = asyncio.create_task(_ticker(stop, gaps))
        await asyncio.sleep(TICK * 3)
        started = time.monotonic()
        result = await off_loop.run_to_end(_blocking, BLOCK, done)
        took = time.monotonic() - started
        stop.set()
        await ticker
        return result, took, max(gaps), done, threading.get_ident()

    result, took, worst, done, loop_thread = run_coroutine(scenario())
    assert result == "stored"
    assert took >= BLOCK * 0.9, "the work did not run as long as it blocks"
    assert done and done[0] != loop_thread, "the work ran on the loop's own thread"
    assert worst < ONE_CALL_ANSWERS_WITHIN, f"another request waited {worst:.3f} s for its turn while the work ran"


def test_what_the_work_raises_comes_back_as_itself():
    class Refused(Exception):
        pass

    def refuse():
        raise Refused("no room")

    async def scenario():
        with pytest.raises(Refused, match="no room"):
            await off_loop.run_to_end(refuse)
        return await off_loop.run_to_end(lambda a, b=0: a + b, 2, b=3)

    assert run_coroutine(scenario()) == 5


def test_the_work_sees_the_requests_context_variables():
    who = contextvars.ContextVar("who", default=None)

    async def scenario():
        who.set("203.0.113.7")
        return await off_loop.run_to_end(who.get)

    assert run_coroutine(scenario()) == "203.0.113.7"


def test_a_cancelled_request_waits_for_the_work_to_end_then_is_cancelled():
    """The server stopping cancels the request's task: the work it started goes on, the request waits for its
    end (nothing it does next runs beside the work), and the cancellation is passed on after."""
    release = threading.Event()
    finished = []

    def work():
        release.wait(10)
        finished.append(time.monotonic())
        return "row committed"

    async def scenario():
        task = asyncio.create_task(off_loop.run_to_end(work))
        await asyncio.sleep(0.1)
        task.cancel()
        await asyncio.sleep(0.3)
        waiting = not task.done()
        release.set()
        try:
            await task
            outcome = "returned"
        except asyncio.CancelledError:
            outcome = "cancelled"
        return waiting, outcome, time.monotonic()

    waiting, outcome, ended = run_coroutine(scenario())
    assert waiting, "the request gave up on the work while it was still running"
    assert finished and finished[0] <= ended, "the work did not run to its end"
    assert outcome == "cancelled", "the cancellation was lost"


def test_the_frameworks_cancellation_lets_the_work_end_and_its_result_come_back():
    """The web framework cancels through a scope, which asks again at every pause until the request ends. The
    work still runs to its end, its result comes back, and the cancellation lands at the next pause after."""
    after = []

    async def scenario():
        with anyio.CancelScope() as scope:
            scope.cancel()
            result = await off_loop.run_to_end(_blocking, 0.3)
            after.append(result)
            await anyio.sleep(0)
            after.append("not reached")
        return scope.cancelled_caught

    caught = run_coroutine(scenario())
    assert after == ["stored"], after
    assert caught is True


def test_calls_more_than_the_pool_has_threads_all_run_and_the_loop_still_answers():
    n = off_loop.pool_size() + 4
    plain = concurrent.futures.ThreadPoolExecutor(max_workers=off_loop.pool_size())

    async def scenario():
        loop = asyncio.get_running_loop()
        loop_thread = threading.get_ident()
        await _quiet()
        await asyncio.gather(*(loop.run_in_executor(plain, time.sleep, 0.05) for _ in range(off_loop.pool_size())))
        timed = await _timing_every_step()
        bursts, passed = [], set()
        try:
            await _burst(n, lambda: off_loop.run_to_end(_blocking, CAL_WORK), timed.steps)   # not counted
            while len(bursts) < ATTEMPTS and passed != TIMING_CHECKS:
                _, *calibration = await _burst(n, lambda: _handed_plainly(plain, CAL_WORK), timed.steps)
                done = []
                results, *burst = await _burst(n, lambda done=done: off_loop.run_to_end(_blocking, BLOCK, done),
                                               timed.steps)
                wrong = _wrong(n, results, done, burst, calibration, loop_thread)
                late = _late(n, burst, calibration)
                bursts.append((wrong, late))
                passed |= TIMING_CHECKS - late.keys()
                if wrong:
                    break
        finally:
            timed.undo()
        return bursts

    try:
        bursts = run_coroutine(scenario())
    finally:
        plain.shutdown()
    for number, (wrong, _) in enumerate(bursts, 1):
        assert not wrong, f"burst {number} of {len(bursts)}: " + " / ".join(wrong)
    for check in sorted(TIMING_CHECKS):
        assert any(check not in late for _, late in bursts), " / ".join(late[check] for _, late in bursts)


class _Session:
    """The request's database session as the work sees it: a row lock the work takes is held until the session
    commits or rolls back."""

    def __init__(self, rollback_fails=False):
        self.row_lock = threading.Lock()
        self.rollbacks = []
        self.rollback_fails = rollback_fails

    def lock_the_row(self):
        assert self.row_lock.acquire(timeout=5)

    def rollback(self):
        self.rollbacks.append(threading.current_thread().name)
        if self.row_lock.locked():
            self.row_lock.release()
        if self.rollback_fails:
            raise RuntimeError("the connection went away")


class _StaleEpoch(Exception):
    pass


def _http_refusal():
    from fastapi import HTTPException
    return HTTPException(status_code=409, detail={"code": "stale_zk_epoch"})


def _service_refusal():
    from app.services.vault_service import StorageLimitExceeded
    return StorageLimitExceeded("no room", kind="vault", used=1, cap=1)


# What the work on a session raises after it took a lock: its own error, the HTTP refusal a completion raises
# (a key that changed meanwhile), and a refusal of the service's (no room for the file).
REFUSALS = [lambda: _StaleEpoch("the vault key changed during upload"), _http_refusal, _service_refusal]


@pytest.mark.parametrize("refusal", REFUSALS, ids=["own", "http", "service"])
def test_work_on_the_session_that_fails_has_released_its_lock_before_the_request_goes_on(refusal):
    """A completion takes the vault's row lock, then refuses the upload. Its error handling waits for the file's
    removal; another request that opens the vault must not find the lock still held meanwhile, or it waits for it
    on the loop until the lock timeout, and every request with it. Whatever the refusal is."""
    db = _Session()
    raised = refusal()

    def refuse_after_the_lock():
        db.lock_the_row()
        raise raised

    async def scenario():
        try:
            await off_loop.run_to_end_on_session(db, refuse_after_the_lock)
        except type(raised) as caught:
            assert caught is raised
            free_while_handling = db.row_lock.acquire(blocking=False)
            if free_while_handling:
                db.row_lock.release()
            # The error handling waits for other work, as the removal of the file does.
            await off_loop.run_to_end(_blocking, 0.05)
            return free_while_handling, list(db.rollbacks), threading.current_thread().name
        return None

    free, rollbacks, loop_thread = run_coroutine(scenario())
    assert free is True, "the row lock was still held while the request handled the error"
    assert len(rollbacks) == 1 and rollbacks[0] != loop_thread, rollbacks
    assert rollbacks[0].startswith("stored-bytes"), "the session was not rolled back in the pool's thread"


def test_work_on_the_session_that_succeeds_is_not_rolled_back():
    db = _Session()

    async def scenario():
        return await off_loop.run_to_end_on_session(db, lambda a, b=0: a + b, 2, b=3)

    assert run_coroutine(scenario()) == 5
    assert db.rollbacks == []


def test_a_rollback_that_fails_does_not_hide_what_the_work_raised():
    db = _Session(rollback_fails=True)

    def refuse():
        raise _StaleEpoch("refused")

    async def scenario():
        with pytest.raises(_StaleEpoch, match="refused"):
            await off_loop.run_to_end_on_session(db, refuse)
        return list(db.rollbacks)

    assert len(run_coroutine(scenario())) == 1


def test_the_work_is_not_queued_behind_the_loops_default_executor():
    """Whatever parks threads in the event loop's default executor (each /ws/monitor socket's poll once did, for as
    long as it polled), work run here does not wait for them: it has a pool of its own. The parked thread is let go
    after ``parked_for`` seconds; work queued behind it waits that long, and work with a thread of its own is done in
    a fraction of a second, a few seconds on a loaded host."""
    parked_for = 30.0
    release = threading.Event()
    timer = threading.Timer(parked_for, release.set)

    async def scenario():
        loop = asyncio.get_running_loop()
        parked_pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        loop.set_default_executor(parked_pool)
        parked = loop.run_in_executor(None, release.wait, 2 * parked_for)
        timer.start()
        try:
            started = time.monotonic()
            result = await off_loop.run_to_end(_blocking, 0.1)
            return result, time.monotonic() - started
        finally:
            release.set()
            await parked
            parked_pool.shutdown(wait=False)

    try:
        result, took = run_coroutine(scenario())
    finally:
        release.set()
        timer.cancel()
    assert result == "stored"
    assert took < parked_for / 2, f"the work waited {took:.2f} s for a thread the loop's default executor had parked"


def test_the_pool_has_a_thread_for_every_transfer_the_ceilings_admit_and_room_for_the_rest():
    from app.core.transfer_admission import admitted_at_most
    for limit in list(range(-1, 130)) + [256]:
        assert off_loop.workers(limit) >= off_loop.MIN_WORKERS == 32
        assert off_loop.workers(limit) - admitted_at_most(limit) >= off_loop.HEADROOM == 12, limit
    assert off_loop.workers(16) == 32, "the default ceiling's pool changed"


def test_at_a_raised_ceiling_a_chunk_sync_is_not_kept_waiting_behind_every_admitted_transfer(monkeypatch):
    """At a ceiling of 40 the two ceilings admit 50 transfers, each of which may hold a thread here for minutes (a
    folder copy). The pool had 32 threads: those took every one, and a chunk's sync, which takes milliseconds,
    waited behind them. With every admitted transfer running, a sync is still done at once: within seconds, on a
    loaded host, while a sync queued behind the transfers waits as long as they run (until the test lets them go)."""
    from app.core.config import settings
    from app.core.transfer_admission import admitted_at_most
    monkeypatch.setattr(settings, "max_concurrent_transfers", 40)
    # A pool of its own, made at the first use below; the pool and its size are put back together afterwards.
    monkeypatch.setattr(off_loop, "_pool", None)
    monkeypatch.setattr(off_loop, "_pool_size", None)
    admitted = admitted_at_most(40)
    release = threading.Event()

    def transfer():
        assert release.wait(120)
        return "copied"

    async def scenario():
        running = [asyncio.ensure_future(off_loop.run_to_end(transfer)) for _ in range(admitted)]
        await asyncio.sleep(0.2)
        started = time.monotonic()
        try:
            synced = await asyncio.wait_for(off_loop.run_to_end(lambda: "synced"), timeout=20)
        except asyncio.TimeoutError:
            synced = None
        took = time.monotonic() - started
        release.set()
        return synced, took, await asyncio.gather(*running)

    try:
        synced, took, copied = run_coroutine(scenario())
    finally:
        release.set()
        pool = off_loop._pool
        if pool is not None:
            pool.shutdown(wait=True)
    assert off_loop.workers(40) == 62
    assert synced == "synced" and took < 10, f"the sync waited {took:.1f} s behind {admitted} transfers"
    assert copied == ["copied"] * admitted


def test_the_pool_size_reported_is_that_of_the_pool_in_use():
    """pool_size() says how many threads the pool run_to_end uses has: a test that sends more calls than that reads
    it. It stays true after the test above made a pool of its own for a raised ceiling and put the first one back."""
    assert off_loop.pool_size() == off_loop._executor()._max_workers


def test_removals_run_in_a_lane_of_their_own_a_few_at_once_and_the_pools_work_is_not_kept_waiting():
    """run_removal_to_end runs its work in threads of its own, at most REMOVAL_WORKERS at once (more wait their turn
    there), never in the pool the short work beside the transfers needs: a burst of deletions of large vaults takes
    none of that pool's threads, and work handed to run_to_end meanwhile is done at once."""
    release = threading.Event()
    lock = threading.Lock()
    running, most, names = [0], [0], []
    burst = off_loop.REMOVAL_WORKERS + 3

    def removal():
        with lock:
            running[0] += 1
            most[0] = max(most[0], running[0])
            names.append(threading.current_thread().name)
        try:
            assert release.wait(120)
        finally:
            with lock:
                running[0] -= 1
        return "removed"

    async def scenario():
        removals = [asyncio.ensure_future(off_loop.run_removal_to_end(removal)) for _ in range(burst)]
        # Until as many removals run as may, and for at least 0.3 s: a lane that let more run at once has started
        # them by then too. A loaded host only makes the first part longer.
        began = time.monotonic()
        while time.monotonic() - began < 0.3 or (most[0] < off_loop.REMOVAL_WORKERS and time.monotonic() - began < 30):
            await asyncio.sleep(0.02)
        try:
            short = await asyncio.wait_for(off_loop.run_to_end(lambda: threading.current_thread().name), timeout=20)
        except asyncio.TimeoutError:
            short = None
        at_most = most[0]
        release.set()
        return short, at_most, await asyncio.gather(*removals)

    try:
        short, at_most, removed = run_coroutine(scenario(), timeout=120)
    finally:
        release.set()
    assert removed == ["removed"] * burst
    assert at_most == off_loop.REMOVAL_WORKERS == 4
    assert names and all(name.startswith("removals") for name in names), names
    assert short is not None and short.startswith("stored-bytes"), short
