"""The ONE place a test runs a coroutine, or touches an event loop at all.

``asyncio.run()`` refuses when an event loop is already running in the calling thread -- and after
the browser tests (Playwright's sync API) have run in a session, one IS: it stays behind in the main
thread for the rest of the process. So a module that sorts after ``test_ui_*`` and calls
``asyncio.run()`` passes every local lane (which deselect the browser tests) and fails only in CI's
full suite, with an error that points at asyncio rather than at ordering. And the running-loop slot
is THREAD-LOCAL: the main thread's belongs to Playwright's suspended dispatcher for the rest of the
session, and a test that set and then cleared it hung the session's ``browser.close()`` at teardown
until the job cap -- twice.

The general form: a test that manipulates process-wide or thread-local interpreter state must
confine it to state it owns. A loop this module makes lives on a thread this module makes, so the
main thread's state is never read, never written, and never depended on. Every test module uses
these entry points; none carries a loop helper of its own (tests/test_async_discipline.py holds
that structurally), so the rules above are enforced in one implementation rather than remembered
in seven.
"""
import asyncio
import ctypes
import sys
import threading
import traceback
import warnings

DEFAULT_TIMEOUT = 60.0

# How long each step of stopping an overdue thread waits for it to end (see _stop_overdue).
CANCEL_GRACE = 5.0
STOP_GRACE = 2.0

# Making an event loop takes milliseconds. On Windows there is a way for it to wait forever: the loop's
# self-pipe is a socket.socketpair(), which Windows lacks, so the standard library makes one from a loopback
# TCP connection (socket._fallback_socketpair): a non-blocking connect to a listener of its own, then accept()
# with no timeout. A connect that fails after it returned (Windows reports some connect errors late) never
# reaches the listener, and accept() waits in C, where nothing can stop it. Whether that is what stopped the
# Windows lane in CI is not confirmed; the error an overdue thread gives now says where it waits, so the next
# one will tell. So the loop is made before the body's clock starts, within MAKE_GRACE seconds; a thread still
# making one is left (a daemon, waiting on its own sockets) and the loop is made in a fresh thread, up to
# MAKE_ATTEMPTS times. Each attempt given up is reported as a warning that says where it waits.
MAKE_GRACE = 10.0
MAKE_ATTEMPTS = 3


class Abandoned(BaseException):
    """Raised inside a worker thread that outlived its timeout and every gentler way of ending it.

    A BaseException, so code under test that catches ``Exception`` does not swallow it."""


def _raise_in(thread):
    """Ask the interpreter to raise ``Abandoned`` in ``thread`` at its next Python instruction.

    It cannot interrupt a call blocked outside Python (a lock wait, a socket read); it lands when
    that call returns."""
    tid = ctypes.c_ulong(thread.ident)
    if ctypes.pythonapi.PyThreadState_SetAsyncExc(tid, ctypes.py_object(Abandoned)) > 1:
        ctypes.pythonapi.PyThreadState_SetAsyncExc(tid, None)  # never expected; undo rather than hit others


STOPPED, FORCED, RUNNING = "stopped", "forced", "running"


def _stop_overdue(thread, loop=None, task=None):
    """End a worker thread that outlived its timeout, gentlest step first, and say how it ended.

    1. Cancel the task: a coroutine that honours cancellation ends here (STOPPED).
    2. Stop the loop: a coroutine that swallows the cancellation and awaits again ends here (STOPPED). Its task
       is left pending in a closed loop; it is marked so that collecting it later logs nothing into whichever
       test is running then.
    3. Raise ``Abandoned`` in the thread: code that never yields to the loop ends here (FORCED). The exception
       lands between any two instructions, also after a lock was taken and before it is released, so the
       thread may end holding a lock that later code in the run waits on.
    A call blocked outside Python, or code that catches the exception, can outlast all three (RUNNING). The
    caller says which in its error.
    """
    def soon(callback):
        try:
            loop.call_soon_threadsafe(callback)
        except RuntimeError:                            # the loop closed meanwhile: the thread is ending
            pass

    if loop is not None and task is not None:
        soon(task.cancel)
        thread.join(CANCEL_GRACE)
        if not thread.is_alive():
            return STOPPED
        task._log_destroy_pending = False               # it stays pending once the loop is stopped
        soon(loop.stop)
        thread.join(STOP_GRACE)
        if not thread.is_alive():
            return STOPPED
    _raise_in(thread)
    thread.join(STOP_GRACE)
    return RUNNING if thread.is_alive() else FORCED


def _where(thread):
    """Where ``thread`` is now: its innermost Python frames, as a traceback prints them; '' when it has ended.

    A thread blocked outside Python (a lock wait, a socket call) shows the line that made the call."""
    frame = sys._current_frames().get(thread.ident) if thread.ident is not None else None
    if frame is None:
        return ""
    return "".join(traceback.format_stack(frame)[-6:]).rstrip()


def _overdue(what, timeout, how, where=""):
    """The ``TimeoutError`` for an overdue worker, saying how its thread ended, or that it did not, and, when
    it is still running, where it waits."""
    said = f"{what} did not finish within {timeout} s"
    if how == FORCED:
        return TimeoutError(said + ", and its thread was stopped by an exception raised at an arbitrary point "
                            "in it: a lock it held may still be held, so a failure or a hang later in this run "
                            "may come from this test")
    if how == RUNNING:
        return TimeoutError(said + ", and its thread could not be stopped (it is blocked outside Python, or it "
                            "caught the exception) and is still running"
                            + (f"; it waits here:\n{where}" if where else ""))
    return TimeoutError(said)


def _thread_with_a_loop(name, run):
    """Start a daemon thread that makes an event loop and calls ``run(loop)`` with it; return the thread once
    the loop is made.

    The loop is made within MAKE_GRACE seconds or in another thread (see MAKE_GRACE). A thread that makes its
    loop after it was given up closes it and returns without calling ``run``, so ``run`` is called once at most.
    ``TimeoutError`` names where the last attempt waits when no attempt made a loop."""
    lock = threading.Lock()                             # one decision, under it, per attempt: made or given up
    current = [0]
    failed = []
    last = None
    for attempt in range(1, MAKE_ATTEMPTS + 1):
        made = threading.Event()

        def go(mine=attempt, made=made):
            try:
                loop = asyncio.new_event_loop()
            except BaseException as e:  # noqa: BLE001 -- the caller's, if this attempt is still the one
                with lock:
                    if current[0] == mine:
                        failed.append(e)
                        made.set()
                return
            with lock:
                kept = current[0] == mine
                if kept:
                    made.set()
            if not kept:
                loop.close()
                return
            run(loop)

        with lock:
            current[0] = attempt
        last = threading.Thread(target=go, name=name, daemon=True)
        last.start()
        made.wait(MAKE_GRACE)
        with lock:
            if failed:
                raise failed[0]
            if made.is_set():
                return last
            current[0] = 0                              # given up: if it makes its loop later, it closes it
        # Said even when a later attempt makes its loop: the run then passes, and this is the only trace of
        # the lost seconds and the thread left waiting, and of where it waits.
        warnings.warn(f"making an event loop: attempt {attempt} of {MAKE_ATTEMPTS} did not finish within "
                      f"{MAKE_GRACE} s and was given up (its daemon thread is left); it waits here:\n{_where(last)}",
                      RuntimeWarning, stacklevel=3)
    raise TimeoutError(f"no event loop could be made in {MAKE_ATTEMPTS} attempts of {MAKE_GRACE} s each "
                       f"(on Windows, the loop's self-pipe waits in accept()); the last attempt waits here:\n"
                       f"{_where(last)}")


def run_coroutine(coro, timeout=DEFAULT_TIMEOUT):
    """Run ``coro`` to completion on a fresh loop in a thread of its own and return its result.

    An exception inside the coroutine comes back as itself, on the caller's thread. The loop's
    async generators are shut down before it closes, because abandoning one mid-iteration is
    exactly what a refusal path under test does, and its ``finally`` must run. If the coroutine has
    not finished within ``timeout`` seconds its thread is stopped (``_stop_overdue``) and
    ``TimeoutError`` is raised here: a test never blocks the run unbounded. The error says when the
    thread had to be stopped by force (a lock it held may still be held), and when it could not be
    stopped at all and is still running.
    """
    box = {}
    started = threading.Event()

    def go(loop):
        box["loop"] = loop
        try:
            task = loop.create_task(coro)
            box["task"] = task
            started.set()
            box["value"] = loop.run_until_complete(task)
        except BaseException as e:  # noqa: BLE001 -- re-raised in the caller's thread below
            box["error"] = e
        finally:
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            finally:
                loop.close()

    try:
        t = _thread_with_a_loop("test-coroutine", go)
    except BaseException:
        coro.close()                                    # never started: no "never awaited" warning later
        raise
    t.join(timeout)
    if t.is_alive():
        started.wait(1)
        how = _stop_overdue(t, box.get("loop"), box.get("task"))
        raise _overdue("the async body", timeout, how, _where(t))
    if "error" in box:
        raise box["error"]
    return box["value"]


def call_with_a_running_loop_in_a_worker(fn, timeout=DEFAULT_TIMEOUT):
    """Call ``fn()`` on a worker thread whose running-loop slot is set, and return its result.

    This is the state the browser tests leave in the MAIN thread for the rest of a session, made
    on purpose so a test can prove its own code copes with it -- in a thread this helper owns, so
    the main thread's slot is never touched. The slot is cleared and the loop closed before the
    thread ends; the caller may assert the main thread's slot is what it was. A ``fn`` still running
    after ``timeout`` seconds is stopped as ``run_coroutine`` stops an overdue thread.
    """
    box = {}

    def go(loop):
        asyncio.events._set_running_loop(loop)          # THIS thread's slot only
        try:
            box["value"] = fn()
        except BaseException as e:  # noqa: BLE001 -- re-raised in the caller's thread below
            box["error"] = e
        finally:
            asyncio.events._set_running_loop(None)
            loop.close()

    t = _thread_with_a_loop("test-running-loop-worker", go)
    t.join(timeout)
    if t.is_alive():
        how = _stop_overdue(t)
        raise _overdue("the worker", timeout, how, _where(t))
    if "error" in box:
        raise box["error"]
    return box["value"]
