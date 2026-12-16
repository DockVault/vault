"""No test touches an event loop except through tests/_async_run.py, and that helper owns its loops.

Two failures this pins, both of which pass every local lane and fail only in CI's full suite:

  * ``asyncio.run()`` in a test module. After the browser tests a loop is left running in the main
    thread for the rest of the session, and ``asyncio.run()`` refuses there. A module that calls it
    passes while it happens to sort BEFORE ``test_ui_*`` and fails the day it is renamed, with an
    error that points at asyncio rather than at ordering.
  * ``asyncio.events._set_running_loop()`` on the main thread. The slot is thread-local and the main
    thread's belongs to Playwright's suspended dispatcher; a test that set and cleared it hung the
    session's ``browser.close()`` at teardown until the job cap -- it cost four capped CI runs.

The rule is structural and names no files: every loop primitive (``asyncio.run``,
``run_until_complete``, ``new_event_loop``, ``_set_running_loop``) lives in ``_async_run.py`` and
nowhere else under tests/. Seven modules used to carry a private "loop in a thread" helper each,
correct by discipline; now there is one, and the discipline is a test. The single lawful exception:
``asyncio.run(`` inside a ``with pytest.raises(`` block -- a test proving that it refuses.

The general form, worth writing beside it: a test that manipulates process-wide or thread-local
interpreter state must confine it to state it owns.
"""
import asyncio
import gc
import io
import re
import subprocess
import sys
import textwrap
import threading
import time
import tokenize
from pathlib import Path

import pytest

import _async_run
from _async_run import call_with_a_running_loop_in_a_worker, run_coroutine

pytestmark = pytest.mark.unit

TESTS = Path(__file__).resolve().parent
HELPER = TESTS / "_async_run.py"

_PRIMITIVES = re.compile(r"\basyncio\.run\(|\.run_until_complete\(|\bnew_event_loop\(|_set_running_loop\(")


def _code_lines(path: Path):
    """The file's lines with every comment and string token blanked, so a docstring that MENTIONS
    ``asyncio.run()`` (several do, to say why they avoid it) is not a call."""
    src = path.read_text(encoding="utf-8")
    lines = src.splitlines(keepends=True)
    try:
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type in (tokenize.COMMENT, tokenize.STRING):
                (r0, c0), (r1, c1) = tok.start, tok.end
                for r in range(r0, r1 + 1):
                    line = lines[r - 1]
                    a = c0 if r == r0 else 0
                    b = c1 if r == r1 else len(line.rstrip("\r\n"))
                    lines[r - 1] = line[:a] + " " * (b - a) + line[b:]
    except tokenize.TokenError:
        pass
    return [ln.rstrip("\r\n") for ln in lines]


def _inside_pytest_raises(lines, idx):
    """True if line ``idx`` sits inside a ``with pytest.raises(`` block: a ``with pytest.raises(``
    line above it with smaller indentation, and nothing between them dedented to that level."""
    own = len(lines[idx]) - len(lines[idx].lstrip())
    for j in range(idx - 1, -1, -1):
        ln = lines[j]
        if not ln.strip():
            continue
        indent = len(ln) - len(ln.lstrip())
        if indent >= own:
            continue                                    # a sibling or deeper: not an enclosing block
        if ln.lstrip().startswith("with ") and "pytest.raises(" in ln:
            return True
        if ln.lstrip().startswith(("def ", "class ")):
            return False
        own = indent                                    # walk out through enclosing blocks only
    return False


def _offences():
    found = []
    for path in sorted(TESTS.rglob("*.py")):
        if path == HELPER or path.name == Path(__file__).name:
            continue
        lines = _code_lines(path)
        for i, ln in enumerate(lines):
            m = _PRIMITIVES.search(ln)
            if not m:
                continue
            if m.group(0) == "asyncio.run(" and _inside_pytest_raises(lines, i):
                continue
            found.append(f"{path.relative_to(TESTS)}:{i + 1}: {ln.strip()}")
    return found


def test_no_test_touches_an_event_loop_except_through_the_one_helper():
    offences = _offences()
    assert not offences, (
        "run coroutines through tests/_async_run.py (run_coroutine / "
        "call_with_a_running_loop_in_a_worker); a private loop helper or a direct asyncio.run() "
        "passes locally and fails after the browser tests in CI:\n  " + "\n  ".join(offences)
    )


def test_the_scan_sees_a_call_but_not_a_mention_and_honours_the_one_lawful_home(tmp_path):
    # The scan's own edges, so it cannot pass by seeing nothing: a call is an offence, a docstring
    # or comment mentioning the same text is not, and asyncio.run( inside `with pytest.raises(` is
    # the one lawful home -- but not once the block has ended.
    p = tmp_path / "test_probe.py"
    p.write_text(
        '"""asyncio.run() is mentioned here."""\n'
        "import asyncio  # asyncio.run( in a comment\n"
        "def test_a():\n"
        "    with pytest.raises(RuntimeError):\n"
        "        asyncio.run(x())\n"
        "    asyncio.run(y())\n"
        "def test_b():\n"
        "    loop.run_until_complete(z())\n",
        encoding="utf-8",
    )
    lines = _code_lines(p)
    hits = [(i + 1, _PRIMITIVES.search(ln).group(0)) for i, ln in enumerate(lines) if _PRIMITIVES.search(ln)]
    assert hits == [(5, "asyncio.run("), (6, "asyncio.run("), (8, ".run_until_complete(")]
    assert _inside_pytest_raises(lines, 4) is True
    assert _inside_pytest_raises(lines, 5) is False
    assert _inside_pytest_raises(lines, 7) is False


def test_the_helper_lives_on_its_own_thread_and_never_reads_the_main_threads_slot():
    async def where():
        await asyncio.sleep(0)
        return threading.current_thread().name, threading.current_thread() is threading.main_thread()
    name, on_main = run_coroutine(where())
    assert name == "test-coroutine" and on_main is False
    # Structural: the helper's only loop primitives are on a thread it starts, and the main thread's
    # slot is never written -- the only _set_running_loop calls sit inside the worker function.
    src = HELPER.read_text(encoding="utf-8")
    assert src.count("_set_running_loop(") == 2
    worker = src[src.index("def call_with_a_running_loop_in_a_worker("):]
    inner = worker[worker.index("    def go(loop):"):worker.index("    t = _thread_with_a_loop(")]
    assert inner.count("_set_running_loop(") == 2, "the slot may be set only inside the worker thread"
    # Every thread the helper starts is a daemon: a coroutine that outlives its timeout must not
    # keep the interpreter alive at exit. Counted against the constructions, not merely present: the
    # one place a thread is made (_thread_with_a_loop), which both entry points use.
    assert src.count("threading.Thread(") == 1 and src.count("daemon=True") == 1
    assert src.count("_thread_with_a_loop(") == 3     # its definition and the two entry points'
    assert src.count("new_event_loop(") == 1, "a loop is made in one place, inside the started thread"


def test_the_helper_works_while_a_loop_is_running_in_the_calling_thread():
    # The state the browser tests leave behind, made in a worker this test owns: asyncio.run()
    # refuses there (the failure the helper exists for) and run_coroutine does not. The main
    # thread's slot is untouched throughout.
    main_slot_before = asyncio.events._get_running_loop()

    async def two():
        await asyncio.sleep(0)
        return 2

    def inside():
        refused = two()
        with pytest.raises(RuntimeError, match="running event loop"):
            asyncio.run(refused)
        refused.close()                                 # never started; do not let it warn
        return run_coroutine(two())

    assert call_with_a_running_loop_in_a_worker(inside) == 2
    assert asyncio.events._get_running_loop() is main_slot_before, "the main thread's running-loop slot was touched"


def test_an_exception_comes_back_as_itself_and_async_generators_are_shut_down():
    class Teapot(Exception):
        pass

    async def boom():
        raise Teapot()

    with pytest.raises(Teapot):
        run_coroutine(boom())

    closed = []

    async def gen():
        try:
            yield 1
            yield 2
        finally:
            closed.append(True)

    async def abandon():
        async for item in gen():
            return item                                 # abandons the generator mid-iteration

    assert run_coroutine(abandon()) == 1
    assert closed == [True], "the abandoned async generator's finally never ran"


def test_a_coroutine_that_never_finishes_is_cancelled_and_reported_not_waited_for():
    cancelled = []

    async def forever():
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.append(True)
            raise

    before = {t.name for t in threading.enumerate()}
    with pytest.raises(TimeoutError, match="did not finish"):
        run_coroutine(forever(), timeout=0.5)
    assert cancelled == [True]
    lingering = {t.name for t in threading.enumerate()} - before
    assert "test-coroutine" not in lingering, "the timed-out thread was left behind"


# A cancellation is only a request. The three bodies below refuse it in the three ways a hung test
# can: swallowing it and awaiting again, never yielding to the loop, and blocking outside Python.
# The first two must still end with their thread gone; the third cannot be ended from outside, and
# the error must then say the thread is still running rather than imply it was stopped.

@pytest.fixture
def quick_stop(monkeypatch):
    # Shorter than the helper's own, so the bodies that outlast a step do not cost its whole wait; long enough that a
    # step which does end the thread (a cancellation delivered, a stopped loop, the exception raised in it) has
    # ended it within the wait on a host as loaded as a full test run across every CPU.
    monkeypatch.setattr(_async_run, "CANCEL_GRACE", 2.0)
    monkeypatch.setattr(_async_run, "STOP_GRACE", 3.0)


def _started_since(before):
    return [t for t in threading.enumerate() if t not in before and t.is_alive()]


def test_a_coroutine_that_swallows_its_cancellation_is_still_stopped(quick_stop, caplog):
    swallowed = []

    async def stubborn():
        while True:
            try:
                await asyncio.sleep(3600)
            except asyncio.CancelledError:
                swallowed.append(True)

    before = set(threading.enumerate())
    with pytest.raises(TimeoutError, match="did not finish") as caught:
        run_coroutine(stubborn(), timeout=0.3)
    said = str(caught.value)
    del caught                                          # its traceback holds the task until it goes
    assert swallowed == [True], "the cancellation was never delivered"
    assert "still running" not in said and "arbitrary point" not in said
    assert _started_since(before) == [], "the thread of a coroutine that swallowed its cancellation was left running"
    # Its task stays pending in the closed loop. Collected later, it must not log "Task was destroyed but it is
    # pending" into whichever test runs then.
    caplog.clear()
    with caplog.at_level("ERROR", logger="asyncio"):
        gc.collect()
    assert [r.getMessage() for r in caplog.records if r.name == "asyncio"] == []


def test_a_coroutine_that_never_yields_to_its_loop_is_still_stopped(quick_stop):
    entered = []

    async def busy():
        entered.append(True)
        while True:
            try:
                time.sleep(0.01)                        # never awaits: the loop cannot cancel it
            except Exception:                           # a retry loop: only what is not an Exception ends it
                pass

    before = set(threading.enumerate())
    with pytest.raises(TimeoutError, match="did not finish") as caught:
        run_coroutine(busy(), timeout=0.3)
    assert entered == [True]
    assert "still running" not in str(caught.value)
    assert "stopped by an exception raised at an arbitrary point" in str(caught.value)
    assert "a lock it held may still be held" in str(caught.value)
    assert _started_since(before) == [], "the thread of a coroutine that never yields was left running"


def test_a_worker_that_never_returns_is_still_stopped(quick_stop):
    def busy():
        while True:
            try:
                time.sleep(0.01)
            except Exception:                           # a retry loop: only what is not an Exception ends it
                pass

    before = set(threading.enumerate())
    with pytest.raises(TimeoutError, match="did not finish") as caught:
        call_with_a_running_loop_in_a_worker(busy, timeout=0.3)
    assert "still running" not in str(caught.value)
    assert "stopped by an exception raised at an arbitrary point" in str(caught.value)
    assert _started_since(before) == [], "the worker's thread was left running"


def test_a_thread_blocked_outside_python_is_reported_as_still_running(quick_stop):
    release = threading.Event()
    before = set(threading.enumerate())
    try:
        with pytest.raises(TimeoutError, match=r"could not be stopped \(it is blocked outside Python, or it caught "
                           r"the exception\) and is still running"):
            call_with_a_running_loop_in_a_worker(lambda: release.wait(60), timeout=0.3)
    finally:
        release.set()                                   # the wait returns; the pending stop then ends it
    for t in _started_since(before):
        t.join(5)
    assert _started_since(before) == [], "the worker did not end once its wait returned"


# The one that cannot be ended must still not hold the run: a process whose run timed out with a thread left blocked
# outside Python ends when its main thread does, as a test process at the end of a run does.
_LEFT_RUNNING = """
import importlib.util
import sys
import threading

spec = importlib.util.spec_from_file_location("_async_run", sys.argv[1])
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
helper.CANCEL_GRACE = helper.STOP_GRACE = 0.2
never = threading.Event()


async def blocked():
    never.wait()                                    # holds its loop's thread outside Python: nothing can stop it


for run in (lambda: helper.run_coroutine(blocked(), timeout=0.3),
            lambda: helper.call_with_a_running_loop_in_a_worker(never.wait, timeout=0.3)):
    try:
        run()
    except TimeoutError as exc:
        print("said:", exc)
    else:
        sys.exit("a run that never ends returned")
print("left running:", sum(t.is_alive() for t in threading.enumerate() if t.name.startswith("test-")))
"""


def test_a_thread_left_running_never_holds_the_process_at_its_exit(tmp_path):
    # Mutation: either helper's thread made a non-daemon one: the process waits for it at its exit, forever, and the
    # run below is ended by its timeout: caught here.
    script = tmp_path / "left_running.py"
    script.write_text(textwrap.dedent(_LEFT_RUNNING), encoding="utf-8")
    started = time.monotonic()
    done = subprocess.run([sys.executable, "-I", str(script), str(HELPER)], capture_output=True, text=True,
                          timeout=30)
    took = time.monotonic() - started
    assert done.returncode == 0, done.stderr
    said = [line for line in done.stdout.splitlines() if line.startswith("said:")]
    assert len(said) == 2 and all("could not be stopped" in line and "still running" in line for line in said), said
    assert "left running: 2" in done.stdout, done.stdout
    assert took < 25, f"the process took {took:.1f} s to end"
