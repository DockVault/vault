"""The rendered preview's time limit (app/core/preview_render.py, render_preview_document_within_limit), offline.

Some Markdown files within the preview's size cap take the parser minutes: many links on one line, one link per
line, many images. A render ran in a worker thread, and a thread cannot be stopped, so a few such previews held
every worker. Each render now runs in a process of its own that is killed at the time limit: the preview answers as
one that is not available (400, "Rendered preview is not available for this file."), the worker is free again, the
process is gone, and the event is logged once without the file's content or name. A process left alone (its server
gone) ends itself a little after its limit. It gets none of the server's environment. A render that finds no place or
no turn in time says nothing about its file: it is answered as busy (503, with the time to come back).

Ten ordinary Markdown files render byte for byte as they did before the limit, here and through the vault's route:
tests/fixtures/preview-render/ordinary-markdown.json holds each file with the document the unchanged render made of
it (sanitised, as before). tests/test_case_reading.py drives a compliance case's preview the same way.
"""
import json
import logging
import os
import sys
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core import preview_render as pr

pytestmark = pytest.mark.unit

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "preview-render" / "ordinary-markdown.json"
ORDINARY = json.loads(FIXTURE.read_text(encoding="utf-8"))

# Measured at over 90 s each, at the size cap, with both Markdown releases of the image's recent lines (3.10, 3.11).
SLOW = "[a](http://x) " * 40000

# Seconds past a limit an answer may take: starting the render's process and killing it, on a host as loaded as a
# full test run across every CPU makes it (a process's start alone took seconds there). Well short of SLOW's render,
# so a render that was not stopped at its limit still fails by far; that each render is given exactly its limit is
# read from what its process is given (_record_processes), not from the clock.
MARGIN = 15.0

# The time limit of a render these tests expect to finish: what an ordinary file renders to is the point of those
# tests, not how fast its process starts on a loaded host. The tests under "the limit" stop slow renders at the
# server's own limit and at short ones.
ORDINARY_LIMIT = 60.0


def _record_processes(monkeypatch, limits=None):
    """Every render process started from now on, as it is started. With ``limits``, a list: each process's own limit
    (the last argument of its command) and the time limit it is given to answer in (the timeout of its first wait,
    the one that sends it the file; a process killed at its limit is waited for again, without one), as (own limit,
    time limit), in the order they are given. Each process's ``kills``: when the server killed it, one entry a kill."""
    started = []
    real = pr._start_render_process

    def start(command):
        process = real(command)
        started.append(process)
        if limits is not None:
            wait = process.communicate
            calls = []

            def communicate(input=None, timeout=None):
                if not calls:
                    limits.append((float(command[-1]), timeout))
                calls.append(timeout)
                return wait(input, timeout)

            process.communicate = communicate
        kill = process.kill
        process.kills = []

        def killed():
            process.kills.append(time.monotonic())
            return kill()

        process.kill = killed
        return process

    monkeypatch.setattr(pr, "_start_render_process", start)
    return started


def _given(limit):
    """What a render with time limit ``limit`` gives its process: (own limit, time limit)."""
    return (limit + pr._OWN_LIMIT_GRACE_SECONDS, limit)


def _still_running(process) -> bool:
    """Whether the operating system still runs the process: asked of the system, not of Popen's record."""
    if os.name == "nt":
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, process.pid)   # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            assert kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            return code.value == 259                                # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(process.pid, 0)
    except ProcessLookupError:
        return False
    return True


def _stop_left_over(started):
    """A test that fails must not leave a render process behind."""
    for process in started:
        if process.poll() is None:
            process.kill()
            process.communicate()


class _Places(threading.BoundedSemaphore):
    """The places of the renders that run at once, recording the wait each acquire is given."""

    def __init__(self, count):
        super().__init__(count)
        self.waits = []

    def acquire(self, blocking=True, timeout=None):
        self.waits.append(timeout)
        return super().acquire(blocking, timeout)


def _set_places(monkeypatch, count):
    """Renders run ``count`` at once for this test, whatever the host's CPUs."""
    places = _Places(count)
    monkeypatch.setattr(pr, "_places", places)
    return places


def _assert_place_given_back(places):
    """The one place of ``places`` is free again: the render gave it back however it ended."""
    assert places.acquire(timeout=0), "the render kept its place"
    places.release()


# --------------------------------------------------------------------------- what an ordinary file renders to

def test_the_fixture_holds_ten_ordinary_markdown_files_each_once():
    assert len(ORDINARY) == 10
    assert len({case["name"] for case in ORDINARY}) == 10
    assert all(case["name"].endswith(".md") and case["markdown"] and case["document"] for case in ORDINARY)


@pytest.mark.parametrize("case", ORDINARY, ids=[case["name"] for case in ORDINARY])
def test_an_ordinary_markdown_file_renders_byte_for_byte_as_it_did_before_the_limit(case):
    expected = case["document"].encode("utf-8")
    here, kind_here = pr.render_preview_document(case["markdown"], case["name"])
    there, kind_there = pr.render_preview_document_within_limit(case["markdown"], case["name"],
                                                                time_limit=ORDINARY_LIMIT)
    assert (kind_here, kind_there) == ("markdown", "markdown")
    assert here.encode("utf-8") == expected
    assert there.encode("utf-8") == expected


def test_the_sanitising_still_follows_the_render():
    """The frozen documents were sanitised after the render; the fixture keeps the proof of it."""
    unicode_case = next(case for case in ORDINARY if case["name"] == "unicode.md")
    assert "<script>alert(1)</script>" in unicode_case["markdown"]
    assert "<script" not in unicode_case["document"] and "onclick" not in unicode_case["document"]
    assert "<b>bold</b>" in unicode_case["document"]


@pytest.mark.parametrize("text, filename, kind", [
    ("def add(a, b):\n    return a + b\n", "add.py", None),
    ("<h2>Doc</h2><iframe src='//x'></iframe><b>bold</b>", "page.html", None),
    ("plain <text> & more", "notes.txt", None),
    ("# forced\n\n*text*", "notes.txt", "markdown"),
    ("# " + "x" * (pr.MAX_PREVIEW_CHARS + 10), "big.md", None),          # truncated, with its note
    ("a lone surrogate \ud800 in a name", "odd.md", None),
    ("", "empty.md", None),
], ids=["code", "html", "text", "forced-markdown", "truncated", "lone-surrogate", "empty"])
def test_every_kind_answers_what_a_render_here_answers(text, filename, kind):
    assert pr.render_preview_document_within_limit(text, filename, kind, time_limit=ORDINARY_LIMIT) == (
        pr.render_preview_document(text, filename, kind))


# --------------------------------------------------------------------------- the limit

def test_a_slow_markdown_file_answers_not_available_at_the_limit_and_says_so_once_without_its_content(
        monkeypatch, caplog):
    limits = []
    started = _record_processes(monkeypatch, limits)
    marker = "a-line-of-the-file-that-is-never-logged"
    caplog.set_level(logging.DEBUG, logger=pr.__name__)
    limit = pr.PREVIEW_RENDER_TIME_LIMIT_SECONDS
    assert limit == 5.0
    try:
        began = time.monotonic()
        with pytest.raises(pr.PreviewNotAvailable) as raised:
            pr.render_preview_document_within_limit(marker + "\n\n" + SLOW, "private-name.md")
        took = time.monotonic() - began
        [process] = started
        assert len(process.kills) == 1, "the render's process was not killed once at the limit; it ended by its own"
        assert process.returncode is not None and not _still_running(process)
    finally:
        _stop_left_over(started)
    assert str(raised.value) == pr.PREVIEW_NOT_AVAILABLE == "Rendered preview is not available for this file."
    assert limits == [_given(limit)], limits
    assert limit - 0.05 <= took < limit + MARGIN, took
    records = [record for record in caplog.records if record.name == pr.__name__]
    assert len(records) == 1, [record.getMessage() for record in records]
    said = records[0].getMessage()
    assert "time limit of 5 s" in said and "markdown" in said, said
    assert marker not in said and "private-name" not in said and "http://x" not in said, said


def test_the_render_process_is_killed_at_the_limit_not_left_to_run(monkeypatch):
    places = _set_places(monkeypatch, 1)
    limits = []
    started = _record_processes(monkeypatch, limits)
    outcome = {}

    def call():
        try:
            pr.render_preview_document_within_limit(SLOW, "slow.md", time_limit=1.0)
        except pr.PreviewNotAvailable as exc:
            outcome["answer"] = exc

    worker = threading.Thread(target=call, daemon=True)
    try:
        worker.start()
        worker.join(1.0 + MARGIN)
        assert not worker.is_alive(), "the caller was still held past the limit"
        assert isinstance(outcome.get("answer"), pr.PreviewNotAvailable)
        assert limits == [_given(1.0)], limits
        [process] = started
        assert len(process.kills) == 1, "the render's process was not killed once at the limit; it ended by its own"
        assert process.returncode is not None, "the render's process was not ended and waited for"
        assert not _still_running(process), "the render's process still runs"
    finally:
        _stop_left_over(started)
        worker.join(10)
    _assert_place_given_back(places)


def test_an_error_while_waiting_ends_the_render_process(monkeypatch):
    class Interrupted(Exception):
        pass

    started = []
    real = pr._start_render_process

    def start(command):
        process = real(command)
        started.append(process)
        wait = process.communicate

        def communicate(input=None, timeout=None):
            if timeout is not None:
                raise Interrupted()
            return wait(input, timeout)

        process.communicate = communicate
        return process

    monkeypatch.setattr(pr, "_start_render_process", start)
    places = _set_places(monkeypatch, 1)
    try:
        with pytest.raises(Interrupted):
            pr.render_preview_document_within_limit(SLOW, "slow.md", time_limit=30)
        [process] = started
        assert process.returncode is not None and not _still_running(process)
    finally:
        _stop_left_over(started)
    _assert_place_given_back(places)


def test_a_render_process_left_alone_ends_itself_after_its_own_limit(monkeypatch):
    """The server kills its render process at the limit; one whose server went away ends itself a little after."""
    monkeypatch.setattr(pr, "_OWN_LIMIT_GRACE_SECONDS", 1.0)
    command = pr._render_process_command(1.0)                     # ends itself 2 s after it starts
    assert command[:4] == [sys.executable, "-I", "-B", os.path.abspath(pr.__file__)] and command[-1] == "2.0"
    process = pr._start_render_process(command)
    try:
        process.stdin.write(json.dumps({"text": SLOW, "filename": "slow.md", "kind": None}).encode("ascii"))
        process.stdin.close()
        # The process starts its own clock after its imports, which take seconds on a busy runner; the slow
        # render takes minutes, so a longer wait still tells a process that ended itself from one that finished.
        assert process.wait(timeout=2.0 + MARGIN + 8.0) != 0
        assert not _still_running(process)
    finally:
        _stop_left_over([process])


def test_a_render_process_gets_none_of_the_servers_environment(monkeypatch):
    monkeypatch.setenv("SECRET_KEY", "a-secret-no-parser-needs")
    monkeypatch.setenv("DATABASE_URL", "postgresql://someone:a-password@db/vault")
    process = pr._start_render_process([sys.executable, "-I", "-c",
                                        "import os, sys; sys.stdout.write(' '.join(sorted(os.environ)))"])
    output, _ = process.communicate(b"", timeout=30)
    names = set(output.decode("ascii").split())
    assert "SECRET_KEY" not in names and "DATABASE_URL" not in names, names
    assert set(pr._render_process_environment()) <= {"PATH", "SYSTEMROOT", "LD_LIBRARY_PATH"}


@pytest.mark.parametrize("command, said", [
    ([sys.executable, "-I", "-c", "import sys; sys.exit(1)"], "exit code 1"),
    ([sys.executable, "-I", "-c", "print('not an answer')"], "could not be read"),
    ([sys.executable, "-I", "-c", "print('{\"html\": 1, \"kind\": \"markdown\"}')"], "could not be read"),
    ([sys.executable, "-I", "-c", "print('{\"html\": \"<p>x</p>\", \"kind\": \"script\"}')"], "could not be read"),
    ([str(Path(sys.executable).parent / "no-such-interpreter")], "could not start"),
], ids=["exit-code", "not-json", "wrong-shape", "unknown-kind", "cannot-start"])
def test_a_render_process_that_fails_answers_not_available_once_logged(monkeypatch, caplog, command, said):
    monkeypatch.setattr(pr, "_render_process_command", lambda time_limit: command)
    places = _set_places(monkeypatch, 1)
    caplog.set_level(logging.DEBUG, logger=pr.__name__)
    with pytest.raises(pr.PreviewNotAvailable):
        pr.render_preview_document_within_limit("# secret heading", "secret-name.md", time_limit=30)
    messages = [record.getMessage() for record in caplog.records if record.name == pr.__name__]
    assert len(messages) == 1 and said in messages[0], messages
    assert "secret" not in messages[0], messages
    _assert_place_given_back(places)


def test_a_render_process_is_sent_the_file_up_to_one_character_past_the_cap_and_no_more(monkeypatch):
    """The process truncates the text itself, so it needs no more than one character past the cap to truncate as a
    render here would; the rest of a larger file (the routes read up to 2 MiB) stays off the pipe."""
    reports_length = ("import json, sys; text = json.loads(sys.stdin.buffer.read())['text']; "
                      "sys.stdout.write(json.dumps({'html': str(len(text)), 'kind': 'text'}))")
    monkeypatch.setattr(pr, "_render_process_command", lambda time_limit: [sys.executable, "-I", "-c", reports_length])
    places = _set_places(monkeypatch, 1)
    big = "x" * (4 * pr.MAX_PREVIEW_CHARS)
    assert pr.render_preview_document_within_limit(big, "big.txt", time_limit=30) == (
        str(pr.MAX_PREVIEW_CHARS + 1), "text")
    assert pr.render_preview_document_within_limit("small", "small.txt", time_limit=30) == ("5", "text")
    _assert_place_given_back(places)


# --------------------------------------------------------------------------- renders that run at once

def test_no_more_render_processes_run_at_once_than_there_are_places(monkeypatch):
    """With more render processes than CPUs they shared them, and an ordinary file that renders well within the limit
    alone passed it; so at most one render runs per place (one per CPU the server may use), and more wait."""
    _set_places(monkeypatch, 2)
    started, others_running = [], []
    real = pr._start_render_process
    lock = threading.Lock()

    def start(command):
        with lock:
            # A process's returncode is set once it is ended and waited for, before its render gives its place back.
            others_running.append(sum(1 for process in started if process.returncode is None))
            process = real(command)
            started.append(process)
        return process

    monkeypatch.setattr(pr, "_start_render_process", start)
    answers = []

    def call():
        try:
            pr.render_preview_document_within_limit(SLOW, "slow.md", time_limit=1.0)
        except pr.PreviewNotAvailable as exc:
            answers.append(exc)

    workers = [threading.Thread(target=call, daemon=True) for _ in range(4)]
    try:
        for worker in workers:
            worker.start()
        deadline = time.monotonic() + 2 * (1.0 + MARGIN) + MARGIN
        for worker in workers:
            worker.join(max(0.0, deadline - time.monotonic()))
        assert not any(worker.is_alive() for worker in workers), "a render was still held"
        assert len(answers) == 4 and len(started) == 4, (answers, started)
        assert max(others_running) <= 1, f"render processes ran at once beyond the places: {others_running}"
        assert not any(_still_running(process) for process in started)
    finally:
        _stop_left_over(started)
        for worker in workers:
            worker.join(10)


def test_a_render_that_waited_for_a_place_still_has_its_whole_time_limit(monkeypatch):
    """The time limit starts with the render's own process: a wait for a place does not use it up, so an ordinary
    file behind a slow one renders as before. The slow one holds the only place until its limit, HOLD; the ordinary
    one waits for about all of that, and its process is still given the whole of its own time limit (a limit counted
    from the call would give it HOLD less). Its limit is long, so its process, started on a host as loaded as a full
    test run makes it, has the time it has on a server."""
    hold = 2.0
    places = _set_places(monkeypatch, 1)
    limits = []
    started = _record_processes(monkeypatch, limits)
    case = next(case for case in ORDINARY if case["name"] == "readme.md")
    outcome = {}

    def slow():
        try:
            pr.render_preview_document_within_limit(SLOW, "slow.md", time_limit=hold)
        except pr.PreviewNotAvailable as exc:
            outcome["slow"] = exc

    holder = threading.Thread(target=slow, daemon=True)
    try:
        holder.start()
        deadline = time.monotonic() + 30
        while not started and time.monotonic() < deadline:
            time.sleep(0.01)
        assert started, "the slow render did not start"
        began = time.monotonic()
        # Its wait for the place is about HOLD, under the wait limit given; the wait limit is not what this test is
        # about.
        document, kind = pr.render_preview_document_within_limit(case["markdown"], case["name"],
                                                                 time_limit=ORDINARY_LIMIT, wait_limit=ORDINARY_LIMIT)
        took = time.monotonic() - began
        holder.join(hold + MARGIN)
        assert not holder.is_alive()
    finally:
        _stop_left_over(started)
        holder.join(10)
    assert isinstance(outcome.get("slow"), pr.PreviewNotAvailable)
    assert kind == "markdown" and document.encode("utf-8") == case["document"].encode("utf-8")
    assert took >= 0.75 * hold, f"the ordinary render did not wait for the slow one's place ({took} s)"
    assert limits == [_given(hold), _given(ORDINARY_LIMIT)], limits
    assert len(started) == 2 and not any(_still_running(process) for process in started)
    _assert_place_given_back(places)


def test_a_render_that_finds_no_place_within_the_wait_limit_is_answered_as_busy_without_a_process(
        monkeypatch, caplog):
    places = _set_places(monkeypatch, 1)
    started = _record_processes(monkeypatch)
    caplog.set_level(logging.DEBUG, logger=pr.__name__)
    assert pr.PREVIEW_RENDER_WAIT_LIMIT_SECONDS == 5.0
    assert places.acquire(timeout=0)                              # every place is taken
    outcome = {}

    def call():
        began = time.monotonic()
        try:
            pr.render_preview_document_within_limit("# secret heading", "secret-name.md", wait_limit=0.5)
        except Exception as exc:
            outcome["answer"] = exc
        outcome["took"] = time.monotonic() - began

    worker = threading.Thread(target=call, daemon=True)
    try:
        worker.start()
        worker.join(0.5 + MARGIN)
        assert not worker.is_alive(), "the render waited for a place past its wait limit"
    finally:
        places.release()
        worker.join(10)
        _stop_left_over(started)
    _assert_busy(outcome.get("answer"), short_of=pr.NO_PLACE)
    assert places.waits[:2] == [0, 0.5], places.waits                 # the test's own take, then the render's wait
    assert 0.45 <= outcome["took"] < 0.5 + MARGIN, outcome["took"]
    assert started == [], "a render process was started without a place"
    # The busy answer writes the log's line, once in a while (api_server.py _log_busy).
    assert [record for record in caplog.records if record.name == pr.__name__] == []
    _assert_place_given_back(places)


def _assert_busy(answer, *, short_of):
    """The answer of whatever finds the vault busy, never one that says the file cannot be shown."""
    from app.core import hash_slots
    assert isinstance(answer, hash_slots.Busy), repr(answer)
    assert answer.status_code == 503 and int(answer.headers["Retry-After"]) > 0
    assert answer.short_of == short_of and "not available" not in str(answer.detail)


def test_an_ordinary_render_gives_its_place_back(monkeypatch):
    places = _set_places(monkeypatch, 1)
    case = next(case for case in ORDINARY if case["name"] == "table.md")
    for _ in range(2):
        document, _kind = pr.render_preview_document_within_limit(case["markdown"], case["name"], wait_limit=0,
                                                                  time_limit=ORDINARY_LIMIT)
        assert document.encode("utf-8") == case["document"].encode("utf-8")
    _assert_place_given_back(places)


def _set_turns(monkeypatch, count):
    """Password hashes run ``count`` at once for this test, counted by this process alone."""
    from app.core import hash_slots
    turns = hash_slots._Turns(count, None)
    monkeypatch.setattr(hash_slots, "_turns", turns)
    return turns


def test_a_render_runs_on_a_turn_of_the_password_hashes_and_gives_it_back(monkeypatch):
    """A render beside a hash was more than a small vault's memory held: on one turn they run one after the other."""
    places, turns = _set_places(monkeypatch, 1), _set_turns(monkeypatch, 1)
    real, free_meanwhile = pr._render_in_a_process_of_its_own, []

    def rendering(*args):
        free_meanwhile.append(turns.try_take())
        return real(*args)

    monkeypatch.setattr(pr, "_render_in_a_process_of_its_own", rendering)
    pr.render_preview_document_within_limit("# heading", "a.md", time_limit=ORDINARY_LIMIT)
    assert free_meanwhile == [None], "a hash could run beside the render"
    index = turns.try_take()
    assert index is not None, "the render kept its turn"
    turns.give_back(index)
    _assert_place_given_back(places)


def test_a_render_that_gets_no_turn_is_answered_as_busy_without_a_process(monkeypatch, caplog):
    places, turns = _set_places(monkeypatch, 1), _set_turns(monkeypatch, 1)
    started = _record_processes(monkeypatch)
    caplog.set_level(logging.DEBUG, logger=pr.__name__)
    index = turns.try_take()                                      # a hash runs
    try:
        with pytest.raises(Exception) as raised:
            pr.render_preview_document_within_limit("# secret heading", "secret-name.md", wait_limit=0.3)
    finally:
        turns.give_back(index)
    _assert_busy(raised.value, short_of=None)                     # none named: the log says that it was a turn
    assert started == []
    assert [record for record in caplog.records if record.name == pr.__name__] == []
    _assert_place_given_back(places)


def test_there_are_never_more_renders_at_once_than_turns(monkeypatch):
    """So that a person who signs in on a vault with one turn waits for one render at most, not for one per CPU."""
    monkeypatch.setattr(pr, "_places", None)
    monkeypatch.setattr(pr, "render_places", lambda cgroup_root=None: 8)
    _set_turns(monkeypatch, 1)
    places = pr._render_places()
    assert places.acquire(timeout=0) and not places.acquire(timeout=0)


def test_the_places_are_made_once_at_the_first_render_from_the_cpus_the_server_may_use(monkeypatch):
    monkeypatch.setattr(pr, "_places", None)
    _set_turns(monkeypatch, 8)
    monkeypatch.setattr(pr, "render_places", lambda cgroup_root=None: 3)
    places = pr._render_places()
    assert pr._render_places() is places
    assert all(places.acquire(timeout=0) for _ in range(3)) and not places.acquire(timeout=0)
    for _ in range(3):
        places.release()


@pytest.mark.parametrize("files, quota", [
    ({"cpu.max": "200000 100000\n"}, 2),                          # cpus: 2.0, as in the compose files
    ({"cpu.max": "150000 100000\n"}, 2),                          # a part of a CPU counts as one
    ({"cpu.max": "50000 100000\n"}, 1),
    ({"cpu.max": "max 100000\n"}, None),                          # no limit
    ({"cpu.max": "not a limit\n"}, None),
    ({"cpu/cpu.cfs_quota_us": "300000\n", "cpu/cpu.cfs_period_us": "100000\n"}, 3),     # the first version
    ({"cpu/cpu.cfs_quota_us": "-1\n", "cpu/cpu.cfs_period_us": "100000\n"}, None),
    ({}, None),                                                   # no control group shown (not Linux)
], ids=["two", "one-and-a-half", "half", "no-limit", "unreadable", "v1-three", "v1-no-limit", "none"])
def test_a_containers_cpu_limit_is_read_from_its_control_group(tmp_path, files, quota):
    for name, content in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(content, encoding="ascii")
    assert pr._cgroup_cpu_quota(str(tmp_path)) == quota


def test_renders_run_at_once_one_for_each_cpu_the_server_may_use(tmp_path, monkeypatch):
    """The interpreter counts the host's CPUs (or those of its affinity); a container's CPU limit is lower."""
    monkeypatch.setattr(os, "process_cpu_count", lambda: 12, raising=False)
    limit = tmp_path / "cpu.max"
    limit.write_text("200000 100000\n", encoding="ascii")
    assert pr.render_places(str(tmp_path)) == 2
    limit.write_text("max 100000\n", encoding="ascii")
    assert pr.render_places(str(tmp_path)) == 12
    limit.write_text("2400000 100000\n", encoding="ascii")
    assert pr.render_places(str(tmp_path)) == 12                  # a limit above the CPUs it may use
    monkeypatch.setattr(os, "process_cpu_count", lambda: None, raising=False)
    monkeypatch.setattr(os, "cpu_count", lambda: None)
    limit.write_text("max 100000\n", encoding="ascii")
    assert pr.render_places(str(tmp_path)) == 1                   # nothing known: one at a time


# --------------------------------------------------------------------------- the vault's route

def _vault_preview(monkeypatch, content: bytes, name: str, mime_type: str = "text/markdown"):
    """The vault's preview route, driven offline: every check passes, the file is ``content``, stored as
    ``mime_type``. Returns its answer (an HTTPException when it refuses), the actions it audited, the admission gate's
    statistics after, and how many times the event loop ticked meanwhile."""
    from _async_run import run_coroutine
    from _bare_api_env import set_bare_api_env
    set_bare_api_env()
    from fastapi import HTTPException

    import app.api.api_server as S
    from app.core.transfer_admission import TransferAdmission

    gate = TransferAdmission(limit=1, max_waiting=1, wait_seconds=5)
    audited = []
    user = SimpleNamespace(id=uuid.uuid4(), username="reader", role=None)

    class _Session:
        def query(self, *a, **k):
            return self

        def filter(self, *a, **k):
            return self

        def first(self):
            return SimpleNamespace(id=uuid.uuid4(), size_bytes=len(content), original_name=name, mime_type=mime_type)

        def commit(self):
            pass

        def rollback(self):
            pass

    class _VaultService:
        def __init__(self, db, permission_service):
            pass

        def get_vault(self, *a, **k):
            return SimpleNamespace(type="standard")

        def download_file(self, *a, **k):
            return content, name, mime_type

    monkeypatch.setattr(S, "transfer_admission", gate)
    monkeypatch.setattr(S, "PermissionService", lambda db: object())
    monkeypatch.setattr(S, "VaultService", _VaultService)
    monkeypatch.setattr(S, "AuditLogger", lambda db: SimpleNamespace(
        log_action=lambda **k: audited.append(k["action"])))
    monkeypatch.setattr(S, "require_file_scope", lambda *a: None)
    monkeypatch.setattr(S, "require_download_scope", lambda *a: None)
    monkeypatch.setattr(S, "_vault_credential_fingerprint", lambda db, vault_id: None)
    monkeypatch.setattr(S, "_admitted_again", lambda *a, **k: (user, None))
    monkeypatch.setattr(S, "get_client_ip", lambda request: "192.0.2.1")
    endpoint = S.preview_render_file
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__
    request = SimpleNamespace(headers={"authorization": "Bearer a-token"})

    async def go():
        import asyncio
        ticks = 0
        done = False

        async def tick():
            nonlocal ticks
            while not done:
                ticks += 1
                await asyncio.sleep(0.02)

        ticker = asyncio.ensure_future(tick())
        began = time.monotonic()
        try:
            answer = await endpoint(uuid.uuid4(), uuid.uuid4(), request, kind=None, file_password=None,
                                    current_user=user, db=_Session(), x_vault_password=None)
        except HTTPException as exc:
            answer = exc
        took = time.monotonic() - began
        done = True
        await ticker
        return answer, ticks, took

    answer, ticks, took = run_coroutine(go())
    return answer, audited, gate.stats(), ticks, took


def test_the_vaults_route_answers_a_slow_file_400_not_available_and_frees_its_slot(monkeypatch):
    from fastapi import HTTPException
    monkeypatch.setattr(pr, "PREVIEW_RENDER_TIME_LIMIT_SECONDS", 1.0)
    limits = []
    started = _record_processes(monkeypatch, limits)
    try:
        answer, audited, stats, ticks, took = _vault_preview(monkeypatch, SLOW.encode("ascii"), "slow.md")
        assert [len(process.kills) for process in started] == [1], "its process was not killed at the limit"
    finally:
        _stop_left_over(started)
    assert isinstance(answer, HTTPException), answer
    assert answer.status_code == 400 and answer.detail == "Rendered preview is not available for this file."
    assert took < 1.0 + MARGIN, took
    assert limits == [_given(1.0)], limits                             # its process was held to the route's limit
    assert audited == [], "nothing was shown, so no content access is recorded"
    assert stats["in_flight"] == 0, "its transfer slot was not given back"
    # The loop ticks every 20 ms while the render runs for its second: fifty times unloaded, and a render run on the
    # loop itself lets it tick at most once.
    assert ticks >= 5, f"the event loop was held while the render ran ({ticks} ticks)"


def test_the_vaults_route_answers_as_a_busy_vault_when_no_render_place_frees_in_time(monkeypatch):
    places = _set_places(monkeypatch, 1)
    started = _record_processes(monkeypatch)
    monkeypatch.setattr(pr, "PREVIEW_RENDER_WAIT_LIMIT_SECONDS", 0.5)
    case = next(case for case in ORDINARY if case["name"] == "readme.md")
    assert places.acquire(timeout=0)                              # every place is taken
    try:
        answer, audited, stats, ticks, took = _vault_preview(monkeypatch, case["markdown"].encode("utf-8"),
                                                               case["name"])
    finally:
        places.release()
        _stop_left_over(started)
    _assert_busy(answer, short_of=pr.NO_PLACE)
    assert took < 0.5 + MARGIN, took
    assert started == [] and audited == [] and stats["in_flight"] == 0
    assert places.waits[:2] == [0, 0.5], places.waits                 # the test's own take, then the render's wait
    # Twenty-five ticks unloaded in the half second; a wait on the loop itself lets it tick at most once.
    assert ticks >= 3, f"the event loop was held while the render waited ({ticks} ticks)"


def test_the_vaults_route_answers_an_ordinary_file_with_the_document_it_answered_before(monkeypatch):
    monkeypatch.setattr(pr, "PREVIEW_RENDER_TIME_LIMIT_SECONDS", ORDINARY_LIMIT)
    case = next(case for case in ORDINARY if case["name"] == "readme.md")
    answer, audited, stats, _ticks, _took = _vault_preview(monkeypatch, case["markdown"].encode("utf-8"),
                                                           case["name"])
    assert answer.status_code == 200
    body = json.loads(answer.body)
    assert body["kind"] == "markdown" and body["html"].encode("utf-8") == case["document"].encode("utf-8")
    assert audited == ["file_preview_rendered"] and stats["in_flight"] == 0
