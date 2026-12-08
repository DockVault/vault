"""The rendered preview's time limit (app/core/preview_render.py, render_preview_document_within_limit), offline.

Some Markdown files within the preview's size cap take the parser minutes: many links on one line, one link per
line, many images. A render ran in a worker thread, and a thread cannot be stopped, so a few such previews held
every worker. Each render now runs in a process of its own that is killed at the time limit: the preview answers as
one that is not available (400, "Rendered preview is not available for this file."), the worker is free again, the
process is gone, and the event is logged once without the file's content or name. A process left alone (its server
gone) ends itself a little after its limit. It gets none of the server's environment.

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

# Seconds past the limit an answer may take: starting the render's process and killing it, on a loaded host.
MARGIN = 2.0


def _record_processes(monkeypatch):
    """Every render process started from now on, as it is started."""
    started = []
    real = pr._start_render_process

    def start(command):
        process = real(command)
        started.append(process)
        return process

    monkeypatch.setattr(pr, "_start_render_process", start)
    return started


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


# --------------------------------------------------------------------------- what an ordinary file renders to

def test_the_fixture_holds_ten_ordinary_markdown_files_each_once():
    assert len(ORDINARY) == 10
    assert len({case["name"] for case in ORDINARY}) == 10
    assert all(case["name"].endswith(".md") and case["markdown"] and case["document"] for case in ORDINARY)


@pytest.mark.parametrize("case", ORDINARY, ids=[case["name"] for case in ORDINARY])
def test_an_ordinary_markdown_file_renders_byte_for_byte_as_it_did_before_the_limit(case):
    expected = case["document"].encode("utf-8")
    here, kind_here = pr.render_preview_document(case["markdown"], case["name"])
    there, kind_there = pr.render_preview_document_within_limit(case["markdown"], case["name"])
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
    assert pr.render_preview_document_within_limit(text, filename, kind) == pr.render_preview_document(
        text, filename, kind)


# --------------------------------------------------------------------------- the limit

def test_a_slow_markdown_file_answers_not_available_at_the_limit_and_says_so_once_without_its_content(
        monkeypatch, caplog):
    started = _record_processes(monkeypatch)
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
        assert process.returncode is not None and not _still_running(process)
    finally:
        _stop_left_over(started)
    assert str(raised.value) == pr.PREVIEW_NOT_AVAILABLE == "Rendered preview is not available for this file."
    assert limit - 0.05 <= took < limit + MARGIN, took
    records = [record for record in caplog.records if record.name == pr.__name__]
    assert len(records) == 1, [record.getMessage() for record in records]
    said = records[0].getMessage()
    assert "time limit of 5 s" in said and "markdown" in said, said
    assert marker not in said and "private-name" not in said and "http://x" not in said, said


def test_the_render_process_is_killed_at_the_limit_not_left_to_run(monkeypatch):
    started = _record_processes(monkeypatch)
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
        [process] = started
        assert process.returncode is not None, "the render's process was not ended and waited for"
        assert not _still_running(process), "the render's process still runs"
    finally:
        _stop_left_over(started)
        worker.join(10)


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
    try:
        with pytest.raises(Interrupted):
            pr.render_preview_document_within_limit(SLOW, "slow.md", time_limit=30)
        [process] = started
        assert process.returncode is not None and not _still_running(process)
    finally:
        _stop_left_over(started)


def test_a_render_process_left_alone_ends_itself_after_its_own_limit(monkeypatch):
    """The server kills its render process at the limit; one whose server went away ends itself a little after."""
    monkeypatch.setattr(pr, "_OWN_LIMIT_GRACE_SECONDS", 1.0)
    command = pr._render_process_command(1.0)                     # ends itself 2 s after it starts
    assert command[:4] == [sys.executable, "-I", "-B", os.path.abspath(pr.__file__)] and command[-1] == "2.0"
    process = pr._start_render_process(command)
    try:
        process.stdin.write(json.dumps({"text": SLOW, "filename": "slow.md", "kind": None}).encode("ascii"))
        process.stdin.close()
        assert process.wait(timeout=2.0 + MARGIN) != 0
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
    ([str(Path(sys.executable).parent / "no-such-interpreter")], "could not start"),
], ids=["exit-code", "not-json", "wrong-shape", "cannot-start"])
def test_a_render_process_that_fails_answers_not_available_once_logged(monkeypatch, caplog, command, said):
    monkeypatch.setattr(pr, "_render_process_command", lambda time_limit: command)
    caplog.set_level(logging.DEBUG, logger=pr.__name__)
    with pytest.raises(pr.PreviewNotAvailable):
        pr.render_preview_document_within_limit("# secret heading", "secret-name.md", time_limit=30)
    messages = [record.getMessage() for record in caplog.records if record.name == pr.__name__]
    assert len(messages) == 1 and said in messages[0], messages
    assert "secret" not in messages[0], messages


# --------------------------------------------------------------------------- the vault's route

def _vault_preview(monkeypatch, content: bytes, name: str):
    """The vault's preview route, driven offline: every check passes, the file is ``content``. Returns its answer (an
    HTTPException when it refuses), the actions it audited, the admission gate's statistics after, and how many times
    the event loop ticked meanwhile."""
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
            return SimpleNamespace(id=uuid.uuid4(), size_bytes=len(content), original_name=name)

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
            return content, name, "text/markdown"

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
    answer, audited, stats, ticks, took = _vault_preview(monkeypatch, SLOW.encode("ascii"), "slow.md")
    assert isinstance(answer, HTTPException), answer
    assert answer.status_code == 400 and answer.detail == "Rendered preview is not available for this file."
    assert took < 1.0 + MARGIN, took
    assert audited == [], "nothing was shown, so no content access is recorded"
    assert stats["in_flight"] == 0, "its transfer slot was not given back"
    assert ticks >= 20, f"the event loop was held while the render ran ({ticks} ticks)"


def test_the_vaults_route_answers_an_ordinary_file_with_the_document_it_answered_before(monkeypatch):
    case = next(case for case in ORDINARY if case["name"] == "readme.md")
    answer, audited, stats, _ticks, _took = _vault_preview(monkeypatch, case["markdown"].encode("utf-8"),
                                                           case["name"])
    assert answer.status_code == 200
    body = json.loads(answer.body)
    assert body["kind"] == "markdown" and body["html"].encode("utf-8") == case["document"].encode("utf-8")
    assert audited == ["file_preview_rendered"] and stats["in_flight"] == 0
