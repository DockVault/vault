"""Two finishes of one upload link at once, where what a link receives is kept a number of days after it ends, on a
real PostgreSQL in a throwaway container (docker; receiver_complete_upload in app/api/api_server.py).

Where what a link received is kept a number of days after the link ends (receiver_keep_days_after_close), a file's
deadline is the link's end and those days (app/core/upload_link_deadlines.py). A finish used to give its file that
deadline after the commit that wrote the file's row, on the event loop: it locked the link's vault's row and then the
link's, and every other finish into the vault holds the vault's row from its turn to store its file to its commit. So a
finish whose file was stored waited, on the loop, for the turn of the next finish into the vault, and every other
request waited with it. When that wait ran out, or anything after it failed, the file kept the deadline its vault gave
it as the upload started (that many days from the upload): earlier than the link's end and those days, so it could be
deleted while the link was still open. Each file's deadline is now decided in its finish's turn and written with its
row, and what is left after that commit (the reservation given back, the session deleted) runs off the loop.

Two finishes of one link run on one event loop beside a ticker that marks each turn of the loop. One finish (the
first) is held in its turn to store its file, before it counts the upload, or once it has counted and its deadline is
written (holding the link's row as well); the other (the second) either stored its file before that turn and goes on
with what is left after its commit, or arrives during the turn and waits for it. The first is let go only once the
second has ended or waits for a lock, and some time after: the loop turns all along. Then each file's deadline is the
link's end and the days, and the vault's expiry is on at the days (the first finish into it turns it on).

A failure after a file's commit (its session's deletion) keeps the file on the link's deadline; the session is left
for the sweep, the reservation given back once.

A finish that fails before its turn gives its reservation back, which writes the link's row: while the first finish
holds that row (it counted, and is held), the failing finish waits for it off the loop, as the reservation given
back after a commit does, and is answered as it always was once it has it. On the loop, that wait held every other
request.

Each upload is opened as the session open makes one and its one chunk staged, as tests/test_upload_link_finish_pg.py
does; the finishes run through the real route, its storage under a temporary folder.
"""
import asyncio
import threading
import time
from datetime import datetime, timedelta

import pytest
from sqlalchemy import event, text

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _pieces_removed import to_the_end  # noqa: E402
from test_deleting_an_account_in_a_case_pg import _person, pg_url  # noqa: E402,F401
from test_upload_link_end_and_finish_pg import KEEP, REQUEST, _Gate, _what_each_left, kept  # noqa: E402,F401
from test_upload_link_finish_pg import (  # noqa: E402,F401
    _finish, _link, _open, _session, _staging, _state, _sweep, world)
from app.api import api_server as api  # noqa: E402
from app.services import vault_service as vs  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]
TICK = 0.01         # the ticker's pause between its marks
STALL = 0.5         # a pause of the loop this long is a wait on the loop
HELD = 1.5          # how long the first finish stays held once the second has ended or waits


def _expiring(w, link, days=3):
    """The link given an expiry ``days`` from now: its files' deadline is that and KEEP days."""
    at = datetime.utcnow().replace(microsecond=0) + timedelta(days=days)
    with w.engine.begin() as c:
        c.execute(text("UPDATE receivers SET expires_at = :t WHERE id = :i"), {"t": at, "i": link.id})
    link.expires_at = at
    return link


def _waiting_for_a_lock(w):
    with w.engine.connect() as c:
        return bool(c.execute(text("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                                   "AND wait_event_type = 'Lock'")).scalar())


class _Ticker:
    """Marks each turn of the event loop it runs on."""

    def __init__(self):
        self.at = []

    async def run(self):
        while True:
            self.at.append(time.monotonic())
            await asyncio.sleep(TICK)

    def longest_pause(self, start, end):
        points = [start] + [t for t in self.at if start < t < end] + [end]
        return max(b - a for a, b in zip(points, points[1:]))


async def _until(flag, timeout=60):
    end = time.monotonic() + timeout
    while not flag():
        assert time.monotonic() < end, "never came"
        await asyncio.sleep(TICK)


async def _finishing(w, link, sid, done=None):
    """The finish through the route, on the loop it is awaited on: ("ok", its receipt), or (status, detail)."""
    db = _session(w)
    try:
        return "ok", await api.receiver_complete_upload(link.token, sid, REQUEST, db=db)
    except api.HTTPException as refused:
        return refused.status_code, refused.detail
    finally:
        db.close()
        if done is not None:
            done.set()


def _hold(monkeypatch, roles):
    """Each finish into finalize, in the order they come, does as ``roles`` says: "committed" stops once its row is
    committed (at the gate given with it), "before it counts" and "once it counted" stop in its turn (the vault's row
    locked) before or after the link's count and its file's deadline (finalize's under_lock), "free" stops nowhere,
    "raises" raises the error given with it, before its turn."""
    finalize = vs.VaultService.finalize_streaming_upload
    taken, lock = [], threading.Lock()

    def held(service, *args, under_lock=None, **kwargs):
        with lock:
            role, gate = roles[min(len(taken), len(roles) - 1)]
            taken.append(role)
        if role == "raises":
            raise gate
        if role == "committed":
            done = finalize(service, *args, under_lock=under_lock, **kwargs)
            gate.stop()
            return done
        if role == "free":
            return finalize(service, *args, under_lock=under_lock, **kwargs)

        def in_turn():
            if role == "before it counts":
                gate.stop()
            under_lock()
            if role == "once it counted":
                gate.stop()
        return finalize(service, *args, under_lock=in_turn, **kwargs)
    monkeypatch.setattr(vs.VaultService, "finalize_streaming_upload", held)


def _let_go(w, in_turn, committed, second_done, window):
    """Once the first finish is held in its turn: the second let go (when it is held after its commit); once the
    second has ended or waits for a lock, HELD seconds more; then the first. ``window``: when the second went on, when
    the first was let go, and whether the second had ended or waited for a lock by then."""
    try:
        assert in_turn.reached.wait(60), "the first finish never came to its turn"
        window["start"] = time.monotonic()
        if committed is not None:
            committed.go.set()
        until = time.monotonic() + 30
        while not (second_done.is_set() or _waiting_for_a_lock(w)) and time.monotonic() < until:
            time.sleep(TICK)
        time.sleep(HELD)
        window["ended"], window["waiting"] = second_done.is_set(), _waiting_for_a_lock(w)
        window["end"] = time.monotonic()
    finally:
        in_turn.go.set()
        if committed is not None:
            committed.go.set()


SECOND = ["stored before the first's turn", "arriving during the first's turn"]
FIRST = ["before it counts", "once it counted"]


@pytest.mark.parametrize("first_held", FIRST)
@pytest.mark.parametrize("second", SECOND)
def test_a_finish_waiting_for_another_finish_into_its_link_never_holds_the_event_loop(kept, monkeypatch,  # noqa: F811
                                                                                      second, first_held):
    w = kept
    link = _expiring(w, _link(w))
    assert _what_each_left(w, link).vault_expiry[0] is None      # turned on by the first finish into the vault
    a, b = _open(w, link, 1000), _open(w, link, 2000)
    in_turn, committed, second_done, window = _Gate(), _Gate(), threading.Event(), {}
    stored_before = second == SECOND[0]
    if stored_before:
        _hold(monkeypatch, [("committed", committed), (first_held, in_turn)])
    else:
        _hold(monkeypatch, [(first_held, in_turn), ("free", None)])
    ticker = _Ticker()

    async def both():
        ticking = asyncio.create_task(ticker.run())
        try:
            if stored_before:
                later = asyncio.create_task(_finishing(w, link, b, second_done))
                await _until(committed.reached.is_set)
                first = asyncio.create_task(_finishing(w, link, a))
            else:
                first = asyncio.create_task(_finishing(w, link, a))
                await _until(in_turn.reached.is_set)
                later = asyncio.create_task(_finishing(w, link, b, second_done))
            return await first, await later
        finally:
            ticking.cancel()

    releaser = threading.Thread(target=_let_go, args=(w, in_turn, committed if stored_before else None, second_done,
                                                      window), daemon=True)
    releaser.start()
    try:
        first_outcome, second_outcome = run_coroutine(to_the_end(both()), timeout=120)
    finally:
        in_turn.go.set()
        committed.go.set()
        releaser.join(60)
    assert (first_outcome[0], second_outcome[0]) == ("ok", "ok"), (first_outcome, second_outcome)
    assert window["end"] - window["start"] >= HELD, window
    pause = ticker.longest_pause(window["start"], window["end"])
    assert pause < STALL, f"the event loop stopped for {pause:.2f}s while the second finish waited for the first"
    # What the second came to while the first was held: it went as far as it could without the first.
    if stored_before and first_held == "before it counts":
        # What is left after its commit needs nothing the first holds (the vault's row): it ended.
        assert window["ended"], window
    else:
        # Its refund waits for the link's row (the first counted, and holds it), or its turn for the vault's row.
        assert window["waiting"] and not window["ended"], window
    after, left = _state(w, link), _what_each_left(w, link)
    assert (after.sizes, after.count, after.reserved, after.sessions, after.bound) == ([1000, 2000], 2, 0, {}, set())
    assert after.blobs == after.paths, (after.blobs, after.paths)
    # Each file kept until the link's end and the days, whichever stored first; the vault's expiry on at the days.
    assert left.deadlines == [link.expires_at + timedelta(days=KEEP)] * 2, (left.deadlines, link.expires_at)
    assert left.vault_expiry == (KEEP, "days"), left.vault_expiry


# How the second finish fails, before its turn: the error finalize raises (None: it sent fewer bytes than it declared,
# which is refused before finalize), and what it is answered (a refusal's code).
FAILING = {
    "refused": (None, (409, "size_mismatch")),
    "a name clash": (api.DuplicateNameError("A file with this name already exists."),
                     (409, "A file with this name already exists.")),
    "an error": (RuntimeError("the disk failed"), (500, "Failed to finalize the upload.")),
}


@pytest.mark.parametrize("how", sorted(FAILING))
def test_a_finish_that_fails_as_another_holds_its_link_never_holds_the_event_loop(kept, monkeypatch,  # noqa: F811
                                                                                 how):
    """A finish that fails gives its reservation back (_receiver_refund_upload), which writes the link's row. The
    first finish is held in its turn once it has counted, holding the link's row; the second fails before its turn,
    refused (409), on a name clash (409) or on any other error (500), and its refund waits for the link's row: off the
    event loop, which turns all along. Once the first is let go, both end: the first stored, the second answered as
    it always was, its reservation given back once, its file and its staged chunks removed, its session deleted (or,
    on any other error, kept and marked failed, for the sweep). Mutation: the refunds run on the event loop: it stops
    while the second waits, caught."""
    w = kept
    link = _expiring(w, _link(w))
    raises, answer = FAILING[how]
    a, b = _open(w, link, 1000), _open(w, link, 2000, sent=1900 if raises is None else None)
    in_turn, second_done, window = _Gate(), threading.Event(), {}
    _hold(monkeypatch, [("once it counted", in_turn)] + ([] if raises is None else [("raises", raises)]))
    ticker = _Ticker()

    async def both():
        ticking = asyncio.create_task(ticker.run())
        try:
            first = asyncio.create_task(_finishing(w, link, a))
            await _until(in_turn.reached.is_set)
            later = asyncio.create_task(_finishing(w, link, b, second_done))
            return await first, await later
        finally:
            ticking.cancel()

    releaser = threading.Thread(target=_let_go, args=(w, in_turn, None, second_done, window), daemon=True)
    releaser.start()
    try:
        first_outcome, second_outcome = run_coroutine(to_the_end(both()), timeout=120)
    finally:
        in_turn.go.set()
        releaser.join(60)
    status, detail = second_outcome
    said = detail.get("code") if isinstance(detail, dict) else detail
    assert first_outcome[0] == "ok" and (status, said) == answer, (first_outcome, second_outcome)
    assert window["end"] - window["start"] >= HELD, window
    # Its refund waited for the link's row, which the first held once it had counted.
    assert window["waiting"] and not window["ended"], window
    pause = ticker.longest_pause(window["start"], window["end"])
    assert pause < STALL, f"the event loop stopped for {pause:.2f}s while the failed finish gave its reservation back"
    after = _state(w, link)
    assert (after.sizes, after.count, after.reserved, after.bound) == ([1000], 1, 0, set()), after
    assert after.sessions == ({b: "failed"} if how == "an error" else {}), after.sessions
    assert after.blobs == after.paths, (after.blobs, after.paths)
    assert not _staging(w, b).exists()
    assert _what_each_left(w, link).deadlines == [link.expires_at + timedelta(days=KEEP)]


def test_a_failure_after_a_files_commit_leaves_it_on_the_links_deadline(kept):  # noqa: F811
    """A link made with the setting: its vault's files expire KEEP days after their upload, which comes before the
    link's end and those days. The finish's last step after its file's commit fails (its session's deletion): the file
    keeps the link's deadline, the reservation is given back once, and the session is left for the sweep."""
    w = kept
    link = _expiring(w, _link(w))
    with w.engine.begin() as c:
        c.execute(text("UPDATE vaults SET expire_files_after_days = :d, expire_files_unit = 'days' WHERE id = :i"),
                  {"d": KEEP, "i": link.vault})
    sid = _open(w, link, 1000)

    def lost(conn, cursor, statement, *args):
        if statement.lstrip().upper().startswith("DELETE FROM CHUNKED_UPLOAD_SESSIONS"):
            raise RuntimeError("the database connection was lost")
    event.listen(w.engine, "before_cursor_execute", lost)
    try:
        outcome = _finish(w, link, sid)
    finally:
        event.remove(w.engine, "before_cursor_execute", lost)
    assert outcome[0] == "ok", outcome
    deadline = link.expires_at + timedelta(days=KEEP)
    assert _what_each_left(w, link).deadlines == [deadline], (_what_each_left(w, link).deadlines, deadline)
    after = _state(w, link)
    assert (after.sizes, after.count, after.reserved, after.bound) == ([1000], 1, 0, set()), after
    assert after.sessions == {sid: "completed"}, after.sessions       # it ended with the file's row
    _sweep(w, link, sid)
    swept = _state(w, link)
    assert (swept.sessions, swept.reserved) == ({}, 0), swept
    assert _what_each_left(w, link).deadlines == [deadline]
