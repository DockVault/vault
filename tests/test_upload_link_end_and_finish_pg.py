"""An upload link revoked or extended as an upload finishes into it, on a real PostgreSQL in a throwaway container
(docker; revoke_receiver, admin_revoke_receiver, extend_receiver and receiver_complete_upload in
app/api/api_server.py).

Where what a link received is kept a number of days after the link ends (receiver_keep_days_after_close), revoking a
link, by its owner or an administrator, and extending it write the link's row, its vault's row (the vault's expiry,
turned on at that number of days) and its files' deadlines (app/core/upload_link_deadlines.py). A finish holds the
vault's row from its turn to store the file (VaultService._claim_room) to the commit that writes the file's row, and
locks the link's row inside it to count the upload; after that commit it gives the file its deadline, which writes the
same three. A revocation or an extension used to write the link's row and then the vault's: as a finish held the
vault's row and came to the link's, each of the two waited for the other, and the database ended one of them, the
finish (the upload refused) or the revocation or extension (an error). Each now locks the vault's row and then the
link's, read again, before it changes anything (upload_link_deadlines.lock_link), as the finish does, and so does the
finish's deadline, which otherwise held the files' rows while it waited for a revocation that waited for them.

Each case holds one side at a point of its own and runs the other until it waits for a lock: the finish inside its
turn at the vault's row, before it counts; the revocation or extension once it holds its locks, before it writes; the
finish after its file's deadline is written, before that commit. Then both end, and what each wrote is there: the file
stored, counted and its session gone, the link revoked or extended, the vault's expiry on at the days, and the file's
deadline the one the link, as the later of the two left it, gives (an ended link's: that moment and the days; an
extended one's: its new expiry and the days).

Each upload is opened as the session open makes one and its one chunk staged, as tests/test_upload_link_finish_pg.py
does; the finish runs through the real route, its storage under a temporary folder.
"""
import secrets
import threading
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_deleting_an_account_in_a_case_pg import _person, pg_url  # noqa: E402,F401
from test_upload_link_finish_pg import _ends_or_waits, _finish, _link, _open, _state, world  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.services import vault_service as vs  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]
KEEP = 10
REQUEST = SimpleNamespace(headers={}, client=None, state=SimpleNamespace())


@pytest.fixture
def kept(world, monkeypatch):  # noqa: F811
    """What a link received is kept KEEP days after the link ends (as the personal profile keeps it)."""
    monkeypatch.setattr(api.receiver_policy, "keep_days_after_close", lambda blob: KEEP)
    return world


class _Gate:
    """Where one side stops, the first time it comes there, until let go."""

    def __init__(self):
        self.reached, self.go = threading.Event(), threading.Event()

    def stop(self):
        if not self.reached.is_set():
            self.reached.set()
            assert self.go.wait(60), "never let go"


class _Side(threading.Thread):
    """``work(db)`` with a session and a connection of its own; ``outcome`` is ("ok", its answer), (status, detail)
    when it is refused, or what it raised."""

    def __init__(self, w, work, gate=None):
        super().__init__(daemon=True)
        self.w, self.work, self.gate, self.outcome = w, work, gate, None

    def run(self):
        engine = create_engine(self.w.url)
        db = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        try:
            self.outcome = self.work(db)
        except api.HTTPException as refused:
            self.outcome = (refused.status_code, refused.detail)
        except Exception as failed:  # noqa: BLE001 -- what the test is about
            self.outcome = ("failed", f"{type(failed).__name__}: {str(failed)[:300]}")
        finally:
            if self.gate is not None:
                self.gate.reached.set()         # it ended: there is nothing more to hold it at
            db.close()
            engine.dispose()


def _revoke(link):
    def work(db):
        return "ok", run_coroutine(api.revoke_receiver(link.id, REQUEST, current_user=db.get(m.User, link.owner),
                                                       db=db))
    return work


def _admin_revoke(link):
    with link.world.engine.begin() as c:
        admin = _person(c, "root-" + secrets.token_hex(3), "ADMIN")

    def work(db):
        return "ok", run_coroutine(api.admin_revoke_receiver(link.id, REQUEST, current_user=db.get(m.User, admin),
                                                             db=db))
    return work


def _extend(link):
    def work(db):
        body = api.ExtendExpiryBody(expires_at=link.extended_to.isoformat() + "Z")
        return "ok", run_coroutine(api.extend_receiver(link.id, body, REQUEST, current_user=db.get(m.User, link.owner),
                                                       db=db))
    return work


ENDS = {"revoked by its owner": (_revoke, "ended"), "revoked by an administrator": (_admin_revoke, "ended"),
        "extended": (_extend, "extended")}


def _extendable(w, link):
    """The link given a type that admits its maker, and an expiry two days from now, to be moved to five."""
    now = datetime.utcnow().replace(microsecond=0)
    db = sessionmaker(bind=w.engine, autocommit=False, autoflush=False)()
    try:
        tag = m.ReceiverTag(name="type-" + secrets.token_hex(4), is_active=True, allowed_user_ids=[str(link.owner)])
        db.add(tag)
        db.flush()
        receiver = db.get(m.Receiver, link.id)
        receiver.tag_id, receiver.expires_at = tag.id, now + timedelta(days=2)
        db.commit()
    finally:
        db.close()
    link.extended_to = now + timedelta(days=5)


def _hold_the_finish_inside_its_turn(monkeypatch, gate):
    """The finish stops inside finalize, with the vault's row locked, before it counts the upload (under_lock)."""
    finalize = vs.VaultService.finalize_streaming_upload

    def held(service, *args, under_lock=None, **kwargs):
        def first_stopped():
            gate.stop()
            if under_lock is not None:
                under_lock()
        return finalize(service, *args, under_lock=first_stopped, **kwargs)
    monkeypatch.setattr(vs.VaultService, "finalize_streaming_upload", held)


def _hold_the_end_once_locked(monkeypatch, gate, which):
    """The revocation or the extension stops where it writes the files' deadlines, with its locks taken."""
    original = getattr(api.upload_link_deadlines, which)

    def held(*args, **kwargs):
        gate.stop()
        return original(*args, **kwargs)
    monkeypatch.setattr(api.upload_link_deadlines, which, held)


def _hold_the_finish_after_its_deadline(monkeypatch, gate):
    """The finish stops after it wrote its file's deadline (after_upload), before that commit."""
    original = api.upload_link_deadlines.after_upload

    def held(*args, **kwargs):
        done = original(*args, **kwargs)
        gate.stop()
        return done
    monkeypatch.setattr(api.upload_link_deadlines, "after_upload", held)


def _what_each_left(w, link):
    with w.engine.connect() as c:
        revoked, expires_at = c.execute(text("SELECT revoked, expires_at FROM receivers WHERE id = :i"),
                                        {"i": link.id}).one()
        vault_expiry = tuple(c.execute(text("SELECT expire_files_after_days, expire_files_unit FROM vaults "
                                            "WHERE id = :i"), {"i": link.vault}).one())
        deadlines = c.execute(text("SELECT expires_at FROM files WHERE vault_id = :i"),
                              {"i": link.vault}).scalars().all()
    return SimpleNamespace(revoked=revoked, expires_at=expires_at, vault_expiry=vault_expiry, deadlines=deadlines)


def _both_end(kept, link, first, second, gate):
    first.start()
    assert gate.reached.wait(60) and first.is_alive(), f"the first side ended before it was held: {first.outcome}"
    second.start()
    _ends_or_waits(kept, second)
    gate.go.set()
    first.join(90)
    second.join(90)
    assert not first.is_alive() and not second.is_alive(), "a side did not end"


ORDERS = ["the finish held inside its turn", "the end held once it has its locks",
          "the finish held after its file's deadline"]


@pytest.mark.parametrize("order", ORDERS)
@pytest.mark.parametrize("end", sorted(ENDS))
def test_a_link_revoked_or_extended_as_an_upload_finishes_into_it_both_end(kept, monkeypatch, end, order):
    make, which = ENDS[end]
    link = _link(kept)
    link.world = kept
    if which == "extended":
        _extendable(kept, link)
    # The link's vault has no expiry yet, so the revocation or the extension turns it on: it writes the vault's row.
    assert _what_each_left(kept, link).vault_expiry[0] is None
    sid = _open(kept, link, 1000)
    gate = _Gate()
    finish = _Side(kept, lambda db: _finish(kept, link, sid, db))
    the_end = _Side(kept, make(link))
    if order == "the end held once it has its locks":
        _hold_the_end_once_locked(monkeypatch, gate, which)
        first, second = the_end, finish
    elif order == "the finish held inside its turn":
        _hold_the_finish_inside_its_turn(monkeypatch, gate)
        first, second = finish, the_end
    else:
        _hold_the_finish_after_its_deadline(monkeypatch, gate)
        first, second = finish, the_end
    first.gate = gate
    started = datetime.utcnow()
    _both_end(kept, link, first, second, gate)
    finished = datetime.utcnow()
    # Both ended as they would have one after the other: neither was ended by the database.
    assert finish.outcome[0] == "ok", finish.outcome
    assert the_end.outcome[0] == "ok", the_end.outcome
    after, left = _state(kept, link), _what_each_left(kept, link)
    # The file stored and counted, its reservation given back, its session gone (the finish's last commit).
    assert (after.sizes, after.count, after.reserved, after.sessions, after.bound) == ([1000], 1, 0, {}, set()), after
    assert after.blobs == after.paths, (after.blobs, after.paths)
    # The link as the revocation or the extension left it, its vault's expiry on at the days.
    assert left.vault_expiry == (KEEP, "days"), left.vault_expiry
    if which == "ended":
        assert left.revoked is True
        # The file's deadline is an ended link's, from the later of the two (not the open link's: it never expired).
        [deadline] = left.deadlines
        assert deadline is not None and (started + timedelta(days=KEEP) - timedelta(seconds=1)
                                         <= deadline <= finished + timedelta(days=KEEP)), (deadline, started, finished)
        assert the_end.outcome[1]["revoked"] is True and the_end.outcome[1]["vault_deleted"] is False
    else:
        assert (left.revoked, left.expires_at) == (False, link.extended_to)
        assert left.deadlines == [link.extended_to + timedelta(days=KEEP)], left.deadlines


def test_an_extension_asked_again_under_its_locks_is_not_applied_to_a_link_revoked_meanwhile(kept, monkeypatch):
    """The extension asks the link again once it holds its locks: a link revoked while the extension waited for them
    stays revoked, its expiry where it was, and the extension is refused."""
    link = _link(kept)
    link.world = kept
    _extendable(kept, link)
    _open(kept, link, 1000)                 # an upload in progress keeps the revoked link's vault, and the link
    before = _what_each_left(kept, link).expires_at
    gate = _Gate()
    _hold_the_end_once_locked(monkeypatch, gate, "ended")
    revoke = _Side(kept, _revoke(link), gate)
    extend = _Side(kept, _extend(link))
    _both_end(kept, link, revoke, extend, gate)
    assert revoke.outcome[0] == "ok", revoke.outcome
    assert extend.outcome == (400, "Only an active or paused upload link can be extended; this one is revoked."), \
        extend.outcome
    left = _what_each_left(kept, link)
    assert (left.revoked, left.expires_at) == (True, before)
