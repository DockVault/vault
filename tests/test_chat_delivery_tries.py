"""What becomes of a chat file that could not be delivered at once (app/core/chat.py: deliver_pending, _deliver_one,
finish_deliveries, _undelivered; the pruner's job chat_deliveries), offline with real files.

  * a try that fails is followed by another, and the file arrives once, also when the database had written the copy and
    only its answer was lost;
  * a copy no try could make says so to both sides: the recipient reads why, the sender who did not get the file and
    whether sending it again may help; the pages of the conversation are told; the other recipients get theirs;
  * a copy whose failure could not be written either, or whose process stopped, is taken up again by the pruner's next
    pass, and given up an hour after the message, which both sides are told; one in hand is left alone;
  * a copy that is no longer wanted when its row is written leaves nothing on the disk.

The locks, on PostgreSQL: tests/test_chat_delivery_locks_pg.py.
"""
import threading
from datetime import datetime, timedelta

import pytest
from sqlalchemy.exc import OperationalError

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _own_names import own_names  # noqa: E402
from test_chat_core import _befriend, _files_on, _group, room  # noqa: E402,F401
from test_chat_references import _stored  # noqa: E402
from test_host_accounts import _rows, world  # noqa: E402,F401

from app.core import chat, default_vault, retention, safe_log  # noqa: E402
from app.core import models as m  # noqa: E402
from app.services.vault_service import StorageLimitExceeded, VaultService  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def sent(room, monkeypatch):  # noqa: F811
    """ada sent "terms.pdf" to the group she has with bob and cy: two copies wait (``w.of``: whose, its row's id)."""
    w = room
    _files_on(w, monkeypatch)
    w.set(ATTACHMENTS=True)
    monkeypatch.setattr(chat, "DELIVERY_PAUSES", (0, 0))
    w.tries, w.failed, w.main = [], [], {}
    once = chat._deliver_one
    monkeypatch.setattr(chat, "_deliver_one", lambda db, aid: (w.tries.append(aid), once(db, aid))[1])
    monkeypatch.setattr(safe_log, "log_failure", lambda what, exc: w.failed.append((what, type(exc).__name__)))
    for who in (w.ada, w.bob, w.cy):
        with w.factory() as db:
            w.main[who] = default_vault.ensure(db, db.get(m.User, who)).vault_id
            db.commit()
    for other in (w.bob, w.cy):
        _befriend(w, w.ada, other)
    terms = _stored(w, w.main[w.ada], w.ada, "terms.pdf")
    w.gid = _group(w, w.ada, "Deal team", [w.bob, w.cy])
    with w.factory() as db:
        posted = chat.post(db, db.get(m.User, w.ada), w.gid, "the terms", files=[(w.main[w.ada], terms)])
        w.mid = posted.message.id
    w.of = {r["holder_id"]: r["id"] for r in _rows(w, "chat_attachments", state="pending")}
    assert set(w.of) == {w.bob, w.cy} and sorted(w.of.values()) == sorted(posted.pending)
    return w


def _there(w, who):
    """What is there of the copy of ``who``: files, records of the Shared folder, audit rows, files on the disk."""
    vault = w.main[who]
    return (len(_rows(w, "files", vault_id=vault)), len(_rows(w, "shared_items", holder_id=who)),
            len([r for r in _rows(w, "audit_logs", action="chat_file_delivered")
                 if r["details"]["recipient_user_id"] == str(who)]),
            len([p for p in w.storage.rglob("*") if p.is_file() and str(vault) in str(p)]))


ONCE, NOTHING = (1, 1, 1, 1), (0, 0, 0, 0)


def _state(w, who):
    row = _rows(w, "chat_attachments", id=w.of[who])[0]
    return row["state"], row["reason"]


def _file(w, reader):
    """The message's one file as ``reader`` sees it."""
    with w.factory() as db:
        (item,) = [x for x in chat.page(db, db.get(m.User, reader), w.gid)["messages"] if x["id"] == str(w.mid)]
    (file,) = item["files"]
    return file


def _finish_breaks(w, monkeypatch, how, *, for_whom=None, times=1):
    """The finish of a copy breaks ``times`` times (for the copies into ``for_whom``'s vault alone, when given):
    before anything is written, at the commit, or once the commit is done and only its answer is lost."""
    real, left = VaultService.finalize_streaming_upload, [times]

    def finish(self, info, *args, **kw):
        if not left[0] or (for_whom is not None and info["vault_id"] != w.main[for_whom]):
            return real(self, info, *args, **kw)
        left[0] -= 1
        gone = OperationalError("COMMIT", {}, Exception("the connection was closed"))
        if how == "before":
            raise gone
        commit = self.db.commit

        def broken():
            if how == "answer lost":
                commit()
            raise gone
        self.db.commit = broken
        try:
            return real(self, info, *args, **kw)
        finally:
            del self.db.commit
    monkeypatch.setattr(VaultService, "finalize_streaming_upload", finish)


# --------------------------------------------------------------------------- tried again

@pytest.mark.parametrize("how", ["before", "at the commit", "answer lost"])
def test_a_copy_whose_first_try_breaks_is_tried_again_and_is_there_once(sent, monkeypatch, how):
    """One whose answer alone was lost is there: the vault finds its row, and no second try is needed."""
    w = sent
    _finish_breaks(w, monkeypatch, how)
    assert chat.deliver_pending([w.of[w.bob]]) == [w.gid]
    assert w.tries == [w.of[w.bob]] * (1 if how == "answer lost" else 2) and w.failed == []
    assert _state(w, w.bob) == ("delivered", None) and _there(w, w.bob) == ONCE
    shown = _file(w, w.bob)
    assert shown["available"] and shown["in_shared"] and _file(w, w.ada)["undelivered"] == []


def test_the_tries_are_apart(sent, monkeypatch):
    w = sent
    waited = []
    monkeypatch.setattr(chat, "DELIVERY_PAUSES", (0.5, 3.0))
    own_names(monkeypatch, chat, "time", sleep=waited.append)
    _finish_breaks(w, monkeypatch, "before", times=2)
    assert chat.deliver_pending([w.of[w.bob]]) == [w.gid]
    assert waited == [0.5, 3.0] and _there(w, w.bob) == ONCE


def test_a_database_that_fails_as_the_file_is_read_is_no_missing_file(sent, monkeypatch):
    """A lock not given while the file is opened to be read: tried again, not "the file is no longer there"."""
    w = sent
    real, left = VaultService.open_download_stream, [1]

    def opened(self, *args, **kw):
        if left[0]:
            left[0] -= 1
            raise OperationalError("SELECT", {}, Exception("canceling statement due to lock timeout"))
        return real(self, *args, **kw)
    monkeypatch.setattr(VaultService, "open_download_stream", opened)
    assert chat.deliver_pending([w.of[w.bob]]) == [w.gid]
    assert _state(w, w.bob) == ("delivered", None) and _there(w, w.bob) == ONCE


# --------------------------------------------------------------------------- said to both sides

def test_a_copy_no_try_could_make_says_so_to_both_sides_and_stops_no_other(sent, monkeypatch):
    w = sent
    _finish_breaks(w, monkeypatch, "at the commit", for_whom=w.bob, times=99)
    assert chat.deliver_pending([w.of[w.bob], w.of[w.cy]]) == [w.gid]
    assert w.tries == [w.of[w.bob]] * chat.DELIVERY_TRIES + [w.of[w.cy]]
    assert w.failed == [("a chat attachment was not delivered", "OperationalError")]      # once, not a line a try
    assert _state(w, w.bob) == ("failed", "error") and _there(w, w.bob) == NOTHING
    assert _state(w, w.cy) == ("delivered", None) and _there(w, w.cy) == ONCE
    his = _file(w, w.bob)
    assert (his["state"], his["reason"], his["available"]) == ("failed", "error", False)
    assert _file(w, w.ada)["undelivered"] == [{"id": str(w.bob), "username": "bob", "again": True}]
    for reader in (w.bob, w.cy):                                  # who else did not get it is the sender's to know
        assert "undelivered" not in _file(w, reader)


def test_a_file_whose_only_copy_failed_tells_the_pages(sent, monkeypatch):
    """The failure alone is a change the pages are told of: the card said "on its way" until a reload."""
    w = sent
    _finish_breaks(w, monkeypatch, "before", times=99)
    told, done = [], threading.Event()
    chat.deliver_later([w.of[w.bob]], lambda cid: (told.append(cid), done.set()), sender=w.ada)
    assert done.wait(20) and told == [w.gid]


def test_the_sender_reads_who_did_not_get_it_and_nothing_of_their_account(sent, monkeypatch):
    """No room in bob's vault: bob reads why; ada reads that he did not get it, and that sending it again is no help."""
    w = sent

    def full(self, *args, **kw):
        raise StorageLimitExceeded("no room", kind="vault", used=1, cap=1)
    monkeypatch.setattr(VaultService, "_refuse_a_copy_without_room", full)
    assert chat.deliver_pending([w.of[w.bob]]) == [w.gid]
    assert len(w.tries) == 1                                      # an answer, not a fault: asked once
    assert _file(w, w.bob)["reason"] == "no_room"
    assert _file(w, w.ada)["undelivered"] == [{"id": str(w.bob), "username": "bob", "again": False}]


# --------------------------------------------------------------------------- taken up again

def _pass(w, monkeypatch, **later):
    """The pruner's job as a pass so much later runs it: [(sender, ids)] handed to the workers, and the pages told."""
    handed, told = [], []
    monkeypatch.setattr(chat, "deliver_later",
                        lambda ids, on_changed, *, sender=None: handed.append((sender, sorted(ids), on_changed)))
    monkeypatch.setattr(chat, "tell_files_changed", told.append)
    (job,) = [j for j in retention.JOBS if j.name == "chat_deliveries"]
    assert job.held is False                                      # it deletes nothing: a hold does not stop it
    job.run(retention.Pass(w.factory, now=datetime.utcnow() + timedelta(**later), batch_rows=100))
    assert all(on_changed is chat.tell_files_changed for _, _, on_changed in handed)
    return [(sender, ids) for sender, ids, _ in handed], told


def test_a_copy_left_waiting_is_taken_up_by_the_next_pass_and_no_sooner(sent, monkeypatch):
    """The process stopped with two copies in its queue; or the database could not even be told that one failed."""
    w = sent
    with monkeypatch.context() as broken:
        _finish_breaks(w, broken, "before", times=99)
        broken.setattr(chat, "_fail", lambda *a: (_ for _ in ()).throw(OperationalError("UPDATE", {}, Exception("x"))))
        assert chat.deliver_pending([w.of[w.bob]]) == []
    assert _state(w, w.bob) == ("pending", None)
    with monkeypatch.context() as at:
        assert _pass(w, at, seconds=20) == ([], [])               # a send of just now: its own process has it
    with monkeypatch.context() as at:
        assert _pass(w, at, minutes=2) == ([(w.ada, sorted(w.of.values()))], [])
    assert chat.deliver_pending(list(w.of.values())) == [w.gid]
    assert _there(w, w.bob) == ONCE and _there(w, w.cy) == ONCE
    with monkeypatch.context() as at:
        assert _pass(w, at, minutes=20) == ([], [])


def test_a_copy_this_process_has_in_hand_is_not_taken_up_twice(sent, monkeypatch):
    w = sent
    monkeypatch.setattr(chat, "_in_hand", {w.of[w.bob]})
    with monkeypatch.context() as at:
        assert _pass(w, at, minutes=5) == ([(w.ada, [w.of[w.cy]])], [])
    with monkeypatch.context() as at:                             # nor given up while it is being made
        assert _pass(w, at, hours=2) == ([], [w.gid])
    assert _state(w, w.bob) == ("pending", None) and _state(w, w.cy) == ("failed", "interrupted")
    asked = []
    queue = type("Queue", (), {"put": lambda self, who, item: asked.append(item[0])})
    monkeypatch.setattr(chat, "_deliveries", queue())
    chat.deliver_later([w.of[w.bob], w.of[w.cy], w.of[w.cy]], None, sender=w.ada)
    assert asked == [[w.of[w.cy]]]


def test_a_worker_lets_go_of_what_it_had_in_hand_whatever_happened(monkeypatch):
    done = threading.Event()

    def broken(ids):
        done.set()
        raise RuntimeError("not even this")
    monkeypatch.setattr(chat, "deliver_pending", broken)
    chat.deliver_later(["one", "two"], lambda cid: None)
    assert done.wait(20)
    for _ in range(200):
        if not chat._in_hand & {"one", "two"}:
            break
        threading.Event().wait(0.02)
    assert not chat._in_hand & {"one", "two"}


def test_a_copy_nobody_made_within_the_hour_is_given_up_and_both_sides_are_told(sent, monkeypatch):
    w = sent
    with monkeypatch.context() as at:
        assert _pass(w, at, minutes=61) == ([], [w.gid, w.gid])
    assert _state(w, w.bob) == _state(w, w.cy) == ("failed", "interrupted")
    assert _file(w, w.bob)["reason"] == "interrupted"
    assert [p["username"] for p in _file(w, w.ada)["undelivered"]] == ["bob", "cy"]
    assert all(p["again"] for p in _file(w, w.ada)["undelivered"])
    assert chat.deliver_pending(list(w.of.values())) == [w.gid]   # a late worker finds it settled and makes nothing
    assert _there(w, w.bob) == NOTHING


# --------------------------------------------------------------------------- no longer wanted

@pytest.mark.parametrize("what", ["removed", "taken back", "files off", "sender deactivated"])
def test_a_copy_no_longer_wanted_when_its_row_is_written_leaves_nothing(sent, monkeypatch, what):
    """While bob's copy is written, he is removed from the group, or ada deletes the message for everyone, or an
    administrator turns files in messages off or deactivates her: asked again as the row is written."""
    w = sent
    real = VaultService._claim_room

    def meanwhile(self, info, size):
        real(self, info, size)
        with w.factory() as db:
            ada = db.get(m.User, w.ada)
            if what == "removed":
                chat.remove_member(db, ada, w.gid, w.bob)
            elif what == "taken back":
                chat.delete(db, ada, w.mid, "everyone")
            elif what == "files off":
                w.set(ATTACHMENTS=False)
            else:
                ada.is_active = False
            db.commit()
    monkeypatch.setattr(VaultService, "_claim_room", meanwhile)
    monkeypatch.setattr(VaultService, "take_storage_turn", lambda self, **kw: None)
    chat.deliver_pending([w.of[w.bob]])
    assert len(w.tries) == 1 and w.failed == []
    assert _there(w, w.bob) == NOTHING
    left = _rows(w, "chat_attachments", id=w.of[w.bob])
    assert [(r["state"], r["reason"]) for r in left] in ([], [("failed", "withdrawn")])
    if what in ("files off", "sender deactivated"):
        assert left
