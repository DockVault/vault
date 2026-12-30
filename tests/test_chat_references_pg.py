"""Files in a secure room's channel on a real PostgreSQL, in a throwaway container (docker): what only PostgreSQL shows.

  * the start's statements: an install made before references widens its attachments' states, adds the column and
    its indexes, and the kept tables' check still passes; running them again changes nothing; a fresh database has
    all of it from the model;
  * the lock: a file pointed at cannot be deleted between the check and the message's commit; a file deleted there
    anyway (a lock let go, or a Chats file, which takes none) answers as no such file, never as a server error; the
    files are locked in the order of their ids, and a deadlock with a deletion that takes them in another order ends
    the message as busy with nothing written, or ends the deletion and lets the message through;
  * what a legal hold keeps: a reference deleted with its message for everyone is kept with the file it pointed at,
    a case that covers the room's vaults and its channels opens the file (one deleted under the hold too, by the id
    the row kept), one that covers the channels alone names it and says why it is not opened, and the case's dates
    are the file's own;
  * the export's text names a referenced file by its id;
  * a file moved to another vault by the vault's own move leaves its reference gone.

tests/test_chat_references.py holds the rest offline. Run: `pytest tests/test_chat_references_pg.py`.
"""
import contextlib
import secrets
import shutil
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from test_chat_references import _file, _move, _open, _post, _rows, _stored, channel  # noqa: E402,F401
from test_host_accounts import PEPPER  # noqa: E402
from test_rooms_core import _me, _own_vault, deal, place  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import audit_privacy, data_requirements, database, one_at_a_time  # noqa: E402
from app.core import case_access as ca  # noqa: E402
from app.core import case_chat_access as cca  # noqa: E402
from app.core import case_export as ce  # noqa: E402
from app.core import chat  # noqa: E402
from app.core import kept_chats as kc  # noqa: E402
from app.core import kept_tables as kt  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import settings_registry, surfaces  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-chatrefs-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
_TEMPLATE = "refs_template"


@pytest.fixture(scope="module")
def server():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=refs", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = "postgresql+psycopg2://postgres:" + _PG_PW + f"@127.0.0.1:{port}/" + "{}"
    admin = None
    try:
        last = None
        for _ in range(45):
            try:
                admin = create_engine(url.format("refs"), isolation_level="AUTOCOMMIT")
                with admin.connect() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001 -- not up yet
                last = exc
                if admin is not None:
                    admin.dispose()
                admin = None
                time.sleep(1)
        if admin is None:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        # Every model table, the kept tables and their triggers, made once; each test's database is a copy.
        with admin.connect() as c:
            c.execute(text(f"CREATE DATABASE {_TEMPLATE}"))
        made = create_engine(url.format(_TEMPLATE))
        try:
            m.Base.metadata.create_all(made)
            with made.begin() as c:
                kt.install(c)
                kc.install(c)
            one_at_a_time.mark_ready(data_requirements.running_version(), engine=made)
        finally:
            made.dispose()
        yield SimpleNamespace(admin=admin, url=url)
    finally:
        if admin is not None:
            admin.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.fixture
def world(server, tmp_path, monkeypatch):
    """tests/test_host_accounts.py's world, on a database of its own copied from the template."""
    name = "refs_" + secrets.token_hex(6)
    with server.admin.connect() as c:
        c.execute(text(f"CREATE DATABASE {name} TEMPLATE {_TEMPLATE}"))
    engine = create_engine(server.url.format(name), pool_size=5, max_overflow=5)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)

    @contextlib.contextmanager
    def context():
        session = factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()
    monkeypatch.setattr(database, "get_db_context", context)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(settings_registry, "_cache", settings_registry._Cache())
    monkeypatch.setattr(audit_privacy, "_required", audit_privacy._required)
    monkeypatch.setattr(audit_privacy, "_cache", audit_privacy._Cache())
    monkeypatch.setattr(surfaces, "_declared", surfaces._declared)
    storage = tmp_path / "storage"
    storage.mkdir()
    monkeypatch.setattr(settings, "file_storage_path", str(storage))
    monkeypatch.setattr(settings, "plan_max_users", -1)
    monkeypatch.setattr(api, "_invite_pepper", lambda: PEPPER)
    told, closed = [], []
    monkeypatch.setattr(api, "_notify_account_change", lambda db, user, **kw: told.append(user.username))
    monkeypatch.setattr(api, "_guarded_publish_force", lambda name, message: closed.append(message) or True)
    w = SimpleNamespace(engine=engine, factory=factory, md=m.Base.metadata, storage=storage, told=told, closed=closed)
    try:
        yield w
    finally:
        engine.dispose()
        with server.admin.connect() as c:
            c.execute(text(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))


def _one(w, sql, **params):
    with w.engine.connect() as c:
        return c.execute(text(sql), params).scalar()


def _state_check(w):
    return _one(w, "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'ck_chat_attachment_state'")


def _columns(w, table):
    with w.engine.connect() as c:
        return {r[0] for r in c.execute(text(
            "SELECT column_name FROM information_schema.columns WHERE table_name = :t"), {"t": table})}


def _indexes(w):
    with w.engine.connect() as c:
        return {r[0] for r in c.execute(text("SELECT indexname FROM pg_indexes WHERE tablename IN "
                                             "('chat_attachments', 'held_chat_attachments')"))}


# --------------------------------------------------------------------------- the start

def test_the_start_widens_an_older_installs_attachments_once_and_the_kept_tables_still_check(world):
    w = world
    ours = {"idx_chat_attachment_sent_file", "idx_held_chat_attachments_sent_file_id"}
    # A fresh database: what the model makes, with the kept tables' install.
    assert "'ref'" in _state_check(w) and ours <= _indexes(w)
    assert "sent_file_id" in _columns(w, "chat_attachments") & _columns(w, "held_chat_attachments")
    # An install made before references: four states, no column, no index.
    with w.engine.begin() as c:
        for statement in (
                "ALTER TABLE chat_attachments DROP CONSTRAINT ck_chat_attachment_state",
                "ALTER TABLE chat_attachments ADD CONSTRAINT ck_chat_attachment_state "
                "CHECK (state IN ('source', 'pending', 'delivered', 'failed'))",
                "DROP INDEX idx_chat_attachment_sent_file", "DROP INDEX idx_held_chat_attachments_sent_file_id",
                "ALTER TABLE held_chat_attachments DROP COLUMN sent_file_id",
                "ALTER TABLE chat_attachments DROP COLUMN sent_file_id"):
            c.execute(text(statement))
        kt.install(c)
        kc.install(c)
    assert "'ref'" not in _state_check(w) and not ours & _indexes(w)
    with Session(bind=w.engine) as db:
        kc.verify(db)

    def start():
        with Session(bind=w.engine) as db:
            for statement in api.CHAT_ATTACHMENT_REFERENCES_DDL:
                db.execute(text(statement))
            kt.install(db)
            kc.install(db)
            db.commit()
    start()
    assert "'ref'" in _state_check(w) and ours <= _indexes(w)
    assert "sent_file_id" in _columns(w, "chat_attachments") & _columns(w, "held_chat_attachments")
    oid = _one(w, "SELECT oid FROM pg_constraint WHERE conname = 'ck_chat_attachment_state'")
    start()                                                         # every start runs them again: nothing changes
    assert _one(w, "SELECT oid FROM pg_constraint WHERE conname = 'ck_chat_attachment_state'") == oid
    with Session(bind=w.engine) as db:
        assert kc.problems(db) == []
        kc.verify(db)


# --------------------------------------------------------------------------- the lock

def test_a_file_pointed_at_cannot_be_deleted_until_its_message_is_written(channel, monkeypatch):  # noqa: F811
    w = channel
    refused = []
    real = chat._lock

    def lock(db, conversation_id):
        with w.engine.connect() as other:                           # someone deletes the file meanwhile
            other.execute(text("SET lock_timeout = '500ms'"))
            try:
                other.execute(text("DELETE FROM files WHERE id = :f"), {"f": w.deck})
            except DBAPIError as exc:
                refused.append(type(exc.orig).__name__)
            other.rollback()
        return real(db, conversation_id)
    monkeypatch.setattr(chat, "_lock", lock)
    mid = _post(w, w.ada, w.cid, [(w.cvault, w.deck)])
    assert refused == ["LockNotAvailable"]
    assert [(r.state, r.file_id) for r in _rows(w, message_id=mid)] == [("ref", w.deck)]
    assert _one(w, "SELECT count(*) FROM files WHERE id = :f", f=w.deck) == 1


def _deleted_meanwhile(w, monkeypatch, fid):
    real = chat._lock

    def lock(db, conversation_id):
        with w.engine.begin() as other:
            other.execute(text("DELETE FROM files WHERE id = :f"), {"f": fid})
        return real(db, conversation_id)
    monkeypatch.setattr(chat, "_lock", lock)


def test_a_file_deleted_between_the_check_and_the_commit_is_no_such_file(channel, monkeypatch):  # noqa: F811
    """The check's lock let go before the commit (as a path that took none would leave it): the file deleted then
    answers as any file that is not there, and nothing is written."""
    w = channel
    real = chat._check_refs

    def check_then_let_go(db, me, conv, files):
        out = real(db, me, conv, files)
        db.commit()
        return out
    monkeypatch.setattr(chat, "_check_refs", check_then_let_go)
    _deleted_meanwhile(w, monkeypatch, w.deck)
    with w.factory() as db:
        with pytest.raises(chat.ChatError) as refused:
            chat.post(db, _me(db, w.ada), w.cid, "the deck", files=[(w.cvault, w.deck)])
    assert (refused.value.status, refused.value.detail) == (404, "No such file.")
    assert _one(w, "SELECT count(*) FROM chat_messages WHERE conversation_id = :c AND kind = 'text'", c=w.cid) == 0
    assert _rows(w) == []


class _Run(threading.Thread):
    """``fn`` in a thread of its own, its result or what it raised kept."""

    def __init__(self, fn):
        super().__init__(daemon=True)
        self.fn, self.out, self.err = fn, None, None
        self.start()

    def run(self):
        try:
            self.out = self.fn()
        except BaseException as exc:  # noqa: BLE001 -- handed to the test
            self.err = exc

    def done(self, timeout=60):
        self.join(timeout)
        assert not self.is_alive(), "still waiting: a lock was never let go"
        if self.err is not None:
            raise self.err
        return self.out


def _waiting_for_a_lock(w, run):
    """Until a session of this database waits for a row lock (``run``'s): the interleaving is in place."""
    for _ in range(200):
        if _one(w, "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
                   "AND wait_event_type = 'Lock'"):
            return
        assert run.is_alive(), "it did not wait"
        time.sleep(0.05)
    raise AssertionError("nothing waited for a lock")


def _two_files(w):
    """Two files of the channel's vault, the one with the lower id first."""
    return sorted([_file(w, w.cvault, "one.pdf"), _file(w, w.cvault, "two.pdf")])


def _sending(w, files, *, deadlock_timeout=None):
    def send():
        with w.factory() as db:
            if deadlock_timeout:                                    # how long it waits before it looks for a cycle
                db.execute(text(f"SET LOCAL deadlock_timeout = '{deadlock_timeout}'"))
            posted = chat.post(db, _me(db, w.ada), w.cid, "both", files=[(w.cvault, f) for f in files])
            return posted.made, posted.message.id
    return _Run(send)


def test_a_message_locks_its_files_in_the_order_of_their_ids_whatever_the_order_picked(channel):  # noqa: F811
    """The lower id is held by a deletion: the message waits for it holding nothing of the other, which the deletion
    then deletes at once (it does not wait). Once the deletion is committed the message finds its first file gone."""
    w = channel
    low, high = _two_files(w)
    with w.engine.connect() as other:
        other.execute(text("DELETE FROM files WHERE id = :f"), {"f": low})
        sending = _sending(w, [high, low])
        _waiting_for_a_lock(w, sending)
        other.execute(text("SET LOCAL lock_timeout = '300ms'"))
        other.execute(text("DELETE FROM files WHERE id = :f"), {"f": high})   # LockNotAvailable if it were held
        other.commit()
    with pytest.raises(chat.ChatError) as refused:
        sending.done()
    assert (refused.value.status, refused.value.detail) == (404, "No such file.")
    assert _rows(w) == []


def test_a_deadlock_with_a_deletion_ends_the_message_as_busy_with_nothing_written(channel):  # noqa: F811
    """The deletion holds the higher id and then asks for the lower one, which the message holds while it waits for
    the higher: the database ends the message (it looks for the cycle first), which is answered as busy, to try
    again, and nothing is written; the deletion then goes through."""
    w = channel
    low, high = _two_files(w)
    with w.engine.connect() as other:
        other.execute(text("SET LOCAL deadlock_timeout = '20s'"))
        other.execute(text("DELETE FROM files WHERE id = :f"), {"f": high})
        sending = _sending(w, [low, high])
        _waiting_for_a_lock(w, sending)
        other.execute(text("DELETE FROM files WHERE id = :f"), {"f": low})    # waits until the message is ended
        other.commit()
    with pytest.raises(chat.ChatError) as refused:
        sending.done()
    assert (refused.value.status, refused.value.detail) == (503, api.BUSY_TRY_AGAIN)
    assert _one(w, "SELECT count(*) FROM chat_messages WHERE conversation_id = :c AND kind = 'text'", c=w.cid) == 0
    assert _rows(w) == []
    assert _one(w, "SELECT count(*) FROM files WHERE id IN (:a, :b)", a=low, b=high) == 0


def test_a_deadlock_that_ends_the_deletion_lets_the_message_through(channel):  # noqa: F811
    """The same cycle, the deletion looking for it first: the deletion is ended and rolled back, and the message is
    written pointing at both files, which are still there."""
    w = channel
    low, high = _two_files(w)
    ended = []
    with w.engine.connect() as other:
        other.execute(text("DELETE FROM files WHERE id = :f"), {"f": high})
        sending = _sending(w, [low, high], deadlock_timeout="20s")
        _waiting_for_a_lock(w, sending)
        try:
            other.execute(text("DELETE FROM files WHERE id = :f"), {"f": low})
        except DBAPIError as exc:
            ended.append(type(exc.orig).__name__)
        other.rollback()
    made, mid = sending.done()
    assert ended == ["DeadlockDetected"] and made
    assert [(r.state, r.file_id) for r in _rows(w, message_id=mid)] == [("ref", low), ("ref", high)]
    assert _one(w, "SELECT count(*) FROM files WHERE id IN (:a, :b)", a=low, b=high) == 2


def test_a_deadlock_at_the_commit_with_a_holds_approval_ends_the_message_as_busy_with_nothing_written(
        channel):  # noqa: F811
    """A hold's approval (or undo) holds the channel vault's row FOR UPDATE and then asks for the channel's
    conversation, which the message holds while its commit waits for the vault (its reference's foreign key): the
    database ends the message (it looks for the cycle first), which is answered as busy, to try again, and nothing is
    written."""
    w = channel
    fid = _file(w, w.cvault, "one.pdf")
    with w.engine.connect() as other:
        other.execute(text("SET LOCAL deadlock_timeout = '20s'"))
        other.execute(text("SELECT id FROM vaults WHERE id = :v FOR UPDATE"), {"v": w.cvault})
        sending = _sending(w, [fid])
        _waiting_for_a_lock(w, sending)
        other.execute(text("SELECT id FROM chat_conversations WHERE id = :c FOR UPDATE"), {"c": w.cid})
        other.rollback()
    with pytest.raises(chat.ChatError) as refused:
        sending.done()
    assert (refused.value.status, refused.value.detail) == (503, api.BUSY_TRY_AGAIN)
    assert _one(w, "SELECT count(*) FROM chat_messages WHERE conversation_id = :c AND kind = 'text'", c=w.cid) == 0
    assert _rows(w) == []


def test_a_file_named_with_a_vault_it_is_not_in_is_never_waited_for(channel):  # noqa: F811
    """A member names a file with the id of a vault it is not in, while the file is being deleted: the message does
    not wait for it (only files of the vaults found readable are locked), and it is no such file, as before."""
    w = channel
    other_room = _file(w, w.rvault, "elsewhere.pdf")
    with w.engine.connect() as other:
        other.execute(text("DELETE FROM files WHERE id = :f"), {"f": other_room})
        started = time.monotonic()
        with w.factory() as db:
            db.execute(text("SET LOCAL lock_timeout = '30s'"))
            with pytest.raises(chat.ChatError) as refused:
                chat.post(db, _me(db, w.ada), w.cid, "x", files=[(w.cvault, other_room)])
        took = time.monotonic() - started
        other.rollback()
    assert (refused.value.status, refused.value.detail) == (404, "No such file.")
    assert took < 20


def test_a_file_moved_to_another_vault_leaves_its_reference_gone(channel):  # noqa: F811
    """Moved by the vault's own move to a room-wide vault: the copy there has a new id and the file pointed at is
    deleted, so the reference loses it (its file emptied, the id it was written with kept) and is gone, on the list
    and when opened, saying nothing of where the copy is."""
    w = channel
    away = _stored(w, w.cvault, w.ada, "away.pdf")
    mid = _post(w, w.ada, w.cid, [(w.cvault, away)])
    (row,) = _rows(w, message_id=mid)
    elsewhere = _move(w, w.ada, away, w.rvault)
    assert elsewhere != away
    assert _one(w, "SELECT vault_id FROM files WHERE id = :f", f=elsewhere) == w.rvault
    assert _one(w, "SELECT count(*) FROM files WHERE id = :f", f=away) == 0
    (row,) = _rows(w, message_id=mid)
    assert (row.file_id, row.sent_file_id) == (None, away)
    out = _open(w, w.bob, row.id)
    assert (out["available"], out["gone"], out["vault_id"], out["file_id"]) == (False, True, None, None)
    with w.factory() as db:
        (said,) = [x for x in chat.page(db, _me(db, w.bob), w.cid)["messages"] if x["id"] == str(mid)]
    assert [(f["available"], f["gone"], f["file_id"]) for f in said["files"]] == [(False, True, None)]


def _team(w, monkeypatch, owner, *others):
    """A group of the Chats page, a vault of ``owner``'s own with a file, and the check of a file sent taken as
    passed (each of its parts is tests/test_chat_core.py's)."""
    vault = _own_vault(w, owner)
    with w.factory() as db:
        cid = chat.create_group(db, _me(db, owner), "Team", list(others)).id
    fid = _file(w, vault, "terms.pdf")
    monkeypatch.setattr(chat, "_check_files", lambda db, me, conv, files, passwords, receipts=None: [
        chat.Source(vault, fid, "terms.pdf", "application/pdf", 5)])
    monkeypatch.setattr(chat, "_refuse_strangers_for_files", lambda db, me, others: None)
    return cid, vault, fid


def test_a_chats_file_deleted_before_its_message_is_written_is_not_there(place, monkeypatch):  # noqa: F811
    w = place
    cid, vault, fid = _team(w, monkeypatch, w.ada, w.bob)
    _deleted_meanwhile(w, monkeypatch, fid)
    with w.factory() as db:
        with pytest.raises(chat.ChatError) as refused:
            chat.post(db, _me(db, w.ada), cid, "terms", files=[(vault, fid)])
    assert (refused.value.status, refused.value.detail) == (404, "A file you picked is no longer there.")
    assert _rows(w) == []


# --------------------------------------------------------------------------- what a hold keeps, what a case reads

def _case(w, *, rooms=(), people=(), vaults=(), held=(), files_from=None):
    """An active case over the chats of ``rooms`` and ``people``, with the vaults it reads, a hold standing on
    ``held``, written as an approval leaves them."""
    with w.factory() as db:
        auditor = m.User(id=uuid.uuid4(), username="auditor-" + secrets.token_hex(3), password_hash="x",
                         role=m.RoleEnum.USER, is_active=True)
        db.add(auditor)
        db.flush()
        case = m.ComplianceCase(id=uuid.uuid4(), status="active", purpose="internal_investigation", legal_basis="x",
                                justification_enc="x", owner_note_enc="x", auditor_id=auditor.id,
                                auditor_username=auditor.username, files_from=files_from)
        db.add(case)
        db.flush()
        for kind, targets in ((kc.ROOM_CHATS, rooms), (kc.PERSON_CHATS, people)):
            for target in targets:
                db.add(m.ComplianceCaseScope(case_id=case.id, kind=kind, target_id=target))
        for vault in vaults:
            db.add(m.ComplianceCaseVault(case_id=case.id, vault_id=vault, vault_type_at_approval="standard"))
        for vault in held:
            db.add(m.LegalHoldVault(case_id=case.id, vault_id=vault, placed_by_username="auditor"))
        db.commit()
        return case.id


def _cover(w, case_id, conversation_id, through_id, through):
    with w.factory() as db:
        db.add(m.ComplianceCaseChat(case_id=case_id, conversation_id=conversation_id, through_id=through_id,
                                    from_seq=0, through=through))
        db.commit()


def _read(w, case_id, conversation_id):
    """The conversation's messages as the case reads them, and as its export writes them in text."""
    now = ca.utcnow()
    with w.factory() as db:
        case = db.get(m.ComplianceCase, case_id)
        spans = cca.parts(db, case, conversation_id)[conversation_id]
        rows = cca.shown(db, case, cca.read_rows(db, case, conversation_id, spans, now), now)
    return [r for r in rows if r["kind"] == "text"], "".join(ce.message_text(r) for r in rows)


def test_a_reference_deleted_under_a_hold_is_kept_with_the_file_it_pointed_at(channel):  # noqa: F811
    w = channel
    case = _case(w, rooms=[w.rid], held=[w.cvault])
    _cover(w, case, w.cid, w.rid, "room")
    mid = _post(w, w.ada, w.cid, [(w.cvault, w.deck)])
    with w.factory() as db:
        chat.delete(db, _me(db, w.ada), mid, "everyone")
    assert _rows(w, message_id=mid) == []
    with w.engine.connect() as c:
        kept = c.execute(text("SELECT state, holder_id, vault_id, file_id, sent_file_id FROM held_chat_attachments "
                              "WHERE message_id = :m"), {"m": mid}).all()
    assert [tuple(k) for k in kept] == [("ref", w.ada, w.cvault, w.deck, w.deck)]


def test_a_case_opens_a_referenced_file_where_it_covers_the_rooms_vaults(channel):  # noqa: F811
    """Its vaults and its channels: the file opens, and the export's text names it by its id. Its channels alone:
    the name and the size, and why it is not opened."""
    w = channel
    both = _case(w, rooms=[w.rid], vaults=[w.cvault, w.rvault])
    chats_only = _case(w, rooms=[w.rid])
    for case in (both, chats_only):
        _cover(w, case, w.cid, w.rid, "room")
    _post(w, w.ada, w.cid, [(w.cvault, w.deck), (w.rvault, w.terms)])
    (said,), written = _read(w, both, w.cid)
    assert [(f["name"], f["size"], f["vault_id"], f["file_id"], f["not_opened"]) for f in said["files"]] == [
        ("deck.pdf", 5, str(w.cvault), str(w.deck), None), ("terms.pdf", 5, str(w.rvault), str(w.terms), None)]
    assert f"    file: deck.pdf (5 bytes), file id {w.deck}\n" in written
    (said,), written = _read(w, chats_only, w.cid)
    assert [(f["name"], f["size"], f["file_id"], f["not_opened"]) for f in said["files"]] == [
        ("deck.pdf", 5, None, cca.NOT_OPENED_VAULT), ("terms.pdf", 5, None, cca.NOT_OPENED_VAULT)]
    assert "    file: deck.pdf (5 bytes) (Not opened: not in a vault the case covers)\n" in written


def test_a_file_deleted_under_a_hold_opens_by_the_id_its_reference_kept(channel):  # noqa: F811
    w = channel
    case = _case(w, rooms=[w.rid], vaults=[w.cvault], held=[w.cvault])
    _cover(w, case, w.cid, w.rid, "room")
    mid = _post(w, w.ada, w.cid, [(w.cvault, w.deck)])
    with w.engine.begin() as c:
        c.execute(text("DELETE FROM files WHERE id = :f"), {"f": w.deck})
    assert [(r.file_id, r.sent_file_id) for r in _rows(w, message_id=mid)] == [(None, w.deck)]
    assert _one(w, "SELECT count(*) FROM held_files WHERE id = :f", f=w.deck) == 1
    (said,), _written = _read(w, case, w.cid)
    assert [(f["vault_id"], f["file_id"], f["not_opened"]) for f in said["files"]] == [
        (str(w.cvault), str(w.deck), None)]


def test_a_file_deleted_then_its_message_deleted_for_everyone_opens_by_the_id_the_kept_reference_kept(
        channel):  # noqa: F811
    """Under the hold the file goes first (the reference loses it), then the message, deleted for everyone: the kept
    reference has no file, only the id it was written with, and the case opens the kept file by it."""
    w = channel
    case = _case(w, rooms=[w.rid], vaults=[w.cvault], held=[w.cvault])
    _cover(w, case, w.cid, w.rid, "room")
    mid = _post(w, w.ada, w.cid, [(w.cvault, w.deck)])
    with w.engine.begin() as c:
        c.execute(text("DELETE FROM files WHERE id = :f"), {"f": w.deck})
    with w.factory() as db:
        chat.delete(db, _me(db, w.ada), mid, "everyone")
    assert _rows(w, message_id=mid) == []
    with w.engine.connect() as c:
        kept = c.execute(text("SELECT state, file_id, sent_file_id FROM held_chat_attachments WHERE message_id = :m"),
                         {"m": mid}).all()
    assert [tuple(k) for k in kept] == [("ref", None, w.deck)]
    assert _one(w, "SELECT count(*) FROM held_files WHERE id = :f", f=w.deck) == 1
    (said,), _written = _read(w, case, w.cid)
    assert said["id"] == str(mid) and said["deleted_at"] is not None
    assert [(f["name"], f["vault_id"], f["file_id"], f["not_opened"]) for f in said["files"]] == [
        ("deck.pdf", str(w.cvault), str(w.deck), None)]


def test_a_chats_file_deleted_under_a_hold_opens_by_the_id_its_row_kept(place, monkeypatch):  # noqa: F811
    w = place
    cid, vault, fid = _team(w, monkeypatch, w.ada, w.bob)
    case = _case(w, people=[w.ada], vaults=[vault], held=[vault])
    _cover(w, case, cid, w.ada, "person")
    with w.factory() as db:
        mid = chat.post(db, _me(db, w.ada), cid, "terms", files=[(vault, fid)]).message.id
    with w.engine.begin() as c:
        c.execute(text("DELETE FROM files WHERE id = :f"), {"f": fid})
    (source,) = _rows(w, message_id=mid, state="source")
    assert (source.file_id, source.sent_file_id) == (None, fid)
    (said,), _written = _read(w, case, cid)
    assert [(f["name"], f["vault_id"], f["file_id"], f["not_opened"]) for f in said["files"]] == [
        ("terms.pdf", str(vault), str(fid), None)]


def test_a_file_from_before_the_cases_dates_is_named_and_not_opened(channel):  # noqa: F811
    """The file is judged by its own upload and change times, not by when the message pointing at it was written."""
    w = channel
    old = datetime.utcnow() - timedelta(days=30)
    with w.engine.begin() as c:
        c.execute(text("UPDATE files SET created_at = :t, updated_at = :t WHERE id = :f"), {"t": old, "f": w.deck})
    case = _case(w, rooms=[w.rid], vaults=[w.cvault, w.rvault], files_from=datetime.utcnow() - timedelta(days=1))
    _cover(w, case, w.cid, w.rid, "room")
    _post(w, w.ada, w.cid, [(w.cvault, w.deck), (w.rvault, w.terms)])
    (said,), written = _read(w, case, w.cid)
    assert [(f["name"], f["file_id"], f["not_opened"]) for f in said["files"]] == [
        ("deck.pdf", None, "Not opened: outside the case's dates"), ("terms.pdf", str(w.terms), None)]
    assert "    file: deck.pdf (5 bytes) (Not opened: outside the case's dates)\n" in written
