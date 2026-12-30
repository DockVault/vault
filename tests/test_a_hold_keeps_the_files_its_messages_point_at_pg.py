"""What a legal hold keeps of the files a secure room's channel points at, on a real PostgreSQL in a throwaway container
(docker): app/core/kept_tables.py's files trigger, and the order it takes its locks in.

A message in a channel carries no copy: it points at the file where it is (a ``ref`` row). While a case with a hold
that stands covers the conversation (its channels, or the chats of someone in it), the file a reference of it points at
is kept when it is deleted, whatever its vault, as a file of a held vault is:

  * deleted, it is kept in held_files with its stored bytes, and a later case that covers the room's vaults opens it;
    the same under a hold on the chats of someone in the channel, and for a reference kept with its deleted message;
  * a file no held conversation points at is deleted as before, its bytes with it;
  * a cross-vault move and a same-name replacement keep the source;
  * a deletion and an approval at the same moment, each order forced: the file is kept whenever the approval commits
    first; neither waits for ever, and an approval that cannot have the conversations in time is refused with nothing
    written;
  * a vault holding such a file is not deleted, by the database's cascade or by the room's own deletions: a channel
    or a room-wide vault answers 409 with the messages' sentence, naming no case and no date, the room's erasure as a
    room a hold keeps, and each refusal an administrator met is recorded under the case;
  * the purge leaves the kept file while the hold stands and through its release's delay, and an undo in time keeps
    it; the purge and an undo at the same moment, each order forced;
  * the start installs the triggers and checks them, and a second start changes nothing.

Run: `pytest tests/test_a_hold_keeps_the_files_its_messages_point_at_pg.py`.
"""
import contextlib
import secrets
import shutil
import socket
import subprocess
import threading
import time
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from test_chat_references import _post, channel  # noqa: E402,F401
from test_chat_references_pg import _case, _cover, _one, _read  # noqa: E402
from test_host_accounts import PEPPER, _person  # noqa: E402
from test_rooms_core import _me, _own_vault, _vault_of, deal, place  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import audit_privacy, data_requirements, database, one_at_a_time  # noqa: E402
from app.core import case_chats  # noqa: E402
from app.core import case_rules  # noqa: E402
from app.core import chat  # noqa: E402
from app.core import kept_chats as kc  # noqa: E402
from app.core import kept_tables as kt  # noqa: E402
from app.core import legal_holds  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import settings_registry, surfaces  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.services import vault_service as vs  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-heldrefs-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
_TEMPLATE = "heldrefs_template"

WHY = dict(purpose="litigation_hold", legal_basis="legal_obligation",
           justification="A dispute over the deal is expected and its records must be kept.", owner_note="A hold.")
# How long a step is watched to show that it waits: far longer than any of them takes when nothing holds it back.
WAITS = 1.5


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
                         "-e", "POSTGRES_DB=heldrefs", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = "postgresql+psycopg2://postgres:" + _PG_PW + f"@127.0.0.1:{port}/" + "{}"
    admin = None
    try:
        last = None
        for _ in range(45):
            try:
                admin = create_engine(url.format("heldrefs"), isolation_level="AUTOCOMMIT")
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
        # Every model table, the kept tables and their triggers, as the start makes them, once; each test's database is
        # a copy.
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
    name = "heldrefs_" + secrets.token_hex(6)
    with server.admin.connect() as c:
        c.execute(text(f"CREATE DATABASE {name} TEMPLATE {_TEMPLATE}"))
    engine = create_engine(server.url.format(name), pool_size=6, max_overflow=6)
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
    monkeypatch.setattr(api, "_notify_account_change", lambda db, user, **kw: None)
    monkeypatch.setattr(api, "_guarded_publish_force", lambda name, message: True)
    w = SimpleNamespace(engine=engine, factory=factory, md=m.Base.metadata, storage=storage)
    try:
        yield w
    finally:
        engine.dispose()
        with server.admin.connect() as c:
            c.execute(text(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))


@pytest.fixture
def held(channel, monkeypatch):  # noqa: F811
    """The channel of tests/test_chat_references.py, carl (who places holds, in no room), otto's own vault (a hold
    names a vault), and the steps run as the routes run them: the settings at their defaults, nothing told after a
    commit, every SFTP server of this version, carl's right to place a hold in force."""
    from app.core import after_commit, auditor_rights, cases, sftp_versions
    from app.core import compliance_settings as cs
    from app.core import owner_notices as on
    w = channel
    w.carl = _person(w, "carl")
    w.uma = _person(w, "uma")                                       # who undoes a release
    w.otto = _person(w, "otto")
    w.outside = _own_vault(w, w.otto)
    values = {key: cs.current(key) for key in cs.KEYS}
    monkeypatch.setattr(cs, "current", lambda key: values[key])
    after_commit.handler(cases._NOTICES, lambda notices: None)
    after_commit.handler(on._NUDGES, lambda items: None)
    monkeypatch.setattr(legal_holds, "deliver", lambda notices: None)
    monkeypatch.setattr(auditor_rights, "deliver", lambda notices: None)
    monkeypatch.setattr(sftp_versions, "sftp_same_version",
                        lambda db_, **_k: sftp_versions.VersionCheck(True, sftp_versions.SAME, ("0.34.0",)))
    monkeypatch.setattr(auditor_rights, "auditor_live",
                        lambda db_, user, now=None: auditor_rights.Standing(True, None, SimpleNamespace(id=None)))
    yield w
    after_commit.handler(cases._NOTICES, cases._deliver)
    after_commit.handler(on._NUDGES, on._nudge)


# --------------------------------------------------------------------------- helpers

def _store(w, vault_id, who, name, *, replace=False):
    """A file stored by ``who`` through the real streaming upload and finish; its id and where its bytes are."""
    with w.factory() as db:
        svc = vs.VaultService(db, PermissionService(db))
        info, ctx = svc.upload_file_streaming(vault_id, name, _me(db, who), folder_id=None,
                                              mime_type="application/pdf")
        with ctx:
            ctx.write_chunk(b"x" * 64)
        new = svc.finalize_streaming_upload(info, ctx.get_total_size(), ctx.get_checksum(), replace_same_name=replace)
        return new.id, w.storage / new.storage_path


def _delete(w, who, fid):
    with w.factory() as db:
        vs.VaultService(db, PermissionService(db)).delete_file(fid, _me(db, who))


def _room_chats(w):
    return [{"kind": "room_chats", "target_id": str(w.rid)}]


def _place(db, w, chats, vaults=None):
    return legal_holds.place_hold_only(db, _me(db, w.carl), vaults or [w.outside], chats=chats, **WHY)


def _approve(w, chats, vaults=None):
    with w.factory() as db:
        case = _place(db, w, chats, vaults)
        db.commit()
        return case.id


def _kept(w, fid):
    return _one(w, "SELECT kept_reason FROM held_files WHERE id = :f", f=fid)


def _live(w, fid):
    return _one(w, "SELECT count(*) FROM files WHERE id = :f", f=fid)


def _written(w):
    """What an approval writes: cases, holds, what they cover of the chats."""
    return tuple(_one(w, f"SELECT count(*) FROM {t}")
                 for t in ("compliance_cases", "legal_hold_vaults", "compliance_case_chats"))


def _opens(w, fid):
    """What a case over the room's channels and its vaults reads of the first message: its files' ids, and why any
    was not opened."""
    case = _case(w, rooms=[w.rid], vaults=[w.cvault, w.rvault])
    _cover(w, case, w.cid, w.rid, "room")
    (said, *_rest), _written_text = _read(w, case, w.cid)
    return [(f["file_id"], f["not_opened"]) for f in said["files"]]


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


def _waits(run):
    """``run`` is still waiting after WAITS seconds: something it needs is held."""
    run.join(WAITS)
    assert run.is_alive()


def _held_commit(db, reached, go):
    """``db``'s commit waits, its work done and sent (its triggers run), until ``go``: what it locked stays locked."""
    real = db.commit

    def commit():
        db.flush()
        reached.set()
        assert go.wait(60)
        real()
    db.commit = commit


def _deleting(w, who, fid, *, reached=None, go=None):
    """A deletion of ``fid`` by ``who`` in a thread; with ``reached`` and ``go`` its commit waits for ``go``."""
    def run():
        with w.factory() as db:
            if go is not None:
                _held_commit(db, reached, go)
            vs.VaultService(db, PermissionService(db)).delete_file(fid, _me(db, who))
    return _Run(run)


# --------------------------------------------------------------------------- what is kept

def test_a_file_a_held_channel_points_at_is_kept_with_its_bytes_and_a_case_with_the_rooms_vaults_opens_it(held):
    w = held
    deck, deck_blob = _store(w, w.cvault, w.ada, "deck.pdf")
    terms, terms_blob = _store(w, w.rvault, w.ada, "terms.pdf")
    _post(w, w.bob, w.cid, [(w.cvault, deck), (w.rvault, terms)])
    _approve(w, _room_chats(w))
    _delete(w, w.ada, deck)
    _delete(w, w.ada, terms)
    for fid, blob in ((deck, deck_blob), (terms, terms_blob)):
        assert (_live(w, fid), _kept(w, fid)) == (0, "deleted")
        assert blob.exists()                                       # the stored bytes stay
    assert _opens(w, deck) == [(str(deck), None), (str(terms), None)]


def test_a_case_reads_a_file_messages_keep_after_its_vaults_hold_was_released_and_its_date_passed(held):
    """The room-wide vault was held by a case of its own, the room's channels by another; a file a channel message
    points at was deleted and kept. The vault's hold is released and the date its release set passes: the purge
    leaves the file, which the channels' hold still keeps, and a case over the room still opens it."""
    w = held
    terms, blob = _store(w, w.rvault, w.ada, "terms.pdf")
    _post(w, w.ada, w.cid, [(w.rvault, terms)])
    vault_case = _approve(w, [], vaults=[w.rvault])
    _approve(w, _room_chats(w))
    _delete(w, w.ada, terms)
    _release(w, vault_case, purge_in=-timedelta(minutes=1))
    assert _one(w, "SELECT purge_after IS NOT NULL FROM held_files WHERE id = :f", f=terms)   # the release set it
    with w.engine.begin() as c:
        c.execute(text("UPDATE held_files SET purge_after = :t WHERE id = :f"),
                  {"t": legal_holds.utcnow() - timedelta(minutes=1), "f": terms})
    assert _purge(w) == 0
    assert (_kept(w, terms), blob.exists()) == ("deleted", True)
    assert _opens(w, terms) == [(str(terms), None)]


def test_a_hold_on_the_chats_of_someone_in_the_channel_keeps_the_file_too(held):
    w = held
    deck, blob = _store(w, w.cvault, w.ada, "deck.pdf")
    _post(w, w.ada, w.cid, [(w.cvault, deck)])
    _approve(w, [{"kind": "person_chats", "target_id": str(w.bob)}])
    _delete(w, w.ada, deck)
    assert (_live(w, deck), _kept(w, deck), blob.exists()) == (0, "deleted", True)


def test_a_reference_kept_with_its_deleted_message_keeps_the_file_it_points_at(held):
    w = held
    deck, blob = _store(w, w.cvault, w.ada, "deck.pdf")
    mid = _post(w, w.ada, w.cid, [(w.cvault, deck)])
    _approve(w, _room_chats(w))
    with w.factory() as db:
        chat.delete(db, _me(db, w.ada), mid, "everyone")
    assert _one(w, "SELECT count(*) FROM chat_attachments WHERE message_id = :m", m=mid) == 0
    assert _one(w, "SELECT sent_file_id FROM held_chat_attachments WHERE message_id = :m", m=mid) == deck
    _delete(w, w.ada, deck)
    assert (_live(w, deck), _kept(w, deck), blob.exists()) == (0, "deleted", True)


def test_a_file_no_held_conversation_points_at_goes_with_its_bytes_as_before(held):
    """Pointed at before any hold, and not pointed at under one: each deleted, nothing kept, its bytes destroyed."""
    w = held
    before, before_blob = _store(w, w.cvault, w.ada, "before.pdf")
    _post(w, w.ada, w.cid, [(w.cvault, before)])
    _delete(w, w.ada, before)
    _approve(w, _room_chats(w))
    alone, alone_blob = _store(w, w.cvault, w.ada, "alone.pdf")
    _delete(w, w.ada, alone)
    for fid, blob in ((before, before_blob), (alone, alone_blob)):
        assert (_live(w, fid), _kept(w, fid), blob.exists()) == (0, None, False)


def test_a_move_to_another_room_vault_and_a_same_name_replacement_keep_the_source(held):
    w = held
    deck, deck_blob = _store(w, w.cvault, w.ada, "deck.pdf")
    terms, terms_blob = _store(w, w.cvault, w.ada, "terms.pdf")
    _post(w, w.ada, w.cid, [(w.cvault, deck), (w.cvault, terms)])
    _approve(w, _room_chats(w))
    with w.factory() as db:
        moved = vs.VaultService(db, PermissionService(db)).move_file(deck, _me(db, w.ada), w.rvault).id
    assert _one(w, "SELECT vault_id FROM files WHERE id = :f", f=moved) == w.rvault
    replaced, _blob = _store(w, w.cvault, w.ada, "terms.pdf", replace=True)
    assert replaced != terms
    assert (_live(w, deck), _kept(w, deck), deck_blob.exists()) == (0, "moved", True)
    assert (_live(w, terms), _kept(w, terms), terms_blob.exists()) == (0, "replaced", True)


# --------------------------------------------------------------------------- a deletion and an approval at once

def test_an_approval_that_holds_the_conversations_first_is_waited_for_and_the_file_kept(held):
    """The approval has locked the room's conversations and not committed: the deletion waits in its trigger, then
    reads the hold the approval committed, and keeps the file."""
    w = held
    deck, _blob = _store(w, w.cvault, w.ada, "deck.pdf")
    _post(w, w.ada, w.cid, [(w.cvault, deck)])
    with w.factory() as db:
        _place(db, w, _room_chats(w))
        deleting = _deleting(w, w.ada, deck)
        _waits(deleting)
        db.commit()
    deleting.done()
    assert (_live(w, deck), _kept(w, deck)) == (0, "deleted")


def test_a_deletion_that_holds_the_conversation_first_is_waited_for_and_the_hold_then_stands(held):
    """The deletion has run its trigger (no hold then: the file not kept) and not committed: the approval waits for
    the conversation, then places its hold; neither waits for ever."""
    w = held
    deck, _blob = _store(w, w.cvault, w.ada, "deck.pdf")
    _post(w, w.ada, w.cid, [(w.cvault, deck)])
    reached, go = threading.Event(), threading.Event()
    deleting = _deleting(w, w.ada, deck, reached=reached, go=go)
    assert reached.wait(30)
    approving = _Run(lambda: _approve(w, _room_chats(w)))
    _waits(approving)
    go.set()
    deleting.done()
    approving.done()
    assert (_live(w, deck), _kept(w, deck)) == (0, None)
    assert _one(w, "SELECT count(*) FROM compliance_case_chats WHERE conversation_id = :c", c=w.cid) == 1
    assert _one(w, "SELECT count(*) FROM legal_hold_vaults WHERE released_at IS NULL") == 1


def test_an_approval_committed_between_the_deletions_locks_and_its_delete_keeps_the_file(held, monkeypatch):
    """The deletion holds its vault's row and its file's, not yet the conversation: the approval goes through, and
    the deletion's trigger reads its hold."""
    w = held
    deck, _blob = _store(w, w.cvault, w.ada, "deck.pdf")
    _post(w, w.ada, w.cid, [(w.cvault, deck)])
    reached, go = threading.Event(), threading.Event()
    real = kt.mark_deletes

    def mark_deletes(db, reason, actor=None):
        reached.set()
        assert go.wait(60)
        return real(db, reason, actor)
    monkeypatch.setattr(kt, "mark_deletes", mark_deletes)
    deleting = _deleting(w, w.ada, deck)
    assert reached.wait(30)
    _approve(w, _room_chats(w))
    go.set()
    deleting.done()
    assert (_live(w, deck), _kept(w, deck)) == (0, "deleted")


def test_an_approval_that_cannot_have_the_conversations_in_time_is_refused_with_nothing_written(held, monkeypatch):
    w = held
    deck, _blob = _store(w, w.cvault, w.ada, "deck.pdf")
    _post(w, w.ada, w.cid, [(w.cvault, deck)])
    monkeypatch.setattr(case_chats, "LOCK_TRIES", 2)
    reached, go = threading.Event(), threading.Event()
    deleting = _deleting(w, w.ada, deck, reached=reached, go=go)
    assert reached.wait(30)
    with w.factory() as db:
        with pytest.raises(legal_holds.HoldRefused) as refused:
            _place(db, w, _room_chats(w))
        db.rollback()
    assert refused.value.reason == case_rules.CHATS_BUSY
    assert _written(w) == (0, 0, 0)
    go.set()
    deleting.done()
    assert (_live(w, deck), _kept(w, deck)) == (0, None)


# --------------------------------------------------------------------------- deleting a vault

def _vault_rows(w, vault_id):
    """A vault's deletion as a room's and the server operator's run it (VaultService.delete_vaults_rows_at_once):
    its files, its folders, then its row, committed."""
    with w.factory() as db:
        vs.VaultService(db, PermissionService(db)).delete_vaults_rows_at_once([vault_id], "room")
        db.commit()


def _refused_by_the_database(fn):
    from app.core import hold_refusals
    with pytest.raises(Exception) as refused:
        fn()
    assert hold_refusals.is_trigger_refusal(refused.value), refused.value
    return refused.value


def _vault_live(w, vault_id):
    return _one(w, "SELECT count(*) FROM vaults WHERE id = :v", v=vault_id)


def test_a_vault_holding_a_file_a_held_conversation_points_at_is_not_deleted_and_another_vault_is(held):
    """The database's cascade (the vault's row deleted alone) and the statements that delete its files first: each
    refused with the hold's hint, nothing deleted. A vault of the room nobody points into goes."""
    w = held
    terms, blob = _store(w, w.rvault, w.ada, "terms.pdf")
    _post(w, w.ada, w.cid, [(w.rvault, terms)])
    spare = _vault_of(w, w.rid, w.ada, name="Spare")
    loose, _loose_blob = _store(w, spare, w.ada, "loose.pdf")
    _approve(w, _room_chats(w))

    def cascade():
        with w.engine.begin() as c:
            c.execute(text("DELETE FROM vaults WHERE id = :v"), {"v": w.rvault})
    _refused_by_the_database(cascade)
    _refused_by_the_database(lambda: _vault_rows(w, w.rvault))
    assert (_vault_live(w, w.rvault), _live(w, terms), _kept(w, terms), blob.exists()) == (1, 1, None, True)
    _vault_rows(w, spare)
    assert (_vault_live(w, spare), _live(w, loose), _kept(w, loose)) == (0, 0, None)


def test_an_approval_first_keeps_the_file_of_a_vaults_deletion_that_waited_for_it_and_refuses_it(held):
    """The approval has locked the room's conversations and not committed: the vault's deletion waits in the files
    trigger, then keeps the file, and the vault is refused with nothing deleted."""
    from app.core import hold_refusals
    w = held
    terms, _blob = _store(w, w.rvault, w.ada, "terms.pdf")
    _post(w, w.ada, w.cid, [(w.rvault, terms)])
    with w.factory() as db:
        _place(db, w, _room_chats(w))
        deleting = _Run(lambda: _vault_rows(w, w.rvault))
        _waits(deleting)
        db.commit()
    deleting.join(60)
    assert not deleting.is_alive()
    assert hold_refusals.is_trigger_refusal(deleting.err), deleting.err
    assert (_vault_live(w, w.rvault), _live(w, terms), _kept(w, terms)) == (1, 1, None)


def test_an_approval_first_refuses_the_databases_cascade_that_waited_for_it_in_the_vaults_rule(held):
    """The approval has locked the room's conversations and not committed: the vault's row deleted alone (the
    database's cascade, which deletes its files after the row's rule has run) waits in the vault's rule, then is
    refused with nothing deleted, rather than deleting the vault and keeping its file."""
    from app.core import hold_refusals
    w = held
    terms, blob = _store(w, w.rvault, w.ada, "terms.pdf")
    _post(w, w.ada, w.cid, [(w.rvault, terms)])

    def cascade():
        with w.engine.begin() as c:
            c.execute(text("DELETE FROM vaults WHERE id = :v"), {"v": w.rvault})
    with w.factory() as db:
        _place(db, w, _room_chats(w))
        deleting = _Run(cascade)
        _waits(deleting)
        db.commit()
    deleting.join(60)
    assert not deleting.is_alive()
    assert hold_refusals.is_trigger_refusal(deleting.err), deleting.err
    assert (_vault_live(w, w.rvault), _live(w, terms), _kept(w, terms), blob.exists()) == (1, 1, None, True)


def test_a_vaults_deletion_first_is_waited_for_by_the_approval_and_the_hold_then_stands(held):
    """The deletion has deleted the vault's files and its row (no hold then) and not committed: the approval waits
    for the conversation, the vault goes, then the hold stands."""
    w = held
    terms, _blob = _store(w, w.rvault, w.ada, "terms.pdf")
    _post(w, w.ada, w.cid, [(w.rvault, terms)])
    reached, go = threading.Event(), threading.Event()

    def delete_held():
        with w.factory() as db:
            _held_commit(db, reached, go)
            vs.VaultService(db, PermissionService(db)).delete_vaults_rows_at_once([w.rvault], "room")
            db.commit()
    deleting = _Run(delete_held)
    assert reached.wait(30)
    approving = _Run(lambda: _approve(w, _room_chats(w)))
    _waits(approving)
    go.set()
    deleting.done()
    approving.done()
    assert (_vault_live(w, w.rvault), _live(w, terms), _kept(w, terms)) == (0, 0, None)
    assert _one(w, "SELECT count(*) FROM compliance_case_chats WHERE conversation_id = :c", c=w.cid) == 1


def test_an_approval_holding_the_vault_and_then_the_conversations_is_not_kept_waiting_by_the_vaults_deletion(
        held, monkeypatch):
    """The hold is on the vault and the room's channels: the approval has locked the vault's row and not yet the
    conversations when the vault's deletion starts, which deletes the vault's files before its row. The deletion waits
    for the vault before it takes a conversation, so the approval has them at once, and the deletion then keeps the
    file and is refused. Were the conversations taken first, the approval would wait for them behind a deletion that
    waits for the vault, and be refused as busy."""
    w = held
    terms, _blob = _store(w, w.rvault, w.ada, "terms.pdf")
    _post(w, w.ada, w.cid, [(w.rvault, terms)])
    monkeypatch.setattr(case_chats, "LOCK_TRIES", 3)
    locked, go = threading.Event(), threading.Event()
    real = legal_holds._lock_beside

    def lock_chats(db, case, **kw):
        locked.set()
        assert go.wait(60)
        return real(db, case, **kw)
    monkeypatch.setattr(legal_holds, "_lock_beside", lock_chats)
    approving = _Run(lambda: _approve(w, _room_chats(w), vaults=[w.rvault]))
    assert locked.wait(30)
    deleting = _Run(lambda: _vault_rows(w, w.rvault))
    _waits(deleting)
    go.set()
    approving.done()
    deleting.join(60)
    assert not deleting.is_alive()
    from app.core import hold_refusals
    assert hold_refusals.is_trigger_refusal(deleting.err), deleting.err
    assert (_vault_live(w, w.rvault), _live(w, terms), _kept(w, terms)) == (1, 1, None)


# --------------------------------------------------------------------------- the answers

def _refused(fn, *args):
    from app.core import rooms as R
    with pytest.raises(R.RoomError) as refused:
        fn(*args)
    return refused.value.status, refused.value.detail


def _recorded(w):
    """[(case id, the vault)] of the refusals recorded."""
    with w.engine.begin() as c:
        return [(r[0], r[1]) for r in c.execute(text(
            "SELECT case_id, details ->> 'vault_id' FROM audit_logs WHERE action = 'hold_blocked_delete' "
            "ORDER BY timestamp, id"))]


def _referenced(w):
    """A file of the channel's vault and one of the room-wide vault, both pointed at by a message of the channel,
    and a hold on the room's channels (a vault outside the room is the one it names); the case."""
    deck, _deck_blob = _store(w, w.cvault, w.ada, "deck.pdf")
    terms, _terms_blob = _store(w, w.rvault, w.ada, "terms.pdf")
    _post(w, w.ada, w.cid, [(w.cvault, deck), (w.rvault, terms)])
    return deck, terms, _approve(w, _room_chats(w))


def test_deleting_the_channel_answers_409_with_the_holds_sentence_naming_no_case_and_deletes_nothing(held):
    from app.core import rooms as R
    w = held
    deck, _terms, case = _referenced(w)
    with w.factory() as db:
        assert _refused(R.delete_channel, db, _me(db, w.ada), w.rid, w.cid) == (409, R.ROOM_KEPT)
    assert (_vault_live(w, w.cvault), _live(w, deck), _kept(w, deck)) == (1, 1, None)
    assert _one(w, "SELECT count(*) FROM chat_conversations WHERE id = :c", c=w.cid) == 1
    assert _recorded(w) == [(case, str(w.cvault))]


def test_erasing_the_room_and_deleting_a_room_wide_vault_answer_409_and_delete_nothing(held):
    from app.core import rooms as R
    w = held
    _deck, terms, case = _referenced(w)
    with w.factory() as db:
        assert _refused(R.delete_vault, db, _me(db, w.ada), w.rid, w.rvault) == (409, R.ROOM_KEPT)
    assert (_vault_live(w, w.rvault), _live(w, terms)) == (1, 1)
    with w.factory() as db:
        R.close(db, _me(db, w.ada), w.rid)
    with w.factory() as db:
        assert _refused(R.delete_room, db, _me(db, w.ada), w.rid) == (409, R.ROOM_KEPT)
    with w.factory() as db:
        assert db.get(m.Room, w.rid).state == R.CLOSED
    assert (_vault_live(w, w.rvault), _vault_live(w, w.cvault), _live(w, terms)) == (1, 1, 1)
    first, erased = _recorded(w)                       # the vault's deletion, then the room's erasure
    assert first == (case, str(w.rvault))
    assert erased[0] == case and erased[1] in (str(w.cvault), str(w.rvault))


@pytest.mark.parametrize("refused_by", ["the_question", "the_database"])
def test_a_refused_erasure_is_recorded_once_under_every_case_that_keeps_the_room(held, monkeypatch, refused_by):
    """Three cases keep the room: a hold on its channels keeps both its vaults through the files a message points at,
    a hold on the room-wide vault itself, and a case about bob (its custodian), who is in the room, holding a vault
    outside it. The room's erasure is refused and recorded once under each case: a vault's cases with the first of
    their vaults in id order, the custodian's case with bob. So it is when the question saw none of the holds (all
    placed after it, ``the_database``) and the database refused the delete."""
    from app.core import rooms as R
    w = held
    _deck, _terms, chats_case = _referenced(w)
    vault_case = _approve(w, [], vaults=[w.rvault])
    custodian_case = _approve(w, [])
    with w.factory() as db:
        db.add(m.ComplianceCaseScope(case_id=custodian_case, kind="custodian", target_id=w.bob))
        db.commit()
    with w.factory() as db:
        R.close(db, _me(db, w.ada), w.rid)
    if refused_by == "the_database":
        monkeypatch.setattr(R, "_held", lambda db, room, vaults: None)
    with w.factory() as db:
        assert _refused(R.delete_room, db, _me(db, w.ada), w.rid) == (409, R.ROOM_KEPT)
    assert (_vault_live(w, w.rvault), _vault_live(w, w.cvault)) == (1, 1)
    with w.engine.begin() as c:
        rows = {r[0]: (r[1], r[2]) for r in c.execute(text(
            "SELECT case_id, details ->> 'vault_id', details ->> 'target_user_id' FROM audit_logs "
            "WHERE action = 'hold_blocked_delete'"))}
        assert c.execute(text("SELECT count(*) FROM audit_logs WHERE action = 'hold_blocked_delete'")).scalar() == 3
    first = min(str(w.cvault), str(w.rvault))
    assert rows == {chats_case: (first, None), vault_case: (str(w.rvault), None), custodian_case: (None, str(w.bob))}


def test_a_vault_keeping_a_file_a_held_message_points_at_is_refused_with_the_messages_sentence_under_the_case(held):
    """The file deleted and kept: the vault is kept as long as the message is, the answer names no case and no date,
    and the refusal is recorded under the case whose hold keeps the message."""
    from app.core import rooms as R
    w = held
    _deck, terms, case = _referenced(w)
    _delete(w, w.ada, terms)
    assert _kept(w, terms) == "deleted"
    with w.factory() as db:
        assert _refused(R.delete_vault, db, _me(db, w.ada), w.rid, w.rvault) == (409, R.ROOM_KEPT)
    assert _vault_live(w, w.rvault) == 1
    assert _recorded(w) == [(case, str(w.rvault))]


@pytest.mark.parametrize("terms_now", ["kept", "live", "old_release_waits", "old_release_kept_a_file"])
def test_a_vault_only_messages_keep_names_neither_an_old_hold_nor_its_date(held, terms_now):
    """An old hold on the room-wide vault was released and its purge time came long ago (``old_release_waits``: it
    has not come yet). A file of the vault a held message points at is deleted and kept (``kept``), or is still in
    it: deleting the vault answers with the messages' sentence, naming no case and no date. The refusal is recorded
    under the case whose hold keeps the message, with no date. An old release is not recorded, whether its time came
    or not, as it kept nothing of the vault; one that kept a file deleted while it stood
    (``old_release_kept_a_file``) waits for its purge, and is recorded too, with the latest purge time of the
    releases that wait (its own)."""
    from app.core import rooms as R
    w = held
    waits = terms_now in ("old_release_waits", "old_release_kept_a_file")
    old = _approve(w, [], vaults=[w.rvault])
    if terms_now == "old_release_kept_a_file":
        note, _note_blob = _store(w, w.rvault, w.ada, "note.txt")
        _delete(w, w.ada, note)
        assert _kept(w, note) == "deleted"
    purge = _release(w, old, purge_in=timedelta(days=1) if waits else -timedelta(days=1))
    terms, _blob = _store(w, w.rvault, w.ada, "terms.pdf")
    _post(w, w.ada, w.cid, [(w.rvault, terms)])
    case = _approve(w, _room_chats(w))
    if terms_now == "kept":
        _delete(w, w.ada, terms)
    with w.factory() as db:
        assert _refused(R.delete_vault, db, _me(db, w.ada), w.rid, w.rvault) == (409, R.ROOM_KEPT)
    assert (_vault_live(w, w.rvault), _kept(w, terms), _live(w, terms)) == (
        1, "deleted" if terms_now == "kept" else None, 0 if terms_now == "kept" else 1)
    with w.engine.begin() as c:
        dated = {r[0]: r[1] for r in c.execute(text(
            "SELECT case_id, details ->> 'purge_after' FROM audit_logs WHERE action = 'hold_blocked_delete'"))}
    if terms_now == "old_release_kept_a_file":
        assert set(dated) == {old, case} and dated[case] is None
        assert datetime.fromisoformat(dated[old]) == purge
    else:
        assert dated == {case: None}


def test_the_databases_refusal_after_the_question_gives_the_same_answers(held, monkeypatch):
    """A hold the question did not see (it answered nothing): the database refuses, and the room's deletions answer
    409 as above, with nothing deleted."""
    from app.core import hold_refusals
    from app.core import rooms as R
    w = held
    deck, terms, case = _referenced(w)
    real, real_meanwhile, refused = hold_refusals.vault_keeping, R._held_meanwhile, []

    def not_yet(db, vault_id, now=None):                # every question sees nothing, until the database refuses
        return real(db, vault_id, now) if refused else None

    def meanwhile(db, me, ids):
        refused.append(ids)
        return real_meanwhile(db, me, ids)
    monkeypatch.setattr(hold_refusals, "vault_keeping", not_yet)
    monkeypatch.setattr(R, "_held_meanwhile", meanwhile)
    with w.factory() as db:
        assert _refused(R.delete_channel, db, _me(db, w.ada), w.rid, w.cid) == (409, R.ROOM_KEPT)
    assert (_vault_live(w, w.cvault), _live(w, deck), _kept(w, deck)) == (1, 1, None)
    assert _recorded(w) == [(case, str(w.cvault))] and refused == [[w.cvault]]
    with w.factory() as db:
        R.close(db, _me(db, w.ada), w.rid)
    monkeypatch.setattr(R, "_held", lambda db, room, vaults: None)
    with w.factory() as db:
        assert _refused(R.delete_room, db, _me(db, w.ada), w.rid) == (409, R.ROOM_KEPT)
    with w.factory() as db:
        assert db.get(m.Room, w.rid).state == R.CLOSED
    assert (_vault_live(w, w.rvault), _vault_live(w, w.cvault), _live(w, terms)) == (1, 1, 1)
    first, erased = _recorded(w)                       # the channel's deletion, then the room's erasure
    assert first == (case, str(w.cvault))
    assert erased[0] == case and erased[1] in (str(w.cvault), str(w.rvault))


# --------------------------------------------------------------------------- the purge, a release and its undo

def _kept_deck(w):
    """A file of the channel's vault a held message points at, deleted and kept; the case."""
    deck, blob = _store(w, w.cvault, w.ada, "deck.pdf")
    _post(w, w.ada, w.cid, [(w.cvault, deck)])
    case = _approve(w, _room_chats(w))
    _delete(w, w.ada, deck)
    assert _kept(w, deck) == "deleted"
    return deck, blob, case


def _release(w, case, *, purge_in=None):
    """Release the case's holds; with ``purge_in``, their purge time set that far from now."""
    with w.factory() as db:
        legal_holds.release(db, db.get(m.ComplianceCase, case), reason="The dispute was settled.")
        db.commit()
    if purge_in is not None:
        with w.engine.begin() as c:
            c.execute(text("UPDATE legal_hold_vaults SET purge_after = :t WHERE case_id = :c"),
                      {"t": legal_holds.utcnow() + purge_in, "c": case})
    return _one(w, "SELECT max(purge_after) FROM legal_hold_vaults WHERE case_id = :c", c=case)


TIME_FOR_THE_UNDO = timedelta(minutes=10)       # an undo begins before the purge's time, on any machine


def _its_time_comes(monkeypatch, after):
    """The purge's time ``after`` has come: from here on the clock the holds are judged by is past it."""
    real = legal_holds.utcnow
    ahead = after - real() + timedelta(seconds=1)
    monkeypatch.setattr(legal_holds, "utcnow", lambda: real() + ahead)


def _purge(w, now=None, record=None):
    return legal_holds.purge(w.factory, now=now, record=record)


def _undo(db, w, case):
    return legal_holds.undo_release(db, db.get(m.ComplianceCase, case), by=_me(db, w.uma))


def _standing(w, case):
    """The case's holds that stand on the vaults it named, outside the room. While the room is tied to the case (someone
    held is in it), the room's vaults are held with them; tests/test_a_hold_keeps_a_whole_room_pg.py checks those."""
    return _one(w, "SELECT count(*) FROM legal_hold_vaults WHERE case_id = :c AND released_at IS NULL "
                   "AND vault_id NOT IN (SELECT id FROM vaults WHERE room_id = :r)", c=case, r=w.rid)


def test_the_purge_leaves_the_file_while_the_hold_stands_and_through_the_delay_and_takes_it_after(held):
    w = held
    deck, blob, case = _kept_deck(w)
    assert _purge(w) == 0
    after = _release(w, case)
    assert _purge(w) == 0
    assert (_kept(w, deck), blob.exists()) == ("deleted", True)
    assert _purge(w, now=after + timedelta(minutes=1)) == 1
    assert (_kept(w, deck), blob.exists()) == (None, False)
    assert _one(w, "SELECT count(*) FROM audit_logs WHERE action = 'held_file_purged' AND resource_id = :f",
                f=str(deck)) == 1


def test_a_file_kept_for_messages_alone_is_read_until_their_hold_is_past_its_purge(held):
    """A file of a vault no hold covers, kept only because a message under a hold points at it, has no purge date of
    its own. A case reads it while the hold stands and while its release waits for the purge; once the purge time has
    come it is due, as the purge finds it, though the purge has not taken it yet."""
    from app.core import case_access
    w = held
    terms, _blob = _store(w, w.rvault, w.ada, "terms.pdf")
    _post(w, w.ada, w.cid, [(w.rvault, terms)])
    case = _approve(w, _room_chats(w))
    _delete(w, w.ada, terms)

    def read():
        with w.factory() as db:
            return db.query(m.HeldFile.id).filter(
                m.HeldFile.id == terms, case_access._not_due(m.HeldFile, legal_holds.utcnow())).count()
    dated = "SELECT purge_after IS NOT NULL FROM held_files WHERE id = :f"
    assert (_kept(w, terms), _one(w, dated, f=terms), read()) == ("deleted", False, 1)
    _release(w, case, purge_in=timedelta(days=1))
    assert (_one(w, dated, f=terms), read()) == (False, 1)
    with w.engine.begin() as c:
        c.execute(text("UPDATE legal_hold_vaults SET purge_after = :t WHERE case_id = :c"),
                  {"t": legal_holds.utcnow() - timedelta(minutes=1), "c": case})
    assert (_kept(w, terms), read()) == ("deleted", 0)
    assert _purge(w) == 1
    assert _kept(w, terms) is None


def test_a_file_an_earlier_release_dated_is_read_while_a_later_hold_keeps_it(held):
    """A file and a folder deleted under a hold on the room-wide vault are kept; the hold is released and its purge
    time passes, so they are due. Before the purge takes them, a second case places a hold on the vault: the purge
    now leaves them, and their purge time goes, as an undo clears it, so the case reads them."""
    from app.core import case_access
    w = held
    first = _approve(w, [], vaults=[w.rvault])
    with w.factory() as db:                  # confirmed, so its placer may place another hold on the vault later
        assert legal_holds.confirm(db, db.get(m.ComplianceCase, first)) == 1
        db.commit()
    note, _blob = _store(w, w.rvault, w.ada, "note.txt")
    _delete(w, w.ada, note)
    with w.factory() as db:
        svc = vs.VaultService(db, PermissionService(db))
        drafts = svc.create_folder(w.rvault, "Drafts", _me(db, w.ada)).id
        assert svc.delete_folder_tree(w.rvault, drafts, _me(db, w.ada)).folder_deleted
    _release(w, first, purge_in=-timedelta(minutes=1))
    with w.engine.begin() as c:
        for table, kept in (("held_files", note), ("held_folders", drafts)):
            c.execute(text(f"UPDATE {table} SET purge_after = :t WHERE id = :k"),
                      {"t": legal_holds.utcnow() - timedelta(minutes=1), "k": kept})

    def read():
        with w.factory() as db:
            now = legal_holds.utcnow()
            return tuple(db.query(model.id).filter(model.id == kept, case_access._not_due(model, now)).count()
                         for model, kept in ((m.HeldFile, note), (m.HeldFolder, drafts)))
    assert (_kept(w, note), read()) == ("deleted", (0, 0))
    _approve(w, [], vaults=[w.rvault])
    dated = "SELECT (SELECT count(*) FROM held_files WHERE id = :f AND purge_after IS NULL)" \
            " + (SELECT count(*) FROM held_folders WHERE id = :d AND purge_after IS NULL)"
    assert (_kept(w, note), read(), _one(w, dated, f=note, d=drafts)) == ("deleted", (1, 1), 2)
    _purge(w)
    assert (_kept(w, note), read()) == ("deleted", (1, 1))


def test_the_start_takes_a_passed_date_off_what_a_standing_hold_keeps_and_leaves_every_other_date(held):
    """As an earlier release left them: what a released hold kept of the room-wide vault (a file and a folder) still
    dated though a later hold stands there, and what it kept of otto's vault dated with no hold standing. The start's
    step takes the date off the first two only, deletes nothing, and a second run changes nothing."""
    w = held
    first = _approve(w, [], vaults=[w.rvault, w.outside])
    with w.factory() as db:                  # confirmed, so its placer may place another hold on the vault later
        assert legal_holds.confirm(db, db.get(m.ComplianceCase, first)) == 2
        db.commit()
    note, _blob = _store(w, w.rvault, w.ada, "note.txt")
    _delete(w, w.ada, note)
    with w.factory() as db:
        svc = vs.VaultService(db, PermissionService(db))
        drafts = svc.create_folder(w.rvault, "Drafts", _me(db, w.ada)).id
        assert svc.delete_folder_tree(w.rvault, drafts, _me(db, w.ada)).folder_deleted
    memo, _memo_blob = _store(w, w.outside, w.otto, "memo.txt")
    _delete(w, w.otto, memo)
    _release(w, first, purge_in=-timedelta(minutes=1))
    _approve(w, [], vaults=[w.rvault])
    passed = (legal_holds.utcnow() - timedelta(minutes=1)).replace(microsecond=0)
    with w.engine.begin() as c:              # the dates an earlier release left on the room-wide vault's rows
        for table, kept in (("held_files", note), ("held_folders", drafts), ("held_files", memo)):
            c.execute(text(f"UPDATE {table} SET purge_after = :t WHERE id = :k"), {"t": passed, "k": kept})

    def dates():
        return tuple(_one(w, f"SELECT purge_after FROM {table} WHERE id = :k", k=kept)
                     for table, kept in (("held_files", note), ("held_folders", drafts), ("held_files", memo)))

    def rows():
        return tuple(_one(w, f"SELECT count(*) FROM {t}") for t in ("held_files", "held_folders", "held_name_history"))
    before = rows()
    assert dates() == (passed, passed, passed)
    for cleared in (2, 0):
        with w.factory() as db:
            assert legal_holds.clear_kept_dates_under_standing_holds(db) == cleared
            db.commit()
        assert (dates(), rows()) == ((None, None, passed), before)


def test_a_release_undone_before_the_purge_keeps_the_file(held):
    w = held
    deck, blob, case = _kept_deck(w)
    after = _release(w, case)
    with w.factory() as db:
        _undo(db, w, case)
        db.commit()
    assert _standing(w, case) == 1
    assert _purge(w, now=after + timedelta(days=1)) == 0
    assert (_kept(w, deck), blob.exists()) == ("deleted", True)


def test_a_purge_that_took_the_file_first_leaves_the_undo_too_late(held, monkeypatch):
    """The undo starts before the purge time and has the vaults; the purge, once the time has come, takes the file
    and holds its conversation; the undo, waiting for the conversation, reads the time after it has it, and is refused
    as too late: no hold is restored over a file already purged."""
    w = held
    deck, blob, case = _kept_deck(w)
    after = _release(w, case, purge_in=TIME_FOR_THE_UNDO)
    holding, go, at_chats = threading.Event(), threading.Event(), threading.Event()
    real = legal_holds._lock_beside

    def lock_chats(db, case_, **kw):
        at_chats.set()
        assert holding.wait(60)
        return real(db, case_, **kw)
    monkeypatch.setattr(legal_holds, "_lock_beside", lock_chats)

    def undo():
        with w.factory() as db:
            _undo(db, w, case)
            db.commit()
    undoing = _Run(undo)
    assert at_chats.wait(30) and legal_holds.utcnow() < after
    _its_time_comes(monkeypatch, after)

    def record(db, n, table):
        holding.set()
        assert go.wait(60)
    purging = _Run(lambda: _purge(w, record=record))
    assert holding.wait(30)
    _waits(undoing)
    go.set()
    assert purging.done() == 1
    with pytest.raises(legal_holds.HoldRefused) as refused:
        undoing.done()
    assert refused.value.reason == legal_holds.UNDO_TOO_LATE
    assert (_kept(w, deck), blob.exists(), _standing(w, case)) == (None, False, 0)


def test_an_undo_that_holds_the_conversations_first_leaves_the_file_to_the_hold_it_restores(held, monkeypatch):
    """The undo has the vaults and the conversations, before the purge time, and has not committed; the purge, once
    the time has come, leaves the file for its next pass, which finds the hold standing again. (The purge's last
    step, the hold marker, waits for the undo's commit: the files are decided before it.)"""
    w = held
    deck, blob, case = _kept_deck(w)
    after = _release(w, case, purge_in=TIME_FOR_THE_UNDO)
    files_done = threading.Event()
    real = legal_holds._sync_marker

    def sync_marker(db):
        if threading.current_thread() is not threading.main_thread():
            files_done.set()
        return real(db)
    monkeypatch.setattr(legal_holds, "_sync_marker", sync_marker)
    with w.factory() as db:
        _undo(db, w, case)
        _its_time_comes(monkeypatch, after)
        purging = _Run(lambda: _purge(w))
        assert files_done.wait(30)
        assert (_kept(w, deck), blob.exists()) == ("deleted", True)
        db.commit()
    assert purging.done() == 0
    assert _standing(w, case) == 1
    assert _purge(w) == 0
    assert (_kept(w, deck), blob.exists()) == ("deleted", True)


def _out_of_reach(w, how):
    """A channel keeping a file of the room-wide vault: a message of the channel pointed at it, the message was deleted
    and kept under a hold on bob's chats, the file was deleted and kept (a kept reference points at it); then bob, who
    never wrote in it, was taken out of it (``left``: the channel stays in the case's sight for his earlier stay), or
    the case, made active, was narrowed by its auditor to its vault alone (``narrowed``: it asks for no chats now, and
    its record of the channel stays, and keeps it). The channel itself cannot be deleted meanwhile: the room is kept for
    the case while someone it holds was in it (tests/test_a_hold_keeps_a_whole_room_pg.py). The file, its stored
    bytes, the case."""
    from app.core import cases
    from app.core import rooms as R
    terms, blob = _store(w, w.rvault, w.ada, "terms.pdf")
    mid = _post(w, w.ada, w.cid, [(w.rvault, terms)])
    case = _approve(w, [{"kind": "person_chats", "target_id": str(w.bob)}])
    with w.factory() as db:
        chat.delete(db, _me(db, w.ada), mid, "everyone")
    _delete(w, w.ada, terms)
    with w.factory() as db:
        if how == "left":
            R.remove_from_channel(db, _me(db, w.ada), w.rid, w.cid, w.bob)
    if how == "narrowed":
        with w.engine.begin() as c:
            c.execute(text("UPDATE compliance_cases SET status = 'active' WHERE id = :k"), {"k": case})
        with w.factory() as db:
            k = db.get(m.ComplianceCase, case)
            cases.narrow(db, k, by=db.get(m.User, k.auditor_id), chats=[])
            db.commit()
            assert not case_chats.asked(db, k)
    with w.factory() as db:
        whose = case_chats.subjects(db, db.get(m.ComplianceCase, case))
        # Taken out of it, bob is still followed there for his earlier stay; narrowed, the case follows no chats.
        assert (w.cid in {p[0] for p in case_chats._places(db, whose)}) == (how == "left")
    assert _one(w, "SELECT count(*) FROM chat_conversations WHERE id = :c", c=w.cid) == 1
    assert _one(w, "SELECT count(*) FROM compliance_case_chats WHERE case_id = :k AND conversation_id = :c",
                k=case, c=w.cid) == 1
    assert (_kept(w, terms), blob.exists(), _kept_messages(w) >= 1) == ("deleted", True, True)
    return terms, blob, case


def _kept_messages(w):
    """What the channel's messages left kept: deleted messages, the texts a deletion wiped, their files' references."""
    return sum(_one(w, f"SELECT count(*) FROM {t} WHERE conversation_id = :c", c=w.cid)
               for t in ("held_chat_messages", "held_chat_texts", "held_chat_attachments"))


@pytest.mark.parametrize("how", ["left", "narrowed"])
def test_an_undo_that_read_its_time_before_the_purge_keeps_what_a_channel_left_or_deleted_kept(held, monkeypatch,
                                                                                                how):
    """The channel is not among the chats the case follows now. The undo reads its time before the purge time and
    stops right there, uncommitted; once the time has come, the purge of the files and the purge of the kept messages
    run to their end; then the undo commits. The hold it restores keeps the file, its bytes and the channel's
    messages: the undo holds the conversations the case recorded, and its records, from before it reads the time,
    and the purges leave what they cannot have."""
    w = held
    terms, blob, case = _out_of_reach(w, how)
    messages = _kept_messages(w)
    after = _release(w, case, purge_in=TIME_FOR_THE_UNDO)
    undoer = {}
    armed, at_time, go = threading.Event(), threading.Event(), threading.Event()
    real_chats, real_now = legal_holds._lock_beside, legal_holds.utcnow

    def lock_chats(db, case_, **kw):
        real_chats(db, case_, **kw)
        armed.set()                                    # the next time the undo reads is the time it judges by

    def utcnow():
        if armed.is_set() and threading.current_thread() is undoer.get("thread"):
            armed.clear()
            read = real_now()
            at_time.set()
            assert go.wait(60)
            return read
        return real_now()
    monkeypatch.setattr(legal_holds, "_lock_beside", lock_chats)
    monkeypatch.setattr(legal_holds, "utcnow", utcnow)

    def undo():
        undoer["thread"] = threading.current_thread()
        with w.factory() as db:
            _undo(db, w, case)
            db.commit()
    undoing = _Run(undo)
    assert at_time.wait(30)
    assert real_now() < after                          # the undo's time is before the purge time
    _its_time_comes(monkeypatch, after)
    files = _Run(lambda: _purge(w)).done()
    conversations = _Run(lambda: kc.purge(w.factory, now=legal_holds.utcnow())).done()
    # Nothing purged: the file and its bytes kept, the channel's messages kept.
    assert (files, conversations, _kept(w, terms), blob.exists(), _kept_messages(w)) == (
        0, 0, "deleted", True, messages)
    go.set()
    undoing.done()
    assert _standing(w, case) == 1
    assert (_purge(w), kc.purge(w.factory, now=legal_holds.utcnow())) == (0, 0)
    assert (_kept(w, terms), blob.exists(), _kept_messages(w)) == ("deleted", True, messages)


@pytest.mark.parametrize("how", ["left", "narrowed"])
@pytest.mark.parametrize("which", ["messages"])
def test_a_purge_that_took_what_a_channel_left_or_deleted_kept_first_leaves_the_undo_too_late(held, monkeypatch,
                                                                                               how, which):
    """The undo starts before the purge time and has the vaults; the purge, once the time has come, takes the kept
    messages and holds the conversation or its records; the undo waits for them, reads the time after, and is refused
    as too late: no hold is restored over what was purged. A file the channel kept cannot go first: it is in one of the
    room's vaults, held with the case while the room is tied to it (bob is in it), so the undo has its vault before the
    purge (the test above)."""
    w = held
    terms, blob, case = _out_of_reach(w, how)
    after = _release(w, case, purge_in=TIME_FOR_THE_UNDO)
    holding, go, at_chats = threading.Event(), threading.Event(), threading.Event()
    real = legal_holds._lock_beside

    def lock_chats(db, case_, **kw):
        at_chats.set()
        assert holding.wait(60)
        return real(db, case_, **kw)
    monkeypatch.setattr(legal_holds, "_lock_beside", lock_chats)

    def undo():
        with w.factory() as db:
            _undo(db, w, case)
            db.commit()
    undoing = _Run(undo)
    assert at_chats.wait(30) and legal_holds.utcnow() < after
    _its_time_comes(monkeypatch, after)

    def record(db, n, table):
        holding.set()
        assert go.wait(60)
    purging = _Run(lambda: _purge(w, record=record) if which == "files"
                   else kc.purge(w.factory, now=legal_holds.utcnow(), record=record))
    assert holding.wait(30)
    _waits(undoing)
    go.set()
    assert purging.done() == 1
    with pytest.raises(legal_holds.HoldRefused) as refused:
        undoing.done()
    assert refused.value.reason == legal_holds.UNDO_TOO_LATE
    assert _standing(w, case) == 0
    if which == "files":
        assert (_kept(w, terms), blob.exists()) == (None, False)
    else:
        assert _kept_messages(w) == 0


def test_someone_joining_a_channel_while_an_undo_holds_the_case_ends_neither(held):
    """An active case follows bob's chats, its hold released. An undo of the release has the turn of holds and the
    case's row, as its route takes them, when ada adds bob to a channel: the database's rule records the channel
    under the case, and its check of the case's row does not wait for the undo, which then takes the turn of who is
    in which conversation. Neither waits for the other in a circle: bob is in the channel, the case records it, the
    hold stands again."""
    from app.api import compliance_router
    from app.core import rooms as R
    w = held
    case = _approve(w, [{"kind": "person_chats", "target_id": str(w.bob)}])
    with w.engine.begin() as c:
        c.execute(text("UPDATE compliance_cases SET status = 'active' WHERE id = :k"), {"k": case})
    _release(w, case, purge_in=timedelta(days=1))
    with w.factory() as db:
        second = R.create_channel(db, _me(db, w.ada), w.rid, "Second").id
    has_row, go = threading.Event(), threading.Event()

    def undo():
        with w.factory() as db:
            legal_holds.take_turn(db, shared=False)
            k = compliance_router._case_or_404(db, case, lock=True)
            has_row.set()
            assert go.wait(60)
            legal_holds.undo_release(db, k, by=_me(db, w.uma))
            db.commit()
    undoing = _Run(undo)
    assert has_row.wait(30)

    def join():
        with w.factory() as db:
            R.add_to_channel(db, _me(db, w.ada), w.rid, second, [w.bob])
    joining = _Run(join)
    joining.join(WAITS)
    go.set()
    joining.done()
    undoing.done()
    assert _standing(w, case) == 1
    assert _one(w, "SELECT count(*) FROM compliance_case_chats WHERE case_id = :k AND conversation_id = :c",
                k=case, c=second) == 1


def test_an_undo_holds_a_channel_its_person_left_so_a_file_deleted_meanwhile_is_kept(held):
    """bob, whose chats the case follows, was taken out of the channel. The undo holds the channel's conversation as
    it holds those he is still in: a file a message there points at, deleted while the undo is under way, waits for
    it and is then kept by the hold it restored."""
    from app.core import rooms as R
    w = held
    terms, blob = _store(w, w.rvault, w.ada, "terms.pdf")
    _post(w, w.ada, w.cid, [(w.rvault, terms)])
    case = _approve(w, [{"kind": "person_chats", "target_id": str(w.bob)}])
    with w.factory() as db:
        R.remove_from_channel(db, _me(db, w.ada), w.rid, w.cid, w.bob)
    _release(w, case)
    with w.factory() as db:
        _undo(db, w, case)
        deleting = _Run(lambda: _delete(w, w.ada, terms))
        _waits(deleting)
        db.commit()
    deleting.done()
    assert (_standing(w, case), _live(w, terms), _kept(w, terms), blob.exists()) == (1, 0, "deleted", True)


# --------------------------------------------------------------------------- the start

def _catalog(w):
    with w.engine.connect() as c:
        functions = dict(c.execute(text(
            "SELECT p.proname, p.prosrc FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname = current_schema() AND p.prorettype = 'trigger'::regtype")).all())
        triggers = dict(c.execute(text(
            "SELECT t.tgname, pg_get_triggerdef(t.oid) FROM pg_trigger t WHERE NOT t.tgisinternal")).all())
        columns = c.execute(text(
            "SELECT table_name, column_name, data_type FROM information_schema.columns "
            "WHERE table_name LIKE 'held_%' ORDER BY table_name, ordinal_position")).all()
    return functions, triggers, columns


def test_the_start_installs_the_files_rule_checks_it_and_a_second_start_changes_nothing(world):
    w = world

    def start():
        with Session(bind=w.engine) as db:
            kt.install(db)
            kc.install(db)
            db.commit()
        with Session(bind=w.engine) as db:
            assert kt.problems(db) == [] and kc.problems(db) == []
            kt.verify(db)
            kc.verify(db)
    start()
    first = _catalog(w)
    functions = first[0]
    with Session(bind=w.engine) as db:
        columns = [c[0] for c in kt.columns_of(db, "files")]
    assert functions["dv_keep_files"] == kt.keep_function_body("files", "held_files", columns)
    assert "held_chat_attachments" in functions["dv_keep_files"]
    assert "chat_" not in functions["dv_keep_folders"]
    start()
    assert _catalog(w) == first


def test_the_groups_lines_are_read_before_the_turn_and_only_those_written_in_meanwhile_under_it(held, monkeypatch):
    """A case's lock reads every group's lines before it takes the turn of who is in which conversation, which holds
    every join and leave while it is held; under the turn it reads again only the groups written in meanwhile. bob is
    taken out of the channel between the two reads: the channel is read again, his time in it ends at the line saying
    so, and no other group is read twice."""
    from app.core import rooms as R
    w = held
    case = _approve(w, [{"kind": "person_chats", "target_id": str(w.bob)}])
    calls, real = [], case_chats._stints

    def removing():
        with w.factory() as other:
            R.remove_from_channel(other, _me(other, w.ada), w.rid, w.cid, w.bob)

    def stints(db, people, *, conversations=None):
        calls.append(None if conversations is None else set(conversations))
        out = real(db, people, conversations=conversations)
        if len(calls) == 1:                            # between the read before the turn and the turn
            run = _Run(removing)
            run.done(timeout=15)
        return out
    monkeypatch.setattr(case_chats, "_stints", stints)
    with w.factory() as db:
        k = db.get(m.ComplianceCase, case)
        case_chats.lock(db, k)
        places = case_chats._places_now(db, k)
        db.rollback()
    line = _one(w, "SELECT max(seq) FROM chat_messages WHERE conversation_id = :c AND kind = 'system'", c=w.cid)
    assert calls == [None, {w.cid}]
    assert [(frm, to) for conv, _through, who, frm, to in places if conv == w.cid and who == w.bob][-1][1] == line
