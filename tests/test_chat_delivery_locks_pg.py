"""A chat file being delivered as a vault or an account is deleted, on a real PostgreSQL in a throwaway container
(docker; app/core/chat.py _deliver_one, app/services/vault_service.py delete_vaults_rows_at_once): the two are brought
to where each holds what the other needs, in both orders.

  * the recipient's account deleted, by an administrator or on the host, with their main vault: the copy comes wholly
    before it and goes with the vault, or wholly after it and is not made; neither side is ended by the database;
  * the sender's account deleted: the recipient has the one copy, with its record, or none;
  * an upload into a folder of a vault being deleted, the same ring without a chat;
  * a transaction the database did end is repeated, and the file arrives once;
  * a copy whose COMMIT is carried out after its connection broke keeps its file, however late that is.

Every one of the first three was a deadlock: the deletion took the files and then the vault, the delivery the vault and
then the file; the delivery took the conversation and then the sender, the account's deletion the other way round. The
tries and what the two sides are told: tests/test_chat_delivery_tries.py, offline.
"""
import contextlib
import threading
import time

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_an_uploads_commit_that_comes_late_pg import _behind_a_relay, _once_it_is_waited_for  # noqa: E402
from test_chat_references import _stored  # noqa: E402
from test_chat_references_pg import _one, server, world  # noqa: E402,F401
from test_host_accounts import _person  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import chat  # noqa: E402
from app.core import chat_settings as cs  # noqa: E402
from app.core import contacts, database, default_vault, endpoint_permissions, host_accounts  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.services import vault_service as vs  # noqa: E402
from app.services.vault_service import DestinationGoneError, VaultService  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture
def office(world, monkeypatch):  # noqa: F811
    """root, an administrator; ada, who sent bob the file "terms.pdf" of her main vault in a chat; the copy waits."""
    w = world
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    w.ada = _person(w, "ada", email="ada@example.com")
    w.bob = _person(w, "bob", email="bob@example.com")
    real = cs.value
    monkeypatch.setattr(cs, "value", lambda key: True if key == cs.ATTACHMENTS else real(key))
    monkeypatch.setattr(endpoint_permissions, "endpoint_permission_denial", lambda *a, **k: None)
    monkeypatch.setattr(chat, "_sharing_on", lambda db: True)
    monkeypatch.setattr(chat, "_may_share", lambda db, me: True)
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.9")
    monkeypatch.setattr(chat, "DELIVERY_PAUSES", (0, 0), raising=False)
    w.tries, w.failed = [], []
    once = chat._deliver_one
    monkeypatch.setattr(chat, "_deliver_one", lambda db, aid: (w.tries.append(aid), once(db, aid))[1])
    from app.core import safe_log
    monkeypatch.setattr(safe_log, "log_failure", lambda what, exc: w.failed.append(f"{what}: {str(exc)[:200]}"))
    with w.factory() as db:
        w.ada_main = default_vault.ensure(db, db.get(m.User, w.ada)).vault_id
        main = default_vault.ensure(db, db.get(m.User, w.bob))
        w.bob_main, w.shared = main.vault_id, main.shared_folder_id
        first, second = contacts.ordered(w.ada, w.bob)
        db.add(m.Contact(user_a_id=first, user_b_id=second))
        db.commit()
    w.terms = _stored(w, w.ada_main, w.ada, "terms.pdf")
    with w.factory() as db:
        w.cid = chat.open_direct(db, db.get(m.User, w.ada), w.bob)[0].id
    with w.factory() as db:
        posted = chat.post(db, db.get(m.User, w.ada), w.cid, "the terms", files=[(w.ada_main, w.terms)])
        w.mid, (w.copy,) = posted.message.id, posted.pending
    return w


class _Side(threading.Thread):
    """One side: ``step`` in a thread of its own. It stops once, at its first statement that begins with ``at``
    (before it, or ``after`` it ran), and goes on when it is told to. ``done()``: its answer, or what it raised.
    A statement is its own by its thread, or by its session: an account is deleted in a worker thread, on the session
    its request began with."""

    def __init__(self, w, step, at=None, *, after=False):
        super().__init__(daemon=True)
        self.step, self.at, self.out, self.err = step, at, None, None
        self.runs_in = self                                       # another thread once a coroutine has one (_run)
        self.there, self.on = threading.Event(), threading.Event()
        self.pid = None                                           # of the session its last statement went to
        event.listen(w.engine, "before_cursor_execute", self._session)
        if at is not None:
            event.listen(w.engine, "after_cursor_execute" if after else "before_cursor_execute", self._statement)

    def _session(self, conn, _cursor, _statement, _parameters, _context, _many):
        if threading.current_thread() is self.runs_in:
            self.pid = _pid(conn)

    def _statement(self, _conn, _cursor, statement, _parameters, _context, _many):
        if self.there.is_set() or not statement.startswith(self.at):
            return
        if threading.current_thread() is self.runs_in or (self.pid and _pid(_conn) == self.pid):
            self.there.set()
            assert self.on.wait(60), "never told to go on"

    def run(self):
        try:
            self.out = self.step()
        except BaseException as exc:  # noqa: BLE001 -- handed to the test
            self.err = exc

    def done(self):
        self.join(60)
        assert not self.is_alive(), "still waiting: a lock was never let go"
        if self.err is not None:
            raise self.err
        return self.out


def _pid(conn):
    return conn.connection.driver_connection.get_backend_pid()


async def _run(side, coroutine):
    side.runs_in = threading.current_thread()
    return await coroutine


def _as_far_as_it_gets(w, side, other=None):
    """Until ``side`` is at its stop, waits for what the session ``other`` holds, or has ended; says which. Any other
    wait is not asked about: a deletion sets threads of the vault's own going, and they wait for locks as well."""
    for _ in range(600):
        if side.there.is_set() and not side.on.is_set():
            return "stopped"
        if not side.is_alive():
            return "ended"
        if other and side.pid and _one(w, "SELECT :other = ANY(pg_blocking_pids(:pid))", other=other, pid=side.pid):
            return "waits"
        time.sleep(0.05)
    raise AssertionError("it neither stopped, waited nor ended")


def _meet(w, first, second):
    """``first`` goes to its stop. ``second`` starts, and goes as far as it gets. Then ``first`` goes on as far as it
    gets, then ``second``. How far ``second`` got at first: the test says so of the order it wants."""
    first.start()
    assert _as_far_as_it_gets(w, first) == "stopped", first.err
    second.start()
    how = _as_far_as_it_gets(w, second, first.pid)
    first.on.set()
    _as_far_as_it_gets(w, first, second.pid)
    second.on.set()
    return how


def _delivery(w, at=None, **kw):
    return _Side(w, lambda: chat.deliver_pending([w.copy]), at, **kw)


def _deletion(w, who, by, at=None, **kw):
    delete_user = api.delete_user
    while hasattr(delete_user, "__wrapped__"):
        delete_user = delete_user.__wrapped__

    def step():
        with w.factory() as db:
            if by == "host":
                return host_accounts.delete_person(db, api, db.get(m.User, who))
            return run_coroutine(_run(side, delete_user(user_id=who, current_user=db.get(m.User, w.root), db=db,
                                                        request=None)))
    side = _Side(w, step, at, **kw)
    return side


def _copies(w):
    return _one(w, "SELECT count(*) FROM files WHERE vault_id = :v", v=w.bob_main)


def _blobs(w, vault_id):
    """The files on the disk under ``vault_id``'s directory."""
    return [p for p in w.storage.rglob("*") if p.is_file() and str(vault_id) in str(p)]


BY = pytest.mark.parametrize("by", ["administrator", "host"])


# --------------------------------------------------------------------------- the recipient's account

@BY
def test_a_copy_being_written_as_its_recipients_account_is_deleted_goes_with_the_account(office, by):
    """The delivery is at the row that says "delivered", the deletion comes: it waits for the vault, and then deletes
    what was delivered. The deletion once had the files' rows by then, and each waited for the other."""
    w = office
    delivery = _delivery(w, "UPDATE chat_attachments")
    deletion = _deletion(w, w.bob, by, "DELETE FROM files", after=True)
    _meet(w, delivery, deletion)
    assert delivery.done() == [w.cid]
    deletion.done()
    assert w.failed == [] and len(w.tries) == 1
    assert _one(w, "SELECT count(*) FROM users WHERE id = :u", u=w.bob) == 0
    assert _one(w, "SELECT count(*) FROM vaults WHERE id = :v", v=w.bob_main) == 0
    assert _copies(w) == 0 and _one(w, "SELECT count(*) FROM shared_items") == 0
    assert _blobs(w, w.bob_main) == []


@BY
@pytest.mark.parametrize("at", ["DELETE FROM files", "DELETE FROM folders", "DELETE FROM users"])
def test_a_copy_that_comes_as_its_recipients_account_is_deleted_is_not_made(office, by, at):
    w = office
    deletion = _deletion(w, w.bob, by, at, after=True)
    delivery = _delivery(w)
    assert _meet(w, deletion, delivery) == "waits"
    deletion.done()
    assert delivery.done() == []                                  # nobody is left to tell of it but the sender's page
    assert w.failed == []
    assert _one(w, "SELECT count(*) FROM users WHERE id = :u", u=w.bob) == 0
    assert _copies(w) == 0 and _one(w, "SELECT count(*) FROM shared_items") == 0
    assert _blobs(w, w.bob_main) == []


# --------------------------------------------------------------------------- the sender's account

@BY
def test_a_copy_being_written_as_its_senders_account_is_deleted_arrives_once(office, by):
    """The delivery holds the conversation and is at the first of its rows that names the sender, the audit log's; the
    deletion of the sender's account comes, whose cascade needs the conversation. It once held the sender's row by
    then. The message goes with the sender; the file stays with the one it was sent to, and so does its record.
    Mutation: the rows of the two people not locked (_still_wanted): caught."""
    w = office
    delivery = _delivery(w, "INSERT INTO audit_logs")
    deletion = _deletion(w, w.ada, by)
    assert _meet(w, delivery, deletion) == "waits"
    assert delivery.done() == [w.cid]
    deletion.done()
    assert w.failed == [] and len(w.tries) == 1
    assert _one(w, "SELECT count(*) FROM users WHERE id = :u", u=w.ada) == 0
    assert _copies(w) == 1 and _one(w, "SELECT count(*) FROM shared_items") == 1
    assert _one(w, "SELECT count(*) FROM chat_attachments WHERE id = :a", a=w.copy) == 0
    assert _one(w, "SELECT username FROM audit_logs WHERE action = 'chat_file_delivered'") == "ada"
    assert len(_blobs(w, w.bob_main)) == 1


@BY
def test_a_copy_that_comes_as_its_senders_account_is_deleted_is_not_made(office, by):
    """The message went with its sender, so nothing is left that would say the file did not come."""
    w = office
    deletion = _deletion(w, w.ada, by, "DELETE FROM users", after=True)
    delivery = _delivery(w)
    assert _meet(w, deletion, delivery) == "waits"
    deletion.done()
    assert delivery.done() == []
    assert w.failed == []
    assert _copies(w) == 0 and _one(w, "SELECT count(*) FROM shared_items") == 0
    assert _one(w, "SELECT count(*) FROM chat_attachments WHERE id = :a", a=w.copy) == 0
    assert _blobs(w, w.bob_main) == []


# --------------------------------------------------------------------------- the same ring without a chat

def _upload(w, at=None, **kw):
    """bob finishes an upload into a folder of the vault ``w.team``."""
    def step():
        with w.factory() as db:
            svc = VaultService(db, PermissionService(db))
            info, ctx = svc.upload_file_streaming(w.team, "plan.pdf", db.get(m.User, w.bob), folder_id=w.folder,
                                                  mime_type="application/pdf")
            with ctx:
                ctx.write_chunk(b"x" * 64)
            return svc.finalize_streaming_upload(info, ctx.get_total_size(), ctx.get_checksum()).id
    return _Side(w, step, at, **kw)


def _vault_deletion(w, at=None, **kw):
    def step():
        with w.factory() as db:
            return VaultService(db, PermissionService(db)).delete_vault(w.team, db.get(m.User, w.bob))
    return _Side(w, step, at, **kw)


@pytest.fixture
def team(office):
    """A vault of bob's with a folder in it."""
    w = office
    with w.factory() as db:
        svc = VaultService(db, PermissionService(db))
        w.team = svc.create_vault("Team", db.get(m.User, w.bob)).id
        w.folder = svc.create_folder(w.team, "Plans", db.get(m.User, w.bob)).id
    return w


def test_an_upload_into_a_folder_and_the_deletion_of_its_vault_take_turns(team):
    """The upload holds the vault's row and comes to its file's, which names the folder: the deletion once had the
    folder's row by then and waited for the vault's."""
    w = team
    upload, deletion = _upload(w, "INSERT INTO files"), _vault_deletion(w, "DELETE FROM folders", after=True)
    _meet(w, upload, deletion)
    assert upload.done()
    deletion.done()
    assert _one(w, "SELECT count(*) FROM vaults WHERE id = :v", v=w.team) == 0
    assert _one(w, "SELECT count(*) FROM files WHERE vault_id = :v", v=w.team) == 0
    assert _blobs(w, w.team) == []


def test_an_upload_that_comes_as_its_vault_is_deleted_finds_no_vault(team):
    w = team
    deletion, upload = _vault_deletion(w, "DELETE FROM folders", after=True), _upload(w)
    assert _meet(w, deletion, upload) == "waits"
    deletion.done()
    with pytest.raises(DestinationGoneError):
        upload.done()
    assert _blobs(w, w.team) == []


# --------------------------------------------------------------------------- a transaction the database ended

def test_a_delivery_the_database_ended_is_repeated_and_arrives_once(office):
    """Somebody else holds the conversation and then asks for the vault, against the written order: the database ends
    the delivery, which holds the vault and waits for the conversation. The other goes through; the delivery is made
    again from its row on, and there is one copy, one record of it, and one file on the disk."""
    w = office
    with w.engine.connect() as other:
        other.execute(text("SET LOCAL deadlock_timeout = '20s'"))
        other.execute(text("SELECT id FROM chat_conversations WHERE id = :c FOR UPDATE"), {"c": w.cid})
        delivery = _delivery(w)
        delivery.start()
        assert _as_far_as_it_gets(w, delivery, _pid(other)) == "waits"
        other.execute(text("SELECT id FROM vaults WHERE id = :v FOR UPDATE"), {"v": w.bob_main})
        other.commit()
    assert delivery.done() == [w.cid]
    assert len(w.tries) == 2 and w.failed == []
    assert _copies(w) == 1 and _one(w, "SELECT count(*) FROM shared_items") == 1
    assert _one(w, "SELECT count(*) FROM chat_attachments WHERE id = :a AND state = 'delivered' AND vault_id = :v "
                   "AND file_id IS NOT NULL AND source_file_id IS NULL", a=w.copy, v=w.bob_main) == 1
    assert _one(w, "SELECT file_count FROM vaults WHERE id = :v", v=w.bob_main) == 1
    assert _one(w, "SELECT count(*) FROM audit_logs WHERE action = 'chat_file_delivered'") == 1
    assert len(_blobs(w, w.bob_main)) == 1


def test_two_workers_with_one_copy_in_hand_make_one(office):
    """Two processes that take the same waiting copy up: the second waits for the first and finds it made."""
    w = office
    first, second = _delivery(w, "INSERT INTO shared_items"), _delivery(w)
    assert _meet(w, first, second) == "waits"
    assert first.done() == [w.cid]
    second.done()
    assert w.failed == []
    assert _copies(w) == 1 and _one(w, "SELECT count(*) FROM shared_items") == 1
    assert _one(w, "SELECT state FROM chat_attachments WHERE id = :a", a=w.copy) == "delivered"
    assert len(_blobs(w, w.bob_main)) == 1


@pytest.mark.parametrize("comes", ["while it is waited for", "after everybody gave up"])
def test_a_copy_whose_commit_comes_late_keeps_its_file(office, monkeypatch, comes):
    """The connection breaks at the COMMIT of the copy's row, which the database carries out all the same. Asked at once
    whether a row names the file, it said no: the file was removed, and the recipient had a file nobody can open.
    Mutation: the file removed on that first answer."""
    w = office
    straight, w.url, given_up = w.engine, w.engine.url, threading.Event()
    monkeypatch.setattr(vs, "STORAGE_TURN_WAIT_SECONDS", 1 if comes == "after everybody gave up" else 20)
    monkeypatch.setattr(chat, "DELIVERY_TRIES", 1)
    between = _behind_a_relay(w, monkeypatch, _once_it_is_waited_for(w) if comes == "while it is waited for"
                              else lambda: given_up.wait(30))
    broken = create_engine(w.engine.url, connect_args={"options": "-c lock_timeout=1000"})
    w.engine = straight

    @contextlib.contextmanager
    def context():
        with sessionmaker(bind=broken, autocommit=False, autoflush=False)() as db:
            yield db
            db.commit()
    monkeypatch.setattr(database, "get_db_context", context)
    try:
        told = chat.deliver_pending([w.copy])
        given_up.set()
        assert between.done.wait(20), "the COMMIT never reached the database"
        assert told == ([w.cid] if comes == "while it is waited for" else [])
        for _ in range(100):
            if _one(w, "SELECT state FROM chat_attachments WHERE id = :a", a=w.copy) == "delivered":
                break
            time.sleep(0.05)
        path = _one(w, "SELECT storage_path FROM files WHERE vault_id = :v", v=w.bob_main)
        assert path and (w.storage / path).exists(), "the row names a file that is gone"
        assert _copies(w) == 1 and len(_blobs(w, w.bob_main)) == 1
    finally:
        given_up.set()
        between.listening.close()
        broken.dispose()
