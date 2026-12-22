"""The deletion of an ended upload link's emptied vault, and a file stored into that vault at the same moment, on a
real PostgreSQL in a throwaway container (docker; app/core/emptied_link_vaults.py).

The deletion counts what the vault holds under the vault's row lock (FOR UPDATE, read fresh), taken first; a file's
store takes the same row's lock as its row is written (VaultService._claim_room). Held at either point:

  * the deletion first, its count made (nothing in the vault), before it deletes: the store waits for the vault's row
    and is refused once it is gone (DestinationGoneError), its file never written; the vault and the link are gone;
  * the store first, holding the vault's row before its file's row is written: the deletion waits for it, then counts
    the file, and keeps the vault and the link.

Without the lock the store went through in the first order and its file went with the vault, reported stored; in the
second the deletion counted nothing, waited only at the vault's own delete, and took the file just committed with the
vault. Each side runs in a thread with a connection of its own. tests/test_emptied_upload_link_vaults.py covers the
rest offline.

The link's row is locked next, after the vault's, and the link's end is checked under that lock. An extension of a
link that has just expired, made at the same moment:

  * the extension first, its row written and not yet committed: the deletion waits for it, sees the link live again,
    and keeps both;
  * the deletion first, its checks made: the extension waits for it and changes no row.

Read without the lock, the deletion checked the link as it was before the extension, waited only at the cascade, and
deleted the link the extension had just been answered for.

Before either lock the deletion asks the same conditions without one, as the routes do after a delete in a vault: a
live link's vault takes no lock, so a vault's row held elsewhere keeps neither waiting.

A legal hold on the link's vault, a real one (its case and its hold row, the database's triggers installed): revoking
the link and the expiry sweep's run both keep the vault, raise nothing and log no failure; asked, the hold keeps the
deletion from being tried at all, and where the question misses it the database refuses the deletion, which is rolled
back and not taken for a failure.

A live grant of the owner's device, or a live temporary credential of the owner's, keeps the vault under the locks;
another person's (a former member's), or a credential whose connection has finished, keeps nothing.
"""
import contextlib
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from test_deleting_an_account_in_a_case_pg import _case_number, _person, pg_url  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.core import database, file_expiry  # noqa: E402
from app.core import deployment_profile  # noqa: E402
from app.core import emptied_link_vaults  # noqa: E402
from app.core import kept_tables  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.services import vault_service as vs  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]
MIB = 1024 ** 2


class _Side(threading.Thread):
    """One side: ``step`` with a session of its own; ``outcome`` is what it returned, or what it raised."""

    def __init__(self, url, step, name):
        super().__init__(daemon=True, name=name)
        self.url, self.step, self.outcome = url, step, None

    def run(self):
        engine = create_engine(self.url)
        db = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        try:
            self.outcome = ("ok", self.step(db))
        except Exception as failed:  # noqa: BLE001 -- what the test is about
            self.outcome = ("failed", type(failed).__name__)
        finally:
            db.close()
            engine.dispose()


class _Gate:
    """Holds the first call made in the thread named ``name`` until it is opened."""

    def __init__(self, name):
        self.name = name
        self.reached, self.open = threading.Event(), threading.Event()

    def __call__(self):
        if threading.current_thread().name == self.name and not self.reached.is_set():
            self.reached.set()
            assert self.open.wait(60), "the gate was never opened"


@pytest.fixture
def ended(pg_url, tmp_path, monkeypatch):  # noqa: F811
    """cy under the personal profile (what links receive is kept 10 days after they end), and an upload link of hers
    that has ended (revoked) with nothing in its vault, marked as a revocation under those days marks it
    (receivers.keep_days_applied)."""
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path / "storage"))
    monkeypatch.setattr(settings, "deployment_profile", deployment_profile.PERSONAL)
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    engine = create_engine(pg_url)
    with engine.begin() as c:
        cy = _person(c, "cy-" + secrets.token_hex(3))
    db = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    try:
        user = db.get(m.User, cy)
        drop = vs.VaultService(db, PermissionService(db)).create_vault(
            name="drop-" + secrets.token_hex(4), owner=user, description="Upload link drop", vault_type="standard",
            size_limit=MIB)
        receiver = m.Receiver(owner_id=cy, vault_id=drop.id, label="Signed pages", kind="standard",
                              token_hash=secrets.token_hex(32), token_len=20, secret_kind="none",
                              max_total_bytes=MIB, revoked=True, retention_days=10, keep_days_applied=True)
        db.add(receiver)
        db.commit()
        assert emptied_link_vaults.applies(db)
        made = type("Ended", (), {})()
        made.url, made.engine, made.cy, made.drop, made.id = pg_url, engine, cy, drop.id, receiver.id
    finally:
        db.close()
    yield made
    engine.dispose()


def _put(link, db, name="late.txt"):
    svc = vs.VaultService(db, PermissionService(db))
    info, ctx = svc.upload_file_streaming(link.drop, name, db.get(m.User, link.cy), folder_id=None,
                                          mime_type="text/plain")
    with ctx:
        ctx.write_chunk(name.encode() * 10)
    return str(svc.finalize_streaming_upload(info, ctx.get_total_size(), ctx.get_checksum()).id)


def _state(link) -> dict:
    with link.engine.connect() as c:
        return {"vault": c.execute(text("SELECT count(*) FROM vaults WHERE id = :v"), {"v": link.drop}).scalar(),
                "link": c.execute(text("SELECT count(*) FROM receivers WHERE id = :r"), {"r": link.id}).scalar(),
                "files": c.execute(text("SELECT count(*) FROM files WHERE vault_id = :v"), {"v": link.drop}).scalar()}


def _waiting_on_a_lock(link, seconds=15.0) -> bool:
    """Whether a connection waits for a row lock, asked until it does (``seconds`` at most)."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        with link.engine.connect() as c:
            if c.execute(text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                              "AND datname = current_database()")).scalar():
                return True
        time.sleep(0.1)
    return False


def test_the_deletion_first_refuses_a_file_stored_meanwhile_and_the_vault_and_the_link_go(ended, monkeypatch):
    """Mutation: the vault's row read without its lock: the store goes through while the deletion is held, and its
    file goes with the vault, caught."""
    gate = _Gate("removal")
    real = kept_tables.vault_keeps
    monkeypatch.setattr(kept_tables, "vault_keeps", lambda db, vault_id: (gate(), real(db, vault_id))[1])
    removal = _Side(ended.url, lambda db: emptied_link_vaults.remove_if_emptied(db, ended.id), "removal")
    removal.start()
    assert gate.reached.wait(30), removal.outcome
    store = _Side(ended.url, lambda db: _put(ended, db), "store")
    try:
        store.start()
        store.join(3)
        assert store.is_alive() or store.outcome[0] == "failed", ("the store did not wait for the vault", store.outcome)
    finally:
        gate.open.set()
        removal.join(60)
        store.join(60)
    assert removal.outcome == ("ok", True), removal.outcome
    assert store.outcome == ("failed", "DestinationGoneError"), store.outcome
    assert _state(ended) == {"vault": 0, "link": 0, "files": 0}


def test_the_store_first_is_counted_and_the_vault_and_the_link_stay(ended, monkeypatch):
    """Mutation: the vault's row read without its lock: the deletion counts nothing, and the file just stored goes
    with the vault, caught."""
    gate = _Gate("store")
    real = vs.VaultService._claim_room

    def _claimed(self, file_info, total_size):
        real(self, file_info, total_size)
        gate()
    monkeypatch.setattr(vs.VaultService, "_claim_room", _claimed)
    store = _Side(ended.url, lambda db: _put(ended, db), "store")
    store.start()
    assert gate.reached.wait(30), store.outcome
    removal = _Side(ended.url, lambda db: emptied_link_vaults.remove_if_emptied(db, ended.id), "removal")
    try:
        removal.start()
        assert _waiting_on_a_lock(ended), "the deletion did not wait for the store's lock"
    finally:
        gate.open.set()
        store.join(60)
        removal.join(60)
    assert store.outcome[0] == "ok", store.outcome
    assert removal.outcome == ("ok", False), removal.outcome
    assert _state(ended) == {"vault": 1, "link": 1, "files": 1}
    with ended.engine.connect() as c:
        assert c.execute(text("SELECT id FROM files WHERE vault_id = :v"), {"v": ended.drop}).scalar() == uuid.UUID(
            store.outcome[1])


# --------------------------------------------------------------------------- an extension of the link meanwhile

_EXTEND = "UPDATE receivers SET expires_at = (now() AT TIME ZONE 'utc') + interval '1 day' WHERE id = :r"


def _expired_a_minute_ago(link):
    """The link ended on its own, a minute ago, rather than revoked: an extension makes it live again."""
    with link.engine.begin() as c:
        c.execute(text("UPDATE receivers SET revoked = false, "
                       "expires_at = (now() AT TIME ZONE 'utc') - interval '1 minute' WHERE id = :r"), {"r": link.id})


def _extended(link, db) -> int:
    """The extension's write of the link's row, as extend_receiver makes it: how many rows it changed."""
    changed = db.execute(text(_EXTEND), {"r": link.id}).rowcount
    db.commit()
    return changed


def test_an_extension_first_keeps_the_link_and_its_vault(ended):
    """The extension holds the link's row, not yet committed, as the deletion starts: the deletion waits for it, sees
    the link live again, and deletes nothing. Mutation: the link's row read without its lock: the deletion checks the
    link as it was, waits only at the cascade, and deletes the link just extended, caught."""
    _expired_a_minute_ago(ended)
    engine = create_engine(ended.url)
    extension = engine.connect()
    try:
        held = extension.begin()
        assert extension.execute(text(_EXTEND), {"r": ended.id}).rowcount == 1
        removal = _Side(ended.url, lambda db: emptied_link_vaults.remove_if_emptied(db, ended.id), "removal")
        removal.start()
        assert _waiting_on_a_lock(ended), ("the deletion did not wait for the extension", removal.outcome)
        held.commit()
        removal.join(60)
    finally:
        extension.close()
        engine.dispose()
    assert removal.outcome == ("ok", False), removal.outcome
    assert _state(ended) == {"vault": 1, "link": 1, "files": 0}


def test_the_deletion_first_makes_an_extension_find_no_link(ended, monkeypatch):
    """The deletion holds the link's row, its checks made: the extension waits for it and changes no row, never one
    that is then deleted. Mutation: the link's row read without its lock: the extension is not held, commits (one
    row: answered as made) and the link goes with its vault all the same, caught."""
    _expired_a_minute_ago(ended)
    gate = _Gate("removal")
    real = kept_tables.vault_keeps
    monkeypatch.setattr(kept_tables, "vault_keeps", lambda db, vault_id: (gate(), real(db, vault_id))[1])
    removal = _Side(ended.url, lambda db: emptied_link_vaults.remove_if_emptied(db, ended.id), "removal")
    removal.start()
    assert gate.reached.wait(30), removal.outcome
    extension = _Side(ended.url, lambda db: _extended(ended, db), "extension")
    try:
        extension.start()
        waited = _waiting_on_a_lock(ended, seconds=5)
    finally:
        gate.open.set()
        removal.join(60)
        extension.join(60)
    assert removal.outcome == ("ok", True), removal.outcome
    assert waited, ("the extension did not wait for the deletion", extension.outcome)
    assert extension.outcome == ("ok", 0), extension.outcome
    assert _state(ended) == {"vault": 0, "link": 0, "files": 0}


# --------------------------------------------------------------------------- a live link's vault takes no lock

def test_a_live_links_vault_takes_no_lock(ended):
    """After a delete in a vault the routes ask whether it goes (link_whose_vault_goes), and Move to my vault asks the
    deletion itself: for a live link's vault neither takes a lock. With the vault's row held by another transaction,
    both answer at once. Mutation: the deletion asks only under the vault's lock: it waits for the row held, caught."""
    with ended.engine.begin() as c:
        c.execute(text("UPDATE receivers SET revoked = false, expires_at = NULL WHERE id = :r"), {"r": ended.id})
    asked = _Side(ended.url, lambda db: emptied_link_vaults.link_whose_vault_goes(db, ended.drop), "asked")
    removal = _Side(ended.url, lambda db: emptied_link_vaults.remove_if_emptied(db, ended.id), "removal")
    engine = create_engine(ended.url)
    holder = engine.connect()
    try:
        held = holder.begin()
        assert holder.execute(text("SELECT id FROM vaults WHERE id = :v FOR UPDATE"), {"v": ended.drop}).scalar()
        for side in (asked, removal):
            side.start()
            side.join(10)
        outcomes = (asked.outcome, removal.outcome)
        held.rollback()
    finally:
        holder.close()
        asked.join(60)
        removal.join(60)
        engine.dispose()
    assert outcomes == (("ok", None), ("ok", False)), outcomes
    assert _state(ended) == {"vault": 1, "link": 1, "files": 0}


def test_the_routes_question_names_an_ended_links_emptied_vault_and_nothing_else(ended):
    """Its positive side: the link whose vault goes is named, and a vault that is no link's is not."""
    engine_db = sessionmaker(bind=ended.engine, autocommit=False, autoflush=False)()
    try:
        assert emptied_link_vaults.link_whose_vault_goes(engine_db, ended.drop) == ended.id
        assert emptied_link_vaults.link_whose_vault_goes(engine_db, uuid.uuid4()) is None
        assert not engine_db.in_transaction(), "the question left its transaction open"
    finally:
        engine_db.close()



# --------------------------------------------------------------------------- a legal hold on the link's vault

def _hold(link):
    """A hold-only case placed on the link's vault, as a placing writes it, the database's triggers installed."""
    now = datetime.utcnow()
    db = sessionmaker(bind=link.engine)()
    try:
        kept_tables.install(db)
        case = m.ComplianceCase(id=uuid.uuid4(), number=_case_number(), status="hold_only",
                                purpose="litigation_hold", legal_basis="legal_obligation", justification_enc="sealed",
                                owner_note_enc="sealed", auditor_id=link.cy, auditor_username="cy", requested_at=now,
                                hold_requested=True, access_days=0, created_at=now, updated_at=now)
        db.add(case)
        db.flush()
        db.add(m.ComplianceCaseVault(case_id=case.id, vault_id=link.drop, vault_type_at_approval="standard",
                                     owner_id_at_approval=link.cy, notice_written_at=now))
        db.add(m.LegalHoldVault(case_id=case.id, vault_id=link.drop, placed_by=link.cy, placed_by_username="cy",
                                placed_at=now, confirm_by_deadline=now + timedelta(days=5)))
        db.commit()
    finally:
        db.close()


@pytest.mark.parametrize("question", ["asks the hold", "misses the hold"])
def test_a_legal_hold_keeps_the_vault_through_revoke_and_the_sweep(ended, monkeypatch, question):
    """The link live, a hold placed on its vault, the link revoked through its route, then a run of the expiry sweep:
    the vault and the link stay, nothing raises, nothing is logged as a failure. Asked, the hold keeps the vault's
    rows from being sent for deletion at all; missed (kept_tables.vault_keeps answering no), the database's trigger
    refuses the deletion, which is rolled back. Mutations: the hold not asked before the deletion, caught by the
    first (the rows are sent); a refusal by the trigger taken for a failure, or let through, caught by the second."""
    with ended.engine.begin() as c:
        c.execute(text("UPDATE receivers SET revoked = false, expires_at = NULL WHERE id = :r"), {"r": ended.id})
    _hold(ended)
    if question == "misses the hold":
        monkeypatch.setattr(kept_tables, "vault_keeps", lambda db, vault_id: False)
    tried, events = [], []
    real_delete = vs.VaultService.delete_vaults_rows_at_once

    def _delete(self, vault_ids, actor):
        tried.append(list(vault_ids))
        return real_delete(self, vault_ids, actor)
    monkeypatch.setattr(vs.VaultService, "delete_vaults_rows_at_once", _delete)
    for module in (emptied_link_vaults, file_expiry):
        monkeypatch.setattr(module, "safe_event", lambda name, *a, **k: events.append(name))
    factory = sessionmaker(bind=ended.engine, autocommit=False, autoflush=False)

    @contextlib.contextmanager
    def _session():
        db = factory()
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
    monkeypatch.setattr(database, "get_db_context", _session)
    monkeypatch.setattr(settings, "enforce_file_expiry", True)
    monkeypatch.setattr(emptied_link_vaults, "_last_asked", None)

    db = factory()
    try:
        request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.8"), url=SimpleNamespace(path="/"),
                                  method="POST")
        answer = run_coroutine(_raw(api.revoke_receiver)(receiver_id=ended.id, request=request,
                                                         current_user=db.get(m.User, ended.cy), db=db))
    finally:
        db.close()
    assert answer["revoked"] is True and answer["vault_deleted"] is False, answer
    file_expiry.sweep_once()
    assert _state(ended) == {"vault": 1, "link": 1, "files": 0}
    assert not [name for name in events if "failed" in name], events
    sent = [ids for ids in tried if ended.drop in ids]
    if question == "asks the hold":
        assert sent == [], "the vault's rows were sent for deletion under a hold"
    else:
        assert len(sent) == 2, ("the database was not asked to delete the vault, at the revoke and at the sweep", tried)


def _raw(endpoint):
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__
    return endpoint


def _device_grant(c, person, vault, now, active=True) -> tuple:
    """A device of ``person``'s, active, with a grant to sync ``vault``, live unless ``active`` is False: (the device's
    id, the grant's)."""
    device, grant = uuid.uuid4(), uuid.uuid4()
    c.execute(text("INSERT INTO devices (id, user_id, label, secret_hash, epoch, is_active, suspended, "
                   "created_at) VALUES (:d, :u, 'Laptop', :h, 1, true, false, :t)"),
              {"d": device, "u": person, "h": secrets.token_hex(32), "t": now})
    c.execute(text("INSERT INTO device_grants (id, device_id, vault_id, is_active, granted_at) "
                   "VALUES (:g, :d, :v, :a, :t)"), {"g": grant, "d": device, "v": vault, "a": active, "t": now})
    return device, grant


def _credential(c, person, vault, now, released=None):
    """A temporary credential of ``person``'s, active and valid for a day, named for ``vault``, its connection
    finished at ``released`` (its slot released) or not yet: its id."""
    credential = uuid.uuid4()
    c.execute(text("INSERT INTO temporary_credentials (id, user_id, temp_username, credential_hash, created_at, "
                   "expires_at, deactivate_at, is_used, is_active, can_create_temp_credentials, vault_access_mode, "
                   "slot_released_at) VALUES (:c, :u, :n, 'x', :t, :e, :e, false, true, false, 'selected', :r)"),
              {"c": credential, "u": person, "n": "t-" + secrets.token_hex(6), "t": now, "e": now + timedelta(days=1),
               "r": released})
    c.execute(text("INSERT INTO temp_credential_vault_access (id, temp_credential_id, vault_id, vault_caps, "
                   "passcode_use_count) VALUES (:i, :c, :v, '[]', 0)"),
              {"i": uuid.uuid4(), "c": credential, "v": vault})
    return credential


@pytest.mark.parametrize("what", ["device grant", "temporary credential"])
def test_something_in_use_keeps_the_vault_and_once_it_has_ended_the_audit_row_counts_what_went(ended, what):
    """A live grant of a device of the vault's owner to sync it, or a live temporary credential of the owner's named
    for it, keeps it: under the locks the deletion is not made. Once the grant is revoked, or the credential has
    expired, the vault goes, and its vault_deleted audit row counts what went with it (here a favourite, a last-viewed
    time and that grant or scope).
    The conditions and the count are SQL on PostgreSQL; tests/test_emptied_upload_link_vaults.py has the rest."""
    now = datetime.utcnow()
    with ended.engine.begin() as c:
        c.execute(text("INSERT INTO vault_favorites (user_id, vault_id, created_at) VALUES (:u, :v, :t)"),
                  {"u": ended.cy, "v": ended.drop, "t": now})
        c.execute(text("INSERT INTO vault_views (user_id, vault_id, viewed_at) VALUES (:u, :v, :t)"),
                  {"u": ended.cy, "v": ended.drop, "t": now})
        if what == "device grant":
            end = ("UPDATE device_grants SET is_active = false WHERE id = :i",
                   _device_grant(c, ended.cy, ended.drop, now)[1])
        else:
            end = ("UPDATE temporary_credentials SET expires_at = now() at time zone 'utc' - interval '1 minute' "
                   "WHERE id = :i", _credential(c, ended.cy, ended.drop, now))
    factory = sessionmaker(bind=ended.engine, autocommit=False, autoflush=False)
    with factory() as db:
        assert emptied_link_vaults.link_whose_vault_goes(db, ended.drop) is None
    with factory() as db:
        assert emptied_link_vaults._remove(db, ended.id, None, None, datetime.utcnow()) is False
    assert _state(ended) == {"vault": 1, "link": 1, "files": 0}
    with ended.engine.begin() as c:
        c.execute(text(end[0]), {"i": end[1]})
    with factory() as db:
        assert emptied_link_vaults.remove_if_emptied(db, ended.id) is True
    assert _state(ended) == {"vault": 0, "link": 0, "files": 0}
    with ended.engine.connect() as c:
        details = c.execute(text("SELECT details FROM audit_logs WHERE action = 'vault_deleted' AND resource_id = :v"),
                            {"v": str(ended.drop)}).scalar_one()
    kind = "device_grants" if what == "device grant" else "temporary_credential_scopes"
    assert details["removed_with_vault"] == {
        "folders": 0, "members": 0, "departments": 0, "favourites": 1, "views": 1, "own_groups": 0, "shares": 0,
        "public_links": 0, "device_grants": 0, "temporary_credential_scopes": 0, kind: 1}, details


@pytest.mark.parametrize("what", ["another person's device grant", "another person's temporary credential",
                                  "the owner's finished credential"])
def test_only_what_is_the_owners_and_in_use_keeps_the_vault(ended, what):
    """Another person's live device grant or temporary credential (a former member's, left when their membership
    ended: nothing ends either with a membership), or a credential of the owner's whose connection has finished (its
    slot released), keeps nothing: the vault goes under the locks, with the grant or the scope, which the audit row
    counts; the device or the credential itself stays. The owner's own live grant or credential keeps it (the test
    above). Mutations: anyone's grant or credential counted, or a finished one: the vault stays, caught."""
    now = datetime.utcnow()
    with ended.engine.begin() as c:
        if what == "the owner's finished credential":
            _credential(c, ended.cy, ended.drop, now, released=now)
            person = ended.cy
        else:
            person = _person(c, "dy-" + secrets.token_hex(3))
            if what == "another person's device grant":
                _device_grant(c, person, ended.drop, now)
            else:
                _credential(c, person, ended.drop, now)
    factory = sessionmaker(bind=ended.engine, autocommit=False, autoflush=False)
    with factory() as db:
        assert emptied_link_vaults.link_whose_vault_goes(db, ended.drop) == ended.id
    with factory() as db:
        assert emptied_link_vaults.remove_if_emptied(db, ended.id) is True
    assert _state(ended) == {"vault": 0, "link": 0, "files": 0}
    device = what == "another person's device grant"
    with ended.engine.connect() as c:
        details = c.execute(text("SELECT details FROM audit_logs WHERE action = 'vault_deleted' AND resource_id = :v"),
                            {"v": str(ended.drop)}).scalar_one()
        assert c.execute(text("SELECT count(*) FROM devices WHERE user_id = :u" if device else
                              "SELECT count(*) FROM temporary_credentials WHERE user_id = :u"),
                         {"u": person}).scalar() == 1
    kind = "device_grants" if device else "temporary_credential_scopes"
    assert details["removed_with_vault"][kind] == 1, details
