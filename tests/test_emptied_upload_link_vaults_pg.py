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
"""
import secrets
import threading
import time
import uuid

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_deleting_an_account_in_a_case_pg import _person, pg_url  # noqa: E402,F401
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
    that has ended (revoked) with nothing in its vault."""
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
                              max_total_bytes=MIB, revoked=True)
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
