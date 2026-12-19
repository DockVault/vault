"""Giving back what a person's vaults set aside past their storage limit (app/core/default_vault.py, fit_storage),
and a file stored into their main vault at the same moment, on a real PostgreSQL in a throwaway container (docker).

The state storage_counts_stored_bytes leaves when it is turned off: cy's main vault at her whole 600 MB limit and a
live upload link's 1 MB beside it, both written while they set nothing aside, so every grant counts and she is past
her limit. 400 MB is stored in the main vault, so the fit sets it to what it holds (more than half of what is left).

The fit reads the main vault's size and what it holds under the vault's row lock (FOR NO KEY UPDATE, read fresh),
the lock a file's store takes as it claims its room (VaultService._claim_room). Held at either point:

  * the fit first, its lock taken: the store waits for it, then finds the vault set to what it held and is refused
    for its room; the vault is left at what it holds;
  * the store first, holding the vault's row after claiming its room: the fit waits for it, then counts the file and
    sets the vault to what it holds with the file.

Without the lock the fit read what the vault held before the store committed, and set the vault below what it then
held, in either order. Each side runs in a thread with a connection of its own.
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
from app.core import default_vault  # noqa: E402
from app.core import deployment_profile  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.services import vault_service as vs  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]
MIB = 1024 ** 2
LIMIT = 600 * MIB
HELD = 400 * MIB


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


def _grant(db, vault_id, user_id, granted):
    db.execute(text("INSERT INTO vault_storage_grants (id, vault_id, user_id, granted_bytes) "
                    "VALUES (:i, :v, :u, :g)"), {"i": uuid.uuid4(), "v": vault_id, "u": user_id, "g": granted})


@pytest.fixture
def past(pg_url, tmp_path, monkeypatch):  # noqa: F811
    """cy on the standard profile, past her 600 MB: her main vault at 600 MB holding 400 MB, and a live link's 1 MB."""
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path / "storage"))
    monkeypatch.setattr(settings, "deployment_profile", deployment_profile.STANDARD)
    engine = create_engine(pg_url)
    with engine.begin() as c:
        cy = _person(c, "cy-" + secrets.token_hex(3))
        c.execute(text("UPDATE users SET storage_quota_bytes = :q WHERE id = :u"), {"q": LIMIT, "u": cy})
    db = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    try:
        user = db.get(m.User, cy)
        service = vs.VaultService(db, PermissionService(db))
        main = service.create_vault(name="main-" + secrets.token_hex(4), owner=user, vault_type="standard",
                                    size_limit=LIMIT)
        drop = service.create_vault(name="drop-" + secrets.token_hex(4), owner=user, description="Upload link drop",
                                    vault_type="standard", size_limit=MIB)
        db.add(m.DefaultVault(user_id=cy, vault_id=main.id))
        db.add(m.Receiver(owner_id=cy, vault_id=drop.id, label="Signed pages", kind="standard",
                          token_hash=secrets.token_hex(32), token_len=20, secret_kind="none", max_total_bytes=MIB))
        _grant(db, main.id, cy, LIMIT)
        _grant(db, drop.id, cy, MIB)
        db.execute(text("UPDATE vaults SET total_size_bytes = :h WHERE id = :v"), {"h": HELD, "v": main.id})
        db.commit()
        made = type("Past", (), {})()
        made.url, made.engine, made.cy, made.main = pg_url, engine, cy, main.id
    finally:
        db.close()
    yield made
    engine.dispose()


def _fit(world, db):
    default_vault._fit_if_over(db, db.get(m.User, world.cy))
    return True


def _put(world, db, name="late.txt"):
    svc = vs.VaultService(db, PermissionService(db))
    info, ctx = svc.upload_file_streaming(world.main, name, db.get(m.User, world.cy), folder_id=None,
                                          mime_type="text/plain")
    with ctx:
        ctx.write_chunk(name.encode() * 10)
    return str(svc.finalize_streaming_upload(info, ctx.get_total_size(), ctx.get_checksum()).id)


def _main(world) -> dict:
    with world.engine.connect() as c:
        size, held = c.execute(text("SELECT size_limit, total_size_bytes FROM vaults WHERE id = :v"),
                               {"v": world.main}).one()
        grant = c.execute(text("SELECT granted_bytes FROM vault_storage_grants WHERE vault_id = :v AND user_id = :u"),
                          {"v": world.main, "u": world.cy}).scalar()
        files = c.execute(text("SELECT count(*) FROM files WHERE vault_id = :v"), {"v": world.main}).scalar()
    return {"size": int(size), "held": int(held), "grant": int(grant), "files": int(files)}


def _waiting_on_a_lock(world, seconds=15.0) -> bool:
    """Whether a connection waits for a row lock, asked until it does (``seconds`` at most)."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        with world.engine.connect() as c:
            if c.execute(text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                              "AND datname = current_database()")).scalar():
                return True
        time.sleep(0.1)
    return False


def test_unheld_the_main_vault_is_set_to_what_it_holds(past):
    """The control: nothing at the same moment, the main vault goes from 600 MB to the 400 MB it holds."""
    side = _Side(past.url, lambda db: _fit(past, db), "fit")
    side.start()
    side.join(60)
    assert side.outcome == ("ok", True), side.outcome
    assert _main(past) == {"size": HELD, "held": HELD, "grant": HELD, "files": 0}


def test_the_fit_first_the_store_waits_and_is_refused_and_the_vault_keeps_what_it_holds(past, monkeypatch):
    """Held as it reads what the vault holds, its lock taken. Mutation: the vault's row read without its lock: the
    store commits meanwhile and the vault is set below what it then holds, caught."""
    gate = _Gate("fit")
    real = default_vault._open_upload_bytes
    monkeypatch.setattr(default_vault, "_open_upload_bytes",
                        lambda db, vault_id, now: (gate(), real(db, vault_id, now))[1])
    fit = _Side(past.url, lambda db: _fit(past, db), "fit")
    fit.start()
    assert gate.reached.wait(30), fit.outcome
    store = _Side(past.url, lambda db: _put(past, db), "store")
    try:
        store.start()
        store.join(3)
        assert store.is_alive(), ("the store did not wait for the fit", store.outcome)
    finally:
        gate.open.set()
        fit.join(60)
        store.join(60)
    assert fit.outcome == ("ok", True), fit.outcome
    assert store.outcome == ("failed", "StorageLimitExceeded"), store.outcome
    assert _main(past) == {"size": HELD, "held": HELD, "grant": HELD, "files": 0}


def test_the_store_first_the_fit_waits_and_counts_the_file(past, monkeypatch):
    """The store holds the vault's row after claiming its room. Mutation: the vault's row read without its lock: the
    fit reads 400 MB, and the vault ends below the 400 MB and the file it holds, caught."""
    gate = _Gate("store")
    real = vs.VaultService._claim_room

    def _claimed(self, file_info, total_size):
        real(self, file_info, total_size)
        gate()
    monkeypatch.setattr(vs.VaultService, "_claim_room", _claimed)
    store = _Side(past.url, lambda db: _put(past, db), "store")
    store.start()
    assert gate.reached.wait(30), store.outcome
    fit = _Side(past.url, lambda db: _fit(past, db), "fit")
    try:
        fit.start()
        assert _waiting_on_a_lock(past), "the fit did not wait for the store's lock"
    finally:
        gate.open.set()
        store.join(60)
        fit.join(60)
    assert store.outcome[0] == "ok", store.outcome
    assert fit.outcome == ("ok", True), fit.outcome
    after = _main(past)
    assert after["files"] == 1 and after["held"] > HELD, after
    assert after["size"] == after["grant"] == after["held"], after
