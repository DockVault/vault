"""A device's grant to sync a vault, asked for as the vault of an ended upload link goes, on a real PostgreSQL in a
throwaway container (docker; the grant route, POST /devices/{device_id}/grants, and app/core/emptied_link_vaults.py).

The deletion of an emptied link vault locks the vault's row FOR UPDATE, asks under that lock whether a live grant of
the owner's device keeps the vault, then deletes it with its grants. The grant route takes the same row FOR KEY SHARE,
read fresh, before it reads the grant and reuses or makes it. The owner's device here held a grant to the vault that
was revoked before, so the grant asked for again reactivates that row; or it held none, and the grant is made. Held
at either point:

  * the grant first, its row written and not committed: the deletion waits for the vault's row, then sees the
    owner's live grant and keeps the vault, the link and the grant;
  * the deletion first, its checks made: the grant waits for the vault's row, then finds the vault gone and is
    refused as for a missing vault (404); no grant row is left, none is answered as made.

Without the lock, a grant revoked before was reactivated past the deletion: in the first order the deletion did not
see it, waited only at the cascade, and deleted the grant just committed with the vault; in the second the grant was
answered as made, and its row went with the vault a moment later. A grant made where there was none took the vault's
row FOR KEY SHARE through its foreign key anyway, at its insert; in the second order it failed there (an integrity
error), where it is now refused.

FOR KEY SHARE, the weakest lock that the deletion's FOR UPDATE waits for, leaves the row to its writers (an upload's
finish, which takes it FOR NO KEY UPDATE): they do not wait for a grant. A vault found inactive under the lock is
refused as a missing one.

Each side runs in a thread with a connection of its own. tests/test_emptied_upload_link_vaults_pg.py has the
deletion's other interleavings.
"""
import threading
from datetime import datetime

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from test_emptied_upload_link_vaults_pg import (  # noqa: E402,F401
    _Gate, _Side, _device_grant, _raw, _state, _waiting_on_a_lock, ended, pg_url)
from app.api import api_server as api  # noqa: E402
from app.core import emptied_link_vaults  # noqa: E402
from app.core import kept_tables  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

BEFORE = ["a grant revoked before", "no grant before"]


class _Grant(threading.Thread):
    """The vault's owner asks, through the route, for the grant of their device ``device`` to the link's vault, with a
    session of their own. ``hold``: stop just after the grant's row is written (its flush), not yet committed, until
    ``go`` is set. ``outcome``: ("ok", the answer), ("refused", the status) or ("failed", the error's type)."""

    def __init__(self, link, device, hold=False):
        super().__init__(daemon=True, name="grant")
        self.link, self.device, self.hold, self.outcome = link, device, hold, None
        self.held, self.go = threading.Event(), threading.Event()

    def run(self):
        engine = create_engine(self.link.url)
        db = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
        if self.hold:
            @event.listens_for(db, "after_flush")
            def _stop(_session, _context):
                if not self.held.is_set():
                    self.held.set()
                    assert self.go.wait(60), "never let go"
        try:
            self.outcome = ("ok", run_coroutine(_raw(api.grant_device_vault_endpoint)(
                device_id=self.device, body=api.DeviceGrantRequest(vault_id=self.link.drop),
                current_user=db.get(m.User, self.link.cy), db=db)))
        except api.HTTPException as refused:
            self.outcome = ("refused", refused.status_code)
        except Exception as failed:  # noqa: BLE001 -- what the test is about
            self.outcome = ("failed", type(failed).__name__)
        finally:
            self.held.set()             # it ended without writing the grant: there is nothing to hold it at
            db.close()
            engine.dispose()


def _owners_device(link, before):
    """A device of the vault's owner, with a grant to the link's vault revoked before, or with none; its id."""
    with link.engine.begin() as c:
        device, grant = _device_grant(c, link.cy, link.drop, datetime.utcnow(), active=False)
        if before == "no grant before":
            c.execute(text("DELETE FROM device_grants WHERE id = :g"), {"g": grant})
    return device


def _grants(link) -> dict:
    """The grant rows naming the link's vault, and how many of them are live."""
    with link.engine.connect() as c:
        rows = c.execute(text("SELECT is_active FROM device_grants WHERE vault_id = :v"), {"v": link.drop}).fetchall()
    return {"rows": len(rows), "live": sum(1 for (live,) in rows if live)}


@pytest.fixture
def audited(monkeypatch):
    """The device audit rows the route writes, kept here (the route writes them on a session of its own)."""
    rows = []
    monkeypatch.setattr(api, "_audit_device", lambda action, device, **kw: rows.append(action))
    return rows


@pytest.mark.parametrize("before", BEFORE)
def test_the_grant_first_is_seen_by_the_deletion_and_the_vault_stays(ended, audited, before):  # noqa: F811
    """Mutation: the vault's row not locked by the grant route: a grant revoked before is reactivated where the
    deletion does not see it, and the vault goes with the grant just committed, caught. (A grant made where there was
    none waits here without it, through its foreign key.)"""
    device = _owners_device(ended, before)
    grant = _Grant(ended, device, hold=True)
    grant.start()
    assert grant.held.wait(60) and grant.is_alive(), grant.outcome
    removal = _Side(ended.url, lambda db: emptied_link_vaults.remove_if_emptied(db, ended.id), "removal")
    try:
        removal.start()
        waited = _waiting_on_a_lock(ended)
    finally:
        grant.go.set()
        grant.join(60)
        removal.join(60)
    assert waited, ("the deletion did not wait for the grant", removal.outcome)
    assert grant.outcome[0] == "ok" and grant.outcome[1]["is_active"] is True, grant.outcome
    assert removal.outcome == ("ok", False), removal.outcome
    assert _state(ended) == {"vault": 1, "link": 1, "files": 0}
    assert _grants(ended) == {"rows": 1, "live": 1}
    assert audited == ["device_grant"]


@pytest.mark.parametrize("before", BEFORE)
def test_the_deletion_first_makes_the_grant_find_no_vault(ended, audited, monkeypatch, before):  # noqa: F811
    """Mutation: the vault's row not locked by the grant route: a grant revoked before is reactivated at once, answered
    as made, and goes with the vault; a grant made where there was none fails at its insert, caught."""
    device = _owners_device(ended, before)
    gate = _Gate("removal")
    real = kept_tables.vault_keeps
    monkeypatch.setattr(kept_tables, "vault_keeps", lambda db, vault_id: (gate(), real(db, vault_id))[1])
    removal = _Side(ended.url, lambda db: emptied_link_vaults.remove_if_emptied(db, ended.id), "removal")
    removal.start()
    assert gate.reached.wait(30), removal.outcome
    grant = _Grant(ended, device)
    try:
        grant.start()
        waited = _waiting_on_a_lock(ended, seconds=5)
    finally:
        gate.open.set()
        removal.join(60)
        grant.join(60)
    assert removal.outcome == ("ok", True), removal.outcome
    assert waited, ("the grant did not wait for the deletion", grant.outcome)
    assert grant.outcome == ("refused", 404), grant.outcome
    assert _state(ended) == {"vault": 0, "link": 0, "files": 0}
    assert _grants(ended) == {"rows": 0, "live": 0}
    assert audited == []
    with ended.engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM devices WHERE id = :d"), {"d": device}).scalar() == 1


def test_the_grants_lock_leaves_the_vault_to_its_writers(ended, audited):  # noqa: F811
    """A grant held, its row written: a writer of the vault's row (FOR NO KEY UPDATE, as an upload's finish takes it)
    gets it at once. Mutations: the lock taken FOR NO KEY UPDATE (key_share alone), FOR SHARE or FOR UPDATE: the
    writer waits for the grant, past its lock timeout, caught."""
    device = _owners_device(ended, "a grant revoked before")
    grant = _Grant(ended, device, hold=True)
    grant.start()
    assert grant.held.wait(60) and grant.is_alive(), grant.outcome
    engine = create_engine(ended.url)
    try:
        with engine.begin() as c:
            c.execute(text("SET LOCAL lock_timeout = '3s'"))
            assert c.execute(text("SELECT id FROM vaults WHERE id = :v FOR NO KEY UPDATE"),
                             {"v": ended.drop}).scalar() == ended.drop
    finally:
        grant.go.set()
        grant.join(60)
        engine.dispose()
    assert grant.outcome[0] == "ok", grant.outcome
    assert _grants(ended) == {"rows": 1, "live": 1}


def test_a_vault_found_inactive_under_the_lock_is_refused_as_a_missing_one(ended, audited):  # noqa: F811
    """Mutation: the vault's state not asked under the lock: the grant is made, caught."""
    device = _owners_device(ended, "a grant revoked before")
    with ended.engine.begin() as c:
        c.execute(text("UPDATE vaults SET is_active = false WHERE id = :v"), {"v": ended.drop})
    grant = _Grant(ended, device)
    grant.start()
    grant.join(60)
    assert grant.outcome == ("refused", 404), grant.outcome
    assert _grants(ended) == {"rows": 1, "live": 0}
    assert audited == []
