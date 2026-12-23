"""A device's sync credential asked for as the device is revoked, or as its secret is changed, on a real PostgreSQL in
a throwaway container (docker; app/services/auth_service.py mint_device_sync_credential).

Whether the secret a request came with counts is decided as the request is let in, before the device's row is locked.
Revoked, suspended and expired were asked again under the lock, the secret was not: a device that its owner suspended and
restored in that moment, which gives it a new secret and the old one no grace, gave the old secret's holder one more
credential for its vaults. The secret is asked again there now, with the question of the door: the present one, or the
one before it inside the grace window, which is there for a request under way as the device changes its own.

Each side runs in a thread with a connection of its own.
"""
import secrets
import uuid
from datetime import datetime, timedelta

import pytest
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import text

from _async_run import run_coroutine
from test_a_device_secret_is_exchanged_once_pg import _refresh, _stands, device  # noqa: F401
from test_deleting_an_account_as_its_main_vault_is_made_pg import (  # noqa: F401
    _Gate, _Side, pg_url, two)
from test_saves_in_one_order_of_locks_pg import _waits_for_a_row
from app.api import api_server as api
from app.core import models as m
from app.core import security

pytestmark = [pytest.mark.unit, pytest.mark.docker]


def _refused(reason):
    return 403, {"reason": reason, "message": "Device sync credential was refused"}


@pytest.fixture
def w(device, monkeypatch, tmp_path):  # noqa: F811
    """cy's device with a grant to a vault without a password, and a host key to hand out."""
    from types import SimpleNamespace

    from app.sftp import host_key
    key = tmp_path / "host_key"
    key.write_text("x")
    monkeypatch.setattr(api.settings, "sftp_host_key_path", str(key))
    monkeypatch.setattr(host_key, "load_host_key", lambda path: SimpleNamespace(
        get_name=lambda: "ssh-ed25519", get_base64=lambda: "AAAA"))
    device.vault = uuid.uuid4()
    with device.engine.begin() as c:
        cy = c.execute(text("SELECT user_id FROM devices WHERE id = :d"), {"d": device.id}).scalar()
        c.execute(m.Vault.__table__.insert().values(id=device.vault, name="Work", owner_id=cy, type="standard"))
        c.execute(m.DeviceGrant.__table__.insert().values(id=uuid.uuid4(), device_id=device.id, vault_id=device.vault,
                                                          is_active=True))
    return device


def _mint(w, let_in=lambda: None):
    def step(db):
        principal = run_coroutine(api.get_current_device_principal(
            credentials=HTTPAuthorizationCredentials(scheme="Bearer", credentials=w.secret), db=db))
        let_in()
        return run_coroutine(api.mint_device_sync_credential_endpoint(
            body=api.DeviceSyncCredentialRequest(vault_id=w.vault), _offload_slot=None, _hash_turn=None,
            principal=principal, db=db))["id"]
    return _Side(w.url, step)


def _credentials(w):
    with w.engine.connect() as c:
        return c.execute(text("SELECT count(*) FROM temporary_credentials WHERE device_id = :d"), {"d": w.id}).scalar()


def _restored(w, c):
    """What the owner's restore writes: another secret, and no grace for the outgoing one."""
    c.execute(text("UPDATE devices SET prev_secret_hash = secret_hash, prev_secret_retired_at = NULL, "
                   "secret_hash = :h, epoch = epoch + 1, suspended = false WHERE id = :d"),
              {"h": security.hash_device_secret(secrets.token_urlsafe(32)), "d": w.id})


MEANWHILE = {
    "restored with a new secret": (_restored, "device-secret-stale"),
    "revoked": (lambda w, c: c.execute(text("UPDATE devices SET is_active = false WHERE id = :d"), {"d": w.id}),
                "device-revoked"),
    "suspended": (lambda w, c: c.execute(text("UPDATE devices SET suspended = true WHERE id = :d"), {"d": w.id}),
                  "device-suspended"),
}


@pytest.mark.parametrize("held", ["made between the let-in and the lock", "holds the row"])
@pytest.mark.parametrize("what", MEANWHILE)
def test_a_device_that_changed_meanwhile_gets_nothing(w, what, held):
    """Mutations: the secret not asked again under the lock, or not handed on by the route: the restored device's old
    secret gets a credential, caught; the row not read again there: all three do."""
    change, reason = MEANWHILE[what]
    gate = _Gate()
    late = _mint(w, let_in=gate)
    late.start()
    assert gate.reached.wait(60), late.outcome
    with w.engine.connect() as c:
        change(w, c)
        if held == "holds the row":
            gate.open.set()
            assert _waits_for_a_row(w.url, late), late.outcome
        c.commit()
    gate.open.set()
    late.join(60)
    assert late.outcome == _refused(reason), late.outcome
    assert _credentials(w) == 0


def test_a_request_under_way_as_the_device_changes_its_own_secret_is_answered(w):
    """The grace window's own case: let in with the present secret, which the device's other request has exchanged by
    the time the row is read. A moment later the same secret would be let in with it. Mutation: the present secret
    alone taken: refused, and the program would send its owner to restore the device."""
    gate = _Gate()
    late = _mint(w, let_in=gate)
    late.start()
    assert gate.reached.wait(60), late.outcome
    exchange = _refresh(w)
    exchange.start()
    exchange.join(60)
    assert exchange.outcome[0] == "ok", exchange.outcome
    gate.open.set()
    late.join(60)
    assert late.outcome[0] == "ok", late.outcome
    assert _credentials(w) == 1 and _stands(w)[1] == 2


def test_once_the_grace_is_over_it_is_not(w):
    """Exchanged, and the wait for the row lasted past the grace. Mutation: the time not asked: answered, caught."""
    gate = _Gate()
    late = _mint(w, let_in=gate)
    late.start()
    assert gate.reached.wait(60), late.outcome
    with w.engine.begin() as c:
        _restored(w, c)
        c.execute(text("UPDATE devices SET prev_secret_retired_at = :t WHERE id = :d"),
                  {"t": datetime.utcnow() - timedelta(hours=1), "d": w.id})
    gate.open.set()
    late.join(60)
    assert late.outcome == _refused("device-secret-stale"), late.outcome
    assert _credentials(w) == 0


def test_a_secret_retired_twice_over_is_not_the_previous_one(w):
    """Mutation: any secret taken while some previous one is inside its grace: answered, caught."""
    gate = _Gate()
    late = _mint(w, let_in=gate)
    late.start()
    assert gate.reached.wait(60), late.outcome
    with w.engine.begin() as c:
        for _ in range(2):
            _restored(w, c)
        c.execute(text("UPDATE devices SET prev_secret_retired_at = :t WHERE id = :d"),
                  {"t": datetime.utcnow(), "d": w.id})
    gate.open.set()
    late.join(60)
    assert late.outcome == _refused("device-secret-stale"), late.outcome
    assert _credentials(w) == 0
