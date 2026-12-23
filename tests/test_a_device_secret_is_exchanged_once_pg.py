"""A device's secret exchanged for a new one twice at the same moment, or as the owner restores the device, on a real
PostgreSQL in a throwaway container (docker; app/api/api_server.py refresh_device_secret_endpoint).

Whether the secret a request came with is the device's current one is decided as the request is let in, before the
device's row is locked. Of two requests with one secret both were let in, the second waited for the row, and then put
a new secret in the place of the one the first had just been given: one secret was exchanged twice, and the device that
got the first answer held a secret that was already retired. The secret is asked again under the lock now, and the
second is refused as a request with the previous secret is.

Each side runs in a thread with a connection of its own.
"""
import secrets
import uuid
from datetime import datetime
from types import SimpleNamespace

import pytest
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import text

from _async_run import run_coroutine
from test_deleting_an_account_as_its_main_vault_is_made_pg import (  # noqa: F401
    _Gate, _Side, pg_url, two)
from test_saves_in_one_order_of_locks_pg import _waits_for_a_row
from app.api import api_server as api
from app.core import security

pytestmark = [pytest.mark.unit, pytest.mark.docker]
STALE = (401, {"reason": "device-secret-stale", "message": "Device authentication failed"})


@pytest.fixture
def device(two, monkeypatch):  # noqa: F811
    """cy's device and the secret it holds."""
    monkeypatch.setattr(api, "_audit_device", lambda *a, **k: None)     # written on a session of the application's
    w = SimpleNamespace(url=two.url, engine=two.engine, id=uuid.uuid4(), secret=security.generate_device_secret())
    with w.engine.begin() as c:
        c.execute(text("INSERT INTO devices (id, user_id, label, secret_hash, epoch, is_active, suspended, created_at) "
                       "VALUES (:d, :u, 'Laptop', :h, 1, true, false, :t)"),
                  {"d": w.id, "u": two.cy, "h": security.hash_device_secret(w.secret), "t": datetime.utcnow()})
    return w


def _refresh(w, let_in=lambda: None):
    def step(db):
        principal = run_coroutine(api.get_current_device_principal(
            credentials=HTTPAuthorizationCredentials(scheme="Bearer", credentials=w.secret), db=db))
        let_in()
        return run_coroutine(api.refresh_device_secret_endpoint(principal=principal, db=db))["secret"]
    return _Side(w.url, step)


def _stands(w):
    with w.engine.connect() as c:
        return c.execute(text("SELECT secret_hash, epoch, prev_secret_hash FROM devices WHERE id = :d"),
                         {"d": w.id}).one()


def test_one_secret_is_exchanged_once(device, monkeypatch):
    """The first holds the row, its new secret made; the second, let in with the same secret, waits for it. Mutation:
    the secret not asked again under the lock: both are given one, caught."""
    w, gate, make = device, _Gate(), security.generate_device_secret

    def made():
        gate()                              # reached with the row locked
        return make()
    monkeypatch.setattr(security, "generate_device_secret", made)
    first, second = _refresh(w), _refresh(w)
    first.start()
    assert gate.reached.wait(60), first.outcome
    second.start()
    waited = _waits_for_a_row(w.url, second)
    gate.open.set()
    first.join(60)
    second.join(60)
    assert waited, (first.outcome, second.outcome)
    assert first.outcome[0] == "ok" and second.outcome == STALE, (first.outcome, second.outcome)
    assert _stands(w) == (security.hash_device_secret(first.outcome[1]), 2, security.hash_device_secret(w.secret))


def test_a_secret_the_owners_restore_retired_is_not_exchanged(device):
    """Suspended and restored with a new secret between the let-in and the lock: the restore's secret stands. The same
    mutation: the retired secret's holder is given the device's next one, caught."""
    w, gate = device, _Gate()
    restored = security.hash_device_secret(secrets.token_urlsafe(32))
    late = _refresh(w, let_in=gate)
    late.start()
    assert gate.reached.wait(60), late.outcome
    with w.engine.begin() as c:
        c.execute(text("UPDATE devices SET prev_secret_hash = secret_hash, prev_secret_retired_at = NULL, "
                       "secret_hash = :h, epoch = 2 WHERE id = :d"), {"h": restored, "d": w.id})
    gate.open.set()
    late.join(60)
    assert late.outcome == STALE, late.outcome
    assert _stands(w)[:2] == (restored, 2)


def test_a_secret_nobody_else_used_is_exchanged(device):
    late = _refresh(device)
    late.start()
    late.join(60)
    assert late.outcome[0] == "ok", late.outcome
    assert _stands(device)[:2] == (security.hash_device_secret(late.outcome[1]), 2)
