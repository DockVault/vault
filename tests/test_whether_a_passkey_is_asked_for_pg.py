"""Whether a passkey is asked for after the password, changed from two sides at once, on a real PostgreSQL in a
throwaway container (docker; app/api/api_server.py ask_for_my_passkey_after_the_password and
_ask_for_the_passkey_a_demand_was_met_with).

Both changes are judged in the account's turn at its sessions, on the passkeys as they are there. Each side runs in a
thread with a connection of its own; the first is held in the turn until the second waits for it.
"""
import uuid
from datetime import datetime

import pytest
from fastapi import Request
from sqlalchemy import text

from _async_run import run_coroutine
from test_changing_an_account_as_it_is_deleted_pg import _run
from test_deleting_an_account_as_its_main_vault_is_made_pg import (  # noqa: F401
    _Gate, _Side, pg_url, two)
from test_saves_in_one_order_of_locks_pg import OLD, with_a_password  # noqa: F401
from app.api import api_server as api
from app.core import models as m
from app.core import rate_limiter, webauthn_settings

pytestmark = [pytest.mark.unit, pytest.mark.docker]

HERE = "vault.example.test"
SIGNED_IN = Request({"type": "http", "method": "POST", "path": "/", "raw_path": b"/", "query_string": b"",
                     "headers": [(b"authorization", b"Bearer t")]})


@pytest.fixture
def w(with_a_password, monkeypatch):  # noqa: F811
    monkeypatch.setattr(webauthn_settings, "address_now", lambda: HERE)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))    # no Redis here
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)                                  # proved before
    # A second factor is demanded of everybody.
    monkeypatch.setattr(api, "_second_factor_effective", lambda db, user, **k: {"required": True, "in_effect": True,
                                                                                "state": "setup", "source": "global"})
    monkeypatch.setattr(api, "_login_second_factor_in_effect", lambda db, user: True)
    return with_a_password


def _key(w, asked):
    key = uuid.uuid4()
    with w.engine.begin() as c:
        c.execute(m.WebAuthnCredential.__table__.insert().values(
            id=key, user_id=w.cy, credential_id=key.bytes, public_key_cose=b"key", cose_alg=-7, sign_count=0,
            rp_id=HERE, uv_initialized=True, discoverable=True, label="a key", asked_after_password=asked,
            created_at=datetime.utcnow()))
    return key


def _asked(w, key):
    with w.engine.connect() as c:
        return c.execute(text("SELECT asked_after_password, retired_at IS NOT NULL FROM webauthn_credentials "
                              "WHERE id = :i"), {"i": key}).one_or_none()


def _switch(w, key, asked):
    def step(db):
        run_coroutine(api.ask_for_my_passkey_after_the_password(
            passkey_id=key, body=api.PasskeyAskedRequest(asked=asked, current_password=OLD), request=SIGNED_IN,
            _a_token=None, _hash_turn=None, current_user=db.get(m.User, w.cy), db=db))
        return "saved"
    return _Side(w.url, step)


def _hold_the_first(monkeypatch):
    gate, turn = _Gate(), api._sessions_turn

    def held(db, user_id):
        turn(db, user_id)
        gate()
    monkeypatch.setattr(api, "_sessions_turn", held)
    return gate


def test_of_two_passkeys_turned_off_at_once_one_stays_the_factor(w, monkeypatch):
    """Each alone may go, as the other is the factor that is demanded. Mutations: the turn not taken, or the switch not
    judged again in it: neither is asked for any more."""
    one, other = _key(w, None), _key(w, None)
    first, second = _switch(w, one, False), _switch(w, other, False)
    _run(w, first, _hold_the_first(monkeypatch), second)
    assert first.outcome == ("ok", "saved"), first.outcome
    assert second.outcome[0] == 409 and "this is its last one" in second.outcome[1], second.outcome
    assert _asked(w, one) == (False, False) and _asked(w, other) == (None, False)


def test_a_passkey_is_not_asked_for_once_the_other_one_is_gone(w, monkeypatch):
    """Turning it on needs something for the day the device is lost, and that something is being removed."""
    kept, going = _key(w, False), _key(w, False)

    def remove(db):
        remove_my_passkey = api.remove_my_passkey
        while hasattr(remove_my_passkey, "__wrapped__"):
            remove_my_passkey = remove_my_passkey.__wrapped__
        run_coroutine(remove_my_passkey(passkey_id=going, request=SIGNED_IN, current_user=db.get(m.User, w.cy), db=db))
        return "removed"
    first, second = _Side(w.url, remove), _switch(w, kept, True)
    _run(w, first, _hold_the_first(monkeypatch), second)
    assert first.outcome == ("ok", "removed"), first.outcome
    assert second.outcome[0] == 409 and "would lock you out" in second.outcome[1], second.outcome
    assert _asked(w, going) is None and _asked(w, kept) == (False, False)


def test_a_reset_made_as_the_offered_passkey_signs_in_stands(w, monkeypatch):
    """The passkey a demand was met with becomes the factor right after its sign-in. An administrator's reset in that
    moment retires it and leaves its mark: the person sets a factor up again. Mutation: the passkey and the account not
    read again in the turn: the mark is cleared, and the password alone signs in."""
    key = _key(w, False)

    def reset(db):
        api._make_credential_change(db, "second_factor", db.get(m.User, w.cy), None, actor_id=w.root, actor_name="root")
        db.commit()
        return "reset"

    def signed_in(db):
        user, row = db.get(m.User, w.cy), db.get(m.WebAuthnCredential, key)
        api._ask_for_the_passkey_a_demand_was_met_with(db, user, row, SIGNED_IN)
        return "signed in"
    first, second = _Side(w.url, reset), _Side(w.url, signed_in)
    _run(w, first, _hold_the_first(monkeypatch), second)
    assert (first.outcome, second.outcome) == (("ok", "reset"), ("ok", "signed in"))
    assert _asked(w, key) == (False, True)
    with w.engine.connect() as c:
        assert c.execute(text("SELECT second_factor_reset_at IS NOT NULL FROM users WHERE id = :i"),
                         {"i": w.cy}).scalar() is True


def test_without_a_reset_the_offered_passkey_is_the_factor_from_then_on(w):
    key = _key(w, False)
    side = _Side(w.url, lambda db: api._ask_for_the_passkey_a_demand_was_met_with(
        db, db.get(m.User, w.cy), db.get(m.WebAuthnCredential, key), SIGNED_IN))
    side.start()
    side.join(60)
    assert side.outcome == ("ok", None) and _asked(w, key) == (True, False)
