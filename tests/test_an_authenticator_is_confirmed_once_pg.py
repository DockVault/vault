"""An authenticator app confirmed twice at the same moment, or as the account changes under it, on a real PostgreSQL in
a throwaway container (docker; app/api/api_server.py confirm_totp).

A right code drops the account's recovery codes and stores ten new ones, shown this once. Two confirmations at the same
moment (the button pressed on two devices, a request sent twice) each dropped the codes that were there before both and
stored ten of their own: twenty worked, ten of them on a page nobody had looked at. The codes are hashed first now and
stored in the account's turn at its sessions, with the set-up and the session read again in it, and a code of the
authenticator confirms once: the second is refused and shown nothing, for the first was shown the ten that stand.

Each side runs in a thread with a connection of its own, from a session and from a sign-in that is held until a second
factor is set up.
"""
import uuid
from datetime import datetime, timedelta

import pytest
from fastapi import Request
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import event, text
from sqlalchemy.orm import Session

from _async_run import run_coroutine
from test_deleting_an_account_as_its_main_vault_is_made_pg import (  # noqa: F401
    _Gate, _Side, pg_url, two)
from test_saves_in_one_order_of_locks_pg import _waits_for_a_row, with_a_password  # noqa: F401
from test_what_a_person_proved_pg import CHANGES, SIGNED_IN, SIGNED_OUT, _administrator, _the_change
from app.api import api_server as api
from app.core import models as m
from app.core import rate_limiter, security, webauthn_settings
from app.core import second_factor as sf

pytestmark = [pytest.mark.unit, pytest.mark.docker]

USED = (400, "That code was used already. Enter the next one your app shows.")
ELSEWHERE = (409, "This was finished or started again in another window. Go on there, or start again here.")
OVER = (401, "This login attempt has expired; start again.")
WAYS = ["from a session", "at a held sign-in"]


@pytest.fixture
def w(with_a_password, monkeypatch):  # noqa: F811
    """cy, who has scanned the code and has not confirmed it yet, signed in and with a sign-in held for the set-up."""
    w = with_a_password
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))
    monkeypatch.setattr(api, "_passkey_notice", lambda *a, **k: None)       # written on a session of the application's
    w.seed, w.held = sf.generate_totp_secret(), uuid.uuid4()
    with w.engine.begin() as c:
        c.execute(m.SecondFactorEnrollment.__table__.insert().values(
            id=uuid.uuid4(), user_id=w.cy, method="totp", status="unconfirmed", last_used_step=0,
            secret_enc=security.encrypt_secret(w.seed)))
        c.execute(m.PendingLogin.__table__.insert().values(
            id=w.held, user_id=w.cy, enrollment_required=True, expires_at=datetime.utcnow() + timedelta(minutes=10)))
    return w


def _code(w, later=0):
    return sf._totp_at_step(w.seed, sf.current_totp_step() + later)


def _confirm(w, way="from a session", code=None):
    code = code or _code(w)

    def from_a_session(db):
        return SIGNED_IN, (db.get(m.User, w.cy), None)

    def at_a_held_sign_in(db):
        token = security.create_access_token({"sub": str(w.cy), "pre_auth": str(w.held), "stage": "second_factor",
                                              "methods_so_far": ["password"], "ended": 0})
        request = Request({"type": "http", "method": "POST", "path": "/", "raw_path": b"/", "query_string": b"",
                           "headers": [(b"authorization", f"Bearer {token}".encode())]})
        return request, run_coroutine(api.get_enrolling_principal(
            credentials=HTTPAuthorizationCredentials(scheme="Bearer", credentials=token), db=db))
    ask = from_a_session if way == "from a session" else at_a_held_sign_in

    def step(db):
        request, principal = ask(db)
        return run_coroutine(api.confirm_totp(body=api.TotpConfirmRequest(code=code), request=request, _a_token=None,
                                              _hash_turn=None, principal=principal, db=db))["recovery_codes"]
    return _Side(w.url, step)


def _held_with_its_codes_made(monkeypatch):
    """The first confirmation stops once its code is taken and its recovery codes are made, nothing of it written."""
    gate, make = _Gate(), sf.generate_recovery_codes

    def made(*args, **kwargs):
        codes = make(*args, **kwargs)
        gate()
        return codes
    monkeypatch.setattr(sf, "generate_recovery_codes", made)
    return gate


def _stored(w):
    with w.engine.connect() as c:
        return sorted(c.execute(text("SELECT code_prefix FROM second_factor_recovery_codes WHERE user_id = :i"),
                                {"i": w.cy}).scalars())


def _set_up(w):
    with w.engine.connect() as c:
        return c.execute(text("SELECT status, confirmed_at IS NOT NULL FROM second_factor_enrollments "
                              "WHERE user_id = :i"), {"i": w.cy}).first()


def _prefixes(shown):
    return sorted(sf._normalize_recovery(code)[:sf.RECOVERY_PREFIX_LEN] for code in shown)


@pytest.mark.parametrize("way", WAYS)
def test_the_codes_that_stand_are_the_ones_that_were_shown(w, monkeypatch, way):
    """The second confirmation comes and goes while the first makes its codes. Mutations: the set-up not read again
    after the codes are made, or a used step not refused: the first is shown ten that take the place of the ten that
    were shown already; the codes dropped before they are made, as it was: twenty stand."""
    gate = _held_with_its_codes_made(monkeypatch)
    late, first = _confirm(w, way), _confirm(w, way)
    late.start()
    assert gate.reached.wait(60), late.outcome
    first.start()
    first.join(60)
    gate.open.set()
    late.join(60)
    assert first.outcome[0] == "ok" and len(first.outcome[1]) == 10, first.outcome
    assert late.outcome == USED, late.outcome
    assert _stored(w) == _prefixes(first.outcome[1])
    assert _set_up(w) == ("unconfirmed", True)


@pytest.mark.parametrize("way", WAYS)
def test_one_that_waited_for_the_other_is_shown_nothing_either(w, monkeypatch, way):
    """The first holds the account's turn with its codes not stored yet; the second waits for it. Mutations: as in the
    case above."""
    gate, turn = _Gate(), api._sessions_turn

    def held(db, user_id):
        turn(db, user_id)
        gate()
    monkeypatch.setattr(api, "_sessions_turn", held)
    monkeypatch.setattr(api.sign_in, "WRITE_WAIT_MS", 30000)
    first, second = _confirm(w, way), _confirm(w, way)
    first.start()
    assert gate.reached.wait(60), first.outcome
    second.start()
    second.join(4)                              # long enough to make its codes and stand at the turn
    waited = second.is_alive()
    gate.open.set()
    first.join(60)
    second.join(60)
    assert waited, second.outcome
    assert first.outcome[0] == "ok" and second.outcome == USED, (first.outcome, second.outcome)
    assert _stored(w) == _prefixes(first.outcome[1])


def test_the_next_code_gives_ten_new_ones_in_the_place_of_the_first(w):
    """Somebody whose first answer was lost on the way types the next code: the ten shown last are those that work."""
    shown = []
    for later in (0, 1):
        side = _confirm(w, code=_code(w, later))
        side.start()
        side.join(60)
        assert side.outcome[0] == "ok", side.outcome
        shown.append(_prefixes(side.outcome[1]))
    assert _stored(w) == shown[1] != shown[0]


@pytest.mark.parametrize("change", CHANGES)
def test_what_an_administrator_did_meanwhile_leaves_no_codes(w, monkeypatch, change):
    """A reset, a lock or a switch-off made while the codes are being made ends the session they were asked from.
    Mutation: the session not asked for again in the turn: ten codes are left on the account, caught."""
    gate = _held_with_its_codes_made(monkeypatch)
    late, theirs = _confirm(w), _the_change(w, change)
    late.start()
    assert gate.reached.wait(60), late.outcome
    theirs.start()
    theirs.join(60)
    gate.open.set()
    late.join(60)
    assert theirs.outcome == ("ok", "saved"), theirs.outcome
    assert late.outcome == SIGNED_OUT, late.outcome
    assert _stored(w) == [] and _set_up(w) is None              # their change drops a set-up that was not finished


def test_a_lock_ends_the_held_sign_in_and_leaves_no_codes(w, monkeypatch):
    """Mutation: the held sign-in not read again: caught."""
    gate = _held_with_its_codes_made(monkeypatch)
    late, theirs = _confirm(w, "at a held sign-in"), _administrator(w, is_locked=True)
    late.start()
    assert gate.reached.wait(60), late.outcome
    theirs.start()
    theirs.join(60)
    gate.open.set()
    late.join(60)
    assert theirs.outcome == ("ok", "saved"), theirs.outcome
    assert late.outcome == OVER, late.outcome
    assert _stored(w) == []


def test_a_held_sign_in_does_not_replace_the_codes_of_a_factor_the_account_came_to_hold(w, monkeypatch):
    """Whoever holds the sign-in knows the password alone. The account's owner has added a passkey since, with recovery
    codes of its own: ten new ones, shown here, would have been a second factor for the password's holder. Mutation: the
    account's factor not asked for: caught."""
    monkeypatch.setattr(webauthn_settings, "enabled", lambda: True)
    monkeypatch.setattr(webauthn_settings, "address_now", lambda: "vault.example.org")
    gate = _held_with_its_codes_made(monkeypatch)
    late = _confirm(w, "at a held sign-in")
    late.start()
    assert gate.reached.wait(60), late.outcome
    with w.engine.begin() as c:
        c.execute(m.WebAuthnCredential.__table__.insert().values(
            id=uuid.uuid4(), user_id=w.cy, credential_id=uuid.uuid4().bytes, public_key_cose=b"x", cose_alg=-7,
            label="Key", rp_id="vault.example.org", uv_initialized=True))
        c.execute(m.SecondFactorRecoveryCode.__table__.insert().values(
            id=uuid.uuid4(), user_id=w.cy, code_prefix="00aa11bb", code_hash="x"))
    gate.open.set()
    late.join(60)
    assert late.outcome == (401, "Confirm your second factor first; start the sign-in again."), late.outcome
    assert _stored(w) == ["00aa11bb"]


def _started_again(c, w):
    """What the start of a set-up writes: the one not finished dropped, another in its place."""
    c.execute(text("DELETE FROM second_factor_enrollments WHERE user_id = :i AND status = 'unconfirmed'"), {"i": w.cy})
    c.execute(m.SecondFactorEnrollment.__table__.insert().values(
        id=uuid.uuid4(), user_id=w.cy, method="totp", status="unconfirmed", last_used_step=0,
        secret_enc=security.encrypt_secret(sf.generate_totp_secret())))


def test_a_set_up_started_again_waits_for_the_confirmation(w):
    """The start takes no turn. The confirmation has the set-up's row, so the start comes after it. Mutation: the row
    read without a lock: it is gone as the confirmation writes it, an internal error, caught."""
    gate = _Gate()

    def at_the_commit(_session):
        gate()

    def again(db):
        _started_again(db, w)
        db.commit()
        return "started"
    late, other = _confirm(w), _Side(w.url, again)
    event.listen(Session, "before_commit", at_the_commit)
    try:
        late.start()
        assert gate.reached.wait(60), late.outcome
        other.start()
        waited = _waits_for_a_row(w.url, other)
        gate.open.set()
        late.join(60)
        other.join(60)
    finally:
        gate.open.set()
        event.remove(Session, "before_commit", at_the_commit)
    assert waited, other.outcome
    assert late.outcome[0] == "ok" and other.outcome == ("ok", "started"), (late.outcome, other.outcome)
    assert _set_up(w) == ("unconfirmed", False)


@pytest.mark.parametrize("what", ["finished", "started again"])
def test_a_set_up_that_was_finished_or_started_again_keeps_what_it_has(w, monkeypatch, what):
    """Finished, its codes are a factor in use; started again, the code was one of another secret. Mutation: any set-up
    of the account taken, whatever became of it: its codes are replaced, caught."""
    gate = _held_with_its_codes_made(monkeypatch)
    late, first = _confirm(w), _confirm(w)
    late.start()
    assert gate.reached.wait(60), late.outcome
    first.start()
    first.join(60)
    assert first.outcome[0] == "ok", first.outcome
    with w.engine.begin() as c:
        if what == "finished":
            c.execute(text("UPDATE second_factor_enrollments SET status = 'active', last_used_step = 0 "
                           "WHERE user_id = :i"), {"i": w.cy})
        else:
            _started_again(c, w)
    gate.open.set()
    late.join(60)
    assert late.outcome == ELSEWHERE, late.outcome
    assert _stored(w) == _prefixes(first.outcome[1])
