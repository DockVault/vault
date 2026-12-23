"""What a person changes of their own sign-in with their password, against what an administrator does to the account
at the same moment, on a real PostgreSQL in a throwaway container (docker; app/api/api_server.py
_account_in_its_turn).

Each case in two orders: the administrator's change (or a new password set through a reset link) is made whole between
the proof of the old password and the write it proves; or it holds the account's turn at its sessions, and the person's
save waits for it. In both that change stands as it was made, and the save is refused. A save of the address alone took
no turn at all: made after a reset, it left the account's address with the old password's holder, and the next reset
link went there; and where the old password's hash was made at a lower cost than today's, it was hashed again and
stored, so that the password the reset had taken away opened the account again.

Each side runs in a thread with a connection of its own. tests/test_what_a_person_proved_is_read_again_in_the_turn.py
asks the same of every route, offline.
"""
from datetime import datetime, timedelta

import pytest
from argon2 import PasswordHasher
from fastapi import Request
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from test_changing_an_account_as_it_is_deleted_pg import _run
from test_deleting_an_account_as_its_main_vault_is_made_pg import (  # noqa: F401
    _Gate, _Side, pg_url, two)
from test_saves_in_one_order_of_locks_pg import NEW, OLD, with_a_password  # noqa: F401
from app.api import api_server as api
from app.core import models as m
from app.core import rate_limiter, security

pytestmark = [pytest.mark.unit, pytest.mark.docker]

RESET, ELSEWHERE = "The-admins-reset-7712", "somebody.else@example.net"
SIGNED_OUT = (401, "Session has been terminated. Please login again.")
# The person's request carries a token; whose session it is, with_a_password answers.
SIGNED_IN = Request({"type": "http", "method": "PATCH", "path": "/users/me", "raw_path": b"/users/me",
                     "query_string": b"", "headers": [(b"authorization", b"Bearer t")]})
# What the administrator's change ends is the person's session, in all of them.
CHANGES = {"a reset": {"password": RESET}, "a switch-off": {"is_active": False}, "a lock": {"is_locked": True},
           "a reset link": None}
RESETS = ("a reset", "a reset link")
SAVES = {"an address": {"email": ELSEWHERE}, "a password": {"new_password": NEW},
         "both and a name": {"email": ELSEWHERE, "new_password": NEW, "full_name": "Cy Young"}}


@pytest.fixture
def w(with_a_password, monkeypatch):  # noqa: F811
    monkeypatch.setattr(api, "_count_address_try", lambda who: None)        # counted in Redis; there is none here
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))     # so is this
    with with_a_password.engine.begin() as c:
        c.execute(text("UPDATE users SET email = NULL"))                    # the test before left its own
        c.execute(text("UPDATE users SET email = :e WHERE id = :i"), {"e": "cy@example.org", "i": with_a_password.cy})
    return with_a_password


def _save(w, **fields):
    def step(db):
        run_coroutine(api.update_own_account(
            body=api.SelfUpdate(current_password=OLD, **fields), request=SIGNED_IN, _a_token=None, _hash_turn=None,
            current_user=db.get(m.User, w.cy), db=db))
        return "saved"
    return _Side(w.url, step)


def _administrator(w, **fields):
    update_user = api.update_user
    while hasattr(update_user, "__wrapped__"):
        update_user = update_user.__wrapped__

    def step(db):
        run_coroutine(update_user(user_id=w.cy, user_update=api.UserUpdate(**fields),
                                  current_user=db.get(m.User, w.root), db=db, request=None))
        return "saved"
    return _Side(w.url, step)


def _the_change(w, change):
    if change != "a reset link":
        return _administrator(w, **CHANGES[change])
    with sessionmaker(bind=w.engine)() as db:
        token = api._add_reset_token(db, db.get(m.User, w.cy), created_by_id=w.root, made_by_other=True,
                                     expires_at=datetime.utcnow() + timedelta(hours=1))
        db.commit()

    def step(db):
        run_coroutine(api.do_reset(token=token, body=api.ResetPasswordRequest(new_password=RESET), request=SIGNED_IN,
                                   db=db))
        return "saved"
    return _Side(w.url, step)


def _as_it_stands(w):
    with w.engine.connect() as c:
        return c.execute(text("SELECT email, password_hash, is_active, is_locked FROM users WHERE id = :i"),
                         {"i": w.cy}).one()


def _stands(w, change):
    email, stored, active, locked = _as_it_stands(w)
    assert email == "cy@example.org"
    assert security.verify_password(RESET if change in RESETS else OLD, stored)
    assert (active, locked) == (change != "a switch-off", change == "a lock")


@pytest.mark.parametrize("save", SAVES)
@pytest.mark.parametrize("change", CHANGES)
def test_a_change_made_after_the_password_was_proved_is_not_written_over(w, monkeypatch, change, save):
    """Mutations: the turn taken only for a new password or an SFTP switch: the address goes through; the account and
    its session not read again in the turn: every save goes through."""
    gate, check = _Gate(), security.verify_password

    def held(given, stored):
        right = check(given, stored)
        if given == OLD:
            gate()                              # proved; nothing of the save is written yet
        return right
    monkeypatch.setattr(security, "verify_password", held)
    own, theirs = _save(w, **SAVES[save]), _the_change(w, change)
    own.start()
    assert gate.reached.wait(60), own.outcome
    theirs.start()
    theirs.join(60)
    gate.open.set()
    own.join(60)
    assert theirs.outcome == ("ok", "saved"), theirs.outcome
    assert own.outcome == SIGNED_OUT, own.outcome
    _stands(w, change)


@pytest.mark.parametrize("save", SAVES)
@pytest.mark.parametrize("change", CHANGES)
def test_a_save_that_waited_for_the_change_reads_what_it_left(w, monkeypatch, change, save):
    """Mutations: the same two; the first of them by the wait that does not come."""
    gate, turn = _Gate(), api._sessions_turn

    def held(db, user_id):
        turn(db, user_id)
        gate()                                  # holds the first that comes: the administrator's change
    monkeypatch.setattr(api, "_sessions_turn", held)
    own, theirs = _save(w, **SAVES[save]), _the_change(w, change)
    _run(w, theirs, gate, own)
    assert theirs.outcome == ("ok", "saved"), theirs.outcome
    assert own.outcome == SIGNED_OUT, own.outcome
    _stands(w, change)


@pytest.mark.parametrize("change", RESETS)
def test_a_new_address_does_not_bring_the_old_password_back(w, monkeypatch, change):
    """The old password's hash costs less than the vault's settings, as all would once those are raised: a save it
    proves stores the same password at the higher cost, and not over the reset made meanwhile. Mutation: the turn taken
    only for a new password or an SFTP switch: the old password opens the account again, and the reset's does not."""
    cheap = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=4).hash(OLD)
    assert security.password_needs_upward_rehash(cheap)
    with w.engine.begin() as c:
        c.execute(text("UPDATE users SET password_hash = :h WHERE id = :i"), {"h": cheap, "i": w.cy})
    gate, check = _Gate(), security.verify_password

    def held(given, stored):
        right = check(given, stored)
        if given == OLD:
            gate()
        return right
    monkeypatch.setattr(security, "verify_password", held)
    own, theirs = _save(w, email=ELSEWHERE), _the_change(w, change)
    own.start()
    assert gate.reached.wait(60), own.outcome
    theirs.start()
    theirs.join(60)
    gate.open.set()
    own.join(60)
    assert (theirs.outcome, own.outcome) == (("ok", "saved"), SIGNED_OUT)
    _stands(w, change)


def test_a_save_that_came_first_is_what_the_reset_finds(w, monkeypatch):
    """The other order: the address stands, and the reset's record names it as the address of before."""
    gate, turn = _Gate(), api._sessions_turn

    def held(db, user_id):
        turn(db, user_id)
        gate()
    monkeypatch.setattr(api, "_sessions_turn", held)
    own, theirs = _save(w, email=ELSEWHERE), _administrator(w, password=RESET)
    _run(w, own, gate, theirs)
    assert (own.outcome, theirs.outcome) == (("ok", "saved"), ("ok", "saved"))
    email, stored, *_ = _as_it_stands(w)
    assert email == ELSEWHERE and security.verify_password(RESET, stored)
    with w.engine.connect() as c:
        kept = c.execute(text("SELECT payload FROM credential_changes WHERE target_user_id = :i"), {"i": w.cy}).scalar()
    assert ELSEWHERE in str(kept), kept


def test_the_second_of_two_saves_from_one_session_finds_it_ended(w, monkeypatch):
    """The person's own new password ends every session, the one it was set in too: the second save, with the password
    of before, is refused as an administrator's reset would refuse it. Mutation: the session not asked: it is told of
    the password instead."""
    gate, turn = _Gate(), api._sessions_turn

    def held(db, user_id):
        turn(db, user_id)
        gate()
    monkeypatch.setattr(api, "_sessions_turn", held)
    first, second = _save(w, new_password=NEW), _save(w, email=ELSEWHERE)
    _run(w, first, gate, second)
    assert first.outcome == ("ok", "saved"), first.outcome
    assert second.outcome == SIGNED_OUT, second.outcome
    email, stored, *_ = _as_it_stands(w)
    assert email == "cy@example.org" and security.verify_password(NEW, stored)
