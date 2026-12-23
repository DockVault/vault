"""Saves that lock the same rows in one order, and a deletion whose rows went meanwhile, on a real PostgreSQL in a
throwaway container (docker). Offline, on SQLite, none of this can happen: it locks no row and has no turns.

  * a person's own save of a name and a new password (PATCH /users/me) while an administrator changes the account
    (PATCH /users/{id}): both take the account's turn at its sessions before they write its row;
  * `mail-server clear` on the host while a save on the web makes an older sending profile the default: both lock the
    default first;
  * the deletion of an account while a right of theirs in a vault is taken back, or a vault they are in is deleted.

In two orders each side holds what the other waits for, and the database ends one of them (40P01, deadlock detected).
Each side runs in a thread with a connection of its own, held where the other must wait.
"""
import time
import uuid

import pytest
from sqlalchemy import create_engine, event, text

from _async_run import run_coroutine
from test_changing_an_account_as_it_is_deleted_pg import _run
from test_deleting_an_account_as_its_main_vault_is_made_pg import (  # noqa: F401
    _REQUEST, NOTHING, _deletion, _Gate, _left, _Side, pg_url, two)
from app.api import api_server as api
from app.api import email_studio_router as studio
from app.core import host_mail
from app.core import models as m
from app.core import security

pytestmark = [pytest.mark.unit, pytest.mark.docker]

OLD, NEW = "Their-old-pass-9931", "Their-new-pass-9931"


def _waits_for_a_row(url, side, timeout=20) -> bool:
    """True once a transaction waits for a row another one holds; False when ``side`` ended first, or none came."""
    engine = create_engine(url)
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and side.is_alive():
            with engine.connect() as c:
                if c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype IN ('transactionid', 'tuple') "
                                  "AND NOT granted")).scalar():
                    return True
            time.sleep(0.05)
        return False
    finally:
        engine.dispose()


# ------------------------------------------------------------------------------- a name and a new password

@pytest.fixture
def with_a_password(two):  # noqa: F811
    with two.engine.begin() as c:
        c.execute(text("UPDATE users SET password_hash = :h WHERE id = :i"),
                  {"h": security.hash_password(OLD), "i": two.cy})
    return two


def _own_save(w, **fields):
    def step(db):
        run_coroutine(api.update_own_account(
            body=api.SelfUpdate(current_password=OLD, new_password=NEW, **fields), request=_REQUEST,
            _a_token=None, _hash_turn=None, current_user=db.get(m.User, w.cy), db=db))
        return "saved"
    return _Side(w.url, step)


def _administrators_change(w):
    update_user = api.update_user
    while hasattr(update_user, "__wrapped__"):
        update_user = update_user.__wrapped__

    def step(db):
        run_coroutine(update_user(user_id=w.cy, user_update=api.UserUpdate(sftp_enabled=False),
                                  current_user=db.get(m.User, w.root), db=db, request=None))
        return "saved"
    return _Side(w.url, step)


def _account(w):
    with w.engine.connect() as c:
        return c.execute(text("SELECT password_hash, sftp_enabled FROM users WHERE id = :i"), {"i": w.cy}).one()


@pytest.mark.parametrize("field", [{"full_name": "Cy Young"}, {"phone": "+30 210 000 0000"},
                                   {"email": "cy@example.org"}])
def test_a_new_password_saved_with_another_field_waits_for_an_administrators_change(with_a_password, monkeypatch,
                                                                                    field):
    """Mutation: the turn taken only where the sessions end, after the other field is written: a deadlock, caught."""
    w, gate, turn = with_a_password, _Gate(), api._sessions_turn

    def held(db, user_id):
        turn(db, user_id)
        gate()                                  # holds the first that comes: the administrator's change
    monkeypatch.setattr(api, "_sessions_turn", held)
    monkeypatch.setattr(api, "_count_address_try", lambda who: None)        # counted in Redis; there is none here
    theirs, own = _administrators_change(w), _own_save(w, **field)
    _run(w, theirs, gate, own)
    assert (theirs.outcome, own.outcome) == (("ok", "saved"), ("ok", "saved"))
    stored, sftp = _account(w)
    assert security.verify_password(NEW, stored) and sftp is False, "both changes stand"


def test_a_new_password_that_waited_for_the_deletion_finds_no_account(with_a_password, monkeypatch):
    """Mutation: the account not looked for again in the turn: the save fails on a row that is gone."""
    w, gate, lose = with_a_password, _Gate(), api._account_lost_standing
    monkeypatch.setattr(api, "_account_lost_standing", lambda *a, **k: (gate(), lose(*a, **k))[1])
    deleting, own = _deletion(w, "administrator"), _own_save(w, full_name="Cy Young")
    _run(w, deleting, gate, own)
    assert deleting.outcome[0] == "ok", deleting.outcome
    assert own.outcome == (404, "User not found"), own.outcome
    assert _left(w) == NOTHING
