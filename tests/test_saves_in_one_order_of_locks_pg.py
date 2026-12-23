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
import secrets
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
from app.core.session_hash_utils import hash_session_token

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
def with_a_password(two, monkeypatch):  # noqa: F811
    """cy with a password, signed in: a save the password proves asks for its session again."""
    session = secrets.token_urlsafe(16)
    with two.engine.begin() as c:
        c.execute(text("UPDATE users SET password_hash = :h WHERE id = :i"),
                  {"h": security.hash_password(OLD), "i": two.cy})
        c.execute(m.ActiveSession.__table__.insert().values(
            id=uuid.uuid4(), user_id=two.cy, session_token=hash_session_token(session), channel="web", is_active=True,
            ip_address="192.0.2.7", revoked=False))
    monkeypatch.setattr(api, "_current_session_token", lambda request: session)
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


# ------------------------------------------------------------------------------------- the sending profiles

def _profile(c, name, default, made):
    pid = uuid.uuid4()
    c.execute(text("INSERT INTO email_profiles (id, name, smtp_server, smtp_port, from_email, smtp_allow_insecure_tls, "
                   "is_default, created_at, updated_at) VALUES (:i, :n, 'mail.example.org', 587, 'v@example.org', "
                   "false, :d, :t, :t)"), {"i": pid, "n": name, "d": default, "t": made})
    return pid


def test_a_cleared_mail_server_and_a_profile_made_the_default_do_not_block_each_other(two, monkeypatch):  # noqa: F811
    """Mutation: the profiles locked by age alone, the older one before the default: a deadlock, caught."""
    monkeypatch.setattr(studio, "_step_up", lambda *a, **k: None)
    with two.engine.begin() as c:
        c.execute(text("DELETE FROM email_profiles"))
        older = _profile(c, "Older", False, "2026-01-01")
        _profile(c, "The default", True, "2026-02-01")
    gate = _Gate()

    def save(db):
        def after(_conn, _cursor, statement, *_rest):
            if "email_profiles" in statement and "FOR UPDATE" in statement:
                gate()                          # the default is locked, the older one not yet
        event.listen(db.get_bind(), "after_cursor_execute", after)
        run_coroutine(studio.update_profile(
            older, studio.ProfileIn(name="Older", smtp_server="mail.example.org", smtp_port=587,
                                    from_email="v@example.org", is_default=True), _REQUEST,
            admin=db.get(m.User, two.root), db=db))
        return "saved"

    saving, clearing = _Side(two.url, save), _Side(two.url, host_mail.clear)
    saving.start()
    assert gate.reached.wait(60), saving.outcome
    clearing.start()
    waited = _waits_for_a_row(two.url, clearing)
    gate.open.set()
    saving.join(60)
    clearing.join(60)
    assert waited, (saving.outcome, clearing.outcome)
    # The save committed first. Its answer reads the profile again, which the clearing may have removed by then.
    assert saving.outcome in (("ok", "saved"), (404, "Profile not found.")), saving.outcome
    assert clearing.outcome[0] == "ok" and clearing.outcome[1]["profiles"] == 2, clearing.outcome


# ------------------------------------------------------------------------------ a deletion whose rows went

@pytest.mark.parametrize("gone", ["the right", "the vault"])
def test_a_right_or_vault_that_goes_during_the_deletion_is_answered_busy_and_the_next_works(two, gone):  # noqa: F811
    """Mutation: StaleDataError not caught by delete_user: 500, caught."""
    vault = uuid.uuid4()
    with two.engine.begin() as c:
        c.execute(text("INSERT INTO vaults (id, name, owner_id, type, created_at, updated_at) VALUES "
                       "(:v, 'Shared', :o, 'standard', now(), now())"), {"v": vault, "o": two.root})
        c.execute(text("INSERT INTO vault_members (vault_id, user_id, read_permission) VALUES (:v, :u, true)"),
                  {"v": vault, "u": two.cy})
    other = two.engine.connect()
    held = other.begin()
    other.execute(text("DELETE FROM vault_members WHERE user_id = :i" if gone == "the right"
                       else "DELETE FROM vaults WHERE id = :i"), {"i": two.cy if gone == "the right" else vault})
    deleting = _deletion(two, "administrator")
    deleting.start()
    waited = _waits_for_a_row(two.url, deleting)
    held.commit()
    other.close()
    deleting.join(60)
    assert waited, deleting.outcome
    assert deleting.outcome == (503, api.BUSY_TRY_AGAIN), deleting.outcome
    assert _left(two)["accounts"] == 1, "nothing half deleted"
    again = _deletion(two, "administrator")
    again.start()
    again.join(60)
    assert again.outcome[0] == "ok" and _left(two) == NOTHING, again.outcome
