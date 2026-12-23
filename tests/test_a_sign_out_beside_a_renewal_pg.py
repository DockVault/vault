"""A sign-out and a renewal ("Stay signed in") of the same sign-in at the same moment, on a real PostgreSQL in a
throwaway container (docker; app/api/api_server.py _end_what_it_was_renewed_as, app/services/sign_in.py renew).

The sign-out carries the token the renewal is replacing. It ended nothing when the renewal came first, answered that
the person was signed out, and the new session stayed open with every download and upload begun in it. Now nothing of
the sign-in is left, whichever comes first. Each side runs in a thread with a connection of its own.
"""
import time
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi import Request
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from test_deleting_an_account_as_its_main_vault_is_made_pg import (  # noqa: F401
    _Gate, _Side, pg_url, two)
from test_saves_in_one_order_of_locks_pg import _waits_for_a_row, with_a_password  # noqa: F401
from app.api import api_server as api
from app.core import live_session, models as m, push_notices
from app.core.session_hash_utils import hash_session_token
from app.services import auth_service, sign_in

pytestmark = [pytest.mark.unit, pytest.mark.docker]

REQUEST = Request({"type": "http", "method": "POST", "path": "/auth/sign-out", "raw_path": b"/", "query_string": b"",
                   "headers": []})


@pytest.fixture
def w(with_a_password, monkeypatch):  # noqa: F811
    """cy, signed in; ``w.token`` holds the claims of the session's token."""
    w = with_a_password
    monkeypatch.setattr(auth_service, "is_session_denylisted", lambda stored: False)        # kept in Redis: none here
    monkeypatch.setattr(auth_service, "denylist_token", lambda token, ttl: None)
    monkeypatch.setattr(api, "broadcast_event", lambda *a, **k: None)
    now = int(datetime.now(timezone.utc).timestamp())
    w.token = {"sub": str(w.cy), "username": "cy", "session_token": api._current_session_token(None),
               "is_temporary": False, "iat": now, "exp": now + 1800, "auth_time": now, "amr": ["pwd"]}
    return w


def _renewal(w, claims):
    def step(db):
        renewed = sign_in.renew(db, db.get(m.User, w.cy), claims, client_ip="192.0.2.7",
                                now=datetime.now(timezone.utc) + timedelta(seconds=1))
        return jwt.decode(renewed.access_token, options={"verify_signature": False})
    return _Side(w.url, step)


def _sign_out(w, claims):
    return _Side(w.url, lambda db: api._sign_out_session(db, REQUEST, claims)[1])


def _hold_the_first_before_its_commit(monkeypatch):
    """The first side stops with the end of its session written and not committed."""
    gate, forget = _Gate(), push_notices.forget_session

    def written(db, session_id):
        gone = forget(db, session_id)
        db.flush()
        gate()
        return gone
    monkeypatch.setattr(push_notices, "forget_session", written)
    return gate


def _waits_for_the_turn(url, side, timeout=20) -> bool:
    """True once somebody waits for an account's turn; False when ``side`` ended first, or none came."""
    engine = create_engine(url)
    try:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and side.is_alive():
            with engine.connect() as c:
                if c.execute(text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
                                  "AND NOT granted")).scalar():
                    return True
            time.sleep(0.05)
        return False
    finally:
        engine.dispose()


def _signed_in(w) -> int:
    """How many of the account's sessions still let somebody in."""
    with w.engine.connect() as c:
        return c.execute(text("SELECT count(*) FROM active_sessions WHERE user_id = :i AND NOT revoked"),
                         {"i": w.cy}).scalar()


def _what_was_begun(w):
    with Session(w.engine) as db:
        return live_session.stands_as(db, hash_session_token(w.token["session_token"]), w.cy)


def _run(w, first, gate, second, waits):
    first.start()
    assert gate.reached.wait(60), first.outcome
    second.start()
    waited = waits(w.url, second)
    gate.open.set()
    first.join(60)
    second.join(60)
    assert waited, second.outcome


def test_the_renewal_comes_first(w, monkeypatch):
    """Mutation: the session in its place not looked for: one session is left, caught."""
    renewal, sign_out = _renewal(w, w.token), _sign_out(w, w.token)
    _run(w, renewal, _hold_the_first_before_its_commit(monkeypatch), sign_out, _waits_for_a_row)
    assert renewal.outcome[0] == "ok", renewal.outcome
    assert sign_out.outcome == ("ok", True), sign_out.outcome
    assert _signed_in(w) == 0 and _what_was_begun(w) is None


def test_the_sign_out_comes_first(w, monkeypatch):
    renewal, sign_out = _renewal(w, w.token), _sign_out(w, w.token)
    _run(w, sign_out, _hold_the_first_before_its_commit(monkeypatch), renewal, _waits_for_a_row)
    assert sign_out.outcome == ("ok", True), sign_out.outcome
    assert renewal.outcome[0] == 401, renewal.outcome
    assert _signed_in(w) == 0 and _what_was_begun(w) is None


def test_a_second_renewal_is_under_way(w, monkeypatch):
    """The sign-in was renewed, and is being renewed again as the sign-out with the first token looks for the session
    in its place. Mutation: the account's turn not taken: it finds the one that is just ending, and the last one is
    left, caught."""
    once = _renewal(w, w.token)
    once.start()
    once.join(60)
    assert once.outcome[0] == "ok", once.outcome
    again, sign_out = _renewal(w, once.outcome[1]), _sign_out(w, w.token)
    _run(w, again, _hold_the_first_before_its_commit(monkeypatch), sign_out, _waits_for_the_turn)
    assert again.outcome[0] == "ok", again.outcome
    assert sign_out.outcome == ("ok", True), sign_out.outcome
    assert _signed_in(w) == 0 and _what_was_begun(w) is None


def test_the_sign_out_has_the_turn_as_the_sign_in_is_renewed_again(w, monkeypatch):
    """The other order of the case above: the renewal finds its session ended and makes nothing."""
    once = _renewal(w, w.token)
    once.start()
    once.join(60)
    again, sign_out = _renewal(w, once.outcome[1]), _sign_out(w, w.token)
    gate, turn = _Gate(), api._sessions_turn

    def held(db, user_id):
        turn(db, user_id)
        gate()
    monkeypatch.setattr(api, "_sessions_turn", held)
    _run(w, sign_out, gate, again, _waits_for_the_turn)
    assert sign_out.outcome == ("ok", True), sign_out.outcome
    assert again.outcome[0] == 401, again.outcome
    assert _signed_in(w) == 0 and _what_was_begun(w) is None
