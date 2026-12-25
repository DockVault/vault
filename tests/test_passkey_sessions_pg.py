"""A passkey removed while somebody signs in with it, on a real PostgreSQL in a throwaway container (docker;
app/core/passkey_sessions.py, app/api/api_server.py remove_my_passkey, app/services/sign_in.py in_the_accounts_turn).

Anna removes the passkey a stranger added. In the same moment the stranger's sign-in with it is about to be written. Both
are judged in the account's turn at its sessions, so whichever comes first, no session made with the passkey is left. Each
side runs in a thread with a connection of its own; the first is held in the turn until the second waits for it.
"""
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import text

from _async_run import run_coroutine
from test_changing_an_account_as_it_is_deleted_pg import _run
from test_deleting_an_account_as_its_main_vault_is_made_pg import _Side, pg_url, two  # noqa: F401
from test_saves_in_one_order_of_locks_pg import with_a_password  # noqa: F401
from test_whether_a_passkey_is_asked_for_pg import SIGNED_IN, _hold_the_first, _key, w  # noqa: F401
from app.api import api_server as api
from app.core import models as m
from app.core.session_hash_utils import hash_session_token
from app.services import auth_service, sign_in

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture
def anna(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(api, "_second_factor_effective", lambda db, user, **k: {"required": False, "in_effect": False,
                                                                                "state": "optional", "source": "none"})
    monkeypatch.setattr(api, "_login_second_factor_in_effect", lambda db, user: False)
    monkeypatch.setattr(auth_service, "is_session_denylisted", lambda stored: False)
    # A sign-in takes the turn through the account's own module, as the removal does.
    monkeypatch.setattr(api, "_current_session_token", lambda request: "her own")
    with w.engine.begin() as c:
        c.execute(m.ActiveSession.__table__.insert().values(
            id=uuid.uuid4(), session_token=hash_session_token("her own"), user_id=w.cy, ip_address="203.0.113.7",
            passkey_id="none", channel="web", started_at=datetime.utcnow(), last_activity=datetime.utcnow(),
            expires_at=datetime.utcnow() + timedelta(days=1), is_active=True, revoked=False))
    return w


def _remove(w, key):  # noqa: F811
    def step(db):
        route = api.remove_my_passkey
        while hasattr(route, "__wrapped__"):
            route = route.__wrapped__
        run_coroutine(route(passkey_id=key, request=SIGNED_IN, current_user=db.get(m.User, w.cy), db=db))
        return "removed"
    return _Side(w.url, step)


def _sign_in(w, key):  # noqa: F811
    def step(db):
        sign_in.complete_sign_in(db, sign_in.SignInResult(
            db.get(m.User, w.cy), ["swk"], "203.0.113.9", user_verified=True, passwordless_allowed=True,
            passkey_id=str(key)))
        return "signed in"
    return _Side(w.url, step)


def _standing(w):  # noqa: F811
    with w.engine.connect() as c:
        return [row[0] for row in c.execute(text(
            "SELECT passkey_id FROM active_sessions WHERE user_id = :u AND NOT revoked ORDER BY passkey_id"), {"u": w.cy})]


@pytest.mark.parametrize("first_is", ["the removal", "the sign-in"])
def test_a_passkey_removed_as_somebody_signs_in_with_it_leaves_no_session(anna, monkeypatch, first_is):
    """Mutations: the passkey not asked for again in the turn, and the sign-in after the removal stands; the sessions
    read before the turn is taken, and the sign-in before it is missed."""
    monkeypatch.setattr(api, "_passkey_passwordless_allowed", lambda db, user: True)
    key = _key(anna, False)
    removal, signing_in = _remove(anna, key), _sign_in(anna, key)
    gate = _hold_the_first(monkeypatch)
    if first_is == "the removal":
        _run(anna, removal, gate, signing_in)
        assert signing_in.outcome[0] == 401 and signing_in.outcome[1] == sign_in.EXPIRED, signing_in.outcome
    else:
        _run(anna, signing_in, gate, removal)
        assert signing_in.outcome == ("ok", "signed in"), signing_in.outcome
    assert removal.outcome == ("ok", "removed"), removal.outcome
    assert _standing(anna) == ["none"], "only the session she removed it in"


def test_a_session_of_an_earlier_release_has_no_passkey_named_and_ends(anna):
    """Its insert does not know the column: the row says nothing, and that is no error and no "none"."""
    key = _key(anna, False)
    with anna.engine.begin() as c:
        c.execute(text("INSERT INTO active_sessions (id, session_token, user_id, ip_address, started_at, last_activity, "
                       "expires_at, is_active, revoked) VALUES (:i, 'older', :u, '203.0.113.7', now(), now(), "
                       "now() + interval '1 day', true, false)"), {"i": uuid.uuid4(), "u": anna.cy})
    assert _standing(anna) == ["none", None]
    side = _remove(anna, key)
    side.start()
    side.join(60)
    assert side.outcome == ("ok", "removed") and _standing(anna) == ["none"]
