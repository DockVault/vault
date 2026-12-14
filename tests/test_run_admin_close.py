"""The close of a run of the administration on demand, for its temporary administrators (app/core/admin_run.py
_close; app/core/run_admins.py), offline on a real database: tests/test_run_admins.py's world, a throwaway SQLite
database holding every table, the accounts made by the host command itself (admin-account make).

The record's close does no account's work: it ends the administration's sessions, counts the run's accounts and
what they changed, and writes the record and its row. Each account of a run that is no longer open is then switched
off in a transaction of its own, after that commit."""
import uuid
from datetime import datetime, timedelta

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _host, _insert, _person, _rows, world  # noqa: E402,F401
from test_run_admin_link import _made, _serve_the_administration, linked  # noqa: E402,F401
from test_run_admins import _by_hand, running  # noqa: E402,F401

from app.core import admin_run  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit


def _id(w, name):
    (row,) = _rows(w, "users", username=name)
    return row["id"]


def _wrote(w, name, action, *, about=None, kind="user", status="success", at=None):
    """An audit row by ``name`` as a route writes one: its action, its outcome and the record it is about (an
    account's id, unless ``kind`` says otherwise)."""
    by = _rows(w, "users", username=name)
    _insert(w, "audit_logs", action=action, status=status, username=name, user_id=by[0]["id"] if by else None,
            resource_type=kind if about is not None else None, resource_id=str(about) if about is not None else None,
            timestamp=at or datetime.utcnow(), details={})


def _close(w, reason=admin_run.STOPPED_REASON):
    """The run this process serves closed as its process stops."""
    with w.factory() as db:
        assert admin_run.close_run(db, admin_run.current(), reason) is True


# --------------------------------------------------------------------------- the record's close

def test_the_close_counts_changes_by_kind(linked, capsys):
    """At its close the run's record says how many accounts were made for it and what they changed: another account
    (a row of the Accounts kind about it) and the administration (a row of the Administration kind: settings,
    providers and the rest). Only what they did, and only what was done: a row about their own account, a refused
    change, a sign-in, a row about an invitation, another account's change, another run's account's, and a row from
    before they were made are not counted. The stopped row says how many accounts there were; the host's list gives
    the counts."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    ann = _person(w, "ann")
    first, _token = _made(capsys)
    second, _token = _made(capsys)
    elsewhere = _by_hand(w, uuid.uuid4().hex)
    (elsewhere_name,) = [r["username"] for r in _rows(w, "users", id=elsewhere)]
    _serve_the_administration(w)
    # Counted: a change to a person, a change to the other temporary administrator, a settings change.
    _wrote(w, first, "user_updated", about=ann)
    _wrote(w, second, "password_reset_link_minted", about=_id(w, first))
    _wrote(w, first, "settings_updated")
    # Not counted.
    _wrote(w, second, "password_reset_completed", about=_id(w, second))             # its own account
    _wrote(w, second, "user_updated", about=ann, status="failure")                  # refused
    _wrote(w, first, "login_success", about=_id(w, first))                          # a sign-in
    _wrote(w, first, "account_invitation_created", about=uuid.uuid4(), kind="account_invitation")
    _wrote(w, "root", "user_updated", about=ann)                                    # a standing administrator's
    _wrote(w, "root", "settings_updated")
    _wrote(w, elsewhere_name, "settings_updated")                                   # another run's account
    _wrote(w, first, "settings_updated", at=datetime.utcnow() - timedelta(days=1))  # before it was made
    _close(w)
    (setting,) = _rows(w, "system_settings", key=admin_run.RUN_KEY)
    record = setting["value"]
    assert record["closed_at"] and record["reason"] == "stopped"
    assert record["opening_accounts"] == 2
    assert record["changes_to_others"] == {"accounts_changed": 2, "administration_changed": 1}
    (stopped,) = _rows(w, "audit_logs", action=admin_run.STOPPED)
    assert stopped["details"] == {"run_id": w.run, "reason": "stopped", "terminated_count": 0,
                                  "opening_accounts": 2, "by": "host operator"}
    answer, code, _err = _host(capsys, "admin-account", "list")
    assert code == 0 and answer["last_run"] == {"accounts_changed": 2, "administration_changed": 1}, answer


def test_a_run_with_no_account_closes_as_before(linked):
    """A run nobody was made for: no account and nothing changed, and its row says so."""
    w = linked
    _serve_the_administration(w)
    _close(w, admin_run.TIME_UP)
    record = _rows(w, "system_settings", key=admin_run.RUN_KEY)[0]["value"]
    assert (record["opening_accounts"], record["changes_to_others"]) == (
        0, {"accounts_changed": 0, "administration_changed": 0})
    (ended,) = _rows(w, "audit_logs", action=admin_run.ENDED)
    assert ended["details"] == {"run_id": w.run, "reason": "time_up", "terminated_count": 0, "opening_accounts": 0}
