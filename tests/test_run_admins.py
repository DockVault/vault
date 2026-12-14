"""Temporary administrators of the administration on demand, made from the host (python -m app.core.host_operator
admin-account; app/core/run_admins.py), offline on a real database: tests/test_host_accounts.py's world, a throwaway
SQLite database holding every table, with the run's record written as the administration's process writes it
(app/core/admin_run.py).

Each test runs the whole command, as the tooling does, and reads the answer from the last line of standard output.
test_run_admins_live.py runs it inside a running stack on PostgreSQL."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest
import sqlalchemy as sa

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _host, _insert, _invite, _named, _person, _rows, world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import admin_run, host_accounts, host_operator, last_admin, surfaces  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit

HOST = "operator@host"


@pytest.fixture
def running(world, monkeypatch):
    """The world of an on-demand deployment, with the in-app notices and the emails recorded instead of sent."""
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    monkeypatch.setattr(surfaces, "_declared", None)
    w = world
    w.notified, w.emails = [], []

    def notify(user_ids, ntype, title, body=None, target=None, dedup_prefix=None, once=False):
        ids = [str(u) for u in dict.fromkeys(user_ids) if u]
        w.notified.extend((ntype, uuid.UUID(u), title, body) for u in ids)
        return ids
    monkeypatch.setattr(api, "_notify_users", notify)
    monkeypatch.setattr(api, "_fire_action_email_bulk", lambda db, key, recipients, action_context=None: (
        w.emails.append((key, list(recipients), dict(action_context or {})))))
    return w


def _iso(when):
    return when.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _record(w, *, left=timedelta(minutes=30), beat_ago=timedelta(seconds=5), closed=False, run=None, **extra):
    """The run's record as the administration's process keeps it: open (or ``closed``), ending ``left`` from now,
    its last heartbeat ``beat_ago``. Returns the run's id."""
    run = run or uuid.uuid4().hex
    now = datetime.now(timezone.utc).replace(microsecond=0)
    value = {"run": run, "until": _iso(now + left), "port": 8081, "by": HOST, "boot": "b" * 32,
             "opened_at": _iso(now - beat_ago), "beat": _iso(now - beat_ago),
             "closed_at": _iso(now) if closed else None, "reason": "stopped" if closed else None, **extra}
    t = w.md.tables["system_settings"]
    with w.engine.begin() as c:
        c.execute(t.delete().where(t.c.key == admin_run.RUN_KEY))
        c.execute(t.insert().values(key=admin_run.RUN_KEY, value=value))
    return run


def _drawn():
    return "run-admin-" + uuid.uuid4().hex[:20]


def _by_hand(w, run, name=None, *, active=True):
    """A temporary administrator of ``run``, written by hand: an administrator's account carrying the run's id."""
    uid = _person(w, name or _drawn(), role=m.RoleEnum.ADMIN, active=active)
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == uid).values(admin_run_id=run))
    return uid


# --------------------------------------------------------------------------- a place, and the last able administrator

def test_a_temporary_administrator_takes_no_place(running, capsys, monkeypatch):
    """The host's invitation at a full deployment while its administration runs: the operator's account is not a person,
    so it holds no place, and the invitation goes ahead as it would before the run."""
    w = running
    monkeypatch.setattr(settings, "plan_max_users", 2)
    _person(w, "root", role=m.RoleEnum.ADMIN)
    _by_hand(w, _record(w))
    answer, code, _err = _invite(capsys, email="one@example.com")
    assert code == 0, answer
    with w.factory() as db:
        assert host_accounts.places_taken(db) == (1, 1)
    # The places a person and an invitation take still count: the next invitation is refused.
    answer, code, _err = _invite(capsys, email="two@example.com")
    assert code == 2 and answer["full"] is True
    assert answer["error"] == host_accounts.FULL.format(cap=2, accounts=1, pending=1)


@pytest.mark.parametrize("action", ["suspend", "delete-person"])
def test_a_temporary_administrator_is_never_the_last_able_one(running, capsys, action):
    """The host's suspension or deletion of the only standing administrator while a run's account is active is
    refused, as it is outside a run: the run's account ends with the run, and nobody would be left."""
    w = running
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    temporary = _by_hand(w, _record(w))
    extra = ["--with-data"] if action == "delete-person" else []
    answer, code, _err = _host(capsys, action, *_named("root", *extra))
    assert code == 2 and "This would leave no active administrator" in answer["error"], answer
    assert _rows(w, "users", id=root)[0]["is_active"] is True
    with w.factory() as db:
        assert last_admin.can_administer(db.get(m.User, root)) is True
        assert last_admin.can_administer(db.get(m.User, temporary)) is False
    # The control: with a second standing administrator, the same change goes ahead.
    _person(w, "second", role=m.RoleEnum.ADMIN)
    answer, code, _err = _host(capsys, action, *_named("root", *extra))
    assert code == 0, answer


# --------------------------------------------------------------------------- status

def test_status_counts_temporary_administrators_apart(running, capsys, monkeypatch):
    """status's people are the deployment's people: the accounts of the open run and those left over from earlier
    runs are counted apart. status is answered before the app, and may be asked before the first start of this
    release adds the column: then it counts as the release before did."""
    from app.core import rollback_markers
    monkeypatch.setattr(rollback_markers, "_COLUMNS_FOUND", {})
    w = running
    _person(w, "root", role=m.RoleEnum.ADMIN)
    _person(w, "ann")
    _person(w, "off", active=False)
    run = _record(w)
    _by_hand(w, run)
    _by_hand(w, run)
    _by_hand(w, uuid.uuid4().hex)                        # left over from an earlier run, still active
    _by_hand(w, uuid.uuid4().hex, active=False)          # left over, switched off

    def counted():
        answer, code, _err = _host(capsys, "status")
        assert code == 0, answer
        return answer["people"], answer["temporary_administrators"]
    assert counted() == ({"total": 3, "active": 2, "suspended": 1, "invited_pending": 0},
                         {"current": 2, "left_over": 2})
    with w.factory() as db:
        assert host_accounts.status_counts(db)["temporary_administrators"] == {"current": 2, "left_over": 2}
    # The run closed: its accounts are left over until they are removed.
    _record(w, run=run, closed=True)
    assert counted()[1] == {"current": 0, "left_over": 4}
    # A database without the column: every account is a person, as before, and none is counted apart. (The column is
    # dropped here by hand: a database never loses it, so what was found is forgotten for this test.)
    with w.engine.begin() as c:
        c.execute(sa.text("DROP INDEX IF EXISTS ix_users_admin_run_id"))
        c.execute(sa.text("ALTER TABLE users DROP COLUMN admin_run_id"))
    rollback_markers._COLUMNS_FOUND.clear()
    assert counted() == ({"total": 7, "active": 5, "suspended": 2, "invited_pending": 0},
                         {"current": 0, "left_over": 0})


# --------------------------------------------------------------------------- the one-time link's row

def test_a_reset_token_is_added_in_the_callers_transaction(running, monkeypatch):
    """The row of a one-time link, added in the caller's transaction with the end the caller gives, the earlier link
    not yet used deleted with it: nothing is committed, so a rollback leaves the earlier one. Only its hash is kept;
    without the reset key nothing is added."""
    from app.core.password_reset import hash_reset_token
    w = running
    uid = _person(w, "ann")
    ends = datetime.utcnow().replace(microsecond=0) + timedelta(minutes=7)
    with w.factory() as db:
        assert api._mint_reset_link(db, db.get(m.User, uid), "https://vault.example", created_by_id=None)
    (earlier,) = _rows(w, "password_reset_tokens", user_id=uid)
    with w.factory() as db:
        assert api._add_reset_token(db, db.get(m.User, uid), created_by_id=None, expires_at=ends,
                                    made_by_other=False)
        db.rollback()
    assert _rows(w, "password_reset_tokens", user_id=uid) == [earlier]
    with w.factory() as db:
        token = api._add_reset_token(db, db.get(m.User, uid), created_by_id=None, expires_at=ends,
                                     made_by_other=False)
        db.commit()
    (row,) = _rows(w, "password_reset_tokens", user_id=uid)
    assert row["id"] != earlier["id"] and token not in str(row)
    assert row["token_hash"] == hash_reset_token(token, api._reset_pepper()) and token.startswith(row["token_prefix"])
    assert (row["expires_at"], row["created_by"], row["made_by_other"], row["consumed_at"]) == (ends, None, False, None)
    monkeypatch.setattr(api, "_reset_pepper", lambda: "short")
    with w.factory() as db:
        assert api._add_reset_token(db, db.get(m.User, uid), created_by_id=None, expires_at=ends,
                                    made_by_other=False) is None
        db.commit()
    assert _rows(w, "password_reset_tokens", user_id=uid) == [row]


# --------------------------------------------------------------------------- the host action's arguments

def _made(w):
    """The temporary administrators, their links and their rows: what a refusal must leave as it was."""
    return ([r for r in _rows(w, "users") if r["admin_run_id"]], _rows(w, "password_reset_tokens"),
            _rows(w, "audit_logs", action="run_administrator_created"))


NAME = "run-admin-0123456789abcdef0123"
# Each word and option goes with its action, and admin-account's options with its own word: refused otherwise,
# before anything is read or written.
PAIRS = [
    (["admin-account"], "Name what to do: admin-account make, remove or list. Nothing was done."),
    (["admin-account", "start"], "start goes with admin-surface only. Nothing was done."),
    (["admin-account", "status"], "status goes with admin-surface only. Nothing was done."),
    (["admin-surface", "make"], "make goes with admin-account only. Nothing was done."),
    (["lookup", "list", "--username", "ann"], "list goes with admin-account only. Nothing was done."),
    (["invite", "--operator", "op-1"], "--operator goes with admin-account only. Nothing was done."),
    (["suspend", "--link-taken", "--username", "ann", "--confirm-username", "ann"],
     "--link-taken goes with admin-account only. Nothing was done."),
    (["admin-account", "list", "--operator", "op-1"], "--operator goes with admin-account make only. Nothing was done."),
    (["admin-account", "remove", "--operator", "op-1"],
     "--operator goes with admin-account make only. Nothing was done."),
    (["admin-account", "make", "--username", NAME],
     "--username goes with admin-account remove only. Nothing was done."),
    (["admin-account", "list", "--confirm-username", NAME],
     "--confirm-username goes with admin-account remove only. Nothing was done."),
    (["admin-account", "make", "--link-taken"], "--link-taken goes with admin-account remove only. Nothing was done."),
    (["admin-account", "remove", "--link-taken"], "--link-taken goes with --username only. Nothing was done."),
    (["admin-account", "make", "--minutes", "5"], "--minutes goes with admin-surface start only. Nothing was done."),
    (["admin-account", "make", "--email", "ann@example.com"], "--email goes with invite only. Nothing was done."),
]


def test_the_host_action_arguments_pair(running, capsys):
    w = running
    run = _record(w)
    _by_hand(w, run, NAME)
    before = _made(w)
    for argv, error in PAIRS:
        answer, code, _err = _host(capsys, *argv)
        assert (code, answer) == (2, {"ok": False, "error": error}), argv
    # remove names an account only with its name typed again, as every host action that changes one account.
    for typed in ([], ["--confirm-username", NAME.upper()], ["--confirm-username", "run-admin-x"]):
        answer, code, _err = _host(capsys, "admin-account", "remove", "--username", NAME, *typed)
        assert code == 2 and answer["error"] == "The username typed again does not match. Nothing was changed.", typed
    assert _made(w) == before
    # The words each read.
    for argv in (["admin-account", "list"], ["admin-surface", "status"]):
        args, refused = host_operator._parse(argv)
        assert refused is None and args.what == argv[1]


# --------------------------------------------------------------------------- list

def _link(w, user_id, *, used=False):
    now = datetime.utcnow()
    _insert(w, "password_reset_tokens", user_id=user_id, token_prefix=uuid.uuid4().hex[:8],
            token_hash=uuid.uuid4().hex, expires_at=now + timedelta(minutes=10), created_at=now,
            consumed_at=now if used else None, made_by_other=False)


def _nobody_knows(w, user_id):
    from app.core import password_origin
    with w.factory() as db:
        password_origin.mark_nobody_knows(db.get(m.User, user_id))
        db.commit()


def _made_at(w, user_id, when):
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == user_id).values(created_at=when))


def test_list_names_each_temporary_administrator_and_its_state(running, capsys):
    """Each account of every run, oldest first: whether it is of the open run, active, whether its link was used
    (no link left to use and a password somebody chose) and whether it set up its code; how many are left over from
    earlier runs; and the counts the last closed run recorded. It only reads: it answers while the vault is still
    starting, when make and remove are refused."""
    from app.core import one_at_a_time
    w = running
    run, earlier = _record(w), uuid.uuid4().hex
    t0 = datetime(2026, 12, 20, 10, 0, 5)
    waiting = _by_hand(w, run, "run-admin-" + "a" * 20)            # its link not used yet
    _nobody_knows(w, waiting)
    _link(w, waiting)
    used = _by_hand(w, run, "run-admin-" + "b" * 20)               # its link used, a password chosen, a code set up
    _link(w, used, used=True)
    _insert(w, "second_factor_enrollments", user_id=used, method="totp", secret_enc="x", status="active",
            last_used_step=0, created_at=t0)
    left = _by_hand(w, earlier, "run-admin-" + "c" * 20, active=False)   # an earlier run's, switched off
    _nobody_knows(w, left)
    _person(w, "ann")
    for uid, minutes in ((left, 0), (waiting, 1), (used, 2)):
        _made_at(w, uid, t0 + timedelta(minutes=minutes))
    answer, code, _err = _host(capsys, "admin-account", "list")
    assert code == 0, answer
    assert answer == {"ok": True, "run_id": run, "left_over": 1, "last_run": None, "accounts": [
        {"username": "run-admin-" + "c" * 20, "run_id": earlier, "current": False, "active": False,
         "link_used": False, "set_up": False, "made_at": "2026-12-20T10:00:05Z"},
        {"username": "run-admin-" + "a" * 20, "run_id": run, "current": True, "active": True,
         "link_used": False, "set_up": False, "made_at": "2026-12-20T10:01:05Z"},
        {"username": "run-admin-" + "b" * 20, "run_id": run, "current": True, "active": True,
         "link_used": True, "set_up": True, "made_at": "2026-12-20T10:02:05Z"}]}
    # The run closed, with the counts its close recorded: every account is left over.
    _record(w, run=run, closed=True, changes_to_others={"accounts_changed": 2, "administration_changed": 0})
    answer, code, _err = _host(capsys, "admin-account", "list")
    assert code == 0 and answer["run_id"] is None and answer["left_over"] == 3
    assert answer["last_run"] == {"accounts_changed": 2, "administration_changed": 0}
    assert [a["current"] for a in answer["accounts"]] == [False, False, False]
    # Before the vault's start is done: list answers, make and remove are refused and write nothing.
    with w.engine.begin() as c:
        c.execute(sa.text("DELETE FROM system_settings WHERE key = :k"), {"k": one_at_a_time.MARK_KEY})
    before = _made(w)
    assert _host(capsys, "admin-account", "list")[1] == 0
    for argv in (["make"], ["remove"], ["remove", "--username", NAME, "--confirm-username", NAME]):
        answer, code, _err = _host(capsys, "admin-account", *argv)
        assert (code, answer) == (2, {"ok": False, "starting": True, "error": host_operator.STILL_STARTING}), argv
    assert _made(w) == before
