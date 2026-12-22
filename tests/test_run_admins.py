"""Temporary administrators of the administration on demand, made from the host (python -m app.core.host_operator
admin-account; app/core/run_admins.py), offline on a real database: tests/test_host_accounts.py's world, a throwaway
SQLite database holding every table, with the run's record written as the administration's process writes it
(app/core/admin_run.py).

Each test runs the whole command, as the tooling does, and reads the answer from the last line of standard output.
test_run_admins_live.py runs it on PostgreSQL beside the paths it meets, and test_admin_on_demand_docker.py in a
running stack, on a small server's limits too."""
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


def test_a_switched_off_temporary_administrator_is_not_taken_off_the_places(running, capsys, monkeypatch):
    """A temporary administrator switched off, as its run's close leaves it until it is removed, holds no place, as no
    account switched off does: it is not taken off the places the people hold, and a full deployment stays full."""
    w = running
    monkeypatch.setattr(settings, "plan_max_users", 1)
    _person(w, "root", role=m.RoleEnum.ADMIN)
    _by_hand(w, _record(w, closed=True), active=False)
    answer, code, _err = _invite(capsys, email="one@example.com")
    assert code == 2 and answer["full"] is True, answer
    assert answer["error"] == host_accounts.FULL.format(cap=1, accounts=1, pending=0)
    with w.factory() as db:
        assert host_accounts.places_taken(db) == (1, 0)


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
    release adds the column: then it counts as the release before did. admin-account list, answered before the start
    too, then lists no account."""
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
    # admin-account list answers there too, before the vault's start is done for this release: it lists no account.
    from app.core import one_at_a_time
    with w.engine.begin() as c:
        c.execute(sa.text("DELETE FROM system_settings WHERE key = :k"), {"k": one_at_a_time.MARK_KEY})
    answer, code, _err = _host(capsys, "admin-account", "list")
    assert (code, answer) == (0, {"ok": True, "run_id": None, "left_over": 0, "last_run": None, "accounts": []})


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
    (["admin-account", "status"], "status goes with admin-surface or password-reset only. Nothing was done."),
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
    (["admin-account", "make", "--email", "ann@example.com"],
     "--email goes with invite or revoke-invite only. Nothing was done."),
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
    waiting = _by_hand(w, run, "run-admin-" + "a" * 20)            # its link not used yet, its code begun, not set up
    _nobody_knows(w, waiting)
    _link(w, waiting)
    _insert(w, "second_factor_enrollments", user_id=waiting, method="totp", secret_enc="x", status="unconfirmed",
            last_used_step=0, created_at=t0)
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


# --------------------------------------------------------------------------- make

def _make(capsys, *extra):
    return _host(capsys, "admin-account", "make", *extra)


def _refused_and_nothing_made(w, capsys, error, *extra):
    before = _made(w)
    answer, code, _err = _make(capsys, *extra)
    assert (code, answer) == (2, {"ok": False, "error": error})
    assert _made(w) == before


def test_make_refuses_when_the_administration_is_not_running(running, capsys):
    from app.core import run_admins
    w = running
    _refused_and_nothing_made(w, capsys, run_admins.NOT_RUNNING)            # no run recorded at all
    _record(w, closed=True)
    _refused_and_nothing_made(w, capsys, run_admins.NOT_RUNNING)            # the last one closed
    assert run_admins.NOT_RUNNING == ("The administration on demand is not running. Start it (admin-surface start "
                                      "--minutes N), wait until it answers running, then ask again.")


def test_make_refuses_on_a_combined_deployment(running, capsys, monkeypatch):
    from app.core import run_admins
    w = running
    _record(w)
    monkeypatch.setattr(settings, "admin_surface", "combined")
    _refused_and_nothing_made(w, capsys, run_admins.NOT_ON_DEMAND)
    assert run_admins.NOT_ON_DEMAND == ("This deployment serves the administration at its web address "
                                        "(ADMIN_SURFACE=combined), so no temporary administrator is made.")


def test_make_refuses_with_under_two_minutes_left(running, capsys):
    from app.core import run_admins
    w = running
    _record(w, left=timedelta(seconds=run_admins.SHORTEST_RUN_LEFT_SECONDS - 10))
    _refused_and_nothing_made(w, capsys, run_admins.TOO_SHORT)
    assert run_admins.TOO_SHORT == ("The administration ends in under two minutes. Stop it and start it again for "
                                    "longer.")
    _record(w, left=timedelta(seconds=run_admins.SHORTEST_RUN_LEFT_SECONDS + 30))
    assert _make(capsys)[1] == 0


def test_make_refuses_a_run_that_stopped_beating(running, capsys):
    from app.core import run_admins
    w = running
    _record(w, beat_ago=timedelta(seconds=admin_run.STALE_SECONDS + 10))
    _refused_and_nothing_made(w, capsys, run_admins.STOPPED_BEATING)
    assert run_admins.STOPPED_BEATING == ("The administration stopped answering. Stop it (admin-surface stop) and "
                                          "start it again. Nothing was made.")
    _record(w, beat_ago=timedelta(seconds=admin_run.STALE_SECONDS - 30))
    assert _make(capsys)[1] == 0


def test_make_needs_no_place_where_none_is_left(running, capsys, monkeypatch):
    """The making takes no place: at a deployment that has none left, its people already more than its cap (frozen with
    PLAN_MAX_USERS=0, or a cap lowered below them), the account is still made, where support may need to get in."""
    w = running
    monkeypatch.setattr(settings, "plan_max_users", 0)
    _person(w, "root", role=m.RoleEnum.ADMIN)
    run = _record(w)
    answer, code, _err = _make(capsys)
    assert code == 0, answer
    assert [(r["username"], r["admin_run_id"]) for r in _rows(w, "users") if r["admin_run_id"]] == [
        (answer["username"], run)]


def test_make_refuses_without_a_reset_key(running, capsys, monkeypatch):
    from app.core import run_admins
    w = running
    _record(w)
    monkeypatch.setattr(api, "_reset_pepper", lambda: "short")
    _refused_and_nothing_made(w, capsys, run_admins.NO_RESET_KEY)
    assert run_admins.NO_RESET_KEY == ("The vault cannot make one-time links: its reset key is not set. Set it, "
                                       "restart the vault, then ask again. Nothing was made.")


def test_make_refuses_an_operator_that_is_not_an_id(running, capsys):
    """--operator is an id for the operator, 1 to 64 letters, digits, '.', '_', ':' or '-', never a name."""
    from app.core import run_admins
    w = running
    _record(w)
    for bad in ("", "Ada Lovelace", "x" * 65, "op/1", "ada@example.com", "é"):
        _refused_and_nothing_made(w, capsys, run_admins.BAD_OPERATOR, "--operator", bad)
    for good in ("a", "x" * 64, "op.1_a:b-C9"):
        answer, code, _err = _make(capsys, "--operator", good)
        assert code == 0, answer
    assert sorted(r["details"]["operator_ref"] for r in _rows(w, "audit_logs", action="run_administrator_created")
                  ) == sorted(["a", "x" * 64, "op.1_a:b-C9"])


def _marker_rows(w):
    with w.engine.connect() as c:
        if c.execute(sa.text("SELECT name FROM sqlite_master WHERE name = 'data_requirements'")).first() is None:
            return set()
        return {r[0] for r in c.execute(sa.text("SELECT key FROM data_requirements"))}


def test_make_binds_the_account_to_the_open_run(running, capsys, monkeypatch):
    """An administrator's account for the open run: of the drawn form, no address, no SFTP, a password nobody knows,
    made an administrator by the server's operator (its grant row), its link ending 15 minutes on or with the run,
    and the rollback marker row that keeps an earlier release from starting on it. It takes no place: the deployment
    is full."""
    from app.core import password_origin, rollback_markers, run_admins
    w = running
    monkeypatch.setattr(settings, "plan_max_users", 1)
    _person(w, "root", role=m.RoleEnum.ADMIN)
    run = _record(w)
    until = _rows(w, "system_settings", key=admin_run.RUN_KEY)[0]["value"]["until"]
    assert rollback_markers.RUN_ADMINISTRATORS not in _marker_rows(w)
    before = datetime.utcnow().replace(microsecond=0)
    answer, code, _err = _make(capsys, "--operator", "op-7")
    after = datetime.utcnow()
    assert code == 0, answer
    assert (answer["ok"], answer["run_id"], answer["run_until"], answer["told"]) == (True, run, until, 1)
    (row,) = _rows(w, "users", username=answer["username"])
    assert run_admins.looks_like_one(row["username"]) and row["admin_run_id"] == run
    assert (row["role"], row["email"], row["is_active"], row["sftp_enabled"], row["created_by"]) == (
        m.RoleEnum.ADMIN, None, True, False, None)
    assert row["sftp_off_by_admin"] is True, "not its own to turn on"
    with w.factory() as db:
        assert password_origin.nobody_knows(db.get(m.User, row["id"]))
    (grant,) = _rows(w, "admin_grants", user_id=row["id"])
    assert (grant["granted_by_id"], grant["granted_by_name"], grant["lineage"]) == (None, HOST, [])
    assert rollback_markers.RUN_ADMINISTRATORS in _marker_rows(w)
    (link,) = _rows(w, "password_reset_tokens", user_id=row["id"])
    assert (link["created_by"], link["made_by_other"], link["consumed_at"]) == (None, False, None)
    assert before + timedelta(minutes=run_admins.LINK_MINUTES) <= link["expires_at"] <= after + timedelta(minutes=15)
    assert answer["token_expires_at"] == link["expires_at"].strftime("%Y-%m-%dT%H:%M:%SZ")
    (audit,) = _rows(w, "audit_logs", action="run_administrator_created")
    assert (audit["username"], audit["user_id"], audit["status"], audit["resource_type"], audit["resource_id"]) == (
        HOST, None, "success", "user", str(row["id"]))
    assert audit["details"] == {"run_id": run, "target_username": row["username"], "ends_at": until,
                                "operator_ref": "op-7", "by": "host operator"}
    # A run that ends sooner than the link would: the link ends with it. Without --operator, the row has none.
    _record(w, run=run, left=timedelta(minutes=5))
    until = _rows(w, "system_settings", key=admin_run.RUN_KEY)[0]["value"]["until"]
    answer, code, _err = _make(capsys)
    assert code == 0 and answer["token_expires_at"] == until == answer["run_until"]
    (row,) = _rows(w, "users", username=answer["username"])
    assert _rows(w, "password_reset_tokens", user_id=row["id"])[0]["expires_at"].strftime(
        "%Y-%m-%dT%H:%M:%SZ") == until
    assert "operator_ref" not in _rows(w, "audit_logs", resource_id=str(row["id"]))[0]["details"]


def test_the_answer_carries_the_link_once_and_nowhere_else(running, capsys, caplog):
    """The link's token is in the answer once, inside ``path``, on the last line of standard output: never on standard
    error, in an audit row, a log record, a notice or an email, and only its hash is stored."""
    import json
    import logging
    w = running
    _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    _record(w)
    caplog.set_level(logging.DEBUG)
    code = host_operator.run(["admin-account", "make", "--operator", "op-1"])
    out, err = capsys.readouterr()
    assert code == 0
    lines = [line for line in out.splitlines() if line.strip()]
    answer = json.loads(lines[-1])
    assert sorted(answer) == ["ok", "path", "run_id", "run_until", "token_expires_at", "told", "username"]
    assert answer["path"].startswith("/#reset=")
    token = answer["path"][len("/#reset="):]
    assert len(token) >= 40 and "/" not in token and "#" not in token
    assert out.count(token) == 1 and token in lines[-1]
    assert token not in err
    assert not [r for r in caplog.records if token in r.getMessage()]
    assert not [r for r in _rows(w, "audit_logs") if token in str(r)]
    (link,) = _rows(w, "password_reset_tokens")
    assert token not in str(link)
    assert w.notified and not [n for n in w.notified if token in str(n)]
    assert w.emails and not [e for e in w.emails if token in str(e)]


class _LockWaitRanOut(Exception):
    pgcode = "55P03"


def test_make_answers_busy_while_the_run_record_is_locked(running, capsys, monkeypatch):
    """The run's record is held (a close, a start, another make): when the lock wait runs out, nothing is made and the
    answer is busy, in the web app's words, to try again."""
    from sqlalchemy.exc import OperationalError
    w = running
    _record(w)

    def held(db):
        raise OperationalError("SELECT system_settings.key FROM system_settings FOR UPDATE", {},
                               _LockWaitRanOut("lock timeout"))
    monkeypatch.setattr(admin_run, "_held", held)
    before = _made(w)
    answer, code, err = _make(capsys)
    assert (code, answer) == (2, {"ok": False, "busy": True, "error": api.BUSY_TRY_AGAIN})
    assert "Traceback" not in err
    assert _made(w) == before and [r for r in _rows(w, "users") if r["admin_run_id"]] == []


def test_two_operators_get_two_accounts_in_one_run(running, capsys):
    w = running
    run = _record(w)
    first, code1, _err = _make(capsys, "--operator", "op-1")
    second, code2, _err = _make(capsys, "--operator", "op-2")
    assert (code1, code2) == (0, 0)
    assert first["username"] != second["username"] and first["path"] != second["path"]
    assert first["run_id"] == second["run_id"] == run
    made = {r["username"]: r for r in _rows(w, "users") if r["admin_run_id"]}
    assert sorted(made) == sorted([first["username"], second["username"]])
    assert {r["admin_run_id"] for r in made.values()} == {run}
    rows = sorted((r["details"]["operator_ref"], r["details"]["target_username"])
                  for r in _rows(w, "audit_logs", action="run_administrator_created"))
    assert rows == [("op-1", first["username"]), ("op-2", second["username"])]
    for name in made:
        assert len(_rows(w, "password_reset_tokens", user_id=made[name]["id"])) == 1


def test_make_draws_again_only_for_a_name_already_taken(running, capsys, monkeypatch):
    """A drawn name some account holds already is drawn again, before anything is written. Anything else that refuses
    the account once it is written ends the making: nothing is made, and no second account is tried in the same
    transaction."""
    from app.core import admin_grants, run_admins
    w = running
    _person(w, "root", role=m.RoleEnum.ADMIN)
    run = _record(w)
    (held,) = [r["username"] for r in _rows(w, "users", id=_by_hand(w, run))]
    fresh = _drawn()
    drawn = iter([held, fresh])
    monkeypatch.setattr(run_admins, "draw_name", lambda: next(drawn))
    answer, code, _err = _make(capsys)
    assert code == 0 and answer["username"] == fresh, answer
    # Every name drawn is taken: nothing is made.
    monkeypatch.setattr(run_admins, "draw_name", lambda: held)
    before = _made(w)
    answer, code, _err = _make(capsys)
    assert code == 1 and answer["ok"] is False, answer
    assert _made(w) == before
    # The account refused once it is written (here its grant row, the first time only): nothing is made, and a second
    # name is not drawn.
    real, refused = admin_grants.record, []

    def record(*args, **kwargs):
        if not refused:
            refused.append(True)
            raise ValueError("refused once")
        return real(*args, **kwargs)
    monkeypatch.setattr(admin_grants, "record", record)
    monkeypatch.setattr(run_admins, "draw_name", _drawn)
    answer, code, _err = _make(capsys)
    assert code == 1 and answer["ok"] is False and refused, answer
    assert _made(w) == before


def test_administrators_are_told_once_per_account(running, capsys):
    """Every other active administrator is told of each account, once, in the app and by email; a suspended one and a
    person are not, and the account itself is not."""
    w = running
    root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    _person(w, "old", role=m.RoleEnum.ADMIN, active=False, email="old@example.com")
    _person(w, "ann", email="ann@example.com")
    _record(w)
    first, code, _err = _make(capsys)
    assert code == 0 and first["told"] == 1
    sentence = (f"The server's operator, on the host, made the temporary administrator {first['username']} for this "
                "run of the administration. It is switched off and deleted when the run ends.")
    assert [(n[0], n[1]) for n in w.notified] == [("administrator_added", root)]
    assert w.notified[0][3].startswith(sentence)
    assert [(e[0], e[1], e[2]["change"]) for e in w.emails] == [
        ("administrator_added", [("root@example.com", "root")], sentence)]
    # The second account: the first is an active administrator, and is told too, once.
    w.notified.clear()
    w.emails.clear()
    second, code, _err = _make(capsys)
    assert code == 0 and second["told"] == 2
    (first_id,) = [r["id"] for r in _rows(w, "users", username=first["username"])]
    assert sorted((n[0], n[1]) for n in w.notified) == sorted([("administrator_added", root),
                                                               ("administrator_added", first_id)])
    assert len(w.emails) == 1 and sorted(w.emails[0][1], key=str) == sorted([("root@example.com", "root"),
                                                                             (None, first["username"])], key=str)


def test_make_answers_before_its_emails(running, capsys, monkeypatch):
    """The account is made, then its notices' emails are waited for: the caller's alarm could end the process during
    that wait, so the answer is out before it starts, and nothing comes after it."""
    import json
    w = running
    _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    _record(w)
    at_the_wait = []
    monkeypatch.setattr(host_operator, "_wait_for_background_work",
                        lambda started_before: at_the_wait.append((capsys.readouterr().out, list(w.emails))))
    assert host_operator.run(["admin-account", "make"]) == 0
    ((out, emails),) = at_the_wait
    answer = json.loads(out.splitlines()[-1])
    assert answer["ok"] is True and answer["told"] == 1
    assert [e[0] for e in emails] == ["administrator_added"], "the emails were asked for before the wait"
    assert capsys.readouterr().out == ""
