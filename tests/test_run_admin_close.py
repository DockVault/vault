"""The close of a run of the administration on demand, for its temporary administrators (app/core/admin_run.py
_close; app/core/run_admins.py), offline on a real database: tests/test_run_admins.py's world, a throwaway SQLite
database holding every table, the accounts made by the host command itself (admin-account make).

The record's close does no account's work: it ends the administration's sessions, counts the run's accounts and
what they changed, and writes the record and its row. Each account of a run that is no longer open is then switched
off in a transaction of its own, after that commit."""
import ast
import uuid
from datetime import datetime, timedelta

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _case, _host, _insert, _person, _rows, _vault, world  # noqa: E402,F401
from test_run_admin_doors import _held_for_the_code, _sign_in  # noqa: E402
from test_run_admin_link import (CHOSEN, UNKNOWN, _made, _serve_the_administration, _signs_in_with,  # noqa: E402,F401
                                 _use, linked)
from test_run_admins import _by_hand, _marker_rows, _record, running  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import admin_run, run_admins  # noqa: E402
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
    before they were made are not counted. An account switched off before the close is counted with the others, and
    their rows by their names, which outlive the accounts. The stopped row says how many accounts there were; the
    host's list gives the counts."""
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
    # Counted all the same: an account of the run switched off before the close, and rows whose link to their account
    # is gone, as the account's deletion leaves them (by their names).
    users, audit = w.md.tables["users"], w.md.tables["audit_logs"]
    with w.engine.begin() as c:
        c.execute(users.update().where(users.c.username == second).values(is_active=False))
        c.execute(audit.update().where(audit.c.username.in_([first, second])).values(user_id=None))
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
    # Deleted by the sweeper, they are counted all the same, by their names: each removed row counts what its account
    # changed, and the run's counts are what the close recorded.
    _sweep(w)
    assert _rows(w, "users", username=first) == [] and _rows(w, "users", username=second) == []
    removed = {r["details"]["target_username"]: r["details"] for r in _removed_rows(w)}
    assert [(removed[name]["accounts_changed"], removed[name]["administration_changed"]) for name in (first, second)] \
        == [(1, 1), (1, 0)], removed
    with w.factory() as db:
        assert run_admins.changes_to_others(db, w.run) == {"accounts_changed": 2, "administration_changed": 1}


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


def test_the_administration_count_is_of_changes(linked, capsys):
    """What a run's accounts changed in the administration counts the changes of the Security kind too (a detection
    marked expected, an alert resolved, a decoy rotated) and of the Compliance kind (who may see what: an auditor's
    right granted, revoked or suspended, a case approved or extended, a legal hold released), and none of what changes
    nothing for anyone else: an export, a test, a send, a look under compliance access, or a refusal, even one recorded
    as done."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    first, _token_ = _made(capsys)
    _serve_the_administration(w)
    for action in ("settings_updated", "tripwire_expected_added", "tripwire_expected_removed",
                   "security_alert_resolved", "tripwire_decoy_rotated", "auditor_granted", "auditor_revoked",
                   "auditor_suspended", "hold_released", "case_approved", "case_extended"):
        _wrote(w, first, action)
    for action in ("audit_exported", "client_task_exported", "sso_provider_tested", "test_email_sent",
                   "call_media_server_tested", "email_action_test_sent", "email_profile_test_sent", "email_template_sent", "access_denied",
                   "tripwire_mode_refused", "client_task_progress_mismatch", "case_file_viewed",
                   "case_export_completed", "audit_name_revealed", "case_access_refused", "hold_blocked_delete"):
        _wrote(w, first, action)
    _close(w)
    record = _rows(w, "system_settings", key=admin_run.RUN_KEY)[0]["value"]
    assert record["changes_to_others"] == {"accounts_changed": 0, "administration_changed": 11}


# Every action of the kinds the close counts (the Administration, the Security and the Compliance kinds) that it
# counts as a change to the administration. The server's own rows and the host's are here too: they change something,
# and no account of a run writes one.
COUNTED = {
    "administration": (
        "address_keeping_changed", "admin_surface_ended", "admin_surface_started", "admin_surface_stopped", "audit_archive_restored",
        "audit_chain_key_changed", "audit_chain_restored", "audit_integrity_acknowledged", "audit_privacy_changed",
        "audit_removal_acknowledged", "audit_seals_accepted", "audit_seals_discarded", "audit_values_removal_cancelled",
        "audit_values_removal_requested", "audit_values_removed", "brand_asset_reset", "brand_asset_uploaded",
        "call_media_server_changed", "client_task_cancelled", "client_task_deadline_set", "client_task_mode_changed",
        "client_task_started", "deployment_profile_changed", "email_action_updated", "email_profile_created", "email_profile_deleted",
        "email_profile_updated", "email_resource_deleted", "email_resource_uploaded", "email_template_created",
        "email_template_deleted", "email_template_updated", "get_started_updated", "log_settings_updated",
        "log_token_disabled", "log_token_generated", "note_link_tag_created", "note_link_tag_deactivated",
        "note_link_tag_updated", "person_erase_cancelled", "person_erase_requested", "person_erased",
        "receiver_tag_created", "receiver_tag_deactivated", "receiver_tag_updated", "retention_pruned",
        "room_handed_over", "room_taken_over", "run_administrator_created", "run_administrator_removed", "run_administrator_switch_off_failed",
        "setting_change_applied",
        "setting_change_cancelled", "setting_change_requested", "setting_change_scheduled", "setting_changed",
        "settings_updated", "share_tag_created", "share_tag_deactivated", "share_tag_updated",
        "sso_group_mapping_added", "sso_group_mapping_changed", "sso_group_mapping_removed", "sso_provider_created",
        "sso_provider_deleted", "sso_provider_updated", "update_settings_updated"),
    "security": ("run_administrator_link_taken", "security_alert_resolved", "tripwire_decoy_rotated",
                 "tripwire_expected_added", "tripwire_expected_removed"),
    "compliance": (
        "auditor_grant_expired", "auditor_grant_lapsed", "auditor_grant_proposed", "auditor_grant_rejected",
        "auditor_granted", "auditor_reconfirmed", "auditor_revoked", "auditor_suspended", "case_access_ended",
        "case_approved", "case_closed", "case_expired_unapproved", "case_extended", "case_objection_recorded",
        "case_rejected", "case_requested", "case_resumed", "case_scope_narrowed", "case_suspended", "case_withdrawn",
        "held_calendar_purged", "held_chat_purged", "held_file_purged", "hold_confirmed", "hold_lapsed", "hold_placed",
        "hold_release_undone", "hold_released", "hold_reviewed"),
}
# The kinds the administration count leaves out on purpose: the Accounts kind has a count of its own
# (accounts_changed), and the rest are a person's own work, not the administration's. The Chat kind holds the rooms'
# actions too; an administrator's handing a room over (or, before it, taking one over) is of the Administration kind,
# kept with its rows, and counted above. A temporary administrator, whose changes this counts, is refused every one of
# them (run_admins.NO_CHAT, NO_ROOMS).
NOT_COUNTED_KINDS = ("accounts", "calendar", "chat", "devices", "files", "notes", "public_links", "shares",
                     "sign_in", "temp_credentials", "upload_links", "vaults", "zero_knowledge")


def test_every_action_of_the_counted_kinds_is_counted_or_named_as_no_change():
    """Each action of the kinds the administration count reads (the Administration, the Security and the Compliance
    kinds) is either counted as a change to the administration (COUNTED here) or named in run_admins.CHANGES_NOTHING,
    never both: an action added to one of them fails here until it is put in one of the two. A kind added to the
    catalogue fails here too, until it is counted or named as left out. The count reads every stored spelling of the
    counted ones."""
    from app.core import audit_catalog
    kinds = run_admins.CHANGE_KINDS
    assert sorted(kinds) == sorted(COUNTED)
    assert not set(kinds) & set(NOT_COUNTED_KINDS)
    assert sorted({a.category for a in audit_catalog.ACTIONS}) == sorted(set(kinds) | set(NOT_COUNTED_KINDS))
    entries = [a for a in audit_catalog.ACTIONS if a.category in kinds]
    named = set(run_admins.CHANGES_NOTHING)
    assert named <= {a.name for a in entries}, sorted(named - {a.name for a in entries})
    for kind in kinds:
        assert sorted(a.name for a in entries if a.category == kind and a.name not in named) == sorted(COUNTED[kind])
    counted = {a.name for a in entries if a.name not in named}
    assert sorted(run_admins.administration_changes()) == sorted(
        n for a in entries if a.name in counted for n in (a.name,) + a.aliases)


# --------------------------------------------------------------------------- each account, after the close

def _switch_off_left(w):
    """What a closer runs after its commit: each account of a run that is no longer open switched off."""
    with w.factory() as db:
        return run_admins.switch_off_left(db, api)


def _session(w, user_id, surface):
    from app.core.session_hash_utils import hash_session_token
    return _insert(w, "active_sessions", session_token=hash_session_token(uuid.uuid4().hex), user_id=user_id,
                   ip_address="203.0.113.9", is_active=True, revoked=False, surface=surface)


def _live(w, user_id):
    """The sessions of ``user_id``: (surface, ended, revoked) of each."""
    return sorted((r["surface"], not r["is_active"], r["revoked"])
                  for r in _rows(w, "active_sessions", user_id=user_id))


def test_no_sessions_are_left_over(linked, capsys):
    """Once its run is closed, a temporary administrator holds nothing that goes on: the close ends the
    administration's sessions, and the switch-off after it every other session of the account, durably and with the
    signal that ends a live connection, the sign-ins held for a further step, an authenticator it began to set up,
    and every link not used yet, so a link that reaches a process still serving the run finds nothing to use. A
    person's sessions are left as they are."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    person = _person(w, "ann")
    first, token = _made(capsys)
    second, waiting = _made(capsys)
    _serve_the_administration(w)
    assert _use(w, token) == (200, {"ok": True})
    _held_for_the_code(_sign_in(w, first))
    a, b = _id(w, first), _id(w, second)
    at_the_administration, elsewhere = _session(w, a, "admin"), _session(w, a, "user")
    persons = _session(w, person, "user")
    _insert(w, "second_factor_enrollments", user_id=a, method="totp", secret_enc="x", status="unconfirmed",
            last_used_step=0, created_at=datetime.utcnow())
    _insert(w, "second_factor_recovery_codes", user_id=a, code_prefix="abcd", code_hash="x",
            created_at=datetime.utcnow())
    assert len(_rows(w, "password_reset_tokens", user_id=b, consumed_at=None)) == 1
    _close(w)
    # The close worked on no account: the administration's session ended, nothing else.
    assert _live(w, a) == [("admin", True, True), ("user", False, False)]
    assert [r["is_active"] for r in _rows(w, "users") if r["admin_run_id"]] == [True, True]
    ended_before = _rows(w, "users", id=a)[0]["sessions_ended"]
    assert _switch_off_left(w) == {"switched_off": 2, "switched_off_unsettled": 0, "still_active": 0}
    for uid in (a, b):
        (row,) = _rows(w, "users", id=uid)
        assert row["is_active"] is False and row["admin_run_id"] == w.run
    assert _live(w, a) == [("admin", True, True), ("user", True, True)]
    assert _rows(w, "users", id=a)[0]["sessions_ended"] == ended_before + 1
    assert [r["consumed_at"] is not None for r in _rows(w, "pending_logins", user_id=a)] == [True]
    assert _rows(w, "second_factor_enrollments", user_id=a) == []
    assert _rows(w, "second_factor_recovery_codes", user_id=a) == []
    assert _rows(w, "password_reset_tokens", user_id=b) == []
    assert _rows(w, "password_reset_tokens", user_id=a)[0]["consumed_at"] is not None, "a used link stays as it was"
    closed = [message["session_id"] for message in w.closed]
    assert closed.count(str(at_the_administration)) == 1 and closed.count(str(elsewhere)) == 1
    assert str(persons) not in closed and _live(w, person) == [("user", False, False)]
    # A process that still serves the run (it has not learned of the close yet) finds no link to use.
    assert admin_run.current().id == w.run and not admin_run._record_closed
    assert _use(w, waiting) == (404, UNKNOWN)
    assert _rows(w, "audit_logs", action="password_reset_link_refused") == []
    # Switched off once: a second pass finds nothing to do.
    assert _switch_off_left(w) == {"switched_off": 0, "switched_off_unsettled": 0, "still_active": 0}


def _an_administrators_invitation(w, by):
    return _insert(w, "account_invitations", username="newadmin", role="admin", token_prefix=uuid.uuid4().hex[:12],
                   token_hash=uuid.uuid4().hex, expires_at=datetime.utcnow() + timedelta(days=3),
                   created_at=datetime.utcnow(), created_by=by)


def _a_held_change(w, by, name, target):
    now = datetime.utcnow()
    return _insert(w, "credential_changes", target_user_id=target, kind="password", status="held",
                   requested_by_id=by, requested_by_name=name, requested_at=now, expires_at=now + timedelta(days=7),
                   summary="New password")


def test_the_close_runs_the_accounts_loss_of_standing(linked, capsys, monkeypatch):
    """The switch-off is a loss of standing, as any deactivation: an invitation it made that would make an
    administrator is revoked and a request it asked for is withdrawn, as the server's operator's. Its people are told
    after the switch-off's own commit, and the close itself tells nothing and changes none of it."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    person = _person(w, "ann", email="ann@example.com")
    name, token = _made(capsys)
    _serve_the_administration(w)
    assert _use(w, token) == (200, {"ok": True})
    uid = _id(w, name)
    invitation = _an_administrators_invitation(w, uid)
    change = _a_held_change(w, uid, name, person)
    told = []
    real = api._announce_lost_standing

    def announce(db, lost, request=None):
        # What was committed when the people are told, read through another connection.
        told.append({"active": _rows(w, "users", id=uid)[0]["is_active"],
                     "change": _rows(w, "credential_changes", id=change)[0]["status"]})
        return real(db, lost, request)
    monkeypatch.setattr(api, "_announce_lost_standing", announce)
    w.notified.clear()
    _close(w)
    assert told == [] and w.notified == []
    assert _rows(w, "account_invitations", id=invitation)[0]["revoked_at"] is None
    assert _rows(w, "credential_changes", id=change)[0]["status"] == "held"
    _switch_off_left(w)
    assert told == [{"active": False, "change": "withdrawn"}]
    assert _rows(w, "account_invitations", id=invitation)[0]["revoked_at"] is not None
    (revoked,) = _rows(w, "audit_logs", action="account_invitation_revoked")
    assert (revoked["username"], revoked["details"]["revoked_because"]) == (None, "deactivated")
    (withdrawn,) = _rows(w, "credential_changes", id=change)
    assert (withdrawn["status"], withdrawn["decided_by_name"]) == ("withdrawn", "operator@host")
    assert [t[:2] for t in w.told if t[0] == "ann"] == [("ann", "A requested change to your account was withdrawn")]


def _token(w, by, *, disabled=False):
    return _insert(w, "log_pull_tokens", name="pull-" + uuid.uuid4().hex[:6], token_prefix=uuid.uuid4().hex[:8],
                   token_hash=uuid.uuid4().hex, scope=["web"], disabled=disabled, created_at=datetime.utcnow(),
                   created_by=by)


def test_the_close_disables_its_log_tokens(linked, capsys):
    """A log-pull token a temporary administrator made (written by hand: none can be made by one) is disabled with
    its switch-off, recorded as the server's, one row each: deleting the account would leave it in force. One already
    disabled is left as it is, and another administrator's token stays in force."""
    w = linked
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    name, _token_ = _made(capsys)
    uid = _id(w, name)
    its, spent, roots = _token(w, uid), _token(w, uid, disabled=True), _token(w, root)
    _serve_the_administration(w)
    _close(w)
    assert _rows(w, "log_pull_tokens", id=its)[0]["disabled"] is False
    _switch_off_left(w)
    assert [_rows(w, "log_pull_tokens", id=t)[0]["disabled"] for t in (its, spent, roots)] == [True, True, False]
    (row,) = _rows(w, "audit_logs", action="log_token_disabled")
    (mine,) = _rows(w, "log_pull_tokens", id=its)
    assert (row["username"], row["user_id"], row["status"]) == (None, None, "success")
    assert row["details"] == {"name": mine["name"], "token_prefix": mine["token_prefix"]}


def test_a_second_opening_gets_a_fresh_account(linked, capsys):
    """The next run's opening closes a record left open; the accounts of that run are switched off after it, and the
    next run is given an account of its own, with a name of its own: none is carried over. The switch-off never takes
    an account of the open run, unless the host names it."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    first, _token_ = _made(capsys)
    _serve_the_administration(w)
    later = admin_run.Run(id=uuid.uuid4().hex, until=admin_run.current().until, boot="c" * 32, run_dir="/nowhere")
    with w.factory() as db:
        admin_run.open_run(db, later, port=8081)
    (ended,) = _rows(w, "audit_logs", action=admin_run.ENDED)
    assert ended["details"]["run_id"] == w.run and ended["details"]["opening_accounts"] == 1
    assert _switch_off_left(w)["switched_off"] == 1
    second, _token_ = _made(capsys)
    assert second != first
    rows = {r["username"]: r for r in _rows(w, "users") if r["admin_run_id"]}
    assert (rows[first]["admin_run_id"], rows[first]["is_active"]) == (w.run, False)
    assert (rows[second]["admin_run_id"], rows[second]["is_active"]) == (later.id, True)
    assert _switch_off_left(w)["switched_off"] == 0
    assert _rows(w, "users", username=second)[0]["is_active"] is True
    with w.factory() as db:
        assert run_admins.left_over_ids(db) == []
    # Named once it is switched off already, there is nothing left to do.
    before = (_rows(w, "users", username=first), len(_rows(w, "audit_logs")))
    with w.factory() as db:
        assert run_admins.switch_off(db, api, _id(w, first), current=True) is None
    assert (_rows(w, "users", username=first), len(_rows(w, "audit_logs"))) == before
    with w.factory() as db:
        assert run_admins.switch_off(db, api, _id(w, second)) is None
    assert _rows(w, "users", username=second)[0]["is_active"] is True
    with w.factory() as db:
        assert run_admins.switch_off(db, api, _id(w, second), current=True) == run_admins.SWITCHED_OFF
    assert _rows(w, "users", username=second)[0]["is_active"] is False


_KEPT = ("users", "active_sessions", "log_pull_tokens", "password_reset_tokens", "credential_changes",
         "account_invitations", "audit_logs")


def _as_it_is(w):
    """Every row the switch-off could change or add, and what the world was told."""
    return ({table: sorted(map(repr, _rows(w, table))) for table in _KEPT},
            list(w.closed), list(w.told), list(w.notified))


def test_the_switch_off_leaves_anyone_else_alone(linked, capsys):
    """The switch-off takes only an active temporary administrator: a person, a standing administrator and a temporary
    administrator switched off already are left as they are whatever the caller asks, named by the host or not, while
    a run is open and once it is closed. Nothing is changed and no row is written."""
    w = linked
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    ann = _person(w, "ann")
    earlier = _by_hand(w, uuid.uuid4().hex, active=False)
    for uid in (root, ann, earlier):
        _session(w, uid, "user")
    _token(w, root)
    _a_held_change(w, root, "root", ann)
    _an_administrators_invitation(w, root)
    _serve_the_administration(w)

    def none_of_them():
        before = _as_it_is(w)
        for uid in (ann, root, earlier):
            for current in (False, True):
                with w.factory() as db:
                    assert run_admins.switch_off(db, api, uid, current=current) is None, (uid, current)
        assert _as_it_is(w) == before
    none_of_them()
    _close(w)
    none_of_them()
    with w.factory() as db:
        assert run_admins.switch_off_left(db, api) == {"switched_off": 0, "switched_off_unsettled": 0,
                                                       "still_active": 0}
    assert [r["is_active"] for r in sorted(_rows(w, "users"), key=lambda r: r["username"])] == [True, True, False]


# --------------------------------------------------------------------------- a switch-off that fails

def _refused():
    from sqlalchemy.exc import OperationalError
    return OperationalError("SELECT 1", {}, Exception("canceling statement due to lock timeout"))


def _fails(monkeypatch, name, user_id, times):
    """``api.<name>`` refuses ``user_id``'s switch-off ``times`` times, as a database whose lock wait ran out."""
    real, left = getattr(api, name), [times]

    def refuse(db, user, *args, **kwargs):
        if left[0] and (getattr(user, "id", user)) == user_id:
            left[0] -= 1
            raise _refused()
        return real(db, user, *args, **kwargs)
    monkeypatch.setattr(api, name, refuse)
    return left


def _failed_rows(w):
    return [(r["username"], r["user_id"], r["status"], r["resource_id"], r["details"])
            for r in _rows(w, "audit_logs", action="run_administrator_switch_off_failed")]


def test_one_account_that_cannot_be_switched_off_keeps_no_run_open(linked, capsys, monkeypatch):
    """Two accounts in one run, the first's switch-off refused once by the database: the record is closed as its
    closer committed it, the second account is switched off, and the first gets the least that ends its way in, in a
    transaction of its own: switched off, every session ended, its sign-ins under way spent, its links not used yet
    deleted, its log-pull tokens disabled, and one warning row as the server's. Its standing is left unsettled (an
    invitation it made stays, a request it asked for stays held) and nobody is told of it: its deletion settles it.
    The next run opens and is given an account of its own, and the next sweep deletes both of the closed run's."""
    w = linked
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    person = _person(w, "ann")
    first, waiting = _made(capsys)
    second, its_link = _made(capsys)
    a, b = _id(w, first), _id(w, second)
    _serve_the_administration(w)
    _session(w, a, "user")
    assert _use(w, its_link) == (200, {"ok": True})
    _held_for_the_code(_sign_in(w, second))
    invitation, change, token = _an_administrators_invitation(w, a), _a_held_change(w, a, first, person), _token(w, a)
    left = _fails(monkeypatch, "_account_lost_standing", a, 1)
    _close(w)
    w.told.clear()
    assert _switch_off_left(w) == {"switched_off": 1, "switched_off_unsettled": 1, "still_active": 0}
    assert left == [0]
    (record,) = _rows(w, "system_settings", key=admin_run.RUN_KEY)
    assert record["value"]["closed_at"] and not admin_run.is_open(record["value"])
    assert [_rows(w, "users", id=uid)[0]["is_active"] for uid in (a, b)] == [False, False]
    assert _live(w, a) == [("user", True, True)]
    assert _rows(w, "password_reset_tokens", user_id=a) == []
    assert _rows(w, "log_pull_tokens", id=token)[0]["disabled"] is True
    assert len(_rows(w, "audit_logs", action="log_token_disabled")) == 1
    assert [r["consumed_at"] is not None for r in _rows(w, "pending_logins", user_id=b)] == [True]
    assert _failed_rows(w) == [(None, None, "failure", str(a),
                                {"run_id": w.run, "target_username": first, "outcome": "switched_off_unsettled"})]
    assert _rows(w, "account_invitations", id=invitation)[0]["revoked_at"] is None
    assert _rows(w, "credential_changes", id=change)[0]["status"] == "held"
    assert w.told == []
    # A link the first was given finds nothing, while a process still serves the closed run.
    assert _use(w, waiting) == (404, UNKNOWN)
    # Switched off, it is not tried again; the next run opens and is given an account of its own.
    assert _switch_off_left(w) == {"switched_off": 0, "switched_off_unsettled": 0, "still_active": 0}
    later = admin_run.Run(id=uuid.uuid4().hex, until=admin_run.current().until, boot="c" * 32, run_dir="/nowhere")
    with w.factory() as db:
        admin_run.open_run(db, later, port=8081)
    third, _token_ = _made(capsys)
    assert _rows(w, "users", username=third)[0]["admin_run_id"] == later.id and third not in (first, second)
    assert root and len(_failed_rows(w)) == 1
    # The next sweep deletes both; the first's standing is settled at its deletion, and its people are told then. The
    # open run's account is left alone.
    assert _sweep(w) == _swept(deleted=2)
    assert _rows(w, "users", id=a) == [] and _rows(w, "users", id=b) == []
    assert _rows(w, "account_invitations", id=invitation)[0]["revoked_at"] is not None
    assert _rows(w, "credential_changes", id=change)[0]["status"] == "withdrawn"
    assert [t[:2] for t in w.told if t[0] == "ann"] == [("ann", "A requested change to your account was withdrawn")]
    assert sorted((r["details"]["target_username"], r["details"]["outcome"]) for r in _removed_rows(w)) == sorted([
        (first, "deleted"), (second, "deleted")])
    assert _rows(w, "users", username=third)[0]["is_active"] is True


def test_when_the_minimum_fails_too_the_sweep_tries_again(linked, capsys, monkeypatch):
    """The database refuses the first account's switch-off and then the least of it as well: both are rolled back,
    and a row of its own says the account is still active. Nothing is left half done: its sessions and its link are
    as they were. The record is closed and the next run opens; the next sweep switches it off in full and deletes it,
    its session ended with the signal that closes a live connection. A row that cannot be written either is let go:
    the switch-off never raises."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    first, _token_ = _made(capsys)
    a = _id(w, first)
    _serve_the_administration(w)
    its_session = _session(w, a, "user")
    left = _fails(monkeypatch, "_sessions_turn", a, 2)
    _close(w)
    assert _switch_off_left(w) == {"switched_off": 0, "switched_off_unsettled": 0, "still_active": 1}
    assert left == [0]
    assert _rows(w, "users", id=a)[0]["is_active"] is True
    assert _live(w, a) == [("user", False, False)]
    assert len(_rows(w, "password_reset_tokens", user_id=a, consumed_at=None)) == 1
    assert _failed_rows(w) == [(None, None, "failure", str(a),
                                {"run_id": w.run, "target_username": first, "outcome": "still_active"})]
    (record,) = _rows(w, "system_settings", key=admin_run.RUN_KEY)
    assert not admin_run.is_open(record["value"])
    later = admin_run.Run(id=uuid.uuid4().hex, until=admin_run.current().until, boot="c" * 32, run_dir="/nowhere")
    with w.factory() as db:
        admin_run.open_run(db, later, port=8081)
        assert run_admins.left_over_ids(db) == [a]
    assert _sweep(w) == _swept(switched_off=1, deleted=1)
    assert _rows(w, "users", id=a) == [] and _live(w, a) == []
    assert [c["session_id"] for c in w.closed].count(str(its_session)) == 1
    assert _rows(w, "password_reset_tokens", user_id=a) == []
    assert len(_failed_rows(w)) == 1
    # A database that refuses everything, the row too: still nothing raised, and nothing written.
    second, _token_ = _made(capsys)
    later2 = admin_run.Run(id=uuid.uuid4().hex, until=admin_run.current().until, boot="d" * 32, run_dir="/nowhere")
    with w.factory() as db:
        admin_run.open_run(db, later2, port=8081)
    b = _id(w, second)
    _fails(monkeypatch, "_sessions_turn", b, 2)
    from app.services.audit_logger import AuditLogger

    def no_row(self, *args, **kwargs):
        raise _refused()
    monkeypatch.setattr(AuditLogger, "build_row", no_row)
    with w.factory() as db:
        assert run_admins.switch_off(db, api, b) == run_admins.STILL_ACTIVE
    assert _rows(w, "users", id=b)[0]["is_active"] is True and len(_failed_rows(w)) == 1


def _switched_off_meanwhile(monkeypatch, w, user_id, *, refused):
    """``api._sessions_turn`` for ``user_id``'s switch-off: its first turn is refused by the database; at its second,
    another closer switches the account off in full, in a session of its own, and commits; then that turn is refused
    too (``refused`` 2) or taken (``refused`` 1)."""
    real, calls, other = api._sessions_turn, [0], [False]

    def turn(db, uid):
        if uid != user_id or other[0]:
            return real(db, uid)
        calls[0] += 1
        if calls[0] == 2:
            other[0] = True
            try:
                with w.factory() as elsewhere:
                    assert run_admins.switch_off(elsewhere, api, user_id) == run_admins.SWITCHED_OFF
            finally:
                other[0] = False
        if calls[0] <= refused:
            raise _refused()
        return real(db, uid)
    monkeypatch.setattr(api, "_sessions_turn", turn)
    return calls


@pytest.mark.parametrize("refused", [1, 2], ids=["before_the_least", "before_the_row"])
def test_an_account_another_closer_switched_off_meanwhile_is_left_to_it(linked, capsys, monkeypatch, refused):
    """The database refuses an account's switch-off in full, and another closer switches the account off before the
    least of it runs (or, when the least is refused too, before the row that would say it is still active): the
    account is read again and left as that closer left it. Nothing is switched off twice, no warning row is written
    and the pass counts nothing."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    first, _token_ = _made(capsys)
    a = _id(w, first)
    _serve_the_administration(w)
    _session(w, a, "user")
    _token(w, a)
    _close(w)
    ended_before = _rows(w, "users", id=a)[0]["sessions_ended"]
    calls = _switched_off_meanwhile(monkeypatch, w, a, refused=refused)
    assert _switch_off_left(w) == {"switched_off": 0, "switched_off_unsettled": 0, "still_active": 0}
    assert calls == [2]
    (row,) = _rows(w, "users", id=a)
    assert row["is_active"] is False and row["sessions_ended"] == ended_before + 1
    assert _live(w, a) == [("user", True, True)]
    assert len(_rows(w, "audit_logs", action="log_token_disabled")) == 1
    assert _failed_rows(w) == []


def test_a_refused_switch_off_says_nothing_of_anyone_else(linked, capsys, monkeypatch):
    """The database refuses every turn at the sessions of a person, a standing administrator and a temporary
    administrator switched off already: a switch-off asked of any of them, named by the host or not, while a run is
    open and once it is closed, writes no row saying a temporary administrator is still active, and changes
    nothing."""
    w = linked
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    ann = _person(w, "ann")
    earlier = _by_hand(w, uuid.uuid4().hex, active=False)
    _serve_the_administration(w)
    real, turns = api._sessions_turn, []

    def refuse(db, user_id):
        if user_id not in (ann, root, earlier):
            return real(db, user_id)
        turns.append(user_id)
        raise _refused()
    monkeypatch.setattr(api, "_sessions_turn", refuse)

    def none_of_them():
        before = _as_it_is(w)
        for uid in (ann, root, earlier):
            for current in (False, True):
                with w.factory() as db:
                    assert run_admins.switch_off(db, api, uid, current=current) is None, (uid, current)
        assert _as_it_is(w) == before
    none_of_them()
    _close(w)
    none_of_them()
    assert len(turns) == 2 * 2 * 2 * 3, "the switch-off in full and its least, refused each time"
    assert _failed_rows(w) == []


def test_an_account_of_the_open_run_named_by_the_host_is_still_switched_off_when_refused(linked, capsys, monkeypatch):
    """Named by the host, an account of the open run whose switch-off in full the database refuses gets the least that
    ends its way in; one whose least is refused too gets the row that says it is still active."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    first, _token_ = _made(capsys)
    second, _token_ = _made(capsys)
    a, b = _id(w, first), _id(w, second)
    _serve_the_administration(w)
    _fails(monkeypatch, "_account_lost_standing", a, 1)
    _fails(monkeypatch, "_sessions_turn", b, 2)
    with w.factory() as db:
        assert run_admins.switch_off(db, api, a, current=True) == run_admins.UNSETTLED
    with w.factory() as db:
        assert run_admins.switch_off(db, api, b, current=True) == run_admins.STILL_ACTIVE
    assert [_rows(w, "users", id=uid)[0]["is_active"] for uid in (a, b)] == [False, True]
    assert sorted(_failed_rows(w), key=lambda r: r[4]["outcome"]) == [
        (None, None, "failure", str(b), {"run_id": w.run, "target_username": second, "outcome": "still_active"}),
        (None, None, "failure", str(a), {"run_id": w.run, "target_username": first,
                                         "outcome": "switched_off_unsettled"})]


# --------------------------------------------------------------------------- removed: the sweeper

def _sweep(w):
    """The sweeper's pass: each account of a run that is no longer open switched off, then removed."""
    with w.factory() as db:
        return run_admins.sweep(db, api)


def _swept(**counts):
    """What a sweep answers when it came to ``counts`` (every other outcome 0)."""
    done = {outcome: 0 for outcome in run_admins.OUTCOMES + run_admins.REMOVALS}
    done.update(counts)
    return done


def _removed_rows(w):
    return sorted(_rows(w, "audit_logs", action="run_administrator_removed"), key=lambda r: r["timestamp"])


def test_the_sweeper_deletes_the_accounts_of_a_closed_run_and_counts_again_what_they_changed(linked, capsys):
    """Once a run is closed, the sweeper switches its accounts off and deletes each in a transaction of its own, as
    the server's: a removed row each, saying what the account changed, counted again at its deletion, so a change
    written after the close (a process that had not learned of it yet) is counted too; then the account's deletion
    and its record. The run's own record keeps what it counted at its close. The rows they wrote outlive them, so a
    count by their names is the same after their deletion. The rollback marker row goes with the last of them, and a
    second sweep finds nothing to do."""
    from app.core import rollback_markers
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    ann = _person(w, "ann")
    first, _token_ = _made(capsys)
    second, _token_ = _made(capsys)
    a, b = _id(w, first), _id(w, second)
    _serve_the_administration(w)
    _wrote(w, first, "user_updated", about=ann)
    _close(w)
    _wrote(w, first, "settings_updated")                    # after the close
    assert rollback_markers.RUN_ADMINISTRATORS in _marker_rows(w)
    assert _sweep(w) == _swept(switched_off=2, deleted=2)
    assert _rows(w, "users", id=a) == [] and _rows(w, "users", id=b) == []
    assert sorted((r["username"], r["user_id"], r["status"], r["resource_type"], r["resource_id"], r["details"])
                  for r in _removed_rows(w)) == sorted([
        (None, None, "success", "user", str(a),
         {"run_id": w.run, "target_username": first, "outcome": "deleted", "reason": "stopped",
          "accounts_changed": 1, "administration_changed": 1}),
        (None, None, "success", "user", str(b),
         {"run_id": w.run, "target_username": second, "outcome": "deleted", "reason": "stopped",
          "accounts_changed": 0, "administration_changed": 0})], key=lambda r: r[4])
    deleted = {r["details"]["deleted_username"]: r for r in _rows(w, "audit_logs", action="user_deleted")}
    assert sorted(deleted) == sorted([first, second])
    assert (deleted[first]["username"], deleted[first]["resource_id"]) == (None, str(a))
    assert "by" not in deleted[first]["details"]
    record = _rows(w, "system_settings", key=admin_run.RUN_KEY)[0]["value"]
    assert record["changes_to_others"] == {"accounts_changed": 1, "administration_changed": 0}
    with w.factory() as db:
        assert run_admins.changes_to_others(db, w.run) == {"accounts_changed": 1, "administration_changed": 1}
        assert run_admins.opening_accounts(db, w.run) == 2
        assert run_admins.counts(db) == {"current": 0, "left_over": 0}
    assert rollback_markers.RUN_ADMINISTRATORS not in _marker_rows(w)
    rows = len(_rows(w, "audit_logs"))
    assert _sweep(w) == _swept()
    assert len(_rows(w, "audit_logs")) == rows
    from app.core import audit_privacy
    for key in ("accounts_changed", "administration_changed"):
        assert audit_privacy.DETAIL_KEYS.get(key) == audit_privacy.COUNT, key


def test_an_account_removed_while_its_run_was_open_is_counted_at_the_close(linked, capsys):
    """The host removes an account of the open run by name after it changed another account and a setting; at the
    run's close, the record still counts it among the accounts made for the run, and what it changed, by its name."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    ann = _person(w, "ann")
    first, _token_ = _made(capsys)
    second, _token_ = _made(capsys)
    _serve_the_administration(w)
    _wrote(w, first, "user_updated", about=ann)
    _wrote(w, first, "settings_updated")
    answer, code, _err = _host(capsys, "admin-account", "remove", "--username", first, "--confirm-username", first)
    assert code == 0 and answer["removed"] == 1, answer
    assert _rows(w, "users", username=first) == []
    _close(w)
    record = _rows(w, "system_settings", key=admin_run.RUN_KEY)[0]["value"]
    assert record["opening_accounts"] == 2
    assert record["changes_to_others"] == {"accounts_changed": 1, "administration_changed": 1}
    assert second


def test_a_later_runs_close_counts_none_of_an_earlier_runs_removed_accounts(linked, capsys):
    """The rows that recorded the making of an earlier run's account outlive it once the sweeper deleted it: a later
    run's close counts only the accounts made for that run, and only what they changed."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    ann = _person(w, "ann")
    first, _token_ = _made(capsys)
    _serve_the_administration(w)
    _wrote(w, first, "user_updated", about=ann)
    _wrote(w, first, "settings_updated")
    _close(w)
    assert _sweep(w) == _swept(switched_off=1, deleted=1)
    later = admin_run.Run(id=uuid.uuid4().hex, until=admin_run.current().until, boot="c" * 32, run_dir="/nowhere")
    with w.factory() as db:
        admin_run.open_run(db, later, port=8081)
    _made(capsys)
    _serve_the_administration(w, run=later.id)
    _close(w)
    record = _rows(w, "system_settings", key=admin_run.RUN_KEY)[0]["value"]
    assert record["run"] == later.id and record["opening_accounts"] == 1
    assert record["changes_to_others"] == {"accounts_changed": 0, "administration_changed": 0}
    with w.factory() as db:
        assert run_admins.opening_accounts(db, w.run) == 1
        assert run_admins.changes_to_others(db, w.run) == {"accounts_changed": 1, "administration_changed": 1}


def _kept_by(w, how, uid):
    """What keeps the account ``uid`` from its deletion: an open compliance case that names it (``case``), or a case
    it is the custodian of that holds a vault (``hold``). Returns what ends it."""
    carol = _person(w, "carol")
    case = _case(w, carol, status="active" if how == "case" else "closed")
    _insert(w, "compliance_case_people", case_id=case, user_id=uid, why="named" if how == "case" else "custodian")
    if how == "hold":
        _insert(w, "legal_hold_vaults", case_id=case, vault_id=_vault(w, carol, "Held"), placed_by_username="root",
                placed_at=datetime.utcnow())

    def end():
        with w.engine.begin() as c:
            if how == "case":
                t = w.md.tables["compliance_cases"]
                c.execute(t.update().where(t.c.id == case).values(status="closed"))
            else:
                t = w.md.tables["compliance_case_people"]
                c.execute(t.delete().where(t.c.case_id == case, t.c.user_id == uid))
    return end


@pytest.mark.parametrize("how, why", [("case", "compliance_case"), ("hold", "legal_hold")])
def test_a_refused_deletion_leaves_the_account_demoted_locked_and_counted(linked, capsys, how, why):
    """A compliance case or a legal hold keeps the account from its deletion: the sweeper takes what makes it an
    administrator instead, in a transaction of its own: a user's role and its permissions, no grant, switched off,
    locked with no end, a password nobody knows, and its run kept, so it is still counted and the next sweep tries
    again. One removed row says so, with the refusal's reason and what the account changed; a hold's refusal is
    recorded under its case once. The rollback marker row no longer holds for it. The next sweep changes nothing and
    writes nothing; an account whose password became known again, or whose lock was given an end, is taken again, and
    so is one turned back on by hand; once the case no longer keeps it, it is deleted."""
    from app.core import password_origin, rollback_markers
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    ann = _person(w, "ann")
    first, token = _made(capsys)
    a = _id(w, first)
    _serve_the_administration(w)
    assert _use(w, token) == (200, {"ok": True})
    _wrote(w, first, "user_updated", about=ann)
    end = _kept_by(w, how, a)
    _close(w)
    assert _sweep(w) == _swept(switched_off=1, disabled=1)
    (row,) = _rows(w, "users", id=a)
    assert (row["role"], row["is_active"], row["is_locked"], row["locked_until"], row["admin_run_id"]) == (
        m.RoleEnum.USER, False, True, None, w.run)
    with w.factory() as db:
        user = db.get(m.User, a)
        assert password_origin.nobody_knows(user) and password_origin.has_had_one(user)
        assert run_admins.counts(db) == {"current": 0, "left_over": 1}
    assert _rows(w, "admin_grants", user_id=a) == []
    assert [(r["username"], r["user_id"], r["status"], r["resource_id"], r["details"]) for r in _removed_rows(w)] == [
        (None, None, "success", str(a), {"run_id": w.run, "target_username": first, "outcome": "disabled",
                                         "reason": why, "accounts_changed": 1, "administration_changed": 0})]
    held = _rows(w, "audit_logs", action="hold_blocked_delete")
    assert [(r["username"], r["details"]["kind"]) for r in held] == ([(None, "account")] if how == "hold" else [])
    assert rollback_markers.RUN_ADMINISTRATORS not in _marker_rows(w)
    answer, code, _err = _host(capsys, "admin-account", "list")
    assert code == 0 and answer["left_over"] == 1 and answer["accounts"][0]["username"] == first
    # Kept as it was: the next sweep writes nothing.
    rows, before = len(_rows(w, "audit_logs")), _rows(w, "users", id=a)
    assert _sweep(w) == _swept(kept=1)
    assert len(_rows(w, "audit_logs")) == rows and _rows(w, "users", id=a) == before
    # The host's remove finds it kept as well, with no name (an account of a closed run, left over) and by name: it
    # says so, and writes nothing.
    for argv in ((), _named(first)):
        answer, code, _err = _remove(capsys, *argv)
        assert (code, answer) == (0, {"ok": True, "removed": 0, "disabled": 0, "kept": 1, "not_removed": 0,
                                      "left_over": 1, "kept_current": 0,
                                      "message": run_admins.KEPT_BY_A_HOLD.format(n=1)}), argv
    assert answer["message"] == "1 account(s) kept by a legal hold or a compliance case: not deleted."
    assert len(_rows(w, "audit_logs")) == rows and _rows(w, "users", id=a) == before
    # Still switched off, but its password known again (or its lock given an end): taken again, one row more each.
    from app.core.security import hash_password
    t = w.md.tables["users"]
    for change in ({"password_hash": hash_password(CHOSEN)}, {"locked_until": datetime.utcnow() + timedelta(hours=1)}):
        with w.engine.begin() as c:
            c.execute(t.update().where(t.c.id == a).values(**change))
        assert _sweep(w) == _swept(disabled=1), change
        (row,) = _rows(w, "users", id=a)
        assert (row["role"], row["is_active"], row["is_locked"], row["locked_until"]) == (
            m.RoleEnum.USER, False, True, None)
        assert not _signs_in_with(w, first, CHOSEN)
    assert [r["details"]["outcome"] for r in _removed_rows(w)] == ["disabled"] * 3
    # Turned back on by hand: switched off and taken again, one row more.
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == a).values(is_active=True, role=m.RoleEnum.ADMIN, is_locked=False))
    assert _sweep(w) == _swept(switched_off=1, disabled=1)
    assert [r["details"]["outcome"] for r in _removed_rows(w)] == ["disabled"] * 4
    assert _rows(w, "users", id=a)[0]["role"] == m.RoleEnum.USER
    # Once nothing keeps it, it is deleted.
    end()
    assert _sweep(w) == _swept(deleted=1)
    assert _rows(w, "users", id=a) == []
    assert [r["details"]["outcome"] for r in _removed_rows(w)] == ["disabled"] * 4 + ["deleted"]
    assert _removed_rows(w)[-1]["details"]["reason"] == "stopped"


def test_an_account_kept_while_still_active_is_switched_off_locked_and_its_password_taken(linked, capsys, monkeypatch):
    """The database refuses both switch-offs of an account (still active, its password the one set through its
    link, its lock ending in an hour), and a compliance case keeps it from its deletion: the fallback settles its
    standing (a request it asked for is withdrawn), switches it off with what it holds ended, takes the lock's end
    away and makes its password unusable."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    ann = _person(w, "ann")
    first, token = _made(capsys)
    a = _id(w, first)
    _serve_the_administration(w)
    assert _use(w, token)[0] == 200 and _signs_in_with(w, first, CHOSEN)
    session = _session(w, a, "user")
    change = _a_held_change(w, a, first, ann)
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == a).values(locked_until=datetime.utcnow() + timedelta(hours=1)))
    _kept_by(w, "case", a)
    _close(w)
    _fails(monkeypatch, "_sessions_turn", a, 2)
    assert _sweep(w) == _swept(still_active=1, disabled=1)
    (row,) = _rows(w, "users", id=a)
    assert (row["role"], row["is_active"], row["is_locked"], row["locked_until"]) == (
        m.RoleEnum.USER, False, True, None)
    assert not _signs_in_with(w, first, CHOSEN)
    assert _rows(w, "credential_changes", id=change)[0]["status"] == "withdrawn"
    assert _live(w, a) == [("user", True, True)]
    assert [c["session_id"] for c in w.closed].count(str(session)) == 1
    assert [r["details"]["outcome"] for r in _removed_rows(w)] == ["disabled"]


def test_an_account_the_sweeper_could_not_remove_is_tried_again(linked, capsys, monkeypatch):
    """A deletion the database refuses (a lock wait that ran out) is rolled back with its removed row; the sweep goes
    on to the next account and never raises, and the next sweep deletes it."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    first, _token_ = _made(capsys)
    second, _token_ = _made(capsys)
    a, b = _id(w, first), _id(w, second)
    _serve_the_administration(w)
    _close(w)
    assert _switch_off_left(w)["switched_off"] == 2
    _fails(monkeypatch, "_sessions_turn", a, 1)
    assert _sweep(w) == _swept(deleted=1, not_removed=1)
    assert len(_rows(w, "users", id=a)) == 1 and _rows(w, "users", id=b) == []
    assert [r["details"]["target_username"] for r in _removed_rows(w)] == [second]
    assert _sweep(w) == _swept(deleted=1)
    assert _rows(w, "users", id=a) == []


def test_the_sweepers_deletion_names_no_one_in_the_rows_its_standing_writes(linked, capsys, monkeypatch):
    """An account whose switch-off left its standing unsettled has it settled at its deletion: as the sweeper's, the
    server's, so the row of the request it withdraws names no one."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    ann = _person(w, "ann")
    first, _token_ = _made(capsys)
    a = _id(w, first)
    _serve_the_administration(w)
    change = _a_held_change(w, a, first, ann)
    _close(w)
    _fails(monkeypatch, "_account_lost_standing", a, 1)
    assert _sweep(w) == _swept(switched_off_unsettled=1, deleted=1)
    assert _rows(w, "credential_changes", id=change)[0]["status"] == "withdrawn"
    rows = _rows(w, "audit_logs", action="credential_change_withdrawn")
    assert [(r["username"], r["user_id"], r["details"]["withdrawn_because"]) for r in rows] == [
        (None, None, "deleted")]


def test_the_sweepers_deletion_drops_the_detections_marked_expected_for_the_account(linked, capsys):
    """A detection marked expected for a temporary administrator's account goes with the account when the sweeper
    deletes it, as with any deletion: its removed row names no one, as the sweeper's other rows do. One marked
    expected for a person stays."""
    from app.core import tripwire, tripwire_expected
    w = linked
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    ann = _person(w, "ann")
    first, _token_ = _made(capsys)
    a = _id(w, first)
    detector = next(iter(tripwire.load_detectors()))
    now = datetime.utcnow()
    for uid in (a, ann):
        _insert(w, "tripwire_expected", detector=detector, match={"user_id": str(uid)}, reason="a support visit",
                created_by=root, created_at=now, expires_at=now + timedelta(days=1))
    _serve_the_administration(w)
    _close(w)
    assert _sweep(w) == _swept(switched_off=1, deleted=1)
    assert _rows(w, "users", id=a) == []
    assert [r["match"] for r in _rows(w, "tripwire_expected")] == [{"user_id": str(ann)}]
    rows = _rows(w, "audit_logs", action=tripwire_expected.REMOVED)
    assert [(r["username"], r["user_id"], r["status"], r["details"]["user_id"]) for r in rows] == [
        (None, None, "success", str(a))]
    deleted = _rows(w, "audit_logs", action="user_deleted")
    assert [(r["username"], r["user_id"]) for r in deleted] == [(None, None)]


def test_the_removed_row_gives_the_reason_its_runs_record_gives(linked, capsys):
    """Why the run closed is read from its record while the record is still that run's: with the run's ended row
    gone, an account's removed row gives the reason all the same."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    _made(capsys)
    _serve_the_administration(w)
    _close(w, admin_run.TIME_UP)
    t = w.md.tables["audit_logs"]
    with w.engine.begin() as c:
        c.execute(t.delete().where(t.c.action == admin_run.ENDED))
    assert _sweep(w) == _swept(switched_off=1, deleted=1)
    assert [r["details"]["reason"] for r in _removed_rows(w)] == ["time_up"]


def test_the_sweeper_leaves_the_open_runs_accounts_and_everyone_else_alone(linked, capsys):
    """The sweeper takes only the accounts of a run that is not the open one: the open run's account, a person and a
    standing administrator are left as they are, and nothing is written."""
    w = linked
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    ann = _person(w, "ann")
    name, _token_ = _made(capsys)
    _serve_the_administration(w)
    before = _as_it_is(w)
    assert _sweep(w) == _swept()
    assert _as_it_is(w) == before
    assert [len(_rows(w, "users", id=uid)) for uid in (root, ann, _id(w, name))] == [1, 1, 1]
    # Asked of each of them all the same, the removal reads the account again and leaves it.
    for uid in (root, ann, _id(w, name)):
        with w.factory() as db:
            assert run_admins._remove_one(db, api, uid, reason=None, by_operator=False) is None
    assert _as_it_is(w) == before


def test_the_admin_process_only_closes(linked, capsys):
    """The administration's own process never deletes an account (a deletion there could be cut short as the process
    is stopped): it only switches off what is left, as it opens its run and as it closes it. Its switch-off leaves the
    account in the database for the sweeper."""
    from test_admin_run import _called
    called = _called(api._on_demand_administration_lifespan)
    assert "_switch_off_temporary_administrators_left" in called
    assert not called & {"_sweep_temporary_administrators", "run_admins.sweep", "run_admins.remove",
                         "host_accounts.delete_person", "delete_person"}
    switching = _called(api._switch_off_temporary_administrators_left)
    assert "run_admins.switch_off_left" in switching
    assert not {name for name in switching if "sweep" in name or "delete" in name or "remove" in name}
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    name, _token_ = _made(capsys)
    _serve_the_administration(w)
    _close(w)
    api._switch_off_temporary_administrators_left()
    (row,) = _rows(w, "users", username=name)
    assert row["is_active"] is False and row["admin_run_id"] == w.run
    assert _removed_rows(w) == []


def test_the_pruner_sweeps_after_the_markers(linked, capsys, monkeypatch):
    """The pruner's pass sweeps right after it brings the rollback markers in line (which stays first, as it is
    cheap); the hold switch does not stop it, as each deletion asks the holds itself. Its job deletes an account of a
    run that is not open. The sweeper commits after each account, so its session bounds every statement of each
    transaction it begins, not only of the first (the bound is SET LOCAL, which ends with its transaction)."""
    from sqlalchemy import event
    from app.core import retention
    w = linked
    names = [job.name for job in retention.JOBS]
    assert names.index("run_administrators") == names.index("rollback_markers") + 1 == 1
    (job,) = [job for job in retention.JOBS if job.name == "run_administrators"]
    assert job.held is False
    _person(w, "root", role=m.RoleEnum.ADMIN)
    left = _by_hand(w, uuid.uuid4().hex)
    bounded, real = [], run_admins.sweep
    monkeypatch.setattr(run_admins, "sweep", lambda db, api_: bounded.append(
        event.contains(db, "after_begin", retention._limit_again)) or real(db, api_))
    result = job.run(retention.Pass(w.factory, batch_rows=100))
    assert result.deleted == 1 and _rows(w, "users", id=left) == []
    assert bounded == [True]
    assert job.run(retention.Pass(w.factory, batch_rows=100)).deleted == 0


# --------------------------------------------------------------------------- removed by the host

def _remove(capsys, *argv):
    return _host(capsys, "admin-account", "remove", *argv)


def _named(name):
    return ["--username", name, "--confirm-username", name]


def test_remove_without_a_name_leaves_the_open_runs_accounts(linked, capsys):
    """With no name, the host's remove takes only the accounts of a run that is not the open one, with no
    confirmation: it is the clean-up, and one operator's never ends another's session in the same run. It says how
    many of the open run's were left, and how to remove one. An account of a closed run that is still active is
    switched off before its deletion, so what it held ends as at any switch-off. By name, an account of the open run
    is removed too: its switch-off first, then its deletion, each in a transaction of its own, recorded as the host
    operator's."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    ann = _person(w, "ann")
    first, _token_ = _made(capsys)
    second, _token_ = _made(capsys)
    earlier = _by_hand(w, uuid.uuid4().hex, active=False)
    still_on = _by_hand(w, uuid.uuid4().hex)
    (still_on_name,) = [r["username"] for r in _rows(w, "users", id=still_on)]
    its_session = _session(w, still_on, "user")
    change = _a_held_change(w, still_on, still_on_name, ann)
    invitation = _an_administrators_invitation(w, still_on)
    _serve_the_administration(w)
    session = _session(w, _id(w, first), "admin")
    answer, code, _err = _remove(capsys)
    assert (code, answer) == (0, {"ok": True, "removed": 2, "disabled": 0, "kept": 0, "not_removed": 0,
                                  "left_over": 0, "kept_current": 2,
                                  "message": run_admins.KEPT_CURRENT.format(n=2)}), answer
    assert answer["message"] == ("2 account(s) of the running administration were left: name each to remove it "
                                 "(--username).")
    assert _rows(w, "users", id=earlier) == [] and _rows(w, "users", id=still_on) == []
    assert [r["is_active"] for r in _rows(w, "users") if r["admin_run_id"]] == [True, True]
    removed = _removed_rows(w)
    assert sorted(r["resource_id"] for r in removed) == sorted([str(earlier), str(still_on)])
    assert {(r["username"], r["details"]["outcome"], r["details"]["reason"], r["details"]["by"]) for r in removed} \
        == {("operator@host", "deleted", "removed_by_operator", "host operator")}
    # The active one was switched off first: its session ended, and what it asked for ended as a switch-off ends it.
    assert [c["session_id"] for c in w.closed].count(str(its_session)) == 1
    assert _rows(w, "credential_changes", id=change)[0]["status"] == "withdrawn"
    assert _rows(w, "account_invitations", id=invitation)[0]["revoked_at"] is not None
    assert [r["details"]["withdrawn_because"]
            for r in _rows(w, "audit_logs", action="credential_change_withdrawn")] == ["deactivated"]
    assert [r["details"]["revoked_because"]
            for r in _rows(w, "audit_logs", action="account_invitation_revoked")] == ["deactivated"]
    # By name, an account of the open run: its session ended, its account gone; the other one stays.
    answer, code, _err = _remove(capsys, *_named(first))
    assert (code, answer) == (0, {"ok": True, "removed": 1, "disabled": 0, "kept": 0, "not_removed": 0, "left_over": 0,
                                  "kept_current": 0}), answer
    assert _rows(w, "users", username=first) == [] and _rows(w, "users", username=second)[0]["is_active"] is True
    assert [c["session_id"] for c in w.closed].count(str(session)) == 1
    removed = _removed_rows(w)[-1]
    assert removed["details"] == {"run_id": w.run, "target_username": first, "outcome": "deleted",
                                  "reason": "removed_by_operator", "accounts_changed": 0,
                                  "administration_changed": 0, "by": "host operator"}
    (deleted,) = [r for r in _rows(w, "audit_logs", action="user_deleted")
                  if r["details"]["deleted_username"] == first]
    assert (deleted["username"], deleted["details"]["by"]) == ("operator@host", "host operator")
    # Nothing left over: nothing to do, and the open run's account is still said.
    answer, code, _err = _remove(capsys)
    assert (code, answer) == (0, {"ok": True, "removed": 0, "disabled": 0, "kept": 0, "not_removed": 0,
                                  "left_over": 0, "kept_current": 1,
                                  "message": run_admins.KEPT_CURRENT.format(n=1)})


def test_remove_without_a_name_goes_on_past_an_account_the_database_refuses(linked, capsys, monkeypatch):
    """With no name, an account whose deletion the database refuses (another change holds its turn longer than the
    wait) is rolled back and counted as not removed, and the remove goes on to the next one: the answer says what was
    done and what was not, in a count and in words. Only when nothing at all could be done is the answer busy, for the
    operator to try again. Once the turn is free, the next remove takes it."""
    from sqlalchemy.exc import OperationalError
    from test_run_admins import _LockWaitRanOut
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    _serve_the_administration(w)
    earlier = uuid.uuid4().hex
    # The refused one first (the remove goes in id order), and the next one active, so the next one's switch-off
    # commits: only a rollback of the refused one keeps its removed row out of that commit.
    held, free = sorted((_by_hand(w, earlier, active=False), _by_hand(w, earlier, active=False)),
                        key=lambda uid: uuid.UUID(str(uid)).hex)
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == free).values(is_active=True))
    real = api._sessions_turn

    def turn(db, user_id):
        if user_id == held:
            raise OperationalError("SELECT 1 FOR UPDATE", {}, _LockWaitRanOut("lock timeout"))
        return real(db, user_id)
    monkeypatch.setattr(api, "_sessions_turn", turn)
    answer, code, _err = _remove(capsys)
    assert (code, answer) == (0, {"ok": True, "removed": 1, "disabled": 0, "kept": 0, "not_removed": 1,
                                  "left_over": 1, "kept_current": 0,
                                  "message": run_admins.NOT_REMOVED_NOW.format(n=1)}), answer
    assert answer["message"] == "1 account(s) could not be removed now: try again in a moment."
    assert len(_rows(w, "users", id=held)) == 1 and _rows(w, "users", id=free) == []
    assert [r["resource_id"] for r in _removed_rows(w)] == [str(free)]
    # Nothing could be done: busy, and nothing written.
    rows = len(_rows(w, "audit_logs"))
    answer, code, err = _remove(capsys)
    assert (code, answer) == (2, {"ok": False, "busy": True, "error": api.BUSY_TRY_AGAIN})
    assert "Traceback" not in err
    assert len(_rows(w, "users", id=held)) == 1 and len(_rows(w, "audit_logs")) == rows
    # The turn free again, it is removed.
    monkeypatch.setattr(api, "_sessions_turn", real)
    answer, code, _err = _remove(capsys)
    assert (code, answer) == (0, {"ok": True, "removed": 1, "disabled": 0, "kept": 0, "not_removed": 0,
                                  "left_over": 0, "kept_current": 0}), answer
    assert _rows(w, "users", id=held) == []
    # An account found kept already is something the remove came to: with another refused, the answer is not busy, it
    # says both.
    kept = _by_hand(w, earlier, active=False)
    _kept_by(w, "case", kept)
    answer, code, _err = _remove(capsys)
    assert (code, answer["disabled"], answer["not_removed"]) == (0, 1, 0), answer
    held = _by_hand(w, earlier, active=False)
    monkeypatch.setattr(api, "_sessions_turn", turn)
    rows = len(_rows(w, "audit_logs"))
    answer, code, err = _remove(capsys)
    assert (code, answer) == (0, {"ok": True, "removed": 0, "disabled": 0, "kept": 1, "not_removed": 1,
                                  "left_over": 2, "kept_current": 0,
                                  "message": run_admins.KEPT_BY_A_HOLD.format(n=1) + " "
                                  + run_admins.NOT_REMOVED_NOW.format(n=1)}), answer
    assert "Traceback" not in err
    assert len(_rows(w, "users", id=held)) == 1 and len(_rows(w, "users", id=kept)) == 1
    assert len(_rows(w, "audit_logs")) == rows


def test_remove_refuses_what_is_no_temporary_administrator(linked, capsys):
    """By name, only a temporary administrator is removed: a person, a standing administrator and a name nobody holds
    are refused, exit status 2, and nothing is written."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    _person(w, "ann")
    before = _as_it_is(w)
    for name in ("ann", "root", "run-admin-0123456789abcdef0123"):
        answer, code, _err = _remove(capsys, *_named(name))
        assert (code, answer) == (2, {"ok": False, "error": run_admins.NOT_ONE.format(name=name)}), name
        assert answer["error"] == f"{name} is not a temporary administrator. Nothing was removed."
    assert _as_it_is(w) == before


def test_an_account_of_the_open_run_whose_switch_off_fails_is_still_removed(linked, capsys, monkeypatch):
    """Named by the host, an account of the open run whose switch-off in full the database refuses gets the least that
    ends its way in, with its warning row, and is then deleted, its standing settled by the deletion."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    person = _person(w, "ann")
    first, _token_ = _made(capsys)
    a = _id(w, first)
    _serve_the_administration(w)
    change = _a_held_change(w, a, first, person)
    left = _fails(monkeypatch, "_account_lost_standing", a, 1)
    answer, code, _err = _remove(capsys, *_named(first))
    assert (code, answer) == (0, {"ok": True, "removed": 1, "disabled": 0, "kept": 0, "not_removed": 0, "left_over": 0,
                                  "kept_current": 0})
    assert left == [0]
    assert _failed_rows(w) == [(None, None, "failure", str(a),
                                {"run_id": w.run, "target_username": first, "outcome": "switched_off_unsettled"})]
    assert _rows(w, "users", id=a) == []
    assert _rows(w, "credential_changes", id=change)[0]["status"] == "withdrawn"


def test_remove_kept_by_a_case_says_it_was_disabled(linked, capsys):
    """A compliance case keeps the account the host names: it is demoted, switched off and locked instead, and the
    answer says so, in a count and in words."""
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    first, _token_ = _made(capsys)
    a = _id(w, first)
    _serve_the_administration(w)
    _kept_by(w, "case", a)
    answer, code, _err = _remove(capsys, *_named(first))
    assert (code, answer) == (0, {"ok": True, "removed": 0, "disabled": 1, "kept": 0, "not_removed": 0,
                                  "left_over": 0, "kept_current": 0,
                                  "message": run_admins.KEPT_BY_A_HOLD.format(n=1)}), answer
    (row,) = _rows(w, "users", id=a)
    assert (row["role"], row["is_active"], row["is_locked"]) == (m.RoleEnum.USER, False, True)
    (removed,) = _removed_rows(w)
    assert (removed["details"]["outcome"], removed["details"]["reason"], removed["details"]["by"]) == (
        "disabled", "compliance_case", "host operator")


def test_remove_answers_busy_when_the_account_is_held(linked, capsys, monkeypatch):
    """The account's turn is held by another change longer than the wait: the answer is busy, in the web app's words,
    and the account is not deleted."""
    from sqlalchemy.exc import OperationalError
    from test_run_admins import _LockWaitRanOut
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    first, _token_ = _made(capsys)
    _serve_the_administration(w)

    def held(db, user_id):
        raise OperationalError("SELECT 1 FOR UPDATE", {}, _LockWaitRanOut("lock timeout"))
    monkeypatch.setattr(api, "_sessions_turn", held)
    answer, code, err = _remove(capsys, *_named(first))
    assert (code, answer) == (2, {"ok": False, "busy": True, "error": api.BUSY_TRY_AGAIN})
    assert "Traceback" not in err
    assert len(_rows(w, "users", username=first)) == 1 and _removed_rows(w) == []


def _link_taken_rows(w):
    return [(r["resource_id"], r["username"]) for r in _rows(w, "audit_logs", action="run_administrator_link_taken")]


def test_a_link_taken_is_recorded_with_its_removal_once(linked, capsys, monkeypatch):
    """The row saying an account's link was used by someone else is written in the removal's own transaction: a remove
    the database refuses (busy) leaves no such row, and tried again it writes one. An account a compliance case keeps
    gets it with its demotion, and named again with it, once kept, the row is not written twice; one kept already by
    an earlier remove gets it when first named with it."""
    from sqlalchemy.exc import OperationalError
    from test_run_admins import _LockWaitRanOut
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    first, _token_ = _made(capsys)
    second, _token_ = _made(capsys)
    third, _token_ = _made(capsys)
    a, b, c = _id(w, first), _id(w, second), _id(w, third)
    _serve_the_administration(w)
    real, left = api._sessions_turn, [3]

    def turn(db, user_id):
        if user_id == a and left[0]:
            left[0] -= 1
            raise OperationalError("SELECT 1 FOR UPDATE", {}, _LockWaitRanOut("lock timeout"))
        return real(db, user_id)
    monkeypatch.setattr(api, "_sessions_turn", turn)
    answer, code, _err = _remove(capsys, *_named(first), "--link-taken")
    assert (code, answer) == (2, {"ok": False, "busy": True, "error": api.BUSY_TRY_AGAIN}), answer
    assert left == [0] and len(_rows(w, "users", id=a)) == 1
    assert _link_taken_rows(w) == [] and _removed_rows(w) == []
    answer, code, _err = _remove(capsys, *_named(first), "--link-taken")
    assert (code, answer) == (0, {"ok": True, "removed": 1, "disabled": 0, "kept": 0, "not_removed": 0,
                                  "left_over": 0, "kept_current": 0}), answer
    assert _link_taken_rows(w) == [(str(a), "operator@host")] and _rows(w, "users", id=a) == []
    assert [r["details"]["reason"] for r in _removed_rows(w)] == ["link_taken"]
    # Kept by a case: recorded with its demotion, then once only.
    _kept_by(w, "case", b)
    for kept, disabled in ((0, 1), (1, 0), (1, 0)):
        answer, code, _err = _remove(capsys, *_named(second), "--link-taken")
        assert (code, answer["disabled"], answer["kept"]) == (0, disabled, kept), answer
        assert sorted(_link_taken_rows(w)) == sorted([(str(a), "operator@host"), (str(b), "operator@host")])
    # Kept by an earlier remove that did not say so: recorded when first named with it, then once only.
    (named,) = _rows(w, "compliance_case_people", user_id=b)
    _insert(w, "compliance_case_people", case_id=named["case_id"], user_id=c, why="named")
    answer, code, _err = _remove(capsys, *_named(third))
    assert (code, answer["disabled"], answer["kept"]) == (0, 1, 0), answer
    assert (str(c), "operator@host") not in _link_taken_rows(w)
    for _again in range(2):
        answer, code, _err = _remove(capsys, *_named(third), "--link-taken")
        assert (code, answer["disabled"], answer["kept"]) == (0, 0, 1), answer
        assert _link_taken_rows(w).count((str(c), "operator@host")) == 1
    assert [(r["resource_id"], r["details"]["outcome"]) for r in _removed_rows(w)] == [
        (str(a), "deleted"), (str(b), "disabled"), (str(c), "disabled")]


# --------------------------------------------------------------------------- where it runs

def test_the_web_start_sweeps_after_its_close(linked, capsys, monkeypatch):
    """At the web process's start, a run left open by an earlier start is closed in a transaction of its own; its
    accounts are swept after that commit, each switched off and then deleted in transactions of their own: by then
    the record reads closed to any other connection."""
    from app.core import admin_on_demand
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    name, _token_ = _made(capsys)
    uid = _id(w, name)
    monkeypatch.setenv(admin_on_demand.BOOT_ENV, "c" * 32)
    seen = []
    real = run_admins.switch_off_left

    def switch_off_left(db, api_):
        seen.append(_rows(w, "system_settings", key=admin_run.RUN_KEY)[0]["value"]["closed_at"])
        return real(db, api_)
    monkeypatch.setattr(run_admins, "switch_off_left", switch_off_left)
    capsys.readouterr()
    api._close_an_administration_left_open()
    out = capsys.readouterr().out
    assert len(seen) == 1 and seen[0], "after the close's commit"
    assert _rows(w, "users", id=uid) == []
    assert [r["details"]["opening_accounts"] for r in _rows(w, "audit_logs", action=admin_run.ENDED)] == [1]
    assert [r["details"]["reason"] for r in _removed_rows(w)] == ["exited"]
    assert "1 temporary administrator(s) of a closed run switched off" in out, out
    assert "1 temporary administrator(s) of a closed run removed" in out, out
    # A start with nothing left open still sweeps what an earlier pass left, active or not.
    left, switched_off = _by_hand(w, uuid.uuid4().hex), _by_hand(w, uuid.uuid4().hex, active=False)
    api._close_an_administration_left_open()
    assert len(seen) == 2 and _rows(w, "users", id=left) == [] and _rows(w, "users", id=switched_off) == []
    assert "2 temporary administrator(s) of a closed run removed" in capsys.readouterr().out


def test_the_switch_off_after_a_close_never_stops_its_caller(linked, capsys, monkeypatch):
    """The closers' switch-off works in a session of its own and never raises: a database it cannot reach is said in
    one line, and what the database refused is said with its count."""
    from app.core import database
    w = linked
    left = _by_hand(w, uuid.uuid4().hex)
    monkeypatch.setattr(api, "_sessions_turn", lambda db, user_id: (_ for _ in ()).throw(_refused()))
    capsys.readouterr()
    api._switch_off_temporary_administrators_left()
    out = capsys.readouterr().out
    assert "1 temporary administrator(s) of a closed run could not be switched off; the next pass tries again" in out
    assert _rows(w, "users", id=left)[0]["is_active"] is True
    monkeypatch.undo()

    def unreachable():
        raise _refused()
    monkeypatch.setattr(database, "get_db_context", unreachable)
    api._switch_off_temporary_administrators_left()
    assert "The temporary administrators of a closed run were not switched off (OperationalError)" in (
        capsys.readouterr().out)


def test_the_sweep_after_a_close_never_stops_its_caller(linked, capsys, monkeypatch):
    """The sweep of the web start and of the session cleanup works in a session of its own and never raises: what the
    database refused is said with its count, a refused deletion and a database it cannot reach in one line each."""
    from app.core import database
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN)
    left = _by_hand(w, uuid.uuid4().hex)
    real = api._sessions_turn
    monkeypatch.setattr(api, "_sessions_turn", lambda db, user_id: (_ for _ in ()).throw(_refused()))
    capsys.readouterr()
    api._sweep_temporary_administrators()
    out = capsys.readouterr().out
    assert "1 temporary administrator(s) of a closed run could not be switched off; the next pass tries again" in out
    assert "1 temporary administrator(s) of a closed run could not be removed; the next pass tries again" in out
    assert len(_rows(w, "users", id=left)) == 1
    monkeypatch.setattr(api, "_sessions_turn", real)
    kept = _by_hand(w, uuid.uuid4().hex)
    _kept_by(w, "case", kept)
    api._sweep_temporary_administrators()
    out = capsys.readouterr().out
    assert "1 temporary administrator(s) of a closed run removed" in out, out
    assert ("1 temporary administrator(s) of a closed run could not be deleted, a compliance case or a legal hold "
            "keeps them: demoted, switched off and locked instead") in out, out
    api._sweep_temporary_administrators()
    assert capsys.readouterr().out == "", "a pass with nothing to do says nothing"

    def unreachable():
        raise _refused()
    monkeypatch.setattr(database, "get_db_context", unreachable)
    api._sweep_temporary_administrators()
    assert "The temporary administrators of a closed run were not swept (OperationalError)" in (
        capsys.readouterr().out)


def _statement_index(statements, text):
    return [i for i, stmt in enumerate(statements) if text in ast.unparse(stmt)]


def _yielding(statements):
    return next(i for i, stmt in enumerate(statements) if any(isinstance(n, ast.Yield) for n in ast.walk(stmt)))


def test_the_closers_switch_off_after_their_commits():
    """The administration's process switches off what is left once its run's record is open (an earlier run's
    accounts) and once it has closed it, in a statement of its own after the close; the session cleanup sweeps after
    its check of a stale record, in a try of its own, where the administration is served on demand, and the web
    start after its close. At the opening, its
    heartbeat starts first: however long that switch-off takes, the record never goes without a beat long enough for
    a cleanup to take it for a stopped run's, and the end of the try that serves stops the beat whatever happens."""
    import inspect
    import textwrap
    body = ast.parse(textwrap.dedent(inspect.getsource(api._on_demand_administration_lifespan))).body[0].body
    serving = _yielding(body)
    opened = _statement_index(body, "admin_run.open_unless_stopped")
    beat = _statement_index(body, "admin_run.beat_forever")
    assert len(opened) == 1 and len(beat) == 1 and opened[0] < beat[0] < serving
    assert _statement_index(body[:serving], "_switch_off_temporary_administrators_left") == []
    tried = body[serving].body
    after_open = [i for i in _statement_index(tried, "_switch_off_temporary_administrators_left")
                  if i < _yielding(tried)]
    assert len(after_open) == 1
    finalbody = body[serving].finalbody
    assert "beat_task.cancel()" in ast.unparse(finalbody[0])
    closes = _statement_index(finalbody, "admin_run.close_now")
    after_close = _statement_index(finalbody, "_switch_off_temporary_administrators_left")
    assert len(closes) == 1 and len(after_close) == 1 and closes[0] < after_close[0]
    cleanup = ast.parse(textwrap.dedent(inspect.getsource(api.cleanup_expired_sessions)))
    tries = [n for n in ast.walk(cleanup) if isinstance(n, ast.Try)]
    stale = [t for t in tries if "admin_run.close_if_stale(db)" in ast.unparse(t)
             and "_sweep_temporary_administrators" not in ast.unparse(t)]
    switch = [t for t in tries if "_sweep_temporary_administrators" in ast.unparse(t)
              and "admin_run.close_if_stale" not in ast.unparse(t)]
    assert len(stale) == 1 and len(switch) == 1 and stale[0].lineno < switch[0].lineno
    assert "_switch_off_temporary_administrators_left" not in ast.unparse(cleanup)
    assert "admin_run.on_demand()" in ast.unparse(switch[0])
    start = inspect.getsource(api._close_an_administration_left_open)
    assert start.index("admin_run.close_left_open") < start.index("_sweep_temporary_administrators()")
    assert "_switch_off_temporary_administrators_left" not in start
