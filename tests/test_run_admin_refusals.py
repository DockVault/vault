"""What a temporary administrator of the administration on demand may not do (app/core/run_admins.py), offline on a
real database: tests/test_run_admins.py's world, a throwaway SQLite database holding every table, each request sent
through the application as the account it names.

It is a full administrator for its run, but it may not make itself or anyone else an administrator, change anyone's
role or what people may do, or reach the sign-in details or the standing of an account the administration admits (an
administrator, an account that may view or manage users, an auditor, another temporary administrator); it asks for
nothing that waits past its run, and leaves behind nothing that signs in. Each such step is refused with 403 and one
sentence that says who can take it, before anything is written. The same request from an administrator with an account
of its own goes ahead, so each refusal is the temporary administrator's own; and what it may do to a person still
works."""
import contextlib
import uuid
from datetime import timedelta
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _given_session  # noqa: E402
from test_host_accounts import _insert, _person, _rows, _session, _vault, world  # noqa: E402,F401
from test_run_admin_link import _ask, _serve_the_administration, linked  # noqa: E402,F401
from test_run_admins import _by_hand, running  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import admin_grants, endpoint_permissions, run_admins  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

HOST = "operator@host"
XHR = [("X-Requested-With", "XMLHttpRequest")]
UM = "/api/user-management"


def _admin(w, name, *, made_at=None):
    """An administrator; with ``made_at``, one an administrator made then (a grant row by the host), without it one of
    long standing."""
    uid = _person(w, name, role=m.RoleEnum.ADMIN, email=f"{name}@example.com")
    if made_at is not None:
        with w.factory() as db:
            admin_grants.record(db, uid, granted_by_id=None, granted_by_name=HOST, now=made_at)
            db.commit()
    return uid


def _temporary(w):
    """A temporary administrator of the open run, as the host makes one: an administrator carrying the run's id, its
    grant row written by the server's operator a minute ago."""
    uid = _by_hand(w, w.run)
    with w.factory() as db:
        admin_grants.record(db, uid, granted_by_id=None, granted_by_name=HOST,
                            now=admin_grants.utcnow() - timedelta(minutes=1))
        db.commit()
    return uid


def _granted(w, name, group):
    """A person granted ``group`` by an administrator: a management grant when it is USER_VIEW or USER_MANAGE."""
    uid = _person(w, name, email=f"{name}@example.com")
    with w.factory() as db:
        endpoint_permissions.grant_endpoint_permission(str(uid), group, db, commit=True)
    return uid


def _auditor(w, name, proposer, status="proposed"):
    """A person holding an auditor right in ``status`` (or a proposal for it)."""
    uid = _person(w, name, email=f"{name}@example.com")
    _insert(w, "auditor_grants", user_id=uid, username_at_grant=name, status=status, proposed_by=proposer,
            proposed_by_username="root", proposed_at=admin_grants.utcnow(), approved_by_operator=False)
    return uid


@contextlib.contextmanager
def _as(user_id):
    """Requests through the application signed in as ``user_id`` (a session is taken as given: what is asked here is
    the route's own answer)."""
    from fastapi import Depends
    from app.api import email_studio_router as studio
    from app.api import user_management_api as uma
    each = (api.get_current_user, uma.get_current_user, studio.get_current_user)

    def user(db=Depends(api.get_db)):
        return db.get(m.User, user_id)
    for dep in each:
        api.app.dependency_overrides[dep] = user
    api.app.dependency_overrides.update(_given_session.answers())
    try:
        yield
    finally:
        for dep in (*each, *_given_session.answers()):
            api.app.dependency_overrides.pop(dep, None)


def _call(w, user_id, method, path, body=None):
    with _as(user_id):
        return _ask(w, method, path, body, headers=XHR)


@pytest.fixture
def team(linked, monkeypatch):
    """The administration on demand serving its open run, with past the endpoint permission and the step-up of the
    user routes: a standing administrator (root), a temporary administrator, and an account of each kind the
    administration admits, each with a zero-knowledge key to root's vault and a session; and two people."""
    w = linked
    monkeypatch.setattr(endpoint_permissions, "check_endpoint_permission", lambda *a, **k: None)
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    _serve_the_administration(w)
    t = SimpleNamespace(w=w)
    t.root = _admin(w, "root")
    t.temporary = _temporary(w)
    t.managers = {"administrator": _admin(w, "boss", made_at=admin_grants.utcnow() - timedelta(days=40)),
                  "viewer": _granted(w, "viewer", "USER_VIEW"),
                  "manager": _granted(w, "manager", "USER_MANAGE"),
                  "auditor": _auditor(w, "auditor", t.root),
                  "temporary": _temporary(w)}
    t.vault = _vault(w, t.root, "shared")
    for uid in t.managers.values():
        _insert(w, "vault_member_keys", vault_id=t.vault, user_id=uid, encrypted_dek="w", ephemeral_public_key="e",
                key_version=1, is_active=True)
        _session(w, uid)
    return t


def _state(w, uid):
    """What a refused step must leave as it was: the account's row, and every row that goes with its standing and its
    sign-in."""
    def rows(table, **where):
        return sorted((sorted((k, repr(v)) for k, v in r.items()) for r in _rows(w, table, **where)), key=repr)
    devices = [r["id"] for r in _rows(w, "devices", user_id=uid)]
    return {"user": rows("users", id=uid), "keys": rows("vault_member_keys", user_id=uid),
            "sessions": rows("active_sessions", user_id=uid), "grants": rows("auditor_grants", user_id=uid),
            "permissions": rows("user_endpoint_permissions", user_id=uid),
            "admin_grant": rows("admin_grants", user_id=uid), "ssh": rows("user_ssh_keys", user_id=uid),
            "changes": rows("credential_changes", target_user_id=uid),
            "links": rows("password_reset_tokens", user_id=uid),
            "devices": rows("devices", user_id=uid),
            "device_grants": sorted((g for d in devices for g in rows("device_grants", device_id=d)), key=repr),
            "credentials": rows("temporary_credentials", user_id=uid)}


def _refused_and_unchanged(t, actor, method, path, body, uid, sentence):
    """The request from ``actor`` is refused with 403 and ``sentence``, and ``uid``'s rows are as they were."""
    before = _state(t.w, uid)
    answer = _call(t.w, actor, method, path, body)
    assert answer == (403, {"detail": sentence}), (method, path, body, answer)
    assert _state(t.w, uid) == before, (method, path, body)


# --------------------------------------------------------------------------- one test of the target

def test_reaches_a_manager_names_each_account_the_administration_admits(team):
    """An administrator, a holder of a management grant (to view or to manage users), an auditor whose right is
    proposed, active or suspended, and another temporary administrator: yes. A person, one granted something else, and
    one whose auditor right has ended: no."""
    w = team.w
    ended = _auditor(w, "former", team.root, status="revoked")
    other = _granted(w, "uploader", "FILE_UPLOAD")
    active, suspended = _auditor(w, "active", team.root, "active"), _auditor(w, "suspended", team.root, "suspended")
    with w.factory() as db:
        def reaches(uid):
            return run_admins.reaches_a_manager(db, db.get(m.User, uid))
        assert {k: reaches(uid) for k, uid in team.managers.items()} == dict.fromkeys(team.managers, True)
        assert reaches(active) and reaches(suspended) and reaches(team.temporary) and reaches(team.root)
        assert not reaches(_person(w, "ann")) and not reaches(ended) and not reaches(other)
        assert not run_admins.reaches_a_manager(db, None)


# --------------------------------------------------------------------------- standing

def _standing_requests(admin_target):
    """Each request that demotes, deactivates, locks or deletes an account (demoting only an administrator)."""
    out = [("PUT", "/users/{}", {"is_active": False}, UM), ("POST", "/users/{}/toggle-active", None, UM),
           ("POST", "/users/{}/toggle-locked", None, UM), ("PATCH", "/users/{}", {"is_active": False}, ""),
           ("PATCH", "/users/{}", {"is_locked": True}, ""), ("POST", "/users/{}/delete", None, "")]
    if admin_target:
        out += [("PUT", "/users/{}", {"role": "user"}, UM), ("PATCH", "/users/{}/role", {"new_role": "user"}, UM),
                ("PATCH", "/users/{}", {"role": "user"}, "")]
    return [(method, prefix + path, body) for method, path, body, prefix in out]


def test_a_temporary_administrator_cannot_demote_deactivate_lock_or_delete_a_manager(team):
    """Every route that demotes, deactivates, locks or deletes, against an administrator, the holders of a
    management grant, an auditor and another temporary administrator: 403 and the sentence, and nothing changed (the
    account, its zero-knowledge keys, its sessions, its grants). The same requests against a person go ahead, and so
    do they from an administrator with an account of its own."""
    w = team.w
    for kind, uid in team.managers.items():
        admin_target = kind in ("administrator", "temporary")
        for method, path, body in _standing_requests(admin_target):
            _refused_and_unchanged(team, team.temporary, method, path.format(uid), body, uid, run_admins.NO_STANDING)
    # A person: each goes ahead.
    for method, path, body in _standing_requests(False):
        ann = _person(w, "ann-" + uuid.uuid4().hex[:6])
        status, answer = _call(w, team.temporary, method, path.format(ann), body)
        assert status == 200, (method, path, answer)
    # The same requests from an administrator of its own, against a fresh account of each kind.
    for kind in ("administrator", "viewer", "auditor"):
        for method, path, body in _standing_requests(kind == "administrator"):
            name = f"{kind}-" + uuid.uuid4().hex[:6]
            uid = {"administrator": lambda: _admin(w, name), "viewer": lambda: _granted(w, name, "USER_VIEW"),
                   "auditor": lambda: _auditor(w, name, team.root)}[kind]()
            status, answer = _call(w, team.root, method, path.format(uid), body)
            assert status == 200, (kind, method, path, answer)


def test_a_temporary_administrator_cannot_be_turned_back_on(team, capsys):
    """A temporary administrator switched off is turned back on by nobody: an administrator's toggle, the edit routes
    and the host's reactivate are each refused with the sentence, and it stays off. A person is turned back on as
    before."""
    from test_host_accounts import _host, _named
    w = team.w
    off = _temporary(w)
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == off).values(is_active=False))
    name = _rows(w, "users", id=off)[0]["username"]
    for method, path, body in (("POST", f"{UM}/users/{off}/toggle-active", None),
                               ("PUT", f"{UM}/users/{off}", {"is_active": True}),
                               ("PATCH", f"/users/{off}", {"is_active": True})):
        for actor in (team.root, team.temporary):
            _refused_and_unchanged(team, actor, method, path, body, off, run_admins.NOT_TURNED_BACK_ON)
    answer, code, _err = _host(capsys, "reactivate", *_named(name))
    assert code != 0 and run_admins.NOT_TURNED_BACK_ON in answer["error"], answer
    assert _rows(w, "users", id=off)[0]["is_active"] is False
    # A person.
    ann = _person(w, "ann", active=False)
    status, answer = _call(w, team.root, "POST", f"{UM}/users/{ann}/toggle-active")
    assert status == 200 and _rows(w, "users", id=ann)[0]["is_active"] is True, answer


def test_a_temporary_administrator_cannot_unlock_or_turn_back_on_a_manager(team):
    """Standing given back is as much a change as standing taken away: an administrator, the holders of a management
    grant, an auditor and another temporary administrator, locked or switched off, are neither unlocked nor turned
    back on by a temporary administrator, through each route; nothing changes. A person is unlocked and turned back
    on, and an administrator with an account of its own unlocks and turns back on each manager."""
    w = team.w
    t = w.md.tables["users"]
    unlock = (("POST", UM + "/users/{}/toggle-locked", None), ("PATCH", "/users/{}", {"is_locked": False}))
    turn_on = (("POST", UM + "/users/{}/toggle-active", None), ("PUT", UM + "/users/{}", {"is_active": True}),
               ("PATCH", "/users/{}", {"is_active": True}))

    def set_(uid, **values):
        with w.engine.begin() as c:
            c.execute(t.update().where(t.c.id == uid).values(**values))

    for kind, uid in team.managers.items():
        set_(uid, is_locked=True)
        for method, path, body in unlock:
            _refused_and_unchanged(team, team.temporary, method, path.format(uid), body, uid, run_admins.NO_RESTORING)
        set_(uid, is_locked=False, is_active=False)
        # Another temporary administrator is turned back on by nobody, with its own sentence (tested above).
        for method, path, body in (turn_on if kind != "temporary" else ()):
            _refused_and_unchanged(team, team.temporary, method, path.format(uid), body, uid, run_admins.NO_RESTORING)
        set_(uid, is_active=True)
    # A person: unlocked and turned back on by a temporary administrator.
    for method, path, body in unlock:
        ann = _person(w, "ann-" + uuid.uuid4().hex[:6])
        set_(ann, is_locked=True)
        status, answer = _call(w, team.temporary, method, path.format(ann), body)
        assert status == 200 and _rows(w, "users", id=ann)[0]["is_locked"] is False, (method, path, answer)
    for method, path, body in turn_on:
        ann = _person(w, "ann-" + uuid.uuid4().hex[:6], active=False)
        status, answer = _call(w, team.temporary, method, path.format(ann), body)
        assert status == 200 and _rows(w, "users", id=ann)[0]["is_active"] is True, (method, path, answer)
    # An administrator with an account of its own, for each manager but the temporary one.
    for kind, uid in team.managers.items():
        if kind == "temporary":
            continue
        for method, path, body in unlock:
            set_(uid, is_locked=True)
            status, answer = _call(w, team.root, method, path.format(uid), body)
            assert status == 200 and _rows(w, "users", id=uid)[0]["is_locked"] is False, (kind, method, answer)
        for method, path, body in turn_on:
            set_(uid, is_active=False)
            status, answer = _call(w, team.root, method, path.format(uid), body)
            assert status == 200 and _rows(w, "users", id=uid)[0]["is_active"] is True, (kind, method, answer)


# --------------------------------------------------------------------------- roles and administrators

ROLE_ROUTES = (("PATCH", "/users/{}", "role"), ("PUT", UM + "/users/{}", "role"), ("PATCH", UM + "/users/{}/role",
                                                                                     "new_role"))


def test_a_temporary_administrator_cannot_change_roles(team):
    """User to external, external to user, through PATCH, PUT and the role route: 403 and the sentence, the role and
    the permissions as they were. User to administrator: refused as making an administrator. An administrator with an
    account of its own changes each."""
    w = team.w
    for old, new, sentence in (("user", "external", run_admins.NO_ROLE), ("external", "user", run_admins.NO_ROLE),
                               ("user", "admin", run_admins.NO_ADMINISTRATOR)):
        for method, path, field in ROLE_ROUTES:
            uid = _person(w, "p-" + uuid.uuid4().hex[:6], role=m.RoleEnum(old))
            _refused_and_unchanged(team, team.temporary, method, path.format(uid), {field: new}, uid, sentence)
            assert _rows(w, "users", id=uid)[0]["role"] == m.RoleEnum(old)
            status, answer = _call(w, team.root, method, path.format(uid), {field: new})
            assert status == 200 and _rows(w, "users", id=uid)[0]["role"] == m.RoleEnum(new), (method, path, answer)


def test_a_temporary_administrator_may_edit_a_person_without_changing_the_role(team):
    """PATCH and PUT with the person's own role and a new address, as the Edit user dialog sends them: done, the
    address changed and the role kept."""
    w = team.w
    for method, path in (("PATCH", "/users/{}"), ("PUT", UM + "/users/{}")):
        uid = _person(w, "p-" + uuid.uuid4().hex[:6], email="old-" + uuid.uuid4().hex[:6] + "@example.com")
        new = "new-" + uuid.uuid4().hex[:6] + "@example.com"
        status, answer = _call(w, team.temporary, method, path.format(uid),
                               {"role": "user", "email": new, "is_active": True})
        assert status == 200, (method, answer)
        row = _rows(w, "users", id=uid)[0]
        assert (row["email"], row["role"], row["is_active"]) == (new, m.RoleEnum.USER, True)


def test_a_temporary_administrator_cannot_make_an_administrator(team, monkeypatch):
    """A new account with the administrator role, an administrator's invitation, the acceptance of one it made (written
    by hand, as an older release could have), and any promotion: refused with the sentence, nothing made. The same
    from an administrator with an account of its own goes ahead; a person's invitation from it still works."""
    from app.core import invitations
    from test_host_accounts import PEPPER, _accept
    from test_run_admin_link import CHOSEN
    w = team.w
    no = (403, {"detail": run_admins.NO_ADMINISTRATOR})
    body = {"username": "newboss", "email": "newboss@example.com", "password": CHOSEN, "role": "admin"}
    assert _call(w, team.temporary, "POST", "/users", body) == no
    assert _rows(w, "users", username="newboss") == []
    status, answer = _call(w, team.root, "POST", "/users", body)
    assert status == 200 and _rows(w, "users", username="newboss")[0]["role"] == m.RoleEnum.ADMIN, answer
    # Invitations.
    monkeypatch.setattr(api, "_account_policy", lambda db: {"invite_enabled": True, "email_requirement": "optional"})
    monkeypatch.setattr(api, "_fire_action_email", lambda *a, **k: None)
    assert _call(w, team.temporary, "POST", "/invites", {"username": "invited", "role": "admin"}) == no
    assert _rows(w, "account_invitations") == []
    status, answer = _call(w, team.temporary, "POST", "/invites", {"username": "invitee", "role": "user"})
    assert status == 200 and [r["role"] for r in _rows(w, "account_invitations")] == ["user"], answer
    status, answer = _call(w, team.root, "POST", "/invites", {"username": "invited", "role": "admin"})
    assert status == 200, answer
    # The acceptance of an administrator's invitation it made.
    from datetime import datetime
    token, prefix = invitations.mint_invite()
    now = datetime.utcnow()
    _insert(w, "account_invitations", username="accepted", email="accepted@example.com", role="admin",
            token_prefix=prefix, token_hash=invitations.hash_invite_token(token, PEPPER), created_at=now,
            expires_at=now + timedelta(hours=1), created_by=team.temporary)
    with pytest.raises(api.HTTPException) as refused:
        _accept(w, token)
    assert (refused.value.status_code, {"detail": refused.value.detail}) == no
    assert _rows(w, "users", username="accepted") == []
    assert _rows(w, "account_invitations", username="accepted")[0]["accepted_at"] is None
    # Every promotion passes one place, whoever's route asks for it (a provider's approval among them).
    ann = _person(w, "ann")
    with w.factory() as db:
        with pytest.raises(api.HTTPException) as refused:
            api._record_admin_grant(db, db.get(m.User, ann), by=db.get(m.User, team.temporary))
        assert (refused.value.status_code, {"detail": refused.value.detail}) == no
        api._record_admin_grant(db, db.get(m.User, ann), by=db.get(m.User, team.root))


# --------------------------------------------------------------------------- what people may do

def test_a_temporary_administrator_cannot_change_what_people_may_do(team):
    """A grant to a person or to itself, and the revocation of a management grant: 403 and the sentence, the
    permissions as they were. An administrator with an account of its own makes both."""
    w = team.w
    ann, viewer = _person(w, "ann"), team.managers["viewer"]
    for actor_target, method, path, body in (
            (ann, "POST", "/permissions/users/{}/grant", {"endpoint_group": "FILE_UPLOAD"}),
            (team.temporary, "POST", "/permissions/users/{}/grant", {"endpoint_group": "AUDIT_VIEW"}),
            (viewer, "DELETE", "/permissions/users/{}/revoke/USER_VIEW", None)):
        _refused_and_unchanged(team, team.temporary, method, path.format(actor_target), body, actor_target,
                               run_admins.NO_PERMISSIONS)
    status, answer = _call(w, team.root, "POST", f"/permissions/users/{ann}/grant", {"endpoint_group": "FILE_UPLOAD"})
    assert status == 200, answer
    status, answer = _call(w, team.root, "DELETE", f"/permissions/users/{viewer}/revoke/USER_VIEW")
    assert status == 200, answer
    assert "USER_VIEW" not in {r["group_name"] for r in _rows(w, "user_endpoint_permissions", user_id=viewer)}


# --------------------------------------------------------------------------- auditor rights

def test_a_temporary_administrator_cannot_take_part_in_auditor_rights(team):
    """Proposing an auditor right, approving, rejecting and revoking one: 403 and the sentence at each route,
    whatever compliance access says, the grants as they were; and the steps themselves refuse it, whatever route asks.
    An administrator with an account of its own goes on past the refusal, and revokes."""
    from fastapi import HTTPException
    from app.core import auditor_rights
    w = team.w
    ann, auditor = _person(w, "ann"), team.managers["auditor"]
    grant = _rows(w, "auditor_grants", user_id=auditor)[0]["id"]
    requests = (("POST", "/compliance/auditor-grants", {"user_id": str(ann)}, ann),
                ("POST", f"/compliance/auditor-grants/{grant}/approve", None, auditor),
                ("POST", f"/compliance/auditor-grants/{grant}/reject", {"reason": "no"}, auditor),
                ("DELETE", f"/users/{auditor}/auditor", None, auditor))
    for method, path, body, uid in requests:
        _refused_and_unchanged(team, team.temporary, method, path, body, uid, run_admins.NO_AUDITOR_RIGHTS)
    with w.factory() as db:
        temporary, row = db.get(m.User, team.temporary), db.get(m.AuditorGrant, grant)
        for step in (lambda: auditor_rights.propose(db, db.get(m.User, ann), proposer=temporary),
                     lambda: auditor_rights.approve(db, row, approver=temporary),
                     lambda: auditor_rights.reject(db, row, rejecter=temporary, reason="no"),
                     lambda: auditor_rights.revoke(db, row, actor=temporary)):
            with pytest.raises(HTTPException) as refused:
                step()
            assert (refused.value.status_code, refused.value.detail) == (403, run_admins.NO_AUDITOR_RIGHTS)
        db.rollback()
    for method, path, body, _uid in requests[:3]:
        assert _call(w, team.root, method, path, body)[1] != {"detail": run_admins.NO_AUDITOR_RIGHTS}
    status, answer = _call(w, team.root, "DELETE", f"/users/{auditor}/auditor")
    assert status == 200 and _rows(w, "auditor_grants", user_id=auditor)[0]["status"] == "revoked", answer


# --------------------------------------------------------------------------- a log-pull token

def test_a_temporary_administrator_cannot_mint_a_log_token(team):
    """A log-pull token signs in to the logs after the run: refused with the sentence, none written. An administrator
    with an account of its own mints one."""
    w = team.w
    body = {"name": "pull", "scope": ["web"]}
    assert _call(w, team.temporary, "POST", "/settings/logs", body) == (403, {"detail": run_admins.NO_LOG_TOKEN})
    assert _rows(w, "log_pull_tokens") == []
    status, answer = _call(w, team.root, "POST", "/settings/logs", body)
    assert status == 200 and len(_rows(w, "log_pull_tokens")) == 1, answer


# --------------------------------------------------------------------------- sign-in details

def _passkey(w, uid):
    import os
    from datetime import datetime
    return _insert(w, "webauthn_credentials", user_id=uid, credential_id=os.urandom(16), public_key_cose=b"key",
                   cose_alg=-7, label="laptop", created_at=datetime.utcnow())


RESETS = (("PATCH", "/users/{}", {"password": "Another-Passw0rd!77"}), ("POST", "/users/{}/reset-link", None),
          ("POST", "/users/{}/second-factor/reset", None))


# Someone's SFTP access turned off (which ends their SFTP sessions too), and its password sign-in.
SFTP = ({"sftp_enabled": False}, {"sftp_password_auth": False})


def _sign_in_requests(w, uid, *, sftp=True, confirm=False):
    """Each request that changes someone else's sign-in details: the password, a reset link (made, or sent by email
    where no email is set up, so the refusal comes before that is checked), the second factor, the address (by PATCH
    and by PUT), a passkey's removal; with ``confirm``, a confirmation of the address it holds (only an account that
    is neither an administrator's nor an auditor's may have one); and, with ``sftp``, their SFTP access (SFTP)."""
    email = _rows(w, "users", id=uid)[0]["email"]
    return (*((method, path.format(uid), body) for method, path, body in RESETS),
            ("POST", f"/users/{uid}/send-reset-link", None),
            ("PATCH", f"/users/{uid}", {"email": "changed-" + uuid.uuid4().hex[:6] + "@example.com"}),
            ("PUT", f"{UM}/users/{uid}", {"email": "changed-" + uuid.uuid4().hex[:6] + "@example.com"}),
            ("DELETE", f"/users/{uid}/passkeys/{_passkey(w, uid)}", None),
            *((("PATCH", f"/users/{uid}", {"confirm_email": email}),) if confirm else ()),
            *((("PATCH", f"/users/{uid}", dict(body)) for body in SFTP) if sftp else ()))


def test_a_temporary_administrator_cannot_change_a_managers_sign_in_details(team):
    """Against an administrator, the holders of a management grant and an auditor: the password, a reset link (made
    or sent), the second factor, the address (and its confirmation, for the holders of a grant) and a passkey's
    removal are each refused with the sentence that names the host, and their SFTP access with the sentence that names
    the person; nothing changed (no change recorded, no link, the passkey kept, the SFTP flags and the sessions as
    they were). Against another temporary administrator its SFTP access too (its other details answer that nobody but
    itself changes them, below). A person's SFTP access is changed by it, and a manager's by an administrator with an
    account of its own."""
    w = team.w
    for kind, uid in team.managers.items():
        for method, path, body in _sign_in_requests(w, uid, sftp=True, confirm=kind in ("viewer", "manager")):
            if body in SFTP:
                _refused_and_unchanged(team, team.temporary, method, path, body, uid, run_admins.NO_SFTP_ACCESS)
            elif kind != "temporary":
                _refused_and_unchanged(team, team.temporary, method, path, body, uid, run_admins.NO_SIGN_IN_DETAILS)
        assert [r["retired_at"] for r in _rows(w, "webauthn_credentials", user_id=uid)] == [None]
        assert _live(w, uid) == [True]
    for actor, uid in ((team.temporary, _person(w, "ann")), (team.root, team.managers["administrator"])):
        _session(w, uid)
        for body in SFTP:
            status, answer = _call(w, actor, "PATCH", f"/users/{uid}", body)
            (field, value), = body.items()
            assert status == 200 and _rows(w, "users", id=uid)[0][field] is value, (body, answer)


# Someone's SFTP access turned back on, and its password sign-in, where both were off.
SFTP_ON = ({"sftp_enabled": True}, {"sftp_password_auth": True})


def test_a_temporary_administrator_cannot_turn_a_managers_sftp_access_on(team):
    """A manager whose SFTP access an administrator turned off, password sign-in too: the temporary administrator
    turning either back on is refused with the sentence that names the person, against an administrator, the holders
    of a management grant, an auditor and another temporary administrator; the flags stay off. A person's are turned
    on by it, and a manager's by an administrator with an account of its own."""
    w = team.w
    t = w.md.tables["users"]

    def off(uid):
        with w.engine.begin() as c:
            c.execute(t.update().where(t.c.id == uid).values(sftp_enabled=False, sftp_password_auth=False))

    for kind, uid in team.managers.items():
        off(uid)
        for body in SFTP_ON:
            _refused_and_unchanged(team, team.temporary, "PATCH", f"/users/{uid}", dict(body), uid,
                                   run_admins.NO_SFTP_ACCESS)
        row = _rows(w, "users", id=uid)[0]
        assert (row["sftp_enabled"], row["sftp_password_auth"]) == (False, False), kind
    for actor, uid in ((team.temporary, _person(w, "ann")), (team.root, team.managers["administrator"])):
        off(uid)
        for body in SFTP_ON:
            status, answer = _call(w, actor, "PATCH", f"/users/{uid}", dict(body))
            (field, value), = body.items()
            assert status == 200 and _rows(w, "users", id=uid)[0][field] is value, (body, answer)


@pytest.mark.parametrize("promotion", ["administrator", "management grant"])
def test_an_account_promoted_while_its_sftp_change_waits_for_its_turn_is_refused(team, monkeypatch, promotion):
    """A person whom another administrator promotes after the temporary administrator's request read the account and
    before that request takes the account's turn at its sessions (committed by another connection, as a promotion to
    administrator, which takes the same turn, is committed before the turn passes on): the SFTP change is asked again
    in the turn and refused with the sentence, the flags and the sessions as they were. Without the promotion the same
    request goes ahead."""
    from app.core import endpoint_permissions
    w = team.w
    t = w.md.tables["users"]
    ann, bob = _person(w, "ann"), _person(w, "bob")
    for uid in (ann, bob):
        _session(w, uid)
    real, promoted = api._sessions_turn, []

    def turn(db, user_id):
        if user_id == ann and not promoted:
            if promotion == "administrator":
                with w.engine.begin() as c:
                    c.execute(t.update().where(t.c.id == ann).values(role=m.RoleEnum.ADMIN))
            else:
                with w.factory() as other:
                    endpoint_permissions.grant_endpoint_permission(str(ann), "USER_MANAGE", other, commit=True)
            promoted.append(user_id)
        return real(db, user_id)
    monkeypatch.setattr(api, "_sessions_turn", turn)
    assert _rows(w, "users", id=ann)[0]["sftp_enabled"] is True
    answer = _call(w, team.temporary, "PATCH", f"/users/{ann}", {"sftp_enabled": False})
    assert promoted == [ann] and answer == (403, {"detail": run_admins.NO_SFTP_ACCESS}), answer
    assert _rows(w, "users", id=ann)[0]["sftp_enabled"] is True and _live(w, ann) == [True]
    status, answer = _call(w, team.temporary, "PATCH", f"/users/{bob}", {"sftp_enabled": False})
    assert status == 200 and _rows(w, "users", id=bob)[0]["sftp_enabled"] is False, answer


def test_a_temporary_administrator_may_reset_a_persons_password_and_second_factor(team):
    """A person's password, reset link and second factor, each the first change to that person's sign-in details in
    14 days: made, recorded under its name."""
    w = team.w
    name = _rows(w, "users", id=team.temporary)[0]["username"]
    for method, path, body in RESETS:
        ann = _person(w, "ann-" + uuid.uuid4().hex[:6], email="a-" + uuid.uuid4().hex[:6] + "@example.com")
        status, answer = _call(w, team.temporary, method, path.format(ann), body)
        assert status == 200, (path, answer)
        (change,) = _rows(w, "credential_changes", target_user_id=ann)
        assert (change["status"], change["requested_by_name"]) == ("made", name), change
    # A reset link sent by email goes past the refusal to what sending needs (no email is set up here).
    ann = _person(w, "ann-" + uuid.uuid4().hex[:6], email="a-" + uuid.uuid4().hex[:6] + "@example.com")
    status, answer = _call(w, team.temporary, "POST", f"/users/{ann}/send-reset-link")
    assert (status, answer["detail"]) == (400, "Email is not configured. Add a sending profile in Settings -> Email "
                                                "first."), answer


def test_a_temporary_administrators_second_change_is_refused_at_once(team):
    """A person's password set by the temporary administrator, then their address: the second change within 14 days
    is refused at once (409), not held, though another administrator could approve it; its sentence names the host.
    The same second change from an administrator of its own is held for approval. (Under the personal profile the
    first is refused already: tests/test_run_admin_kept_from_people.py.)"""
    w = team.w
    for actor in (team.temporary, team.root):
        ann = _person(w, "ann-" + uuid.uuid4().hex[:6], email="a-" + uuid.uuid4().hex[:6] + "@example.com")
        name = _rows(w, "users", id=ann)[0]["username"]
        assert _call(w, actor, "PATCH", f"/users/{ann}", {"password": "Another-Passw0rd!77"})[0] == 200
        before = _state(w, ann)
        status, answer = _call(w, actor, "PATCH", f"/users/{ann}", {"email": "b-" + uuid.uuid4().hex[:6] + "@x.org"})
        if actor == team.root:
            assert status == 202 and len(_rows(w, "credential_changes", target_user_id=ann)) == 2, answer
            continue
        assert status == 409, answer
        assert answer["detail"].endswith(f"already changed {name}'s sign-in details on "
                                         f"{api._cc_date(_rows(w, 'credential_changes', target_user_id=ann)[0]['applied_at'])}. "
                                         + run_admins.NO_SECOND_CHANGE), answer
        assert answer["detail"].startswith("You already changed"), answer
        assert _state(w, ann) == before
        refused = [r["details"] for r in _rows(w, "audit_logs", action="credential_change_refused")]
        assert refused[-1]["reason"] == run_admins.SECOND_CHANGE_REASON


def test_no_one_else_changes_a_temporary_administrators_sign_in_details(team, capsys):
    """Its password is set by its one-time link only: an administrator of its own, another temporary administrator and
    the host's reset-password and reset-second-factor are each refused, and nothing changed. Its own change of its own
    details goes on as anyone's does."""
    from test_host_accounts import _host, _named
    w = team.w
    uid = team.managers["temporary"]
    name = _rows(w, "users", id=uid)[0]["username"]
    for actor in (team.root, team.temporary):
        for method, path, body in _sign_in_requests(w, uid, sftp=False):
            _refused_and_unchanged(team, actor, method, path, body, uid, run_admins.ITS_PASSWORD)
    before = _state(w, uid)
    for action in ("reset-password", "reset-second-factor"):
        answer, code, _err = _host(capsys, action, *_named(name))
        assert code == 2 and answer["error"].startswith(run_admins.ITS_PASSWORD), (action, answer)
    assert _state(w, uid) == before


# --------------------------------------------------------------------------- sessions and SSH keys

KEY = "AAAAC3NzaC1lZDI1NTE5AAAAIOFfh0bRCDA5xUbMEmGQ4h3gXmHtiVuLb2NlbDqRt9Bm"


def _ssh_key(w, uid):
    return _insert(w, "user_ssh_keys", user_id=uid, name="laptop", key_type="ssh-ed25519",
                   public_key=f"ssh-ed25519 {KEY} laptop", fingerprint="SHA256:" + uuid.uuid4().hex)


def _live(w, uid):
    return [r["is_active"] and not r["revoked"] for r in _rows(w, "active_sessions", user_id=uid)]


def _device_of(w, uid, vault=None, *, suspended=False):
    """A device of ``uid``, written by hand as a registration writes one, granted ``vault`` when one is given: its id."""
    from app.core.security import generate_device_secret, hash_device_secret
    device = _insert(w, "devices", user_id=uid, label="laptop", secret_hash=hash_device_secret(generate_device_secret()),
                     epoch=1, is_active=True, suspended=suspended)
    if vault is not None:
        _insert(w, "device_grants", device_id=device, vault_id=vault, is_active=True)
    return device


def _credential_of(w, uid):
    """A temporary credential of ``uid`` with a live session, written by hand as a mint and its sign-in write them:
    (its id, its name)."""
    from datetime import datetime
    from app.core.security import hash_password
    from app.core.session_hash_utils import hash_session_token
    name, now = "temp_" + uuid.uuid4().hex[:12], datetime.utcnow()
    cred = _insert(w, "temporary_credentials", user_id=uid, temp_username=name, credential_hash=hash_password("x"),
                   created_at=now, expires_at=now + timedelta(hours=1), deactivate_at=now + timedelta(minutes=30),
                   is_active=True, is_used=True)
    _insert(w, "active_sessions", session_token=hash_session_token(uuid.uuid4().hex), user_id=uid,
            temp_credential_id=cred, ip_address="198.51.100.7", is_active=True, revoked=False)
    return cred, name


def _sign_in_ends(w, uid, vault):
    """Each request that ends a sign-in of ``uid``'s other than its account's sessions, against a device or a temporary
    credential of its own made for it: a device revoked, deleted, or its grant revoked; a temporary credential
    deactivated, deleted or its sessions ended, by either route that does it."""
    device = lambda: _device_of(w, uid, vault)  # noqa: E731
    cred = lambda: _credential_of(w, uid)  # noqa: E731
    return (("POST", f"/devices/{device()}/revoke"), ("DELETE", f"/devices/{device()}"),
            ("POST", f"/devices/{device()}/grants/{vault}/revoke"),
            ("POST", f"/temp-creds/{cred()[1]}/deactivate"), ("POST", f"/temp-creds/{cred()[1]}/delete"),
            ("POST", f"/temp-creds/{cred()[1]}/terminate-sessions"),
            ("POST", f"{UM}/temp-credentials/{cred()[0]}/deactivate"), ("DELETE", f"{UM}/temp-credentials/{cred()[0]}"))


def test_a_temporary_administrator_cannot_end_a_managers_sessions(team):
    """Against an administrator, the holders of a management grant, an auditor and another temporary administrator:
    ending their sessions is refused with the sentence that names sessions; revoking or deleting a device of theirs or
    its grant, and deactivating or deleting a temporary credential of theirs or ending its sessions, with the one that
    names sign-ins (a device signs in with no session of the account); their sessions,
    devices, grants and credentials as they were. Against a person: each done. From an administrator of its own,
    against a manager: each done."""
    w = team.w
    for kind, uid in team.managers.items():
        _refused_and_unchanged(team, team.temporary, "POST", f"/users/{uid}/terminate-sessions", None, uid,
                               run_admins.NO_SESSIONS)
        assert _live(w, uid) == [True]
        for method, path in _sign_in_ends(w, uid, team.vault):
            _refused_and_unchanged(team, team.temporary, method, path, None, uid, run_admins.NO_SIGN_INS)
        assert _live(w, uid) == [True] * 6, kind
        assert [r["is_active"] for r in _rows(w, "devices", user_id=uid)] == [True] * 3, kind
        assert [r["is_active"] for r in _rows(w, "temporary_credentials", user_id=uid)] == [True] * 5, kind
    ann = _person(w, "ann")
    _session(w, ann)
    assert _call(w, team.temporary, "POST", f"/users/{ann}/terminate-sessions")[0] == 200
    assert _live(w, ann) == [False]
    boss = team.managers["administrator"]
    assert _call(w, team.root, "POST", f"/users/{boss}/terminate-sessions")[0] == 200
    assert _live(w, boss) == [False] * 6
    # A person's devices and credentials, by the temporary administrator; a manager's, by an administrator of its own:
    # each request done, and what it ends changed.
    for actor, uid in ((team.temporary, ann), (team.root, boss)):
        for method, path in _sign_in_ends(w, uid, team.vault):
            before = _state(w, uid)
            status, answer = _call(w, actor, method, path)
            assert status == 200 and _state(w, uid) != before, (method, path, answer)


def test_only_its_owner_restores_a_suspended_device(team):
    """Restoring a suspended device shows a new secret for it, so only its owner restores it. A suspended device of a
    person, of an administrator and of another temporary administrator: the temporary administrator and an
    administrator with an account of its own are each answered as for a device that does not exist, and the device
    stays suspended with its secret. The owner restores it and is shown the new secret, once."""
    from app.core.security import hash_device_secret
    w = team.w
    for owner in (_person(w, "ann"), team.managers["administrator"], team.managers["temporary"]):
        device = _device_of(w, owner, suspended=True)
        for actor in (team.temporary, team.root):
            before = _state(w, owner)
            answer = _call(w, actor, "POST", f"/devices/{device}/restore")
            assert answer == (404, {"detail": "Device not found"}), (owner, actor, answer)
            assert _state(w, owner) == before
        status, answer = _call(w, owner, "POST", f"/devices/{device}/restore")
        assert status == 200 and answer["rotated"] is True and answer["secret"], answer
        (row,) = _rows(w, "devices", id=device)
        assert row["suspended"] is False and row["secret_hash"] == hash_device_secret(answer["secret"])


def test_restoring_a_device_from_the_page_asks_again_before_a_secret_is_made(team, monkeypatch):
    """The answer carries a secret that signs the device in, from anywhere. A session the browser's cookie holds gives
    the step-up registering a device takes; until then nothing of the device changes, and there is nothing to ask for
    a device that is not suspended. A client that sends its own token is not asked."""
    from fastapi import HTTPException
    asked, page = [], [True]

    def check(db, user, request):
        asked.append((user.id, request.url.path))
        raise HTTPException(status_code=403, detail={"second_factor_required": True, "action": "asked"})

    monkeypatch.setattr(api, "_page_device_step_up", check)
    monkeypatch.setattr(api, "_a_page_session", lambda request: page[0])
    w = team.w
    owner = _person(w, "ann")
    device, live = _device_of(w, owner, suspended=True), _device_of(w, owner)
    path, before = f"/devices/{device}/restore", _state(w, owner)
    status, answer = _call(w, owner, "POST", path)
    assert status == 403 and answer["detail"]["second_factor_required"] is True and asked == [(owner, path)]
    assert _call(w, owner, "POST", f"/devices/{live}/restore")[0] == 409 and len(asked) == 1
    assert _state(w, owner) == before

    monkeypatch.setattr(api, "_page_device_step_up", lambda db, user, request: asked.append("given"))
    status, answer = _call(w, owner, "POST", path)
    assert status == 200 and answer["secret"] and asked[1:] == ["given"]
    assert _state(w, owner) != before

    page[0] = False                                 # a client that signed in itself, with a token of its own
    status, answer = _call(w, owner, "POST", f"/devices/{_device_of(w, owner, suspended=True)}/restore")
    assert status == 200 and answer["secret"] and asked[1:] == ["given"]


def test_a_temporary_administrator_cannot_remove_a_managers_ssh_key(team):
    """The same targets: 403 and the sentence, the key kept. A person's key: removed. A manager's key, by an
    administrator of its own: removed."""
    w = team.w
    for kind in ("administrator", "viewer", "auditor"):
        uid = team.managers[kind]
        key = _ssh_key(w, uid)
        _refused_and_unchanged(team, team.temporary, "DELETE", f"/users/{uid}/ssh-keys/{key}", None, uid,
                               run_admins.NO_SSH_KEY_REMOVAL)
        assert [r["id"] for r in _rows(w, "user_ssh_keys", user_id=uid)] == [key]
    ann = _person(w, "ann")
    key = _ssh_key(w, ann)
    assert _call(w, team.temporary, "DELETE", f"/users/{ann}/ssh-keys/{key}")[0] == 200
    assert _rows(w, "user_ssh_keys", user_id=ann) == []
    boss = team.managers["administrator"]
    key = _rows(w, "user_ssh_keys", user_id=boss)[0]["id"]
    assert _call(w, team.root, "DELETE", f"/users/{boss}/ssh-keys/{key}")[0] == 200
    assert _rows(w, "user_ssh_keys", user_id=boss) == []


def test_a_temporary_administrator_cannot_add_an_ssh_key(team, monkeypatch):
    """A key for a person, for a manager or for itself: 403 and the sentence, on every deployment (under the personal
    profile too, where SFTP is off and the refusal is still its own), and no key written. The person adds their own,
    once they gave their password again, and an administrator of its own adds one for them."""
    from app.core import deployment_profile
    w = team.w
    ann = _person(w, "ann")
    body = {"name": "laptop", "public_key": f"ssh-ed25519 {KEY} laptop"}
    for uid in (ann, team.managers["administrator"], team.temporary):
        _refused_and_unchanged(team, team.temporary, "POST", f"/users/{uid}/ssh-keys", body, uid,
                               run_admins.NO_SSH_KEY)
    with monkeypatch.context() as personal:
        personal.setattr(deployment_profile, "sftp_closed", lambda: True)
        _refused_and_unchanged(team, team.temporary, "POST", f"/users/{ann}/ssh-keys", body, ann,
                               run_admins.NO_SSH_KEY)
    status, answer = _call(w, ann, "POST", f"/users/{ann}/ssh-keys", body)
    assert status == 403 and answer["detail"]["action"] == "account.ssh_key.add", answer
    assert _rows(w, "user_ssh_keys") == []
    monkeypatch.setattr(api, "_own_ssh_key_step_up", lambda *a, **k: None)
    status, answer = _call(w, ann, "POST", f"/users/{ann}/ssh-keys", body)
    assert status == 200 and len(_rows(w, "user_ssh_keys", user_id=ann)) == 1, answer
    bo = _person(w, "bo")
    status, answer = _call(w, team.root, "POST", f"/users/{bo}/ssh-keys", body)
    assert status == 200 and len(_rows(w, "user_ssh_keys", user_id=bo)) == 1, answer


# --------------------------------------------------------------------------- sign-in providers

def _providers(w, ann):
    """A provider that is on, with a group mapping, an identity a refusal holds and a held administrator request; and
    a draft. Written by hand."""
    from datetime import datetime
    now = datetime.utcnow()
    on = _insert(w, "sso_providers", state="enabled", kind="oidc", name="contoso", sort_order=0,
                 show_on_sign_in=True, private_network=False, token_auth="client_secret_basic",
                 scopes="openid profile email", created_at=now, updated_at=now)
    draft = _insert(w, "sso_providers", state="draft", kind="oidc", name="draft-one", sort_order=1,
                    show_on_sign_in=False, private_network=False, token_auth="client_secret_basic",
                    scopes="openid profile email", created_at=now, updated_at=now)
    mapping = _insert(w, "sso_group_mappings", provider_id=on, provider_group="staff", role="user")
    identity = _insert(w, "external_identities", user_id=ann, provider_id=on, issuer="https://idp.example",
                       subject="s-1", subject_source="oidc:sub", linked_at=now, linked_by="admin",
                       refused_at=now)
    asked = _insert(w, "sso_admin_requests", user_id=ann, provider_id=on, provider_group="admins",
                    requested_at=now, expires_at=now + timedelta(days=7), state="held")
    return SimpleNamespace(on=on, draft=draft, mapping=mapping, identity=identity, asked=asked)


SSO_TABLES = ("sso_providers", "sso_group_mappings", "external_identities", "sso_admin_requests")


def test_a_temporary_administrator_cannot_change_sign_in_providers(team, monkeypatch):
    """Every write route of the provider and administrator-request routers, on a standard deployment: refused with the
    sentence before the step-up is asked, nothing written. An administrator of its own goes on to the step-up (stood
    in for here by a refusal of its own), past the temporary administrator's refusal."""
    from fastapi import HTTPException
    from app.core import fixed_step_up
    from app.core.config import settings
    w = team.w
    monkeypatch.setattr(settings, "admin_surface", "combined")
    asked = []

    def step_up(db, user, request, action):
        asked.append(action)
        raise HTTPException(status_code=428, detail="step-up")
    monkeypatch.setattr(fixed_step_up, "enforce", step_up)
    p = _providers(w, _person(w, "ann"))
    base, mapped = f"/admin/sso/providers/{p.on}", f"/admin/sso/providers/{p.on}/group-mappings/{p.mapping}"
    writes = (("POST", "/admin/sso/providers", {"name": "fabrikam"}),
              ("PATCH", base, {"label": "Sign in with Contoso"}),
              ("POST", f"{base}/state", {"state": "disabled"}),
              ("DELETE", f"/admin/sso/providers/{p.draft}", None),
              ("POST", f"{base}/group-mappings", {"provider_group": "finance", "role": "user"}),
              ("PATCH", mapped, {"role": "external"}),
              ("DELETE", mapped, None),
              ("POST", f"/admin/sso/admin-requests/{p.asked}/approve", None),
              ("POST", f"/admin/sso/admin-requests/{p.asked}/deny", None),
              ("POST", f"/admin/sso/identities/{p.identity}/clear-refusal", None),
              ("DELETE", f"/admin/sso/identities/{p.identity}", None))
    # A test sign-in at a provider, started and finished: it asks no step-up, and writes its summary on the provider.
    tests = (("POST", f"{base}/test/start", {"verifier_hash": "a" * 64}),
             ("POST", f"{base}/test/finish", {"code": "c" * 43, "verifier": "v" * 43}))
    before = {table: _rows(w, table) for table in SSO_TABLES}
    for method, path, body in writes + tests:
        answer = _call(w, team.temporary, method, path, body)
        assert answer == (403, {"detail": run_admins.NO_PROVIDERS}), (method, path, answer)
    assert asked == [] and {table: _rows(w, table) for table in SSO_TABLES} == before
    for method, path, body in writes:
        status, answer = _call(w, team.root, method, path, body)
        assert answer != {"detail": run_admins.NO_PROVIDERS}, (method, path, answer)
        assert status == 428 or "admin-requests" in path, (method, path, status, answer)
    assert len(asked) >= 9
    # The provider holds no connection yet, and no test was started: an administrator of its own is answered so, past
    # the temporary administrator's refusal (the finish looks for the test's handover, which is not there, or not
    # reachable offline).
    status, answer = _call(w, team.root, *tests[0])
    assert (status, answer["detail"]["reason"]) == (409, "not_configured"), answer
    status, answer = _call(w, team.root, *tests[1])
    assert status in (400, 404, 410, 503) and answer != {"detail": run_admins.NO_PROVIDERS}, (status, answer)
    assert {table: _rows(w, table) for table in SSO_TABLES}["sso_providers"] == before["sso_providers"]


# --------------------------------------------------------------------------- nothing that waits past its run

def _stepping_up(monkeypatch):
    """The fixed step-up stood in for by a refusal of its own (428), each one asked recorded."""
    from fastapi import HTTPException
    from app.core import fixed_step_up
    asked = []

    def step_up(db, user, request, action):
        asked.append(action)
        raise HTTPException(status_code=428, detail="step-up")
    monkeypatch.setattr(fixed_step_up, "enforce", step_up)
    return asked


def test_a_temporary_administrator_asks_for_nothing_that_waits(team, monkeypatch):
    """A change that deletes records sooner waits at least a day, and its run at most two hours: asked by a temporary
    administrator it is refused before anything is written, and a change waiting already is not superseded by it. A
    change that does not delete sooner still applies at once. An erase and a removal of the values kept under earlier
    recording levels are refused at their routes, before the step-up, and by the steps themselves. An administrator
    of its own asks for each."""
    from fastapi import HTTPException
    from app.core import audit_privacy, audit_value_removal, person_erase, setting_changes
    from app.core import settings_registry as registry
    from app.core.working_records import NOTIFICATION_DAYS_KEY as KEY
    w = team.w
    with w.factory() as db:
        registry.store(db, KEY, 60, by_id=team.root, by_name="root")
        db.commit()
    with w.factory() as db:
        assert setting_changes.request(db, KEY, 40, actor=db.get(m.User, team.root)).status == "pending"
        db.commit()
    waiting = _rows(w, "managed_setting_changes")
    with w.factory() as db:
        with pytest.raises(HTTPException) as refused:
            setting_changes.request(db, KEY, 30, actor=db.get(m.User, team.temporary))
        assert (refused.value.status_code, refused.value.detail) == (403, run_admins.NO_SOONER)
        db.rollback()
    assert _rows(w, "managed_setting_changes") == waiting and _rows(w, "managed_settings", key=KEY)[0]["value"] == 60
    # A change that keeps records longer applies at once.
    with w.factory() as db:
        assert setting_changes.request(db, KEY, 90, actor=db.get(m.User, team.temporary)).status == "applied"
        db.commit()
    assert _rows(w, "managed_settings", key=KEY)[0]["value"] == 90
    # An erase, and a removal of recorded values.
    asked = _stepping_up(monkeypatch)
    levels = {key: "full" for key in audit_privacy.POLICY_KEYS}
    for path, body, sentence in (("/settings/erase-requests", {"name": "ann"}, run_admins.NO_ERASE),
                                 ("/settings/value-removals", {"levels": levels}, run_admins.NO_VALUE_REMOVAL)):
        assert _call(w, team.temporary, "POST", path, body) == (403, {"detail": sentence})
        assert asked == []
    assert _rows(w, "erase_requests") == [] and _rows(w, "audit_value_removals") == []
    with w.factory() as db:
        temporary = db.get(m.User, team.temporary)
        with pytest.raises(person_erase.Refused, match=run_admins.NO_ERASE):
            person_erase.request(None, "ann", temporary)
        with pytest.raises(audit_value_removal.Refused, match=run_admins.NO_VALUE_REMOVAL):
            audit_value_removal.request(None, temporary)
    # From an administrator of its own: on to the step-up, and a reduction waits.
    for path, body in (("/settings/erase-requests", {"name": "ann"}), ("/settings/value-removals", {"levels": levels})):
        assert _call(w, team.root, "POST", path, body) == (428, {"detail": "step-up"})
    with w.factory() as db:
        assert setting_changes.request(db, KEY, 30, actor=db.get(m.User, team.root)).status == "pending"


def test_a_temporary_administrator_cannot_place_a_legal_hold(team, monkeypatch):
    """A legal hold keeps what is deleted from its vaults until another person confirms or releases it, or it lapses:
    placed by a temporary administrator it would stand past its run. It is refused with the sentence, before the
    step-up, and no case or hold is made (the refusal is recorded, as every refused hold step is). An administrator of
    its own goes on to the step-up."""
    from app.core import legal_holds as holds
    w = team.w
    assert holds.access_enabled()
    asked = _stepping_up(monkeypatch)
    body = {"vault_ids": [str(_vault(w, _person(w, "ann"), "ann's"))], "purpose": holds.PURPOSES[0],
            "legal_basis": "legal_obligation", "justification": "A court asked us to keep these records for now.",
            "owner_note": "What is deleted from your vault is kept while the hold stands."}
    answer = _call(w, team.temporary, "POST", "/compliance/holds", body)
    assert answer == (403, {"detail": {"reason": holds.TEMPORARY, "text": run_admins.NO_HOLD}}), answer
    assert asked == []
    assert _rows(w, "compliance_cases") == [] and _rows(w, "legal_hold_vaults") == []
    assert [(r["status"], r["user_id"], r["details"]["reason"]) for r in _rows(w, "audit_logs", action="hold_placed")
            ] == [("failure", team.temporary, holds.TEMPORARY)]
    with w.factory() as db:
        assert holds.may_place(db, db.get(m.User, team.temporary)) == holds.TEMPORARY
        assert holds.may_place(db, db.get(m.User, team.root)) is None
        with pytest.raises(holds.HoldRefused) as refused:
            holds.place_hold_only(db, db.get(m.User, team.temporary), body["vault_ids"], purpose=body["purpose"],
                                  legal_basis=body["legal_basis"], justification=body["justification"],
                                  owner_note=body["owner_note"])
        assert (refused.value.reason, refused.value.code) == (holds.TEMPORARY, 403)
        db.rollback()
    assert _rows(w, "compliance_cases") == [] and _rows(w, "legal_hold_vaults") == []
    assert _call(w, team.root, "POST", "/compliance/holds", body) == (428, {"detail": "step-up"})
    assert asked == ["compliance.hold.place"]


def test_a_temporary_administrator_cannot_mark_a_detection_expected(team, monkeypatch):
    """A detection marked expected is kept from alerts and email for days, long past a run, and could keep quiet what
    the run itself sets off: marked by a temporary administrator it is refused with the sentence, before the step-up,
    and nothing is written, by the route and by the step itself. Removing an entry stays its to do (on to the
    step-up). An administrator of its own goes on to the step-up to mark one."""
    from fastapi import HTTPException
    from app.core import tripwire, tripwire_expected
    w = team.w
    asked = _stepping_up(monkeypatch)
    detector = next(iter(tripwire.load_detectors()))
    body = {"detector": detector, "match": {"decoy_id": "env-decoy"}, "reason": "a support visit", "days": 7}
    audit = len(_rows(w, "audit_logs"))
    assert _call(w, team.temporary, "POST", "/detection/expected", body) == (403, {"detail": run_admins.NO_EXPECTED})
    assert asked == [] and _rows(w, "tripwire_expected") == [] and len(_rows(w, "audit_logs")) == audit
    with w.factory() as db:
        with pytest.raises(HTTPException) as refused:
            tripwire_expected.add(db, detector_id=detector, match=body["match"], reason=body["reason"], days=7,
                                  actor=db.get(m.User, team.temporary))
        assert (refused.value.status_code, refused.value.detail) == (403, run_admins.NO_EXPECTED)
        db.rollback()
    assert _rows(w, "tripwire_expected") == [] and len(_rows(w, "audit_logs")) == audit
    assert _call(w, team.root, "POST", "/detection/expected", body) == (428, {"detail": "step-up"})
    assert asked == [tripwire.MODE_STEP_UP]
    with w.factory() as db:
        entry = tripwire_expected.add(db, detector_id=detector, match=body["match"], reason=body["reason"], days=7,
                                      actor=db.get(m.User, team.root))
        db.commit()
        entry = entry.id
    assert _call(w, team.temporary, "DELETE", f"/detection/expected/{entry}") == (428, {"detail": "step-up"})
    assert asked == [tripwire.MODE_STEP_UP] * 2


def test_an_account_it_made_stands_after_it_and_a_link_it_gave_out_stops(team):
    """What the README and the hardening guide list as standing after a temporary administrator: an account it made
    with a password it chose signs in with that password once its account is switched off at the end of the run, and
    any administrator can deactivate it; a reset link it gave out works during the run and stops once it is switched
    off (its maker may no longer make it), recorded as refused."""
    from app.core.security import verify_password
    from test_run_admin_close import _close, _switch_off_left
    from test_run_admin_link import UNKNOWN, _check
    w = team.w
    ann = _person(w, "ann", email="ann@example.com")
    status, answer = _call(w, team.temporary, "POST", f"/users/{ann}/reset-link")
    assert status == 200, answer
    token = answer["reset_link"].split("reset=")[1]
    assert _check(w, token) == (200, {"username": "ann"})
    password = "Chosen-By-It-" + uuid.uuid4().hex[:8]
    status, answer = _call(w, team.temporary, "POST", "/users",
                           {"username": "bob", "email": "bob@example.com", "password": password, "role": "user"})
    assert status == 200, answer
    _close(w)
    _switch_off_left(w)
    assert [r["is_active"] for r in _rows(w, "users", id=team.temporary)] == [False]
    assert _check(w, token) == (404, UNKNOWN)
    assert [(r["resource_id"], r["details"]["reason"]) for r in _rows(w, "audit_logs",
                                                                     action="password_reset_link_refused")] == [
        (str(ann), "maker_inactive")]
    (bob,) = _rows(w, "users", username="bob")
    assert bob["is_active"] and verify_password(password, bob["password_hash"])
    assert _call(w, team.root, "POST", f"{UM}/users/{bob['id']}/toggle-active")[0] == 200
    assert _rows(w, "users", username="bob")[0]["is_active"] is False


def test_a_password_it_reset_signs_in_after_it_until_the_person_changes_it(team):
    """What the README and the hardening guide list beside the accounts it made: a person's password the temporary
    administrator reset signs in with that password once its account is switched off at the end of the run. It is that
    account's change for 14 days, so a second one from an administrator of its own is held for another one's approval
    and the password it chose still signs in; from the host it is made at once."""
    from app.core import credential_changes as cc
    from app.core.security import verify_password
    from test_run_admin_close import _close, _switch_off_left
    w = team.w
    carl = _person(w, "carl", email="carl@example.com")
    password = "Chosen-By-It-" + uuid.uuid4().hex[:8]
    status, answer = _call(w, team.temporary, "PATCH", f"/users/{carl}", {"password": password})
    assert status == 200, answer
    _close(w)
    _switch_off_left(w)
    assert [r["is_active"] for r in _rows(w, "users", id=team.temporary)] == [False]
    (row,) = _rows(w, "users", id=carl)
    assert row["is_active"] and verify_password(password, row["password_hash"])
    status, answer = _call(w, team.root, "PATCH", f"/users/{carl}", {"password": "Another-Passw0rd!77"})
    assert status == 202, answer
    assert sorted(c["status"] for c in _rows(w, "credential_changes", target_user_id=carl)) == ["held", "made"]
    assert verify_password(password, _rows(w, "users", id=carl)[0]["password_hash"])
    with w.factory() as s:
        assert cc.decide(s, requester_id=None, target_id=carl) is None
        s.rollback()


def test_a_temporary_administrator_may_unlock_a_person_and_change_their_limits_and_entitlements(team):
    """A locked person unlocked, their storage, vault count and file size limits set and an entitlement given: each
    made, by the routes an administrator uses."""
    w = team.w
    ann = _person(w, "ann")
    with w.factory() as db:
        db.get(m.User, ann).is_locked = True
        db.commit()
    status, answer = _call(w, team.temporary, "POST", f"{UM}/users/{ann}/toggle-locked")
    assert status == 200 and _rows(w, "users", id=ann)[0]["is_locked"] is False, answer
    body = {"storage_quota_gb": 5, "vault_limit": 3, "file_size_limit_mb": 100, "public_links_entitled": True}
    status, answer = _call(w, team.temporary, "PATCH", f"/users/{ann}", body)
    assert status == 200, answer
    row = _rows(w, "users", id=ann)[0]
    assert (row["storage_quota_bytes"], row["vault_limit"], row["file_size_limit_bytes"],
            row["public_links_entitled"]) == (5 * 1024 ** 3, 3, 100 * 1024 ** 2, True), row


def test_a_temporary_administrator_ends_only_uploads_that_stood_still_for_an_hour(team, monkeypatch):
    """With no time, or a short one, it could end everybody's uploads under way, again and again. What ends none under
    way stays open to it, and an administrator with an account of its own may give any time."""
    from app.core import run_admins
    swept = []

    async def sweep(db, idle_minutes=None, vault_id=None):
        swept.append(idle_minutes)
        return {"removed": 0}
    monkeypatch.setattr(api, "_sweep_orphaned_upload_chunks", sweep)
    path = "/api/maintenance/upload-sessions/cleanup"
    for minutes in (0, 1, 59):
        assert _call(team.w, team.temporary, "POST", f"{path}?idle_minutes={minutes}") == (
            403, {"detail": run_admins.NO_ENDING_UPLOADS})
    assert swept == [] and "60 minutes" in run_admins.NO_ENDING_UPLOADS
    for actor, query in ((team.temporary, ""), (team.temporary, "?idle_minutes=60"), (team.root, "?idle_minutes=0")):
        assert _call(team.w, actor, "POST", path + query)[0] == 200, query
    assert swept == [None, 60, 0]
