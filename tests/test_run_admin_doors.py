"""Where a temporary administrator signs in (app/core/run_admins.py; app/core/admin_run.py may_sign_in; the sign-in
form of app/api/api_server.py), offline on a real database: tests/test_run_admins.py's world, a throwaway SQLite
database holding every table, the account made by the host command itself (admin-account make), its password set by
its one-time link, and each request sent through the application.

It signs in at the administration on demand only, while the run it was made for is the one served there and that
run's record is open. Anywhere else its drawn name is refused before anything is looked up or checked, as a wrong
password is: nobody can count failures against it or lock it from outside. An account of a run is refused by its
run whatever its name, at every door that asks may_sign_in."""
import contextlib
import uuid

import pytest

import _given_session
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _host, _person, _rows, world  # noqa: E402,F401
from test_run_admin_link import (CHOSEN, _ask, _made, _serve_the_administration, _serve_the_web_address,  # noqa: E402
                                 _use, linked)  # noqa: F401
from test_run_admins import _by_hand, _record, running  # noqa: E402,F401

from app.core import admin_run, run_admins  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.services import auth_service as A  # noqa: E402

pytestmark = pytest.mark.unit

REFUSED = {"detail": "Invalid username or password"}


def _ready(w, capsys):
    """A standing administrator with an address, and a temporary administrator made from the host for the open run,
    its password set by its link at the administration: its name."""
    _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    name, token = _made(capsys)
    _serve_the_administration(w)
    assert _use(w, token) == (200, {"ok": True})
    return name


def _password(w, user_id, password=CHOSEN):
    """``user_id``'s password set by hand."""
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == user_id).values(password_hash=hash_password(password)))


def _sign_in(w, name, password=CHOSEN):
    return _ask(w, "POST", "/auth/login", {"username": name, "password": password})


def _held_for_the_code(answer):
    """A sign-in that goes on to the second step: no token yet, a code asked (or its set-up)."""
    status, body = answer
    assert status == 200 and body["access_token"] is None and body["second_factor_required"] is True, answer


def _asked_the_service(monkeypatch):
    """Every call of the password check, recorded (and made)."""
    asked = []
    real = A.AuthService.authenticate_user
    monkeypatch.setattr(A.AuthService, "authenticate_user",
                        lambda self, *a, **k: asked.append(a[0] if a else k.get("username")) or real(self, *a, **k))
    return asked


def _traces(w, user_id):
    """What a sign-in leaves on the account: its sessions, held sign-ins, failed-attempt counts and locks."""
    return {"sessions": _rows(w, "active_sessions", user_id=user_id),
            "held": _rows(w, "pending_logins", user_id=user_id),
            "counted": _rows(w, "sign_in_lockouts", user_id=user_id),
            "failed": _rows(w, "users", id=user_id)[0]["failed_login_attempts"] or 0}


NOTHING = {"sessions": [], "held": [], "counted": [], "failed": 0}


def _failures(w):
    return [(r["username"], r["details"]["reason"]) for r in _rows(w, "audit_logs", action="login_failure")]


# --------------------------------------------------------------------------- the web address

def test_the_account_is_refused_at_the_web_address_before_its_password_is_checked(linked, capsys, monkeypatch):
    """Its name at the web address: refused as a wrong password is, the right password and a wrong one alike, before
    the account is looked up or its password checked, so nothing is counted against it and no lock is armed. The
    refusal is recorded under its name. A person whose name only starts as a drawn one signs in there as before."""
    w = linked
    name = _ready(w, capsys)
    (account,) = _rows(w, "users", username=name)
    _serve_the_web_address()
    asked = _asked_the_service(monkeypatch)
    for password in (CHOSEN, "not-its-password"):
        assert _sign_in(w, name, password) == (401, REFUSED)
    assert asked == []
    assert _traces(w, account["id"]) == NOTHING
    assert _failures(w)[-2:] == [(name, run_admins.NAME_REFUSED_HERE)] * 2
    # In another case of its letters too: a sign-in matches a username and counts its failures in any case of A to Z,
    # so the drawn name in capitals would charge the count kept for the drawn name itself.
    for typed in (name.upper(), "Run-Admin-" + name[len("run-admin-"):]):
        assert _sign_in(w, typed) == (401, REFUSED)
    assert asked == [] and _traces(w, account["id"]) == NOTHING
    assert [why for _, why in _failures(w)[-2:]] == [run_admins.NAME_REFUSED_HERE] * 2
    # The same account at its run's administration goes on to the code: the refusal is the web address's.
    _serve_the_administration(w)
    _held_for_the_code(_sign_in(w, name))
    # A person's name that is not of the drawn form is a person's name, at the web address as anywhere.
    _serve_the_web_address()
    person = _person(w, "run-admin-sales")
    _password(w, person)
    status, body = _sign_in(w, "run-admin-sales")
    assert status == 200 and body["access_token"], body


# --------------------------------------------------------------------------- the administration, another run

def test_the_account_is_refused_in_a_later_run(linked, capsys):
    """The administration serves another run, the run's record is closed, the account is switched off, or the host
    command serves no run: the account is refused as a wrong password is, its right password included, and no
    sign-in is held for it. Its refusal is recorded as a temporary administrator's, never as a person's who
    administers nothing."""
    w = linked
    name = _ready(w, capsys)
    (account,) = _rows(w, "users", username=name)
    _held_for_the_code(_sign_in(w, name))
    held = len(_rows(w, "pending_logins", user_id=account["id"]))

    def refused():
        assert _sign_in(w, name) == (401, REFUSED)
        assert len(_rows(w, "pending_logins", user_id=account["id"])) == held
        assert _failures(w)[-1] == (name, run_admins.NOT_ITS_RUN)

    # A later run: its record opened, and this process serving it.
    later = _record(w)
    _serve_the_administration(w, run=later)
    refused()
    # Its own run, whose record was found closed.
    _record(w, run=w.run)
    _serve_the_administration(w)
    _held_for_the_code(_sign_in(w, name))
    held = len(_rows(w, "pending_logins", user_id=account["id"]))
    admin_run.record_closed()
    refused()
    # Its own run, open, and the account switched off.
    _serve_the_administration(w)
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == account["id"]).values(is_active=False))
    refused()
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == account["id"]).values(is_active=True))
    # The host command: the admin surface with no run.
    admin_run.serve(None)
    refused()


def test_an_account_of_a_run_is_judged_by_its_run_whatever_its_name(linked):
    """may_sign_in asks the run of every account made for one, by its column and never by its name: at the
    administration serving that run, yes; at another run's, at the web address and over SFTP, no. A standing
    administrator is admitted as before."""
    w = linked
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    ours = _by_hand(w, w.run, name="support-desk")
    theirs = _by_hand(w, uuid.uuid4().hex)
    with w.factory() as db:
        accounts = {"root": db.get(m.User, root), "ours": db.get(m.User, ours), "theirs": db.get(m.User, theirs)}

        def admitted():
            return {key: admin_run.may_sign_in(db, user) for key, user in accounts.items()}
        _serve_the_administration(w)
        assert admitted() == {"root": True, "ours": True, "theirs": False}
        _serve_the_web_address()
        assert admitted() == {"root": True, "ours": False, "theirs": False}


# --------------------------------------------------------------------------- SFTP

KEY = "AAAAC3NzaC1lZDI1NTE5AAAAIOFfh0bRCDA5xUbMEmGQ4h3gXmHtiVuLb2NlbDqRt9Bm"


@pytest.fixture
def sftp(linked, monkeypatch):
    """The SFTP server's sign-ins on the world's database: the process serves the web address (no run), key offers
    are counted in ``key_offers`` (by name) and never throttled, and a key's sign-in clears nothing."""
    from app.core import database
    from app.sftp import sftp_server
    w = linked
    w.key_offers = []
    monkeypatch.setattr(sftp_server, "get_db_context", database.get_db_context)
    monkeypatch.setattr(sftp_server, "_sftp_key_throttled",
                        lambda ip, username: w.key_offers.append(username) and False)
    monkeypatch.setattr(sftp_server, "_sftp_key_clear", lambda *a: None)
    return w


def _over_sftp(w, user_id):
    """``user_id`` able to use SFTP as an account of the deployment may: SFTP on, password sign-in on, and an SSH
    key of its own."""
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == user_id).values(sftp_enabled=True, sftp_password_auth=True))
    from test_host_accounts import _insert
    _insert(w, "user_ssh_keys", user_id=user_id, name="laptop", key_type="ssh-ed25519",
            public_key=f"ssh-ed25519 {KEY} laptop", fingerprint="SHA256:" + uuid.uuid4().hex)


def _sftp_sign_ins(name, password=CHOSEN):
    """(by password, by key) for ``name``, as the SFTP server answers each."""
    from types import SimpleNamespace
    from app.sftp import sftp_server
    return (sftp_server.SFTPServer("203.0.113.9").check_auth_password(name, password),
            sftp_server.SFTPServer("203.0.113.9").check_auth_publickey(name, SimpleNamespace(get_base64=lambda: KEY)))


def test_the_account_is_refused_over_sftp_by_password_and_key(sftp, capsys, monkeypatch):
    """SFTP is never the administration: a drawn name is refused there by password and by key before its account is
    looked up or its password checked, and an account of a run is refused whatever its name, by may_sign_in for a
    password and by its column for a key (which asks no may_sign_in). Each with SFTP turned on for it by hand and a key
    of its own, so that nothing else refuses it. A person with the same is let in, both ways."""
    import paramiko
    w = sftp
    name = _ready(w, capsys)
    (account,) = _rows(w, "users", username=name)
    other = _by_hand(w, w.run, name="support-desk")
    _password(w, other)
    person = _person(w, "ann")
    _password(w, person)
    for uid in (account["id"], other, person):
        _over_sftp(w, uid)
    _serve_the_web_address()
    asked = _asked_the_service(monkeypatch)
    no, yes = paramiko.AUTH_FAILED, paramiko.AUTH_SUCCESSFUL
    assert _sftp_sign_ins(name) == (no, no)
    assert asked == [] and w.key_offers == [] and _traces(w, account["id"]) == NOTHING
    assert _sftp_sign_ins(name.upper()) == (no, no)         # in capitals too, before its name's count is charged
    assert asked == [] and w.key_offers == [] and _traces(w, account["id"]) == NOTHING
    assert _sftp_sign_ins("support-desk") == (no, no)
    assert _rows(w, "active_sessions", user_id=other) == []
    assert _sftp_sign_ins("ann") == (yes, yes)
    assert asked == w.key_offers == ["support-desk", "ann"]


# --------------------------------------------------------------------------- whatever the sign-in method

def _sign_in_by(w, method):
    """The deployment's sign-in method saved as an administrator's save judges it (the same checks), then stored."""
    from app.api import api_server as api
    from app.core import settings_store
    with w.factory() as db:
        api._validate_settings_payload({"login_identifier": method}, db)
        settings_store.write(db, settings_store.GLOBAL,
                             {**settings_store.global_settings(db), "login_identifier": method})
        db.commit()
    with w.factory() as db:
        assert api._login_identifier(db) == method


def _typed_names_kept(level):
    """The recording level of names typed at a failed sign-in (a name that is an account's is kept whatever it
    says)."""
    from app.core import audit_privacy as ap
    ap.use(ap.Policy(2, {**ap.POLICY_ONE, ap.SIGNIN_NAMES: level}))


def test_a_temporary_administrator_signs_in_under_email_only_sign_in(linked, capsys, monkeypatch):
    """Email-only sign-in, saved while a standing administrator has an address: the temporary administrator, which has
    none, is made, its link used, and its name signs it in at the administration all the same, on to the code. A wrong
    password is counted against it and recorded under its name, as an account's, even where typed names are not
    kept. Neither the warning of who email-only sign-in shuts out nor the refusal of an email-only second factor
    counts it: it has no address, and needs none."""
    from fastapi import HTTPException
    from app.api import api_server as api
    from app.core import second_factor_policy
    w = linked
    _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    _sign_in_by(w, "email")
    name, token = _made(capsys)
    _serve_the_administration(w)
    assert _use(w, token) == (200, {"ok": True})
    (account,) = _rows(w, "users", username=name)
    _held_for_the_code(_sign_in(w, name))
    _typed_names_kept("none")
    assert _sign_in(w, name, "not-its-password") == (401, REFUSED)
    assert _failures(w)[-1] == (name, "Invalid username or password")
    assert {r["failed_attempts"] for r in _rows(w, "sign_in_lockouts", user_id=account["id"])} == {1}
    with w.factory() as db:
        readiness = api._login_identifier_readiness(db, db.get(m.User, account["id"]))
    assert readiness == {"blocks": False, "admins_without_email": [], "current_user_without_email": False,
                         "users_without_email_count": 0}
    # An email-only second factor, judged as it was while the vault offered one: not refused for the temporary
    # administrator, and refused for a standing administrator with no address.
    monkeypatch.setattr(second_factor_policy, "_METHODS", ("totp", "email"))
    monkeypatch.setattr(api, "_smtp_configured", lambda db: True)
    with w.factory() as db:
        api._validate_settings_payload({"mfa_allowed_methods": ["email"]}, db)
    _person(w, "nomail", role=m.RoleEnum.ADMIN)
    with w.factory() as db, pytest.raises(HTTPException) as refused:
        api._validate_settings_payload({"mfa_allowed_methods": ["email"]}, db)
    assert refused.value.status_code == 400 and "has no email address" in refused.value.detail


def test_the_name_override_reaches_no_one_else(linked, capsys, monkeypatch):
    """Under email-only sign-in, at the administration: a standing administrator's name is resolved by address only,
    so it is refused, and its address still signs it in, an administrator's from before whose name starts as a drawn
    one in another case included; the drawn name in capitals is no drawn name, so it is resolved by address and
    refused, and recorded as a typed name. At the web address a drawn name is refused before the method is read."""
    w = linked
    name = _ready(w, capsys)
    root = _rows(w, "users", username="root")[0]["id"]
    _password(w, root)
    _password(w, _person(w, "Run-Admin-Desk", role=m.RoleEnum.ADMIN, email="desk@example.com"))
    _sign_in_by(w, "email")
    _typed_names_kept("none")
    for typed, address in (("root", "root@example.com"), ("Run-Admin-Desk", "desk@example.com")):
        assert _sign_in(w, typed) == (401, REFUSED)
        assert _failures(w)[-1] == (None, "Invalid username or password")
        _held_for_the_code(_sign_in(w, address))
    assert not run_admins.looks_like_one(name.upper())
    assert _sign_in(w, name.upper()) == (401, REFUSED)
    assert _failures(w)[-1] == (None, "Invalid username or password")
    _serve_the_web_address()
    asked = _asked_the_service(monkeypatch)
    assert _sign_in(w, name) == (401, REFUSED)
    assert asked == []
    assert _failures(w)[-1] == (name, run_admins.NAME_REFUSED_HERE)


# --------------------------------------------------------------------------- what it could hold

def _credential(w, user_id):
    """A temporary credential of ``user_id``, written by hand as a mint writes one: (its name, its secret)."""
    from datetime import datetime, timedelta
    from test_host_accounts import _insert
    name, secret = "temp_" + uuid.uuid4().hex[:12], "Temp-Secret-" + uuid.uuid4().hex
    now = datetime.utcnow()
    _insert(w, "temporary_credentials", user_id=user_id, temp_username=name, credential_hash=hash_password(secret),
            created_at=now, expires_at=now + timedelta(hours=1), deactivate_at=now + timedelta(minutes=30),
            is_active=True, is_used=False)
    return name, secret


def _device(w, user_id):
    """A device of ``user_id``, written by hand as a registration writes one: its sync secret."""
    from app.core.security import generate_device_secret, hash_device_secret
    from test_host_accounts import _insert
    secret = generate_device_secret()
    _insert(w, "devices", user_id=user_id, label="laptop", secret_hash=hash_device_secret(secret), epoch=1,
            is_active=True)
    return secret


DEVICE_ROUTES = (("GET", "/device/grants", None), ("GET", "/device/sync-preflight", None),
                 ("POST", "/device/refresh", None),
                 ("POST", "/device/sync-credential", {"vault_id": str(uuid.uuid4())}))


def test_its_temporary_credential_and_device_sign_in_nowhere(sftp, capsys):
    """A temporary credential and a device made by hand for the account (none can be made for it): the credential's
    sign-in is refused at the web address and over SFTP, as a wrong one is, before it is spent, and every route a
    device's secret reaches refuses it as a device of an account switched off. A person's credentials and device,
    made the same way, sign in."""
    import paramiko
    from app.sftp import sftp_server
    w = sftp
    name = _ready(w, capsys)
    (account,) = _rows(w, "users", username=name)
    person = _person(w, "ann")
    _serve_the_web_address()
    for uid, works in ((account["id"], False), (person, True)):
        web, over_sftp = _credential(w, uid), _credential(w, uid)
        status, body = _ask(w, "POST", "/auth/login", {"username": web[0], "password": web[1]})
        assert (status == 200 and bool(body["access_token"])) is works, (status, body)
        if not works:
            assert body == REFUSED
        answer = sftp_server.SFTPServer("203.0.113.9").check_auth_password(*over_sftp)
        assert answer == (paramiko.AUTH_SUCCESSFUL if works else paramiko.AUTH_FAILED)
        used = {r["temp_username"]: r["is_used"] for r in _rows(w, "temporary_credentials", user_id=uid)}
        assert used == {web[0]: works, over_sftp[0]: works}
        assert bool(_rows(w, "active_sessions", user_id=uid)) is works
    secret = _device(w, account["id"])
    for method, path, body in DEVICE_ROUTES:
        status, answer = _ask(w, method, path, body, headers=[("Authorization", f"Bearer {secret}")])
        assert status == 401 and answer.get("detail", {}).get("reason") == "account-inactive", (path, status, answer)
    status, answer = _ask(w, "GET", "/device/grants", headers=[("Authorization", f"Bearer {_device(w, person)}")])
    assert status == 200, answer


@contextlib.contextmanager
def _as(w, user_id):
    """Requests through the application signed in as ``user_id`` (a session is taken as given: what is asked here is
    the route's own answer), past the endpoint permission and the step-up."""
    from fastapi import Depends
    from app.api import api_server as api
    from app.api import user_management_api as uma

    def user(db=Depends(api.get_db)):
        return db.get(m.User, user_id)
    for dep in (api.get_current_user, uma.get_current_user):
        api.app.dependency_overrides[dep] = user
    api.app.dependency_overrides.update(_given_session.answers())
    try:
        yield
    finally:
        for dep in (api.get_current_user, uma.get_current_user, *_given_session.answers()):
            api.app.dependency_overrides.pop(dep, None)


def _asked(w, path, body):
    return _ask(w, "POST", path, body, headers=[("X-Requested-With", "XMLHttpRequest")])


def test_a_temporary_administrator_cannot_make_a_credential_or_register_a_device(linked, capsys, monkeypatch):
    """Signed in as the temporary administrator: a temporary credential for itself, and one for anyone at the
    administration (a person, or itself), are refused with the sentence that says who can, and so is registering a
    device wherever it is asked; nothing is written. The same requests from a standing administrator and a person
    make their rows, so each refusal is the temporary administrator's."""
    from app.api import api_server as api
    from app.core import endpoint_permissions, settings_store
    w = linked
    name = _ready(w, capsys)
    (account,) = _rows(w, "users", username=name)
    root = _rows(w, "users", username="root")[0]["id"]
    person = _person(w, "ann")
    with w.factory() as db:
        # No cap, so that a mint that goes ahead makes its row on SQLite (the cap takes a PostgreSQL lock).
        settings_store.write(db, settings_store.GLOBAL,
                             {**settings_store.global_settings(db), "max_temp_creds_per_user": 0})
        db.commit()
    monkeypatch.setattr(endpoint_permissions, "check_endpoint_permission", lambda *a, **k: None)
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    no_credential = (403, {"detail": run_admins.NO_TEMPORARY_CREDENTIAL})
    no_device = (403, {"detail": run_admins.NO_DEVICE})
    with _as(w, account["id"]):
        _serve_the_administration(w)
        assert _asked(w, "/auth/temp-credentials", {}) == no_credential
        for target in (person, account["id"]):
            assert _asked(w, f"/api/user-management/users/{target}/temp-credentials",
                          {"user_id": str(target)}) == no_credential
        _serve_the_web_address()
        assert _asked(w, "/auth/temp-credentials", {}) == no_credential
        assert _asked(w, "/devices", {"label": "laptop"}) == no_device
    assert _rows(w, "temporary_credentials") == [] and _rows(w, "devices") == []
    # The same requests, from accounts of their own.
    with _as(w, root):
        _serve_the_administration(w)
        status, body = _asked(w, f"/api/user-management/users/{person}/temp-credentials", {"user_id": str(person)})
        assert status == 200, body
    _serve_the_web_address()
    with _as(w, person):
        status, body = _asked(w, "/auth/temp-credentials", {})
        assert status == 200, body
        status, body = _asked(w, "/devices", {"label": "laptop"})
        assert status == 200, body
    assert len(_rows(w, "temporary_credentials", user_id=person)) == 2
    assert len(_rows(w, "devices", user_id=person)) == 1
    assert _rows(w, "temporary_credentials", user_id=account["id"]) == []
