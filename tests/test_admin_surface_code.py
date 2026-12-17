"""The second factor at the administration on demand (app/services/sign_in.py, app/core/admin_run.py), through the
ASGI app against an in-memory database, with the process serving the admin surface of an on-demand deployment and
a run of its own.

There, every account that may sign in gives its password and then a code of the vault's own: an authenticator
app's, or a recovery code. Whatever the sign-in settings say: the login switch, the policy, a provider's trusted
MFA. A passkey does not stand in for the code, and a provider's sign-in or a passkey as the first proof is followed
by the password. An account with no authenticator sets one up there, after its password; one that cannot (no
password of its own, only passkeys, a role that must hold a passkey past its time, a second factor of another kind)
is refused with a sentence that says what to do. The hold for that set-up takes no passkey: a key stored there would
not finish the sign-in, and would leave the account refused there. A renewal there asks the same of the token. The web
address of the same deployment is unchanged.

A wrong code counts against the pending sign-in it was typed at and nothing else: it arms no lock on the account,
from the address it came from or from any, so the next sign-in from that address is taken by the password as before.
Offline."""
import types
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from _webauthn_softauth import FLAG
from test_passkey_second_factor import _call_h
from test_passkey_sign_in import ORIGIN, _claims, _user
from test_sso_factor_set_up_at_sign_in import ACKNOWLEDGE, CONFIRM, ENROLL, World

pytestmark = pytest.mark.unit

PASSWORD = "pw"


def _run(minutes=30):
    from app.core import admin_run
    now = datetime.now(timezone.utc)
    return admin_run.Run(id=uuid.uuid4().hex, until=(now + timedelta(minutes=minutes)).replace(microsecond=0),
                         boot="b" * 32, run_dir="/nowhere")


def _sentence(name):
    from app.services import sign_in
    return getattr(sign_in, name)


class Administration:
    """The sign-in harness on the administration on demand (``surface="admin"``) or at the same deployment's web
    address (``surface="user"``): the second-factor rules read from the settings and the account (as the server
    reads them), one identity provider that is on with every account linked to it, the password checked by the real
    service with its lockouts stood in for, and every call that would count a failed sign-in against the account,
    or arm a lock on it, recorded."""

    def __init__(self, monkeypatch, users, *, surface="admin", mfa_mode="optional", login_switch=None,
                 trust=False, grants=(), auditor=False):
        from app.core import admin_run, auditor_rights, endpoint_permissions, security, sign_in_lockout, surfaces
        from app.core.config import settings
        from app.core.models import SecondFactorAction
        from app.services import auth_service as A
        self.world = w = World(monkeypatch, users, mfa_mode=mfa_mode, trust=trust)
        self.h, self.S, self.db, self.users = w.h, w.S, w.db, users
        # The caller's session as a sign-in at the password form reads it (a web session of its own).
        self.h.session.temp_credential_id, self.h.session.channel = None, None
        if login_switch is not None:
            # The administrator's master switch for the second factor at sign-in.
            self.db.rows_of(SecondFactorAction).append(types.SimpleNamespace(
                key="login", require_otp=login_switch, require_password=False))
        # The accounts that hold a management grant (an administrator holds every group), and an auditor whose right
        # is in force.
        from app.core.admin_power import holds_admin_role
        held = {u.id for u in users if u.username in grants}
        monkeypatch.setattr(endpoint_permissions, "holds_groups_by_standing",
                            lambda db, account, group: account.id in held or holds_admin_role(account))
        monkeypatch.setattr(auditor_rights, "auditor_live", lambda db, user, now=None: types.SimpleNamespace(
            live=auditor and user.id == users[0].id, reason=None, grant=None))
        # The deployment and the process.
        monkeypatch.setattr(settings, "admin_surface", "on_demand")
        monkeypatch.setattr(surfaces, "_declared", None)
        monkeypatch.setattr(admin_run, "_current", None)
        monkeypatch.setattr(admin_run, "_stop_reason", None)
        monkeypatch.setattr(admin_run, "_record_closed", False)
        surfaces.serve_as(surfaces.ADMIN if surface == "admin" else surfaces.USER)
        admin_run.serve(_run())
        # The password: the account's is "pw".
        monkeypatch.setattr(security, "verify_password", lambda plain, hashed: plain == PASSWORD and hashed == "x")
        monkeypatch.setattr(A, "verify_password", lambda plain, hashed: plain == PASSWORD and hashed == "x")
        # The memory store has no advisory lock and no lockout rows: the lockouts' writes are stood in for, and
        # whatever would count a failure against the account or arm a lock on it is recorded.
        self.armed = []
        for name in ("take_turn", "end_administrators_open_locks", "clear_after_success"):
            monkeypatch.setattr(sign_in_lockout, name, lambda *a, **k: None)
        monkeypatch.setattr(sign_in_lockout, "release_expired", lambda *a, **k: 0)
        monkeypatch.setattr(sign_in_lockout, "phantom_attempt", lambda *a, **k: None)
        monkeypatch.setattr(sign_in_lockout, "record_failure",
                            lambda db, user, address, **kw: self.armed.append(("record_failure", address)) or [])
        monkeypatch.setattr(sign_in_lockout, "phantom_failure",
                            lambda identifier, address, **kw: self.armed.append(("phantom_failure", address)))

    def authenticator(self, user, *, method="totp"):
        """An active second factor of ``method`` for ``user`` (an authenticator app's, its seed sealed as the server
        seals it), with ten recovery codes: (the seed, the codes)."""
        from app.core import second_factor as sf
        from app.core.models import SecondFactorEnrollment, SecondFactorRecoveryCode
        from app.core.security import encrypt_secret
        seed = sf.generate_totp_secret()
        row = types.SimpleNamespace(id=uuid.uuid4(), user_id=user.id, method=method, status="active",
                                    secret_enc=encrypt_secret(seed) if method == "totp" else None,
                                    last_used_step=0, last_used_at=None, created_at=datetime.utcnow(),
                                    confirmed_at=datetime.utcnow())
        self.db.rows_of(SecondFactorEnrollment).append(row)
        codes = []
        for plain, prefix, code_hash in sf.generate_recovery_codes():
            self.db.rows_of(SecondFactorRecoveryCode).append(types.SimpleNamespace(
                id=uuid.uuid4(), user_id=user.id, code_prefix=prefix, code_hash=code_hash, consumed_at=None))
            codes.append(sf.format_recovery_code(plain))
        return seed, codes

    def login(self, username, password=PASSWORD, headers=None):
        return _call_h(self.S, "POST", "/auth/login", {"username": username, "password": password}, headers)

    def code(self, body, method, code):
        return _call_h(self.S, "POST", "/auth/second-factor/verify", {"method": method, "code": code},
                       _bearer(body))

    def totp(self, body, seed):
        from app.core import second_factor as sf
        return self.code(body, "totp", sf._totp_at_step(seed, sf.current_totp_step()))

    def counted(self):
        """What counted a failed sign-in against an account: the service's own count, the background record, and
        the lockouts' arming."""
        return list(self.h.counted) + list(self.h.monitor) + list(self.armed)


def _bearer(body):
    return {"Authorization": f"Bearer {body['pre_auth_token']}"}


def _pending(db):
    from app.core.models import PendingLogin
    return db.rows_of(PendingLogin)


def _sessions(a):
    """The sessions a sign-in made (the harness's caller's own is not one)."""
    from app.core.models import ActiveSession
    return [s for s in a.db.rows_of(ActiveSession) if s is not a.h.session and getattr(s, "is_active", True)]


def _held_for_the_code(body):
    from app.services import sign_in
    assert body["access_token"] is None and body["second_factor_required"] is True, body
    assert body["stage"] == sign_in.STAGE_SECOND_FACTOR and body["enrollment_required"] is False, body
    assert body["methods"] == ["totp", "recovery"], body


def _held_for_a_set_up(body):
    from app.services import sign_in
    assert body["access_token"] is None and body["second_factor_required"] is True, body
    assert body["stage"] == sign_in.STAGE_SECOND_FACTOR and body["enrollment_required"] is True, body
    assert body["enrollment_methods"] == ["totp"] and body["methods"] == [] and "passkey_required" not in body, body


def _set_up(a, body, password=PASSWORD):
    """The authenticator's set-up at a held sign-in: the wizard's three requests; the last one's answer."""
    from app.core import second_factor as sf
    status, started = _call_h(a.S, "POST", ENROLL, {"current_password": password}, _bearer(body))
    assert status == 200, started
    code = sf._totp_at_step(started["secret"], sf.current_totp_step())
    status, codes = _call_h(a.S, "POST", CONFIRM, {"code": code}, _bearer(body))
    assert status == 200 and len(codes["recovery_codes"]) == 10, codes
    return _call_h(a.S, "POST", ACKNOWLEDGE, None, _bearer(body))


# --------------------------------------------------------------------------- the password and a code, always

def test_password_alone_is_refused_at_the_administration(monkeypatch):
    """Nothing in the sign-in settings asks for a second factor (an optional policy, no factor set up): there the
    password alone is still no sign-in. It is held, with no token, and leaves no session."""
    root = _user("root", role="admin")
    a = Administration(monkeypatch, [root])
    status, body = a.login("root")
    assert status == 200, body
    assert body["access_token"] is None and body["second_factor_required"] is True, body
    assert _sessions(a) == [] and len(_pending(a.db)) == 1
    assert not [x for x in a.h.audits if x[0] == "success"]


def test_an_administrator_with_no_factor_sets_one_up_there(monkeypatch):
    from app.core.models import SecondFactorEnrollment
    root = _user("root", role="admin")
    a = Administration(monkeypatch, [root])
    status, body = a.login("root")
    assert status == 200, body
    _held_for_a_set_up(body)
    status, done = _set_up(a, body)
    assert status == 200 and done["access_token"], done
    assert _claims(done["access_token"])["amr"] == ["pwd", "totp"]
    (enrollment,) = a.db.rows_of(SecondFactorEnrollment)
    assert enrollment.status == "active" and enrollment.method == "totp"
    # The next sign-in there asks for the code it set up.
    status, again = a.login("root")
    _held_for_the_code(again)


def test_the_login_switch_off_does_not_lift_the_code_there(monkeypatch):
    root = _user("root", role="admin")
    a = Administration(monkeypatch, [root], login_switch=False)
    seed, _codes = a.authenticator(root)
    status, body = a.login("root")
    assert status == 200, body
    _held_for_the_code(body)
    status, done = a.totp(body, seed)
    assert status == 200 and _claims(done["access_token"])["amr"] == ["pwd", "totp"], done


@pytest.mark.parametrize("switch", [True, False])
def test_the_web_address_is_unchanged(monkeypatch, switch):
    """The same deployment, the same account and settings: at the administration the code is asked; at the web
    address the settings decide, as before."""
    root = _user("root", role="admin")
    there = Administration(monkeypatch, [root], login_switch=switch)
    status, body = there.login("root")
    _held_for_a_set_up(body)
    here = Administration(monkeypatch, [root], surface="user", login_switch=switch)
    status, body = here.login("root")
    assert status == 200 and _claims(body["access_token"])["amr"] == ["pwd"], body
    # With an authenticator, the login switch decides there.
    _seed, _codes = here.authenticator(root)
    status, body = here.login("root")
    if switch:
        assert body["access_token"] is None and body["methods"] == ["totp", "recovery"], body
    else:
        assert status == 200 and _claims(body["access_token"])["amr"] == ["pwd"], body


def test_a_holder_of_a_management_grant_is_asked_for_a_code(monkeypatch):
    pat = _user("pat")
    a = Administration(monkeypatch, [pat], grants=("pat",))
    status, body = a.login("pat")
    assert status == 200, body
    _held_for_a_set_up(body)
    status, done = _set_up(a, body)
    assert status == 200 and _claims(done["access_token"])["amr"] == ["pwd", "totp"], done
    # One who administers nothing is not let in there at all, as before.
    ned = _user("ned")
    b = Administration(monkeypatch, [ned])
    status, refused = b.login("ned")
    assert status == 401 and refused.get("access_token") is None, refused


def test_a_live_auditor_is_asked_for_a_code(monkeypatch):
    """An auditor's right asks for an authenticator of its own: with the login switch off, the code is still asked
    there."""
    ada = _user("ada")
    a = Administration(monkeypatch, [ada], login_switch=False, auditor=True)
    seed, _codes = a.authenticator(ada)
    status, body = a.login("ada")
    assert status == 200, body
    _held_for_the_code(body)
    status, done = a.totp(body, seed)
    assert status == 200 and _claims(done["access_token"])["amr"] == ["pwd", "totp"], done


def test_a_passkey_only_account_is_refused_with_its_sentence(monkeypatch):
    root = _user("root", role="admin")
    a = Administration(monkeypatch, [root])
    a.h.enroll(root)
    status, body = a.login("root")
    assert status == 403 and body["detail"] == _sentence("ADMINISTRATION_PASSKEY_ONLY"), body
    assert body["detail"] == (
        "The administration asks for a code from your authenticator app. This account's only second factor is a "
        "passkey, which works only at the web address. Add an authenticator app under Your account there, then sign "
        "in here.")
    assert _sessions(a) == [] and _pending(a.db) == [] and a.counted() == []


def test_a_passkey_does_not_stand_in_for_the_code(monkeypatch):
    root = _user("root", role="admin")
    a = Administration(monkeypatch, [root])
    seed, _codes = a.authenticator(root)
    auth, _row = a.h.enroll(root)
    # The second step: the code is asked; a passkey there is refused, and counted against the held sign-in.
    status, body = a.login("root")
    _held_for_the_code(body)
    status, options = _call_h(a.S, "POST", "/auth/second-factor/passkey/options", None, _bearer(body))
    assert status == 200, options
    credential = auth.get_assertion(options["options"], ORIGIN, sign_count=1)
    status, refused = _call_h(a.S, "POST", "/auth/second-factor/passkey/verify",
                              {"challenge_id": options["challenge_id"], "credential": credential}, _bearer(body))
    assert status == 401 and "access_token" not in refused, refused
    (pending,) = _pending(a.db)
    assert pending.attempts == 1 and pending.consumed_at is None
    # A passkey as the first proof: then the password, then the code.
    status, first = a.h.sign_in(auth, username="root", sign_count=2, flags=FLAG.UP | FLAG.UV)
    assert status == 200 and first["stage"] == "password" and first["access_token"] is None, first
    status, then = a.login("root", headers=_bearer(first))
    assert status == 200, then
    _held_for_the_code(then)
    status, done = a.totp(then, seed)
    assert status == 200 and _claims(done["access_token"])["amr"] == ["hwk", "pwd", "totp"], done


def test_a_passkey_is_not_set_up_at_a_held_sign_in_there(monkeypatch):
    """An account with no factor is held there for an authenticator's set-up. A passkey registered at that hold would
    not finish the sign-in, and would stay: the account would then hold a passkey alone, which the administration
    refuses at every sign-in. Both registration routes refuse it with a sentence, before anything is stored or
    counted; the hold stands, and the account sets up an authenticator on it and signs in."""
    from _webauthn_softauth import SoftAuthenticator
    from app.core import admin_run
    from app.core.models import SecondFactorEnrollment, WebAuthnCredential
    root = _user("root", role="admin")
    a = Administration(monkeypatch, [root])
    status, body = a.login("root")
    assert status == 200, body
    _held_for_a_set_up(body)
    status, refused = _call_h(a.S, "POST", "/users/me/passkeys/register/options", {}, _bearer(body))
    assert status == 409 and refused["detail"] == _sentence("ADMINISTRATION_PASSKEY_SET_UP"), refused
    assert refused["detail"] == "A passkey is added at the web address; set up an authenticator app here."
    # The key's own route, with a challenge the options would have given anywhere else.
    with monkeypatch.context() as m:
        m.setattr(admin_run, "code_always_asked", lambda: False)
        status, start = _call_h(a.S, "POST", "/users/me/passkeys/register/options", {}, _bearer(body))
    assert status == 200, start
    credential = SoftAuthenticator().make_credential(start["options"], ORIGIN, flags=FLAG.UP | FLAG.UV)
    status, refused = _call_h(a.S, "POST", "/users/me/passkeys/register/verify",
                              {"challenge_id": start["challenge_id"], "credential": credential, "label": None},
                              _bearer(body))
    assert status == 409 and refused["detail"] == _sentence("ADMINISTRATION_PASSKEY_SET_UP"), refused
    assert "access_token" not in refused
    assert a.db.rows_of(WebAuthnCredential) == [] and a.db.rows_of(SecondFactorEnrollment) == []
    assert _sessions(a) == [] and a.counted() == []
    (pending,) = _pending(a.db)
    assert pending.consumed_at is None and not pending.attempts and pending.enrollment_required
    # The hold stands for the authenticator: set up on it, the sign-in finishes with the code.
    status, done = _set_up(a, body)
    assert status == 200 and done["access_token"], done
    assert _claims(done["access_token"])["amr"] == ["pwd", "totp"]
    assert a.db.rows_of(WebAuthnCredential) == []
    # At the web address of the same deployment a hold for a set-up is unchanged: its registration goes on.
    web = Administration(monkeypatch, [_user("ada", role="admin")], surface="user", mfa_mode="required")
    status, held = web.login("ada")
    assert status == 200 and held["enrollment_required"] is True, held
    status, start = _call_h(web.S, "POST", "/users/me/passkeys/register/options", {}, _bearer(held))
    assert status == 200 and start["challenge_id"], start


def test_a_provider_sign_in_needs_the_password_and_a_code_there(monkeypatch):
    """A provider's sign-in with its own MFA, which this deployment trusts: there it is followed by the password,
    then the code, for an administrator and for the holder of a management grant alike."""
    from app.services import sign_in
    root, pat = _user("root", role="admin"), _user("pat")
    a = Administration(monkeypatch, [root, pat], trust=True, grants=("pat",))
    seed, _codes = a.authenticator(root)
    for user, password_next in ((root, True), (pat, True)):
        outcome = a.world.through_the_provider(user, with_its_mfa=True)
        assert isinstance(outcome, sign_in.PendingStep), outcome
        assert outcome.stage == sign_in.STAGE_PASSWORD and outcome.body["access_token"] is None, outcome.body
    outcome = a.world.through_the_provider(root, with_its_mfa=True)
    status, then = a.login("root", headers=_bearer(outcome.body))
    assert status == 200, then
    _held_for_the_code(then)
    status, done = a.totp(then, seed)
    assert status == 200 and _claims(done["access_token"])["amr"] == ["pwd", "totp"], done
    # The holder of a grant with no authenticator: after the password, it sets one up.
    outcome = a.world.through_the_provider(pat, with_its_mfa=True)
    status, then = a.login("pat", headers=_bearer(outcome.body))
    assert status == 200, then
    _held_for_a_set_up(then)


def _renewal(a, user, amr, mfa=False):
    import app.api.api_server as api
    now = datetime.now(timezone.utc)
    old = {"auth_time": int(now.timestamp()) - 60, "amr": list(amr)}
    if mfa:
        old["mfa_at"] = int(now.timestamp()) - 60
    try:
        return api._renewal_terms(a.db, user, old, now)
    except api.HTTPException as refused:
        return refused


def test_a_renewal_without_a_code_is_refused_there(monkeypatch):
    import app.api.api_server as api
    monkeypatch.setattr(api, "_session_renewal_limit", lambda db: timedelta(hours=12))
    monkeypatch.setattr(api, "_setting_int", lambda db, key, default: 60)
    root = _user("root", role="admin")
    a = Administration(monkeypatch, [root])
    a.h.enroll(root)
    for amr, mfa in ((["pwd"], False), (["pwd", "hwk"], True), (["hwk"], True), (["pwd", "swk"], True),
                     (["pwd"], True)):
        refused = _renewal(a, root, amr, mfa)
        assert isinstance(refused, api.HTTPException) and refused.status_code == 403, (amr, refused)
        assert refused.detail == "Signing in now needs your second factor; sign in again."
    for amr in (["pwd", "totp"], ["pwd", "recovery"], ["hwk", "pwd", "totp"]):
        assert not isinstance(_renewal(a, root, amr), api.HTTPException), amr
    # An account that holds no second factor: nothing in the settings asks for one, and there a token without a code
    # is refused all the same (no sign-in there mints one; this is the renewal's own rule).
    bare = _user("bare", role="admin")
    b = Administration(monkeypatch, [bare])
    for amr, mfa in ((["pwd"], False), (["pwd"], True), (["hwk"], True)):
        refused = _renewal(b, bare, amr, mfa)
        assert isinstance(refused, api.HTTPException) and refused.status_code == 403, (amr, refused)
        assert refused.detail == "Signing in now needs your second factor; sign in again."
    assert not isinstance(_renewal(b, bare, ["pwd", "totp"]), api.HTTPException)
    # At the web address a passkey's token is renewed as before.
    here = Administration(monkeypatch, [root], surface="user")
    here.h.enroll(root)
    assert not isinstance(_renewal(here, root, ["pwd", "hwk"], True), api.HTTPException)


def test_a_recovery_code_counts_there(monkeypatch):
    import app.api.api_server as api
    monkeypatch.setattr(api, "_session_renewal_limit", lambda db: timedelta(hours=12))
    monkeypatch.setattr(api, "_setting_int", lambda db, key, default: 60)
    root = _user("root", role="admin")
    a = Administration(monkeypatch, [root], login_switch=False)
    _seed, codes = a.authenticator(root)
    status, body = a.login("root")
    _held_for_the_code(body)
    status, done = a.code(body, "recovery", codes[0])
    assert status == 200 and done["recovery_code_used"] is True, done
    claims = _claims(done["access_token"])
    assert claims["amr"] == ["pwd", "recovery"]
    assert not isinstance(_renewal(a, root, claims["amr"]), api.HTTPException)


def test_an_overdue_passkey_role_is_sent_to_the_web_address(monkeypatch):
    from app.core import webauthn_settings
    root = _user("root", role="admin")
    a = Administration(monkeypatch, [root])
    a.authenticator(root)
    since = datetime.utcnow() - timedelta(days=30)
    monkeypatch.setattr(a.S, "_passkey_requirement", lambda db, user: webauthn_settings.Requirement(
        True, since=since, due=since + timedelta(days=14), overdue=True))
    status, body = a.login("root")
    assert status == 403 and body["detail"] == _sentence("ADMINISTRATION_PASSKEY_ROLE"), body
    assert body["detail"] == ("Your role must hold a passkey, and one can be made only at the web address. Make it "
                              "there, then sign in here.")
    assert _sessions(a) == [] and _pending(a.db) == [] and a.counted() == []
    # Within its time the role's requirement does not stop the sign-in there: the code is asked, nothing else.
    monkeypatch.setattr(a.S, "_passkey_requirement", lambda db, user: webauthn_settings.Requirement(
        True, since=datetime.utcnow(), due=datetime.utcnow() + timedelta(days=14), overdue=False))
    status, body = a.login("root")
    _held_for_the_code(body)
    # An account of such a role with no factor yet is held for the authenticator alone: the hold neither offers a
    # passkey nor says one is required (one is made only at the web address).
    bea = _user("bea", role="admin")
    b = Administration(monkeypatch, [bea])
    monkeypatch.setattr(b.S, "_passkey_requirement", lambda db, user: webauthn_settings.Requirement(
        True, since=datetime.utcnow(), due=datetime.utcnow() + timedelta(days=14), overdue=False))
    status, body = b.login("bea")
    assert status == 200, body
    _held_for_a_set_up(body)


@pytest.mark.parametrize("door", ["provider", "provider with its mfa"])
def test_an_account_with_no_password_is_refused_there(monkeypatch, door):
    dana = _user("dana", role="admin", sso_only=True, password_nobody_knows=None)
    pat = _user("pat", sso_only=True, password_nobody_knows=None)
    a = Administration(monkeypatch, [dana, pat], trust=True, grants=("pat",))
    for user in (dana, pat):
        from fastapi import HTTPException
        with pytest.raises(HTTPException) as refused:
            a.world.through_the_provider(user, with_its_mfa=door == "provider with its mfa")
        assert refused.value.status_code == 403
        assert refused.value.detail == _sentence("ADMINISTRATION_NO_PASSWORD")
        assert refused.value.detail == (
            "The administration asks for your password and a code from your authenticator app, and this account "
            "has no password of its own. Set one at the web address first, then sign in here.")
    assert _sessions(a) == [] and _pending(a.db) == []


def test_an_enrollment_that_is_not_an_authenticator_app_is_refused_there(monkeypatch):
    root = _user("root", role="admin")
    a = Administration(monkeypatch, [root])
    a.authenticator(root, method="email")
    status, body = a.login("root")
    assert status == 403 and body["detail"] == _sentence("ADMINISTRATION_OTHER_FACTOR"), body
    assert body["detail"] == (
        "The administration asks for a code from an authenticator app, and this account's second factor is of "
        "another kind. Turn it off under Your account at the web address, or have another administrator reset it; "
        "then sign in here and set up an authenticator app.")
    assert _sessions(a) == [] and _pending(a.db) == [] and a.counted() == []


# --------------------------------------------------------------------------- the table and the methods offered

def _due(methods, *, role="user", in_effect=False, pending=False, uv=False, alone=False, trusted=False,
         provider=None, temporary=False):
    from app.services import sign_in
    return sign_in.second_factor_due(_user("u", role=role), methods, factor_in_effect=in_effect,
                                     enrollment_pending=pending, passwordless_allowed=alone, user_verified=uv,
                                     provider_mfa_trusted=trusted, provider_id=provider, is_temporary=temporary,
                                     codes_only=True)


def test_codes_only_table():
    from app.services import sign_in
    DONE, PASSWORD_STAGE, CODE, ENROLL_STAGE = (sign_in.DONE, sign_in.STAGE_PASSWORD, sign_in.STAGE_SECOND_FACTOR,
                                                sign_in.ENROLL)
    # A temporary credential: its own row, first (the administration refuses it before the table is asked).
    assert _due(["pwd"], temporary=True) == DONE
    # No first proof: none.
    with pytest.raises(sign_in.NoFirstProof):
        _due(["totp"])
    # No password among the proofs: the password, for every account, whatever stood in for it.
    for role in ("user", "admin"):
        assert _due(["hwk"], role=role, uv=True, alone=True) == PASSWORD_STAGE
        assert _due(["swk"], role=role) == PASSWORD_STAGE
        assert _due([], role=role, provider="p", trusted=True) == PASSWORD_STAGE
        assert _due(["totp"], role=role, provider="p") == PASSWORD_STAGE
        assert _due(["hwk"], role=role, provider="p", trusted=True) == PASSWORD_STAGE
    # The password and a code of the vault's own: done.
    for methods in (["pwd", "totp"], ["pwd", "recovery"], ["hwk", "pwd", "totp"], ["pwd", "recovery", "hwk"]):
        assert _due(methods) == DONE, methods
        assert _due(methods, provider="p") == DONE, methods
    # The password and anything else: the code, or its set-up, whatever the settings said.
    for kw in ({}, {"in_effect": True}, {"provider": "p", "trusted": True}):
        assert _due(["pwd"], **kw) == CODE, kw
        assert _due(["pwd", "hwk"], **kw) == CODE, kw
        assert _due(["pwd", "swk"], **kw) == CODE, kw
        assert _due(["pwd"], pending=True, **kw) == ENROLL_STAGE, kw
        assert _due(["pwd", "hwk"], pending=True, **kw) == ENROLL_STAGE, kw
    # Without codes_only the table is as it was.
    assert sign_in.second_factor_due(_user("u"), ["pwd"], factor_in_effect=False, enrollment_pending=False) == DONE
    assert sign_in.second_factor_due(_user("u"), ["pwd", "hwk"], factor_in_effect=True,
                                     enrollment_pending=False) == DONE


def test_only_the_authenticator_and_recovery_are_offered_there(monkeypatch):
    root = _user("root", role="admin")
    a = Administration(monkeypatch, [root])
    a.authenticator(root)
    a.h.enroll(root)
    assert a.S._sf_login_methods(a.db, root) == ["totp", "recovery"]
    status, body = a.login("root")
    _held_for_the_code(body)
    # At the web address the account's own methods, the passkey among them.
    here = Administration(monkeypatch, [root], surface="user")
    here.authenticator(root)
    here.h.enroll(root)
    assert here.S._sf_login_methods(here.db, root) == ["totp", "recovery", "passkey"]


# --------------------------------------------------------------------------- a wrong code and the address's lock

def test_a_wrong_code_arms_no_lock(monkeypatch):
    from app.services import sign_in
    root = _user("root", role="admin")
    a = Administration(monkeypatch, [root])
    a.authenticator(root)
    status, held = a.login("root")
    assert status == 200 and held["stage"] == sign_in.STAGE_SECOND_FACTOR and held["access_token"] is None, held
    (pending,) = _pending(a.db)
    for n in range(1, sign_in.MAX_PENDING_ATTEMPTS + 1):
        status, out = a.code(held, "totp", "000000")
        assert status == 401, out
        assert pending.attempts == n
    assert pending.consumed_at is not None, "the last wrong code spent the pending sign-in"
    status, out = a.code(held, "totp", "000000")
    assert status == 401 and "start again" in out["detail"], out
    assert a.counted() == [], "a wrong code counts only against the pending sign-in it was typed at"
    # The account's next sign-in from the same address is taken by the password, as before: no lock stands.
    status, again = a.login("root")
    assert status == 200 and again["stage"] == sign_in.STAGE_SECOND_FACTOR and again["access_token"] is None, again
    assert again["pre_auth_token"] != held["pre_auth_token"] and len(_pending(a.db)) == 2
    # The control: a wrong password from that address is counted against the account, where a lock is armed.
    status, out = a.login("root", password="wrong")
    assert status == 401 and a.h.counted == ["root"], out
