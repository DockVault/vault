"""Changing the account's authenticator app for another, and who may not turn theirs off (app/api/api_server.py:
change_authenticator, confirm_authenticator_change, disable_second_factor), through the ASGI app against an in-memory
database.

The account is never without an authenticator: the one in use stays until a code of the new one is confirmed, and
nothing of the new one is stored before that. Where the administration is served on demand, an account its sign-in
admits keeps its authenticator at both addresses, since that sign-in always asks for a code. Offline."""
import json
import types
import uuid
from datetime import datetime, timedelta

import pytest

from test_passkey_routes import Harness, _call, _user

pytestmark = pytest.mark.unit

START = "/users/me/second-factor/totp/change"
CONFIRM = START + "/confirm"
STATE = "/users/me/second-factor"
GIVEN = {"X-Second-Factor": "ok"}
ACTION = "account.authenticator.change"


def _h(monkeypatch, user=None, **kw):
    """The account with an authenticator in use, and what a change does beside its rows, recorded."""
    from app.core import auditor_rights, push_notices
    h = Harness(monkeypatch, user or _user(), totp=True, **kw)
    h.done = []
    monkeypatch.setattr(h.S, "_current_session_hash", lambda request: h.session.session_token)
    monkeypatch.setattr(auditor_rights, "after_own_factor_removed", lambda db, u: h.done.append(("auditor right", u.id)))
    monkeypatch.setattr(push_notices, "forget_ended", lambda db, uid: h.done.append(("notices", uid)))
    monkeypatch.setattr(h.S, "_revoke_sessions", lambda db, **kw: h.done.append(
        ("sessions", kw["user_id"], kw["except_session_token"])))
    return h


def _enrollments(h):
    from app.core.models import SecondFactorEnrollment
    return h.db.rows_of(SecondFactorEnrollment)


def _code(seed, offset=0):
    from app.core import second_factor as sf
    return sf._totp_at_step(seed, sf.current_totp_step() + offset)


def _start(h):
    status, out = _call(h.S, "POST", START, None, GIVEN)
    assert status == 200, out
    return out


def _seed_of(row):
    from app.core.security import SecretPurpose, decrypt_secret_strict
    return decrypt_secret_strict(row.secret_enc, SecretPurpose.SECOND_FACTOR_SEED, row=str(row.id))


def test_starting_asks_for_the_password_and_the_factor_and_writes_nothing(monkeypatch):
    from app.core import fixed_step_up
    from app.core import second_factor_actions as acts
    h = _h(monkeypatch)
    (held,) = _enrollments(h)
    status, out = _call(h.S, "POST", START, None, {})
    assert status == 403 and out["detail"]["action"] == ACTION and out["detail"]["second_factor_required"] is True, out
    assert acts.fixed_policy(ACTION) == "password_always" and ACTION in fixed_step_up.GUARDED
    requirement, _has = fixed_step_up.requirement(h.db, h.user, ACTION)
    assert requirement == {"password": True, "otp": True, "must_enroll": False}
    h.receipts.clear()
    out = _start(h)
    assert h.receipts == [(ACTION, "ok")]
    assert out["secret"] in out["otpauth_uri"] and out["expires_in_minutes"] == 10 and "qr_svg" in out
    assert out["secret"] not in out["change"]
    assert _enrollments(h) == [held] and h.done == [] and h.notices == [] and h.emails == []


def test_a_code_of_the_new_app_puts_it_in_the_place_of_the_old_one(monkeypatch):
    from app.core import second_factor as sf
    from app.core.models import SecondFactorRecoveryCode
    h = _h(monkeypatch)
    monkeypatch.setattr(h.S, "_whom_to_tell", lambda db, user: "an administrator")      # there is one
    (old,) = _enrollments(h)
    kept = types.SimpleNamespace(id=uuid.uuid4(), user_id=h.user.id, code_prefix="p", code_hash="h", consumed_at=None)
    h.db.rows_of(SecondFactorRecoveryCode).append(kept)
    started = _start(h)
    status, out = _call(h.S, "POST", CONFIRM, {"change": started["change"], "code": _code(started["secret"])}, {})
    assert status == 200 and out == {"changed": True, "method": "totp"}, out
    (new,) = _enrollments(h)
    assert new.id != old.id and new.user_id == h.user.id and new.status == "active" and new.method == "totp"
    assert _seed_of(new) == started["secret"] and new.confirmed_at is not None
    assert new.last_used_step >= sf.current_totp_step() - 1, "the code that confirmed it would be good once more"
    assert h.db.rows_of(SecondFactorRecoveryCode) == [kept] and kept.consumed_at is None
    # What any change of a person's own second factor does: the order is the transaction's.
    assert h.done == [("auditor right", h.user.id), ("sessions", h.user.id, "the-session"), ("notices", h.user.id)]
    assert [(r.action, r.status) for r in _audit(h)] == [("second_factor_changed", "success")]
    (notice,) = h.notices
    assert notice["type"] == "account_changed" and notice["title"] == "Your authenticator app was changed"
    assert notice["body"] == ("You changed your account's authenticator app for another; codes from the old one no "
                              "longer work. If you did not do this, change your password and tell an administrator at "
                              "once.")
    (email,) = h.emails
    assert email["key"] == "sign_in_method_changed" and email["context"]["change"] == notice["body"]


def _audit(h):
    from app.core.models import AuditLog
    return [r for r in h.db.rows_of(AuditLog) if r.action.startswith("second_factor")]


def test_a_confirm_sent_twice_changes_nothing_the_second_time(monkeypatch):
    """An answer lost on the way: the page sends the same confirm again and is told it is done."""
    h = _h(monkeypatch)
    started = _start(h)
    body = {"change": started["change"], "code": _code(started["secret"])}
    assert _call(h.S, "POST", CONFIRM, body, {})[0] == 200
    (new,) = _enrollments(h)
    before, told = list(h.done), list(h.notices)
    status, out = _call(h.S, "POST", CONFIRM, body, {})
    assert status == 200 and out == {"changed": True, "method": "totp"}, out
    assert _enrollments(h) == [new] and h.done == before and h.notices == told and len(_audit(h)) == 1


def test_a_second_secret_cannot_be_installed_by_a_change_begun_before(monkeypatch):
    """Two changes begun; one is confirmed. The other names an authenticator that is gone."""
    h = _h(monkeypatch)
    first, second = _start(h), _start(h)
    assert first["secret"] != second["secret"]
    assert _call(h.S, "POST", CONFIRM, {"change": second["change"], "code": _code(second["secret"])}, {})[0] == 200
    (new,) = _enrollments(h)
    status, out = _call(h.S, "POST", CONFIRM, {"change": first["change"], "code": _code(first["secret"])}, {})
    assert status == 409 and out["detail"] == h.S.AUTHENTICATOR_CHANGE_OVER, out
    assert _enrollments(h) == [new] and _seed_of(new) == second["secret"]
    # And the one that was confirmed cannot take the place of a later one.
    third = _start(h)
    assert _call(h.S, "POST", CONFIRM, {"change": third["change"], "code": _code(third["secret"])}, {})[0] == 200
    status, _out = _call(h.S, "POST", CONFIRM, {"change": second["change"], "code": _code(second["secret"])}, {})
    assert status == 409 and _seed_of(_enrollments(h)[0]) == third["secret"]


def test_a_wrong_code_leaves_the_old_one_and_the_change_open(monkeypatch):
    h = _h(monkeypatch)
    (old,) = _enrollments(h)
    started = _start(h)
    for code in ("", "abcdef", _code(started["secret"], 40)):
        status, out = _call(h.S, "POST", CONFIRM, {"change": started["change"], "code": code}, {})
        assert status == 400 and "not valid" in out["detail"], out
    assert _enrollments(h) == [old] and h.done == [] and h.notices == []
    status, _out = _call(h.S, "POST", CONFIRM, {"change": started["change"], "code": _code(started["secret"])}, {})
    assert status == 200


def _opened(h, change):
    from app.core.security import SecretPurpose, decrypt_secret_strict
    return json.loads(decrypt_secret_strict(change, SecretPurpose.SECOND_FACTOR_SEED, row="x"))


def _sealed(held):
    from app.core.security import encrypt_secret
    return encrypt_secret(json.dumps(held))


@pytest.mark.parametrize("what", ["too late", "another account's", "another session's", "no session", "another kind",
                                  "changed", "empty", "a stored seed", "not an object"])
def test_a_change_that_is_not_this_sessions_or_is_over_leaves_the_old_one(monkeypatch, what):
    h = _h(monkeypatch)
    (old,) = _enrollments(h)
    started = _start(h)
    held = _opened(h, started["change"])
    assert held["ends"] <= (datetime.now().timestamp() + 601)
    change = {
        "too late": lambda: _sealed({**held, "ends": int(datetime.now().timestamp()) - 1}),
        "another account's": lambda: _sealed({**held, "user": str(uuid.uuid4())}),
        "another session's": lambda: _sealed({**held, "session": "0" * 64}),
        "no session": lambda: _sealed({**held, "session": None}),
        "another kind": lambda: _sealed({**held, "what": "another"}),
        "changed": lambda: started["change"][:-8] + "AAAAAAA=",
        "empty": lambda: "",
        "a stored seed": lambda: _sealed(started["secret"]),
        "not an object": lambda: _sealed([held]),
    }[what]()
    if what == "no session":
        monkeypatch.setattr(h.S, "_current_session_hash", lambda request: None)
    status, out = _call(h.S, "POST", CONFIRM, {"change": change, "code": _code(started["secret"])}, {})
    assert status == 409 and out["detail"] == h.S.AUTHENTICATOR_CHANGE_OVER, out
    assert _enrollments(h) == [old] and h.done == [] and h.notices == []


@pytest.mark.parametrize("now", ["turned off", "reset and set up again", "an email code"])
def test_an_authenticator_that_is_no_longer_the_one_in_use_is_not_replaced(monkeypatch, now):
    h = _h(monkeypatch)
    started = _start(h)
    rows = _enrollments(h)
    if now == "turned off":
        rows.clear()
    elif now == "reset and set up again":
        rows[0] = types.SimpleNamespace(**{**vars(rows[0]), "id": uuid.uuid4()})
    else:
        rows[0].method = "email"
    left = list(rows)
    status, out = _call(h.S, "POST", CONFIRM, {"change": started["change"], "code": _code(started["secret"])}, {})
    assert status == 409 and out["detail"] == h.S.AUTHENTICATOR_CHANGE_OVER, out
    assert _enrollments(h) == left and h.done == []


def test_a_session_that_ended_meanwhile_changes_nothing(monkeypatch):
    h = _h(monkeypatch)
    (old,) = _enrollments(h)
    started = _start(h)
    h.session.revoked = True
    status, _out = _call(h.S, "POST", CONFIRM, {"change": started["change"], "code": _code(started["secret"])}, {})
    assert status == 401 and _enrollments(h) == [old] and h.done == []


@pytest.mark.parametrize("holds", ["nothing", "an email code"])
def test_an_account_with_no_authenticator_app_is_told_to_set_one_up_before_anything_is_asked(monkeypatch, holds):
    h = _h(monkeypatch)
    if holds == "nothing":
        _enrollments(h).clear()
    else:
        _enrollments(h)[0].method = "email"
    h.receipts.clear()
    status, out = _call(h.S, "POST", START, None, GIVEN)
    assert status == 409 and "no authenticator app to change" in out["detail"], out
    assert h.receipts == [], "a confirmation was spent on a request that could not go on"


def test_a_temporary_credential_changes_none(monkeypatch):
    h = _h(monkeypatch)
    h.user._is_temp_session = True
    for path, body in ((START, None), (CONFIRM, {"change": "x", "code": "123456"})):
        assert _call(h.S, "POST", path, body, GIVEN)[0] == 403, path
    assert len(_enrollments(h)) == 1


# ---------------------------------------------------------------------------- who may not turn theirs off

def _deployment(monkeypatch, mode, *, surface="user", admitted=False):
    from app.core import auditor_rights, endpoint_permissions, surfaces
    from app.core.config import settings
    monkeypatch.setattr(settings, "admin_surface", mode)
    monkeypatch.setattr(surfaces, "current_surface", lambda: surface)
    monkeypatch.setattr(endpoint_permissions, "holds_groups_by_standing", lambda db, account, group: admitted == "grant")
    monkeypatch.setattr(auditor_rights, "auditor_live", lambda db, user, now=None: types.SimpleNamespace(
        live=admitted == "auditor", reason=None, grant=None))


def _turn_off(h):
    return _call(h.S, "DELETE", STATE, None, GIVEN)


@pytest.mark.parametrize("surface", ["user", "admin"])
@pytest.mark.parametrize("who", ["admin", "grant", "auditor", "temporary administrator"])
def test_who_signs_in_to_the_administration_on_demand_keeps_their_authenticator(monkeypatch, who, surface):
    user = _user(role="admin") if who == "admin" else _user()
    if who == "temporary administrator":
        from app.core import run_admins
        monkeypatch.setattr(run_admins, "is_one", lambda u: True)
    h = _h(monkeypatch, user)
    _deployment(monkeypatch, "on_demand", surface=surface, admitted=who)
    (held,) = _enrollments(h)
    status, out = _turn_off(h)
    assert status == 409 and out["detail"] == h.S.AUTHENTICATOR_KEPT_FOR_THE_ADMINISTRATION, out
    assert _enrollments(h) == [held] and h.done == [] and h.notices == []
    assert _call(h.S, "GET", STATE, None, {})[1]["stays_because"] == h.S.AUTHENTICATOR_KEPT_FOR_THE_ADMINISTRATION
    # Changing it for another is open to them all the same.
    started = _start(h)
    assert _call(h.S, "POST", CONFIRM, {"change": started["change"], "code": _code(started["secret"])}, {})[0] == 200


@pytest.mark.parametrize("who", ["admin", "temporary administrator"])
def test_an_administrator_does_not_reset_their_own_there(monkeypatch, who):
    """The reset of the Users page, for one's own account: the same end as turning it off, so the same rule. Mutation:
    the reset asked of its own policy alone: caught."""
    from app.core import run_admins
    monkeypatch.setattr(run_admins, "is_one", lambda u: who == "temporary administrator")
    h = _h(monkeypatch, _user(role="admin"))
    (held,) = _enrollments(h)
    path = f"/users/{h.user.id}/second-factor/reset"
    applied = []
    monkeypatch.setattr(h.S, "_apply_credential_change",
                        lambda db, kind, target, payload, **kw: applied.append((kind, target.id)) or {})
    _deployment(monkeypatch, "on_demand", surface="admin")
    status, out = _call(h.S, "POST", path, None, GIVEN)
    assert status == 409 and out["detail"] == h.S.AUTHENTICATOR_RESET_IS_ANOTHERS, out
    assert _enrollments(h) == [held] and applied == []
    if who == "admin":
        # Where one address serves everything it stays the administrator's own to reset.
        _deployment(monkeypatch, "combined", surface="combined")
        status, out = _call(h.S, "POST", path, None, GIVEN)
        assert status == 200 and applied == [("second_factor", h.user.id)], out


@pytest.mark.parametrize("who, mode, stays", [("admin", "on_demand", True), ("grant", "on_demand", True),
                                              ("a person", "on_demand", False), ("admin", "combined", False)])
def test_who_signs_in_there_keeps_a_passkey_that_is_their_last_factor(monkeypatch, who, mode, stays):
    """With no factor left, that sign-in would set an authenticator up after the password alone. Mutation: the
    administration left out of the passkey's rule: caught."""
    from app.core import active_factors, webauthn_settings
    h = Harness(monkeypatch, _user(role="admin") if who == "admin" else _user())
    _deployment(monkeypatch, mode, admitted=who)
    monkeypatch.setattr(webauthn_settings, "must_hold", lambda user: False)
    kept = {"others": 0}
    monkeypatch.setattr(webauthn_settings, "usable_passkeys",
                        lambda db, uid, without=None, asked_for=False: kept["others"] + (1 if without is None else 0))
    code = {"held": False}
    monkeypatch.setattr(active_factors, "active_factors",
                        lambda db, uid: types.SimpleNamespace(code=code["held"], passkeys=1, owed_after_password=True))
    row = types.SimpleNamespace(id=uuid.uuid4())
    said = h.S._passkey_last_factor_refusal(h.db, h.user, row)
    assert (said is not None and "Set up an authenticator app first" in said) is stays, said
    code["held"] = True
    assert h.S._passkey_last_factor_refusal(h.db, h.user, row) is None          # an app is held: the passkey may go
    code["held"], kept["others"] = False, 1
    assert h.S._passkey_last_factor_refusal(h.db, h.user, row) is None          # and so it may with another passkey


@pytest.mark.parametrize("status, ends", [("active", True), ("suspended", True), ("proposed", False), (None, False)])
def test_the_state_says_whether_an_auditor_right_ends_with_the_app(monkeypatch, status, ends):
    from app.core import auditor_rights
    h = _h(monkeypatch)
    monkeypatch.setattr(auditor_rights, "_has_grants", lambda db: True)
    monkeypatch.setattr(auditor_rights, "open_grant", lambda db, uid, lock=False: (
        types.SimpleNamespace(status=status) if status and uid == h.user.id else None))
    assert _call(h.S, "GET", STATE, None, {})[1]["auditor_right_ends"] is ends
    _enrollments(h).clear()
    assert _call(h.S, "GET", STATE, None, {})[1]["auditor_right_ends"] is False


@pytest.mark.parametrize("required", [True, False])
def test_the_state_says_whether_the_account_must_hold_a_factor(monkeypatch, required):
    h = _h(monkeypatch)
    monkeypatch.setattr(h.S, "_second_factor_effective", lambda db, user: {"required": required, "in_effect": required})
    assert _call(h.S, "GET", STATE, None, {})[1]["required"] is required


@pytest.mark.parametrize("who, mode, method", [
    ("a person", "on_demand", "totp"), ("an administrator", "combined", "totp"),
    ("an administrator", "on_demand", "email")])
def test_everyone_else_turns_theirs_off(monkeypatch, who, mode, method):
    """A person the administration does not admit; an administrator where the web address serves everything; and an
    administrator's factor of another kind, which the administration tells its owner to turn off."""
    h = _h(monkeypatch, _user(role="admin") if who == "an administrator" else _user())
    _enrollments(h)[0].method = method
    _deployment(monkeypatch, mode)
    assert _call(h.S, "GET", STATE, None, {})[1]["stays_because"] is None
    status, out = _turn_off(h)
    assert status == 200 and out == {"disabled": True}, out
    assert _enrollments(h) == []


def test_an_authenticator_app_is_the_only_second_factor_an_account_can_set_up():
    """A factor of another kind may be turned off by those the administration admits (_why_the_second_factor_stays), as
    nobody can hold one. Before another kind is offered, that has to change, and so does changing the app, which takes
    the new factor for one of the same kind."""
    from app.core import second_factor_policy
    from app.services import sign_in
    assert sign_in.ENROLLMENT_METHODS == second_factor_policy._METHODS == ("totp",)


def test_a_factor_the_policy_requires_says_so_before_it_is_asked_for(monkeypatch):
    h = _h(monkeypatch)
    _deployment(monkeypatch, "combined")
    monkeypatch.setattr(h.S, "_second_factor_effective", lambda db, user: {"required": True, "in_effect": True})
    said = ("A second factor is required for your account, so your authenticator app cannot be turned off. You can "
            "change it for another one.")
    assert _call(h.S, "GET", STATE, None, {})[1]["stays_because"] == said
    assert _turn_off(h) == (409, {"detail": said})
    assert _start(h)["change"]                                  # the way it names is open under the same demand
    _enrollments(h).clear()
    assert _call(h.S, "GET", STATE, None, {})[1]["stays_because"] is None      # nothing to turn off


def test_the_change_outlives_no_more_than_its_minutes(monkeypatch):
    h = _h(monkeypatch)
    started = _start(h)
    ends = datetime.fromtimestamp(_opened(h, started["change"])["ends"])
    assert timedelta(minutes=9) < ends - datetime.now() <= timedelta(minutes=10)


@pytest.mark.parametrize("mode, undo", [("on_demand", "have an administrator reset your second factor, or have it reset on the server"),
                                        ("combined", "turn it off under Your account")])
def test_the_notice_of_one_just_set_up_names_a_way_to_undo_it_that_is_open(monkeypatch, mode, undo):
    h = _h(monkeypatch, _user(role="admin"))
    _deployment(monkeypatch, mode)
    _enrollments(h)[0].status = "unconfirmed"
    monkeypatch.setattr(h.S, "_sf_recovery_remaining", lambda db, uid: 10)
    status, out = _call(h.S, "POST", "/users/me/second-factor/recovery/acknowledge", {}, {})
    assert status == 200 and out["enrolled"] is True, out
    (notice,) = h.notices
    assert notice["title"] == "An authenticator app was set up for your account" and undo in notice["body"], notice
