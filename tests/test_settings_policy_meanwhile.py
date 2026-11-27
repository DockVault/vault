"""A settings save never undoes, under the ordinary step-up, a second-factor policy or session limits that another
save set while it was being confirmed.

PUT /settings chooses its step-up from the settings as it reads them first: a change to the second-factor policy asks
for the second factor, a save that loosens the session limits asks for the password. The page sends every setting
back as it was. If another administrator changes the policy or tightens the limits while this save's step-up is being
answered, this save, merged into the settings as they are by then, would put the old values back under the ordinary
step-up. It is refused instead (409), as a save of the mail server settings already was. Offline, on a real database
file, with the two saves in two sessions; the shared fixtures are tests/test_mail_relay_rule.py's.
"""
import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from test_mail_relay_rule import (_other_admin, _other_session, _request, _save, _stored, admin, db,  # noqa: F401
                                  quiet)
from app.api import api_server as api  # noqa: E402
from app.core.models import SystemSetting  # noqa: E402

pytestmark = pytest.mark.unit


def _seed(db, values):
    db.add(SystemSetting(key=api._SETTINGS_KEY, value=values))
    db.commit()


def _meanwhile(monkeypatch, db, change):
    """While this save's ordinary step-up is answered, another administrator saves ``change`` (its own step-ups
    are stubbed by the shared fixture)."""
    other = _other_session(db)
    grace = _other_admin(db, other)
    asked = []

    def ordinary_step_up(db_, user, request, action):
        asked.append(action)
        if len(asked) == 1:
            run_coroutine(api.update_settings(payload=change, request=_request(), current_user=grace, db=other))
    monkeypatch.setattr(api, "_enforce_step_up", ordinary_step_up)
    return other, asked


def test_a_second_factor_policy_set_meanwhile_is_not_undone_by_a_save_confirmed_as_leaving_it_alone(
        db, admin, monkeypatch):
    _seed(db, {"mfa_email_code_ttl_minutes": 5})
    other, asked = _meanwhile(monkeypatch, db, {"mfa_email_code_ttl_minutes": 10})
    try:
        with pytest.raises(HTTPException) as refused:
            _save(db, admin, {"mfa_email_code_ttl_minutes": 5, "app_name": "Changed"})
    finally:
        other.close()
    assert asked[0] == "admin.settings.write"
    assert refused.value.status_code == 409
    assert refused.value.detail == {"reason": "settings_policy_changed",
                                    "message": api.SETTINGS_POLICY_CHANGED_MEANWHILE}
    stored = _stored(db)
    assert stored["mfa_email_code_ttl_minutes"] == 10 and "app_name" not in stored


def test_session_limits_tightened_meanwhile_are_not_loosened_by_a_save_confirmed_as_leaving_them_alone(
        db, admin, monkeypatch):
    _seed(db, {"session_timeout": 60})
    other, asked = _meanwhile(monkeypatch, db, {"session_timeout": 30})
    try:
        with pytest.raises(HTTPException) as refused:
            _save(db, admin, {"session_timeout": 60, "app_name": "Changed"})
    finally:
        other.close()
    assert asked[0] == "admin.settings.write"
    assert refused.value.status_code == 409 and refused.value.detail["reason"] == "settings_policy_changed"
    assert _stored(db)["session_timeout"] == 30


def test_a_save_that_sends_neither_is_not_refused_for_a_change_made_meanwhile(db, admin, monkeypatch):
    """The control: the refusal is for a save that would undo the change, not for any save made meanwhile."""
    _seed(db, {"mfa_email_code_ttl_minutes": 5, "session_timeout": 60})
    other, _asked = _meanwhile(monkeypatch, db, {"mfa_email_code_ttl_minutes": 10, "session_timeout": 30})
    try:
        _save(db, admin, {"app_name": "Changed"})
    finally:
        other.close()
    stored = _stored(db)
    assert (stored["mfa_email_code_ttl_minutes"], stored["session_timeout"], stored["app_name"]) == (10, 30, "Changed")
