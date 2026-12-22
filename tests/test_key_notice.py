"""Who is told that their encryption key is not set up yet, offline on a real database (app/core/key_notice.py).

The web app marks the account menu and shows a line for a person who can use zero-knowledge vaults here and has no
key. What decides is the server's, said in GET /zk-enabled at every sign-in and, while there is no key, in the bell's
own request once a minute. The page's side is tests/test_ui_key_reminder.py.
"""
import inspect

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, world  # noqa: E402,F401
from test_account_limits_enforcement import _own, people  # noqa: E402,F401
from test_account_entitlements import _settings, _zk_answer  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import key_notice  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _a_plan_with_everything(monkeypatch):
    for name, value in {"plan_zero_knowledge": True, "plan_force_zero_knowledge": False, "plan_max_zk_vaults": -1,
                        "plan_allowed_vault_types": ""}.items():
        monkeypatch.setattr(settings, name, value)


def _bell(w, user_id, temporary=False, asked=True):
    with w.factory() as db:
        user = db.get(m.User, user_id)
        if temporary:
            user._is_temp_session = True
        return run_coroutine(api.notifications_unread_count(encryption_key=asked, current_user=user, db=db))


def _said(w, user_id, monkeypatch):
    """What both answers say, which is one thing."""
    at_sign_in, later = _zk_answer(w, user_id, monkeypatch)["encryption_key"], _bell(w, user_id)["encryption_key"]
    assert at_sign_in == later, (at_sign_in, later)
    return at_sign_in


def _give_key(w, user_id):
    _insert(w, "user_keypairs", user_id=user_id, public_key="pem", fingerprint="f" * 64)


def test_a_person_without_a_key_is_told_until_they_have_one(people, monkeypatch):
    w = people.w
    for user_id in (people.owen, people.ada):
        assert _said(w, user_id, monkeypatch) == key_notice.MISSING
        _give_key(w, user_id)
        assert _said(w, user_id, monkeypatch) == key_notice.SET


def test_nobody_is_told_where_no_such_vault_can_be_made(people, monkeypatch):
    w = people.w
    _settings(w, zero_knowledge_enabled=False)
    assert _said(w, people.owen, monkeypatch) == key_notice.NOT_OFFERED
    # Allowed later: the next answer says so, with nothing of the account changed.
    _settings(w, zero_knowledge_enabled=True)
    assert _said(w, people.owen, monkeypatch) == key_notice.MISSING
    plans = {"plan_zero_knowledge": False, "plan_max_zk_vaults": 0, "plan_allowed_vault_types": "standard"}
    for name, value in plans.items():
        before = getattr(settings, name)
        monkeypatch.setattr(settings, name, value)
        assert _said(w, people.owen, monkeypatch) == key_notice.NOT_OFFERED, name
        monkeypatch.setattr(settings, name, before)
    # The account's own extras leave them out: theirs alone.
    _own(w, people.mia, zero_knowledge_entitled=False)
    assert _said(w, people.mia, monkeypatch) == key_notice.NOT_OFFERED
    assert _said(w, people.owen, monkeypatch) == key_notice.MISSING


def test_the_role_and_the_right_to_make_vaults_decide_too(people, monkeypatch):
    w = people.w
    outside = _person(w, "guest", role=m.RoleEnum.EXTERNAL)
    assert _said(w, outside, monkeypatch) == key_notice.NOT_OFFERED
    with w.factory() as db:                                     # their administrator took vault creation away
        db.query(m.UserEndpointPermission).filter(
            m.UserEndpointPermission.user_id == people.mia,
            m.UserEndpointPermission.endpoint_group == "VAULT_CREATE").delete()
        db.commit()
    assert _said(w, people.mia, monkeypatch) == key_notice.NOT_OFFERED
    _own(w, people.ada, admin_run_id="0" * 32)                  # an administrator for one run
    assert _said(w, people.ada, monkeypatch) == key_notice.NOT_OFFERED


def test_a_temporary_credential_hears_nothing_of_the_key(people, monkeypatch):
    w = people.w
    monkeypatch.setattr(api, "_resolved_download_sink", lambda request, db, user: {"sink": "buffered"})
    with w.factory() as db:
        user = db.get(m.User, people.owen)
        user._is_temp_session = True
        assert key_notice.state(db, user, True) is None
        assert "encryption_key" not in run_coroutine(api.get_zk_enabled(request=None, current_user=user, db=db))
    assert _bell(w, people.owen, temporary=True) == {"count": 0}


def test_the_bell_says_it_only_when_asked(people):
    assert _bell(people.w, people.owen, asked=False) == {"count": 0}
    assert inspect.signature(api.notifications_unread_count).parameters["encryption_key"].default is False
