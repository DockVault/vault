"""The host's resets under the personal profile (app/core/host_operator.py): an administrator's sign-in details are
never set from the host there, a person's are, as on a standard deployment. Offline: SQLite with every table, the
host tool run in this process."""
import pytest

from test_host_accounts import _host, _named, _person, _rows, world  # noqa: F401 -- world is a fixture

from app.core import host_operator
from app.core import models as m
from app.core.config import settings

pytestmark = pytest.mark.unit

RESETS = ("reset-password", "reset-second-factor")


def _sign_in_state(w, uid):
    """What a reset would change: the account's row, its recorded changes and its reset links."""
    return (_rows(w, "users", id=uid), _rows(w, "credential_changes", target_user_id=uid),
            _rows(w, "password_reset_tokens", user_id=uid))


def _profile(monkeypatch, profile):
    monkeypatch.setattr(settings, "deployment_profile", profile)


def test_reset_of_an_administrator_is_refused_from_the_host_under_the_personal_profile(world, capsys, monkeypatch):
    """Both resets of an administrator: refused with the sentence that says what to do instead, exit 2, nothing
    written. On a standard deployment the same resets are made."""
    w = world
    _profile(monkeypatch, "personal")
    boss = _person(w, "boss", role=m.RoleEnum.ADMIN, email="boss@example.com")
    before = _sign_in_state(w, boss)
    for action in RESETS:
        answer, code, _err = _host(capsys, action, *_named("boss"))
        assert (code, answer) == (2, {"ok": False, "error": host_operator.NOT_FROM_THE_HOST}), action
    assert _sign_in_state(w, boss) == before
    _profile(monkeypatch, "standard")
    for action in RESETS:
        answer, code, _err = _host(capsys, action, *_named("boss"))
        assert code == 0 and answer["ok"] is True, (action, answer)
    assert len(_rows(w, "credential_changes", target_user_id=boss)) == 2


def test_reset_of_a_person_still_works_from_the_host_under_the_personal_profile(world, capsys, monkeypatch):
    """A person's password and second factor, each reset from the host under the personal profile: made and
    recorded as the server's operator's, as on a standard deployment."""
    w = world
    _profile(monkeypatch, "personal")
    ann = _person(w, "ann", email="ann@example.com")
    for action in RESETS:
        answer, code, _err = _host(capsys, action, *_named("ann"))
        assert code == 0 and answer["ok"] is True and answer["account"] == "ann", (action, answer)
    changes = _rows(w, "credential_changes", target_user_id=ann)
    assert len(changes) == 2 and {c["status"] for c in changes} == {"made"}, changes
