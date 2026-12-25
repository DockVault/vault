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


def test_the_host_and_a_temporary_administrator_never_send_each_other_the_work(monkeypatch):
    """An administrator's sign-in details: under the personal profile the host refuses them, and so does a temporary
    administrator. Neither answer names the other as the way: each names the person and another administrator. On a
    standard deployment the temporary administrator's answer names the host, which does it there; and so it does, under
    either profile, for an account that is no administrator, which the host resets."""
    from types import SimpleNamespace
    from fastapi import HTTPException
    from app.core import run_admins

    temporary = SimpleNamespace(id=1, admin_run_id="a" * 32)
    monkeypatch.setattr(run_admins, "reaches_a_manager", lambda db, target: True)
    monkeypatch.setattr(run_admins, "record_refusal", lambda *_args, **_kw: None)    # no database here
    boss, viewer = SimpleNamespace(id=2, role=m.RoleEnum.ADMIN), SimpleNamespace(id=3, role=m.RoleEnum.USER)

    def refused(target):
        with pytest.raises(HTTPException) as said:
            run_admins.refuse_sign_in_details(None, temporary, target, "password")
        assert said.value.status_code == 403
        return said.value.detail

    _profile(monkeypatch, "personal")
    here, host = refused(boss), host_operator.NOT_FROM_THE_HOST
    assert here == run_admins.NO_SIGN_IN_DETAILS_HERE
    for command in RESETS:
        assert command not in here and command not in host
    assert "the host cannot either" in here and "temporary administrator cannot set them either" in host
    for said in (here, host):
        assert "The person can (a recovery code" in said and "another administrator with an account of its own" in said
    assert refused(viewer) == run_admins.NO_PERSONS_SIGN_IN
    # The sentence is read on the Users page: it names who can, and no command.
    assert "whoever runs the server can help them" in run_admins.NO_PERSONS_SIGN_IN
    assert not [command for command in RESETS if command in run_admins.NO_PERSONS_SIGN_IN]
    _profile(monkeypatch, "standard")
    assert refused(boss) == refused(viewer) == run_admins.NO_SIGN_IN_DETAILS
    for command in RESETS:
        assert command in run_admins.NO_SIGN_IN_DETAILS


def test_a_password_reset_from_the_host_answers_how_many_passkeys_it_leaves(world, capsys, monkeypatch):
    """A reset link and a temporary password leave the account's passkeys, which sign it in without either. The tool on
    the host says so, and a reset of the second factor ends them."""
    from app.core import webauthn_settings
    monkeypatch.setattr(webauthn_settings, "address_now", lambda: "vault.example.test")
    w = world
    ann = _person(w, "ann", email="ann@example.com")
    with w.factory() as s:
        for n in range(2):
            s.add(m.WebAuthnCredential(user_id=ann, credential_id=b"key %d" % n, public_key_cose=b"key", cose_alg=-7,
                                       uv_initialized=True, discoverable=True, asked_after_password=False,
                                       rp_id="vault.example.test"))
        s.commit()
    for more in ((), ("--temporary-password",)):
        answer, code, _err = _host(capsys, "reset-password", *_named("ann"), *more)
        assert code == 0 and answer["passkeys_stay"] == 2, answer
    assert _host(capsys, "reset-second-factor", *_named("ann"))[1] == 0
    answer, code, _err = _host(capsys, "reset-password", *_named("ann"))
    assert code == 0 and answer["passkeys_stay"] == 0, answer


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
