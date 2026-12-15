"""The names of temporary administrators (app/core/run_admins.py), offline: no new account, invitation, sign-up or
provider's name may start with ``run-admin-``, in any case or width; the service every account is made through
refuses it too, unless the account is made for a run, and then only in the drawn form; the first administrator's
name may not have it; an invitation an earlier release made for a name of the drawn form is refused at every
acceptance, while one for a name that only starts with the prefix is accepted as before.

Each runs the real code: the forms the routes read their bodies with, the host command against a throwaway SQLite
database holding every table (tests/test_host_accounts.py's world), the acceptances through their own handlers, and
a provider's acceptance through the sign-in harness of tests/test_sso_resolution.py."""
import secrets
import uuid
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _accept, _accepting, _audit, _invite, _rows, world  # noqa: E402,F401
from test_contacts import town  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

WORDS = "kept for temporary administrators"


def _drawn():
    return "run-admin-" + secrets.token_hex(10)


DRAWN = _drawn()
# Every form of the prefix a new name may not take: the drawn form, a name with the prefix alone, another case,
# fullwidth letters (NFKC), a capital I that casefolds to the prefix.
WITH_THE_PREFIX = [DRAWN, "run-admin-sales", "Run-Admin-Sales", DRAWN.upper(), "ｒｕｎ-ａｄｍｉｎ-x", "RUN-ADMIN-"]
# Names near it that stay anyone's.
NEAR_IT = ["run-adminx", "runadmin-sales", "my-run-admin-x", "run_admin-x", "admin-run-x"]


def _named(names):
    """``names`` as test parameters. The drawn name is drawn again by every process that imports this file (each
    worker of pytest-xdist), so its ids are fixed words, never the name: every worker collects the same tests."""
    fixed = {DRAWN: "drawn", DRAWN.upper(): "drawn-upper"}
    return [pytest.param(name, id=fixed[name]) if name in fixed else name for name in names]


# --------------------------------------------------------------------------- every new name

@pytest.mark.parametrize("name", _named(WITH_THE_PREFIX))
def test_the_prefix_is_refused_for_every_new_name(name, world, capsys, monkeypatch):
    # The forms of POST /users, an administrator's invitation, an acceptance with a chosen name and sign-up.
    forms = [lambda: api.UserCreate(username=name, email="ada@example.com", password="Long-Enough-Pass-1"),
             lambda: api.InviteCreate(username=name, email="ada@example.com"),
             lambda: api.InviteAccept(password="Long-Enough-Pass-1", username=name),
             lambda: api.SignupRequest(username=name, email="ada@example.com", password="Long-Enough-Pass-1")]
    for form in forms:
        with pytest.raises(ValidationError, match=WORDS):
            form()
    with pytest.raises(ValueError, match=WORDS):
        api._validate_new_username(name)
    # The host's invite --username: refused, nothing made.
    answer, code, _err = _invite(capsys, "--username", name)
    assert code == 2 and WORDS in answer["error"] and "Nothing was made" in answer["error"], answer
    assert _rows(world, "account_invitations") == []
    # A provider's first sign-in: no name with the prefix is made from what the provider says.
    from app.services import sso_sign_in
    monkeypatch.setattr(sso_sign_in, "_username_taken", lambda db, name: False)
    said = sso_sign_in.ProviderAnswer(claims={"preferred_username": name}, subject=name, issuer="https://idp.example",
                                      tenant_id=None, email=f"{name}@example.com", email_verified=True,
                                      display_name=None, auth_time=None)
    assert sso_sign_in.username_for(None, SimpleNamespace(claims={}), said) is None
    said.email = "ada@example.com"
    assert sso_sign_in.username_for(None, SimpleNamespace(claims={}), said) == "ada"


@pytest.mark.parametrize("name", NEAR_IT)
def test_names_near_the_prefix_are_left_to_people(name):
    assert api._validate_new_username(name) == name
    assert api.InviteCreate(username=name).username == name


# --------------------------------------------------------------------------- the service every account is made through

def _create(w, name, **kw):
    from app.services.auth_service import AuthService
    with w.factory() as db:
        user = AuthService(db).create_user(username=name, email=None, password="Long-Enough-Pass-1",
                                           takes_a_place=False, **kw)
        return user.id, user.admin_run_id


def test_create_user_refuses_the_prefix_without_a_run(world):
    for name in WITH_THE_PREFIX:
        with pytest.raises(ValueError, match=WORDS):
            _create(world, name)
    assert _rows(world, "users") == []
    # Made for a run: the drawn form is accepted, and the account carries the run.
    run = uuid.uuid4().hex
    uid, marked = _create(world, DRAWN, admin_run_id=run)
    assert marked == run and _rows(world, "users", id=uid)[0]["admin_run_id"] == run
    # Made for a run, any other name is refused: the prefix alone, the drawn form in capitals, a person's name.
    for name in ("run-admin-sales", _drawn().upper(), "ada", DRAWN):
        with pytest.raises(ValueError):
            _create(world, name, admin_run_id=uuid.uuid4().hex)
    # Made for a run whose id is not a run's (32 lowercase hexadecimal characters), with a drawn name: refused.
    for bad in (uuid.uuid4().hex[:31], uuid.uuid4().hex + "0", "ABCDEF" + uuid.uuid4().hex[6:], "g" * 32, ""):
        with pytest.raises(ValueError, match="made for a run"):
            _create(world, _drawn(), admin_run_id=bad)
    assert len(_rows(world, "users")) == 1
    # A person's account carries none.
    uid, marked = _create(world, "ada")
    assert marked is None and _rows(world, "users", id=uid)[0]["admin_run_id"] is None
    assert len(_rows(world, "users")) == 2


@pytest.mark.parametrize("name", _named([DRAWN, "run-admin-sales", "Run-Admin-x"]))
def test_the_first_administrators_name_may_not_have_the_prefix(name, world, monkeypatch):
    from app.core import admin_bootstrap
    monkeypatch.setattr(admin_bootstrap.settings, "admin_username", name)
    monkeypatch.setattr(admin_bootstrap.settings, "admin_password", "A-Long-Enough-Pass-1")
    with world.factory() as db:
        with pytest.raises(ValueError, match=WORDS):
            admin_bootstrap.bootstrap_admin(db)
        db.rollback()
    assert _rows(world, "users") == []


# --------------------------------------------------------------------------- an earlier release's invitation

def _invitation_named(w, capsys, name):
    """An invitation the host made, its name then set by hand to ``name``, as an earlier release could have made it:
    the host's answer."""
    answer, code, _err = _invite(capsys, "--username", "invited")
    assert code == 0, answer
    t = w.md.tables["account_invitations"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.username == "invited").values(username=name))
    return answer


def _shown(w, token):
    from _async_run import run_coroutine
    with w.factory() as db:
        return run_coroutine(api.get_invite(token=token, request=SimpleNamespace(headers={}, client=None), db=db))


def test_an_earlier_invitation_for_a_drawn_name_is_refused_at_acceptance(world, capsys, monkeypatch):
    drawn = _drawn()
    answer = _invitation_named(world, capsys, drawn)
    _accepting(monkeypatch, invitations_on=False)
    # The page answers 404 for it because the name is kept: an invitation for a name that only starts with the
    # prefix is shown under the same settings (below).
    with pytest.raises(api.HTTPException) as page:
        _shown(world, answer["token"])
    assert page.value.status_code == 404
    with pytest.raises(api.HTTPException) as refused:
        _accept(world, answer["token"])
    assert refused.value.status_code == 409
    assert [a["details"].get("reason") for a in _audit(world, "account_invitation_accept_failed")] == [
        "username_reserved"]
    assert _rows(world, "users", username=drawn) == []
    (row,) = _rows(world, "account_invitations")
    assert row["accepted_at"] is None


@pytest.mark.parametrize("name", _named(["run-admin-sales", DRAWN.upper()]))
def test_an_earlier_invitation_for_a_name_that_only_starts_with_the_prefix_is_accepted(name, world, capsys,
                                                                                       monkeypatch):
    answer = _invitation_named(world, capsys, name)
    _accepting(monkeypatch, invitations_on=False)
    assert _shown(world, answer["token"])["username"] == name
    assert _accept(world, answer["token"]) == {"ok": True, "username": name}
    (made,) = _rows(world, "users", username=name)
    assert made["admin_run_id"] is None and made["role"] == m.RoleEnum.USER


def test_an_earlier_invitation_for_a_drawn_name_is_refused_through_a_provider(monkeypatch):
    from test_sso_resolution import Resolving
    from test_sso_sign_in import _provider, _user
    root, p = _user("root", role="admin"), _provider()
    # Refused at the start: the invitation cannot be accepted.
    h = Resolving(monkeypatch, [root], [p])
    token, inv = h.invite(created_by=root.id)
    inv.username = _drawn()
    status, out = h.start(p, invitation=token)
    assert status == 404 and out["detail"]["reason"] == "invitation_unusable", out
    # Made a drawn name after the start, as a row an earlier release wrote: refused at the callback, for that reason.
    h = Resolving(monkeypatch, [root], [p])
    token, inv = h.invite(created_by=root.id)
    status, out = h.start(p, invitation=token)
    assert status == 200, out
    state, _ = h.state_of(out["authorization_url"])
    inv.username = _drawn()
    status, location, _ = h.callback(p, state)
    assert location == "/#sso-error=invitation_unusable", location
    assert any(a[0] == "account_invitation_accept_failed" and a[2].get("reason") == "username_reserved"
               for a in h.audits), h.audits
    assert h.users_named(inv.username) == [] and inv.accepted_at is None
    # The control: a name with the prefix alone is no temporary administrator's, and its invitation goes ahead.
    h = Resolving(monkeypatch, [root], [p])
    token, inv = h.invite(created_by=root.id)
    inv.username = "run-admin-sales"
    status, out = h.start(p, invitation=token)
    assert status == 200 and "authorization_url" in out, out


# --------------------------------------------------------------------------- no person finds one

def test_no_one_finds_a_temporary_administrator(town):
    """The people search, the exact lookup and a person's contact suggestions all read one condition: an account
    made for a run is in none of them, whoever it lets find it and whoever it is a contact of."""
    from test_contacts import _befriend, _lookup, _names, _own, _policy, _search
    from test_host_accounts import _person, _vault
    w = town
    drawn = _drawn()
    temporary = _person(w, drawn, role=m.RoleEnum.ADMIN)
    _own(w, temporary, findable_by="anyone")
    _befriend(w, w.bob, temporary)
    _vault(w, w.bob, "Bob's")

    def found():
        _policy(w, directory_discovery="prefix")
        search = _names(_search(w, w.bob, "run-admin"))
        lookup = _names(_lookup(w, w.bob, drawn))
        _policy(w, directory_discovery="exact_username")
        exact = _names(_search(w, w.bob, drawn))
        suggested = _names(_search(w, w.bob, "run"))
        return {"search": search, "lookup": lookup, "exact": exact, "suggested": suggested}
    # The control: the same account, made for no run, is found each way.
    assert found() == {"search": [drawn], "lookup": [drawn], "exact": [drawn], "suggested": [drawn]}
    _own(w, temporary, admin_run_id=uuid.uuid4().hex)
    assert found() == {"search": [], "lookup": [], "exact": [], "suggested": []}
    # A person is found as before.
    _policy(w, directory_discovery="prefix")
    assert _names(_search(w, w.bob, "ad")) == ["Ada", "ada"]
