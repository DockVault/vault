"""A new account may not take a username another account holds in another case ("Bob" beside "bob"), offline on a
real database (app/core/username_identity.py; app/core/host_accounts.py check_a_place).

Every path that makes an account judges the name first, folded, and refuses it in its own words: a sign-up, an
invitation's acceptance (a name the person chose, or the invitation's own), an administrator's create, a first
sign-in through a provider (which draws a free name instead: "bob-2"). So do the paths that make an invitation, whose
name becomes an account's: an administrator's, the host's, a resend. Then, as the account is written, the name is
judged again under the places' turn, taken for it even where the plan sets no limit: an account made meanwhile in
another case, between the first look and the write, is found there, and the path refuses as it refuses a name taken
byte for byte at the same moment. tests/test_account_places_pg.py runs two at once on PostgreSQL.

Accounts that already hold such a pair keep their names. A sign-in takes a username in any case:
tests/test_usernames_in_any_case_at_sign_in.py.
"""
import uuid
from datetime import datetime, timedelta

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_account_places import (  # noqa: E402,F401
    _accept, _accept_through, _as, _audit_reasons, _create, _invite, _kept_out, _meanwhile, _provider, _quiet,
    _refusal, _refused, _req, _signup, world,
)
from _async_run import run_coroutine  # noqa: E402
from test_host_accounts import PASSWORD, _host, _person, _rows  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import host_accounts  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.core.username_identity import exists_words, username_holder, username_in_use  # noqa: E402
from app.services import sso_groups  # noqa: E402
from app.services import sso_sign_in as sso  # noqa: E402

pytestmark = pytest.mark.unit

TAKEN = "That username is already taken."
RACE = "That username or email is already in use."
CANNOT = "This invitation cannot be completed."


@pytest.fixture
def w(world, monkeypatch):
    """root, an administrator, and bob; no limit on the accounts unless a test sets one."""
    monkeypatch.setattr(settings, "plan_max_users", -1)
    world.root = _person(world, "root", role=m.RoleEnum.ADMIN)
    world.bob = _person(world, "bob")
    _quiet(monkeypatch)
    return world


def _names(w):
    return sorted(r["username"] for r in _rows(w, "users"))


def _accept_choosing(w, token, username):
    with w.factory() as db:
        return run_coroutine(api.accept_invite(token=token, payload=api.InviteAccept(password=PASSWORD,
                                                                                    username=username),
                                               request=_req(), db=db))


def _host_invite(capsys, *extra, email="newbie@example.com"):
    return _host(capsys, "invite", "--email", email, "--ttl-hours", "24", *extra)


def _first_sign_in(w, provider, monkeypatch, subject, email, username=None):
    """An account made at its first sign-in through a restricted provider, as the callback makes it; its username.
    ``username``: the provider's username claim."""
    monkeypatch.setattr(sso.sso_policy, "is_restricted", lambda *a, **k: True)
    claims = {"sub": subject, "email": email, **({"preferred_username": username} if username else {})}
    answer = sso.ProviderAnswer(claims=claims, subject=subject, issuer="https://contoso.example/", tenant_id=None,
                                email=email, email_verified=True, display_name=None, auth_time=None)
    with w.factory() as db:
        row = db.get(m.SsoProvider, provider)
        made = sso._create_account(db, row, answer, sso.policy_of(row))
        sso_groups.apply(db, row, made.user, answer)
        sso.take_its_place(db, made)
        db.commit()
        return made.user.username


# --------------------------------------------------------------------------- judged first

@pytest.mark.parametrize("name", ["Bob", "BOB"])
def test_a_sign_up_for_another_case_of_a_username_is_refused_as_a_taken_one(w, name):
    """Mutation: the sign-up's first look byte for byte again: the name passed it, and was refused under the turn in
    the words of a race instead; caught."""
    assert _refused(lambda: _signup(w, name)) == (400, TAKEN)
    assert _audit_reasons(w, "account_self_signup_failed") == ["username_taken"]
    assert _names(w) == ["bob", "root"]


def test_an_administrators_create_for_another_case_is_refused_naming_the_account_that_has_it(w, monkeypatch):
    """Refused at the first look, before the password is hashed and the account written: no turn is asked for.
    Mutation: the create's first look byte for byte again: refused only under the turn; caught."""
    taken = []
    monkeypatch.setattr(host_accounts, "take_the_places_turn", lambda db: taken.append(True))
    assert _refused(lambda: _create(w, "Bob")) == (
        400, "Username 'Bob' already exists as 'bob': two usernames may not differ only in upper and lower case")
    assert _refused(lambda: _create(w, "bob")) == (400, "Username 'bob' already exists")
    assert taken == [], "refused before the turn"
    assert _names(w) == ["bob", "root"]


def test_an_administrators_invitation_for_another_case_is_refused_and_so_is_one_another_waits_with(w):
    assert _refused(lambda: _invite(w, "Bob")) == (
        400, "Username 'Bob' already exists as 'bob': two usernames may not differ only in upper and lower case.")
    assert _invite(w, "dora")["username"] == "dora"
    assert _refused(lambda: _invite(w, "DORA")) == (400, "Username 'DORA' already has a pending invitation.")
    assert [r["username"] for r in _rows(w, "account_invitations")] == ["dora"]


def test_the_hosts_invitation_for_another_case_is_refused(w, capsys):
    answer, code, _err = _host_invite(capsys, "--username", "Bob")
    assert code != 0 and answer["ok"] is False, answer
    assert answer["error"] == host_accounts.NAME_TAKEN.format(name="Bob") + host_accounts.NOTHING_MADE
    assert _rows(w, "account_invitations") == []


@pytest.mark.parametrize("name", ["DORA", "Dora", "dora"])
def test_the_hosts_invitation_for_another_case_of_a_waiting_invitations_name_is_refused(w, capsys, name):
    """An administrator's invitation for "dora" waits: the host's for the same name in any case is refused as for a
    name taken, and nothing is made. Mutation: the host's look at the invitations waiting byte for byte again: the
    invitation for "DORA" made beside the one for "dora"; caught."""
    assert _invite(w, "dora")["username"] == "dora"
    answer, code, _err = _host_invite(capsys, "--username", name)
    assert code != 0 and answer["ok"] is False, answer
    assert answer["error"] == host_accounts.NAME_TAKEN.format(name=name) + host_accounts.NOTHING_MADE
    assert [r["username"] for r in _rows(w, "account_invitations")] == ["dora"]


def test_a_chosen_username_in_another_case_is_refused_at_the_acceptance(w, capsys):
    made, code, _err = _host_invite(capsys)
    assert code == 0, made
    assert _refused(lambda: _accept_choosing(w, made["token"], "Bob")) == (400, TAKEN)
    assert _audit_reasons(w, "account_invitation_accept_failed") == ["username_taken"]
    assert _accept_choosing(w, made["token"], "Bobby") == {"ok": True, "username": "Bobby"}


@pytest.mark.parametrize("name", ["DORA", "Dora", "dora"])
def test_a_chosen_username_another_invitation_waits_with_in_any_case_is_refused_at_the_acceptance(w, capsys, name):
    """An administrator's invitation for "dora" waits; the host's (its name drawn) is accepted choosing the same name
    in any case: refused as a taken name, nothing made, and both invitations still wait. Mutation: the acceptance's
    look at the other invitations waiting byte for byte again: the account "DORA" made; caught."""
    assert _invite(w, "dora")["username"] == "dora"
    made, code, _err = _host_invite(capsys)
    assert code == 0, made
    assert _refused(lambda: _accept_choosing(w, made["token"], name)) == (400, TAKEN)
    assert _audit_reasons(w, "account_invitation_accept_failed") == ["username_taken"]
    assert _names(w) == ["bob", "root"]
    assert [r["accepted_at"] for r in _rows(w, "account_invitations")] == [None, None]
    assert _accept_choosing(w, made["token"], "dorothy") == {"ok": True, "username": "dorothy"}


@pytest.mark.parametrize("through", ["form", "provider"])
def test_an_invitation_whose_own_name_an_account_holds_in_another_case_is_not_accepted(w, monkeypatch, through):
    """Made before the account took the name in another case (or by a release that compared names byte for byte):
    the account it would make reads as that one's. Refused, nothing made, the invitation still waiting; its resend
    is refused as for a name an account took since. Mutations: the acceptance's check of its own name left out: the
    form made the account; the provider's: it made it too; each caught."""
    provider = _provider(w)
    invited = _invite(w, "carol")
    _person(w, "Carol")
    if through == "form":
        assert _refused(lambda: _accept(w, invited["token"])) == (409, CANNOT)
    else:
        assert _refused(lambda: _accept_through(w, provider, invited["token"], "s-carol", "carol@example.com",
                                                monkeypatch)) == _kept_out(sso.INVITATION_UNUSABLE)
    assert _audit_reasons(w, "account_invitation_accept_failed") == ["username_taken"]
    assert _names(w) == ["Carol", "bob", "root"]
    (row,) = _rows(w, "account_invitations")
    assert row["accepted_at"] is None and row["revoked_at"] is None
    assert _refused(lambda: _as(w, w.root, api.resend_invite, invite_id=str(row["id"]), request=_req())) == (
        400, "An account now uses this invitation's name or email address, so it cannot be sent again; revoke it.")


def test_a_first_sign_in_draws_a_free_name_where_its_own_is_another_accounts_in_another_case(w, monkeypatch):
    """BOB has an account; the provider's answer gives bob (the address's local part): the account is made as
    bob-2, not refused; and Root, the provider's username claim where root has one, is made as Root-2. Mutation:
    the provider's look byte for byte again: bob was drawn, and refused under the turn; caught."""
    provider = _provider(w)
    with w.factory() as db:
        db.query(m.User).filter(m.User.username == "bob").update({"username": "BOB"})
        db.commit()
    assert _first_sign_in(w, provider, monkeypatch, "s-bob", "bob@example.com") == "bob-2"
    assert _first_sign_in(w, provider, monkeypatch, "s-ann", "ann@example.com", username="Root") == "Root-2"
    assert _names(w) == ["BOB", "Root-2", "bob-2", "root"]


def test_a_pair_already_held_is_left_alone_and_a_new_name_is_still_made(w):
    """Two accounts made before, "Ann" and "ann": both stay, each found under its own name first; a new account
    with another name is made as before."""
    _person(w, "Ann")
    _person(w, "ann")
    with w.factory() as db:
        assert [username_holder(db, n) for n in ("ann", "Ann", "ANN", "carol")] == ["ann", "Ann", "Ann", None]
        assert username_in_use(db, "aNN") and not username_in_use(db, "anna")
        ann = db.query(m.User).filter(m.User.username == "ann").one()
        assert username_holder(db, "ann", exclude_user_id=ann.id) == "Ann"
    assert _signup(w, "carol")["ok"] is True
    assert _create(w, "dora").username == "dora"
    assert _names(w) == ["Ann", "ann", "bob", "carol", "dora", "root"]
    assert exists_words("x", "x") == "Username 'x' already exists"


# --------------------------------------------------------------------------- judged again under the turn

def _between_the_look_and_the_write(monkeypatch, w, module, name, write):
    """``write`` is committed by another session as the path calls ``module.name``."""
    done, real = [], getattr(module, name)

    def called(*a, **k):
        if not done:
            done.append(True)
            with w.factory() as other:
                write(other)
                other.commit()
        return real(*a, **k)
    monkeypatch.setattr(module, name, called)
    return done


@pytest.mark.parametrize("name, email, said", [
    ("DORA", None, "Username 'DORA' already has a pending invitation."),
    ("erin", "One@Example.com", "That email address already has a pending invitation."),
    ("MONA", None, "Username 'MONA' already exists as 'mona': two usernames may not differ only in upper and lower "
                   "case.")])
def test_an_invitation_made_meanwhile_for_the_same_person_is_found_under_the_turn(w, monkeypatch, turns, name, email,
                                                                                  said):
    """Two equal requests at once each looked before the other had written: each made an invitation with a link of its
    own, and revoking one left the other. Mutations: the invitations not judged again; its own row counted; the
    account's name not judged; the turn not taken without a limit."""
    from app.core import invitations

    def meanwhile(db):
        if name == "MONA":
            return _another_case_meanwhile("mona")(db)
        token, prefix = invitations.mint_invite()
        db.add(m.AccountInvitation(username="dora", email="one@example.com", role="user", token_prefix=prefix,
                                   token_hash=invitations.hash_invite_token(token, "p" * 48),
                                   expires_at=datetime.utcnow() + timedelta(hours=1), made_by_host=True))
    turns.clear()
    done = _between_the_look_and_the_write(monkeypatch, w, invitations, "mint_invite", meanwhile)
    invite = lambda: _as(w, w.root, api.create_invite,  # noqa: E731
                         payload=api.InviteCreate(username=name, email=email), request=_req())
    assert _refused(invite) == (400, said)
    assert done and turns == [True]
    assert [r["username"] for r in _rows(w, "account_invitations")] == ([] if name == "MONA" else ["dora"])
    assert _invite(w, "frida")["username"] == "frida", "one alone is made as before"


def test_an_invitation_that_was_revoked_stands_in_nobodys_way(w, monkeypatch):
    """Mutation: every other invitation counted, one that can no longer be used too."""
    assert _invite(w, "dora")["username"] == "dora"
    with w.factory() as db:
        db.query(m.AccountInvitation).update({"revoked_at": datetime.utcnow()})
        db.commit()
    assert _invite(w, "dora")["username"] == "dora"


@pytest.mark.parametrize("name, email, said", [
    ("mona", None, "Username 'mona' already exists"),
    ("erin", "one@example.com", "Email 'one@example.com' already exists")])
def test_an_account_made_meanwhile_byte_for_byte_is_answered_as_one_that_was_there(w, monkeypatch, name, email, said):
    """The database refuses the second write. Mutation: answered as a fault of the server (500)."""
    from app.services import auth_service

    def meanwhile(db):
        db.add(m.User(id=uuid.uuid4(), username="mona", email="one@example.com", password_hash="x",
                      role=m.RoleEnum.USER, is_active=True, is_locked=False))
    real, looks = auth_service.email_in_use, []

    def looked(db, address):
        found = real(db, address)
        looks.append(address)
        if len(looks) == 2:                         # the last look before the account is written
            with w.factory() as other:
                meanwhile(other)
                other.commit()
        return found
    monkeypatch.setattr(auth_service, "email_in_use", looked)
    assert _refused(lambda: _as(w, w.root, api.create_user, user_create=api.UserCreate(
        username=name, email=email, password=PASSWORD), request=_req())) == (400, said)
    assert _names(w) == ["bob", "mona", "root"]

def _another_case_meanwhile(name):
    def write(db):
        db.add(m.User(id=uuid.uuid4(), username=name, email=None, password_hash="x", role=m.RoleEnum.USER,
                      is_active=True, is_locked=False))
    return write


def _between_the_look_and_the_write(w, monkeypatch, write):
    """As _meanwhile, for an administrator's create: its password is hashed before its first look at the name, so
    ``write`` is committed just after that look."""
    from app.services import auth_service
    done, real = [], auth_service.email_in_use

    def looked(db, address):
        if not done:
            done.append(True)
            with w.factory() as other:
                write(other)
                other.commit()
        return real(db, address)
    monkeypatch.setattr(auth_service, "email_in_use", looked)
    return done


@pytest.fixture(params=[-1, 5], ids=["no limit", "a limit"])
def turns(w, monkeypatch, request):
    """The places' turns taken, counted, with the plan's limit set to the parameter."""
    monkeypatch.setattr(settings, "plan_max_users", request.param)
    taken = []
    real = host_accounts.take_the_places_turn

    def counted(db):
        taken.append(True)
        return real(db)
    monkeypatch.setattr(host_accounts, "take_the_places_turn", counted)
    return taken


@pytest.mark.parametrize("path", ["signup", "create", "chosen", "invited", "first_sign_in", "invited_through"])
def test_an_account_made_meanwhile_in_another_case_is_found_under_the_turn(w, monkeypatch, capsys, turns, path):
    """MONA is made by another session after the path's first look found the name free (as it hashes the password):
    the path writes "mona" (another name, byte for byte, so its write goes through) and judges it again under the
    places' turn, taken for it even with no limit, and refuses in the words of a name taken at the same moment.
    Nothing of it is made. Mutations: the judgment under the turn left out: "mona" was made beside MONA; the
    turn and the judgment skipped where the plan sets no limit: made; each caught."""
    provider = _provider(w)
    if path == "chosen":
        made, code, _err = _host_invite(capsys)
        assert code == 0, made
    elif path in ("invited", "invited_through"):
        made = _invite(w, "mona")
    turns.clear()
    done = (_between_the_look_and_the_write if path == "create" else _meanwhile)(
        w, monkeypatch, _another_case_meanwhile("MONA"))
    failures = "account_invitation_accept_failed"
    if path == "signup":
        assert _refused(lambda: _signup(w, "mona")) == (400, RACE)
        failures = "account_self_signup_failed"
    elif path == "create":
        assert _refused(lambda: _create(w, "mona")) == (
            400, "Username 'mona' already exists as 'MONA': two usernames may not differ only in upper and lower case")
        failures = None
    elif path == "chosen":
        assert _refused(lambda: _accept_choosing(w, made["token"], "mona")) == (400, api.CHOSEN_USERNAME_RACE_WORDS)
    elif path == "invited":
        assert _refused(lambda: _accept(w, made["token"])) == (409, CANNOT)
    elif path == "first_sign_in":
        assert _refusal(lambda: _first_sign_in(w, provider, monkeypatch, "s-mona", "mona@example.com")) == (
            sso.USERNAME_UNAVAILABLE, "race_conflict")
        failures = None
    else:
        assert _refused(lambda: _accept_through(w, provider, made["token"], "s-mona", "mona@example.com",
                                                monkeypatch)) == _kept_out(sso.INVITATION_UNUSABLE)
    assert done, "the account was made between the first look and the write"
    assert turns, "the places' turn was taken"
    if failures:
        assert _audit_reasons(w, failures) == ["race_conflict"]
    assert "mona" not in _names(w) and "MONA" in _names(w)
    assert _rows(w, "external_identities") == []
    for row in _rows(w, "account_invitations"):
        assert row["accepted_at"] is None, "the invitation is still waiting"


@pytest.mark.parametrize("path", ["signup", "create", "chosen", "invited", "first_sign_in"])
def test_the_control_with_another_name_made_meanwhile_the_account_is_made_under_the_turn(w, monkeypatch, capsys,
                                                                                        turns, path):
    provider = _provider(w)
    if path == "chosen":
        made, code, _err = _host_invite(capsys)
        assert code == 0, made
    elif path == "invited":
        made = _invite(w, "mona")
    turns.clear()
    done = _meanwhile(w, monkeypatch, _another_case_meanwhile("monaco"))
    if path == "signup":
        assert _signup(w, "mona")["ok"] is True
    elif path == "create":
        assert _create(w, "mona").username == "mona"
    elif path == "chosen":
        assert _accept_choosing(w, made["token"], "mona") == {"ok": True, "username": "mona"}
    elif path == "invited":
        assert _accept(w, made["token"]) == {"ok": True, "username": "mona"}
    else:
        assert _first_sign_in(w, provider, monkeypatch, "s-mona", "mona@example.com") == "mona"
    assert done and turns
    assert {"mona", "monaco"} <= set(_names(w))


def test_a_chosen_name_and_the_invitations_own_are_told_apart_through_a_provider(w, monkeypatch):
    """take_its_place's refusal for a name taken under the turn: the name the person chose is USERNAME_TAKEN, the
    invitation's own INVITATION_UNUSABLE, an account made just in time USERNAME_UNAVAILABLE."""
    def refused_with(user_name, invited_as):
        def taken(db, **kw):
            raise host_accounts.NameTaken(kw["account"].username, "MONA")
        monkeypatch.setattr(api, "_enforce_user_cap", taken)
        invitation = None if invited_as is None else type("Inv", (), {"username": invited_as})()
        found = sso.Resolution(type("User", (), {"username": user_name})(), None, created=True,
                               invitation=invitation)
        with pytest.raises(sso.Refusal) as refused:
            sso.take_its_place(None, found)
        return refused.value.code, refused.value.detail
    assert refused_with("mona", "user-0a1b2c3d") == (sso.USERNAME_TAKEN, "race_conflict")
    assert refused_with("mona", "mona") == (sso.INVITATION_UNUSABLE, "race_conflict")
    assert refused_with("mona", None) == (sso.USERNAME_UNAVAILABLE, "race_conflict")
