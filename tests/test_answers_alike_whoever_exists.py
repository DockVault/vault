"""Answers that tell nobody whether an account exists, offline on a real database.

  * Sign-up judges the username before the address: a username that is taken is answered "That username is already
    taken." whether the address typed has an account, is held by an invitation, or is free, so a taken username tried
    with one address after another tells nobody which of them has an account. A free username with a taken address is
    answered as before, in the domain gate's words.
  * An invitation's acceptance with an address typed (the invitation carries none) judges the invitation's username
    first: one taken since the invitation was made is answered "This invitation cannot be completed." whatever the
    address, as the account's write would answer it; the invitation stays usable and nothing is written. With its
    username free, a taken address is still refused and nothing is written (in its own words, which this file does
    not pin: whether they should be the generic ones sign-up gives is not settled here).

PATCH /users/me with email-change verification off still answers a taken address in words: the direct change has no
answer that is the same for a taken and a free address (a free one is written and shown back), and the flow that
can answer alike is the verified change, which a deployment turns on.
"""
import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import PASSWORD, _person, _rows, world  # noqa: E402,F401
from test_account_places import _as, _audit_reasons, _quiet, _refused, _req  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit

TAKEN = (400, "That username is already taken.")
NOT_ALLOWED = (400, "This email provider is not allowed to sign up.")
CANNOT = (409, "This invitation cannot be completed.")


# --------------------------------------------------------------------------- sign-up

@pytest.fixture
def people(world, monkeypatch):
    """bob (bob@example.com) and carol (carol@example.com) have accounts; root is an administrator; an invitation
    holds ivy@example.com. Sign-up on, no rate limit, no plan limit."""
    w = world
    monkeypatch.setattr(settings, "plan_max_users", -1)
    _quiet(monkeypatch)
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN, email="root@example.com")
    w.bob = _person(w, "bob", email="bob@example.com")
    w.carol = _person(w, "carol", email="carol@example.com")
    made = _as(w, w.root, api.create_invite, payload=api.InviteCreate(username="ivy", email="ivy@example.com"),
               request=_req())
    assert made["token"]
    return w


def _signup(w, username, email):
    with w.factory() as db:
        return run_coroutine(api.self_signup(
            payload=api.SignupRequest(username=username, password=PASSWORD, email=email), request=_req(), db=db))


def test_a_taken_username_is_answered_alike_whether_or_not_the_address_has_an_account(people):
    """Mutation: the address judged before the username (as 0.37.0 did): the address with an account is answered in
    the domain gate's words and the invited one too, while the free one is answered as taken; caught."""
    w = people
    answers = {email: _refused(lambda: _signup(w, "bob", email))
               for email in ("carol@example.com", "CAROL@example.com", "ivy@example.com", "nobody@example.com")}
    assert set(answers.values()) == {TAKEN}, answers
    assert _audit_reasons(w, "account_self_signup_failed") == ["username_taken"] * 4
    assert {u["username"] for u in _rows(w, "users")} == {"root", "bob", "carol"}, "nothing made"
    # The control: a free username with a taken or an invited address is refused as before, in the domain gate's
    # words, and with a free address the account is made.
    assert _refused(lambda: _signup(w, "dora", "carol@example.com")) == NOT_ALLOWED
    assert _refused(lambda: _signup(w, "dora", "ivy@example.com")) == NOT_ALLOWED
    assert _audit_reasons(w, "account_self_signup_failed")[4:] == ["email_in_use", "email_invited"]
    assert _signup(w, "dora", "dora@example.com") == {"ok": True, "username": "dora"}


# --------------------------------------------------------------------------- an invitation's acceptance

def _accept(w, token, email):
    with w.factory() as db:
        return run_coroutine(api.accept_invite(token=token, payload=api.InviteAccept(password=PASSWORD, email=email),
                                               request=_req(), db=db))


def test_an_invitation_whose_username_was_taken_is_answered_alike_whatever_address_is_typed(people):
    """An administrator invites "dora" with no address; a sign-up takes "dora" before she accepts. Mutation: the
    typed address judged before the username (as 0.37.0 did): the taken address is answered "already in use", the
    free one by the account's write; caught."""
    w = people
    made = _as(w, w.root, api.create_invite, payload=api.InviteCreate(username="dora"), request=_req())
    _person(w, "dora")
    answers = {email: _refused(lambda: _accept(w, made["token"], email))
               for email in ("carol@example.com", "Carol@Example.com", "nobody@example.com")}
    assert set(answers.values()) == {CANNOT}, answers
    assert _audit_reasons(w, "account_invitation_accept_failed") == ["username_taken"] * 3
    (inv,) = _rows(w, "account_invitations", username="dora")
    assert inv["accepted_at"] is None and inv["revoked_at"] is None, "the invitation stays as it was"
    assert [u["email"] for u in _rows(w, "users", username="dora")] == [None], "nothing written"
    # The control: an invitation whose username is free still refuses a taken address (a refusal, not the account's
    # write: nothing is written and the invitation stays usable), and accepts a free one.
    free = _as(w, w.root, api.create_invite, payload=api.InviteCreate(username="erin"), request=_req())
    assert _refused(lambda: _accept(w, free["token"], "carol@example.com"))[0] == 400
    assert _audit_reasons(w, "account_invitation_accept_failed")[3:] == ["email_in_use"]
    assert not _rows(w, "users", username="erin")
    assert _accept(w, free["token"], "erin@example.com") == {"ok": True, "username": "erin"}
