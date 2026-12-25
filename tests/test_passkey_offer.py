"""The offer of a passkey after a sign-in with a password (app/core/passkey_offer.py, app/api/passkey_offer_router.py):
who gets it, its ticket, what the passkey made from it is, and what "Not now" and "Don't ask again" keep. And the
switch beside each key, "Also ask for a passkey after my password". Through the ASGI app with a software authenticator
and a cache whose clock the test moves. Offline."""
import time
import types
import uuid
from datetime import date, datetime, timedelta

import pytest

from _webauthn_softauth import FLAG, SoftAuthenticator
from test_passkey_routes import ORIGIN, Harness, _user
from test_passkey_second_factor import _call_h

pytestmark = pytest.mark.unit

OFFER = "/users/me/passkeys/offer"
OPTIONS = "/users/me/passkeys/register/options"
VERIFY = "/users/me/passkeys/register/verify"


class Cache:
    """The ceremonies' store with an end for each key, on a clock the test moves."""

    def __init__(self):
        self.now, self.rows = 0, {}

    def _alive(self, key):
        found = self.rows.get(key)
        return found if found is not None and found[1] > self.now else None

    def set(self, key, value, ex=None, nx=False):
        if nx and self._alive(key):
            return None
        self.rows[key] = (value, self.now + ex)
        return True

    def getdel(self, key):
        found = self._alive(key)
        self.rows.pop(key, None)
        return found and found[0]

    def ttl(self, key):
        found = self._alive(key)
        return found[1] - self.now if found else -2

    def expire(self, key, seconds):
        self.rows[key] = (self.rows[key][0], self.now + seconds)
        return True


class Offered:
    """A signed-in account in a vault that offers passkeys."""

    def __init__(self, monkeypatch, *, offers=True, totp=False, **user):
        from app.api import passkey_offer_router, user_management_api
        from app.core import public_url, webauthn_settings
        from app.core.models import UserPreference
        self.patch = monkeypatch
        self.person = _user(**user)
        self.h = Harness(monkeypatch, self.person, totp=totp)
        self.S, self.cache = self.h.S, Cache()
        self.h.redis = self.cache
        self.h.db.rows_of(UserPreference)
        self.kept = self.h.db.rows_of(UserPreference)
        monkeypatch.setitem(self.S.app.dependency_overrides, user_management_api.get_current_user, lambda: self.person)
        monkeypatch.setitem(self.S.app.dependency_overrides, passkey_offer_router.get_db, lambda: self.h.db)
        monkeypatch.setattr(passkey_offer_router, "limit_statements", lambda db: None)
        monkeypatch.setattr(public_url, "link_base", lambda: ORIGIN)
        monkeypatch.setattr(webauthn_settings, "offers", lambda: offers)
        monkeypatch.setattr(webauthn_settings, "passkeys_can_be_made", lambda: True)

    def token(self, *, ago=2, amr=("pwd",), sign_in="one", session="the-session", **more):
        from app.core.security import create_access_token
        claims = {"sub": str(self.person.id), "username": self.person.username, "session_token": session,
                  "amr": list(amr), "auth_time": int(time.time()) - ago, "sign_in_id": sign_in, **more}
        return {"Authorization": "Bearer " + create_access_token({k: v for k, v in claims.items() if v is not None})}

    def ask(self, **claims):
        status, body = _call_h(self.S, "POST", OFFER, None, self.token(**claims))
        assert status == 200, body
        return body

    def say(self, became, **more):
        return _call_h(self.S, "PUT", OFFER, {"became": became, **more}, self.token())

    def begin(self, ticket, *, session="the-session", **body):
        return _call_h(self.S, "POST", OPTIONS, {"offer_ticket": ticket, **body}, self.token(session=session))

    def finish(self, started, **make):
        credential = SoftAuthenticator().make_credential(started["options"], ORIGIN, **make)
        return _call_h(self.S, "POST", VERIFY, {"challenge_id": started["challenge_id"], "credential": credential},
                       self.token())

    def take_it(self, **claims):
        """The passkey made from the offer: the row as it was stored."""
        status, started = self.begin(self.ask(**claims)["ticket"])
        assert status == 200, started
        status, shown = self.finish(started)
        assert status == 201, shown
        return self.h.rows()[-1]

    def factors(self):
        from app.core.active_factors import active_factors
        return active_factors(self.h.db, self.person.id)


# --------------------------------------------------------------------------- the passkey made from it

def test_the_password_alone_goes_on_signing_in_after_the_offer_was_taken(monkeypatch):
    o = Offered(monkeypatch)
    offer = o.ask()
    assert offer["offer"] is True and set(offer) == {"offer", "ticket", "origin"} and offer["origin"] == ORIGIN
    status, started = o.begin(offer["ticket"])                               # no password, no code
    assert status == 200, started
    asked_of_the_device = started["options"]["publicKey"]["authenticatorSelection"]
    assert asked_of_the_device["authenticatorAttachment"] == "platform"
    assert asked_of_the_device["residentKey"] == "required" and asked_of_the_device["userVerification"] == "required"
    status, shown = o.finish(started)
    assert status == 201 and shown["asked_after_password"] is False, shown
    (row,) = o.h.rows()
    assert row.asked_after_password is False
    # A sign-in with the password owes nothing more; the key is there for whoever wants to show it.
    assert o.factors().owed_after_password is False and o.factors().can_be_shown is True
    assert o.S._passkey_signs_in_alone(o.h.db, o.person, row) is True
    # Recorded and told as every passkey is.
    assert [a["action"] for a in o.h.audits] == ["passkey_registered"]
    assert o.h.notices[0]["title"] == "A passkey was added to your account" and len(o.h.emails) == 1


def test_a_passkey_added_under_your_account_is_asked_for_as_before(monkeypatch):
    o = Offered(monkeypatch)
    status, started = _call_h(o.S, "POST", OPTIONS, {"current_password": "pw"}, o.token())
    assert status == 200
    choice = started["options"]["publicKey"]["authenticatorSelection"]
    assert choice.get("authenticatorAttachment") is None and choice["residentKey"] == "preferred"
    status, shown = o.finish(started)
    assert status == 201 and shown["asked_after_password"] is True
    assert o.h.rows()[0].asked_after_password is None and o.factors().owed_after_password is True


def test_one_code_at_the_sign_in_never_adds_a_passkey_as_well(monkeypatch):
    """Whoever owes a factor adds the next one with it: somebody lured out of one password and one code would else have
    left a stranger a passkey that lasts."""
    from app.core import passkey_offer
    o = Offered(monkeypatch, totp=True)
    with_the_code = {"amr": ("pwd", "totp"), "mfa_at": int(time.time())}
    assert o.ask(**with_the_code) == {"offer": False} and o.ask(sign_in="two") == {"offer": False}
    # Even a ticket, had there been one, stands in for no code.
    ticket = passkey_offer.give(o.person.id, o.S.hash_session_token("the-session"))
    status, refused = o.begin(ticket, current_password="pw")
    assert status == 403 and refused["detail"]["reason"] == "step_up_required" and o.h.rows() == []
    # Nor for a passkey that is asked for after the password.
    o = Offered(monkeypatch)
    o.take_it().asked_after_password = None
    assert o.ask(sign_in="two") == {"offer": False}


def test_a_second_device_takes_the_offer_and_the_password_still_goes_alone(monkeypatch):
    o = Offered(monkeypatch)
    o.take_it()
    second = o.take_it(sign_in="on the phone")
    assert second.asked_after_password is False and o.factors().owed_after_password is False


def test_a_passkey_from_the_offer_checked_the_person_whatever_the_vaults_rule_is(monkeypatch):
    from app.core import webauthn_settings
    from app.services import webauthn_service as ws
    o = Offered(monkeypatch)
    monkeypatch.setattr(webauthn_settings, "policy", lambda: ws.PasskeyPolicy(require_uv=False))
    _status, started = o.begin(o.ask()["ticket"])
    assert started["options"]["publicKey"]["authenticatorSelection"]["userVerification"] == "required"
    status, refused = o.finish(started, flags=FLAG.UP | FLAG.AT)
    assert status == 400 and refused["detail"]["reason"] == "user_not_verified" and o.h.rows() == []


def test_a_holder_who_becomes_an_administrator_is_asked_for_it(monkeypatch):
    from app.core.models import RoleEnum
    o = Offered(monkeypatch)
    o.take_it()
    assert o.factors().owed_after_password is False
    o.person.role = RoleEnum("admin")
    assert o.factors().owed_after_password is True


def test_where_the_requirement_of_the_role_was_lifted_nothing_is_offered(monkeypatch):
    """The server's operator lifted it for somebody whose browser could make no passkey. A passkey taken from the card
    ended the lifting, so every passkey was asked for, and the password alone signed in nowhere any more."""
    from app.core import webauthn_settings
    o = Offered(monkeypatch, passkey_requirement_cleared_at=datetime(2026, 11, 20), passkey_required_since=None)
    ticket = o.ask()["ticket"]                                                # no rule names the role yet
    status, started = o.begin(ticket)
    assert status == 200
    second = o.ask(sign_in="two")["ticket"]
    monkeypatch.setattr(webauthn_settings, "mode", lambda: webauthn_settings.REQUIRED_FOR_ROLES)
    monkeypatch.setattr(webauthn_settings, "required_roles", lambda: ("user",))
    assert o.ask(sign_in="three") == {"offer": False}
    status, refused = o.begin(second, current_password="pw")
    assert status == 409 and "no longer for your account" in refused["detail"]
    # One begun before the rule came is stored as what the card said, and the lifting stands.
    status, shown = o.finish(started)
    assert status == 201 and shown["asked_after_password"] is False
    assert o.person.passkey_requirement_cleared_at is not None and o.factors().owed_after_password is False
    assert _listed(o)[0]["asked_switch"] is False


def test_a_passkey_that_is_not_asked_for_is_no_answer_to_a_reset(monkeypatch):
    reset = datetime.utcnow() - timedelta(hours=1)
    o = Offered(monkeypatch, second_factor_reset_at=reset)
    status, started = o.begin("0" * 64, current_password="pw")
    assert status == 200 and o.finish(started)[0] == 201
    assert o.h.rows()[-1].asked_after_password is False and o.person.second_factor_reset_at == reset
    assert o.S._second_factor_to_set_up_again(o.h.db, o.person) is True
    # The one a sign-in asks for answers it, as before.
    assert o.h.register()[0] == 201 and o.person.second_factor_reset_at is None


def _held_until_it_sets_one_up(o):
    """The vault demands a second factor from now on, and the person's sign-in is held until one is set up."""
    S, monkeypatch = o.S, o.patch
    monkeypatch.setattr(S, "_second_factor_effective", lambda db, user, **kw: {"required": True, "in_effect": True})
    pending = types.SimpleNamespace(id=uuid.uuid4(), user_id=o.person.id, enrollment_required=True)
    monkeypatch.setitem(S.app.dependency_overrides, S.get_enrolling_principal, lambda: (o.person, pending))
    for name in ("refuse_a_passkey_at_the_administrations_hold", "refuse_a_factor_the_sign_in_could_not_finish",
                 "refuse_enrollment_before_the_accounts_factor"):
        monkeypatch.setattr(S.sign_in, name, lambda *a, **kw: None)
    monkeypatch.setattr(S.sign_in, "SignInResult", lambda *a, **kw: None)
    for name in ("methods_so_far", "provider_of", "provider_mfa_of", "ended_of"):
        monkeypatch.setattr(S.sign_in, name, lambda pending: [])
    monkeypatch.setattr(S.sign_in, "finish", lambda db, result: S.sign_in.PendingStep(stage="x", body={}))


@pytest.mark.parametrize("said", [{}, {"asked_after_password": False}], ids=["a ticket", "not asked for"])
def test_what_is_said_at_a_held_sign_in_changes_nothing(monkeypatch, said):
    """A passkey made at a sign-in that is held until a factor is set up is that factor, and is asked for from then on,
    whatever the request says: of an offer, or that it need not be asked for. The password alone would else go on
    leading to the set-up, for anybody who knows it."""
    o = Offered(monkeypatch)
    ticket = o.ask()["ticket"]
    _held_until_it_sets_one_up(o)
    status, started = o.begin(ticket, **said)
    assert status == 200
    assert started["options"]["publicKey"]["authenticatorSelection"]["residentKey"] == "preferred"
    assert started["options"]["publicKey"]["authenticatorSelection"].get("authenticatorAttachment") is None
    status, body = o.finish(started)
    assert status == 201 and body["passkey"]["asked_after_password"] is True, body
    assert o.h.rows()[-1].asked_after_password is None and o.factors().owed_after_password is True


def test_a_passkey_begun_before_the_demand_and_finished_at_the_held_sign_in_is_the_factor(monkeypatch):
    """Begun from the card, or as one that need not be asked for, in an open session. Then a factor is demanded, the same
    person signs in, is held at the set-up, and finishes that passkey there. It is what the sign-in was held for.
    Mutation: the held sign-in not asked about: stored as not asked for."""
    for begin in (lambda o: o.begin(o.ask()["ticket"]),
                  lambda o: _call_h(o.S, "POST", OPTIONS, {"current_password": "pw", "asked_after_password": False},
                                    o.token())):
        with monkeypatch.context() as patch:
            o = Offered(patch)
            status, started = begin(o)
            assert status == 200, started
            _held_until_it_sets_one_up(o)
            status, body = o.finish(started)
            assert status == 201 and body["passkey"]["asked_after_password"] is True, body
            assert o.h.rows()[-1].asked_after_password is None and o.factors().owed_after_password is True


# --------------------------------------------------------------------------- the ticket

def test_the_ticket_is_given_once_for_each_sign_in(monkeypatch):
    o = Offered(monkeypatch)
    assert o.ask()["offer"] is True
    assert o.ask() == {"offer": False}
    o.cache.now = 60                                    # to the end of the minute in which a sign-in may ask
    assert o.ask(ago=59) == {"offer": False}
    assert o.ask(sign_in="the next one")["offer"] is True


@pytest.mark.parametrize("claims", [
    {"ago": 61}, {"ago": 3600}, {"amr": ("hwk",)}, {"amr": ("fed",)}, {"amr": ()}, {"amr": None}, {"sign_in": None},
    {"auth_time": None}], ids=["after a minute", "an hour later", "a passkey", "a provider", "no proof",
                              "an older release's", "without its sign-in", "without its time"])
def test_a_session_that_did_not_just_type_the_password_gets_none(monkeypatch, claims):
    o = Offered(monkeypatch)
    if claims.get("amr", ()) is None:
        token = o.token(amr=())
        from app.core.security import create_access_token
        token = {"Authorization": "Bearer " + create_access_token({
            "sub": str(o.person.id), "session_token": "the-session", "auth_time": int(time.time()), "sign_in_id": "x"})}
        assert _call_h(o.S, "POST", OFFER, None, token) == (200, {"offer": False})
    else:
        assert o.ask(**claims) == {"offer": False}
    assert o.cache.rows == {}


def test_the_ticket_works_once_and_only_in_the_session_it_was_given_to(monkeypatch):
    o = Offered(monkeypatch)
    ticket = o.ask()["ticket"]
    status, refused = o.begin(ticket, session="another-session")
    assert status == 400 and "password" in refused["detail"]                  # the proof every registration owes
    assert o.begin(ticket)[0] == 400                                          # and it is gone
    ticket = o.ask(sign_in="two")["ticket"]
    assert o.begin(ticket)[0] == 200
    assert o.begin(ticket)[0] == 400
    # Another account's ticket, in a session of the same number: no.
    ticket = o.ask(sign_in="three")["ticket"]
    monkeypatch.setattr(o.person, "id", uuid.uuid4())
    assert o.begin(ticket)[0] == 400


@pytest.mark.parametrize("ticket", ["", "x", "0" * 64, "0" * 65, "../asked", "Z" * 64])
def test_what_is_no_ticket_is_none(monkeypatch, ticket):
    o = Offered(monkeypatch)
    assert o.begin(ticket)[0] == 400


def test_the_ticket_is_no_receipt_of_a_step_up(monkeypatch):
    o = Offered(monkeypatch)
    ticket = o.ask()["ticket"]
    assert o.cache.rows and all(key.startswith("passkey_offer:") and ticket not in key for key in o.cache.rows)
    status, refused = _call_h(o.S, "DELETE", f"/users/me/passkeys/{uuid.uuid4()}", None,
                              {**o.token(), "X-Second-Factor": ticket})
    assert status == 403, refused


def test_behind_the_welcome_tour_the_ticket_waits_and_from_the_card_on_it_ends_soon(monkeypatch):
    o = Offered(monkeypatch)
    ticket = o.ask()["ticket"]
    o.cache.now = 25 * 60                                                     # the tour, and a talk with a neighbour
    assert o.say("shown", ticket=ticket)[0] == 200
    o.cache.now += 4 * 60
    assert o.begin(ticket)[0] == 200                                          # inside the thirty minutes
    # Shown early, it lives ten minutes from there, and saying so again adds none.
    o.cache.now = 0
    o.kept.clear()                                                            # another person's account, say
    ticket = o.ask(sign_in="two")["ticket"]
    o.say("shown", ticket=ticket)
    o.cache.now = 9 * 60
    o.say("shown", ticket=ticket)
    o.cache.now = 10 * 60 + 1
    assert o.begin(ticket)[0] == 400
    o.cache.now = 0
    o.kept.clear()
    ticket = o.ask(sign_in="three")["ticket"]
    o.cache.now = 30 * 60 + 1
    assert o.begin(ticket)[0] == 400


def test_with_the_ticket_over_the_password_is_asked_and_the_passkey_is_the_one_that_was_offered(monkeypatch):
    o = Offered(monkeypatch)
    ticket = o.ask()["ticket"]
    o.cache.now = 31 * 60
    assert o.begin(ticket)[0] == 400
    assert o.begin(ticket, current_password="not it")[0] == 400
    status, started = o.begin(ticket, current_password="pw")
    assert status == 200 and started["options"]["publicKey"]["authenticatorSelection"]["residentKey"] == "required"
    status, shown = o.finish(started)
    assert status == 201 and shown["asked_after_password"] is False
    assert o.factors().owed_after_password is False


def test_under_your_account_the_person_says_whether_it_is_asked_for(monkeypatch):
    """The same passkey as the card's, made with the password: used, not asked for, on this device or, unless the page
    asks for this one, on any (a phone, a security key). It signs its owner in alone, so it must check them."""
    o = Offered(monkeypatch)
    began = lambda **body: _call_h(o.S, "POST", OPTIONS, body, o.token())                    # noqa: E731
    assert began(asked_after_password=False)[0] == 400                                       # the password first
    assert began(asked_after_password=False, current_password="not it")[0] == 400
    for this_device in (False, True):
        status, started = began(asked_after_password=False, current_password="pw", this_device=this_device)
        assert status == 200, started
        how = started["options"]["publicKey"]["authenticatorSelection"]
        assert (how["residentKey"], how["userVerification"]) == ("required", "required")
        assert how.get("authenticatorAttachment") == ("platform" if this_device else None)
        status, shown = o.finish(started)
        assert status == 201 and shown["asked_after_password"] is False and o.h.rows()[-1].asked_after_password is False
    assert o.factors().owed_after_password is False
    # Ticked, it is the passkey every one was: asked for from then on.
    status, started = began(asked_after_password=True, current_password="pw", this_device=True)
    assert started["options"]["publicKey"]["authenticatorSelection"].get("authenticatorAttachment") is None
    status, shown = o.finish(started)
    assert status == 201 and shown["asked_after_password"] is True and o.factors().owed_after_password is True


def test_it_is_not_for_whoever_is_asked_for_a_passkey_whatever_they_choose(monkeypatch):
    from app.core.models import RoleEnum
    o = Offered(monkeypatch)
    o.person.role = RoleEnum("admin")
    status, refused = _call_h(o.S, "POST", OPTIONS, {"asked_after_password": False, "current_password": "pw"}, o.token())
    assert status == 409 and "Your role" in refused["detail"], refused


def test_of_two_devices_of_a_kind_the_second_has_a_number(monkeypatch):
    """The page names it by the kind of device, and somebody who lost one has to tell which it is. A name of the
    person's own, given to a passkey that is asked for, stays as they typed it."""
    o = Offered(monkeypatch)
    names = []
    for label in ("Windows computer", "Windows computer", "windows computer", "Mac", None, None):
        status, started = _call_h(o.S, "POST", OPTIONS, {"asked_after_password": False, "current_password": "pw"},
                                  o.token())
        assert status == 200, started
        credential = SoftAuthenticator().make_credential(started["options"], ORIGIN)
        status, shown = _call_h(o.S, "POST", VERIFY, {"challenge_id": started["challenge_id"],
                                                      "credential": credential, "label": label}, o.token())
        assert status == 201, shown
        names.append(shown["label"])
    assert names == ["Windows computer", "Windows computer 2", "windows computer 3", "Mac", "", ""]
    status, started = _call_h(o.S, "POST", OPTIONS, {"current_password": "pw"}, o.token())
    credential = SoftAuthenticator().make_credential(started["options"], ORIGIN)
    shown = _call_h(o.S, "POST", VERIFY, {"challenge_id": started["challenge_id"], "credential": credential,
                                          "label": "Mac"}, o.token())[1]
    assert shown["label"] == "Mac"
    long = "x" * o.S.PASSKEY_LABEL_MAX
    apart = o.S._passkey_label_apart(long, [types.SimpleNamespace(label=long)])
    assert len(apart) == o.S.PASSKEY_LABEL_MAX and apart.endswith("x 2")


def test_your_account_is_told_whether_there_is_a_choice_and_whether_one_press_does_it(monkeypatch):
    from app.core.models import RoleEnum, WebAuthnCredential
    o = Offered(monkeypatch)
    told = lambda: tuple(_call_h(o.S, "GET", "/users/me/passkeys", None, o.token())[1][k]                # noqa: E731
                         for k in ("asked_choice", "one_touch"))
    assert told() == (True, True)
    row = o.take_it()
    assert told() == (True, True)                            # another device may have one too
    row.asked_after_password = None
    assert told() == (False, False)                          # a factor is owed: proved with that, and no choice left
    row.asked_after_password = False
    o.person.role = RoleEnum("admin")
    assert told() == (False, False)
    o.h.db.rows_of(WebAuthnCredential).clear()               # their first is asked for whatever they would say
    assert told() == (False, False)


def test_your_account_says_what_a_removal_and_a_loss_would_cost(monkeypatch):
    """What the page says of the second factor is the vault's to know: that it goes with this key though others stay;
    that this one key is all there is; that the password signs in alone, or that a rule holds it at a set-up.
    Mutations: the other keys left out; a synced one's device named; the password promised under a demand, or beside an
    authenticator app."""
    from app.core.models import SecondFactorEnrollment
    o = Offered(monkeypatch)
    in_effect = {"demanded": False}
    monkeypatch.setattr(o.S, "_login_second_factor_in_effect",
                        lambda db, user: in_effect["demanded"] or o.factors().owed_after_password)

    def told():
        answer = _call_h(o.S, "GET", "/users/me/passkeys", None, o.token())[1]
        return ([key["removal_says"] for key in answer["passkeys"]], answer["only_factor_says"],
                answer["password_goes_on"])
    alone = "Your password will then sign you in alone, without a passkey."
    phone = o.take_it()
    phone.label, phone.backup_eligible = "Phone", False
    assert told() == ([None], None, True)                             # offered: nothing goes with it
    laptop = o.take_it(sign_in="two")
    phone.asked_after_password = True
    assert told() == ([alone, None], None, False)                     # the lost phone takes the second factor along
    laptop.asked_after_password = None
    assert told() == ([None, None], None, False)                      # the other one is still asked for
    laptop.retired_at = datetime.utcnow()
    whom = {"tell": "an administrator"}
    monkeypatch.setattr(o.S, "_whom_to_tell", lambda db, user: whom["tell"])
    says = ('Your passkey "Phone" is your only second factor. If you lose the device it is on, you cannot sign in, and an '
            "administrator has to reset your second factor. Add a second passkey or an authenticator app.")
    assert told() == ([alone], says, False)
    whom["tell"] = "the person who runs the server"                   # said to the only administrator
    assert told()[1] == says.replace("an administrator", whom["tell"])
    phone.backup_eligible, phone.label = True, None
    assert told()[1].startswith("Your passkey is your only second factor. If you lose it, you cannot sign in")
    o.person.password_hash = None                                     # signs in through a provider
    assert told() == (["Your sign-in will then ask for no second factor."], told()[1], False)
    assert told()[1].endswith("Add a second passkey.")
    o.person.password_hash = "x"
    phone.asked_after_password = False
    in_effect["demanded"] = True                                      # a rule came: the password leads to a set-up
    assert told() == ([None], None, False)
    in_effect["demanded"] = False
    phone.asked_after_password = True
    assert told()[0] == [alone]
    o.h.db.rows_of(SecondFactorEnrollment).append(types.SimpleNamespace(
        id=uuid.uuid4(), user_id=o.person.id, method="totp", status="active", created_at=datetime.utcnow(),
        confirmed_at=datetime.utcnow()))
    assert told() == ([None], None, False)                            # the sign-in goes on asking for its code


def test_an_authenticator_set_up_since_is_asked_for(monkeypatch):
    from app.core.models import SecondFactorEnrollment
    o = Offered(monkeypatch)
    ticket = o.ask()["ticket"]
    o.h.db.rows_of(SecondFactorEnrollment).append(types.SimpleNamespace(
        id=uuid.uuid4(), user_id=o.person.id, method="totp", status="active", created_at=datetime.utcnow(),
        confirmed_at=datetime.utcnow()))
    status, refused = o.begin(ticket, current_password="pw")
    assert status == 403 and refused["detail"]["reason"] == "step_up_required"


def test_without_the_cache_nothing_is_offered_and_a_ticket_is_refused_closed(monkeypatch):
    o = Offered(monkeypatch)
    ticket = o.ask()["ticket"]

    class Down:
        def __getattr__(self, name):
            def fail(*a, **kw):
                raise ConnectionError("down")
            return fail
    o.h.redis = Down()
    assert o.ask(sign_in="two") == {"offer": False}
    status, said = o.say("shown", ticket=ticket)         # the ticket cannot be shortened, and it was on the screen
    assert status == 200 and said["kept"].startswith("later-1-")
    assert o.begin(ticket)[0] == 503


# --------------------------------------------------------------------------- who

def test_nobody_is_offered_one_where_it_would_not_be_the_whole_sign_in(monkeypatch):
    from app.core import auditor_rights, password_origin, webauthn_settings
    from app.services import sso_freshness
    assert Offered(monkeypatch, role="external").ask()["offer"] is True
    assert Offered(monkeypatch, role="admin").ask() == {"offer": False}
    assert Offered(monkeypatch, sso_only=True).ask() == {"offer": False}
    assert Offered(monkeypatch, password_hash=None).ask() == {"offer": False}
    assert Offered(monkeypatch, _is_temp_session=True).ask() == {"offer": False}
    assert Offered(monkeypatch, offers=False).ask() == {"offer": False}

    def with_(module, name, value):
        with monkeypatch.context() as patch:
            o = Offered(patch)
            patch.setattr(module, name, value)
            return o.ask()
    assert with_(webauthn_settings, "enabled", lambda: False) == {"offer": False}
    assert with_(webauthn_settings, "passkeys_can_be_made", lambda: False) == {"offer": False}
    assert with_(webauthn_settings, "sign_in_roles", lambda: ("external",)) == {"offer": False}
    assert with_(webauthn_settings, "_role_rule_names", lambda user: True) == {"offer": False}
    assert with_(password_origin, "nobody_knows", lambda user: True) == {"offer": False}
    assert with_(sso_freshness, "held_to_a_provider", lambda db, user, **kw: object()) == {"offer": False}
    right = types.SimpleNamespace(status="active", approved_credential_ids=[])
    assert with_(auditor_rights, "open_grant", lambda db, user_id, **kw: right) == {"offer": False}


def test_an_account_with_as_many_passkeys_as_it_may_hold_is_offered_none(monkeypatch):
    o = Offered(monkeypatch)
    o.take_it()
    monkeypatch.setattr(o.S, "PASSKEY_LIMIT", 1)
    assert o.ask(sign_in="two") == {"offer": False}
    monkeypatch.setattr(o.S, "PASSKEY_LIMIT", 2)
    assert o.ask(sign_in="three")["offer"] is True


@pytest.mark.parametrize("what", ["offers", "role", "limit"])
def test_who_is_offered_one_is_judged_again_when_the_ticket_is_used(monkeypatch, what):
    from app.core import webauthn_settings
    from app.core.models import RoleEnum
    o = Offered(monkeypatch)
    ticket = o.ask()["ticket"]
    if what == "offers":
        monkeypatch.setattr(webauthn_settings, "offers", lambda: False)     # an administrator turned the offer off
    elif what == "role":
        o.person.role = RoleEnum("admin")
    else:
        monkeypatch.setattr(o.S, "PASSKEY_LIMIT", 0)
    status, refused = o.begin(ticket)
    assert status in (400, 409), refused
    assert o.h.rows() == []


@pytest.mark.parametrize("address, can", [("https://vault.example.test", True), ("http://vault.example.test", False),
                                          ("https://192.0.2.10", False)])
def test_a_vault_without_a_name_or_without_https_offers_none(monkeypatch, address, can):
    """passkeys_can_be_made is what says so; here with the real one."""
    from app.core import public_url, webauthn_settings
    real = webauthn_settings.passkeys_can_be_made
    o = Offered(monkeypatch)
    monkeypatch.setattr(webauthn_settings, "passkeys_can_be_made", real)
    monkeypatch.setattr(public_url, "link_base", lambda: address)
    assert o.ask()["offer"] is can


# --------------------------------------------------------------------------- "Not now" and "Don't ask again"

def test_not_now_comes_again_after_thirty_days_and_three_times_are_all(monkeypatch):
    from app.api import passkey_offer_router as routes
    o = Offered(monkeypatch)
    day = [date(2026, 3, 1)]
    monkeypatch.setattr(routes, "_today", lambda: day[0])
    asked = iter(range(100))

    def offered():
        return o.ask(sign_in=f"n{next(asked)}")["offer"]
    for time_nr in (1, 2, 3):
        assert offered() is True, time_nr
        assert o.say("later") == (200, {"kept": f"later-{time_nr}-{day[0].isoformat()}"})
        assert o.say("later")[1]["kept"] == f"later-{time_nr}-{day[0].isoformat()}"      # another tab, the same card
        assert offered() is False
        day[0] += timedelta(days=29)
        assert offered() is False
        day[0] += timedelta(days=1)
    day[0] += timedelta(days=4000)
    assert offered() is False


def test_a_card_nobody_answers_is_not_there_at_every_sign_in(monkeypatch):
    """On the screen it counts as "Not now". Mutation: "shown" kept as nothing: it comes at each of them."""
    from app.api import passkey_offer_router as routes
    o = Offered(monkeypatch)
    day = [date(2026, 3, 1)]
    monkeypatch.setattr(routes, "_today", lambda: day[0])
    came = []
    for sign_in in range(200):
        answer = o.ask(sign_in=f"day {sign_in}")
        if answer["offer"]:
            came.append(sign_in)
            assert o.say("shown", ticket=answer["ticket"]) == (200, {"kept": f"later-{len(came)}-{day[0].isoformat()}"})
        day[0] += timedelta(days=1)
        if answer["offer"] and len(came) == 2:          # pressed the next morning, on the card left open: still that one
            assert o.say("later")[1]["kept"].startswith("later-2-")
    assert came == [0, 30, 60]


def test_once_it_was_taken_the_other_devices_are_offered_one_too(monkeypatch):
    """The card was on the screen before it was taken, and that must not keep the phone from being asked. Mutation: what
    was put off is not taken away."""
    from app.api import passkey_offer_router as routes
    o = Offered(monkeypatch)
    o.kept.append(types.SimpleNamespace(user_id=o.person.id, preferences={"theme": "dark"}))

    def take(sign_in):
        ticket = o.ask(sign_in=sign_in)["ticket"]
        kept = o.say("shown", ticket=ticket)[1]["kept"]
        assert o.finish(o.begin(ticket)[1])[0] == 201
        return kept
    assert take("the laptop").startswith("later-1-") and o.kept[0].preferences == {"theme": "dark"}
    assert o.ask(sign_in="the phone")["offer"] is True
    # Begun with the card, then "Don't ask again" in another tab: that stays.
    started = o.begin(o.ask(sign_in="again")["ticket"])[1]
    o.say("never")
    assert o.finish(started)[0] == 201 and o.kept[0].preferences == {"theme": "dark", "passkey_offer": "never"}
    # The passkey is stored whatever becomes of the preference.
    p = Offered(monkeypatch)
    started = p.begin(p.ask()["ticket"])[1]
    monkeypatch.setattr(routes, "limit_statements", lambda db: (_ for _ in ()).throw(RuntimeError("no database")))
    assert p.finish(started)[0] == 201 and len(p.h.rows()) == 1


def test_a_passkey_that_is_asked_for_leaves_the_answer_as_it_is(monkeypatch):
    o = Offered(monkeypatch)
    o.say("later")
    before = dict(o.kept[0].preferences)
    status, started = _call_h(o.S, "POST", OPTIONS, {"current_password": "pw"}, o.token())
    assert status == 200 and o.finish(started)[0] == 201 and o.kept[0].preferences == before


def test_do_not_ask_again_is_for_good_on_every_device(monkeypatch):
    from app.api import passkey_offer_router as routes
    o = Offered(monkeypatch)
    o.kept.append(types.SimpleNamespace(user_id=o.person.id, preferences={"theme": "dark"}))
    assert o.say("never") == (200, {"kept": "never"})
    assert o.kept[0].preferences == {"theme": "dark", "passkey_offer": "never"}
    # Kept with the account, not with the browser: another sign-in on another device, years later.
    monkeypatch.setattr(routes, "_today", lambda: date(2036, 1, 1))
    assert o.ask(sign_in="another device") == {"offer": False}
    assert o.say("later")[1]["kept"] == "never"


def test_the_answer_is_written_by_its_own_route_alone_and_read_with_the_preferences(monkeypatch):
    o = Offered(monkeypatch)
    S = o.S
    assert "passkey_offer" not in S.PreferencesUpdate.model_fields
    keep = S._sanitize_preferences
    assert keep({"passkey_offer": "never"}) == {"passkey_offer": "never"}
    assert keep({"passkey_offer": "later-2-2026-03-01"}) == {"passkey_offer": "later-2-2026-03-01"}
    assert keep({"passkey_offer": "later"}) == keep({"passkey_offer": "<b>"}) == {}
    assert o.say("always")[0] == 422 and o.say("later", days=1)[0] == 422
    o.person._is_temp_session = True
    assert o.say("never")[0] == 403 and o.kept == []


def test_a_kept_answer_that_is_no_answer_asks():
    from app.core import passkey_offer as po
    today = date(2026, 3, 1)
    assert po.due(None, today) and po.due("later-1-2026-99-99", today) and po.due(7, today)
    assert not po.due("later-1-2026-02-20", today) and not po.due("later-3-2020-01-01", today)


# --------------------------------------------------------------------------- the switch beside each key

def _switch(o, row, asked, *, receipt=None, **body):
    headers = {**o.token(), **({"X-Second-Factor": receipt} if receipt else {})}
    return _call_h(o.S, "POST", f"/users/me/passkeys/{row.id}/asked-after-password", {"asked": asked, **body}, headers)


def _listed(o):
    status, body = _call_h(o.S, "GET", "/users/me/passkeys", None, o.token())
    assert status == 200, body
    return body["passkeys"]


def test_off_needs_the_proof_that_removing_the_key_needs_and_is_recorded_and_told(monkeypatch):
    o = Offered(monkeypatch)
    row = o.take_it()
    row.asked_after_password = None                                           # a key as every key was before
    o.h.audits.clear(), o.h.notices.clear(), o.h.emails.clear()
    status, refused = _switch(o, row, False)
    assert status == 403 and refused["detail"]["action"] == "account.second_factor", refused
    assert _switch(o, row, False, current_password="pw")[0] == 403            # the password is no such proof
    assert row.asked_after_password is None and o.h.audits == [] and o.h.notices == []
    status, shown = _switch(o, row, False, receipt="ok")
    assert status == 200 and shown["asked_after_password"] is False, shown
    assert o.h.receipts[-1] == ("account.second_factor", "ok")
    assert row.asked_after_password is False and o.factors().owed_after_password is False
    assert [(a["action"], a["details"]) for a in o.h.audits] == [
        ("passkey_asked_changed", {"passkey_id": str(row.id), "asked": False})]
    (notice,) = o.h.notices
    assert notice["title"] == "A passkey is no longer asked for after your password"
    # This vault has no administrator to tell.
    assert "tell the person who runs the server" in notice["body"] and len(o.h.emails) == 1


def test_on_asks_for_the_password_and_for_something_to_fall_back_on(monkeypatch):
    o = Offered(monkeypatch)
    row = o.take_it()
    (key,) = _listed(o)
    assert key["asked_switch"] is True and "second passkey first" in key["asked_stays_because"]
    status, refused = _switch(o, row, True, current_password="pw")
    assert status == 409 and "lock you out" in refused["detail"]
    second = o.take_it(sign_in="on the phone")
    assert [k["asked_stays_because"] for k in _listed(o)] == [None, None]
    o.h.audits.clear(), o.h.notices.clear()
    assert _switch(o, row, True)[0] == 400 and _switch(o, row, True, current_password="not it")[0] == 400
    assert row.asked_after_password is False
    assert [(a["action"], a["status"]) for a in o.h.audits] == [("passkey_asked_changed", "failure")]
    status, shown = _switch(o, row, True, current_password="pw")
    assert status == 200 and shown["asked_after_password"] is True and o.factors().owed_after_password is True
    assert o.h.audits[-1]["details"] == {"passkey_id": str(row.id), "asked": True}
    assert o.h.notices[-1]["title"] == "A passkey is asked for after your password"
    # Said twice, it is one change.
    told = len(o.h.notices)
    assert _switch(o, row, True)[0] == 200 and len(o.h.notices) == told
    assert second.asked_after_password is False


def test_every_guess_at_the_password_there_is_counted(monkeypatch):
    from app.core.rate_limiter import rate_limiter
    o = Offered(monkeypatch)
    row = o.take_it()
    o.take_it(sign_in="on the phone")
    tries = []

    def limited(*a, **kw):
        if kw.get("prefix") != "passkey_register":
            return True, 1, 0
        tries.append(kw["identifier"])
        return False, 0, int(time.time()) + 60
    monkeypatch.setattr(rate_limiter, "check_rate_limit", limited)
    assert _switch(o, row, True, current_password="pw")[0] == 429 and tries == [str(o.person.id)]


def test_off_is_refused_for_the_last_factor_of_somebody_who_must_hold_one(monkeypatch):
    o = Offered(monkeypatch)
    row = o.take_it()
    row.asked_after_password = None
    monkeypatch.setattr(o.S, "_second_factor_effective", lambda db, user, **kw: {"required": True, "in_effect": True})
    (key,) = _listed(o)
    assert "required for your account" in key["asked_stays_because"]
    receipts = len(o.h.receipts)
    status, refused = _switch(o, row, False, receipt="ok")
    assert status == 409 and "required for your account" in refused["detail"]
    assert len(o.h.receipts) == receipts and row.asked_after_password is None        # no proof was spent on it


def test_the_switch_is_not_for_those_whose_every_key_is_asked_for(monkeypatch):
    o = Offered(monkeypatch)
    row = o.take_it()
    from app.core.models import RoleEnum
    o.person.role = RoleEnum("admin")
    (key,) = _listed(o)
    assert key["asked_after_password"] is True and key["asked_switch"] is False
    status, refused = _switch(o, row, False, receipt="ok")
    assert status == 409 and "Your role" in refused["detail"]
    assert row.asked_after_password is False                                  # as it was written when it was made


def test_giving_a_key_a_name_changes_nothing_but_the_name(monkeypatch):
    o = Offered(monkeypatch)
    row = o.take_it()
    before = {k: v for k, v in vars(row).items() if k not in ("_sa_instance_state", "label")}
    status, shown = _call_h(o.S, "PATCH", f"/users/me/passkeys/{row.id}",
                            {"label": "laptop", "asked": True, "asked_after_password": True}, o.token())
    assert status in (200, 422), shown
    status, shown = _call_h(o.S, "PATCH", f"/users/me/passkeys/{row.id}", {"label": "laptop"}, o.token())
    assert status == 200 and shown["label"] == "laptop" and shown["asked_after_password"] is False
    assert {k: v for k, v in vars(row).items() if k not in ("_sa_instance_state", "label")} == before


def test_nobody_turns_the_switch_on_another_accounts_key(monkeypatch):
    o = Offered(monkeypatch)
    row = o.take_it()
    row.user_id = uuid.uuid4()
    assert _switch(o, row, True, current_password="pw")[0] == 404
