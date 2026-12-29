"""What a promotion takes with a password somebody else may have known, and where the link to a new one goes.

While somebody else may know an account's password (app/core/password_origin.py, known_since), a change made from the
account says nothing of who made it. So an address put there in that time is mailed no link to choose a password
(app/core/unproven_address.py), what was added in that time goes with the password unless the administrator keeps it
(app/core/added_meanwhile.py), and a change of the account's own address is told to the person and to the address
before. Offline; the routes run with the stand-ins of test_password_origin.py.
"""
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from test_password_origin import (OLD, PROMOTE, _answer, _audit, _link, _own_after_one_set_by,  # noqa: F401
                                  _request, _use, _user, api, cc, db, po, world)

from app.core import added_meanwhile, admin_grants, email_confirmation, otp_service, unproven_address  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ADMIN = m.RoleEnum.ADMIN
NEW = "bob@elsewhere.example"
FIRST = "bob@example.com"
HERE = "You get a link here to choose a new one, and give it to {} in person."      # no email goes


def _bare(route):
    while hasattr(route, "__wrapped__"):
        route = route.__wrapped__
    return route


def _patch(db, actor, target, **fields):
    return run_coroutine(api.update_user(user_id=target.id, user_update=api.UserUpdate(**fields), current_user=actor,
                                         db=db, request=_request()))


def _own_address(db, person, address):
    """The account changes its own address, with its password alone."""
    run_coroutine(api.update_own_account(body=api.SelfUpdate(current_password=OLD, email=address),
                                         request=_request(), current_user=person, db=db))
    db.refresh(person)


def _own_address_with_a_code(db, person, address):
    code = otp_service.issue(db, purpose="email_change", user_id=person.id, destination=address, ttl_minutes=5,
                             pepper=api.settings.jwt_secret_key)
    run_coroutine(api.confirm_email_change(body=api.EmailChangeConfirm(code=code), request=_request(),
                                           current_user=person, db=db))
    db.refresh(person)


CHANGE = {"with the password": _own_address, "with a code": _own_address_with_a_code}


@pytest.fixture
def told(monkeypatch, world):
    """Every notice in the app, and every email about the sign-in: (address, words)."""
    out = SimpleNamespace(notices=[], mails=[])
    monkeypatch.setattr(api, "_notify_users", lambda ids, kind, **kw: out.notices.append(
        (list(ids), kw["title"], kw["body"])) or len(ids))
    monkeypatch.setattr(api, "_fire_action_email", lambda db, key, *, email=None, action_context=None, **kw:
                        out.mails.append((key, email, (action_context or {}).get("change"))))
    return out


@pytest.fixture(autouse=True)
def no_code_asked_for(monkeypatch):
    """As where the administrator turned the code for a changed address off: the password alone moves it."""
    monkeypatch.setattr(api, "_email_change_requires_verification", lambda db: False)


@pytest.fixture
def people(db, world):
    """ada, an administrator who set bob's password a day ago, and carol, who will make him one."""
    ada, carol, bob = _user(db, "ada", ADMIN), _user(db, "carol", ADMIN), _user(db, "bob")
    po.set_by_other(bob, ada.id, datetime.utcnow() - timedelta(days=1))
    db.commit()
    world.smtp = True
    return SimpleNamespace(ada=ada, carol=carol, bob=bob)


def _his_own_since(db, bob, **ago):
    """bob chose his own password that long ago, and everything before it moves back with it."""
    ended = datetime.utcnow() - timedelta(**ago)
    po.set_by_self(bob, ended)
    bob.password_set_by_other_ended_at = ended
    if bob.email_unproven_at is not None:
        bob.email_unproven_at = ended - timedelta(hours=1)
    db.commit()


# --------------------------------------------------------------------------- where the link goes

@pytest.mark.parametrize("how", sorted(CHANGE))
@pytest.mark.parametrize("route", sorted(PROMOTE))
def test_no_link_goes_to_an_address_put_there_in_that_time(db, world, people, route, how):
    CHANGE[how](db, people.bob, NEW)
    assert people.bob.email == NEW
    answer = _answer(PROMOTE[route](db, people.carol, people.bob))
    assert world.sent == []
    assert answer["emailed"] is False and answer["reset_link"].startswith("/?reset=")
    (row,) = _audit(db, "password_reset_link_minted")
    assert row.user_id == people.carol.id, "handed to the administrator who promotes, and recorded as theirs"


def test_the_mail_about_the_reset_goes_to_the_address_before(db, world, people, monkeypatch):
    told = []
    monkeypatch.setattr(api, "_notify_account_change",
                        lambda db, user, **kw: told.append((kw["title"], kw.get("email"))))
    dan = _set_by(db, _user(db, "dan"), people.ada)
    _own_address(db, people.bob, NEW)
    world.smtp = False
    for person in (people.bob, dan):
        _patch(db, people.carol, person, role=ADMIN)
    assert [email for title, email in told if title == "Your password was reset"] == [FIRST, None]    # None: their own


@pytest.mark.parametrize("ago,mailed", [(13, False), (15, True)])
def test_an_address_changed_under_a_password_of_ones_own_counts_after_14_days(db, world, people, ago, mailed):
    """His own password for less than 14 days: whoever knew the one before could have chosen it. After them it is his,
    and a change of the address is his too."""
    _his_own_since(db, people.bob, days=ago)
    _own_address(db, people.bob, NEW)
    assert unproven_address.stands(people.bob) is not mailed
    assert (api._self_service_reset_destination(db, people.bob) == (NEW, "")) is mailed


def test_back_at_the_first_address_nothing_is_left_to_ask(db, world, people):
    _own_address(db, people.bob, NEW)
    _own_address(db, people.bob, "bob@third.example")
    assert people.bob.email_unproven_before == FIRST, "the first one of several stays"
    _own_address(db, people.bob, "Bob@Example.com")
    assert not unproven_address.stands(people.bob)
    assert api._self_service_reset_destination(db, people.bob) == (FIRST, "")


def test_no_address_and_then_one_is_a_change_too(db, world, people):
    _own_address(db, people.bob, None)
    _own_address(db, people.bob, NEW)
    assert unproven_address.no_link_by_mail(people.bob) and people.bob.email_unproven_before == FIRST
    says = api._before_a_promotion(db, people.bob)["address"]
    assert FIRST in says and NEW in says


@pytest.mark.parametrize("to", ["bob@corrected.example", FIRST], ids=["another", "the one before"])
def test_an_administrators_correction_takes_neither_address_for_the_persons(db, world, people, to):
    """For the 14 days in which a link goes to the address before an administrator's change: that one came from the
    account in the time that counts, so no link goes there, nor to the new one."""
    _own_address(db, people.bob, NEW)
    _patch(db, people.ada, people.bob, email=to)
    db.refresh(people.bob)
    assert people.bob.email == to and not unproven_address.stands(people.bob)
    assert api._self_service_reset_destination(db, people.bob) is None
    asked = api._before_a_promotion(db, people.bob)
    assert to in asked["address"] and NEW in asked["address"] and asked["link"] == HERE.format("bob")
    answer = _answer(_patch(db, people.carol, people.bob, role=ADMIN))
    assert world.sent == [] and answer["reset_link"]


def test_an_address_and_the_role_in_one_save_are_no_way_round(db, world, people):
    _own_address(db, people.bob, NEW)
    answer = _answer(_patch(db, people.carol, people.bob, email="bob@corrected.example", role=ADMIN))
    assert world.sent == [] and answer["reset_link"]


def test_an_administrators_change_of_any_other_address_stays_as_it_was(db, world, people):
    _patch(db, people.ada, people.bob, email="bob@corrected.example")
    db.refresh(people.bob)
    assert api._self_service_reset_destination(db, people.bob)[0] == FIRST


@pytest.mark.parametrize("route,together", [*((one, False) for one in sorted(PROMOTE)), ("PATCH /users/{id}", True)])
def test_a_promotion_after_a_corrected_address_hands_the_link_over(db, world, people, route, together, monkeypatch):
    """The address before may be mistyped, a stranger's, or of whoever made the account. The administrator reads why
    no email is sent, and can be shown the link again."""
    right = "bob@corrected.example"
    monkeypatch.setattr(api, "_public_base_url", lambda: "https://vault.example.com")
    if together:
        answer = _answer(_patch(db, people.carol, people.bob, email=right, role=ADMIN))
    else:
        _patch(db, people.ada, people.bob, email=right)
        db.refresh(people.bob)
        asked = api._before_a_promotion(db, people.bob)
        assert asked["address"].startswith(f"An administrator changed the email address from {FIRST} to {right} on ")
        assert asked["address"].endswith("The vault cannot tell whether it is bob's.")
        assert asked["link"] == HERE.format("bob")
        answer = _answer(PROMOTE[route](db, people.carol, people.bob))
    assert world.sent == [] and answer["emailed"] is False and answer["reset_link"]
    assert admin_grants.of(db, [people.bob.id])[people.bob.id].link_shown_at is not None


def _forgotten(db, monkeypatch, identifier):
    """The public "Forgot your password?", its background work done at once. What it answered."""
    from app.core import database, rate_limiter

    @contextmanager
    def context():
        yield db
    monkeypatch.setattr(database, "get_db_context", context)
    monkeypatch.setattr(api, "threading", SimpleNamespace(Thread=lambda target, daemon: SimpleNamespace(start=target)))
    monkeypatch.setattr(api, "_password_reset_policy", lambda db: (True, 30))
    monkeypatch.setattr(api, "_public_base_url", lambda: "https://vault.example.com")
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    answer = run_coroutine(api.forgot_password(body=api.ForgotPasswordRequest(identifier=identifier),
                                               request=_request(), db=db))
    return answer.status_code, answer.body


def test_forgot_password_sends_nothing_there_and_answers_as_it_answers_everybody(db, world, people, monkeypatch):
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.44")
    _own_address(db, people.bob, NEW)
    answers = [_forgotten(db, monkeypatch, who) for who in ("bob", NEW, "nobody-here", "carol")]
    assert len(set(answers)) == 1
    assert [sent[0] for sent in world.sent] == ["carol"]
    # Fourteen days after his own password the account is his as far as anybody can tell, and it was told to him.
    _his_own_since(db, people.bob, days=15)
    _forgotten(db, monkeypatch, "bob")
    assert [(who, to) for who, _by, to, _note, _other in world.sent][1:] == [("bob", NEW)]


def test_an_administrators_account_waits_until_the_person_confirms_the_address(db, world, people, monkeypatch):
    """Whoever has that mailbox could wait for the days to pass and ask for a link to an administrator's account then.
    A code typed in that time proves nothing; after it, the person's own."""
    bob = people.bob
    _own_address(db, bob, NEW)
    _patch(db, people.carol, bob, role=ADMIN)
    db.refresh(bob)
    monkeypatch.setattr(api, "_email_confirmation_limit", lambda *a, **k: None)
    seen = []
    monkeypatch.setattr("app.core.email_actions.send_action_email", lambda *a, **k: seen.append(k["recipient"]))

    def confirm():
        run_coroutine(api.request_email_confirmation(request=_request(), current_user=bob, db=db))
        code = otp_service.issue(db, purpose="email_confirm", user_id=bob.id, destination=NEW, ttl_minutes=5,
                                 pepper=api.settings.jwt_secret_key)
        run_coroutine(api.confirm_own_email(body=api.EmailConfirmationCode(code=code), request=_request(),
                                            current_user=bob, db=db))
        db.refresh(bob)
    confirm()
    assert email_confirmation.confirmed(bob) and unproven_address.no_link_by_mail(bob)
    _his_own_since(db, bob, days=30)
    assert api._self_service_reset_destination(db, bob) is None
    confirm()                                   # confirmed already, and asked for again now that it says something
    assert api._self_service_reset_destination(db, bob) == (NEW, "") and [r["email"] for r in seen] == [NEW, NEW]


@pytest.mark.parametrize("before", [FIRST, None], ids=["another before", "none before"])
@pytest.mark.parametrize("when", ["in that time, confirmed later", "after it"])
def test_a_promotion_asks_of_an_address_the_account_chose_long_ago_too(db, world, people, before, when):
    """After the 14 days an address is the account's own word, and "Forgot your password?" goes there. The question
    names the one before all the same, and the new password is needed: no link to it goes to that address, and what an
    administrator says of it changes nothing."""
    bob = people.bob
    bob.email = before
    db.commit()
    if when == "after it":
        _his_own_since(db, bob, days=15)
        _own_address(db, bob, NEW)
    else:
        _own_address(db, bob, NEW)
        _his_own_since(db, bob, days=15)
        unproven_address.proven_by_the_person(bob)
        db.commit()
    assert not unproven_address.stands(bob) and api._self_service_reset_destination(db, bob) == (NEW, "")
    asked = api._before_a_promotion(db, bob)
    assert asked["address"] == (
        (f"The email address was changed from {FIRST} to {NEW}" if before else
         f"The email address {NEW} was put on the account")
        + ", by whoever was signed in to the account. Ask bob if it is theirs.")
    assert (asked["new_password"], asked["why"], asked["link"]) == (
        "needed", "This is needed: whoever was signed in to the account changed its email address.",
        HERE.format("bob"))
    answer = _answer(_patch(db, people.carol, bob, role=ADMIN, choose_new_password=False))
    assert world.sent == [] and answer["reset_link"] and answer["why"] == "address_changed"
    assert po.nobody_knows(db.get(m.User, bob.id))
    bob.email = "bob@third.example"
    assert not unproven_address.chosen_by_the_account(bob)


def test_of_an_account_whose_password_was_only_ever_its_own_nothing_is_noted(db, world):
    eve = _user(db, "eve")
    _own_address(db, eve, NEW)
    assert not unproven_address.chosen_by_the_account(eve)
    asked = api._before_a_promotion(db, eve)
    assert (asked["new_password"], asked["address"], asked["added"], asked["older"]) == ("asked", "", [], [])


def test_an_administrator_cannot_send_a_link_there(db, world, people, monkeypatch):
    monkeypatch.setattr(api, "_public_base_url", lambda: "https://vault.example.com")
    _own_address(db, people.bob, NEW)
    with pytest.raises(HTTPException) as refused:
        run_coroutine(_bare(api.admin_send_reset_link)(user_id=people.bob.id, request=_request(),
                                                       current_user=people.carol, db=db))
    assert refused.value.status_code == 409 and "Copy reset link" in refused.value.detail
    assert db.query(m.CredentialChange).count() == 0 and world.sent == [], "refused before it counts as a change"



# --------------------------------------------------------------------------- what the administrator reads first

def test_the_question_names_both_addresses_and_the_day_and_where_the_link_goes(db, world, people, monkeypatch):
    monkeypatch.setattr(api, "_public_base_url", lambda: "https://vault.example.com")
    ask = lambda person=people.bob: api._before_a_promotion(db, person)  # noqa: E731
    needed = {"new_password": "needed", "why": "This is needed: ada set the present password and may still know it.",
              "added": [], "older": []}
    assert ask() == {**needed, "address": "", "link": "A link to choose a new one is sent to bob@example.com. Ask bob "
                                                      "first if that address is theirs."}
    _own_address(db, people.bob, NEW)
    today = api._cc_date(people.bob.email_unproven_at)
    moved = (f"The email address was changed from {FIRST} to {NEW} on {today}, by whoever was signed in to the "
             "account. Ask bob if it is theirs.")
    assert ask() == {**needed, "address": moved, "link": HERE.format("bob")}
    _his_own_since(db, people.bob, days=3)
    assert ask()["why"] == "This is needed: in the last 14 days bob may have had a password that ada set."
    _his_own_since(db, people.bob, days=15)
    late = ask()                                            # his own password by now; the address is nobody's word yet
    assert late["new_password"] == "needed" and late["why"].endswith("changed its email address.")
    assert late["address"].startswith(f"The email address was changed from {FIRST} to {NEW} on ")
    world.smtp = False
    dan, eve = _set_by(db, _user(db, "dan"), people.ada), _user(db, "eve")
    assert ask(dan)["link"] == HERE.format("dan")
    assert ask(eve) == {"new_password": "asked", "address": "", "link": HERE.format("eve"), "added": [], "older": [],
                        "why": "Take the tick away only if nobody else can know their password."}


def _set_by(db, person, setter):
    po.set_by_other(person, setter.id)
    db.commit()
    return person


# --------------------------------------------------------------------------- the person is told

@pytest.mark.parametrize("how", sorted(CHANGE))
@pytest.mark.parametrize("known", [True, False], ids=["somebody else knew the password", "a password of their own"])
def test_a_changed_address_is_told_in_the_app_and_to_the_address_before(db, world, told, how, known):
    ada, bob = _user(db, "ada", ADMIN), _user(db, "bob")
    if known:
        _set_by(db, bob, ada)
    CHANGE[how](db, bob, NEW)
    (((who,), title, body),) = [n for n in told.notices if "address" in n[1]]
    assert who == str(bob.id) and title == "Your email address was changed"
    assert FIRST in body and NEW in body and "If you did not do this" in body
    assert ("ask an administrator" in body) is known, "where a forgotten password brings no email, it is said"
    ((key, to, words),) = [mail for mail in told.mails if mail[1] == FIRST]
    assert key == "sign_in_method_changed" and "If you did not do this" in words
    assert NEW not in words and "elsewhere.example" in words, "the new one with most of its letters hidden"
    assert not [mail for mail in told.mails if mail[1] == NEW and "address" in (mail[2] or "")]


def test_with_no_address_before_only_the_notice_and_in_other_letters_nothing(db, world, told):
    bob = _user(db, "bob")
    bob.email = None
    db.commit()
    _own_address(db, bob, NEW)
    assert len(told.notices) == 1 and told.mails == []
    bob.email = "Bob@Elsewhere.example"                     # as an earlier release kept it
    db.commit()
    _own_address(db, bob, NEW)
    assert bob.email == NEW and len(told.notices) == 1 and told.mails == []
    _own_address(db, bob, None)
    assert len(told.notices) == 2 and [mail[1] for mail in told.mails] == [NEW]


# --------------------------------------------------------------------------- what stays

def _add(db, person, at, tag):
    """One of each that signs in without the password, added at ``at``."""
    provider = m.SsoProvider(kind="oidc", name=tag, label="Contoso")
    db.add(provider)
    db.flush()
    later = datetime.utcnow() + timedelta(days=30)
    rows = {
        "passkey": m.WebAuthnCredential(user_id=person.id, credential_id=tag.encode() + person.id.bytes, cose_alg=-7,
                                        public_key_cose=b"k", label=f"{tag} key", created_at=at),
        "ssh_key": m.UserSSHKey(user_id=person.id, name=f"{tag} laptop", public_key="ssh-ed25519 A",
                                fingerprint=f"SHA256:{tag}", created_at=at),
        "device": m.Device(user_id=person.id, label=f"{tag} desktop", secret_hash=uuid.uuid4().hex * 2,
                           is_active=True, created_at=at),
        "temporary_credential": m.TemporaryCredential(user_id=person.id, temp_username=f"{tag}-guest",
                                                      credential_hash="x", expires_at=later, deactivate_at=later,
                                                      is_active=True, created_at=at),
        "provider": m.ExternalIdentity(user_id=person.id, provider_id=provider.id, issuer="i", subject=tag,
                                       subject_source="oidc:sub", linked_at=at, linked_by="self",
                                       email_at_link=f"{tag}@contoso.example")}
    db.add_all(rows.values())
    db.commit()
    return {kind: row.id for kind, row in rows.items()}


def _enrolled(db, person, at):
    row = m.SecondFactorEnrollment(user_id=person.id, method="totp", status="active", secret_enc="s", created_at=at,
                                   confirmed_at=at)
    db.add_all([row, m.SecondFactorRecoveryCode(user_id=person.id, code_prefix="abc", code_hash="h", created_at=at)])
    db.commit()
    return row.id


def _there(db, person):
    """The kinds and ids of what still signs in as the account."""
    db.expire_all()
    of = lambda model, *more: db.query(model).filter(model.user_id == person.id, *more)  # noqa: E731
    return {("passkey", k.id) for k in of(m.WebAuthnCredential, m.WebAuthnCredential.retired_at.is_(None))} \
        | {("ssh_key", k.id) for k in of(m.UserSSHKey)} \
        | {("device", d.id) for d in of(m.Device, m.Device.is_active.is_(True))} \
        | {("temporary_credential", c.id) for c in of(m.TemporaryCredential,
                                                      m.TemporaryCredential.is_active.is_(True))} \
        | {("provider", i.id) for i in of(m.ExternalIdentity)} \
        | {("authenticator", e.id) for e in of(m.SecondFactorEnrollment)}


@pytest.mark.parametrize("route", sorted(PROMOTE))
def test_what_was_added_in_that_time_goes_with_the_password_and_the_rest_stays(db, world, told, people, route,
                                                                              monkeypatch):
    before = _add(db, people.bob, datetime.utcnow() - timedelta(days=2), "his")
    meanwhile = _add(db, people.bob, datetime.utcnow() - timedelta(hours=2), "new")
    meanwhile["authenticator"] = _enrolled(db, people.bob, datetime.utcnow() - timedelta(hours=2))
    asked = api._before_a_promotion(db, people.bob)["added"]
    assert {(one["kind"], one["id"]) for one in asked} == {(k, str(i)) for k, i in meanwhile.items()}
    today = api._cc_date(datetime.utcnow() - timedelta(hours=2))
    assert {one["says"] for one in asked} == {
        f'passkey "new key" ({today})', f'SSH key "new laptop" ({today})', f'device "new desktop" ({today})',
        f'temporary credential "new-guest" ({today})', f'sign-in through "Contoso: new@contoso.example" ({today})',
        f"authenticator app ({today})"}
    ended = []
    monkeypatch.setattr(api, "_revoke_sessions", lambda db, **kw: ended.append(
        kw.get("temp_credential_id") or kw.get("device_id") or kw.get("user_id")) or 0)
    PROMOTE[route](db, people.carol, people.bob)
    assert _there(db, people.bob) == {(k, i) for k, i in before.items()}
    assert {people.bob.id, meanwhile["temporary_credential"]} <= set(ended)
    (row,) = _audit(db, "password_reset_at_promotion")
    assert set(row.details["removed"]) == {f"{k} {i}" for k, i in meanwhile.items()} and "kept" not in row.details
    (said,) = [change for who, title, change in world.notices if (who, title) == ("bob", "Your password was reset")]
    ((*_, note, _other),) = world.sent
    for words in (said, note.replace("&quot;", '"')):
        assert "were added while somebody else may have known your password, and were removed: " in words
        assert all(one["says"] in words for one in asked) and "Add again what is yours." in words


def test_the_person_is_told_what_went_also_when_the_link_is_handed_over(db, world, told, people, monkeypatch):
    """No email carries the link then: the notice in the app, and its email, are all the person hears of it."""
    monkeypatch.setattr(api, "_revoke_sessions", lambda db, **kw: 0)
    monkeypatch.setattr(api, "_public_base_url", lambda: "https://vault.example.com")
    _own_address(db, people.bob, NEW)
    _add(db, people.bob, datetime.utcnow() - timedelta(hours=2), "new")
    asked = api._before_a_promotion(db, people.bob)["added"]
    answer = _answer(_patch(db, people.carol, people.bob, role=ADMIN))
    assert world.sent == [] and answer["reset_link"] and len(asked) == 5
    (said,) = [change for who, title, change in world.notices if (who, title) == ("bob", "Your password was reset")]
    assert "has a link for you to choose a new one. These were added while somebody else may have known" in said
    assert all(one["says"] in said for one in asked) and said.endswith("Add again what is yours.")


@pytest.mark.parametrize("between", ["nothing", "a password of their own"])
def test_another_password_somebody_else_sets_does_not_begin_the_time_anew(db, people, between):
    """What came to the account under the first of them is named also after the second."""
    bob = people.bob
    first = po.known_since(bob)
    key = _add(db, bob, datetime.utcnow() - timedelta(hours=2), "new")["ssh_key"]
    if between != "nothing":
        po.set_by_self(bob, datetime.utcnow() - timedelta(hours=1))
    po.set_by_other(bob, people.carol.id)
    db.commit()
    assert po.known_since(bob) == first < datetime.utcnow() - timedelta(hours=20)
    assert ("ssh_key", str(key)) in {(one["kind"], one["id"]) for one in api._before_a_promotion(db, bob)["added"]}


def test_what_was_added_in_a_time_long_over_is_named_and_stays(db, world, people):
    """Made an administrator a month after the account was made: the password is the person's own by then, and so is
    what they added later. What came before is named, for the administrator to ask about."""
    bob = people.bob
    early = _add(db, bob, datetime.utcnow() - timedelta(hours=2), "early")
    _his_own_since(db, bob, days=0)
    for table, column in ((m.WebAuthnCredential, "created_at"), (m.UserSSHKey, "created_at"), (m.Device, "created_at"),
                          (m.TemporaryCredential, "created_at"), (m.ExternalIdentity, "linked_at")):
        db.query(table).update({column: datetime.utcnow() - timedelta(days=30, hours=2)})
    bob.password_known_since = datetime.utcnow() - timedelta(days=31)
    bob.password_set_by_other_ended_at = datetime.utcnow() - timedelta(days=30)
    db.commit()
    late = _add(db, bob, datetime.utcnow() - timedelta(days=2), "late")
    asked = api._before_a_promotion(db, bob)
    assert asked["new_password"] == "asked" and asked["added"] == []
    then = {(one["kind"], one["id"]): one.get("then", False) for one in asked["older"]}
    assert then == {**{(k, str(i)): True for k, i in early.items()}, **{(k, str(i)): False for k, i in late.items()}}
    _patch(db, people.carol, bob, role=ADMIN)
    assert _there(db, bob) == set(early.items()) | set(late.items())


@pytest.mark.parametrize("password", ["set by somebody else", "their own", "set by somebody else again"])
def test_everything_that_signs_in_and_is_older_is_named_and_stays(db, world, people, password):
    """Also where the time somebody else may have known a password began anew, after one of the person's own."""
    bob = people.bob if password != "their own" else _user(db, "dan")
    old = _add(db, bob, datetime.utcnow() - timedelta(days=40), "old")
    old["authenticator"] = _enrolled(db, bob, datetime.utcnow() - timedelta(days=40))
    if password == "set by somebody else again":
        _his_own_since(db, bob, days=20)
        po.set_by_other(bob, people.ada.id, datetime.utcnow() - timedelta(hours=1))
        db.commit()
        assert po.known_since(bob) > datetime.utcnow() - timedelta(hours=2)
    asked = api._before_a_promotion(db, bob)
    assert {(one["kind"], one["id"]) for one in asked["older"]} == {(k, str(i)) for k, i in old.items()}
    day = api._cc_date(datetime.utcnow() - timedelta(days=40))
    assert {one["says"] for one in asked["older"]} == {
        f'passkey "old key" ({day})', f'SSH key "old laptop" ({day})', f'device "old desktop" ({day})',
        f'temporary credential "old-guest" ({day})', f'sign-in through "Contoso: old@contoso.example" ({day})',
        f"authenticator app ({day})"}
    assert asked["added"] == []
    _patch(db, people.carol, bob, role=ADMIN)
    assert _there(db, bob) == set(old.items())


def test_a_sign_in_through_a_provider_says_which_provider(db, world, people):
    """For the question at a provider's own request: that sign-in is the one its role hangs on."""
    new = _add(db, people.bob, datetime.utcnow() - timedelta(hours=2), "new")
    provider = db.get(m.ExternalIdentity, new["provider"]).provider_id
    added = api._before_a_promotion(db, people.bob)["added"]
    assert {one["kind"]: one.get("provider_id") for one in added if one.get("provider_id")} == {
        "provider": str(provider)}


@pytest.mark.parametrize("route", sorted(PROMOTE))
def test_unticked_they_stay_recorded_and_the_next_promotion_names_them_again(db, world, people, route):
    added = _add(db, people.bob, datetime.utcnow() - timedelta(hours=2), "new")
    kept = {"PATCH /users/{id}": lambda: _patch(db, people.carol, people.bob, role=ADMIN, remove_added=False),
            "PUT /api/user-management/users/{id}": lambda: run_coroutine(_um().update_user(
                user_id=people.bob.id, update_data=_um().UserUpdateRequest(role=ADMIN, remove_added=False),
                request=_request(), current_user=people.carol, db=db)),
            "PATCH /api/user-management/users/{id}/role": lambda: run_coroutine(_um().change_user_role(
                user_id=people.bob.id, request=_um().ChangeRoleRequest(new_role=ADMIN, remove_added=False),
                current_user=people.carol, db=db, http_request=_request()))}
    kept[route]()
    assert _there(db, people.bob) == set(added.items())
    (row,) = _audit(db, "password_reset_at_promotion")
    assert set(row.details["kept"]) == {f"{k} {i}" for k, i in added.items()} and "removed" not in row.details
    assert not [n for n in world.notices if "removed" in n[2]]
    bob = db.get(m.User, people.bob.id)
    bob.role = m.RoleEnum.USER
    db.commit()
    assert {one["id"] for one in api._before_a_promotion(db, bob)["added"]} == {str(i) for i in added.values()}


def _um():
    from app.api import user_management_api
    return user_management_api


def test_after_a_removal_the_time_begins_anew(db, world, people, monkeypatch):
    """The time begins anew where everything of it was taken away, and still runs: the link was handed to somebody."""
    world.smtp = False
    monkeypatch.setattr(api, "_revoke_sessions", lambda db, **kw: 0)
    _add(db, people.bob, datetime.utcnow() - timedelta(hours=2), "new")
    _patch(db, people.carol, people.bob, role=ADMIN)
    bob = db.get(m.User, people.bob.id)
    assert added_meanwhile.found(db, bob, po.known_since(bob)) == []
    assert po.known_since(bob) > datetime.utcnow() - timedelta(minutes=5)


def test_a_device_restored_in_that_time_counts_as_added(db, world, people):
    before = _add(db, people.bob, datetime.utcnow() - timedelta(days=2), "his")
    db.add(m.AuditLog(action="device_restore", status="success", user_id=people.bob.id, resource_type="device",
                      resource_id=str(before["device"]), timestamp=datetime.utcnow() - timedelta(hours=1)))
    db.commit()
    assert [(one["kind"], one["id"]) for one in api._before_a_promotion(db, people.bob)["added"]] == [
        ("device", str(before["device"]))]


@pytest.mark.parametrize("his_app", [True, False], ids=["his app stays", "none is left"])
def test_whoever_loses_their_last_factor_sets_one_up_again_as_ordinarily(db, world, people, his_app):
    """``second_factor_reset_at`` opens the first set-up where one is required; with a factor of theirs left, that one
    is asked for and nothing is opened."""
    if his_app:
        _enrolled(db, people.bob, datetime.utcnow() - timedelta(days=30))
    db.add(m.WebAuthnCredential(user_id=people.bob.id, credential_id=b"new", public_key_cose=b"k", cose_alg=-7,
                                created_at=datetime.utcnow() - timedelta(hours=2)))
    db.commit()
    _patch(db, people.carol, people.bob, role=ADMIN)
    db.expire_all()
    bob = db.get(m.User, people.bob.id)
    assert (bob.second_factor_reset_at is None) is his_app
    assert db.query(m.SecondFactorRecoveryCode).count() == his_app and not db.query(m.WebAuthnCredential).filter(
        m.WebAuthnCredential.retired_at.is_(None)).count()


@pytest.mark.parametrize("ago, status", [(timedelta(hours=2), "ended"), (timedelta(days=30), "active")],
                         ids=["removed", "his own"])
def test_an_auditor_right_ends_with_the_app_it_is_bound_to(db, world, people, monkeypatch, ago, status):
    """Where an administrator may hold one (COMPLIANCE_AUDITOR_NOT_ADMIN off), as at a reset of the second factor."""
    from app.core import auditor_rights
    monkeypatch.setattr(auditor_rights, "admin_not_allowed", lambda: False)
    grant = m.AuditorGrant(user_id=people.bob.id, username_at_grant="bob", status="active", proposed_by_username="ada",
                           approved_at=datetime.utcnow(), confirmed_role="user",
                           second_factor_enrollment_id=_enrolled(db, people.bob, datetime.utcnow() - ago))
    db.add(grant)
    db.commit()
    _patch(db, people.carol, people.bob, role=ADMIN)
    db.expire_all()
    assert grant.status == status


def test_a_long_list_is_cut_where_a_notice_ends():
    many = [added_meanwhile.Added("ssh_key", n, f"k{n}", None) for n in range(15)]
    assert added_meanwhile.said(many).endswith('SSH key "k11" and 3 more')
    assert added_meanwhile.said(many[:2]) == 'SSH key "k0" and SSH key "k1"' and added_meanwhile.said([]) == ""


# --------------------------------------------------------------------------- the link again

def _again(db, who, bob):
    return run_coroutine(_bare(api.admin_promotion_link_again)(user_id=bob.id, request=_request(), current_user=who,
                                                               db=db))


def _listed(db, viewer):
    people = run_coroutine(_bare(api.list_users)(current_user=viewer, db=db))
    return {u.username for u in people if u.promotion_link_waits}


@pytest.fixture
def handed(db, world, people, monkeypatch):
    """bob is an administrator by carol, who was shown the link because the vault sends no email. ``token``: its own."""
    from app.core import sign_in_lockout
    world.smtp = False
    monkeypatch.setattr(sign_in_lockout, "blocks_by_user", lambda db, ids: {})
    link = _answer(_patch(db, people.carol, people.bob, role=ADMIN))["reset_link"]
    people.token, people.bob = link.split("reset=")[1], db.get(m.User, people.bob.id)
    return people


def test_whoever_promoted_may_be_shown_the_link_again_until_it_is_used(db, world, handed, monkeypatch):
    monkeypatch.setattr(api, "_reset_link_refusal", lambda *a, **k: None)
    changes = db.query(m.CredentialChange).count()
    assert _listed(db, handed.carol) == {"bob"} and _listed(db, handed.ada) == set()
    second = _again(db, handed.carol, handed.bob)
    assert second["username"] == "bob" and second["expires_in_minutes"] > 0
    assert db.query(m.CredentialChange).count() == changes, "no change of its own: it waits for nobody"
    assert _audit(db, "password_reset_link_minted")[-1].details["again"] is True
    with pytest.raises(HTTPException):                      # the first one ended when the second was made
        _use(db, handed.token)
    assert _use(db, second["reset_link"].split("reset=")[1]) == {"ok": True}
    assert _listed(db, handed.carol) == set()
    with pytest.raises(HTTPException) as over:
        _again(db, handed.carol, handed.bob)
    assert over.value.status_code == 409


@pytest.mark.parametrize("why", ["another administrator", "signed in since", "a password set since", "emailed",
                                 "an administrator no more", "turned off", "nobody's grant"])
def test_the_link_is_not_shown_again_to_anybody_else_or_once_the_account_moved_on(db, world, handed, why):
    bob, who = handed.bob, handed.carol
    grant = admin_grants.of(db, [bob.id])[bob.id]
    if why == "another administrator":
        who = handed.ada
    elif why == "signed in since":
        bob.last_login = datetime.utcnow() + timedelta(seconds=1)
    elif why == "a password set since":
        bob.password_hash = "another"
    elif why == "emailed":
        grant.link_shown_at = None
    elif why == "an administrator no more":
        bob.role = m.RoleEnum.USER
    elif why == "turned off":
        bob.is_active = False
    else:
        db.delete(grant)
    db.commit()
    assert _listed(db, who) == set()
    with pytest.raises(HTTPException) as refused:
        _again(db, who, bob)
    assert refused.value.status_code == 409
    assert len(_audit(db, "password_reset_link_minted")) == 1, "only the first"


def test_a_sign_in_before_the_promotion_does_not_end_it(db, world, handed):
    handed.bob.last_login = datetime.utcnow() - timedelta(days=1)
    db.commit()
    assert _again(db, handed.carol, handed.bob)["reset_link"]


# --------------------------------------------------------------------------- at the upgrade

def _row(db, action, who, days, by=None, **details):
    db.add(m.AuditLog(action=action, status="success", user_id=by if by is not None else who.id,
                      resource_type="user", resource_id=str(who.id), details=details,
                      timestamp=datetime.utcnow() - timedelta(days=days)))
    db.commit()


def test_accounts_from_before_get_the_time_and_the_address_from_the_log(db, world, people):
    """bob's address changed in the time, cid's before it, dan's after an administrator gave him one, and eve's
    password was only ever her own."""
    ada = people.ada
    cid, dan, eve = _user(db, "cid"), _user(db, "dan"), _user(db, "eve")
    for person in (people.bob, cid, dan):
        person.password_known_since = None
        person.password_set_by_other_at = datetime.utcnow() - timedelta(days=5)
        _row(db, "user_updated", person, 5, by=ada.id, changes={"password": True}, target_username=person.username)
    _row(db, "self_account_update", people.bob, 3, fields=["email"])
    _row(db, "email_change_confirmed", people.bob, 2, old_email="second@example.com", new_email=NEW)
    _row(db, "self_account_update", cid, 6, fields=["email"])
    _row(db, "self_account_update", dan, 3, fields=["email"])
    dan.email_confirmed_at = datetime.utcnow() - timedelta(days=1)       # an administrator set or vouched for one since
    _row(db, "self_account_update", eve, 3, fields=["email"])
    db.commit()
    assert po.fill_known_at_upgrade(db) == 3
    db.commit()
    noted = {u.username: (u.password_known_since is not None, unproven_address.stands(u))
             for u in db.query(m.User).all()}
    assert noted == {"ada": (False, False), "carol": (False, False), "eve": (False, False), "bob": (True, True),
                     "cid": (True, False), "dan": (True, False)}
    assert people.bob.email_unproven_before is None, "the first of the two moves did not name the address before"


@pytest.mark.parametrize("again", [False, True], ids=["a password of their own", "and another set by somebody else"])
def test_an_address_chosen_long_before_the_upgrade_is_asked_about_too(db, world, people, again):
    """bob's moved in that time and cid's after it, both long over. dan has one an administrator gave him since, eve's
    password was only ever her own, and fay's address is the one she began with."""
    ada, bob = people.ada, people.bob
    cid, dan, eve, fay = (_user(db, name) for name in ("cid", "dan", "eve", "fay"))
    bob.email, bob.email_confirmed_at = NEW, None
    for person, days in ((bob, 58), (cid, 40), (dan, 58), (eve, 58), (fay, 58)):
        person.password_known_since = person.password_set_by_other_at = person.password_set_by_other_ended_at = None
        if person is not eve:
            _row(db, "user_created", person, 60, by=ada.id, target_username=person.username)
            _row(db, "self_account_update", person, 59, fields=["password"])
        _row(db, "email_change_confirmed", person, days, new_email=person.email,
             old_email=person.email.upper() if person is fay else FIRST)
        if again:
            _row(db, "user_updated", person, 5, by=ada.id, changes={"password": True}, target_username=person.username)
            person.password_set_by_other_at = datetime.utcnow() - timedelta(days=5)
    dan.email_confirmed_at = datetime.utcnow() - timedelta(days=1)
    db.commit()
    po.fill_known_at_upgrade(db)
    db.commit()
    assert {u.username for u in db.query(m.User).all() if unproven_address.chosen_by_the_account(u)} == {"bob", "cid"}
    assert not any(unproven_address.stands(u) for u in db.query(m.User).all()), "a code still confirms, and links go on"
    asked = api._before_a_promotion(db, bob)
    assert f"from {FIRST} to {bob.email}, by whoever was signed in to the account." in asked["address"]
    assert asked["new_password"] == "needed"
    assert api._promotion_reset_destination(db, bob) is None
    assert api._promotion_reset_destination(db, fay)[0] == fay.email


def test_the_time_at_the_upgrade_is_the_first_of_a_row_with_no_14_days_between(db, world, people):
    bob, cid, ada = people.bob, _user(db, "cid"), people.ada
    for person, days in ((bob, (40, 30, 20)), (cid, (40, 30, 5))):
        first, own, again = days
        _row(db, "user_updated", person, first, by=ada.id, changes={"password": True})
        _row(db, "self_account_update", person, own, fields=["password"])
        _row(db, "user_updated", person, again, by=ada.id, changes={"password": True})
        person.password_known_since, person.password_set_by_other_at = None, datetime.utcnow() - timedelta(days=again)
        person.password_set_by = ada.id
    db.commit()
    po.fill_known_at_upgrade(db)
    age = {u.username: round((datetime.utcnow() - u.password_known_since).total_seconds() / 86400) for u in (bob, cid)}
    assert age == {"bob": 40, "cid": 5}
