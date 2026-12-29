"""An administrator's address gets links to choose a password once it has been shown to be theirs.

An address the account changed to itself says nothing of whose it is, whoever set the password and however long ago:
whoever was signed in could change it (app/core/unproven_address.py). So a promotion mails no link there and has it
handed over, and "Forgot your password?" mails nothing there afterwards, until the person has signed in with the
password they chose and typed the code sent to the address, or another administrator has confirmed or set one. Offline,
with the stand-ins of test_password_origin.py; test_an_administrators_address_waits_live.py has a mailbox.
"""
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from _async_run import run_coroutine
from test_password_known_by_others import (ADMIN, FIRST, HERE, MOVED, NEW, _forgotten, _moved,  # noqa: F401
                                           _bare, _own_address, _own_address_with_a_code, _patch, _row, _upgraded,
                                           no_code_asked_for, told)
from test_password_origin import (OLD, PROMOTE, _answer, _audit, _link, _request, _use, _user, api,  # noqa: F401
                                  cc, db, po, world)

from app.core import email_confirmation, otp_service, unproven_address  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.security import hash_password  # noqa: E402

pytestmark = pytest.mark.unit
USER = m.RoleEnum.USER


@pytest.fixture
def ann(db, world, monkeypatch):
    world.smtp = True
    monkeypatch.setattr(api, "_public_base_url", lambda: "https://vault.example.com")
    monkeypatch.setattr(api, "_email_confirmation_limit", lambda *a, **k: None)
    monkeypatch.setattr("app.core.email_actions.send_action_email", lambda *a, **k: None)
    return _user(db, "ann", ADMIN)


def _made_long_ago(db, name, address=FIRST):
    """An account an administrator made half a year ago, with a password of its own since."""
    person = _user(db, name)
    person.email = address
    unproven_address.give(person)
    db.commit()
    return person


def _long_ago(db, person, **ago):
    person.email_by_account_at = datetime.utcnow() - timedelta(**ago)
    db.commit()


def _types_the_code(db, person):
    run_coroutine(api.request_email_confirmation(request=_request(), current_user=person, db=db))
    code = otp_service.issue(db, purpose="email_confirm", user_id=person.id, destination=person.email, ttl_minutes=5,
                             pepper=api.settings.jwt_secret_key)
    run_coroutine(api.confirm_own_email(body=api.EmailConfirmationCode(code=code), request=_request(),
                                        current_user=person, db=db))
    db.refresh(person)


def _mailed(db, world, monkeypatch, who):
    """The addresses "Forgot your password?" of ``who`` mails a link to."""
    before = len(world.sent)
    _forgotten(db, monkeypatch, who)
    return [to for _who, _by, to, _note, _other in world.sent[before:]]


def _me(db, person):
    return run_coroutine(_bare(api.get_current_user_info)(current_user=person, db=db))


# --------------------------------------------------------------------------- the promotion, and after it

@pytest.mark.parametrize("set_by_an_administrator", [True, False], ids=["somebody else set the password once",
                                                                        "nobody else ever did"])
@pytest.mark.parametrize("route", sorted(PROMOTE))
def test_no_link_is_mailed_to_an_address_the_account_chose_before_or_after_the_promotion(
        db, world, ann, monkeypatch, route, set_by_an_administrator):
    bob = _made_long_ago(db, "bob")
    if set_by_an_administrator:
        po.set_by_other(bob, ann.id, datetime.utcnow() - timedelta(days=200))
        po.set_by_self(bob, datetime.utcnow() - timedelta(days=199))
        bob.password_set_by_other_ended_at = datetime.utcnow() - timedelta(days=199)
        db.commit()
    _own_address(db, bob, NEW)
    _long_ago(db, bob, days=90)
    assert _mailed(db, world, monkeypatch, "bob") == [NEW], "an ordinary account's, as before"
    asked = api._before_a_promotion(db, bob)
    assert (asked["new_password"], asked["why"], asked["link"]) == ("needed", MOVED.format("bob"), HERE.format("bob"))
    assert asked["address"] == _moved("bob", FIRST, NEW, datetime.utcnow() - timedelta(days=90))
    answer = _answer(PROMOTE[route](db, ann, bob))
    assert answer["emailed"] is False and answer["reset_link"]
    assert _mailed(db, world, monkeypatch, "bob") == [] == _mailed(db, world, monkeypatch, NEW)
    with pytest.raises(HTTPException) as refused:
        run_coroutine(_bare(api.admin_send_reset_link)(user_id=bob.id, request=_request(), current_user=ann, db=db))
    assert refused.value.status_code == 409 and "Copy reset link" in refused.value.detail
    # The person, signed in with the password chosen through the link that was handed over.
    bob = db.get(m.User, bob.id)
    assert _me(db, bob).email_waits["ask"] is True
    _types_the_code(db, bob)
    assert _mailed(db, world, monkeypatch, "bob") == [NEW] and _me(db, bob).email_waits is None
    # Who gave it stays noted: made an administrator again, the link is handed over again.
    bob.role = USER
    db.commit()
    assert _answer(PROMOTE[route](db, ann, bob))["emailed"] is False
    assert _mailed(db, world, monkeypatch, "bob") == []


def test_an_address_somebody_else_gave_gets_its_links_as_before(db, world, ann, monkeypatch):
    for name, changed in (("bob", False), ("cid", True)):
        person = _made_long_ago(db, name, f"{name}@work.example")
        if changed:                                         # and back at the one it was given
            _own_address(db, person, f"{name}@elsewhere.example")
            _own_address(db, person, f"{name.upper()}@work.example")
        answer = _answer(_patch(db, ann, person, role=ADMIN, choose_new_password=True))
        assert answer["emailed"] is True and answer["reset_link"] is None
        assert _mailed(db, world, monkeypatch, name) == [f"{name}@work.example"]
        assert _me(db, person).email_waits is None


@pytest.mark.parametrize("how", ["typed at a sign-up", "written by a user who manages users"])
def test_an_address_no_administrator_gave_is_handed_over_and_said(db, world, ann, monkeypatch, how):
    """The vault cannot tell whose it is. No new password is forced on the person for that."""
    mia = _user(db, "mia")
    bob = m.User(username="bob", email=FIRST, password_hash=mia.password_hash, role=USER, is_active=True)
    unproven_address.give(bob, by=mia)
    if how == "typed at a sign-up":
        assert bob.email_given_for is None, "as one that nothing was noted of"
    db.add(bob)
    db.commit()
    asked = api._before_a_promotion(db, bob)
    assert asked["address"] == f"The vault cannot tell whether {FIRST} is bob's, so no link is sent there."
    assert (asked["new_password"], asked["link"]) == ("asked", HERE.format("bob"))
    _patch(db, ann, bob, role=ADMIN, choose_new_password=False)
    assert _mailed(db, world, monkeypatch, "bob") == []
    _types_the_code(db, db.get(m.User, bob.id))
    assert _mailed(db, world, monkeypatch, "bob") == [FIRST]


@pytest.mark.parametrize("asked_by", ["the person", "an administrator, by mail"])
def test_a_link_mailed_there_before_the_promotion_ends_with_it(db, world, ann, monkeypatch, asked_by):
    """Whether the new password was asked for or not: the promotion itself makes no other link then."""
    bob = _user(db, "bob")
    bob.email_given_for = None
    db.commit()
    by = {"the person": (None, False), "an administrator, by mail": (ann.id, True)}[asked_by]
    token = _link(db, bob, created_by=by[0], made_by_other=by[1])
    _patch(db, ann, bob, role=ADMIN, choose_new_password=False)
    with pytest.raises(HTTPException):
        _use(db, token)
    (row,) = _audit(db, "password_reset_link_revoked")
    assert row.details["reason"] == "address_not_shown_to_be_theirs"


def test_one_mailed_to_an_address_somebody_else_gave_stays(db, world, ann):
    bob = _user(db, "bob")
    token = _link(db, bob, created_by=None, made_by_other=False)
    _patch(db, ann, bob, role=ADMIN, choose_new_password=False)
    assert _use(db, token) == {"ok": True}


# --------------------------------------------------------------------------- the ways out of it

def _waiting(db, ann, name="bob"):
    bob = _made_long_ago(db, name, f"{name}@example.com")
    _own_address(db, bob, f"{name}@elsewhere.example")
    _patch(db, ann, bob, role=ADMIN)
    bob = db.get(m.User, bob.id)
    assert unproven_address.no_link_by_mail(bob)
    return bob


@pytest.mark.parametrize("way", ["confirms it", "sets another"])
def test_another_administrators_word_ends_it(db, world, ann, monkeypatch, way):
    """By the way there is for it, under the rule for changes to somebody's sign-in details: counted, and told."""
    bob = _waiting(db, ann)
    db.query(m.CredentialChange).delete()                   # the promotion's own counts too, and is not the matter here
    db.commit()
    (listed,) = [u for u in run_coroutine(_bare(api.list_users)(current_user=ann, db=db)) if u.username == "bob"]
    assert listed.email_confirm_wanted and listed.email_waits == {}
    address = bob.email if way == "confirms it" else "bob@third.example"
    fields = {"confirm_email": bob.email} if way == "confirms it" else {"email": address}
    _patch(db, ann, bob, **fields)
    db.expire_all()
    assert not unproven_address.waits(bob) and db.query(m.CredentialChange).count() == 1
    if way == "confirms it":
        assert _mailed(db, world, monkeypatch, "bob") == [address]
        assert unproven_address.chosen_by_the_account(bob), "for the next promotion"
    else:
        assert unproven_address.given_by_somebody_else(bob)


def test_a_new_address_waits_too_unless_its_code_was_typed(db, world, ann, monkeypatch):
    bob = _waiting(db, ann)
    bob.password_hash = hash_password(OLD)                  # chosen with the link that was handed over
    db.commit()
    _own_address(db, bob, "bob@third.example")
    assert _mailed(db, world, monkeypatch, "bob") == []
    _own_address_with_a_code(db, bob, "bob@fourth.example")
    assert _mailed(db, world, monkeypatch, "bob") == ["bob@fourth.example"]


@pytest.mark.parametrize("given", [True, False], ids=["an administrator gave it", "nobody did"])
def test_back_at_the_first_address_it_waits_unless_somebody_else_gave_that_one(db, world, ann, monkeypatch, given):
    bob = _waiting(db, ann)
    bob.password_hash = hash_password(OLD)
    if not given:
        bob.email_given_for = None
    db.commit()
    _own_address(db, bob, "bob@example.com")
    assert not unproven_address.chosen_by_the_account(bob) and bob.email_unproven_before is None
    assert _mailed(db, world, monkeypatch, "bob") == (["bob@example.com"] if given else [])


@pytest.mark.parametrize("what", ["a password", "a link"])
def test_it_waits_again_after_another_administrator_let_the_person_in(db, world, ann, monkeypatch, what):
    """Whoever needs that cannot sign in: the code typed before may have been somebody else's."""
    bob = _waiting(db, ann)
    _types_the_code(db, bob)
    given = _user(db, "gil", ADMIN)
    for person, kept in ((bob, False), (given, True)):
        api._apply_credential_change(db, cc.PASSWORD if what == "a password" else cc.RESET_LINK, person,
                                     {"password_hash": "h"} if what == "a password" else {},
                                     actor_id=ann.id, actor_name="ann")
        db.commit()
        assert unproven_address.waits(person) is not kept


def test_an_administrator_who_changes_their_own_address_goes_on_getting_links(db, world, ann, monkeypatch):
    """One alone, or the first of all: nobody else is there to confirm it, and nothing is taken from them unsaid."""
    _own_address(db, ann, "ann@elsewhere.example")
    assert _mailed(db, world, monkeypatch, "ann") == ["ann@elsewhere.example"]
    assert _me(db, ann).email_waits is None


def test_no_longer_an_administrator_it_is_an_ordinary_account_again(db, world, ann, monkeypatch):
    bob = _waiting(db, ann)
    bob.role = USER
    db.commit()
    assert not unproven_address.waits(bob) and _me(db, bob).email_waits is None


# --------------------------------------------------------------------------- what the page is told

def test_the_page_asks_once_and_says_what_it_can(db, world, ann, monkeypatch):
    monkeypatch.setattr(api, "_password_reset_policy", lambda db: (True, 15))
    bob = _waiting(db, ann)
    assert _me(db, bob).email_waits == {
        "changed_at": bob.email_by_account_at.isoformat() + "Z", "from": None, "can_send": True, "ask": True}
    world.smtp = False
    assert (_me(db, bob).email_waits["can_send"], _me(db, bob).email_waits["ask"]) == (False, False)
    world.smtp = True
    monkeypatch.setattr(api, "_password_reset_policy", lambda db: (False, 15))
    assert _me(db, bob).email_waits["can_send"] and not _me(db, bob).email_waits["ask"], "nobody can ask for a link"
    monkeypatch.setattr(api, "_password_reset_policy", lambda db: (True, 15))
    monkeypatch.setattr(api, "_account_in_its_turn", lambda db, user, request: user)
    asked = _bare(api.the_question_about_my_address_was_shown)
    assert run_coroutine(asked(request=_request(), _a_token=None, current_user=bob, db=db)).status_code == 204
    assert _me(db, bob).email_waits["ask"] is False and unproven_address.no_link_by_mail(bob)
    temporary = SimpleNamespace(id=bob.id, _is_temp_session=True)
    with pytest.raises(HTTPException) as refused:
        run_coroutine(asked(request=_request(), _a_token=None, current_user=temporary, db=db))
    assert refused.value.status_code == 403
    assert "email_waits" in api.OWNER_ADDRESS, "a temporary session is told nothing of the owner's address"


# --------------------------------------------------------------------------- who was one before the upgrade

def _granted(db, person, days):
    db.query(m.AdminGrant).filter(m.AdminGrant.user_id == person.id).delete()
    db.add(m.AdminGrant(user_id=person.id, granted_at=datetime.utcnow() - timedelta(days=days),
                        granted_by_name="ann"))
    db.commit()


@pytest.fixture
def administrators(db, world, ann):
    """From before: moved, the address changed before the promotion; later, after it; oldest, with no record of who
    made it one; plain, whose address an administrator gave. And user, no administrator, with an address of its own."""
    out = SimpleNamespace(ann=ann)
    for name, changed, granted in (("moved", 90, 60), ("later", 30, 60), ("oldest", 90, None), ("plain", None, 60),
                                   ("user", 90, None)):
        person = _user(db, name, USER if name == "user" else ADMIN)
        person.email_given_for = None
        if changed:
            _row(db, "email_change_confirmed", person, changed, old_email=f"{name}@before.example",
                 new_email=person.email)
        else:
            _row(db, "user_updated", person, 90, by=ann.id, changes={"email": {"old": None, "new": person.email}})
        if granted:
            _granted(db, person, granted)
        setattr(out, name, person)
    db.commit()
    _upgraded(db)
    return out


def test_at_the_upgrade_links_go_on_for_14_days_where_the_address_was_changed_before_the_promotion(
        db, world, administrators, monkeypatch):
    waits = {name for name in vars(administrators) if unproven_address.waits(getattr(administrators, name))}
    assert waits == {"moved"}
    moved = administrators.moved
    assert timedelta(days=13) < moved.email_waits_from - datetime.utcnow() <= timedelta(days=14)
    assert _mailed(db, world, monkeypatch, "moved") == [moved.email]
    assert _me(db, moved).email_waits["from"] and _me(db, moved).email_waits["ask"] is True
    assert [name for _id, name, *_rest in unproven_address.to_be_told(db)] == ["moved"]
    moved.email_waits_from = datetime.utcnow() - timedelta(minutes=1)
    db.commit()
    assert _mailed(db, world, monkeypatch, "moved") == [] and unproven_address.to_be_told(db) == []
    for name in ("later", "oldest", "plain", "user"):
        assert _mailed(db, world, monkeypatch, name) == [f"{name}@example.com"], name


@pytest.mark.parametrize("known_from", ["an administrator's change of it", "a link handed over", "nothing"])
def test_the_address_before_is_read_where_the_own_change_does_not_name_it(db, world, ann, known_from):
    bob = _user(db, "bob")
    bob.email, bob.email_given_for = "bob@elsewhere.example", None
    if known_from.startswith("an administrator"):
        _row(db, "user_updated", bob, 95, by=ann.id, changes={"email": {"old": "a@x.example", "new": FIRST}})
    elif known_from.startswith("a link"):
        db.add(m.CredentialChange(target_user_id=bob.id, kind="reset_link", status="applied", requested_by_name="ann",
                                  applied_at=datetime.utcnow() - timedelta(days=5), payload={"email_at_change": FIRST}))
    _row(db, "self_account_update", bob, 3, fields=["email"])
    db.commit()
    _upgraded(db)
    assert unproven_address.chosen_by_the_account(bob)
    assert bob.email_unproven_before == (None if known_from == "nothing" else FIRST)


def test_once_the_person_was_asked_no_link_goes_there_before_they_have_shown_it(db, world, administrators,
                                                                               monkeypatch):
    moved = administrators.moved
    unproven_address.told(moved)
    db.commit()
    assert _mailed(db, world, monkeypatch, "moved") == [] and unproven_address.to_be_told(db) == []
    _types_the_code(db, moved)
    assert _mailed(db, world, monkeypatch, "moved") == [moved.email]


def test_whoever_waits_is_told_at_the_start_and_so_are_the_other_administrators(db, world, administrators, told,
                                                                               monkeypatch):
    from contextlib import contextmanager
    from app.core import database

    @contextmanager
    def context():
        yield db
    monkeypatch.setattr(database, "get_db_context", context)
    calls = []
    monkeypatch.setattr(api, "_notify_users", lambda ids, kind, **kw: calls.append((list(ids), kw)) or len(ids))
    api._tell_administrators_whose_address_waits()
    (own, others), moved = calls, administrators.moved
    day = api._cc_date(moved.email_waits_from)
    assert own[0] == [str(moved.id)] and set(others[0]) == {
        str(getattr(administrators, name).id) for name in ("ann", "later", "oldest", "plain")}
    assert all(kw["once"] and str(kw["dedup_prefix"]).startswith("email_waits") for _ids, kw in calls)
    assert (f"From {day} on, the vault sends no link for a new password there until you have confirmed it."
            in own[1]["body"])
    assert "Ask moved in person" in others[1]["body"] and moved.email not in others[1]["body"]
    (key, to, words), (_key, earlier, warned) = told.mails
    assert key == "sign_in_method_changed" and to == moved.email and "confirm it under Your account" in words
    assert earlier == moved.email_unproven_before != moved.email and moved.email not in warned
    assert "If you did not do this, tell another administrator at once." in warned
    # Told before, as at a later start: the notice reaches nobody, and no email goes.
    monkeypatch.setattr(api, "_notify_users", lambda ids, kind, **kw: 0)
    api._tell_administrators_whose_address_waits()
    assert len(told.mails) == 2


@pytest.mark.parametrize("known_from", ["the audit log", "the account's own row", "an administrator's invitation",
                                        "the server's invitation", "the provider", "a user's invitation",
                                        "an invitation to another address", "a provider linked later", "nothing"])
def test_an_address_an_administrator_gave_before_the_upgrade_gets_its_links(db, world, ann, known_from):
    bob = _user(db, "bob")
    bob.email_given_for = None
    if known_from == "the audit log":
        _row(db, "user_updated", bob, 90, by=ann.id, changes={"email": {"old": None, "new": bob.email}})
    elif known_from.startswith("the account"):          # the address was confirmed as an administrator made it
        bob.created_by, bob.created_at = ann.id, datetime.utcnow() - timedelta(days=90)
        email_confirmation.confirm(bob, now=bob.created_at)
    elif "invitation" in known_from:
        db.add(m.AccountInvitation(
            username="bob", email="else@example.com" if "another" in known_from else bob.email.upper(),
            token_prefix="p", token_hash="h", expires_at=datetime.utcnow(), accepted_user_id=bob.id,
            made_by_host=True if "server" in known_from else None,
            created_by=(None if "server" in known_from else
                        _user(db, "carl").id if "a user's" in known_from else ann.id)))
    elif "provider" in known_from:
        provider = m.SsoProvider(kind="oidc", name="contoso", label="Contoso")
        db.add(provider)
        db.flush()
        db.add(m.ExternalIdentity(user_id=bob.id, provider_id=provider.id, issuer="i", subject="s",
                                  subject_source="oidc:sub", email_at_link=bob.email,
                                  linked_by="self" if "later" in known_from else "jit"))
    db.commit()
    _upgraded(db)
    given = known_from in ("the audit log", "the account's own row", "an administrator's invitation",
                           "the server's invitation", "the provider")
    assert unproven_address.given_by_somebody_else(bob) is given
    destination = api._promotion_reset_destination(db, bob)
    assert destination[0] == bob.email if given else destination is None


def test_rows_moved_into_the_archive_leave_nothing_said(db, world, ann, monkeypatch):
    """An address given before the oldest row that is left may have been changed since: nobody's word."""
    bob = _user(db, "bob")
    bob.email_given_for = None
    _row(db, "user_updated", bob, 90, by=ann.id, changes={"email": {"old": None, "new": bob.email}})
    db.add(m.AuditLog(action="retention_pruned", status="success", resource_type="retention",
                      resource_id="audit_logs",
                      details={"newest": (datetime.utcnow() - timedelta(days=30)).isoformat()},
                      timestamp=datetime.utcnow() - timedelta(days=1)))
    db.commit()
    _upgraded(db)
    assert not unproven_address.given_by_somebody_else(bob) and not unproven_address.chosen_by_the_account(bob)
    assert api._promotion_reset_destination(db, bob) is None


def test_many_accounts_are_filled_with_a_handful_of_statements(db, world, ann):
    """One read of each table, and one write for each thousand."""
    import sqlalchemy as sa
    now = datetime.utcnow()
    people = [m.User(username=f"p{i}", email=f"p{i}@example.com", password_hash="h", role=USER, is_active=True)
              for i in range(1500)]
    db.add_all(people)
    db.flush()
    db.add_all([m.AuditLog(action="email_change_confirmed", status="success", user_id=p.id, resource_type="user",
                           resource_id=str(p.id), details={"old_email": "x@example.com", "new_email": p.email},
                           timestamp=now - timedelta(days=9)) for p in people])
    db.commit()
    ran = []
    engine = db.get_bind()
    sa.event.listen(engine, "before_cursor_execute", lambda c, cur, statement, *a: ran.append(statement))
    assert unproven_address.fill_at_upgrade(db) == 1500
    db.commit()
    assert len(ran) <= 14, ran
    assert db.query(m.User).filter(m.User.email_by_account_at.isnot(None)).count() == 1500
