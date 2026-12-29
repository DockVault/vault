"""Nobody is two people of an approval: an administrator someone else could have signed in as lately is not the
second one. Offline, on a real (SQLite) database, through the routes.

mallory and bob are administrators of long standing, independent of each other. mallory sets bob's password (one
change, which asks nobody), signs in as bob and changes it once more under Your account, so that it is recorded as
bob's own. For each kind of approval by a second person (a change to sign-in details, the auditor right, a compliance
case, a legal hold, a directory's administrator request) bob is then refused, for 14 days to the second, with a
sentence that says why, in the list and by the route; and what is not somebody else's doing refuses nobody. The one
place every kind asks is app/core/independence.py, sign_in_refusals. test_second_person_sign_in_live.py plays it on a
running vault.
"""
import ast
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from fastapi import HTTPException

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as api  # noqa: E402
from app.api import compliance_router as cr  # noqa: E402
from app.api import sso_admin_router as sso_routes  # noqa: E402
from app.core import admin_grants  # noqa: E402
from app.core import auditor_rights as rights  # noqa: E402
from app.core import case_eligibility, cases  # noqa: E402
from app.core import credential_changes as cc  # noqa: E402
from app.core import independence as ind  # noqa: E402
from app.core import legal_holds as holds  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import password_origin as po  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.services import sso_groups  # noqa: E402

pytestmark = pytest.mark.unit

APP = Path(__file__).resolve().parent.parent / "app"
DAY, SECOND = timedelta(days=1), timedelta(seconds=1)
PER_REQUEST = 3     # the questions to the database each waiting request of a list costs, as in 0.41.0
OWN, CHOSEN, AGAIN = "Bobs-Own-Pass-8x!", "Mallory-Chose-8x!", "Mallory-As-Bob-8x!"
SAID = ("in the last 14 days your password was, or may have been, one you had not chosen yourself, or someone else "
        "changed how you sign in")
TEXT = dict(purpose="internal_investigation", legal_basis="legal_obligation",
            justification="Suspected exfiltration of client records, ticket SEC-2041.",
            owner_note="Your vaults are part of an internal review.")


@pytest.fixture
def db():
    from _kept_db import kept_database
    with kept_database() as (make, _engine):
        session = make()
        yield session
        session.close()


@pytest.fixture(autouse=True)
def around(monkeypatch):
    """What the routes need that is not the database, and that none of these tests is about: the codes, the mail, the
    notices, the sessions."""
    from app.core import rate_limiter, sftp_versions
    for name in ("_notify_account_change", "_notify_users", "_notify_credential_change", "_announce_decided_change",
                 "_fire_action_email", "_enforce_step_up", "_validate_password_policy"):
        monkeypatch.setattr(api, name, lambda *a, **k: None)
    monkeypatch.setattr(api, "_revoke_sessions", lambda db, **kw: 0)
    monkeypatch.setattr(api, "_smtp_configured", lambda db: False)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **kw: (True, 0, 0))
    for name in ("STEP_UP_GRANT_APPROVE", "STEP_UP_CASE_APPROVE", "STEP_UP_HOLD_DECIDE"):
        monkeypatch.setattr(cr, name, lambda *a: None)
    monkeypatch.setattr(sso_routes, "_step_up", lambda *a: None)
    for module in (rights, holds):
        monkeypatch.setattr(module, "deliver", lambda notices: None)
    monkeypatch.setattr(sftp_versions, "sftp_same_version",
                        lambda db_, **_k: sftp_versions.VersionCheck(True, sftp_versions.SAME, ("0.41.0",)))


def _user(db, name, role=m.RoleEnum.USER, *, days=400):
    u = m.User(username=name, email=f"{name}@example.com", password_hash=hash_password(OWN), role=role,
               is_active=True, is_locked=False)
    db.add(u)
    db.commit()
    if role == m.RoleEnum.ADMIN:
        admin_grants.record(db, u.id, granted_by_id=None, granted_by_name=cc.HOST_OPERATOR,
                            now=cc.utcnow() - timedelta(days=days))
    db.add(m.SecondFactorEnrollment(user_id=u.id, method="totp", secret_enc="sealed", status="active"))
    db.commit()
    return u


@pytest.fixture
def people(db):
    """mallory and bob, administrators of long standing with an authenticator each; uma, an auditor whose right
    mallory proposed and bob approved while he was himself; ugo, whom mallory proposes next; carol, whose sign-in
    details mallory changes; olga, who owns a vault."""
    they = SimpleNamespace(mallory=_user(db, "mallory", m.RoleEnum.ADMIN), bob=_user(db, "bob", m.RoleEnum.ADMIN),
                           **{name: _user(db, name) for name in ("uma", "ugo", "carol", "olga")})
    grant = rights.propose(db, they.uma, proposer=they.mallory, now=rights.utcnow() - timedelta(hours=2))
    rights.approve(db, grant, approver=they.bob, now=rights.utcnow() - timedelta(hours=1))
    db.commit()
    return they


def _request():
    return SimpleNamespace(headers={"X-Second-Factor": "receipt"}, client=SimpleNamespace(host="192.0.2.44"),
                           base_url="https://vault.example.com/")


def _edit(db, actor, target, **fields):
    """PATCH /users/{id} as ``actor``."""
    return run_coroutine(api.update_user(user_id=target.id, user_update=api.UserUpdate(**fields), current_user=actor,
                                         db=db, request=_request()))


def _own(db, user, current, new):
    """PATCH /users/me as ``user``: their password, by whoever is signed in as them."""
    run_coroutine(api.update_own_account(body=api.SelfUpdate(current_password=current, new_password=new),
                                         request=_request(), current_user=user, db=db))


def _take_over(db, people):
    """What mallory does: one change to bob's sign-in details, then one more as bob."""
    _edit(db, people.mallory, people.bob, password=CHOSEN)
    db.refresh(people.bob)
    assert po.is_set_by_other(people.bob)
    _own(db, people.bob, CHOSEN, AGAIN)
    db.refresh(people.bob)
    assert not po.is_set_by_other(people.bob), "the vault takes the password for bob's own"


def _vault(db, owner):
    v = m.Vault(id=uuid.uuid4(), name="Payroll 2026", owner_id=owner.id, type="standard", file_count=0,
                total_size_bytes=0)
    db.add(v)
    db.commit()
    return v


# --------------------------------------------------------------------------- the five kinds
# Each: what waits; what bob's list says (may he, why not); what the route answers him; the refusal at a moment.

class ASignInChange:
    """mallory's second change to carol's sign-in details."""
    def __init__(self, db, people):
        _edit(db, people.mallory, people.carol, password="Carols-New-8x!")
        self.row = cc.hold(db, kind=cc.EMAIL, target_id=people.carol.id, requester_id=people.mallory.id,
                           requester_name="mallory", summary="s", payload={"email": "elsewhere@example.com"})
        db.commit()

    def listed(self, db, who):
        (row,) = run_coroutine(api.list_credential_requests(current_user=who, db=db))["requests"]
        return row["can_approve"], row["cannot_approve"]

    def approve(self, db, who):
        return run_coroutine(api.approve_credential_request(change_id=self.row.id, request=_request(),
                                                            current_user=who, db=db))

    def refusal(self, db, who, now):
        return cc.approval_refusal(db, self.row, who.id, now)

    def said(self, refused):
        assert refused.status_code == 403
        assert "python dockvault.py accounts" in refused.detail, "what is left is named"
        return refused.detail


class AnAuditorsRight:
    """ugo's right, proposed by mallory."""
    def __init__(self, db, people):
        self.row = rights.propose(db, people.ugo, proposer=people.mallory)
        db.commit()

    def listed(self, db, who):
        (row,) = [g for g in cr.list_auditor_grants(current_user=who, db=db)["grants"] if g["id"] == str(self.row.id)]
        return row["you_may_approve"], (row["why_not"] or {}).get("text")

    def approve(self, db, who):
        return cr.approve_auditor_grant(self.row.id, _request(), current_user=who, db=db)

    def refusal(self, db, who, now):
        return rights.approver_refusal(db, self.row, who, now)

    def said(self, refused):
        assert refused.status_code == 403 and refused.detail["reason"] == ind.SIGN_IN_CHANGED
        assert refused.detail["text"].endswith(
            "It ends once 14 days have passed. Another administrator who is independent can do this; where there is "
            "none, the person who runs the server can approve a right or a case and confirm a hold (python "
            "dockvault.py cases)")
        return refused.detail["text"]


class ACase:
    """uma's case on olga's vault."""
    def __init__(self, db, people):
        self.row = cases.request_case(db, people.uma, scope=[{"kind": "vault", "target_id": _vault(db, people.olga).id}],
                                      **TEXT)
        db.commit()

    def listed(self, db, who):
        may = cases.case_view(db, self.row, who)["you_may"]["approve"]
        return may["may"], (may["why_not"] or {}).get("text")

    def approve(self, db, who):
        return cr.approve_case(self.row.id, request=_request(), if_match=f'"{self.row.version}"', current_user=who, db=db)

    def refusal(self, db, who, now):
        return cases.approver_refusal(db, self.row, who, now)

    said = AnAuditorsRight.said


class AHold:
    """mallory's legal hold on olga's vault."""
    def __init__(self, db, people):
        self.row = holds.place_hold_only(db, people.mallory, [_vault(db, people.olga).id],
                                         **{**TEXT, "purpose": "litigation_hold"})
        db.commit()

    def listed(self, db, who):
        may = cr._hold_view(db, self.row, who, holds.utcnow())["you_may"]["confirm"]
        return may["may"], (may["why_not"] or {}).get("text")

    def approve(self, db, who):
        return cr.confirm_hold(self.row.id, _request(), current_user=who, db=db)

    def refusal(self, db, who, now):
        assert holds.release_refusal(db, self.row, who, now) == holds.confirm_refusal(db, self.row, who, now)
        return holds.confirm_refusal(db, self.row, who, now)

    said = AnAuditorsRight.said


class ADirectoryRequest:
    """carol's sign-in through a provider whose group is mapped to the administrator role. mallory changed her
    sign-in details, so only bob may decide."""
    changed = True

    def __init__(self, db, people):
        if self.changed:
            _edit(db, people.mallory, people.carol, password="Carols-New-8x!")
        provider = m.SsoProvider(id=uuid.uuid4(), kind="oidc", name="contoso", state="enabled",
                                 policy={"sso_admin_mapping": True})
        now = datetime.utcnow()
        self.row = m.SsoAdminRequest(id=uuid.uuid4(), user_id=people.carol.id, provider_id=provider.id,
                                     provider_group="admins", requested_at=now, expires_at=now + 7 * DAY)
        db.add_all([provider, m.SsoGroupMapping(provider_id=provider.id, provider_group="admins", role="admin"), self.row])
        db.commit()

    def listed(self, db, who):
        (row,) = sso_routes.list_admin_requests(current_user=who, db=db)["held"]
        assert row["you_may_deny"] is True, "turning it down is nobody else's to stop"
        return row["you_may_decide"], row["refusal"]

    def approve(self, db, who):
        return sso_routes.approve_admin_request(str(self.row.id), _request(), current_user=who, db=db)

    def refusal(self, db, who, now):
        return sso_groups.approver_refusal(db, who, self.row, now)

    def said(self, refused):
        assert refused.status_code == 409 and refused.detail["reason"] == ind.SIGN_IN_CHANGED
        assert refused.detail["message"].endswith("It ends once 14 days have passed. Another administrator can approve it.")
        return refused.detail["message"]


KINDS = [ASignInChange, AnAuditorsRight, ACase, AHold, ADirectoryRequest]


@pytest.mark.parametrize("kind", KINDS)
def test_who_took_a_colleagues_account_over_does_not_approve_as_the_colleague(db, people, kind):
    waiting = kind(db, people)
    assert waiting.listed(db, people.bob) == (True, None), "bob himself may"
    _take_over(db, people)
    may, why = waiting.listed(db, people.bob)
    assert may is False and SAID in why
    with pytest.raises(HTTPException) as refused:
        waiting.approve(db, people.bob)
    assert SAID in waiting.said(refused.value)


@pytest.mark.parametrize("kind", KINDS)
def test_taken_over_before_the_request_is_refused_as_well(db, people, kind):
    _take_over(db, people)
    waiting = kind(db, people)
    assert waiting.listed(db, people.bob)[0] is False
    with pytest.raises(HTTPException) as refused:
        waiting.approve(db, people.bob)
    assert SAID in waiting.said(refused.value)


@pytest.mark.parametrize("kind", KINDS)
def test_the_approval_goes_through_for_who_nobody_signed_in_as(db, people, kind, monkeypatch):
    """The other side: a password bob changed himself is nobody else's doing, and his approval is made."""
    waiting = kind(db, people)
    _own(db, people.bob, OWN, AGAIN)
    db.refresh(people.bob)
    assert people.bob.password_set_by_other_ended_at is None
    assert waiting.listed(db, people.bob) == (True, None)
    made = []
    monkeypatch.setattr(api, "_approve_credential_change",
                        lambda db_, change, target, *, approver, request=None: made.append(approver.username) or {})
    monkeypatch.setattr(sso_groups, "approve",
                        lambda db_, row, approver, *, http_request=None, remove_added=True: made.append(
                            approver.username) or {})
    waiting.approve(db, people.bob)
    if kind in (ASignInChange, ADirectoryRequest):
        assert made == ["bob"]
    else:
        db.refresh(waiting.row)
        assert {AnAuditorsRight: lambda r: r.status == "active", ACase: lambda r: r.status == "active",
                AHold: lambda r: holds.confirm_refusal(db, r, people.bob) == holds.NOTHING_TO_CONFIRM}[kind](waiting.row)


# --------------------------------------------------------------------------- fourteen days to the second

def _password_was_not_his(db, bob, when):
    bob.password_set_by_other_ended_at = when


def _changed_by(kind, requester, status=cc.MADE):
    def change(db, bob, when):
        db.add(m.CredentialChange(target_user_id=bob.id, kind=kind, status=status, requested_at=when, applied_at=when,
                                  requested_by_id=requester(db), requested_by_name="someone"))
    return change


def _mallory(db):
    return db.query(m.User.id).filter(m.User.username == "mallory").scalar()


LATELY = {
    "a password that was not his own ended": _password_was_not_his,
    "a colleague changed his address": _changed_by(cc.EMAIL, _mallory),
    "a colleague took his second factor off": _changed_by(cc.SECOND_FACTOR, _mallory),
    "a colleague made him a reset link": _changed_by(cc.RESET_LINK, _mallory),
    "a colleague's change that another approved": _changed_by(cc.EMAIL, _mallory, cc.APPROVED),
    "the person who runs the server changed it": _changed_by(cc.PASSWORD, lambda db: None),
}


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("what", sorted(LATELY))
def test_it_refuses_for_fourteen_days_to_the_second(db, people, kind, what):
    waiting = kind(db, people)
    now = cc.utcnow().replace(microsecond=0) + SECOND
    LATELY[what](db, people.bob, now - 14 * DAY)
    db.commit()
    assert waiting.refusal(db, people.bob, now - SECOND) == ind.SIGN_IN_CHANGED
    assert waiting.refusal(db, people.bob, now) is None
    assert waiting.refusal(db, people.bob, now + SECOND) is None


def test_a_password_someone_else_set_keeps_its_own_reason_and_does_not_end(db, people):
    po.set_by_other(people.bob, people.mallory.id, now=cc.utcnow() - 300 * DAY)
    db.commit()
    for kind in KINDS[:2]:
        assert kind(db, people).refusal(db, people.bob, cc.utcnow()) == ind.PASSWORD_NOT_OWN


@pytest.mark.parametrize("status", [cc.HELD, cc.DENIED, cc.WITHDRAWN, cc.EXPIRED])
def test_a_change_that_was_not_made_refuses_nobody(db, people, status):
    _changed_by(cc.PASSWORD, _mallory, status)(db, people.bob, None)
    db.query(m.CredentialChange).update({"requested_at": cc.utcnow()})
    db.commit()
    assert ind.sign_in_refusals(db, [people.bob]) == {people.bob.id: None}


# --------------------------------------------------------------------------- what is left

def test_with_two_administrators_the_way_that_is_left_is_named(db, people):
    """One of two administrators has just been given a new password: nobody in the vault can be the second person. The
    second change is refused when it is asked for, naming bob's reason and the host's tool; one that waited already
    waits for it, for bob's 14 days or for its own end."""
    waiting = ASignInChange(db, people)
    _take_over(db, people)
    assert cc.approvers(db, people.mallory.id, waiting.row) == []
    assert cc.approval_refusal(db, waiting.row, None) is None, "the host operator may approve it"
    with pytest.raises(HTTPException) as refused:
        _edit(db, people.mallory, people.carol, email="another@example.com")
    assert refused.value.status_code == 409
    assert ("no other administrator may approve it: in the last 14 days bob had, or may have had, a password they had "
            "not chosen, or someone else changed how they sign in. The person who runs the server can make this change "
            "on the host with: python dockvault.py accounts") in refused.value.detail
    assert waiting.refusal(db, people.bob, cc.utcnow() + 14 * DAY) is None, "it ends by itself"


@pytest.mark.parametrize("kind,independent", [
    (AnAuditorsRight, lambda db, row: rights.independent_approvers(db, row)),
    (ACase, lambda db, row: case_eligibility.independent_approvers(db, row)),
    (AHold, lambda db, row: holds.independent_confirmers(db, row)),
])
def test_the_host_may_step_in_for_compliance_once_nobody_is_left(db, people, kind, independent):
    waiting = kind(db, people)
    assert [a.username for a in independent(db, waiting.row)] == ["bob"]
    _take_over(db, people)
    assert independent(db, waiting.row) == [], "the host's tool approves exactly then"


# --------------------------------------------------------------------------- the roles the other way round
# bob decides, as himself, what was asked in the name of somebody he could have signed in as.

def _address_changed_by(who, whom, *, days=10):
    def did(db, people):
        when = cc.utcnow() - days * DAY
        db.add(m.CredentialChange(target_user_id=getattr(people, whom).id, kind=cc.EMAIL, status=cc.MADE,
                                  requested_at=when, applied_at=when, requested_by_id=getattr(people, who).id,
                                  requested_by_name=who))
    return did


def _password_set_long_ago(db, people):
    po.set_by_other(people.mallory, people.bob.id, now=cc.utcnow() - 300 * DAY)


def _through_a_colleague(db, people):
    people.zoe = _user(db, "zoe", m.RoleEnum.ADMIN)
    _address_changed_by("bob", "zoe")(db, people)
    _address_changed_by("zoe", "mallory")(db, people)


# What bob did, by who asks: an administrator (mallory), or for a case its auditor (uma).
COULD_HAVE_ASKED = [
    *[(kind, did) for kind in (ASignInChange, AnAuditorsRight, AHold)
      for did in (_address_changed_by("bob", "mallory"), _password_set_long_ago, _through_a_colleague)],
    (ACase, _address_changed_by("bob", "uma")),
]


@pytest.mark.parametrize("kind,did", COULD_HAVE_ASKED)
def test_who_could_have_asked_in_the_askers_name_does_not_approve(db, people, kind, did):
    """In the list and by the route, and still when the records it was read from are gone: a change's is deleted 14 days
    after it, and mallory's password is "hers" again once anybody who knows it replaced it."""
    did(db, people)
    db.commit()
    waiting = kind(db, people)
    reason = {ASignInChange: cc.CHANGED_REQUESTER, AnAuditorsRight: ind.CHANGED_REQUESTER}.get(kind, ind.CHANGED_ACCOUNT)
    for _ in range(2):
        may, why = waiting.listed(db, people.bob)
        assert may is False and "ou could have signed in as " in why
        with pytest.raises(HTTPException) as refused:
            waiting.approve(db, people.bob)
        assert refused.value.status_code == 403
        if kind is not ASignInChange:
            assert ind.WHO_ELSE in refused.value.detail["text"]
        assert waiting.refusal(db, people.bob, cc.utcnow()) == reason
        db.query(m.CredentialChange).filter(m.CredentialChange.status == cc.MADE).delete()
        po.set_by_self(people.mallory, now=cc.utcnow())
        db.commit()


@pytest.mark.parametrize("kind", [ASignInChange, AnAuditorsRight, ACase, AHold])
def test_what_somebody_else_did_to_the_asker_or_long_ago_refuses_nobody(db, people, kind):
    people.zoe = _user(db, "zoe", m.RoleEnum.ADMIN)
    _address_changed_by("zoe", "uma" if kind is ACase else "mallory")(db, people)
    _address_changed_by("bob", "uma" if kind is ACase else "mallory", days=15)(db, people)
    db.commit()
    assert kind(db, people).listed(db, people.bob) == (True, None)


def test_a_change_asked_for_that_only_who_could_have_asked_it_could_approve_is_refused_at_once(db, people):
    """With two administrators the second change says why nobody may approve it, and what is left."""
    _address_changed_by("bob", "mallory")(db, people)
    _address_changed_by("mallory", "carol")(db, people)
    db.commit()
    with pytest.raises(HTTPException) as refused:
        _edit(db, people.mallory, people.carol, email="another@example.com")
    assert refused.value.status_code == 409
    assert "bob could have signed in as you in the last 14 days" in refused.value.detail
    assert "python dockvault.py accounts" in refused.value.detail


# --------------------------------------------------------------------------- one place, asked once

def _count(db, fn):
    seen = []
    engine = db.get_bind()

    def note(*_a):
        seen.append(1)
    sa.event.listen(engine, "before_cursor_execute", note)
    try:
        fn()
    finally:
        sa.event.remove(engine, "before_cursor_execute", note)
    return len(seen)


def test_the_lists_do_not_ask_the_database_once_per_administrator(db, people):
    waiting = ASignInChange(db, people)

    def asks():
        db.expire_all()
        mallory, carol = people.mallory.id, people.carol.id
        row = db.get(m.CredentialChange, waiting.row.id)
        return (_count(db, lambda: cc.refusals(db, mallory, target_id=carol)),
                _count(db, lambda: cc.held_refusals(db, row)))
    asks()
    before = asks()
    for i in range(12):
        _user(db, f"admin{i}", m.RoleEnum.ADMIN)
    assert asks() == before
    admins = db.query(m.User).filter(m.User.role == m.RoleEnum.ADMIN).all()
    assert len(admins) == 14 and _count(db, lambda: ind.sign_in_refusals(db, admins)) == 1


def test_the_list_of_waiting_requests_reads_the_viewers_own_sign_in_once(db, people):
    """However many wait: one question to the database about the viewer, and each request costs what it cost before the
    viewer's own sign-in counted."""
    mallory, bob = people.mallory.id, people.bob.id

    def listed(waiting):
        while db.query(m.CredentialChange).filter(m.CredentialChange.status == cc.HELD).count() < waiting:
            who = _user(db, f"person{waiting}-{uuid.uuid4().hex[:6]}")
            cc.hold(db, kind=cc.EMAIL, target_id=who.id, requester_id=mallory, requester_name="mallory", summary="s",
                    payload={"email": "elsewhere@example.com"})
            db.commit()
        db.expunge_all()     # as a request finds it
        viewer = db.get(m.User, bob)
        asked = []
        real = ind.sign_in_refusals

        def reads(*a, **k):
            asked.append(1)
            return real(*a, **k)
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(cc, "sign_in_refusals", reads)
            count = _count(db, lambda: rows.extend(
                run_coroutine(api.list_credential_requests(current_user=viewer, db=db))["requests"]))
        assert len(asked) == 1 and len(rows) == waiting and all(r["can_approve"] for r in rows)
        rows.clear()
        return count
    rows = []
    one, five, ten = listed(1), listed(5), listed(10)
    assert (five - one, ten - five) == (4 * PER_REQUEST, 5 * PER_REQUEST), (one, five, ten)


def test_every_approval_asks_the_one_place():
    """No caller of the rule reads the approver's sign-in for itself: what it hands over is sign_in_refusals()'s."""
    calls = {}
    for path in sorted(APP.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if "refusal_reason(" not in source:
            continue
        for node in ast.walk(ast.parse(source)):
            if (isinstance(node, ast.Call) and path.name != "independence.py"
                    and ast.unparse(node.func).removeprefix("ind.").removeprefix("independence.") in (
                        "refusal_reason", "compliance_refusal_reason")):
                (handed,) = [k.value for k in node.keywords if k.arg == "approver_sign_in"]
                calls.setdefault(path.name, set()).add(ast.unparse(handed))
    assert calls == {
        "auditor_rights.py": {"ind.sign_in_refusals(db, [approver], now)[approver.id]"},
        "case_eligibility.py": {"ind.sign_in_refusals(db, [approver], now)[approver.id]"},
        "credential_changes.py": {"sign_in[a.id]", "approver_sign_in"},
        "legal_holds.py": {"ind.sign_in_refusals(db, [person], now)[person.id]"},
        "sso_groups.py": {"independence.sign_in_refusals(db, [approver], now)[approver.id]"},
    }
    source = (APP / "core" / "credential_changes.py").read_text(encoding="utf-8")
    assert source.count("sign_in = sign_in_refusals(db, ") == 3


def test_a_reset_link_of_ones_own_is_ones_own_doing(db, people, monkeypatch):
    """bob forgot his password and used a link he had asked for on the sign-in page: it refuses nothing. A link mallory
    made for him does, and so does his own link when it replaced a password mallory had set."""
    from app.core import password_reset
    pepper = "r" * 48 + ":password_reset"
    monkeypatch.setattr(api, "_reset_pepper", lambda: pepper)
    monkeypatch.setattr(password_reset, "pepper_ok", lambda _pepper: True)

    def link(*, by_other):
        token, prefix = password_reset.mint_reset_token()
        db.add(m.PasswordResetToken(user_id=people.bob.id, token_prefix=prefix, made_by_other=by_other,
                                    token_hash=password_reset.hash_reset_token(token, pepper),
                                    expires_at=datetime.utcnow() + timedelta(minutes=5),
                                    created_by=people.mallory.id if by_other else None))
        db.commit()
        run_coroutine(api.do_reset(token=token, body=api.ResetPasswordRequest(new_password="Chosen-With-A-Link-1!"),
                                   request=_request(), db=db))
        db.expire_all()
        return ind.sign_in_refusals(db, [people.bob])[people.bob.id]
    assert link(by_other=False) is None
    assert link(by_other=True) == ind.PASSWORD_NOT_OWN
    assert link(by_other=False) == ind.SIGN_IN_CHANGED


# --------------------------------------------------------------------------- said before it is saved

TWO = ("For at least 14 days you two cannot approve for each other. Whoever runs the server can approve a sign-in "
       "change, an auditor, a case or a legal hold.")


def _said_of(db, viewer):
    """{username: the sentence} of the accounts the Users page says it of to ``viewer``."""
    db.expire_all()
    return {u.username: u.approvals_note for u in run_coroutine(api.list_users(current_user=viewer, db=db))
            if u.approvals_note}


@pytest.mark.parametrize("third,said", [
    (None, True), ("in the way", False), ("temporary", True), ("locked", True), ("deactivated", True), ("a user", True)])
def test_the_users_page_says_when_two_administrators_stop_approving_for_each_other(db, people, third, said):
    if third is not None:
        carl = _user(db, "carl", m.RoleEnum.USER if third == "a user" else m.RoleEnum.ADMIN)
        carl.is_active, carl.is_locked = third != "deactivated", third == "locked"
        if third == "temporary":        # made for a few hours, and gone after them: it never has the 14 days
            carl.admin_run_id = uuid.uuid4().hex
            admin_grants.record(db, carl.id, granted_by_id=None, granted_by_name=cc.HOST_OPERATOR)
        db.commit()
        if third == "temporary":
            assert _said_of(db, carl) == {} and cc.refusals(db, people.bob.id)[carl] == ind.NEW_ADMIN
    assert _said_of(db, people.mallory) == ({"bob": TWO} if said else {})
    assert _said_of(db, people.bob) == ({"mallory": TWO} if said else {})
    # And it is so: before, each could approve for the other; after, neither can until the 14 days are over.
    def between(now=None):
        return [cc.refusals(db, a.id, now=now)[b] for a, b in ((people.mallory, people.bob), (people.bob, people.mallory))]
    assert between() == [None, None]
    _edit(db, people.mallory, people.bob, password=CHOSEN)
    db.expire_all()
    assert between() == [ind.PASSWORD_NOT_OWN, ind.CHANGED_REQUESTER]
    _own(db, people.bob, CHOSEN, OWN)
    db.expire_all()
    assert between() == [ind.SIGN_IN_CHANGED, ind.CHANGED_REQUESTER]
    assert between(cc.utcnow() + cc.WINDOW + SECOND) == [None, None]


@pytest.mark.parametrize("maker", ["mallory", "bob"])
def test_two_administrators_of_whom_one_made_the_other_are_not_told_that_it_ends(db, people, maker):
    """They never approve for each other, so a sentence with an end would not be true."""
    made = people.bob if maker == "mallory" else people.mallory
    admin_grants.record(db, made.id, granted_by_id=getattr(people, maker).id, granted_by_name=maker,
                        now=cc.utcnow() - timedelta(days=400))
    db.commit()
    assert _said_of(db, people.mallory) == {} == _said_of(db, people.bob)
    assert cc.refusals(db, people.mallory.id)[people.bob] in (ind.MADE_BY_REQUESTER, ind.MADE_REQUESTER)


def test_who_is_no_administrator_is_told_nothing_of_the_two(db, people):
    assert cc.other_of_two(db, people.uma.id) is None and cc.other_of_two(db, None) is None
