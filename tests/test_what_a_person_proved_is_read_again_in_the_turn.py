"""What a person changes of their own sign-in with their password, or with a step-up, is written in the account's turn
at its sessions, with the session and the account read again in it (app/api/api_server.py _account_in_its_turn).

The proof comes first. What an administrator did between it and the write (a password reset, a second factor's reset, a
lock, a switch-off, all of which take the turn) was written over, or added to, by somebody it had just shut out: a save
of the email address alone, proved with the old password, left the account's address with the old password's holder,
and the next reset link went there. Each route is called with such an act committed as it asks for the turn, on the real
tables in a throwaway SQLite database; test_what_a_person_proved_pg.py forces the same on PostgreSQL.
"""
import inspect
import secrets
import types
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

import pytest
from fastapi import HTTPException, Request
from sqlalchemy import event

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env
from _kept_db import kept_database

set_bare_api_env()

import app.api.api_server as S  # noqa: E402
from app.core import hash_slots, otp_service, second_factor, security  # noqa: E402
from app.core.models import (  # noqa: E402
    ActiveSession, Device, RoleEnum, SecondFactorEnrollment, SecondFactorRecoveryCode, User, UserSSHKey,
    WebAuthnCredential)
from app.core.session_hash_utils import hash_session_token  # noqa: E402

pytestmark = pytest.mark.unit

OLD, NEW = "Their-old-pass-9931", "Their-new-pass-9931"
ENDED = (401, "Session has been terminated. Please login again.")
WHAT_CAME_FIRST = {
    "a reset": (lambda s, user, session: setattr(session, "revoked", True), ENDED),
    "a sign-out that deleted the session": (lambda s, user, session: s.delete(session), ENDED),
    "a switch-off": (lambda s, user, session: setattr(user, "is_active", False), (403, "User account is inactive")),
    "a lock": (lambda s, user, session: setattr(user, "is_locked", True), (403, "User account is locked")),
}
HELD_TABLES = (User, SecondFactorEnrollment, SecondFactorRecoveryCode, WebAuthnCredential, UserSSHKey, Device)


def _bare(route):
    while hasattr(route, "__wrapped__"):
        route = route.__wrapped__
    return route


class _World:
    """An account with an authenticator app, recovery codes, an ordinary passkey, a provisional one and a suspended
    device, signed in on the web."""

    def __init__(self, factory, engine):
        self.factory, self.engine, self.token = factory, engine, secrets.token_urlsafe(32)
        now = datetime.utcnow()
        with factory() as s:
            user = User(id=uuid.uuid4(), username=f"u{uuid.uuid4().hex[:8]}", email="theirs@example.org",
                        password_hash=security.hash_password(OLD), role=RoleEnum.USER, is_active=True, is_locked=False,
                        sftp_enabled=False)
            s.add(user)
            s.flush()
            self.user_id = user.id
            s.add(ActiveSession(id=uuid.uuid4(), user_id=user.id, session_token=hash_session_token(self.token),
                                channel="web", ip_address="192.0.2.7", is_active=True, revoked=False, last_activity=now,
                                expires_at=now + timedelta(hours=8)))
            s.add(SecondFactorEnrollment(id=uuid.uuid4(), user_id=user.id, status="active", method="totp",
                                         secret_enc="x", created_at=now - timedelta(days=30),
                                         confirmed_at=now - timedelta(days=30)))
            s.add(SecondFactorRecoveryCode(id=uuid.uuid4(), user_id=user.id, code_prefix="aaaa", code_hash="x"))
            self.keys = []
            for label, provisional in (("the old one", None), ("the new one", now + timedelta(days=5))):
                key = WebAuthnCredential(id=uuid.uuid4(), user_id=user.id, credential_id=secrets.token_bytes(16),
                                         public_key_cose=b"x", cose_alg=-7, label=label,
                                         provisional_until=provisional,
                                         created_at=now - timedelta(days=1 if provisional else 20))
                s.add(key)
                self.keys.append(key.id)
            device = Device(id=uuid.uuid4(), user_id=user.id, label="Laptop", secret_hash="old", epoch=1,
                            is_active=True, suspended=True)
            s.add(device)
            self.device_id = device.id
            s.commit()
        token = security.create_access_token({"sub": str(self.user_id), "session_token": self.token})
        self.request = Request({"type": "http", "method": "POST", "path": "/x", "raw_path": b"/x", "query_string": b"",
                                "headers": [(b"authorization", f"Bearer {token}".encode())]})

    def scans_a_new_code(self):
        """The authenticator is being set up: its seed scanned, no code of it taken yet."""
        self.seed = second_factor.generate_totp_secret()
        with self.factory() as s:
            row = s.query(SecondFactorEnrollment).one()
            row.status, row.confirmed_at = "unconfirmed", None
            row.secret_enc = security.encrypt_secret(self.seed)
            s.commit()

    def then(self, act):
        with self.factory() as s:
            act(s, s.get(User, self.user_id), s.query(ActiveSession).one())
            s.commit()

    def held(self):
        """Every row of the account that says how it signs in, as committed, the act's own marks left out."""
        with self.factory() as s:
            return {t.__tablename__: sorted(
                repr({c.name: getattr(row, c.name) for c in t.__table__.columns
                      if c.name not in ("is_active", "is_locked", "updated_at") or t is not User})
                for row in s.query(t).all()) for t in HELD_TABLES}


# Each route with what it is called with, beside current_user, request and db.
def _own_save(**fields):
    return lambda w: (S.update_own_account, dict(body=S.SelfUpdate(current_password=OLD, **fields), _a_token=None,
                                                 _hash_turn=None))


def _confirm_authenticator(current_user, **rest):
    return S.confirm_totp(principal=(current_user, None), **rest)      # it lets a held sign-in in as well


ROUTES = {
    "a new address": _own_save(email="somebody.else@example.net"),
    "no address": _own_save(email=None),
    "a new password": _own_save(new_password=NEW),
    "SFTP turned on": _own_save(sftp_enabled=True),
    "an address confirmed as a change": lambda w: (S.confirm_email_change, dict(body=S.EmailChangeConfirm(code="c"))),
    "the address confirmed": lambda w: (S.confirm_own_email, dict(body=S.EmailConfirmationCode(code="c"))),
    "the authenticator confirmed": lambda w: (_confirm_authenticator, dict(
        body=S.TotpConfirmRequest(code=second_factor._totp_at_step(w.seed, second_factor.current_totp_step())),
        _a_token=None, _hash_turn=None)),
    "the authenticator removed": lambda w: (S.disable_second_factor, {}),
    "new recovery codes": lambda w: (S.regenerate_recovery_codes, dict(_a_token=None, _hash_turn=None)),
    "a passkey removed": lambda w: (S.remove_my_passkey, dict(passkey_id=w.keys[0])),
    "a passkey confirmed": lambda w: (S.confirm_my_passkey, dict(passkey_id=w.keys[1])),
    "an SSH key": lambda w: (S.add_ssh_key, dict(user_id=w.user_id, body=S.SSHKeyCreate(
        name="mine", public_key="ssh-ed25519 AAAA"))),
    "a device": lambda w: (S.register_device_endpoint, dict(body=S.DeviceRegisterRequest(label="Phone"))),
    "a device restored": lambda w: (S.restore_device_endpoint, dict(device_id=w.device_id)),
}


@pytest.fixture
def world(monkeypatch, request):
    for name in ("_own_ssh_key_step_up", "_page_step_up", "_enforce_step_up", "_count_address_try",
                 "_email_confirmation_limit", "_passkey_notice", "_tell_owner_of_a_device", "_audit_device"):
        monkeypatch.setattr(S, name, lambda *a, **k: None)
    monkeypatch.setattr(S, "get_client_ip", lambda request: "192.0.2.9")
    monkeypatch.setattr(S, "_parse_ssh_public_key", lambda text: ("ssh-ed25519", text, "SHA256:abc"))
    monkeypatch.setattr(S, "_why_the_second_factor_stays", lambda db, user: None)
    monkeypatch.setattr(S, "_passkey_last_factor_refusal", lambda db, user, row: None)
    monkeypatch.setattr(second_factor, "consume_step_up_receipt_detail", lambda *a, **k: "totp")
    monkeypatch.setattr("app.services.auth_service.is_session_denylisted", lambda stored: False)
    from app.core.rate_limiter import rate_limiter
    monkeypatch.setattr(rate_limiter, "check_rate_limit", lambda **k: (True, 1, 0))
    with kept_database() as (factory, engine):
        w = _World(factory, engine)
        case = getattr(request.node, "callspec", None)
        if case is not None and case.params.get("what") == "the authenticator confirmed":
            w.scans_a_new_code()

        def the_code(db, *, purpose, **_k):
            to = "somebody.else@example.net" if purpose == "email_change" else "theirs@example.org"
            return types.SimpleNamespace(ok=True, destination=to)
        monkeypatch.setattr(otp_service, "verify", the_code)
        yield w


def _call(w, what):
    route, given = ROUTES[what](w)
    route = _bare(route)
    with w.factory() as db:
        try:
            answer = route(**given, request=w.request, current_user=db.get(User, w.user_id), db=db)
            if inspect.isawaitable(answer):
                answer = run_coroutine(answer)
            return "done", answer
        except HTTPException as refused:
            return refused.status_code, refused.detail


@pytest.mark.parametrize("came_first", WHAT_CAME_FIRST)
@pytest.mark.parametrize("what", ROUTES)
def test_nothing_is_written_after_an_administrators_change(world, monkeypatch, what, came_first):
    """Mutations: the turn taken with nothing read again in it; the session, the switch-off or the lock not asked for;
    the read after the write: each caught, by the answer and by what is left."""
    act, answer = WHAT_CAME_FIRST[came_first]
    before, asked = world.held(), []

    def the_change_had_the_turn(db, user_id):
        assert user_id == world.user_id
        if not asked:
            world.then(act)
        asked.append(user_id)
    monkeypatch.setattr(S, "_sessions_turn", the_change_had_the_turn)
    assert _call(world, what) == answer
    assert asked, "the turn was not asked for"
    assert world.held() == before


@pytest.mark.parametrize("what", ROUTES)
def test_with_nothing_in_between_it_is_written(world, monkeypatch, what):
    """The control of the cases above: the same call, with nobody before it, changes the account."""
    before = world.held()
    monkeypatch.setattr(S, "_sessions_turn", lambda db, user_id: None)
    outcome, answer = _call(world, what)
    assert outcome == "done", answer
    assert world.held() != before


def _comes_first(world, act):
    """In the place of the account's turn: ``act``, done and committed before the first turn is given."""
    done = []

    def turn(db, user_id):
        if not done:
            done.append(act)
            world.then(act)
    return turn


def _stay_signed_in(replacement, owner=None):
    """What a renewal of the session the request came with leaves: another session in its place."""
    def act(s, user, session):
        session.is_active, session.revoked, session.renewed_as = False, True, hash_session_token(replacement)
        now = datetime.utcnow()
        s.add(ActiveSession(id=uuid.uuid4(), user_id=owner or user.id, session_token=hash_session_token(replacement),
                            channel="web", ip_address="192.0.2.7", is_active=True, revoked=False, last_activity=now,
                            expires_at=now + timedelta(hours=8)))
    return act


@pytest.mark.parametrize("what", ROUTES)
def test_a_change_goes_on_when_its_session_was_renewed_meanwhile(world, monkeypatch, what):
    """"Stay signed in", pressed in another tab or by the page itself, ends the session the change came with and puts
    another in its place. The person was told to sign in again, with a one-time code or a confirmation used up.
    Mutation: the session asked for as the token names it: refused, caught."""
    before = world.held()
    monkeypatch.setattr(S, "_sessions_turn", _comes_first(world, _stay_signed_in("in-its-place")))
    outcome, answer = _call(world, what)
    assert outcome == "done", answer
    assert world.held() != before


@pytest.mark.parametrize("ended", ["the renewed one ended too", "a row that names somebody else's"])
@pytest.mark.parametrize("what", ROUTES)
def test_a_renewed_session_that_ended_or_is_not_the_accounts_lets_nothing_through(world, monkeypatch, what, ended):
    """Mutation: a renewed session taken as standing without a look at the one in its place: written, caught."""
    with world.factory() as s:
        other = User(id=uuid.uuid4(), username="somebody", password_hash="x", role=RoleEnum.USER, is_active=True,
                     is_locked=False)
        s.add(other)
        s.commit()
        other_id = other.id
    before = world.held()

    def act(s, user, session):
        _stay_signed_in("in-its-place", owner=other_id if "somebody" in ended else None)(s, user, session)
        s.flush()
        if "somebody" not in ended:
            s.query(ActiveSession).update({"revoked": True, "is_active": False})
    monkeypatch.setattr(S, "_sessions_turn", _comes_first(world, act))
    assert _call(world, what) == (401, "Session has been terminated. Please login again.")
    assert world.held() == before


@pytest.mark.parametrize("what", ROUTES)
def test_it_is_written_before_the_turn_is_given_back_and_no_hash_is_made_meanwhile(world, monkeypatch, what):
    """A commit gives the turn away: what is written after one was read outside the turn. And a hash takes its time,
    and its place, while the account's sign-ins wait for the turn. Mutations: the recovery codes made after the turn,
    with a commit; without one: each caught."""
    in_turn, wrote, hashed, enter = [False], [], [], hash_slots.turn.__enter__

    def taken(db, user_id):
        in_turn[0] = True

    def statement(_conn, _cursor, text, *_rest):
        verb, *words = text.replace('"', "").split()
        if verb in ("INSERT", "UPDATE", "DELETE") and {t.__tablename__ for t in HELD_TABLES} & set(words[:2]):
            wrote.append((in_turn[0], " ".join(text.split())[:60]))

    def hashing(turn):
        hashed.append(in_turn[0])
        return enter(turn)
    monkeypatch.setattr(S, "_sessions_turn", taken)
    monkeypatch.setattr(hash_slots.turn, "__enter__", hashing)
    event.listen(world.engine, "before_cursor_execute", statement)
    event.listen(world.engine, "commit", lambda _conn: in_turn.__setitem__(0, False))
    outcome, answer = _call(world, what)
    assert outcome == "done", answer
    assert wrote and all(held for held, _what in wrote), wrote
    assert True not in hashed, "a hash was made while the turn was held"


# ------------------------------------------------------------------------------- the password, in the same session

def _the_password_becomes(w, password):
    def act(s, user, session):
        user.password_hash = security.hash_password(password)
    return act


@pytest.mark.parametrize("what", ["a new address", "no address", "a new password"])
def test_a_password_that_is_not_the_accounts_any_more_proves_nothing(world, monkeypatch, what):
    """What sets a password ends the account's sessions as well, the person's own save among them; the password is
    compared all the same, for one that comes to leave them. Mutation: the hash not compared: the save goes through."""
    before = []

    def the_first_save(db, user_id):
        if not before:
            world.then(_the_password_becomes(world, "Their-first-save-9931"))
            before.append(world.held())
    monkeypatch.setattr(S, "_sessions_turn", the_first_save)
    assert _call(world, what) == (409, S.PASSWORD_CHANGED_MEANWHILE)
    assert world.held() == before[0]


def test_a_hash_that_only_costs_more_is_the_same_password(world, monkeypatch):
    """A sign-in elsewhere writes the same password at the present cost (app/core/password_rehash.py): the person's save
    goes through. Mutation: the two hashes compared alone: refused."""
    monkeypatch.setattr(S, "_sessions_turn", lambda db, user_id: world.then(_the_password_becomes(world, OLD)))
    outcome, answer = _call(world, "a new address")
    assert outcome == "done" and answer.email == "somebody.else@example.net", answer


@pytest.mark.parametrize("what", ["an address confirmed as a change", "the address confirmed"])
def test_a_turn_that_does_not_come_says_that_the_code_is_used_up(world, monkeypatch, what):
    """The code is spent before the wait. "Try again in a moment", with a count down, would send the person back with a
    code that is not valid any more. Mutation: the route without its own answer: the database's error comes through."""
    from sqlalchemy.exc import OperationalError

    def held(db, user_id):
        raise OperationalError("SELECT 1", {}, types.SimpleNamespace(pgcode="55P03"))
    monkeypatch.setattr(S, "_sessions_turn", held)
    monkeypatch.setattr(S.sign_in, "with_a_short_wait", lambda db, take: take())
    before = world.held()
    route, given = ROUTES[what](world)
    with world.factory() as db, pytest.raises(HTTPException) as busy:
        run_coroutine(route(**given, request=world.request, current_user=db.get(User, world.user_id), db=db))
    assert (busy.value.status_code, busy.value.detail) == (
        503, "The vault is busy, and the code can be used once. Ask for a new code.")
    assert busy.value.headers is None and world.held() == before


def test_on_the_servers_one_loop_the_wait_for_the_turn_is_the_short_one(world, monkeypatch):
    """Every other request waits for the loop: a turn held for seconds, by a change that settles many accounts, stopped
    them all. In a worker thread the connection's own wait stays. Mutation: the long wait on the loop: caught."""
    waits = []
    monkeypatch.setattr(S.sign_in, "with_a_short_wait", lambda db, take: (waits.append("short"), take())[1])

    def asked():
        with world.factory() as db:
            return S._account_in_its_turn(db, db.get(User, world.user_id), world.request).id

    async def on_the_loop():
        return asked()
    assert run_coroutine(on_the_loop()) == world.user_id and waits == ["short"]
    with ThreadPoolExecutor(1) as worker:
        assert worker.submit(asked).result(60) == world.user_id
    assert waits == ["short"]


def test_an_authenticator_removed_meanwhile_leaves_no_new_codes(world, monkeypatch):
    """Removed from another tab while the ten were being hashed: they stood on an account without an authenticator, and
    were good for the next one set up. Mutation: the authenticator not asked for again in the turn: written, caught."""
    def removed(s, user, session):
        s.query(SecondFactorRecoveryCode).delete()
        s.query(SecondFactorEnrollment).delete()
    monkeypatch.setattr(S, "_sessions_turn", _comes_first(world, removed))
    assert _call(world, "new recovery codes") == (400, "No active second factor to regenerate codes for.")
    with world.factory() as s:
        assert s.query(SecondFactorRecoveryCode).count() == 0


def test_an_address_the_account_has_by_then_is_not_changed_again(world, monkeypatch):
    """The same save sent from two devices: the second finds the address there. It is no change, and no try at an
    address: a person has a few of those. Mutation: what is asked compared with the address of before the turn alone:
    a try is counted, and a change recorded that was none, caught."""
    from app.core.models import AuditLog

    def the_other_device_saved(s, user, session):
        user.email = "somebody.else@example.net"
    monkeypatch.setattr(S, "_sessions_turn", _comes_first(world, the_other_device_saved))
    monkeypatch.setattr(S, "_count_address_try", lambda who: pytest.fail("counted as a try"))
    with world.factory() as db:
        answer = run_coroutine(S.update_own_account(
            body=S.SelfUpdate(email="somebody.else@example.net", current_password=OLD, full_name="Cy Young"),
            request=world.request, _a_token=None, _hash_turn=None, current_user=db.get(User, world.user_id), db=db))
        assert answer.email == "somebody.else@example.net" and answer.full_name == "Cy Young"
    with world.factory() as s:
        (row,) = s.query(AuditLog).filter(AuditLog.action == "self_account_update").all()
        assert row.details["fields"] == ["full_name"]


def test_a_name_alone_asks_for_no_turn(world, monkeypatch):
    """No password proves it, and it says nothing of how the account signs in."""
    monkeypatch.setattr(S, "_sessions_turn", lambda db, user_id: pytest.fail("the turn was taken"))
    with world.factory() as db:
        run_coroutine(S.update_own_account(body=S.SelfUpdate(full_name="Cy Young"), request=world.request,
                                           _a_token=None, _hash_turn=None, current_user=db.get(User, world.user_id),
                                           db=db))


# ------------------------------------------------------------------------------------- two removals at one moment

def test_the_second_of_two_removals_counts_what_the_first_left(world, monkeypatch):
    """Each of two passkeys removed at once found the other still there, and counted it as the way in that is left.
    Mutation: the refusal judged before the turn is taken: it finds both keys."""
    from app.core.models import WebAuthnCredential as Key
    seen = []

    def first(s, user, session):
        s.query(Key).filter(Key.id == world.keys[1]).delete()

    def judged(db, user, row):
        seen.append(db.query(Key).filter(Key.user_id == user.id).count())
        return "the last one"
    monkeypatch.setattr(S, "_passkey_last_factor_refusal", judged)
    monkeypatch.setattr(S, "_sessions_turn", lambda db, user_id: world.then(first) if not seen else None)
    assert _call(world, "a passkey removed") == (409, "the last one")
    assert seen == [1]


# --------------------------------------------------------------------------- what an administrator's change reads

def test_a_confirmation_is_for_the_address_the_account_holds_now(world, monkeypatch):
    """An administrator confirms the address they read, while the person's own save gives the account another: the new
    one was marked confirmed under the old one's name, and a sign-in through a provider could then find the account by
    it. Mutation: the address not read again in the turn: confirmed."""
    monkeypatch.setattr(S.sign_in, "spend_sign_ins_under_way", lambda *a, **k: None)
    with world.factory() as s:
        root = User(id=uuid.uuid4(), username="root", password_hash="x", role=RoleEnum.ADMIN, is_active=True,
                    is_locked=False)
        s.add(root)
        s.commit()
        root_id = root.id

    def the_person_saved(s, user, session):
        user.email = "somebody.else@example.net"
    first = [True]
    monkeypatch.setattr(S, "_sessions_turn",
                        lambda db, user_id: (first.pop(), world.then(the_person_saved)) if first else None)
    with world.factory() as db, pytest.raises(HTTPException) as refused:
        run_coroutine(_bare(S.update_user)(
            user_id=world.user_id, user_update=S.UserUpdate(confirm_email="theirs@example.org"),
            current_user=db.get(User, root_id), db=db, request=None))
    assert refused.value.status_code == 409 and refused.value.detail["reason"] == "address_changed"
    with world.factory() as s:
        user = s.get(User, world.user_id)
        assert (user.email, user.email_confirmed_at) == ("somebody.else@example.net", None)


def test_a_password_somebody_set_in_the_moment_of_a_promotion_is_taken_back(world, monkeypatch):
    """Whoever set a password knows it, so a promotion replaces one somebody else set. Set while the promotion waited
    for the account's turn, it was taken for the person's own, and its setter could sign in as the new administrator.
    Mutation: whose the password is not read again in the turn: nothing is taken back."""
    from app.core import password_origin
    monkeypatch.setattr(S.sign_in, "spend_sign_ins_under_way", lambda *a, **k: None)
    monkeypatch.setattr(S, "_revoke_sessions", lambda *a, **k: 0)

    def an_administrator_set_one(s, user, session):
        user.password_hash = security.hash_password("Known-to-another-9931")
        password_origin.set_by_other(user, None)
    monkeypatch.setattr(S, "_sessions_turn", lambda db, user_id: world.then(an_administrator_set_one))
    with world.factory() as db:
        user = db.get(User, world.user_id)
        assert not password_origin.is_set_by_other(user)
        S._record_admin_grant(db, user, by=None)
        assert S._take_back_password_at_promotion(db, user, by=None, choose_new_password=False) == {
            "user_id": world.user_id, "why": "set_by_other"}
        assert password_origin.nobody_knows(user)
        db.rollback()


def test_a_password_set_through_the_persons_own_link_is_theirs_whatever_was_set_meanwhile(world, monkeypatch):
    """An administrator set a password while the person's own reset link waited for the account's turn. The link's is
    written over it and is the person's own, and the administrator's ended then. Mutation: whose the password is not
    read again in the turn: the account goes on as one whose password somebody else set."""
    from app.core import password_origin
    monkeypatch.setattr(S, "_reset_pepper", lambda: "p" * 40)
    monkeypatch.setattr(S, "_remind_of_ssh_keys", lambda *a, **k: None)
    monkeypatch.setattr(S.sign_in, "spend_sign_ins_under_way", lambda *a, **k: None)
    monkeypatch.setattr(S, "_revoke_sessions", lambda *a, **k: 0)

    def an_administrator_set_one(s, user, session):
        user.password_hash = security.hash_password("Known-to-another-9931")
        password_origin.set_by_other(user, None)
    monkeypatch.setattr(S, "_sessions_turn", lambda db, user_id: world.then(an_administrator_set_one))
    with world.factory() as db:
        token = S._add_reset_token(db, db.get(User, world.user_id), created_by_id=None,
                                   expires_at=datetime.utcnow() + timedelta(hours=1))
        db.commit()
    with world.factory() as db:
        assert run_coroutine(S.do_reset(token=token, body=S.ResetPasswordRequest(new_password=NEW),
                                        request=world.request, db=db)) == {"ok": True}
    with world.factory() as db:
        user = db.get(User, world.user_id)
        assert security.verify_password(NEW, user.password_hash)
        assert not password_origin.is_set_by_other(user) and user.password_set_by_other_ended_at is not None

