"""An account's password is hashed again where it was just checked, upward only (app/core/password_rehash.py).

Offline, on SQLite, through the real sign-in (AuthService.authenticate_user) and the person's own address change
(PATCH /users/me). Pins:

* the cost is memory times passes: only a configured cost higher than the stored hash's is upward, whatever the
  stored hash's shape (passes, memory, lanes, variant), and never one whose memory is below the floor; argon2-cffi's
  older defaults (t=2, m=102400, p=8) cost more than this release's settings and are never written again;
* a lower-cost hash is written again once, at a web sign-in, and not at the next; the new hash has the hasher's
  settings and verifies with a default PasswordHasher;
* the new hash commits with the sign-in's session or not at all, and a new hash that cannot be made or written
  never fails the sign-in: it is logged, the old hash stays, the next sign-in tries again;
* what a sign-in answers and writes is as before, read from the code unchanged, but for that one hash.
"""
import tempfile
import uuid
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from argon2 import PasswordHasher, Type, extract_parameters
from argon2.low_level import hash_secret
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import password_rehash, security, surfaces  # noqa: E402
from app.core.models import (ActiveSession, AuditLog, RoleEnum, SignInLockout, TemporaryCredential,  # noqa: E402
                             User)
from app.services import auth_service as A  # noqa: E402

pytestmark = pytest.mark.unit

PASSWORD = "right-password-123"
HOME = "198.51.100.10"
ACCOUNT = uuid.UUID("11111111-2222-3333-4444-555555555555")
CREATED = datetime(2026, 1, 2, 3, 4, 5)

# (variant, passes, memory KiB, lanes) of a stored hash, and whether the hasher's (t=3, m=65536, p=4: a cost of
# 196,608) is higher.
SHAPES = {
    "current": ((Type.ID, 3, 65536, 4), False),
    "lower": ((Type.ID, 2, 65536, 4), True),
    "older-default": ((Type.ID, 2, 102400, 8), False),      # argon2-cffi's earlier defaults: 204,800
    "more-memory": ((Type.ID, 2, 131072, 4), False),
    "equal-other-shape": ((Type.ID, 1, 196608, 4), False),
    "equal-other-p": ((Type.ID, 3, 65536, 1), False),
    "argon2i-lower": ((Type.I, 2, 65536, 4), True),
}
CHEAPER = [name for name, (_shape, upward) in SHAPES.items() if upward]
NOT_CHEAPER = [name for name, (_shape, upward) in SHAPES.items() if not upward]
_STORED = {}


def stored(name):
    """The stored hash of PASSWORD with SHAPES[name], its salt fixed, so its bytes are the same every run."""
    if name not in _STORED:
        kind, t, m, p = SHAPES[name][0]
        salt = (name.encode() + b"-salt-0123456789")[:16]
        _STORED[name] = hash_secret(PASSWORD.encode(), salt, time_cost=t, memory_cost=m, parallelism=p,
                                    hash_len=32, type=kind).decode()
    return _STORED[name]


def _phc(kind, t, m, p):
    return hash_secret(b"x", b"some-salt-123456", time_cost=t, memory_cost=m, parallelism=p, hash_len=32,
                       type=kind).decode()


# --------------------------------------------------------------------------- the cost order

@pytest.mark.parametrize("name", sorted(SHAPES))
def test_only_a_stored_hash_of_lower_cost_is_hashed_again(name):
    assert security.password_needs_upward_rehash(stored(name)) is SHAPES[name][1]


@pytest.mark.parametrize("shape, upward", [
    ((Type.ID, 3, 65535, 4), True),         # 196,605: one KiB short
    ((Type.ID, 1, 196609, 4), False),
    ((Type.ID, 2, 65536, 8), True),         # other lanes, compared on m x t
    ((Type.ID, 4, 49152, 1), False),        # equal, other lanes
    ((Type.D, 2, 65536, 4), True),
    ((Type.ID, 1, 8, 1), True),
])
def test_the_cost_is_memory_times_passes_whatever_the_lanes_or_the_variant(shape, upward):
    assert security.password_needs_upward_rehash(_phc(*shape)) is upward


def test_a_setting_that_trades_passes_for_memory_at_a_higher_cost_is_upward_and_one_below_the_floor_is_not():
    current = stored("current")
    assert security.rehash_raises_cost(current, time_cost=2, memory_cost=131072, memory_floor=65536)
    assert security.rehash_raises_cost(current, time_cost=4, memory_cost=65536, memory_floor=65536)
    assert not security.rehash_raises_cost(current, time_cost=3, memory_cost=65536, memory_floor=65536)
    assert not security.rehash_raises_cost(current, time_cost=2, memory_cost=65536, memory_floor=65536)
    # More passes at less memory costs more, but its memory is below the floor: not a setting to move hashes to.
    assert not security.rehash_raises_cost(current, time_cost=10, memory_cost=32768, memory_floor=65536)
    assert security.rehash_raises_cost(current, time_cost=10, memory_cost=32768, memory_floor=32768)


@pytest.mark.parametrize("unreadable", ["", "x", "$2b$12$" + "a" * 53, "$argon2id$v=19$m=65536"])
def test_a_stored_hash_that_cannot_be_read_is_left_as_it_is(unreadable):
    assert security.password_needs_upward_rehash(unreadable) is False


def test_the_floor_today_is_the_hashers_own_memory(monkeypatch):
    hasher = security.password_hasher
    assert (hasher.time_cost, hasher.memory_cost, hasher.parallelism) == (3, 65536, 4)
    asked = []
    real = security.rehash_raises_cost

    def spy(stored_hash, **kw):
        asked.append(kw)
        return real(stored_hash, **kw)

    monkeypatch.setattr(security, "rehash_raises_cost", spy)
    assert security.password_needs_upward_rehash(stored("lower")) is True
    assert asked == [{"time_cost": 3, "memory_cost": 65536, "memory_floor": 65536}]


# --------------------------------------------------------------------------- at a sign-in

@pytest.fixture
def Session(monkeypatch):
    monkeypatch.setattr(A, "_best_effort_cache", lambda code, op: None)   # no session cache here
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'rehash.db'}", connect_args={"timeout": 60})
        for model in (User, AuditLog, SignInLockout, TemporaryCredential, ActiveSession):
            model.__table__.create(engine)
        yield sessionmaker(bind=engine, autocommit=False, autoflush=False)
        engine.dispose()


@pytest.fixture
def hashed(monkeypatch):
    """Each new hash made, by the module the rehash makes it through."""
    made = []
    real = security.hash_password

    def counting(password):
        made.append(password)
        return real(password)

    monkeypatch.setattr(security, "hash_password", counting)
    return made


def _account(Session, password_hash, *, active=True):
    s = Session()
    s.add(User(id=ACCOUNT, username="alice", email="alice@example.test", password_hash=password_hash,
               role=RoleEnum.USER, is_active=active, created_at=CREATED, updated_at=CREATED))
    s.commit()
    s.close()


def _sign_in(Session, password=PASSWORD, channel=A.WEB_CHANNEL):
    s = Session()
    try:
        svc = A.AuthService(s)
        svc._check_rate_limit = lambda *a, **k: None
        user, token = svc.authenticate_user("alice", password, HOME, channel=channel)
        return ["signed-in", str(user.id), len(token)]
    except Exception as exc:  # noqa: BLE001 -- the answer is what is compared
        return [type(exc).__name__, str(exc)]
    finally:
        s.close()


def _held(Session):
    s = Session()
    try:
        user = s.get(User, ACCOUNT)
        return SimpleNamespace(hash=user.password_hash, last_login=user.last_login,
                               sessions=s.query(ActiveSession).count())
    finally:
        s.close()


def test_a_lower_cost_hash_is_hashed_again_once_at_a_web_sign_in(Session, hashed):
    _account(Session, stored("lower"))
    assert _sign_in(Session)[0] == "signed-in"
    first = _held(Session).hash
    assert first != stored("lower") and hashed == [PASSWORD]
    made = extract_parameters(first)
    assert (made.type, made.time_cost, made.memory_cost, made.parallelism) == (Type.ID, 3, 65536, 4)
    assert PasswordHasher().verify(first, PASSWORD)
    assert _sign_in(Session)[0] == "signed-in"
    assert _held(Session).hash == first and hashed == [PASSWORD]


@pytest.mark.parametrize("name", NOT_CHEAPER)
def test_a_hash_of_equal_or_higher_cost_is_never_written_again(Session, hashed, name):
    _account(Session, stored(name))
    for _ in range(2):
        assert _sign_in(Session)[0] == "signed-in"
        assert _held(Session).hash == stored(name)
    assert hashed == []


def test_only_a_web_sign_in_hashes_again(Session, hashed):
    _account(Session, stored("lower"))
    assert _sign_in(Session, channel=A.SFTP_CHANNEL)[0] == "signed-in"
    assert _held(Session).hash == stored("lower") and hashed == []


def test_a_wrong_password_or_a_refused_sign_in_writes_no_hash(Session, hashed):
    _account(Session, stored("lower"), active=False)
    assert _sign_in(Session, password="wrong-password-123")[0] == "InvalidCredentialsError"
    assert _sign_in(Session) == ["InvalidCredentialsError", "Account is not active"]
    assert _held(Session).hash == stored("lower") and hashed == []


def test_the_new_hash_is_undone_with_a_sign_in_that_does_not_commit(Session, monkeypatch, hashed):
    _account(Session, stored("lower"))
    seen = []

    def fails(self, user, *a, **k):
        seen.append(user.password_hash)       # the new hash, in the sign-in's transaction
        raise RuntimeError("the session could not be written")

    monkeypatch.setattr(A.AuthService, "_create_session", fails)
    assert _sign_in(Session) == ["RuntimeError", "the session could not be written"]
    assert len(seen) == 1 and seen[0] != stored("lower") and hashed == [PASSWORD]
    held = _held(Session)
    assert (held.hash, held.last_login, held.sessions) == (stored("lower"), None, 0)


def test_the_new_hash_commits_with_the_sign_ins_session(Session, monkeypatch):
    _account(Session, stored("lower"))
    real = A.AuthService._create_session
    seen = []

    def then_look(self, *a, **k):
        token = real(self, *a, **k)
        held = _held(Session)                 # another connection: what the session's commit committed
        seen.append((held.hash != stored("lower"), held.sessions))
        return token

    monkeypatch.setattr(A.AuthService, "_create_session", then_look)
    assert _sign_in(Session)[0] == "signed-in"
    assert seen == [(True, 1)]


def test_a_new_hash_that_cannot_be_made_still_signs_in_and_is_tried_again(Session, monkeypatch, capsys):
    _account(Session, stored("lower"))
    real = security.hash_password
    tries = []

    def broken_once(password):
        tries.append(password)
        if len(tries) == 1:
            raise security.PasswordHashingError("Failed to hash password: no memory")
        return real(password)

    monkeypatch.setattr(security, "hash_password", broken_once)
    assert _sign_in(Session)[0] == "signed-in"
    held = _held(Session)
    assert (held.hash, held.last_login is not None, held.sessions) == (stored("lower"), True, 1)
    assert f"event password.rehash-failed user={ACCOUNT} err=PasswordHashingError\n" in capsys.readouterr().out
    assert _sign_in(Session)[0] == "signed-in"
    assert _held(Session).hash != stored("lower") and len(tries) == 2


def test_a_new_hash_that_cannot_be_written_still_signs_in_and_is_tried_again(Session, capsys):
    _account(Session, stored("lower"))

    def refuse(mapper, connection, target):
        if sa.inspect(target).attrs.password_hash.history.has_changes():
            raise RuntimeError("the hash could not be written")

    sa.event.listen(User, "before_update", refuse)
    try:
        assert _sign_in(Session)[0] == "signed-in"
    finally:
        sa.event.remove(User, "before_update", refuse)
    held = _held(Session)
    assert (held.hash, held.last_login is not None, held.sessions) == (stored("lower"), True, 1)
    assert f"event password.rehash-failed user={ACCOUNT} err=RuntimeError\n" in capsys.readouterr().out
    assert _sign_in(Session)[0] == "signed-in"
    assert _held(Session).hash != stored("lower")


@pytest.mark.parametrize("name", ["current", "lower"])
def test_an_error_in_the_sign_ins_own_writes_stays_the_sign_ins(Session, capsys, name):
    """The sign-in's own writes are flushed before the savepoint, outside what the rehash catches: their error
    ends the sign-in as it did, and is not taken for the rehash's."""
    _account(Session, stored(name))

    def refuse(mapper, connection, target):
        if sa.inspect(target).attrs.last_login.history.has_changes():
            raise RuntimeError("the account could not be written")

    sa.event.listen(User, "before_update", refuse)
    try:
        assert _sign_in(Session) == ["RuntimeError", "the account could not be written"]
    finally:
        sa.event.remove(User, "before_update", refuse)
    held = _held(Session)
    assert (held.hash, held.last_login, held.sessions) == (stored(name), None, 0)
    assert "password.rehash-failed" not in capsys.readouterr().out


def test_the_rehash_writes_nothing_for_a_hash_it_leaves(monkeypatch):
    calls = []
    db = SimpleNamespace(flush=lambda: calls.append("flush"), begin_nested=lambda: calls.append("savepoint"))
    user = SimpleNamespace(id=ACCOUNT, password_hash=stored("current"))
    assert password_rehash.rehash_upward(db, user, PASSWORD) is False
    assert calls == [] and user.password_hash == stored("current")
    assert password_rehash.rehash_upward(db, SimpleNamespace(id=ACCOUNT, password_hash=None), PASSWORD) is False
    assert calls == []


# --------------------------------------------------------------------------- what a sign-in answers and writes

# Read from the code unchanged, before a hash was ever written again, with every shape above stored: the answers,
# the account's row, its sessions, its audit rows and its counts after each attempt. They were the same for every
# shape. A web sign-in's row; each step below names only what differs from it. A column added since is in it with the
# value a new account holds, which a sign-in leaves as it is.
SIGNED_IN = ["signed-in", str(ACCOUNT), 43]
ROW = {
    "admin_run_id": None, "chat_show_online": None,
    "created_at": "2026-01-02 03:04:05", "created_by": None, "email": "alice@example.test",
    "email_by_account_at": None, "email_confirmed_at": None, "email_confirmed_for": None, "email_given_for": None,
    "email_unproven_at": None, "email_unproven_before": None, "email_waits_from": None, "email_waits_told_at": None,
    "failed_login_attempts": 0, "file_size_limit_bytes": None,
    "findable_by": None, "group_addable_by": None, "had_a_password_at": None,
    "id": str(ACCOUNT), "is_active": True, "is_locked": False,
    "last_login": True, "locked_until": None, "made_as": None, "passkey_required_since": None,
    "passkey_requirement_cleared_at": None,
    "password_known_since": None,
    "password_nobody_knows": None, "password_set_by": None, "password_set_by_other_at": None,
    "password_set_by_other_ended_at": None, "permission_defaults_revision": None, "privacy_seen_version": None,
    "public_links_entitled": None,
    "reachable_by": None, "role": "user", "room_guest": False, "second_factor_reset_at": None, "sessions_ended": 0,
    "sftp_enabled": True, "sftp_off_by_admin": False, "sftp_password_auth": True, "sftp_password_off_by_admin": False,
    "sso_only": None, "storage_quota_bytes": None,
    "updated_at": False, "username": "alice", "vault_limit": None, "zero_knowledge_entitled": None,
}
WEB_ON, WEB_OFF, SFTP_ON = (["web", True, HOME, True, True, True], ["web", False, HOME, True, True, True],
                            ["sftp", True, HOME, True, True, True])
BEFORE = {
    "web-twice": (True, [PASSWORD, PASSWORD], [
        {"answer": SIGNED_IN, "row": {}, "sessions": [WEB_ON], "audit": [], "lockouts": []},
        {"answer": SIGNED_IN, "row": {}, "sessions": [WEB_OFF, WEB_ON], "audit": [], "lockouts": []}]),
    "web-wrong": (True, ["wrong-password-123"], [
        {"answer": ["InvalidCredentialsError", "Invalid username or password"],
         "row": {"failed_login_attempts": 1, "last_login": False}, "sessions": [], "audit": [],
         "lockouts": [["*", 1, True], [HOME, 1, True]]}]),
    "sftp": (True, [PASSWORD], [
        {"answer": SIGNED_IN, "row": {}, "sessions": [SFTP_ON], "audit": [], "lockouts": []}]),
    "web-inactive": (False, [PASSWORD], [
        {"answer": ["InvalidCredentialsError", "Account is not active"],
         "row": {"is_active": False, "last_login": False, "updated_at": True}, "sessions": [], "audit": [],
         "lockouts": []}]),
}


def _snapshot(Session):
    s = Session()
    try:
        user = s.get(User, ACCOUNT)
        row = {}
        for column in User.__table__.columns:
            value = getattr(user, column.key)
            if column.key == "last_login":
                value = value is not None
            elif column.key == "updated_at":
                value = value == CREATED
            elif isinstance(value, (uuid.UUID, datetime)):
                value = str(value)
            elif hasattr(value, "value"):
                value = value.value
            row[column.key] = value
        sessions = [[r.channel, bool(r.is_active), r.ip_address, r.temp_credential_id is None,
                     r.surface == surfaces.current_surface(), r.expires_at is not None]
                    for r in s.query(ActiveSession).order_by(ActiveSession.started_at)]
        audit = [[r.action, r.status] for r in s.query(AuditLog).order_by(AuditLog.timestamp)]
        lockouts = [[r.source, r.failed_attempts, r.locked_at is None] for r in s.query(SignInLockout)]
        return row, {"sessions": sessions, "audit": audit, "lockouts": lockouts}
    finally:
        s.close()


@pytest.mark.parametrize("scenario", sorted(BEFORE))
@pytest.mark.parametrize("name", sorted(SHAPES))
def test_what_a_sign_in_answers_and_writes_is_as_before_but_a_cheaper_hash(Session, name, scenario):
    active, passwords, steps = BEFORE[scenario]
    channel = A.SFTP_CHANNEL if scenario == "sftp" else A.WEB_CHANNEL
    _account(Session, stored(name), active=active)
    hashes = []
    for password, step in zip(passwords, steps):
        answer = _sign_in(Session, password, channel)
        row, rest = _snapshot(Session)
        hashes.append(row.pop("password_hash"))
        assert set(row) == set(ROW)
        assert {"answer": answer, "row": {k: v for k, v in row.items() if ROW[k] != v}, **rest} == step
    rewritten = SHAPES[name][1] and scenario == "web-twice"
    if rewritten:
        assert hashes[0] != stored(name) and hashes == [hashes[0]] * len(hashes)
        assert PasswordHasher().verify(hashes[0], PASSWORD)
    else:
        assert hashes == [stored(name)] * len(hashes)


# --------------------------------------------------------------------------- the person's own address change

@pytest.fixture
def account_api(monkeypatch):
    from _async_run import run_coroutine
    from app.api import api_server as api
    from app.core.models import AccountInvitation, PasswordResetToken, PersonDetails, SystemSetting
    monkeypatch.setattr(api, "_enforce_step_up", lambda *a, **k: None)
    monkeypatch.setattr(api, "_email_change_requires_verification", lambda db: False)
    monkeypatch.setattr(api, "_count_address_try", lambda who: None)
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.9")
    monkeypatch.setattr(api.UserResponse, "model_validate",
                        classmethod(lambda cls, user: SimpleNamespace(email=user.email)))
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.9"), cookies={},
                              url=SimpleNamespace(path="/"))
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'account.db'}")
        for model in (User, AuditLog, AccountInvitation, SystemSetting, PasswordResetToken, PersonDetails):
            model.__table__.create(engine)
        db = sessionmaker(bind=engine, autocommit=False, autoflush=False)()

        def change(user, **body):
            return run_coroutine(api.update_own_account(body=api.SelfUpdate(**body), request=request,
                                                        current_user=user, db=db))

        yield SimpleNamespace(api=api, db=db, change=change)
        db.close()
        engine.dispose()


def _person(db, name, password_hash, email=None):
    user = User(username=name, email=email, password_hash=password_hash, role=RoleEnum.USER, is_active=True,
                is_locked=False)
    db.add(user)
    db.commit()
    return user


def _stored_now(db, user_id):
    return db.execute(sa.select(User.password_hash).where(User.id == user_id)).scalar_one()


def test_an_address_change_with_the_current_password_hashes_a_cheaper_one_again_with_the_change(account_api, hashed):
    db = account_api.db
    carol = _person(db, "carol", stored("lower"), "carol@example.test")
    assert account_api.change(carol, current_password=PASSWORD, email="mine@example.com").email == "mine@example.com"
    new = _stored_now(db, carol.id)
    assert new != stored("lower") and PasswordHasher().verify(new, PASSWORD) and hashed == [PASSWORD]
    rows = db.query(AuditLog).filter(AuditLog.action == "self_account_update").all()
    assert [row.details for row in rows] == [{"fields": ["email"]}]
    account_api.change(carol, current_password=PASSWORD, email="again@example.com")
    assert _stored_now(db, carol.id) == new and hashed == [PASSWORD]


def test_the_address_changes_new_hash_is_undone_with_a_change_that_does_not_commit(account_api, hashed):
    db = account_api.db
    hana = _person(db, "hana", stored("lower"), "hana@example.test")
    hana_id = hana.id

    def refuse(session):
        raise RuntimeError("the change could not be committed")

    sa.event.listen(db, "before_commit", refuse)
    try:
        with pytest.raises(RuntimeError, match="the change could not be committed"):
            account_api.change(hana, current_password=PASSWORD, email="mine@example.com")
    finally:
        sa.event.remove(db, "before_commit", refuse)
    db.rollback()
    assert hashed == [PASSWORD]               # a new hash was made, in the change's transaction
    held = db.execute(sa.select(User.password_hash, User.email).where(User.id == hana_id)).one()
    assert tuple(held) == (stored("lower"), "hana@example.test")


def test_an_address_change_leaves_a_hash_of_equal_or_higher_cost(account_api, hashed):
    db = account_api.db
    dave = _person(db, "dave", stored("older-default"), "dave@example.test")
    account_api.change(dave, current_password=PASSWORD, email="mine@example.com")
    assert _stored_now(db, dave.id) == stored("older-default") and hashed == []


def test_a_refused_change_or_one_with_no_password_writes_no_hash(account_api, hashed):
    db = account_api.db
    _person(db, "erin", "x", "taken@example.com")
    frank = _person(db, "frank", stored("lower"), "frank@example.test")
    with pytest.raises(account_api.api.HTTPException):
        account_api.change(frank, current_password=PASSWORD, email="taken@example.com")
    db.rollback()
    assert _stored_now(db, frank.id) == stored("lower")
    account_api.change(frank, sftp_enabled=False)          # no password asked for: none checked
    assert _stored_now(db, frank.id) == stored("lower") and hashed == []


def test_a_password_change_stores_the_new_password_only(account_api, hashed, monkeypatch):
    from app.services import sign_in
    monkeypatch.setattr(account_api.api, "_revoke_sessions", lambda db, **kw: 0)
    monkeypatch.setattr(sign_in, "spend_sign_ins_under_way", lambda db, user_id: 0)
    db = account_api.db
    gina = _person(db, "gina", stored("lower"), "gina@example.test")
    account_api.change(gina, current_password=PASSWORD, new_password="Another-Passw0rd!123")
    new = _stored_now(db, gina.id)
    assert hashed == ["Another-Passw0rd!123"] and PasswordHasher().verify(new, "Another-Passw0rd!123")


# --------------------------------------------------------------------------- an account whose password nobody knows

@pytest.mark.parametrize("settings", [dict(time_cost=4, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16),
                                      dict(time_cost=3, memory_cost=131072, parallelism=2, hash_len=48, salt_len=24)])
def test_what_is_stored_for_a_password_nobody_knows_follows_the_hashers_settings(monkeypatch, settings):
    """A change of the settings that this text did not follow would leave each account made after it without a password
    known by its stored hash's cost, that is by how long a sign-in takes. Mutation: any of the settings written out."""
    monkeypatch.setattr(security, "password_hasher", hasher := PasswordHasher(**settings))
    unknown, known = security.hash_nobody_knows(), hasher.hash(PASSWORD)
    assert extract_parameters(unknown) == extract_parameters(known) and len(unknown) == len(known)
    assert not hasher.check_needs_rehash(unknown)


@pytest.mark.parametrize("sso_only", [False, True])
@pytest.mark.parametrize("channel", ["web", "sftp"])
def test_a_sign_in_does_not_tell_an_account_without_a_password_from_one_with(Session, monkeypatch, channel, sso_only):
    """The same answer and one check of the same cost: a wrong password is refused as one, with one or without."""
    checked, real = [], security.password_matches

    def counting(password, stored):
        checked.append(extract_parameters(stored))
        return real(password, stored)
    monkeypatch.setattr(security, "password_matches", counting)
    _account(Session, security.hash_password(PASSWORD))
    door = A.WEB_CHANNEL if channel == "web" else channel
    with_one = _sign_in(Session, "not it", door)
    s = Session()
    s.query(User).update({"password_hash": security.hash_nobody_knows(), "sso_only": sso_only})
    s.commit()
    s.close()
    assert _sign_in(Session, "not it", door) == with_one == ["InvalidCredentialsError", "Invalid username or password"]
    assert len(checked) == 2 and checked[0] == checked[1]
