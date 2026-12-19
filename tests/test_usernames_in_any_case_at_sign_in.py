"""A username signs in whatever the case of its letters A to Z, offline, on a real database
(app/core/username_identity.py find_user_by_username): the account whose username it is exactly, else the one account
whose username it is with those letters in another case. Any other letter is matched as stored: Python and the
database fold such letters differently (the capital I with a dot above, the Greek final sigma, the German sharp s),
and a name one fold took for an account's and the other for nobody's would tell the two apart. Two accounts an earlier
release let differ only in case each sign in under their own name typed exactly; typed in a third case, the name is no
account's. A temporary administrator is found by its drawn name exactly as drawn, never in another case: its name is
refused before any lookup wherever it may not sign in, and a case of it must not reach the account either, or anyone
could count failures against it from outside.

Every attempt counts under the name as typed, folded as the lookup folds it, whether or not an account was found
(auth_service counted_name): the sign-in throttle's count per name and address, and, for a name that is no account,
the locks that mimic an account's. So the cases of one name are one count, found or not, and a refusal does not tell an
account from a name that is none. The account's own locks count every failure against it, whatever was typed. SFTP
signs in through the same lookup, by password and by key; the failure's audit row names the account the same way.

The first part runs AuthService.authenticate_user on a throwaway SQLite database with the tables it uses (as
tests/test_sign_in_lockout.py and tests/test_login_throttle_counts_failures.py do), whose lower() folds as
PostgreSQL's does in the deployment's UTF-8 locale (_pg_lower); the second the whole application and the SFTP server
on tests/test_run_admin_doors.py's world.
"""
import tempfile
from datetime import datetime
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_login_throttle_counts_failures import _Redis, _breaker_closed  # noqa: E402,F401
from test_sign_in_lockout import _CacheDown, _Clock, _FakeStore  # noqa: E402
from test_run_admin_doors import (  # noqa: E402,F401
    NOTHING, REFUSED, _failures, _over_sftp, _password, _ready, _serve_the_web_address, _sftp_sign_ins, _traces,
    linked, running, sftp, world,
)
from test_run_admin_doors import _sign_in as _web_sign_in  # noqa: E402
from test_host_accounts import _person, _rows  # noqa: E402

from app.core import rate_limiter as R  # noqa: E402
from app.core import run_admins  # noqa: E402
from app.core import security_records  # noqa: E402
from app.core import sign_in_lockout as L  # noqa: E402
from app.core.models import AuditLog, RateLimitRecord, RoleEnum, SignInLockout, SignInPhantom, User  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.core.username_identity import find_user_by_username, same_username  # noqa: E402
from app.services import auth_service as A  # noqa: E402
from app.services.audit_logger import account_named  # noqa: E402

pytestmark = pytest.mark.unit

THRESHOLD, MULTIPLE, MINUTES = 3, 2, 15
HOME, ATTACKER, CAFE = "198.51.100.10", "203.0.113.66", "198.51.100.20"
PASSWORD = "right-password-123"
DRAWN = "run-admin-0123456789abcdef0123"


@pytest.fixture
def limits(monkeypatch):
    values = {"max_login_attempts": THRESHOLD, "lockout_backstop_multiplier": MULTIPLE,
              "rate_limit_login_window_seconds": 300, "lockout_duration": MINUTES}
    monkeypatch.setattr(A.rate_limit_settings, "effective", lambda key: values[key])
    return values


def _pg_lower(value):
    """lower() as PostgreSQL computes it in a UTF-8 locale: letter by letter, so the capital I with a dot above is a
    plain i and a capital sigma is always a small sigma, never the final one Python's lower() writes at a word's
    end."""
    if value is None:
        return None
    return "".join("i" if c == "\u0130" else (c.lower() if len(c.lower()) == 1 else c) for c in str(value))


@pytest.fixture
def Session():
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'names.db'}", connect_args={"timeout": 60})

        @sa.event.listens_for(engine, "connect")
        def _the_databases_fold(connection, _record):
            connection.create_function("lower", 1, _pg_lower, deterministic=True)

        for model in (User, AuditLog, SignInLockout, SignInPhantom, RateLimitRecord):
            model.__table__.create(engine)
        yield sessionmaker(bind=engine, autocommit=False, autoflush=False)
        engine.dispose()


@pytest.fixture(params=["cache", "cache down"])
def names(request, monkeypatch, Session):
    """Where the counts of a name that is no account are kept: the cache, or, while it cannot be reached, the
    database. Returns a function giving the keys they are kept under."""
    store = _FakeStore(_Clock()) if request.param == "cache" else _CacheDown()
    monkeypatch.setattr(L, "_phantom_store", lambda: store)
    if request.param == "cache":
        return lambda: set(store.values)

    def rows():
        s = Session()
        try:
            return {r.key for r in s.query(SignInPhantom).all()}
        finally:
            s.close()
    return rows


@pytest.fixture(params=["cache", "cache down"])
def throttle(request, monkeypatch, limits, names):
    """The sign-in throttle, in the cache (its sorted sets) or, while the cache cannot be reached, in the database's
    fixed windows (kept in memory with the same rules). Returns a function giving the per-name counts that hold
    attempts, keyed as each keeps them."""
    if request.param == "cache":
        redis = _Redis()
        monkeypatch.setattr(R, "rate_limiter", R.RateLimiter(redis))
        return lambda: {k[len("rate_limit:"):]: len(v) for k, v in redis.sets.items()
                        if k.startswith("rate_limit:login_user:") and v}
    counts = {}

    def charge(identifier, action, limit, window):
        counts[(identifier, action)] = counts.get((identifier, action), 0) + 1
        if counts[(identifier, action)] > limit:
            return False, 30, None
        return True, 0, (identifier, action, datetime(2026, 9, 1))

    class _Unavailable:
        def check_rate_limit(self, *a, **k):
            raise R.RateLimiterUnavailable("down")

    monkeypatch.setattr(R, "rate_limiter", _Unavailable())
    monkeypatch.setattr(A.AuthService, "_db_throttle_charge", staticmethod(charge))
    monkeypatch.setattr(A.AuthService, "_db_throttle_release", staticmethod(lambda *a: None))
    return lambda: {"login_user:" + ident: n for (ident, action), n in counts.items() if action == "login_user" and n}


def _add(Session, name, *, email=None, admin_run_id=None):
    s = Session()
    u = User(username=name, email=email, password_hash=hash_password(PASSWORD), role=RoleEnum.USER,
             admin_run_id=admin_run_id)
    s.add(u)
    s.commit()
    uid = u.id
    s.close()
    return uid


def _sign_in(Session, typed, password=PASSWORD, address=HOME, *, throttled=True, login_identifier="username"):
    """What a password sign-in by ``typed`` answers: the id of the account it signed in to; 429 (the throttle);
    ("locked", scope); or 401."""
    s = Session()
    svc = A.AuthService(s)
    if not throttled:
        svc._check_rate_limit = lambda *a, **k: None
    svc._terminate_existing_sessions = lambda *a, **k: None
    svc._create_session = lambda *a, **k: "session-token"
    try:
        user, _token = svc.authenticate_user(typed, password, address, login_identifier=login_identifier)
        return user.id
    except A.RateLimitExceededError:
        return 429
    except A.AccountLockedError as e:
        return ("locked", e.scope)
    except A.InvalidCredentialsError:
        return 401
    finally:
        s.close()


def _counted(Session, uid):
    """The failures counted against the account: its total, and its counts by address."""
    s = Session()
    try:
        total = s.get(User, uid).failed_login_attempts or 0
        return total, {r.source: r.failed_attempts for r in s.query(SignInLockout).filter_by(user_id=uid).all()}
    finally:
        s.close()


# --------------------------------------------------------------------------- which account

def test_a_username_signs_in_in_any_case_to_the_one_account_that_has_it(Session, limits, names):
    bob = _add(Session, "Bob")
    for typed in ("Bob", "bob", "BOB", "bOB"):
        assert _sign_in(Session, typed, throttled=False) == bob, typed
        assert _sign_in(Session, typed, throttled=False, login_identifier="either") == bob, typed
    for typed in ("Bobby", "Bo", "Bob ", ""):
        assert _sign_in(Session, typed, throttled=False) == 401, typed


def test_the_exact_name_wins_and_a_third_case_of_a_pair_is_no_account(Session, limits, names):
    """A pair an earlier release made: each signs in under its own name typed exactly, and the right password typed
    under a third case signs in to neither, answered and counted as a name that is no account."""
    upper, lower = _add(Session, "Ann"), _add(Session, "ann")
    assert _sign_in(Session, "Ann", throttled=False) == upper
    assert _sign_in(Session, "ann", throttled=False) == lower
    assert _sign_in(Session, "ANN", throttled=False) == 401
    assert _counted(Session, upper) == _counted(Session, lower) == (0, {})


def test_a_forgotten_password_finds_the_account_a_sign_in_would(Session):
    """A forgot-password request names the account a sign-in by the same name would reach, and no other: a username
    with its letters A to Z in any case, a pair an earlier release made by each name typed exactly and by neither in a
    third case (the link never goes to whichever the database returns first), any other letter as stored, an address
    with only A to Z in another case; never an inactive account. Mutations: the database's fold for the username
    (lower() on both sides), the database's fold for the address, .first() of a pair, the active rule dropped:
    caught."""
    from app.api import api_server as api
    bob = _add(Session, "Bob", email="bob@example.test")
    upper, lower = _add(Session, "Ann"), _add(Session, "ann")
    kim = _add(Session, "kim", email="kim@example.test")
    gone = _add(Session, "Gus", email="gus@example.test")
    s = Session()
    s.get(User, gone).is_active = False
    s.commit()

    def found(typed):
        user = api._resolve_reset_user(s, typed)
        return None if user is None else user.id
    try:
        for typed in ("Bob", "bob", " BOB ", "bob@example.test", "BOB@Example.Test"):
            assert found(typed) == bob, typed
        assert (found("Ann"), found("ann"), found("ANN")) == (upper, lower, None)
        for typed in ("K\u0130M", "K\u0130M@EXAMPLE.TEST", "Bobby", "", "   "):
            assert found(typed) is None, typed
        assert found("kim") == found("KIM@example.test") == kim
        assert found("Gus") is None and found("gus@example.test") is None
    finally:
        s.close()


def test_a_temporary_administrator_is_found_by_its_drawn_name_exactly(Session, limits, names):
    """Its name in another case is no account's: a wrong password under it counts nothing against the account (from
    the web address or SFTP a drawn name typed exactly is refused before any lookup; tests/test_run_admin_doors.py)."""
    run_admin = _add(Session, DRAWN, admin_run_id="a" * 32)
    s = Session()
    try:
        assert find_user_by_username(s, DRAWN).id == run_admin
        assert find_user_by_username(s, DRAWN.upper()) is None
        assert account_named(s, DRAWN.upper()) is None and account_named(s, DRAWN.upper(), "either") is None
    finally:
        s.close()
    for _ in range(THRESHOLD + 1):
        assert _sign_in(Session, DRAWN.upper(), "a-guess", ATTACKER, throttled=False) in (401, ("locked", "address"))
    assert _counted(Session, run_admin) == (0, {})


def test_the_failures_audit_row_names_the_account_as_the_sign_in_found_it(Session):
    """account_named, which names the account in a failed sign-in's row: the same account the sign-in tried, by
    username in any case, and by address under either; none for the third case of a pair. The failure's security
    record (app/core/security_records.py) links the account the name names whatever the method: the same one, and
    also the account whose username was typed where sign-ins are by address, which that sign-in did not try."""
    bob = _add(Session, "Bob", email="bob@example.test")
    _add(Session, "Ann")
    _add(Session, "ann")
    s = Session()
    try:
        for typed, method in (("bob", "username"), ("BOB", "either"), ("Bob@Example.test", "either"),
                              ("bob@example.test", "email")):
            assert getattr(account_named(s, typed, method), "id", None) == bob, (typed, method)
        assert account_named(s, "bob@example.test", "username") is None
        assert account_named(s, "ANN") is None and account_named(s, "Ann").username == "Ann"
        # And the failure's security record, which keeps the name as typed, links the same account.
        assert security_records._account_named(s, "BOB") == bob
        assert security_records._account_named(s, "ANN") is None
        assert security_records._account_named(s, "Bob@Example.test") == bob
        assert account_named(s, "BOB", "email") is None and security_records._account_named(s, "BOB") == bob
    finally:
        s.close()


def test_the_lookup_is_one_statement_through_the_index_of_the_name_in_any_case(Session):
    """find_user_by_username reads the index on lower(username) the model declares (the start makes it on an
    upgraded install: tests/test_columns_reach_an_upgraded_install.py)."""
    _add(Session, "Bob")
    s = Session()
    try:
        query = s.query(User).filter(same_username(User.username, "BOB"))
        compiled = query.statement.compile(dialect=s.bind.dialect, compile_kwargs={"literal_binds": True})
        plan = " ".join(str(row[-1]) for row in s.execute(sa.text(f"EXPLAIN QUERY PLAN {compiled}")))
        assert "ix_users_username_lower" in plan, plan
    finally:
        s.close()


# --------------------------------------------------------------------------- what it counts against

def test_wrong_passwords_in_any_case_lock_the_account_found(Session, limits, names):
    """The automatic locks: failures under each case of the name count on the one account, which is paused from that
    address at the limit, the right password in yet another case refused there; from elsewhere it signs in."""
    bob = _add(Session, "bob")
    assert [_sign_in(Session, typed, "a-guess", ATTACKER, throttled=False) for typed in ("bob", "BOB", "Bob")] == [
        401] * THRESHOLD
    assert _counted(Session, bob) == (THRESHOLD, {ATTACKER: THRESHOLD, L.ACCOUNT_WIDE: THRESHOLD})
    assert _sign_in(Session, "bOb", PASSWORD, ATTACKER, throttled=False) == ("locked", "address")
    assert _sign_in(Session, "BOB", PASSWORD, HOME, throttled=False) == bob


def test_a_name_that_is_no_account_is_paused_in_any_case_where_an_account_would_be(Session, limits, names):
    """A refusal must not tell an account from a name that is none: the cases of each are one name, paused at the
    same attempt, and the name's counts are kept under one key."""
    _add(Session, "real-person")
    seen = {}
    for name in ("real-person", "nobody-here"):
        typed = (name, name.upper(), name.title(), name.swapcase().title().swapcase())
        seen[name] = [_sign_in(Session, t, "a-guess", ATTACKER, throttled=False) for t in typed]
    assert seen["real-person"] == seen["nobody-here"] == [401] * THRESHOLD + [("locked", "address")], seen
    assert names() == set(L._phantom_keys("nobody-here", ATTACKER)), names()


def test_the_throttle_counts_every_case_of_a_name_as_one_name_found_or_not(Session, throttle):
    """The sign-in throttle's per-name count is the name as typed, folded as the lookup folds it: one count for every
    case of a username, whether or not it is an account's; one for every case of an address where the method takes
    one. Never the account's own name: an account's address and its username are two counts, as an address and a
    name of nobody's would be (the account's locks count both against it). At the limit the next attempt under the
    same name is refused by the throttle, the right password in another case too."""
    _add(Session, "Bob")
    _add(Session, "Carol", email="carol@example.test")
    assert [_sign_in(Session, t, "a-guess", HOME) for t in ("bob", "BOB", "Bob")] == [401] * THRESHOLD
    assert _sign_in(Session, "bOB", PASSWORD, HOME) == 429
    assert [_sign_in(Session, t, "a-guess", CAFE) for t in ("zed", "ZED", "Zed")] == [401] * THRESHOLD
    assert _sign_in(Session, "zEd", "a-guess", CAFE) == 429
    by_address = [_sign_in(Session, t, "a-guess", ATTACKER, login_identifier=method)
                  for t, method in (("Carol@Example.test", "either"), ("CAROL@EXAMPLE.TEST", "email"),
                                    (" carol@example.test", "either"))]
    assert by_address == [401] * THRESHOLD
    assert _sign_in(Session, "carol@example.test", PASSWORD, ATTACKER, login_identifier="email") == 429
    # Her username is another count: past the throttle, refused by the lock her three failures armed from there.
    assert _sign_in(Session, "CAROL", PASSWORD, ATTACKER, login_identifier="either") == ("locked", "address")
    keys = {A.login_user_key(n, a) for n, a in (("bob", HOME), ("zed", CAFE), ("carol@example.test", ATTACKER),
                                                 ("carol", ATTACKER))}
    assert set(throttle()) == keys, (throttle(), keys)
    assert throttle()[A.login_user_key("carol", ATTACKER)] == 1


# The letters outside A to Z: (the name an account holds, the same name with such a letter in another case, the sign-in
# method, whether the database's fold takes the two for one name, whether Python's lower() does).
OUTSIDE_A_TO_Z = {
    "a capital I with a dot above": ("kim", "K\u0130M", "username", True, False),
    "a Greek final sigma": ("\u03bd\u03af\u03ba\u03bf\u03c2", "\u039d\u038a\u039a\u039f\u03a3", "username",
                            False, True),
    "a German sharp s": ("stra\u00dfe", "STRA\u1e9eE", "username", True, True),
    "a capital I with a dot above in an address": ("kim@example.test", "K\u0130M@EXAMPLE.TEST", "email", True, False),
}


@pytest.mark.parametrize("held", [True, False], ids=["an account's", "nobody's"])
@pytest.mark.parametrize("letters", list(OUTSIDE_A_TO_Z))
def test_a_letter_outside_a_to_z_is_matched_as_stored_and_counted_apart_found_or_not(Session, throttle, letters,
                                                                                     held):
    """A name whose letter outside A to Z is typed in another case is another name: it reaches no account, its
    failures count against nobody, and it is counted under itself. So failures under it, then a wrong password under
    the name as an account holds it, are answered and counted the same whether or not an account holds that name:
    neither the throttle nor a lock tells. (Where the database's fold or Python's took the two for one name, they did
    not: the account's count, or the name's, was reached under the other form.)"""
    stored, other, method, the_database_folds, python_folds = OUTSIDE_A_TO_Z[letters]
    s = Session()
    try:   # the two folds as this database computes them: what the lookup must not lean on
        assert (s.execute(sa.text("SELECT lower(:a) = lower(:b)"), {"a": stored, "b": other}).scalar() == 1) is \
            the_database_folds
        assert (other.lower() == stored) is python_folds
    finally:
        s.close()
    uid = None
    if held:
        uid = _add(Session, stored, email=None) if method == "username" else _add(Session, "kim", email=stored)
        s = Session()
        try:
            assert (A.find_user_by_username(s, other) if method == "username"
                    else A.find_user_by_email_as_typed(s, other)) is None
            assert account_named(s, other, method) is None and security_records._account_named(s, other) is None
        finally:
            s.close()
    answers = [_sign_in(Session, other, "a-guess", ATTACKER, login_identifier=method) for _ in range(THRESHOLD)]
    answers.append(_sign_in(Session, stored, "a-guess", ATTACKER, login_identifier=method))
    assert answers == [401] * THRESHOLD + [401], answers
    keys = {A.login_user_key(A.counted_name(n, method), ATTACKER): c for n, c in ((other, THRESHOLD), (stored, 1))}
    assert throttle() == keys, throttle()
    if held:
        assert _counted(Session, uid) == (1, {ATTACKER: 1, L.ACCOUNT_WIDE: 1})


# --------------------------------------------------------------------------- the doors

def test_the_web_and_sftp_sign_in_by_a_username_in_any_case(sftp, monkeypatch):
    """The whole application at the web address, and the SFTP server by password and by key: "BOB" signs in to bob.
    A wrong password under another case is recorded under bob's name and counted on bob's account; a key offered
    under a case of the name is counted under the name in lower case."""
    import paramiko
    w = sftp
    _serve_the_web_address()
    bob = _person(w, "bob")
    _password(w, bob)
    _over_sftp(w, bob)
    status, body = _web_sign_in(w, "BOB")
    assert status == 200 and body["access_token"], body
    assert _web_sign_in(w, "Bob", "not-its-password") == (401, REFUSED)
    assert _failures(w)[-1] == ("bob", "Invalid username or password")
    assert _traces(w, bob)["failed"] == 1
    yes = paramiko.AUTH_SUCCESSFUL
    assert _sftp_sign_ins("BoB") == (yes, yes)
    assert w.key_offers == ["bob"]


def test_the_security_monitor_counts_a_failed_sign_in_under_the_account_found(sftp, monkeypatch):
    """The security monitor's count of failed sign-ins, which raises the administrators' alerts, is kept per account
    found: under "either", a username in another case and the account's address in another case both count as the
    account; a name that is no account counts under the name as the sign-in counts it. Never an answer to the caller.
    Mutation: the name as typed passed on: caught."""
    from app.api import api_server as api
    from test_run_admin_doors import _sign_in_by
    w = sftp
    _serve_the_web_address()
    bob = _person(w, "bob", email="bob@example.test")
    _password(w, bob)
    counted = []
    monkeypatch.setattr(api, "_record_failed_login_bg",
                        lambda name, ip, reason, record_id=None: counted.append(name))
    _sign_in_by(w, "either")
    for typed in ("BOB", "Bob@Example.TEST", "ZED"):
        assert _web_sign_in(w, typed, "not-its-password") == (401, REFUSED)
    assert counted == ["bob", "bob", "zed"]


def test_a_temporary_administrators_name_in_another_case_reaches_nothing_at_any_door(sftp, capsys):
    """Its drawn name in capitals is refused at the web address and over SFTP before the lookup, as the drawn name
    itself is; so a wrong password under it counts nothing against the account and arms no lock, and the row records
    the door's refusal under a typed name."""
    import paramiko
    w = sftp
    name = _ready(w, capsys)
    (account,) = _rows(w, "users", username=name)
    _over_sftp(w, account["id"])
    _serve_the_web_address()
    for _ in range(2):
        assert _web_sign_in(w, name.upper(), "not-its-password") == (401, REFUSED)
    assert _failures(w)[-1][0] != name and _failures(w)[-1][1] == run_admins.NAME_REFUSED_HERE
    no = paramiko.AUTH_FAILED
    assert _sftp_sign_ins(name.upper(), "not-its-password") == (no, no)
    assert _traces(w, account["id"]) == NOTHING
