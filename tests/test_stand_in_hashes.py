"""A sign-in for a name that is no account costs what an account's costs, for any mix of hash parameters.

app/core/stand_in_hashes.py counts, at the start, how many stored hashes hold each Argon2 parameter set, makes a
stand-in hash for each set, and gives every name that is no account one of them: the same one every time, each
set as often as the stored hashes hold it. These tests hold that:

  * a name is given the same stand-in every time, and every way of typing one account's name the same one;
  * over many names the sets are given as often as the stored hashes hold them;
  * only sets the stored hashes hold are given (with the hasher's own), within bounds, and at most MAX_SETS;
  * an empty table, or a count that fails, leaves the hasher's own stand-in only, as before;
  * a mixed population on SQLite gives two stand-ins, each made with its own set's parameters;
  * the sign-in paths check exactly these stand-ins, temporary credentials from their own hashes, and answer,
    refuse and count as they did before;
  * the start makes them before the first sign-in;
  * and, measured (slow): a name that is no account takes as long as an account with the same set, and one such
    name's attempts vary no more than one account's.
"""
import ast
import base64
import os
import statistics
import tempfile
import time
import uuid
from collections import Counter
from pathlib import Path

import pytest
import sqlalchemy as sa
from argon2 import Type, extract_parameters, low_level
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import name_keys  # noqa: E402
from app.core import sign_in_lockout as L  # noqa: E402
from app.core import stand_in_hashes as S  # noqa: E402
from app.core.models import (AuditLog, RateLimitRecord, RoleEnum, SignInLockout, SignInPhantom,  # noqa: E402
                             TemporaryCredential, User)
from app.core.security import hash_password, verify_password  # noqa: E402
from app.services import auth_service as A  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
CURRENT = S.CURRENT
# An earlier setting, cheaper by about four times on one core: a set a deployment holds after a change of hasher.
OLD = S.ParameterSet("argon2id", 0x13, 16384, 1, 1)
PASSWORD = "right-password-123"


@pytest.fixture(autouse=True)
def _fresh():
    """Every test starts and ends with the hasher's own stand-in only, as a process before its start's count."""
    S.reset()
    yield
    S.reset()


@pytest.fixture
def Session():
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'stand-ins.db'}", connect_args={"timeout": 60})
        for model in (User, AuditLog, SignInLockout, SignInPhantom, RateLimitRecord, TemporaryCredential):
            model.__table__.create(engine)
        yield sessionmaker(bind=engine, autocommit=False, autoflush=False)
        engine.dispose()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _phc(params: S.ParameterSet) -> str:
    """A stored hash's text with ``params`` at its head: the count reads only the head."""
    version = "" if params.version == 0x10 else f"v={params.version}$"
    return (f"${params.variant}${version}m={params.memory_cost},t={params.time_cost},p={params.parallelism}$"
            f"{_b64(os.urandom(16))}${_b64(os.urandom(32))}")


def _real(params: S.ParameterSet, password: str = PASSWORD) -> str:
    """A real hash of ``password`` with ``params``, as an account made under that setting holds."""
    if params == CURRENT:
        return hash_password(password)
    return low_level.hash_secret(password.encode(), os.urandom(16), params.time_cost, params.memory_cost,
                                 params.parallelism, 32, Type.ID, params.version).decode("ascii")


def _accounts(Session, population, make=_phc):
    """Accounts holding each parameter set as often as ``population`` says; returns one stored hash per set."""
    s = Session()
    one = {}
    for params, n in population.items():
        for _ in range(n):
            stored = make(params)
            one.setdefault(params, stored)
            s.add(User(username=f"u_{uuid.uuid4().hex[:10]}", password_hash=stored, role=RoleEnum.USER))
    s.commit()
    s.close()
    return one


def _set_of(name, population=S.ACCOUNTS):
    return S.parameter_set(S.for_name(name, population))


def _temporary_credentials(Session, hashes):
    """Temporary credentials of the first account, one holding each of ``hashes``."""
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    s = Session()
    try:
        owner = s.query(User).first()
        for stored in hashes:
            s.add(TemporaryCredential(user_id=owner.id, temp_username=f"temp_{uuid.uuid4().hex[:12]}",
                                      credential_hash=stored, expires_at=now + timedelta(hours=2),
                                      deactivate_at=now + timedelta(hours=1)))
        s.commit()
    finally:
        s.close()


NAMES = [f"nobody-{i}@example.com" for i in range(4000)]


# --------------------------------------------------------------------------- reading a stored hash's head

def test_the_head_of_a_stored_hash_is_read_as_its_parameter_set():
    assert S.parameter_set("$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA") == (
        "argon2id", 0x13, 65536, 3, 4)
    assert S.parameter_set("$argon2i$m=4096,t=3,p=1$c2FsdA$aGFzaA") == ("argon2i", 0x10, 4096, 3, 1)
    assert S.parameter_set("$argon2d$v=16$m=8,t=1,p=1$") == ("argon2d", 0x10, 8, 1, 1)
    for other in ("", None, 7, "plain", "$2b$12$abcdefghijklmnopqrstuv", "$argon2id$v=19$m=1,t=1$x",
                  " $argon2id$v=19$m=65536,t=3,p=4$x", "$argon2x$v=19$m=65536,t=3,p=4$x"):
        assert S.parameter_set(other) is None, other
    assert CURRENT == S.parameter_set(hash_password("x")) == ("argon2id", 0x13, 65536, 3, 4)


# --------------------------------------------------------------------------- the choice

def test_a_name_is_given_the_same_stand_in_every_time(Session):
    _accounts(Session, {CURRENT: 3, OLD: 3})
    assert S.prepare(Session)
    first = {name: S.for_name(name) for name in NAMES[:200]}
    assert len(set(first.values())) == 2
    for _ in range(3):
        assert {name: S.for_name(name) for name in NAMES[:200]} == first
    # Counted again (as at the next start), each stand-in is made afresh, and each name is given the same set.
    sets = {name: S.parameter_set(stand_in) for name, stand_in in first.items()}
    assert S.prepare(Session)
    assert {name: _set_of(name) for name in NAMES[:200]} == sets


@pytest.mark.parametrize("sets", [{CURRENT: 1, OLD: 1}, {CURRENT: 3, OLD: 1}])
def test_a_name_is_given_its_stand_in_by_exactly_the_fold_the_sign_in_counts_it_by(Session, sets):
    """The stand-in is chosen from the name as the sign-in counts it (counted_name), and nothing more is folded: the
    ways of typing a name the sign-in takes for one share a stand-in, and names it tells apart (a space before it, a
    dotted capital I, an accent) are drawn on their own. Otherwise, with more than one parameter set, the sibling of
    an account's name would check the stand-in that name gets were it no account, and timing the two would tell
    whether the account exists. Mutation: the choice keyed on a wider fold (trimmed, case-folded, accents dropped):
    caught."""
    _accounts(Session, sets)
    S.prepare(Session)
    names = [f"kim{n}" for n in range(400)]
    for name in names[:50]:
        assert len({S.for_name(A.counted_name(way)) for way in (name, name.upper(), name.title())}) == 1, name
        address = f"{name}@example.test"
        ways = (address, address.upper(), f"  {address} ")
        assert len({S.for_name(A.counted_name(way, "email")) for way in ways}) == 1, address
    share = 1 - sum((weight / sum(sets.values())) ** 2 for weight in sets.values())   # two draws differ this often
    for sibling in (lambda n: " " + n, lambda n: n.replace("i", "\u0130"), lambda n: n.replace("i", "\u00ed")):
        assert A.counted_name(sibling("kim0")) != A.counted_name("kim0")
        apart = sum(_set_of(A.counted_name(sibling(n))) != _set_of(A.counted_name(n)) for n in names) / len(names)
        assert abs(apart - share) <= 0.15, (apart, share)
    assert S.for_name(None) == S.for_name("") and S.for_name(12) == S.for_name("12")


@pytest.mark.parametrize("old_share", [10, 25])
def test_the_sets_are_given_as_often_as_the_stored_hashes_hold_them(Session, old_share):
    _accounts(Session, {CURRENT: 100 - old_share, OLD: old_share})
    S.prepare(Session)
    given = Counter(_set_of(name) for name in NAMES)
    assert set(given) == {CURRENT, OLD}
    share = given[OLD] / len(NAMES)
    # Each name's draw is fixed, so this is the same on every run with one key; four standard deviations either
    # way for any key.
    assert abs(share - old_share / 100) <= 0.02, (share, old_share)


def test_only_sets_the_stored_hashes_hold_are_given(Session):
    # No account holds the hasher's own set yet (as right after a change of setting): it is there all the same,
    # with the weight of one account, for the next account made.
    _accounts(Session, {OLD: 9})
    S.prepare(Session)
    made = S.installed()
    assert made.sets == (OLD, CURRENT) and made.weights() == {OLD: 9, CURRENT: 1}
    given = Counter(_set_of(name) for name in NAMES)
    assert set(given) == {OLD, CURRENT}
    assert abs(given[CURRENT] / len(NAMES) - 0.1) <= 0.02


def test_sets_out_of_bounds_and_heads_that_are_no_argon2_hash_are_not_stood_in_for(Session):
    huge = S.ParameterSet("argon2id", 0x13, 4 * 1024 * 1024, 3, 4)
    many_passes = S.ParameterSet("argon2id", 0x13, 65536, 11, 4)
    many_lanes = S.ParameterSet("argon2id", 0x13, 65536, 3, 9)
    old_version = S.ParameterSet("argon2i", 0x10, 4096, 3, 1)
    _accounts(Session, {huge: 50, many_passes: 50, many_lanes: 50, CURRENT: 2, old_version: 1})
    s = Session()
    s.add(User(username="not-argon2", password_hash="$2b$12$" + "a" * 53, role=RoleEnum.USER))
    s.commit()
    s.close()
    S.prepare(Session)
    made = S.installed()
    # In a fixed order: variant, version, memory, passes, lanes.
    assert made.sets == (old_version, CURRENT) and made.weights() == {CURRENT: 2, old_version: 1}
    got = extract_parameters(made.hashes[0])
    assert (got.version, got.type, got.memory_cost, got.time_cost, got.parallelism) == (0x10, Type.I, 4096, 3, 1)


def test_at_most_max_sets_are_stood_in_for_the_most_held_first(Session):
    population = {S.ParameterSet("argon2id", 0x13, 1024 * (i + 1), 1, 1): i + 1 for i in range(S.MAX_SETS + 2)}
    _accounts(Session, population)
    S.prepare(Session)
    made = S.installed()
    kept = sorted(population, key=population.get, reverse=True)[:S.MAX_SETS - 1]
    assert made.sets == tuple(sorted(kept + [CURRENT]))
    assert made.weights() == {**{params: population[params] for params in kept}, CURRENT: 1}


def test_an_empty_table_gives_the_hashers_own_stand_in_only(Session):
    before = S.for_name("anyone")
    assert S.prepare(Session)
    for population in S.POPULATIONS:
        assert S.installed(population).sets == (CURRENT,)
        assert {S.for_name(name, population) for name in NAMES[:100]} == {before}
    # The hasher's own stand-in is the one made at import, from the same password as before.
    assert before is S._CURRENT_HASH and verify_password("dummy-account-do-not-use-x9Q2", before)


def test_one_set_only_gives_the_hashers_own_stand_in_unkeyed(Session, monkeypatch):
    _accounts(Session, {CURRENT: 5})
    assert S.prepare(Session)

    def unused(*_a):
        raise AssertionError("one stand-in needs no keyed choice")

    monkeypatch.setattr(S, "position", unused)
    assert {S.for_name(name) for name in NAMES[:100]} == {S._CURRENT_HASH}


def test_a_count_that_fails_gives_the_hashers_own_stand_in_only(Session):
    _accounts(Session, {CURRENT: 1, OLD: 1})
    assert S.prepare(Session)
    assert S.installed().sets == (OLD, CURRENT)

    def broken():
        raise RuntimeError("the database cannot be reached")

    assert S.prepare(broken) is False
    for population in S.POPULATIONS:
        assert S.installed(population).sets == (CURRENT,)
    # A table that is not there is a count that fails too, for that population only.
    with tempfile.TemporaryDirectory() as tmp:
        engine = sa.create_engine(f"sqlite:///{Path(tmp) / 'accounts-only.db'}")
        User.__table__.create(engine)
        only_accounts = sessionmaker(bind=engine)
        _accounts(only_accounts, {CURRENT: 1, OLD: 1})
        assert S.prepare(only_accounts) is False
        assert S.installed(S.ACCOUNTS).sets == (OLD, CURRENT)
        assert S.installed(S.TEMPORARY_CREDENTIALS).sets == (CURRENT,)
        engine.dispose()


def test_a_stand_in_that_cannot_be_made_leaves_the_hashers_own_only(Session, monkeypatch):
    _accounts(Session, {CURRENT: 1, OLD: 1})

    def cannot(params):
        raise MemoryError("no room for it")

    monkeypatch.setattr(S, "_make", cannot)
    assert S.prepare(Session) is False
    assert S.installed(S.ACCOUNTS).sets == (CURRENT,) and S.for_name("anyone") is S._CURRENT_HASH


def test_a_mixed_population_on_sqlite_gives_two_stand_ins_each_made_with_its_set(Session):
    _accounts(Session, {CURRENT: 4, OLD: 2})
    assert S.prepare(Session)
    made = S.installed()
    assert made.sets == (OLD, CURRENT) and made.weights() == {CURRENT: 4, OLD: 2}
    assert len(set(made.hashes)) == 2
    for params, stand_in in zip(made.sets, made.hashes):
        assert S.parameter_set(stand_in) == params
        got = extract_parameters(stand_in)
        assert (got.memory_cost, got.time_cost, got.parallelism, got.version) == (
            params.memory_cost, params.time_cost, params.parallelism, params.version)
        assert verify_password("dummy-account-do-not-use-x9Q2", stand_in)
        assert not verify_password(PASSWORD, stand_in)
    assert {_set_of(name) for name in NAMES[:200]} == {CURRENT, OLD}


def test_temporary_credentials_are_counted_from_their_own_hashes(Session):
    _accounts(Session, {CURRENT: 3})
    _temporary_credentials(Session, [_phc(OLD)] * 3)
    assert S.prepare(Session)
    assert S.installed(S.ACCOUNTS).sets == (CURRENT,)
    temporary = S.installed(S.TEMPORARY_CREDENTIALS)
    assert temporary.sets == (OLD, CURRENT) and temporary.weights() == {CURRENT: 1, OLD: 3}
    assert {_set_of(name, S.TEMPORARY_CREDENTIALS) for name in NAMES[:200]} == {CURRENT, OLD}


def test_the_choice_is_keyed_by_the_deployment_key(Session, monkeypatch):
    from app.core import config
    _accounts(Session, {CURRENT: 1, OLD: 1})
    S.prepare(Session)
    monkeypatch.setattr(config.settings, "encryption_key", base64.urlsafe_b64encode(b"1" * 32).decode())
    one = [_set_of(name) for name in NAMES[:400]]
    assert [_set_of(name) for name in NAMES[:400]] == one
    monkeypatch.setattr(config.settings, "encryption_key", base64.urlsafe_b64encode(b"2" * 32).decode())
    other = [_set_of(name) for name in NAMES[:400]]
    assert other != one and 100 < sum(a != b for a, b in zip(one, other)) < 300
    # The key is HKDF-SHA256 of the deployment key under a label of this use's own.
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    want = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"dockvault sign-in stand-in hash choice v1").derive(config.settings.encryption_key.encode())
    assert S._key() == want


# --------------------------------------------------------------------------- the sign-in paths

class _CacheDown:
    """The cache while it cannot be reached: names that are no account are counted in the database."""

    def get(self, key):
        return L._UNAVAILABLE

    def set(self, *a, **k):
        pass

    def hold(self, key):
        return None

    def release(self, key, token):
        pass


@pytest.fixture
def door(monkeypatch):
    """The sign-in paths with the cache down, no throttle, a fixed name key, and every hash they check
    recorded, as (what checked it, the hash)."""
    values = {"max_login_attempts": 3, "lockout_backstop_multiplier": 2,
              "rate_limit_login_window_seconds": 300, "lockout_duration": 15}
    monkeypatch.setattr(A.rate_limit_settings, "effective", lambda key: values[key])
    monkeypatch.setattr(L, "_phantom_store", lambda: _CacheDown())
    monkeypatch.setattr(name_keys, "_key", lambda _label=None: b"a fixed test secret|sign-in-name-key")
    from app.core import deployment_profile
    monkeypatch.setattr(deployment_profile, "sftp_closed", lambda settings=None: False)
    checked = []
    real_verify, real_temporary = A.verify_password, A.verify_temporary_credential

    def verify(password, stored):
        checked.append(("password", stored))
        return real_verify(password, stored)

    def verify_temporary(credential, stored):
        checked.append(("temporary", stored))
        return real_temporary(credential, stored)

    monkeypatch.setattr(A, "verify_password", verify)
    monkeypatch.setattr(A, "verify_temporary_credential", verify_temporary)
    return checked


def _service(s):
    svc = A.AuthService(s)
    svc._check_rate_limit = lambda *a, **k: None
    svc._check_username_rate_limit = lambda *a, **k: None
    return svc


def _sign_in(Session, name, mode="username"):
    s = Session()
    try:
        _service(s).authenticate_user(name, "a-guess", "203.0.113.7", login_identifier=mode)
        return ["signed in"]
    except Exception as e:  # noqa: BLE001
        return [type(e).__name__, str(e), getattr(e, "scope", None)]
    finally:
        s.close()


def _temporary(Session, name, allow_device_credential=True):
    s = Session()
    try:
        _service(s).authenticate_temporary_credential(name, "a-guess", "203.0.113.7",
                                                      allow_device_credential=allow_device_credential)
        return ["signed in"]
    except Exception as e:  # noqa: BLE001
        return [type(e).__name__, str(e)]
    finally:
        s.close()


def test_a_sign_in_for_a_name_that_is_no_account_checks_that_names_stand_in(Session, door):
    _accounts(Session, {CURRENT: 1, OLD: 1})
    S.prepare(Session)
    for name in NAMES[:12]:
        _sign_in(Session, name)
    assert door == [("password", S.for_name(name)) for name in NAMES[:12]]
    assert {stored for _, stored in door} == set(S.installed().hashes)
    # Typed another way, the same name is given the same stand-in, by username or by address: over many names, so
    # that a sign-in passing the name as typed (not as counted) is caught whatever the deployment's key, and the
    # inputs are checked to tell the two apart at all.
    typed = []
    for name in NAMES[:32]:
        local, domain = name.split("@")
        typed.append(("email", f"{local.upper()}@{domain.title()}", name))
        typed.append(("either", f" {local}@{domain.upper()}", name))
    assert any(S.for_name(way) != S.for_name(name) for _, way, name in typed)
    door.clear()
    for mode, way, _ in typed:
        _sign_in(Session, way, mode)
    assert door == [("password", S.for_name(name)) for _, _, name in typed]


def test_a_temporary_credential_that_is_not_there_checks_a_stand_in_for_temporary_credentials(Session, door):
    _accounts(Session, {CURRENT: 2})
    _temporary_credentials(Session, [_phc(OLD)])
    S.prepare(Session)
    assert S.installed(S.ACCOUNTS).sets == (CURRENT,)
    names = [f"temp_{i:012x}" for i in range(40)]
    for name in names:
        _temporary(Session, name, allow_device_credential=bool(len(door) % 2))
    assert door == [("temporary", S.for_name(name, S.TEMPORARY_CREDENTIALS)) for name in names]
    assert {S.parameter_set(stored) for _, stored in door} == {CURRENT, OLD}


# What the code answered, refused and counted before the stand-ins were chosen per name, read from it unchanged:
# the same four attempts at one name by username, by address and by either, then a temporary credential that is
# not there at each door. The address mode's attempts count with the username mode's, under one name key.
BEFORE = {
    "username": [["InvalidCredentialsError", "Invalid username or password", None]] * 3 + [
        ["AccountLockedError", "Sign-in refused: too many failed sign-ins to this account from this address",
         "address"]],
    "email": [["AccountLockedError", "Sign-in refused: too many failed sign-ins to this account from this address",
               "address"]] * 4,
    "either": [["AccountLockedError", "Sign-in refused: too many failed sign-ins to this account from this address",
                "address"]] * 4,
    "temporary": [["InvalidCredentialsError", "Invalid temporary credentials"]] * 2,
    "phantom_counts": [3, 3],
    "audit_rows": 0,
    "lockout_rows": 0,
    "checks": [("password",)] * 3 + [("temporary",)] * 2,
}


@pytest.mark.parametrize("population", [{}, {CURRENT: 1, OLD: 1}], ids=["one set", "two sets"])
def test_the_answers_refusals_and_counts_are_as_before(Session, door, population):
    import json
    _accounts(Session, population)
    S.prepare(Session)
    got = {mode: [_sign_in(Session, "Nobody@Example.com", mode) for _ in range(4)]
           for mode in ("username", "email", "either")}
    got["temporary"] = [_temporary(Session, "temp_000000000000", sftp) for sftp in (True, False)]
    s = Session()
    got["phantom_counts"] = sorted(json.loads(row.state).get("n") for row in s.query(SignInPhantom).all())
    got["audit_rows"] = s.query(AuditLog).count()
    got["lockout_rows"] = s.query(SignInLockout).count()
    s.close()
    got["checks"] = [(kind,) for kind, _ in door]
    assert got == BEFORE
    assert [stored for _, stored in door] == [S.for_name("Nobody@Example.com")] * 3 + [
        S.for_name("temp_000000000000", S.TEMPORARY_CREDENTIALS)] * 2


def test_no_stored_hash_is_written_or_changed(Session):
    stored = _accounts(Session, {CURRENT: 2, OLD: 2})
    s = Session()
    before = sorted(row.password_hash for row in s.query(User).all())
    s.close()
    S.prepare(Session)
    s = Session()
    assert sorted(row.password_hash for row in s.query(User).all()) == before
    s.close()
    assert set(stored.values()) <= set(before)


# --------------------------------------------------------------------------- the start

def _function(source, name):
    tree = ast.parse(source)
    return next(node for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name)


def _calls(function, text):
    """The lines of ``function`` whose statement's source is ``text``."""
    return [node.lineno for node in ast.walk(function) if isinstance(node, ast.stmt) and ast.unparse(node) == text]


def test_each_process_makes_the_stand_ins_before_it_serves():
    api = (ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8")
    for lifespan in ("lifespan", "_on_demand_administration_lifespan"):
        function = _function(api, lifespan)
        made = _calls(function, "await _prepare_sign_in_stand_ins()")
        # In the start's own steps, not in a branch, and before the yield it serves from (the last one: the web
        # process's lifespan hands the administration on demand to its own, and yields there first).
        assert [ast.unparse(stmt) for stmt in function.body].count("await _prepare_sign_in_stand_ins()") == 1
        served = max(node.lineno for node in ast.walk(function) if isinstance(node, ast.Yield))
        assert len(made) == 1 and made[0] < served, (lifespan, made, served)
    helper = _function(api, "_prepare_sign_in_stand_ins")
    assert "await asyncio.to_thread(stand_in_hashes.prepare)" in ast.unparse(helper)
    sftp = _function((ROOT / "app" / "sftp" / "sftp_server.py").read_text(encoding="utf-8"), "start_sftp_server")
    assert len(_calls(sftp, "stand_in_hashes.prepare_in_background()")) == 1


def test_the_start_says_what_it_made_and_never_stops_for_it(monkeypatch, capsys):
    from app.api import api_server as api
    monkeypatch.setattr(S, "prepare", lambda: True)
    run_coroutine(api._prepare_sign_in_stand_ins())
    assert "Sign-in stand-in hashes: 1 parameter set(s) for accounts, 1 parameter set(s) for temporary " \
           "credentials\n" in capsys.readouterr().out
    monkeypatch.setattr(S, "prepare", lambda: False)
    run_coroutine(api._prepare_sign_in_stand_ins())
    assert "(the stored hashes were not counted)" in capsys.readouterr().out

    def broken():
        raise RuntimeError("no")

    monkeypatch.setattr(S, "prepare", broken)
    run_coroutine(api._prepare_sign_in_stand_ins())
    assert "were not made at the start (RuntimeError)" in capsys.readouterr().out


def test_a_process_that_starts_before_the_database_tries_again(monkeypatch):
    answers = iter([False, False, True])
    calls = []
    monkeypatch.setattr(S, "prepare", lambda: calls.append(1) or next(answers))
    S.prepare_in_background(attempts=5, wait_seconds=0.01).join(10)
    assert len(calls) == 3
    calls.clear()
    monkeypatch.setattr(S, "prepare", lambda: calls.append(1) or False)
    S.prepare_in_background(attempts=2, wait_seconds=0.01).join(10)
    assert len(calls) == 2


# --------------------------------------------------------------------------- measured

def _check_seconds(stored):
    """How long a wrong password takes to check against the hash ``stored()`` gives, as the sign-in path checks
    it (a name that is no account asks for its stand-in at each attempt)."""
    started = time.perf_counter()
    A.verify_password("a-guess", stored())
    return time.perf_counter() - started


def _rounds(checks, rounds):
    """The time of each check in ``checks`` (label -> what gives the hash), ``rounds`` times, interleaved and in
    alternate order from one round to the next, so a slower moment of the machine, or the order of the
    allocations, falls on all of them alike."""
    times = {label: [] for label in checks}
    order = list(checks)
    for round_ in range(rounds):
        for label in (order if round_ % 2 == 0 else order[::-1]):
            times[label].append(_check_seconds(checks[label]))
    return times


def _spread(times):
    """How much one name's attempts vary: from its quickest tenth to its upper quarter, as a share of its quickest
    tenth. Measured from below, since a busy machine only ever makes an attempt slower: a name whose attempts
    check two different costs has some of them far quicker than the rest, however busy the machine is."""
    twentieths = statistics.quantiles(times, n=20)
    return (twentieths[14] - twentieths[1]) / twentieths[1]


def _measured(measure, attempts=3):
    """``measure()`` returns (holds, what it saw). A shared machine has moments many times slower than others; a
    measurement that one of them spoils is taken again, up to ``attempts`` times. A real difference holds every
    time, so it still fails."""
    seen = []
    for _ in range(attempts):
        holds, detail = measure()
        if holds:
            return
        seen.append(detail)
    pytest.fail(f"did not hold in {attempts} measurements: {seen}")


def _a_name_given(params, population=S.ACCOUNTS):
    return next(name for name in NAMES if _set_of(name, population) == params)


def _within(ratio):
    return 0.8 <= ratio <= 1.25


@pytest.mark.slow
def test_a_name_that_is_no_account_takes_as_long_as_an_account_with_one_set(Session):
    stored = _accounts(Session, {CURRENT: 3}, make=_real)
    S.prepare(Session)

    def measure():
        times = _rounds({"account": lambda: stored[CURRENT],
                         "nobody": lambda: S.for_name("nobody@example.com")}, rounds=15)
        ratio = statistics.median(times["nobody"]) / statistics.median(times["account"])
        return _within(ratio), ratio

    _measured(measure)


@pytest.mark.slow
def test_with_two_sets_a_name_that_is_no_account_takes_as_long_as_an_account_with_its_set(Session):
    stored = _accounts(Session, {CURRENT: 2, OLD: 2}, make=_real)
    S.prepare(Session)
    checks = {}
    for params in (CURRENT, OLD):
        name = _a_name_given(params)
        checks[("account", params)] = (lambda params=params: stored[params])
        checks[("nobody", params)] = (lambda name=name: S.for_name(name))

    def measure():
        times = {label: statistics.median(t) for label, t in _rounds(checks, rounds=15).items()}
        ratios = {params: times[("nobody", params)] / times[("account", params)] for params in (CURRENT, OLD)}
        # The two sets really cost apart, so the ratios tell something.
        apart = times[("account", CURRENT)] >= 2 * times[("account", OLD)]
        return all(_within(r) for r in ratios.values()) and apart, (ratios, times)

    _measured(measure)


@pytest.mark.slow
def test_one_name_that_is_no_account_varies_no_more_than_one_account(Session):
    # Two sets held as often as each other, far apart in cost: a name given a fresh draw at each attempt would
    # take one time or the other at random, where an account takes one.
    stored = _accounts(Session, {CURRENT: 3, OLD: 3}, make=_real)
    S.prepare(Session)
    nobody = _a_name_given(CURRENT)

    def measure():
        times = _rounds({"account": lambda: stored[CURRENT], "nobody": lambda: S.for_name(nobody)}, rounds=20)
        account, nobody_spread = _spread(times["account"]), _spread(times["nobody"])
        return nobody_spread <= 1.5 * account + 0.2, (nobody_spread, account)

    _measured(measure)
