"""One wrong password counts once in its window (app/core/vault_attempt_throttle.py).

A program that keeps sending the password a vault used to have guesses nothing. Counted at every request, it locked
its own person out in seconds, the new password included. The same wrong password again is refused as before, without
the cost of a password hash and without another count; a different one is counted as ever.

Here: each place that checks such a password, over a store in memory. Against a running vault, with requests at the
same moment and its own Redis: test_api_a_repeated_wrong_password.py.
"""
import ast
import re
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import rate_limit_settings, security  # noqa: E402
from app.core import vault_attempt_throttle as V  # noqa: E402
from app.core import vault_unlock_receipts as receipts  # noqa: E402
from app.core.models import RoleEnum  # noqa: E402
from app.services import vault_service as VS  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
LIMIT, WINDOW = 5, 300


class _Store:
    """Redis as far as the counter uses it: a counter, a hash of marks, and the script that writes both."""

    def __init__(self):
        self.counts, self.marks, self.lives = {}, {}, {}

    def get(self, key):
        return str(self.counts[key]) if key in self.counts else None

    def hexists(self, key, field):
        return field in self.marks.get(key, {})

    def eval(self, script, keys, counter, *args):
        if script is V._AGAIN:
            assert keys == 1
            self.counts[counter] = self.counts.get(counter, 0) + 1
            self.lives.setdefault(counter, args[0])
            return self.counts[counter]
        marks, mark, window = args
        assert script is V._BURN and keys == 2
        held = self.marks.setdefault(marks, {})
        held[mark] = held.get(mark, 0) + 1
        if held[mark] == 1:
            self.counts[counter] = self.counts.get(counter, 0) + 1
            self.lives[counter] = self.lives[marks] = window
        return held[mark]


@pytest.fixture
def store(monkeypatch):
    s = _Store()
    monkeypatch.setattr(V, "redis_client", s)
    monkeypatch.setattr(V.redis_guard, "guard_is_open", lambda now: False)
    values = {"rate_limit_vault_attempts": LIMIT, "rate_limit_vault_attempts_admin": LIMIT,
              "rate_limit_vault_window_seconds": WINDOW}
    monkeypatch.setattr(rate_limit_settings, "effective", lambda key: values[key])
    return s


@pytest.fixture
def hashed(monkeypatch):
    """Every password that was checked at the cost of a hash. A stored hash is "<n>:<password>" here."""
    seen = []

    def check(given, stored):
        seen.append(given)
        return stored.split(":", 1)[1] == given
    monkeypatch.setattr(security, "password_matches", check)
    return seen


def _person():
    return SimpleNamespace(id=uuid.uuid4(), role=RoleEnum.USER)


def _file_check(item, user, password):
    svc = VS.VaultService.__new__(VS.VaultService)
    svc._check_own_password("file", item, user, password)


def _receipt_check(item, user, password):
    receipts.check_password(user, item, password)


PLACES = {
    "a file's own password": (_file_check, VS.InvalidPasswordError, VS.RateLimitExceededError, "rate_limit:file:"),
    "a vault's names": (_receipt_check, receipts.UnlockRefused, receipts.UnlockRefused, "rate_limit:vault:"),
}


@pytest.mark.parametrize("place", PLACES)
def test_the_same_wrong_password_counts_once_and_a_different_one_each_time(store, hashed, place):
    check, wrong, locked, prefix = PLACES[place]
    item, user = SimpleNamespace(id=uuid.uuid4(), password_hash="1:new"), _person()
    key = f"{prefix}{item.id}:{user.id}"
    said = set()
    for _ in range(50):
        with pytest.raises(wrong) as refused:
            check(item, user, "old")
        said.add((str(refused.value), getattr(refused.value, "status", None)))
    assert len(said) == 1, "a repeat is told apart from a first wrong password"
    assert store.counts == {key: 1} and hashed == ["old"]
    assert store.marks[key + ":refused"][V.mark(key, "old", "1:new")] == 50
    check(item, user, "new")                                    # the right one, all the while
    for n in range(LIMIT - 1):
        with pytest.raises(wrong):
            check(item, user, f"guess {n}")
    assert store.counts == {key: LIMIT}
    before = list(hashed)
    for password in ("new", "old", "guess 0", "another"):       # locked is locked, and nothing is hashed or counted
        with pytest.raises(locked) as refused:
            check(item, user, password)
        assert "Too many" in str(refused.value)
    assert hashed == before and store.counts == {key: LIMIT}
    assert store.lives == {key: WINDOW, key + ":refused": WINDOW}, "the marks live as long as the count"


def test_a_password_change_makes_the_marks_from_before_it_say_nothing(store, hashed):
    item, user = SimpleNamespace(id=uuid.uuid4(), password_hash="1:first"), _person()
    with pytest.raises(receipts.UnlockRefused):
        receipts.check_password(user, item, "second")
    item.password_hash = "2:second"
    receipts.check_password(user, item, "second")
    with pytest.raises(receipts.UnlockRefused):
        receipts.check_password(user, item, "first")
    item.password_hash = "3:first"                              # and back: the same password under a new salt
    receipts.check_password(user, item, "first")
    assert hashed == ["second", "second", "first", "first"]


def test_a_refused_unlock_says_how_often_that_password_was_refused(store, hashed):
    item, user, times = SimpleNamespace(id=uuid.uuid4(), password_hash="1:right"), _person(), []
    for password in ("old", "old", "old", "other", None, None):
        with pytest.raises(receipts.UnlockRefused) as refused:
            receipts.check_password(user, item, password)
        times.append(refused.value.times)
    assert times == [1, 2, 3, 1, 1, 2]


def test_a_mark_covers_the_place_the_account_the_password_and_the_hash_it_was_refused_against(monkeypatch):
    from app.core.config import settings
    one = V.mark("rate_limit:vault:v:u", "secret", "hash")
    assert re.fullmatch(r"[0-9a-f]{8}", one), "four bytes: too few to confirm a guess by"
    others = {V.mark("rate_limit:vault:w:u", "secret", "hash"), V.mark("rate_limit:vault:v:w", "secret", "hash"),
              V.mark("rate_limit:file:v:u", "secret", "hash"), V.mark("rate_limit:vault:v:u", "secreT", "hash"),
              V.mark("rate_limit:vault:v:u", "secret", "hasH"), V.mark("rate_limit:vault:v:u", "secreth", "ash"),
              V.mark("rate_limit:vault:v:u", "secret", None), V.mark("rate_limit:vault:v:u", None, "hash")}
    assert len(others) == 8 and one not in others
    assert one == V.mark("rate_limit:vault:v:u", "secret", "hash")
    V.mark("k", "\ud800 a lone half of a pair", "hash")         # what a client may send is never an error here
    monkeypatch.setattr(settings, "jwt_secret_key", "another-secret-of-another-deployment-0123456789")
    assert V.mark("rate_limit:vault:v:u", "secret", "hash") != one, "readable without the deployment's secret"


@pytest.mark.parametrize("times, row", [(1, {}), (2, None), (9, None), (10, {"times": 10}), (11, None), (20, None),
                                        (100, {"times": 100}), (110, None), (1000, {"times": 1000}), (0, None)])
def test_a_repeat_is_recorded_now_and_then_with_its_count(times, row):
    assert receipts.UnlockRefused(403, "no", times).row == row
    assert V.worth_a_row(times) is (row is not None)


@pytest.fixture
def passcodes(store, monkeypatch):
    """A vault whose passcodes are redeemed by the real code: ``redeem(passcode, credential)``, the grant and the
    switch it looks at, and the audit rows it left (their details)."""
    from app.core import settings_store, temp_passcode_policy
    from app.services import audit_logger
    rows = []
    monkeypatch.setattr(audit_logger.AuditLogger, "__init__", lambda self, db: None)
    monkeypatch.setattr(audit_logger.AuditLogger, "log_action", lambda self, **row: rows.append(row["details"]))
    monkeypatch.setattr(settings_store, "global_settings", lambda db: {})
    p = SimpleNamespace(rows=rows, on=True)
    monkeypatch.setattr(temp_passcode_policy, "passcodes_enabled", lambda s: p.on)
    p.grant = grant = SimpleNamespace(id=1, passcode_hash="1:right", passcode_expires_at=None, passcode_max_uses=None,
                            passcode_use_count=0)

    class _Db:
        def query(self, *a):
            return self

        def filter(self, *a):
            return self

        def first(self):
            return grant

        def update(self, *a, **k):
            return 1

        def commit(self):
            pass
    svc = VS.VaultService.__new__(VS.VaultService)
    svc.db = _Db()
    user = SimpleNamespace(id=uuid.uuid4(), role=RoleEnum.USER, _is_temp_session=True, _temp_cred_id=7)
    vault = SimpleNamespace(id=uuid.uuid4(), password_hash="1:vault")
    p.key = f"rate_limit:vault:{vault.id}:{user.id}"

    def redeem(passcode, credential=7):
        user._temp_cred_id = credential
        return svc._redeem_temp_passcode(user, vault, passcode, lambda s, h: V.wrong_password(p.key, WINDOW, s, h),
                                         lambda why: V.refused_times(f"{p.key}:{why}", WINDOW))
    p.redeem = redeem
    return p


def test_a_wrong_passcode_again_counts_once_and_fills_no_log(store, hashed, passcodes):
    redeem, rows, grant, key = passcodes.redeem, passcodes.rows, passcodes.grant, passcodes.key
    for _ in range(25):
        with pytest.raises(VS.InvalidPasswordError, match="^Invalid vault passcode$"):
            redeem("wrong")
    assert hashed == ["wrong"] and store.counts == {key: 1}
    assert rows == [{"reason": "wrong", "temp_credential_id": "7"},
                    {"reason": "wrong", "temp_credential_id": "7", "times": 10}]
    assert redeem("right") is True
    grant.passcode_hash = None                                  # a credential that has no passcode for this vault
    for _ in range(3):
        with pytest.raises(VS.InvalidPasswordError, match="^Invalid vault passcode$"):
            redeem("wrong")
    assert store.counts == {key: 2} and hashed == ["wrong", "right"]
    assert [row for row in rows if row.get("reason") == "no_passcode"] == [
        {"reason": "no_passcode", "temp_credential_id": "7"}]


@pytest.mark.parametrize("reason, words", [("disabled", "Temporary vault passcodes are disabled"),
                                           ("expired", "This vault passcode has expired"),
                                           ("used_up", "This vault passcode has already been used")])
def test_a_passcode_that_is_off_expired_or_used_up_fills_no_log_either(store, hashed, passcodes, reason, words):
    """One row in a window, then one at the tenth try, whatever is typed: each try left one before. It is still no
    wrong attempt, so a program that holds an old passcode locks nobody out of the vault. Mutations: a row for each
    try; the refusals counted with the wrong attempts; one count for every credential: caught."""
    from datetime import datetime, timedelta, timezone
    if reason == "disabled":
        passcodes.on = False
    elif reason == "expired":
        passcodes.grant.passcode_expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    else:
        passcodes.grant.passcode_max_uses = passcodes.grant.passcode_use_count = 1

    def tries(n, credential):
        for i in range(n):
            with pytest.raises(VS.InvalidPasswordError, match=f"^{re.escape(words)}$"):
                passcodes.redeem("right" if i % 2 else f"typed {i}", credential)
    tries(25, 7)
    first = {"reason": reason, "temp_credential_id": "7"}
    assert passcodes.rows == [first, {**first, "times": 10}]
    assert passcodes.key not in store.counts and hashed == []
    tries(1, 8)
    assert passcodes.rows[2:] == [{"reason": reason, "temp_credential_id": "8"}], "another credential has its own"
    counted = f"{passcodes.key}:7:{reason}"
    assert store.counts[counted] == 25 and store.lives[counted] == WINDOW
    del store.counts[counted]                                   # the window is over
    tries(1, 7)
    assert passcodes.rows[3:] == [first]


def test_the_vaults_gate_counts_such_a_refusal_apart_from_the_wrong_attempts():
    """What get_vault hands the redemption: the count of its own, in the same window."""
    import inspect
    gate = inspect.getsource(VS.VaultService.get_vault)
    assert 'refused_times(f"{rate_key}:{why}", window)' in gate
    assert "_redeem_temp_passcode(user, vault, current_vault_passcode(), _wrong, _again)" in gate


def test_a_check_that_failed_is_counted_and_does_not_refuse_the_right_password_after_it(store, monkeypatch):
    """No memory for the hash at that moment is no wrong password: the same one is checked again."""
    from argon2.exceptions import VerificationError
    hasher, stored = security.password_hasher, security.hash_password("the right one")

    class _NoMemory:
        def verify(self, *a):
            raise VerificationError("Memory allocation error")
    monkeypatch.setattr(security, "password_hasher", _NoMemory())
    assert security.password_matches("the right one", stored) is None
    assert security.verify_password("the right one", stored) is False
    assert [V.wrong_password("k", WINDOW, "the right one", stored) for _ in range(3)] == [1, 1, 1]
    assert store.counts == {"k": 3}
    monkeypatch.setattr(security, "password_hasher", hasher)
    assert V.wrong_password("k", WINDOW, "the right one", stored) == 0
    assert security.password_matches("another", stored) is False
    assert [V.wrong_password("k", WINDOW, "another", stored) for _ in range(2)] == [1, 2]


def test_what_is_no_text_is_counted_each_time_and_marks_no_text(store):
    stored, deep = security.hash_password("123456"), []
    for _ in range(100_000):
        deep = [deep]
    for sent in (123456, ["123456"], {"password": "123456"}, True, deep):
        assert V.wrong_password("k", WINDOW, sent, stored) == 1
    assert V.wrong_password("k", WINDOW, 123456, stored) == 1
    assert store.counts == {"k": 6}
    assert V.wrong_password("k", WINDOW, "123456", stored) == 0


def test_every_check_of_such_a_password_is_the_one_call():
    """A place of its own could hash a repeat for nothing, or let a guess go uncounted. Each function that asks for
    the limit checks and counts with ``wrong_password``, the limit first, and with nothing else (``worth_a_row`` and
    ``refused_times`` say what is recorded, and count no guess)."""
    found = {}
    for path in sorted((ROOT / "app").rglob("*.py")):
        if path.name == "vault_attempt_throttle.py":
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            used = sorted((a.lineno, a.attr) for a in ast.walk(node) if isinstance(a, ast.Attribute)
                          and getattr(a.value, "id", "") == "vault_attempt_throttle")
            names = [name for _line, name in used if name not in ("worth_a_row", "refused_times")]
            if names and node.name != "_wrong":
                found[node.name] = names
    assert found == dict.fromkeys(
        ("get_vault", "_check_own_password", "check_password", "grant_device_vault_endpoint",
         "create_temporary_credential"), ["over_limit", "wrong_password"]), found
