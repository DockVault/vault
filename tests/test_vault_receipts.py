"""A vault's password is given once, and signed receipts stand for it after (app/core/vault_receipts.py).

Two kinds that never stand for each other: the stored one only opens the vault again, the open one only goes with a
request into it. Both are bound to the sign-in, the account, the vault and the password as it was; both end twelve
hours after the password was typed, or later only where it may be remembered for longer. Which routes take one is a
list here, and a route that is in none of its lists fails. The page's side: test_vault_receipts_page.py, and
test_ui_vault_receipts.py against a running vault.
"""
import ast
import struct
import uuid
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import api_server as S  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import vault_receipts as vr  # noqa: E402
from app.core import vault_unlock_receipts as names  # noqa: E402
from app.core.security import _runtime_settings, hash_password  # noqa: E402
from app.services import vault_service as VS  # noqa: E402

pytestmark = pytest.mark.unit

_runtime_settings()

ROOT = Path(__file__).resolve().parents[1]
NOW = 1_800_000_000
HOUR = 3600
VAULT, OTHER, ADA, BEN = (uuid.uuid4() for _ in range(4))
HASH = "$argon2id$a-hash-of-the-password"
OF = dict(sign_in="sign-in-1", vault_id=VAULT, user_id=ADA, password_hash=HASH)


def _give(**kw):
    return vr.give(**{**OF, "remember_minutes": 15, "now": NOW, **kw})


def _look(receipt, kind, at=NOW, **kw):
    return vr.look(receipt, kind, **{**OF, "remember_minutes": 15, "now": at, **kw})


# --------------------------------------------------------------------------- the receipts

def test_a_password_gives_both_and_says_how_long():
    given = _give()
    assert given.open_seconds == 12 * HOUR and given.stored_seconds == 15 * 60 and given.hours == 12
    assert _look(given.open, vr.OPEN).good and _look(given.stored, vr.STORED).good
    assert given.open != given.stored and all(r.startswith("dvv1.") for r in (given.open, given.stored))
    assert len(given.open) < vr.MAX_CHARS
    assert HASH not in given.open and vr._b64(names.credential_digest(HASH))[:16] not in given.open


def test_neither_kind_stands_for_the_other():
    given = _give()
    assert _look(given.stored, vr.OPEN) == vr.Look(False)
    assert _look(given.open, vr.STORED) == vr.Look(False)
    assert _look(given.open, "another kind") == vr.Look(False)


@pytest.mark.parametrize("kind", vr.KINDS)
@pytest.mark.parametrize("change", [
    {"sign_in": "sign-in-2"}, {"sign_in": None}, {"sign_in": ""}, {"vault_id": OTHER}, {"user_id": BEN}])
def test_a_receipt_serves_its_own_sign_in_vault_and_account_and_says_nothing_to_another(kind, change):
    """Mutation: one of the three left out of what is signed: caught."""
    receipt = getattr(_give(), kind)
    assert _look(receipt, kind, **change) == vr.Look(False)


@pytest.mark.parametrize("kind", vr.KINDS)
def test_a_changed_password_voids_it_and_is_said(kind):
    receipt = getattr(_give(), kind)
    looked = _look(receipt, kind, password_hash="$argon2id$another")
    assert not looked.good and looked.reason == vr.CHANGED
    assert _look(receipt, kind, password_hash=None) == vr.Look(False), "a vault without a password takes none"


def test_each_time_in_it_is_signed():
    """Mutation: the times left out of the signature: caught."""
    for kind in vr.KINDS:
        prefix, times, mac = getattr(_give(), kind).split(".")
        values = list(vr._TIMES.unpack(vr._unb64(times)))
        for i in range(4):
            for by in (-60, 60):
                other = values[:i] + [values[i] + by] + values[i + 1:]
                assert _look(f"{prefix}.{vr._b64(vr._TIMES.pack(*other))}.{mac}", kind) == vr.Look(False)
        marked = values[:4] + [bytes(16)]
        assert _look(f"{prefix}.{vr._b64(vr._TIMES.pack(*marked))}.{mac}", kind) == vr.Look(False)
        assert _look(f"dvr1.{times}.{mac}", kind) == vr.Look(False)


@pytest.mark.parametrize("bad", ["", "dvv1", "dvv1.x.y", "dvv1.AAAA.AAAA", "dvv1.a.b.c", "x" * 600, None, 5, b"dvv1",
                                 ["dvv1"]])
def test_anything_else_is_no_receipt(bad):
    assert _look(bad, vr.OPEN) == vr.Look(False) and _look(bad, vr.STORED) == vr.Look(False)


def test_a_receipt_of_the_activity_page_opens_no_vault_and_the_other_way_round():
    theirs, _ = names.issue(purpose=names.PURPOSE_ACTIVITY, sign_in="sign-in-1", vault_id=VAULT, user_id=ADA,
                            credential=names.credential_digest(HASH), now=datetime.utcfromtimestamp(NOW))
    assert _look(theirs, vr.OPEN) == vr.Look(False)
    assert not names.verify(_give().open, purpose=names.PURPOSE_ACTIVITY, sign_in="sign-in-1", vault_id=VAULT,
                            user_id=ADA, credential=names.credential_digest(HASH), now=datetime.utcfromtimestamp(NOW))


def test_the_stored_one_ends_when_the_password_may_no_longer_be_remembered():
    stored = _give().stored
    assert _look(stored, vr.STORED, at=NOW + 15 * 60 - 1).good
    assert _look(stored, vr.STORED, at=NOW + 15 * 60).reason == vr.REMEMBERED


def test_a_shorter_time_counts_at_once_from_when_it_was_given_and_a_longer_one_does_not_bring_it_back():
    """Typed at eight, opened again at noon, "remember" made shorter five minutes later: fifteen minutes from noon.
    Mutation: counted from the typing, or the setting of now not looked at: caught."""
    morning = _give(remember_minutes=60)
    noon = NOW + 4 * HOUR
    stands = _look(morning.stored, vr.STORED, remember_minutes=60)
    given = _give(remember_minutes=60, stands=stands, now=noon)
    assert _look(given.stored, vr.STORED, at=noon + 5 * 60, remember_minutes=15).good
    assert _look(given.stored, vr.STORED, at=noon + 15 * 60, remember_minutes=15).reason == vr.REMEMBERED
    assert _look(given.stored, vr.STORED, at=noon + 5 * 60, remember_minutes=0).reason == vr.REMEMBERED
    assert _look(given.stored, vr.STORED, at=noon + 60 * 60, remember_minutes=1440).reason == vr.REMEMBERED


def test_the_open_one_does_not_look_at_how_long_the_password_may_be_remembered():
    given = _give(remember_minutes=1440)
    assert _look(given.open, vr.OPEN, at=NOW + 13 * HOUR, remember_minutes=15).good
    assert _look(_give(remember_minutes=0).open, vr.OPEN, at=NOW + 11 * HOUR, remember_minutes=0).good


def test_no_chain_of_openings_gets_past_the_end_the_typing_set():
    """Opened again each ten minutes for a day, "remember" made a day long on the way. Mutation: the typing of now, or
    the end of now, in a receipt given for another: caught."""
    given, at, last = _give(), NOW, None
    for _ in range(200):
        at += 10 * 60
        looked = _look(given.stored, vr.STORED, at=at, remember_minutes=1440)
        if not looked.good:
            last = looked
            break
        assert looked.typed == NOW and looked.latest == NOW + 12 * HOUR
        given = _give(stands=looked, now=at, remember_minutes=1440)
        assert given.open_seconds == NOW + 12 * HOUR - at >= given.stored_seconds
    assert at == NOW + 12 * HOUR and last.reason == vr.LATEST_END and last.hours == 12
    assert _look(_give().open, vr.OPEN, at=NOW + 12 * HOUR - 1).good
    assert _look(_give().open, vr.OPEN, at=NOW + 12 * HOUR).reason == vr.LATEST_END


def test_the_latest_end_is_later_only_where_the_password_may_be_remembered_for_longer():
    assert _give(remember_minutes=12 * 60).open_seconds == 12 * HOUR
    long = _give(remember_minutes=1440)
    assert long.open_seconds == long.stored_seconds == 24 * HOUR and long.hours == 24
    assert _look(long.stored, vr.STORED, at=NOW + 23 * HOUR, remember_minutes=1440).good


def test_none_is_stored_where_it_may_not_be_remembered():
    given = _give(remember_minutes=0)
    assert given.stored is None and given.stored_seconds is None and _look(given.open, vr.OPEN).good


def test_one_from_the_future_is_none_but_for_clocks_that_differ():
    given = _give(now=NOW + vr.CLOCKS)
    assert _look(given.open, vr.OPEN).good
    assert _look(_give(now=NOW + vr.CLOCKS + 1).open, vr.OPEN) == vr.Look(False)


def test_a_clock_put_back_before_a_renewal_makes_none_that_is_void_at_once():
    """Mutation: given by the clock alone: caught."""
    first = _give()
    again = _give(stands=_look(first.stored, vr.STORED, NOW - 30), now=NOW - 30)
    for at in (NOW - 30, NOW, NOW + 5 * 60):
        assert _look(again.open, vr.OPEN, at).good and _look(again.stored, vr.STORED, at).good, at
    assert _look(again.open, vr.OPEN, NOW + 12 * HOUR).reason == "latest_end"


def test_none_is_given_without_a_sign_in_a_password_or_for_a_bad_one():
    for change in ({"sign_in": ""}, {"password_hash": ""}, {"stands": vr.Look(False, vr.CHANGED)}):
        with pytest.raises(ValueError):
            _give(**change)


def test_the_layout_of_what_is_signed():
    """Four times of eight bytes and the mark: docs/crypto-suites.json names the labels."""
    times = vr._unb64(_give().open.split(".")[1])
    assert len(times) == 48 and struct.unpack(">4q", times[:32]) == (NOW, NOW, NOW + 12 * HOUR, NOW + 12 * HOUR)
    assert times[32:] == vr._mark(vr._key(), VAULT, HASH) != vr._mark(vr._key(), OTHER, HASH)


# --------------------------------------------------------------------------- at the vault's door

@pytest.fixture
def world(tmp_path, monkeypatch):
    """A vault with a password, its owner signed in, and what the count of wrong passwords is asked."""
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'one.db'}")
    for table in (m.Vault.__table__, m.UserPreference.__table__):
        table.create(engine)
    db = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    user = SimpleNamespace(id=uuid.uuid4(), username="ada", role=m.RoleEnum.USER, _sign_in_id="sign-in-1")
    vault_id = uuid.uuid4()
    db.add(m.Vault(id=vault_id, owner_id=user.id, type="standard", password_hash=hash_password("Its-Password-1")))
    db.commit()
    w = SimpleNamespace(db=db, user=user, vault_id=vault_id, spent=False, wrong=0, hashed=0, reaches=True,
                        never=False)

    class Permissions:
        def __init__(self, *_):
            pass

        def require_vault_permission(self, who, which, *a, **k):
            if not w.reaches:
                raise S.PermissionDeniedError("no longer a member")

    from app.core import security, vault_attempt_throttle as V
    real = security.password_matches

    def wrong(key, window, supplied, stored):
        w.hashed += 1
        if real(supplied, stored):
            return 0
        w.wrong += 1
        return 1
    monkeypatch.setattr(V, "over_limit", lambda *a: w.spent)
    monkeypatch.setattr(V, "wrong_password", wrong)
    monkeypatch.setattr(S, "PermissionService", Permissions)
    monkeypatch.setattr(S, "_force_no_remember_vault_password", lambda db: w.never)
    w.service = VS.VaultService.__new__(VS.VaultService)
    w.service.db, w.service.permission_service = db, Permissions()

    def ask(password=None, receipt=None, **more):
        return w.service.get_vault(vault_id, more.pop("user", user), password, require_password=True, receipt=receipt)

    def give(user=user, **opening):
        import inspect
        return run_coroutine(inspect.unwrap(S.open_vault_once)(
            vault_id=vault_id, opening=S.VaultOpening(**opening), current_user=user, db=db))
    w.ask, w.give = ask, give
    yield w
    db.close()
    engine.dispose()


def test_with_the_open_one_nothing_is_hashed_and_nothing_is_counted(world):
    given = world.give(password="Its-Password-1")
    assert world.hashed == 1 and given["stored_seconds"] == 15 * 60
    for _ in range(20):
        assert world.ask(receipt=given["open"]).id == world.vault_id
    assert (world.hashed, world.wrong) == (1, 0)
    assert world.ask("not the password", receipt=given["open"]), "the password beside a good one is not looked at"
    assert (world.hashed, world.wrong) == (1, 0)


def test_the_open_one_opens_also_while_the_wrong_attempts_are_used_up(world):
    given = world.give(password="Its-Password-1")
    world.spent = True
    assert world.ask(receipt=given["open"])
    with pytest.raises(VS.RateLimitExceededError):
        world.ask("Its-Password-1")
    with pytest.raises(VS.RateLimitExceededError):
        world.give(password="Its-Password-1")
    assert world.give(stored=given["stored"])["open"], "nor does the count stand before a stored one"


@pytest.mark.parametrize("receipt", ["dvv1.AAAA.AAAA", "rubbish", "the stored one"])
def test_a_bad_one_is_refused_and_counts_nothing(world, receipt):
    given = world.give(password="Its-Password-1")
    receipt = given["stored"] if receipt == "the stored one" else receipt
    world.spent = True
    with pytest.raises(VS.PasswordRequiredError) as refused:
        world.ask(receipt=receipt)
    assert str(refused.value) == "Vault password is required" and refused.value.reason is None
    assert refused.value.vault_id == world.vault_id and world.wrong == 0


def test_a_bad_one_beside_the_password_leaves_it_to_the_password(world):
    assert world.ask("Its-Password-1", receipt="rubbish")
    with pytest.raises(VS.InvalidPasswordError):
        world.ask("wrong", receipt="rubbish")
    assert world.wrong == 1


def test_the_right_to_the_vault_is_asked_first(world):
    given = world.give(password="Its-Password-1")
    world.reaches = False
    for attempt in (lambda: world.ask(receipt=given["open"]), lambda: world.ask(receipt="rubbish"),
                    lambda: world.give(stored=given["stored"])):
        with pytest.raises(S.PermissionDeniedError):
            attempt()


def test_a_changed_password_is_said_and_a_taken_away_one_asks_nothing(world):
    given = world.give(password="Its-Password-1")
    vault = world.db.get(m.Vault, world.vault_id)
    vault.password_hash = hash_password("Its-Password-1")           # the same words, set again
    world.db.commit()
    with pytest.raises(VS.PasswordRequiredError) as refused:
        world.ask(receipt=given["open"])
    assert refused.value.reason == "password_changed"
    with pytest.raises(VS.PasswordRequiredError) as refused:
        world.give(stored=given["stored"])
    assert refused.value.reason == "password_changed"
    world.db.get(m.Vault, world.vault_id).password_hash = None
    world.db.commit()
    now = world.give(password="anything")
    assert world.ask(receipt=given["open"]) and now["open"] is None and now["has_password"] is False


def test_a_password_changed_while_it_is_checked_gives_nothing_for_the_new_one(world, monkeypatch):
    """What the receipt is bound to is read before the password is checked. Mutation: read after it: caught, the
    receipt would open the vault under a password nobody typed."""
    ask = VS.VaultService.get_vault

    def and_changes(self, *a, **kw):
        found = ask(self, *a, **kw)
        world.db.get(m.Vault, world.vault_id).password_hash = hash_password("Another-one-2")
        world.db.commit()
        return found
    monkeypatch.setattr(VS.VaultService, "get_vault", and_changes)
    given = world.give(password="Its-Password-1")
    monkeypatch.undo()
    with pytest.raises(VS.PasswordRequiredError) as refused:
        world.ask(receipt=given["open"])
    assert refused.value.reason == "password_changed"


def test_whatever_may_be_a_vaults_password_opens_it(world):
    for password in ("Κλειδί-Θυρίδας-9!", " with a space at each end ", "long " * 300 + "9!"):
        world.db.get(m.Vault, world.vault_id).password_hash = hash_password(password)
        world.db.commit()
        assert world.ask(receipt=world.give(password=password)["open"])


def test_the_refusal_carries_the_vault_and_the_reason(world):
    import json
    exc = VS.PasswordRequiredError("Vault password is required", world.vault_id, "latest_end", 12)
    answer = run_coroutine(S._file_service_error_handler(None, exc))
    assert answer.status_code == 401
    assert json.loads(answer.body) == {"detail": "Vault password is required", "vault_id": str(world.vault_id),
                                       "reason": "latest_end", "hours": 12}
    plain = run_coroutine(S._file_service_error_handler(None, VS.InvalidPasswordError("Invalid vault password")))
    assert json.loads(plain.body) == {"detail": "Invalid vault password"}


def test_a_stored_one_gives_both_anew_and_an_open_one_gives_nothing(world):
    given = world.give(password="Its-Password-1")
    again = world.give(stored=given["stored"])
    assert world.ask(receipt=again["open"]) and again["stored"] and world.hashed == 1
    for bad in (given["open"], "rubbish", "", None):
        with pytest.raises(VS.PasswordRequiredError):
            world.give(stored=bad)
    with pytest.raises(VS.InvalidPasswordError):
        world.give(password="wrong", stored=given["stored"])        # what was typed is what counts
    assert world.wrong == 1


def test_never_and_nothing_to_remember_store_none_and_refuse_the_one_before(world):
    given = world.give(password="Its-Password-1")
    vault = world.db.get(m.Vault, world.vault_id)

    def refused():
        assert world.ask(receipt=given["open"]), "the open one goes on"
        with pytest.raises(VS.PasswordRequiredError) as no:
            world.give(stored=given["stored"])
        assert no.value.reason == "remembered"
        again = world.give(password="Its-Password-1")
        assert again["stored"] is None and again["open"]
    world.never = True                                              # the administrator's rule
    refused()
    world.never = False
    vault.unlock_remember_minutes = 0                               # the vault's own
    world.db.commit()
    refused()
    vault.unlock_remember_minutes = None
    world.db.add(m.UserPreference(user_id=world.user.id, preferences={"never_remember_vault_password": "on"}))
    world.db.commit()
    refused()                                                       # the person's own
    world.db.query(m.UserPreference).update({"preferences": {"never_remember_vault_password": "off"}})
    world.db.commit()
    assert world.give(stored=given["stored"])["stored"]


def test_a_vault_that_says_nothing_remembers_for_fifteen_minutes_and_the_page_says_the_same(world):
    vault = world.db.get(m.Vault, world.vault_id)
    minutes = lambda: S._vault_password_remembered_minutes(world.db, world.user, vault)     # noqa: E731
    assert minutes() == vr.REMEMBERED_MINUTES == 15
    vault.unlock_remember_minutes = 45
    assert minutes() == 45


def test_a_temporary_login_of_the_owner_has_its_own_and_not_the_owners(world):
    """It runs as the owner's account, so only the sign-in tells the two apart. Mutation: the sign-in left out of
    what is signed: caught."""
    theirs = SimpleNamespace(id=world.user.id, username="ada", role=m.RoleEnum.USER, _sign_in_id="sign-in-temp")
    owners, temp = world.give(password="Its-Password-1"), world.give(user=theirs, password="Its-Password-1")
    assert world.ask(receipt=temp["open"], user=theirs)
    for receipt, who in ((owners["open"], theirs), (temp["open"], world.user)):
        with pytest.raises(VS.PasswordRequiredError):
            world.ask(receipt=receipt, user=who)
    with pytest.raises(VS.PasswordRequiredError):
        world.give(user=theirs, stored=owners["stored"])


@pytest.mark.parametrize("sign_in", [None, ""])
def test_a_session_without_a_sign_in_of_its_own_gets_none(world, sign_in):
    old = SimpleNamespace(id=world.user.id, username="ada", role=m.RoleEnum.USER, _sign_in_id=sign_in)
    assert world.give(user=old, password="Its-Password-1") == {
        "open": None, "stored": None, "open_seconds": None, "stored_seconds": None, "hours": None,
        "has_password": True}
    with pytest.raises(VS.InvalidPasswordError):
        world.give(user=old, password="wrong")


def test_a_bad_one_beside_a_passcode_leaves_it_to_the_passcode(world, monkeypatch):
    """Mutation: refused without asking the passcode: caught."""
    monkeypatch.setattr(VS.VaultService, "_redeem_temp_passcode",
                        lambda self, user, vault, passcode, *a: passcode == "a-passcode")
    token = VS.set_current_vault_passcode("a-passcode")
    try:
        assert world.ask(receipt="rubbish")
    finally:
        VS.reset_current_vault_passcode(token)


def test_a_passcode_gives_none(world):
    """One may be used so often, or until then: a receipt would be good for longer."""
    token = VS.set_current_vault_passcode("a-passcode")
    try:
        with pytest.raises(VS.PasswordRequiredError):
            world.give()
    finally:
        VS.reset_current_vault_passcode(token)


def test_the_sign_ins_id_comes_from_the_checked_token_alone():
    src = (ROOT / "app/api/api_server.py").read_text(encoding="utf-8")
    assert src.count("._sign_in_id = ") == 1
    assert ('user._sign_in_id = payload.get("sign_in_id") if isinstance(payload.get("sign_in_id"), str) else None'
            in src[src.index("\ndef _user_for_token("):src.index("\ndef _audit_admin_denial(")])


# --------------------------------------------------------------------------- which routes take one

ENOUGH = {
    "GET /vaults/{vault_id}/files", "POST /vaults/{vault_id}/files", "POST /vaults/{vault_id}/uploads",
    "PUT /vaults/{vault_id}/uploads/{session_id}/chunks/{chunk_index}",
    "POST /vaults/{vault_id}/uploads/{session_id}/complete", "GET /vaults/{vault_id}/uploads",
    "GET /vaults/{vault_id}/uploads/{session_id}", "DELETE /vaults/{vault_id}/uploads/{session_id}",
    "GET /vaults/{vault_id}/files/{file_id}/download", "GET /vaults/{vault_id}/files/{file_id}/preview",
    "GET /vaults/{vault_id}/files/{file_id}/preview-render", "GET /vaults/{vault_id}/files/{file_id}/info",
    "POST /vaults/{vault_id}/files/{file_id}/delete", "POST /vaults/{vault_id}/files/delete",
    "PUT /vaults/{vault_id}/files/{file_id}/rename",
    "POST /vaults/{vault_id}/files/{file_id}/copy", "POST /vaults/{vault_id}/files/{file_id}/move",
    "POST /vaults/{vault_id}/files/{file_id}/carry", "POST /vaults/{vault_id}/files/{file_id}/carried",
    "POST /vaults/{vault_id}/folders", "POST /vaults/{vault_id}/folders/{folder_id}/delete",
    "POST /vaults/{vault_id}/folders/{folder_id}/move", "POST /vaults/{vault_id}/folders/{folder_id}/copy",
    "POST /vaults/{vault_id}/zk/seal-names",
}
NEEDS_NONE = {"GET /vaults/{vault_id}"}         # but a bad one that is sent is refused: the page learns of a change
IN_ITS_BODY = {"POST /chat/conversations/{conversation_id}/messages"}       # by vault: its files may be of several
# The password itself: it cannot be undone, or it hands the access on for longer than the sign-in, or it is a look at
# what somebody did, with receipts of its own (app/core/vault_unlock_receipts.py).
ITSELF = {"POST /vaults/{vault_id}/delete", "PUT /vaults/{vault_id}/password", "POST /devices/{device_id}/grants",
          "POST /activity/vaults/{vault_id}/unlock", "POST /compliance/cases/{case_id}/vaults/{vault_id}/unlock",
          "POST /me/compliance-access/vaults/{vault_id}/unlock"}
IN_A_LIST = {"POST /auth/temp-credentials"}     # the password itself too, in a list whose fields have no types
GIVES = {"POST /vaults/{vault_id}/receipts"}
# Passwords that are no vault's, or one that is only being chosen.
OTHERS = {
    "POST /invites/{token}/accept", "POST /reset/use", "POST /reset/{token}", "POST /auth/signup",
    "POST /auth/second-factor/step-up", "POST /auth/login", "POST /users", "PATCH /users/me",
    "POST /users/me/request-email-change", "POST /users/me/second-factor/totp/enroll",
    "POST /users/me/passkeys/register/options", "POST /users/me/passkeys/{passkey_id}/asked-after-password",
    "PUT /second-factor/actions/{key}", "PUT /users/me/preferences",
    "PATCH /users/{user_id}", "POST /note-link-tags", "PATCH /note-link-tags/{tag_id}", "POST /receiver-tags",
    "PATCH /receiver-tags/{tag_id}", "POST /note-links", "POST /public-links", "POST /receivers", "POST /vaults",
    "POST /email/profiles", "POST /email/profiles/test", "PUT /email/profiles/{profile_id}",
    "POST /room-invitations/accept",
    "POST /compliance/cases",                   # "password_override": whether it reads a vault without its password
    # "choose_new_password": whether somebody who is made an administrator chooses a new one.
    "PUT /api/user-management/users/{user_id}", "PATCH /api/user-management/users/{user_id}/role",
    "POST /admin/sso/admin-requests/{request_id}/approve",
}


def _routes():
    """(method and path, route) for every route there is, those of the routers with the path they are reached by."""
    from fastapi.routing import APIRoute, _IncludedRouter

    def walk(found, prefix):
        for route in found:
            if isinstance(route, _IncludedRouter):
                yield from walk(route.original_router.routes, prefix + route.include_context.prefix)
            elif isinstance(route, APIRoute):
                for method in route.methods - {"HEAD", "OPTIONS"}:
                    yield f"{method} {prefix}{route.path}", route
    return walk(S.app.router.routes, "")


def _fields(annotation, seen):
    import typing

    from pydantic import BaseModel
    out = []
    for inner in typing.get_args(annotation):
        out += _fields(inner, seen)
    if isinstance(annotation, type) and issubclass(annotation, BaseModel) and annotation not in seen:
        seen.add(annotation)
        for name, field in annotation.model_fields.items():
            out += [name] + _fields(field.annotation, seen)
    return out


def _asked(route):
    """The names of all a route is given: its parameters, and the fields of its body."""
    import inspect
    import typing
    out, endpoint = [], inspect.unwrap(route.endpoint)
    types = typing.get_type_hints(endpoint)         # which some files write as text
    for name in inspect.signature(endpoint).parameters:
        out += [name] + _fields(types.get(name), set())
    return out


def test_every_route_that_takes_a_password_says_whether_a_receipt_is_enough():
    """A new one fails here until it is in one of the lists. Mutations: a route that takes the header and no receipt,
    one more route that takes a receipt, a body with a vault's password, each in the app's own file and in a
    router's: caught."""
    asked = {name: _asked(route) for name, route in _routes()}
    assert len(asked) >= 500, "the routes of the routers are looked at too"
    receipts = {r for r, names_ in asked.items() if "x_vault_receipt" in names_}
    assert receipts == ENOUGH | NEEDS_NONE
    assert {r for r, names_ in asked.items() if any("receipt" in n for n in names_)} == (
        receipts | IN_ITS_BODY)
    assert {r for r, names_ in asked.items() if "x_vault_password" in names_} == receipts | {
        "POST /vaults/{vault_id}/delete"}
    assert {r for r, names_ in asked.items() if any("password" in n for n in names_)} == (
        ENOUGH | NEEDS_NONE | IN_ITS_BODY | ITSELF | GIVES | OTHERS)
    assert {r for r, names_ in asked.items() if "selected_vaults" in names_} == IN_A_LIST
    both = {r for r, names_ in asked.items() if "x_dest_vault_password" in names_}
    assert both == {r for r, names_ in asked.items() if "x_dest_vault_receipt" in names_} == {
        "POST /vaults/{vault_id}/files/{file_id}/copy", "POST /vaults/{vault_id}/files/{file_id}/move",
        "POST /vaults/{vault_id}/files/{file_id}/carry", "POST /vaults/{vault_id}/files/{file_id}/carried"}


def test_a_receipt_reaches_the_door_only_from_where_it_is_enough():
    """get_vault takes none unless it is handed one. Each call that hands it a password hands it the receipt too, but
    for these, which ask for the password itself. (That a vault's password is checked at no other door:
    tests/test_a_repeated_wrong_password.py.)"""
    without = {}
    for path in sorted((ROOT / "app").rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "get_vault(" not in text:
            continue
        tree = ast.parse(text)
        for function in ast.walk(tree):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for call in ast.walk(function):
                if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and call.func.attr == "get_vault"):
                    continue
                password = call.args[2] if len(call.args) > 2 else None
                if password is None or isinstance(password, ast.Constant):
                    continue
                handed = {k.arg: k.value for k in call.keywords}.get("receipt")
                if handed is None or isinstance(handed, ast.Constant):
                    without[function.name] = ast.unparse(password)
    without.pop("get_vault", None)              # the same call, made in a thread (_VaultOffTheLoop)
    assert without == {"delete_vault": "effective_vault_password", "change_vault_password": "current_password",
                       "open_vault_once": "opening.password"}
