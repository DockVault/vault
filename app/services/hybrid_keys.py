"""A person's post-quantum keys (key type 0x0102, ML-KEM-1024 with P-384): their registration, the list of their own,
and the refusals these routes give. The routes are in app/api/hybrid_key_routes.py; the wire contract they follow
names each route, refusal and field.

A key is registered waiting (``pending-pop``) and becomes ``active`` once its holder proves possession. Each key of
a person and type gets the next number (``generation``), never one given before: user_key_generations keeps the
highest given. A key's row is never deleted here: a waiting key replaced by a newer registration, or beaten to
active by another tab, is retired (status and retired_at), and its number is spent.

Every write here runs in one transaction under the account row lock (FOR NO KEY UPDATE on ``users``, the house
order's step 4, app/services/sign_in.py), and the rows of the key tables only after it. The rollback marker of keys
(app/core/pq_wrap_marker.py) is written by the session's listeners in the same transaction as the first key
(app/core/rollback_markers.py). A deadlock reruns the whole transaction (app/core/deadlock_retry.py); what is done
once the write landed (the audit row) is queued with app/core/after_commit.py, so a rerun repeats nothing.
"""

from __future__ import annotations

import base64
import hashlib
import uuid
from datetime import datetime, timedelta
from typing import Optional

from app.core import after_commit
from app.core.crypto_providers import hybrid_kem

SUITE_ID = hybrid_kem.SUITE_ID
SUITE_TEXT = hybrid_kem.KEY_SUITE.id
PENDING, ACTIVE, RETIRED = "pending-pop", "active", "retired"
# A person's first post-quantum key waits until every app they use can open their vaults (envelope v2 design,
# section 14): 30 days after their first recorded fetch of the envelope, with no fetch since by an app that did not
# say it reads the new envelope, unless they said that they use only the web app.
WAIT = timedelta(days=30)
# The CRYPTO_REWRAP value under which a first post-quantum key is set up (rewrap design, section 5).
FIRST_KEYS_SETTING = "on-unlock"

# Each refusal of these routes that is not shared with other routes: its status and sentence, by its reason.
REFUSALS = {
    "account-gone": (401, "Session has been terminated. Please login again."),
    "zk-temporary-credential": (
        403, "A temporary sign-in cannot change or read encryption keys. Sign in with your own account."),
    "key-malformed": (400, "This is not a valid post-quantum public key."),
    "no-encryption-key": (409, "Set up your encryption key first."),
    "pq-key-waiting": (
        409, "Your post-quantum key is set up after 30 days of use, so that every app you use can still open "
             "your vaults."),
    "pq-key-writes-off": (409, "This server does not set up new post-quantum keys right now."),
    "envelope-differs": (409, "Your saved encryption key was changed in another tab. Nothing was saved. Try again."),
    "key-retired": (409, "This key was removed from your account. Try again with a new key."),
    "generation-not-next": (409, "Your key set-up was overtaken by another tab. Try again."),
    "active-exists": (409, "You already have an active post-quantum key."),
    # The envelope's replacement (PUT /ecc/keys/private), envelope design section 9.
    "replaces-required": (
        400, "This page cannot save your encryption key safely. Reload the page. In DockVault Desktop, use the "
             "web app until the app is updated."),
    "envelope-changed": (409, "Your saved encryption key was changed in another tab. Nothing was saved. Try again."),
    "envelope-form-older": (
        409, "Your saved encryption key is newer than this page. Reload the page or update the app. Nothing was "
             "saved."),
    "components-not-kept": (409, "This change would remove a key your vaults need. Nothing was saved."),
}
# The sentence that signs a tab out, on purpose (an account deleted while the request ran is answered as an ended
# session): the one refusal here allowed words the others must not hold.
SIGNS_OUT = ("account-gone",)
# The reason on the wire where it is not the refusal's own name.
WIRE_REASONS = {"account-gone": "zk-account-gone"}


class HybridKeyRefusal(Exception):
    """A refusal of these routes, answered ``{"detail": <sentence>, "reason": <reason>}`` with its status."""

    def __init__(self, reason: str):
        status, sentence = REFUSALS[reason]
        super().__init__(reason)
        self.reason, self.status_code, self.detail = WIRE_REASONS.get(reason, reason), status, sentence


async def refusal_handler(request, exc: HybridKeyRefusal):
    from fastapi.responses import JSONResponse
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail, "reason": exc.reason})


def fingerprint(public_key: bytes, suite_id: int = SUITE_ID) -> str:
    """The key's fingerprint (v3 design, section 3.4), as 96 lowercase hex digits."""
    return hybrid_kem.fingerprint(public_key, suite_id)


def key_sha384(public_key: bytes) -> str:
    return hashlib.sha384(public_key).hexdigest()


def rewrap_setting() -> str:
    """CRYPTO_REWRAP as the settings registry resolves it."""
    from app.core import crypto_policy, settings_registry
    return settings_registry.resolve(crypto_policy.REWRAP)


def envelope_sha256(stored: Optional[str]) -> Optional[str]:
    """The SHA-256 of the stored envelope's bytes (UTF-8), lowercase hex; None when there is none."""
    return None if stored is None else hashlib.sha256(stored.encode("utf-8")).hexdigest()


def wait_has_passed(db, user_id, now: datetime) -> bool:
    """Whether the person's 30-day wait is over: they said that they use only the web app, or their first recorded
    fetch of the envelope is 30 days old and no app fetched it in the last 30 days without saying it reads the new
    envelope."""
    from app.core.models import ZkEnvelopeFetch, ZkWebOnlyChoice
    choice = db.get(ZkWebOnlyChoice, user_id)
    if choice is None:
        return False
    if choice.web_only_chosen_at is not None:
        return True
    if choice.first_fetch_at is None or choice.first_fetch_at > now - WAIT:
        return False
    recent = (db.query(ZkEnvelopeFetch.id)
              .filter(ZkEnvelopeFetch.user_id == user_id, ZkEnvelopeFetch.last_without_header_at.isnot(None),
                      ZkEnvelopeFetch.last_without_header_at > now - WAIT)
              .first())
    return recent is None


def lock_account(db, user_id) -> None:
    """The account row, FOR NO KEY UPDATE (the house order's step 4); account-gone when it is gone."""
    from app.core.models import User
    if db.query(User.id).filter(User.id == user_id).with_for_update(key_share=True).first() is None:
        raise HybridKeyRefusal("account-gone")


def _component_answer(row) -> dict:
    return {"component_id": str(row.id), "key_suite": SUITE_TEXT, "generation": row.generation}


# ------------------------------------------------------------------------------------------------- registration

AUDIT = "hybrid_key_audit"


def _write_audit(items) -> None:
    """The audit rows of the key changes that committed, each in its own session (after the commit)."""
    from app.core import database
    from app.services.audit_logger import AuditLogger
    for item in items:
        username = item["username"]  # the account's own name: the row names the account by its id too
        session = database.SessionLocal()
        try:
            AuditLogger(session).log_action(
                action="zk_keypair_registered", status="success", user_id=uuid.UUID(item["user_id"]),
                username=username, resource_type="user", resource_id=item["user_id"],
                details={"key_suite": SUITE_TEXT, "generation": item["generation"], "status": item["status"],
                         "component_id": item["component_id"]})
        except Exception:  # noqa: BLE001 -- an audit row never undoes the change it records
            session.rollback()
        finally:
            session.close()


after_commit.handler(AUDIT, _write_audit)


def _audit_later(db, user_id, username, row, status: str) -> None:
    after_commit.later(db, AUDIT, {"user_id": str(user_id), "username": username, "component_id": str(row.id),
                                   "generation": row.generation, "status": status})


def register(db, user_id, username, public_key: bytes, public_key_b64: str, generation: int,
             envelope_hash: str, now: datetime, still_held=None) -> dict:
    """The registration's transaction: its refusals in the contract's order, then the waiting key, committed.
    Everything it reads, it reads under the account row's lock, the route's own look at the envelope hold
    (``still_held``, when given) too, since another request may have changed it in between. Returns the answer's
    fields."""
    from app.core.models import UserKeyComponent, UserKeyGeneration, UserKeyPair
    lock_account(db, user_id)
    if still_held is not None and still_held() is not None:
        from app.services.zk_key_proof import KeyProofRefusal
        raise KeyProofRefusal("zk-envelope-hold")
    pair = db.query(UserKeyPair).filter(UserKeyPair.user_id == user_id).first()
    if pair is None:
        raise HybridKeyRefusal("no-encryption-key")
    first = (db.query(UserKeyComponent.id)
             .filter(UserKeyComponent.user_id == user_id, UserKeyComponent.key_suite_id == SUITE_ID,
                     UserKeyComponent.status.in_((ACTIVE, RETIRED)))
             .first()) is None
    if first:
        if not wait_has_passed(db, user_id, now):
            raise HybridKeyRefusal("pq-key-waiting")
        if rewrap_setting() != FIRST_KEYS_SETTING:
            raise HybridKeyRefusal("pq-key-writes-off")
    if envelope_sha256(pair.encrypted_private_key) != envelope_hash:
        raise HybridKeyRefusal("envelope-differs")
    mine = (db.query(UserKeyComponent)
            .filter(UserKeyComponent.user_id == user_id, UserKeyComponent.key_suite_id == SUITE_ID)
            .order_by(UserKeyComponent.id)
            .with_for_update()
            .all())
    key_print = fingerprint(public_key)
    same = next((row for row in mine if row.fingerprint == key_print), None)
    if same is not None:
        if same.status == RETIRED:
            raise HybridKeyRefusal("key-retired")
        answer = {**_component_answer(same), "status": same.status, "key_sha384": key_sha384(public_key),
                  "created": False}
        db.commit()
        return answer
    if any(row.status == ACTIVE for row in mine):
        raise HybridKeyRefusal("active-exists")
    numbers = (db.query(UserKeyGeneration)
               .filter(UserKeyGeneration.user_id == user_id, UserKeyGeneration.key_suite_id == SUITE_ID)
               .with_for_update()
               .first())
    following = (numbers.last_generation + 1) if numbers is not None else 1
    if generation != following:
        raise HybridKeyRefusal("generation-not-next")
    # The waiting key it replaces is retired, never deleted: a key's row stays, so its number and its fingerprint
    # are never given again. Nothing is sealed to a waiting key (the wraps name an active one), so none is touched.
    for row in mine:
        if row.status == PENDING:
            row.status, row.retired_at = RETIRED, now
    db.flush()
    if numbers is None:
        db.add(UserKeyGeneration(user_id=user_id, key_suite_id=SUITE_ID, last_generation=following))
    else:
        numbers.last_generation = following
    row = UserKeyComponent(id=uuid.uuid4(), user_id=user_id, key_suite_id=SUITE_ID, generation=following,
                           public_key=public_key_b64, fingerprint=key_print, status=PENDING, created_at=now)
    db.add(row)
    db.flush()
    answer = {**_component_answer(row), "status": PENDING, "key_sha384": key_sha384(public_key), "created": True}
    _audit_later(db, user_id, username, row, PENDING)
    db.commit()
    return answer


# ---------------------------------------------------------------------------------------------------- the lists

def _iso(value: Optional[datetime]) -> Optional[str]:
    return None if value is None else value.replace(microsecond=0).isoformat() + "Z"


def list_own(db, user_id) -> dict:
    """The person's waiting and active keys, newest first (a retired key is never listed), and the next number."""
    from app.core.models import UserKeyComponent, UserKeyGeneration
    rows = (db.query(UserKeyComponent)
            .filter(UserKeyComponent.user_id == user_id, UserKeyComponent.key_suite_id == SUITE_ID,
                    UserKeyComponent.status.in_((PENDING, ACTIVE)))
            .order_by(UserKeyComponent.generation.desc())
            .all())
    numbers = db.get(UserKeyGeneration, (user_id, SUITE_ID))
    return {
        "components": [{**_component_answer(row), "status": row.status, "public_key": row.public_key,
                        "created_at": _iso(row.created_at), "activated_at": _iso(row.pop_verified_at),
                        "kit_acknowledged_at": _iso(row.kit_acknowledged_at)} for row in rows],
        "next_generation": (numbers.last_generation + 1) if numbers is not None else 1,
    }


def decode_public_key(text: str) -> bytes:
    """The key's bytes from its base64, which the request's check already held to 2,220 characters of the
    standard alphabet (1,665 bytes, no padding)."""
    return base64.b64decode(text, validate=True)
