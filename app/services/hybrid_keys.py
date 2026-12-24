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
once the write landed (the audit row) is queued with app/core/after_commit.py, so a rerun repeats nothing; the audit
rows of an envelope write that retires keys are written in its own transaction instead (``record_retirement``).
"""

from __future__ import annotations

import base64
import binascii
import calendar
import hashlib
import hmac
import json
import os
import re
import struct
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from app.core import after_commit, pq_wrap_marker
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
    # The stored envelope is of the new format and the read did not list it in X-DV-Crypto.
    "zk-envelope-client-too-old": (
        428, "Your encryption key is saved in a newer format that this app cannot read. Reload the page. In DockVault "
             "Desktop, use the web app until the app is updated."),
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
    "waiting-exists": (409, "Your post-quantum key is being set up in another tab or on another device. "
                            "Try again in a moment."),
    # The envelope's replacement (PUT /ecc/keys/private), envelope design section 9.
    "replaces-required": (
        400, "This page cannot save your encryption key safely. Reload the page. In DockVault Desktop, use the "
             "web app until the app is updated."),
    "envelope-changed": (409, "Your saved encryption key was changed in another tab. Nothing was saved. Try again."),
    "envelope-form-older": (
        409, "Your saved encryption key is newer than this page. Reload the page or update the app. Nothing was "
             "saved."),
    "components-not-kept": (409, "This change would remove a key your vaults need. Nothing was saved."),
    # An envelope write that retires a key (the retire form, operation 0x0A), key-proof design section 14.5.
    "retires-needs-retire-proof": (400, "A change that removes a key needs its own proof. Try again."),
    "retire-proof-without-retires": (400, "This proof is only for a change that removes a key."),
    "gives-up-not-retired": (
        422, "This change names a key to give up that it does not remove. This is a fault in the page."),
    "gives-up-not-in-use": (409, "The key this change gives up is no longer your key in use. Nothing was saved."),
    "key-in-use": (409, "This change would remove a key you use without saying so. Nothing was saved."),
    "loss-confirmation-required": (
        409, "Removing this key would lose access to some vaults. Confirm the list first."),
    "loss-list-differs": (409, "The list of vaults you would lose has changed. Check it again."),
    # The one answer for a challenge or an answer naming no key waiting for this person: no such key, another
    # person's, another component than the challenge's, a key no longer waiting, a challenge already answered.
    "pop-challenge-unavailable": (404, "There is no key waiting for this check. Try again."),
    "expired": (409, "This check took too long. Try again."),
    # A wrong answer and a failed identity proof alike.
    "key-check-failed": (403, "The check of your new key did not pass. Try again."),
    # The account statements (POST /ecc/account/statements), key-proof design section 14.3.
    "not-own-component": (403, "A key named here is not one of your active keys. Reload the page."),
    "web-only-not-offered": (409, "This choice is not available for your account right now."),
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


STATEMENT_AUDIT = "hybrid_key_statement_audit"


def _write_statement_audit(items) -> None:
    """The audit rows of the account statements that committed, each in its own session (after the commit)."""
    from app.core import database
    from app.services.audit_logger import AuditLogger
    for item in items:
        username = item["username"]  # the account's own name: the row names the account by its id too
        session = database.SessionLocal()
        try:
            AuditLogger(session).log_action(
                action="zk_account_statement", status="success", user_id=uuid.UUID(item["user_id"]),
                username=username, resource_type="user", resource_id=item["user_id"],
                details={"statement": item["statement"]})
        except Exception:  # noqa: BLE001 -- an audit row never undoes the change it records
            session.rollback()
        finally:
            session.close()


after_commit.handler(STATEMENT_AUDIT, _write_statement_audit)


RETIRED_ACTION = "zk_key_components_retired"
PASSPHRASE_CHANGED_ACTION = "zk_passphrase_changed"


def record_retirement(db, user_id, username: str, value: dict, rows: dict) -> None:
    """The audit rows of an envelope write that retires keys, added to its own transaction (AuditLogger.build_row),
    so that its commit writes them with the change and its rollback drops them, and a rerun after a deadlock writes
    them once: the keys retired, the key given up, how many vaults it lost and how many rows sealed to the keys it
    kept and deleted; and, since the write replaces the envelope, the passphrase change every envelope write is
    recorded as. The write's own changes are flushed first, so that an error of theirs stays their own and is not
    taken for the rows'. A row that cannot be written stops the write: nothing is retired, the answer is busy, and
    the server's log says the kind of error (never its words)."""
    from app.core import deadlock_retry, hash_slots
    from app.core.safe_log import safe_event
    from app.services.audit_logger import AuditLogger
    db.flush()
    try:
        logger = AuditLogger(db)
        named = dict(status="success", user_id=user_id, username=username, resource_type="user",
                     resource_id=str(user_id))
        db.add(logger.build_row(action=RETIRED_ACTION, details={
            "retired": rows["retired"], "gave_up": value["gives_up"], "vaults_lost": len(value["lost_vaults"]),
            "rows_kept": rows["kept"], "rows_deleted": rows["deleted"]}, **named))
        db.add(logger.build_row(action=PASSPHRASE_CHANGED_ACTION, **named))
        db.flush()
    except Exception as exc:  # noqa: BLE001 -- whatever stops the row stops the write it records
        if deadlock_retry.is_deadlock(exc):
            raise
        safe_event("key-retirement.audit-row", exc)
        db.rollback()
        raise hash_slots.Busy("the audit row") from None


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
    mine = (db.query(UserKeyComponent)
            .filter(UserKeyComponent.user_id == user_id, UserKeyComponent.key_suite_id == SUITE_ID)
            .order_by(UserKeyComponent.id)
            .with_for_update()
            .all())
    key_print = fingerprint(public_key)
    same = next((row for row in mine if row.fingerprint == key_print), None)
    # A first key is one of an account never given a key number (conventions.first_envelope), and the same key
    # sent again is not a new one: it gets its answer again, whatever the setting and the wait say now.
    # In the contract's order, as for the first envelope of the newer form: the setting, then the wait.
    if same is None and never_given_a_number(db, user_id):
        if rewrap_setting() != FIRST_KEYS_SETTING:
            raise HybridKeyRefusal("pq-key-writes-off")
        if not wait_has_passed(db, user_id, now):
            raise HybridKeyRefusal("pq-key-waiting")
    # A key's seed is kept only in an envelope of the newer form: under an older one, a key that became active
    # would be stored nowhere. Its sentence (the saved key changed, try again) is what the page does about it.
    if envelope_sha256(pair.encrypted_private_key) != envelope_hash \
            or not pq_wrap_marker.is_newer_envelope(pair.encrypted_private_key):
        raise HybridKeyRefusal("envelope-differs")
    if same is not None:
        if same.status == RETIRED:
            raise HybridKeyRefusal("key-retired")
        answer = {**_component_answer(same), "status": same.status, "key_sha384": key_sha384(public_key),
                  "created": False}
        db.commit()
        return answer
    if any(row.status == ACTIVE for row in mine):
        raise HybridKeyRefusal("active-exists")
    # A registration never retires anything: a session without the identity key could otherwise retire the
    # person's waiting key again and again. A waiting key goes only by name in an envelope write that carries the
    # identity proof, by the clean-up of keys left waiting, or with the account. This holds because registering
    # and giving a key up are joined: the envelope write that names a key is the one that can let it go.
    if any(row.status == PENDING for row in mine):
        raise HybridKeyRefusal("waiting-exists")
    numbers = (db.query(UserKeyGeneration)
               .filter(UserKeyGeneration.user_id == user_id, UserKeyGeneration.key_suite_id == SUITE_ID)
               .with_for_update()
               .first())
    following = (numbers.last_generation + 1) if numbers is not None else 1
    if generation != following:
        raise HybridKeyRefusal("generation-not-next")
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


# ------------------------------------------------------------------------------------- the proof of possession

POP_LABEL = b"dv-w3-pop"
PROOF_SUITE = hybrid_kem.PROOF_SUITE_ID
SUBJECT_ACCOUNT = 0x05
OP_HYBRID_KEY = 0x07
CHALLENGE_BYTES = 32
CHALLENGE_LIFETIME = 300
ANSWER_BYTES = 48
BODY_KEYS = ("component_id", "challenge_id", "answer", "envelope_sha256")
_ID_CHARS = frozenset("0123456789abcdef-")


def now() -> datetime:
    """The time the routes go by (naive UTC), one place for a test to hold still."""
    return datetime.utcnow()


def _unix(at: datetime) -> int:
    return calendar.timegm(at.utctimetuple())


def _field(value: bytes) -> bytes:
    return struct.pack(">H", len(value)) + value


def pop_context(person_id, component_id, generation: int, public_key: bytes, challenge_id, expiry: int) -> bytes:
    """The ten fields of v3 design section 5.4, step 2, each a two-byte length and its bytes."""
    return b"".join(_field(value) for value in (
        POP_LABEL, struct.pack(">H", PROOF_SUITE), bytes([SUBJECT_ACCOUNT]), str(person_id).encode("ascii"),
        str(component_id).encode("ascii"), struct.pack(">H", SUITE_ID), struct.pack(">I", generation),
        hashlib.sha384(public_key).digest(), str(challenge_id).encode("ascii"), struct.pack(">Q", expiry)))


def pop_info(context: bytes) -> bytes:
    """info = len(label) || label || SHA-384(context), 58 bytes."""
    return bytes([len(POP_LABEL)]) + POP_LABEL + hashlib.sha384(context).digest()


def pop_answer(challenge: bytes, context: bytes) -> bytes:
    return hmac.new(challenge, context, hashlib.sha384).digest()


def key_proof_transcript(*, challenge_id, nonce_b64: str, user_id, component_id, generation: int,
                         identity_public_key: str, public_key: bytes, body: bytes) -> bytes:
    """T of operation 0x07 (key-proof design, section 14.1): SHA-256 over its fields joined by 0x00 bytes."""
    from app.services import zk_key_proof
    nonce = base64.b64decode(nonce_b64, validate=True)
    return hashlib.sha256(b"\x00".join([
        zk_key_proof.PROOF_LABEL, bytes([OP_HYBRID_KEY]), str(challenge_id).encode("ascii"), nonce,
        str(user_id).encode("ascii"), str(component_id).encode("ascii"), struct.pack(">H", SUITE_ID),
        struct.pack(">I", generation), zk_key_proof.point_sha256(identity_public_key),
        hashlib.sha384(public_key).digest(), hashlib.sha256(body).digest()])).digest()


def _crypto(step):
    """``step()``; a provider that cannot run it raises Unavailable (the answer crypto-unavailable)."""
    from app.core.crypto_providers.interfaces import ProviderError
    try:
        return step()
    except ProviderError as exc:
        if isinstance(exc, hybrid_kem.Unavailable):
            raise
        raise hybrid_kem.Unavailable(type(exc).__name__) from exc


def issue_challenge(db, user_id, component_id, at: datetime) -> dict:
    """The challenge's transaction: the caller's own waiting key, a challenge sealed to it, the row stored."""
    from app.core.models import UserKeyComponent, ZkAccountChallenge
    from app.core.security import encrypt_secret
    from app.services import zk_key_proof
    lock_account(db, user_id)
    row = (db.query(UserKeyComponent).filter(UserKeyComponent.id == uuid.UUID(component_id))
           .with_for_update(read=True).first())
    if row is None or row.user_id != user_id or row.key_suite_id != SUITE_ID or row.status != PENDING:
        raise HybridKeyRefusal("pop-challenge-unavailable")
    _drop_expired_challenges(db, user_id, at)
    public = base64.b64decode(row.public_key)
    challenge_id, expiry, challenge = uuid.uuid4(), _unix(at) + CHALLENGE_LIFETIME, os.urandom(CHALLENGE_BYTES)
    server_private_pem, server_public_pem, nonce_b64 = _crypto(zk_key_proof.generate_challenge)
    context = pop_context(user_id, row.id, row.generation, public, challenge_id, expiry)
    sealed = _crypto(lambda: hybrid_kem.seal(public, pop_info(context), challenge))
    db.add(ZkAccountChallenge(id=challenge_id, user_id=user_id, op=OP_HYBRID_KEY, component_id=row.id,
                              challenge_sealed=encrypt_secret(base64.b64encode(challenge).decode("ascii")),
                              server_private_key_sealed=encrypt_secret(server_private_pem), nonce=nonce_b64,
                              expires_at=datetime.utcfromtimestamp(expiry), created_at=at))
    db.commit()
    return {"challenge_id": str(challenge_id), "expires_at": expiry, "expires_in": CHALLENGE_LIFETIME,
            "server_ephemeral_public_key": server_public_pem, "nonce": nonce_b64,
            "sealed_challenge": base64.b64encode(sealed).decode("ascii")}


def _drop_expired_challenges(db, user_id, at: datetime) -> None:
    """The caller's account challenges past their expiry, each with its sealed one-time key, deleted when the
    caller asks for a new one (the pruner deletes the rest)."""
    from app.core.models import ZkAccountChallenge
    (db.query(ZkAccountChallenge)
     .filter(ZkAccountChallenge.user_id == user_id, ZkAccountChallenge.expires_at <= at)
     .delete(synchronize_session=False))


def _lower_uuid(value) -> bool:
    if not isinstance(value, str) or len(value) != 36 or not set(value) <= _ID_CHARS:
        return False
    try:
        return str(uuid.UUID(value)) == value
    except ValueError:
        return False


def read_possession_body(raw: bytes) -> dict:
    """The signed body of the possession answer, or the key proof's malformed refusal: these four keys in this
    order and no others, lowercase ids, an answer of 48 bytes in canonical base64, an envelope hash of 64 lowercase
    hex digits, and the bytes exactly the compact JSON of that value."""
    from app.services.zk_key_proof import malformed
    try:
        value = json.loads(raw.decode("utf-8"))  # a repeated key leaves another list of keys, refused below
    except (UnicodeDecodeError, ValueError):
        raise malformed("the body is not the signed JSON of this request") from None
    if not isinstance(value, dict) or list(value) != list(BODY_KEYS) or not _lower_uuid(value["component_id"]) \
            or not _lower_uuid(value["challenge_id"]) or not isinstance(value["answer"], str) \
            or not isinstance(value["envelope_sha256"], str) or len(value["envelope_sha256"]) != 64 \
            or not set(value["envelope_sha256"]) <= set("0123456789abcdef"):
        raise malformed("the body is not the signed JSON of this request")
    try:
        answer = base64.b64decode(value["answer"], validate=True)
    except (binascii.Error, ValueError):
        raise malformed("the answer is not base64") from None
    if base64.b64encode(answer).decode("ascii") != value["answer"] or len(answer) != ANSWER_BYTES:
        raise malformed("the answer is not 48 bytes")
    if json.dumps(value, separators=(",", ":")).encode("ascii") != raw:
        raise malformed("the body is not the signed JSON of this request")
    return {**value, "answer": answer}


def consume_challenge(db, user_id, challenge_id, component_id, at: datetime) -> dict:
    """The consumption's transaction (v3 design 5.4, step 4): under the account row's lock, then the challenge row's
    (the house order), the row is the
    caller's, names this key, and the key still waits; then the stored expiry; then the row is deleted, and the
    deletion committed, before anything else is checked. Gives what the check needs, read from the row."""
    from app.core.models import UserKeyComponent, ZkAccountChallenge
    from app.core.security import SecretPurpose, decrypt_secret_strict
    lock_account(db, user_id)
    row = (db.query(ZkAccountChallenge).filter(ZkAccountChallenge.id == uuid.UUID(challenge_id))
           .with_for_update().first())
    if row is None or row.user_id != user_id or row.op != OP_HYBRID_KEY or str(row.component_id) != component_id:
        raise HybridKeyRefusal("pop-challenge-unavailable")
    key = (db.query(UserKeyComponent).filter(UserKeyComponent.id == row.component_id)
           .with_for_update(read=True).first())
    if key is None or key.status != PENDING:
        raise HybridKeyRefusal("pop-challenge-unavailable")
    if at >= row.expires_at:
        raise HybridKeyRefusal("expired")
    try:
        captured = {
            "server_private_pem": decrypt_secret_strict(row.server_private_key_sealed,
                                                        SecretPurpose.ACCOUNT_CHALLENGE_KEY, row=str(row.id)),
            "challenge": base64.b64decode(decrypt_secret_strict(row.challenge_sealed,
                                                                SecretPurpose.ACCOUNT_CHALLENGE, row=str(row.id))),
        }
    except ValueError:
        captured = None
    captured = captured and {**captured, "challenge_id": str(row.id), "nonce": row.nonce,
                             "expiry": _unix(row.expires_at), "component_id": key.id, "generation": key.generation,
                             "public_key": base64.b64decode(key.public_key)}
    db.delete(row)
    db.commit()
    if captured is None:
        raise HybridKeyRefusal("key-check-failed")
    return captured


def prove_possession(db, user_id, username, captured: dict, body: dict, raw: bytes, identity_mac: bytes,
                     at: datetime) -> dict:
    """The check's transaction, under the account row lock: the identity proof, the answer, the envelope hash.
    Then the key is made active, unless another key of the type became active first: then this one is retired."""
    from app.core.models import UserKeyComponent, UserKeyPair
    from app.services import zk_key_proof
    lock_account(db, user_id)
    pair = db.query(UserKeyPair).filter(UserKeyPair.user_id == user_id).first()
    mine = (db.query(UserKeyComponent)
            .filter(UserKeyComponent.user_id == user_id, UserKeyComponent.key_suite_id == SUITE_ID)
            .order_by(UserKeyComponent.id).with_for_update().all())
    key = next((row for row in mine if row.id == captured["component_id"]), None)
    if key is None or key.status != PENDING:
        raise HybridKeyRefusal("pop-challenge-unavailable")
    if pair is None:
        raise HybridKeyRefusal("key-check-failed")
    try:
        digest = _crypto(lambda: key_proof_transcript(
            challenge_id=captured["challenge_id"], nonce_b64=captured["nonce"], user_id=user_id,
            component_id=key.id, generation=captured["generation"], identity_public_key=pair.public_key,
            public_key=captured["public_key"], body=raw))
        expected = _crypto(lambda: zk_key_proof.expected_mac(zk_key_proof.ROLE_IDENTITY, captured["server_private_pem"],
                                                             pair.public_key, digest))
    except ValueError:
        raise HybridKeyRefusal("key-check-failed") from None
    if not hmac.compare_digest(expected, identity_mac):
        raise HybridKeyRefusal("key-check-failed")
    context = pop_context(user_id, key.id, captured["generation"], captured["public_key"], captured["challenge_id"],
                          captured["expiry"])
    if not hmac.compare_digest(pop_answer(captured["challenge"], context), body["answer"]):
        raise HybridKeyRefusal("key-check-failed")
    if envelope_sha256(pair.encrypted_private_key) != body["envelope_sha256"] \
            or not pq_wrap_marker.is_newer_envelope(pair.encrypted_private_key):
        raise HybridKeyRefusal("envelope-differs")
    if any(row.status == ACTIVE for row in mine):
        # Another tab made a key active first: this waiting key is retired, its row kept and its number spent.
        key.status, key.retired_at = RETIRED, at
        db.commit()
        raise HybridKeyRefusal("active-exists")
    # One key of a type waits at a time (the table's own rule), so no other waiting key is left to remove.
    key.status, key.pop_verified_at = ACTIVE, at
    db.flush()
    # The answer is read before the commit: after it the rows are expired, and reading them again could find them
    # gone (the account deleted meanwhile) or fail on its own.
    answer = {"component_id": str(key.id), "status": ACTIVE, "activated_at": _iso(at)}
    _audit_later(db, user_id, username, key, ACTIVE)
    db.commit()
    return answer


def of_person(db, caller, user_id: str) -> dict:
    """Another person's active keys, for a caller who may look up a member's key (the classical lookup's gate):
    empty for a person who has none and for one the caller may not reach, alike."""
    from app.api.ecc_router import _key_lookup_vaults
    from app.core import contacts
    from app.core.models import UserKeyComponent
    reached = contacts.may_reach(db, caller, [user_id], contacts.policy(db), standing=contacts.ONCE_SET,
                                 exempt=contacts.shares_a_vault_with(caller.id, within=_key_lookup_vaults(caller)))
    rows = []
    if reached:
        rows = (db.query(UserKeyComponent)
                .filter(UserKeyComponent.user_id == uuid.UUID(next(iter(reached))),
                        UserKeyComponent.key_suite_id == SUITE_ID, UserKeyComponent.status == ACTIVE)
                .order_by(UserKeyComponent.generation.desc()).all())
    return {"user_id": user_id, "components": [{**_component_answer(row), "public_key": row.public_key}
                                               for row in rows]}


# ------------------------------------------------------------------- the X-DV-Crypto header and the 30-day wait

CRYPTO_HEADER = "X-DV-Crypto"
# The id X-DV-Crypto gives the new envelope format.
NEW_ENVELOPE = "0x0503"
_CRYPTO_IDS = re.compile(r"0x[0-9a-f]{4}( 0x[0-9a-f]{4}){0,63}")
_CRYPTO_MAX_CHARS = 512
CLIENT_HEADER = "x-dv-client"
CLIENT_NAME_CHARS = 256
WEB_SESSION, TOKEN = "web-session", "token"
# The states of the wait (GET /ecc/keys/envelope-wait). waiting and off both mean that no first post-quantum key and
# no first envelope of the new format is taken for this person now.
WAITING, READY, CONVERTED, OFF = "waiting", "ready", "converted", "off"


def crypto_listed(value) -> frozenset:
    """The ids X-DV-Crypto lists. A value that breaks the header's grammar is ignored as a whole, as if absent."""
    if not isinstance(value, str) or len(value) > _CRYPTO_MAX_CHARS or _CRYPTO_IDS.fullmatch(value) is None:
        return frozenset()
    return frozenset(value.split(" "))


def lists_new_envelope(headers) -> bool:
    """Whether a request's X-DV-Crypto lists the new envelope format."""
    return headers is not None and NEW_ENVELOPE in crypto_listed(headers.get(CRYPTO_HEADER))


def record_fetch(db, user_id, kind: str, ref: str, name: Optional[str], listed_new: bool,
                 at: datetime) -> Optional[str]:
    """One fetch of the person's envelope by a client (a web session or a token, ``ref`` its id), in a transaction
    under the account row lock; gives the stored envelope as read under that lock, the one the fetch is answered
    with, so a fetch that crosses a write is answered and counted as the envelope stands. The client's row, made at
    its first fetch, takes the name, the time and whether this fetch listed the new format; a fetch without it that
    counts moves the time the wait starts again from. A fetch that does not count (one refused because the stored
    envelope is newer than the client) is recorded all the same. The person's first fetch is written once, in a row
    of its own, which later fetches never move, but for a time ahead of this one. A time ahead of this fetch in any
    of the person's rows, whichever client's, is brought back to it: a clock that was ahead does not hold the wait
    for good, even for an older app that fetched then and never fetches again. The person's rows whose last fetch is
    over 30 days old are deleted: such a row holds nothing back, and the first fetch is kept apart."""
    from app.core import pq_wrap_marker
    from app.core.models import UserKeyPair, ZkEnvelopeFetch, ZkWebOnlyChoice
    lock_account(db, user_id)
    pair = db.query(UserKeyPair).populate_existing().filter(UserKeyPair.user_id == user_id).first()
    stored = pair.encrypted_private_key if pair is not None else None
    counts = listed_new or not pq_wrap_marker.is_newer_envelope(stored)
    for column in (ZkEnvelopeFetch.last_without_header_at, ZkEnvelopeFetch.last_fetch_at):
        (db.query(ZkEnvelopeFetch).filter(ZkEnvelopeFetch.user_id == user_id, column > at)
         .update({column: at}, synchronize_session=False))
    (db.query(ZkEnvelopeFetch)
     .filter(ZkEnvelopeFetch.user_id == user_id, ZkEnvelopeFetch.last_fetch_at < at - WAIT)
     .delete(synchronize_session=False))
    row = (db.query(ZkEnvelopeFetch).populate_existing()
           .filter(ZkEnvelopeFetch.user_id == user_id, ZkEnvelopeFetch.client_kind == kind,
                   ZkEnvelopeFetch.client_ref == ref)
           .with_for_update().first())
    if row is None:
        row = ZkEnvelopeFetch(id=uuid.uuid4(), user_id=user_id, client_kind=kind, client_ref=ref)
        db.add(row)
    row.client_name, row.last_fetch_at, row.last_listed_v2 = name, at, listed_new
    if counts and not listed_new:
        row.last_without_header_at = at
    choice = db.query(ZkWebOnlyChoice).filter(ZkWebOnlyChoice.user_id == user_id).with_for_update().first()
    if choice is None:
        db.add(ZkWebOnlyChoice(user_id=user_id, first_fetch_at=at))
    elif choice.first_fetch_at is not None and choice.first_fetch_at > at:
        choice.first_fetch_at = at
    db.commit()
    return stored


def wait_state(db, user_id, stored: Optional[str], at: datetime) -> str:
    """converted, judged first, whatever the setting; then off, while CRYPTO_REWRAP sets no first key up (the
    administrator-run value included, which no run of this release starts); then ready or waiting."""
    from app.core import pq_wrap_marker
    if pq_wrap_marker.is_newer_envelope(stored):
        return CONVERTED
    if rewrap_setting() != FIRST_KEYS_SETTING:
        return OFF
    return READY if wait_has_passed(db, user_id, at) else WAITING


def every_fetch_listed_new(db, user_id) -> bool:
    """No fetch recorded, or every one listed the new format."""
    from sqlalchemy import or_
    from app.core.models import ZkEnvelopeFetch
    return (db.query(ZkEnvelopeFetch.id)
            .filter(ZkEnvelopeFetch.user_id == user_id,
                    or_(ZkEnvelopeFetch.last_without_header_at.isnot(None), ZkEnvelopeFetch.last_listed_v2.is_(False)))
            .first()) is None


def envelope_wait(db, user_id, at: datetime) -> dict:
    """The person's wait, as GET /ecc/keys/envelope-wait answers it."""
    from app.core.models import UserKeyPair, ZkEnvelopeFetch, ZkWebOnlyChoice
    pair = db.query(UserKeyPair).filter(UserKeyPair.user_id == user_id).first()
    state = wait_state(db, user_id, pair.encrypted_private_key if pair is not None else None, at)
    choice = db.get(ZkWebOnlyChoice, user_id)
    fetches = (db.query(ZkEnvelopeFetch).filter(ZkEnvelopeFetch.user_id == user_id)
               .order_by(ZkEnvelopeFetch.last_fetch_at.desc(), ZkEnvelopeFetch.id).all())
    # The first fetch is said only while a fetch is recorded: the row is also made by a web-only statement.
    first = choice.first_fetch_at if choice is not None and fetches else None
    ends = None
    if state == WAITING and first is not None:
        ends = max([first] + [f.last_without_header_at for f in fetches if f.last_without_header_at is not None]) + WAIT
    return {
        "state": state,
        "first_fetch_at": _iso(first),
        "wait_ends_at": _iso(ends),
        "web_only_offered": state == WAITING and every_fetch_listed_new(db, user_id),
        "web_only_chosen_at": _iso(choice.web_only_chosen_at if choice is not None else None),
        "clients": [{"client_id": str(f.id), "kind": f.client_kind, "name": f.client_name or "",
                     "last_fetch_at": _iso(f.last_fetch_at), "reads_new_format": bool(f.last_listed_v2)}
                    for f in fetches],
    }


def never_given_a_number(db, user_id) -> bool:
    """Whether the person was never given a post-quantum key number: no key listed, removed or retired."""
    from app.core.models import UserKeyComponent, UserKeyGeneration
    numbers = (db.query(UserKeyGeneration.last_generation)
               .filter(UserKeyGeneration.user_id == user_id, UserKeyGeneration.key_suite_id == SUITE_ID).first())
    if numbers is not None and numbers[0] > 0:
        return False
    return db.query(UserKeyComponent.id).filter(UserKeyComponent.user_id == user_id).first() is None


def refuse_a_first_envelope(db, user_id, at: datetime, order) -> None:
    """For a write of the new envelope format over an envelope that is not of it, under the account row lock: when it
    is the account's first (conventions.first_envelope: never given a hybrid key number, and the write retires
    nothing, which no caller of this release does), the refusals of ``order`` that hold, the first that holds
    answering: pq-key-waiting while the person's 30 days have not passed, pq-key-writes-off while CRYPTO_REWRAP
    makes no first keys. An envelope the server cannot read as a known form is not of the new format: it is taken
    as before."""
    if not never_given_a_number(db, user_id):
        return
    for reason in order:
        if reason == "pq-key-waiting" and not wait_has_passed(db, user_id, at):
            raise HybridKeyRefusal(reason)
        if reason == "pq-key-writes-off" and rewrap_setting() != FIRST_KEYS_SETTING:
            raise HybridKeyRefusal(reason)


def register_first_envelope(db, user_id, envelope: Optional[str], at: datetime) -> None:
    """POST /ecc/keys/register stores the account's first envelope: one of the new format waits, as any first one
    does, for the person's 30 days and for the setting that makes first keys; looked at under the account row lock,
    which the registration's insert then commits under. In the contract's order for that route: pq-key-writes-off,
    then pq-key-waiting."""
    from app.core import pq_wrap_marker
    if not pq_wrap_marker.is_newer_envelope(envelope):
        return
    lock_account(db, user_id)
    refuse_a_first_envelope(db, user_id, at, ("pq-key-writes-off", "pq-key-waiting"))


# ------------------------------------------------------------------------------ the account's own statements

OP_ACCOUNT_STATEMENT = 0x08
OP_ENVELOPE_RETIRE = 0x0A
ACCOUNT_OPS = {"account_statement": OP_ACCOUNT_STATEMENT, "envelope_retire": OP_ENVELOPE_RETIRE}
# The second sentences of two key-proof refusals: for the account's own operations, which name no vault key.
ACCOUNT_PROOF_FAILED = "The proof that you hold your account's key did not check out. Try again."
ACCOUNT_PROOF_REQUIRED = (
    "This change needs proof that you hold your account's key, which this version of the app cannot give. Reload the "
    "page. In DockVault Desktop, use the web app until the app is updated.")
WEB_ONLY, KIT_ACKNOWLEDGED, VERIFIED = "web-only", "kit-acknowledged", "verified"
# The forms of a statement that this release does not take yet: refused as by a server without the route, before
# any challenge is spent.
NOT_TAKEN_YET = ("failed", "failure-closed", "link-wrap", "verified-link")


def proof_failed(why: str = "bad_proof"):
    """The one refusal of a proof that fails; ``why`` is the short reason the retire form's audit row names
    (no_live_challenge, expired or bad_proof, the reasons of the replace form's), never told to the caller."""
    from app.services.zk_key_proof import KeyProofRefusal
    refused = KeyProofRefusal("zk-key-proof-failed", ACCOUNT_PROOF_FAILED)
    refused.why = why
    return refused


def issue_account_challenge(db, user_id, op: int, at: datetime) -> dict:
    """A challenge for one of the account's own proofs (0x08 or 0x0A), stored in the account table, single use,
    300 seconds: its server key sealed at rest, no challenge sealed to a key."""
    from app.core.models import UserKeyPair, ZkAccountChallenge
    from app.core.security import encrypt_secret
    from app.services import zk_key_proof
    lock_account(db, user_id)
    if db.query(UserKeyPair).filter(UserKeyPair.user_id == user_id).first() is None:
        raise HybridKeyRefusal("no-encryption-key")
    _drop_expired_challenges(db, user_id, at)
    server_private_pem, server_public_pem, nonce_b64 = _crypto(zk_key_proof.generate_challenge)
    challenge_id = uuid.uuid4()
    db.add(ZkAccountChallenge(id=challenge_id, user_id=user_id, op=op,
                              server_private_key_sealed=encrypt_secret(server_private_pem), nonce=nonce_b64,
                              expires_at=at + timedelta(seconds=CHALLENGE_LIFETIME), created_at=at))
    db.commit()
    return {"challenge_id": str(challenge_id), "server_ephemeral_public_key": server_public_pem, "nonce": nonce_b64,
            "expires_in": CHALLENGE_LIFETIME}


def consume_account_challenge(db, user_id, challenge_id: str, op: int, at: datetime) -> dict:
    """Under the account row's lock, then the challenge row's (the house order): a live challenge of the caller's,
    issued for ``op``; then it is deleted, and the deletion committed, before the proof is checked. No challenge,
    another person's, an expired one and one of another operation are one refusal; an account that went meanwhile is
    account-gone."""
    from app.core.models import ZkAccountChallenge
    from app.core.security import SecretPurpose, decrypt_secret_strict
    lock_account(db, user_id)
    row = (db.query(ZkAccountChallenge).filter(ZkAccountChallenge.id == uuid.UUID(challenge_id))
           .with_for_update().first())
    if row is None or row.user_id != user_id:
        raise proof_failed("no_live_challenge")
    if at >= row.expires_at:
        raise proof_failed("expired")
    if row.op != op:
        raise proof_failed("no_live_challenge")
    try:
        captured = {"server_private_pem": decrypt_secret_strict(row.server_private_key_sealed,
                                                                SecretPurpose.ACCOUNT_CHALLENGE_KEY, row=str(row.id))}
    except ValueError:
        captured = None
    captured = captured and {**captured, "challenge_id": str(row.id), "nonce": row.nonce, "op": op}
    db.delete(row)
    db.commit()
    if captured is None:
        raise proof_failed("no_live_challenge")
    return captured


def account_transcript(*, op: int, challenge_id, nonce_b64: str, user_id, identity_public_key: str,
                       body: bytes) -> bytes:
    """T of 14.3 (and of 14.5 under 0x0A): SHA-256 over its fields joined by 0x00 bytes."""
    from app.services import zk_key_proof
    nonce = base64.b64decode(nonce_b64, validate=True)
    return hashlib.sha256(b"\x00".join([
        zk_key_proof.PROOF_LABEL, bytes([op]), str(challenge_id).encode("ascii"), nonce, str(user_id).encode("ascii"),
        zk_key_proof.point_sha256(identity_public_key), hashlib.sha256(body).digest()])).digest()


def check_identity(captured: dict, user_id, identity_public_key: str, raw: bytes, identity_mac: bytes) -> None:
    """The identity MAC over the body exactly as it arrived; any failure is the one refusal."""
    from app.services import zk_key_proof
    try:
        digest = _crypto(lambda: account_transcript(
            op=captured["op"], challenge_id=captured["challenge_id"], nonce_b64=captured["nonce"], user_id=user_id,
            identity_public_key=identity_public_key, body=raw))
        expected = _crypto(lambda: zk_key_proof.expected_mac(zk_key_proof.ROLE_IDENTITY, captured["server_private_pem"],
                                                             identity_public_key, digest))
    except (ValueError, binascii.Error):
        raise proof_failed() from None
    if not hmac.compare_digest(expected, identity_mac):
        raise proof_failed()


def statement_form(value: dict) -> str:
    """The statement's form, once its body passed the signed body check: its keys exactly the form's. A body that is
    not one of the forms is malformed."""
    from app.services.signed_bodies import is_uuid
    from app.services.zk_key_proof import malformed
    statement = value.get("statement")
    if statement == WEB_ONLY and set(value) == {"statement"}:
        return WEB_ONLY
    if statement == KIT_ACKNOWLEDGED and set(value) == {"statement", "component_ids"}:
        ids = value["component_ids"]
        if ids and all(is_uuid(i) for i in ids) and len(set(ids)) == len(ids):
            return KIT_ACKNOWLEDGED
    elif statement in NOT_TAKEN_YET or statement == VERIFIED:
        return statement
    raise malformed("the body is not one of the forms of an account statement")


def take_statement(db, user_id, username, form: str, value: dict, captured: dict, raw: bytes, identity_mac: bytes,
                   at: datetime) -> dict:
    """The statement's transaction, under the account row lock: the identity proof, then what the form may do."""
    from app.core.models import UserKeyComponent, UserKeyPair, ZkWebOnlyChoice
    lock_account(db, user_id)
    pair = db.query(UserKeyPair).filter(UserKeyPair.user_id == user_id).first()
    if pair is None:
        raise proof_failed()
    check_identity(captured, user_id, pair.public_key, raw, identity_mac)
    if form == WEB_ONLY:
        choice = db.query(ZkWebOnlyChoice).filter(ZkWebOnlyChoice.user_id == user_id).with_for_update().first()
        if choice is None or choice.web_only_chosen_at is None:
            # Offered only while the person waits and every recorded fetch said it reads the new format.
            if wait_state(db, user_id, pair.encrypted_private_key, at) != WAITING \
                    or not every_fetch_listed_new(db, user_id):
                raise HybridKeyRefusal("web-only-not-offered")
            if choice is None:
                db.add(ZkWebOnlyChoice(user_id=user_id, first_fetch_at=at, web_only_chosen_at=at))
            else:
                choice.web_only_chosen_at = at
    else:
        named = [uuid.UUID(i) for i in value["component_ids"]]
        rows = (db.query(UserKeyComponent).filter(UserKeyComponent.id.in_(named))
                .order_by(UserKeyComponent.id).with_for_update().all())
        if len(rows) != len(named) or any(row.user_id != user_id or row.status != ACTIVE for row in rows):
            raise HybridKeyRefusal("not-own-component")
        for row in rows:
            if row.kit_acknowledged_at is None:
                row.kit_acknowledged_at = at
    after_commit.later(db, STATEMENT_AUDIT, {"user_id": str(user_id), "username": username, "statement": form})
    db.commit()
    return {"result": "accepted"}


# ---------------------------------------------------------------------------------- the envelope's replacement

def replace_envelope(db, user_id, envelope: str, replaces: Optional[str], keeps: list, at: datetime,
                     named_nothing: bool = False) -> dict:
    """The replacement's transaction (PUT /ecc/keys/private, the replace form), once its proof passed: under the
    account row lock, then the person's keys', the checks in the contract's order, every one on rows read under
    those locks. ``replaces`` names the stored bytes the page read, and ``named_nothing`` says the write named none
    because none was stored when it was read, which an envelope stored since makes envelope-changed; an older form
    over an envelope of the new format
    says the page is older than the data; every key in use or waiting is in ``keeps``; and an account's first
    envelope of the new format (conventions.first_envelope: never given a key number, the stored envelope older,
    nothing retired) waits for the person's 30 days and for the setting that makes first keys."""
    from fastapi import HTTPException
    from app.core import pq_wrap_marker
    from app.core.models import UserKeyComponent, UserKeyPair
    lock_account(db, user_id)
    pair = db.query(UserKeyPair).populate_existing().filter(UserKeyPair.user_id == user_id).first()
    if pair is None:
        raise HTTPException(status_code=404, detail="No encryption key is set up for this account.")
    stored = pair.encrypted_private_key
    if replaces is not None and envelope_sha256(stored) != replaces:
        raise HybridKeyRefusal("envelope-changed")
    if named_nothing and stored is not None:
        # The write named nothing because nothing was stored when it was read; one stored since is not what it
        # replaces.
        raise HybridKeyRefusal("envelope-changed")
    newer_stored, newer_written = pq_wrap_marker.is_newer_envelope(stored), pq_wrap_marker.is_newer_envelope(envelope)
    if newer_stored and not newer_written:
        raise HybridKeyRefusal("envelope-form-older")
    held = (db.query(UserKeyComponent)
            .filter(UserKeyComponent.user_id == user_id, UserKeyComponent.status.in_((PENDING, ACTIVE)))
            .order_by(UserKeyComponent.id).with_for_update().all())
    kept = set(keeps)
    if any(row.id not in kept for row in held):
        raise HybridKeyRefusal("components-not-kept")
    # Only an envelope of the newer form holds a key's seed: an older one that says it keeps a key does not.
    if kept and not newer_written:
        raise HybridKeyRefusal("components-not-kept")
    if newer_written and not newer_stored:
        refuse_a_first_envelope(db, user_id, at, ("pq-key-waiting", "pq-key-writes-off"))
    pair.encrypted_private_key = envelope
    pair.updated_at = datetime.now(timezone.utc)
    db.commit()
    return {"ok": True, "message": "Encryption passphrase updated.", "envelope_sha256": envelope_sha256(envelope)}


# -------------------------------------------------------------------------- an envelope write that retires keys

RETIRE_BODY_KEYS = ("encrypted_private_key", "replaces", "keeps", "retires", "lost_vaults", "gives_up")
LOST_NUMBER_KEYS = ("epochs", "generations")
# How often the locks are taken again while the set of vaults grows under them, before the write answers busy.
RETIRE_LOCK_TRIES = 5


def names_keys_to_retire(raw: bytes) -> bool:
    """Whether an envelope write is of the retire form: a JSON object whose ``retires`` names something. A body
    that is not such an object is the replace form's to answer."""
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    return isinstance(value, dict) and value.get("retires") not in (None, [], "", {}, 0, False)


def read_retire_body(raw: bytes) -> dict:
    """The retire form's body, read as signed (key-proof design, 14.5): compact JSON with exactly its six keys in
    their order, a key to retire, no key both kept and retired, and ``gives_up`` null or one of those it retires.
    Checked before any challenge is looked up, so a request of the wrong shape spends nothing."""
    from app.services import signed_bodies
    from app.services.zk_key_proof import malformed
    value = signed_bodies.value_of(raw)
    if value is None or tuple(value) != RETIRE_BODY_KEYS or not value["retires"]:
        raise malformed("the body is not the signed body of an envelope write that retires a key")
    if set(value["keeps"]) & set(value["retires"]):
        raise malformed("the body names a key both to keep and to retire")
    if value["gives_up"] is not None and value["gives_up"] not in value["retires"]:
        raise HybridKeyRefusal("gives-up-not-retired")
    return value


def loss_set(entries) -> set:
    """A list of vaults lost as the server compares it: a set of (vault id, ``epochs`` or ``generations``, number)."""
    return {(str(entry["vault_id"]), kind, int(number)) for entry in entries for kind in LOST_NUMBER_KEYS
            if kind in entry for number in entry[kind]}


def retire_decision(value: dict, stored_sha256: Optional[str], stored_newer: bool, components: dict, lost) -> None:
    """What an envelope write that retires keys may do, decided under the locks once its proof passed, the first
    check that fails giving the answer: ``replaces`` names the envelope stored now, or null while none is
    (envelope-changed); an older form over an envelope of the newer one (envelope-form-older); ``gives_up`` is the
    caller's key in use (gives-up-not-in-use); every other key retired is the caller's waiting key (key-in-use);
    every key of the caller's in use or waiting is kept or retired, and a key is kept only in an envelope of the newer
    form (components-not-kept); and the vaults lost. ``components`` holds the caller's keys, {id: status}, as read
    under the locks; ``lost()`` gives the vaults that giving up the caller's key in use loses, asked only when the
    write gives it up. Both lists are compared as sets of (vault, kind, number), never as a count: where the server's
    set is not empty an empty list asks for the confirmation (loss-confirmation-required); otherwise the two are the
    same set (loss-list-differs)."""
    replaces = value["replaces"]
    if (replaces is None) != (stored_sha256 is None) or (
            replaces is not None and not hmac.compare_digest(replaces, stored_sha256)):
        raise HybridKeyRefusal("envelope-changed")
    written_newer = pq_wrap_marker.is_newer_envelope(value["encrypted_private_key"])
    if stored_newer and not written_newer:
        raise HybridKeyRefusal("envelope-form-older")
    gives_up = value["gives_up"]
    if gives_up is not None and components.get(gives_up) != ACTIVE:
        raise HybridKeyRefusal("gives-up-not-in-use")
    if any(key != gives_up and components.get(key) != PENDING for key in value["retires"]):
        raise HybridKeyRefusal("key-in-use")
    named = set(value["keeps"]) | set(value["retires"])
    if any(status in (ACTIVE, PENDING) and key not in named for key, status in components.items()):
        raise HybridKeyRefusal("components-not-kept")
    # Only an envelope of the newer form holds a key's seed: an older one that says it keeps a key does not.
    if value["keeps"] and not written_newer:
        raise HybridKeyRefusal("components-not-kept")
    found = loss_set(lost()) if gives_up is not None else set()
    confirmed = loss_set(value["lost_vaults"])
    if found and not confirmed:
        raise HybridKeyRefusal("loss-confirmation-required")
    if confirmed != found:
        raise HybridKeyRefusal("loss-list-differs")


def _lost_vaults(db, user_id) -> list:
    """What giving up the person's key in use loses, read under the locks (the loss read's own function)."""
    from app.services import key_loss
    return key_loss.lost_vaults(db, user_id)


def look_ahead(db, user_id) -> None:
    """Before the locks of a write that gives up a key: the loss's questions asked once and their answer thrown away,
    so that what they read is in the database's memory when they are asked again under the locks, which are then held
    for less time. It takes one of the loss reads' places while it reads (key_loss.look_ahead): with none free,
    hash_slots.Busy, the vault's busy answer, before anything is written. Writes nothing; its transaction is ended
    here, before the write's own begins."""
    from app.services import key_loss
    try:
        key_loss.look_ahead(db, user_id)
    finally:
        db.rollback()


def retire_envelope(db, user_id, username: str, value: dict, raw: bytes, captured: dict, identity_mac: bytes,
                    at: datetime) -> dict:
    """The retire form's transaction (PUT /ecc/keys/private), once its challenge was spent: the locks of
    kept_rows.lock_for_giving_up, taken again while the set of vaults grows under them; the identity proof over the
    body as it arrived; ``retire_decision`` on rows read under those locks; then the rows sealed to the keys retired
    are kept or deleted, the keys retired by an UPDATE, the envelope stored and the audit rows added
    (``record_retirement``), in one commit."""
    from fastapi import HTTPException
    from app.core import deadlock_retry
    from app.core.models import UserKeyComponent, UserKeyPair
    from app.services import kept_rows
    retires = [uuid.UUID(key) for key in value["retires"]]
    for _ in range(RETIRE_LOCK_TRIES):
        try:
            kept_rows.lock_for_giving_up(db, user_id, retires)
        except kept_rows.VaultSetGrew:
            continue
        break
    else:
        raise deadlock_retry.DeadlockedTooOften()
    pair = db.query(UserKeyPair).populate_existing().filter(UserKeyPair.user_id == user_id).first()
    if pair is None:
        raise HTTPException(status_code=404, detail="No encryption key is set up for this account.")
    check_identity(captured, user_id, pair.public_key, raw, identity_mac)
    components = {str(row.id): row.status
                  for row in db.query(UserKeyComponent).filter(UserKeyComponent.user_id == user_id).all()}
    stored = pair.encrypted_private_key
    retire_decision(value, envelope_sha256(stored), pq_wrap_marker.is_newer_envelope(stored), components,
                    lambda: _lost_vaults(db, user_id))
    rows = kept_rows.give_up(db, user_id, retires, at)
    pair.encrypted_private_key = value["encrypted_private_key"]
    pair.updated_at = datetime.now(timezone.utc)
    record_retirement(db, user_id, username, value, rows)
    db.commit()
    return {"ok": True, "message": "Encryption key saved.", "envelope_sha256": envelope_sha256(value[
        "encrypted_private_key"]), "retired": rows["retired"]}
