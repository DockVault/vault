"""
ECC Router - FastAPI router for ECC Zero-Trust encryption endpoints
Implements ECC P-384 based key management and vault wrapping.
"""
from fastapi import Depends, HTTPException, status, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm.exc import StaleDataError
from pydantic import BaseModel, Field, StrictBool
from typing import Any, Dict, Optional, List
from dataclasses import dataclass
import hashlib
import base64
import os
import json
import uuid
from app.api.route import api_router
from app.core.admin_power import acts_as_admin
from app.core import contacts
from app.core.database import get_db
from app.core.models import User, Vault, UserKeyPair, VaultMemberKey, VaultMemberIndexKey, ZKShareInvite, ECCRegistrationChallenge, ECCKeyUpdateChallenge, vault_members
from app.core.models import VaultKeyProof, ZkKeyProofChallenge
from app.core.security import SecretPurpose, decrypt_secret_strict, encrypt_secret
from app.services import ecc_pop, ecc_update_pop
from app.services import name_index_keys
from app.services import zk_key_proof
from app.services.hybrid_keys import HybridKeyRefusal
from app.core import fixed_step_up
from app.core.second_factor_actions import OWNER_KEY_RESET
from app.services import zk_notices
from app.core import envelope_hold
from app.services.ecc_crypto_service import ECCCryptoService
from app.services.audit_logger import AuditLogger
from app.core.rate_limiter import rate_limiter as _rate_limiter, retry_after_seconds
from app.core.endpoint_permissions import check_endpoint_permission, require_endpoint_permission
from app.core.temp_scope import (
    require_vault_cap, enforce_vault, is_scoped, has_scoped_vault_cap, effective_vault_caps,
)
# The vault_member_keys table holds two different kinds of row -- a wrapped team PRIVATE key
# (hierarchical) and a wrapped DEK (direct) -- and wrapping_algorithm is the only thing that
# tells them apart. Every query that touches one kind MUST filter on it, by membership rather
# than equality, so a next-generation label is not silently invisible.
from app.core.key_wrap_algorithms import (
    DIRECT_DEK_ALGO,
    DIRECT_DEK_ALGOS,
    NAME_INDEX_ALGO,
    classify as _classify_algo,
)
from app.core.zk_temp_access import (
    TEAMPRIV_ALGO,
    TEAMPRIV_ALGOS,
    TEMP_ZK_KEY_ACCESS_DENIED,
    may_release_private_envelope,
    may_release_vault_key,
)
from cryptography.hazmat.primitives import serialization
from datetime import datetime, timezone, timedelta

router = api_router(tags=["ECC - Elliptic Curve Cryptography"])
# A session: an Authorization header, or the web app's session cookie (app/core/session_cookie.py).
from app.core.session_cookie import SessionBearer  # noqa: E402
security_scheme = SessionBearer()

# The owner reset's step-up: fixed in code, so the admin's matrix cannot switch it off (it needs the owner's
# second factor whenever one is enrolled). Registered at import so the boot contract sees it guarded.
_owner_reset_step_up = fixed_step_up.guard(OWNER_KEY_RESET)


# =============================================================================
# Pydantic Models
# =============================================================================

class RegistrationPoP(BaseModel):
    """Proof-of-possession for key registration: the challenge id + the client's ECDH
    key-confirmation MAC over (nonce || public_key). See app/services/ecc_pop.py."""
    challenge_id: str
    mac: str


class KeypairRegisterRequest(BaseModel):
    """Request to register user's public key."""
    public_key: str = Field(..., description="PEM-encoded ECC P-384 public key")
    encrypted_private_key: Optional[str] = None  # Password-encrypted for recovery
    key_salt: Optional[str] = None  # Salt for password-derived encryption
    key_iterations: int = 600000  # PBKDF2 iterations
    pop: Optional[RegistrationPoP] = None  # ECDH key-confirmation proof-of-possession


class KeypairRegisterResponse(BaseModel):
    """Response after registering public key."""
    message: str
    user_id: str
    fingerprint: str
    key_id: str


class PublicKeyResponse(BaseModel):
    """Response with user's public key info."""
    user_id: str
    public_key: Optional[str] = None
    fingerprint: Optional[str] = None
    has_keypair: bool = False


class DecompressPointRequest(BaseModel):
    """Request to decompress an ECC point."""
    # A compressed P-384 point is 49 bytes (~68 chars base64); cap the field so an authenticated
    # caller can't post an unbounded body to force a large allocation before validation.
    compressed_point: str = Field(..., max_length=256, description="Base64-encoded compressed point")
    curve: str = Field(default="P-384", max_length=16, description="ECC curve name")


class DecompressPointResponse(BaseModel):
    """Response with decompressed point."""
    uncompressed_point: str = Field(..., description="Base64-encoded uncompressed point")


class VaultKeysResponse(BaseModel):
    """Response with encrypted vault keys."""
    vault_id: str
    mode: str
    has_access: bool
    wrapped_dek: Optional[str] = None  # DEK wrapped to the caller (direct) or to the team pubkey (hierarchical)
    ephemeral_public_key: Optional[str] = None
    # DEK epoch of the returned wrapped_dek, and the vault's CURRENT epoch. A
    # version-aware client uses key_version to decrypt old files and current_dek_version
    # to know which epoch new uploads must use. Both default to 1, so a legacy client
    # (which ignores these fields) keeps working against a never-rotated vault.
    key_version: Optional[int] = None
    current_dek_version: int = 1
    # The account this row was selected for, echoed so a reader binding the recipient into a
    # transcript has an authenticated source for it rather than reconstructing it from local
    # state whose population order it would have to reason about.
    #
    # Nothing consumes this yet, deliberately: the transcript that needs it belongs to a
    # format whose reader ships before its writer, and an authenticated field has to be
    # available on the server for a while before a client may depend on it.
    recipient_user_id: Optional[str] = None
    # Hierarchical mode only: the team PUBLIC key, the caller's wrap of the team PRIVATE key
    # (to unwrap with their identity key), its ephemeral, and the team-keypair epoch the DEK
    # above was wrapped under. The client unwraps team_priv (@ team_key_version) then the DEK.
    # All null in direct mode. `mode` is ADVISORY — the crypto fails closed regardless.
    team_public_key: Optional[str] = None
    wrapped_team_privkey: Optional[str] = None
    team_ephemeral_public_key: Optional[str] = None
    team_key_version: Optional[int] = None
    # True when a member was removed (revoke / reconciler sweep / offboarding blacklist) WITHOUT
    # a DEK rotation — a manager should rotate the vault key for forward secrecy on new content.
    # Derived, so it clears automatically once a rekey advances the epoch. Only reported to a
    # caller who holds a key (the no-access response leaves it at the default).
    rekey_owed: bool = False
    # The key-proof material of the returned epoch, for a caller who holds a key (see
    # _key_proof_view): {"state": "set" | "missing" | "team", ...}. The sealed proof key is included
    # only for a caller who may manage the vault, the only callers who run a key change; other
    # members check their key against `dek_check`. None for a caller without a key.
    key_proof: Optional[Dict[str, Any]] = None


# =============================================================================
# Dependencies
# =============================================================================

async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security_scheme),
    db: Session = Depends(get_db)
) -> User:
    """
    Dependency to get the current authenticated user for the /ecc ZK-crypto plane.

    SECURITY: this MUST enforce the exact same hardening as the rest of the
    API, otherwise the ZK crypto mutators (grant/revoke/rekey/retire/register) are a weaker
    authentication surface than a plain vault write. The previous bespoke implementation only
    did verify_access_token + user lookup + is_active — it OMITTED the token denylist, the
    durable ActiveSession.revoked check, temp-session is_active/grace validation, the
    account_locked check, and attach_scope (temp-credential least-privilege). So a
    logged-out / revoked / locked JWT drove crypto mutations until it expired, and an
    admin-minted, tightly-scoped temp credential acted as a full Manager on every ZK vault.

    We now delegate to the ONE hardened dependency (api_server.get_current_user) so there is a
    single source of truth for authentication. The import is LAZY (inside the function body)
    because api_server imports this module at load time to mount the router
    (api_server.include_router(ecc_router)); a module-level import would be circular. By
    request time api_server is fully loaded, so the lazy import is a cheap dict lookup.
    """
    from app.api.api_server import get_current_user as _hardened_get_current_user
    return await _hardened_get_current_user(credentials, db)


# =============================================================================
# Membership / authorization helpers (the ZK DEK layer)
# =============================================================================
# Window during which a freshly-granted wrapped DEK is exempt from the orphan
# reconciler. ZK sharing happens in two steps (wrap the DEK, then grant authz) and
# uploads can race a rotation, so a key that is briefly "active but not yet a
# vault_members row" is normal. Only keys orphaned for longer than this — the
# hallmark of a revoke that removed authz but failed to drop the crypto key — are
# swept. Comfortably longer than any share/upload round-trip (and than the test suite).
ZK_ORPHAN_GRACE_SECONDS = 300


def _is_owner_or_admin(vault: Vault, user: User) -> bool:
    if getattr(vault, "room_id", None) is not None:
        return False    # a secure room's vault: the room decides (app/core/rooms.py)
    # As api_server._is_vault_owner_or_admin: not a temporary administrator on a personal deployment.
    from app.core import run_admins
    return str(vault.owner_id) == str(user.id) or run_admins.rules_others_vaults(user)


def _member_row(db: Session, vault_id, user_id):
    return db.execute(
        select(vault_members.c.manage_permission).where(
            vault_members.c.vault_id == vault_id,
            vault_members.c.user_id == user_id,
        )
    ).first()


def _is_member(db: Session, vault: Vault, user_id) -> bool:
    """True if user_id is the owner or has a direct vault_members row. ZK vaults
    cannot be shared to groups (a group has no key), so direct membership + owner
    is the complete access set — no group fan-out to consider here."""
    if str(vault.owner_id) == str(user_id):
        return True
    return _member_row(db, vault.id, user_id) is not None


def _can_manage_vault(db: Session, vault: Vault, user: User) -> bool:
    """Owner, global admin, or a Manager (member with manage_permission). Mirrors
    api_server._can_manage_vault so the security-critical rekey is gated no weaker
    than a plain permission change on /vaults. Nobody, for a secure room's vault."""
    if getattr(vault, "room_id", None) is not None:
        return False
    if _is_owner_or_admin(vault, user):
        return True
    row = _member_row(db, vault.id, user.id)
    return bool(row and row.manage_permission)


def _reaches_vault(db: Session, vault: Optional[Vault], user_id) -> bool:
    """True if `user_id` has any relationship to `vault`: its owner, a direct member, or the holder of
    any wrapped-key row for it, active or revoked.

    The key routes answer a caller with none the same 403 whether or not the vault exists, so they do
    not confirm a vault's existence -- or its key topology -- to a stranger. A revoked member still
    reaches it: the revoke flow reads the answer "has_access false". can_access_vault is deliberately
    not used: a zero-knowledge member is tracked by their key row, not necessarily a vault_members row."""
    return vault is not None and (
        _is_member(db, vault, user_id)
        or db.query(VaultMemberKey.id).filter(
            VaultMemberKey.vault_id == vault.id,
            VaultMemberKey.user_id == user_id,
        ).first() is not None
    )


def _age_seconds(ts) -> Optional[float]:
    """Seconds since a stored timestamp, tolerating both naive (model default
    datetime.utcnow) and aware (datetime.now(timezone.utc)) values that coexist in
    this table. Returns None when unknown so callers can treat it conservatively."""
    if ts is None:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - ts).total_seconds()


def _reconcile_orphan_member_keys(db: Session, vault: Vault) -> bool:
    """DIVERGENCE-2 reconciler: deactivate any ACTIVE wrapped DEK held by a user who
    is no longer a member of the vault (and isn't the owner). This closes the legacy
    best-effort-revoke hole where DELETE /vaults/{id}/permissions removed authz but the
    matching VaultMemberKey was left active — letting a removed user still fetch and
    unwrap their DEK via GET /ecc/vaults/{id}/keys.

    Deliberately conservative: it ONLY removes keys orphaned for longer than
    ZK_ORPHAN_GRACE_SECONDS (so an in-flight share — wrap-then-grant — or a key minted
    seconds ago is never swept), and it NEVER touches the inverse case (a member with no
    key yet = a pending share). Called on vault-open (get_vault_keys / member-keys) and
    before a rekey computes its target set. Returns True if anything changed."""
    rows = db.query(VaultMemberKey).filter(
        VaultMemberKey.vault_id == vault.id,
        VaultMemberKey.is_active == True,  # noqa: E712
    ).all()
    changed = False
    for mk in rows:
        if str(mk.user_id) == str(vault.owner_id):
            continue
        if _is_member(db, vault, mk.user_id):
            continue
        age = _age_seconds(mk.granted_at)
        if age is None or age < ZK_ORPHAN_GRACE_SECONDS:
            continue  # too fresh to be a confirmed orphan — leave it
        mk.is_active = False
        mk.revoked_at = datetime.now(timezone.utc)
        changed = True
    if changed:
        db.commit()
    return changed


def _audit_zk(db: Session, actor: User, action: str, *, resource_id,
              resource_type: str = "vault", details: Optional[dict] = None,
              status: str = "success") -> None:
    """Best-effort audit row for a /ecc ZK-crypto mutation.

    Called AFTER the mutation has committed (AuditLogger.log_action commits its own row), so a
    failure to record the audit never rolls back or 500s the crypto change it documents — it
    only drops the audit entry. The /ecc plane previously wrote ZERO audit rows, a forensic
    blind spot for the security-critical key grant / revoke / rekey / retire / register
    operations (standard vault create/delete are audited)."""
    try:
        AuditLogger(db).log_action(
            action=action,
            status=status,
            user=actor,
            resource_type=resource_type,
            resource_id=str(resource_id),
            details=details or None,
        )
    except Exception:  # noqa: BLE001 — audit must never break the mutation it records
        db.rollback()


# Per-user sliding-window throttles for the /ecc key endpoints, so the key-management plane
# can't be driven as a brute-force / key-enumeration engine. Limits are generous — far above
# any legitimate interactive rate — and keyed per user. Fail OPEN on a Redis outage (these are
# availability-sensitive crypto operations, not an auth gate) — check_rate_limit's default.
_ECC_RATELIMIT = {
    "register": (15, 60),      # a user registers a keypair once (idempotent); no burst is legit
    "public_key": (100, 60),   # resolving recipients' keys while sharing to a team
    "mutate": (400, 60),       # grant / revoke / rekey / retire
    "decompress": (200, 60),   # point-format conversion during key ops (bounded compute)
    # Replacing the private-key envelope. Separate buckets from "register" so exhausting one
    # cannot lock out the other, and deliberately generous against legitimate use (a passphrase
    # change or a recovery restore is rare) while tight against guessing: combined with one-time
    # consumption, an attacker gets at most 10 proof attempts per 15 minutes, each needing a fresh
    # issuance, against a 256-bit MAC.
    "key_update_challenge": (10, 900),
    "key_update": (10, 900),
    # Key-proof challenges, one per guarded key change. As generous as the mutations they precede: a
    # bulk share asks for one per person, in parallel. Each attempt at a proof needs a fresh challenge,
    # and every attempt is recorded, so this bounds guessing even when the limiter fails open.
    "key_proof_challenge": (400, 60),
    # Asking for, and entering, the code that releases the encryption-key envelope during the hold after an
    # administrator changed the account's sign-in details. Each code also dies after three wrong guesses.
    "envelope_hold": (10, 900),
}


def _ecc_rate_limit(user: User, bucket: str) -> None:
    limit, window = _ECC_RATELIMIT[bucket]
    allowed, _, reset = _rate_limiter.check_rate_limit(
        identifier=str(user.id), limit=limit, window=window, prefix=f"ecc:{bucket}")
    if not allowed:
        import time as _time
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many key-management requests; please slow down.",
            headers={"Retry-After": str(retry_after_seconds(reset, window))},
        )


def _manages_any_vault(db: Session, user: User) -> bool:
    """True if the user is a global admin, owns any vault, or is a Manager (manage_permission)
    of any vault — i.e. is a potential SHARER who could legitimately add a member to some vault.
    Scopes the public-key lookup so it is not a has-a-keypair enumeration oracle for arbitrary
    accounts. Does NOT break onboarding: the browser share/rekey flows always run as a manager
    of the vault they're sharing, and they fetch a not-yet-member recipient's key from here."""
    # A SCOPED temp credential is confined to its scope, NOT the underlying admin's blanket
    # role/ownership: it counts as a potential sharer (and may look up a recipient's public key) only
    # if it actually holds a permissions-management capability on some granted vault. This stops the
    # public-key lookup from being a has-a-keypair enumeration oracle any scoped credential could sweep.
    if is_scoped(user):
        return has_scoped_vault_cap(user, "vault.change_permissions")
    if acts_as_admin(user):
        return True
    if db.query(Vault.id).filter(Vault.owner_id == user.id).first():
        return True
    row = db.execute(
        select(vault_members.c.vault_id).where(
            vault_members.c.user_id == user.id,
            vault_members.c.manage_permission == True,  # noqa: E712
        )
    ).first()
    return row is not None


# =============================================================================
# Utility Endpoints
# =============================================================================

@router.post("/decompress-point", response_model=DecompressPointResponse)
async def decompress_point(
    request: DecompressPointRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Decompress a compressed ECC point to uncompressed format.

    Bridges Python's cryptography library (compressed points) and the browser Web Crypto API
    (which needs uncompressed points for raw import). The client already calls this with a bearer
    token as part of an authenticated key operation, so it is authenticated + rate-limited (the
    point itself carries no secret, but an unauthenticated, unbounded modular-sqrt endpoint is a
    cheap CPU/alloc DoS surface).

    Compressed P-384: 49 bytes (0x02/0x03 + 48-byte x)
    Uncompressed P-384: 97 bytes (0x04 + 48-byte x + 48-byte y)
    """
    _ecc_rate_limit(current_user, "decompress")
    try:
        # Decode the compressed point
        compressed_bytes = base64.b64decode(request.compressed_point)
        
        # Verify it's a compressed point (49 bytes for P-384)
        if len(compressed_bytes) != 49:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid compressed point length: {len(compressed_bytes)} (expected 49 for P-384)"
            )
        
        if compressed_bytes[0] not in (0x02, 0x03):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid compressed point format: must start with 0x02 or 0x03"
            )
        
        # Use cryptography library to decompress
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.backends import default_backend
        
        # Load the compressed point
        public_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP384R1(),
            compressed_bytes
        )
        
        # Export as uncompressed
        uncompressed_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )
        
        # Verify uncompressed format (97 bytes for P-384)
        if len(uncompressed_bytes) != 97:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Unexpected uncompressed point length: {len(uncompressed_bytes)}"
            )
        
        # Encode to base64
        uncompressed_base64 = base64.b64encode(uncompressed_bytes).decode('utf-8')
        
        return DecompressPointResponse(uncompressed_point=uncompressed_base64)

    except HTTPException:
        # A deliberate 4xx (bad length / prefix) must surface as-is, not be swallowed into a 500.
        raise
    except ValueError:
        # Caller-supplied point failed to parse. Don't echo the crypto-library text back at 400
        # (a non-500 status bypasses the global 500-sanitizer).
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid compressed point"
        )
    except Exception as e:
        # The 500 handler answers with an error id and logs it with the class and place of this error (its cause).
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Point decompression failed"
        ) from e


# =============================================================================
# ECC Endpoints (Stub Implementation)
# =============================================================================

_POP_CHALLENGE_TTL_SECONDS = 300  # a registration challenge is single-use + short-lived

# The private-key envelope is stored verbatim and never parsed, so the only bound the server
# applies to it is a size cap. Defined here because BOTH of the field's writers -- first
# registration below and replacement further down -- must use the same one: a cap on one writer
# only is not a cap. Measured in UTF-8 BYTES, matching the serialized cap in the envelope design
# and the way the client measures, so the two cannot disagree about the same blob.
_MAX_ENVELOPE_BYTES = 16384


@router.post("/keys/register/challenge")
async def register_challenge(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Issue a one-time proof-of-possession challenge for key registration: a server
    EPHEMERAL public key + nonce the client MACs with its private key (ECDH key-confirmation).
    Bound to the current user, single-use, short-lived. See app/services/ecc_pop.py."""
    _ecc_rate_limit(current_user, "register")
    priv_pem, pub_pem, nonce_b64 = ecc_pop.generate_challenge()
    # One live challenge per user: drop any prior ones so the table can't accrete.
    db.query(ECCRegistrationChallenge).filter(
        ECCRegistrationChallenge.user_id == current_user.id
    ).delete(synchronize_session=False)
    # The one-time key is stored sealed with the deployment key and read back only through the strict
    # decrypt: ECDH is symmetric, so anyone who read a live key in the clear could compute the MAC the
    # server expects for any public key.
    ch = ECCRegistrationChallenge(user_id=current_user.id, server_private_key=encrypt_secret(priv_pem),
                                  nonce=nonce_b64)
    db.add(ch)
    db.commit()
    db.refresh(ch)
    return {"challenge_id": str(ch.id), "server_ephemeral_public_key": pub_pem, "nonce": nonce_b64}


def _unseal_pop_challenge_key(sealed, purpose: SecretPurpose, row: str) -> Optional[str]:
    """The one-time key of a registration or envelope-replacement challenge, or None when the challenge ``row``
    (its id) does not hold a key this deployment sealed for ``purpose`` and that row (see register_challenge):
    the key of one kind of challenge does not open as the other's, nor one challenge's key in another."""
    try:
        return decrypt_secret_strict(sealed, purpose, row=row)
    except (ValueError, TypeError):
        return None


def _verify_registration_pop(db: Session, user: User, request: "KeypairRegisterRequest") -> None:
    """Enforce ECDH key-confirmation proof-of-possession for register_public_key. The challenge
    is consumed (deleted) whether or not it verifies, so a failed MAC can't be replayed against
    it. Raises 400 on a missing / malformed / unknown / expired challenge or a bad MAC."""
    pop = request.pop
    if pop is None or not pop.challenge_id or not pop.mac:
        raise HTTPException(status_code=400, detail="Proof of possession is required to register a key.")
    try:
        cid = uuid.UUID(str(pop.challenge_id))
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(status_code=400, detail="Invalid proof-of-possession challenge.")
    ch = db.query(ECCRegistrationChallenge).filter(
        ECCRegistrationChallenge.id == cid,
        ECCRegistrationChallenge.user_id == user.id,
    ).first()
    if ch is None:
        raise HTTPException(status_code=400, detail="Invalid or expired proof-of-possession challenge.")
    # Consume it FIRST (single-use): capture the values, then delete + commit so a wrong MAC
    # can't be brute-forced by retrying against the same challenge.
    created_at, sealed, nonce, challenge_row = ch.created_at, ch.server_private_key, ch.nonce, str(ch.id)
    db.delete(ch)
    db.commit()
    if created_at is None or (datetime.utcnow() - created_at) > timedelta(seconds=_POP_CHALLENGE_TTL_SECONDS):
        raise HTTPException(status_code=400, detail="Proof-of-possession challenge has expired; request a new one.")
    server_priv = _unseal_pop_challenge_key(sealed, SecretPurpose.REGISTRATION_CHALLENGE_KEY, challenge_row)
    if server_priv is None:
        # Not a key this server sealed: written in the clear by an older release (a challenge issued
        # before an upgrade) or by someone who can write the table. The client asks for a new one.
        raise HTTPException(status_code=400, detail="Invalid or expired proof-of-possession challenge.")
    if not ecc_pop.verify_pop(server_priv, request.public_key, nonce, pop.mac):
        raise HTTPException(status_code=400, detail="Proof of possession failed for this public key.")


def _registered_after_admin_change(db: Session, user: User) -> bool:
    """Whether a key the account sets up now may be someone else's: whoever sets up an account's key first owns
    it, and someone other than the person could sign in as them. So when an administrator (or the server's
    operator) changed the account's sign-in details within the last 14 days (app/core/credential_changes.py), or
    the account's password is one someone else set and the person has not changed it since -- an administrator
    who created the account with a password, or set it later (app/core/password_origin.py) -- whoever chose it
    can sign in as them. Recorded when the key is set up, for the share dialog."""
    from app.core import credential_changes as _cc
    from app.core import password_origin as _origin
    return _cc.last_applied(db, user.id) is not None or _origin.is_set_by_other(user)


@router.post("/keys/register", status_code=status.HTTP_201_CREATED, response_model=KeypairRegisterResponse)
async def register_public_key(
    request: KeypairRegisterRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Register user's ECC P-384 public key for Zero-Trust encryption.
    
    - Validates public key format
    - Calculates SHA-256 fingerprint
    - Stores in database for ECDH key wrapping
    - Optionally stores password-encrypted private key for recovery
    """
    # A delegated/temp session must NOT set the account's PERMANENT zero-knowledge identity.
    # Registration is first-write-wins and irreversible (no key rotation; re-register 409s;
    # recovery binds to the registered key), so a scoped temp cred could otherwise plant its own
    # key, permanently lock the real owner out, and backdoor every future share. Mirrors the same
    # refusal on PUT /keys/private.
    #
    # Refuse BEFORE charging the budget. The limiter keys on the user id, and a temp session is the
    # OWNER's own User row tagged temporary, so charging a refused temp request would spend the
    # owner's once-per-account `register` budget (15/60s) — a bounded self-DoS on precisely the op a
    # legitimate owner must eventually run. A refused caller never registers a key, so excluding it
    # from the budget costs nothing. The two sibling key-update routes already refuse-then-charge.
    if getattr(current_user, "_is_temp_session", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="A temporary session cannot register an account encryption key.",
        )
    _ecc_rate_limit(current_user, "register")
    try:
        # Validate public key format by trying to import it
        public_key_obj = ECCCryptoService.import_public_key(request.public_key)
        
        # Calculate fingerprint (SHA-256 of public key bytes)
        public_key_bytes = public_key_obj.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.CompressedPoint
        )
        fingerprint = hashlib.sha256(public_key_bytes).hexdigest()[:16]
        
        # Refuse re-registration. Vault DEKs are ECDH-wrapped to the user's CURRENT
        # public key; replacing the keypair would orphan every wrapped DEK and
        # permanently lock the user out of their zero-knowledge vaults (there is no
        # re-wrap/rotation flow). Clients also guard on has_keypair, but the server
        # is the authoritative gate — this is what closes the cross-tab/device race
        # where two first-time registrations could otherwise clobber each other.
        existing_keypair = db.query(UserKeyPair).filter(UserKeyPair.user_id == current_user.id).first()
        if existing_keypair:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An encryption key is already set up for this account.",
            )

        # Size cap, checked FIRST so an oversized body is refused before any proof work or write.
        # This is the field's other writer, so it applies the same bound as replacement, from the
        # same constant; without it an account with no keypair could register an arbitrarily large
        # blob that every later read returns verbatim.
        if request.encrypted_private_key is not None:
            try:
                _reg_bytes = len(request.encrypted_private_key.encode("utf-8"))
            except UnicodeEncodeError:
                raise HTTPException(status_code=400, detail="encrypted_private_key is malformed")
            if _reg_bytes > _MAX_ENVELOPE_BYTES:
                raise HTTPException(status_code=400, detail="encrypted_private_key is too large")
            # An envelope of version 2 or later is taken only in its writer's own spelling, so that every reader,
            # here and in the browser, reads its form alike from its first bytes (app/core/pq_wrap_marker.py).
            from app.core import pq_wrap_marker
            if pq_wrap_marker.refused_spelling(request.encrypted_private_key):
                raise HTTPException(status_code=400, detail="encrypted_private_key is malformed")

        # Proof-of-possession: the caller must prove they hold the PRIVATE key matching this
        # public key (ECDH key-confirmation, via POST /keys/register/challenge), so a
        # substituted / not-held key can't be registered. Raises 400 on missing/invalid/expired.
        _verify_registration_pop(db, current_user, request)
        # An envelope of the new format stored with the key is the account's first: it waits, as every first one
        # does (the account row is locked from here to the commit).
        from app.services import hybrid_keys
        hybrid_keys.register_first_envelope(db, current_user.id, request.encrypted_private_key, hybrid_keys.now())

        # A key set up within 14 days after an administrator changed the account's sign-in details, or while its
        # password is one someone else chose, may be someone else's: whoever sets up the key first owns it.
        # Recorded now, while the record of the change still exists, so the share dialog can say so for as long
        # as the key lives.
        keypair = UserKeyPair(
            user_id=current_user.id,
            public_key=request.public_key,
            encrypted_private_key=request.encrypted_private_key,
            curve='SECP384R1',
            fingerprint=fingerprint,
            version=1,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            registered_after_admin_change=_registered_after_admin_change(db, current_user),
        )
        db.add(keypair)
        db.commit()
        db.refresh(keypair)

        # Team-onboarding: the recipient now HAS a key, so any pending
        # "set up your key so a vault can be shared with you" invites are resolved —
        # clear them (the manager re-shares, which now succeeds). Best-effort: a failed
        # cleanup must never fail the registration.
        try:
            db.query(ZKShareInvite).filter(
                ZKShareInvite.target_user_id == current_user.id
            ).delete(synchronize_session=False)
            db.commit()
        except Exception:  # noqa: BLE001
            db.rollback()
        # And whoever invited them to an event sees that it can be sealed for them now. Best-effort, as above; in a
        # thread, since it waits for every one of those events that somebody is saving.
        try:
            from app.api.api_server import _in_a_worker_thread
            from app.core import calendar_gone
            await _in_a_worker_thread(db, calendar_gone.key_was_made, db, current_user.id)
        except Exception:  # noqa: BLE001
            db.rollback()

        _audit_zk(db, current_user, "zk_keypair_registered",
                  resource_id=current_user.id, resource_type="user",
                  details={"fingerprint": fingerprint})
        # Whoever sets up an account's key first owns it: the account's user is told, so a key they did
        # not set up themselves does not go unnoticed.
        zk_notices.key_registered(db, current_user, fingerprint)

        return KeypairRegisterResponse(
            message="Public key registered successfully",
            user_id=str(current_user.id),
            fingerprint=fingerprint,
            key_id=f"key_{current_user.id}"
        )

    except (HTTPException, HybridKeyRefusal, OperationalError):
        # Don't let the 409 conflict, a first envelope's refusal, or a wait for the account row that ran out (answered
        # busy, as on every route: _lock_wait_ran_out_handler) get rewrapped below.
        db.rollback()
        raise
    except IntegrityError:
        # Two concurrent registrations for the same user race past the precheck and both commit;
        # the loser violates the user_keypairs unique constraint. Surface a generic conflict, never
        # the raw INSERT SQL / bound params / constraint names.
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A public key is already registered for this account"
        )
    except ValueError:
        # Genuine client validation failure (malformed PEM or wrong curve). State the fixed
        # requirement -- the curve is a public standard, useful feedback -- but don't echo the
        # crypto-library parse text (str(e)) at a 400 (which bypasses the 500-sanitizer).
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid public key: must be a PEM-encoded secp384r1 public key"
        )
    except Exception as e:
        # Anything else is unexpected: route it through the 500-sanitizer (generic client message
        # + server-side log + correlation id) instead of leaking str(e) at a mislabeled 400.
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Public key registration failed"
        ) from e



@router.get("/keys/public", response_model=PublicKeyResponse)
async def get_public_key(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Retrieve user's public key information.
    
    Returns:
    - Public key (PEM format)
    - Fingerprint (SHA-256 hash)
    - Whether user has registered a keypair
    """
    keypair = db.query(UserKeyPair).filter(UserKeyPair.user_id == current_user.id).first()
    
    if keypair:
        # Update last_used timestamp
        keypair.last_used = datetime.now(timezone.utc)
        db.commit()
        
        return PublicKeyResponse(
            user_id=str(current_user.id),
            public_key=keypair.public_key,
            fingerprint=keypair.fingerprint,
            has_keypair=True
        )
    else:
        return PublicKeyResponse(
            user_id=str(current_user.id),
            public_key=None,
            fingerprint=None,
            has_keypair=False
        )


@router.get("/keys/private")
async def get_private_key(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    http_request: Request = None,
):
    """Return the CURRENT user's password-encrypted private-key blob so a new
    browser session can unlock it locally.

    Zero-knowledge is preserved: the blob is encrypted under the user's passphrase
    on the client (PBKDF2 + AES-GCM), so the server only ever stores and returns
    ciphertext it cannot read. Returns has_keypair=False when none exists (no 404,
    so the client can branch cleanly)."""
    if not may_release_private_envelope(db, current_user):
        raise HTTPException(
            status_code=403, detail=TEMP_ZK_KEY_ACCESS_DENIED
        )
    keypair = db.query(UserKeyPair).filter(UserKeyPair.user_id == current_user.id).first()
    if not keypair or not keypair.encrypted_private_key:
        return {"has_keypair": False, "encrypted_private_key": None}
    # For a while after an administrator changed the account's sign-in details, the envelope goes only to a
    # session that entered a code sent by email (app/core/envelope_hold.py). Whoever made the change may be
    # the one asking, and would otherwise take the envelope away to guess its passphrase. The refusal names the
    # stored bytes by their SHA-256, never the bytes: what a restore from a recovery kit names in `replaces`, and
    # what a page that wrote an envelope compares with what it wrote.
    if envelope_hold.held_until(db, current_user) is not None:
        from app.services import hybrid_keys
        raise zk_key_proof.KeyProofRefusal(
            "zk-envelope-hold", extra={"envelope_sha256": hybrid_keys.envelope_sha256(keypair.encrypted_private_key)})
    # Every fetch is recorded for the 30-day wait before a first post-quantum key, whatever the server's setting:
    # by the client (a web session or a token), whether its X-DV-Crypto listed the new envelope format, and when.
    # A client that does not list it gets no envelope of that format: that fetch is recorded and does not count.
    # The fetch is answered with the envelope as it stands under the record's lock, so a fetch that crosses a write
    # is answered and counted as the envelope it gets.
    from app.core import pq_wrap_marker
    from app.services import hybrid_keys
    listed_new = hybrid_keys.lists_new_envelope(http_request.headers if http_request is not None else None)
    stored = await _record_envelope_fetch(db, current_user, http_request, listed_new, keypair.encrypted_private_key)
    if not stored:
        return {"has_keypair": False, "encrypted_private_key": None}
    if pq_wrap_marker.is_newer_envelope(stored) and not listed_new:
        raise hybrid_keys.HybridKeyRefusal("zk-envelope-client-too-old")
    return {"has_keypair": True, "encrypted_private_key": stored,
            "envelope_sha256": hybrid_keys.envelope_sha256(stored)}


async def _record_envelope_fetch(db: Session, user: User, http_request: Optional[Request], listed_new: bool,
                                 read: Optional[str]) -> Optional[str]:
    """The fetch, in its own transaction off the event loop (it takes the account row lock); gives the envelope as
    read under that lock. Only a request the app serves has a session; a call from inside the app (no request)
    records nothing and gives ``read``, the envelope as read before."""
    from app.api.hybrid_key_routes import _write
    from app.core import session_cookie
    from app.services import hybrid_keys
    ref = session_cookie.session_id(getattr(user, "_session_token", None))
    if http_request is None or ref is None:
        return read
    kind = hybrid_keys.WEB_SESSION if session_cookie.token_of(http_request)[1] else hybrid_keys.TOKEN
    name = (http_request.headers.get(hybrid_keys.CLIENT_HEADER) or "").strip()[:hybrid_keys.CLIENT_NAME_CHARS] or None
    user_id, at = user.id, hybrid_keys.now()
    return await _write(db, lambda: hybrid_keys.record_fetch(db, user_id, kind, ref, name, listed_new, at))


class EnvelopeReleaseRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=64)


@router.post("/keys/private/hold/code")
async def send_envelope_release_code(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Send the code that releases the account's encryption-key envelope to this session, during the hold
    after an administrator changed the account's sign-in details (app/core/envelope_hold.py).

    It goes by email, to the address the account had before the first change that holds it (for an email
    change, the address it replaced; envelope_hold.code_destination), so it reaches the person and not
    whoever made the change -- who could since have moved the account's address through its own settings.
    Without mail, or an address to send to: 409, and the host operator can release the hold instead. Not
    held: nothing is sent."""
    _ecc_rate_limit(current_user, "envelope_hold")
    if envelope_hold.held_until(db, current_user) is None:
        return {"held": False}
    from app.api.api_server import _mask_email, _smtp_configured
    from app.core import email_send, otp_service
    from app.core.config import settings as _settings
    from app.core.email_actions import send_action_email
    address = (envelope_hold.code_destination(db, current_user) or "").strip()
    if not address or not _smtp_configured(db):
        raise zk_key_proof.KeyProofRefusal("zk-envelope-hold-no-mail")
    code = otp_service.issue(db, purpose=envelope_hold.OTP_PURPOSE, user_id=current_user.id, destination=address,
                             ttl_minutes=envelope_hold.CODE_TTL_MINUTES, pepper=_settings.jwt_secret_key)
    try:
        sent = send_action_email(
            db, envelope_hold.EMAIL_ACTION, recipient={"email": address, "username": current_user.username},
            action_context={"code": code, "expires": f"in {envelope_hold.CODE_TTL_MINUTES} minutes"},
            raise_errors=True)
    except email_send.EmailSendError:
        sent = False
    if not sent:
        otp_service.invalidate(db, purpose=envelope_hold.OTP_PURPOSE, user_id=current_user.id)
        raise zk_key_proof.KeyProofRefusal("zk-envelope-hold-no-mail")
    _audit_zk(db, current_user, "zk_envelope_release_code_sent", resource_id=current_user.id,
              resource_type="user")
    return {"held": True, "sent_to": _mask_email(address), "expires_in_minutes": envelope_hold.CODE_TTL_MINUTES}


@router.post("/keys/private/hold/release")
async def release_envelope_hold(
    request: EnvelopeReleaseRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Enter the emailed code, which releases the envelope to this session for the changes made so far. A
    wrong or expired code: 403 (a code dies after three wrong guesses). Not held: nothing to release."""
    _ecc_rate_limit(current_user, "envelope_hold")
    if envelope_hold.held_until(db, current_user) is None:
        return {"released": True}
    from app.core import otp_service
    from app.core.config import settings as _settings
    result = otp_service.verify(db, purpose=envelope_hold.OTP_PURPOSE, user_id=current_user.id,
                                code=request.code.strip().lower(), pepper=_settings.jwt_secret_key)
    if not result.ok or not envelope_hold.release_session(db, current_user):
        db.rollback()
        _audit_zk(db, current_user, "zk_envelope_release_failed", resource_id=current_user.id,
                  resource_type="user", details={"reason": result.reason if not result.ok else "no_session"},
                  status="failure")
        raise zk_key_proof.KeyProofRefusal("zk-envelope-hold-code-failed")
    db.commit()
    _audit_zk(db, current_user, "zk_envelope_released", resource_id=current_user.id, resource_type="user",
              details={"by": "code"})
    return {"released": True}


class KeyUpdatePoP(BaseModel):
    """Proof that the caller holds the CURRENTLY REGISTERED private key, bound to this exact
    replacement. See docs/design/vault-private-key-update-pop-v1.md."""
    challenge_id: str = Field(..., description="from POST /ecc/keys/private/challenge")
    mac: str = Field(..., description="base64 HMAC over the update transcript")


class PrivateKeyUpdateRequest(BaseModel):
    """The user's private key RE-WRAPPED in the browser under a NEW passphrase (opaque blob;
    the server cannot read it). The PUBLIC key is unchanged, so this is a passphrase change,
    not a key rotation."""
    encrypted_private_key: str = Field(..., description="password-encrypted private-key blob")
    pop: Optional[KeyUpdatePoP] = Field(None, description="required proof of possession")
    # The SHA-256 of the stored envelope the page read (lowercase hex), and the ids of the person's keys, active
    # and waiting, whose seeds the new envelope holds (envelope design, section 9). Read loosely here and checked by
    # _ReplaceFields on the replace form: the retire form, which names keys to retire, is read as signed instead,
    # and a field of the wrong shape there is a malformed key proof, not a field error.
    replaces: Optional[Any] = None
    keeps: Optional[Any] = None


class _ReplaceFields(BaseModel):
    """The two fields of the replace form, as the replace form takes them."""
    replaces: Optional[str] = Field(None, pattern=r"^[0-9a-f]{64}$")
    keeps: Optional[List[uuid.UUID]] = None


def _replace_fields(request: PrivateKeyUpdateRequest) -> _ReplaceFields:
    """The replace form's ``replaces`` and ``keeps``, or the framework's 422 (request-invalid) with its field
    errors."""
    from fastapi.exceptions import RequestValidationError
    from pydantic import ValidationError
    try:
        return _ReplaceFields.model_validate({"replaces": request.replaces, "keeps": request.keeps})
    except ValidationError as exc:
        raise RequestValidationError(
            [{**error, "loc": ("body", *error["loc"])} for error in exc.errors(include_url=False)]) from None


# One indistinguishable failure for every reason a proof can fail. Telling a caller WHICH part of
# the attempt was wrong helps only an attacker; a legitimate client's correct response to any of
# them is identical -- request a fresh challenge and retry.
_UPDATE_POP_FAILED = (
    "Proof of possession failed. Request a new challenge and try again."
)



@router.post("/keys/private/challenge")
async def key_update_challenge(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Issue a one-time challenge for REPLACING the stored private-key envelope.

    Interactive sessions only, and only for an account that already has a keypair -- with no
    keypair there is nothing to replace and nothing to prove against.

    Issuance takes a row lock on the owning user so exactly one challenge is live per user even
    under concurrent requests. Without the lock two issuances can interleave their delete and
    insert and leave two live challenges, multiplying an attacker's attempts per round-trip.
    """
    # Refuse BEFORE charging the budget. A temporary session is the OWNER's User row tagged as
    # temporary, and the limiter keys on the user id -- so charging a refused request would let a
    # leaked temp credential hold the owner out of this route indefinitely. That is an
    # availability attack on precisely what proof-bound replacement exists to protect, and a
    # refused caller can never consume a challenge or attempt a proof, so excluding it costs the
    # budget nothing.
    if getattr(current_user, "_is_temp_session", False):
        raise HTTPException(
            status_code=403,
            detail="A temporary credential cannot change the account encryption passphrase.",
        )
    _ecc_rate_limit(current_user, "key_update_challenge")
    keypair = db.query(UserKeyPair).filter(UserKeyPair.user_id == current_user.id).first()
    if not keypair or not keypair.public_key:
        raise HTTPException(status_code=404, detail="No encryption key is set up for this account.")

    # Serialize issuance on the owning user row.
    db.query(User).filter(User.id == current_user.id).with_for_update().first()
    priv_pem, pub_pem, nonce_b64 = ecc_update_pop.generate_challenge()
    db.query(ECCKeyUpdateChallenge).filter(
        ECCKeyUpdateChallenge.user_id == current_user.id
    ).delete(synchronize_session=False)
    # Sealed with the deployment key, as a registration challenge is (see register_challenge).
    ch = ECCKeyUpdateChallenge(
        user_id=current_user.id, server_private_key=encrypt_secret(priv_pem), nonce=nonce_b64
    )
    db.add(ch)
    db.commit()
    db.refresh(ch)
    return {
        "challenge_id": str(ch.id),
        "server_ephemeral_public_key": pub_pem,
        "nonce": nonce_b64,
    }


@router.put("/keys/private")
async def update_private_key(
    request: PrivateKeyUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    http_request: Request = None,
):
    """Change the encryption passphrase: store a private-key blob the browser RE-ENCRYPTED under
    a new passphrase, WITHOUT touching the public key.

    Because the public key is unchanged, every vault DEK stays valid (they are ECDH-wrapped to
    that public key), so NO per-vault re-wrap is needed — the user simply unlocks with the new
    passphrase from now on. Zero-knowledge is preserved: the server only ever stores the opaque
    ciphertext it cannot read. This is distinct from a key ROTATION (a new public key would
    orphan every wrapped DEK); we deliberately keep the public key fixed. Rate-limited on its own
    per-user bucket, separate from registration so exhausting one cannot lock out the other.

    Requires an INTERACTIVE session: a temporary credential authenticates AS the account owner,
    and this overwrites the owner's private-key blob verbatim (no current-passphrase proof server
    side), so a delegated/temp cred must not be able to corrupt it and irreversibly lock the owner
    out of every zero-knowledge vault. Changing the account passphrase is an owner operation."""
    # Refuse before charging the budget -- see the note on the challenge route: a temp session
    # shares the owner's rate-limit bucket, so a charged refusal is an owner lockout.
    if getattr(current_user, "_is_temp_session", False):
        raise HTTPException(status_code=403, detail="A temporary credential cannot change the account encryption passphrase.")
    # Replacing the account encryption key is step-up-gated (account.encryption_key.replace). Enforced
    # in-route (this route lives in a separate router and its `request` parameter is the body) via the
    # shared enforcement in api_server; the action is registered into the guarded set there so the boot
    # contract sees it. Checked before charging the rate-limit budget so a step-up failure costs nothing.
    from app.api.api_server import _enforce_step_up
    _enforce_step_up(db, current_user, http_request, "account.encryption_key.replace")
    _ecc_rate_limit(current_user, "key_update")
    from app.services import hybrid_keys
    # A write that names keys to retire is the retire form: one proof, operation 0x0A, and no pop.
    raw = await _raw_body(http_request) if http_request is not None else None
    if raw is not None and hybrid_keys.names_keys_to_retire(raw):
        return await _retire_private_key(http_request, raw, current_user, db)
    fields = _replace_fields(request)

    # STEP 1 - validate the request WITHOUT parsing the envelope. A malformed request is refused
    # here and does NOT consume a challenge, so an honest client cannot destroy its own in-flight
    # challenge with a bad request. The server never learns the envelope's format: the transcript
    # already binds the stored bytes to the proof, and a format-aware server would reject every
    # replacement today's client makes, since the versioned writer ships disabled.
    if not request.encrypted_private_key:
        raise HTTPException(status_code=400, detail="encrypted_private_key is required")
    try:
        envelope_bytes = len(request.encrypted_private_key.encode("utf-8"))
    except UnicodeEncodeError:
        # JSON admits a lone surrogate, which is not encodable. That is a malformed request, not
        # a server fault. NB the bound stays on UTF-8 BYTES: narrowing it to ASCII would refuse
        # legitimate callers and would drift from the client-side check.
        raise HTTPException(status_code=400, detail="encrypted_private_key is malformed")
    if envelope_bytes > _MAX_ENVELOPE_BYTES:
        raise HTTPException(status_code=400, detail="encrypted_private_key is too large")
    # The one place the server reads the envelope's form: one of version 2 or later only in its writer's own spelling
    # (app/core/pq_wrap_marker.py), refused before anything is consumed, whatever the wait and the setting.
    from app.core import pq_wrap_marker
    if pq_wrap_marker.refused_spelling(request.encrypted_private_key):
        raise HTTPException(status_code=400, detail="encrypted_private_key is malformed")
    # An account with no keypair has nothing to replace and nothing to prove against, and it
    # learns that from GET /ecc/keys/public anyway, so answering honestly reveals nothing. This
    # check precedes the proof check so the "no keypair" case keeps its own distinct status.
    keypair = db.query(UserKeyPair).filter(UserKeyPair.user_id == current_user.id).first()
    if not keypair:
        raise HTTPException(status_code=404, detail="No encryption key is set up for this account.")

    # A malformed request is reported distinctly from a failed proof. That is not in tension with
    # the indistinguishability rule below: a caller who sent the wrong SHAPE can act on it, learns
    # nothing about the challenge or the key, and is refused before anything is consumed. Telling
    # them "proof failed, get a new challenge" instead sends them round a loop that cannot help,
    # burning one issuance and one verification from two rate-limited budgets per attempt.
    pop = request.pop
    if pop is None or not pop.challenge_id or not pop.mac:
        raise HTTPException(status_code=400, detail="pop.challenge_id and pop.mac are required")
    try:
        cid = uuid.UUID(str(pop.challenge_id))
    except (ValueError, AttributeError, TypeError):
        raise HTTPException(status_code=400, detail="pop.challenge_id is not a valid challenge id")
    if http_request is not None and http_request.headers.get(zk_key_proof.HEADER_NAME):
        raise HybridKeyRefusal("retire-proof-without-retires")
    # An envelope of version 2 is written only over the bytes its writer read, and so is any envelope a client writes
    # that lists that format in X-DV-Crypto: such a write without `replaces` is refused before anything is consumed.
    # Without the header, an older-format body over an older-format envelope is taken without it, as before. Where
    # no envelope is stored there is nothing to name, and none is asked for.
    listed_new = hybrid_keys.lists_new_envelope(http_request.headers if http_request is not None else None)
    asks_replaces = listed_new or pq_wrap_marker.is_newer_envelope(request.encrypted_private_key)
    if fields.replaces is None and keypair.encrypted_private_key is not None and asks_replaces:
        raise hybrid_keys.HybridKeyRefusal("replaces-required")
    named_nothing = fields.replaces is None and keypair.encrypted_private_key is None and asks_replaces
    # Read before the commit that spends the challenge: the account may go meanwhile, which the write then answers
    # (account-gone), instead of a read of rows that are no longer there.
    public_key, user_id = keypair.public_key, current_user.id

    # STEP 2 - claim and CONSUME the challenge before verifying. Consumption must not depend on
    # the result: if a failed proof left the challenge alive an attacker could brute-force MACs
    # against one issuance. One-time means a wrong answer costs a fresh, rate-limited issuance.
    ch = db.query(ECCKeyUpdateChallenge).filter(
        ECCKeyUpdateChallenge.id == cid,
        ECCKeyUpdateChallenge.user_id == current_user.id,
    ).with_for_update().first()
    if ch is None:
        _audit_zk(db, current_user, "zk_key_update_pop_failed",
                  resource_id=user_id, resource_type="user",
                  details={"reason": "no_live_challenge"}, status="failure")
        raise HTTPException(status_code=400, detail=_UPDATE_POP_FAILED)
    created_at, sealed, nonce, challenge_row = ch.created_at, ch.server_private_key, ch.nonce, str(ch.id)
    db.delete(ch)
    db.commit()
    server_priv = _unseal_pop_challenge_key(sealed, SecretPurpose.KEY_UPDATE_CHALLENGE_KEY, challenge_row)
    if server_priv is None:
        # Not a key this server sealed (an older release's challenge, or a row someone wrote): refused like
        # a challenge that does not exist, and the client asks for a new one.
        _audit_zk(db, current_user, "zk_key_update_pop_failed",
                  resource_id=user_id, resource_type="user",
                  details={"reason": "no_live_challenge"}, status="failure")
        raise HTTPException(status_code=400, detail=_UPDATE_POP_FAILED)

    # STEP 3 - expiry, then the proof. Failures are audited with a short reason code and never the
    # attempted MAC, nonce or envelope bytes: both routes are authenticated and rate-limited, and
    # the limiter fails OPEN on a backing-store outage, so this record is what keeps an attempt
    # burst visible in exactly the window where the limit is not.
    expired = created_at is None or (
        datetime.utcnow() - created_at
    ) > timedelta(seconds=ecc_update_pop.CHALLENGE_TTL_SECONDS)
    ok = (not expired) and ecc_update_pop.verify_pop(
        server_priv, public_key, str(cid), nonce,
        str(user_id), request.encrypted_private_key, pop.mac,
    )
    if not ok:
        _audit_zk(db, current_user, "zk_key_update_pop_failed",
                  resource_id=user_id, resource_type="user",
                  details={"reason": "expired" if expired else "bad_proof"}, status="failure")
        raise HTTPException(status_code=400, detail=_UPDATE_POP_FAILED)

    # STEP 4 - in one transaction under the account row's lock, then the person's keys' (the house order), what
    # the write replaces and keeps, and whether the server takes a first envelope of the new format now
    # (hybrid_keys.replace_envelope). It runs off the event loop and again after a deadlock.
    from app.api.hybrid_key_routes import _write
    at = hybrid_keys.now()
    answer = await _write(db, lambda: hybrid_keys.replace_envelope(
        db, user_id, request.encrypted_private_key, fields.replaces, list(fields.keeps or ()), at, named_nothing))
    _audit_zk(db, current_user, "zk_passphrase_changed",
              resource_id=user_id, resource_type="user")
    return answer


async def _retire_private_key(http_request: Request, raw: bytes, current_user: User, db: Session):
    """The retire form of PUT /ecc/keys/private (key-proof design, 14.5): its shape before anything is spent (a pop,
    or no proof of 0x0A; the key proof's header; the body read as signed; the envelope's size and spelling); then
    the account challenge is spent; then, under the locks, the proof and what the write may do
    (hybrid_keys.retire_envelope). A proof that fails writes zk_key_update_pop_failed, as the replace form's does."""
    from app.api.api_server import _in_a_worker_thread
    from app.api.hybrid_key_routes import _identity_mac, _proof_challenge, _write
    from app.core import pq_wrap_marker
    from app.services import hybrid_keys
    if json.loads(raw).get("pop") is not None or not http_request.headers.get(zk_key_proof.HEADER_NAME):
        raise HybridKeyRefusal("retires-needs-retire-proof")
    identity_mac = _identity_mac(http_request, None, hybrid_keys.ACCOUNT_PROOF_REQUIRED)
    value = hybrid_keys.read_retire_body(raw)
    envelope = value["encrypted_private_key"]
    try:
        envelope_bytes = len(envelope.encode("utf-8"))
    except UnicodeEncodeError:
        raise HTTPException(status_code=400, detail="encrypted_private_key is malformed")
    if not envelope:
        raise HTTPException(status_code=400, detail="encrypted_private_key is required")
    if envelope_bytes > _MAX_ENVELOPE_BYTES:
        raise HTTPException(status_code=400, detail="encrypted_private_key is too large")
    if pq_wrap_marker.refused_spelling(envelope):
        raise HTTPException(status_code=400, detail="encrypted_private_key is malformed")
    if db.query(UserKeyPair.id).filter(UserKeyPair.user_id == current_user.id).first() is None:
        raise HTTPException(status_code=404, detail="No encryption key is set up for this account.")
    user_id, username, at = current_user.id, current_user.username, hybrid_keys.now()
    challenge_id = _proof_challenge(http_request)
    if value["gives_up"] is not None:
        # Before anything is spent or written: busy there spends nothing.
        await _in_a_worker_thread(db, hybrid_keys.look_ahead, db, user_id)
    try:
        captured = await _write(db, lambda: hybrid_keys.consume_account_challenge(
            db, user_id, challenge_id, hybrid_keys.OP_ENVELOPE_RETIRE, at))
        return await _write(db, lambda: hybrid_keys.retire_envelope(
            db, user_id, username, value, raw, captured, identity_mac, at))
    except zk_key_proof.KeyProofRefusal as refused:
        # A proof that fails is recorded as the replace form records one, with its reason: the rate limit lets
        # everything through while its store is away, and this row is what shows a burst then.
        if refused.reason != "zk-key-proof-failed":
            raise
        db.rollback()
        _audit_zk(db, current_user, "zk_key_update_pop_failed", resource_id=user_id, resource_type="user",
                  details={"reason": getattr(refused, "why", "bad_proof")}, status="failure")
        raise


# NOTE: POST /ecc/vaults (create_vault_with_ecc) was REMOVED. It was a dead,
# orphaned creation path (the live zero-knowledge create flow is POST /vaults with a
# browser-wrapped DEK — see api_server.create_vault / static/js/app.js). It was unsafe
# on three counts: it generated the vault DEK SERVER-SIDE (os.urandom — breaking the
# zero-knowledge guarantee), it skipped the VAULT_CREATE endpoint permission, and it
# bypassed _resolve_vault_type_for_create / _zk_enabled (the plan capability ceiling).
# Vault creation must go through POST /vaults so all three gates apply.


def _is_hierarchical(vault: Vault) -> bool:
    return getattr(vault, 'key_wrapping_mode', 'direct') == 'hierarchical'


def _team_key_map(vault: Vault) -> dict:
    """Parse Vault.team_key (JSON text) into {dek_version(str): {wrapped_dek, ephemeral_public_key,
    team_key_version}}. Tolerant of NULL/garbage (returns {})."""
    raw = getattr(vault, 'team_key', None)
    if not raw:
        return {}
    try:
        m = json.loads(raw)
        return m if isinstance(m, dict) else {}
    except (ValueError, TypeError):
        return {}


def _owed_since_a_holder_was_deleted(vault: Vault, current_epoch: int) -> bool:
    """True when an account that held the vault's key at its current epoch was deleted (see
    record_rotations_owed_by). Compared with the current epoch, so the next rotation ends it."""
    owed = getattr(vault, 'rotation_owed_epoch', None)
    return owed is not None and owed == current_epoch


def record_rotations_owed_by(db: Session, user_id) -> List[str]:
    """Before an account is deleted: record, on every zero-knowledge vault where it has a key row at the
    CURRENT epoch, switched on or off, that the vault owes a rotation at that epoch. Returns the ids of the
    vaults marked; the caller commits, in the same transaction as the delete.

    Deleting an account takes its key rows with it (they cascade), so without this nothing would show
    that someone who held the key is gone: the "rotation owed" notice would stay quiet, and a hierarchical
    vault would accept a rotation of its DEK alone, wrapped to the team key the deleted person still has.
    The epoch is on the vault's own axis: the DEK epoch of a direct vault, the team epoch of a
    hierarchical one (only a new team key shuts out someone who held the old one).

    A switched-off row counts as much as an active one. Deactivating an account, and removing a member
    without a rotation, switch the key rows off and leave them at the current epoch; that row is what
    makes the vault owe a rotation (_rekey_owed, _team_rotation_owed), and the delete would erase it. The
    usual way out is exactly that: deactivate first, delete later.

    Each vault row is locked first, in a fixed order, and the account is judged against the locked
    epoch, so a rotation in flight either committed before (and this reads its new epoch) or waits for
    the delete. Call it before anything in the same transaction locks a user row (the last-administrator
    check locks every administrator's): vault rows are always locked first (see
    _blacklist_user_vault_keys)."""
    vault_ids = sorted({str(v) for (v,) in db.query(VaultMemberKey.vault_id).filter(
        VaultMemberKey.user_id == user_id,
    ).distinct().all()})
    marked = []
    for vid in vault_ids:
        # As a UUID, not its text: the column takes either on PostgreSQL, the tests' SQLite the UUID alone.
        locked = (db.query(Vault).populate_existing()
                  .filter(Vault.id == uuid.UUID(vid)).with_for_update().first())
        if locked is None or not _had_current_key(db, locked, user_id):
            continue
        axis = 'team_key_version' if _is_hierarchical(locked) else 'dek_version'
        locked.rotation_owed_epoch = getattr(locked, axis, 1) or 1
        marked.append(vid)
    return marked


def no_key_came_meanwhile(db: Session, user_id) -> None:
    """The last question before the account's row goes: whether it was given a vault's key after
    record_rotations_owed_by looked, so that the vault would not know of the rotation it owes. Then nothing is deleted
    and the answer is busy (StaleDataError). With the row locked here no key can come any more. The events of the
    person's calendar are held before (calendar_gone.hold): a write to one holds it and then comes to this row."""
    db.query(User.id).filter(User.id == user_id).with_for_update().first()
    db.flush()
    for vault in db.query(Vault).filter(Vault.id.in_(
            db.query(VaultMemberKey.vault_id).filter(VaultMemberKey.user_id == user_id))).all():
        axis = 'team_key_version' if _is_hierarchical(vault) else 'dek_version'
        if _had_current_key(db, vault, user_id) and \
                not _owed_since_a_holder_was_deleted(vault, getattr(vault, axis, 1) or 1):
            raise StaleDataError("the account was given a vault's key meanwhile")


def _team_rotation_owed(db: Session, vault: Vault) -> bool:
    """True iff a TEAMPRIV holder was deactivated at the CURRENT team epoch WITHOUT the team
    keypair being rotated — the signature of a bare revoke (DELETE /permissions, DELETE /members)
    or a reconciler sweep on a hierarchical vault. A PROPER team rotation bumps team_key_version
    and leaves deactivated rows only at OLD epochs, so a deactivated TEAMPRIV at the current epoch
    means the removed member still holds the CURRENT team private key. While this is owed, /rekey
    MUST rotate the team keypair — a cheap DEK-only rotation would wrap the new DEK to the
    unchanged team pubkey, silently re-granting that member access to all NEW content."""
    if not _is_hierarchical(vault):
        return False
    cur = getattr(vault, 'team_key_version', 1) or 1
    if _owed_since_a_holder_was_deleted(vault, cur):
        return True
    return db.query(VaultMemberKey).filter(
        VaultMemberKey.vault_id == vault.id,
        VaultMemberKey.key_version == cur,
        VaultMemberKey.wrapping_algorithm.in_(TEAMPRIV_ALGOS),
        VaultMemberKey.is_active == False,  # noqa: E712
    ).first() is not None


def _rekey_owed(db: Session, vault: Vault) -> bool:
    """True when a member's key was deactivated at the CURRENT epoch WITHOUT a DEK rotation —
    the signature of a legacy revoke, an orphan-reconciler sweep, or an offboarding blacklist
    (a deactivated user's wrapped-DEK rows). A manager should rotate the vault key (browser
    /rekey) for forward secrecy on new content. Derived (not stored): a rekey mints a new epoch
    the removed member never receives, so no deactivated row remains at the NEW current epoch and
    the flag clears itself. Hierarchical vaults reuse the team-rotation-owed signal.

    A member deleted with their account leaves no row at all (their key rows go with the account), so
    the deletion records the epoch on the vault instead (record_rotations_owed_by), and that counts too
    until a rotation moves the epoch past it."""
    if _is_hierarchical(vault):
        return _team_rotation_owed(db, vault)
    cur = getattr(vault, 'dek_version', 1) or 1
    if _owed_since_a_holder_was_deleted(vault, cur):
        return True
    return db.query(VaultMemberKey).filter(
        VaultMemberKey.vault_id == vault.id,
        VaultMemberKey.key_version == cur,
        VaultMemberKey.is_active == False,  # noqa: E712
    ).first() is not None


# Managing a vault and holding its key are different things. The owner, a global admin or a Manager
# may change who is a member; only someone who holds the key may rotate it. A rotation runs in the
# caller's browser, which mints the new key and wraps it for every remaining member, so whoever runs
# one learns the key that protects every file uploaded after it. Allowed to someone who does not hold
# the key, it would give them that key while the members keep working and notice nothing.
_NOT_A_KEY_HOLDER = "Only someone who holds this vault's key can rotate it"


def _current_key_rows(db: Session, vault: Vault, user_id):
    """The query for `user_id`'s key rows of the vault's own kind at its CURRENT epoch, switched on or off:
    a wrapped-DEK row at dek_version for a direct vault, a team-private-key row at team_key_version for a
    hierarchical one."""
    if _is_hierarchical(vault):
        epoch = getattr(vault, 'team_key_version', 1) or 1
        kind = VaultMemberKey.wrapping_algorithm.in_(TEAMPRIV_ALGOS)
    else:
        epoch = getattr(vault, 'dek_version', 1) or 1
        kind = VaultMemberKey.wrapping_algorithm.in_(DIRECT_DEK_ALGOS)
    return db.query(VaultMemberKey.id).filter(
        VaultMemberKey.vault_id == vault.id,
        VaultMemberKey.user_id == user_id,
        VaultMemberKey.key_version == epoch,
        kind,
    )


def _holds_current_key(db: Session, vault: Vault, user_id) -> bool:
    """True if `user_id` holds an ACTIVE key for the vault's CURRENT epoch.

    DIRECT: a wrapped-DEK row at dek_version. HIERARCHICAL: a team-private-key row at
    team_key_version, the key every current DEK epoch is wrapped under. A row at an older epoch does
    not count: it opens files written before a rotation, not the key in use now.

    Pass the vault row the handler LOCKED (populate_existing + with_for_update), so the epoch is the
    live one, and a removal of the caller that takes the same lock is either already visible here or
    waits until the write that depends on this answer has committed."""
    return _current_key_rows(db, vault, user_id).filter(
        VaultMemberKey.is_active == True,  # noqa: E712
    ).first() is not None


def _had_current_key(db: Session, vault: Vault, user_id) -> bool:
    """True if `user_id` has ever been given the key of the vault's CURRENT epoch: a row of its kind at
    that epoch, switched on or off. A switched-off copy was still handed out, so its holder may have the
    key; only a rotation past that epoch shuts them out."""
    return _current_key_rows(db, vault, user_id).first() is not None


class IndexKeyWrap(BaseModel):
    """One member's wrapped copy of the vault name-index key."""
    user_id: str
    encrypted_index_key: str = Field(..., max_length=8192)
    ephemeral_public_key: str = Field(..., max_length=8192)


class IndexKeyPut(BaseModel):
    wraps: List[IndexKeyWrap] = Field(..., min_length=1, max_length=512)


@router.get("/vaults/{vault_id}/index-key")
async def get_vault_index_key(
    vault_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """The caller's wrapped copy of this vault's name-index key, or `null` if the vault has none.

    A `null` is an ordinary answer, not an error: vaults created before this key existed do not
    have one, and a client that gets `null` falls back to the legacy per-epoch derivation. Making
    it a 404 would force every caller to treat the normal migration state as a failure.

    Gated by the same check that releases the DEK. That is deliberate rather than convenient: this
    key does not decrypt anything, but it does let its holder CONFIRM a guessed filename against
    stored indices, so releasing it more freely than the DEK would hand out a capability to
    principals who cannot read the vault at all. It goes to the owner and to members who hold a key of
    the vault that is switched on, and to nobody who was removed (app/services/name_index_keys.py).
    """
    vault = db.query(Vault).filter(Vault.id == vault_id).first()
    # A stranger and a removed member get the same 403 whether or not the vault exists, so this
    # endpoint does not confirm a vault's existence. GET /vaults/{id}/keys tells a removed member that
    # they hold no key, which the revoke flow reads; nothing asks that here.
    if vault is None or not _is_member(db, vault, current_user.id):
        raise HTTPException(status_code=403, detail="No access to this vault's keys")
    if not may_release_vault_key(db, current_user, vault):
        raise HTTPException(status_code=403, detail="No access to this vault's keys")

    row = name_index_keys.own(db, vault.id, current_user.id)
    if row is None:
        return {"index_key": None, "index_key_version": None}
    return {
        "index_key": row.encrypted_index_key,
        "ephemeral_public_key": row.ephemeral_public_key,
        "index_key_version": row.index_key_version,
        # The account the server selected this row for. The unwrap transcript binds the recipient,
        # and the client takes it from here rather than local state -- the same choice the DEK
        # unwrap makes, because localStorage-hydrated identity tolerates corrupt data.
        "recipient_user_id": str(row.user_id),
    }


def _released_when_refused(route):
    """A route that locks the vault row and refuses under the lock rolls back before the refusal leaves it. That
    releases the lock at once. Left to the session's teardown, which runs in the thread pool, the lock outlives the
    response while a second request on the same vault waits for it on the event loop, so every request stalls
    until that wait runs out. Nothing a refused request wrote is kept either way: the teardown only closes."""
    import functools

    @functools.wraps(route)
    async def wrapper(*args, **kwargs):
        try:
            return await route(*args, **kwargs)
        except Exception:
            db = kwargs.get("db")
            if db is not None:
                db.rollback()
            raise
    return wrapper


def _busy_when_a_deadlock_ends_it(route):
    """A route whose transaction the database ended to break a deadlock (40P01) answers busy, 503 with the wait, as a
    statement whose wait for a lock ran out is answered (app/api/api_server.py, _lock_wait_ran_out_handler): the
    transaction wrote nothing, and the next try is answered as the vault then stands. A share to someone whose
    account is being deleted can close such a ring: the share holds the vault's row and waits for the person's,
    which the deletion holds while it waits for the vault's. Rolled back first (the session may not be used again
    until it is). Any other error of the database is the error it was."""
    import functools
    from sqlalchemy.exc import OperationalError

    @functools.wraps(route)
    async def wrapper(*args, **kwargs):
        try:
            return await route(*args, **kwargs)
        except OperationalError as failed:
            from app.api import api_server
            if getattr(getattr(failed, "orig", None), "pgcode", None) != api_server.DEADLOCK_DETECTED:
                raise
            db = kwargs.get("db")
            if db is not None:
                db.rollback()
            raise api_server._busy_try_again() from None
    return wrapper


@router.put("/vaults/{vault_id}/index-key")
@require_endpoint_permission("VAULT_PERMISSIONS")
@require_vault_cap("vault.change_permissions")
@_released_when_refused
async def put_vault_index_key(
    vault_id: str,
    body: IndexKeyPut,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    http_request: Request = None,
):
    """Store the wrapped name-index key: mint it, or add a wrap for a NEW member.

    Minting is lazy: a vault gains this key the first time a client that can read it posts one,
    which is what lets existing vaults adopt it without a migration that needs plaintext names.

    **Two shapes, one endpoint.** If the vault has no active wrap at this version, this mints the
    key (adds every wrap in the body). If it already has wraps, this ADDS a wrap for each member in
    the body who does not yet have one -- the share case, where a new member must receive the SAME
    key the others hold, or they compute indices under a key nobody else uses.

    **The key itself is immutable at a version.** A wrap that targets a member who already has one
    is refused with 409: overwriting it would swap the key under that member (a mint race, or a
    manager handing out a different key), and last-writer-wins would leave members disagreeing about
    what a name hashes to. Replacing the key is the explicit, opt-in "rotate name index" operation
    (a new version), never a side effect of this call. A copy that a removal switched off is no wrap
    they have: for a member added again, the one sent here takes its place.

    Authorization is the vault-management gate, not mere read access: handing a member a wrap binds
    who can compute this vault's name indices, which is the same class of decision as granting a
    DEK. Adding a wrap of the RIGHT key is trusted to the manager, exactly as a DEK re-wrap on share
    is -- the server holds only opaque wraps and cannot check the plaintext key. And, as for a DEK
    re-wrap, the caller must hold the vault's current key: management rights alone do not make
    someone a party to the vault's keys.

    The request carries a key proof (see "Key proof: the guarded requests"): that the caller holds their
    own identity key and the vault's current key right now, not merely an account that has a key row.
    """
    _ecc_rate_limit(current_user, "mutate")
    vault = db.query(Vault).filter(Vault.id == vault_id).first()
    if not vault:
        raise HTTPException(status_code=404, detail="Vault not found")
    if not _can_manage_vault(db, vault, current_user):
        raise HTTPException(status_code=403,
                            detail="Only the vault owner or a manager can set the name-index key")
    header = _key_proof_header(http_request)
    raw_body = await _raw_body(http_request) if header else None
    ch = (_consume_key_proof_challenge(db, current_user, vault_id=vault.id, op="index_key", header=header)
          if header else None)
    # The key minted here is one members then use for every name they write, so its minter learns
    # it -- and with it can confirm guessed names against the stored indices. Minting (or handing out
    # a wrap) is for someone who holds the vault's key, checked under the vault row lock like a
    # rotation (see _holds_current_key). The lock is held to the commit below.
    locked = (db.query(Vault).populate_existing()
              .filter(Vault.id == vault_id).with_for_update().first())
    if locked is None:
        raise HTTPException(status_code=404, detail="Vault not found")
    if not _holds_current_key(db, locked, current_user.id):
        raise HTTPException(status_code=403,
                            detail="Only someone who holds this vault's key can set its name-index key")
    if ch is not None:
        _pin_key_proof_state(db, ch, locked)
        _verify_key_proof(db, current_user, ch, header, vault_id=locked.id, body=raw_body,
                          current_pem=_current_key_verifier(db, locked), new_pem=None)

    # Validate every user_id up front so a malformed one is a clean 400, not a partial write.
    incoming = []
    for wrap in body.wraps:
        try:
            uid = uuid.UUID(str(wrap.user_id))
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="user_id must be a UUID")
        incoming.append((uid, wrap))

    # Members who already hold a wrap at this version. Their wrap is immutable here: overwriting it
    # would swap the key under them. A body that targets any of them is refused whole -- partial
    # success would leave the caller unsure which wraps landed.
    stored = {
        r.user_id: r for r in db.query(VaultMemberIndexKey).filter(
            VaultMemberIndexKey.vault_id == vault.id,
            VaultMemberIndexKey.index_key_version == 1,
        ).all()
    }
    existing_uids = {uid for uid, r in stored.items() if r.is_active}
    overwrites = [str(uid) for uid, _ in incoming if uid in existing_uids]
    if overwrites:
        raise HTTPException(
            status_code=409,
            detail=("A name-index-key wrap already exists for a member in this request; the key "
                    "cannot be replaced for an existing member. Add only new members."))

    for uid, wrap in incoming:
        off = stored.get(uid)
        if off is not None:
            # A member who was removed and added again. Their one row at this version takes the new copy;
            # the old one never comes back.
            off.encrypted_index_key = wrap.encrypted_index_key
            off.ephemeral_public_key = wrap.ephemeral_public_key
            off.wrapping_algorithm = NAME_INDEX_ALGO
            off.is_active = True
            off.granted_by = current_user.id
            off.granted_at = datetime.now(timezone.utc)
            off.revoked_at = off.revoked_by = off.retired_at = None
            continue
        db.add(VaultMemberIndexKey(
            vault_id=vault.id,
            user_id=uid,
            encrypted_index_key=wrap.encrypted_index_key,
            ephemeral_public_key=wrap.ephemeral_public_key,
            # The bytes are a v2 name-index wrap (the client's wrapNameIndexKeyV2 is ungated), and
            # the label must say so: omitted, the column default is a MEMBER-KEY label, and an
            # index row wearing it is a direct DEK wrap to any query that filters by kind.
            wrapping_algorithm=NAME_INDEX_ALGO,
            granted_by=current_user.id,
        ))
    try:
        db.commit()
    except IntegrityError:
        # A concurrent call added a wrap for one of these members between the check and the commit
        # (the unique (vault, user, version) index). Same situation as finding it already there.
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="A name-index-key wrap for a member in this request was just created; re-read.")
    _audit_zk(db, current_user, "zk_index_key_wrapped", resource_id=vault.id,
              details={"wraps": len(incoming), "minted": not existing_uids,
                       "members": [str(uid) for uid, _ in incoming],
                       "proof": "key" if ch is not None else "absent"})
    if ch is None:
        _audit_key_proof_absent(db, current_user, vault.id, "index_key", getattr(vault, 'key_wrapping_mode', None))
    return {"status": "ok", "wraps": len(incoming), "index_key_version": 1}


@router.get("/vaults/{vault_id}/keys", response_model=VaultKeysResponse)
async def get_vault_keys(
    vault_id: str,
    key_version: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Get the caller's encrypted vault DEK for a zero-knowledge vault.

    DIRECT mode: returns the DEK wrapped to the caller's identity key for the requested/current
    DEK epoch. HIERARCHICAL mode (two-axis): returns the DEK wrapped to the TEAM public key for
    the requested DEK epoch D, PLUS the caller's wrap of the team PRIVATE key at the team epoch
    T = team_key[D].team_key_version, so the browser unwraps team_priv (with their identity key)
    then the DEK (with team_priv). Always reports current_dek_version.

    The server never sees a plaintext DEK or team private key. Runs the orphan reconciler first
    so a key left active by a failed legacy revoke is dropped before it can be served.
    """
    vault = db.query(Vault).filter(Vault.id == vault_id).first()
    # A caller with NO relationship to the vault gets 403 whether or not it exists, so this endpoint no
    # longer confirms a vault's existence or leaks its key topology (mode / current_dek_version) to a
    # stranger. "Related" = owner, a direct vault_members row, OR any wrapped-DEK row (VaultMemberKey)
    # for this vault — active OR revoked. That keeps every legitimate caller: a granted member reaches
    # it (200, has_access true), and a REVOKED member still reaches it (200, has_access false, which
    # the revoke flow relies on), while someone who was never a member is refused. can_access_vault is
    # deliberately NOT used: a zero-knowledge member is tracked by their VaultMemberKey, not a
    # vault_members row, so it would wrongly 403 legitimate ZK members.
    if not _reaches_vault(db, vault, current_user.id):
        raise HTTPException(status_code=403, detail="No access to this vault's keys")
    if not may_release_vault_key(db, current_user, vault):
        raise HTTPException(
            status_code=403, detail=TEMP_ZK_KEY_ACCESS_DENIED
        )

    # Confine a scoped temp credential to its granted vaults — the SAME gate the standard
    # read path applies (app/services/vault_service.py get_vault -> enforce_vault). Without it a cred scoped
    # to vault A could still read vault B's wrapped DEK here. No-op for normal principals.
    enforce_vault(current_user, vault_id)
    # A scoped temp credential must also hold a capability, not just vault membership: reading the
    # wrapped-DEK routing blob is a "see the vault's contents" action. Accept see_files OR
    # change_permissions — the ZK SHARE (add-member) flow reads this to re-wrap the DEK for a new
    # recipient, so a manage-permissions cred must be able to read it. No-op for normal principals.
    if is_scoped(current_user) and not (
        {"vault.see_files", "vault.change_permissions"} & set(effective_vault_caps(current_user, vault_id))
    ):
        raise HTTPException(status_code=403, detail="Temporary credential scope does not permit this action")

    # Close any authz/crypto divergence before handing out a key.
    _reconcile_orphan_member_keys(db, vault)

    owed = _rekey_owed(db, vault)  # surface "a member was removed without a rotation" to holders
    current = getattr(vault, 'dek_version', 1) or 1
    want = key_version if key_version is not None else current
    mode = getattr(vault, 'key_wrapping_mode', 'direct')

    def _no_access():
        return VaultKeysResponse(vault_id=vault_id, mode=mode, has_access=False,
                                 current_dek_version=current)

    def _key_proof(epoch):
        return _key_proof_view(db, vault, epoch, may_manage=_can_manage_vault(db, vault, current_user))

    if _is_hierarchical(vault):
        # Two-axis: resolve the DEK wrap for epoch `want` from the team_key map, then the team
        # epoch T it was wrapped under, then the caller's TEAMPRIV row at T.
        entry = _team_key_map(vault).get(str(want))
        if not entry:
            return _no_access()
        team_epoch = entry.get('team_key_version')
        teampriv = db.query(VaultMemberKey).filter(
            VaultMemberKey.vault_id == vault_id,
            VaultMemberKey.user_id == current_user.id,
            VaultMemberKey.key_version == team_epoch,
            VaultMemberKey.wrapping_algorithm.in_(TEAMPRIV_ALGOS),
            VaultMemberKey.is_active == True,  # noqa: E712
        ).first()
        if not teampriv:
            return _no_access()
        return VaultKeysResponse(
            vault_id=vault_id, mode='hierarchical', has_access=True,
            recipient_user_id=str(current_user.id),
            wrapped_dek=entry.get('wrapped_dek'),
            ephemeral_public_key=entry.get('ephemeral_public_key'),
            key_version=want, current_dek_version=current,
            team_public_key=getattr(vault, 'team_public_key', None),
            wrapped_team_privkey=teampriv.wrapped_dek,
            team_ephemeral_public_key=teampriv.ephemeral_public_key,
            team_key_version=team_epoch,
            rekey_owed=owed,
            key_proof=_key_proof(want),
        )

    # DIRECT mode: the DEK is wrapped straight to the caller at the requested DEK epoch. (No
    # wrapping_algorithm filter here: a direct vault never holds TEAMPRIV rows, and filtering
    # could exclude a legacy row written under the model-default algorithm.)
    member_key = db.query(VaultMemberKey).filter(
        VaultMemberKey.vault_id == vault_id,
        VaultMemberKey.user_id == current_user.id,
        VaultMemberKey.key_version == want,
        VaultMemberKey.is_active == True  # noqa: E712
    ).first()
    if not member_key:
        return _no_access()
    return VaultKeysResponse(
        vault_id=vault_id,
        mode=mode,
        has_access=True,
        recipient_user_id=str(current_user.id),
        wrapped_dek=member_key.wrapped_dek,  # Use the property alias
        ephemeral_public_key=member_key.ephemeral_public_key,
        key_version=member_key.key_version,
        current_dek_version=current,
        rekey_owed=owed,
        key_proof=_key_proof(member_key.key_version),
    )


def _key_proof_view(db: Session, vault: Vault, epoch: int, *, may_manage: bool) -> dict:
    """What a key holder sees of an epoch's key-proof material.

    Direct, with a row: {"state": "set", source, created_at, public_key, dek_check, lineage_tag}, plus
    `sealed_private_key` and `created_by` (who installed it) for a caller who may manage the vault. Direct,
    without one: {"state": "missing"} (the epoch predates key proofs, or was made while they were not
    required). Hierarchical: {"state": "team"}, with the row's source, lineage tag and time when it has one
    (and `created_by` for a manager); its verifier is the team public key."""
    row = db.query(VaultKeyProof).filter(
        VaultKeyProof.vault_id == vault.id, VaultKeyProof.dek_epoch == epoch).first()
    if _is_hierarchical(vault):
        view = {"state": "team"}
        if row is not None:
            view.update(source=row.source, lineage_tag=row.lineage_tag,
                        created_at=row.created_at.isoformat() if row.created_at else None)
            if may_manage:
                view["created_by"] = str(row.created_by) if row.created_by else None
        return view
    if row is None or not row.proof_public_key:
        return {"state": "missing"}
    view = {
        "state": "set", "source": row.source,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "public_key": row.proof_public_key, "dek_check": row.dek_check, "lineage_tag": row.lineage_tag,
    }
    if may_manage:
        view["sealed_private_key"] = row.sealed_private_key
        # Who installed the epoch's material, for a manager's key details: an owner resetting damaged
        # material is offered to remove that person in the same step.
        view["created_by"] = str(row.created_by) if row.created_by else None
    return view


# =============================================================================
# Key proof: the challenge
# =============================================================================
# A request that changes a zero-knowledge vault's keys carries a proof that its caller holds, right
# now, their own identity key, the vault's current key material and the key the request installs
# (app/services/zk_key_proof.py). Each proof answers one challenge from this route.

_KEY_PROOF_MAX_LIVE_CHALLENGES = 32  # per account: a bulk share asks for one per person, in parallel


class KeyProofChallengeRequest(BaseModel):
    op: str = Field(..., max_length=32)
    # Only for "create": the wrapping mode of the vault being created. Every other operation takes the
    # mode from the vault itself, and a value sent with one is ignored.
    mode: Optional[str] = Field(None, max_length=32)


def _current_key_proof(db: Session, vault: Vault) -> Optional[VaultKeyProof]:
    """The key-proof row of the vault's current DEK epoch, or None."""
    return db.query(VaultKeyProof).filter(
        VaultKeyProof.vault_id == vault.id,
        VaultKeyProof.dek_epoch == (getattr(vault, 'dek_version', 1) or 1),
    ).first()


def _verifier_sha256(public_key_pem: Optional[str]) -> Optional[str]:
    """Hex SHA-256 of a verifier's point, or None when there is none or it is not a P-384 key."""
    if not public_key_pem:
        return None
    try:
        return hashlib.sha256(zk_key_proof.public_point(public_key_pem)).hexdigest()
    except zk_key_proof.MalformedProof:
        return None


def _challenge_verifier(vault: Vault, row: Optional[VaultKeyProof]) -> Optional[dict]:
    """What a proof at the current epoch is checked against, for the challenge's answer.

    Hierarchical: the vault's team public key, with the epoch row's provenance when there is one.
    Direct: the epoch's row, whose sealed proof key is released here because only a manager who holds
    the key is ever issued a challenge; None when the epoch has no row yet."""
    if _is_hierarchical(vault):
        return {
            "public_key": getattr(vault, 'team_public_key', None),
            "source": row.source if row else None,
            "lineage_tag": row.lineage_tag if row else None,
        }
    if row is None:
        return None
    return {
        "public_key": row.proof_public_key,
        "source": row.source,
        "sealed_private_key": row.sealed_private_key,
        "dek_check": row.dek_check,
        "lineage_tag": row.lineage_tag,
    }


def _unseal_challenge_key(sealed: str, row: str) -> str:
    """The server's one-time key of the challenge whose id is ``row``. Only a value this deployment sealed for
    that row opens, so a row whose key was written in the clear -- by anyone who can write the table -- or
    copied from another challenge cannot be answered."""
    return decrypt_secret_strict(sealed, SecretPurpose.KEY_PROOF_CHALLENGE_KEY, row=row)


@router.post("/vaults/{vault_id}/key-proof/challenge")
async def key_proof_challenge(
    vault_id: str,
    request: KeyProofChallengeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Issue a one-time challenge for a key-proof operation on this vault.

    `op` is one of rekey, share, index_key, bootstrap, create, owner_reset. For create, `vault_id` is the
    id the new vault will have and `mode` its wrapping mode. The answer carries the server's one-time
    public key and nonce, the vault's state the proof will be checked against (mode, DEK and team epochs),
    and the current verifier (null for create, for bootstrap, and for a direct epoch with no proof key yet).

    Only a caller who could make the change gets a challenge: for create, the same checks POST /vaults
    makes; otherwise someone who reaches the vault, may use its key, manages it and holds its current key.
    A stranger gets the same 403 whether or not the vault exists. The state checks here are advisory: the
    guarded request re-checks them under the vault row lock.

    At most 32 challenges per account are live; issuing another deletes the oldest. Issuance is serialized
    on the account's row, and deletes the account's expired challenges.
    """
    op = request.op
    if op not in zk_key_proof.OPS:
        raise zk_key_proof.malformed("op must be one of: " + ", ".join(zk_key_proof.OPS))
    # Refuse BEFORE charging the budget: a temporary session is the owner's own row, so a charged refusal
    # would let a leaked temporary credential spend the owner's budget (see the key-update routes).
    if op in ("bootstrap", "owner_reset") and getattr(current_user, "_is_temp_session", False):
        raise zk_key_proof.KeyProofRefusal("zk-key-proof-interactive-only")
    _ecc_rate_limit(current_user, "key_proof_challenge")

    try:
        vid = uuid.UUID(str(vault_id))
    except (ValueError, TypeError):
        if op == "create":
            raise zk_key_proof.malformed("the vault id is not a UUID")
        raise HTTPException(status_code=403, detail="No access to this vault's keys")
    keypair = db.query(UserKeyPair.id).filter(UserKeyPair.user_id == current_user.id).first()

    if op == "create":
        mode = request.mode or "direct"
        if mode not in zk_key_proof.MODES:
            raise zk_key_proof.malformed("mode must be direct or hierarchical")
        # The checks POST /vaults makes, from the same helpers, so the two cannot drift.
        from app.api.api_server import _check_create_vault_type, _require_vault_id_unused
        check_endpoint_permission(db, current_user, "VAULT_CREATE")
        _check_create_vault_type(db, current_user, "zero_knowledge")
        _require_vault_id_unused(db, vid)
        if keypair is None:
            raise HTTPException(status_code=400,
                                detail="Set up your encryption key before creating a zero-knowledge vault.")
        state = {"mode": mode, "dek_epoch": 1, "team_epoch": 1}
        verifier = None
    else:
        vault = db.query(Vault).filter(Vault.id == vid).first()
        if not _reaches_vault(db, vault, current_user.id):
            raise HTTPException(status_code=403, detail="No access to this vault's keys")
        if not may_release_vault_key(db, current_user, vault):
            raise HTTPException(status_code=403, detail=TEMP_ZK_KEY_ACCESS_DENIED)
        enforce_vault(current_user, str(vid))
        check_endpoint_permission(db, current_user, "VAULT_PERMISSIONS", {"vault_id": str(vid)})
        if is_scoped(current_user) and "vault.change_permissions" not in set(
                effective_vault_caps(current_user, str(vid))):
            raise HTTPException(status_code=403, detail="Temporary credential scope does not permit this action")
        if not _can_manage_vault(db, vault, current_user):
            raise HTTPException(status_code=403,
                                detail="Only the vault owner or a manager can change this vault's keys")
        if not _holds_current_key(db, vault, current_user.id):
            raise HTTPException(status_code=403,
                                detail="Only someone who holds this vault's key can change its keys")
        if keypair is None:
            raise HTTPException(status_code=400, detail="No encryption key is set up for this account.")
        if op == "owner_reset" and str(vault.owner_id) != str(current_user.id):
            raise HTTPException(status_code=403, detail="Only the vault's owner can reset its key")
        hierarchical = _is_hierarchical(vault)
        row = _current_key_proof(db, vault)
        if op == "bootstrap":
            if hierarchical:
                raise zk_key_proof.malformed("a team vault's key check needs no setup")
            if row is not None:
                raise zk_key_proof.KeyProofRefusal("zk-key-proof-exists")
        if (hierarchical and op not in zk_key_proof.OPS_WITHOUT_CURRENT_KEY
                and _verifier_sha256(getattr(vault, 'team_public_key', None)) is None):
            raise zk_key_proof.KeyProofRefusal("zk-key-proof-verifier-unusable")
        verifier = None if op == "bootstrap" else _challenge_verifier(vault, row)
        state = {
            "mode": "hierarchical" if hierarchical else "direct",
            "dek_epoch": getattr(vault, 'dek_version', 1) or 1,
            "team_epoch": getattr(vault, 'team_key_version', 1) or 1,
        }

    # Serialize issuance on the account's row, so the cap holds under concurrent requests.
    db.query(User).filter(User.id == current_user.id).with_for_update().first()
    now = datetime.utcnow()
    db.query(ZkKeyProofChallenge).filter(
        ZkKeyProofChallenge.user_id == current_user.id,
        ZkKeyProofChallenge.created_at < now - timedelta(seconds=zk_key_proof.CHALLENGE_TTL_SECONDS),
    ).delete(synchronize_session=False)
    live = db.query(ZkKeyProofChallenge.id).filter(
        ZkKeyProofChallenge.user_id == current_user.id,
    ).order_by(ZkKeyProofChallenge.created_at.asc(), ZkKeyProofChallenge.id.asc()).all()
    excess = len(live) - (_KEY_PROOF_MAX_LIVE_CHALLENGES - 1)
    if excess > 0:
        db.query(ZkKeyProofChallenge).filter(
            ZkKeyProofChallenge.id.in_([r.id for r in live[:excess]])
        ).delete(synchronize_session=False)

    server_private_pem, server_public_pem, nonce = zk_key_proof.generate_challenge()
    ch = ZkKeyProofChallenge(
        user_id=current_user.id, vault_id=vid, op=op,
        server_private_key_sealed=encrypt_secret(server_private_pem),
        nonce=nonce, mode=state["mode"], dek_epoch=state["dek_epoch"], team_epoch=state["team_epoch"],
        verifier_sha256=_verifier_sha256((verifier or {}).get("public_key")),
        created_at=now,
    )
    db.add(ch)
    db.commit()
    return {
        "challenge_id": str(ch.id),
        "server_ephemeral_public_key": server_public_pem,
        "nonce": nonce,
        "expires_in": zk_key_proof.CHALLENGE_TTL_SECONDS,
        "mode": state["mode"],
        "dek_epoch": state["dek_epoch"],
        "team_epoch": state["team_epoch"],
        "verifier": verifier,
    }


# =============================================================================
# Key proof: the guarded requests
# =============================================================================
# Rotating a zero-knowledge vault's key, sharing it, setting its name-index key and creating one each
# answer a challenge from the route above. Every one of them runs the same steps, in this order:
#
#   1. the header and the shape of every piece of key material in the body, refused with 400 before
#      anything is consumed, so an honest client cannot destroy its own challenge;
#   2. the challenge, claimed and deleted in its own commit BEFORE the vault row lock: a wrong answer
#      costs a fresh, rate-limited challenge, and the handlers hold the lock to one final commit;
#   3. under the lock: the key-holder check, the state pin (the vault is still in the state the
#      challenge was issued for) and the MACs, before anything in the body is used beyond hashing it;
#   4. the change and the proof row in one commit, then the audit row.
#
# A request without a header is refused (428) unless the host operator turned enforcement off; then it
# runs as it did before proofs existed, is recorded as zk_key_proof_absent, and stores no proof material.


@dataclass(frozen=True)
class _IssuedChallenge:
    """A consumed challenge row, captured before its deletion."""
    id: str
    op: str
    nonce: str
    server_private_pem: str
    mode: str
    dek_epoch: int
    team_epoch: int
    verifier_sha256: Optional[str]


def _key_proof_header(http_request, *, always: bool = False) -> Optional["zk_key_proof.ProofHeader"]:
    """The request's parsed key-proof header, or None for a request without one that may still go ahead.

    Without a header: 428 while enforcement is on, and always for the operations that exist only with
    proofs (`always`). A header that is present but malformed is a 400."""
    raw = http_request.headers.get(zk_key_proof.HEADER_NAME) if http_request is not None else None
    if raw is None:
        if always or zk_key_proof.enforcement_enabled():
            raise zk_key_proof.KeyProofRefusal("zk-key-proof-required")
        return None
    try:
        return zk_key_proof.parse_header(raw)
    except zk_key_proof.MalformedProof as exc:
        raise zk_key_proof.malformed(str(exc))


def _direct_proof_material(value, name: str) -> dict:
    """A direct epoch's proof material {public_key, sealed_private_key, dek_check}, shape-checked. The
    server cannot open the sealed key and does not try; members' clients check it against the DEK."""
    if not isinstance(value, dict):
        raise zk_key_proof.malformed(f"{name} is required")
    try:
        zk_key_proof.public_point(value.get("public_key"))
        zk_key_proof.validate_sealed_key(value.get("sealed_private_key"))
        zk_key_proof.validate_mac32(value.get("dek_check"), "dek_check")
    except zk_key_proof.MalformedProof as exc:
        raise zk_key_proof.malformed(f"{name}: {exc}")
    return {"public_key": value["public_key"], "sealed_private_key": value["sealed_private_key"],
            "dek_check": value["dek_check"]}


def _lineage_tag_or_none(value, *, required: bool) -> Optional[str]:
    """A rotation's lineage tag (base64 of 32 bytes), or None where one may be left out."""
    if value is None and not required:
        return None
    try:
        zk_key_proof.validate_mac32(value, "lineage_tag")
    except zk_key_proof.MalformedProof as exc:
        raise zk_key_proof.malformed(str(exc))
    return value


def _p384_or_malformed(pem, name: str) -> bytes:
    """The point of a public key the request installs, or 400."""
    try:
        return zk_key_proof.public_point(pem)
    except zk_key_proof.MalformedProof:
        raise zk_key_proof.malformed(f"{name} is not a P-384 public key")


def _audit_key_proof_failed(db: Session, user: User, vault_id, op: str, reason: str,
                            ch: Optional[_IssuedChallenge] = None) -> None:
    """Record a refused proof: which operation and why (`no_live_challenge`, `expired`, `identity`,
    `current_key` or `new_key`). Never the header, a MAC, the nonce or the body."""
    details = {"op": op, "reason": reason}
    if ch is not None:
        details.update(mode=ch.mode, dek_epoch=ch.dek_epoch, team_epoch=ch.team_epoch)
    _audit_zk(db, user, "zk_key_proof_failed", resource_id=vault_id, details=details, status="failure")


def _audit_key_proof_absent(db: Session, user: User, vault_id, op: str, mode: Optional[str]) -> None:
    """Record a key change accepted without a proof, which only happens while enforcement is off."""
    _audit_zk(db, user, "zk_key_proof_absent", resource_id=vault_id,
              details={"op": op, "mode": mode or "direct"}, status="success")


def _consume_key_proof_challenge(db: Session, user: User, *, vault_id, op: str,
                                 header: "zk_key_proof.ProofHeader") -> _IssuedChallenge:
    """Claim the challenge the header names -- issued to this account, for this vault and operation --
    and delete it, in its own commit. Consumption never depends on the outcome, so every attempt at a
    proof costs a fresh challenge. Missing, expired, or a key this deployment did not seal: 403."""
    try:
        vid = uuid.UUID(str(vault_id))
    except (TypeError, ValueError):
        raise zk_key_proof.KeyProofRefusal("zk-key-proof-failed")
    row = db.query(ZkKeyProofChallenge).filter(
        ZkKeyProofChallenge.id == uuid.UUID(header.challenge_id),
        ZkKeyProofChallenge.user_id == user.id,
        ZkKeyProofChallenge.vault_id == vid,
        ZkKeyProofChallenge.op == op,
    ).with_for_update().first()
    if row is None:
        db.rollback()
        _audit_key_proof_failed(db, user, vid, op, "no_live_challenge")
        raise zk_key_proof.KeyProofRefusal("zk-key-proof-failed")
    created_at, sealed = row.created_at, row.server_private_key_sealed
    captured = dict(id=str(row.id), op=row.op, nonce=row.nonce, mode=row.mode, dek_epoch=row.dek_epoch,
                    team_epoch=row.team_epoch, verifier_sha256=row.verifier_sha256)
    db.delete(row)
    db.commit()
    expired = created_at is None or (
        datetime.utcnow() - created_at) > timedelta(seconds=zk_key_proof.CHALLENGE_TTL_SECONDS)
    if expired:
        _audit_key_proof_failed(db, user, vid, op, "expired")
        raise zk_key_proof.KeyProofRefusal("zk-key-proof-failed")
    try:
        server_private_pem = _unseal_challenge_key(sealed, captured["id"])
    except ValueError:
        # Not a key this deployment sealed: someone wrote the row who is not this server.
        _audit_key_proof_failed(db, user, vid, op, "no_live_challenge")
        raise zk_key_proof.KeyProofRefusal("zk-key-proof-failed")
    return _IssuedChallenge(server_private_pem=server_private_pem, **captured)


def _live_verifier_pem(db: Session, locked: Vault) -> Optional[str]:
    """The public key a proof of the vault's current key is checked against, as stored: the team public
    key of a hierarchical vault, the current epoch's proof key of a direct one (None without a row)."""
    if _is_hierarchical(locked):
        return getattr(locked, 'team_public_key', None)
    row = _current_key_proof(db, locked)
    return row.proof_public_key if row is not None else None


def _pin_key_proof_state(db: Session, ch: _IssuedChallenge, locked: Vault) -> None:
    """The vault must still be in the state the challenge was issued for: its mode, both epochs and its
    verifier. Anything else means the key changed meanwhile, and the caller prepares again (409)."""
    live = (
        "hierarchical" if _is_hierarchical(locked) else "direct",
        getattr(locked, 'dek_version', 1) or 1,
        getattr(locked, 'team_key_version', 1) or 1,
        _verifier_sha256(_live_verifier_pem(db, locked)),
    )
    if live != (ch.mode, ch.dek_epoch, ch.team_epoch, ch.verifier_sha256):
        db.rollback()
        raise zk_key_proof.KeyProofRefusal("zk-key-proof-stale")


def _current_key_verifier(db: Session, locked: Vault) -> str:
    """The verifier a current-key proof is checked against. A direct epoch with no proof key yet needs a
    bootstrap first (428); a team key that is not a usable P-384 key cannot verify anything (409)."""
    if _is_hierarchical(locked):
        pem = getattr(locked, 'team_public_key', None)
        if _verifier_sha256(pem) is None:
            db.rollback()
            raise zk_key_proof.KeyProofRefusal("zk-key-proof-verifier-unusable")
        return pem
    row = _current_key_proof(db, locked)
    if row is None:
        db.rollback()
        raise zk_key_proof.KeyProofRefusal("zk-key-proof-setup-required")
    return row.proof_public_key


def _verify_key_proof(db: Session, user: User, ch: _IssuedChallenge, header, *, vault_id, body: bytes,
                      current_pem: Optional[str], new_pem: Optional[str]) -> None:
    """Check every MAC the operation requires: identity always; the current key unless the operation is
    one of the two that install the first verifier or replace damaged material; the new key whenever the
    request installs one. A MAC the server does not require is ignored. On failure: roll back, record
    the first role that failed, 403 (one sentence for every failure)."""
    if ch.op in zk_key_proof.OPS_WITHOUT_CURRENT_KEY:
        current_pem = None
    identity_pem = db.query(UserKeyPair.public_key).filter(UserKeyPair.user_id == user.id).scalar()
    try:
        digest = zk_key_proof.transcript(
            op=ch.op, challenge_id=ch.id, nonce_b64=ch.nonce, user_id=str(user.id), vault_id=str(vault_id),
            mode=ch.mode, dek_epoch=ch.dek_epoch, team_epoch=ch.team_epoch,
            identity_public_key=identity_pem, current_public_key=current_pem, new_public_key=new_pem,
            body=body,
        )
    except zk_key_proof.MalformedProof:
        digest = None
    failed = None
    if digest is None or not zk_key_proof.verify_role(
            zk_key_proof.ROLE_IDENTITY, ch.server_private_pem, identity_pem, digest, header.identity_mac):
        failed = "identity"
    elif current_pem is not None and not zk_key_proof.verify_role(
            zk_key_proof.ROLE_CURRENT_KEY, ch.server_private_pem, current_pem, digest, header.current_key_mac):
        failed = "current_key"
    elif new_pem is not None and not zk_key_proof.verify_role(
            zk_key_proof.ROLE_NEW_KEY, ch.server_private_pem, new_pem, digest, header.new_key_mac):
        failed = "new_key"
    if failed:
        db.rollback()
        _audit_key_proof_failed(db, user, vault_id, ch.op, failed, ch)
        if failed == "identity":
            # A session for this account without the account's own key: its user is told (at most once an hour).
            zk_notices.failed_identity_proof(db, user)
        raise zk_key_proof.KeyProofRefusal("zk-key-proof-failed")


async def _raw_body(http_request) -> bytes:
    """The request body exactly as received: what the proof's transcript binds. Starlette keeps the bytes
    it read for the body model, so this is those same bytes."""
    return await http_request.body()


class KeyProofBootstrapRequest(BaseModel):
    """A direct vault epoch's proof material, for an epoch made before key proofs existed (or while they
    were not required): the proof public key, its private key sealed under the epoch's DEK, and the key
    check. The server checks only their shape; members' clients check them against the DEK."""
    dek_epoch: int
    public_key: Optional[str] = None
    sealed_private_key: Optional[str] = None
    dek_check: Optional[str] = None


@router.put("/vaults/{vault_id}/key-proof")
@require_endpoint_permission("VAULT_PERMISSIONS")
@require_vault_cap("vault.change_permissions")
async def bootstrap_key_proof(
    vault_id: str,
    request: KeyProofBootstrapRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    http_request: Request = None,
):
    """Install the proof material of a direct vault's current epoch that has none ("bootstrap").

    One of the two operations that accept a proof without the current key, since there is no verifier to
    prove against yet. It needs a manager who holds the current key, in an interactive session, proving
    their own identity key and the proof key they install -- so an account taken over, which lacks the
    identity key, can neither set it up nor plant material before an honest manager does. Rows are
    immutable: an epoch that has one answers 409 (the same material again from the same person, 200).
    A team vault needs none: its team public key is its verifier.
    """
    # Refused before the budget is charged: this installs durable security material.
    if getattr(current_user, "_is_temp_session", False):
        raise zk_key_proof.KeyProofRefusal("zk-key-proof-interactive-only")
    _ecc_rate_limit(current_user, "mutate")
    vault = db.query(Vault).filter(Vault.id == vault_id).first()
    if not vault:
        raise HTTPException(status_code=404, detail="Vault not found")
    if getattr(vault, 'type', None) != 'zero_knowledge' or _is_hierarchical(vault):
        raise zk_key_proof.malformed("only a direct zero-knowledge vault's key check is set up this way")
    if not _can_manage_vault(db, vault, current_user):
        raise HTTPException(status_code=403,
                            detail="Only the vault owner or a manager can set up this vault's key check")
    header = _key_proof_header(http_request, always=True)
    material = _direct_proof_material(
        {"public_key": request.public_key, "sealed_private_key": request.sealed_private_key,
         "dek_check": request.dek_check}, "the key check material")
    raw_body = await _raw_body(http_request)
    ch = _consume_key_proof_challenge(db, current_user, vault_id=vault.id, op="bootstrap", header=header)
    # The material is for the epoch the challenge was issued at; under the lock below, that epoch must still
    # be the vault's current one.
    if request.dek_epoch != ch.dek_epoch:
        raise zk_key_proof.KeyProofRefusal("zk-key-proof-stale")

    locked = (db.query(Vault).populate_existing()
              .filter(Vault.id == vault_id).with_for_update().first())
    if locked is None:
        raise HTTPException(status_code=404, detail="Vault not found")
    if not _holds_current_key(db, locked, current_user.id):
        # A refusal under the lock ends the transaction first. Left to the session's teardown, the lock
        # would outlive the answer, and a request waiting for it could stall the whole server.
        db.rollback()
        raise HTTPException(status_code=403,
                            detail="Only someone who holds this vault's key can set up its key check")
    epoch = getattr(locked, 'dek_version', 1) or 1
    if (ch.mode, ch.dek_epoch, ch.team_epoch) != ("direct", epoch, getattr(locked, 'team_key_version', 1) or 1):
        db.rollback()
        raise zk_key_proof.KeyProofRefusal("zk-key-proof-stale")
    existing = _current_key_proof(db, locked)
    unchanged = False
    if existing is not None:
        # Someone set it up since the challenge. The same material from the same person is a retry.
        unchanged = (str(existing.created_by) == str(current_user.id)
                     and (existing.proof_public_key, existing.sealed_private_key, existing.dek_check)
                     == (material["public_key"], material["sealed_private_key"], material["dek_check"]))
        if not unchanged:
            db.rollback()
            raise zk_key_proof.KeyProofRefusal("zk-key-proof-exists")
    else:
        _pin_key_proof_state(db, ch, locked)
    _verify_key_proof(db, current_user, ch, header, vault_id=locked.id, body=raw_body,
                      current_pem=None, new_pem=material["public_key"])
    if unchanged:
        db.rollback()
        return {"status": "ok", "vault_id": str(locked.id), "dek_epoch": epoch, "unchanged": True}

    db.add(VaultKeyProof(
        vault_id=locked.id, dek_epoch=epoch, proof_public_key=material["public_key"],
        sealed_private_key=material["sealed_private_key"], dek_check=material["dek_check"],
        source="bootstrap", created_by=current_user.id,
    ))
    db.add(AuditLogger(db).build_row(
        action="zk_key_proof_bootstrapped", status="success", user=current_user, resource_type="vault",
        resource_id=str(locked.id), details={"op": "bootstrap", "mode": "direct", "dek_epoch": epoch},
    ))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise zk_key_proof.KeyProofRefusal("zk-key-proof-exists")
    return {"status": "ok", "vault_id": str(locked.id), "dek_epoch": epoch}


# The findings a member's app can report (POST /ecc/vaults/{id}/key-proof/report): the key check of a direct
# epoch that the member's DEK does not reproduce; a manager's copy of the epoch's sealed proof key that does not
# open with it; a team private key whose public point is not the vault's team public key; and a lineage tag
# that does not check out against the previous epoch's key, or is missing where one is due.
KEY_CHECK_FINDINGS = ("dek_check", "seal", "team_key", "lineage")


class KeyCheckReport(BaseModel):
    dek_epoch: int = Field(..., ge=1)
    finding: str = Field(..., max_length=16)


@router.post("/vaults/{vault_id}/key-proof/report")
async def report_key_check_mismatch(
    vault_id: str,
    request: KeyCheckReport,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Record that a member's app found a key that does not match this vault's key.

    A member's app checks the key it was given against the epoch's key check, a manager's app opens the
    epoch's sealed proof key, and every app compares the team key it unwrapped with the vault's team public
    key and checks the lineage tag of the current epoch. What fails is reported here: it is recorded
    (zk_key_check_mismatch) and the vault's owner is told in the app, once a day for each vault. A report
    changes nothing else, so filing one gives a member nothing: it cannot lower a check or block anyone.

    Open to anyone who holds a key of the vault at any epoch; everyone else gets the same 403 whether or
    not the vault exists, as GET /keys does."""
    _ecc_rate_limit(current_user, "mutate")
    vault = db.query(Vault).filter(Vault.id == vault_id).first()
    if not _reaches_vault(db, vault, current_user.id):
        raise HTTPException(status_code=403, detail="No access to this vault's keys")
    if not may_release_vault_key(db, current_user, vault):
        raise HTTPException(status_code=403, detail=TEMP_ZK_KEY_ACCESS_DENIED)
    enforce_vault(current_user, vault_id)
    holds_a_key = db.query(VaultMemberKey.id).filter(
        VaultMemberKey.vault_id == vault.id,
        VaultMemberKey.user_id == current_user.id,
        VaultMemberKey.is_active == True,  # noqa: E712
    ).first() is not None
    if not holds_a_key:
        raise HTTPException(status_code=403, detail="No access to this vault's keys")
    if request.finding not in KEY_CHECK_FINDINGS:
        raise HTTPException(status_code=400, detail="finding must be one of: " + ", ".join(KEY_CHECK_FINDINGS))
    if request.dek_epoch > (getattr(vault, 'dek_version', 1) or 1):
        raise HTTPException(status_code=400, detail="dek_epoch is not an epoch of this vault")
    mode = getattr(vault, 'key_wrapping_mode', None) or 'direct'
    _audit_zk(db, current_user, "zk_key_check_mismatch", resource_id=vault.id,
              details={"dek_epoch": request.dek_epoch, "finding": request.finding, "mode": mode})
    if str(vault.owner_id) != str(current_user.id):
        # The owner's own app shows them the same warning on the vault itself.
        zk_notices.key_check_mismatch(db, vault, request.finding)
    return {"status": "recorded", "vault_id": str(vault.id), "dek_epoch": request.dek_epoch,
            "finding": request.finding}


def _key_lookup_vaults(user):
    """The vaults whose members, owner and key holders the key lookup answers whatever the contacts rule says: every
    vault of the account (None), or, for a scoped temporary credential limited to some vaults, those among them whose
    permissions it may change (the ones it could rotate)."""
    if not is_scoped(user) or getattr(user, "_temp_vault_mode", "selected") == "all":
        return None
    caps = getattr(user, "_temp_vault_caps", {}) or {}
    everywhere = "vault.change_permissions" in set((getattr(user, "_temp_scope", None) or {}).get("caps", []))
    vaults = []
    for vault_id, held in caps.items():
        if everywhere or "vault.change_permissions" in set(held or []):
            try:
                vaults.append(uuid.UUID(str(vault_id)))
            except (ValueError, TypeError):
                continue
    return vaults


@router.get("/users/{user_id}/public-key")
async def get_user_public_key(
    user_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Return ANOTHER user's ECC public key so an existing vault member can wrap
    the vault DEK for them (zero-knowledge re-share). Public keys are not secret;
    only the public half is exposed.

    Scoped to callers who could legitimately share a vault (own/manage one, or admin) so this
    isn't a has-a-keypair enumeration oracle any authenticated account can sweep, and
    rate-limited on top. Non-sharers get 403 without revealing whether the target has a key."""
    _ecc_rate_limit(current_user, "public_key")
    if not _manages_any_vault(db, current_user):
        raise HTTPException(status_code=403, detail="Only a vault owner or manager may look up a member's key")
    # Someone the caller may reach (app/core/contacts.py), else answered as an id with no key, the answer for
    # nobody by that id: one statement decides, before any key is read. Someone who already shares a vault with the
    # caller is answered whatever the rule says: the caller sees them in that vault already, and a rotation needs
    # every remaining member's key.
    reached = contacts.may_reach(db, current_user, [user_id], contacts.policy(db), standing=contacts.ONCE_SET,
                                 exempt=contacts.shares_a_vault_with(current_user.id,
                                                                     within=_key_lookup_vaults(current_user)))
    kp = (db.query(UserKeyPair).filter(UserKeyPair.user_id == uuid.UUID(next(iter(reached)))).first()
          if reached else None)
    if not kp:
        return {"user_id": user_id, "public_key": None, "fingerprint": None, "has_keypair": False}
    # When the key was set up, and whether that was within 14 days after an administrator changed the
    # account's sign-in details or while its password was one someone else chose (null: set up before this
    # was recorded). Shown in the share dialog, so given only for someone the caller could pick there (the
    # recipient picker's own rule): for anyone else it would say, of any account, that an administrator
    # changed its sign-in details shortly before or chose its password.
    from app.api.api_server import _share_eligible_ids
    shareable = str(kp.user_id) in _share_eligible_ids(db, current_user, [kp.user_id])
    return {
        "user_id": user_id,
        "public_key": kp.public_key,
        "fingerprint": kp.fingerprint,
        "has_keypair": True,
        "registered_at": (kp.created_at.isoformat() if kp.created_at else None) if shareable else None,
        "registered_after_admin_change": kp.registered_after_admin_change if shareable else None,
    }


class GrantMemberKeyRequest(BaseModel):
    user_id: str
    # DIRECT vaults only -- rejected on the hierarchical path, whose rows are keyed by the
    # separate team epoch. The DEK epoch the supplied `wrapped_dek` was built against. A wrap is only meaningful
    # paired with its epoch, and the client is the only party that knows which one it used --
    # the server can read the vault's CURRENT epoch, which is a different question whenever a
    # rotation lands in between. Optional so a client that predates this field keeps working
    # (it gets the old, racy behaviour); supplied, it is verified under the row lock and a
    # mismatch is a 409, mirroring `from_version` on the rekey path.
    dek_version: Optional[int] = None
    # DIRECT mode: the DEK wrapped to the recipient's public key.
    wrapped_dek: Optional[str] = None          # base64
    ephemeral_public_key: Optional[str] = None  # base64, ephemeral ECDH public key for the unwrap
    # HIERARCHICAL mode: the TEAM PRIVATE key wrapped to the recipient's public key (O(1) —
    # the DEK is not re-wrapped per member; it stays wrapped to the team public key).
    wrapped_team_privkey: Optional[str] = None
    team_ephemeral_public_key: Optional[str] = None


@router.post("/vaults/{vault_id}/members")
@require_endpoint_permission("VAULT_PERMISSIONS")
@require_vault_cap("vault.change_permissions")
@_busy_when_a_deadlock_ends_it
@_released_when_refused
async def grant_member_key(
    vault_id: str,
    request: GrantMemberKeyRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    http_request: Request = None,
):
    """Store a vault DEK that a MANAGER WRAPPED IN THE BROWSER for another user
    (zero-knowledge sharing). The server only persists opaque ciphertext + the
    ephemeral public key; it never sees the DEK.

    Authorization: the caller must be the owner / a global admin / a Manager
    (_can_manage_vault) — the SAME gate as the authz grant POST /vaults/{id}/permissions,
    so this DEK-minting path is not a weaker surface that any plain member could use to
    re-grant a revoked user a working key. The caller must ALSO hold an active key (so they
    could actually unwrap+re-wrap the DEK). The recipient must have a registered keypair.

    The request carries a key proof (see "Key proof: the guarded requests"): the caller holds their own
    identity key and the vault's current key right now. With one, a direct vault's share must name the
    epoch its wrap was made at (`dek_version`)."""
    _ecc_rate_limit(current_user, "mutate")
    vault = db.query(Vault).filter(Vault.id == vault_id).first()
    if not vault:
        raise HTTPException(status_code=404, detail="Vault not found")

    if not _can_manage_vault(db, vault, current_user):
        raise HTTPException(status_code=403, detail="Only the vault owner or a manager can share this vault")

    granter_key = db.query(VaultMemberKey).filter(
        VaultMemberKey.vault_id == vault_id,
        VaultMemberKey.user_id == current_user.id,
        VaultMemberKey.is_active == True,
    ).first()
    if not granter_key:
        raise HTTPException(status_code=403, detail="You don't hold a key for this vault")

    # Someone the caller may reach (app/core/contacts.py: the caller's own contacts, a manager's not the owner's),
    # from one statement: nobody by that id and someone out of reach are the same 404, before the key is read. A
    # member of this vault (one whose key is pending) is reached already.
    target = contacts.reachable_account(db, current_user, request.user_id, contacts.policy(db),
                                        standing=contacts.ONCE_SET, exempt=contacts.member_of(vault.id))
    if not target:
        raise HTTPException(status_code=404, detail="Target user not found")
    if not db.query(UserKeyPair).filter(UserKeyPair.user_id == request.user_id).first():
        raise HTTPException(
            status_code=400,
            detail="Target user has not set up an encryption key",
        )

    # A Manager must not overwrite (or mint) the wrap of the OWNER or a PEER MANAGER. The server
    # holds only opaque wraps and cannot tell a correct DEK from an attacker's, so swapping the
    # wrap under a guaranteed key-holder or a peer would feed them a key of the caller's choosing:
    # they lose access to existing content and their new uploads become readable only to the
    # caller's pick. grant had NEITHER guard, unlike revoke (the owner-guard + peer-manager guard
    # below mirror it) and the index-key PUT (which 409s an overwrite for the same reason). Uses
    # the resolved target.id (canonical) so a non-canonical user_id string can't slip past. Keep
    # this ABOVE the direct/hierarchical split below so it protects both wrapping modes -- a
    # hierarchical vault's owner/peer TEAMPRIV wrap is overwritten by the same upsert.
    if str(target.id) == str(vault.owner_id) and str(current_user.id) != str(vault.owner_id):
        raise HTTPException(
            status_code=403,
            detail="Only the vault owner can set the owner's own key wrap",
        )
    if not _is_owner_or_admin(vault, current_user) and str(target.id) != str(current_user.id):
        peer = _member_row(db, vault.id, target.id)
        if peer and peer.manage_permission:
            raise HTTPException(
                status_code=403,
                detail="Only the vault owner or an admin can re-wrap a manager's key",
            )

    header = _key_proof_header(http_request)
    if header is not None and not _is_hierarchical(vault) and request.dek_version is None:
        # A proven share binds one epoch: the wrap is only meaningful at the epoch it was made at.
        raise zk_key_proof.malformed("dek_version is required with a key proof")
    raw_body = await _raw_body(http_request) if header else None
    ch = (_consume_key_proof_challenge(db, current_user, vault_id=vault.id, op="share", header=header)
          if header else None)

    # Re-read the vault under a row lock before deciding the epoch, so a rotation cannot
    # commit between the read and the upsert. populate_existing() is load-bearing: this
    # session already holds the row from the entry read, and without it the identity map
    # hands back the stale instance -- the lock would be taken and the value compared
    # would still predate it.
    #
    # The lock alone is not sufficient anyway: it stops the value moving during the write,
    # not the client's blob being older than the value we read. The declared epoch below
    # is the actual fix; the lock is what makes checking it meaningful.
    locked = (db.query(Vault).populate_existing()
              .filter(Vault.id == vault_id).with_for_update().first())
    if locked is None:
        # Hard-deleted between the entry read and here. Saying 404 is honest; defaulting
        # the epoch to 1 would answer a 409 naming an epoch that no longer exists.
        raise HTTPException(status_code=404, detail="Vault not found")
    # The granter hands out the key in use NOW, so they must hold it at the current epoch -- a
    # row only at an older epoch is not that key, and the check above accepts any epoch. Under the
    # lock, for the same reason as the rotation's check (see _holds_current_key).
    if not _holds_current_key(db, locked, current_user.id):
        raise HTTPException(status_code=403, detail="You don't hold this vault's current key")
    if ch is not None:
        _pin_key_proof_state(db, ch, locked)
        _verify_key_proof(db, current_user, ch, header, vault_id=locked.id, body=raw_body,
                          current_pem=_current_key_verifier(db, locked), new_pem=None)

    # HIERARCHICAL: store the recipient's wrap of the TEAM PRIVATE key at the current TEAM
    # epoch — O(1), the DEK is not touched. DIRECT: store the DEK wrapped to the recipient at
    # the current DEK epoch. Either way, upsert keyed by (vault, user, key_version) (the
    # table's uniqueness) so re-sharing refreshes the current-epoch row in place.
    if _is_hierarchical(locked):
        if not (request.wrapped_team_privkey and request.team_ephemeral_public_key):
            raise HTTPException(
                status_code=400,
                detail="This vault uses hierarchical wrapping; supply wrapped_team_privkey + team_ephemeral_public_key.",
            )
        if request.dek_version is not None:
            raise HTTPException(
                status_code=400,
                detail=("dek_version does not apply to a hierarchical vault; its member rows "
                        "are keyed by the team epoch. Omit it."),
            )
        epoch = getattr(locked, 'team_key_version', 1) or 1
        blob, eph, algo = request.wrapped_team_privkey, request.team_ephemeral_public_key, TEAMPRIV_ALGO
    else:
        if not (request.wrapped_dek and request.ephemeral_public_key):
            raise HTTPException(
                status_code=400,
                detail="This vault uses direct wrapping; supply wrapped_dek + ephemeral_public_key.",
            )
        epoch = getattr(locked, 'dek_version', 1) or 1
        if request.dek_version is not None and request.dek_version != epoch:
            raise HTTPException(
                status_code=409,
                detail=(f"Vault was re-keyed concurrently (current epoch {epoch}); "
                        "refetch the vault key and re-share."),
            )
        blob, eph, algo = request.wrapped_dek, request.ephemeral_public_key, DIRECT_DEK_ALGO

    existing = db.query(VaultMemberKey).filter(
        VaultMemberKey.vault_id == vault_id,
        VaultMemberKey.user_id == request.user_id,
        VaultMemberKey.key_version == epoch,
    ).first()
    if existing is not None and existing.is_active and str(existing.user_id) != str(current_user.id):
        # Someone else who already holds the current key keeps the copy they have. The server cannot
        # tell a correct wrap from one of another key, so replacing it would hand that person a key of
        # the caller's choosing: they could no longer open what is there, and what they upload next
        # would be readable to whoever chose it. A share to someone who holds the key adds nothing, so
        # it changes nothing and says so. A first share, bringing back a switched-off copy and
        # replacing your own still go ahead.
        db.rollback()
        return {"status": "ok", "unchanged": True, "vault_id": vault_id, "user_id": request.user_id,
                "key_version": epoch, "mode": getattr(vault, 'key_wrapping_mode', 'direct')}
    if existing:
        existing.wrapped_dek = blob
        existing.ephemeral_public_key = eph
        existing.wrapping_algorithm = algo
        existing.is_active = True
        existing.granted_by = current_user.id
        existing.granted_at = datetime.now(timezone.utc)
        existing.revoked_at = None
        existing.revoked_by = None
    else:
        db.add(VaultMemberKey(
            vault_id=vault_id,
            user_id=request.user_id,
            wrapped_dek=blob,
            ephemeral_public_key=eph,
            wrapping_algorithm=algo,
            key_version=epoch,
            granted_by=current_user.id,
            granted_at=datetime.now(timezone.utc),
        ))
    db.commit()  # persist the grant on its own — authoritative, BEFORE any best-effort cleanup
    # The share landed, so drop any pending onboarding invite for this (vault, recipient)
    # — belt-and-suspenders (it is normally already cleared when the recipient registered a
    # keypair). A SEPARATE commit so a cleanup failure can only drop the stale invite, never
    # roll back the grant we already committed and are about to report as ok.
    try:
        db.query(ZKShareInvite).filter(
            ZKShareInvite.vault_id == vault_id,
            ZKShareInvite.target_user_id == request.user_id,
        ).delete(synchronize_session=False)
        db.commit()
    except Exception:  # noqa: BLE001
        db.rollback()
    _audit_zk(db, current_user, "zk_member_key_granted", resource_id=vault_id,
              details={"target_user_id": str(request.user_id), "key_version": epoch,
                       "mode": getattr(vault, 'key_wrapping_mode', 'direct'),
                       "proof": "key" if ch is not None else "absent"})
    if ch is None:
        _audit_key_proof_absent(db, current_user, vault_id, "share", getattr(vault, 'key_wrapping_mode', None))
    return {"status": "ok", "vault_id": vault_id, "user_id": request.user_id,
            "key_version": epoch, "mode": getattr(vault, 'key_wrapping_mode', 'direct')}


class ZKInviteRequest(BaseModel):
    # Coerce at the boundary (mirrors the grant/revoke path params) so a non-canonical UUID
    # can't slip past a string comparison.
    user_id: uuid.UUID


@router.post("/vaults/{vault_id}/invites")
@require_endpoint_permission("VAULT_PERMISSIONS")
@require_vault_cap("vault.change_permissions")
async def invite_to_vault(
    vault_id: str,
    request: ZKInviteRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Invite a KEYLESS user to a zero-knowledge vault (team-onboarding for keyless recipients).

    A zero-knowledge DEK can only be wrapped for a user who has an encryption key, so a
    manager cannot share directly with a keyless recipient. Instead of a dead-end, this
    records the intent and lets us prompt the recipient to set up a key; the manager then
    re-shares (POST .../members) once they have one. NO key material is created here.
    Manager-gated exactly like the grant path (owner / global admin / Manager)."""
    _ecc_rate_limit(current_user, "mutate")
    vault = db.query(Vault).filter(Vault.id == vault_id).first()
    if not vault:
        raise HTTPException(status_code=404, detail="Vault not found")
    if not _can_manage_vault(db, vault, current_user):
        raise HTTPException(status_code=403, detail="Only the vault owner or a manager can invite members")
    # Someone the caller may reach (app/core/contacts.py), from one statement: nobody by that id and someone out of
    # reach are the same 404, before the key is read. A member of this vault (asked to set up the key their
    # membership waits for) is reached already.
    target = contacts.reachable_account(db, current_user, request.user_id, contacts.policy(db),
                                        standing=contacts.ONCE_SET, exempt=contacts.member_of(vault.id))
    if not target:
        raise HTTPException(status_code=404, detail="Target user not found")
    # Only keyless users need an invite; a user WITH a key can be shared to directly.
    if db.query(UserKeyPair).filter(UserKeyPair.user_id == request.user_id).first():
        raise HTTPException(
            status_code=400,
            detail="This user already has an encryption key — share the vault with them directly.",
        )
    existing = db.query(ZKShareInvite).filter(
        ZKShareInvite.vault_id == vault_id,
        ZKShareInvite.target_user_id == request.user_id,
    ).first()
    if existing:
        existing.invited_by = current_user.id
        existing.created_at = datetime.utcnow()
    else:
        db.add(ZKShareInvite(vault_id=vault_id, target_user_id=request.user_id,
                             invited_by=current_user.id))
    try:
        db.commit()
    except IntegrityError as e:
        if getattr(e.orig, "pgcode", None) == "23503":      # the vault or the person was deleted meanwhile: not invited
            raise
        # A concurrent invite for the same (vault, target) already created the row — the
        # UNIQUE constraint held, so this is an idempotent no-op, not a 500. (Mirrors the
        # lost-unique-race handling on the rename path.)
        db.rollback()
        return {"status": "invited", "vault_id": vault_id, "user_id": str(request.user_id)}
    _audit_zk(db, current_user, "zk_share_invited", resource_id=vault_id,
              details={"target_user_id": str(request.user_id)})
    return {"status": "invited", "vault_id": vault_id, "user_id": str(request.user_id)}


@router.get("/keys/invites")
async def list_share_invites(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """The CURRENT user's pending zero-knowledge share invites, so the UI can prompt a
    keyless recipient to set up an encryption key. `needs_keypair` is True when they have
    no key yet (the case worth prompting on). No key material is involved; the vault name
    stays client-sealed, so only the vault id + inviter are returned."""
    has_keypair = db.query(UserKeyPair).filter(
        UserKeyPair.user_id == current_user.id
    ).first() is not None
    rows = db.query(ZKShareInvite).filter(
        ZKShareInvite.target_user_id == current_user.id
    ).order_by(ZKShareInvite.created_at.desc()).all()
    invites = []
    for r in rows:
        inviter = db.query(User).filter(User.id == r.invited_by).first() if r.invited_by else None
        invites.append({
            "vault_id": str(r.vault_id),
            "invited_by": str(r.invited_by) if r.invited_by else None,
            "invited_by_username": getattr(inviter, "username", None),
            "created_at": r.created_at.isoformat() if r.created_at else None,
        })
    return {"needs_keypair": not has_keypair, "count": len(invites), "invites": invites}


@router.delete("/vaults/{vault_id}/members/{user_id}")
@require_endpoint_permission("VAULT_PERMISSIONS")
@require_vault_cap("vault.change_permissions")
async def revoke_member_key(
    vault_id: str,
    user_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Deactivate a member's wrapped DEK(s) WITHOUT rotating the vault DEK (legacy /
    back-compat path).

    Authorization: owner / global admin / Manager (_can_manage_vault) — the SAME gate as
    rekey_vault and POST /vaults/{id}/permissions, so deactivating another user's key is not
    a weaker surface than a plain permission change. Previously this required only that the
    caller HOLD an active key for the vault, which let any shared member (or, before the auth
    delegation fix, a revoked/locked token) deactivate any OTHER member's — including the
    OWNER's — wrapped DEK rows.

    The vault owner can never be revoked: the orphan reconciler skips owner rows and a rekey
    needs the owner's DEK, so removing the owner's key would permanently lock the vault's
    guaranteed key-holder out with no self-rescue. Mirrors the rekey owner-guard.

    This only stops the member from unwrapping via the server; it does NOT give forward
    secrecy, because the member (and anyone who already unwrapped) has seen the current
    DEK and can still read existing and future same-epoch content. For a real revoke use
    POST /ecc/vaults/{vault_id}/rekey, which mints a NEW DEK epoch the removed member never
    receives (the browser revoke flow calls /rekey). Deactivates the member's rows across
    ALL epochs so no stale-epoch key is left readable."""
    _ecc_rate_limit(current_user, "mutate")
    vault = db.query(Vault).filter(Vault.id == vault_id).first()
    if not vault:
        raise HTTPException(status_code=404, detail="Vault not found")
    # Take the vault row lock a rotation holds from its key-holder check to its commit. The rows
    # below are then read after any rotation in flight has committed, so a key it just wrote for
    # this member at the new epoch is deactivated with the rest (and the vault reports the rotation
    # it now owes) instead of being left active; and a rotation that starts after this one sees the
    # member's keys already gone. What the caller may do, and whether the member is a manager, is
    # asked under it: either may have changed while this waited.
    if _can_manage_vault(db, vault, current_user):
        vault = db.query(Vault).populate_existing().filter(Vault.id == vault_id).with_for_update().first()
        if not vault:
            raise HTTPException(status_code=404, detail="Vault not found")
    if not _can_manage_vault(db, vault, current_user):
        raise HTTPException(status_code=403, detail="Only the vault owner or a manager can revoke a member's key")
    # user_id is a uuid.UUID (FastAPI-coerced from the path), so this compares canonical
    # UUIDs — a non-canonical form (uppercase / hyphen-less) can't slip past the owner-guard
    # while the DB (which normalizes UUID text) still matches the owner's rows below.
    if user_id == vault.owner_id:
        raise HTTPException(status_code=400, detail="Cannot revoke the vault owner")
    # A Manager cannot unseat a PEER Manager — that stays owner/admin-only, matching
    # DELETE /vaults/{id}/permissions (which the browser revoke flow pairs this with).
    if not _is_owner_or_admin(vault, current_user):
        peer = _member_row(db, vault.id, user_id)
        if peer and peer.manage_permission:
            raise HTTPException(status_code=403, detail="Only the vault owner or an admin can revoke a manager")
    rows = db.query(VaultMemberKey).filter(
        VaultMemberKey.vault_id == vault_id,
        VaultMemberKey.user_id == user_id,
        VaultMemberKey.is_active == True,
    ).all()
    for mk in rows:
        mk.is_active = False
        mk.revoked_at = datetime.now(timezone.utc)
        mk.revoked_by = current_user.id
    # Their copy of the name-index key goes with them, also where a rotation switched the keys off before.
    if name_index_keys.switch_off(db, [vault.id], user_id, current_user.id) or rows:
        db.commit()
    _audit_zk(db, current_user, "zk_member_key_revoked", resource_id=vault_id,
              details={"target_user_id": str(user_id), "keys_deactivated": len(rows)})
    return {"status": "ok"}


# =============================================================================
# Zero-knowledge DEK rotation on revoke (forward-only versioning)
# =============================================================================

class MemberKeyWrap(BaseModel):
    """One member's copy of the wrapped key material, wrapped to their public key in the browser.
    DIRECT rekey: wrapped_dek is the new DEK. HIERARCHICAL team rotation: wrapped_dek is the new
    TEAM PRIVATE key (the field is generic)."""
    user_id: str
    wrapped_dek: str = Field(..., max_length=8192)
    ephemeral_public_key: str = Field(..., max_length=8192)


class RekeyRequest(BaseModel):
    """Atomic revoke + rotation. The browser does all crypto and submits opaque wraps; the
    server bumps the epoch(s) in one transaction and never sees a DEK or team private key.

    DIRECT vaults: member_keys = the new DEK wrapped for every REMAINING member.
    HIERARCHICAL vaults: a new DEK is ALWAYS minted (team_dek_wrapped, wrapped to a team pubkey).
      - Routine rotation (team keypair unchanged): member_keys MUST be empty.
      - Team-member revoke (forward secrecy): supply a NEW team_public_key (!= stored) and
        member_keys = the new TEAM PRIVATE key wrapped for every remaining member.
    """
    from_version: int = Field(..., description="DEK epoch the client rotated FROM (optimistic lock)")
    to_version: int = Field(..., description="DEK epoch the client rotated TO (must be from_version+1)")
    # A UUID (not a bare str) so the owner-guard below compares canonical UUIDs: a
    # non-canonical form can't slip past `str(revoke_user_id) == str(owner_id)` while the
    # DB still normalizes it and deactivates the owner's rows.
    revoke_user_id: Optional[uuid.UUID] = Field(None, description="member being removed, if any")
    member_keys: List[MemberKeyWrap] = Field(..., max_length=512, description="per-remaining-member wraps (empty for a routine hierarchical rotation)")
    # Hierarchical only:
    team_dek_wrapped: Optional[str] = Field(None, description="the new DEK wrapped to a team public key")
    team_dek_ephemeral_public_key: Optional[str] = None
    team_public_key: Optional[str] = Field(None, description="a NEW team public key (presence => team-keypair rotation)")
    # With a key proof. DIRECT: the new epoch's proof material {public_key, sealed_private_key,
    # dek_check}, the proof key sealed under the new DEK. Both modes: the lineage tag, a MAC by the
    # previous epoch's DEK over what this rotation installs, so members can tell it came from a holder.
    next_key_proof: Optional[Dict[str, Any]] = None
    lineage_tag: Optional[str] = None
    # The owner's repair of damaged key material: a rotation to fresh material that proves the owner's
    # identity key and the new key but not the current one (which may be what is damaged). Only the
    # owner, holding a current-epoch key row, in an interactive session, past the owner-reset step-up.
    owner_reset: Optional[StrictBool] = None


@router.get("/vaults/{vault_id}/member-keys")
async def list_member_keys(
    vault_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return the authoritative re-wrap target list for a rotation: the distinct users
    who currently hold an ACTIVE key at the vault's current epoch, plus current_dek_version.
    Public routing info only (user ids + the current epoch) — NEVER other members' wrapped
    blobs. The caller must hold an active key for the vault. Runs the orphan reconciler
    first so the target set excludes users whose access was already removed."""
    vault = db.query(Vault).filter(Vault.id == vault_id).first()
    # Membership is proven BEFORE existence is revealed: a non-member gets 403 whether or not the
    # vault exists, so this endpoint is not a vault-existence oracle to a stranger (parity with the
    # DEK/index-key GETs). enforce_vault + the scoped-cap gate below key on the id only and are safe
    # on a missing vault; the existence 404 is deferred until after the caller is a proven member.

    # Confine a scoped temp credential to its granted vaults (parity with the standard read
    # path). Without it a cred scoped to vault A could enumerate vault B's member roster here.
    enforce_vault(current_user, vault_id)
    # A scoped temp credential must also hold a permission-view (or -change) capability to enumerate
    # the member roster (user ids) — a see_files-only cred should not read the permission surface, but
    # a legitimate rekey cred (change_permissions) must. No-op for normal principals.
    if is_scoped(current_user) and not (
        {"vault.see_permissions", "vault.change_permissions"} & set(effective_vault_caps(current_user, vault_id))
    ):
        raise HTTPException(status_code=403, detail="Temporary credential scope does not permit this action")

    caller_key = db.query(VaultMemberKey).filter(
        VaultMemberKey.vault_id == vault_id,
        VaultMemberKey.user_id == current_user.id,
        VaultMemberKey.is_active == True,  # noqa: E712
    ).first()
    if not caller_key:
        raise HTTPException(status_code=403, detail="You don't hold a key for this vault")
    # Proven member from here — safe to disclose a genuinely-missing vault (a former member of a
    # deleted vault, not a stranger enumerating ids).
    if not vault:
        raise HTTPException(status_code=404, detail="Vault not found")

    _reconcile_orphan_member_keys(db, vault)

    current = getattr(vault, 'dek_version', 1) or 1
    if _is_hierarchical(vault):
        # Hierarchical members hold TEAMPRIV rows keyed by the TEAM epoch (not dek_version);
        # the re-wrap target on a team-keypair rotation is the active TEAMPRIV holders at it.
        team_epoch = getattr(vault, 'team_key_version', 1) or 1
        rows = db.query(VaultMemberKey.user_id).filter(
            VaultMemberKey.vault_id == vault_id,
            VaultMemberKey.key_version == team_epoch,
            VaultMemberKey.wrapping_algorithm.in_(TEAMPRIV_ALGOS),
            VaultMemberKey.is_active == True,  # noqa: E712
        ).distinct().all()
        # Intersect with current authz — the SAME filter rekey_vault applies — so the client's
        # supplied set matches the server's `remaining` exactly (a sub-grace orphan holder would
        # otherwise be listed here but dropped in rekey, 400-ing a legitimate rotation).
        return {"vault_id": vault_id, "current_dek_version": current,
                "team_key_version": team_epoch, "mode": "hierarchical",
                "members": [str(r[0]) for r in rows if _is_member(db, vault, r[0])]}
    rows = db.query(VaultMemberKey.user_id).filter(
        VaultMemberKey.vault_id == vault_id,
        VaultMemberKey.key_version == current,
        VaultMemberKey.is_active == True,  # noqa: E712
    ).distinct().all()
    members = [str(r[0]) for r in rows if _is_member(db, vault, r[0])]
    return {"vault_id": vault_id, "current_dek_version": current, "members": members}


@router.post("/vaults/{vault_id}/rekey")
@require_endpoint_permission("VAULT_PERMISSIONS")
@require_vault_cap("vault.change_permissions")
@_released_when_refused
async def rekey_vault(
    vault_id: str,
    request: RekeyRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    http_request: Request = None,
):
    """Atomically revoke a member (optional) and rotate the zero-knowledge vault DEK to a
    new epoch, re-wrapped for the remaining members. The browser mints DEK v_{n+1}, wraps
    it for each remaining member, and posts the set here; the server bumps Vault.dek_version
    and stores the opaque wraps in ONE transaction — never seeing the DEK.

    Forward-only: existing files keep their old epoch (and remaining members keep their
    old-epoch wrapped rows to read them); only NEW uploads use the new epoch, which the
    revoked member never receives. This gives forward secrecy for new content; content the
    removed member could already read is, by design, assumed already compromised (the DEK
    is extractable in the browser). This is forward secrecy for content created after
    removal, not retroactive secrecy for content the removed member already accessed.

    Authorization: owner / global admin / Manager (parity with /vaults permission changes —
    a security-critical op must not be a weaker authz surface than a plain permission edit),
    AND the caller must hold the vault's current key and stay one of the members the new key is
    wrapped for. Whoever runs the rotation learns the new key (see _holds_current_key).

    The request carries a key proof (see "Key proof: the guarded requests"): the caller holds their own
    identity key, the vault's current key, and the private half of any public key the rotation installs
    (a direct vault's new proof key, a hierarchical vault's new team key). The new epoch's proof row is
    written in the same commit as the rotation.

    `owner_reset: true` is the owner's way out when the current epoch's proof material is damaged, so that
    nobody can prove the current key: a rotation to fresh material (a team vault must replace its team
    key), proving the owner's identity key and the new key only. It needs the owner, a key row at the
    current epoch, an interactive session and, when the owner has a second factor, that factor -- asked for
    before anything is consumed, so the retry after the prompt still finds its challenge.
    """
    owner_reset = bool(request.owner_reset)
    if owner_reset:
        # Refused before the budget is charged: a temporary session is the owner's own row.
        if getattr(current_user, "_is_temp_session", False):
            raise zk_key_proof.KeyProofRefusal("zk-key-proof-interactive-only")
        _owner_reset_step_up(db, current_user, http_request)
    _ecc_rate_limit(current_user, "mutate")
    vault = db.query(Vault).filter(Vault.id == vault_id).first()
    if not vault:
        raise HTTPException(status_code=404, detail="Vault not found")
    if not _can_manage_vault(db, vault, current_user):
        raise HTTPException(status_code=403, detail="Only the vault owner or a manager can rotate the vault key")

    # The key proof: the header and the material's shape first (a malformed request consumes nothing),
    # then the challenge, before the vault lock below. An owner reset needs a proof whatever the switch.
    header = _key_proof_header(http_request, always=owner_reset)
    op = "owner_reset" if owner_reset else "rekey"
    next_material = None
    lineage_tag = None
    if header is not None:
        if _is_hierarchical(vault):
            if request.team_public_key is not None:
                _p384_or_malformed(request.team_public_key, "team_public_key")
            elif owner_reset:
                raise zk_key_proof.malformed("an owner reset of a team vault replaces its team key")
        else:
            next_material = _direct_proof_material(request.next_key_proof, "next_key_proof")
        # The owner may not be able to open the previous epoch, and then cannot tag the new one.
        lineage_tag = _lineage_tag_or_none(request.lineage_tag, required=not owner_reset)
        _refuse_other_rotation_op(db, current_user, vault.id, header, op)
    raw_body = await _raw_body(http_request) if header else None
    ch = (_consume_key_proof_challenge(db, current_user, vault_id=vault.id, op=op, header=header)
          if header else None)

    # Clean up any pre-existing orphan keys FIRST (it commits) so the 'remaining members'
    # computation is exact — must happen BEFORE we take the row lock below, since its commit
    # would otherwise release that lock and break the rotation's atomicity.
    _reconcile_orphan_member_keys(db, vault)

    # Lock the vault row so concurrent rekeys / version-checked uploads serialize. From here
    # to the final commit there are NO intermediate commits, so the lock holds throughout.
    #
    # populate_existing() is load-bearing, not decoration. This session already holds the vault
    # from the entry read above, and without it the identity map hands back that instance
    # unrefreshed -- the row would be genuinely locked while `current` still carried the value
    # read before the lock, so two concurrent rotations could both satisfy the check below.
    locked = (db.query(Vault).populate_existing()
              .filter(Vault.id == vault_id).with_for_update().first())
    if locked is None:
        # Hard-deleted between the entry read and here.
        raise HTTPException(status_code=404, detail="Vault not found")
    # Only someone who holds the current key may rotate it. Checked under the lock and before
    # anything in the request body is used: the epoch is the live one, and a removal of the caller
    # (which takes this same lock) has either committed and is visible here, or waits for us.
    if not _holds_current_key(db, locked, current_user.id):
        raise HTTPException(status_code=403, detail=_NOT_A_KEY_HOLDER)
    if ch is not None:
        _pin_key_proof_state(db, ch, locked)
        if owner_reset and str(current_user.id) != str(locked.owner_id):
            db.rollback()                           # a refusal under the lock releases it at once
            raise HTTPException(status_code=403, detail="Only the vault's owner can reset its key")
        _verify_key_proof(
            db, current_user, ch, header, vault_id=locked.id, body=raw_body,
            # An owner reset proves no current key: the current material may be what is damaged.
            current_pem=(None if owner_reset else _current_key_verifier(db, locked)),
            new_pem=(request.team_public_key if _is_hierarchical(locked)
                     else next_material["public_key"]),
        )
    current = getattr(locked, 'dek_version', 1) or 1

    # Optimistic-lock: the client must have rotated from the live epoch.
    if request.from_version != current:
        raise HTTPException(
            status_code=409,
            detail=f"Vault was re-keyed concurrently (current epoch {current}); refetch and retry.",
        )
    if request.to_version != current + 1:
        raise HTTPException(status_code=400, detail="to_version must be from_version + 1")

    # The owner can never be revoked or dropped from the re-wrap set — that would lock the
    # vault's guaranteed key-holder out and break the recovery story (applies to both modes).
    if request.revoke_user_id and str(request.revoke_user_id) == str(locked.owner_id):
        raise HTTPException(status_code=400, detail="Cannot revoke the vault owner")
    # A Manager cannot unseat a PEER Manager via rekey either — that stays owner/admin-only,
    # parity with revoke_member_key and DELETE /vaults/{id}/permissions. Without this a low-tier
    # manager could strip a co-manager's ZK key access by omitting them from member_keys.
    if request.revoke_user_id and not _is_owner_or_admin(locked, current_user):
        peer = _member_row(db, vault_id, request.revoke_user_id)
        if peer and peer.manage_permission:
            raise HTTPException(status_code=403,
                                detail="Only the vault owner or an admin can revoke a manager")

    now = datetime.now(timezone.utc)

    def _validate_cover(remaining: set, *, recipient_label: str):
        """Shared rekey invariant: the caller is one of the remaining members, member_keys must
        cover EXACTLY the remaining authorized members, the revoked user must not be among them,
        no dups, every recipient has a keypair, and the OWNER must be present (recovery guarantee)."""
        # Whoever runs the rotation learns the new key, so they must be one of the members it is
        # wrapped for. Otherwise a caller removing themselves, or a key holder who is no longer a
        # member, would come away holding the key to files written after they left.
        if str(current_user.id) not in remaining:
            raise HTTPException(status_code=403, detail=(
                "Whoever rotates this vault's key learns the new key, so they must remain a member "
                "who receives it. To leave the vault, remove your access without rotating the key."))
        supplied = {mk.user_id for mk in request.member_keys}
        if len(supplied) != len(request.member_keys):
            raise HTTPException(status_code=400, detail="Duplicate user_id in member_keys")
        if request.revoke_user_id and str(request.revoke_user_id) in supplied:
            raise HTTPException(status_code=400, detail="The revoked user must not be in member_keys")
        if supplied != remaining:
            raise HTTPException(status_code=400, detail=(
                f"member_keys must cover EXACTLY the remaining {recipient_label}. "
                f"missing={sorted(remaining - supplied)} unexpected={sorted(supplied - remaining)}"))
        # Recovery guarantee: whenever the owner is an expected recipient (in `remaining`), they
        # MUST be re-wrapped — never silently dropped, which would lock the vault's guaranteed
        # key-holder out. Conditioned on `remaining` so an edge vault whose owner holds no active
        # key row isn't bricked (and `supplied == remaining` already covers them when they are).
        if str(locked.owner_id) in remaining and str(locked.owner_id) not in supplied:
            raise HTTPException(status_code=400, detail="The vault owner must be re-wrapped (recovery guarantee)")
        for uid in supplied:
            if not db.query(UserKeyPair).filter(UserKeyPair.user_id == uid).first():
                raise HTTPException(status_code=400, detail=f"Member {uid} has no encryption key; cannot rotate")

    def _deactivate_revoked():
        if request.revoke_user_id:
            for mk in db.query(VaultMemberKey).filter(
                VaultMemberKey.vault_id == vault_id,
                VaultMemberKey.user_id == request.revoke_user_id,
                VaultMemberKey.is_active == True,  # noqa: E712
            ).all():
                mk.is_active = False
                mk.revoked_at = now
                mk.revoked_by = current_user.id
            name_index_keys.switch_off(db, [locked.id], request.revoke_user_id, current_user.id)

    if _is_hierarchical(locked):
        # A new DEK is ALWAYS minted and wrapped to a team pubkey (routine: the current team
        # pubkey; revoke: the new one). The DEK wrap is mandatory.
        if not (request.team_dek_wrapped and request.team_dek_ephemeral_public_key):
            raise HTTPException(status_code=400,
                                detail="Hierarchical rekey requires the new DEK wrapped to the team public key")
        cur_team_epoch = getattr(locked, 'team_key_version', 1) or 1
        # Is the revoked user a TEAM member (holds a TEAMPRIV row)? If so, the team keypair MUST
        # be rotated — a DEK-only rotation would NOT revoke them (their old team-priv unwraps the
        # new DEK, which is wrapped to the unchanged team pubkey). This is the central enforcement.
        revoking_team_member = bool(request.revoke_user_id) and db.query(VaultMemberKey).filter(
            VaultMemberKey.vault_id == vault_id,
            VaultMemberKey.user_id == request.revoke_user_id,
            VaultMemberKey.wrapping_algorithm.in_(TEAMPRIV_ALGOS),
            VaultMemberKey.is_active == True,  # noqa: E712
        ).first() is not None
        # Whether this rotation replaces the team keypair is decided by comparing POINTS, not PEM text: a
        # re-encoded copy of the current key would otherwise count as new, advance the team epoch and
        # leave the keypair -- and every member removed in this rotation would keep the team private key.
        # A team key supplied at all must be a P-384 key and must not be the current one.
        rotating_team_key = request.team_public_key is not None
        if rotating_team_key:
            # Both refusals here come under the lock, so each releases it at once.
            try:
                new_point = _p384_or_malformed(request.team_public_key, "team_public_key")
            except zk_key_proof.KeyProofRefusal:
                db.rollback()
                raise
            try:
                current_point = zk_key_proof.public_point(getattr(locked, 'team_public_key', None))
            except zk_key_proof.MalformedProof:
                current_point = None
            if new_point == current_point:
                db.rollback()
                raise zk_key_proof.malformed(
                    "team_public_key is the vault's current team key; a team rotation needs a new one")

        # A team-keypair rotation is REQUIRED both when this request revokes a team member AND
        # when a prior bare revoke / reconciler sweep already deactivated a current-epoch TEAMPRIV
        # holder (rotation owed). Otherwise a cheap DEK-only rotation would re-grant a removed
        # member (their retained team private key unwraps any DEK wrapped to the unchanged pubkey).
        if (revoking_team_member or _team_rotation_owed(db, locked)) and not rotating_team_key:
            raise HTTPException(status_code=400, detail=(
                "A team member was removed, so the team keypair must be rotated: supply a new "
                "team_public_key and the new team private key re-wrapped for the remaining members."))

        if rotating_team_key:
            new_team_epoch = cur_team_epoch + 1
            # Remaining = active TEAMPRIV holders at the CURRENT team epoch, still authorized,
            # minus the revoked user (team-epoch axis, NOT dek_version).
            rows = db.query(VaultMemberKey.user_id).filter(
                VaultMemberKey.vault_id == vault_id,
                VaultMemberKey.key_version == cur_team_epoch,
                VaultMemberKey.wrapping_algorithm.in_(TEAMPRIV_ALGOS),
                VaultMemberKey.is_active == True,  # noqa: E712
            ).distinct().all()
            remaining = {str(r[0]) for r in rows if _is_member(db, locked, r[0])}
            if request.revoke_user_id:
                remaining.discard(str(request.revoke_user_id))
            _validate_cover(remaining, recipient_label="team members")
            # 1) New TEAMPRIV rows at the new team epoch.
            for mk in request.member_keys:
                db.add(VaultMemberKey(
                    vault_id=vault_id, user_id=mk.user_id,
                    wrapped_dek=mk.wrapped_dek, ephemeral_public_key=mk.ephemeral_public_key,
                    wrapping_algorithm=TEAMPRIV_ALGO, key_version=new_team_epoch,
                    granted_by=current_user.id, granted_at=now,
                ))
            # 2) Swap the team public key + advance the team epoch.
            locked.team_public_key = request.team_public_key
            locked.team_key_version = new_team_epoch
            team_epoch_for_dek = new_team_epoch
        else:
            # Routine DEK rotation — team keypair unchanged, NO per-member work.
            if request.member_keys:
                raise HTTPException(status_code=400,
                                    detail="A routine hierarchical rotation takes no member_keys (the team keypair is unchanged)")
            _deactivate_revoked()  # defensive: a non-team (e.g. stale direct) row, if any
            team_epoch_for_dek = cur_team_epoch

        # Append the new DEK epoch -> team-wrap entry (recording which team epoch wrapped it).
        team_map = _team_key_map(locked)
        team_map[str(request.to_version)] = {
            "wrapped_dek": request.team_dek_wrapped,
            "ephemeral_public_key": request.team_dek_ephemeral_public_key,
            "team_key_version": team_epoch_for_dek,
        }
        locked.team_key = json.dumps(team_map)
        if rotating_team_key:
            _deactivate_revoked()
        locked.dek_version = request.to_version
        if ch is not None:
            # The team key is the verifier; the row records who made the epoch and its lineage tag.
            db.add(VaultKeyProof(vault_id=locked.id, dek_epoch=request.to_version, lineage_tag=lineage_tag,
                                 source="owner_reset" if owner_reset else "rotate", created_by=current_user.id))
            if owner_reset:
                _add_owner_reset_audit_row(db, current_user, locked, request, "hierarchical")
        _commit_rotation(db)
        _audit_zk(db, current_user, "zk_vault_rekeyed", resource_id=vault_id, details={
            "revoked_user_id": str(request.revoke_user_id) if request.revoke_user_id else None,
            "from_version": request.from_version, "to_version": request.to_version,
            "mode": "hierarchical", "team_key_version": getattr(locked, 'team_key_version', 1),
            "proof": _proof_detail(ch, owner_reset)})
        if ch is None:
            _audit_key_proof_absent(db, current_user, vault_id, "rekey", "hierarchical")
        if owner_reset:
            zk_notices.owner_reset(db, current_user, locked)
        return {"status": "ok", "vault_id": vault_id, "dek_version": request.to_version,
                "team_key_version": getattr(locked, 'team_key_version', 1)}

    # ---- DIRECT mode (existing behavior + owner guards) ----
    # Authoritative remaining-member set = distinct active holders at the current epoch who
    # ARE STILL AUTHORIZED (owner or a vault_members row), minus the user being revoked. The
    # authz intersection is essential: a holder whose access was removed by a non-rekey path
    # must NOT be re-wrapped into the new epoch. Drop non-members silently so a stale orphan
    # can never block a legitimate rotation.
    rows = db.query(VaultMemberKey.user_id).filter(
        VaultMemberKey.vault_id == vault_id,
        VaultMemberKey.key_version == current,
        VaultMemberKey.is_active == True,  # noqa: E712
    ).distinct().all()
    remaining = {str(r[0]) for r in rows if _is_member(db, locked, r[0])}
    if request.revoke_user_id:
        remaining.discard(str(request.revoke_user_id))
    _validate_cover(remaining, recipient_label="members")

    # 1) Insert the new-epoch wrapped DEK for each remaining member.
    for mk in request.member_keys:
        db.add(VaultMemberKey(
            vault_id=vault_id,
            user_id=mk.user_id,
            wrapped_dek=mk.wrapped_dek,
            ephemeral_public_key=mk.ephemeral_public_key,
            wrapping_algorithm=DIRECT_DEK_ALGO,
            key_version=request.to_version,
            granted_by=current_user.id,
            granted_at=now,
        ))
    # 2) Deactivate ALL of the revoked user's rows, across every epoch.
    _deactivate_revoked()
    # 3) Bump the vault epoch (still under the row lock).
    locked.dek_version = request.to_version
    # 4) The new epoch's proof material, in the same commit: an epoch made by a proven rotation has its
    # verifier from the start. A rotation without a proof stores none (its epoch is set up later).
    if ch is not None:
        db.add(VaultKeyProof(
            vault_id=locked.id, dek_epoch=request.to_version,
            proof_public_key=next_material["public_key"],
            sealed_private_key=next_material["sealed_private_key"],
            dek_check=next_material["dek_check"], lineage_tag=lineage_tag,
            source="owner_reset" if owner_reset else "rotate", created_by=current_user.id,
        ))
        if owner_reset:
            _add_owner_reset_audit_row(db, current_user, locked, request, "direct")
    _commit_rotation(db)
    _audit_zk(db, current_user, "zk_vault_rekeyed", resource_id=vault_id, details={
        "revoked_user_id": str(request.revoke_user_id) if request.revoke_user_id else None,
        "from_version": request.from_version, "to_version": request.to_version, "mode": "direct",
        "proof": _proof_detail(ch, owner_reset)})
    if ch is None:
        _audit_key_proof_absent(db, current_user, vault_id, "rekey", "direct")
    if owner_reset:
        zk_notices.owner_reset(db, current_user, locked)
    return {"status": "ok", "vault_id": vault_id, "dek_version": request.to_version}


def _proof_detail(ch, owner_reset: bool) -> str:
    """How a rotation was proved, for its audit row: `key`, `owner_reset`, or `absent` (no proof, accepted
    only while enforcement is off)."""
    if ch is None:
        return "absent"
    return "owner_reset" if owner_reset else "key"


def _add_owner_reset_audit_row(db: Session, user: User, locked: Vault, request: "RekeyRequest", mode: str) -> None:
    """The owner reset's own audit row, in the rotation's transaction: it commits with the reset or not at all."""
    db.add(AuditLogger(db).build_row(
        action="zk_owner_key_reset", status="success", user=user, resource_type="vault",
        resource_id=str(locked.id),
        details={"op": "owner_reset", "mode": mode, "dek_epoch": request.to_version,
                 "team_epoch": getattr(locked, 'team_key_version', 1) or 1},
    ))


def _refuse_other_rotation_op(db: Session, user: User, vault_id, header, op: str) -> None:
    """A rotation and an owner reset are one route; a challenge issued for the other one is a mismatch in
    the request (400, nothing consumed), not a failed proof."""
    other = {"rekey": "owner_reset", "owner_reset": "rekey"}[op]
    if db.query(ZkKeyProofChallenge.id).filter(
            ZkKeyProofChallenge.id == uuid.UUID(header.challenge_id),
            ZkKeyProofChallenge.user_id == user.id,
            ZkKeyProofChallenge.vault_id == vault_id,
            ZkKeyProofChallenge.op == other).first() is not None:
        raise zk_key_proof.malformed(
            "this key proof was prepared for " + ("an owner reset" if other == "owner_reset" else "a rotation")
            + ", not for this request")


def _commit_rotation(db: Session) -> None:
    """The rotation's one commit. A proof row already at the new epoch (a database restored from before a
    later rotation) is a state conflict: nothing is written and the caller prepares again."""
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise zk_key_proof.KeyProofRefusal("zk-key-proof-stale")


def _lowest_epoch_in_use(db, vault_id, vault):
    """The lowest DEK epoch still referenced by any file's CONTENT (File.encryption_metadata
    key_version), any ZK folder's NAME (Folder.name_key_version), the vault's OWN sealed
    name/description (Vault.name_key_version), or a file, folder or old name a legal hold kept of the
    vault (app/core/kept_tables.py: its kept rows were sealed under their epochs, and the hold keeps
    them so they can still be opened). Returns None when nothing references an epoch.

    Files, folder names and the vault name have no shared "content epoch": each is sealed under
    whatever the DEK epoch was at seal time, so retiring a member key below any of these would make
    that item permanently undecryptable for everyone. The vault name has no content of its own, so
    -- exactly like a folder name -- its epoch MUST be counted or a retire could strand it. Absent
    metadata everywhere => epoch 1 (the first sealed build's constant). Read-only; the caller runs
    it under the vault-row lock so the floor cannot move before the delete."""
    from app.core.models import File, Folder

    def _as_epoch(value):
        # None/absent metadata => epoch 1; a present value is used as-is (int-coerced). Preserves the
        # prior inline behaviour exactly, including a stored 0 (which never occurs; epochs are >= 1).
        if value is None:
            return 1
        try:
            return int(value)
        except (TypeError, ValueError):
            return 1

    min_in_use = None
    for f in db.query(File).filter(File.vault_id == vault_id).all():
        meta = f.encryption_metadata or {}
        v = _as_epoch(meta.get('key_version', 1) if isinstance(meta, dict) else 1)
        if min_in_use is None or v < min_in_use:
            min_in_use = v
    for fol in db.query(Folder.name_key_version).filter(Folder.vault_id == vault_id).all():
        v = _as_epoch(fol[0])
        if min_in_use is None or v < min_in_use:
            min_in_use = v
    if getattr(vault, 'enc_name', None):
        v = _as_epoch(getattr(vault, 'name_key_version', None))
        if min_in_use is None or v < min_in_use:
            min_in_use = v
    from app.core import kept_tables
    kept_files, kept_folders, kept_names = kept_tables.kept_epochs(db, vault_id)
    for meta in kept_files:
        meta = meta or {}
        v = _as_epoch(meta.get('key_version', 1) if isinstance(meta, dict) else 1)
        if min_in_use is None or v < min_in_use:
            min_in_use = v
    # A kept folder's name epoch, and a kept old name's: its object's epoch when it was renamed (a folder's
    # name epoch, a file's content epoch, which its name follows), none recorded => 1.
    for value in list(kept_folders) + list(kept_names):
        v = _as_epoch(value)
        if min_in_use is None or v < min_in_use:
            min_in_use = v
    return min_in_use


@router.post("/vaults/{vault_id}/retire-version")
@require_endpoint_permission("VAULT_PERMISSIONS")
@require_vault_cap("vault.change_permissions")
async def retire_dek_versions(
    vault_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Hard-delete wrapped-DEK rows for epochs no live file OR folder-name still uses, bounding
    row growth after repeated rotations. The DEK epoch a file used (File.encryption_metadata.
    key_version) AND the epoch a zero-knowledge folder NAME was sealed under (Folder.
    name_key_version) are both non-secret routing metadata the server may scan to find the
    lowest epoch still referenced and drop every member row below it. Owner/admin/Manager only.
    Safe no-op when nothing is retirable. (Increment 1.5.)

    Folders MUST be counted: a ZK folder name is encrypted under its own epoch's DEK (folders
    have no content epoch), so retiring a member key for that epoch would make the folder name
    permanently undecryptable for everyone — data loss."""
    _ecc_rate_limit(current_user, "mutate")
    from app.core.models import File, Folder  # local import: avoid a heavier import at module load

    vault = db.query(Vault).filter(Vault.id == vault_id).first()
    if not vault:
        raise HTTPException(status_code=404, detail="Vault not found")
    if not _can_manage_vault(db, vault, current_user):
        raise HTTPException(status_code=403, detail="Only the vault owner or a manager can retire key versions")

    # Lock the vault row so a concurrent rekey/upload can't move the epoch or add a file
    # under an epoch we're about to retire between our scan and the delete.
    # populate_existing() for the same reason as the rotation path: the entry read already put
    # this vault in the session, and a locked query alone would return it unrefreshed.
    locked = (db.query(Vault).populate_existing()
              .filter(Vault.id == vault_id).with_for_update().first())
    if locked is None:            # deleted while this waited
        raise HTTPException(status_code=404, detail="Vault not found")

    # A legal hold that keeps anything of the vault keeps every key version too: what it kept was sealed under
    # those epochs (app/core/hold_refusals.py). Asked under the row lock, which a placing waits for.
    from app.core import hold_refusals
    keeping = hold_refusals.vault_keeping(db, locked.id)
    if keeping is not None:
        hold_refusals.record(db, current_user, hold_refusals.KEY_VERSIONS, keeping, vault_id=locked.id)
        # The owner was told of the case, and an administrator whom it does not concern sees it; another manager, or an
        # administrator it concerns, is told only of the hold.
        raise HTTPException(status_code=409, detail=hold_refusals.key_versions_text(
            keeping, name_cases=hold_refusals.named_to(db, current_user, keeping, owner_id=locked.owner_id)))

    # Lowest DEK epoch still referenced by any file CONTENT, any ZK folder NAME, or the vault's own
    # sealed name (all under the row lock, so the floor can't move before the delete below).
    min_in_use = _lowest_epoch_in_use(db, vault_id, locked)
    # No files => nothing references any epoch; keep only the current epoch's rows.
    current_epoch = getattr(locked, 'dek_version', 1) or 1
    dek_floor = min_in_use if min_in_use is not None else current_epoch
    # Never above the current epoch: the epochs in use come from client-declared metadata (a file's
    # key_version, a sealed name's name_key_version), and a floor above the current epoch would delete
    # every member's current key rows -- the vault key itself, for everyone.
    dek_floor = min(dek_floor, current_epoch)

    # Census, taken before anything is deleted: rows whose label belongs to neither vocabulary.
    # The two modes then treat them in OPPOSITE directions -- hierarchical filters on the label
    # so they survive, direct filters only on the epoch so they do not -- which is why the
    # response reports how many were FOUND and how many of those were DELETED, rather than one
    # number that would mean something different depending on the mode.
    #
    # The expected value is zero: every label this build writes, and the legacy default that
    # predates them, is registered. A non-zero count means rows are present that this build
    # cannot place on an epoch axis, so nothing it says about retiring stale wraps covers them.
    def _unclassified_ids():
        return {
            row_id for row_id, algo in db.query(
                VaultMemberKey.id, VaultMemberKey.wrapping_algorithm
            ).filter(VaultMemberKey.vault_id == vault_id).all()
            if _classify_algo(algo) is None
        }

    unclassified_before = _unclassified_ids()
    unclassified = len(unclassified_before)
    # Key-proof rows of retired epochs go too, below the same floor (already capped at the current epoch).
    # The rows authorize key changes; nothing reads data with them, so they never hold the floor up.
    proof_floor = dek_floor
    proof_rows_deleted = db.query(VaultKeyProof).filter(
        VaultKeyProof.vault_id == locked.id, VaultKeyProof.dek_epoch < proof_floor,
    ).delete(synchronize_session=False)
    if _is_hierarchical(locked):
        # TWO AXES. (1) Prune the team_key map of DEK epochs below the DEK floor. (2) Delete
        # TEAMPRIV rows below the TEAM floor = the lowest team epoch any SURVIVING team_key entry
        # still needs (NOT the DEK floor — a DEK floor applied to TEAMPRIV rows would delete the
        # team-priv needed to unwrap a live DEK epoch and lock the whole vault out). The
        # wrapping_algorithm filter on BOTH deletes guarantees we never cross the axes.
        team_map = _team_key_map(locked)
        survivors = {e: meta for e, meta in team_map.items() if int(e) >= dek_floor}
        if survivors != team_map:
            locked.team_key = json.dumps(survivors)
        team_versions = [int(m.get('team_key_version', 1)) for m in survivors.values()]
        # The version-3 team rows say the same of the epochs they seal: a surviving epoch's key sealed to a team
        # component needs that component's generation. A vault whose epochs have no version-2 team key (an empty
        # team_key) names its generations there alone; read from team_key only, its floor was the current
        # generation, and the rows of every earlier one went though a file still needed them.
        from app.core.models import KeyWrap, VaultTeamKeyComponent
        team_versions += [generation for (generation,) in db.query(VaultTeamKeyComponent.team_generation).join(
            KeyWrap, KeyWrap.recipient_team_component_id == VaultTeamKeyComponent.id).filter(
            VaultTeamKeyComponent.vault_id == locked.id, KeyWrap.vault_id == locked.id, KeyWrap.kind == "team",
            KeyWrap.epoch >= dek_floor).distinct()]
        team_floor = min(team_versions) if team_versions else (getattr(locked, 'team_key_version', 1) or 1)
        stale = db.query(VaultMemberKey).filter(
            VaultMemberKey.vault_id == vault_id,
            (VaultMemberKey.wrapping_algorithm.in_(TEAMPRIV_ALGOS) & (VaultMemberKey.key_version < team_floor))
            | (VaultMemberKey.wrapping_algorithm.in_(DIRECT_DEK_ALGOS) & (VaultMemberKey.key_version < dek_floor)),
        ).all()
        deleted = len(stale)
        for mk in stale:
            db.delete(mk)
        db.commit()  # always persist the (possibly pruned) team_key map
        unclassified_deleted = len(unclassified_before - _unclassified_ids())
        _audit_zk(db, current_user, "zk_versions_retired", resource_id=vault_id,
                  details={"retired_dek_below": dek_floor, "retired_team_below": team_floor,
                           "rows_deleted": deleted, "mode": "hierarchical",
                           "unclassified_rows": unclassified,
                           "unclassified_rows_deleted": unclassified_deleted,
                           "proof_rows_deleted": proof_rows_deleted})
        return {"status": "ok", "vault_id": vault_id, "retired_dek_below": dek_floor,
                "retired_team_below": team_floor, "rows_deleted": deleted,
                "unclassified_rows": unclassified,
                "unclassified_rows_deleted": unclassified_deleted,
                "proof_rows_deleted": proof_rows_deleted}

    # DIRECT mode: a single DEK axis (unchanged behavior). No algorithm filter here, so an
    # unrecognised label is removed along with everything else below the floor -- defensible,
    # since nothing references an epoch below it, and now reported rather than assumed.
    stale = db.query(VaultMemberKey).filter(
        VaultMemberKey.vault_id == vault_id,
        VaultMemberKey.key_version < dek_floor,
    ).all()
    deleted = len(stale)
    for mk in stale:
        db.delete(mk)
    if deleted or proof_rows_deleted:
        db.commit()
    unclassified_deleted = len(unclassified_before - _unclassified_ids())
    _audit_zk(db, current_user, "zk_versions_retired", resource_id=vault_id,
              details={"retired_below_version": dek_floor, "rows_deleted": deleted, "mode": "direct",
                       "unclassified_rows": unclassified,
                       "unclassified_rows_deleted": unclassified_deleted,
                       "proof_rows_deleted": proof_rows_deleted})
    return {"status": "ok", "vault_id": vault_id, "retired_below_version": dek_floor,
            "rows_deleted": deleted, "unclassified_rows": unclassified,
            "unclassified_rows_deleted": unclassified_deleted,
            "proof_rows_deleted": proof_rows_deleted}
