"""The routes of a person's post-quantum keys, under /ecc: registering one, proving possession of it (a challenge,
then the answer), listing one's own, listing another person's active keys, the 30-day wait before a first key, and
the account's own statements (a challenge, then the signed statement).

Each follows the wire contract of these routes: who may call it (a session of one's own, never a temporary
sign-in, refused before the rate budget is charged), its rate bucket, its body, and its refusals in the contract's
order. The work and the refusals' words are in app/services/hybrid_keys.py.

A write runs off the event loop (it waits for row locks), as one transaction that a deadlock reruns
(app/core/deadlock_retry.py); a deadlock past the reruns is answered busy. A crypto library that cannot do the step
is answered crypto-unavailable (app/api/api_server.py, _encryption_unavailable_answer), never busy.
"""

from __future__ import annotations

from typing import Literal, Optional

from fastapi import Depends, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, ValidationError
from sqlalchemy.orm import Session

from app.api.ecc_router import _ecc_rate_limit, get_current_user
from app.api.route import api_router
from app.core import deadlock_retry, envelope_hold
from app.core.crypto_providers import hybrid_kem
from app.core.crypto_providers.interfaces import NotAKey, ProviderError
from app.core.database import get_db
from app.core.models import User
from app.services import hybrid_keys
from app.services.hybrid_keys import HybridKeyRefusal
from app.services import zk_key_proof
from app.services.zk_key_proof import KeyProofRefusal

router = api_router(tags=["Post-quantum keys"])

MAX_GENERATION = 2 ** 31 - 1


_LOWER_UUID = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"


class ChallengeBody(BaseModel):
    component_id: StrictStr = Field(pattern=_LOWER_UUID)


# The signed body of a proof of possession: these four keys in this order, as the proof binds its exact bytes.
_POSSESSION_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["component_id", "challenge_id", "answer", "envelope_sha256"],
    "properties": {"component_id": {"type": "string", "format": "uuid"},
                   "challenge_id": {"type": "string", "format": "uuid"},
                   "answer": {"type": "string", "pattern": "^[A-Za-z0-9+/]{64}$"},
                   "envelope_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"}}}


class AccountChallengeBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    op: Literal["account_statement", "envelope_retire"]


# An account statement's signed body: one of its forms, keys in order and no others (the signed body check).
_STATEMENT_SCHEMA = {"type": "object", "required": ["statement"], "properties": {
    "statement": {"type": "string", "enum": ["kit-acknowledged", "web-only", "verified", "failed", "failure-closed",
                                             "link-wrap", "verified-link"]},
    "component_ids": {"type": "array", "items": {"type": "string", "format": "uuid"}}}}


class RegisterBody(BaseModel):
    public_key: StrictStr = Field(pattern=r"^[A-Za-z0-9+/]{2220}$")
    generation: StrictInt = Field(ge=1, le=MAX_GENERATION)
    envelope_sha256: StrictStr = Field(pattern=r"^[0-9a-f]{64}$")


def _declared(schema: dict) -> dict:
    """The body a route reads itself (to answer in the contract's words), as the API document describes it."""
    return {"requestBody": {"required": True, "content": {"application/json": {"schema": schema}}}}


def _refuse_temporary(user: User) -> None:
    """A temporary sign-in, before anything else of the request is read and before the rate budget is charged."""
    if getattr(user, "_is_temp_session", False):
        raise HybridKeyRefusal("zk-temporary-credential")


def _body(model, raw: bytes):
    """The request's body as ``model``, or the framework's 422 (request-invalid) with its list of field errors."""
    try:
        return model.model_validate_json(raw or b"")
    except ValidationError as exc:
        raise RequestValidationError(
            [{**error, "loc": ("body", *error["loc"])} for error in exc.errors(include_url=False)]) from None


def _provider_ready() -> None:
    try:
        hybrid_kem.ready()
    except ProviderError as exc:
        raise hybrid_kem.Unavailable(type(exc).__name__) from exc


def _check_key(public: bytes) -> None:
    try:
        hybrid_kem.check_public(public)
    except NotAKey:
        raise HybridKeyRefusal("key-malformed") from None
    except ProviderError as exc:
        raise hybrid_kem.Unavailable(type(exc).__name__) from exc


async def _write(db: Session, work):
    """``work()`` as one transaction off the event loop, rerun after a deadlock; busy past the reruns."""
    from app.api.api_server import _busy_try_again, _in_a_worker_thread
    try:
        return await _in_a_worker_thread(db, deadlock_retry.run, db, work)
    except deadlock_retry.DeadlockedTooOften:
        raise _busy_try_again() from None


@router.post("/keys/hybrid", status_code=status.HTTP_201_CREATED,
             openapi_extra=_declared(RegisterBody.model_json_schema()))
async def register_hybrid_key(request: Request, current_user: User = Depends(get_current_user),
                              db: Session = Depends(get_db)):
    """Register a post-quantum key, waiting for its proof of possession; the same key again answers its row."""
    _refuse_temporary(current_user)
    body = _body(RegisterBody, await request.body())
    _ecc_rate_limit(current_user, "register")
    _provider_ready()
    if envelope_hold.held_until(db, current_user) is not None:
        raise KeyProofRefusal("zk-envelope-hold")
    public = hybrid_keys.decode_public_key(body.public_key)
    _check_key(public)
    user_id, username, now = current_user.id, current_user.username, hybrid_keys.now()
    return await _write(db, lambda: hybrid_keys.register(
        db, user_id, username, public, body.public_key, body.generation, body.envelope_sha256, now,
        still_held=lambda: envelope_hold.held_until(db, current_user)))


@router.get("/keys/hybrid")
async def list_own_hybrid_keys(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """One's own waiting and active post-quantum keys, and the number the next registration takes."""
    _refuse_temporary(current_user)
    return hybrid_keys.list_own(db, current_user.id)


@router.post("/keys/hybrid/challenge", openapi_extra=_declared(ChallengeBody.model_json_schema()))
async def hybrid_key_challenge(request: Request, current_user: User = Depends(get_current_user),
                               db: Session = Depends(get_db)):
    """A challenge sealed to one's own waiting key, for the proof of possession; stored, single use, 300 seconds."""
    _refuse_temporary(current_user)
    body = _body(ChallengeBody, await request.body())
    _ecc_rate_limit(current_user, "key_proof_challenge")
    _provider_ready()
    user_id, at = current_user.id, hybrid_keys.now()
    return await _write(db, lambda: hybrid_keys.issue_challenge(db, user_id, body.component_id, at))


def _identity_mac(request: Request, challenge_id: Optional[str], required: Optional[str] = None) -> bytes:
    """The identity MAC of the request's key proof: the header present, its own shape, the other two MACs absent,
    and the challenge the body names (when it names one). ``required`` is the sentence of the refusal of a request
    without the header, where it is not the vault's."""
    value = request.headers.get(zk_key_proof.HEADER_NAME)
    if not value:
        raise KeyProofRefusal("zk-key-proof-required", required)
    try:
        proof = zk_key_proof.parse_header(value)
    except zk_key_proof.MalformedProof as exc:
        raise zk_key_proof.malformed(str(exc)) from None
    if proof.current_key_mac is not None or proof.new_key_mac is not None:
        raise zk_key_proof.malformed("this proof carries the identity MAC only")
    if challenge_id is not None and value.strip().split(".")[1] != challenge_id:
        raise zk_key_proof.malformed("the proof names another challenge than the body")
    return proof.identity_mac


def _proof_challenge(request: Request) -> str:
    """The challenge the request's key proof names (its header already read by _identity_mac)."""
    return zk_key_proof.parse_header(request.headers.get(zk_key_proof.HEADER_NAME)).challenge_id


@router.post("/keys/hybrid/pop", openapi_extra=_declared(_POSSESSION_SCHEMA))
async def hybrid_key_possession(request: Request, current_user: User = Depends(get_current_user),
                                db: Session = Depends(get_db)):
    """The answer to a challenge: the waiting key becomes active once the answer, the identity proof and the
    envelope hash all check out. The challenge is spent before they are checked, whatever follows."""
    _refuse_temporary(current_user)
    raw = await request.body()
    _ecc_rate_limit(current_user, "mutate")
    body = hybrid_keys.read_possession_body(raw)
    identity_mac = _identity_mac(request, body["challenge_id"])
    user_id, username, at = current_user.id, current_user.username, hybrid_keys.now()
    captured = await _write(db, lambda: hybrid_keys.consume_challenge(
        db, user_id, body["challenge_id"], body["component_id"], at))
    return await _write(db, lambda: hybrid_keys.prove_possession(
        db, user_id, username, captured, body, raw, identity_mac, at))


@router.get("/users/{user_id}/key-components")
async def hybrid_keys_of_person(user_id: str, current_user: User = Depends(get_current_user),
                                db: Session = Depends(get_db)):
    """Another person's active post-quantum keys, for someone who may look up a member's key: the gate and the reach
    of the classical key lookup (GET /ecc/users/{user_id}/public-key)."""
    from app.api.ecc_router import _manages_any_vault
    _refuse_temporary(current_user)
    _ecc_rate_limit(current_user, "public_key")
    if not _manages_any_vault(db, current_user):
        raise HTTPException(status_code=403, detail="Only a vault owner or manager may look up a member's key")
    return hybrid_keys.of_person(db, current_user, user_id)


# ------------------------------------------------------------------------------ the wait and the account's statements

@router.get("/keys/envelope-wait")
async def envelope_wait(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """The person's 30-day wait before their first post-quantum key and envelope of the new format: its state, the
    apps that fetched the envelope, and whether the early web-only choice is offered."""
    _refuse_temporary(current_user)
    return hybrid_keys.envelope_wait(db, current_user.id, hybrid_keys.now())


@router.post("/account/challenge", openapi_extra=_declared(AccountChallengeBody.model_json_schema()))
async def account_challenge(request: Request, current_user: User = Depends(get_current_user),
                            db: Session = Depends(get_db)):
    """A challenge for an account statement (0x08) or an envelope retirement (0x0A). For the retirement, the second
    factor of the envelope's replacement is asked here too, before the rate budget."""
    _refuse_temporary(current_user)
    body = _body(AccountChallengeBody, await request.body())
    if body.op == "envelope_retire":
        from app.api.api_server import _enforce_step_up
        _enforce_step_up(db, current_user, request, "account.encryption_key.replace")
    _ecc_rate_limit(current_user, "key_proof_challenge")
    user_id, at, op = current_user.id, hybrid_keys.now(), hybrid_keys.ACCOUNT_OPS[body.op]
    return await _write(db, lambda: hybrid_keys.issue_account_challenge(db, user_id, op, at))


@router.post("/account/statements", openapi_extra=_declared(_STATEMENT_SCHEMA))
async def account_statement(request: Request, current_user: User = Depends(get_current_user),
                            db: Session = Depends(get_db)):
    """One account statement, signed as 0x08: the header, the signed body check and its form before the challenge
    is spent; then the challenge is spent; then, under the account row lock, the identity proof and what the form
    does."""
    from app.services import signed_bodies
    _refuse_temporary(current_user)
    raw = await request.body()
    _ecc_rate_limit(current_user, "mutate")
    identity_mac = _identity_mac(request, None, hybrid_keys.ACCOUNT_PROOF_REQUIRED)
    value = signed_bodies.value_of(raw)
    if value is None:
        raise zk_key_proof.malformed("the body is not the signed JSON of this request")
    form = hybrid_keys.statement_form(value)
    if form in hybrid_keys.NOT_TAKEN_YET or form == hybrid_keys.VERIFIED:
        raise HTTPException(status_code=404, detail="Not Found")
    user_id, username, at = current_user.id, current_user.username, hybrid_keys.now()
    challenge_id = _proof_challenge(request)
    captured = await _write(db, lambda: hybrid_keys.consume_account_challenge(
        db, user_id, challenge_id, hybrid_keys.OP_ACCOUNT_STATEMENT, at))
    return await _write(db, lambda: hybrid_keys.take_statement(
        db, user_id, username, form, value, captured, raw, identity_mac, at))
