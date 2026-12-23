"""The routes of a person's post-quantum keys, under /ecc: registering one, and listing one's own.

Each follows the wire contract of these routes: who may call it (a session of one's own, never a temporary
sign-in, refused before the rate budget is charged), its rate bucket, its body, and its refusals in the contract's
order. The work and the refusals' words are in app/services/hybrid_keys.py.

A write runs off the event loop (it waits for row locks), as one transaction that a deadlock reruns
(app/core/deadlock_retry.py); a deadlock past the reruns is answered busy. A crypto library that cannot do the step
is answered crypto-unavailable (app/api/api_server.py, _encryption_unavailable_answer), never busy.
"""

from __future__ import annotations

from datetime import datetime

from fastapi import Depends, Request, status
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field, StrictInt, StrictStr, ValidationError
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
from app.services.zk_key_proof import KeyProofRefusal

router = api_router(tags=["Post-quantum keys"])

MAX_GENERATION = 2 ** 31 - 1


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
    user_id, username, now = current_user.id, current_user.username, datetime.utcnow()
    return await _write(db, lambda: hybrid_keys.register(
        db, user_id, username, public, body.public_key, body.generation, body.envelope_sha256, now,
        still_held=lambda: envelope_hold.held_until(db, current_user)))


@router.get("/keys/hybrid")
async def list_own_hybrid_keys(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """One's own waiting and active post-quantum keys, and the number the next registration takes."""
    _refuse_temporary(current_user)
    return hybrid_keys.list_own(db, current_user.id)
