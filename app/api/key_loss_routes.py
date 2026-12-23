"""What giving up one's post-quantum key would lose, and one's own kept rows, under /ecc: two reads. The rules are in
app/services/key_loss.py.

Both are for a session of one's own, never a temporary sign-in; neither has a rate budget. Each runs off the event
loop on a database session of its own, once the request's has given its connection back. A loss is worked out once at a
time for an account and in one of the few places of the deployment, held until it is done, also when who asked has gone;
with none free the answer is the vault's busy one.
"""

from __future__ import annotations

import asyncio
import json
import re
import uuid

from fastapi import Depends, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.api.ecc_router import get_current_user
from app.api.hybrid_key_routes import _LOWER_UUID, _provider_ready, _refuse_temporary
from app.api.route import api_router
from app.core.database import get_db
from app.core.models import User
from app.services import hybrid_keys, key_loss

router = api_router(tags=["Post-quantum keys"])

# The loss answer being worked out for each account: it has one at a time, and a request that comes meanwhile gets it.
_loss_answers: dict = {}


def _declared_query(name: str, schema: dict, required: bool) -> dict:
    """A query value a route reads itself (a temporary sign-in is refused before it), as the API document has it."""
    return {"parameters": [{"name": name, "in": "query", "required": required, "schema": schema}]}


def _not_valid(name: str, message: str) -> RequestValidationError:
    return RequestValidationError([{"type": "value_error", "loc": ("query", name), "msg": message}])


async def _one_at_a_time(user_id: uuid.UUID, work) -> dict:
    """``work()`` in a worker thread, once at a time for an account: whoever asks meanwhile waits for the same answer.
    It is run to its end, also when the one who asked first has gone."""
    task = _loss_answers.get(user_id)
    if task is None:
        task = _loss_answers[user_id] = asyncio.ensure_future(run_in_threadpool(work))
        task.add_done_callback(lambda done: (_loss_answers.pop(user_id, None), done.cancelled() or done.exception()))
    return await asyncio.shield(task)


@router.get("/keys/loss", openapi_extra=_declared_query("for", {"type": "string", "enum": ["restore"]}, True))
async def loss_of_the_key_in_use(request: Request, current_user: User = Depends(get_current_user),
                                 db: Session = Depends(get_db)):
    """What a restore from a recovery kit without the key in use would lose: the vaults, in whole or in part, with
    their epochs or generations, how many files that is, and how many saved link addresses. ``too_long`` in place of
    the vaults when the loss is longer than a restore can name."""
    _refuse_temporary(current_user)
    if request.query_params.getlist("for") != ["restore"]:
        raise _not_valid("for", "Input should be 'restore'")
    _provider_ready()
    user_id, bind = current_user.id, db.get_bind()
    db.rollback()

    def work() -> dict:
        with Session(bind=bind, autoflush=False) as own:
            with key_loss.a_place(own):
                return key_loss.loss_answer(own, user_id)
    return await _one_at_a_time(user_id, work)


@router.get("/keys/kept-rows", openapi_extra=_declared_query("vault_id", {"type": "string", "format": "uuid"}, False))
async def own_kept_rows(request: Request, current_user: User = Depends(get_current_user),
                        db: Session = Depends(get_db)):
    """One's own rows sealed to a key one has given up: a newer recovery kit, found later, still opens them. They are
    sent as they are read, some at a time: there may be more of them than fit in memory."""
    _refuse_temporary(current_user)
    vault_id = request.query_params.get("vault_id")
    if vault_id is not None and re.fullmatch(_LOWER_UUID, vault_id) is None:
        raise _not_valid("vault_id", "Input should be a valid UUID")
    listed = hybrid_keys.crypto_listed(request.headers.get(hybrid_keys.CRYPTO_HEADER))
    user_id, bind = current_user.id, db.get_bind()
    db.rollback()

    def read(after=None) -> list:
        # Its connection is given back before the rows are sent, however slowly they are taken.
        with Session(bind=bind, autoflush=False) as own:
            return key_loss.kept_rows(own, user_id, listed, vault_id, after)
    first = await run_in_threadpool(read)

    def pieces():
        rows, before = first, '{"rows":['
        while rows:
            yield before + ",".join(json.dumps(key_loss.kept_row_answer(row), separators=(",", ":")) for row in rows)
            before, rows = ",", read(rows[-1]) if len(rows) == key_loss.KEPT_ROWS_AT_ONCE else []
        yield "]}" if first else '{"rows":[]}'
    return StreamingResponse(pieces(), media_type="application/json")
