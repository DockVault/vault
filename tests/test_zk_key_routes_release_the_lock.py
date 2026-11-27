"""A zero-knowledge key route that refuses under the vault row lock releases the lock before the refusal leaves it.

Sharing a vault's key (POST /vaults/{id}/members), rotating it (POST /vaults/{id}/rekey) and storing a member's
copy of its name index key (PUT /ecc/vaults/{id}/index-key) lock the vault row and can refuse after that: a stale
epoch, a caller who does not hold the current key, a malformed set of wraps, a member who already has a copy. Left to
the session's teardown, which runs in the thread pool, the lock outlived the response while a second request on the
same vault waited for it on the event loop, and every request stalled until the lock wait ran out (about 5 s).
"""
import inspect
from pathlib import Path

import pytest
from fastapi import HTTPException

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import ecc_router as E  # noqa: E402
from _async_run import run_coroutine  # noqa: E402

pytestmark = pytest.mark.unit

ROUTES = ("grant_member_key", "rekey_vault", "put_vault_index_key")


class _Session:
    def __init__(self):
        self.rolled_back = 0

    def rollback(self):
        self.rolled_back += 1


def test_a_refusal_rolls_back_before_it_leaves_the_route():
    @E._released_when_refused
    async def route(vault_id, db=None):
        raise HTTPException(status_code=409, detail="re-keyed concurrently")

    db = _Session()
    with pytest.raises(HTTPException) as refused:
        run_coroutine(route(vault_id="v", db=db))
    assert refused.value.status_code == 409 and db.rolled_back == 1


def test_an_answer_leaves_the_route_untouched():
    @E._released_when_refused
    async def route(db=None):
        return {"status": "ok"}

    db = _Session()
    assert run_coroutine(route(db=db)) == {"status": "ok"} and db.rolled_back == 0


@pytest.mark.parametrize("name", ROUTES)
def test_both_routes_that_lock_the_vault_row_release_it_when_they_refuse(name):
    source = (Path(E.__file__)).read_text(encoding="utf-8")
    assert source.count(f"@_released_when_refused\nasync def {name}(") == 1
    # The parameters FastAPI reads are the route's own: the session it rolls back is the one it was given.
    params = inspect.signature(getattr(E, name)).parameters
    assert {"vault_id", "current_user", "db"} <= set(params), params
