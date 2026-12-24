"""A lock waited for longer than a request waits, caught by a route with every other error and made a 500, is answered
busy, as the same wait caught by nothing is (app/api/api_server.py, _what_ran_out_beneath): 503, the vault's words,
reason busy, Retry-After 5. Renaming a zero-knowledge vault whose row a giving up of a key holds is one such route.
Any other database error under the 500 stays the 500.
"""
import json
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402

pytestmark = pytest.mark.unit


def _server():
    import app.api.api_server as server
    return server


@pytest.fixture(autouse=True)
def _busy_lines_afresh():
    server = _server()
    server._busy_logged.clear()
    yield
    server._busy_logged.clear()


def _made_a_500(pgcode, deep=False):
    """The HTTPException a route raises from its ``except Exception`` over a statement that failed with ``pgcode``;
    ``deep``: the database error is the cause of another error the route caught first."""
    from fastapi import HTTPException
    from sqlalchemy.exc import OperationalError
    failed = OperationalError("UPDATE vaults SET enc_name = 'x'", {}, SimpleNamespace(pgcode=pgcode))
    try:
        try:
            raise failed
        except OperationalError as error:
            if not deep:
                raise
            raise RuntimeError("the rename failed") from error
    except Exception:
        try:
            raise HTTPException(status_code=500, detail="Failed to update vault information")
        except HTTPException as made:
            return made


def _answer(exc, path="/vaults/{vault_id}"):
    server = _server()
    request = SimpleNamespace(method="PATCH", url=SimpleNamespace(path=path),
                              scope={"route": SimpleNamespace(path=path)})
    response = run_coroutine(server._http_exception_handler(request, exc))
    return response.status_code, json.loads(response.body), response.headers.get("retry-after")


@pytest.mark.parametrize("deep", [False, True])
def test_a_lock_wait_that_ran_out_under_a_routes_500_is_answered_busy(deep, capsys):
    server = _server()
    status, body, retry = _answer(_made_a_500("55P03", deep))
    assert (status, body, retry) == (503, {"detail": server.BUSY_TRY_AGAIN, "reason": "busy"}, "5")
    assert "busy: a lock was held for longer than a request waits (PATCH /vaults/{vault_id})" in capsys.readouterr().out


@pytest.mark.parametrize("pgcode", ["40P01", "57014", "23505", None])
def test_any_other_database_error_under_a_routes_500_stays_the_500(pgcode):
    status, body, retry = _answer(_made_a_500(pgcode))
    assert status == 500 and retry is None and body["error_id"]
    assert set(body) == {"detail", "error_id"} and "vault" not in body["detail"]
