"""The routes that hash a password take their turn before any database connection, and a busy answer is said in the
right words (app/core/hash_slots.py, app/api/api_server.py).

  * a sign-in, a device's credential, a temporary credential and an administrator's mint of one declare the turn
    after the sign-in place (auth_offload_slot) and before ``get_db`` and any resolver that queries: a request
    waiting for its turn holds no connection and no transaction;
  * a turn that did not come and a sign-in place that did not come are answered 503 with Retry-After: on a sign-in,
    a sign-up and an invitation's acceptance in the sign-in's words (what the sign-in page shows), elsewhere in the
    vault's; the log says so once in a while, not once an answer;
  * the semaphore's refusal is that answer too, no longer its own sentence.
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


def _dep_names(routes, path, method="POST"):
    for route in routes:
        if getattr(route, "path", None) == path and method in getattr(route, "methods", set()):
            return [d.call.__name__ if d.call else d.name for d in route.dependant.dependencies]
    raise AssertionError(f"route {method} {path} not found")


_HASHING_ROUTES = [
    ("/auth/login", ["get_db"]),
    ("/device/sync-credential", ["get_current_device_principal", "get_db"]),
    ("/auth/temp-credentials", ["get_current_user", "get_db"]),
]


def _assert_turn_before(names, path, after):
    assert "take_for_request" in names, f"{path} hashes a password without taking its turn first: {names}"
    turn_at = names.index("take_for_request")
    assert names.index("auth_offload_slot") < turn_at, names
    for dep in after:
        assert turn_at < names.index(dep), (
            f"{path} resolves {dep} before its hash turn ({names}): a request waiting for its turn would hold a "
            f"database connection")


@pytest.mark.parametrize("path,after", _HASHING_ROUTES)
def test_a_hashing_route_takes_its_turn_before_any_connection(path, after):
    server = _server()
    _assert_turn_before(_dep_names(server.app.routes, path), path, after)


def test_the_administrators_mint_takes_its_turn_before_any_connection():
    _server()
    import app.api.user_management_api as um
    path = "/api/user-management/users/{user_id}/temp-credentials"
    _assert_turn_before(_dep_names(um.router.routes, path), path, ["require_interactive_admin", "get_db"])


def test_a_passkey_sign_in_takes_no_hash_turn():
    """A passkey proves no password: it takes its sign-in place and no hash turn, so it never waits behind hashes."""
    server = _server()
    names = _dep_names(server.app.routes, "/auth/passkeys/sign-in/verify")
    assert "auth_offload_slot" in names and "take_for_request" not in names


@pytest.fixture(autouse=True)
def _busy_lines_afresh():
    server = _server()
    server._busy_logged.clear()
    yield
    server._busy_logged.clear()


def _request(path):
    return SimpleNamespace(method="POST", url=SimpleNamespace(path=path), scope={"route": SimpleNamespace(path=path)})


def _answer(handler, path, exc):
    response = run_coroutine(handler(_request(path), exc))
    return response.status_code, json.loads(response.body), response.headers.get("retry-after")


@pytest.mark.parametrize("path", ["/auth/login", "/auth/signup", "/invites/{token}/accept"])
def test_a_sign_in_that_got_no_turn_is_told_in_the_sign_ins_words(path, capsys):
    server = _server()
    from app.core import hash_slots
    from app.services import sign_in
    status, body, retry = _answer(server._no_turn_handler, path, hash_slots.Busy())
    assert (status, body, retry) == (503, {"detail": sign_in.BUSY}, "5")
    assert body["detail"] == "Signing in is busy right now. Try again in a moment."
    assert (f"busy: no turn for a password hash came within the wait; {hash_slots.MOST} at once (POST {path})"
            in capsys.readouterr().out)


def test_elsewhere_no_turn_is_told_in_the_vaults_words():
    server = _server()
    from app.core import hash_slots
    status, body, retry = _answer(server._no_turn_handler, "/vaults/{vault_id}/password", hash_slots.Busy())
    assert (status, body, retry) == (503, {"detail": server.BUSY_TRY_AGAIN}, "5")


def test_a_busy_not_answered_by_the_app_still_says_the_vaults_words():
    server = _server()
    from app.core import hash_slots
    assert hash_slots.BUSY_WORDS == server.BUSY_TRY_AGAIN


def test_a_burst_answered_busy_is_one_line_now_and_then_with_how_many_more(monkeypatch, capsys):
    """Thirty people answered busy about forty times a second: a line each filled the log. One line for each thing
    waited for, at most every _BUSY_LOG_SECONDS, and the next says how many more were answered so meanwhile."""
    server = _server()
    from app.core import hash_slots
    now = [1000.0]
    monkeypatch.setattr(server, "_busy_clock", lambda: now[0])
    for _ in range(5):
        _answer(server._no_turn_handler, "/auth/login", hash_slots.Busy())
    now[0] += server._BUSY_LOG_SECONDS - 1
    _answer(server._no_turn_handler, "/auth/login", hash_slots.Busy())
    lines = [ln for ln in capsys.readouterr().out.splitlines() if "busy:" in ln]
    assert len(lines) == 1, lines
    now[0] += 1
    _answer(server._no_turn_handler, "/vaults/{vault_id}/password", hash_slots.Busy())
    lines = [ln for ln in capsys.readouterr().out.splitlines() if "busy:" in ln]
    assert lines == ["⚠ busy: no turn for a password hash came within the wait; 8 at once "
                     "(POST /vaults/{vault_id}/password); 5 more answered busy for this since the last such line"], lines


@pytest.mark.parametrize("mib, said", [
    (336, "1 at once for the 336 MiB this vault may use (POST"),
    (240, "1 at once for the 240 MiB this vault may use, less than the about 270 MiB a vault needs to sign anyone "
          "in (POST"),
])
def test_the_busy_line_says_the_memory_and_when_it_is_less_than_a_sign_in_needs(mib, said, capsys):
    """An operator who reads that sign-ins are answered busy sees why: how many hashes run at once, for how much
    memory, and when that is less than the vault needs to sign anyone in."""
    server = _server()
    from app.core import hash_slots
    hash_slots._turns = hash_slots._Turns(1, None, mib * 1024 * 1024)
    _answer(server._no_turn_handler, "/auth/login", hash_slots.Busy())
    assert f"busy: no turn for a password hash came within the wait; {said} /auth/login)" in capsys.readouterr().out


def test_the_handler_is_the_apps():
    server = _server()
    from app.core import hash_slots
    assert server.app.exception_handlers[hash_slots.Busy] is server._no_turn_handler


def test_a_sign_in_place_that_did_not_come_is_the_same_busy_answer(monkeypatch):
    """The sign-in places (auth_offload_slot) refused with their own sentence ("The server is busy; please retry
    shortly."), which the sign-in page showed as it was. Now the refusal is hash_slots.Busy: the sign-in's words on
    a sign-in."""
    import asyncio
    import app.core.auth_offload as ao
    from app.core import hash_slots
    monkeypatch.setattr(ao, "SLOT_ACQUIRE_TIMEOUT_SECONDS", 0.05)

    async def run():
        monkeypatch.setattr(ao, "_auth_slots", asyncio.Semaphore(0))
        with pytest.raises(hash_slots.Busy):
            await ao.auth_offload_slot().__anext__()

    run_coroutine(run())
