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
import threading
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
    assert (status, body, retry) == (503, {"detail": sign_in.BUSY, "reason": "busy"}, "5")
    assert body["detail"] == "Signing in is busy right now. Try again in a moment."
    assert (f"busy: no turn for a password hash came within the wait; {hash_slots.MOST} at once (POST {path})"
            in capsys.readouterr().out)


def test_elsewhere_no_turn_is_told_in_the_vaults_words():
    server = _server()
    from app.core import hash_slots
    status, body, retry = _answer(server._no_turn_handler, "/vaults/{vault_id}/password", hash_slots.Busy())
    assert (status, body, retry) == (503, {"detail": server.BUSY_TRY_AGAIN, "reason": "busy"}, "5")


def test_a_busy_not_answered_by_the_app_still_says_the_vaults_words():
    server = _server()
    from app.core import hash_slots
    assert hash_slots.BUSY_WORDS == server.BUSY_TRY_AGAIN


@pytest.mark.parametrize("wrapped", [False, True])
def test_what_was_not_a_turn_is_said_as_what_it_was(wrapped, capsys):
    """A sign-in that got no place, a check that got no thread: the log said a hash got no turn, and an operator
    looked at the memory."""
    server = _server()
    from fastapi import HTTPException
    from app.core import hash_slots
    busy = hash_slots.Busy("no place for a sign-in came within the wait; 8 at once")
    if wrapped:
        error = HTTPException(status_code=500, detail="Failed")
        error.__cause__ = busy
        assert server._what_ran_out_beneath(error) == busy.short_of
        return
    assert _answer(server._no_turn_handler, "/auth/login", busy)[0] == 503
    said = capsys.readouterr().out
    assert "busy: no place for a sign-in came within the wait; 8 at once (POST /auth/login)" in said
    assert "password hash" not in said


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
    (240, "1 at once for the 240 MiB this vault may use, less than the about 284 MiB a vault needs to sign people "
          "in (POST"),
])
def test_the_busy_line_says_the_memory_and_when_it_is_less_than_a_sign_in_needs(mib, said, capsys):
    """An operator who reads that sign-ins are answered busy sees why: how many hashes run at once, for how much
    memory, and when that is less than the vault needs to sign people in."""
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
        with pytest.raises(hash_slots.Busy) as refused:
            await ao.auth_offload_slot().__anext__()
        assert refused.value.short_of == "no place for a sign-in came within the wait; 8 at once"

    run_coroutine(run())


# ---- the routes that hash, always or with a password given ---------------------------------------------------------

# A route that always hashes takes its turn before its database session; one that hashes again after it has spent
# something (a code, a receipt) keeps it to the end. The routes that hash only sometimes hand the hash to a thread.
_ALWAYS_HASHING = [
    ("second_factor_step_up", "keep_for_request"), ("update_own_account", "keep_a_turn_for_a_password"),
    ("confirm_totp", "keep_for_request"), ("regenerate_recovery_codes", "keep_for_request"),
    ("change_vault_password", "keep_for_request"), ("request_email_change", "take_for_request"),
    ("enroll_totp", "take_for_request"), ("passkey_register_options", "take_for_request"),
    ("grant_device_vault_endpoint", "take_for_request"),
    # A password set for something the person makes or manages: one such request at a time in the line.
    ("create_user", "take_to_set_for_request"), ("update_user", "a_turn_to_edit_an_account"),
    ("create_vault", "a_turn_to_make_a_vault"), ("create_note_link", "a_turn_to_make_a_note_link"),
    ("create_public_link", "a_turn_to_make_a_public_link"), ("create_receiver", "a_turn_to_make_an_upload_link"),
]
_RESOLVERS_THAT_QUERY = {"get_db", "get_current_user", "require_interactive_user", "require_interactive_admin",
                         "get_enrolling_principal"}


@pytest.mark.parametrize("endpoint,dependency", _ALWAYS_HASHING)
def test_a_route_that_always_hashes_takes_its_turn_before_any_connection(endpoint, dependency):
    server = _server()
    found = [r for r in server.app.routes if getattr(getattr(r, "endpoint", None), "__name__", None) == endpoint]
    assert found, endpoint
    for route in found:
        names = [d.call.__name__ if d.call else d.name for d in route.dependant.dependencies]
        assert dependency in names, (endpoint, names)
        querying = [n for n in names if n in _RESOLVERS_THAT_QUERY]
        assert querying and all(names.index(dependency) < names.index(n) for n in querying), (endpoint, names)
        assert names.index("a_token_of_this_vault") < names.index(dependency), (endpoint, names)


def test_a_request_with_no_token_of_this_vault_is_refused_before_it_waits_for_a_turn():
    """One who is not signed in takes no turn from those who are."""
    from fastapi import HTTPException
    from app.core.security import create_access_token
    server = _server()

    def ask(token):
        return run_coroutine(server.a_token_of_this_vault(SimpleNamespace(credentials=token)))

    with pytest.raises(HTTPException) as refused:
        ask("not a token")
    assert (refused.value.status_code, refused.value.detail) == (401, "Invalid authentication credentials")
    assert "WWW-Authenticate" in refused.value.headers and "Clear-Site-Data" in refused.value.headers
    assert ask(create_access_token({"sub": "someone", "username": "alice"})) is None


@pytest.mark.parametrize("change, takes", [
    ({"sftp_enabled": False}, False), ({"email": None}, False),
    ({"current_password": "the password", "new_password": "another password"}, True),
])
def test_a_change_of_ones_own_account_waits_for_a_turn_only_with_a_password_to_check(change, takes, monkeypatch):
    server = _server()
    from app.core import hash_slots as H
    turns = H._Turns(1, None)
    monkeypatch.setattr(H, "_turns", turns)

    async def run():
        dependency = server.keep_a_turn_for_a_password(server.SelfUpdate(**change))
        await dependency.__anext__()
        free = turns.try_take()
        if free is not None:
            turns.give_back(free)
        hashed = (await H.off_the_loop(_hash_on_a_turn, H)) if takes else None
        with pytest.raises(StopAsyncIteration):
            await dependency.__anext__()
        return free, hashed

    assert run_coroutine(run()) == ((None, "hashed") if takes else (0, None))
    assert turns.try_take() == 0


_AN_ID = "5f2b7d0e-6f0b-4a53-9a53-0d6f0f9a1c11"


@pytest.mark.parametrize("dependency, model, without, given", [
    ("a_turn_to_edit_an_account", "UserUpdate", {"full_name": "Ada"}, {"password": "a new password"}),
    ("a_turn_to_make_a_vault", "VaultCreate", {"name": "Plans"}, {"password": "its password"}),
    ("a_turn_to_make_a_note_link", "NoteLinkCreate", {"note_id": _AN_ID, "tag_id": _AN_ID}, {"pin": "123456"}),
    ("a_turn_to_make_a_note_link", "NoteLinkCreate", {"note_id": _AN_ID, "tag_id": _AN_ID},
     {"password": "its password"}),
    ("a_turn_to_make_a_public_link", "PublicLinkCreate", {"vault_id": _AN_ID, "tag_id": _AN_ID, "target_type": "file"},
     {"pin": "123456"}),
    ("a_turn_to_make_a_public_link", "PublicLinkCreate", {"vault_id": _AN_ID, "tag_id": _AN_ID, "target_type": "file"},
     {"password": "its password"}),
    ("a_turn_to_make_an_upload_link", "ReceiverCreate", {"tag_id": _AN_ID}, {"pin": "123456"}),
    ("a_turn_to_make_an_upload_link", "ReceiverCreate", {"tag_id": _AN_ID}, {"password": "its password"}),
])
def test_what_a_person_makes_waits_for_a_turn_only_with_a_password(dependency, model, without, given, monkeypatch):
    """With one, the hash the route hands to a thread runs on that turn, so it is never refused for want of one."""
    server = _server()
    from app.core import hash_slots as H
    turns = H._Turns(1, None)
    monkeypatch.setattr(H, "_turns", turns)

    async def run(body):
        taken = getattr(server, dependency)(getattr(server, model)(**body))
        await taken.__anext__()
        free = turns.try_take()
        if free is not None:
            turns.give_back(free)
        hashed = (await H.off_the_loop(_hash_on_a_turn, H)) if free is None else None
        back = turns.try_take()                     # given back once it has hashed, not at the request's end
        assert back == 0
        turns.give_back(back)
        with pytest.raises(StopAsyncIteration):
            await taken.__anext__()
        return free, hashed

    assert run_coroutine(run(without)) == (0, None)
    assert run_coroutine(run({**without, **given})) == (None, "hashed")
    assert turns.try_take() == 0


def _hash_on_a_turn(H):
    with H.turn(wait=0):
        return "hashed"


@pytest.fixture
def step_up(monkeypatch):
    """POST /auth/second-factor/step-up through the app with a recovery code and the password, as the server runs it:
    one turn, held by another process meanwhile, and refused at once on the server's own loop (no override of the
    rule). The code is spent (recorded) where the step-up checks it; the password is a real hash."""
    import uuid
    from app.core import hash_slots as H, second_factor as sf, second_factor_actions as acts
    from app.core.database import get_db
    from app.core.rate_limiter import rate_limiter as _rl
    from app.core.security import create_access_token, hash_password
    server = _server()
    user = SimpleNamespace(id=uuid.uuid4(), username="alice", password_hash=hash_password("the password"),
                           _is_temp_session=False)
    spent = []

    def no_session():
        yield SimpleNamespace(rollback=lambda: None)

    monkeypatch.setitem(server.app.dependency_overrides, get_db, no_session)
    monkeypatch.setitem(server.app.dependency_overrides, server.get_current_user, lambda: user)
    monkeypatch.setattr(_rl, "check_rate_limit", lambda *a, **kw: (True, 0, 0))
    monkeypatch.setattr(server, "_sf_requirement_for",
                        lambda db, u, action: ({"must_enroll": False, "otp": True, "password": True}, True))
    monkeypatch.setattr(server, "_sf_step_up_methods", lambda db, u, req, has, action=None: ["recovery"])
    monkeypatch.setattr(server, "_current_session_hash", lambda request: "the session")
    where = []
    monkeypatch.setattr(sf, "check_second_factor",
                        lambda db, **kw: where.append(threading.get_ident()) or spent.append(kw["code"]) or True)
    monkeypatch.setattr(sf, "issue_step_up_receipt",
                        lambda db, **kw: where.append((threading.get_ident(), H.on_the_servers_loop())) or "the receipt")
    monkeypatch.setattr(H, "_turns", H._Turns(1, None))
    monkeypatch.setattr(H, "_server_loop", None)
    token = create_access_token({"sub": str(user.id), "username": user.username})
    body = json.dumps({"action": sorted(acts.ACTION_KEYS)[0], "method": "recovery", "code": "AAAA-BBBB",
                       "password": "the password"}).encode()

    def post():
        sent = []
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
                 "scheme": "http", "path": "/auth/second-factor/step-up", "raw_path": b"/auth/second-factor/step-up",
                 "query_string": b"", "root_path": "", "client": ("127.0.0.1", 1), "server": ("test", 80),
                 "headers": [(b"content-type", b"application/json"), (b"authorization", b"Bearer " + token.encode())]}

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            sent.append(message)

        async def go():
            H.serving()
            await server.app(scope, receive, send)
            return sent[0]["status"], json.loads(b"".join(m.get("body", b"") for m in sent[1:]) or b"null")

        return run_coroutine(go(), timeout=60)

    return SimpleNamespace(H=H, post=post, spent=spent, where=where)


def test_a_step_up_waits_for_its_turn_and_then_never_answers_busy_after_its_code(step_up):
    turns = step_up.H.turns()
    index = turns.try_take()
    threading.Timer(0.5, turns.give_back, args=(index,)).start()
    status, body = step_up.post()
    assert (status, body) == (200, {"receipt": "the receipt"})
    assert step_up.spent == ["AAAA-BBBB"]
    [checked, (issued, on_the_loop)] = step_up.where
    assert checked == issued and not on_the_loop, "the receipt is written where no connection is waited for"


def test_a_step_up_with_no_turn_within_its_wait_is_busy_before_it_spends_its_code(step_up, monkeypatch):
    """No turn came within the wait: busy, and the recovery code is not spent; the person tries again with it."""
    monkeypatch.setattr(step_up.H, "REQUEST_WAIT_SECONDS", 0.3)
    monkeypatch.setattr(step_up.H, "THREAD_WAIT_SECONDS", 0.3)
    turns = step_up.H.turns()
    index = turns.try_take()
    try:
        status, body = step_up.post()
    finally:
        turns.give_back(index)
    assert status == 503
    assert step_up.spent == [], "a recovery code was spent and the step-up then answered busy"
