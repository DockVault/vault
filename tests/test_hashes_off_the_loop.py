"""The password hashes of signing in, signing up, accepting an invitation, and opening a vault with its password or a
temporary credential's passcode run in a worker thread, never on the event loop.

A hash takes 64 MiB and a turn (app/core/hash_slots.py) and runs for a good part of a second. On the event loop it
held every other request meanwhile, and with no turn free it was refused at once. Each of these checks is now made
through _hash_off_the_loop (or, for a vault, _off_the_loop(service).get_vault), which runs it in a worker thread with
the request's context variables: the passcode the request carried among them.

LATER names the async routes that still hash on the loop (a password change, a reset, an email change, an
administrator's edit of an account, the second factor's codes, links' passwords, a device's grant, a passkey's first
proof, the step-up): they may only become fewer.
"""
import ast
import threading
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "app" / "api" / "api_server.py"
HASHING = {"hash_password", "verify_password", "check_second_factor", "generate_recovery_codes",
           "_passkey_first_proof"}
LATER = {"change_vault_password", "confirm_totp", "create_note_link", "create_public_link", "create_receiver",
         "do_reset", "enroll_totp", "grant_device_vault_endpoint", "open_receiver_upload_session",
         "passkey_register_options", "redeem_note_link", "redeem_public_link", "regenerate_recovery_codes",
         "request_email_change", "second_factor_step_up", "update_own_account", "update_user"}


def _calls_on_the_loop(path):
    """(async function, call) for every call made in an async function's own body (not in a function or lambda
    inside it, which runs where it is called)."""
    found = []

    def visit(node, fn):
        if isinstance(node, ast.AsyncFunctionDef):
            fn = node.name
        elif isinstance(node, (ast.FunctionDef, ast.Lambda)):
            fn = None
        if fn is not None and isinstance(node, ast.Call):
            found.append((fn, node))
        for child in ast.iter_child_nodes(node):
            visit(child, fn)

    visit(ast.parse(path.read_text(encoding="utf-8")), None)
    return found


def _name(call):
    f = call.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


def test_no_vault_password_or_passcode_is_checked_on_the_event_loop():
    """Every get_vault that may check a password or a passcode (one passed, or require_password) in an async
    function goes through _off_the_loop; the copy and move doors, which check two vaults, through
    _hash_off_the_loop."""
    checked = []
    for fn, call in _calls_on_the_loop(SERVER):
        if _name(call) == "get_vault":
            password = call.args[2] if len(call.args) > 2 else next(
                (k.value for k in call.keywords if k.arg == "vault_password"), None)
            required = any(k.arg == "require_password" and getattr(k.value, "value", False) is True
                           for k in call.keywords)
            receiver = call.func.value
            if ast.unparse(receiver) == "self._service":
                continue                           # _VaultOffTheLoop itself, where nothing is to be hashed
            if (password is not None and ast.unparse(password) != "None") or required:
                assert isinstance(receiver, ast.Call) and _name(receiver) == "_off_the_loop", (fn, ast.unparse(call))
                checked.append(fn)
        assert _name(call) != "_admitted", f"{fn} checks its vaults at the door on the event loop"
    assert len(checked) == 20, checked


@pytest.mark.parametrize("route", ["_self_signup", "_accept_invite", "second_factor_login_verify"])
def test_signing_up_accepting_an_invitation_and_the_second_step_hash_off_the_loop(route):
    on_the_loop = [_name(c) for fn, c in _calls_on_the_loop(SERVER) if fn == route]
    assert not HASHING & set(on_the_loop), (route, HASHING & set(on_the_loop))
    offloaded = [ast.unparse(c.args[0]) for fn, c in _calls_on_the_loop(SERVER)
                 if fn == route and _name(c) == "_hash_off_the_loop"]
    assert offloaded and offloaded[0] in ("hash_password", "sf.check_second_factor"), offloaded


def test_a_first_sign_in_through_a_provider_makes_its_account_off_the_loop():
    calls = _calls_on_the_loop(ROOT / "app" / "api" / "sso_router.py")
    names = [_name(c) for fn, c in calls if fn == "sign_in_callback"]
    assert "resolve_account" not in names
    assert any(_name(c) == "run_in_threadpool" and "sso.resolve_account" in ast.unparse(c)
               for fn, c in calls if fn == "sign_in_callback")


def test_an_invitation_accepted_through_a_provider_makes_its_account_off_the_loop():
    calls = [c for fn, c in _calls_on_the_loop(SERVER) if fn == "finish_sign_in"]
    assert "finish_invitation" not in [_name(c) for c in calls]
    assert any(_name(c) == "_hash_off_the_loop" and ast.unparse(c.args[0]) == "sso_router.finish_invitation"
               for c in calls)


def test_the_routes_that_still_hash_on_the_loop_are_only_fewer():
    still = {fn for fn, c in _calls_on_the_loop(SERVER) if _name(c) in HASHING}
    assert still <= LATER, still - LATER
    assert not still & {"login", "_self_signup", "_accept_invite", "second_factor_login_verify"}


class _Service:
    def __init__(self):
        self.seen = []

    def get_vault(self, vault_id, user, vault_password=None, require_password=False, allow_share=False):
        from app.services.vault_service import current_vault_passcode
        self.seen.append((threading.get_ident(), vault_password, current_vault_passcode(), require_password))
        return "the vault"


@pytest.mark.parametrize("password, passcode, off", [
    ("the vault's password", None, True),
    (None, "a passcode", True),
    (None, None, False),
])
def test_a_vault_opened_with_a_password_or_a_passcode_is_checked_in_a_thread(password, passcode, off):
    """In a worker thread with the request's passcode, where something is to be hashed; on the loop, where nothing
    is."""
    server = pytest.importorskip("app.api.api_server")
    from app.services import vault_service

    async def run():
        token = vault_service.set_current_vault_passcode(passcode)
        try:
            service = _Service()
            vault = await server._off_the_loop(service).get_vault("v", "u", password, require_password=True)
            return threading.get_ident(), vault, service.seen
        finally:
            vault_service.reset_current_vault_passcode(token)

    loop_thread, vault, seen = run_coroutine(run())
    assert vault == "the vault"
    [(thread, got_password, got_passcode, required)] = seen
    assert (thread != loop_thread) is off
    assert (got_password, got_passcode, required) == (password, passcode, True)


def test_a_hash_off_the_loop_runs_in_a_thread_and_its_errors_come_back():
    server = pytest.importorskip("app.api.api_server")

    def boom(where):
        where.append(threading.get_ident())
        raise ValueError("wrong")

    async def run():
        where = []
        with pytest.raises(ValueError, match="wrong"):
            await server._hash_off_the_loop(boom, where)
        return threading.get_ident(), where

    loop_thread, where = run_coroutine(run())
    assert where and where[0] != loop_thread
