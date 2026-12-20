"""No password hash runs on the event loop: signing in, signing up, accepting an invitation, opening a vault with its
password or a temporary credential's passcode, a password change, a reset, an address change, an administrator's
edit of an account, the second factor's codes, links' and receivers' passwords, a device's grant, a passkey's first
proof and the step-up all hash in a thread of the hashes' own.

A hash takes 64 MiB and a turn (app/core/hash_slots.py) and runs for a good part of a second. On the event loop it
held every other request meanwhile, and with no turn free it was refused at once. Each check is made through
_hash_off_the_loop (or, for a vault, _off_the_loop(service).get_vault), which runs it in a thread of the hand-off
pool with the request's context variables: the request's turn and the passcode the request carried among them.
There a hash waits for its turn (at most THREAD_WAIT_SECONDS) where the route took none before its database session.

A temporary credential's sign-in finishes in the thread that checked (and spent) it.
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
# What hashes: a password's, a code's, a passkey's first proof, and a promotion's new password nobody knows.
HASHING = {"hash_password", "verify_password", "check_second_factor", "generate_recovery_codes",
           "_passkey_first_proof", "_take_back_password_at_promotion"}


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
    assert any(_name(c) == "off_the_loop" and "sso.resolve_account" in ast.unparse(c)
               for fn, c in calls if fn == "sign_in_callback")


def test_an_invitation_accepted_through_a_provider_makes_its_account_off_the_loop():
    calls = [c for fn, c in _calls_on_the_loop(SERVER) if fn == "finish_sign_in"]
    assert "finish_invitation" not in [_name(c) for c in calls]
    assert any(_name(c) == "_hash_off_the_loop" and ast.unparse(c.args[0]) == "sso_router.finish_invitation"
               for c in calls)


@pytest.mark.parametrize("module", ["api_server", "sso_router", "user_management_api"])
def test_no_route_hashes_on_the_event_loop(module):
    on_the_loop = sorted({f"{fn}: {_name(c)}" for fn, c in _calls_on_the_loop(ROOT / "app" / "api" / f"{module}.py")
                          if _name(c) in HASHING})
    assert on_the_loop == [], on_the_loop


def test_a_files_own_password_is_checked_off_the_loop():
    """A download, a preview or a render of a file with its own password checks it, a hash, in a thread."""
    on_the_loop = [fn for fn, c in _calls_on_the_loop(SERVER) if _name(c) in ("open_download_stream", "download_file")
                   and any(k.arg == "file_password" for k in c.keywords)]
    assert on_the_loop == [], on_the_loop
    handed = sorted(ast.unparse(c.args[1]) for fn, c in _calls_on_the_loop(SERVER) if _name(c) == "_off_the_loop_if")
    assert handed == ["vault_service.download_file", "vault_service.open_download_stream"], handed


def test_a_temporary_credentials_sign_in_finishes_in_the_thread_that_spends_it():
    """The check commits the credential's one session. Finishing the sign-in on the event loop could then find no
    database connection free and answer busy, with the credential spent: its retry is refused as "already has an
    active session". The check and the finish run in one offloaded call, where a connection is waited for."""
    tree = ast.parse(SERVER.read_text(encoding="utf-8"))
    login = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == "login")
    inner = {n.name: n for n in ast.walk(login) if isinstance(n, ast.FunctionDef)}
    handed = [c.args[0].id for c in ast.walk(login) if isinstance(c, ast.Call) and _name(c) == "run_offloaded"
              and c.args and isinstance(c.args[0], ast.Name) and c.args[0].id in inner]
    assert len(handed) == 1, handed
    in_the_thread = {_name(c) for c in ast.walk(inner[handed[0]]) if isinstance(c, ast.Call)}
    assert {"authenticate_temporary_credential", "finish"} <= in_the_thread, in_the_thread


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
