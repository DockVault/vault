"""No password hash runs on the event loop: signing in, signing up, accepting an invitation, opening a vault with its
password or a temporary credential's passcode, a password change, a reset, an address change, an administrator's
edit of an account, the second factor's codes, links' and receivers' passwords, a device's grant, a passkey's first
proof and the step-up all hash in a thread of the hashes' own.

A hash takes 64 MiB and a turn (app/core/hash_slots.py) and runs for a good part of a second. On the event loop it
held every other request meanwhile, and with no turn free it was refused at once. Each check is made through
_hash_off_the_loop (or, for a vault, _off_the_loop(service).get_vault), which runs it in a thread of the hand-off
pool with the request's context variables: the request's turn and the passcode the request carried among them.
There a hash waits for its turn (at most THREAD_WAIT_SECONDS) where the route took none before its database session.

What spends something (a code, a step-up's receipt, a temporary credential's one session) finishes in the thread
that spent it.
"""
import ast
import threading
import types
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
SERVER = ROOT / "app" / "api" / "api_server.py"
# What hashes: a password's, a code's and a passkey's first proof.
HASHING = {"hash_password", "verify_password", "wrong_password", "check_second_factor", "generate_recovery_codes",
           "_passkey_first_proof"}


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
        # The move of what an upload link received gives no password, and no temporary session makes one: its door
        # hashes nothing.
        assert _name(call) != "_admitted" or fn == "move_receiver_files_to_main_vault", \
            f"{fn} checks its vaults at the door on the event loop"
    assert len(checked) == 22, checked


@pytest.mark.parametrize("route", ["_self_signup", "_accept_invite", "second_factor_login_verify"])
def test_signing_up_accepting_an_invitation_and_the_second_step_hash_off_the_loop(route):
    on_the_loop = [_name(c) for fn, c in _calls_on_the_loop(SERVER) if fn == route]
    assert not HASHING & set(on_the_loop), (route, HASHING & set(on_the_loop))
    offloaded = [ast.unparse(c.args[0]) for fn, c in _calls_on_the_loop(SERVER)
                 if fn == route and _name(c) == "_hash_off_the_loop"]
    assert offloaded and offloaded[0] in ("hash_password", "_check_and_finish"), offloaded


def test_a_first_sign_in_through_a_provider_makes_its_account_off_the_loop():
    calls = _calls_on_the_loop(ROOT / "app" / "api" / "sso_router.py")
    names = [_name(c) for fn, c in calls if fn == "sign_in_callback"]
    assert "resolve_account" not in names
    assert any(_name(c) == "off_the_loop" and "sso.resolve_account" in ast.unparse(c)
               for fn, c in calls if fn == "sign_in_callback")


def test_an_invitation_accepted_through_a_provider_makes_its_account_off_the_loop():
    calls = [c for fn, c in _calls_on_the_loop(SERVER) if fn == "_redeem_a_sign_in_code"]
    assert "finish_invitation" not in [_name(c) for c in calls]
    assert any(_name(c) == "_hash_off_the_loop" and ast.unparse(c.args[0]) == "sso_router.finish_invitation"
               for c in calls)


@pytest.mark.parametrize("module", ["api_server", "sso_router", "user_management_api"])
def test_no_route_hashes_on_the_event_loop(module):
    """Nor is a vault or an account made there with a password, which its service hashes."""
    on_the_loop = sorted({f"{fn}: {_name(c)}" for fn, c in _calls_on_the_loop(ROOT / "app" / "api" / f"{module}.py")
                          if _name(c) in HASHING or _name(c) in ("create_vault", "create_user") and any(
                              k.arg == "password" for k in c.keywords)})
    assert on_the_loop == [], on_the_loop


# ---- a hash is made before anything is locked ---------------------------------------------------------------------

# What takes a lock of the database, or writes a row (which locks it), in the routes below.
_LOCKS = {"_create_in_turn", "_sessions_turn", "take_vault_turn", "_blacklist_user_vault_keys", "removes_last_admin",
          "_credential_change", "_enforce_user_cap", "flush", "update", "with_for_update", "_record_admin_grant",
          "_held_to_the_cap", "create_user"}


def _locks(call):
    """Whether ``call`` locks: a check of the plan's cap or of an invitation's maker does only when told to."""
    name, given = _name(call), {k.arg: ast.unparse(k.value) for k in call.keywords}
    if name == "_enforce_user_cap":
        return given.get("written") == "True"
    if name == "_held_to_the_cap":
        return given.get("in_turn") == "True"
    return name in _LOCKS or given.get("lock") == "True" or ast.unparse(call.func) == "db.add"


@pytest.mark.parametrize("file, function, hashing", [
    (SERVER, "create_user", {"hash_password"}), (SERVER, "update_user", {"hash_password"}),
    (SERVER, "_accept_invite", {"hash_password"}), (SERVER, "_self_signup", {"hash_password"}),
    (SERVER, "do_reset", {"hash_password"}),
    (SERVER, "create_note_link", {"hash_password"}), (SERVER, "create_public_link", {"hash_password"}),
    (SERVER, "create_receiver", {"hash_password"}),
    (ROOT / "app" / "services" / "auth_service.py", "create_temporary_credential", {"hash_password", "wrong_password"}),
])
def test_a_route_makes_its_hash_before_it_locks_anything(file, function, hashing):
    """A hash may wait for its turn for seconds: made under a lock, it keeps everybody who waits for that lock too, one
    who holds the turn it waits for among them."""
    tree = ast.parse(file.read_text(encoding="utf-8"))
    fn, = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == function]
    inside = {id(n) for d in ast.walk(fn) if d is not fn and isinstance(d, (ast.FunctionDef, ast.AsyncFunctionDef))
              for n in ast.walk(d)}
    calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and id(n) not in inside]
    hashes = [c.lineno for c in calls if any(isinstance(n, ast.Name) and n.id in hashing for n in ast.walk(c.func))
              or _name(c) in hashing or any(isinstance(a, ast.Name) and a.id in hashing for a in c.args)]
    locks = [c.lineno for c in calls if _locks(c)]
    assert hashes and locks, (hashes, locks)
    assert max(hashes) < min(locks), (function, hashes, locks)


def test_what_makes_an_account_nobody_can_type_a_password_for_hashes_nothing():
    """Promotions, unlinks and sign-ins through a provider write such a password under the account's locks."""
    for path, function in (("api/api_server.py", "_take_back_password_at_promotion"),
                           ("core/sso_only.py", "a_password_nobody_knows"), ("core/sso_only.py", "make_sso_only"),
                           ("core/sso_only.py", "allow_password_sign_in"), ("core/run_admins.py", "make"),
                           ("services/sso_sign_in.py", "accept_invitation")):
        tree = ast.parse((ROOT / "app" / path).read_text(encoding="utf-8"))
        fn, = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == function]
        assert not HASHING & {_name(c) for c in ast.walk(fn) if isinstance(c, ast.Call)}, function


def test_a_files_own_password_is_checked_off_the_loop():
    """A download, a preview or a render of a file with its own password checks it, a hash, in a thread."""
    on_the_loop = [fn for fn, c in _calls_on_the_loop(SERVER) if _name(c) in ("open_download_stream", "download_file")
                   and any(k.arg == "file_password" for k in c.keywords)]
    assert on_the_loop == [], on_the_loop
    handed = sorted((ast.unparse(c.args[0]), ast.unparse(c.args[1])) for fn, c in _calls_on_the_loop(SERVER)
                    if _name(c) == "_off_the_loop_if")
    assert handed == [("body.current_password", "_change"),
                      ("file_password", "vault_service.download_file"),
                      ("file_password", "vault_service.open_download_stream"),
                      ("vault_create.password", "vault_service.create_vault")], handed


# What a route spends (commits) and what must then still happen: a busy answer between the two loses it.
_SPENT_THEN = [
    ("login", "run_offloaded", "_temporary_sign_in", {"authenticate_temporary_credential", "finish"}),
    ("login", "run_offloaded", "_password_sign_in", {"authenticate_user", "finish"}),
    ("second_factor_login_verify", "_hash_off_the_loop", "_check_and_finish",
     {"check_second_factor", "finish", "_sf_recovery_remaining"}),
    ("second_factor_step_up", "_hash_off_the_loop", "_prove_and_issue",
     {"check_second_factor", "_passkey_step_up_factor", "verify_password", "take_reauth", "issue_step_up_receipt"}),
    ("update_own_account", "_off_the_loop_if", "_change",
     {"verify_password", "_enforce_step_up", "hash_password", "commit", "refresh"}),
]


@pytest.mark.parametrize("route, by, function, calls", _SPENT_THEN, ids=[f"{r[0]}-{r[2]}" for r in _SPENT_THEN])
def test_what_a_route_spends_it_finishes_in_the_thread_that_spent_it(route, by, function, calls):
    """The check commits: a code gone, a credential's one session made. Finishing on the event loop could then find no
    database connection free and answer busy, with the code or the credential spent: the retry is refused. The check
    and all that follows it run in one offloaded call, where a connection is waited for, and nothing of it on the
    loop."""
    tree = ast.parse(SERVER.read_text(encoding="utf-8"))
    body = next(n for n in ast.walk(tree) if isinstance(n, ast.AsyncFunctionDef) and n.name == route)
    inner = {n.name: n for n in ast.walk(body) if isinstance(n, ast.FunctionDef)}
    returned = [n.value.value for n in ast.walk(body) if isinstance(n, ast.Return) and isinstance(n.value, ast.Await)]
    at = 1 if by == "_off_the_loop_if" else 0       # after the password that decides whether a thread is needed
    assert [c.args[at].id for c in returned if _name(c) == by and isinstance(c.args[at], ast.Name)
            and c.args[at].id == function] == [function], "its answer is not made in that thread"
    assert not at or ast.unparse(next(c for c in returned if _name(c) == by).args[0]) == "body.current_password"

    def named(node):
        found = {_name(c) for c in ast.walk(node) if isinstance(c, ast.Call)}
        for name in found & set(inner) - {getattr(node, "name", None)}:
            found |= named(inner[name])
        return found

    assert calls <= named(inner[function]), calls - named(inner[function])
    on_the_loop = {_name(c) for fn, c in _calls_on_the_loop(SERVER) if fn == route}
    assert not calls & on_the_loop, calls & on_the_loop


class _Service:
    # A session that holds nothing to write: its connection is let go before a wait for a place.
    db = types.SimpleNamespace(new=(), dirty=(), deleted=(), rollback=lambda: None)

    def __init__(self):
        self.seen = []

    def get_vault(self, vault_id, user, vault_password=None, require_password=False, allow_share=False, receipt=None):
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
