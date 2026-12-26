"""The audit as a contract: every on-loop Redis call site in app/ is classified, guarded, and counted.

A synchronous Redis op on the event loop pays the socket timeout on the loop during an outage. The
sweep put every such site behind one of five treatments; this test walks app/ and fails if any site
sits in a function not in the registry below, OR if a registered function's site COUNT changes -- so
a NEW `<client>.<op>(` line, whether in a new function or added inside an already-classified one (the
exact place the next counter would land unthrottled by accident), fails the suite until it is
deliberately classified. Definition/helper files (the client, the breaker, the guard, the
vault-attempt helper) are exempt: they ARE the guard.

Detection matches ANY attribute call on a client handle (rather than a verb allow-list, which missed
hgetall/hincrby/pubsub), minus a short list of non-command plumbing (pipeline/execute, the Lua
redis.call/pcall, and .read which is an HTTP-response method a bare `r` handle also has). Each site is
attributed to its OUTERMOST def (module function or class method), so a redis call inside a closure
counts against the function that owns it.

Classes: A security counter (Redis->DB fallback, fail-closed; its sites call the helper, so none
appear here); B anonymous lockout/grant (raise or return the locked/absent value BEFORE the socket
while open); C OTP store (routes to its DB path via _resolve_redis when open); D best-effort
(read-through guard, skip while open); E already-correct (guarded before the sweep, skip-to-fallback,
or an off-loop pubsub/listener).
"""
import ast
import re
from collections import Counter
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "app"

# database.py is scanned (not exempt wholesale): its client constructor uses redis.Redis (capitalised,
# so unmatched) and its off-loop probe is registered by function below.
_EXEMPT_FILES = {"rate_limiter.py", "redis_guard.py", "vault_attempt_throttle.py"}
_CALL = re.compile(
    r"(?:redis_client|self\.redis|_redis_probe_client|_redis\(redis\)|\bredis\b|\br\b|\bpipe\b|\bpubsub\b)"
    r"\.([a-z_]+)\(")
# Not Redis commands that touch the socket in their own right: the pipeline constructor and its flush
# (the queued commands are counted individually), the Lua redis.call/pcall inside script strings, and
# .read (a bare `r` handle is also used for urllib HTTP responses, which have .read()).
_NON_OPS = {"pipeline", "execute", "call", "pcall", "read"}

# module (relative to app/) -> { outermost function : (class letter, expected site count) }.
_REGISTRY = {
    "api/api_server.py": {
        "_device_reuse_alert": ("D", 2),
        "_guarded_publish": ("E", 1), "_guarded_publish_force": ("E", 1),
        # The nudges of a notice to many people, one pipeline behind the same guard, off the loop.
        "_guarded_publish_many": ("E", 1), "_guarded_publish_shared": ("E", 1),   # one frame for several people
        "_publiclink_issue_grant": ("B", 1), "_publiclink_consume_grant": ("B", 2),
        "_publiclink_discard_grant": ("B", 1),   # skip while open: the grant was never handed out
        "upload_file": ("E", 3),                 # space reservation: skip the eval when open -> fallback
        "_first_refusal": ("D", 1),              # one row a refusal's length: with no answer it is recorded
    },                                           # (the live sockets share one subscription: core/live_feed.py)
    "core/link_attempts.py": {                   # wrong PINs and passwords on a link: locked or refused, before the
        "locked": ("B", 1), "record_wrong": ("B", 1), "forget_own": ("B", 1),   # socket, while the guard is open
    },
    "core/live_feed.py": {                       # the live sockets' one subscription: an asyncio client of
        "_subscribe": ("E", 2), "_listen": ("E", 2),   # its own, awaited, never a blocking call on the loop;
    },                                           # a failure closes it and it is made again after a pause
    "core/audit_signal.py": {
        "_publish": ("D", 1),                    # the Activity signal: a background thread, guarded
    },
    "core/sign_in_lockout.py": {                 # a name that is no account, counted like an account:
        "get": ("D", 1), "set": ("D", 1),        # _CacheStore, behind the read-through guard, fails open
        "hold": ("D", 1), "release": ("D", 2),   # one attempt at a time per name: guarded, fails open
    },
    "core/sign_in_codes.py": {                   # a one-time sign-in code: no fallback; refused at once,
        "store": ("B", 1), "take": ("B", 1),     # before the socket, while the guard is open
    },
    "core/webauthn_challenges.py": {             # a passkey ceremony's challenge: no fallback; refused at
        "issue": ("B", 1), "take": ("B", 1),     # once, before the socket, while the guard is open
    },
    "core/passkey_offer.py": {                   # the ticket of the offer after a sign-in, in the same store and
        "first_ask": ("B", 1), "give": ("B", 1),     # behind the same guard: without it nothing is offered
        "shown": ("B", 2), "spend": ("B", 1),
    },
    "core/sso_state.py": {                       # the single sign-on stores: no fallback; the vault's own
        "begin": ("B", 6), "take": ("B", 2),     # client is handed out behind the outage guard (_redis), so
        "store_handover": ("B", 1), "take_handover": ("B", 1),   # each call is refused before the socket
        "abandoned_count": ("B", 1), "stage_reauth": ("B", 1), "take_reauth": ("B", 1),   # while it is open
        "seen_logout_jti": ("B", 1), "forget_logout_jti": ("B", 1),
        "stage_logout_hint": ("B", 1), "read_logout_hint": ("B", 1),
        "note_logged_out": ("B", 2), "logged_out_since": ("B", 1), "logout_memory_reaches": ("B", 2),
        "end_quiet": ("B", 1), "quiet_is_over": ("B", 1),
    },
    "core/database.py": {
        "redis_probe_ping": ("E", 1),            # the breaker's own health probe: off-loop, dedicated
    },                                           # short-timeout client (the constructor uses redis.Redis)
    "core/upload_marker.py": {                   # in-flight upload markers: all best-effort,
        "place": ("D", 4),                       # SET NX lock + SADD/EXPIRE the folder index + GET holder
        "holder": ("D", 1),                      # GET the holder without taking the lock (rename clash)
        "claim": ("D", 1),                       # ONE atomic take-or-keep script (the web doors' lock)
        "remove": ("D", 1),                      # one token-checked compare-and-delete script (close/abort)
        "refresh": ("D", 1),                     # one token-checked compare-and-refresh script (heartbeat)
        "list_folder": ("D", 3),                 # SMEMBERS the folder index + MGET + lazy SREM of stale
    },
    "core/otp_service.py": {
        "_redis_put": ("C", 4), "_redis_load": ("C", 1),
        "_redis_delete": ("C", 1), "_redis_consume_verify": ("C", 3),
    },
    "services/activity_monitor.py": {
        "broadcast_sync": ("D", 1), "start_operation": ("D", 1), "complete_operation": ("D", 1),
        "is_cancelled": ("D", 1), "cancel_operation": ("D", 1),
    },
    "services/auth_service.py": {
        "denylist_token": ("E", 1), "is_session_denylisted": ("E", 1),
        "denylisted_tokens": ("E", 1),           # one MGET for the live sockets' check, off-loop, guarded
    },
    "services/security_monitor.py": {
        "_broadcast_alert": ("E", 1), "_windowed_count": ("E", 2),
        "_places_begun": ("D", 2), "_place_seen": ("D", 3),     # the guard, skipped while open: no number is told
    },
    "sftp/sftp_server.py": {
        "_sftp_key_clear": ("D", 1),
        "listen_for_terminations": ("E", 4),     # the termination listener's own client, off-loop thread
    },
    "core/tripwire_heartbeat.py": {              # the detection heartbeat: written on a thread of its own, skipped
        "beat": ("D", 1),                        # while the breaker is open; read off the loop, by /health on its
        "read": ("E", 1),                        # probe's short-timeout client only once the probe answered
    },
    "core/push_notices.py": {                    # notices on a device: the marks of a page in front of the
        "mark_here": ("D", 5), "forget_here": ("D", 1),  # person and the one-at-a-time keys, read and written off
        "someone_here": ("D", 1),                # the loop (sync routes, the push workers), each behind the
        "_first_in": ("D", 1), "_marked": ("D", 1),  # guard: skipped while open (the notice is sent, or the
        "_give_back": ("D", 1),                  # process's own memory holds a burst); a key given back after
        "_tell": ("D", 2), "_told": ("D", 1),    # nothing was sent, behind the guard too; and of what a device was
        "_untell": ("D", 1),                     # told, to close it once it is read (skipped while open: it stays)
        "_forget_marks": ("D", 1),               # and what is kept of a device that is gone (each key ends by itself)
    },
    "core/session_end.py": {                     # why an account's sessions ended, for the sign-in page: each behind
        "_write": ("D", 1), "_write_some": ("D", 1),  # the guard, skipped while open (the page says that it ended)
        "_marked": ("D", 2),                     # the mark of the one session, then the account's
    },
    "core/address_removal.py": {                 # a vault told to keep no addresses: the sweep of the counts kept
        "_cache": ("E", 6),                      # under one, by the pruner's own thread, never on the loop; one that
        "_under_way": ("E", 2),                  # fails is told and tried again by the next pass. And the server's own
        "_cache_copies": ("E", 4),               # copy on the disk and its list of slow commands, asked for from the
        "_slow_commands": ("E", 2),              # same thread
    },
    "core/internal_tls.py": {                    # the proof that the vault reaches the cache over TLS: a command
        "probe": ("E", 1),                       # of its own (python -m app.core.internal_tls probe), one ping
    },                                           # in that process, never on the server's loop
}


def _outer_defs(src):
    """(start, end, name) for every module-level function and class method -- the OUTERMOST defs; a
    site inside a nested closure maps to whichever of these contains it."""
    out = []
    for node in ast.parse(src).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.append((node.lineno, node.end_lineno, node.name))
        elif isinstance(node, ast.ClassDef):
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    out.append((child.lineno, child.end_lineno, child.name))
    return out


def _site_counts():
    counts = Counter()
    for path in sorted(APP.glob("**/*.py")):
        if path.name in _EXEMPT_FILES or "__pycache__" in path.parts:
            continue
        src = path.read_text(encoding="utf-8")
        defs = _outer_defs(src)
        rel = path.relative_to(APP).as_posix()
        for lineno, line in enumerate(src.split("\n"), 1):
            for m in _CALL.finditer(line):
                if m.group(1) in _NON_OPS:
                    continue
                func = next((n for s, e, n in defs if s <= lineno <= e), "<module>")
                counts[(rel, func)] += 1
    return counts


def test_every_redis_call_site_is_classified_with_the_expected_count():
    counts = _site_counts()
    problems = []
    for (rel, func), n in sorted(counts.items()):
        entry = _REGISTRY.get(rel, {}).get(func)
        if entry is None:
            problems.append(f"{rel}::{func} — {n} Redis site(s), UNCLASSIFIED (add it with a class A-E)")
        elif entry[1] != n:
            problems.append(f"{rel}::{func} — {n} Redis site(s), registry expects {entry[1]} "
                            f"(class {entry[0]}): a line was added/removed; re-check the guard and the count")
    assert not problems, "Redis call-site audit failed:\n  " + "\n  ".join(problems)


def test_the_registry_has_no_stale_entries():
    live = _site_counts()
    stale = [f"{rel}::{func}" for rel, funcs in _REGISTRY.items() for func in funcs
             if (rel, func) not in live]
    assert not stale, f"registry lists functions with no Redis site any more: {stale}"


# A script a test runs inside a container of the stack (python -c, docker exec) that makes its own Redis client:
# the cache serves TLS only, with a password, while INTERNAL_TLS is on (a new setup's default), so such a client
# must take the vault's options (app.core.database.cache_tls_args, after initialize_runtime) or it cannot connect.
TESTS = ROOT / "tests"
_MAKES_A_CLIENT = re.compile(r"\b(?:Strict)?Redis(?:\.from_url)?\(|\bredis\.(?:asyncio\.)?from_url\(")
# Literals that are not scripts: a needle searched for in app/ (test_infra_hardening.py), and lines of
# app/core/database.py its own scan is fed with (test_internal_tls_clients.py).
_NOT_SCRIPTS = {"test_infra_hardening.py", "test_internal_tls_clients.py", Path(__file__).name}


def _scripts_that_make_a_redis_client():
    found = []
    for path in sorted(TESTS.rglob("*.py")):
        if path.name in _NOT_SCRIPTS:
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and _MAKES_A_CLIENT.search(node.value):
                found.append((f"{path.relative_to(ROOT).as_posix()}:{node.lineno}", node.value))
    return found


def test_a_script_a_test_runs_in_the_stack_reaches_the_cache_the_vault_s_way():
    scripts = _scripts_that_make_a_redis_client()
    assert scripts, "no script in tests/ makes a Redis client: the scan would pass on nothing"
    wrong = [where for where, text in scripts
             if "cache_tls_args()" not in text or "initialize_runtime(" not in text]
    assert not wrong, ("scripts in tests/ make a Redis client without the vault's options; build it with "
                       "app.core.database.cache_tls_args() after initialize_runtime(): %s" % wrong)
