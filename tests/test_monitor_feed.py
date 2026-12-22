"""How many live sockets an account may hold, and how a socket joins the process's shared subscription, offline.

The /ws/monitor endpoint checks a socket's session once at its handshake, takes the socket's place (an account holds
at most SOCKETS_PER_ACCOUNT in a process: app/core/monitor_feed.py), and then joins the process's live sockets
(app/core/live_feed.py), which forward it its frames from one Redis subscription and check every socket's session
together every five seconds. The socket itself makes no Redis call and holds no subscription; it gives its place back
first whichever way it ends, then leaves. What the shared subscription and the check do is tested in
tests/test_live_feed.py; which sessions the check ends, in tests/test_live_session.py.
"""
import ast
import threading
import time
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]


def test_the_subscriptions_client_is_an_asyncio_client_with_a_pool_of_its_own():
    import redis.asyncio as redis_asyncio
    from app.core import database
    shared = database._require_redis_client()
    own = database.live_feed_redis()
    assert isinstance(own, redis_asyncio.Redis)
    assert own.connection_pool is not shared.connection_pool
    # A new client each time: the subscription closes its own when it ends, and a new one is made for the next.
    again = database.live_feed_redis()
    assert again is not own and again.connection_pool is not own.connection_pool
    # The same server, credentials and timeouts as the server's client.
    keys = ("host", "port", "db", "password", "decode_responses", "socket_connect_timeout", "socket_timeout",
            "socket_keepalive")
    mine, theirs = own.connection_pool.connection_kwargs, shared.connection_pool.connection_kwargs
    assert {k: mine.get(k) for k in keys} == {k: theirs.get(k) for k in keys}
    # One connection at most; no retry and no health check inside the client: the subscription does both itself.
    assert database.LIVE_FEED_MAX_CONNECTIONS == 1
    assert own.connection_pool.max_connections == 1
    assert mine.get("health_check_interval") == 0
    assert own.get_retry()._retries == 0


def test_the_subscriptions_pool_takes_its_size_from_the_constant(monkeypatch):
    from app.core import database
    monkeypatch.setattr(database, "LIVE_FEED_MAX_CONNECTIONS", 7)
    assert database.live_feed_redis().connection_pool.max_connections == 7


def _handler():
    tree = ast.parse((ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8"))
    return next(n for n in ast.walk(tree)
                if isinstance(n, ast.AsyncFunctionDef) and n.name == "websocket_monitor_endpoint")


def _function(name):
    tree = ast.parse((ROOT / "app" / "api" / "api_server.py").read_text(encoding="utf-8"))
    return next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)


def _try_with_finally(handler):
    return next(n for n in handler.body if isinstance(n, ast.Try) and n.finalbody)


def test_the_socket_makes_no_redis_call_and_holds_no_subscription_of_its_own():
    handler = _handler()
    src = ast.unparse(handler)
    assert "redis" not in src.lower() and "pubsub" not in src and "MonitorFeed" not in src
    # Off the event loop twice, both at the handshake (the session's checks, then the Activity right); nothing per
    # frame, nothing per tick.
    assert src.count("run_in_executor(") == 2
    assert "run_in_executor(None, _ws_handshake_check, session_token, is_temporary, user_id)" in src
    assert "run_in_executor(None, _ws_sees_activity, user_id, is_temporary, _refused_outside)" in src
    # It joins the process's live sockets with its own session, its viewer, its outside-the-rule mark and its
    # token's end ...
    assert ("member = live.join(websocket, viewer, session_token=session_token, user_id=str(user_id), "
            "is_temporary=bool(is_temporary), refused_outside=_refused_outside, ends_at=token_exp, "
            "line=auth_message.get('line'), place=place)") in src
    assert ("live = _live_feed.for_this_loop(sessions_ended=_ws_sessions_ended, sees_activity=_ws_sees_activity, "
            "judge_outside=_access.socket_refused)") in src
    # ... after its place is taken, and leaves in the finally, after the place is given back.
    assert src.index("slot_of = place") < src.index("live.join(")
    final = _try_with_finally(handler).finalbody
    assert "live.leave(member)" in ast.unparse(final[1:])
    assert "live.leave" not in ast.unparse(final[0])


def test_a_socket_that_receives_frames_opens_only_on_a_standing_subscription():
    # As when each socket subscribed for itself: a socket that cannot have its frames is refused (the handler's
    # "Internal error" and close); a temporary credential's socket receives none, so it does not wait for one.
    handler = _handler()
    body = _try_with_finally(handler).body
    waits = [n for n in body if isinstance(n, ast.If) and "live.subscribed()" in ast.unparse(n.test)]
    assert len(waits) == 1
    assert ast.unparse(waits[0].test) == "member.receives and (not await live.subscribed())"
    assert isinstance(waits[0].body[0], ast.Raise) and not waits[0].orelse
    joins = [k for k, n in enumerate(body) if "live.join(" in ast.unparse(n)]
    assert joins and joins[0] + 1 == body.index(waits[0])


def test_the_socket_sends_its_own_frames_and_is_stopped_when_it_is_ended():
    handler = _handler()
    send_events = next(n for n in ast.walk(handler) if isinstance(n, ast.AsyncFunctionDef) and n.name == "send_events")
    src = ast.unparse(send_events)
    assert "frame = await member.next_frame()" in src
    assert src.index("if frame is None:") < src.index("await websocket.send_json(frame)")
    body = ast.unparse(_try_with_finally(handler).body)
    assert body.index("send_task = asyncio.create_task(send_events())") < body.index("member.sender = send_task")
    # The close says why the socket ended (too far behind its frames, or any other end).
    assert "close_code = member.close_code" in ast.unparse(_try_with_finally(handler).finalbody)
    assert "await websocket.close(code=close_code)" in ast.unparse(_try_with_finally(handler).finalbody)


# --- How many live sockets an account may hold ---

def test_an_account_holds_at_most_its_number_of_sockets_and_each_ending_gives_one_back():
    from app.core.monitor_feed import SOCKETS_PER_ACCOUNT, SocketSlots
    assert SOCKETS_PER_ACCOUNT == 10
    slots = SocketSlots()
    assert all(slots.take("ana") for _ in range(SOCKETS_PER_ACCOUNT))
    assert slots.take("ana") is False, "one socket past the number was let in"
    # Another account is counted on its own.
    assert slots.take("quinn") is True
    slots.give_back("ana")
    assert slots.held("ana") == SOCKETS_PER_ACCOUNT - 1
    assert slots.take("ana") is True and slots.take("ana") is False
    for _ in range(SOCKETS_PER_ACCOUNT):
        slots.give_back("ana")
    assert slots.held("ana") == 0
    # Giving back more than was taken never goes below nothing, nor lets in more than the number.
    slots.give_back("ana")
    assert slots.held("ana") == 0
    assert all(slots.take("ana") for _ in range(SOCKETS_PER_ACCOUNT)) and slots.take("ana") is False


def test_sockets_taken_and_given_back_from_many_threads_keep_the_count():
    from app.core.monitor_feed import SocketSlots
    slots = SocketSlots(per_account=10)
    got = []

    def one():
        if slots.take("ana"):
            got.append(1)
            time.sleep(0.01)
            slots.give_back("ana")

    threads = [threading.Thread(target=one) for _ in range(200)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(5)
    assert slots.held("ana") == 0 and got


def test_the_socket_takes_a_slot_after_its_session_is_checked_and_always_gives_it_back():
    handler = _handler()
    src = ast.unparse(handler)
    # Nothing holds a slot before the socket's session is checked; the slot is taken before the socket joins the
    # process's live sockets, and a socket past the number is told why and closed.
    assert src.index("slot_of = None") < src.index("try:")
    take = src.index("if not _live_feed.take_over(auth_message.get('replaces'), place) "
                     "and (not SOCKET_SLOTS.take(place)):")
    assert src.index("place = slot_key(user_id, temporary_credential_id if is_temporary else None)") < take
    assert src.index("verify_access_token(token)") < take < src.index("live.join(")
    refusal = src[take:src.index("slot_of = place")]
    assert "'message': TOO_MANY_SOCKETS" in refusal and "return" in refusal
    # Closed with a code of its own, after the sentence, so the web app can tell it from any other close.
    assert refusal.index("'message': TOO_MANY_SOCKETS") < refusal.index("websocket.close(code=SOCKET_REFUSED_CLOSE)")
    assert refusal.count("websocket.close(") == 1
    from app.core.monitor_feed import SOCKET_REFUSED_CLOSE
    assert SOCKET_REFUSED_CLOSE == 4429
    # Every way out of the handler's try runs its finally, whose first statement gives the slot back, unless the socket
    # that replaced this one holds it (tests/test_live_feed.py counts them).
    first = ast.unparse(_try_with_finally(handler).finalbody[0])
    assert first == ("if slot_of is not None and (member is None or member.place is not None):\n"
                     "    SOCKET_SLOTS.give_back(slot_of)"), first
    from app.core.monitor_feed import TOO_MANY_SOCKETS
    assert TOO_MANY_SOCKETS == "Too many live connections for this account; close another tab."


def test_the_socket_takes_its_slot_once_and_gives_it_back_once():
    src = ast.unparse(_handler())
    assert src.count("SOCKET_SLOTS.take(") == 1
    assert src.count("SOCKET_SLOTS.give_back(") == 1


def test_the_slot_is_taken_after_every_session_check_and_recorded_at_once():
    handler = _handler()
    body = _try_with_finally(handler).body
    takes = [k for k, n in enumerate(body) if isinstance(n, ast.If) and "SOCKET_SLOTS.take(" in ast.unparse(n.test)]
    assert len(takes) == 1, "the take is not a statement of the handler's own try"
    i = takes[0]
    checks = [n for n in body[:i] if isinstance(n, ast.Try)
              and any(h.type is not None and ast.unparse(h.type) == "ValueError" for h in n.handlers)]
    assert checks and ("temporary_credential_id = await asyncio.get_running_loop().run_in_executor(None, "
                       "_ws_handshake_check, session_token, is_temporary, user_id)") in ast.unparse(checks[-1])
    # The session's checks (in a thread) end with the account's own: active and not locked.
    check = ast.unparse(_function("_ws_handshake_check"))
    assert check.index("raise ValueError('Account inactive or locked')") > check.index("is_token_denylisted(")
    assert ast.unparse(body[i + 1]) == "slot_of = place"


# --- A temporary credential's sockets: counted on their own, and given nothing to forward ---

def test_a_temporary_credentials_sockets_are_counted_apart_from_the_account_it_belongs_to():
    from app.core.monitor_feed import SOCKETS_PER_ACCOUNT, SocketSlots, slot_key
    assert slot_key("u1") == "account:u1"
    assert slot_key("u1", "c1")[0] == "temporary-credential:c1"
    assert slot_key("u1", "c1") != slot_key("u1") and slot_key("u1", "c1") != slot_key("u1", "c2")
    slots = SocketSlots()
    assert all(slots.take(slot_key("u1")) for _ in range(SOCKETS_PER_ACCOUNT))
    # The account's places are full; its temporary credential still has its own, and they run out on their own.
    assert all(slots.take(slot_key("u1", "c1")) for _ in range(SOCKETS_PER_ACCOUNT))
    assert slots.take(slot_key("u1", "c1")) is False and slots.take(slot_key("u1")) is False
    assert slots.take(slot_key("u1", "c2")) is True


def test_an_accounts_temporary_credentials_hold_at_most_their_total_together():
    # Each temporary credential has ten places of its own, and all of one account's credentials share a total, so
    # an account with many credentials cannot hold sockets without bound. The account's own places are apart.
    from app.core.monitor_feed import SOCKETS_PER_ACCOUNT, TEMPORARY_SOCKETS_PER_ACCOUNT, SocketSlots, slot_key
    assert TEMPORARY_SOCKETS_PER_ACCOUNT == 2 * SOCKETS_PER_ACCOUNT == 20
    assert slot_key("u1", "c1")[1] == slot_key("u1", "c2")[1] == "temporary-credentials-of:u1"
    slots = SocketSlots()
    for credential in ("c1", "c2"):
        assert all(slots.take(slot_key("u1", credential)) for _ in range(SOCKETS_PER_ACCOUNT))
    assert slots.held("temporary-credentials-of:u1") == TEMPORARY_SOCKETS_PER_ACCOUNT
    assert slots.take(slot_key("u1", "c3")) is False, "a third credential's first socket is past the total"
    # A refused socket holds nothing, not even its credential's own place.
    assert slots.held("temporary-credential:c3") == 0
    # The account's own ten are untouched, and another account's credentials have their own total.
    assert all(slots.take(slot_key("u1")) for _ in range(SOCKETS_PER_ACCOUNT))
    assert slots.take(slot_key("u2", "c9")) is True
    # A credential's socket that ends frees a place in the total too.
    slots.give_back(slot_key("u1", "c1"))
    assert slots.held("temporary-credential:c1") == SOCKETS_PER_ACCOUNT - 1
    assert slots.take(slot_key("u1", "c3")) is True
    assert slots.take(slot_key("u1", "c3")) is False and slots.take(slot_key("u1", "c1")) is False


def test_the_handler_counts_a_temporary_session_by_its_credential():
    # Read from the session row the handshake has just checked (in a thread), before the slot is taken.
    check = ast.unparse(_function("_ws_handshake_check"))
    assert "temporary_credential_id = _sess[1]" in check and check.rstrip().endswith("return temporary_credential_id")
    src = ast.unparse(_handler())
    taken = "temporary_credential_id = await asyncio.get_running_loop().run_in_executor(None, _ws_handshake_check"
    assert src.index(taken) < src.index("SOCKET_SLOTS.take(")


def test_a_refused_socket_is_logged_without_naming_its_session():
    # The refusal's log line is one plain sentence: no account, credential or other value formatted into it.
    handler = _handler()
    take = next(n for n in ast.walk(handler) if isinstance(n, ast.If) and "SOCKET_SLOTS.take(" in ast.unparse(n.test))
    prints = [n for n in ast.walk(take) if isinstance(n, ast.Call) and getattr(n.func, "id", None) == "print"]
    assert len(prints) == 1 and not prints[0].keywords and len(prints[0].args) == 1
    arg = prints[0].args[0]
    assert isinstance(arg, ast.Constant) and isinstance(arg.value, str), ast.unparse(arg)


# --- The session's end ---

def test_the_socket_is_given_its_tokens_end():
    src = ast.unparse(_handler())
    assert "token_exp = payload.get('exp')" in src
    assert "ends_at=token_exp, " in src


def test_the_check_asks_every_five_seconds():
    from app.core import live_feed
    assert live_feed.CHECK_SECONDS == 5.0


@pytest.mark.parametrize("temporary", [False, True])
def test_the_re_check_keeps_the_socket_when_the_database_cannot_be_asked(monkeypatch, temporary):
    # Which sessions the re-check ends is held to get_current_user's refusals, case by case, on real tables, in
    # tests/test_live_session.py. A database it cannot ask keeps every socket open, so a blip does not drop every
    # live socket at once; the next check asks again.
    import uuid
    from app.api import api_server
    from app.core import database

    def _cannot_ask():
        raise RuntimeError("the database cannot be reached")

    monkeypatch.setattr(database, "SessionLocal", _cannot_ask)
    claims = [{"sub": str(uuid.uuid4()), "session_token": f"tok{i}", "is_temporary": temporary} for i in range(3)]
    assert api_server._ws_sessions_ended(claims) == [False, False, False]
