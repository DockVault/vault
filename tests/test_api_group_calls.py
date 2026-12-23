"""Group calls on the running app (app/api/chat_router.py, app/core/group_calls.py).

  * three people in a group: one starts a call (with the relay's servers in the answer), the others see it and join,
    setup messages pass from one tab to another's (a single message and a batch of network candidates), a stale
    target is refused, the alive answer lists who is in, and the call ends when the last one leaves;
  * refusals: group calls off (the setting), a direct conversation, someone not in the conversation (answered as if
    the call did not exist), a call joined from a second tab moves the place there.
  * showing a screen: one person at a time (the next is told who), the alive answer says who and whether showing a
    screen is still on, a stop frees it for the next, and it is refused while turned off. Share and Stop ride in the
    tab's word that it is there: a begin, a begin refused and a stop leave the same lines as any such word in the
    server's output and its log-access copy, and no audit row.
"""
import os
import re
import subprocess
import time
import uuid

import pytest

from _account_change_helpers import psql
from _chat_settings_live import REDIS, forget_step_ups, put_chat_setting
from conftest import personal, skip_unless_the_stack_under_test
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_chat import _ok, _start, people  # noqa: F401

pytestmark = pytest.mark.integration

TAB_A = "groupTabAAAAAAAA"
# Who shows a screen, when nobody does: the nil id, as long as a person's (app/core/group_calls.py NOBODY).
NOBODY = "00000000-0000-0000-0000-000000000000"
TAB_B = "groupTabBBBBBBBB"
TAB_C = "groupTabCCCCCCCC"
TAB_B2 = "groupTabB2B2B2B2"
SDP = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
CAND = {"candidate": "candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host", "sdpMid": "0", "sdpMLineIndex": 0}
KEY = "chat_group_calls_enabled"


def _set_group_calls(admin, value):
    r = put_chat_setting(admin, KEY, value)
    assert r.status_code == 200, r.text
    end = time.monotonic() + 30
    while sum(bool((admin.get("/chat/config").json().get("settings") or {}).get("group_calls")) is value
              for _ in range(4)) < 4:
        assert time.monotonic() < end, f"group calls were not turned {'on' if value else 'off'}"
        time.sleep(0.5)


@pytest.fixture(scope="module", autouse=True)
def group_calls_on(admin, calls_on):  # noqa: F811
    if personal():                                  # pinned off there, as calls are
        yield
        return
    body = admin.get("/settings/managed").json()
    rows = body if isinstance(body, list) else body.get("settings", [])
    before = next(row.get("stored") for row in rows if row.get("key") == KEY)
    _set_group_calls(admin, True)
    yield
    put_chat_setting(admin, KEY, before)


def _start_call(c, cid, kind="audio", device=TAB_A):
    return c.post(f"/chat/conversations/{cid}/group-call", json={"kind": kind, "device": device})


def _signal(c, call_id, to_user, to_device, data, device):
    return c.post(f"/chat/group-calls/{call_id}/signal",
                  json={"device": device, "to_user": str(to_user), "to_device": to_device, "data": data})


def test_three_people_start_join_signal_and_the_last_to_leave_ends_it(people):
    ca, ada = people("Ada")
    cb, bob = people("Bob")
    cc, cyd = people("Cyd")
    cid = _start(ca, bob["id"], cyd["id"], title="Group call")["id"]

    out = _ok(_start_call(ca, cid))
    call = out["call"]
    assert call["state"] == "active" and call["you_in"] is True and call["max_people"] == 6
    assert isinstance(out["ice_servers"], list) and isinstance(out["ice_seconds"], int)
    assert set(_ok(ca.get(f"/chat/group-calls/{call['id']}/ice"))) == {"ice_servers", "ice_seconds"}

    seen = _ok(cb.get(f"/chat/conversations/{cid}/group-call"))
    assert seen["call"]["id"] == call["id"] and seen["call"]["you_in"] is False
    assert all("device" not in p or p["device"] is None for p in seen["call"]["people"])   # tabs only for insiders

    joined = _ok(cb.post(f"/chat/group-calls/{call['id']}/join", json={"device": TAB_B}))["call"]
    assert {p["user_id"] for p in joined["people"]} == {str(ada["id"]), str(bob["id"])}
    _ok(cc.post(f"/chat/group-calls/{call['id']}/join", json={"device": TAB_C}))

    # Setup messages go from one tab to the other's: one at a time, or candidates together.
    _ok(_signal(cc, call["id"], ada["id"], TAB_A, {"type": "offer", "sdp": SDP}, TAB_C))
    _ok(_signal(ca, call["id"], cyd["id"], TAB_C, {"type": "candidates", "candidates": [CAND, CAND]}, TAB_A))
    assert _signal(ca, call["id"], cyd["id"], TAB_B, {"type": "candidate", "candidate": CAND}, TAB_A).status_code == 409
    assert _signal(ca, call["id"], ada["id"], TAB_A, {"type": "candidate", "candidate": CAND}, TAB_A).status_code == 400

    alive = _ok(cb.post(f"/chat/group-calls/{call['id']}/alive", json={"device": TAB_B}))["call"]
    assert len(alive["people"]) == 3

    for c, tab in ((ca, TAB_A), (cb, TAB_B)):
        _ok(c.post(f"/chat/group-calls/{call['id']}/leave", json={"device": tab}))
    assert _ok(cc.get(f"/chat/conversations/{cid}/group-call"))["call"]["state"] == "active"
    _ok(cc.post(f"/chat/group-calls/{call['id']}/leave", json={"device": TAB_C}))
    assert _ok(ca.get(f"/chat/conversations/{cid}/group-call"))["call"] is None


def test_a_second_tab_takes_the_place_and_outsiders_see_no_call(people):
    ca, ada = people("Ada")
    cb, bob = people("Bob")
    co, out = people("Oda")
    cid = _start(ca, bob["id"], title="Two of us")["id"]
    call = _ok(_start_call(ca, cid))["call"]
    _ok(cb.post(f"/chat/group-calls/{call['id']}/join", json={"device": TAB_B}))
    moved = _ok(cb.post(f"/chat/group-calls/{call['id']}/join", json={"device": TAB_B2}))["call"]
    mine = [p for p in moved["people"] if p["user_id"] == str(bob["id"])]
    assert len(mine) == 1 and mine[0]["device"] == TAB_B2
    # The old tab is out: its setup messages are refused.
    assert _signal(cb, call["id"], ada["id"], TAB_A, {"type": "offer", "sdp": SDP}, TAB_B).status_code == 409

    # Someone not in the conversation: as if there were no such call.
    assert co.post(f"/chat/group-calls/{call['id']}/join", json={"device": TAB_C}).status_code == 404
    assert co.get(f"/chat/conversations/{cid}/group-call").status_code == 404
    assert co.post(f"/chat/group-calls/{call['id']}/alive", json={"device": TAB_C}).status_code == 404
    assert co.get(f"/chat/group-calls/{call['id']}/ice").status_code == 404
    for c, tab in ((ca, TAB_A), (cb, TAB_B2)):
        _ok(c.post(f"/chat/group-calls/{call['id']}/leave", json={"device": tab}))


def test_a_direct_conversation_has_no_group_call(people):
    ca, ada = people("Ada")
    cb, bob = people("Bob")
    cid = _start(ca, bob["id"])["id"]
    assert _start_call(ca, cid).status_code == 400


def test_off_by_the_setting(admin, people):
    ca, ada = people("Ada")
    cb, bob = people("Bob")
    cid = _start(ca, bob["id"], title="Off")["id"]
    _set_group_calls(admin, False)
    try:
        r = _start_call(ca, cid)
        assert r.status_code == 403, r.text
        assert _ok(ca.get(f"/chat/conversations/{cid}/group-call")) == {"call": None, "available": False}
    finally:
        _set_group_calls(admin, True)


def test_forgetting_the_step_ups_forgets_only_the_test_administrators(admin):
    """A test that forgets its administrator's password confirmations leaves every other account's alone: a run
    shared with other tests, or another suite on the same stack, keeps the limit it has reached."""
    from conftest import step_up_entries
    other = str(uuid.uuid4())
    key = f"sf_step_up:198.51.100.7:{other}"
    skip_unless_the_stack_under_test(REDIS)
    r = subprocess.run(["docker", "exec", REDIS, "redis-cli", "zadd", key, str(int(time.time())), "kept"],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr[:300]
    try:
        r = put_chat_setting(admin, KEY, True)
        assert r.status_code == 200, r.text
        assert step_up_entries(admin.user["id"]), "the administrator's own step-up was not counted"
        assert forget_step_ups(admin) is True
        assert step_up_entries(admin.user["id"]) == set()
        assert step_up_entries(other) == {f"{key} kept"}, "another account's step-up was forgotten too"
    finally:
        subprocess.run(["docker", "exec", REDIS, "redis-cli", "del", key], capture_output=True, text=True,
                       timeout=30)


SCREEN_KEY = "chat_call_screen_share"


def _wait_call_setting(admin, key, value, what):
    """Wait until the vault answers with ``value`` for ``key`` four times in a row (each worker of the vault reads
    settings on its own: a page loaded before every one has it may read the old one). The settings are read at most
    30 times a minute per person, refused reads counted too: one read at a time, and a refused one waits as told."""
    end = time.monotonic() + 90
    seen = 0
    while seen < 4:
        assert time.monotonic() < end, f"{what} was not turned {'on' if value else 'off'}"
        r = admin.get("/chat/calls/config")
        if r.status_code == 429:
            time.sleep(int(r.headers.get("Retry-After") or 5) + 1)
            continue
        assert r.status_code == 200, r.text
        seen = seen + 1 if r.json().get(key) is value else 0
        if not seen:
            time.sleep(0.5)


def _set_screen(admin, value):
    r = put_chat_setting(admin, SCREEN_KEY, value)
    assert r.status_code == 200, r.text
    _wait_call_setting(admin, "screen_share", value, "showing a screen")


def test_one_person_at_a_time_shows_a_screen(admin, people):
    ca, ada = people("Ada")
    cb, bob = people("Bob")
    cid = _start(ca, bob["id"], title="Screens")["id"]
    call = _ok(_start_call(ca, cid))["call"]
    _ok(cb.post(f"/chat/group-calls/{call['id']}/join", json={"device": TAB_B}))
    alive = f"/chat/group-calls/{call['id']}/alive"
    try:
        out = _ok(ca.post(alive, json={"device": TAB_A, "screen": "begin"}))
        assert out["call"]["sharing"] == str(ada["id"]) and out["screen_refused"] is None
        said = cb.post(alive, json={"device": TAB_B, "screen": "begin"})
        refused = _ok(said)["screen_refused"]
        assert refused["why"] == "taken"
        assert refused["detail"].startswith(ada["_username"] + " is showing their screen")
        plain = cb.post(alive, json={"device": TAB_B})
        seen = _ok(plain)
        assert seen["call"]["sharing"] == str(ada["id"]) and seen["screen_share"] is True
        # The answer that refuses the begin, naming ada, is as long as the plain word's: no size tells it.
        assert seen["screen_refused"] is None and len(said.content) == len(plain.content), (said.text, plain.text)
        # She stops: her tab's next word says it shows none.
        _ok(ca.post(alive, json={"device": TAB_A, "sharing": False}))
        assert _ok(cb.post(alive, json={"device": TAB_B, "screen": "begin"}))["call"]["sharing"] == str(bob["id"])
        assert _ok(cb.post(alive, json={"device": TAB_B, "screen": "stop"}))["call"]["sharing"] == NOBODY
        assert cb.post(f"/chat/group-calls/{call['id']}/screen", json={"device": TAB_B, "on": True}).status_code \
            in (404, 405)                                       # no request of its own any more
        _set_screen(admin, False)
        said = ca.post(alive, json={"device": TAB_A, "screen": "begin"})
        out = _ok(said)
        assert out["screen_refused"]["why"] == "off" and out["call"]["sharing"] == NOBODY
        assert out["screen_share"] is False
        plain = ca.post(alive, json={"device": TAB_A})
        assert _ok(plain)["screen_refused"] is None and len(said.content) == len(plain.content), (said.text, plain.text)
    finally:
        _set_screen(admin, True)
        for c, tab in ((ca, TAB_A), (cb, TAB_B)):
            c.post(f"/chat/group-calls/{call['id']}/leave", json={"device": tab})


def _api_container():
    return os.environ.get("VAULT_API_CONTAINER", "vault-api")


def _output_since(since):
    r = subprocess.run(["docker", "logs", "--since", since, _api_container()], capture_output=True, text=True,
                       timeout=60, encoding="utf-8", errors="replace")
    if "No such container" in (r.stderr or ""):
        pytest.skip("no web container on this host to read the output of")
    return r.stdout + r.stderr


def _copy():
    r = subprocess.run(["docker", "exec", _api_container(), "sh", "-c", "cat /app/logs/*.log* 2>/dev/null"],
                       capture_output=True, text=True, timeout=60, encoding="utf-8", errors="replace")
    return r.stdout


def _alive_lines(text, call_id):
    """The lines of ``text`` for a word that a tab is in the call ``call_id``."""
    return [line for line in text.splitlines() if call_id in line and "/alive" in line]


def _status(line):
    """The status of a request line, as the web access log or the log-access copy writes it."""
    m = re.search(r'/alive(?:\?\S*)?(?: HTTP/[\d.]+"| ->) (\d{3})\b', line)
    return m.group(1) if m else None


def test_a_screen_begun_refused_or_stopped_leaves_no_line_in_the_vaults_logs(people):
    """Nothing records a screen shown. ada's tab says it is there, begins showing her screen; bob's begin is refused
    while hers is shown; she stops (her next word says she shows none, and an older page's Stop); bob's tab says it is
    there. Each is answered 200, as any such word, and none leaves a line in the vault's output (the web access log,
    docker logs) or in its log-access copy, whose times would tell a press from the words around it; the audit log
    gains no row for either. A word refused (cy's, from outside the conversation: 404) is written in both, as any
    refused request: so each log is read for this call's lines, and would show one. Each answer carries the rate
    limiter's count: the words are counted as before."""
    skip_unless_the_stack_under_test(_api_container())
    ca, ada = people("Ada")
    cb, bob = people("Bob")
    cc, _cy = people("Cy")
    cid = _start(ca, bob["id"], title="Unrecorded")["id"]
    call = _ok(_start_call(ca, cid))["call"]
    _ok(cb.post(f"/chat/group-calls/{call['id']}/join", json={"device": TAB_B}))
    alive = f"/chat/group-calls/{call['id']}/alive"
    time.sleep(1.1)                                    # docker logs --since counts whole seconds
    since = psql("SELECT to_char(now() AT TIME ZONE 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')")
    stamp = psql("SELECT to_char(now() AT TIME ZONE 'utc', 'YYYY-MM-DD HH24:MI:SS.US')")
    words = [(ca, {"device": TAB_A}), (ca, {"device": TAB_A, "screen": "begin"}),
             (cb, {"device": TAB_B, "screen": "begin"}), (ca, {"device": TAB_A, "sharing": False}),
             (ca, {"device": TAB_A, "screen": "stop"}), (cb, {"device": TAB_B})]
    try:
        answers = []
        for c, body in words:
            r = c.post(alive, json=body)
            assert r.status_code == 200, r.text
            answers.append(r.json())
            assert int(r.headers["X-RateLimit-Remaining"]) < int(r.headers["X-RateLimit-Limit"]), r.headers
        assert answers[1]["call"]["sharing"] == str(ada["id"]) and answers[1]["screen_refused"] is None
        assert answers[2]["screen_refused"]["why"] == "taken"
        assert answers[3]["call"]["sharing"] == answers[5]["call"]["sharing"] == NOBODY
        assert cc.post(alive, json={"device": TAB_B}).status_code == 404       # refused: written
        for _ in range(40):                                # the line is written as the answer goes out
            raw = _output_since(since)
            output = _alive_lines(raw, call["id"])
            if output:
                break
            time.sleep(0.5)
        assert [_status(line) for line in output] == ["404"], output
        for _ in range(40):                                # the copy is written by a thread of its own, a moment later
            copy = _alive_lines(_copy(), call["id"])
            if copy:
                break
            time.sleep(0.5)
        assert copy, "the log-access copy holds no line of this call: it is not kept, or not read"
        assert [_status(line) for line in copy] == ["404"], copy
        assert not [line for line in raw.splitlines() + _copy().splitlines() if "screen" in line.lower()
                    and call["id"] in line]
        rows = psql("SELECT action FROM audit_logs WHERE timestamp >= '" + stamp + "' AND user_id IN ('"
                    + ada["id"] + "', '" + bob["id"] + "')")
        assert rows == "", rows
    finally:
        for c, tab in ((ca, TAB_A), (cb, TAB_B)):
            c.post(f"/chat/group-calls/{call['id']}/leave", json={"device": tab})
