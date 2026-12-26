"""Calls on the running app (app/api/chat_router.py, app/core/calls.py).

  * two people: a call rung, answered in one tab, setup messages passed between the two tabs, hung up, and the line
    in the conversation and the audit row it leaves;
  * a call nobody answered, found over by a page that asks, ended, written and audited once;
  * refusals: a third person (answered as if the call did not exist), a second call in the conversation, a setup
    message from another tab or before the answer, a setup message of the wrong shape, a group, a temporary
    credential, and no session at all;
  * the page's configuration is never cached, and the page may use the microphone, the camera and the screen, for
    itself only.
"""
import time
import uuid

import pytest

from _call_keyed import V1, key_of, keyed
from _chat_settings_live import put_chat_setting
from conftest import ApiClient, BASE_URL, personal
from test_api_chat import _ok, _start, people  # noqa: F401

pytestmark = pytest.mark.integration

TAB_A = "liveTabAAAAAAAAA"
TAB_B = "liveTabBBBBBBBBB"
SDP = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"


@pytest.fixture(scope="module", autouse=True)
def calls_on(admin):
    """Calls are experimental, off until an administrator turns them on: on for these tests, then put back as they
    were. Each web process reads a changed setting within its refresh interval, so wait until the answers say so.
    Pinned off under the personal profile: left so (a test of another file that needs a call is skipped there)."""
    if personal():
        yield
        return
    key = "chat_calls_enabled"
    body = admin.get("/settings/managed").json()
    rows = body if isinstance(body, list) else body.get("settings", [])
    before = next(row.get("stored") for row in rows if row.get("key") == key)
    r = put_chat_setting(admin, key, True)
    assert r.status_code == 200, r.text
    end = time.monotonic() + 30
    while sum(admin.get("/chat/calls/config").json().get("available") is True for _ in range(4)) < 4:
        assert time.monotonic() < end, "calls were not turned on"
        time.sleep(0.5)
    yield
    put_chat_setting(admin, key, before)


def _call(c, cid, kind="audio", device=TAB_A):
    return c.post(f"/chat/conversations/{cid}/calls", json={"kind": kind, "device": device, "media": V1})


def _calls_of(c, cid):
    return [m["system"]["call"] for m in _ok(c.get(f"/chat/conversations/{cid}/messages"))["messages"]
            if m["kind"] == "system" and (m.get("system") or {}).get("event") == "call"]


def test_a_call_rung_answered_set_up_and_hung_up(admin, people):
    ada, ada_u = people("Ada")
    bob, bob_u = people("Bob")
    cy, _ = people("Cy")
    cid = _start(ada, bob_u["id"])["id"]
    cfg = ada.get("/chat/calls/config")
    assert cfg.status_code == 200 and cfg.json()["available"] is True
    assert "no-store" in cfg.headers.get("Cache-Control", "")
    begun = _ok(_call(ada, cid, "video"))
    call = begun["call"]
    assert (call["state"], call["kind"], call["you"]) == ("ringing", "video", "caller")
    cid_call = call["id"]
    # With the servers comes how long the relay's credential lasts (0 on a vault without a relay).
    assert isinstance(begun["ice_seconds"], int) and begun["ice_seconds"] >= 0
    later = _ok(ada.get(f"/chat/calls/{cid_call}/ice"))
    assert set(later) == {"ice_servers", "ice_seconds"} and later["ice_servers"] == begun["ice_servers"]
    # bob's page, opened now, shows it ringing; cy sees nothing and cannot touch it.
    live = _ok(bob.get("/chat/calls/live"))["calls"]
    assert [(c["id"], c["you"]) for c in live] == [(cid_call, "callee")]
    assert _ok(cy.get("/chat/calls/live"))["calls"] == []
    for verb, body in (("answer", {"device": TAB_B}), ("decline", None), ("end", {"device": TAB_B}),
                       ("alive", {"device": TAB_B}), ("signal", {"device": TAB_B, "data": {"type": "offer", "sdp": SDP}})):
        r = cy.post(f"/chat/calls/{cid_call}/{verb}", json=body or {})
        assert r.status_code == 404, (verb, r.status_code, r.text)
    assert cy.post(f"/chat/calls/{uuid.uuid4()}/answer", json={"device": TAB_B}).status_code == 404
    # A setup message before the answer, and a second call in the conversation, are refused.
    assert ada.post(f"/chat/calls/{cid_call}/signal",
                    json={"device": TAB_A, "data": {"type": "offer", "sdp": SDP}}).status_code == 409
    assert _call(bob, cid, device=TAB_B).status_code == 409
    # bob answers in one tab; a second tab of his cannot.
    answered = _ok(bob.post(f"/chat/calls/{cid_call}/answer",
                            json={"device": TAB_B, "media": V1, "key": key_of(TAB_B)}))["call"]
    assert answered["state"] == "active"
    assert bob.post(f"/chat/calls/{cid_call}/answer", json={"device": "liveTabB2BBBBBBB"}).status_code == 409
    # Setup messages: from the tabs in the call, of the shapes WebRTC writes.
    assert _ok(ada.post(f"/chat/calls/{cid_call}/signal",
                        json={"device": TAB_A, "data": keyed({"type": "offer", "sdp": SDP}, TAB_A)}))["status"] == "sent"
    assert _ok(bob.post(f"/chat/calls/{cid_call}/signal", json={"device": TAB_B, "data": {
        "type": "candidate", "candidate": {"candidate": "candidate:1 1 udp 1 192.0.2.1 9 typ host",
                                           "sdpMid": "0", "sdpMLineIndex": 0}}}))["status"] == "sent"
    assert ada.post(f"/chat/calls/{cid_call}/signal",
                    json={"device": "liveTabA2AAAAAAA", "data": {"type": "offer", "sdp": SDP}}).status_code == 409
    assert ada.post(f"/chat/calls/{cid_call}/signal",
                    json={"device": TAB_A, "data": {"type": "offer", "sdp": "<script>"}}).status_code == 400
    assert ada.post(f"/chat/calls/{cid_call}/signal",
                    json={"device": TAB_A, "data": {"type": "bye"}}).status_code == 400
    assert _ok(ada.post(f"/chat/calls/{cid_call}/alive", json={"device": TAB_A}))["call"]["state"] == "active"
    time.sleep(1.2)
    ended = _ok(ada.post(f"/chat/calls/{cid_call}/end", json={"device": TAB_A}))["call"]
    assert (ended["state"], ended["outcome"]) == ("ended", "answered")
    assert _ok(bob.post(f"/chat/calls/{cid_call}/end", json={"device": TAB_B}))["call"]["state"] == "ended"
    lines = _calls_of(bob, cid)
    assert len(lines) == 1 and lines[0]["id"] == cid_call and lines[0]["outcome"] == "answered"
    assert lines[0]["kind"] == "video" and lines[0]["seconds"] >= 1
    assert _calls_of(ada, cid) == lines
    # The audit log records the call's end once: who, the conversation, how it ended, never anything said.
    time.sleep(0.5)
    rows = _ok(admin.get("/activity/events", params={"action": "chat_call", "user": ada_u["_username"],
                                                     "user_match": "exact"}))["events"]
    assert len(rows) == 1, rows


def test_a_cancelled_call_and_a_declined_one_are_lines_both_read(people):
    ada, _ = people("Ada")
    bob, bob_u = people("Bob")
    cid = _start(ada, bob_u["id"])["id"]
    first = _ok(_call(ada, cid))["call"]["id"]
    assert _ok(ada.post(f"/chat/calls/{first}/end", json={"device": TAB_A}))["call"]["outcome"] == "cancelled"
    second = _ok(_call(ada, cid))["call"]["id"]                                  # cancelling holds nothing
    assert ada.post(f"/chat/calls/{second}/decline").status_code == 403           # only the person rung
    assert _ok(bob.post(f"/chat/calls/{second}/decline"))["call"]["outcome"] == "declined"
    again = _call(ada, cid)
    assert again.status_code == 429 and "declined" in again.json()["detail"]     # a moment before ringing again
    assert [x["outcome"] for x in _calls_of(bob, cid)] == ["cancelled", "declined"]
    # The list's preview of the conversation is the last call.
    conv = [c for c in _ok(bob.get("/chat/conversations"))["conversations"] if c["id"] == cid][0]
    assert conv["last_message"]["system"]["event"] == "call"


def test_calls_are_refused_in_a_group_to_a_temporary_credential_and_without_a_session(admin, people):
    ada, _ = people("Ada")
    _, bob_u = people("Bob")
    _, cy_u = people("Cy")
    group = _start(ada, bob_u["id"], cy_u["id"], title="team")["id"]
    assert _call(ada, group).status_code == 400
    assert _call(ada, group, device="bad tab").status_code in (400, 422)
    body = admin.post("/auth/temp-credentials", json={
        "validity_minutes": 30,
        "scope": {"v": 1, "pages": ["vaults"], "caps": [], "vault_caps_default": [], "temp": {}},
        "vault_access_mode": "all", "selected_vaults": []}).json()
    temp = ApiClient(BASE_URL)
    temp.login(body["temp_username"], body["credential"])
    cfg = temp.get("/chat/calls/config")
    assert cfg.status_code in (200, 403)
    if cfg.status_code == 200:
        assert cfg.json()["available"] is False and cfg.json()["ice_servers"] == []
    assert _call(temp, group).status_code == 403
    anon = ApiClient(BASE_URL)
    assert anon.get("/chat/calls/config").status_code == 401
    assert anon.post(f"/chat/calls/{uuid.uuid4()}/end", json={}).status_code == 401


def test_the_page_may_use_the_microphone_camera_and_screen_for_itself_only(people):
    ada, _ = people("Ada")
    policy = ada.get("/chat/calls/config").headers.get("Permissions-Policy", "")
    assert "microphone=(self)" in policy and "camera=(self)" in policy and "display-capture=(self)" in policy
    assert "geolocation=()" in policy


def test_a_call_nobody_answered_is_ended_missed_by_the_server_told_and_audited_once(admin, people):
    """No page looks at the call again: once its ring's time is up the server ends it missed by itself, writes its line
    and one audit row (the server's own: no person acted then), and the pages' looks afterwards end nothing more."""
    ada, ada_u = people("Ada")
    bob, bob_u = people("Bob")
    cid = _start(ada, bob_u["id"])["id"]
    call_id = _ok(_call(ada, cid))["call"]["id"]
    assert [c["id"] for c in _ok(bob.get("/chat/calls/live"))["calls"]] == [call_id]
    # app/core/calls.py RING_SECONDS, and app/api/chat_router.py's look a moment after it, with time to spare.
    time.sleep(45 + 2 + 4)

    def audited(user):
        return _ok(admin.get("/activity/events", params={"action": "chat_call", "user": user["_username"],
                                                         "user_match": "exact"}))["events"]

    def closed():
        events = _ok(admin.get("/activity/events", params={"action": "chat_call_closed"}))["events"]
        return [e for e in events if (e.get("details") or {}).get("call_id") == call_id]
    assert len(closed()) == 1                                                 # ended before anyone looked
    assert audited(ada_u) == [] and audited(bob_u) == []
    assert _ok(bob.get("/chat/calls/live"))["calls"] == []
    assert _ok(ada.get("/chat/calls/live"))["calls"] == []
    assert [(x["id"], x["outcome"]) for x in _calls_of(bob, cid)] == [(call_id, "missed")]
    time.sleep(0.5)
    assert len(closed()) == 1 and audited(ada_u) == [] and audited(bob_u) == []
