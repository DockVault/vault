"""The keys of encrypted calls on the running app (app/core/call_keys.py, call_list.py; the pages do not use them yet).

  * a group call: the answer to a join has the numbered list with everyone's key; each change reaches the live socket of
    everyone in the call once and in order, and nobody else's; an offer of full length arrives with its key and half; a
    page without keys is told to reload; a check has one number for all, and one begun after it is over there the next;
    a leave is a change;
  * a call between two: the answer brings the caller the other's key, the word that a browser cannot take the call
    arrives while it rings, and the steps of the check pass from tab to tab;
  * nothing of the keys is left in the database after either.
"""
import base64
import hashlib
import json
import os
import time

import pytest

from _account_change_helpers import psql
from conftest import personal
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_chat import _ok, _start, people  # noqa: F401
from test_api_group_calls import group_calls_on  # noqa: F401 -- and group calls

websocket = pytest.importorskip("websocket")  # websocket-client

pytestmark = [pytest.mark.integration, pytest.mark.websocket]

V1 = {"v": 1}
SDP = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n"
LONG_SDP = SDP + "a=x:" + "y" * (32 * 1024 - len(SDP) - 6) + "\r\n"


def _long(size):
    return base64.b64encode(os.urandom(size)).decode()


def _short(size):
    return base64.urlsafe_b64encode(os.urandom(size)).decode().rstrip("=")


class Tab:
    """One person's page: their requests, their key, and what their socket brought about calls."""

    def __init__(self, base_url, client, user, name):
        self.c, self.id, self.device = client, str(user["id"]), f"keysTab{name}".ljust(16, "A")
        public = os.urandom(1665)
        self.key = base64.b64encode(public).decode()
        self.name = base64.urlsafe_b64encode(hashlib.sha384(public).digest()).decode()
        self.ws = websocket.create_connection(
            base_url.replace("http://", "ws://").replace("https://", "wss://") + "/ws/monitor", timeout=10)
        self.ws.send(json.dumps({"type": "auth", "token": client.token}))
        self.ws.settimeout(10)
        assert json.loads(self.ws.recv()).get("type") == "connected"

    def heard(self, kind, event, *, until=None, seconds=15):
        """The ``event`` frames of ``kind`` this page gets, up to the first ``until`` is true of (None: whatever
        comes in ``seconds``)."""
        got, end = [], time.monotonic() + seconds
        self.ws.settimeout(0.5)
        while time.monotonic() < end:
            try:
                frame = json.loads(self.ws.recv())
            except websocket.WebSocketTimeoutException:
                continue
            said = frame.get("event") if isinstance(frame, dict) else None
            if isinstance(said, dict) and (said.get("type"), said.get("call_event")) == (kind, event):
                got.append(said)
                if until is not None and until(said):
                    return got
        assert until is None, f"{event} never came; got {got}"
        return got


@pytest.fixture
def tabs(people, base_url):  # noqa: F811
    if personal():
        pytest.skip("calls are off there")
    made = []

    def make(*names):
        for name in names:
            client, user = people(name)
            made.append(Tab(base_url, client, user, name))
        return made[-len(names):]
    yield make
    for tab in made:
        tab.ws.close()


def test_the_keys_of_a_group_call_reach_the_people_in_it_and_nobody_else(tabs):
    ada, bob, cyd = tabs("Ada", "Bob", "Cyd")
    cid = _start(ada.c, bob.id, cyd.id, title="Keys")["id"]

    def body(tab):
        return {"kind": "audio", "device": tab.device, "media": V1, "key": tab.key}
    out = _ok(ada.c.post(f"/chat/conversations/{cid}/group-call", json=body(ada)))
    call = f"/chat/group-calls/{out['call']['id']}"
    assert out["list"]["n"] == 1 and out["list"]["keys"] == {ada.name: ada.key}

    r = bob.c.post(f"{call}/join", json={"device": bob.device})
    assert r.status_code == 409 and "Reload" in r.json()["detail"]
    joined = _ok(bob.c.post(f"{call}/join", json=body(bob)))
    assert joined["list"]["keys"] == {ada.name: ada.key, bob.name: bob.key}
    told = ada.heard("group_call", "change", until=lambda f: f["about_keys"]["n"] == 2)
    assert [f["about_keys"]["n"] for f in told] == [1, 2] and told[-1]["about_keys"]["keys"] == {bob.name: bob.key}
    assert bob.heard("group_call", "change", until=lambda f: True)[0]["about_keys"]["n"] == 2

    offer = {"type": "offer", "sdp": LONG_SDP, "gen": 1, "key": bob.key, "half": _long(1713)}
    _ok(bob.c.post(f"{call}/signal", json={"device": bob.device, "to_user": ada.id, "to_device": ada.device,
                                           "data": offer}))
    [came] = ada.heard("group_call", "signal", until=lambda f: True)
    assert came["signal"] == offer

    begun = _ok(ada.c.post(f"{call}/keys", json={"device": ada.device, "data": {"type": "check", "kind": "begin"}}))
    assert begun["round"] == 1
    [step] = bob.heard("group_call", "check", until=lambda f: True)
    assert step["about_keys"] == {"kind": "round", "round": 1, "from": ada.name}
    again = {"type": "check", "kind": "begin", "after": 1}
    assert _ok(bob.c.post(f"{call}/keys", json={"device": bob.device, "data": again}))["round"] == 2
    assert ada.heard("group_call", "check", until=lambda f: f["about_keys"]["round"] == 2)[-1]["about_keys"] == {
        "kind": "round", "round": 2, "from": bob.name}
    r = ada.c.post(f"{call}/keys", json={"device": ada.device, "data": {"type": "check", "kind": "begin", "x": 1}})
    assert r.status_code == 400

    assert _ok(bob.c.get(f"{call}/keys", params={"device": bob.device})) == joined["list"]
    assert cyd.c.get(f"{call}/keys", params={"device": cyd.device}).status_code == 409
    _ok(bob.c.post(f"{call}/leave", json={"device": bob.device}))
    [gone] = ada.heard("group_call", "change", until=lambda f: True)
    assert gone["about_keys"]["left"] == [bob.name] and gone["about_keys"]["n"] == 3
    assert _ok(ada.c.post(f"{call}/alive", json={"device": ada.device}))["call"]["n"] == 3
    _ok(ada.c.post(f"{call}/leave", json={"device": ada.device}))
    assert not cyd.heard("group_call", "change", seconds=2) and not cyd.heard("group_call", "check", seconds=1)
    left = psql("SELECT count(*) FROM chat_group_calls c JOIN chat_group_call_participants p ON p.call_id = c.id "
                f"WHERE c.id = '{out['call']['id']}' AND (c.told_names IS NOT NULL OR p.key IS NOT NULL "
                "OR p.key_name IS NOT NULL OR p.shown IS NOT NULL)")
    assert left.strip() == "0"


def test_the_keys_of_a_call_between_two(tabs):
    ada, bob = tabs("Ada", "Bob")
    cid = _start(ada.c, bob.id)["id"]
    call_id = _ok(ada.c.post(f"/chat/conversations/{cid}/calls",
                             json={"kind": "audio", "device": ada.device, "media": V1}))["call"]["id"]
    call = f"/chat/calls/{call_id}"
    _ok(bob.c.post(f"{call}/can-take", json={"device": bob.device, "can": False}))
    [cannot] = ada.heard("call", "can_take", until=lambda f: True)
    assert cannot["about_keys"] == {"can": False}
    assert bob.c.post(f"{call}/answer", json={"device": bob.device}).status_code == 409
    _ok(bob.c.post(f"{call}/answer", json={"device": bob.device, "media": V1, "key": bob.key}))
    [answered] = ada.heard("call", "answered", until=lambda f: True)
    assert answered["about_keys"] == {"key": bob.key}

    assert ada.c.post(f"{call}/signal", json={"device": ada.device,
                                              "data": {"type": "offer", "sdp": SDP}}).status_code == 400
    offer = {"type": "offer", "sdp": LONG_SDP, "gen": 1, "key": ada.key, "half": _long(1713)}
    _ok(ada.c.post(f"{call}/signal", json={"device": ada.device, "data": offer}))
    assert bob.heard("call", "signal", until=lambda f: True)[0]["signal"] == offer

    _ok(bob.c.post(f"{call}/keys", json={"device": bob.device, "data": {"type": "check", "kind": "begin"}}))
    [begun] = ada.heard("call", "check", until=lambda f: True)
    assert begun["about_keys"]["round"] == 1 and {p[0] for p in begun["about_keys"]["people"]} == {ada.id, bob.id}
    step = {"type": "check", "kind": "value", "round": 1, "value": _short(32)}
    _ok(ada.c.post(f"{call}/keys", json={"device": ada.device, "data": step}))
    bob.heard("call", "check", until=lambda f: f["about_keys"].get("value") == step["value"])

    again = {"type": "check", "kind": "begin", "after": 1}
    assert _ok(ada.c.post(f"{call}/keys", json={"device": ada.device, "data": again}))["round"] == 2

    _ok(ada.c.post(f"{call}/end", json={"device": ada.device}))
    assert psql(f"SELECT callee_key IS NULL AND round_at IS NULL FROM chat_calls WHERE id = '{call_id}'").strip() == "t"
