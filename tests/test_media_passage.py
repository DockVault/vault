"""What passes between a page and the media server (app/core/media_passage.py), what this server asks of it and the
tickets it makes (app/core/media_server.py), and the larger messages one connection may send (websocket_guard)."""
import asyncio
import json
import re
import socket
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import jwt
import pytest

from _async_run import run_coroutine
from app.core import media_passage as mp
from app.core import media_server as ms
from app.core import websocket_guard as guard

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
SECRET = "s" * 40

# LiveKit's own messages, as livekit_rtc.proto of server v1.14.1 numbers them. A new version of the server is a reason
# to read that file again and decide about every number that is new.
SERVER_READ = "v1.14.1"
REQUEST = {1: "offer", 2: "answer", 3: "trickle", 4: "add_track", 5: "mute", 6: "subscription", 7: "track_setting",
           8: "leave", 10: "update_layers", 11: "subscription_permission", 12: "sync_state", 13: "simulate", 14: "ping",
           15: "update_metadata", 16: "ping_req", 17: "update_audio_track", 18: "update_video_track",
           19: "publish_data_track_request", 20: "unpublish_data_track_request", 21: "update_data_subscription",
           22: "store_data_blob_request", 23: "get_data_blob_request"}
RESPONSE = {1: "join", 2: "answer", 3: "offer", 4: "trickle", 5: "update", 6: "track_published", 8: "leave", 9: "mute",
            10: "speakers_changed", 11: "room_update", 12: "connection_quality", 13: "stream_state_update",
            14: "subscribed_quality_update", 15: "subscription_permission_update", 16: "refresh_token",
            17: "track_unpublished", 18: "pong", 19: "reconnect", 20: "pong_resp", 21: "subscription_response",
            22: "request_response", 23: "track_subscribed", 24: "room_moved", 25: "media_sections_requirement",
            26: "subscribed_audio_codec_update", 27: "publish_data_track_response",
            28: "unpublish_data_track_response", 29: "data_track_subscriber_handles", 30: "store_data_blob_response",
            31: "get_data_blob_response", 32: "data_track_demand_update"}


def varint(n):
    out = b""
    while True:
        out, n = out + bytes([(n & 0x7F) | (0x80 if n > 0x7F else 0)]), n >> 7
        if not n:
            return out


def field(number, value):
    if isinstance(value, int):
        return varint(number << 3) + varint(value)
    return varint(number << 3 | 2) + varint(len(value)) + value


def test_the_lists_were_made_for_the_version_the_vault_runs():
    text = (ROOT / "deploy" / "docker-compose.media-server.yml").read_text(encoding="utf-8")
    assert re.search(r"image: livekit/livekit-server:(\S+)@sha256:", text).group(1) == SERVER_READ
    assert mp.UP | mp.UP_DROPPED == set(REQUEST) and not mp.UP & mp.UP_DROPPED
    assert mp.DOWN | mp.DOWN_DROPPED == set(RESPONSE) and not mp.DOWN & mp.DOWN_DROPPED
    assert {REQUEST[n] for n in mp.UP} == {"offer", "answer", "trickle", "add_track", "mute", "subscription",
                                           "track_setting", "leave", "sync_state", "ping", "ping_req"}
    assert {RESPONSE[n] for n in mp.DOWN_DROPPED} == {"refresh_token", "room_moved"}


@pytest.mark.parametrize("number", range(1, 40))
def test_only_the_kinds_the_page_needs_go_through(number):
    body = field(number, field(14, 1))
    if number == mp.TRICKLE:
        # A trickle needs a readable candidate (its own test covers the rewrite); the bare body above has none.
        assert mp.up(up_trickle("candidate:1 1 udp 1 1.2.3.4 1 typ host")).what == mp.PASS
    else:
        assert mp.up(body) == mp.Verdict(mp.PASS if number in mp.UP else mp.DROP, number)
    assert mp.down(body) == mp.Verdict(mp.PASS if number in mp.DOWN else mp.DROP, number)


@pytest.mark.parametrize("bad", [None, b"", b"\x0a", b"\x0a\x05ab", b"\xff" * 11, b"\x00\x01", b"\x0b\x0c",
                                 field(1, b"x") + field(13, b"y"), field(1, b"x") + field(1, b"y")])
def test_what_is_not_one_message_closes_the_passage_and_is_dropped_on_the_way_back(bad):
    assert mp.up(bad).what == mp.CLOSE
    assert mp.down(bad).what == mp.DROP
    assert mp.down("text").what == mp.DROP


def test_a_track_goes_out_only_marked_as_encrypted():
    def track(*marks):
        return field(4, field(1, b"cid") + b"".join(field(14, m) for m in marks) + field(8, 2))
    assert [mp.up(track(m)).what for m in (0, 1, 2, 3)] == [mp.CLOSE, mp.PASS, mp.PASS, mp.CLOSE]
    assert mp.up(track()).what == mp.CLOSE
    # Two marks: the media server takes the last.
    assert mp.up(track(1, 0)).what == mp.CLOSE and mp.up(track(0, 1)).what == mp.PASS
    # The mark's number inside another field is no mark, and neither is one with bytes in it.
    assert mp.up(field(4, field(9, field(14, 1)))).what == mp.CLOSE
    assert mp.up(field(4, field(14, b"\x01"))).what == mp.CLOSE
    assert mp.up(field(4, 1)).what == mp.CLOSE


def test_each_kind_has_its_largest_message():
    for number in mp.UP - {mp.ADD_TRACK, mp.TRICKLE}:  # a trickle must be a readable candidate, not filler; see below
        limit = 256 * 1024 if REQUEST[number] in ("offer", "answer", "sync_state") else 16 * 1024
        assert mp.up(field(number, b"x" * (limit - 8))).what == mp.PASS
        assert mp.up(field(number, b"x" * limit)).what == mp.CLOSE


def up_trickle(candidate="candidate:1 1 udp 1 1.2.3.4 1 typ host", target=1, final=0, keep=("sdpMid", "sdpMLineIndex"),
               **more):
    said = {"candidate": candidate}
    for name, value in (("sdpMid", "0"), ("sdpMLineIndex", 0), ("usernameFragment", "abc")):
        if name in keep:
            said[name] = value
    said.update(more)
    out = field(1, json.dumps(said).encode()) + bytes([2 << 3, target]) + (bytes([3 << 3, final]) if final else b"")
    return field(mp.TRICKLE, out)


def trickle_sent(verdict):
    """The candidate and the whole numbers the media server would receive for a passed trickle."""
    inner = dict(mp.fields(bytes(dict(mp.fields(verdict.data))[mp.TRICKLE])))
    return json.loads(bytes(inner[1])), {n: inner[n] for n in (2, 3) if n in inner}


def test_a_trickle_candidate_is_written_anew_from_its_known_fields():
    # A normal candidate passes; what goes on carries exactly the known fields, each of the right type, and the two
    # whole numbers beside it, written anew by the vault (not the browser's own bytes).
    verdict = mp.up(up_trickle(final=1, keep=("sdpMid", "sdpMLineIndex", "usernameFragment")))
    assert verdict.what == mp.PASS and verdict.data is not None
    said, whole = trickle_sent(verdict)
    assert said == {"candidate": "candidate:1 1 udp 1 1.2.3.4 1 typ host", "sdpMid": "0", "sdpMLineIndex": 0,
                    "usernameFragment": "abc"}
    assert whole == {2: 1, 3: 1}
    assert isinstance(said["sdpMLineIndex"], int) and isinstance(said["sdpMid"], str)

    # Anything else in the object is left behind, however deep or often it is named.
    said, _ = trickle_sent(mp.up(up_trickle(extra={"a": [1, 2, {"b": 3}]}, candidate="")))
    assert said == {"candidate": "", "sdpMid": "0", "sdpMLineIndex": 0}

    # A field of the wrong type, a number that is not a line index, or text that is not an object, closes the passage.
    for said in ({"candidate": 7}, {"candidate": "c", "sdpMid": 0}, {"candidate": "c", "sdpMLineIndex": "0"},
                 {"candidate": "c", "sdpMLineIndex": True}, {"candidate": "c", "sdpMLineIndex": 70000}):
        body = field(mp.TRICKLE, field(1, json.dumps(said).encode()) + bytes([2 << 3, 0]))
        assert mp.up(body).what == mp.CLOSE, said
    assert mp.up(field(mp.TRICKLE, field(1, b"[]") + bytes([2 << 3, 0]))).what == mp.CLOSE
    assert mp.up(field(mp.TRICKLE, field(1, b"{") + bytes([2 << 3, 0]))).what == mp.CLOSE
    # Text so deeply nested it cannot be read closes it too, rather than being read.
    assert mp.up(field(mp.TRICKLE, field(1, b"[" * 4000))).what == mp.CLOSE
    # A trickle with no candidate at all closes it: a browser always sends one.
    assert mp.up(field(mp.TRICKLE, bytes([2 << 3, 0]))).what == mp.CLOSE

    # The size limit is on the message as it arrives.
    assert mp.up(up_trickle(candidate="c" * (16 * 1024))).what == mp.CLOSE
    assert mp.up(up_trickle(candidate="c" * 1024)).what == mp.PASS


def test_a_browser_keeps_to_its_pace():
    pace = mp.Pace(100.0)
    assert [pace.take(100.0) for _ in range(101)] == [True] * 100 + [False]
    assert [pace.take(101.0) for _ in range(21)] == [True] * 20 + [False]
    assert [pace.take(1000.0) for _ in range(101)] == [True] * 100 + [False]       # never more than the burst
    assert pace.take(999.0) is False                                              # a clock that goes back gives none


def test_nothing_of_the_person_or_the_device_goes_on_from_the_address():
    page = {"access_token": "sid.tab", "protocol": "17", "sdk": "js", "version": "2.26.3", "auto_subscribe": "0",
            "reconnect": "1", "sid": "PA_abc123", "os": "Windows", "os_version": "11", "browser": "Chrome",
            "browser_version": "151", "device_model": "Pixel", "network": "wifi", "attributes": "{}", "metadata": "x",
            "publish": "y", "join_request": "z", "adaptive_stream": "1\r\nX: y", "version2": "1"}
    assert mp.asked(page) == {"protocol": "17", "sdk": "js", "version": "2.26.3", "auto_subscribe": "0",
                              "reconnect": "1", "sid": "PA_abc123"}
    agents = {"Mozilla/5.0 (Windows NT 10.0; Win64) AppleWebKit/537.36 Chrome/151.0 Safari/537.36": "Chrome",
              "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0": "Firefox",
              "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) AppleWebKit/605 Version/18.3 Safari/605": "Safari",
              "curl/8": "Browser", None: "Browser"}
    assert {agent: mp.browser_family(agent) for agent in agents} == agents


# --------------------------------------------------------------------------- the media server

@contextmanager
def control(answer):
    """A media server's control port that answers with ``answer(path, body, claims)`` = (status, bytes)."""
    asked = []

    class Handler(BaseHTTPRequestHandler):
        def _do(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            token = (self.headers.get("Authorization") or "")[7:]
            claims = jwt.decode(token, SECRET, algorithms=["HS256"]) if token else None
            asked.append((self.path, json.loads(body) if body else None, claims))
            status, data = answer(self.path, body, claims)
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "http://127.0.0.1:9/")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = _do

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield ms.Server("127.0.0.1", server.server_port, "vault", SECRET), asked
    finally:
        server.shutdown()
        server.server_close()


def test_a_ticket_is_for_one_name_in_one_room_and_a_minute():
    at = ms.Server("x", 1, "vault", SECRET)
    now = time.time()
    claims = jwt.decode(ms.ticket(at, "room", "name", ["microphone"], now=now), SECRET, algorithms=["HS256"])
    assert claims == {"iss": "vault", "sub": "name", "nbf": int(now) - 5, "exp": int(now) + 60, "video": {
        "roomJoin": True, "room": "room", "canPublish": True, "canSubscribe": True, "canPublishData": False,
        "canPublishSources": ["microphone"], "canUpdateOwnMetadata": False, "canSubscribeMetrics": False}}
    assert ms.sources_allowed(camera=False, screen=False) == ["microphone"]
    assert ms.sources_allowed(camera=True, screen=True) == ["microphone", "camera", "screen_share",
                                                            "screen_share_audio"]
    assert SECRET not in repr(at) and SECRET not in str(at)
    assert len({ms.new_room() for _ in range(50)}) == 50 and len(ms.new_room()) <= 32


def test_there_is_one_only_while_the_deployment_runs_it():
    def of(on, secret):
        return ms.server(SimpleNamespace(call_media=on, call_media_secret=secret))
    assert of("on", SECRET) == ms.Server("call-media", 7880, "vault", SECRET)
    assert of("on", SECRET).signalling == "ws://call-media:7880/rtc"
    assert [of(*x) for x in (("", SECRET), ("off", SECRET), ("on", ""), ("on", "short"))] == [None] * 4


def test_each_request_may_do_only_its_own():
    people = {"participants": [{"identity": "a", "permission": {"can_subscribe": True}}, {"identity": "c", "permission":
        {"canSubscribe": True}}, {"identity": "b", "permission": {"can_publish": True}}, {"identity": "d"},
        {"sid": "no name"}, "x"]}
    with control(lambda path, *_: (200, json.dumps(people if "List" in path else {}).encode())) as (at, asked):
        ms.open_room(at, "r", 11)
        assert ms.there(at, "r") == {"a": True, "c": True, "b": False, "d": False}
        ms.take_out(at, "r", "a")
        ms.let_hear(at, "r", "b", ms.sources_allowed(camera=False, screen=True))
        ms.close_room(at, "r")
    assert [path.rsplit("/", 1)[1] for path, _, _ in asked] == ["CreateRoom", "ListParticipants",
                                                                "RemoveParticipant", "UpdateParticipant", "DeleteRoom"]
    # What is not said of a person is taken away from them, so all of it is said, and nothing more than a ticket gives.
    assert asked[3][1] == {"room": "r", "identity": "b", "permission": {
        "can_subscribe": True, "can_publish": True, "can_publish_data": False, "can_update_metadata": False,
        "can_subscribe_metrics": False, "can_publish_sources": ["MICROPHONE", "SCREEN_SHARE", "SCREEN_SHARE_AUDIO"]}}
    assert asked[0][1]["max_participants"] == 11 and asked[2][1] == {"room": "r", "identity": "a"}
    assert [claims["video"] for _, _, claims in asked] == [
        {"roomCreate": True, "room": "r"}, {"roomAdmin": True, "room": "r"}, {"roomAdmin": True, "room": "r"},
        {"roomAdmin": True, "room": "r"}, {"roomCreate": True, "room": "r"}]


def test_what_is_gone_already_is_as_good_and_everything_else_is_not():
    with control(lambda *_: (404, b"{}")) as (at, _):
        assert ms.there(at, "r") == {}
        ms.take_out(at, "r", "a")
        ms.let_hear(at, "r", "a", ["microphone"])
        ms.close_room(at, "r")
        with pytest.raises(ms.Unreachable):
            ms.open_room(at, "r", 5)
    for answer in ((500, b"{}"), (302, b""), (401, b"{}"), (200, b"no json"), (200, b"[" * 100000)):
        with control(lambda *_: answer) as (at, _):
            with pytest.raises(ms.Unreachable) as why:
                ms.there(at, "r")
            assert SECRET not in str(why.value) and "127.0.0.1" not in str(why.value)
    with control(lambda *_: (200, b" " * (ms.MAX_ANSWER + 10))) as (at, _):
        with pytest.raises(ms.Unreachable, match="too long"):
            ms.there(at, "r")


def test_a_server_that_hangs_or_says_its_pulse_stopped_counts_as_gone():
    with control(lambda *_: (200, b"OK")) as (at, _):
        assert ms.healthy(at) is True
    with control(lambda *_: (406, b"Not Ready")) as (at, _):
        assert ms.healthy(at) is False
    with socket.socket() as silent:                          # takes the connection and never says a word
        silent.bind(("127.0.0.1", 0))
        silent.listen()
        began = time.monotonic()
        assert ms.healthy(ms.Server("127.0.0.1", silent.getsockname()[1], "vault", SECRET)) is False
        assert time.monotonic() - began < 15                 # it would say nothing for ever


def test_the_lookup_of_a_name_that_is_gone_is_not_waited_for(monkeypatch):
    """A stopped container's name: the answer that there is none took 5 s, and everybody in the call asks."""
    asked, go, look_up = [], threading.Event(), socket.getaddrinfo

    def slow(host, *rest, **more):
        if host != "call-media":                            # something else in this process
            return look_up(host, *rest, **more)
        asked.append(host)
        go.wait(60)
        raise socket.gaierror("no such name")
    monkeypatch.setattr(ms.socket, "getaddrinfo", slow)
    gone = ms.Server("call-media", 7880, "vault", SECRET)
    threads = [threading.Thread(target=ms.healthy, args=(gone,), daemon=True) for _ in range(10)]
    until = time.monotonic() + 30
    [t.start() for t in threads]
    [t.join(max(0, until - time.monotonic())) for t in threads]
    assert not any(t.is_alive() for t in threads) and asked == ["call-media"]    # and the lookup still goes on
    assert ms.HEALTH_SECONDS < 2
    go.set()
    while ms._LOOKING:
        time.sleep(0.01)
    assert ms.healthy(gone) is False and len(asked) == 2                         # and asked again the next time


def test_one_that_answers_a_byte_at_a_time_is_not_waited_for():
    def drip(listener):
        conn, _ = listener.accept()
        with conn:
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
            try:
                for _ in range(600):
                    conn.sendall(b"x")
                    time.sleep(0.1)
            except OSError:
                pass
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        threading.Thread(target=drip, args=(listener,), daemon=True).start()
        began = time.monotonic()
        with pytest.raises(ms.Unreachable):
            ms._request(ms.Server("127.0.0.1", listener.getsockname()[1], "vault", SECRET), "GET", "/", seconds=0.6)
        assert time.monotonic() - began < 30, "it listened the minute out"


def test_all_who_ask_at_once_are_one_question(monkeypatch):
    with control(lambda *_: (time.sleep(0.2), (200, b"OK"))[1]) as (at, asked):
        monkeypatch.setitem(ms._LAST, "at", None)
        answers = []
        threads = [threading.Thread(target=lambda: answers.append(ms.healthy_now(at))) for _ in range(20)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert answers == [True] * 20 and len(asked) == 1


# --------------------------------------------------------------------------- larger messages on one connection

def test_only_a_connection_whose_route_allowed_it_takes_larger_messages():
    import uvicorn
    from websockets.asyncio.client import connect
    from websockets.exceptions import ConnectionClosed

    async def app(scope, receive, send):
        assert (await receive())["type"] == "websocket.connect"
        if scope["path"] == "/larger":
            guard.larger_messages(scope, 100 * 1024)
        await send({"type": "websocket.accept"})
        while (message := await receive())["type"] == "websocket.receive":
            await send({"type": "websocket.send", "text": str(len(message.get("bytes") or b""))})

    async def longest(port, path):
        taken = 0
        for size in (4 * 1024, 4 * 1024 + 1, 16 * 1024 + 1, 100 * 1024, 100 * 1024 + 1):
            try:
                async with connect(f"ws://127.0.0.1:{port}{path}", proxy=None) as ws:
                    await ws.send(b"x" * size)
                    assert await asyncio.wait_for(ws.recv(), 5) == str(size)
                    taken = size
            except ConnectionClosed as exc:
                assert exc.rcvd.code == guard.CLOSE_TOO_BIG
        return taken

    async def main():
        guarded = guard.WebSocketGuardMiddleware(app, allow_connect=lambda source: True, source=lambda scope: "x")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            server = uvicorn.Server(uvicorn.Config(guarded, log_level="error", lifespan="off",
                                                   **guard.server_options()))
            serving = asyncio.create_task(server.serve(sockets=[sock]))
            while not server.started:
                await asyncio.sleep(0.01)
            port = sock.getsockname()[1]
            found = await longest(port, "/ws/monitor"), await longest(port, "/larger")
            server.should_exit = True
            await serving
        return found

    assert run_coroutine(main()) == (4 * 1024, 100 * 1024)


# --------------------------------------------------------------------------- the address inside the own network

def trickle(candidate, target=1, final=0, **more):
    said = {"candidate": candidate, "sdpMid": "0", "sdpMLineIndex": 0, **more}
    out = field(1, json.dumps(said).encode()) + bytes([2 << 3, target]) + (bytes([3 << 3, final]) if final else b"")
    return field(mp.ADDRESS, out)


OUTSIDE = "candidate:12 1 udp 2130706431 203.0.113.5 7882 typ host ufrag abc"


def test_the_inner_address_follows_the_public_one_and_is_tried_after_it():
    more = mp.inside(trickle(OUTSIDE, target=1, usernameFragment="abc"), "192.168.1.10")
    assert mp.down(more) == mp.Verdict(mp.PASS, mp.ADDRESS)
    parts = dict(mp.fields(bytes(dict(mp.fields(more))[mp.ADDRESS])))
    said = json.loads(bytes(parts[1]))
    assert said == {"candidate": "candidate:121 1 udp 2130640895 192.168.1.10 7882 typ host ufrag abc", "sdpMid": "0",
                    "sdpMLineIndex": 0, "usernameFragment": "abc"}
    assert parts[2] == 1 and 3 not in parts
    assert dict(mp.fields(bytes(dict(mp.fields(mp.inside(trickle(OUTSIDE, 0, 1), "10.0.0.8")))[mp.ADDRESS])))[3] == 1


@pytest.mark.parametrize("data", [
    trickle(OUTSIDE.replace("203.0.113.5", "192.168.1.10")), trickle(OUTSIDE.replace("host", "relay")), trickle(""),
    trickle(OUTSIDE.replace("203.0.113.5", "2001:db8::1")), trickle("candidate:1 1 udp"), trickle(7), b"", b"\xff",
    field(mp.ADDRESS, b""), field(mp.ADDRESS, field(1, b"[]")), field(mp.ADDRESS, field(1, b"{")),
    field(mp.OFFER, b"x"), trickle(OUTSIDE.replace("2130706431", "many"))])
def test_nothing_is_added_where_there_is_nothing_to_add(data):
    assert mp.inside(data, "192.168.1.10") is None


def test_only_beside_a_media_server_the_deployment_names_and_only_an_address():
    from types import SimpleNamespace as S
    def inner(address, **more):
        return ms.inner(S(**{"call_media": "on", "call_media_url": "", "call_media_inner_address": address, **more}))
    assert inner(" 192.168.1.10 ") == "192.168.1.10"
    assert inner("192.168.1.10", call_media="", call_media_url="wss://10.0.0.8") == "192.168.1.10"
    assert inner("192.168.1.10", call_media="") == ""
    for wrong in ("", "vault.lan", "127.0.0.1", "0.0.0.0", "169.254.169.254", "224.0.0.1", "::1", "1.2.3.4 9 typ"):
        assert inner(wrong) == ""
