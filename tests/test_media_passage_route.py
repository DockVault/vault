"""The way from a page to the media server's signalling, over real sockets (app/api/media_passage_router.py): a server
that answers as LiveKit does stands in for it. What the vault's list says is each test's own."""
import asyncio
import json
import socket
import ssl
from contextlib import asynccontextmanager
from pathlib import Path

import jwt
import pytest
import uvicorn
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, RedirectResponse
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus

from _async_run import run_coroutine
from app.api import media_passage_router as r
from app.core import group_calls
from app.core import media_passage as mp
from app.core import media_server as ms
from app.core import websocket_guard as guard
from test_media_passage import SECRET, field

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
CALL = "11111111-2222-3333-4444-555555555555"
OFFER = field(1, field(1, b"offer") + field(2, b"v=0"))
CHROME = "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/151.0.0.0 Safari/537.36"


class Media:
    """The stand-in: who came with which ticket, what they sent, and what the vault asked."""

    def __init__(self):
        self.came, self.got, self.asked, self.sockets = [], [], [], {}
        self.redirect = False
        self.app = FastAPI()

        @self.app.websocket("/rtc")
        async def rtc(ws: WebSocket):
            claims = jwt.decode(ws.headers["authorization"][7:], SECRET, algorithms=["HS256"])
            self.came.append((claims, dict(ws.query_params), ws.headers.get("user-agent"), dict(ws.headers)))
            await ws.accept()
            self.sockets[claims["sub"]] = ws
            try:
                while True:
                    self.got.append(await ws.receive_bytes())
            except (WebSocketDisconnect, RuntimeError):
                self.got.append("gone")

        @self.app.post("/twirp/livekit.RoomService/{name}")
        async def room(name: str, request: Request):
            self.asked.append((name, await request.json()))
            if self.redirect:
                return RedirectResponse("http://127.0.0.1:9/", 302)
            return JSONResponse({"participants": [{"identity": n} for n in self.sockets]} if "List" in name else {})

        @self.app.get("/")
        async def health():
            return PlainTextResponse("OK")


@asynccontextmanager
async def serving(app, **options):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(app, log_level="critical", lifespan="off", **options))
        task = asyncio.create_task(server.serve(sockets=[sock]))
        while not server.started:
            await asyncio.sleep(0.01)
        try:
            yield sock.getsockname()[1]
        finally:
            server.should_exit = True
            await task


@pytest.fixture
def world(monkeypatch):
    """``run(test)``: runs ``await test(media, open_passage, state)`` with both servers up. ``state`` answers for the
    vault: ``place(times asked)`` a Passage or a Refused to raise, ``names`` who is on the list."""
    class State:
        names = {"nameA", "nameB"}
        counted = 0

        def place(self, asked):
            return None

        def hears(self, asked):
            return True

    state, watch = State(), r.Watch()
    monkeypatch.setattr(r, "WATCH", watch)
    monkeypatch.setattr(r, "_claims", lambda conn, token: {"sub": "u", "session_token": token, "exp": None})
    asked = []

    def place(claims, call_id, device, *, connecting=None):
        asked.append(device)
        state.counted += connecting is not None
        refused = state.place(len(asked))
        if refused is not None:
            raise refused
        return group_calls.Passage("room1", device, ["microphone"], 7, state.hears(len(asked)))
    monkeypatch.setattr(r, "_place", place)
    monkeypatch.setattr(r, "follow", lambda call_id, room=None: state.names)

    def run(test, elsewhere=None, **options):
        async def main():
            media = Media()
            app = FastAPI()
            app.include_router(r.router)
            guarded = guard.WebSocketGuardMiddleware(app, allow_connect=lambda source: True, source=lambda scope: "x")
            async with serving(media.app, **options) as at, serving(guarded, **guard.server_options()) as port:
                there = elsewhere(at) if elsewhere else ms.Server("127.0.0.1", at, "vault", SECRET)
                monkeypatch.setattr(ms, "server", lambda settings=None: there)
                watch.loop = asyncio.get_running_loop()

                def open_passage(name="nameA", more=""):
                    return connect(f"ws://127.0.0.1:{port}/chat/group-calls/{CALL}/media/rtc"
                                   f"?access_token=sid.{name}&protocol=17&auto_subscribe=0{more}", proxy=None,
                                   user_agent_header=CHROME, max_size=None)
                async with asyncio.timeout(20):
                    await test(media, open_passage, state)
        run_coroutine(main())
    run.watch = watch
    return run


async def until(true):
    async with asyncio.timeout(5):
        while not true():
            await asyncio.sleep(0.01)


async def closed_with(ws):
    with pytest.raises(ConnectionClosed) as why:
        async with asyncio.timeout(5):
            while True:
                await ws.recv()
    return why.value.rcvd.code


def test_messages_pass_both_ways_and_the_ticket_stays_here(world):
    async def test(media, open_passage, state):
        async with open_passage(more="&os=Windows&browser=Chrome&attributes=x&participant_sid=PA_1") as ws:
            await ws.send(OFFER)
            await ws.send(field(13, b"\x08\x01"))                                  # "simulate": dropped, and counted
            large = field(1, b"x" * 100_000)
            await ws.send(large)
            await until(lambda: len(media.got) == 2)
            assert media.got == [OFFER, large]
            there = media.sockets["nameA"]
            await there.send_bytes(field(16, b"a renewed ticket"))
            await there.send_bytes(field(33, b"a kind of a later version"))
            await there.send_bytes(field(2, b"answer"))
            assert await ws.recv() == field(2, b"answer")
        [(claims, query, agent, headers)] = media.came
        assert claims["sub"] == "nameA" and claims["video"]["room"] == "room1"
        assert query == {"protocol": "17", "auto_subscribe": "0"} and agent == "Chrome"
        assert "sid." not in json.dumps(headers) and "cookie" not in headers and "Windows" not in json.dumps(headers)
        assert media.asked == [("CreateRoom", media.asked[0][1])] and media.asked[0][1]["max_participants"] == 7
        assert world.watch.dropped == {"up 13": 1, "down 16": 1, "down 33": 1}
        await until(lambda: not world.watch.open)
        await until(lambda: media.got[-1] == "gone")
        assert state.counted == 1
    world(test)


@pytest.mark.parametrize("bad", ["text", field(4, field(1, b"cid")), field(1, b"x") + field(3, b"y"), b"\xff"])
def test_what_no_page_of_ours_sends_ends_the_passage(world, bad):
    async def test(media, open_passage, state):
        async with open_passage() as ws:
            await ws.send(bad)
            assert await closed_with(ws) == r.CLOSE_REFUSED
        await until(lambda: media.got == ["gone"])
    world(test)


def test_a_flood_ends_the_passage(world):
    async def test(media, open_passage, state):
        async with open_passage() as ws:
            for _ in range(130):
                await ws.send(field(14, 1))
            assert await closed_with(ws) == r.CLOSE_REFUSED
        await until(lambda: media.got and media.got[-1] == "gone")
        assert 100 <= len(media.got) - 1 <= 125
    world(test)


def test_a_trickle_reaches_the_media_server_written_anew(world):
    async def test(media, open_passage, state):
        async with open_passage() as ws:
            said = {"candidate": "candidate:1 1 udp 1 1.2.3.4 1 typ host", "sdpMid": "0", "sdpMLineIndex": 0,
                    "usernameFragment": "abc", "unknown": {"deep": [1, 2, 3]}}
            await ws.send(field(3, field(1, json.dumps(said).encode()) + bytes([2 << 3, 1])))
            await until(lambda: len(media.got) == 1)
            seen = dict(mp.fields(bytes(dict(mp.fields(media.got[0]))[3])))
            assert json.loads(bytes(seen[1])) == {"candidate": "candidate:1 1 udp 1 1.2.3.4 1 typ host",
                                                  "sdpMid": "0", "sdpMLineIndex": 0, "usernameFragment": "abc"}
            assert seen[2] == 1
        await until(lambda: media.got[-1] == "gone")
    world(test)


def test_a_trickle_no_browser_could_send_ends_the_passage(world):
    async def test(media, open_passage, state):
        async with open_passage() as ws:
            await ws.send(field(3, field(1, json.dumps({"candidate": "c", "sdpMLineIndex": "0"}).encode())))
            assert await closed_with(ws) == r.CLOSE_REFUSED
        await until(lambda: media.got == ["gone"])
    world(test)


def test_the_library_is_told_that_the_call_is_not_there_and_does_not_ask_on_and_on(monkeypatch):
    """Of a 404 without these words LiveKit's client thinks that the server is an older one, and opens the passage again
    at once, over and over, also while the page has not heard yet that it was taken out."""
    client = (ROOT / "static/js/vendor/livekit/livekit-client.js").read_text(encoding="utf-8")
    assert f'includes("{r.NO_ROOM}")' in client, "the client reads other words now: see handleConnectionError"
    refused = r.Refused(404, group_calls.NOT_FOUND)

    def place(claims, call_id, device):
        raise refused
    monkeypatch.setattr(r, "_claims", lambda conn, token: {})
    monkeypatch.setattr(r, "_place", place)
    monkeypatch.setattr(ms, "server", lambda settings=None: None)
    for _ in range(2):                                          # without a media server, and with one
        with pytest.raises(HTTPException) as why:
            r.why_refused(CALL, None, "sid.nameA")
        assert why.value.status_code == 404 and r.NO_ROOM in why.value.detail
        monkeypatch.setattr(ms, "server", lambda settings=None: ms.Server("127.0.0.1", 1, "vault", SECRET))
    refused = r.Refused(401, "Not signed in.")
    with pytest.raises(HTTPException) as why:
        r.why_refused(CALL, None, "sid.nameA")
    assert (why.value.status_code, why.value.detail) == (401, "Not signed in.")


@pytest.mark.parametrize("at_time", [1, 2])
def test_nobody_without_a_place_gets_through(world, at_time):
    """Refused before the media server hears of it; and by the second look, when the place went while it connected."""
    async def test(media, open_passage, state):
        state.place = lambda asked: r.Refused(409, "x") if asked >= at_time else None
        with pytest.raises(InvalidStatus) as why:
            async with open_passage():
                pass
        assert why.value.response.status_code == 403
        assert len(media.came) == at_time - 1 and not world.watch.open
        if at_time == 2:
            await until(lambda: media.got == ["gone"])
    world(test)


@pytest.mark.parametrize("then", [False, True])
def test_a_ticket_from_outside_hears_nobody_and_who_goes_in_meanwhile_is_looked_after(world, then):
    async def test(media, open_passage, state):
        followed = []
        world.watch.changed = lambda call_id, room=None: followed.append(str(call_id))
        state.hears = lambda asked: asked > 1 and then
        async with open_passage():
            pass
        [(claims, *_)] = media.came
        assert claims["video"]["canSubscribe"] is False and claims["video"]["canPublish"] is True
        assert followed == ([CALL] if then else [])
        state.hears = lambda asked: True
        async with open_passage("nameB"):
            pass
        assert media.came[1][0]["video"]["canSubscribe"] is True
    world(test)


def test_a_media_server_that_sends_elsewhere_or_is_gone_opens_nothing(world, monkeypatch):
    async def test(media, open_passage, state):
        media.redirect = True
        with pytest.raises(InvalidStatus):
            async with open_passage():
                pass
        assert media.came == []
        monkeypatch.setattr(ms, "server", lambda settings=None: None)
        with pytest.raises(InvalidStatus):
            async with open_passage():
                pass
    world(test)


def test_a_connection_that_is_sent_elsewhere_takes_no_ticket_there(world, monkeypatch):
    """The signalling address answers with a redirect: the library would follow it, with the ticket in its headers."""
    async def test(media, open_passage, state):
        seen = []

        async def elsewhere(reader, writer):
            seen.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 302 Found\r\nLocation: " + target + b"\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(elsewhere, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        target = b"ws://127.0.0.1:%d/taken" % port
        monkeypatch.setattr(ms, "server", lambda settings=None: ms.Server("127.0.0.1", port, "vault", SECRET))
        monkeypatch.setattr(ms, "open_room", lambda at, room, people: None)
        with pytest.raises(InvalidStatus):
            async with open_passage():
                pass
        assert len(seen) == 1 and seen[0].startswith(b"GET /rtc?")
        server.close()
    world(test)


def test_the_administrators_test_that_is_sent_elsewhere_takes_no_ticket_there(world):
    from app.core import media_check as mc

    async def test(media, open_passage, state):
        seen = []

        async def elsewhere(reader, writer):
            seen.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 302 Found\r\nLocation: ws://127.0.0.1:%d/taken\r\nContent-Length: 0\r\n\r\n" % port)
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(elsewhere, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        with pytest.raises(ms.Unreachable):
            await asyncio.to_thread(mc._connected, ms.Server("127.0.0.1", port, "vault", SECRET), "room9")
        assert len(seen) == 1 and seen[0].startswith(b"GET /rtc?") and b"user-agent" not in seen[0].lower()
        server.close()
    world(test)


def test_no_connection_is_read_and_written_in_two_threads():
    """The library's blocking client does that, and over TLS it now and then never sees the answer."""
    app = Path(r.__file__).resolve().parents[1]
    assert (app / "core" / "media_check.py").is_file()
    assert [p.name for p in app.rglob("*.py") if "websockets.sync" in p.read_text(encoding="utf-8")] == []


def test_a_tab_has_one_passage_and_whoever_leaves_the_list_has_none(world):
    async def test(media, open_passage, state):
        async with open_passage("nameA") as first, open_passage("nameB") as other:
            async with open_passage("nameA") as second:
                assert await closed_with(first) == r.CLOSE_REFUSED
                state.names = {"nameA"}
                world.watch.changed(CALL)
                assert await closed_with(other) == r.CLOSE_REFUSED
                await second.send(OFFER)
                await until(lambda: OFFER in media.got)
                await world.watch.stop()                                    # the vault goes: come back in a moment
                assert await closed_with(second) == r.CLOSE_AWAY
        await until(lambda: not world.watch.open)
    world(test)


def test_when_the_media_server_breaks_off_the_page_is_told(world):
    async def test(media, open_passage, state):
        async with open_passage() as ws:
            await until(lambda: "nameA" in media.sockets)
            await media.sockets["nameA"].close()
            assert await closed_with(ws) in (1000, r.CLOSE_AWAY)
        await until(lambda: not world.watch.open)
    world(test)


def test_a_session_that_ended_ends_its_passages(world, monkeypatch):
    from app.api import api_server
    monkeypatch.setattr(api_server, "_ws_sessions_ended", lambda claims: [c["session_token"].endswith("B")
                                                                          for c in claims])

    async def test(media, open_passage, state):
        async with open_passage("nameA") as stays, open_passage("nameB") as goes:
            await world.watch._look_once()
            assert await closed_with(goes) == r.CLOSE_REFUSED
            [passage] = world.watch.open.values()
            passage.ends_at = 1                                              # its session's last moment is over
            await world.watch._look_once()
            assert await closed_with(stays) == r.CLOSE_REFUSED
    world(test)


def test_many_at_once_are_let_in_one_after_another(world):
    async def test(media, open_passage, state):
        began = asyncio.get_running_loop().time()

        async def one(n):
            async with open_passage(f"name{n}"):
                return asyncio.get_running_loop().time() - began
        state.names = {f"name{n}" for n in range(12)}
        took = sorted(await asyncio.gather(*(one(n) for n in range(12))))
        assert took[-1] >= 11 / r.OPENED_PER_SECOND
        world.watch.next_open += r.STUCK_SECONDS + 5                          # a queue nobody should wait in
        with pytest.raises(InvalidStatus):
            async with open_passage():
                pass
    world(test)


# --------------------------------------------------------------------------- following the list

class _Room:
    """What ``follow`` asks and tells, kept."""

    def __init__(self, monkeypatch, there, names, room="room1", away=()):
        self.did = []

        def asked(what, answer=None):
            def ask(at, *rest):
                self.did.append((what, *rest))
                if what in away:
                    raise ms.Unreachable("Timeout")
                return answer
            return ask
        monkeypatch.setattr(ms, "server", lambda settings=None: ms.Server("x", 1, "vault", SECRET))
        monkeypatch.setattr(ms, "there", asked("there", there))
        monkeypatch.setattr(ms, "take_out", asked("out"))
        monkeypatch.setattr(ms, "let_hear", asked("hear"))
        monkeypatch.setattr(ms, "close_room", asked("close"))
        monkeypatch.setattr(group_calls, "room_of", lambda db, call: room)
        monkeypatch.setattr(group_calls, "names_there", lambda db, call: names)
        monkeypatch.setattr(group_calls, "room_closed", lambda db, call, r: self.did.append(("closed", r)))
        from app.core import database
        monkeypatch.setattr(database, "SessionLocal", lambda: type("Db", (), {
            m: (lambda self: None) for m in ("rollback", "commit", "close")})())
        monkeypatch.setitem(r._SAID, "at", None)


def test_the_media_server_follows_the_list(monkeypatch):
    room = _Room(monkeypatch, {"a": True, "b": True, "c": False}, {"a": True, "d": True})
    assert r.follow(CALL) == {"a", "d"}
    assert room.did == [("there", "room1"), ("out", "room1", "b"), ("out", "room1", "c")]


def test_whoever_came_in_from_outside_may_hear_from_then_on_and_nobody_else(monkeypatch):
    room = _Room(monkeypatch, {"in": True, "came in": False, "outside": False},
                 {"in": True, "came in": True, "outside": False})
    monkeypatch.setattr(group_calls, "sources_now", lambda: ["microphone"])
    assert r.follow(CALL) == {"in", "came in", "outside"}
    assert room.did == [("there", "room1"), ("hear", "room1", "came in", ["microphone"])]


def test_the_room_of_a_call_that_is_over_is_closed_also_when_its_row_is_gone(monkeypatch):
    room = _Room(monkeypatch, {"a": True}, None)
    assert r.follow(CALL) == set()
    assert room.did == [("there", "room1"), ("close", "room1"), ("closed", "room1")]
    room = _Room(monkeypatch, {}, None, room=None)
    assert r.follow(CALL, "room2") == set() and ("close", "room2") in room.did
    room = _Room(monkeypatch, {}, None, room=None)
    assert r.follow(CALL) == set() and room.did == []


def test_while_the_media_server_is_away_the_list_still_counts_and_the_room_is_kept_for_later(monkeypatch, caplog):
    room = _Room(monkeypatch, {}, {"a": True}, away=("there",))
    assert r.follow(CALL) == {"a"} and r.follow(CALL) == {"a"}
    assert len([line for line in caplog.records if "does not answer" in line.getMessage()]) == 1
    room = _Room(monkeypatch, {"a": True}, None, away=("close",))
    assert r.follow(CALL) == set()
    assert ("closed", "room1") not in room.did


# --------------------------------------------------------------------------- how often

def test_what_a_try_counts_for_and_what_it_may_cost_before(monkeypatch):
    """The session's count comes before anything else is asked; the account's only once the session stands, so an ended
    one cannot use its account's tries up; and an ended one counts for the address, as any other connect."""
    from app.api import api_server as api
    from app.core import database, rate_limiter
    from app.core.session_cookie import session_id
    steps, full, stands = [], set(), [True]

    def check(who, limit, window, prefix, fail_open):
        steps.append((prefix.rsplit(":", 1)[-1], who, limit))
        return prefix not in full, 0, 0

    def session(token, temporary, user):
        steps.append("session")
        if not stands[0]:
            raise ValueError("Session terminated")

    def sql():
        steps.append("database")
        raise LookupError
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", check)
    monkeypatch.setattr(api, "_ws_handshake_check", session)
    monkeypatch.setattr(database, "SessionLocal", sql)
    monkeypatch.setattr(guard, "session_ended", lambda scope, sid: steps.append(("ended", scope, sid)))
    claims = {"sub": "ann", "session_token": "st-1"}
    sid = session_id("st-1")
    mine, account = ("call_media", sid, 20), ("call_media_account", "ann", 60)

    def tried(error, **kw):
        steps.clear()
        with pytest.raises(error) as why:
            r._place(claims, CALL, "tab", **kw)
        return list(steps), getattr(why.value, "status", None)
    assert tried(LookupError, connecting="here") == ([mine, "session", account, "database"], None)
    assert tried(LookupError) == (["session", "database"], None)                # the second look counts nothing
    full.add(r.ACCOUNT_LIMIT[2])
    assert tried(r.Refused, connecting="here") == ([mine, "session", account], 429)
    full.add(r.OPEN_LIMIT[2])
    assert tried(r.Refused, connecting="here") == ([mine], 429)
    full.clear()
    stands[0] = False
    assert tried(r.Refused, connecting="here") == ([mine, "session", ("ended", "here", sid)], 401)
    assert tried(r.Refused) == (["session"], 401)


def test_a_media_server_elsewhere_is_reached_over_tls_by_its_name(world, monkeypatch, tmp_path):
    from _tls_pair import write_pair
    pem = write_pair(tmp_path / "both.pem", "media.example.com")
    trusting = ssl.create_default_context(cafile=pem)
    monkeypatch.setattr(ms, "_checked", lambda: trusting)
    monkeypatch.setattr(ms, "address", lambda at, seconds=0: "127.0.0.1")
    name = ["media.example.com"]

    async def through(media, open_passage, state):
        async with open_passage() as page:
            await until(lambda: media.sockets)
            assert media.came[0][3]["host"].startswith("media.example.com:")
            await media.sockets["nameA"].send_bytes(field(1, b"joined"))
            assert await page.recv() == field(1, b"joined")

    async def refused(media, open_passage, state):
        with pytest.raises(InvalidStatus):
            async with open_passage():
                pass
        assert media.came == []                                 # the ticket never left
    given = {"elsewhere": lambda at: ms.Server(name[0], at, "vault", SECRET, True, True), "ssl_certfile": pem}
    world(through, **given)
    name[0] = "other.example.com"
    world(refused, **given)
    name[0] = "media.example.com"
    monkeypatch.setattr(ms, "_checked", ssl.create_default_context)
    world(refused, **given)


def test_the_administrators_test_reads_version_and_addresses_over_tls(world, monkeypatch, tmp_path):
    from _tls_pair import write_pair
    from app.core import media_check as mc
    pem = write_pair(tmp_path / "both.pem", "media.example.com")
    trusting = ssl.create_default_context(cafile=pem)
    monkeypatch.setattr(ms, "_checked", lambda: trusting)
    monkeypatch.setattr(ms, "address", lambda at, seconds=0: "127.0.0.1")
    ways = [("udp", "8.8.4.4", 7882, "typ host"), ("tcp", "8.8.4.4", 7881, "typ host tcptype passive")]

    async def test(media, open_passage, state):
        asking = asyncio.create_task(asyncio.to_thread(mc._connected, ms.server(), "room9"))
        await until(lambda: media.sockets)
        claims = media.came[0][0]
        assert claims["video"]["room"] == "room9" and claims["video"]["canPublishSources"] == []
        ws = media.sockets[claims["sub"]]
        await ws.send_bytes(field(1, field(12, field(2, b"1.14.1"))))
        for protocol, address, port, more in ways:
            said = json.dumps({"candidate": f"candidate:1 1 {protocol} 1 {address} {port} {more}"}).encode()
            await ws.send_bytes(field(4, field(1, said)))
        version, found = await asking
        assert version == "1.14.1" and [tuple(w) for w in found] == [
            ("udp", "8.8.4.4", 7882, True), ("tcp", "8.8.4.4", 7881, True)]

        asking = asyncio.create_task(asyncio.to_thread(mc._connected, ms.server(), "room9"))
        await until(lambda: len(media.came) == 2)
        await media.sockets["test"].send_bytes(field(4, field(1, b"{not json")))
        with pytest.raises(ms.Unreachable):                     # what makes no sense is an answer, not a crash
            await asking
    world(test, elsewhere=lambda at: ms.Server("media.example.com", at, "vault", SECRET, True, True), ssl_certfile=pem)
