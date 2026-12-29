"""The way from a page in a group call to the media server's signalling (app/core/media_passage.py says what passes).

The page opens a WebSocket here, at the vault's own address. This server checks the session and that this tab holds
its place in the call, makes the ticket, opens the connection to the media server itself and passes messages on. The
page's library puts its "token" into the address: here that is the session's id and the tab's name, neither a secret,
and good for nothing without the session's cookie.

A passage ends with the session, with the place (the person left, was taken out, or went on in another window), with
the call, and when its browser sends what no page of ours sends. ``Watch`` looks after them, and makes the media
server follow the vault's list of who is in each call (``follow``): on every change, and every few seconds.
"""
from __future__ import annotations

import asyncio
import logging
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Optional, Tuple

from fastapi import Depends, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from app.api.chat_router import CallDevice
from app.api.route import api_router
from app.api.user_management_api import get_current_user
from app.core.database import get_db
from app.core.models import User
from app.core import group_calls, media_elsewhere, media_passage, media_server
from app.core import websocket_guard

log = logging.getLogger("dockvault.calls")

router = api_router()

# What a browser sees when its passage closes: what it sent or its standing was wrong; or the media server is away (try
# again); or it should open a new one here.
CLOSE_REFUSED, CLOSE_AWAY = 1008, 1013
# How often the passages' sessions and places are looked at, and how often the media server's rooms.
LOOK_SECONDS = 5.0
FOLLOW_SECONDS = 10.0
# How often the entry of a media server elsewhere is read again, for a change made through another process.
READ_SECONDS = 15.0
# A side that does not take a message for this long is gone.
STUCK_SECONDS = 10.0
OPEN_SECONDS = 5.0
# How many connections to the media server this process opens in a second: more at once, and joins get lost there.
OPENED_PER_SECOND = 10
# How often one session, and one account over all its sessions, may open a passage: (limit, seconds, prefix). A page
# that lost it tries at 1, 2, 4, then 5 s. How often one address may: app/core/websocket_guard.py.
OPEN_LIMIT = (20, 60, "rate_limit:call_media")
ACCOUNT_LIMIT = (60, 60, "rate_limit:call_media_account")
MAX_DOWN = 1024 * 1024


# LiveKit's own words for a call that is over, or not this person's.
NO_ROOM = "requested room does not exist"


class Refused(Exception):
    """A passage not opened, with the status the page's library is told when it asks why."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


# --------------------------------------------------------------------------- who may pass

def _named(token: Optional[str]) -> Tuple[Optional[str], str]:
    """(session id, tab) from what the page's library sends as its token."""
    session, _, device = (token or "")[:200].partition(".")
    return session or None, device


def _claims(conn, token: Optional[str]) -> dict:
    """The claims of the session whose cookie came with this connection and which its address names."""
    from app.core.security import verify_access_token
    from app.core.session_cookie import socket_token
    session, _device = _named(token)
    held = socket_token(conn, session)
    if not held:
        raise Refused(401, "Not signed in.")
    try:
        claims = verify_access_token(held)
    except Exception:  # noqa: BLE001 -- whatever is wrong with it, it opens nothing
        raise Refused(401, "Not signed in.") from None
    if not claims.get("sub") or not claims.get("session_token") or claims.get("is_temporary"):
        raise Refused(401, "Not signed in.")
    return claims


def _count(who: str, allowance: tuple) -> None:
    from app.core.rate_limiter import rate_limiter
    limit, window, prefix = allowance
    allowed, _, _ = rate_limiter.check_rate_limit(who, limit, window, prefix=prefix, fail_open=True)
    if not allowed:
        raise Refused(429, "Too many tries. Wait a moment.")


def _place(claims: dict, call_id, device: str, *, connecting=None) -> group_calls.Passage:
    """This tab's place in the call, for the media server; Refused when it has none. ``connecting`` (the connection's
    scope) counts the try: for the session before anything else is asked, for the account only once the session is
    known to stand, so that an ended one cannot use up its account's tries. Blocking (Redis and SQL)."""
    from app.api.api_server import _ws_handshake_check
    from app.core import chat
    from app.core.database import SessionLocal
    from app.core.session_cookie import session_id
    sid = session_id(claims["session_token"])
    if connecting is not None:
        _count(sid, OPEN_LIMIT)
    try:
        _ws_handshake_check(claims["session_token"], False, claims["sub"])
    except ValueError:
        if connecting is not None:
            websocket_guard.session_ended(connecting, sid)
        raise Refused(401, "Not signed in.") from None
    if connecting is not None:
        _count(str(claims["sub"]), ACCOUNT_LIMIT)
    db = SessionLocal()
    try:
        me = db.get(User, uuid.UUID(str(claims["sub"])))
        if me is None:
            raise Refused(401, "Not signed in.")
        return group_calls.passage(db, me, call_id, device)
    except chat.ChatError as exc:
        raise Refused(exc.status, exc.detail) from None
    finally:
        db.close()


# --------------------------------------------------------------------------- the open passages

class Open:
    """One open passage."""

    def __init__(self, call_id: str, room: str, name: str, claims: dict):
        self.call_id, self.room, self.name = call_id, room, name
        self.claims = {k: claims.get(k) for k in ("sub", "session_token", "is_temporary")}
        self.ends_at = claims.get("exp")
        self.over = asyncio.Event()
        self.code = 1000

    def close(self, code: int = CLOSE_REFUSED) -> None:
        if not self.over.is_set():
            self.code = code
            self.over.set()


class Watch:
    """The passages open in this process, and the media server's rooms (module docstring)."""

    def __init__(self):
        self.open: Dict[Tuple[str, str], Open] = {}
        self.pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="call-media")
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.task: Optional[asyncio.Task] = None
        self.next_open = 0.0
        self.waiting: Dict[str, Optional[str]] = {}     # calls to follow, with the room's name where it is known
        self.running = set()                            # calls being followed
        self.dropped: Dict[str, int] = {}               # kinds not passed on, by direction and number
        self.at: Optional[media_server.Server] = None   # the media server the open passages go to

    def start(self) -> None:
        """Called on the server's loop as it begins to serve."""
        if self.task is None:
            self.loop = asyncio.get_running_loop()
            self.task = self.loop.create_task(self._look())

    async def stop(self) -> None:
        task, self.task = self.task, None
        if task is not None:
            task.cancel()
        for passage in list(self.open.values()):
            passage.close(CLOSE_AWAY)

    def add(self, passage: Open) -> None:
        """One passage for one place: a new one from the same tab ends the one before."""
        before = self.open.get((passage.call_id, passage.name))
        self.open[(passage.call_id, passage.name)] = passage
        if before is not None:
            before.close()

    def remove(self, passage: Open) -> None:
        if self.open.get((passage.call_id, passage.name)) is passage:
            del self.open[(passage.call_id, passage.name)]

    def note_dropped(self, way: str, kind: Optional[int]) -> None:
        """Counts a message not passed on, and says so in the log the first time: by its number, never its content."""
        # A number is the sender's to choose, so only those LiveKit could give one day are kept apart.
        known = kind is not None and kind < 128
        key = f"{way} {kind}" if known else f"{way} other"
        self.dropped[key] = self.dropped.get(key, 0) + 1
        expected = media_passage.UP_DROPPED if way == "up" else media_passage.DOWN_DROPPED
        if self.dropped[key] == 1 and kind not in expected:
            log.warning("calls: a kind of message the media server's passage does not know was dropped (%s)", key)

    async def pace(self) -> None:
        """Waits for this passage's turn to connect to the media server."""
        now = time.monotonic()
        turn = max(now, self.next_open)
        if turn - now > STUCK_SECONDS:
            raise Refused(503, "Many people are joining. Try again in a moment.")
        self.next_open = turn + 1.0 / OPENED_PER_SECOND
        await asyncio.sleep(turn - now)

    # ---- another media server

    def server_changed(self) -> None:
        """Another media server than before was entered, or none: from any thread. The passages to the one before end,
        and their pages open new ones; a call must not go through two."""
        loop = self.loop
        if loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(self._other_server)

    def _other_server(self) -> None:
        at = media_server.server()
        if at != self.at:
            self.at = at
            for passage in list(self.open.values()):
                passage.close(CLOSE_AWAY)

    # ---- following the list

    def changed(self, call_id, room: Optional[str] = None) -> None:
        """The list of a call changed, or it ended or was deleted (``room`` then still names its room), and that is
        committed: from any thread. The media server follows at once, and nobody waits for it."""
        loop = self.loop
        if loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(self._follow_soon, str(call_id), room)

    def _follow_soon(self, call_id: str, room: Optional[str] = None) -> None:
        self.waiting[call_id] = room or self.waiting.get(call_id)
        if call_id not in self.running:
            self.running.add(call_id)
            self.loop.create_task(self._follow(call_id))

    async def _follow(self, call_id: str) -> None:
        # One at a time for each call; a change during it makes it run once more.
        try:
            while call_id in self.waiting:
                room = self.waiting.pop(call_id)
                try:
                    names = await self.loop.run_in_executor(self.pool, follow, call_id, room)
                except Exception as exc:  # noqa: BLE001 -- looked at again within FOLLOW_SECONDS
                    log.warning("calls: the media server could not be made to follow a call (%s)", type(exc).__name__)
                    continue
                for (call, name), held in list(self.open.items()):
                    if call == call_id and name not in names:
                        held.close()
        finally:
            self.running.discard(call_id)

    async def _look(self) -> None:
        followed = 0.0
        read = None
        while True:
            try:
                if not media_server.given() and (read is None or time.monotonic() - read >= READ_SECONDS - 1):
                    await self.loop.run_in_executor(self.pool, media_elsewhere.refresh)
                    read = time.monotonic()
                self._other_server()
                await asyncio.sleep(LOOK_SECONDS)
                if self.at is None:
                    continue
                await self._look_once()
                if time.monotonic() - followed >= FOLLOW_SECONDS - 1:
                    followed = time.monotonic()
                    # A passage of a call the vault knows no more (its channel deleted) names its room itself.
                    rooms = {held.call_id: held.room for held in self.open.values()}
                    rooms.update(dict.fromkeys(await self.loop.run_in_executor(self.pool, _calls_there)))
                    for call_id, room in rooms.items():
                        self._follow_soon(call_id, room)
            except Exception as exc:  # noqa: BLE001 -- the next look comes in LOOK_SECONDS
                log.warning("calls: the passages could not be looked at (%s)", type(exc).__name__)
                await asyncio.sleep(LOOK_SECONDS)

    async def _look_once(self) -> None:
        from app.api.api_server import _ws_sessions_ended
        passages = list(self.open.values())
        if not passages:
            return
        ended = await self.loop.run_in_executor(self.pool, _ws_sessions_ended, [p.claims for p in passages])
        now = time.time()
        for passage, gone in zip(passages, ended):
            if gone or (passage.ends_at and now >= passage.ends_at):
                passage.close()


def _calls_there() -> list:
    """The calls that may have a room at the media server."""
    from app.core.database import SessionLocal
    db = SessionLocal()
    try:
        return group_calls.rooms_there(db)
    finally:
        db.close()


_SAID = {"at": None}


def _say_away(exc) -> None:
    """In the log at most once a minute: while the media server is away, every call asks for it again and again."""
    now = time.monotonic()
    if _SAID["at"] is None or now - _SAID["at"] > 60:
        _SAID["at"] = now
        log.warning("calls: the media server does not answer (%s)", exc)


def follow(call_id: str, room: Optional[str] = None) -> set:
    """Make the media server follow the vault's list of one call: whoever is there and not on the list is taken out,
    whoever came in from outside may hear the others from now, and the room of a call that is over, or goes between the
    browsers now, is closed. Answers the names that belong
    there; the caller ends every other passage, also while the media server does not answer."""
    from app.core.database import SessionLocal
    at = media_server.server()
    db = SessionLocal()
    try:
        room = group_calls.room_of(db, call_id) or room
        db.rollback()
        if room is None or at is None:
            return set()
        # First who is there, then the list. The other way round, somebody who joins in between is there and not on it.
        # Everybody there had their place before they came.
        try:
            there = media_server.there(at, room)
        except media_server.Unreachable as exc:
            _say_away(exc)
            return set(group_calls.names_there(db, call_id) or ())
        names = group_calls.names_there(db, call_id)
        db.rollback()
        try:
            if names is None:
                media_server.close_room(at, room)
                group_calls.room_closed(db, call_id, room)
                db.commit()
            else:
                for name, hears in there.items():
                    if name not in names:
                        media_server.take_out(at, room, name)
                    elif names[name] and not hears:
                        media_server.let_hear(at, room, name, group_calls.sources_now())
        except media_server.Unreachable as exc:         # again within FOLLOW_SECONDS
            _say_away(exc)
        return set(names or ())
    finally:
        db.close()


WATCH = Watch()


# --------------------------------------------------------------------------- the passage

@router.get("/chat/group-calls/{call_id}/media/rtc/validate", include_in_schema=False)
def why_refused(call_id: uuid.UUID, request: Request, access_token: Optional[str] = Query(None, max_length=200)):
    """Asked by the page's library when a passage did not open: whether it is this person's standing, or passing."""
    try:
        if media_server.server() is None:
            raise Refused(404, group_calls.NOT_FOUND)
        _place(_claims(request, access_token), call_id, _named(access_token)[1])
    except Refused as exc:
        # The library takes any other 404 for the word of an older media server and asks again at once, without an end.
        detail = f"{exc.detail} ({NO_ROOM})" if exc.status == 404 else exc.detail
        raise HTTPException(status_code=exc.status, detail=detail) from None
    return {"status": "ok"}


@router.post("/chat/group-calls/{call_id}/media/silent")
def nothing_heard(call_id: uuid.UUID, body: CallDevice, current_user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    """A tab in the call hears nothing from the media server any more. This server asks it: ``alive`` when it answers
    (then it is that person's network, and their page connects again). When it does not, the call goes on between the
    browsers, for everyone at once, unless it has more people than that holds; then it waits. Answers which way the
    call goes now."""
    from app.api.chat_router import _charge, _group_carried, _raise
    from app.core import call_list, calls, chat
    _charge(current_user, calls.SIGNAL_LIMIT)
    try:
        try:
            group_calls.passage(db, current_user, call_id, body.device)
        except chat.ChatError as exc:
            # Fallen back already, for somebody who asked a moment before: said, not refused.
            if exc.detail != group_calls.NOT_THROUGH_SERVER:
                raise
            db.rollback()
            return {"alive": False, "path": call_list.MESH}
        db.rollback()                               # nothing is held while the media server is asked
        at = media_server.server()
        if at is not None and media_server.healthy_now(at):
            return {"alive": True, "path": call_list.SERVER}
        out = group_calls.fall_back(db, call_id)
        tell = _group_carried(db, out) if out is not None else None
        path = call_list.MESH if out is not None else group_calls.path_of(db, call_id)
        db.commit()
    except chat.ChatError as exc:
        db.rollback()
        _raise(exc)
    if tell is not None:
        tell()
        WATCH.changed(call_id)
    return {"alive": False, "path": path}


@router.websocket("/chat/group-calls/{call_id}/media/rtc")
async def passage(websocket: WebSocket, call_id: uuid.UUID):
    """A tab's connection to the media server's signalling, for the call it holds a place in."""
    token = websocket.query_params.get("access_token")
    at = media_server.server()
    loop = asyncio.get_running_loop()
    upstream = held = None
    try:
        if at is None:
            raise Refused(404, group_calls.NOT_FOUND)
        claims = _claims(websocket, token)
        device = _named(token)[1]
        place = await loop.run_in_executor(
            WATCH.pool, lambda: _place(claims, call_id, device, connecting=websocket.scope))
        await WATCH.pace()
        await loop.run_in_executor(WATCH.pool, media_server.open_room, at, place.room, place.people)
        found = await loop.run_in_executor(WATCH.pool, media_server.address, at)
        upstream = await _connect(at, found, place, websocket)
        # Again, now that it stands: whoever was taken out meanwhile does not come in behind the one who took them out.
        now = await loop.run_in_executor(WATCH.pool, lambda: _place(claims, call_id, device))
        if now.hears and not place.hears:
            WATCH.changed(call_id)                      # they went in while their ticket said that they wait
        if at != media_server.server():
            raise media_server.Unreachable("another one now")
        held = Open(str(call_id), place.room, place.name, claims)
        WATCH.add(held)
        websocket_guard.larger_messages(websocket.scope, media_passage.LARGE)
        await websocket.accept()
        await _pass_on(websocket, upstream, held)
    except Refused:
        await _close(websocket, CLOSE_REFUSED)
    except (media_server.Unreachable, OSError, asyncio.TimeoutError):
        await _close(websocket, CLOSE_AWAY)
    except WebSocketDisconnect:
        pass
    finally:
        if held is not None:
            WATCH.remove(held)
        if upstream is not None:
            await upstream.close()
        await _close(websocket, held.code if held is not None else CLOSE_REFUSED)


async def _close(websocket: WebSocket, code: int) -> None:
    try:
        await websocket.close(code=code)
    except Exception:  # noqa: BLE001 -- closed already
        pass


async def _connect(at: media_server.Server, found: str, place, websocket: WebSocket):
    """The connection to the media server, at its address ``found``, for this place: no redirect followed, no proxy
    taken from the environment, and nothing of the browser but its family and what media_passage.asked lets through."""
    from urllib.parse import urlencode
    from websockets.asyncio.client import connect
    from websockets.exceptions import WebSocketException

    class Straight(connect):
        def process_redirect(self, exc):
            return exc

    query = urlencode(media_passage.asked(websocket.query_params))
    ticket = media_server.ticket(at, place.room, place.name, place.sources, hears=place.hears)
    try:
        return await Straight(
            at.signalling + "?" + query, additional_headers={"Authorization": "Bearer " + ticket},
            user_agent_header=media_passage.browser_family(websocket.headers.get("user-agent")), proxy=None,
            compression=None, host=found, port=at.port, ssl=media_server.tls(at), max_size=MAX_DOWN, max_queue=16,
            open_timeout=OPEN_SECONDS, close_timeout=2)
    except WebSocketException as exc:
        raise media_server.Unreachable(type(exc).__name__) from None


async def _pass_on(websocket: WebSocket, upstream, held: Open) -> None:
    """Messages both ways until one side ends, or the passage is over (``held.over``)."""
    async def up():
        pace = media_passage.Pace(time.monotonic())
        while True:
            message = await websocket.receive()
            if message["type"] == "websocket.disconnect":
                return
            if not pace.take(time.monotonic()):
                return held.close()
            data = message.get("bytes")
            verdict = media_passage.up(data)
            if verdict.what == media_passage.CLOSE:
                return held.close()
            if verdict.what == media_passage.DROP:
                WATCH.note_dropped("up", verdict.kind)
            else:
                out = verdict.data if verdict.data is not None else data
                await asyncio.wait_for(upstream.send(out), STUCK_SECONDS)

    async def down():
        inner = media_server.inner()
        async for data in upstream:
            verdict = media_passage.down(data)
            if verdict.what == media_passage.PASS:
                await asyncio.wait_for(websocket.send_bytes(data), STUCK_SECONDS)
                more = media_passage.inside(data, inner) if inner and verdict.kind == media_passage.ADDRESS else None
                if more is not None:
                    await asyncio.wait_for(websocket.send_bytes(more), STUCK_SECONDS)
            else:
                WATCH.note_dropped("down", verdict.kind)

    tasks = [asyncio.create_task(up()), asyncio.create_task(down()), asyncio.create_task(held.over.wait())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        # Each one's end is read, so that a side that broke off leaves no complaint in the log.
        await asyncio.gather(*tasks, return_exceptions=True)
