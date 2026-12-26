"""The live sockets of one server process (/ws/monitor) share one Redis subscription and one session check.

Every signed-in tab holds a socket open from sign-in to sign-out, so a process serves a socket for every tab signed in
to it. Each socket used to hold a Redis subscription of its own, from a pool of 100 connections, polled ten times a
second from the event loop's default thread pool, and to ask after its own session every five seconds: past 100
sockets a new one could not subscribe and was closed, its tab came back five seconds later, and the polls kept the
default thread pool busy for every other piece of work sent to it. Now, in each process (each web process has its own
hub; Redis publishes to every subscriber, so no process needs to know another's sockets):

- One subscription to socket_frames.CHANNELS: one Redis connection (database.live_feed_redis) and one task that
  reads it on the event loop, asynchronously, with no thread. It is made with the first socket that receives frames,
  and closed with the last one and at the server's end.
- Each message read is parsed once, and socket_frames.frame_for turns it into each socket's own frame, as each socket
  did for itself: one person never receives another's frame, and a temporary credential's socket, which receives none,
  is given none. Asked are the sockets of the accounts the message names, found by account, or all where it names
  none. The frame goes onto the socket's own queue and the socket's own task
  sends it, so a client that reads slowly delays nobody else.
- Messages that have arrived are taken together, for TAKE_SECONDS or TAKE_MESSAGES of them, before the loop's other
  work has its turn: one a turn, a busy loop fell behind although each costs next to nothing. How late they are is
  asked every ASK_SECONDS while messages come: a ping's answer stands behind everything not yet read. The log says it
  when it is BEHIND_SECONDS or more, once in SAY_AGAIN_SECONDS at most, and once when the feed has caught up.
- A socket's queue holds QUEUE_FRAMES frames. A socket whose client falls that far behind is closed (CLOSE_BEHIND)
  rather than thinned: each frame is a nudge after which the page fetches what changed, so a page that silently
  missed some would go on showing a stale bell or list with nothing to say so; a closed socket marks the page
  delayed (the Activity page then polls) and the tab connects again. When it is open again the Activity page reads
  on from its newest row; the bell catches up at its next poll, within a minute, and an open list when it is read
  again. The memory a socket holds is bounded either way.
- When Redis drops, the subscription is closed and made again after RETRY_FIRST_SECONDS, doubling to
  RETRY_MAX_SECONDS, spread at random. The sockets stay open and receive nothing meanwhile: what is published while
  it is down is lost, as it was for each socket's own subscription. So once it stands again, each socket that
  receives frames and was open meanwhile is sent one frame that carries nothing (socket_frames.CATCH_UP), and its
  page fetches again what the lost frames would have made it fetch; the sockets are not closed, so a whole process's
  tabs do not open again at once. A socket opened after that is sent none. A connection that stays silent
  PONG_WITHIN_SECONDS after a ping (sent after PING_AFTER_SECONDS of silence) is taken for dropped. A socket that
  receives frames and opens while there is no subscription is refused as a socket whose subscription failed was
  (the endpoint: subscribed()).
- One session check every CHECK_SECONDS for every socket of the process: one statement for all their sessions,
  temporary credentials and accounts and one MGET for the denylist (the endpoint's sessions_ended), in a thread of
  the hub's own, never the event loop's default pool. A socket whose session no longer stands is closed on that tick,
  so a sign-out, a revocation or a suspension closes it within CHECK_SECONDS and the time one check takes, with a
  close code of its own (CLOSE_SESSION_ENDED), after which its page signs out at once. The
  Activity right of a socket that still has it is asked again at the same tick, once for each account, after those
  closes; a right that cannot be asked is no right, for that account only.
- A page whose line gave no answer makes another before it lets the first go (static/js/app.js), and names the ones it
  leaves (each socket's own random id, known to its page alone). Those of them that are still held here, for the same
  account, end before the new one joins (take_over), so no frame reaches a page twice; the place of one of them in the
  account's number goes to the new one, so a page that came back from a dead network is not turned away for its own
  dead lines.
- A socket's token closes it at the token's end: a timer on the loop, and each check by the wall clock (the loop's
  clock does not count a host's sleep).
"""
import asyncio
import json
import random
import re
import time
import weakref
from concurrent.futures import ThreadPoolExecutor

from app.core import socket_frames

# How often every open socket's session is checked, in seconds.
CHECK_SECONDS = 5.0
# How many frames a socket's queue holds before the socket is closed as too far behind.
QUEUE_FRAMES = 256
# The close of a socket that ended: its token ended, or its client went away.
CLOSE_NORMAL = 1000
# The close of a socket whose session was ended (signed out, revoked, its account locked or switched off): the page
# asks the server at once and signs out with the reason (static/js/app.js, app/core/session_end.py), rather than at
# its next request, up to a minute later. A page of an earlier release takes it for any other close: it connects
# again, is refused, and signs out at its next request, as it did before.
CLOSE_SESSION_ENDED = 4401
# The close of a socket whose client fell QUEUE_FRAMES frames behind ("try again later"): the tab connects again.
CLOSE_BEHIND = 1013
# The pause before the subscription is made again after it failed or dropped: the first, and the longest.
RETRY_FIRST_SECONDS = 0.5
RETRY_MAX_SECONDS = 10.0
# A socket waiting for the subscription hurries the next attempt, but never sooner than this after the last one.
RETRY_FLOOR_SECONDS = 1.0
# How long a socket that receives frames waits, as it opens, for a subscription being made.
READY_WAIT_SECONDS = 5.0
# How long the subscription may take to be confirmed once asked for.
SUBSCRIBE_SECONDS = 5.0
# How long one read of the subscription waits for a message before it looks at the clock.
READ_SECONDS = 1.0
# After this long without a message the subscription asks Redis for a pong, and takes the connection for dropped
# when none comes within PONG_WITHIN_SECONDS.
PING_AFTER_SECONDS = 15.0
PONG_WITHIN_SECONDS = 10.0
# How long, and how many, messages that have arrived are handed out before the loop's other work has a turn.
TAKE_SECONDS = 0.002
TAKE_MESSAGES = 100
# While messages come, how often the subscription asks how late they are, from when on the log says so, and how often.
ASK_SECONDS = 5.0
BEHIND_SECONDS = 2.0
SAY_AGAIN_SECONDS = 60.0

# What the subscription is doing.
IDLE = "idle"                 # no socket that receives frames is open
CONNECTING = "connecting"     # being made
SUBSCRIBED = "subscribed"     # standing
DOWN = "down"                 # failed or dropped, to be made again

# Why a socket ended.
SESSION_ENDED = "session"
TOKEN_ENDED = "token"
BEHIND = "behind"
REPLACED = "replaced"
LEFT = "left"

# How a page names a socket, and how many of its earlier ones it may name with a new one.
_LINE = re.compile(r"[0-9a-f]{32}")
LINES_NAMED = 8

_END = object()


def line_of(value):
    """A socket's name as its page gave it, or None for anything else."""
    return value if isinstance(value, str) and _LINE.fullmatch(value) else None


class _Silent(Exception):
    """The subscription's connection answered no ping."""


class _Late:
    """What the log says of how late the messages are."""

    def __init__(self):
        self.said_at = None     # when it last said that they are, None: not since they were on time

    def by(self, seconds, now, answered) -> None:
        """They are ``seconds`` late, or that late at least while the ping is not ``answered``."""
        if seconds >= BEHIND_SECONDS:
            if self.said_at is None or now - self.said_at >= SAY_AGAIN_SECONDS:
                self.said_at = now
                print(f"[WS] Live updates are {seconds:.0f} seconds behind")
        elif answered and self.said_at is not None:
            self.said_at = None
            print("[WS] Live updates have caught up")


class Member:
    """One open socket as its process's hub holds it. The socket's own task sends what next_frame() gives it."""

    def __init__(self, websocket, viewer, claims, refused_outside, line=None, place=None):
        self.websocket = websocket
        self.viewer = viewer
        self.claims = claims
        # A temporary credential's socket receives no frame (socket_frames.frame_for), so it is given none.
        self.receives = not viewer.is_temporary
        self.refused_outside = refused_outside
        self.frames = asyncio.Queue(QUEUE_FRAMES)
        self.why = None
        # Its page's name for it, and its place in the account's number (monitor_feed.slot_key): None once a socket
        # that replaced this one holds the place.
        self.line = line
        self.place = place
        # The task that sends this socket's frames: cancelled when the socket ends, even mid-send.
        self.sender = None
        # When the socket's token ends, by the wall clock (None: never), and the loop's timer set for it.
        self.ends_at = None
        self.timer = None

    @property
    def close_code(self) -> int:
        return {BEHIND: CLOSE_BEHIND, SESSION_ENDED: CLOSE_SESSION_ENDED}.get(self.why, CLOSE_NORMAL)

    def offer(self, frame) -> None:
        if self.why is not None:
            return
        try:
            self.frames.put_nowait(frame)
        except asyncio.QueueFull:
            print("[WS] a live socket fell too far behind its frames; closing it")
            self.end(BEHIND)

    async def next_frame(self):
        """The next frame to send, or None once the socket is to close."""
        frame = await self.frames.get()
        return None if frame is _END else frame

    def end(self, why) -> None:
        """The socket is to close (the first reason given stands). What is still queued is not sent."""
        if self.why is not None:
            return
        self.why = why
        while not self.frames.empty():
            self.frames.get_nowait()
        self.frames.put_nowait(_END)
        if self.sender is not None and not self.sender.done():
            self.sender.cancel()


class Hub:
    """The live sockets of one event loop (a server process has one), their subscription and their session check.

    ``sessions_ended(claims_list) -> [bool]``: for each socket's claims, whether its session no longer stands (failing
    open as a whole, never raising). ``sees_activity(user_id, is_temporary, refused) -> bool``: a socket's Activity
    right. ``judge_outside(websocket) -> bool``: whether the socket is outside the administration's narrowing now.
    The first two run in the hub's own thread; ``judge_outside`` on the loop, as before."""

    def __init__(self, loop, *, sessions_ended, sees_activity, judge_outside, connect=None):
        self.loop = loop
        self._sessions_ended = sessions_ended
        self._sees_activity = sees_activity
        self._judge_outside = judge_outside
        self._connect = connect
        self._members = {}            # every open socket (a dict for its order)
        self._receiving = {}          # those that receive frames
        self._by_account = {}         # the same ones, by the account whose they are
        self._state = IDLE
        self._attempts = 0            # subscriptions tried to their end, made or failed
        self._changed = asyncio.Event()
        self._wake = asyncio.Event()
        self._reader = None
        # Readers cancelled whose subscription may still be closing: the next reader waits for every one of them.
        self._closing = set()
        self._checker = None
        self._executor = None
        # What the checks did, for the report and the tests.
        self.checks = 0
        self.last_check_seconds = 0.0
        self.connections_made = 0

    # --- sockets ---------------------------------------------------------------------------------------------------

    def join(self, websocket, viewer, *, session_token, user_id, is_temporary, refused_outside, ends_at=None,
             line=None, place=None):
        claims = {"sub": str(user_id), "session_token": session_token, "is_temporary": bool(is_temporary)}
        member = Member(websocket, viewer, claims, refused_outside, line_of(line), place)
        self._members[member] = True
        if member.receives:
            self._receiving[member] = True
            self._by_account.setdefault(str(viewer.user_id), {})[member] = True
            if self._reader is None:
                self._reader = self.loop.create_task(self._read(set(self._closing)))
        if self._checker is None:
            self._checker = self.loop.create_task(self._check())
        if ends_at:
            # The loop's timer closes the socket at once at its token's end; its clock does not count a host's sleep,
            # so each check also compares the wall clock with ends_at (_check_once).
            member.ends_at = float(ends_at)
            member.timer = self.loop.call_later(max(0.0, member.ends_at - time.time()), member.end, TOKEN_ENDED)
        return member

    def take_over(self, lines, place) -> bool:
        """End the sockets of ``place`` that a page names as the ones its new socket replaces. True: the new one has the
        place of one of them, which is not given back; any other's is, by its own end."""
        named = {line_of(value) for value in lines[:LINES_NAMED]} - {None} if isinstance(lines, list) else set()
        got = False
        for member in list(self._members) if named else ():
            if member.line in named and member.why is None and member.place is not None and member.place == place:
                if not got:
                    got, member.place = True, None
                member.end(REPLACED)
        return got

    def leave(self, member) -> None:
        if self._members.pop(member, None) is None:
            return
        if self._receiving.pop(member, None):
            account = str(member.viewer.user_id)
            theirs = self._by_account[account]
            del theirs[member]
            if not theirs:
                del self._by_account[account]
        if member.timer is not None:
            member.timer.cancel()
        member.end(LEFT)
        if not self._receiving and self._reader is not None:
            reader, self._reader = self._reader, None
            reader.cancel()
            self._closing.add(reader)
            reader.add_done_callback(self._closing.discard)
            # Closing from now: a socket that joins meanwhile waits for the next subscription (subscribed()).
            self._set_state(IDLE)
        if not self._members and self._checker is not None:
            self._checker.cancel()
            self._checker = None

    async def subscribed(self, timeout=None) -> bool:
        """Whether the subscription stands, for a socket that receives frames and has just joined: at once when it
        does; otherwise after the attempt being made, or the next one (hurried, see RETRY_FLOOR_SECONDS), has ended,
        at most ``timeout`` (READY_WAIT_SECONDS) later. False: the socket is refused as one that could not subscribe."""
        if self._state == SUBSCRIBED:
            return True
        deadline = self.loop.time() + (READY_WAIT_SECONDS if timeout is None else timeout)
        attempts = self._attempts
        self._wake.set()
        while self._state != SUBSCRIBED:
            if self._attempts > attempts and self._state != CONNECTING:
                return False
            left = deadline - self.loop.time()
            if left <= 0:
                return False
            try:
                await asyncio.wait_for(self._changed.wait(), left)
            except asyncio.TimeoutError:
                return False
        return True

    def stats(self) -> dict:
        return {"open": len(self._members), "receiving": len(self._receiving), "subscription": self._state}

    async def stop(self) -> None:
        """The server stops: every socket ends, and the subscription and the check with them."""
        for member in list(self._members):
            member.end(LEFT)
        tasks = [t for t in (self._reader, self._checker, *self._closing) if t is not None]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.wait(tasks)
        self._reader = self._checker = None
        self._closing.clear()
        if self._executor is not None:
            self._executor.shutdown(wait=False)
            self._executor = None

    # --- the subscription ------------------------------------------------------------------------------------------

    def _set_state(self, state, finished=False) -> None:
        self._state = state
        if finished:
            self._attempts += 1
        changed, self._changed = self._changed, asyncio.Event()
        changed.set()

    def _client(self):
        if self._connect is not None:
            return self._connect()
        from app.core import database
        return database.live_feed_redis()

    async def _read(self, before):
        # The subscription of every earlier reader is closed before this one makes its own: never two at once, and
        # never an earlier reader's end marking this one's subscription idle. Every one, not only the last: a reader
        # cancelled while it waits ends at once, with the one it waited for still closing.
        closing = {task for task in before if not task.done()}
        if closing:
            await asyncio.wait(closing)
        delay = RETRY_FIRST_SECONDS
        was_down = False
        try:
            while True:
                self._wake.clear()
                tried_at = self.loop.time()
                self._set_state(CONNECTING)
                client = pubsub = None
                failure = None
                try:
                    client = self._client()
                    self.connections_made += 1
                    pubsub = client.pubsub()
                    await self._subscribe(pubsub)
                    self._set_state(SUBSCRIBED, finished=True)
                    if was_down:
                        print("[WS] the live sockets' subscription stands again")
                        self._catch_up()
                    was_down = False
                    delay = RETRY_FIRST_SECONDS
                    await self._listen(pubsub)
                except asyncio.CancelledError:
                    raise
                except Exception as e:  # noqa: BLE001 -- any failure: close, pause and try again
                    failure = e
                finally:
                    await _close_quietly(pubsub, client)
                if not was_down:
                    print(f"[WS] the live sockets' subscription failed ({type(failure).__name__}); "
                          "making it again")
                was_down = True
                self._set_state(DOWN, finished=self._state == CONNECTING)
                await self._pause(delay * (0.5 + random.random() / 2), tried_at)
                delay = min(delay * 2, RETRY_MAX_SECONDS)
        finally:
            self._set_state(IDLE)

    async def _subscribe(self, pubsub) -> None:
        """Subscribe, and wait until Redis has confirmed every channel."""
        await pubsub.subscribe(*socket_frames.CHANNELS)
        wanted = set(socket_frames.CHANNELS)
        confirmed = set()
        deadline = self.loop.time() + SUBSCRIBE_SECONDS
        while confirmed != wanted:
            left = deadline - self.loop.time()
            if left <= 0:
                raise TimeoutError("the subscription was not confirmed")
            message = await pubsub.get_message(timeout=min(left, READ_SECONDS))
            if not message:
                continue
            if message.get("type") == "subscribe":
                confirmed.add(_text(message.get("channel")))
            elif message.get("type") == "message":
                self._fan_out(_text(message.get("channel")), message.get("data"))

    async def _listen(self, pubsub) -> None:
        """Read until the connection fails (raises)."""
        heard = answered = turn = self.loop.time()
        pinged = None           # when the ping was sent that has no answer yet
        taken = 0
        late = _Late()
        while True:
            message = await pubsub.get_message(timeout=READ_SECONDS)
            now = self.loop.time()
            if message:
                heard = now
                if message.get("type") == "pong" and pinged is not None:
                    late.by(now - pinged, now, True)
                    answered, pinged = now, None
            elif pinged is not None and now - max(heard, pinged) > PONG_WITHIN_SECONDS:
                raise _Silent("no answer to a ping")
            if pinged is not None:
                late.by(now - pinged, now, False)
            elif now - answered > ASK_SECONDS if message else now - heard > PING_AFTER_SECONDS:
                await pubsub.ping()
                pinged = now
            if message and message.get("type") == "message":
                self._fan_out(_text(message.get("channel")), message.get("data"))
                taken += 1
                # A read of messages already received does not wait, so a burst of them would be forwarded in one
                # stretch: the loop's other work, the sockets' own sending among it, has its turn in between.
                if taken >= TAKE_MESSAGES or self.loop.time() - turn >= TAKE_SECONDS:
                    await asyncio.sleep(0)
                    taken, turn = 0, self.loop.time()

    async def _pause(self, seconds, tried_at) -> None:
        """Wait ``seconds``, or until a socket waits for the subscription, but RETRY_FLOOR_SECONDS since the last try
        at least."""
        try:
            await asyncio.wait_for(self._wake.wait(), seconds)
        except asyncio.TimeoutError:
            return
        floor = tried_at + RETRY_FLOOR_SECONDS - self.loop.time()
        if floor > 0:
            await asyncio.sleep(floor)

    def _catch_up(self) -> None:
        """The subscription stands again after it was down: to every socket that receives frames, one frame that
        carries nothing (socket_frames.catch_up_for), after which its page fetches again what it shows."""
        for member in list(self._receiving):
            frame = socket_frames.catch_up_for(member.viewer)
            if frame is not None:
                member.offer(frame)

    def _fan_out(self, channel, raw) -> None:
        """One published message, to the sockets of the accounts it names, or to every one that receives frames where it
        names none; each as frame_for gives it to that socket."""
        try:
            accounts, data = socket_frames.opened(channel, json.loads(raw))
        except (TypeError, ValueError):
            print("[WS] a published message that is not JSON was forwarded to no socket")
            return
        if accounts is None:
            asked = list(self._receiving)
        else:
            asked = [member for account in accounts for member in self._by_account.get(account, ())]
        for member in asked:
            try:
                frame = socket_frames.frame_for(member.viewer, channel, data)
            except Exception:  # noqa: BLE001 -- a message the rule cannot read reaches nobody
                continue
            if frame is not None:
                member.offer(frame)

    # --- the session check -----------------------------------------------------------------------------------------

    def _pool(self):
        if self._executor is None:
            self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="live-socket-check")
        return self._executor

    async def _check(self):
        """Every CHECK_SECONDS, from the end of one wait to the end of the next: a check that takes longer delays the
        next, never runs beside it."""
        due = self.loop.time() + CHECK_SECONDS
        while True:
            await asyncio.sleep(max(0.0, due - self.loop.time()))
            due = self.loop.time() + CHECK_SECONDS
            started = time.monotonic()
            try:
                await self._check_once()
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 -- a check that fails keeps every socket; the next one asks again
                print(f"[WS] the live sockets' session check failed (ignored): {type(e).__name__}")
            finally:
                self.last_check_seconds = time.monotonic() - started

    async def _check_once(self):
        # A token ends by the wall clock. The timer set at join runs on the loop's clock, which does not count a
        # host's sleep (or a clock stepped forward), so the wall clock is read again here: such a socket closes at the
        # next check at the latest.
        now = time.time()
        for m in list(self._members):
            if m.why is None and m.ends_at is not None and now >= m.ends_at:
                m.end(TOKEN_ENDED)
        members = [m for m in self._members if m.why is None]
        if not members:
            return
        ended = await self.loop.run_in_executor(self._pool(), self._ended, [m.claims for m in members])
        # The sessions found ended close first, so no Activity right asked below (however long it takes, or if it
        # fails) holds them open.
        for m, gone in zip(members, ended):
            if gone and m in self._members and m.why is None:
                print("[WS] session revoked/terminated; closing live socket")
                m.end(SESSION_ENDED)
        # The Activity right is asked again for a socket that still has it, judged again by the narrowing in force
        # now; once outside, it stays outside.
        viewers = [m for m in members if m.why is None and m.viewer.sees_activity]
        for m in viewers:
            m.refused_outside = m.refused_outside or self._outside(m.websocket)
        keys = list(dict.fromkeys(_viewer_key(m) for m in viewers))
        if keys:
            sees = await self.loop.run_in_executor(self._pool(), self._rights, keys)
            for m in viewers:
                if m.why is None and m.viewer.sees_activity and not sees.get(_viewer_key(m), False):
                    m.viewer = m.viewer._replace(sees_activity=False)
        self.checks += 1

    def _outside(self, websocket) -> bool:
        """Whether the socket is outside the administration's narrowing now; outside when it cannot be judged."""
        try:
            return bool(self._judge_outside(websocket))
        except Exception:  # noqa: BLE001 -- the Activity right fails closed
            return True

    def _ended(self, claims_list):
        """In the hub's thread: for each socket's claims, whether its session ended."""
        ended = list(self._sessions_ended(claims_list))
        if len(ended) != len(claims_list):
            raise ValueError("the session check answered for another number of sockets")
        return ended

    def _rights(self, keys):
        """In the hub's thread: the Activity right of each account that still has it. A right that cannot be asked is
        no right (that account's sockets lose the signal; the others' answers stand)."""
        sees = {}
        for key in keys:
            try:
                sees[key] = bool(self._sees_activity(*key))
            except Exception as e:  # noqa: BLE001 -- the Activity right fails closed, for that account only
                print(f"[WS] a live socket's Activity right could not be asked (no signal): {type(e).__name__}")
                sees[key] = False
        return sees


def _viewer_key(member):
    return member.claims["sub"], member.claims["is_temporary"], member.refused_outside


def _text(value):
    return value.decode("utf-8", "replace") if isinstance(value, (bytes, bytearray)) else value


async def _close_quietly(pubsub, client) -> None:
    for thing in (pubsub, client):
        close = getattr(thing, "aclose", None)
        if close is None:
            continue
        try:
            await asyncio.wait_for(close(), 2.0)
        except Exception:  # noqa: BLE001 -- a connection that will not close cleanly is dropped
            pass


# The hub of each event loop: a server process has one loop, and so one hub.
_hubs = weakref.WeakKeyDictionary()


def for_this_loop(**hooks) -> Hub:
    """The running loop's hub, made with ``hooks`` (see Hub) at its first socket."""
    loop = asyncio.get_running_loop()
    hub = _hubs.get(loop)
    if hub is None:
        hub = _hubs[loop] = Hub(loop, **hooks)
    return hub


def take_over(lines, place) -> bool:
    """Hub.take_over for the running loop's hub, which there is none of before the first socket."""
    hub = _hubs.get(asyncio.get_running_loop())
    return hub is not None and hub.take_over(lines, place)


def stats() -> dict:
    """How many sockets this process holds open, how many of them receive frames, and what the subscription is doing:
    for the monitoring metrics."""
    try:
        hub = _hubs.get(asyncio.get_running_loop())
    except RuntimeError:
        hub = None
    return hub.stats() if hub is not None else {"open": 0, "receiving": 0, "subscription": IDLE}


def others_here(account) -> bool:
    """Whether a tab of anybody but ``account`` is open on this process: every signed-in tab holds a socket. A program
    that signs in without the web app holds none."""
    hub = _hubs.get(asyncio.get_running_loop())
    return hub is not None and any(member.claims["sub"] != str(account) for member in hub._members)


def listening() -> int:
    """How many subscriptions this process has now: what Redis must count at least."""
    return sum(1 for hub in list(_hubs.values()) if hub.stats()["subscription"] == SUBSCRIBED)


async def stop() -> None:
    """The server stops: the running loop's hub ends its sockets, its subscription and its check."""
    hub = _hubs.pop(asyncio.get_running_loop(), None)
    if hub is not None:
        await hub.stop()
