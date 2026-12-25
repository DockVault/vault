"""What a connection may cost before the application sees a request on it.

Every limit the application has (app/core/body_limit.py, the rate limits, the sign-in's) starts once a request's head
is whole. uvicorn, below it, had four things without an end: how long a head may be, how many requests one read may
bring, how many connections there may be, and how long one may stay without a word. Each of them cost memory, or the
files the process may open, for anyone who can reach the port. RequestGuard is uvicorn's own protocol with these
bounds, and Door stands before it, so that a TLS handshake that never ends counts too (server_options puts both in
place, for the web server and for the administration's own process).

One connection:

- A request's head, its first line and headers together, is at most HEAD_LIMIT bytes and HEAD_LINES lines (nginx
  takes 32 KiB as shipped, Apache 100 lines). Over it the answer is 431 and the connection is closed. The same count
  runs on for what comes between the pieces of a body sent in chunks and for the lines after it.
- A head is whole within HEAD_SECONDS, counted from the connection's start or the head's first byte, and a TLS
  handshake within HANDSHAKE_SECONDS, which a telephone on a poor line may need: past it the connection is closed.
- One request is answered at a time. The next one is read only as far as its headers, and what comes after it stays
  unread until its turn (no browser and no common proxy sends a second request before the first one's answer).
- An answer waits in memory for its reader up to WRITE_BUFFER, with TLS as without it, and goes there in pieces of
  ANSWER_PIECE at most: a file of a vault comes 5 MiB at a time, and two of those would wait with TLS.
- Where the answer comes before the request's body is whole (a refusal, often), what came of the body is let go, and
  the connection is closed once the rest stops coming. The client has the answer by then: closed while it still sends,
  it could lose it. A body sent in chunks does not say how long it is, so its rest may go on, but not as chunks of a
  few bytes each.
- A body in small chunks is the one thing that takes far more work than it has bytes. It is read for TURN_SECONDS at a
  time, and then the others have their turn.

All of them together (Connections): as many have a place as the memory and the open files this process may have leave
room for (it raises its own limit on open files first). One that comes and finds no place waits for one: it is
accepted, but no more than its first words are read and it has no TLS yet, so it costs a few KiB instead of a few
hundred. A browser opens six connections at once and shows a page without its files if one of them is ended, and sees
no difference in one that is answered two seconds later. Room is made for those that wait, one for one, in this order:

  1. one that has sent nothing at all for JUST_NOW_SECONDS, or opened a WebSocket and said nothing on it;
  2. one that keeps a request open without going on with it: a body that comes too slowly, or the rest of one that was
     answered already, and a reader that takes nothing or hardly anything (stands_still);
  3. one whose requests have all been answered for JUST_NOW_SECONDS, and the answers taken: a browser sends its next one
     on a new connection;
  4. one that has begun its TLS handshake and is not through with it after BEGUN_SECONDS: a telephone on a poor line
     takes longer than JUST_NOW_SECONDS;
  5. one of the second kind that has only paused, where its address holds half of all places.

Within each, those of the address that holds the most places first, then the oldest. Never one that came just now, nor
one that has sent something that was not read yet, nor one that is being answered and goes on.

A place is given back when the system has let go of what was written, which may be long after the connection was closed
here (_Rest): it holds that until the other side has taken it, so a stranger who reads nothing could have it hold as
much as they like. Where one is ended for another, the system lets go at once.

The line has an end (line_for) and is served one address after the other, the ones that have said something first: a
place is given to the others only while there are free ones. When it is full, the address with the most in it loses one
that has said nothing, else its last. Nobody waits longer than LINE_SECONDS.

One address has three quarters of all places at most, so that others find one whatever it does; more of it wait, and
room for those is made among its own. The address of a trusted proxy or of this container's gateway stands for
everybody behind it, so it says nothing and does not count.

The container's own question whether the vault is up (app/core/healthcheck.py) comes over loopback and always finds a
place: OWN_PLACES of those come on top of all the others. A full house is not a vault that is down.

The number of places is made for one password check beside them. While so little memory is free that the checks which
may run at once might soon not fit (_connections_here), there are only as many places as leave room for all of those,
one address gets no more than TIGHT, its open pages apart, and what is over goes in the order above. Then, and somewhat
before, the system holds no more than NARROW for each, whatever it would hold otherwise for one that was fast and
stopped.

What a person may have noticed is in the log: a line once somebody has waited NOTICED_SECONDS or was turned away, and
then each minute how many had to wait, how long, who was ended for them and who was turned away (_Told).

This leans on uvicorn's own class. tests/test_request_guard.py says loudly when a new uvicorn changes what it leans on.
"""
import asyncio
import collections
import heapq
import ipaddress
import logging
import os
import socket
import struct
import time
from functools import lru_cache, partial
from typing import Optional

from uvicorn.protocols.http.flow_control import FlowControl
from uvicorn.protocols.http.httptools_impl import STATUS_LINE, HttpToolsProtocol

KiB = 1024
MiB = 1024 * KiB

HEAD_LIMIT = 32 * KiB
HEAD_LINES = 128
HEAD_SECONDS = 30.0
HANDSHAKE_SECONDS = 60.0            # uvloop's own,
GOODBYE_SECONDS = 30.0              # and so is this: how long TLS waits for the other side's last word
LEAVE_SECONDS = 1.0
# How long a connection may wait for its next request: longer than the proxies before it keep one (nginx 60 s, Traefik
# and cloudflared 90, Caddy 120). Whoever sends a request in the moment the other side closes gets no answer to it, and
# a proxy cannot send one with a body again: the person gets a 502 for a save the vault never saw.
IDLE_SECONDS = 130
# Less than one piece of an answer (64 KiB), so that one waits here and not two; below TLS as much again.
WRITE_BUFFER = 32 * KiB
ANSWER_PIECE = 256 * KiB
SIP = 64 * KiB                    # what is read of a connection with TLS at once. No more is read while so much
UNREAD = 32 * KiB                 # stands there undeciphered: two of its records, for a part of one would wait for ever
SIPS_FROM = 8                     # and it is so once there are this many; for a few, uvloop's own way is less work
# The parser is given no more than this at once, but for a body whose length is known.
PIECE = 16 * KiB
# Every head ends with these four bytes, and so does every body sent in chunks: the parser refuses any other line end.
END = b"\r\n\r\n"
# In a body sent in chunks, whose bytes may hold those four anywhere, they are looked for only from here on.
IN_CHUNKS = 256
CHUNKS_PIECE = 4 * KiB
TURN_SECONDS = 0.002

# What one connection may hold with TLS while it is served: its buffers, the head or the short body on its way, the
# answer that waits, the file it is read from. Measured on a container of 512 MiB with all of its places taken: 350 KiB
# for a body that is refused or not whole, 640 for a reader that reads nothing, what the system holds for it included;
# an open page's WebSocket 75, which is why four of those have one place. A piece of an upload on its way holds no more
# than that in this process, by SIP, UNREAD and upload_chunk_crypto.HELD_BY_A_PIECE: a test adds them up. What the first
# few (SIPS_FROM) hold beyond it is less than SHORT_BEFORE keeps free.
PER_CONNECTION = 640 * KiB
SOCKETS_A_PLACE = 4
LEAST, MOST = 64, 4096
TIGHT = 24
OWN_PLACES = 4                    # beside all the others, for what comes over loopback
# Memory is short this much before a password check might not fit: what a crowd took is not given back at once.
SHORT_BEFORE = 16 * MiB
FREE_FOR_SECONDS = 0.2           # how long the answer to how much is free is kept,
WATCHED_FROM = 8                  # and how many connections there are before it is asked again and again
# What the system may hold for a connection each way while memory is short or soon will be; it counts twice as much.
# Left alone it goes up to 4 MiB for what a reader that was fast does not take, and further for what was sent and is not
# read yet. What it holds already it keeps, so this begins while there is room for it, and at once when more than half
# of all places are taken: what so many send stands there before memory is seen to be short.
NARROW = 64 * KiB
NARROW_FOR_SECONDS = 5.0          # and so long after it was short
SO_BUF_LOCK = 72                  # Linux since 5.14: the system decides again. Before, it gets
WIDE = 4 * MiB                    # as much as one may ask for, which the system cuts to 416 KiB as a rule
FILES_KEPT = 256                  # files left for storage, the database, Redis and the log
FILES_WANTED = 4 * MOST

# uvloop takes one new connection from a listening socket each time it comes round, however many wait there. While it has
# much to do a round takes long, and a sign-in, or the container's question whether the vault is up, would stand behind
# all the others that came, where nothing here knows of it. So the web server listens this often on the same socket and
# takes as many each time. More than two gained nothing measurable for people at work, and each makes a round longer for
# whoever is connected already. asyncio's own loop takes all of them and listens once.
LISTENERS = 2

JUST_NOW_SECONDS = 2.0
BEGUN_SECONDS = 10.0              # a TLS handshake that has begun does not go for another before
STILL_SECONDS = 30.0              # a reader that took nothing for this long,
STILL_OF_MANY_SECONDS = 5.0       # and one of an address that holds half of all places,
STILL_OF_BOTH_SECONDS = 2.0       # or half of the few that one address may have while memory is short
LOOK_SECONDS = 1.0                # whether it takes anything is looked at this often
REST_STILL_SECONDS = 60.0         # what the system holds of a closed connection goes when nothing was taken so long
SLOW_AFTER_SECONDS = 10.0         # how fast a body comes or a reader takes is not looked at before; no more of a body
SLOW_BYTES_A_SECOND = 1 * KiB     # for as long is a stop, and so is less than this
SLOW_WITHIN_SECONDS = 60.0        # a reader's: what it took longer ago does not count
REST_SECONDS = 5.0                # the rest of a body that was answered already is looked at this often
SAY_AGAIN_SECONDS = 60.0
NOTICED_SECONDS = 1.0             # nobody sees a shorter wait: places that are all taken by idle ones are no trouble

# Those that wait. One costs 7 KiB, and what its other side sends before it is read: that together has a bound.
LINE = 1024                       # more than two hundred people who come within a minute
LINE_BYTES = 4 * MiB
# While somebody waits, or it is NARROW for all, the system takes this much from a new connection before anything is read
# of it, and not 128 KiB: up to two thousand may stand there of which this process does not know yet. An upload over a
# long line takes a second or two longer to come to its speed, so it is not so all the time.
NEW_NARROW = 8 * KiB
EARLY = 2 * KiB                   # a browser's first word in TLS is 1.8 KiB
LINE_SECONDS = 60.0               # a browser gives up by itself after 30, other programs later or never
LINE_LOOK_SECONDS = 0.2           # whether there is room for them is looked at this often,
LINE_PAUSE_SECONDS = 0.05         # and when a place is given back, but never sooner than this after the last time

logger = logging.getLogger("uvicorn.error")


# ---- how many ----------------------------------------------------------------------------------------------------

def most_for(limit: Optional[int], taken: int, files: Optional[int]) -> int:
    """How many connections have a place with ``limit`` bytes, ``taken`` of them spoken for, and ``files`` for them
    (None: unknown)."""
    most = MOST if limit is None else max(LEAST, min(MOST, (limit - taken) // PER_CONNECTION))
    return most if files is None else max(1, min(most, files))


def line_for(files: Optional[int]) -> int:
    """How many may wait, of ``files`` for them and for those that have a place (None: unknown)."""
    return LINE if files is None else max(1, min(LINE, files // 4))


def _files() -> Optional[int]:
    """The files there are for connections. The process's own limit is raised first, as far as it may be: in a
    container it is 1,024 as a rule, and the one it may be raised to is far higher."""
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        endless = resource.RLIM_INFINITY
        if soft != endless and soft < FILES_WANTED:
            wanted = FILES_WANTED if hard == endless else min(hard, FILES_WANTED)
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
                soft = wanted
            except (OSError, ValueError):
                pass
        # However few there are, the larger part of them is for connections.
        return None if soft == endless else max(soft - FILES_KEPT, soft // 2)
    except (ImportError, OSError, ValueError):
        return None


@lru_cache(maxsize=1024)
def _source(host: str) -> Optional[str]:
    """What an address is counted under; None where it stands for many people."""
    from app.core import net_utils
    from app.core.sign_in_lockout import source_of
    if net_utils.stands_for_many(host):
        return None
    return source_of(host)


@lru_cache(maxsize=1024)
def _is_loopback(host: str) -> bool:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (getattr(address, "ipv4_mapped", None) or address).is_loopback


class Place:
    """One connection, from its accept to its end."""
    __slots__ = ("raw", "source", "since", "http", "sips", "_book", "_over", "_dropped")

    def __init__(self, book, raw, source, now):
        self.raw, self.source, self.since, self.http, self._book = raw, source, now, None, book
        self.sips = len(book.places) >= SIPS_FROM
        self._over = self._dropped = False

    def gone(self) -> None:
        """The connection is over, and its socket about to be closed (or closed, where this was said before)."""
        if self._over:
            return
        self._over = True
        rest = None if self._dropped else _Rest.of(self)
        if rest is None:
            self._book.leave(self)
        else:
            self._book.closed(self, rest)

    def end(self) -> None:
        """Ends it at once. What the other side has not taken by now is dropped, and it is told."""
        if isinstance(self.http, _Rest):
            self.http.end()
            return
        self._dropped = True
        if _left(self.raw):
            own = _own(self.raw)
            if own is not None:
                _drop(own)
        self.raw.abort()

    def asked(self) -> None:
        """Its first request has come."""
        self._book.silent.discard(self)

    def head_too_large(self, size: int, lines: int) -> None:
        self._book.told.too_large(size, lines, self.source)

    def upgraded(self) -> None:
        if self in self._book.places:
            self._book.sockets.add(self)


class Connections:
    """The connections of this process: who has a place, who waits for one, and who goes for them. ``most``: how many
    have a place; ``files``: how many there may be at all, open pages included (None: no matter); ``little_free``:
    says whether memory is short, or "soon"; ``fewest``: how many have a place while it is; ``line``: how many wait;
    ``own``: how many of loopback have a place beside them; ``later``: calls something after so many seconds.

    Whatever goes wrong while one connection is looked at, ended or let in costs that one its place, or its place in
    the line, and is logged; the others are served all the same (_alone).

    What comes and waits is a Door: ``source``, what its address is counted under, ``loopback``, whether it is that,
    ``raw``, its transport, ``early``, what was read of it, ``go(place)`` and ``turned_away()``."""

    def __init__(self, most: int, files: Optional[int] = None, little_free=None, clock=time.monotonic, *,
                 fewest: Optional[int] = None, line: int = LINE, own: int = 0, later=None):
        self.most, self.files, self.little_free, self.clock = most, files, little_free, clock
        self.fewest, self.may_wait = most if fewest is None else min(fewest, most), line
        self.later = later or (lambda seconds, call: asyncio.get_running_loop().call_later(seconds, call))
        self.tight, self._asked, self._narrow_until = False, None, None
        self.may_be_own, self.own = own, set()          # places beside the others, see OWN_PLACES
        self.places = set()
        self.silent = set()               # those of them that have sent no request yet
        self.sockets = set()              # and those that are a WebSocket now
        self.of = collections.Counter()
        self.line = collections.OrderedDict()       # address -> its doors as they came; the next address first
        self.waiting = 0
        self.told = _Told(self)
        self._timer, self._timer_at, self._served = None, 0.0, float("-inf")
        self._serving, self._can_go = False, {}
        self.listening, self._new_narrow = [], False        # what new ones come from, see NEW_NARROW

    # who comes and goes

    def come(self, door) -> None:
        """The door has its place at once, or stands in the line."""
        self._ask_what_is_free()
        if len(self.own) < self.may_be_own and door.loopback:
            self._alone(door, self._give, door, True)
            return
        if door.source not in self.line and not self._full() and not self._too_many_of(door.source):
            self._alone(door, self._give, door)     # whoever waits now waits for a place of its own address
            return
        door.came, door.sent = self.clock(), 0
        self.line.setdefault(door.source, []).append(door)
        self.waiting += 1
        self.told.waits()
        if self.waiting > self.may_wait:
            self._lose_one(door.source)
        self._look_again()
        self._how_new_ones_start()

    def has_come(self) -> None:
        """Somebody who waits has sent something."""
        self._look_again()

    def _give(self, door, own: bool = False) -> None:
        place = Place(self, door.raw, None if own else door.source, self.clock())
        self.places.add(place)
        if own:
            self.own.add(place)
        self.silent.add(place)
        if place.source is not None:
            self.of[place.source] += 1
        if len(self.places) >= WATCHED_FROM:
            self._look_again(LINE_LOOK_SECONDS)
        if self._narrow_until is not None:
            _buffers(door.raw, NARROW)
        door.go(place)

    def leave(self, place: Place) -> None:
        place.http = None
        if place not in self.places:
            return
        self.places.discard(place)
        self.own.discard(place)
        self.silent.discard(place)
        self.sockets.discard(place)
        if place.source is not None:
            self.of[place.source] -= 1
            if self.of[place.source] <= 0:
                del self.of[place.source]
        if self.line:
            self._look_again()

    def left_the_line(self, door) -> bool:
        """The door waits no longer. False: it did not."""
        doors = self.line.get(door.source, ())
        if door not in doors:
            return False
        doors.remove(door)
        self.waiting -= 1
        if not doors:
            del self.line[door.source]
        return True

    def closed(self, place: Place, rest) -> None:
        """The place stays taken for what the system still holds."""
        self.silent.discard(place)
        self.sockets.discard(place)
        if place in self.places:
            place.http = rest

    # how many

    def _ask_what_is_free(self) -> None:
        now, many = self.clock(), self._many()
        if self.little_free is None or (self._asked is not None and now - self._asked < FREE_FOR_SECONDS
                                        and (not many or self._narrow_until is not None)):
            return
        self._asked = now
        try:
            short = self.little_free()
        except Exception as wrong:
            self.told.went_wrong(wrong, "How much memory is free could not be read.")
            return                      # what was known goes on
        self.tight, was = short is True, self._narrow_until is not None
        if short or many:
            self._narrow_until = now + NARROW_FOR_SECONDS
        elif was and now >= self._narrow_until:
            self._narrow_until = None
        if was != (self._narrow_until is not None):
            for place in list(self.places):
                self._alone(place, _buffers, place.raw, None if was else NARROW)

    def _many(self) -> bool:
        """Whether more than half of all places are taken."""
        places = len(self.places)
        return (places >= WATCHED_FROM and 2 * places > self.most
                and 2 * self._taken(places, self._open_pages(self.sockets)) > self.most)

    def _how_new_ones_start(self) -> None:
        narrow = bool(self.line) or self._narrow_until is not None
        if narrow != self._new_narrow:
            self._new_narrow = narrow
            for one in self.listening:
                one.narrow(narrow)

    def _at_most(self) -> int:
        return self.fewest if self.tight else self.most

    def _over(self) -> int:
        """How many have a place and more than there are."""
        places = len(self.places) - len(self.own)
        if places < self.fewest:
            return -1
        over = self._taken(places, self._open_pages(self.sockets - self.own)) - self._at_most()
        return over if self.files is None else max(over, places - self.files)

    def _full(self) -> bool:
        return self._over() >= 0

    def _too_many_of(self, source: Optional[str]) -> int:
        """How many of this address would have to go for one more of it."""
        most, places = self._at_most() - self._at_most() // 4, self.of.get(source, 0)
        if source is None or places < min(most, TIGHT):
            return 0
        open_pages = self._open_pages(place for place in self.sockets if place.source == source)
        too_many = self._taken(places, open_pages) - most + 1
        return max(0, too_many, places - open_pages - TIGHT + 1 if self.tight else 0)

    def _open_pages(self, sockets) -> int:
        return sum(1 for place in list(sockets) if self._alone(place, lambda: place.http.spoke()))

    @staticmethod
    def _taken(places: int, open_pages: int) -> int:
        return places - open_pages + open_pages // SOCKETS_A_PLACE

    # the line

    def _look_again(self, after: float = 0.0) -> None:
        """The line is looked at in so many seconds, or sooner; never twice within LINE_PAUSE_SECONDS."""
        if self._serving:
            return
        now = self.clock()
        at = max(now + after, self._served + LINE_PAUSE_SECONDS)
        if self._timer is not None:
            if self._timer_at <= at:
                return
            self._timer.cancel()
        self._timer, self._timer_at = self.later(at - now, self.serve), at

    def serve(self) -> None:
        """Gives those that wait the places there are, and makes room for the ones that have said something."""
        self._timer, self._served, self._serving = None, self.clock(), True
        try:
            self._ask_what_is_free()
            if self.tight and self._over() > 0:
                self._make_room(self._over())
            self._look_at_the_line()
            sources = collections.deque(self.line)
            while sources:
                source = sources.popleft()
                door = self._next_of(source)
                if door is None:
                    continue
                self.line.move_to_end(source)
                self.left_the_line(door)
                self.told.waited(door)
                self._alone(door, self._give, door)
                if source in self.line:
                    sources.append(source)
        except Exception as wrong:
            self.told.went_wrong(wrong, "The connections that wait could not all be looked at. It is tried again.")
        finally:
            self._serving = False
            self._can_go.clear()
            if self.line or self._narrow_until is not None or len(self.places) >= WATCHED_FROM:
                self._look_again(LINE_LOOK_SECONDS)
            self._how_new_ones_start()

    def _alone(self, one, step, *of_it):
        """``step`` for ``one`` connection, a Place or a Door. When it raises, that one goes, and it alone (None)."""
        try:
            return step(*of_it)
        except Exception as wrong:
            self.told.went_wrong(wrong)
        its = [one] if isinstance(one, Place) else [] if self.left_the_line(one) else \
            [place for place in self.places if place.raw is one.raw]
        for place in its:
            place._dropped = True           # nothing of it is waited for
        for give_up in (*(partial(self.leave, place) for place in its), one.raw.abort):
            try:
                give_up()
            except Exception:
                pass                        # what went wrong first is in the log
        return None

    def _next_of(self, source: Optional[str]):
        """The door of this address that has its place now, or None."""
        for door in self.line[source]:
            if door.sent:
                return door if self._room_for(source) else None
        # Nothing was said on any of these: they have a place where one is free, and nobody goes for them.
        return None if self._full() or self._too_many_of(source) else self.line[source][0]

    def _room_for(self, source: Optional[str]) -> bool:
        too_many = self._too_many_of(source)
        if too_many:
            self._make_room(too_many, source)
            if self._too_many_of(source):
                return False
        if self._full():
            self._make_room(self._over() + 1)
        return not self._full()

    def _look_at_the_line(self) -> None:
        """What each has sent, and who has waited too long or sent too much for one that waits."""
        now, wait = self.clock(), []
        for door in [door for doors in self.line.values() for door in doors]:
            gone = now - door.came >= LINE_SECONDS or self._alone(door, lambda: door.raw.is_closing())
            if gone:
                self._turn_away(door, "late")
            sent = None if gone is not False else self._alone(door, _sent, door)
            if sent is None:
                continue
            door.sent = sent
            wait.append(door)
            if now - door.came >= NOTICED_SECONDS:
                self.told.noticed(door)
        held = sum(door.sent for door in wait)
        if held > LINE_BYTES:
            wait.sort(key=lambda door: door.sent)
            while held > LINE_BYTES:
                held -= wait[-1].sent
                self._turn_away(wait.pop(), "full")

    def _lose_one(self, source: Optional[str]) -> None:
        """The line is longer than it may be: the address with the most in it, of several the one with the most places,
        loses the one that has said nothing for longest, or else its last."""
        doors = self.line[max(self.line, key=lambda other: (len(self.line[other]), self.of.get(other, 0),
                                                            other == source))]
        silent = next((door for door in doors[:-1] if not door.sent and not _sent(door)), None)
        self._turn_away(silent or doors[-1], "full")

    def _turn_away(self, door, why: str) -> None:
        if self.left_the_line(door):
            self.told.waited(door, why)
            self._alone(door, door.turned_away)

    # who goes

    def _turn(self, place: Place, now: float) -> Optional[int]:
        """When this one goes, 0 first; None: not for another."""
        http, a_while = place.http, now - place.since >= JUST_NOW_SECONDS
        if place in self.silent or place in self.sockets and not http.spoke():
            if not a_while or _unread(place.raw):
                return None
            if http is None and _has_begun(place.raw):          # in its handshake
                return 3 if now - place.since >= BEGUN_SECONDS else None
            return 0
        if http.answered() and (http.unread() or not http.owed()):
            return None if not a_while else 1 if http.unread() else 2 if not _unread(place.raw) else None
        if http.stands_still(now, STILL_SECONDS):
            return 1
        # With little memory free alone this is no shorter: a telephone may pause, and what each may hold is bounded.
        if (2 * self.of.get(place.source, 0) >= (TIGHT if self.tight else self.most)
                and http.stands_still(now, STILL_OF_BOTH_SECONDS if self.tight else STILL_OF_MANY_SECONDS)):
            return 4
        return None

    def _make_room(self, too_many: int, *source) -> None:
        """Ends as many, or as many as may go; of this address only, where one is given."""
        if source not in self._can_go:                  # who may go does not change while the line is served
            now, there = self.clock(), len(self.places)
            turns = ((self._alone(place, self._turn, place, now), place) for place in self.places - self.own
                     if not source or place.source == source[0])
            self._can_go[source] = [(turn, -self.of.get(place.source, 0), place.since, id(place), place)
                                    for turn, place in turns if turn is not None]
            heapq.heapify(self._can_go[source])
            too_many -= there - len(self.places)        # one of these went as it was looked at
        can_go = self._can_go[source]
        while can_go and too_many > 0:
            turn, places, since, number, place = heapq.heappop(can_go)
            if place not in self.places:
                continue
            if -places != self.of.get(place.source, 0):         # some of its address have gone or come meanwhile
                heapq.heappush(can_go, (turn, -self.of.get(place.source, 0), since, number, place))
                continue
            too_many -= 1
            self.told.ends(turn)
            self._alone(place, place.end)
            self.leave(place)


class _Told:
    """What the log says of it: a line when somebody has waited for a while or is refused and nothing was said lately,
    and from then on what each minute brought, until one brings nothing that a person noticed."""

    def __init__(self, book):
        self.book, self._going_on, self._counts = book, set(), False
        self._new()

    def _new(self) -> None:
        self.ended = [0] * 5
        self.came = self.served = self.full = self.late = 0
        self.longest = 0.0
        self.heads, self.largest, self.lines = 0, 0, 0
        self.wrong = 0

    def _something(self) -> None:
        if not self._counts:
            self._counts = True
            self.book.later(SAY_AGAIN_SECONDS, self._minute)

    def ends(self, turn: int) -> None:
        self.ended[turn] += 1
        self._something()

    def waits(self) -> None:
        self.came += 1
        self._something()

    def noticed(self, door) -> None:
        if "line" in self._going_on:
            return
        full = self.book._full()
        if full and self.book.tight:
            why = (f"Little memory is free, and all {self.book.fewest} connections this server has room for then "
                   "are taken")
        elif full:
            why = f"All {self.book.most} connections this server has room for are taken"
        else:
            from app.core.addresses import address_for_record
            why = (f"{address_for_record(door.source) or 'One address'} has {self.book.of.get(door.source, 0)} "
                   "connections, as many as one address may have"
                   f"{' while little memory is free' if self.book.tight else ''}")
        self._begins("%s. New ones wait for a place.", why)

    def waited(self, door, why: Optional[str] = None) -> None:
        self.longest = max(self.longest, self.book.clock() - door.came)
        if why is None:
            self.served += 1
            return
        self.noticed(door)
        if why == "late":
            self.late += 1
        else:
            self.full += 1

    def too_large(self, size: int, lines: int, source: Optional[str]) -> None:
        self.heads, self.largest, self.lines = self.heads + 1, max(self.largest, size), max(self.lines, lines)
        self._begins("A request%s was refused (431): its headers have at least %s. "
                     "At most %d KiB and %d lines are taken.",
                     f" from {source}" if source else "",
                     f"{lines} lines" if size <= HEAD_LIMIT else f"{-(-size // KiB)} KiB",
                     HEAD_LIMIT // KiB, HEAD_LINES, kind="heads")

    def went_wrong(self, wrong: Exception, words: Optional[str] = None) -> None:
        self.wrong += words is None
        self._begins(words or "Something went wrong with a connection. It was ended, and the others go on.",
                     kind=words or "wrong", exc_info=wrong)

    def _begins(self, words: str, *more, kind: str = "line", exc_info=None) -> None:
        self._something()
        if kind not in self._going_on:
            self._going_on.add(kind)
            logger.warning(words, *more, exc_info=exc_info)

    def _minute(self) -> None:
        said, waiting, now = [], self.book.waiting, self.book.clock()
        longest = max((now - door.came for doors in self.book.line.values() for door in doors), default=self.longest)
        longest = max(longest, self.longest)
        if longest >= NOTICED_SECONDS or self.full or self.late or self.ended[1] or self.ended[3] or self.ended[4]:
            if self.came or self.served or waiting:
                said.append(f"{self.came} new connection{_s(self.came)} had to wait for a place, the longest "
                            f"{longest:.1f} s; {self.served} got one and {waiting} still wait")
            for count, words in zip(self.ended, ("had sent no request", "did not go on with their request",
                                                 "had nothing more to do", "had not finished their handshake",
                                                 "had paused, of an address with many,")):
                if count:
                    said.append(f"{count} that {words} {_were(count)} ended for others")
        if self.full:
            said.append(f"{self.full} {_were(self.full)} turned away because too many waited")
        if self.late:
            said.append(f"{self.late} {_were(self.late)} turned away after {LINE_SECONDS:.0f} s of waiting")
        if self.heads:
            said.append(f"{self.heads} request{_s(self.heads)} {_were(self.heads)} refused for the size of their "
                        f"headers (431), the largest with at least {-(-self.largest // KiB)} KiB, the most lines "
                        f"at least {self.lines}")
        if self.wrong:
            said.append(f"something went wrong with {self.wrong}, which {_were(self.wrong)} ended")
        if said:
            logger.warning("Connections in the last minute: %s.", "; ".join(said))
        self._going_on = {"line", "heads", "wrong"} if said else set()
        self._counts = False
        if said or self.came or any(self.ended):
            self._something()
        self._new()


def _s(count: int) -> str:
    return "" if count == 1 else "s"


def _were(count: int) -> str:
    return "was" if count == 1 else "were"


def _connections_here(at_most: int) -> Connections:
    from app.core import forms_in_memory, hash_slots, memory_limit
    turns = hash_slots.turns()
    a_hash, beside = hash_slots.PER_HASH_BYTES, hash_slots.BESIDE_A_HASH_BYTES

    def little_free():
        """Whether the checks that may still begin might not fit; those that run have taken theirs already. "soon" when
        the connections would only have to take half of what the fewest of them may."""
        free = memory_limit.free_now()
        if free is None:
            return False
        free -= (turns.count - turns.running()) * a_hash + beside + SHORT_BEFORE
        return free < 0 or free < fewest * PER_CONNECTION // 2 and "soon"
    files = _files()
    at_rest = hash_slots.at_rest(administration=False) + forms_in_memory.GROWN_SINCE_THE_START + beside
    most = min(at_most, most_for(turns.limit, at_rest + a_hash, files))
    line = line_for(files)
    if files is not None:
        files = max(1, files - line)
        most = min(most, files)
    fewest = most_for(turns.limit, at_rest + turns.count * a_hash, files)
    return Connections(most, files, little_free, line=line, fewest=fewest, own=OWN_PLACES)


# ---- the door ----------------------------------------------------------------------------------------------------

def _tls_protocol(loop):
    """The loop's own TLS, as its servers use it. Its public start_tls would lose what a client sends at once: uvloop
    begins to read before start_tls is ready for it."""
    if type(loop).__module__.partition(".")[0] == "uvloop":
        from uvloop.loop import SSLProtocol
    else:
        from asyncio.sslproto import SSLProtocol
    return SSLProtocol


@lru_cache(maxsize=None)
def _tls_with_place(base):
    class Tls(base):
        place = None

        def connection_lost(self, exc) -> None:
            try:                        # while the socket is still open; what is above TLS hears of it later
                self.place._book._alone(self.place, self.place.gone)
            finally:
                super().connection_lost(exc)
    return Tls


class _Sips(asyncio.BufferedProtocol):
    """What comes for ``tls``, no more than SIP of it at a time. By itself uvloop's TLS reads four times that, and what
    it has read stands in several buffers one after the other, two of which stay as large as they once were."""

    def __init__(self, tls):
        self._room = tls.get_buffer
        self.buffer_updated, self.eof_received, self.connection_lost = (
            tls.buffer_updated, tls.eof_received, tls.connection_lost)
        self.pause_writing, self.resume_writing = tls.pause_writing, tls.resume_writing

    def get_buffer(self, size: int):
        return memoryview(self._room(size))[:SIP]


class Door(asyncio.BufferedProtocol):
    """A connection as it is accepted: it takes its place, or waits for one; then its TLS handshake, if there is one,
    and it goes on to uvicorn's protocol. While it waits no more than its first EARLY bytes are read, which say that
    there is somebody: uvloop reads once whatever it is told."""

    def __init__(self, loop, make, context, connections: Connections):
        self.loop, self.context, self.connections = loop, context, connections
        self.http = make()
        self.place = self.raw = self.source = None
        self.loopback = False
        self.early, self._buffer = b"", None

    def connection_made(self, raw) -> None:
        self.raw = raw
        raw.set_write_buffer_limits(high=WRITE_BUFFER)
        peer = raw.get_extra_info("peername")
        host = peer[0] if isinstance(peer, (tuple, list)) and peer else None
        self.source, self.loopback = (_source(host), _is_loopback(host)) if host else (None, False)
        self.http.connections.add(self)           # so that the server's stop ends it
        self.connections.come(self)

    def get_buffer(self, _size: int) -> bytearray:
        self._buffer = bytearray(EARLY)
        return self._buffer

    def buffer_updated(self, size: int) -> None:
        self.early, self._buffer = bytes(self._buffer[:size]), None
        self.raw.pause_reading()
        self.connections.has_come()

    def go(self, place: Place) -> None:
        """It has its place."""
        raw, self.place, self.http.place = self.raw, place, place
        if self.context is None:
            self.http.connections.discard(self)
            raw.set_protocol(self.http)
            self.http.connection_made(raw)
            if self.early:
                self.http.data_received(self.early)
        else:
            waiter = self.loop.create_future()
            waiter.add_done_callback(self._shaken)
            tls = _tls_with_place(_tls_protocol(self.loop))(
                self.loop, self.http, self.context, waiter, server_side=True,
                ssl_handshake_timeout=HANDSHAKE_SECONDS, ssl_shutdown_timeout=GOODBYE_SECONDS)
            tls.place = place
            raw.set_protocol(_Sips(tls) if place.sips else tls)
            tls.connection_made(raw)
            if self.early:
                tls.get_buffer(EARLY)[:len(self.early)] = self.early
                tls.buffer_updated(len(self.early))
        if self.early and not raw.is_closing():
            raw.resume_reading()
        self.early = b""

    def turned_away(self) -> None:
        self.http.connections.discard(self)
        self._end()

    def connection_lost(self, _exc) -> None:
        """Ended while it waited."""
        try:
            self.connections.left_the_line(self)
        finally:
            self.http.connections.discard(self)
            self.http.parser = None

    def _shaken(self, waiter) -> None:
        """The handshake is over: uvicorn's protocol has its transport, or there was none (not TLS, too slow, gone)."""
        self.http.connections.discard(self)
        if not waiter.cancelled():
            waiter.exception()
        if self.http.transport is None:
            self.place.gone()
            self._end()

    def _end(self) -> None:
        self.raw.abort()
        self.http.parser = self.http.place = None   # its parser points back at it

    def shutdown(self) -> None:
        self.connections._alone(self, self.raw.abort)


class _Together:
    """Servers that listen on the same sockets, as the one they are to who started it: ``first``, and ``others``."""

    def __init__(self, first, others: list):
        self._first, self._others = first, others

    def __getattr__(self, name):
        return getattr(self._first, name)

    def close(self) -> None:
        for one in (self._first, *self._others):
            one.close()


def _with_door(loop, at_most: int, listeners: int = 1):
    """``loop``, whose servers have a Door before every connection, and listen ``listeners`` times on each of their
    sockets (LISTENERS)."""
    create_server = loop.create_server
    connections = None

    async def guarded(protocol_factory, *args, ssl=None, **kwargs):
        nonlocal connections
        if connections is None:
            connections = loop.connections = _connections_here(at_most)

        def door():
            return Door(loop, protocol_factory, ssl, connections)
        first, others = await create_server(door, *args, **kwargs), []
        sockets = tuple(first.sockets)
        connections.listening += map(_Listening, sockets)
        try:
            for listener in sockets * (listeners - 1):
                again = socket.socket(fileno=os.dup(listener.fileno()))
                try:
                    others.append(await create_server(door, sock=again, backlog=kwargs.get("backlog", 100)))
                except BaseException:
                    again.close()
                    raise
        except OSError as exc:
            for other in others:                        # what they hold is what the connections need where files run out
                other.close()
            others.clear()
            print("New connections are taken more slowly while the server has much to do: it could not listen "
                  f"{listeners} times ({type(exc).__name__})", flush=True)
        return _Together(first, others)

    loop.create_server = guarded
    return loop


def new_loop():
    """The web server's event loop: uvicorn's own choice, with the door."""
    from uvicorn.loops.auto import auto_loop_factory
    loop = auto_loop_factory()()
    return _with_door(loop, MOST, LISTENERS if type(loop).__module__.partition(".")[0] == "uvloop" else 1)


def new_asyncio_loop():
    """The event loop of the administration's own process, with the door. It runs beside the web server and answers a
    few people for some minutes, so it has the least places. It takes all that wait each time it comes round."""
    return _with_door(asyncio.new_event_loop(), LEAST)


def server_options() -> dict:
    """uvicorn's settings for the above."""
    return {"http": RequestGuard, "loop": f"{__name__}:new_loop", "timeout_keep_alive": IDLE_SECONDS}


# ---- one connection ----------------------------------------------------------------------------------------------

class _Flow(FlowControl):
    """uvicorn's, which reads nothing more while something already read waits, and knows how long it read nothing: the
    sender has no part in that."""
    held = False
    paused_at = resumed_at = paused_for = 0.0

    def pause_reading(self) -> None:
        if not self.read_paused:
            self.paused_at = time.monotonic()
        super().pause_reading()

    def resume_reading(self) -> None:
        if not self.held:
            if self.read_paused:
                self.resumed_at = time.monotonic()
                self.paused_for += self.resumed_at - self.paused_at
            super().resume_reading()


class _Line:
    """What the requests of one connection write to. A request goes on after its connection ended, and one that is over
    may lie about until the garbage collector comes by: cut, this holds nothing of the connection for them, which with
    TLS is a quarter of a MiB each."""

    def __init__(self, transport):
        self._write, self.close, self.is_closing = transport.write, transport.close, transport.is_closing
        self.resume_reading, self.pause_reading = transport.resume_reading, transport.pause_reading
        self.written = 0

    def write(self, data) -> None:
        self.written += len(data)
        self._write(data)

    def cut(self) -> None:
        self._write = self.close = self.resume_reading = self.pause_reading = lambda *_: None
        self.is_closing = lambda: True


def _in_pieces(app):
    """The application, whose answers are written ANSWER_PIECE at a time: uvicorn waits for the reader between two
    writes, and what one of them brings is all in memory until then."""
    async def with_pieces(scope, receive, send):
        async def send_in_pieces(message):
            body = message.get("body") if message["type"] == "http.response.body" else None
            size = len(body or b"")
            if size <= ANSWER_PIECE:
                await send(message)
                return
            for at in range(0, size, ANSWER_PIECE):
                more = at + ANSWER_PIECE < size or message.get("more_body", False)
                await send({**message, "body": body[at:at + ANSWER_PIECE], "more_body": more})
        return await app(scope, receive, send_in_pieces)
    return with_pieces


class RequestGuard(HttpToolsProtocol):
    place: Optional[Place] = None

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.app = _in_pieces(self.app)
        self._rest = None               # (data, from where) that waits for the request before it
        self._loose = 0                 # bytes since the last thing that was whole
        self._left = 0                  # of a body whose length is known
        self._chunks = False            # in a body sent in chunks
        self._beside = 0                # what came beside the body's own bytes in one that is answered already
        self._came = 0                  # of the last request's body, and when the last of it did
        self._came_at = 0.0
        self._parts = []                # of a body sent in chunks: what one piece brought
        self._upgraded = False
        self._line = None
        self._waits_for = None          # "head", "rest" or "next", and the timer for the first two
        self._head_timer = None
        self._still_timer = None
        self._leave_timer = None
        self._stopping = False          # the server's stop has come by
        self._still = None              # what waited for the reader at the last look, and since when
        self._took = None               # what it had taken when its speed was first looked at for this answer,
        self._waited = 0.0              # how long the answer waited for it since then,
        self._waits_since = 0.0         # but for this time, which goes on,
        self._slow = False              # and whether it took too little in that time
        self._tail = None               # the same for the end of an answer, which only the system holds

    # what comes in

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        if self.place is not None:
            self.place.http, self.place.since = self, time.monotonic()
        self._line = _Line(transport)
        self.flow = _Flow(self._line)
        transport.set_write_buffer_limits(high=WRITE_BUFFER)
        if self.place is not None and self.place.sips and hasattr(transport, "set_read_buffer_limits"):     # with TLS
            transport.set_read_buffer_limits(high=UNREAD, low=UNREAD)       # by itself it reads on up to 256 KiB
        self._watch()

    def data_received(self, data) -> None:
        if self._rest is not None:
            waiting, at = self._rest
            self._rest = (waiting[at:] + data, 0)
            return
        self._take(data, 0)

    def _take(self, data, at: int) -> None:
        size, until = len(data), time.monotonic() + TURN_SECONDS
        while at < size:
            if self.pipeline:
                self._keep(data, at)
                break
            to = self._piece(data, at, size)
            if not self._left:
                if self._loose + to - at > HEAD_LIMIT:
                    self._loose += size - at
                    self._too_large()
                    return
                self._loose += to - at
                if self._chunks and self.answered():
                    self._beside += to - at
            super().data_received(data if to - at == size else data[at:to])
            self._hand_over()
            if self._upgraded or self.parser is None or self.transport.is_closing():
                return
            if self.headers is not None and len(self.headers) > HEAD_LINES:      # and the head is not whole yet
                self._too_large()
                return
            if self.parser.should_upgrade():
                break                   # an upgrade that is not taken: uvicorn drops what came with it
            if self._beside > HEAD_LIMIT + self._came // 16:
                self._leave()
                return
            at = to
            if self._chunks and at < size and time.monotonic() >= until:
                self._keep(data, at)
                self.loop.call_soon(self._go_on)
                break
        self._watch()

    def _keep(self, data, at: int) -> None:
        """What came is not taken further for now, and nothing more is read."""
        self._rest = (data, at)
        self.flow.held = True
        self.flow.pause_reading()

    def _go_on(self) -> None:
        """What was kept is taken, unless it is a request that waits for the answer to the one before."""
        if self._rest is None or self.pipeline or self.transport.is_closing():
            return
        (data, at), self._rest = self._rest, None
        self.flow.held = False
        self.flow.resume_reading()          # and paused again at once where the application has more than it reads
        self._take(data, at)

    def _piece(self, data, at: int, size: int) -> int:
        """Where the next piece ends: with the body, or with the first whole head, so that a piece brings the parser
        one request. Only what comes within IN_CHUNKS after a body sent in chunks may bring it a few."""
        if self._left:
            return min(size, at + self._left)
        most = min(size, at + (CHUNKS_PIECE if self._chunks else PIECE))
        found = data.find(END, at + IN_CHUNKS if self._chunks else at, most)
        return most if found < 0 else found + len(END)

    def _too_large(self) -> None:
        if self.place is not None:
            self.place.head_too_large(self._loose, len(self.headers or ()))
        if self.cycle is None or self.cycle.response_complete:
            words = b"The request's headers are too large."
            self.transport.write(b"".join([
                STATUS_LINE[431], b"content-type: text/plain; charset=utf-8\r\ncontent-length: ",
                str(len(words)).encode(), b"\r\nconnection: close\r\n\r\n", words]))
        self._leave()

    def send_400_response(self, msg: str) -> None:
        if self.headers is not None and len(self.headers) > HEAD_LINES:
            self._too_large()
        else:
            super().send_400_response(msg)

    def _leave(self) -> None:
        """Close, and wait for the other side's part of it only while it still takes what was written."""
        if not self.transport.is_closing():
            self.transport.close()
        if self._leave_timer is None:
            self._leave_timer = self.loop.call_later(LEAVE_SECONDS, self._left_yet, None, 0)

    def _left_yet(self, before, still: int) -> None:
        self._alone(self._ends_now_or_later, before, still)

    def _ends_now_or_later(self, before, still: int) -> None:
        waits = self._waits()
        still = still + 1 if waits == before else 0
        if any(waits) and still < 5:
            self._leave_timer = self.loop.call_later(LEAVE_SECONDS, self._left_yet, waits, still)
        elif self.place is not None:
            self.place.end()
        else:
            self._cut()

    def _raw(self):
        # Below TLS, where there is a place: asyncio's TLS forgets how to abort once it was closed twice.
        return self.place.raw if self.place is not None else self.transport

    def _waits(self) -> tuple:
        """What was written and not taken yet: here, and in the system, which takes far more and says how much of it the
        other side has not confirmed. Any change of either is a reader that reads. TLS says only what it has not handed
        on; what waits below it is counted by the connection it runs on."""
        raw = self._raw()
        try:
            here = self.transport.get_write_buffer_size()
        except AttributeError:
            here = 0                # asyncio's TLS, closed twice, has forgotten what it is of
        return here + (0 if raw is self.transport else raw.get_write_buffer_size()), _left(raw)

    def _cut(self) -> None:
        self._raw().abort()

    def _alone(self, step, *of_it) -> None:
        """``step`` of this connection's end. When it raises, the connection is cut off: the server's stop goes on to
        the others, and does not wait for this one."""
        if self.place is not None:
            self.place._book._alone(self.place, step, *of_it)
            return
        try:
            step(*of_it)
        except Exception:
            logger.warning("Something went wrong at the end of a connection.", exc_info=True)
            self.transport.abort()

    def shutdown(self) -> None:
        """The server stops, and says so to each connection in turn."""
        self._alone(self._stops)

    def _stops(self) -> None:
        """An answer that is still being written is waited for, also when its reader takes nothing: whoever started the
        server ends it then. One that is finished is left like an idle connection, whatever its reader still owes."""
        self._stopping = True
        super().shutdown()
        if self.answered():
            self._leave()

    # what the parser found

    def on_headers_complete(self) -> None:
        if len(self.headers) > HEAD_LINES:
            raise ValueError("too many lines")      # to the parser an error: send_400_response, above
        self._loose = self._came = self._beside = 0
        self._tail = None
        self.flow.paused_for = 0.0
        for name, value in self.headers:
            if name == b"content-length":
                self._left = int(value)
            elif name == b"transfer-encoding":
                self._chunks = True
        super().on_headers_complete()
        if self.cycle is not None:
            self.cycle.transport = self._line
        if self.place is not None:
            self.place.since = time.monotonic()
            self.place.asked()

    def on_body(self, body) -> None:
        self._loose = 0
        self._came += len(body)
        self._came_at = time.monotonic()
        if self._left:
            self._left -= len(body)
            super().on_body(body)
        else:
            self._parts.append(body)
            if self._beside:
                self._beside -= len(body)

    def _hand_over(self) -> None:
        """The chunks of one piece, as one: uvicorn copies all that waits for each part it is given, and a chunk may be
        a single byte."""
        if self._parts:
            body, self._parts = b"".join(self._parts), []
            super().on_body(body)

    def on_message_complete(self) -> None:
        self._hand_over()
        self._loose = self._left = self._beside = 0
        self._chunks = False
        super().on_message_complete()

    def handle_websocket_upgrade(self) -> None:
        self._upgraded = True
        self._stop_timers()
        super().handle_websocket_upgrade()
        if self.place is not None:
            _follow(self.transport.get_protocol(), self.place)
        self.parser = self.cycle = None         # which point back here

    # the next request, once an answer is whole

    def on_response_complete(self) -> None:
        if self.cycle is not None and self.cycle.response_complete:         # else it is the next one, which waits
            self.cycle.body = b""                   # what came and was not read
        super().on_response_complete()
        if self.transport is self._line:
            return                  # its connection has gone: there is nothing left to wait for, or to end
        if not self.flow.write_paused:
            self._took = None       # else the reader still owes the taking of this one, and its time goes on
        if self.place is not None:
            self.place.since = time.monotonic()
        if self._stopping:
            self._leave()           # uvicorn has closed it, and TLS would wait GOODBYE_SECONDS for the other side
            return
        if self._rest is not None and not self.pipeline and not self.transport.is_closing():
            self._go_on()
            return
        if self.unread() and self.answered():
            self._watch()

    # time

    def answered(self) -> bool:
        return self.cycle is None or self.cycle.response_complete

    def unread(self) -> bool:
        """Of a request that is answered: whether some of its body has not come."""
        return bool(self._left or self._chunks)

    def owed(self) -> bool:
        """Of a request that is answered: whether the other side has not taken all of the answer."""
        return any(self._waits())

    def _watch(self) -> None:
        """While no request is being answered, a head has HEAD_SECONDS to be whole, and what is left of a body whose
        request is answered already goes on coming. Where a request was answered and nothing of the next one has come,
        the connection is idle, and its time is uvicorn's own (IDLE_SECONDS)."""
        waits_for = (None if not self.answered() else "rest" if self.unread()
                     else "head" if self.cycle is None or self._loose else "next")
        if waits_for == self._waits_for:
            return
        self._waits_for = waits_for
        if self._head_timer is not None:
            self._head_timer.cancel()
            self._head_timer = None
        if waits_for == "head":
            self._head_timer = self.loop.call_later(HEAD_SECONDS, self._cut)
        elif waits_for == "rest":
            self._head_timer = self.loop.call_later(REST_SECONDS, self._rest_comes, self._came)
        elif waits_for == "next":           # uvicorn began that time with the answer, and ended it when the rest came
            self._unset_keepalive_if_required()
            self.timeout_keep_alive_task = self.loop.call_later(self.timeout_keep_alive,
                                                                self.timeout_keep_alive_handler)

    def _rest_comes(self, before: int) -> None:
        """The answer is out and the body was not whole. Once hardly anything more of it comes, the connection ends."""
        if self._came - before >= REST_SECONDS * SLOW_BYTES_A_SECOND:
            self._head_timer = self.loop.call_later(REST_SECONDS, self._rest_comes, self._came)
        else:
            self._head_timer = None
            self._leave()

    def _stop_timers(self) -> None:
        for timer in (self._head_timer, self._still_timer, self._leave_timer):
            if timer is not None:
                timer.cancel()
        self._head_timer = self._still_timer = self._leave_timer = None

    def connection_lost(self, exc) -> None:
        try:
            super().connection_lost(exc)
        finally:                    # whatever goes wrong: the server's stop waits for each that it still knows
            self.connections.discard(self)
            self._alone(self._is_over)

    def _is_over(self) -> None:
        self._stop_timers()
        self._unset_keepalive_if_required()     # uvicorn's own, which it leaves running for a client that went abruptly
        if self.place is not None:
            self.place.gone()
        self._line.cut()
        self.transport, self.place = self._line, None       # a request that still runs has hold of this object, too
        self._rest = self.cycle = None          # and nothing here points at itself any more
        self._parts = []
        self.pipeline.clear()

    # what goes out

    def pause_writing(self) -> None:
        super().pause_writing()
        self._still, self._waits_since = None, time.monotonic()
        if self._took is None:
            self._took, self._waited, self._slow = self._taken(self._waits()), 0.0, False
        if self._still_timer is None:
            self._look()

    def resume_writing(self) -> None:
        if self.flow.write_paused:
            self._waited += time.monotonic() - self._waits_since
        super().resume_writing()

    def _look(self) -> None:
        """Whether the reader takes anything while an answer waits for it."""
        self._still_timer = None
        if not self.flow.write_paused or self.transport.is_closing():
            return
        waits = self._waits()
        if self._still is None or self._still[0] != waits:
            self._still = (waits, time.monotonic())
        self._too_slow(waits, time.monotonic())
        self._still_timer = self.loop.call_later(LOOK_SECONDS, self._look)

    def _taken(self, waits: tuple) -> int:
        return self._line.written - sum(filter(None, waits))

    def _too_slow(self, waits: tuple, now: float) -> bool:
        """Whether the reader took less than it must in the last SLOW_WITHIN_SECONDS, or fewer: only the time in which
        an answer waited for it counts."""
        taken, waited = self._taken(waits), self._waited + now - self._waits_since
        if waited >= SLOW_AFTER_SECONDS:
            self._slow = taken - self._took < waited * SLOW_BYTES_A_SECOND
        if waited >= SLOW_WITHIN_SECONDS:
            self._took, self._waited, self._waits_since = taken, 0.0, now
        return self._slow

    def stands_still(self, now: float, within: float) -> bool:
        """Whether the request being answered goes on neither way: the reader took nothing for so long, or hardly
        anything for longer, or no more of the body comes."""
        if self.answered():
            if self._tail is None:
                self._tail = _Tail()
            return self._tail.stands_still(sum(filter(None, self._waits())), now, within)
        if self.flow.write_paused:
            waits = self._waits()
            return (self._still is not None and now - self._still[1] >= within and self._still[0] == waits
                    or self._too_slow(waits, now))
        if (self.cycle.more_body and self.place is not None and not self.flow.read_paused
                and not self.cycle.waiting_for_100_continue):       # else it is the server that has not read on
            age = now - self.place.since - self.flow.paused_for
            return (now - max(self._came_at, self.place.since, self.flow.resumed_at) >= min(within, SLOW_AFTER_SECONDS)
                    or age >= SLOW_AFTER_SECONDS and self._came < age * SLOW_BYTES_A_SECOND)
        return False


class _Tail:
    """How the other side takes the end of what was written, which only the system still holds."""
    __slots__ = ("left", "at", "_first", "_since", "_slow")

    def __init__(self):
        self.left, self._slow = None, False

    def stands_still(self, left: int, now: float, within: float) -> bool:
        if self.left is None:
            self._first, self._since = left, now
        if left != self.left:
            self.left, self.at = left, now
        waited = now - self._since
        if waited >= SLOW_AFTER_SECONDS:
            self._slow = self._first - left < waited * SLOW_BYTES_A_SECOND
        if waited >= SLOW_WITHIN_SECONDS:
            self._first, self._since = left, now
        return self._slow or now - self.at >= within


class _Rest:
    """A connection that was closed here while the system still holds some of what was written on it. It has its place
    until that was taken, or nothing of it for REST_STILL_SECONDS. For Connections it is a reader like the others."""

    @classmethod
    def of(cls, place: Place):
        """None where the system holds nothing any more."""
        if not _left(place.raw):
            return None
        own = _own(place.raw)
        if own is None:
            return None
        try:
            if not _closed(own):
                own.shutdown(socket.SHUT_WR)            # as closing it would, which this second number for it keeps off
                return cls(place, own)
        except OSError:
            pass
        own.close()
        return None

    def __init__(self, place: Place, own):
        self.place, self.own, self.tail, self._after = place, own, _Tail(), LINE_PAUSE_SECONDS
        self._look()

    def _look(self) -> None:
        if self.own is None:
            return
        left, now = _left(self), time.monotonic()
        self.tail.stands_still(left or 0, now, 0.0)
        if not left or _closed(self.own) or now - self.tail.at >= REST_STILL_SECONDS:
            self.end()
            return
        self.place._book.later(self._after, self._look)
        self._after = min(2 * self._after, LOOK_SECONDS)

    def end(self) -> None:
        own, self.own = self.own, None
        if own is None:
            return
        if _left(own):
            _drop(own)
        else:
            own.close()
        self.place._book.leave(self.place)

    def get_extra_info(self, _name: str):
        return self.own

    def answered(self) -> bool:
        return True

    def unread(self) -> bool:
        return False

    def owed(self) -> bool:
        return True

    def spoke(self) -> bool:
        return False

    def stands_still(self, now: float, within: float) -> bool:
        return self.tail.stands_still(_left(self) or 0, now, within)


def _own(transport):
    """A connection's socket under a second number: the loop's own object for it does not let one set anything."""
    try:
        return socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0,
                             os.dup(transport.get_extra_info("socket").fileno()))
    except (AttributeError, OSError, ValueError):
        return None


class _Listening:
    """A socket that new connections come from. They start with its buffer, and with the lock on that taken off again
    the system lets theirs grow as they are read, as it always does. Where it cannot be taken off nothing is done."""

    def __init__(self, listener):
        self.listener = listener
        self.usual = listener.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)

    def narrow(self, narrow: bool) -> None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0, os.dup(self.listener.fileno())) as own:
                own.setsockopt(socket.SOL_SOCKET, SO_BUF_LOCK, 0)
                own.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, min(NEW_NARROW, self.usual // 2)
                               if narrow else self.usual // 2)          # the system doubles it
                own.setsockopt(socket.SOL_SOCKET, SO_BUF_LOCK, 0)
        except (OSError, ValueError):
            pass


def _drop(own) -> None:
    """Closed so that the system drops what it holds, and tells the other side."""
    try:
        own.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    own.close()


def _closed(own) -> bool:
    """Whether the connection is over for the system, too: the other side has ended it."""
    try:
        return own.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0] == 7
    except (AttributeError, OSError):
        return True


def _has_begun(transport) -> bool:
    """Whether anything has come on this connection, read or not."""
    own = _own(transport)
    if own is None:
        return False
    with own:
        try:                            # tcpi_bytes_received
            return struct.unpack_from("Q", own.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 136), 128)[0] > 0
        except (AttributeError, OSError, struct.error):
            return False


def _buffers(transport, size: Optional[int]) -> None:
    """The system holds no more than this for a connection from now on, or as much as it likes (None)."""
    s = _own(transport)
    if s is None:
        return
    with s:
        if size is None:
            try:
                s.setsockopt(socket.SOL_SOCKET, SO_BUF_LOCK, 0)
                return
            except OSError:
                size = WIDE
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, size)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
        except OSError:
            pass


def _asks(transport, what: str) -> Optional[int]:
    """What the system says of a connection's socket; None where it says nothing."""
    try:
        import fcntl
        import termios
        number = (transport if isinstance(transport, socket.socket) else transport.get_extra_info("socket")).fileno()
        return struct.unpack("i", fcntl.ioctl(number, getattr(termios, what), b"\0" * 4))[0]
    except (ImportError, AttributeError, OSError, ValueError):
        return None


def _unread(transport) -> Optional[int]:
    """How many bytes have come and were not read."""
    return _asks(transport, "FIONREAD")


def _left(transport) -> Optional[int]:
    """How many bytes the system holds that the other side has not confirmed."""
    return _asks(transport, "TIOCOUTQ")


def _sent(door) -> int:
    """How much one that waits has sent so far."""
    return len(door.early) + (_unread(door.raw) or 0)


class _Socket:
    """An upgraded connection as Connections sees it: a request that is being answered for as long as it is open, once
    something was said on it. A protocol that cannot tell (``spoke``) is taken for one that did."""
    __slots__ = ("protocol",)

    def __init__(self, protocol):
        self.protocol = protocol

    def answered(self) -> bool:
        return False

    def owed(self) -> bool:
        return False

    def spoke(self) -> bool:
        return getattr(self.protocol, "spoke", True)

    def stands_still(self, _now: float, _within: float) -> bool:
        return False


def _follow(protocol, place: Place) -> None:
    """The place goes with the connection to the WebSocket's protocol, and is given back when that ends."""
    place.http, place.since = _Socket(protocol), time.monotonic()
    place.upgraded()
    lost = protocol.connection_lost

    def connection_lost(exc) -> None:
        del protocol.connection_lost
        try:
            place._book._alone(place, place.gone)
        finally:
            lost(exc)

    protocol.connection_lost = connection_lost
