"""How many transfers a deployment will carry at once.

Every transfer costs a bounded amount of memory -- at most about 40 MB for an HTTP transfer of any
size, one or two records for an open SFTP handle -- and this module bounds how many of them happen
at the same time.

Bounding one transfer and not their number leaves the same failure available, reached a different
way: the per-transfer figure is what makes a limit meaningful, not what makes it unnecessary.

The rules this implements:

- **Nothing is silently dropped.** A caller that arrives while the deployment is full waits for a
  slot. Only when it has waited too long, or when even the waiting room is full, is it turned away.
- **Being turned away does not look like a failed transfer.** It is a distinct status with a
  `Retry-After`, so a client can tell "come back shortly" from "this file is broken" -- a
  distinction the caller cannot make if both arrive as a five hundred.
- **Waiting is bounded too.** An unbounded queue is an unbounded memory cost of its own, and a
  caller left waiting indefinitely is a worse experience than a prompt refusal it can act on.
- **One account leaves room for another.** Someone alone uses every slot that is free. Where others are signed in or
  transfer too, the last quarter of the slots goes only to an account that holds none, or fewer than its even part of
  them, and a slot that comes free goes to the one of those waiting that holds the fewest. Public links have no
  account: the address counts instead, and all of them together stay out of the last quarter.
"""

import asyncio
import math
import threading
import time


def ceiling(limit) -> int:
    """The slots a ceiling configured as ``limit`` has: at least one."""
    return max(1, int(limit))


def link_ceiling(limit) -> int:
    """The slots of the anonymous upload links' completions beside a ceiling configured as ``limit``: a
    quarter of it, at least one (receiver_transfer_admission in app/api/api_server.py)."""
    return max(1, int(limit) // 4)


def copy_share(limit) -> int:
    """The slots one account's copies, moves to another vault and folder copies may hold at once, beside a ceiling
    configured as ``limit``: a quarter of it, at least one. A copy of a large tree can last long without a slow
    client, so one account's copies leave room for everyone else's downloads and uploads."""
    return max(1, int(limit) // 4)


def kept_for_others(limit) -> int:
    """The last slots of a ceiling configured as ``limit``, which one account does not take while others transfer too:
    a quarter of it, at least one, and never all of it."""
    return min(max(1, int(limit) // 4), ceiling(limit) - 1)


def admitted_at_most(limit) -> int:
    """The most transfers the two ceilings admit at once, for a ceiling configured as ``limit``. Each may hold
    a database connection while it runs (a download, an upload's completion, a copy or a move, finished in a
    thread of app/core/off_loop.py), so app/core/database.py sizes its pool by this."""
    return ceiling(limit) + link_ceiling(limit)


# What a transfer refused because every slot is taken is told to wait, in seconds, before it asks again.
BUSY_ASK_AGAIN_SECONDS = 5


class TransferBusy(Exception):
    """The deployment is carrying as many transfers as it will, and this one waited long enough.

    Carries the interval a caller should wait before trying again, so the refusal is actionable
    rather than merely a rejection.
    """

    def __init__(self, retry_after: int, waiting: int, limit: int):
        super().__init__(
            f"The server is handling its maximum of {limit} concurrent transfers")
        self.retry_after = retry_after
        self.waiting = waiting
        self.limit = limit


class ShareBusy(TransferBusy):
    """One holder (an account) already holds its share of the slots, and the acquires of its own waiting for one of
    them fill its waiting room, or one of them waited for its share as long as it may.

    Not the deployment being full: it may have slots free. So it says whose share is in use, and is not counted as
    load the deployment shed (``refused``): an operator reading that count sizes the ceiling by it, and one account
    at its share says nothing about the ceiling. ``waiting`` is how many other acquires of the holder's are waiting
    for its share as it is refused: none when its room holds none (a queue of 0, or the last one gave up)."""

    def __init__(self, retry_after: int, share: int, waiting: int = 0):
        TransferBusy.__init__(self, retry_after, waiting=waiting, limit=share)
        self.args = (f"This account already has its share of {share} transfers running",)
        self.share = share


class OwnBusy(TransferBusy):
    """The transfers of the one who asks are what it waited for: it holds its even part of the slots, or more."""


class _Party:
    """An account, or a public link, with what it holds and waits for."""
    __slots__ = ("held", "waiting", "is_link")

    def __init__(self, is_link):
        self.held, self.waiting, self.is_link = 0, 0, is_link


# How long a download over a link may take nothing -- the time the server waited for the client, not the clock --
# before, AND ONLY while somebody waits for a place it could give, it is asked to give the place up. A phone in a
# tunnel or a download paused in the browser is only ever ended when someone else needs the place it is not using,
# and a client that can resume (a Range request) picks up where it stood; so this is short rather than generous.
IDLE_RECLAIM_SECONDS = 60.0


class _Download:
    """A transfer under way, so one stuck sending to a client that will not read can be asked to give its place up.
    ``sending_since`` is the time a part was handed to the client's socket and not yet taken, or None when the server
    is not waiting on the client (it is reading or decrypting the next part, or none is out). So the stall measured is
    only the time the server stood in ``send`` -- not time the server itself spent -- and a client that takes each
    part, however slowly, is never stalled. ``reclaim`` is set to ask the transfer to end; the response watches it and
    does. Only a download over a link registers one."""
    __slots__ = ("sending_since", "reclaim", "is_link")

    def __init__(self, is_link, reclaim):
        self.sending_since, self.reclaim, self.is_link = None, reclaim, is_link

    def handing_off(self) -> None:
        """A part is out to the client's socket; the wait on the client begins."""
        self.sending_since = time.monotonic()

    def taken(self) -> None:
        """The socket took the part; the server owes the client nothing until it hands off the next."""
        self.sending_since = None

    def stuck_for(self, now) -> float:
        """How long the server has stood waiting on the client, or 0 when it is not waiting on it."""
        return 0.0 if self.sending_since is None else now - self.sending_since


class TransferAdmission:
    """A bounded number of transfer slots, with a bounded queue for the overflow.

    Slots are taken and released explicitly rather than through a context manager, because the
    thing that holds one is a streaming response: it outlives the endpoint that started it, and is
    released in the generator's own teardown. That is the same shape as the operation registry
    beside it, deliberately.
    """

    # A wait long enough that nobody is coming back for the answer. Configuring one is the same
    # mistake as configuring no timeout at all, and it has to be bounded somewhere: the refusal
    # carries a Retry-After, which is an integer number of seconds, so an unbounded float here
    # turns every refusal into a server error instead of a "come back shortly".
    MAX_WAIT_SECONDS = 3600.0
    # How long an account that had a transfer still counts as one of those that transfer. Someone else who comes back
    # within it finds a slot.
    RECENT_SECONDS = 600.0

    def __init__(self, limit: int, max_waiting: int, wait_seconds: float, kept: int = 0, others_here=None):
        """``kept``: how many of the slots one account leaves to others (kept_for_others). ``others_here(account)``:
        whether anybody else is signed in just now, who may want a slot next."""
        self._limit = ceiling(limit)
        self._kept = kept
        self._others_here = others_here
        # Touched on the loop only: the free slots, who holds or waits for one, when each account last had one, and
        # those waiting, in the order they came: a future each, and its party (None: nobody in particular).
        self._free = self._limit
        self._parties = {}
        self._seen = {}
        self._line = {}
        # holder -> [a semaphore of its share, the acquires using it, those of them waiting for it]: see acquire().
        # Touched on the loop only.
        self._holders = {}
        self._holder_of = {}
        self._max_waiting = max(0, int(max_waiting))
        self._wait_seconds = self._usable_wait(wait_seconds)
        # A token per admitted transfer, rather than a count. A count cannot tell a release by the
        # holder from a release by something that never held anything, and it is wrong in a way
        # that is hard to see: a stray release hands out a slot nobody took, quietly raising the
        # real ceiling above the configured one. It also cannot be read correctly while a waiter is
        # between being woken and being counted.
        #
        # Guarded by a plain lock rather than an asyncio primitive because the statistics are read
        # by an endpoint that is not necessarily on the loop this gate runs on.
        self._counter_lock = threading.Lock()
        self._live = set()
        self._waiting = 0
        # Acquires waiting for their holder's share, in their holders' own rooms (see acquire()).
        self._waiting_for_share = 0
        self._refused_over_share = 0
        # Counted since start, so an operator can tell "sized correctly" from "shed load all
        # afternoon". Without it the only trace of a refusal is a 503 in the access log, which
        # says nothing about how close to the ceiling the deployment usually runs.
        self._refused = 0
        self._peak_in_flight = 0
        # Every slot ever handed out. Read beside the refusal count it is the shed-load ratio, and
        # it is the only external evidence of how many times a request was admitted -- which is
        # how a caller can tell one transfer from several sharing a request.
        self._admitted = 0
        # The downloads under way that may be asked to give their place up (token -> _Download), and the loop
        # task that asks them to, while somebody waits. Touched on the loop only. Counted since start.
        self._downloads = {}
        self._sweeper = None
        self._reclaimed = 0

    @classmethod
    def _usable_wait(cls, wait_seconds) -> float:
        """The configured wait, as a number of seconds this can actually act on.

        A float field accepts `inf` and `nan`, and both arrive here intact. `inf` reads as "wait
        as long as it takes", which is honoured up to the ceiling above rather than allowed to
        break the refusal path; `nan` is not a duration at all and reads as no wait.
        """
        value = float(wait_seconds)
        if math.isnan(value):
            return 0.0
        return min(cls.MAX_WAIT_SECONDS, max(0.0, value))

    async def acquire(self, holder=None, share=None, *, link=False):
        """Take a slot, waiting if the deployment is full. Raises :class:`TransferBusy` if not.

        Returns a token, which is what gives the slot back. The waiting room is checked before
        joining it, so a burst that is never going to be served is refused now rather than after a
        timeout each.

        ``holder`` is the account that asks, or the public link (``link``), for what one of them leaves to others: see
        the module, and _may.

        With a ``share``, at most that many of the slots are held by the holder's acquires with one
        at once: one past its share waits for one of its own to end, within the same wait as for
        a slot, in a waiting room of the holder's own, as large as the deployment's. So one account's copies
        cannot hold every slot while everyone else waits, nor fill the deployment's waiting room so that
        everyone else is refused at once: only an acquire that holds its share waits there (for a slot),
        at most ``share`` of them for a holder. One past its share when the holder's own room is full, or
        that waited for its share as long as it may, is refused with :class:`ShareBusy`.
        """
        if share is None:
            await self._take(holder, link, self._wait_seconds)
        else:
            loop = asyncio.get_running_loop()
            started = loop.time()
            entry = self._holders.get(holder)
            if entry is None:
                entry = self._holders[holder] = [asyncio.Semaphore(ceiling(share)), 0, 0]
            entry[1] += 1
            try:
                await self._take_share(entry, ceiling(share), self._wait_seconds)
                try:
                    await self._take(holder, link, self._wait_seconds - (loop.time() - started))
                except BaseException:
                    entry[0].release()
                    raise
            except BaseException:
                self._let_go(holder, entry)
                raise

        token = object()
        with self._counter_lock:
            self._live.add(token)
            if holder is not None:
                self._holder_of[token] = (holder, share is not None)
            self._admitted += 1
            self._peak_in_flight = max(self._peak_in_flight, len(self._live))
        return token

    async def _take(self, holder, link, wait):
        """Take a slot: at once when there is one for ``holder``, otherwise through the waiting room, for up to
        ``wait`` seconds. Raises :class:`TransferBusy` when the waiting room is full or the wait runs out."""
        party = None if holder is None else self._parties.setdefault(holder, _Party(link))
        if self._may(party):
            self._give(holder, party)
            return
        with self._counter_lock:
            # An account that has nothing here yet finds a place to wait, however many of another's wait already.
            first = party is not None and not link and not party.held and not party.waiting
            room = self._max_waiting
            if link and party is not None and party.waiting:
                # An address already waiting leaves the last quarter of the room (at least one) to addresses
                # that do not wait yet, so one flooding the room cannot shut a new address out of a place.
                room -= max(1, self._max_waiting // 4)
            if self._waiting >= room and not (first and self._max_waiting):
                waiting = self._waiting
                self._refused += 1
                self._forget(holder)
                raise self._busy(party, waiting)
            self._waiting += 1
        came = asyncio.get_running_loop().create_future()
        self._line[came] = (holder, party)
        # Somebody now waits for a place: ask the longest-stalled link downloads to give theirs up, over time.
        self._ensure_sweeper()
        if party is not None:
            party.waiting += 1
        timed_out = False
        try:
            await asyncio.wait({came}, timeout=max(0.0, wait))
            timed_out = not came.done()
        except BaseException:
            if came.done():                 # it had just got one, and nobody is there to use it
                self._put_back(holder)
            raise
        finally:
            self._line.pop(came, None)
            if party is not None:
                party.waiting -= 1
            with self._counter_lock:
                self._waiting -= 1
                waiting = self._waiting
            self._forget(holder)
        if not timed_out:
            return
        if self._free and party is not None and not link:
            # Held back for others, and none came for it: whoever else waits is held back too.
            self._give(holder, self._parties.setdefault(holder, party))
            return
        with self._counter_lock:
            self._refused += 1
        raise self._busy(party, waiting)

    def _busy(self, party, waiting) -> TransferBusy:
        own = party is not None and not party.is_link and party.held and party.held >= self._even_part()
        # It has waited its time here: asked again soon, it waits here again. The web app asks again only where the
        # vault names no longer than it waits (static/js/app.js, BUSY_WAIT_MOST_MS), whatever the time to wait is here.
        return (OwnBusy if own else TransferBusy)(min(BUSY_ASK_AGAIN_SECONDS, self._retry_after()), waiting,
                                                  self._limit)

    def _even_part(self) -> float:
        """The slots each account has when those that transfer, or did a short while ago, share them evenly. When there
        is one, and somebody else is signed in, that is two."""
        since = time.monotonic() - self.RECENT_SECONDS
        for holder in [h for h, at in self._seen.items() if at < since]:
            del self._seen[holder]
        accounts = self._seen.keys() | {h for h, party in self._parties.items() if not party.is_link}
        if len(accounts) == 1 and self._others_here is not None and self._others_here(*accounts):
            return self._limit / 2
        return self._limit / max(1, len(accounts))

    def _may(self, party) -> bool:
        """Whether ``party`` may have a slot now. The last ``kept`` go to an account that holds none, or that has no
        more than its even part with this one. Among the places a link may use, the last ``_link_kept`` go only to a
        party that holds none, so a place is always there for an address that has come for nothing yet."""
        if self._free > self._kept or party is None:
            if party is not None and party.is_link:
                # The kept place is counted from what is free, not from the links' own number: when
                # accounts hold the rest, the last free places are still kept for an address that holds none.
                return self._free > 0 and (self._free - self._kept > self._link_kept() or not party.held)
            return self._free > 0
        return self._free > 0 and not party.is_link and (not party.held or party.held + 1 <= self._even_part())

    def _link_kept(self) -> int:
        """Of the places a link may use (``limit`` less what is kept for accounts), the last few held for an address
        that holds none: a quarter, at least one; none where there is only one such place."""
        usable = self._limit - self._kept
        return 0 if usable <= 1 else max(1, usable // 4)


    def _give(self, holder, party) -> None:
        self._free -= 1
        if party is not None:
            party.held += 1
            if not party.is_link:
                self._seen[holder] = time.monotonic()

    def _put_back(self, holder) -> None:
        """A slot of ``holder`` is free again."""
        self._free += 1
        party = self._parties.get(holder)
        if party is not None:
            party.held -= 1
            if not party.is_link:
                self._seen[holder] = time.monotonic()
            self._forget(holder)
        self._hand_on()

    def _forget(self, holder) -> None:
        party = self._parties.get(holder)
        if party is not None and not party.held and not party.waiting:
            del self._parties[holder]

    def _hand_on(self) -> None:
        """Give what is free to those that wait and may have it: to the one that holds the fewest, and of several to
        the one that came first."""
        while self._free:
            able = [came for came, (_, party) in self._line.items() if not came.done() and self._may(party)]
            if not able:
                return
            came = min(able, key=lambda one: getattr(self._line[one][1], "held", 0))
            self._give(*self._line[came])
            came.set_result(None)

    async def _take_share(self, entry, share, wait):
        """Take the holder's share (``entry``): at once when it is free, otherwise through the holder's own waiting
        room, for up to ``wait`` seconds. Raises :class:`ShareBusy` when that room is full or the wait runs out."""
        semaphore = entry[0]
        if not semaphore.locked():
            await semaphore.acquire()
            return
        with self._counter_lock:
            if entry[2] >= self._max_waiting:
                self._refused_over_share += 1
                raise ShareBusy(retry_after=self._retry_after(), share=share, waiting=entry[2])
            entry[2] += 1
            self._waiting_for_share += 1
        try:
            await asyncio.wait_for(semaphore.acquire(), timeout=max(0.0, wait))
        except asyncio.TimeoutError:
            with self._counter_lock:
                self._refused_over_share += 1
                # Minus this one: it is refused, not left waiting.
                others = max(0, entry[2] - 1)
            raise ShareBusy(retry_after=self._retry_after(), share=share, waiting=others)
        finally:
            with self._counter_lock:
                entry[2] -= 1
                self._waiting_for_share -= 1

    def _let_go(self, holder, entry):
        """One acquire of ``holder`` no longer uses its share; the entry goes once none does."""
        entry[1] -= 1
        if entry[1] <= 0 and self._holders.get(holder) is entry:
            del self._holders[holder]

    def register_download(self, token, is_link, reclaim):
        """Note a transfer under way, so a stalled one can be asked to give its place up. ``reclaim`` is an event
        the caller's response watches. Only a download over a link is registered (is_link); its ``_Download`` is
        returned so the caller can mark progress. On the loop only."""
        d = _Download(is_link, reclaim)
        self._downloads[token] = d
        return d

    def _ensure_sweeper(self) -> None:
        """While somebody waits for a place, ask the longest-stalled link downloads to give theirs up. Started
        when a waiter joins the line; it stops itself once nobody waits or nothing is stalled to take from."""
        if self._sweeper is not None and not self._sweeper.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._sweeper = loop.create_task(self._sweep())

    async def _sweep(self) -> None:
        try:
            # list(): a release on the loop between iterations must never upset the walk.
            while self._waiting > 0 and any(d.is_link for d in list(self._downloads.values())):
                # Only acquires waiting for a slot (``_waiting``): freeing a link's place helps them. A share
                # waiter waits on its own holder's semaphore, which a freed place does not give it. Already-asked
                # downloads have not let their places go yet, so they count against what is still needed: ask only
                # for the shortfall, or a burst of waiters would evict far more than ever wait.
                asked_not_gone = sum(1 for d in list(self._downloads.values()) if d.reclaim.is_set())
                budget = self._waiting - asked_not_gone
                if budget > 0:
                    self._reclaim_stalled(budget)
                await asyncio.sleep(2)
        finally:
            self._sweeper = None

    def _reclaim_stalled(self, budget) -> None:
        """Ask up to ``budget`` link downloads that have stood in ``send`` waiting on their client for
        IDLE_RECLAIM_SECONDS to give their place up, the one that has waited longest first. A download that is not
        waiting on its client (reading, decrypting, or its last part taken) is not stalled and is left alone;
        setting ``reclaim`` ends the transfer, which frees a slot that _hand_on then gives to whoever waits."""
        now = time.monotonic()
        stalled = sorted((d for d in list(self._downloads.values())
                          if d.is_link and not d.reclaim.is_set() and d.stuck_for(now) >= IDLE_RECLAIM_SECONDS),
                         key=lambda d: d.sending_since)
        for d in stalled[:max(0, budget)]:
            d.reclaim.set()

    def give_up_the_idle(self) -> None:
        """Ask every link download that has taken nothing for IDLE_RECLAIM_SECONDS to give its place up, with the
        record it holds in memory: somebody waits for that memory (app/core/hash_slots.py). On the loop only."""
        self._reclaim_stalled(len(self._downloads))

    def reclaimed_happened(self) -> None:
        """A download actually gave its place up because it was asked to. The response decides this -- a download
        that finished on its own in the turn it was asked was not reclaimed -- so the count is made here, not when
        the ask (``_reclaim_stalled``) merely set the event."""
        self._reclaimed += 1

    def release(self, token) -> None:
        """Give a slot back. Anything other than a token from a live acquire does nothing."""
        self._downloads.pop(token, None)
        with self._counter_lock:
            if token not in self._live:
                return
            self._live.discard(token)
            holder, shares = self._holder_of.pop(token, (None, False))
        self._put_back(holder)
        if shares:
            entry = self._holders.get(holder)
            if entry is not None:
                entry[0].release()
                self._let_go(holder, entry)

    def _retry_after(self) -> int:
        """Seconds to suggest. Long enough to be worth honouring, short enough to be useful."""
        return max(1, int(self._wait_seconds))

    @property
    def limit(self) -> int:
        return self._limit

    def stats(self) -> dict:
        with self._counter_lock:
            return {
                "limit": self._limit,
                "in_flight": len(self._live),
                "waiting": self._waiting,
                "max_waiting": self._max_waiting,
                "wait_seconds": self._wait_seconds,
                "peak_in_flight": self._peak_in_flight,
                "refused": self._refused,
                "admitted": self._admitted,
                # Waiting for, and refused past, an account's own share: not the deployment's load.
                "waiting_for_share": self._waiting_for_share,
                "refused_over_share": self._refused_over_share,
                # Link downloads asked to give their place up, because they took nothing while somebody waited.
                "reclaimed_idle": self._reclaimed,
            }
