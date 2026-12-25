"""The numbered list of a group call: who is in it, by which key, and who makes the call's secret.

Each place in an encrypted group call has a public key. The vault keeps the list of them, and gives every change to it
the next number: somebody joined, left or moved to another window, or another person makes the secret from now on.
Everyone in the call is told each change with its number, so a page that missed one knows it and reads the list again.

On the way through a media server (SERVER) one person's page, the keeper, makes the call's secret, a new one for every
change, and seals it for each of the others. The next in line stands by. In a mesh every two browsers have a secret of
their own, so there is no keeper. The vault only names the two, by rules it can follow without knowing any secret:

- **The order** (``order``). First those whose page confirmed the last secret, the longest held key first; then those
  whose page did not (a newcomer, a phone asleep); then those passed over, the longest ago first; then those not heard
  from for QUIET_SECONDS; last those whose page said it has stopped (``stopped``). The first is the keeper, the second
  the next. Both stay until they leave, move, stop, or are passed over.
- **Asks** (``ask``). A page left without a secret says so. A keeper silent for SILENT_SECONDS is passed over on one
  ask, always. One that sends, on asks from two pages, or on one page's alone at most once in LONE_SECONDS in the whole
  call (whoever asks alone does not become keeper by it); and there a page that has changed ASKS_EACH keepers and still
  has no secret is itself the cause and counts no more, and each change waits twice as long as the one before, but not
  while most of the call has no secret. So a page that hears nothing cannot keep a call without a secret, and a call of
  sleeping phones is not kept waiting.
- **Tags** (``tag``). Each page sends a short mark of the secret it holds. One that differs from the keeper's is out
  of step; a new keeper with a new number repairs it. A page out of step under two keepers is itself the cause, and
  no keeper is changed for it again. It says its mark again until it is in step (when it came first, another keeper
  may have been too soon).

These are rules over the rows of a call and its places, read and written by the caller under the call's lock
(app/core/group_calls.py). Nothing here reads the database or the clock, and no timer runs: what time brings is
noticed when the call is next looked at. The keys, names, marks and counts are kept only while the person is in the
call and the call goes on (``forget_place``, ``forget_call``).
"""
from __future__ import annotations

from datetime import timedelta
from typing import NamedTuple, Optional

SERVER = "server"
MESH = "mesh"

# The name on a person's tile is cut to this many characters; it stays as it was when they joined.
SHOWN = 100
# A keeper from which nothing came for this long after a change is silent.
SILENT_SECONDS = 2
# Making pair secrets with the others counts as sending for this long after a change.
PAIRING_SECONDS = 5
# One page's ask alone, or one page out of step, changes the keeper at most once in this time in the whole call.
LONE_SECONDS = 30
# Another keeper for an ask or a tag at most this often.
TAKEOVER_SECONDS = 2
# For a keeper that sends: the wait before the second change, doubled for each further one, until none came for this
# long. And the keepers one page's asks may change before it counts no more.
BRAKE_SECONDS = 2.5
BRAKE_OVER_SECONDS = 60
ASKS_EACH = 2
# A page not heard from for this long goes behind all that speak. Their word that they are there comes every 10 to 15,
# so one word lost is not yet silence.
QUIET_SECONDS = 35
# The next in line has confirmed the secret this long after the keeper did, or another takes the place.
NEXT_SECONDS = 5
# A second press on the check within this time joins the round that runs.
ROUND_SECONDS = 10
# The rounds one person may begin in one call: a page takes part in 30 at most, so nobody can use up the others'.
ROUNDS_EACH = 5
# The most people a check is offered to.
CHECK_PEOPLE = 6

_PLACE = ("key", "key_name", "shown", "key_at", "passed_at", "tag_n", "tag", "confirmed", "asked", "asks_spent",
          "out_under")
_CALL = ("told_names", "keeper", "next_keeper", "keeper_since", "keeper_sent", "owed_at", "keeper_paired_at",
         "confirmed", "secret_at", "took_over_at", "turns", "lone_ask_at", "round_at")


class Tagged(NamedTuple):
    change: Optional[dict]
    steps: tuple            # [(key name, "out", "cause" or "in")], to be told to everyone


# --------------------------------------------------------------------------- places

def place_key(place, key: str, name: str, now) -> None:
    """``place`` is held with ``key`` from now: a new place at the end of the order, whatever stood there before (a
    reload, another window). The name shown stays."""
    shown = place.shown
    forget_place(place)
    place.shown, place.key, place.key_name, place.key_at = shown, key, name, now


def forget_place(place) -> None:
    """Nothing of a place's keys stays once it is left. How many checks its person began does, until the call ends."""
    for field in _PLACE:
        setattr(place, field, None)
    place.out_cause = place.stopped = None


def forget_call(call) -> None:
    """Nothing of a call's keys stays once it has ended, but its last number, its way and how many checks it had."""
    for field in _CALL:
        setattr(call, field, None)


def _gone_over(call, places) -> None:
    """The call goes between the browsers from now: nothing there says who holds which secret, so what the server noted
    of it would stay for ever."""
    for field in ("keeper_paired_at", "confirmed", "secret_at", "took_over_at", "turns", "lone_ask_at"):
        setattr(call, field, None)
    for p in places:
        p.tag_n = p.tag = p.confirmed = p.asked = p.asks_spent = p.passed_at = p.out_under = p.out_cause = None


def _past(at, now, seconds) -> bool:
    return at is None or now - at >= timedelta(seconds=seconds)


def _right(call, place, now) -> bool:
    """Whether ``place`` confirmed the last secret; while that one goes round, one that confirmed any counts."""
    if not call.confirmed or not place.confirmed:
        return False
    return place.confirmed == call.confirmed or not _past(call.secret_at, now, NEXT_SECONDS)


def _quiet(place, now, since) -> bool:
    """Whether nothing was heard from ``place`` for QUIET_SECONDS; not counted while the server itself could not hear
    anybody (``since``: from when it could)."""
    heard = place.seen_at if since is None else max(place.seen_at, since)
    return _past(heard, now, QUIET_SECONDS)


def _speaks(place, now, since) -> bool:
    return not place.stopped and not _quiet(place, now, since)


def order(call, places, now, since=None) -> list:
    """The places in the order in which they are named keeper and next in line."""
    def rank(p):
        if not _speaks(p, now, since):
            return (4 if p.stopped else 3), p.key_at, p.key_at, p.key_name
        if p.passed_at is not None:
            return 2, p.passed_at, p.key_at, p.key_name
        return (0 if _right(call, p, now) else 1), p.key_at, p.key_at, p.key_name
    return sorted(places, key=rank)


def _named(places, name):
    return next((p for p in places if p.key_name == name), None) if name else None


# --------------------------------------------------------------------------- changes

def settle(call, places, now, *, passed=(), path=None, since=None) -> Optional[dict]:
    """The list as it stands after whatever changed in the call: the change to tell everyone, with its number, or
    None when nothing on the list changed. ``places``: those with a key, not left. ``passed``: places passed over now.
    ``path``: the call goes another way from now. ``since``: from when the server could hear the pages (``_quiet``).

    Who came and who left is read against the names last told, so a place that ended in any way (left, silent, its
    account deleted with its row) is found here, and several in one request are one change."""
    places = _in_order(places)
    names = [p.key_name for p in places]
    told = (call.told_names or "").split()
    joined = [p for p in places if p.key_name not in told]
    left = [n for n in told if n not in names]
    was = (call.keeper, call.next_keeper, call.path)
    if path is not None:
        call.path = path
        if path == MESH:
            _gone_over(call, places)
    for p in passed:
        p.passed_at = now
    if call.path == SERVER:
        over = {p.key_name for p in passed} | _idle_next(call, places, now)
        over |= _speechless(call, places, now, since, owes=bool(joined or left))
        _name_keepers(call, places, now, over, since)
    else:
        call.keeper = call.next_keeper = None
    if not (joined or left or was != (call.keeper, call.next_keeper, call.path)) or not (call.number or names):
        return None                     # nothing to tell, or nobody has been on the list yet
    call.number = (call.number or 0) + 1
    call.told_names = " ".join(names)
    if joined or left:
        call.round_at = None            # a check goes with the list it was begun on
    if call.keeper != was[0]:
        call.keeper_since = call.number if call.keeper else None
        call.keeper_sent = call.owed_at = None
    if call.keeper and call.owed_at is None:
        call.owed_at = now              # the keeper owes a secret from the first change it has not answered
    return _change(call, places, joined, left, was)


def _in_order(places) -> list:
    return sorted(places, key=lambda p: (p.key_at, p.key_name))


def _idle_next(call, places, now) -> set:
    """The next in line, passed over before it is needed: it has not confirmed the secret NEXT_SECONDS after the
    keeper did, and somebody else has. (With nobody better it stays, or a call of sleeping phones would name one
    after another for ever.)"""
    nxt = _named(places, call.next_keeper)
    if (nxt is None or call.secret_at is None or not _past(call.secret_at, now, NEXT_SECONDS)
            or nxt.confirmed == call.confirmed):
        return set()
    if not any(p.confirmed == call.confirmed and p.passed_at is None for p in places if p.key_name != call.keeper):
        return set()
    nxt.passed_at = now
    return {nxt.key_name}


def _speechless(call, places, now, since, *, owes) -> set:
    """The keeper or the next in line that cannot do its work, where somebody else can: one that has stopped, the
    next in line when nothing is heard from it, and the keeper then too, once it owes a secret (``owes``)."""
    able = {p.key_name for p in places if _speaks(p, now, since)}
    over = set()
    for name in (call.keeper, call.next_keeper):
        place = _named(places, name)
        if place is None or name in able or not able - {call.keeper}:
            continue
        if place.stopped or owes or name == call.next_keeper:
            over.add(name)
    return over


def _name_keepers(call, places, now, over, since) -> None:
    ranked = [p.key_name for p in order(call, places, now, since)]
    keeper = call.keeper if call.keeper in ranked and call.keeper not in over else None
    nxt = call.next_keeper if call.next_keeper in ranked and call.next_keeper not in over else None
    if keeper is None:
        keeper, nxt = nxt or (ranked[0] if ranked else None), None
    if nxt is None:
        nxt = next((n for n in ranked if n != keeper), None)
    call.keeper, call.next_keeper = keeper, nxt


def _person(p) -> list:
    return [str(p.user_id), p.shown or "", p.key_name]


def _change(call, places, joined, left, was) -> dict:
    """What everyone in the call is told: the number, the way, who came and who left, the keeper and the next. A full
    key goes only with someone the others must now make a secret with: in a mesh whoever came, else a keeper or next
    just named (both, when the two before left together)."""
    if call.path == MESH:
        fresh = joined
    else:
        fresh = [p for p in places if p.key_name in (call.keeper, call.next_keeper) and p.key_name not in was[:2]]
    return {"n": call.number, "path": call.path, "joined": [_person(p) for p in joined], "left": left,
            "keeper": call.keeper, "next": call.next_keeper, "keys": {p.key_name: p.key for p in fresh}}


def listed(call, places) -> dict:
    """The whole list, for someone in the call: its number, the way, each person with the name shown and the key's
    name (in the order their keys came), the keeper and the next, who is out of step, and the full keys a page needs
    (everyone's in a mesh, else the keeper's and the next's)."""
    places = _in_order(places)
    full = places if call.path == MESH else [p for p in places if p.key_name in (call.keeper, call.next_keeper)]
    return {"n": call.number, "path": call.path, "people": [_person(p) for p in places], "keeper": call.keeper,
            "next": call.next_keeper, "out": [p.key_name for p in places if p.out_under],
            "keys": {p.key_name: p.key for p in full}}


# --------------------------------------------------------------------------- the keeper's work

def current(call, n) -> bool:
    """Whether ``n`` is a number of the present keeper: from when it was named to the newest. (Not only the newest:
    while people join one after another, a secret is for a list a moment old by the time it arrives.)"""
    return call.keeper_since is not None and call.keeper_since <= n <= call.number


def sent(call, n, now) -> None:
    """The keeper sent a secret, or its tag, for number ``n``. What came after ``n`` it still owes, from now."""
    if call.keeper_sent is None or n > call.keeper_sent:
        call.keeper_sent = n
        call.owed_at = None if n == call.number else now


def silent(call, now, since=None) -> Optional[bool]:
    """Whether the keeper is silent; None while it is too early to say. The time in which the server could hear nobody
    (before ``since``) is not counted."""
    if call.owed_at is None:
        return False
    owed_at = call.owed_at if since is None else max(call.owed_at, since)
    if (call.keeper_paired_at is not None and call.keeper_paired_at >= call.owed_at
            and not _past(owed_at, now, PAIRING_SECONDS)):
        return False
    return True if _past(owed_at, now, SILENT_SECONDS) else None


def _lone(call, now) -> bool:
    """The one change of keeper in LONE_SECONDS that a single page can bring about, used up here."""
    if not _past(call.lone_ask_at, now, LONE_SECONDS):
        return False
    call.lone_ask_at = now
    return True


def _may_take_over(call, places, now, *, slowly) -> bool:
    """Whether another keeper may be named now. ``slowly``: with ever more time between, for one that sends."""
    if _named(places, call.keeper) is None or _named(places, call.next_keeper) is None:
        return False
    wait = TAKEOVER_SECONDS
    if slowly and call.turns:
        wait = min(BRAKE_SECONDS * 2 ** (call.turns - 1), BRAKE_OVER_SECONDS)
    return _past(call.took_over_at, now, wait)


def _take_over(call, places, now, since, *, sends, alone=None) -> Optional[dict]:
    """Another keeper, under a new number. A next in line that is itself out of step, or on whose word alone this is
    (``alone``), does not take over while somebody else holds the right secret: nobody makes themselves keeper."""
    if _past(call.took_over_at, now, BRAKE_OVER_SECONDS):
        call.turns = None
    if sends:
        call.turns = (call.turns or 0) + 1
    keeper, nxt = _named(places, call.keeper), _named(places, call.next_keeper)
    passed = [keeper]
    others = [p for p in places if p is not keeper and p is not nxt]
    if (nxt.out_under or nxt is alone) and any(_right(call, p, now) for p in others):
        passed.append(nxt)
    call.took_over_at = now
    return settle(call, places, now, passed=passed, since=since)


def _without(call, p) -> bool:
    """Whether ``p`` asked under this keeper and has no secret since."""
    return bool(p.asked) and current(call, p.asked) and (p.confirmed or 0) < p.asked


def ask(call, places, place, n, now, since=None) -> Tagged:
    """``place`` has no secret for number ``n``: the change when the keeper is passed over for it, and a step when the
    page is found to be the cause itself."""
    if not current(call, n) or place.key_name == call.keeper or place.stopped or (place.confirmed or 0) >= n:
        return Tagged(None, ())
    place.asked = n
    quiet = silent(call, now, since)
    if quiet is None:
        return Tagged(None, ())
    if quiet:
        gone = _may_take_over(call, places, now, slowly=False)
        return Tagged(_take_over(call, places, now, since, sends=False) if gone else None, ())
    asking = [p for p in places if p.key_name != call.keeper and _without(call, p)]
    counted = [p for p in asking if (p.asks_spent or 0) < ASKS_EACH]
    # When most of the call has no secret it is not these pages, whatever they asked before, and nobody should wait.
    mostly = _mostly(asking, places, _named(places, call.keeper))
    if place not in counted and not mostly:
        if place.out_cause:
            return Tagged(None, ())
        place.out_under, place.out_cause = place.out_under or call.keeper, True
        return Tagged(None, ((place.key_name, "cause"),))
    if not _may_take_over(call, places, now, slowly=not mostly):
        return Tagged(None, ())
    alone = place if not mostly and len(counted) < 2 else None
    if alone and not _lone(call, now):
        return Tagged(None, ())
    for p in counted:
        p.asks_spent = (p.asks_spent or 0) + 1
    return Tagged(_take_over(call, places, now, since, sends=True, alone=alone), ())


def agrees(call, keeper, place, n, value) -> bool:
    """Whether ``place`` only says what the keeper has said already, the same mark for ``n``: noted then, on its own
    row and nowhere else, just as ``tag`` would. That is nearly every mark of a call, so they need not wait for one
    another; whatever else a mark may be, ``tag`` looks at all the places for."""
    if (keeper is None or place is None or place is keeper or keeper.key_name != call.keeper or not current(call, n)
            or keeper.tag_n != n or keeper.tag != value or place.stopped or place.out_under or place.out_cause
            or (place.tag_n or 0) >= n):
        return False
    place.tag_n, place.tag, place.confirmed, place.asks_spent = n, value, n, None
    return True


def tag(call, places, place, n, value, now, since=None) -> Tagged:
    """``place`` holds, for number ``n``, the secret with this mark. Compared with the keeper's, whichever of the two
    comes first; only a page's first mark for a number counts. A page out of step says the same one again until that is
    mended: when it came first, another keeper may have been too soon."""
    again = bool(place.out_under) and place.tag_n == n and place.tag == value
    if not current(call, n) or place.stopped or ((place.tag_n or 0) >= n and not again):
        return Tagged(None, ())
    place.tag_n, place.tag = n, value
    keeper = _named(places, call.keeper)
    if place is keeper:
        sent(call, n, now)
        call.confirmed, call.secret_at, place.confirmed = n, now, n
        looked = [p for p in places if p is not keeper and p.tag_n == n]
    elif keeper is not None and keeper.tag_n == n:
        looked = [place]
    else:
        return Tagged(None, ())
    steps, wrong = {}, False
    for p in looked:
        if p.tag == keeper.tag:
            if p.out_under:
                steps[p.key_name] = "in"
            p.confirmed, p.out_under, p.out_cause, p.asks_spent = n, None, None, None
        elif p.out_cause:
            continue
        elif p.out_under in (None, keeper.key_name):
            if p.out_under is None:
                steps[p.key_name] = "out"
            p.out_under, wrong = keeper.key_name, True
        else:
            p.out_cause = True
            steps[p.key_name] = "cause"
    differ = [p for p in places if p is not keeper and not p.stopped and p.tag_n == n and p.tag != keeper.tag]
    # The keeper is the one that is wrong: more than half of the others, two at least, hold something else.
    mostly = _mostly(differ, places, keeper)
    change = None
    if (mostly or wrong) and _may_take_over(call, places, now, slowly=not mostly) and (mostly or _lone(call, now)):
        if mostly:
            for p in differ:
                if p.out_under == keeper.key_name and not p.out_cause:
                    p.out_under = None
                    steps[p.key_name] = "in"
        change = _take_over(call, places, now, since, sends=True)
    return Tagged(change, tuple(steps.items()))


def _mostly(some, places, keeper) -> bool:
    """Whether ``some`` are more than half of the others, two at least. Pages that have stopped are not asked."""
    others = [p for p in places if p is not keeper and not p.stopped]
    return len(some) > 1 and 2 * len(some) > len(others)


def stopped(call, places, place, now, since=None) -> Optional[dict]:
    """``place``'s page says it has stopped: it threw its secret away (the server was out of its reach too long) and
    waits for its person to press a button, which brings a new key. It keeps its place, since a call ends with its last
    one, but makes no secret for the others: it goes to the end of the order."""
    place.stopped = True
    place.confirmed = place.asked = None
    return settle(call, places, now, since=since)


# --------------------------------------------------------------------------- the check

def begin_round(call, place, begun: int, now, after=None) -> tuple:
    """(number of the round, whether it began now). A press while one runs joins it, unless the page says that it is
    over there (``after``: the last round the page took to its end). ``begun``: how many this person has begun in the
    call; (None, False) when that is all they may."""
    if call.round_at is not None and call.round != after and not _past(call.round_at, now, ROUND_SECONDS):
        return call.round, False
    if begun >= ROUNDS_EACH:
        return None, False
    call.round = (call.round or 0) + 1
    call.round_at = now
    place.rounds_begun = (place.rounds_begun or 0) + 1
    return call.round, True
