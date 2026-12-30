"""Who can open an item that is sealed in the browser: the people it is for, or the server beside them.

An item of some kind (an event of the calendar is the first) is sealed in the browser with a key of its own, new with
every change. Two answers to "who can open this?" are built:

- ``server`` (people read "Vault"): the browser also hands the server that key. A compliance case, a search and a
  person who has no key of their own can then read the item through the server;
- ``nobody`` (people read "Nobody else"): only the people themselves hold the key.

This module knows no kind of item by itself. A module that has one calls ``register`` with the name of the managed
setting that holds the rule for it, and stores the answer in a column of its own, never empty. The rule is the
deployment's (.env, held by SETTINGS_LOCKED_KEYS), then the administrator's: always one of the two, or people choose
and one of them is proposed. ``rule`` takes the person who asks, so that a rule for a department or a person finds its
place here.

What every kind gets from here:

- ``check_new``, ``check_change``, ``check_beside``: a write names what the page has just shown its person, and is
  refused when it names nothing, or something that does not hold here. A page left open since yesterday, or an installed
  one of an older release, would otherwise write under a rule its person never saw;
- ``settle``: the one way a copy of a key comes and goes. Every save of an item calls it in its own transaction: the
  copies of the earlier text go, and a new one comes only with ``server``, after the item was opened with it;
- ``open_copies``: the one way a copy is read. It writes who asked and why before it hands out a key;
- ``who_can_open``: the answer for a page, in the words every page shows.

**How a copy is kept** (``item_key_copies``): sealed under a key derived from ENCRYPTION_KEY and bound to the kind, the
item, its number, the holder and the sealed text itself (app/core/security.py, seal_item_key), so a copy moved to
another row or put beside another text does not open. That protects against a dump of the database or a stolen disk of
it, not against whoever runs the server or holds a whole backup: a backup carries ENCRYPTION_KEY.

A copy that does not open (another ENCRYPTION_KEY after a restore, a changed row) is CANNOT_OPEN and never "no text":
the people's own keys go on working.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional, Tuple, Union

from app.core import case_context
from app.core import settings_registry as registry
from app.core.security import open_item_key, seal_item_key

SERVER = "server"
NOBODY = "nobody"
READERS = (SERVER, NOBODY)
# The byte an item's sealed text says it with: 0 is nobody but its people, 1 the server beside them.
MARKS = {NOBODY: 0, SERVER: 1}

# The values of a kind's setting: always the one, or people choose and the one named is proposed.
CHOOSE_SERVER = "choose_server"
CHOOSE_NOBODY = "choose_nobody"
CHOICES = (CHOOSE_SERVER, CHOOSE_NOBODY, SERVER, NOBODY)

KEY_BYTES = 32

# Why a copy is opened (``open_copies``).
FOR_A_CASE = "case"
FOR_A_PERSON_WITHOUT_A_KEY = "person_without_key"
FOR_A_SEARCH = "search"
REASONS = (FOR_A_CASE, FOR_A_PERSON_WITHOUT_A_KEY, FOR_A_SEARCH)

OLD_PAGE = "This page is older than the vault's rule. Reload it."
OTHER_READERS = "Who can open this was changed meanwhile. Reload the page before you save."
NOT_ALLOWED = {
    SERVER: "On this vault only the people themselves may be able to open this. Reload the page and save it again.",
    NOBODY: "On this vault administrators must be able to read this too. Reload the page and save it again.",
}
COPY_NEEDED = "This came without what administrators need to read it. Reload the page and save it again."
COPY_NOT_WANTED = ("This came with what administrators could read it with, and they must not. Reload the page and "
                   "save it again.")
COPY_DOES_NOT_FIT = "What came with this for administrators does not open it. Reload the page and save it again."
CANNOT_OPEN_SAYS = "The vault cannot open this. The people in it can still read it."


class ReadersRefused(Exception):
    """A write that is not taken: ``status`` and ``detail`` for the answer, ``code`` for the page."""

    def __init__(self, status: int, code: str, detail: str):
        super().__init__(detail)
        self.status, self.code, self.detail = status, code, detail


class Rule(NamedTuple):
    """Which answers a new item may have, the one proposed first, and which that is."""
    allowed: Tuple[str, ...]
    proposed: str


_RULES: Dict[str, Rule] = {
    CHOOSE_SERVER: Rule((SERVER, NOBODY), SERVER),
    CHOOSE_NOBODY: Rule((NOBODY, SERVER), NOBODY),
    SERVER: Rule((SERVER,), SERVER),
    NOBODY: Rule((NOBODY,), NOBODY),
}
_KINDS: Dict[str, str] = {}


def register(kind: str, setting: str) -> None:
    """Items of ``kind`` follow the rule in the managed setting ``setting``, whose values are CHOICES."""
    if not (kind.isascii() and kind.isidentifier() and len(kind) <= 16):
        raise ValueError(f"not a kind of item: {kind!r}")
    if _KINDS.setdefault(kind, setting) != setting:
        raise ValueError(f"{kind} already follows {_KINDS[kind]}")


def kinds() -> Tuple[str, ...]:
    return tuple(sorted(_KINDS))


def _known(kind: str) -> str:
    if kind not in _KINDS:
        raise ValueError(f"no such kind of item: {kind!r}")
    return kind


def rule(kind: str, person=None) -> Rule:
    """The rule for ``person``'s new items of ``kind``. Every person has the same one today."""
    return _RULES[registry.resolve(_KINDS[_known(kind)])]


# --------------------------------------------------------------------------- what a page shows

_WHO = {SERVER: "Administrators can read it", NOBODY: "Only the people invited can read it"}
_MORE = {
    SERVER: "The people invited, administrators of this vault and, in an approved investigation, an auditor can read "
            "it.",
    NOBODY: "Administrators cannot read it, and nobody can open it for you. Without your passphrase or your recovery "
            "key it is lost.",
}
# A person's own labels, on the items of either kind: they have no copy, whatever the setting says.
OWN_LABELS = "Your own labels: only you."
# Said to everybody who changes it, and true for all of them: whether a legal hold keeps anything is not told here.
FEWER = ("Administrators could read this until now. What was written before may be kept where your organisation has to "
         "keep it, and older backups may still open it.")


def who_can_open(readers: str) -> dict:
    """The answer to "who can open this?" for a page: ``readers``, one line, and what "more" says."""
    return {"readers": readers, "line": _WHO[readers], "more": _MORE[readers]}


def for_page(kind: str, person=None) -> dict:
    """What a page shows before the first word of a new item is written: the answers there are, the proposed one first,
    and what to say when a change leaves the server out."""
    allowed, proposed = rule(kind, person)
    return {"proposed": proposed, "choices": [who_can_open(one) for one in allowed], "fewer": FEWER}


# --------------------------------------------------------------------------- what a write names

def _named(shown) -> str:
    if not isinstance(shown, str) or shown not in READERS:
        raise ReadersRefused(409, "readers_not_named", OLD_PAGE)
    return shown


def _allowed(kind: str, shown: str, person) -> str:
    if shown not in rule(kind, person).allowed:
        raise ReadersRefused(409, "readers_not_allowed", NOT_ALLOWED[shown])
    return shown


def check_new(kind: str, shown, *, person=None) -> str:
    """The readers of a new item, as its page showed them to ``person``."""
    return _allowed(kind, _named(shown), person)


def check_change(kind: str, shown, *, before, standing: str, person=None) -> str:
    """The readers of an item from this change on. ``before`` is who the page said could open it until now, and must be
    what holds (``standing``): else its person never saw who could. An item whose answer the rule no longer allows is
    saved with one it does."""
    shown, before = _named(shown), _named(before)
    if before != standing:
        raise ReadersRefused(409, "readers_changed", OTHER_READERS)
    return _allowed(kind, shown, person)


def check_beside(shown, *, standing: str) -> None:
    """A text written to an item by somebody who does not decide who opens it (an answer to an invitation): the page
    showed what holds. The rule for new items is not asked."""
    if _named(shown) != standing:
        raise ReadersRefused(409, "readers_changed", OTHER_READERS)


# --------------------------------------------------------------------------- the copies

@dataclass(frozen=True)
class Item:
    """One sealed text: ``number`` is the revision it is, ``text`` the sealed bytes as they are stored."""
    kind: str
    id: uuid.UUID
    number: int
    text: bytes


def _copies(db, kind: str, item_id):
    from app.core.models import ItemKeyCopy
    return db.query(ItemKeyCopy).filter(ItemKeyCopy.kind == _known(kind), ItemKeyCopy.item_id == item_id)


def has_a_copy(kind: str, item_id, number):
    """A condition of a query: the vault has a copy of the key to the item of ``kind`` whose id and number the columns
    ``item_id`` and ``number`` name."""
    from sqlalchemy import exists
    from app.core.models import ItemKeyCopy as C
    return exists().where(C.kind == _known(kind), C.item_id == item_id, C.number == number, C.holder == SERVER)


def settle(db, item: Item, readers: str, key: Optional[bytes], *, opens: Callable[[bytes, bytes], None], by) -> None:
    """After ``item``'s new text was written, in the same transaction (the caller commits): the copies that opened its
    earlier texts are deleted, and with ``server`` the copy of ``key`` for this one is kept.

    ``opens(key, text)`` opens the text, compares what stands beside it, and raises ValueError where anything does not
    fit: a copy is never kept that was not tried. A key that is missing, or was sent and not wanted, is refused, so the
    page and the server never differ on who can open the item."""
    if readers not in READERS:
        raise ValueError(f"not an answer to who can open this: {readers!r}")
    if readers == SERVER:
        if not key:
            raise ReadersRefused(422, "copy_needed", COPY_NEEDED)
        if len(key) != KEY_BYTES:
            raise ReadersRefused(422, "copy_does_not_fit", COPY_DOES_NOT_FIT)
        try:
            opens(key, item.text)
        except ValueError:
            raise ReadersRefused(422, "copy_does_not_fit", COPY_DOES_NOT_FIT) from None
    elif key:
        raise ReadersRefused(422, "copy_not_wanted", COPY_NOT_WANTED)
    _copies(db, item.kind, item.id).delete(synchronize_session=False)
    if readers == SERVER:
        from app.core.models import ItemKeyCopy
        db.add(ItemKeyCopy(kind=item.kind, item_id=item.id, number=item.number, holder=SERVER, created_by=by,
                           sealed_key=seal_item_key(key, item.text, kind=item.kind, item_id=item.id,
                                                    number=item.number, holder=SERVER)))


def copy_along(db, item: Item, to: uuid.UUID) -> None:
    """Where there is a copy that opens ``item``, one for the same text under the id ``to`` as well, in the caller's
    transaction. The key is opened and sealed again in here and handed to nobody, so no row in the log says that
    somebody read something. A copy that does not open is not brought along."""
    from app.core.models import ItemKeyCopy
    kept = db.query(ItemKeyCopy.sealed_key, ItemKeyCopy.created_by).filter(
        ItemKeyCopy.kind == _known(item.kind), ItemKeyCopy.item_id == item.id, ItemKeyCopy.number == item.number,
        ItemKeyCopy.holder == SERVER).first()
    if kept is None:
        return
    its = {"kind": item.kind, "number": item.number, "holder": SERVER}
    try:
        key = open_item_key(kept.sealed_key, item.text, item_id=item.id, **its)
    except ValueError:
        return
    db.add(ItemKeyCopy(item_id=to, created_by=kept.created_by,
                       sealed_key=seal_item_key(key, item.text, item_id=to, **its), **its))


def drop_copies(db, kind: str, item_ids) -> None:
    """The copies of the items ``item_ids`` (a list, or a select of them) that nothing but its people may open any
    more, in the caller's transaction."""
    from app.core.models import ItemKeyCopy
    db.query(ItemKeyCopy).filter(ItemKeyCopy.kind == _known(kind), ItemKeyCopy.item_id.in_(item_ids)).delete(
        synchronize_session=False)


class NoKey(NamedTuple):
    """Why there is no key: ``missing`` (the server holds no copy) or ``cannot_open`` (it holds one that does not
    open)."""
    why: str


MISSING = NoKey("missing")
CANNOT_OPEN = NoKey("cannot_open")


def open_copies(db, items: Iterable[Item], *, why: str, person) -> Mapping[uuid.UUID, Union[bytes, NoKey]]:
    """The keys of ``items`` (of one kind) from the server's copies: for each id the key, MISSING or CANNOT_OPEN.

    The only reader of the copies. One row in the activity log says who asked (``person``), why (REASONS) and of which
    items a key was opened, and is committed BEFORE any key is handed out: where it cannot be written, nothing is
    opened. The commit ends the caller's transaction. For a case it is called inside case_context.acting_for, whose
    case the row then carries. tests/test_readers.py holds the callers to a list."""
    return {id_: key for (id_, _number), key in _opened(db, list(items), why=why, person=person, kept=False).items()}


def open_kept_copies(db, items: Iterable[Item], *, person) -> Mapping[Tuple[uuid.UUID, int], Union[bytes, NoKey]]:
    """As open_copies, for a case alone (inside case_context.acting_for), and by item and number: one item may come in
    several numbers, each as it was. Where there is no live copy of an item in that number, the one a legal hold kept
    (``held_item_key_copies``, the row as it was when it went) is taken. It opens only for the text it was made for, as
    a live one does, and is never kept readable either. The same row in the activity log is written first, and says how
    many of the keys came from what the hold kept."""
    return _opened(db, list(items), why=FOR_A_CASE, person=person, kept=True)


def _opened(db, items: List[Item], *, why: str, person, kept: bool) -> Dict[Tuple[uuid.UUID, int], Union[bytes, NoKey]]:
    if why not in REASONS or (why == FOR_A_CASE) != (case_context.current() is not None):
        raise ValueError(f"a copy is opened for one reason, and for a case only while acting for it: {why!r}")
    if not items:
        return {}
    if len({item.kind for item in items}) != 1:
        raise ValueError("copies of one kind at a time")
    from app.core.models import ItemKeyCopy
    kind = _known(items[0].kind)
    # A legal hold may have kept a copy of each of thousands of numbers of one item: those asked for, not all.
    ids, numbers = list({item.id for item in items}), list({item.number for item in items})
    copies = {(row.item_id, row.number): row.sealed_key
              for row in db.query(ItemKeyCopy.item_id, ItemKeyCopy.number, ItemKeyCopy.sealed_key).filter(
                  ItemKeyCopy.kind == kind, ItemKeyCopy.holder == SERVER, ItemKeyCopy.item_id.in_(ids),
                  ItemKeyCopy.number.in_(numbers))}
    held: Dict[Tuple[uuid.UUID, int], str] = {}
    if kept:
        from app.core.models import HeldItemKeyCopy as Held
        for row in db.query(Held.item_id, Held.number, Held.sealed_key).filter(
                Held.kind == kind, Held.holder == SERVER, Held.item_id.in_(ids), Held.number.in_(numbers)).order_by(
                Held.kept_at):
            if (row.item_id, row.number) not in copies:
                held.setdefault((row.item_id, row.number), row.sealed_key)
    answer: Dict[Tuple[uuid.UUID, int], Union[bytes, NoKey]] = {}
    for item in items:
        sealed = copies.get((item.id, item.number)) or held.get((item.id, item.number))
        if sealed is None:
            answer[(item.id, item.number)] = MISSING
            continue
        try:
            answer[(item.id, item.number)] = open_item_key(sealed, item.text, kind=kind, item_id=item.id,
                                                           number=item.number, holder=SERVER)
        except ValueError:
            answer[(item.id, item.number)] = CANNOT_OPEN
    opened: List[str] = [str(id_) for (id_, _number), key in answer.items() if isinstance(key, bytes)]
    from_hold = sum(isinstance(key, bytes) and where in held for where, key in answer.items())
    from app.services.audit_logger import AuditLogger
    AuditLogger(db).log_action(
        action="item_copies_opened", status="success", user=person, resource_type=kind,
        resource_id=opened[0] if len(set(opened)) == 1 else None,
        details={"reason": why, "kind": kind, "count": len(opened), "item_ids": list(dict.fromkeys(opened)),
                 **({"failed": sum(key is CANNOT_OPEN for key in answer.values())}
                    if CANNOT_OPEN in answer.values() else {}),
                 **({"kept": from_hold} if from_hold else {})})
    return answer
