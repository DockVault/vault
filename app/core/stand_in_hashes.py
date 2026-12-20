"""The password hashes a sign-in checks for a name that is no account, so that such a name costs what an account
costs, whatever parameters the stored hashes were made with.

A sign-in for a name that is no account still checks the password, against a stand-in Argon2 hash
(app/services/auth_service.py), so that its answer takes as long as an account's. That holds only while the
stand-in costs what the stored hashes cost. A hash costs what its own parameters say (variant, version, memory,
passes and lanes, all written in its PHC prefix), and a stored hash keeps the parameters it was made with: a
change to the hasher leaves the accounts made before it on the earlier ones. A single stand-in made with the
hasher's parameters would then cost more or less than those accounts, and the time a sign-in takes would tell a
name that is no account from one that is.

So there is one stand-in for each parameter set the stored hashes hold, counted at the start in one bounded query
and kept for the life of the process, the hasher's own set always among them. A name that is no account is given
one of them, chosen from the name by a keyed hash, each as often as accounts hold its set. The choice is fixed
for a name: a fresh draw at each attempt would give one name a spread of times where an account has a single
time, and some twenty attempts would tell them apart even where the averages agree.

Temporary credentials are counted apart, from their own hashes, since a temporary credential's sign-in checks
the credential's hash.

With one parameter set, the hasher's (every account on one setting, the table empty, or the count not made),
every name is given the hasher's own stand-in, made from the same password as before, and nothing is keyed.
"""
from __future__ import annotations

import bisect
import hashlib
import hmac
import os
import re
import threading
import time
from typing import Dict, NamedTuple, Optional, Tuple

from argon2 import Type, low_level

from app.core import hash_slots
from app.core.security import hash_password

# The populations a stand-in stands in for.
ACCOUNTS = "accounts"
TEMPORARY_CREDENTIALS = "temporary credentials"
POPULATIONS = (ACCOUNTS, TEMPORARY_CREDENTIALS)

# The password every stand-in is made from. No account's: the result of a stand-in check is never used, so a
# sign-in that types it is refused all the same.
_SECRET = "dummy-account-do-not-use-x9Q2"

# The choice among stand-ins is keyed by HKDF-SHA256 of the deployment key (ENCRYPTION_KEY) under this label of
# its own, so it is the same on every process and every start of one deployment, and cannot be worked out
# without that key.
_HKDF_INFO = b"dockvault sign-in stand-in hash choice v1"

# The count reads this much of each stored hash: its PHC prefix fits well inside, and the rest of the hash is
# never read. At most ROW_LIMIT rows are read, and at most MAX_SETS parameter sets get a stand-in: the hasher's
# own and the ones held by the most rows.
_PREFIX_CHARS = 48
ROW_LIMIT = 200_000
MAX_SETS = 8

# A stand-in is made only for a set within these bounds, so a stored hash cannot make the start allocate more than
# a gibibyte or run for long. The accounts of a set outside them (none are made so by this vault) are not stood in
# for.
_MAX_MEMORY_KIB = 1024 * 1024
_MAX_PASSES = 10
_MAX_LANES = 8
_VERSIONS = (0x10, 0x13)
_TYPES = {"argon2id": Type.ID, "argon2i": Type.I, "argon2d": Type.D}

# The PHC prefix of an Argon2 hash. A hash of version 0x10 names no version.
_HEAD = re.compile(r"\$(argon2id|argon2i|argon2d)\$(?:v=([0-9]{1,3})\$)?m=([0-9]{1,10}),t=([0-9]{1,10}),"
                   r"p=([0-9]{1,10})\$")


class ParameterSet(NamedTuple):
    """What a stored Argon2 hash costs to check, as its PHC prefix says it."""
    variant: str
    version: int
    memory_cost: int
    time_cost: int
    parallelism: int


def parameter_set(stored) -> Optional[ParameterSet]:
    """The parameter set at the head of ``stored``, or None when it is not an Argon2 PHC string."""
    if not isinstance(stored, str):
        return None
    match = _HEAD.match(stored)
    if match is None:
        return None
    variant, version, memory, passes, lanes = match.groups()
    return ParameterSet(variant, 0x10 if version is None else int(version), int(memory), int(passes), int(lanes))


# The hasher's own stand-in, made as before, at import. Its turn (app/core/hash_slots.py) is waited for as long as it
# takes: the process cannot start without it.
with hash_slots.turn(wait=None):
    _CURRENT_HASH = hash_password(_SECRET)
CURRENT = parameter_set(_CURRENT_HASH)


def _within_bounds(params: ParameterSet) -> bool:
    return (params.version in _VERSIONS and 1 <= params.time_cost <= _MAX_PASSES
            and 1 <= params.parallelism <= _MAX_LANES
            and 8 * params.parallelism <= params.memory_cost <= _MAX_MEMORY_KIB)


def _make(params: ParameterSet) -> str:
    """A stand-in hash with ``params``: the hasher's own for its set, else one made with that set."""
    if params == CURRENT:
        return _CURRENT_HASH
    with hash_slots.turn(wait=None):    # made at the start, which waits for its turn as long as it takes
        return low_level.hash_secret(_SECRET.encode("utf-8"), os.urandom(16), time_cost=params.time_cost,
                                     memory_cost=params.memory_cost, parallelism=params.parallelism, hash_len=32,
                                     type=_TYPES[params.variant], version=params.version).decode("ascii")


class Choice(NamedTuple):
    """The stand-ins of one population: their sets in a fixed order, their hashes, and the running totals of
    their weights (the last is the sum)."""
    sets: Tuple[ParameterSet, ...]
    hashes: Tuple[str, ...]
    ends: Tuple[int, ...]

    def weights(self) -> Dict[ParameterSet, int]:
        return {params: end - start for params, start, end in zip(self.sets, (0,) + self.ends[:-1], self.ends)}


_ONLY_CURRENT = Choice((CURRENT,), (_CURRENT_HASH,), (1,))


def choice_for(counts: Dict[ParameterSet, int]) -> Choice:
    """The stand-ins for a population whose stored hashes hold ``counts`` of each set: one for each set present
    and within bounds, at most MAX_SETS with the hasher's own, each weighted by its count. The hasher's own set
    is always there, weighted by its count, at least 1, so the next account made has its stand-in too; with
    nothing else present it is the only one."""
    held = {params: int(n) for params, n in counts.items()
            if int(n) > 0 and (params == CURRENT or _within_bounds(params))}
    others = sorted((params for params in held if params != CURRENT), key=lambda params: (-held[params], params))
    chosen = sorted(others[:MAX_SETS - 1] + [CURRENT])
    if chosen == [CURRENT]:
        return _ONLY_CURRENT
    ends, total = [], 0
    for params in chosen:
        total += max(held.get(params, 0), 1) if params == CURRENT else held[params]
        ends.append(total)
    return Choice(tuple(chosen), tuple(_make(params) for params in chosen), tuple(ends))


def count(session, column) -> Dict[ParameterSet, int]:
    """How many of the stored hashes in ``column`` hold each parameter set, in one query that reads at most
    ROW_LIMIT rows, and of each only the head. Raises what the database raises."""
    from sqlalchemy import func, select
    counts: Dict[ParameterSet, int] = {}
    query = select(func.substr(column, 1, _PREFIX_CHARS)).limit(ROW_LIMIT)
    for (head,) in session.execute(query, execution_options={"yield_per": 5000}):
        params = parameter_set(head)
        if params is not None:
            counts[params] = counts.get(params, 0) + 1
    return counts


_lock = threading.Lock()
_installed: Dict[str, Choice] = {}


def _columns():
    from app.core.models import TemporaryCredential, User
    return {ACCOUNTS: User.password_hash, TEMPORARY_CREDENTIALS: TemporaryCredential.credential_hash}


def _count_with(session_factory, column) -> Dict[ParameterSet, int]:
    if session_factory is None:
        from app.core.database import get_db_context
        with get_db_context() as db:
            return count(db, column)
    db = session_factory()
    try:
        return count(db, column)
    finally:
        try:
            db.rollback()
        finally:
            db.close()


def prepare(session_factory=None) -> bool:
    """Count each population's parameter sets and make their stand-ins, in a session of ``session_factory`` (the
    application's database when None). A population that could not be counted gets the hasher's own stand-in
    only. Never raises; True when every population was counted."""
    counted = True
    for population, column in _columns().items():
        try:
            made = choice_for(_count_with(session_factory, column))
        except Exception:  # noqa: BLE001 -- the hasher's own stand-in stays, as before
            made, counted = _ONLY_CURRENT, False
        with _lock:
            _installed[population] = made
    return counted


def prepare_in_background(attempts: int = 5, wait_seconds: float = 15.0) -> threading.Thread:
    """prepare() on a thread of its own, for a process that starts without waiting on the database: tried again
    a few times while the database cannot be read. Until it is done, the hasher's own stand-in is used."""
    def run():
        from app.core.safe_log import safe_event
        for attempt in range(max(1, int(attempts))):
            if attempt:
                time.sleep(wait_seconds)
            if prepare():
                safe_event('sign-in.stand-ins.ready')
                return
        safe_event('sign-in.stand-ins.not-counted')

    thread = threading.Thread(target=run, daemon=True, name="sign-in-stand-ins")
    thread.start()
    return thread


def installed(population: str = ACCOUNTS) -> Choice:
    """The stand-ins a population's names are given now."""
    return _installed.get(population) or _ONLY_CURRENT


def describe() -> str:
    """One line for the start's output: how many parameter sets each population's names stand in for."""
    return ", ".join(f"{len(installed(population).sets)} parameter set(s) for {population}"
                     for population in POPULATIONS)


def reset() -> None:
    """Back to the hasher's own stand-in for every population, as before the start's count."""
    with _lock:
        _installed.clear()


_keys: Dict[str, bytes] = {}


def _key() -> bytes:
    from app.core.config import settings
    secret = getattr(settings, "encryption_key", "") or ""
    key = _keys.get(secret)
    if key is None:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_HKDF_INFO).derive(secret.encode("utf-8"))
        _keys.clear()
        _keys[secret] = key
    return key


def position(name, total: int) -> int:
    """Where ``name`` falls among ``total`` equal places, 0 to total - 1: the first 64 bits of its keyed
    HMAC-SHA256, scaled. The same name always falls in the same place on one deployment. ``name`` is taken exactly
    as given: the caller passes the name as its sign-in counts it (for_name)."""
    text = "" if name is None else str(name)
    digest = hmac.new(_key(), text.encode("utf-8", "surrogatepass"), hashlib.sha256).digest()
    return (int.from_bytes(digest[:8], "big") * int(total)) >> 64


def for_name(name, population: str = ACCOUNTS) -> str:
    """The stand-in hash a sign-in checks for ``name`` when it is no account (or, for TEMPORARY_CREDENTIALS, no
    temporary credential): the same one for the name every time, each set given to names as often as the stored
    hashes hold it.

    ``name`` is the name exactly as the sign-in tells names apart, and nothing more is folded here: an account's
    sign-in passes the name its attempt is counted under (app/services/auth_service.py counted_name, the fold its
    lookup uses), a temporary credential's the name as typed (looked up exactly). So the ways of typing a name the
    sign-in takes for one share a stand-in, and names it tells apart are each drawn on their own. Folding more here
    would give a name the sign-in tells apart from an account's (a space before it, an accent) the stand-in that
    account's name would get were it no account: with two parameter sets in use, timing the two would tell whether
    the account exists."""
    made = installed(population)
    if len(made.hashes) == 1:
        return made.hashes[0]
    return made.hashes[bisect.bisect_right(made.ends, position(name, made.ends[-1]))]
