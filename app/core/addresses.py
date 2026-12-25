"""Whether this vault keeps the addresses people connect from, and what is written in their place where it does not.

With ``KEEP_NO_ADDRESSES=true`` nothing that lasts holds a client's address or a part of one: no table, no key or
value in Redis, no line of a log, no notice, mail or export. This module is the one place that decides it:

- :func:`address_for_record` (and :func:`current_address_for_record`, for the request being answered) is what may be
  written down. As shipped it is the address as given; with the setting it is None.
- :func:`address_to_show` (and :func:`details_to_show`, for an event's details) is what an answer may name of an
  address stored earlier.
- :func:`throttle_subject` is what a count kept outside this process is kept under: the address as
  app/core/sign_in_lockout.py source_of writes it (an IPv6 one its /64), or, with the setting, a stand-in for it.
- :func:`place_to_bind` and :func:`is_bound_to` are for what holds only for the place it was made from (a download
  begun from a link, a sign-in at a provider).
- :class:`ClientAddress` is the type of every column that holds an address, but for the audit log's, whose one writer
  records what its levels allow (app/core/audit_privacy.py: with the setting, no address).

What needs the address itself reads it for the length of the request (app/core/net_utils.py: client_ip) and writes it
nowhere: the trusted proxies, the networks the administration may be used from, the limits on open connections.
tests/test_addresses.py reads the source and refuses a new use of an address that goes round this module.

**The stand-in.** ``place-`` and 128 bits, in hex, of HMAC-SHA256 over what source_of gives, under a random key that is
only ever in memory. A key is used for a day (KEY_SECONDS); after that a new one is made, and the one before is known
for an hour more (KEY_GRACE_SECONDS) for what was locked or bound under it, then overwritten. So a stand-in tells the
vault that two requests came from one place on one day, and tells nobody which: with the key gone it cannot be tried
against a list of addresses, by the vault's owner either. A count kept under a place alone begins again when the key
changes, and when the web process starts; what is counted for an account (the account-wide lock) does not use it.

**One key for all processes.** The web process makes the keys. The SFTP server and the administration on demand count
in the same places, so they ask it, over a Unix socket (SOCKET_NAME) in the directory of the SFTP host key, the one
place both halves of a split deployment share already: it can be opened only by the account the vault runs as, and
holds nothing on the disk. A process that cannot ask (the web process is still starting, or its directory cannot hold
a socket) uses a key of its own and asks again: until then its counts by place are its own, and nothing else changes.

**One web process.** A vault runs one, and this leans on it. A second one beside it would make keys of its own, take
the socket's name from the first, and count the same place under another stand-in: every limit by place would give a
second set of guesses, a lock by place would hold in one of the two only, and its start would drop the first one's
locks by place (sign_in_lockout.drop_places). Before a vault runs two (app/core/one_at_a_time.py), the second must ask
for the keys as the SFTP server does (follow), and only the one that holds a claim may make them (serve).
"""
import hashlib
import hmac
import os
import re
import secrets
import socket
import struct
import threading
import time
from pathlib import Path
from typing import List, Optional

from sqlalchemy import String
from sqlalchemy.types import TypeDecorator

KEY_BYTES = 32
KEY_SECONDS = 24 * 3600
KEY_GRACE_SECONDS = 3600

SOCKET_NAME = ".places"
# How often a process that asks for the keys asks again, and how long it waits for the answer.
ASK_AGAIN_SECONDS = 30
ASK_TIMEOUT_SECONDS = 0.5
# How often the web process looks whether a key's time is over, with nobody asking.
TURN_SECONDS = 30

STAND_IN_PREFIX = "place-"
_STAND_IN = re.compile(re.escape(STAND_IN_PREFIX) + r"[0-9a-f]{32}")
_DOMAIN = b"dockvault place 1\x00"
_ANSWER = struct.Struct(f"!4s{KEY_BYTES}sd{KEY_BYTES}sd")
_MAGIC = b"DVP1"

# What the pages say once where an address used to stand.
KEEPS_NONE = "This vault keeps no addresses."


def keeps_addresses(settings=None) -> bool:
    """Whether addresses are kept as the other settings say (True, as shipped) or not at all."""
    if settings is None:
        from app.core.config import settings
    return not getattr(settings, "keep_no_addresses", False)


def address_for_record(address):
    """``address`` as it may be written down: itself, or None in a vault that keeps no addresses. A stand-in left from
    a time it kept none is no address, and is never written down as one."""
    return address if keeps_addresses() and not is_stand_in(address) else None


def current_address_for_record() -> Optional[str]:
    """The address of the request being answered as it may be written down; None outside a request."""
    if not keeps_addresses():
        return None
    from app.core import net_utils
    return net_utils.current_client_ip()


def address_to_show(stored):
    """A stored address as an answer may name it: itself, or None in a vault that keeps no addresses, also while those
    it stored before are still being taken out."""
    return stored if keeps_addresses() else None


def details_to_show(details):
    """The details of a recorded event as an answer may give them: without what they name an address by, in a vault
    that keeps none, as address_to_show is of the event's own."""
    if keeps_addresses() or not isinstance(details, dict):
        return details
    from app.core.audit_rewrite import details_without_addresses
    return details_without_addresses(details)


def throttle_subject(address=None) -> str:
    """What a count of one place is kept under where it is kept outside this process (Redis, the database).

    ``address`` is what the caller recorded: the address, or None in a vault that keeps none, where the address the
    request came from is read here and only its stand-in is returned."""
    from app.core.sign_in_lockout import source_of
    if keeps_addresses():
        return source_of(address)
    source = _source(address)
    return source if source == "unknown" else _stand_in(_ring().current, source)


def throttle_subjects(address=None) -> List[str]:
    """Every name one place may be known by now, today's first: what is in force (a lock, a link's download) is looked
    for under each. One, but for the hour after a key's day."""
    from app.core.sign_in_lockout import source_of
    if keeps_addresses():
        return [source_of(address)]
    source = _source(address)
    if source == "unknown":
        return [source]
    ring = _ring()
    return [_stand_in(key, source) for key in (ring.current, ring.previous) if key is not None]


def place_to_bind(address=None) -> str:
    """What to store with something that holds only for the place it was made from; is_bound_to reads it."""
    return (address or "") if keeps_addresses() else throttle_subject(address)


def is_bound_to(stored, address=None) -> bool:
    """Whether ``stored`` (place_to_bind) names the place this request comes from."""
    if keeps_addresses():
        return stored == (address or "")
    return stored in throttle_subjects(address)


class ClientAddress(TypeDecorator):
    """A column that holds a client's address, and none in a vault that keeps no addresses, whatever a writer hands
    it: the last of this module's guards. ``empty`` is what stands in a column that must hold something."""
    impl = String
    cache_ok = True

    def __init__(self, length: int, empty: Optional[str] = None):
        super().__init__(length)
        self.empty = empty

    def process_bind_param(self, value, dialect):
        return value if keeps_addresses() else self.empty


def is_stand_in(text) -> bool:
    """Whether ``text`` is a stand-in: a page says "one place" for it, never the characters."""
    return isinstance(text, str) and _STAND_IN.fullmatch(text) is not None


def _source(address) -> str:
    from app.core import net_utils
    from app.core.sign_in_lockout import source_of
    if is_stand_in(address):                      # a stand-in is never stood in for again
        address = None
    return source_of(address or net_utils.current_client_ip())


def _stand_in(key, source: str) -> str:
    digest = hmac.new(bytes(key), _DOMAIN + source.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()
    return STAND_IN_PREFIX + digest[:32]


# --- the keys ---------------------------------------------------------------------------------------------------

class _Ring:
    """Today's key and, for an hour after its day, the one before. ``made`` and ``made_before`` say when each was made,
    in seconds since the epoch, and are None of a key that came from another process."""

    def __init__(self, now: float, current=None, left: float = KEY_SECONDS, previous=None, previous_left: float = 0.0):
        self.current = bytearray(current if current is not None else secrets.token_bytes(KEY_BYTES))
        self.until = now + left
        self.previous = bytearray(previous) if previous is not None and previous_left > 0 else None
        self.previous_until = now + previous_left
        self.made, self.made_before = time.time() if current is None else None, None

    def turn(self, now: float) -> None:
        """Make a new key when today's day is over, and forget the one before when its hour is."""
        if self.previous is not None and now >= self.previous_until:
            _overwrite(self.previous)
            self.previous = None
        if now < self.until:
            return
        if self.previous is not None:
            _overwrite(self.previous)
        self.previous, self.previous_until = self.current, self.until + KEY_GRACE_SECONDS
        self.current, self.until = bytearray(secrets.token_bytes(KEY_BYTES)), now + KEY_SECONDS
        self.made, self.made_before = time.time(), self.made
        if now >= self.previous_until:            # nobody looked for longer than the hour
            _overwrite(self.previous)
            self.previous = None

    def forget(self) -> None:
        for key in (self.current, self.previous):
            if key is not None:
                _overwrite(key)


def _overwrite(key: bytearray) -> None:
    for n in range(len(key)):
        key[n] = 0


_lock = threading.Lock()
_held: Optional[_Ring] = None
_made_here = False               # this process makes the keys (serve)
_asked_for = False               # _held came from the process that makes them
_ask_after = 0.0
_said = False
_following = False


def _ring() -> _Ring:
    """The keys in force now. In the process that makes them, its own; in another, the ones it was given, asked for
    again every ASK_AGAIN_SECONDS and the moment today's time is over (a lock the web process arms under the new key is
    then known here at once), or its own while there is nobody to ask."""
    global _held, _asked_for, _ask_after
    with _lock:
        now = time.monotonic()
        if not _made_here and now >= _ask_after:
            _ask_after = now + ASK_AGAIN_SECONDS
            given = _ask(now)
            if given is not None:
                if _held is not None:
                    _held.forget()
                _held, _asked_for = given, True
            elif _held is None or (_asked_for and now >= _held.until):
                # Nobody answers at the end of the day: a new key of its own, made below, and the one before for its
                # hour, so a place locked out a moment ago is not let in.
                _held, _asked_for = _held or _Ring(now), False
                _say_apart()
        if _held is None:
            _held = _Ring(now)
        if _made_here or not _asked_for:
            _held.turn(now)
        _ask_after = min(_ask_after, _held.until)
        # A copy: the caller computes with it outside the lock, and a turn overwrites the keys it drops.
        return _Ring(now, _held.current, _held.until - now, _held.previous, _held.previous_until - now)


def oldest_key_made() -> Optional[float]:
    """When the oldest key that is still known was made (seconds since the epoch). What was last counted under a
    stand-in before that can be met by nobody any more. None in a process that does not make the keys."""
    if keeps_addresses() or not _made_here:
        return None
    _ring()                                       # a key whose hour is over goes first
    with _lock:
        return _held.made if _held.previous is None else _held.made_before


def socket_path() -> Path:
    from app.core.config import settings
    return Path(settings.sftp_host_key_path).parent / SOCKET_NAME


def _ask(now: float) -> Optional[_Ring]:
    """The web process's keys, or None without an answer. ASK_TIMEOUT_SECONDS is for the whole of it: a sign-in waits
    for this."""
    if not hasattr(socket, "AF_UNIX"):
        return None
    ends = time.monotonic() + ASK_TIMEOUT_SECONDS
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as line:
            line.settimeout(ASK_TIMEOUT_SECONDS)
            line.connect(str(socket_path()))
            answer = b""
            while len(answer) < _ANSWER.size:
                left = ends - time.monotonic()
                if left <= 0:
                    return None
                line.settimeout(left)
                part = line.recv(_ANSWER.size - len(answer))
                if not part:
                    return None
                answer += part
    except OSError:
        return None
    magic, current, left, previous, previous_left = _ANSWER.unpack(answer)
    if magic != _MAGIC:
        return None
    # Its time may end while the answer is on its way: used for this one question then, and asked for again at the next.
    return _Ring(now, current, max(left, 0.0), previous, previous_left)


def _say_apart() -> None:
    global _said
    if _said:
        return
    _said = True
    from app.core.safe_log import safe_event
    safe_event("addresses.key.own")


def follow() -> None:
    """Keep this process's keys those of the web process: the SFTP server and the administration on demand call it as
    they start. Its thread also drops a key whose time is over while nobody signs in. Nothing where addresses are
    kept."""
    global _following
    if keeps_addresses():
        return
    with _lock:
        if _following or _made_here:
            return
        _following = True

    def run():
        while True:
            try:
                _ring()
            except Exception:  # noqa: BLE001 -- the next turn asks again
                pass
            time.sleep(ASK_AGAIN_SECONDS)
    threading.Thread(target=run, name="place-keys", daemon=True).start()


def serve() -> bool:
    """Make the keys in this process, the web server's, and give them to the others that ask (the module docstring).
    Returns whether others can ask. Nothing where addresses are kept, and nothing twice."""
    global _held, _made_here, _asked_for
    if keeps_addresses():
        return False
    with _lock:
        if _made_here:
            return True
        _held, _made_here, _asked_for = _Ring(time.monotonic()), True, False
    listener = _listen()
    threading.Thread(target=_give, args=(listener,), name="place-keys", daemon=True).start()
    if listener is None:
        from app.core.safe_log import safe_event
        safe_event("addresses.key.unshared")
    return listener is not None


def _listen() -> Optional[socket.socket]:
    if not hasattr(socket, "AF_UNIX"):
        return None
    path, listener = socket_path(), None
    try:
        path.unlink(missing_ok=True)              # what the start before this one left
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        before = os.umask(0o177)                  # nobody but the account the vault runs as, from the first moment
        try:
            listener.bind(str(path))
        finally:
            os.umask(before)
        listener.listen(8)
        listener.settimeout(TURN_SECONDS)
        return listener
    except OSError:
        if listener is not None:
            listener.close()
        return None


def _give(listener: Optional[socket.socket]) -> None:
    while True:
        line = None
        try:
            if listener is None:
                time.sleep(TURN_SECONDS)
            else:
                line, _ = listener.accept()
        except TimeoutError:
            pass
        except OSError:
            time.sleep(1)
        try:
            ring = _ring()                        # also turns the keys when their time is over
            if line is not None:
                now = time.monotonic()
                line.settimeout(ASK_TIMEOUT_SECONDS)
                line.sendall(_ANSWER.pack(_MAGIC, bytes(ring.current), ring.until - now,
                                          bytes(ring.previous) if ring.previous is not None else b"",
                                          ring.previous_until - now if ring.previous is not None else 0.0))
        except OSError:
            pass
        finally:
            if line is not None:
                line.close()
