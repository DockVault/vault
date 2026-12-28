"""What passes between a browser and the media server's signalling, which goes through this server.

A browser in a group call never talks to the media server's control port itself, and never holds a ticket for it: this
server checks its session and its place in the call, opens the connection for it (app/core/media_server.py) and passes
the messages on. Only sound and pictures go straight to the media server, encrypted by the browsers.

It is not a pipe. LiveKit's messages are protobuf envelopes with exactly one field, whose number says what the message
is. That number is read here, never the content (but for one mark and the trickle candidate, below), and only what the
page needs goes through:

- Towards the media server (``UP``): the two descriptions of a connection, addresses, a new track, mute, which tracks to
  receive and how large, leave, the state after a reconnect, and the pulse. Not: names and metadata, who may receive
  this person, data tracks and stored data, track details, and "simulate", with which a page could make the server drop
  or slow it.
- A new track must carry the mark that its frames are encrypted, or the passage closes: a page that would send plain
  sound is wrong, whatever made it so.
- A trickle message carries one address as a short piece of text (JSON). That text is read here and written anew from
  its known fields, so only a small, well-formed object of the right shape reaches the media server; one that cannot be
  read, or whose fields have the wrong type, closes the passage.
- Back to the page (``DOWN``): all it sends but a renewed ticket and a move to another room, which holds one.
- A kind that is not known, either way, is dropped and counted by its number. The media server and the page's library
  are pinned together, so that happens only with a media server elsewhere of another version.

- One message is added: where the deployment names an address of the media server inside its own network, each address
  the media server gives a page is followed by the same with that one (``inside``), for people in the same office,
  whose router may not take them out and back in again.

Each message has a largest size (``largest``) and the browser a pace (``Pace``). Nothing is kept: a message is passed on
before the next is read, so a side that does not take its messages stops the other.
"""
from __future__ import annotations

import json
from typing import Iterator, NamedTuple, Optional, Tuple

KiB = 1024

# The largest message on the passage. A call of 50 describes every voice and picture in one message.
LARGE = 256 * KiB
SMALL = 16 * KiB

OFFER, ANSWER, TRICKLE, ADD_TRACK, MUTE, SUBSCRIPTION, TRACK_SETTING, LEAVE = 1, 2, 3, 4, 5, 6, 7, 8
SYNC_STATE, PING, PING_REQ = 12, 14, 16
# Towards the media server: LiveKit's SignalRequest.
UP = frozenset({OFFER, ANSWER, TRICKLE, ADD_TRACK, MUTE, SUBSCRIPTION, TRACK_SETTING, LEAVE, SYNC_STATE, PING,
                PING_REQ})
_LARGE_UP = frozenset({OFFER, ANSWER, SYNC_STATE})
# Known and not passed on: old picture layers, who may receive this person, simulate, name and metadata, details of a
# sound and of a picture track, a data track and its end, subscriptions to data tracks, storing and reading data.
UP_DROPPED = frozenset({10, 11, 13, 15, 17, 18, 19, 20, 21, 22, 23})

# Back to the page: LiveKit's SignalResponse, but a renewed ticket and a move to another room.
DOWN_DROPPED = frozenset({16, 24})
DOWN = frozenset(range(1, 33)) - {7} - DOWN_DROPPED
ADDRESS = 4                      # an address of the media server; the way there it is TRICKLE, another number

# AddTrackRequest.encryption: its number, and the values that say the frames are encrypted (GCM, CUSTOM).
_ENCRYPTION = 14
_ENCRYPTED = frozenset({1, 2})

# What a browser may send: so many messages at once, then so many a second.
BURST = 100
PER_SECOND = 20

PASS, DROP, CLOSE = "pass", "drop", "close"


class Verdict(NamedTuple):
    what: str                    # PASS, DROP or CLOSE
    kind: Optional[int] = None   # the message's number, for the count of what was dropped
    data: Optional[bytes] = None  # what to send on in place of the message, when it was written anew (else the message)


class Unreadable(ValueError):
    """The bytes are not the fields of one protobuf message."""


def _varint(data: bytes, at: int) -> Tuple[int, int]:
    value = shift = 0
    while at < len(data) and shift < 70:
        byte = data[at]
        value |= (byte & 0x7F) << shift
        at, shift = at + 1, shift + 7
        if byte < 0x80:
            return value, at
    raise Unreadable("varint")


def fields(data: bytes) -> Iterator[Tuple[int, object]]:
    """The fields at the top of a protobuf message, as (number, value): a whole number, or a view of the bytes."""
    view, at = memoryview(data), 0
    while at < len(data):
        tag, at = _varint(data, at)
        number, wire = tag >> 3, tag & 7
        if number < 1:
            raise Unreadable("field number")
        if wire == 0:
            value, at = _varint(data, at)
        elif wire == 2:
            size, at = _varint(data, at)
            if size > len(data) - at:
                raise Unreadable("length")
            value, at = view[at:at + size], at + size
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
            if size > len(data) - at:
                raise Unreadable("length")
            value, at = view[at:at + size], at + size
        else:
            raise Unreadable("wire type")
        yield number, value


def _one(data) -> Optional[Tuple[int, object]]:
    """The one field of an envelope, or None when there is none, more than one, or it cannot be read."""
    if not data:
        return None
    try:
        found = list(fields(data))
    except Unreadable:
        return None
    return found[0] if len(found) == 1 else None


def largest(kind: int) -> int:
    """The largest message of this kind a browser may send."""
    return LARGE if kind in _LARGE_UP else SMALL


def _marked_encrypted(track) -> bool:
    try:
        marks = [value for number, value in fields(bytes(track)) if number == _ENCRYPTION]
    except (Unreadable, TypeError):
        return False
    # The last one counts, as every protobuf reader takes it.
    return bool(marks) and marks[-1] in _ENCRYPTED


def _varint_field(number: int, value: int) -> bytes:
    """A protobuf field of a whole number (wire type 0)."""
    out = bytearray([number << 3])
    value &= (1 << 64) - 1
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _clean_trickle(value) -> Optional[bytes]:
    """A trickle message written anew from its known fields: its candidate (text) kept as it is but with only the four
    fields the shape has, each of the right type, and the two whole numbers beside it. None when it cannot be read or a
    field has the wrong type; then the passage closes, for a browser does not send such a thing."""
    try:
        raw = {number: val for number, val in fields(bytes(value))}
    except (Unreadable, TypeError):
        return None
    init = raw.get(1)
    if not isinstance(init, memoryview):
        return None
    try:
        given = json.loads(bytes(init))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    if not isinstance(given, dict):
        return None
    candidate = given.get("candidate", "")
    if not isinstance(candidate, str):
        return None
    clean = {"candidate": candidate}
    for name in ("sdpMid", "usernameFragment"):
        if name in given:
            if given[name] is not None and not isinstance(given[name], str):
                return None
            clean[name] = given[name]
    if "sdpMLineIndex" in given:
        index = given["sdpMLineIndex"]
        if index is not None and (isinstance(index, bool) or not isinstance(index, int) or not 0 <= index <= 65535):
            return None
        clean["sdpMLineIndex"] = index
    out = _field(1, json.dumps(clean, separators=(",", ":")).encode())
    for number in (2, 3):                       # which connection the candidate is for, and whether it is the last
        got = raw.get(number)
        if isinstance(got, int) and not isinstance(got, bool):
            out += _varint_field(number, got)
    return out


def up(data: Optional[bytes]) -> Verdict:
    """What to do with a message from the browser (None: it was text)."""
    one = _one(data) if data is not None and len(data) <= LARGE else None
    if one is None:
        return Verdict(CLOSE)
    kind, value = one
    if kind not in UP:
        return Verdict(DROP, kind)
    if len(data) > largest(kind) or (kind == ADD_TRACK and not _marked_encrypted(value)):
        return Verdict(CLOSE, kind)
    if kind == TRICKLE:
        cleaned = _clean_trickle(value)
        if cleaned is None:
            return Verdict(CLOSE, kind)
        return Verdict(PASS, kind, _field(TRICKLE, cleaned))
    return Verdict(PASS, kind)


def down(data) -> Verdict:
    """What to do with a message from the media server. Never CLOSE: one it cannot read is dropped, for the call goes
    on without it."""
    one = _one(data) if isinstance(data, (bytes, bytearray)) else None
    if one is None:
        return Verdict(DROP)
    return Verdict(PASS if one[0] in DOWN else DROP, one[0])


def _field(number: int, value: bytes) -> bytes:
    size, out = len(value), bytearray([number << 3 | 2])
    while size > 127:
        out.append(size & 127 | 128)
        size >>= 7
    out.append(size)
    return bytes(out) + value


def inside(data, address: str) -> Optional[bytes]:
    """The message that gives the page ``address`` too, beside the one ``data`` gives it; None when ``data`` gives
    none, or that one already. It is tried after the media server's own."""
    one = _one(data)
    if not address or one is None or one[0] != ADDRESS:
        return None
    try:
        parts = [(number, bytes(value) if isinstance(value, memoryview) else value) for number, value
                 in fields(bytes(one[1]))]
        given = json.loads(dict(parts)[1])
        words = given["candidate"].split()
        if words[7] != "host" or ":" in words[4] or words[4] == address:
            return None
        words[0], words[3], words[4] = words[0] + "1", str(max(1, int(words[3]) - 65536)), address
        given["candidate"] = " ".join(words)
    except (Unreadable, KeyError, IndexError, ValueError, TypeError, AttributeError):
        return None
    out = _field(1, json.dumps(given).encode())
    for number, value in parts:
        if number != 1 and isinstance(value, int) and 0 <= value < 128 and number < 16:
            out += bytes([number << 3, value])                      # which connection, and whether it is the last
    return _field(ADDRESS, out)


class Pace:
    """Whether a browser keeps to its pace: ``BURST`` messages at once, ``PER_SECOND`` more each second. Every message
    counts, dropped ones too."""

    def __init__(self, now: float, burst: int = BURST, per_second: float = PER_SECOND):
        self.left, self.at, self.burst, self.per_second = float(burst), now, burst, per_second

    def take(self, now: float) -> bool:
        self.left = min(self.burst, self.left + max(0.0, now - self.at) * self.per_second)
        self.at = now
        if self.left < 1:
            return False
        self.left -= 1
        return True


# What a page's address may say to the media server: how it reconnects, and what its library can do. All else in it goes
# nowhere; the name, the room and the ticket are this server's.
_ASKED = {
    "protocol": 4, "client_protocol": 4, "sdk": 16, "version": 16, "auto_subscribe": 5, "adaptive_stream": 5,
    "reconnect": 5, "reconnect_reason": 4, "sid": 64, "capabilities": 64, "last_pong_timestamp": 20,
}
# The browsers LiveKit has special cases for: it is told the family and nothing else of the device.
_FAMILIES = (("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari"))


def asked(query) -> dict:
    """The part of a page's query that goes on to the media server."""
    out = {}
    for name, most in _ASKED.items():
        value = query.get(name)
        if value and len(value) <= most and all(c.isalnum() or c in "_-.,:" for c in value) and value.isascii():
            out[name] = value
    return out


def browser_family(user_agent: Optional[str]) -> str:
    """The family of a browser from its User-Agent, one of three words, or "Browser"."""
    for mark, family in _FAMILIES:
        if mark in (user_agent or ""):
            return family
    return "Browser"
