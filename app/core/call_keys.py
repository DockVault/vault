"""The keys of encrypted calls, as the vault carries them: their form and size, and nothing else.

The sound and picture of a call are sealed in the browsers, under secrets they agree with each other
(static/js/call_keys.js). The vault passes the public keys and the sealed messages on. It checks that each value has
the form and the length it must have, rebuilds each message from its own fields (one with any other field is refused),
and never needs to understand what is inside. It works out one thing itself: a key's name, the hash every page knows a
key by, so that no page can give its key another's name.

Two-person calls: app/core/calls.py. Group calls: app/core/group_calls.py, whose numbered list of the people and their
keys is app/core/call_list.py.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Optional

from app.core.chat import ChatError

# The version of the calls' encryption a page speaks (``media`` {"v": 1}); a call has one, set when it starts.
VERSION = 1
# Whether a page that says no version is refused at start, answer and join. Such a page is one of a release before the
# calls were encrypted between the browsers, still open when the vault was updated: it makes no call and takes part in
# none, and the vault's answer says what to do. A call its pages were already in goes on until they leave it.
REQUIRED = True

OLD_PAGE = "This page is from before the update. Reload it, then call."
OLD_CALLER = "The caller's page is from before the update. Ask them to reload it, then to call again."
OLD_CALL = ("This call began before the vault was updated. Everyone in it needs to leave first. "
            "Then start a new one.")

# Lengths in characters. The long values are written in base64 (each a whole number of threes, so without padding),
# names and the short ones in base64url without padding.
KEY = 2220              # a public key, 1,665 bytes
HALF = 2284             # one side's half of a pair's secret, 1,713 bytes
SEALED = 80             # the call's secret sealed for one person, 60 bytes
NAME = 64               # a key's name, 48 bytes
TAG = 22                # the mark of a secret, 16 bytes
VALUE = 43              # a random value of a check, 32 bytes

# The numbers of connections, of changes to the list and of checks.
MAX_NUMBER = 2 ** 31 - 1
# The people a secret can be sealed for in one message: a call of 50, the one who seals it left out.
MAX_SEALED = 49

# Each message's size at most, as written in compact JSON (its fields' lengths added up, with their names).
SIZES = {"pair": 5 * 1024, "secrets": 10 * 1024, "tag": 256, "no-secret": 256, "stopped": 256, "check": 256}

_BASE64 = re.compile(r"[A-Za-z0-9+/]+")
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+")
# A length that is no multiple of four leaves bits over in its last character; they must be zero, so that a value has
# one way to be written.
_LAST = {2: frozenset("AQgw"), 3: frozenset("AEIMQUYcgkosw048")}


def coded(value, length: int) -> bool:
    """Whether ``value`` is ``length`` (one of the lengths above) characters in that value's own alphabet, written
    the one way it can be."""
    alphabet = _BASE64 if length in (KEY, HALF, SEALED) else _BASE64URL
    if not isinstance(value, str) or len(value) != length or not alphabet.fullmatch(value):
        return False
    last = _LAST.get(length % 4)
    return last is None or value[-1] in last


def number(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value <= MAX_NUMBER


def name_of(key: str) -> str:
    """The name of a public key (a value ``coded`` accepted): the SHA-384 of its bytes, 64 characters."""
    return base64.urlsafe_b64encode(hashlib.sha384(base64.b64decode(key)).digest()).decode()


def page_version(media) -> Optional[int]:
    """The version of a page that starts a call, answers or joins one: VERSION. A page that says none (REQUIRED) or
    another is refused: the page and the vault are not of the same release."""
    if media is None and not REQUIRED:
        return None
    if not isinstance(media, dict) or set(media) != {"v"} or not number(media["v"]) or media["v"] != VERSION:
        raise ChatError(409, OLD_PAGE)
    return VERSION


def clean_key(key) -> str:
    if not coded(key, KEY):
        raise ChatError(400, "Not a key for a call.")
    return key


def same_kind(call_version, version) -> None:
    """Refuse a page whose version is not the call's: a call never has one side with keys and one without."""
    if call_version is None and version is not None:
        raise ChatError(409, OLD_CALL)
    if call_version != version:
        raise ChatError(409, OLD_PAGE)


def _refuse():
    raise ChatError(400, "Not a call key message.")


def _fields(data, *names) -> None:
    """``data`` has exactly these fields: anything else is refused, not dropped."""
    if set(data) != set(names) | {"type"}:
        _refuse()


def _pair(data) -> dict:
    kind = data.get("kind")
    if kind == "offer":
        _fields(data, "to", "kind", "number", "key", "half")
        if not coded(data["key"], KEY):
            _refuse()
    elif kind == "answer":
        _fields(data, "to", "kind", "number", "half")
    else:
        _refuse()
    if not coded(data["to"], NAME) or not number(data["number"]) or not coded(data["half"], HALF):
        _refuse()
    return dict(data)


def _secrets(data) -> dict:
    _fields(data, "n", "sealed")
    sealed = data["sealed"]
    if not number(data["n"]) or not isinstance(sealed, list) or not 0 < len(sealed) <= MAX_SEALED:
        _refuse()
    out = []
    for row in sealed:
        if not isinstance(row, list) or len(row) != 2 or not coded(row[0], NAME) or not coded(row[1], SEALED):
            _refuse()
        out.append([row[0], row[1]])
    if len({row[0] for row in out}) != len(out):
        _refuse()
    return {"type": "secrets", "n": data["n"], "sealed": out}


def _tag(data) -> dict:
    _fields(data, "n", "tag")
    if not number(data["n"]) or not coded(data["tag"], TAG):
        _refuse()
    return dict(data)


def _no_secret(data) -> dict:
    _fields(data, "n")
    if not number(data["n"]):
        _refuse()
    return dict(data)


def _stopped(data) -> dict:
    _fields(data)
    return dict(data)


# A step of the check that nobody is in the middle: its field beside the round, and that field's length.
_STEPS = {"promise": ("promise", NAME), "value": ("value", VALUE), "different": ("name", NAME)}


def _check(data) -> dict:
    kind = data.get("kind")
    if kind == "begin":
        # "after": the last round this page took to its end, so that a press after it is not joined to that one.
        _fields(data, "kind", *(["after"] if "after" in data else []))
        if "after" in data and not number(data["after"]):
            _refuse()
        return dict(data)
    if not isinstance(kind, str) or kind not in _STEPS:
        _refuse()
    field, length = _STEPS[kind]
    _fields(data, "kind", "round", field)
    if not number(data["round"]) or not coded(data[field], length):
        _refuse()
    return dict(data)


_CLEAN = {"pair": _pair, "secrets": _secrets, "tag": _tag, "no-secret": _no_secret, "stopped": _stopped,
          "check": _check}


def clean(data) -> dict:
    """A message about a call's keys, rebuilt from the fields its type has, each of its form and length. Anything
    else is refused (400)."""
    kind = data.get("type") if isinstance(data, dict) else None
    if not isinstance(kind, str) or kind not in _CLEAN:
        _refuse()
    out = _CLEAN[kind](data)
    if len(json.dumps(out, separators=(",", ":"))) > SIZES[kind]:
        _refuse()
    return out


def halves(cleaned: dict, data) -> dict:
    """The key and the half of a setup message between two browsers (``cleaned``, already rebuilt), in a call whose
    pages have keys: an offer carries both, an answer its half. A message without them is refused, so no page is
    offered a connection without keys."""
    kind = cleaned["type"]
    if kind not in ("offer", "answer"):
        return cleaned
    if not coded(data.get("half"), HALF) or (kind == "offer" and not coded(data.get("key"), KEY)):
        raise ChatError(400, "A call setup message without its keys.")
    if kind == "offer":
        cleaned["key"] = data["key"]
    cleaned["half"] = data["half"]
    return cleaned
