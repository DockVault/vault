"""The cookie that ties a web sign-in through an identity provider to the browser that started it.

A sign-in through a provider leaves the page and comes back with a one-time code in the address
(app/core/sign_in_codes.py). The code is worth nothing without the verifier the page made. A script running on the
page could make a verifier of its own, start a sign-in, read the code when the browser came back and have both
redeemed somewhere else, for a session of its own. So the browser holds a third part, which no script reads:

- POST /auth/sso/{provider}/start gives the browser this cookie (bind) and the sign-in's state keeps its hash;
- the callback refuses a sign-in that comes back to a browser without it (held_hash, same_browser);
- POST /auth/finish asks for it again, and for the page's own header, so that such a sign-in opens a session in the
  browser's cookie or not at all, never a token in an answer's body.

The cookie is httpOnly, and SameSite=Lax rather than Strict: the provider sends the browser back from another site,
and a Strict cookie would not come with that. It is named per vault as the session's is (app/core/session_cookie.py:
the port of the vault's address), so two vaults under one host name never meet, and lives a little longer than a
sign-in may take. It signs nobody in and names nobody. One browser keeps one value for the sign-ins under way in all
its tabs: a start answers the value the browser sent, with a new time to live, so a second tab's start does not
undo the first's.

Over HTTPS its name begins with ``__Host-Http-``: a browser that knows that prefix takes the cookie only from a
server's answer, so no script can plant one of its own; any other reads ``__Host-`` in it and holds the cookie to
this host over HTTPS.

The desktop app's own way has its PKCE verifier and no page, and takes no such cookie.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from typing import Optional, Tuple

from starlette.requests import HTTPConnection

from app.core import session_cookie

COOKIE_BASE = "dv_sign_in"
SECURE_PREFIX = "__Host-Http-"
# A sign-in may take ten minutes at the provider (sso_state.STATE_TTL_SECONDS) and its code a minute more.
TTL_SECONDS = 15 * 60
_VALUE = re.compile(r"[A-Za-z0-9_-]{43}")


def _name(conn: HTTPConnection) -> Tuple[str, bool]:
    base, secure = session_cookie._plan(conn)
    base = COOKIE_BASE + base[len(session_cookie.COOKIE_BASE):]
    return (SECURE_PREFIX + base if secure else base), secure


def cookie_name(conn: HTTPConnection) -> str:
    return _name(conn)[0]


def _held(conn: HTTPConnection) -> Optional[str]:
    value = conn.cookies.get(cookie_name(conn))
    return value if isinstance(value, str) and _VALUE.fullmatch(value) else None


def _hash(value: str) -> str:
    return hashlib.sha256(b"dv-sign-in-browser:" + value.encode("ascii")).hexdigest()


def held_hash(conn: HTTPConnection) -> Optional[str]:
    """The hash of the value this browser holds, or None when it holds none."""
    value = _held(conn)
    return _hash(value) if value else None


def bind(conn: HTTPConnection, response) -> str:
    """Give the browser the cookie (the value it already holds, when it holds one) and return the value's hash, for
    the sign-in's state."""
    name, secure = _name(conn)
    value = _held(conn) or secrets.token_urlsafe(32)
    response.set_cookie(name, value, max_age=TTL_SECONDS, path="/", secure=secure, httponly=True, samesite="lax")
    return _hash(value)


def same_browser(conn: HTTPConnection, expected: Optional[str]) -> bool:
    """Whether the browser behind ``conn`` is the one ``expected`` (what bind returned) was made for. A sign-in that
    was tied to no browser came from none."""
    held = held_hash(conn)
    return bool(held and isinstance(expected, str) and hmac.compare_digest(held, expected))
