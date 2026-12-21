"""The web app's session cookie: a browser's session token, kept where the page's scripts cannot read it.

A client chooses how it carries its session when it signs in:

- The web app's page says it is one by sending "X-DV-Client: page" (PAGE_HEADER, PAGE_VALUE) on its requests, the
  sign-in among them. Its token goes into a cookie (cookie_name), never into the answer's body:
    - httpOnly, so no script on the page can read it;
    - SameSite=Strict, so a request another site starts never carries it;
    - Path=/ and no Domain, so it is the vault's own host's and no other's; over HTTPS it is Secure as well and named
      with the __Host- prefix, which makes a browser refuse it on any other terms.
  The body carries the session's marker instead (marker_for): what the page needs to know about its session (who,
  when it began and ends, whether it is a temporary credential's) and an id for it (session_id), none of it secret.
- Every other client (a script, a temporary credential's client, any other API client) sends no such header. It keeps
  receiving the token in the body and sends it back as an Authorization: Bearer header. The header is the vault's
  own on purpose: X-Requested-With, which many HTTP libraries add to every request by themselves, says nothing
  here, so a script whose library sends it still gets its token.

A browser keeps cookies by host, not by port, and sends a host's cookies to every port of it: where several vaults
share a host name on different ports, each would receive the others' cookies. So:
- the cookie's name carries the port of the vault's address (dv_session_8443), and each vault reads only its own.
  The port is the one configuration gives the address the browser used (ALLOWED_HOSTS; ADMIN_SURFACE_URL where only
  the administration is served), and the Host header's only on a deployment that names no such address (_plan);
- the cookie alone lets nothing in. A request the cookie authenticates must name the session it was sent for
  (SESSION_HEADER, the marker's id), which only the vault's own page holds (in its origin's storage, kept apart by
  port), and the session's token says it is a cookie's (COOKIE_CLAIM), so it is refused as a Bearer token
  (refuse_cookie_token_as_bearer). Whoever reads the cookie on another port holds nothing it can use.

A request the cookie authenticates (check_cookie_request) must also carry the page's header when it changes something
(any method but GET, HEAD and OPTIONS): a page of another site cannot add that header without a CORS preflight, which
this vault answers only for CORS_ALLOW_ORIGINS. Naming the session also keeps a tab from acting for a session it no
longer holds: the cookie is the browser's, shared by every tab, and a tab whose session another tab has replaced
since (renewed it, or signed out and in again, perhaps as somebody else) is refused as an ended session is (401,
without Clear-Site-Data); the page then takes the renewed session or signs the tab out.

Signing out ends the session on the server (POST /auth/sign-out, POST /api/logout), so a copy of the cookie stops
working as well, and the answer removes the cookie from the browser.

A sign-in from the page replaces the cookie the browser held, and with it the only copy of the earlier session's
token the browser had: no tab of that session could sign it out any more (the sign-out is sent with the cookie,
which now names the new session, and is refused). So the sign-in ends that earlier session on the server, whoever's
it was, as a sign-out of it would (on_session_replaced, set by the API server). A renewal replaces the cookie too,
and ends the session it renews itself.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
import threading
import time
from typing import Callable, Iterable, List, Mapping, Optional, Tuple, Union

from fastapi import HTTPException, Request, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.requests import HTTPConnection

COOKIE_BASE = "dv_session"
# Over HTTPS the name has the __Host- prefix: a browser keeps such a cookie only when it is Secure, has Path=/ and
# no Domain. Over plain HTTP a browser refuses a Secure cookie, and so a __Host- one.
SECURE_PREFIX = "__Host-"

# The header by which the web app's page says it is one, and the one value that says so. The vault's own, never
# X-Requested-With: a library that adds that one to every request would get a cookie where its script wants a token.
PAGE_HEADER = "x-dv-client"
PAGE_VALUE = "page"
SESSION_HEADER = "x-dv-session"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# The claim that makes a session token a cookie's: never accepted from an Authorization header.
COOKIE_CLAIM = "cookie"

# The marker: "session.<claims, base64url JSON>.<session id>". Shaped so that the page reads its claims the way it
# read a token's, and told from a token by its first part.
MARKER_PREFIX = "session."
# The claims the page reads. Never the session token: that one is the server's handle on the session.
MARKER_CLAIMS = ("sub", "username", "is_temporary", "iat", "exp", "auth_time", "sign_in_id")

# How long the cookie outlives its token. The page signs a session out after it has run out too, and the sign-out
# still ends the session's row then (POST /auth/sign-out reads an expired token for that and for nothing else).
SIGN_OUT_GRACE_SECONDS = 24 * 3600

ENDED = "Session has been terminated. Please login again."
NOT_SIGNED_IN = "Not authenticated"
PAGE_ONLY = "This request must come from the vault's page (X-DV-Client: page)."
NOT_OPENED = "The session ended before it could be opened. Please login again."


def _settings():
    from app.core.security import _runtime_settings
    return _runtime_settings()


def session_id(session_token: Optional[str]) -> Optional[str]:
    """The id the page knows a session by: derived from its session token with the server's key, so that it names
    the session without giving away the token, which only the server holds, and cannot be made without the key."""
    if not session_token or not isinstance(session_token, str):
        return None
    key = (_settings().jwt_secret_key or "").encode("utf-8")
    digest = hmac.new(key, b"dv-session-marker:" + session_token.encode("utf-8"), hashlib.sha256)
    return digest.hexdigest()[:32]


def marker_for(claims: Mapping) -> str:
    """The session's marker for the page, from its token's claims."""
    sid = session_id(claims.get("session_token")) or ""
    shown = {key: claims[key] for key in MARKER_CLAIMS if key in claims}
    shown["sid"] = sid
    body = base64.urlsafe_b64encode(json.dumps(shown, separators=(",", ":")).encode("utf-8")).rstrip(b"=")
    return MARKER_PREFIX + body.decode("ascii") + "." + sid


def wants_cookie(request: Request) -> bool:
    """Whether the client is the web app's page: it sends X-DV-Client: page. Any other value, and any other header
    (X-Requested-With among them), is not the page."""
    return (request.headers.get(PAGE_HEADER) or "").strip().lower() == PAGE_VALUE


def is_https(conn: HTTPConnection) -> bool:
    """Whether the browser reached the vault over HTTPS: the request's own scheme (TLS in-process), or the one a
    trusted proxy says it received (X-Forwarded-Proto, believed only from a peer in TRUSTED_PROXIES)."""
    if conn.url.scheme in ("https", "wss"):
        return True
    forwarded = conn.headers.get("x-forwarded-proto")
    if not forwarded:
        return False
    try:
        from app.core.net_utils import _is_trusted_peer
        peer = conn.client.host if conn.client else None
        return _is_trusted_peer(peer) and forwarded.split(",")[0].strip().lower() == "https"
    except Exception:  # noqa: BLE001 -- unsure is not HTTPS
        return False


def _says_https(conn: HTTPConnection) -> bool:
    """Whether the request's X-Forwarded-Proto says the browser used HTTPS, whoever sent it."""
    return (conn.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower() == "https"


def _host_and_port(conn: HTTPConnection) -> Tuple[str, Optional[int]]:
    """The host name and the port of the request's Host header; ("", None) for one that cannot be read."""
    try:
        return (conn.url.hostname or "").lower(), conn.url.port
    except Exception:  # noqa: BLE001 -- an unreadable Host header names neither
        return "", None


def _own_addresses() -> List[Tuple[str, str, Optional[int], bool]]:
    """The addresses configuration gives the surface that serves this process, as allowed_hosts.origins reads
    them: the entries of ALLOWED_HOSTS, or, where only the administration is served, ADMIN_SURFACE_URL. [] for
    none."""
    try:
        from app.core import allowed_hosts, surfaces
        settings = _settings()
        if surfaces.current_surface() == surfaces.ADMIN:
            return allowed_hosts.origins(getattr(settings, "admin_surface_url", "") or "")
        return allowed_hosts.origins(getattr(settings, "allowed_hosts", "") or "")
    except Exception:  # noqa: BLE001 -- unreadable configuration names no address
        return []


def _own_address(conn: HTTPConnection) -> Optional[Tuple[str, str, Optional[int], bool]]:
    """The configured address the browser used: the one that names the request's host name, and among several of
    that name the one of the request's port, else the first. None when configuration names no such host: the cookie
    then follows the request, as it must on a deployment that says nothing of its address."""
    host, port = _host_and_port(conn)
    named = [address for address in _own_addresses() if host and address[1] == host]
    if not named:
        return None
    return next((address for address in named if address[2] == port), named[0])


def _plan(conn: HTTPConnection) -> Tuple[str, bool]:
    """The session cookie of this vault for the browser behind `conn`, as (its name without the prefix, whether it
    is Secure and carries the prefix).

    Both come from the vault's configured address when the browser used its host name. The name then carries the
    port configuration gives (none for the scheme's own), whatever port the Host header names: a proxy that drops
    the port, and a request that makes one up, change nothing, and two vaults on one host name keep two names.
    The cookie is then Secure:
    - when the vault knows the browser used HTTPS (is_https);
    - always, when the address was written with https:// (ADMIN_SURFACE_URL always is): the deployment said the
      vault is reached over HTTPS, and a request that shows no sign of it must not make the cookie weaker;
    - when the address is a bare name, which reads as https, and the request's X-Forwarded-Proto says https from
      a proxy TRUSTED_PROXIES does not name: that word is taken here only because it can make the cookie stricter,
      never looser. A bare name with no such sign is left plain: a vault opened over plain HTTP under a bare name
      would otherwise be given a cookie its browser drops.
    With no configured address of that host name, the name carries the Host header's port and Secure follows
    is_https alone."""
    own = _own_address(conn)
    if own is None:
        port = _host_and_port(conn)[1]
        secure = is_https(conn)
    else:
        scheme, _host, port, written = own
        secure = is_https(conn) or (scheme == "https" and (written or _says_https(conn)))
    return (f"{COOKIE_BASE}_{port}" if port else COOKIE_BASE), secure


def taken_as_https(conn: HTTPConnection) -> bool:
    """Whether this vault takes the browser behind `conn` to have used HTTPS, by the rule that makes its session
    cookie Secure (_plan): the vault knows it, or its configured address says so. The transport-security header
    follows the same rule. Never raises: unsure is not HTTPS."""
    try:
        return _plan(conn)[1]
    except Exception:  # noqa: BLE001 -- unsure is not HTTPS
        return False


def _base_name(conn: HTTPConnection) -> str:
    """dv_session, with the port of this vault's address when it has one of its own (_plan)."""
    return _plan(conn)[0]


def cookie_name(conn: HTTPConnection) -> str:
    base, secure = _plan(conn)
    return SECURE_PREFIX + base if secure else base


def cookie_token(conn: HTTPConnection) -> Optional[str]:
    """The session token this vault's cookie carries on a request or a socket, or None. Only this vault's own
    cookie: another vault on the same host and another port has one of another name. Over HTTPS only the cookie
    named with the __Host- prefix is read: a browser keeps that one only as this host set it (Secure, Path=/, no
    Domain), while a cookie of the plain name can be set for this host by a page of a neighbouring name or by
    anything that answers on it over plain HTTP."""
    return _held(conn)[1]


def _held(conn: HTTPConnection) -> Tuple[Optional[str], Optional[str]]:
    """This vault's session cookie on a request, as (the name it came under, its token); (None, None) for none."""
    base, secure = _plan(conn)
    cookies = conn.cookies
    names = (SECURE_PREFIX + base,) if secure else (SECURE_PREFIX + base, base)
    for name in names:
        if cookies.get(name):
            return name, cookies[name]
    return None, None


def cookie_token_of_scope(scope) -> Optional[str]:
    """cookie_token for an ASGI middleware, which has only the scope."""
    try:
        return cookie_token(HTTPConnection(scope))
    except Exception:  # noqa: BLE001 -- unreadable headers carry no cookie
        return None


def _signed(claims: Mapping) -> str:
    import jwt
    settings = _settings()
    return jwt.encode(dict(claims), settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def for_the_cookie(claims: Mapping) -> str:
    """The session's token as the cookie carries it: the same claims (times included) and COOKIE_CLAIM. Only for
    the claims of a session: an account, its session and an end. Anything else is refused (ValueError), so this
    server never signs a token that names nobody or never runs out."""
    if not (claims.get("sub") and claims.get("session_token") and isinstance(claims.get("exp"), (int, float))):
        raise ValueError("not a session's claims")
    return _signed({**claims, COOKIE_CLAIM: True})


def is_cookie_token(token: Optional[str]) -> bool:
    """Whether `token` is a session token this server signed for a cookie."""
    if not token:
        return False
    from app.core.security import verify_access_token_for_sign_out
    claims = verify_access_token_for_sign_out(token)
    return isinstance(claims, dict) and bool(claims.get(COOKIE_CLAIM))


_unsecured_warned = threading.Event()


def _is_this_computer(host: str) -> bool:
    """Whether a browser treats plain HTTP to this host as secure: localhost, a name under .localhost, a loopback
    address."""
    import ipaddress
    name = (host or "").strip().lower().rstrip(".")
    if name == "localhost" or name.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(name.strip("[]")).is_loopback
    except ValueError:
        return False


def _note_a_cookie_without_secure(conn: HTTPConnection) -> None:
    """Once per process: a session cookie is being set without Secure for a browser that did not open the vault on
    this computer. Say what to change when the vault is in fact reached over HTTPS, at the moment it matters."""
    if _unsecured_warned.is_set():
        return
    host = _host_and_port(conn)[0]
    if _is_this_computer(host):
        return
    _unsecured_warned.set()
    peer = conn.client.host if conn.client else "an unknown address"
    sign = ("the request's X-Forwarded-Proto says https, but TRUSTED_PROXIES does not name the proxy it came "
            f"from ({peer}), so its word is not taken" if _says_https(conn)
            else f"the request (from {peer}) shows no sign of HTTPS")
    print(f"WARNING: a session cookie was set without Secure and without the __Host- prefix for a sign-in at "
          f"{host[:100]!r}: {sign}. If people reach the vault over HTTPS, do one of these (see .env.example): "
          f"write that address with https:// in ALLOWED_HOSTS; or name the proxy in TRUSTED_PROXIES; or write "
          f"the address as a bare name in ALLOWED_HOSTS and have the proxy send X-Forwarded-Proto: https. If the "
          f"vault is served over plain HTTP on purpose, there is nothing to change.",
          file=sys.stderr, flush=True)


def set_session_cookie(response, request: Request, token: str, claims: Mapping) -> None:
    exp = claims.get("exp")
    left = int(exp - time.time()) if isinstance(exp, (int, float)) else 0
    base, secure = _plan(request)
    if not secure:
        _note_a_cookie_without_secure(request)
    response.set_cookie(SECURE_PREFIX + base if secure else base, token,
                        max_age=max(left, 0) + SIGN_OUT_GRACE_SECONDS, path="/",
                        secure=secure, httponly=True, samesite="strict")


def clear_session_cookie(response, request: Request) -> None:
    """Remove this vault's session cookie from the browser, under either of its names."""
    base, secure = _plan(request)
    response.delete_cookie(SECURE_PREFIX + base, path="/", secure=True, httponly=True, samesite="strict")
    response.delete_cookie(base, path="/", secure=secure, httponly=True, samesite="strict")


def cookie_removal(conn: Optional[HTTPConnection], token: Optional[str]) -> Optional[str]:
    """The Set-Cookie value with which the refusal of `token` takes this vault's session cookie out of the browser,
    or None when the cookie stays.

    A refused session's cookie is removed by name, this vault's own and no other. Never by asking the browser to
    clear cookies with Clear-Site-Data (app/core/site_data.py): a browser applies that to every site of the
    registrable domain and to every port of the host, so one vault's refusal would sign the browser out of the vault
    beside it, whose session then stays open on its server with nothing left in the browser to end it.

    The cookie stays when the request did not carry `token` in it (a script's Authorization header; a cookie that
    holds another session by now), and when the token is refused only because it ran out: the page answers that
    with a sign-out, which needs the cookie to name the session it ends and removes the cookie itself."""
    if conn is None or not token:
        return None
    try:
        if bearer_of(conn.headers):
            return None
        name, held = _held(conn)
        if not name or not hmac.compare_digest(held.encode("utf-8", "surrogatepass"),
                                               token.encode("utf-8", "surrogatepass")):
            return None
        from app.core.security import token_ran_out
        if token_ran_out(token):
            return None
        from starlette.responses import Response
        gone = Response()
        gone.delete_cookie(name, path="/", secure=name.startswith(SECURE_PREFIX), httponly=True, samesite="strict")
        return gone.headers["set-cookie"]
    except Exception:  # noqa: BLE001 -- a refusal is never held up by its cookie
        return None


def without_its_cookie(conn: Optional[HTTPConnection], token: Optional[str], refusal: HTTPException) -> HTTPException:
    """`refusal` (a 401 for the session of `token`), with the removal of this vault's session cookie added when
    cookie_removal says the cookie goes. Any other refusal is returned as it is."""
    if refusal.status_code != status.HTTP_401_UNAUTHORIZED:
        return refusal
    removal = cookie_removal(conn, token)
    if not removal:
        return refusal
    return HTTPException(status_code=refusal.status_code, detail=refusal.detail,
                         headers={**(refusal.headers or {}), "Set-Cookie": removal})


def bearer_of(headers: Mapping) -> Optional[str]:
    """The token of a Bearer Authorization header, or None (a request's headers, or any mapping of them)."""
    auth = headers.get("authorization") or headers.get("Authorization") or ""
    scheme, _, token = auth.strip().partition(" ")
    token = token.strip()
    return token if scheme.lower() == "bearer" and token else None


def _sid_of_token(token: str) -> Optional[str]:
    from app.core.security import verify_access_token_for_sign_out
    claims = verify_access_token_for_sign_out(token)
    return session_id(claims.get("session_token")) if isinstance(claims, dict) else None


def names_this_session(named: Optional[str], token: str) -> bool:
    """Whether the session id a request names is that of the session `token` belongs to. Naming none is not."""
    if not named or not isinstance(named, str):
        return False
    held = _sid_of_token(token)
    # Compared as bytes: compare_digest refuses text with characters outside ASCII, and a header may carry any.
    return bool(held) and hmac.compare_digest(named.strip().encode("utf-8", "surrogatepass"), held.encode("ascii"))


def check_cookie_request(request: Request, token: str) -> None:
    """Refuse a request the cookie would authenticate that names no session or another one than the cookie holds
    (401, as an ended session, without Clear-Site-Data), or that changes something without the page's header (403)."""
    named = request.headers.get(SESSION_HEADER)
    if not named:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=NOT_SIGNED_IN)
    if not names_this_session(named, token):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=ENDED)
    if request.method.upper() not in SAFE_METHODS and not wants_cookie(request):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=PAGE_ONLY)


def refuse_cookie_token_as_bearer(token: Optional[str]) -> None:
    """A cookie's token sent in an Authorization header is refused (401): taken from the cookie by anything but the
    vault's own page, it opens nothing."""
    if is_cookie_token(token):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authentication credentials",
                            headers={"WWW-Authenticate": "Bearer"})


def token_of(request: Request) -> Tuple[Optional[str], bool]:
    """The request's session token and whether the cookie carried it, read without any check: for code that only
    looks at the session of a request the authentication dependency has admitted (or will refuse)."""
    bearer = bearer_of(request.headers)
    if bearer:
        return bearer, False
    token = cookie_token(request)
    return (token, True) if token else (None, False)


class SessionBearer(HTTPBearer):
    """HTTPBearer that also accepts the web app's session cookie, with its checks (check_cookie_request). A request
    with an Authorization header is read from the header alone, as HTTPBearer reads it, and a cookie's token is
    refused there."""

    async def __call__(self, request: Request) -> Optional[HTTPAuthorizationCredentials]:
        if request.headers.get("authorization"):
            credentials = await super().__call__(request)
            if credentials is not None:
                refuse_cookie_token_as_bearer(credentials.credentials)
            return credentials
        token = cookie_token(request)
        if token:
            check_cookie_request(request, token)
            return HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
        if self.auto_error and request.headers.get(SESSION_HEADER):
            # The page sent this for a session, and the browser holds no cookie for it any more.
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=ENDED)
        return await super().__call__(request)


def socket_token(websocket: HTTPConnection, named: Optional[str]) -> Optional[str]:
    """The session token for a WebSocket whose first message carries no token: the cookie's, only when the message
    names the session the cookie holds."""
    token = cookie_token(websocket)
    if not token or not names_this_session(named, token):
        return None
    return token


# Ends the session a browser's cookie named before a sign-in set another one: called with the request, the
# cookie's earlier token and the plain session token of the new session. The API server sets it (it keeps the
# sessions); while it is None nothing is ended.
_end_replaced_session: Optional[Callable[[Request, str, str], None]] = None


def on_session_replaced(end: Optional[Callable[[Request, str, str], None]]) -> None:
    """Set what ends the session a sign-in's cookie replaces (see the module's notes)."""
    global _end_replaced_session
    _end_replaced_session = end


def _end_the_session_replaced(request: Request, new_session_token: str) -> None:
    """End the session the request's cookie named before this sign-in, unless it is the new one. A failure is
    reported and the sign-in goes on: the earlier session then stays until it runs out, as before."""
    end = _end_replaced_session
    previous = cookie_token(request)
    if end is None or not previous or not is_cookie_token(previous):
        return
    try:
        end(request, previous, new_session_token)
    except Exception as exc:  # noqa: BLE001
        print(f"Could not end the session a sign-in replaced: {type(exc).__name__}", file=sys.stderr, flush=True)


def session_answer(request: Request, body: dict, access_token: str, status_code: int = 200,
                   drop: Iterable[str] = ("access_token", "token_type"),
                   cookie: Optional[bool] = None) -> Union[dict, JSONResponse]:
    """The answer of a request that made a session: to the web app's page, its marker in the body and the token in
    the cookie (signed again with COOKIE_CLAIM; the token made for the body is never sent), as a response of
    `status_code` that sets the cookie; to any other client, the token in the body as before, as the route's own
    answer (a dict, given the route's status and response model as it was). `cookie` decides instead of the
    request's own header (wants_cookie) when given (a renewal goes where the session it renews was). A sign-in (`cookie`
    not given) that sets the cookie ends the session the browser's cookie held before it (_end_the_session_replaced);
    a renewal ends the session it renews itself."""
    if not (wants_cookie(request) if cookie is None else cookie):
        return {**body, "access_token": access_token, "token_type": "bearer"}
    from app.core.security import verify_access_token
    claims = verify_access_token(access_token)
    if not claims or not claims.get("session_token"):
        # The token just made does not read as a session any more (it ran out as it was made): nothing is set
        # and nothing is signed for it. The person signs in again.
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=NOT_OPENED)
    dropped = set(drop)
    content = {key: value for key, value in body.items() if key not in dropped}
    content["session"] = marker_for(claims)
    response = JSONResponse(status_code=status_code, content=content)
    set_session_cookie(response, request, for_the_cookie(claims), claims)
    if cookie is None:
        _end_the_session_replaced(request, claims["session_token"])
    return response
