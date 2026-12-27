"""How large a request body may be, decided per route before the application reads a byte of it.

The framework reads a JSON body whole and parses it on the event loop, and it reads a multipart form
whole (spooling each file to /tmp) -- both BEFORE any dependency runs, so before the caller is known.
A limit that only looks at a declared Content-Length misses a chunked body, which declares nothing.
So this middleware counts the bytes as they arrive, declared or chunked, and answers 413 the moment a
body passes its route's limit, without reading the rest.

Three classes, and an explicit entry for every route that needs more than the JSON class:

- PUBLIC_LIMIT (64 KiB): the routes anyone can call with a body -- sign-in and its second factor,
  signup, invitation and reset acceptance, forgot-password, the public note, file and upload link
  endpoints -- and the routes whose credential is checked only after the body has been read: device
  sync (a device secret) and second-factor enrollment (a session or a pending sign-in). Every one of
  them takes a handful of short fields.
- JSON_LIMIT (1 MiB): every other route, for a caller who is signed in (below). Every one of these
  routes needs a session, so a caller who has none meets PUBLIC_LIMIT there too: nothing larger than
  64 KiB is read on any route before its caller is known, not even to be refused with a 401.
- ROUTE_RULES: the file routes and the few JSON routes whose legitimate body is larger, each with its
  own limit and the reason for it. The direct multipart upload (POST /vaults/{vault_id}/files) is
  held to the single-request upload cap (MAX_SINGLE_REQUEST_UPLOAD_MB, 64 MiB by default), or to the
  largest file the deployment accepts right now when that is smaller, plus the form's framing
  (largest_file, multipart_limit): the framework spools its whole form to /tmp, a tmpfs in the
  shipped compose files and so memory, before the route checks anything about the caller's rights.
  A batch larger than that, and any large file, goes through the resumable uploader, whose chunks are
  checked before they are read. The web app (also the copy inside the desktop app) and the
  upload-link page never send a file this way: they always use chunks.

A route whose rule has needs_session=True (the JSON class and every explicit rule but the chunk
routes) has its body read before it authenticates the caller, so a limit there above PUBLIC_LIMIT is
given only to a session that is signed in right now: the token is signed and unexpired, and the
session, the account and any temporary credential behind it pass the checks get_current_user makes
(app/core/live_session.py, whose answer is kept a few seconds so an upload burst pays for one
lookup). Everyone else meets PUBLIC_LIMIT on that route:

- a body that declares no more than PUBLIC_LIMIT goes in without anyone being asked, since anyone may
  send that much;
- a request with no bearer token is held to PUBLIC_LIMIT;
- a bearer token that is not a live session (a revoked or logged-out session, a deactivated or locked
  account, a temporary credential that is off, finished or past its time, a token this server did not
  sign) is answered 401 without its body being read, as the route would answer it;
- a session that could not be checked (the database did not answer) is answered 503.

The two chunk routes are the exception: they read the body themselves, after the caller or the link
has been checked, so their limit applies to whoever reaches them. A stream rule marks a route that
reads the body as it arrives (a chunk written straight to disk, a multipart form spooled part by part):
its bytes are counted, never held here.

A form the framework writes to /tmp whole (``spooled``) also takes a place among those that are on their way, before
it is read, so that together they never take more memory than the server has (app/core/forms_in_memory.py): with no
place yet it waits a while, then it is answered 503 with Retry-After, or 413 with what would fit; and one that comes too
slowly, or no more, is answered 408. So does a JSON body of more than 64 KiB, which is held here until it is whole.

A body that takes no place is held here too while it comes, and anyone may send one. It has SHORT_BODY_SECONDS to
come, and all that are on their way together hold at most SHORT_BODIES_TOGETHER: past that the oldest is ended (408).
A person's own is whole within a moment, so the oldest is one whose sender stands still.

Kept free of the application's imports at module level (live_session imports the database only when
it is first asked) so it is unit-testable offline.
"""
import asyncio
import json
import re
import time
from dataclasses import dataclass, replace
from functools import partial
from typing import Awaitable, Callable, Optional, Sequence, Tuple

from starlette.datastructures import Headers
from starlette.exceptions import HTTPException

from app.core import forms_in_memory, link_terminal, live_session
from app.core.site_data import CLEAR_SITE_DATA

KiB = 1024
MiB = 1024 * KiB

PUBLIC_LIMIT = 64 * KiB
JSON_LIMIT = 1 * MiB
# One resumable chunk. Both chunk handlers bound each request to this themselves (the plaintext a
# chunk may add, never more than 64 MiB), so the limit here never refuses what they would accept.
CHUNK_LIMIT = 64 * MiB
# A note body and an email template body may each be up to 1,000,000 characters. JSON escaping can
# turn one character into six bytes (a control character is written as a six-byte escape), so 8 MiB
# covers the worst case.
LARGE_TEXT_LIMIT = 8 * MiB
# Headroom above a multipart route's own file cap, so a file somewhat over it still gets the route's
# own message ("File too large (max 2 MB)") rather than this layer's generic one.
_MULTIPART_HEADROOM = 1 * MiB


@dataclass(frozen=True)
class BodyRule:
    """One route class. ``limit`` None means this layer sets no cap (the handler meters the body)."""
    name: str
    limit: Optional[int]
    stream: bool = False          # the route reads the body as a stream: count it, never hold it
    needs_session: bool = False   # above PUBLIC_LIMIT only for a live session; anyone else gets PUBLIC
    # The limit is the largest file the deployment accepts right now plus _MULTIPART_HEADROOM, asked
    # when a live session sends a body over PUBLIC_LIMIT (largest_file_bytes); ``limit`` is unused then.
    largest_file: bool = False
    hint: Optional[str] = None    # added to the refusal: where a body this large should go instead
    line: Optional[str] = None    # the whole refusal, one line of plain text, where a person reads it in a terminal
    spooled: bool = False         # the framework writes the form to /tmp: it takes a place (forms_in_memory)
    kind: forms_in_memory.Kind = forms_in_memory.TEXT   # what a request takes beside its body, where it takes a place
    slow_hint: str = forms_in_memory.TRY_AGAIN    # added to the 408 of a body that came too slowly


PUBLIC = BodyRule("public", PUBLIC_LIMIT)
JSON = BodyRule("json", JSON_LIMIT, needs_session=True)

_POST, _PUT, _PATCH = ("POST",), ("PUT",), ("PATCH",)

# (methods, route template). Templates are the routes' own paths; {name} is one path segment.
_PUBLIC_ROUTES: Sequence[Tuple[Tuple[str, ...], str]] = (
    (_POST, "/auth/login"),
    (_POST, "/auth/second-factor/verify"),
    (_POST, "/auth/second-factor/cancel"),
    # A one-time sign-in code and the verifier that proves the tab or app that started the sign-in.
    (_POST, "/auth/finish"),
    # A passkey sign-in: a name (or none) for the challenge; the browser's assertion.
    (_POST, "/auth/passkeys/sign-in/options"),
    (_POST, "/auth/passkeys/sign-in/verify"),
    # The sign-in's second step with a passkey, under the pre-auth token.
    (_POST, "/auth/second-factor/passkey/options"),
    (_POST, "/auth/second-factor/passkey/verify"),
    # Starting a single sign-on: the tab verifier's hash or an app's code challenge, and where to return.
    (_POST, "/auth/sso/{provider_id}/start"),
    # The same for one the browser makes by itself, with its note, and the code it ends with.
    (_POST, "/auth/sso/{provider_id}/quiet"),
    (_POST, "/auth/sso/quiet/finish"),
    (_POST, "/auth/sso/{provider_id}/backchannel-logout"),
    # Second-factor enrollment takes a session OR a pending sign-in token, resolved after the body.
    (_POST, "/users/me/second-factor/totp/enroll"),
    (_POST, "/users/me/second-factor/totp/confirm"),
    # Passkey registration takes a session OR a forced-enrollment pre-auth token, resolved after the body.
    (_POST, "/users/me/passkeys/register/options"),
    (_POST, "/users/me/passkeys/register/verify"),
    (_POST, "/auth/signup"),
    (_POST, "/auth/forgot-password"),
    (_POST, "/invites/{token}/accept"),
    # A secure room's invitation: its token in the body, a code, and a new account's username and password.
    (_POST, "/room-invitations/look"),
    (_POST, "/room-invitations/code"),
    (_POST, "/room-invitations/accept"),
    (_POST, "/reset/{token}"),
    # The same, with the token in the body.
    (_POST, "/reset/check"),
    (_POST, "/reset/use"),
    (_POST, "/note-links/{token}/redeem"),
    (_POST, "/public-links/{token}/redeem"),
    # A download from a terminal: the word "get" or a file's id.
    (_POST, "/p/{token}"),
    (_POST, "/receivers/{token}/upload-session"),
    (_POST, "/receivers/{token}/upload-session/{session_id}/complete"),
    # Device sync: the device secret is resolved after the framework has read the body.
    (_POST, "/device/sync-credential"),
    (_POST, "/device/refresh"),
    # Ending a session: its token in the header, possibly one already ended, and one short word in the body (whether
    # the person asked for the sign-out), read before the token is checked.
    (_POST, "/auth/sign-out"),
)

# (methods, route template, rule, why). The first rule that matches a request applies.
ROUTE_RULES: Sequence[Tuple[Tuple[str, ...], str, BodyRule, str]] = (
    (_PUT, "/vaults/{vault_id}/uploads/{session_id}/chunks/{chunk_index}",
     BodyRule("upload_chunk", CHUNK_LIMIT, stream=True),
     "one resumable chunk, written to disk as it arrives after the caller is authenticated"),
    (_PUT, "/receivers/{token}/upload-session/{session_id}/chunks/{chunk_index}",
     BodyRule("link_upload_chunk", CHUNK_LIMIT, stream=True),
     "one chunk of an upload-link upload, written to disk as it arrives after the link is checked"),
    (_POST, "/u/{token}",
     BodyRule("terminal_upload", link_terminal.MAX_FILE + link_terminal.FORM_ROOM, stream=True,
              line=link_terminal.TOO_LARGE),
     "one file sent to an upload link with one command (1 GiB) and the form around it, written to disk in pieces as "
     "it arrives after the link is checked"),
    (_POST, "/vaults/{vault_id}/files",
     BodyRule("multipart_upload", None, stream=True, needs_session=True, largest_file=True, spooled=True,
              kind=forms_in_memory.FILE, slow_hint=forms_in_memory.IN_PARTS,
              hint="Send a larger file, or several files together, with the resumable uploader "
                   "(POST /vaults/{vault_id}/uploads)."),
     "a multipart upload, spooled whole to /tmp (memory) before the handler runs: at most the "
     "single-request upload cap, or the largest file the deployment accepts when that is smaller, plus "
     "the form's framing; each file is then held to the largest file and the quotas by the handler"),
    (_POST, "/settings/brand/asset/{slot}",
     BodyRule("brand_asset", 2 * MiB + _MULTIPART_HEADROOM, stream=True, needs_session=True,
              spooled=True, kind=forms_in_memory.FILE),
     "a logo or favicon, at most 2 MB"),
    (_PUT, "/account/photo",
     BodyRule("profile_photo", 256 * KiB, needs_session=True),
     "a person's own photo, a 256 by 256 PNG (app/core/photo_png.py, MAX_UPLOAD_BYTES)"),
    (_POST, "/email/resources",
     BodyRule("email_image", 5 * MiB + _MULTIPART_HEADROOM, stream=True, needs_session=True,
              spooled=True, kind=forms_in_memory.IMAGE),
     "an email template image, at most 5 MB"),
    (_POST, "/notes",
     BodyRule("note", LARGE_TEXT_LIMIT, needs_session=True),
     "a note of up to 1,000,000 characters"),
    (_PATCH, "/notes/{note_id}",
     BodyRule("note", LARGE_TEXT_LIMIT, needs_session=True),
     "a note of up to 1,000,000 characters"),
    (_PUT, "/notes/{note_id}/beside",
     BodyRule("note", LARGE_TEXT_LIMIT, needs_session=True),
     "a note of up to 1,000,000 characters, encrypted in the browser"),
    (_POST, "/notes/{note_id}/send",
     BodyRule("note", LARGE_TEXT_LIMIT, needs_session=True),
     "a copy of a note of up to 1,000,000 characters, encrypted in the browser"),
    (_POST, "/notes/{note_id}/adopt",
     BodyRule("note", LARGE_TEXT_LIMIT, needs_session=True),
     "a note of up to 1,000,000 characters, encrypted in the browser or not"),
    (_POST, "/note-links",
     BodyRule("note", LARGE_TEXT_LIMIT, needs_session=True),
     "a copy of a note of up to 1,000,000 characters, encrypted in the browser"),
    (_POST, "/email/templates",
     BodyRule("email_template", LARGE_TEXT_LIMIT, needs_session=True),
     "an email template of up to 1,000,000 characters"),
    (_PUT, "/email/templates/{template_id}",
     BodyRule("email_template", LARGE_TEXT_LIMIT, needs_session=True),
     "an email template of up to 1,000,000 characters"),
    (_POST, "/email/templates/preview",
     BodyRule("email_template", LARGE_TEXT_LIMIT, needs_session=True),
     "an email template of up to 1,000,000 characters"),
    (_POST, "/vaults/{vault_id}/zk/seal-names",
     BodyRule("seal_names", 4 * MiB, needs_session=True),
     "up to 1,000 encrypted names sent by the browser in one request (about 1.5 KB each at most)"),
    (_POST, "/calendar/events/bring-in",
     BodyRule("calendar_events", 512 * KiB, needs_session=True),
     "up to 20 events of a calendar file, encrypted by the browser, which sends fewer at once where they are long"),
    # Reading a compliance case: a short query and a vault password, never more than the anonymous class.
    (_POST, "/compliance/cases/{case_id}/search",
     BodyRule("case_query", PUBLIC_LIMIT, needs_session=True),
     "a file name to look for in a case, at most 255 characters"),
    (_POST, "/compliance/cases/{case_id}/vaults/{vault_id}/unlock",
     BodyRule("case_query", PUBLIC_LIMIT, needs_session=True),
     "a vault password, to unlock that vault in a case"),
    (_POST, "/activity/events/{event_id}/reveal",
     BodyRule("case_query", PUBLIC_LIMIT, needs_session=True),
     "a reason's category and text, to reveal an event's recorded names"),
    (_POST, "/compliance/cases/{case_id}/exports",
     BodyRule("case_export_request", 512 * KiB, needs_session=True),
     "the ids of at most 10,000 files to export from a case, about 40 bytes each"),
) + tuple((m, t, PUBLIC, "a public route: a handful of short fields") for m, t in _PUBLIC_ROUTES)


def _compile(template: str):
    """A route template as a pattern: each {name} segment matches exactly one path segment."""
    return re.compile("^" + "/".join(
        "[^/]+" if seg.startswith("{") and seg.endswith("}") else re.escape(seg)
        for seg in template.split("/")) + "$")


_COMPILED = tuple((frozenset(m), _compile(t), rule) for m, t, rule, _why in ROUTE_RULES)


def rule_for(method: str, path: str) -> BodyRule:
    """The rule for a request, before any session check. Anything not listed is JSON."""
    method = (method or "").upper()
    path = (path or "/")
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    for methods, pattern, rule in _COMPILED:
        if method in methods and pattern.match(path):
            return rule
    return JSON


def _human(n: int) -> str:
    if n % MiB == 0:
        return f"{n // MiB} MiB"
    if n % KiB == 0:
        return f"{n // KiB} KiB"
    return f"{n} bytes"


def too_large_detail(limit: int, hint: Optional[str] = None) -> str:
    detail = f"Request body too large. The limit for this request is {_human(limit)}."
    return f"{detail} {hint}" if hint else detail


def too_large_body(limit: int, hint: Optional[str] = None) -> bytes:
    return json.dumps({"detail": too_large_detail(limit, hint)}).encode()


def _for_want_of_memory(rule: BodyRule) -> BodyRule:
    """``rule`` where the server's memory sets its limit, so that a refusal says so."""
    return replace(rule, hint=" ".join(filter(None, (forms_in_memory.WHY_LESS, rule.hint))))


def _too_slow_body(rule: BodyRule) -> bytes:
    return json.dumps({"detail": f"{forms_in_memory.TOO_SLOW} {rule.slow_hint}"}).encode()


async def _refuse_for_now(send, rule: BodyRule):
    """The server has no memory for it now, and may have in a moment."""
    await _answer(send, 503, forms_in_memory.BUSY_BODY if rule.largest_file else forms_in_memory.BUSY_WORDS,
                  forms_in_memory.BUSY_HEADERS)


async def _refuse_too_large(send, limit: int, rule: BodyRule) -> None:
    if rule.line is None:
        await _answer(send, 413, too_large_body(limit, rule.hint))
    else:
        await _answer(send, 413, rule.line.encode() + b"\n", content_type=b"text/plain; charset=utf-8")


# --------------------------------------------------------------------------- the largest file

# How long the answer of largest_file_bytes is kept, so an upload burst pays for one read. Saving the
# administrators' maximum file size forgets it at once (forget_largest_file) in the process that saved it.
# One of the three windows kept on purpose (app/core/settings_store.py): a save in another process is in
# force here within five seconds. Only this early refusal of a request's body lags; the upload route holds
# each file to the limit in force at once, so nothing larger than that is ever kept.
LARGEST_FILE_CACHE_SECONDS = 5.0
_largest = {"value": None, "until": 0.0}


def forget_largest_file() -> None:
    """Drop the kept answer of largest_file_bytes: the setting it reads was just saved."""
    _largest.update(value=None, until=0.0)


def _ceiling_bytes() -> int:
    """The deployment's ceiling on one file (MAX_FILE_SIZE_MB), in bytes."""
    from app.core.config import settings
    return max(0, int(settings.max_file_size_mb or 0)) * MiB


def single_request_upload_bytes() -> int:
    """The cap on the files of one multipart upload request (MAX_SINGLE_REQUEST_UPLOAD_MB), in bytes;
    0 when the operator turned it off."""
    from app.core.config import settings
    return max(0, int(settings.max_single_request_upload_mb or 0)) * MiB


def multipart_limit(largest_file: int) -> int:
    """The body limit of a signed-in multipart upload: the single-request cap, bounded by the largest
    file the deployment accepts right now (``largest_file``, so never more than MAX_FILE_SIZE_MB), plus
    the form's framing. The largest file alone when the cap is off.

    The cap exists because the largest file is no bound on memory: MAX_FILE_SIZE_MB is 10 GiB by
    default, far above the web container's memory, and the whole form is spooled to /tmp (a tmpfs)
    before the handler runs. Files larger than the cap go through the resumable uploader."""
    cap = single_request_upload_bytes()
    return (min(largest_file, cap) if cap else largest_file) + _MULTIPART_HEADROOM


def largest_file_from(db) -> int:
    """The largest file the deployment accepts, read from ``db``: the ceiling, lowered (never raised)
    by the administrators' maximum file size setting, or the largest file size a person was given of
    their own when that is larger (never above the ceiling: app/core/account_limits.py). The upload
    route holds each file to its vault owner's limit (api_server._owner_file_size) in the stream."""
    from app.core import account_limits
    blob = account_limits.stored_settings(db)
    return max(account_limits.deployment_file_size(blob=blob), account_limits.largest_own_file_size(db))


def _ask_database() -> int:
    from app.core.database import SessionLocal
    db = SessionLocal()
    try:
        return largest_file_from(db)
    finally:
        db.close()


async def largest_file_bytes(ask=None) -> int:
    """The largest file the deployment accepts right now, in bytes (largest_file_from), asked in a worker
    thread and kept LARGEST_FILE_CACHE_SECONDS. The ceiling alone when the setting could not be read,
    and that is not kept. `ask() -> int` defaults to the database."""
    now = time.monotonic()
    if _largest["value"] is not None and now < _largest["until"]:
        return _largest["value"]
    from starlette.concurrency import run_in_threadpool
    try:
        value = int(await run_in_threadpool(ask or _ask_database))
    except Exception:  # noqa: BLE001 -- the setting could not be read: the deployment's ceiling
        return _ceiling_bytes()
    _largest.update(value=value, until=now + LARGEST_FILE_CACHE_SECONDS)
    return value


# A token that is no live session is told what get_current_user would tell it; the web app signs the
# person out on a 401 (a detail that mentions no password).
SESSION_ENDED_BODY = json.dumps({"detail": "Your session has ended. Please sign in again."}).encode()
SESSION_RAN_OUT_HEADERS = [(b"www-authenticate", b"Bearer")]
SESSION_ENDED_HEADERS = SESSION_RAN_OUT_HEADERS + [(b"clear-site-data", CLEAR_SITE_DATA.encode())]


def _session_ended_headers(authorization: Optional[bytes]) -> list:
    """The headers of the 401: for a session that only ran out, the browser keeps what it has, as after
    get_current_user's refusal of it (app/core/site_data.py)."""
    from app.core.security import only_ran_out
    return SESSION_RAN_OUT_HEADERS if only_ran_out(live_session.bearer_token(authorization)) else SESSION_ENDED_HEADERS


SESSION_UNCHECKED_BODY = json.dumps(
    {"detail": "Your sign-in could not be checked just now. Try again in a moment."}).encode()
SESSION_UNCHECKED_HEADERS = [(b"retry-after", b"5")]


class BodyTooLarge(HTTPException):
    """Raised out of receive() when a streamed body passes its limit. An HTTPException, so the
    framework's body readers and the handlers' ``except HTTPException: raise`` pass it on untouched."""

    def __init__(self, limit: int, hint: Optional[str] = None):
        super().__init__(status_code=413, detail=too_large_detail(limit, hint))
        self.limit = limit


class BodyTooSlow(HTTPException):
    """Raised out of receive() when a body comes too slowly, or no more, for the memory it holds."""

    def __init__(self, hint: str = forms_in_memory.TRY_AGAIN):
        super().__init__(status_code=408, detail=f"{forms_in_memory.TOO_SLOW} {hint}")


# How often a body that stands still is looked at, while it holds memory others may wait for: more often than
# forms_in_memory.COUNTED_AT_ONCE.
_SLOW_LOOK_SECONDS = 1.0


async def _next_of(receive, place):
    """The client's next message, while its body holds ``place``: BodyTooSlow once it is waited for no longer."""
    waiting = asyncio.ensure_future(receive())
    try:
        while True:
            since = forms_in_memory._clock()
            done, _ = await asyncio.wait({waiting}, timeout=_SLOW_LOOK_SECONDS)
            place.waited(forms_in_memory._clock() - since)
            if done:
                return waiting.result()
            if place.gives_up():
                raise BodyTooSlow()
    finally:
        waiting.cancel()


async def _answer(send, status: int, body: bytes, headers=(), content_type: bytes = b"application/json") -> None:
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", content_type),
                            (b"content-length", str(len(body)).encode())] + list(headers)})
    await send({"type": "http.response.body", "body": body})


# How long a body that takes no place may take to come, and what all of them hold together at most.
SHORT_BODY_SECONDS = 60.0
SHORT_BODIES_TOGETHER = 16 * MiB


class BodyLimitMiddleware:
    """Pure ASGI: bound every HTTP request body by its route's rule (see the module docstring).

    `caller(authorization)` answers live_session's NO_CREDENTIAL, LIVE, ENDED or UNKNOWN; left out, it
    is live_session.caller_state, looked up when used. `largest_file()` answers the largest file the
    deployment accepts, in bytes; left out, it is largest_file_bytes, looked up when used. `forms()`
    answers the places of the forms held in memory; left out, forms_in_memory.forms."""

    def __init__(self, app, classify: Callable[[str, str], BodyRule] = rule_for,
                 caller: Optional[Callable[[Optional[bytes]], Awaitable[str]]] = None,
                 largest_file: Optional[Callable[[], Awaitable[int]]] = None,
                 forms: Optional[Callable[[], forms_in_memory.FormsInMemory]] = None):
        self.app = app
        self.classify = classify
        self.caller = caller
        self.largest_file = largest_file
        self.forms = forms
        self._short = {}      # the short bodies that are not whole yet, the oldest first: its timeout, what came of it

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        declared = authorization = None
        has_cookie = False
        chunked = False
        for key, value in scope.get("headers") or ():
            if key == b"content-length":
                declared = value
            elif key == b"transfer-encoding":
                chunked = b"chunked" in value.lower()
            elif key == b"authorization":
                authorization = value
            elif key == b"cookie":
                has_cookie = True
        if authorization is None and has_cookie:
            # The web app's page sends its session in this vault's session cookie, not in a header. Only a request
            # that names that session: a cookie alone, sent by the browser for a page of another port or of a
            # neighbouring name, is held to what anyone may send.
            from app.core.session_cookie import named_cookie_token_of_scope
            token = named_cookie_token_of_scope(scope)
            if token:
                authorization = b"Bearer " + token.encode("latin-1", "ignore")
        length = None
        if declared is not None:
            try:
                length = int(declared)
            except ValueError:
                length = -1
            if length < 0:
                await _answer(send, 400, json.dumps({"detail": "Invalid Content-Length header."}).encode())
                return
        if not chunked and not length:
            await self.app(scope, receive, send)   # no body at all
            return

        rule = self.classify(scope.get("method", ""), scope.get("path", ""))
        if rule.needs_session and (rule.limit is None or rule.limit > PUBLIC_LIMIT):
            if length is not None and length <= PUBLIC_LIMIT:
                rule = PUBLIC   # anyone may send this much: no need to ask who is calling
            else:
                state = await (self.caller or live_session.caller_state)(authorization)
                if state == live_session.ENDED:
                    await _answer(send, 401, SESSION_ENDED_BODY, _session_ended_headers(authorization))
                    return
                if state == live_session.UNKNOWN:
                    await _answer(send, 503, SESSION_UNCHECKED_BODY, SESSION_UNCHECKED_HEADERS)
                    return
                if state != live_session.LIVE:
                    rule = PUBLIC   # no credential: what anyone may send, held until it is whole
        limit = rule.limit
        if rule.largest_file:
            limit = multipart_limit(await (self.largest_file or largest_file_bytes)())
        if limit is None:
            await self.app(scope, receive, send)
            return
        forms, asked = None, rule
        if rule.spooled or not rule.stream and limit > forms_in_memory.UNCOUNTED_TEXT and (
                length is None or length > forms_in_memory.UNCOUNTED_TEXT):
            forms = (self.forms or forms_in_memory.forms)()
        if rule.spooled:
            room = forms.largest(limit)       # what the server's memory has room for, where that is less
            if room < limit:
                limit, rule = room, _for_want_of_memory(asked)
        if length is not None and length > limit:
            # Refused on the declaration: nothing is read, and the server discards the rest. For a person at a
            # terminal the first piece is asked for, so that the refusal gets through to them.
            if rule.line is not None and link_terminal.waits_to_send(Headers(scope=scope)):
                await link_terminal.take_the_first(receive)
            await _refuse_too_large(send, limit, rule)
            return
        places = []

        async def ask():
            """A place for this body, given back when the request ends; None: there was none, and that was answered.
            One that declares no length may be as long as the limit lets it."""
            try:
                claims = live_session.session_claims(authorization) or {}
                places.append(await forms.take(length if length is not None else limit, str(claims.get("sub", "")),
                                               rule.kind, declared=length is not None))
                return places[0]
            except forms_in_memory.TooMuch as much:
                await _refuse_too_large(send, much.limit, _for_want_of_memory(asked))
            except forms_in_memory.NoRoom:
                await _refuse_for_now(send, rule)
            return None

        try:
            if forms is None:
                await (self._counted if rule.stream else self._buffered)(scope, receive, send, limit, rule)
            elif not rule.stream and length is None:
                await self._buffered(scope, receive, send, limit, rule, ask=ask)
            elif (place := await ask()) is not None:
                if place.limit is not None:
                    limit, rule = place.limit, _for_want_of_memory(asked)
                await (self._counted if rule.stream else self._buffered)(scope, receive, send, limit, rule, place)
        finally:
            for place in places:
                place.let_go()

    async def _buffered(self, scope, receive, send, limit, rule, place=None, ask=None):
        """Read the whole body (at most `limit` bytes) before the application runs, then hand it on
        as one message. The application would have read it whole anyway; this way a body over the
        limit never reaches it, and a handler that swallows read errors cannot act on half a body."""
        ends = asyncio.timeout(SHORT_BODY_SECONDS if place is None else None)
        try:
            async with ends:
                body = await self._whole(receive, send, limit, rule, place, ask, ends)
        except (BodyTooSlow, TimeoutError):
            await _answer(send, 408, _too_slow_body(rule))
            return
        finally:
            self._short.pop(ends, None)
        if body is None:
            return
        handed = False

        async def replay():
            nonlocal handed
            if not handed:
                handed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()   # after the body: wait for a disconnect, as the server would

        await self.app(scope, replay, send)

    async def _whole(self, receive, send, limit, rule, place, ask, ends) -> Optional[bytes]:
        """The body once it is whole; None where the client went away or was answered. ``ask``: for a body that declared
        no length, asked for a place once more of it came than is counted. ``ends``: the timeout of one without a
        place."""
        parts, received = [], 0
        while True:
            message = await (receive() if place is None else _next_of(receive, place))
            if message.get("type") != "http.request":
                return None   # the client went away mid-body; there is no one to answer
            chunk = message.get("body") or b""
            received += len(chunk)
            count = len(chunk)
            if ask is not None and place is None and received > forms_in_memory.UNCOUNTED_TEXT:
                if not ends.expired():
                    ends.reschedule(None)
                self._short.pop(ends, None)
                place, count = await ask(), received
                if place is None:
                    return None
                if place.limit is not None:
                    limit, rule = place.limit, _for_want_of_memory(rule)
            if place is not None:
                place.came(count)
                if not message.get("more_body", False):
                    place.whole()
                elif place.too_slow():
                    raise BodyTooSlow()
            if received > limit:
                if place is not None and place.for_now:
                    await _refuse_for_now(send, rule)
                else:
                    await _answer(send, 413, too_large_body(limit, rule.hint))
                return None
            if chunk:
                parts.append(chunk)
            if not message.get("more_body", False):
                return b"".join(parts)
            if place is None:
                self._short[ends] = received
                self._bound_the_short_ones()

    def _bound_the_short_ones(self) -> None:
        together = sum(self._short.values())
        while together > SHORT_BODIES_TOGETHER:
            oldest = next(iter(self._short))
            together -= self._short.pop(oldest)
            if not oldest.expired():     # else its own time has just come, in this turn of the loop
                oldest.reschedule(0)

    async def _counted(self, scope, receive, send, limit, rule, place=None):
        """Pass the body through as it arrives, counting it. Past the limit, receive() raises and
        whatever the application answers is replaced by the 413 (unless it had already started a
        response before the limit was reached, which it then finishes as it can). The same for a body
        too slow for the ``place`` it holds, with the 408."""
        state = {"received": 0, "tripped": None, "started": False, "started_at_trip": False, "whole": False}

        def trip(refusal):
            """``refusal`` makes the exception, a new one each time: one kept here would keep everything its
            traceback names until the garbage collector runs."""
            state["tripped"] = refusal
            state["started_at_trip"] = state["started"]
            return refusal()

        async def next_message():
            """The client's next message. While a place is held, a body that stands still is noticed too."""
            if place is None or state["whole"]:
                return await receive()
            try:
                return await _next_of(receive, place)
            except BodyTooSlow:
                raise trip(partial(BodyTooSlow, rule.slow_hint)) from None

        async def counted_receive():
            if state["tripped"]:
                raise state["tripped"]()
            message = await next_message()
            if message.get("type") == "http.request":
                count = len(message.get("body") or b"")
                state["received"] += count
                state["whole"] = not message.get("more_body", False)
                if state["received"] > limit:
                    raise trip(partial(BodyTooLarge, limit, rule.hint))
                if place is not None:
                    place.came(count)
                    if state["whole"]:
                        place.whole()
                    elif place.too_slow():
                        raise trip(partial(BodyTooSlow, rule.slow_hint))
            return message

        async def guarded_send(message):
            if state["tripped"] and not state["started_at_trip"]:
                return   # the application's answer to a refused body is replaced below
            if message.get("type") == "http.response.start":
                state["started"] = True
            await send(message)

        try:
            await self.app(scope, counted_receive, guarded_send)
        except Exception:
            if not state["tripped"]:
                raise
        if state["tripped"] and not state["started_at_trip"]:
            if state["tripped"].func is BodyTooSlow:
                await _answer(send, 408, _too_slow_body(rule))
            elif place is not None and place.for_now:
                await _refuse_for_now(send, rule)
            else:
                await _refuse_too_large(send, limit, rule)
