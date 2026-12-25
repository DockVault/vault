"""Access-log secret redaction.

Some tokens travel in the request URL rather than a header, and each one opens something by itself:
- the invitation token and the password-reset token in the PATH (``/invites/{token}``,
  ``/reset/{token}``), and the ``?invite=`` / ``?reset=`` query the landing page carries on the
  initial load;
- the share-claim path ``/shares/{x}/claim``;
- every public link a person can be sent: a note link (``/l/{token}``,
  ``/note-links/{token}/redeem``), a file link (``/p/{token}``, ``/public-links/{token}/redeem``,
  ``/public-links/{token}/download/...``) and an upload link (``/u/{token}``,
  ``/receivers/{token}/upload-session...``).

A query string's VALUES never reach a line at all: an access line prints each query parameter's name only
(``GET /activity/events?user&ip&q``), because a value can be what someone typed (an Activity search for a
person's name, an address, free text) as well as a secret. A name that does not look like one, and a part
with no ``=`` (which could be a value), print as ``<name>`` and ``<value>``. A line read back through log
access whose query already holds names only is served as it was written (read_back_target); any other
query is reduced on the way out, so a line written before values were dropped serves none.

The address of a profile photo, ``/people/{person}/photo/{version}``, is masked in both parts: the version is all
that lets somebody signed in read that photo, and the person would tell the log's reader whose chats, calls and
rooms the one who asked had open.

Whoever reads a line holding one of these can open or use what it points at. The web log-pull serves
request lines to a ``web``-scoped token holder (a less-privileged consumer), and ``docker logs`` shows
the same lines, so every one is masked before it reaches any log sink, and again when a log is read
back (for lines written before a route was added here). Routes that carry a link's database id
(``/public-links/{id}/revoke``, ``.../token-copy``) are not secret and are left readable.

A temporary credential's username, which the routes that turn off and delete one carry
(``/temp-creds/{temp_username}/deactivate`` and its siblings), is masked too: a line names no account by its username
(docs/data-inventory.md, Logs), and this one is what the holder types at sign-in. The audit log names the credential
an action was on. So is the name of the group of permissions taken from an account
(``/permissions/users/{user_id}/revoke/{group_name}``), which the audit log says too.

Each of these is masked in the forms no route answers as well: a slash written twice, other letter case, a part too few
or too many, the wrong method. A link sent with a typing mistake in it still holds the link's token.

The mistake may be in the words around the token, or they may be missing. So in any address, a part long enough to be a
link's token is masked unless it is an id or reads as a word of an address does (_KEPT_LONG).

Under ``/compliance/`` every id is masked: the case's, and those of the vaults, the files and the chats read in it. A
case may concern the very administrator who reads the log, to whom the pages say nothing of it
(app/core/cases.py: hidden_from), and beside the lines of a vault's own routes the ids would tell which vault it is
about, and who reads it. The audit log records these steps, for those who may read them. Every other route carries
ids, names out of a list in the code, or names the server made (tests/test_secret_routes_masked.py walks them).

Kept as a small stdlib-only module (no app/DB imports) so the redaction is unit-testable offline and
reused by the in-app log sink, the uvicorn access-log filter and the log-pull reader. Add any new
secret-in-path or secret-in-query route to SECRET_PATH_ROUTES and every surface is covered at once.
"""
import logging
import re
from urllib.parse import quote, unquote

# One secret-carrying route per entry: (prefix before the secret, what may follow it). The secret is
# the single path segment after the prefix. `follow` constrains the next part when the same prefix
# also carries non-secret ids on other routes (e.g. /public-links/{id}/revoke).
SECRET_PATH_ROUTES = [
    ("/invites/", None),                        # GET/POST /invites/{token}[/accept]
    ("/reset/", None),                          # GET/POST /reset/{password-reset-token}
    ("/shares/", "/claim"),                     # /shares/{claim-secret}/claim
    ("/l/", None),                              # GET /l/{note-link-token} (public read)
    ("/note-links/", "/redeem"),                # POST /note-links/{token}/redeem
    ("/p/", None),                              # GET /p/{file-link-token} (public page)
    ("/public-links/", "/redeem"),              # POST /public-links/{token}/redeem
    ("/public-links/", "/download/"),           # GET /public-links/{token}/download/{file_id}
    ("/u/", None),                              # GET /u/{upload-link-token} (public page)
    ("/receivers/", "/upload-session"),         # /receivers/{token}/upload-session[/...]
    ("/receivers/", "/page"),                   # GET /receivers/{token}/page (what the upload page shows)
]

# A row's id (never without a digit) where a token, or a person's id, may stand, and the words of the routes there
# (tests/test_secret_routes_masked.py finds a new one). Whatever else stands there is masked, with or without a route's
# words after it.
_ID = "(?=[A-Fa-f-]*[0-9])[0-9A-Fa-f-]{1,36}"
ROUTE_WORDS = ("claim", "shared-with-me", "revoke-all")
_MAY_HOLD_AN_ID = (*dict.fromkeys(prefix for prefix, follow in SECRET_PATH_ROUTES if follow), "/people/")

# The words an address of a temporary credential may hold: every other part of it is the credential's username
# (/temp-creds/list names none). Not in the list above: no link, and it opens nothing by itself.
_TEMP_CREDENTIAL_WORDS = re.compile("(?i)|temp-creds|list|password|deactivate|delete|terminate-sessions")

# An address of compliance access: only the words of its route are written, none of them with a digit in it, so an id
# of any kind is masked wherever it stands, that of a route added later too.
_COMPLIANCE_WORDS = re.compile(r"[a-z-]*")


# The words of a profile photo's address.
_PHOTO_WORDS = re.compile("(?i)|people|photo")

# A part of any address from this length on is masked, unless it is an id, a word (small letters with a hyphen, a dot or
# a line between them, as the routes and the settings are named) or a file the server named (a logo, with the hash of
# what it holds). A link's token holds letters of both cases and digits: 43 of an invitation's, a reset's or a share's,
# and of a public link's as many as its tag asks for, 20 with three of the four tags a new vault has. A shorter one is
# masked at the addresses above alone: so short, a part may as well be a number or a word an operator needs.
LONG_PART = 20
_KEPT_LONG = re.compile(_ID + r"|[a-z._-]{1,40}|[a-z0-9.-]{1,34}\.[a-z0-9]{2,5}")


def _all_but(words):
    """What masks every part of an address that is none of ``words``."""
    def masked(found) -> str:
        return "/".join(part if words.fullmatch(part) else "<redacted>" for part in found.group(0).split("/"))
    return masked


def _written(address: str) -> str:
    """The pattern of ``address`` with each of its slashes once or more."""
    return re.escape(address).replace("/", "/+")


def _subs(start: str, part: str, rest: str, end: str) -> list:
    """Every address above and what it is written as, in the order they are looked for. ``start``: where an address may
    begin; ``part``: one part of it; ``rest``: all that is left of it; ``end``: where a part ends."""
    kept = f"(?!(?:{_ID}|{'|'.join(map(re.escape, ROUTE_WORDS))}|<redacted>){end})"
    found = [
        *((f"({_written(prefix)}){part}({_written(follow or '')})", r"\1<redacted>\2")
          for prefix, follow in SECRET_PATH_ROUTES),
        # A profile photo's address: the person and the version, both masked (see above), and so is what stands in
        # their places where the word between them is mistyped: both look like the ids that stay. A person's card has
        # their id alone.
        (f"{_written('/people/')}{part}/+(?!/|card{end}){rest}", _all_but(_PHOTO_WORDS)),
        *((f"({_written(prefix)}){kept}{part}", r"\1<redacted>") for prefix in _MAY_HOLD_AN_ID),
        (_written("/temp-creds/") + rest, _all_but(_TEMP_CREDENTIAL_WORDS)),
        # The name of a group of permissions, the last part of the address that takes it from an account.
        (f"({_written('/permissions/users/')}{part}{_written('/revoke/')}){rest}", r"\1<redacted>"),
        (_written("/compliance/") + rest, _all_but(_COMPLIANCE_WORDS)),
    ]
    return [(re.compile("(?is)" + start + pattern), masked) for pattern, masked in found]


# In the path of a request. Anchored at the start, so only the leading part of a link's address is masked.
LOG_PATH_SECRET_SUBS = _subs("^", "[^/]+", ".+", r"(?:/|\Z)")

# The same addresses found anywhere inside a formatted log line ("GET /p/<token> HTTP/1.1", "-> ..."), where a space or
# a quote ends one too. No boundary check before the prefix, on purpose: a full URL ("https://host/p/<token>") must be
# caught too. The cost is that an unrelated path containing, say, "/p/" loses one segment, which only ever hides text,
# never reveals it. Begun at the first slash of a run alone, so a line of nothing but slashes is read once.
_TEXT_SECRET_SUBS = _subs("(?<!/)", r"[^/\s?#\"']+", r"[^\s?#\"]+", r"(?:[/\s?#\"']|\Z)")

# Secrets that ride the QUERY: the /?invite=<token> and /?reset=<token> landing links (the token rides
# the query on the initial page load, before the client strips it from the address bar), and any
# parameter whose name says it holds a secret, such as the legacy ?vault_password= an API client may
# still send to POST /vaults/{id}/delete (the web app sends it in the body). The name is
# matched loosely on purpose: masking a harmless value costs nothing.
_SECRET_WORD_RE = re.compile("(?i)password|passcode|secret|token")
_LINK_NAME_RE = re.compile("(?i)invite|reset|room_invitation")
# Every request's query is asked about, whoever sent it, so it is read through once, part by part: a longer one costs
# no more than its length.
_QUERY_PART_RE = re.compile(r"([^=&#\s]*)([=&#\s]|\Z)")
_QUERY_VALUE_RE = re.compile(r"[^&#\s\"']*")


def _secret_values(text: str):
    """Where each value of a secret begins and ends in ``text``, a query with its "?" or a line that holds some. A
    parameter's name begins after a "&" or at a "?" (a second one may stand in a name)."""
    if not _SECRET_WORD_RE.search(text) and not _LINK_NAME_RE.search(text):
        return
    at, after = 0, ""
    while at < len(text):
        part = _QUERY_PART_RE.match(text, at)
        name, ended = part.groups()
        at = part.end()
        if ended == "=":
            if after != "&":                                # what stands before the first "?" is no name's
                name = name.partition("?")[2]
            if _SECRET_WORD_RE.search(name) or _LINK_NAME_RE.fullmatch(name.rpartition("?")[2]):
                end = _QUERY_VALUE_RE.match(text, at).end()
                if end > at:
                    yield at, end
                    at, ended = end, ""
        after = ended


def names_a_secret(query: str) -> bool:
    """True when ``query``, as it came and without its "?", holds the value of a secret."""
    return next(_secret_values("?" + query), None) is not None


def redact_log_path(path: str) -> str:
    """Mask replayable secrets carried in a URL path before it is written to the log-pull sink."""
    for rx, repl in LOG_PATH_SECRET_SUBS:
        path = rx.sub(repl, path)
    if len(path) <= LONG_PART:
        return path
    return "/".join("<redacted>" if len(part) >= LONG_PART and not _KEPT_LONG.fullmatch(part) else part
                    for part in path.split("/"))


# A query parameter's name as an access line prints it, matched in full (fullmatch: a "$" would also let a
# name end in a line break). Anything else in a name's place prints as <name>.
_QUERY_NAME_RE = re.compile(r"[A-Za-z0-9_.\-\[\]]{1,64}")


def query_names(query: str) -> str:
    """A query string as an access line prints it: each parameter's name, in order, never its value. A
    name that does not look like one prints as ``<name>``; a part with no ``=`` prints as ``<value>``,
    since it may be a value sent on its own."""
    out = []
    for part in query.split("&"):
        if not part:
            continue
        name, eq, _value = part.partition("=")
        out.append(("<name>" if not _QUERY_NAME_RE.fullmatch(name) else name) if eq else "<value>")
    return "&".join(out)


def redact_access_path(full_path: str) -> str:
    """A full request target (path + optional query) as an access line prints it: every secret-carrying
    route in the PATH masked, and the QUERY reduced to its parameter names (query_names), so neither a
    token (the landing page's ?invite=/?reset=, a legacy ?vault_password=) nor anything typed into a
    search reaches the line."""
    path, sep, query = full_path.partition("?")
    path = redact_log_path(path)
    if not sep:
        return path
    return path + "?" + query_names(query)


def as_routed(target: str) -> str:
    """A request target uvicorn hands its access and WebSocket lines, with the path written as the
    application routes it: decoded, then quoted again. uvicorn writes the path as the client sent it, and
    the path is decoded before routing, so /%70/<token> opens /p/<token> while the routes above would not
    see it in the line. Quoting again keeps what the client escaped escaped: a line break sent as %0D%0A
    would otherwise end the line and let the client write the next one. The query is left as it came."""
    path, sep, query = target.partition("?")
    return quote(unquote(path)) + sep + query


def access_target(path: str, query: str = "") -> str:
    """The request target the in-app access line prints for ``path`` and its raw ``query``: as
    redact_access_path prints it, the same as uvicorn's line."""
    return redact_access_path(path + ("?" + query if query else ""))


def _names_only(query: str) -> bool:
    """True when ``query`` is one query_names prints: every part a name, ``<name>`` or ``<value>`` (so none
    holds an ``=``, and none is empty). False for an empty query."""
    return all(part in ("<name>", "<value>") or _QUERY_NAME_RE.fullmatch(part) for part in query.split("&"))


def read_back_target(target: str) -> str:
    """A request target found in a log line read back, as log access serves it. A target whose query already
    holds names only, as every line written since query values were dropped holds it, is served as written,
    with only its path masked: reduced again, each name would print as ``<value>``. Any other target is
    reduced as redact_access_path reduces it, so a line written before the change serves no value. The one
    older line served as it was written is one whose query held nothing but bare, name-like parts."""
    path, sep, query = target.partition("?")
    if _names_only(query):                    # never for an empty query, so never for a target with no "?"
        return redact_log_path(path) + sep + query
    return redact_access_path(target)


# A request line inside a log line read back ("GET /x?a=1 HTTP/1.1", or the vault's own "GET /x?a -> 200"): its target
# is reduced as read_back_target reduces it, so a line written before query values were dropped serves none. The
# target runs to " HTTP/": a quote does not end it, since a client can send one raw in a query and the
# line holds the query as it came (a target never holds a space).
_REQUEST_TARGET_RE = re.compile(
    r"((?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT) )(\S+)( HTTP/| -> )")
# The same for a WebSocket handshake line ('"WebSocket /ws/monitor?a=1" [accepted]'): the target runs to
# the last quote before the space that follows it, so a raw quote inside it does not end it either.
_WEBSOCKET_TARGET_RE = re.compile(r"(\"WebSocket )(\S+)(\")")

# How uvicorn writes a WebSocket handshake: to uvicorn.error, not uvicorn.access, as
# '%s - "WebSocket %s" [accepted]' (or 403, or '%d' for a response the application sent), the path with
# its query second.
_WEBSOCKET_LINE = '"WebSocket %s"'


# What stands together in a line, up to a space or a quote: an address, with what follows its #.
_TOGETHER_RE = re.compile(r"[^\s\"']+")


def _without_link_key(found) -> str:
    """An address with a masked secret in it, without what follows its #: a link to an encrypted note has its key there.
    No request holds it, but a pasted address or the report of an error may."""
    before, sign, after = found.group().partition("#")
    return before + sign + "<redacted>" if after and "<redacted>" in before else found.group()


def redact_secret_urls_in_text(text: str) -> str:
    """Mask every secret-carrying route and query found ANYWHERE in a log line. Used when a log is read
    back, so a line written before a route was listed here (or by a writer that bypassed the filter)
    still never serves a usable token."""
    if not text:
        return text
    text = _REQUEST_TARGET_RE.sub(lambda m: m.group(1) + read_back_target(m.group(2)) + m.group(3), text)
    text = _WEBSOCKET_TARGET_RE.sub(lambda m: m.group(1) + read_back_target(m.group(2)) + m.group(3), text)
    for rx, repl in _TEXT_SECRET_SUBS:
        text = rx.sub(repl, text)
    if "#" in text:
        text = _TOGETHER_RE.sub(_without_link_key, text)
    kept, at = [], 0
    for begins, ends in _secret_values(text):
        kept += (text[at:begins], "<redacted>")
        at = ends
    return "".join(kept) + text[at:]


# The one request no log of the vault holds a line for, answered: a tab's word that it is still in a group call,
# POST /chat/group-calls/{call_id}/alive. Every tab in a call sends one every 10 to 15 s, and it also carries a press
# of Share; each line's time would let whoever reads the log (docker logs, or the log-access copy a web log-pull
# token reads) tell the press from the words around it, and so who began showing a screen, in which call, when and for
# how long, which the vault never records. A word refused (4xx, 5xx) is written as any request is: its status says
# nothing of a screen. Every writer of a request line asks unlogged_request, so this is the only place the route is
# named: uvicorn's access line (AccessLogRedactFilter below) and the in-app line of the log-access copy
# (app/api/api_server.py). The route's limits (the rate limiter, the call's own) apply to it as before.
_UNLOGGED_POST_RE = re.compile(r"/chat/group-calls/[^/]+/alive")


def unlogged_request(method, target, status) -> bool:
    """True for a request no log line is written for: POST /chat/group-calls/{call_id}/alive answered 2xx (see
    above). ``target``: the request's path, as sent (percent-encoded, with its query) or as routed (decoded); the
    query is not looked at. Never raises."""
    try:
        if method != "POST" or not 200 <= int(status) < 300 or not isinstance(target, str):
            return False
        return _UNLOGGED_POST_RE.fullmatch(unquote(target.partition("?")[0])) is not None
    except Exception:  # noqa: BLE001 -- a line that cannot be read is written
        return False


# What stands for the client in a line of a vault that keeps no addresses, as in the vault's own lines.
NO_CLIENT = "-"


def _client_shown(client):
    """The client uvicorn writes at the head of a request's line ("203.0.113.5:51312"), or a dash in a vault that
    keeps no addresses (app/core/addresses.py). Asked at each line, so that one place decides."""
    from app.core import addresses
    return client if addresses.keeps_addresses() else NO_CLIENT


class AccessLogRedactFilter(logging.Filter):
    """Scrub URL-borne secrets and every query value out of uvicorn's access log. The request target is
    rewritten through as_routed and redact_access_path on EVERY line: a hand-kept list of trigger substrings
    here once let the note, file and upload link tokens through, because it named only the invite, share and
    reset routes. The regexes are cheap next to the request itself. Never raises; drops only the line of a
    request no log holds (unlogged_request)."""
    def filter(self, record):  # noqa: A003
        try:
            args = record.args
            if (isinstance(args, tuple) and len(args) >= 5
                    and unlogged_request(args[1], args[2], args[4])):
                return False
            if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
                redacted, client = redact_access_path(as_routed(args[2])), _client_shown(args[0])
                if redacted != args[2] or client != args[0]:
                    lst = list(args)
                    lst[0], lst[2] = client, redacted
                    record.args = tuple(lst)
        except Exception:  # noqa: BLE001 — logging must never raise
            pass
        return True


class WebSocketLogRedactFilter(logging.Filter):
    """The same for a WebSocket handshake, which uvicorn writes to its error log (uvicorn.error), not the
    access log: the path and its query are the record's second argument, reduced as an access line's
    target is, and the client its first. Other records on that log are left as they are. Never raises, never
    drops a line."""
    def filter(self, record):  # noqa: A003
        try:
            args = record.args
            if (isinstance(args, tuple) and len(args) >= 2 and isinstance(args[1], str)
                    and _WEBSOCKET_LINE in str(record.msg)):
                redacted, client = redact_access_path(as_routed(args[1])), _client_shown(args[0])
                if redacted != args[1] or client != args[0]:
                    lst = list(args)
                    lst[0], lst[1] = client, redacted
                    record.args = tuple(lst)
        except Exception:  # noqa: BLE001 — logging must never raise
            pass
        return True
