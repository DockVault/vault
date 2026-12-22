"""File links and upload links from a terminal: what curl and wget send, and what they are answered.

  * ``POST /p/TOKEN`` with the body ``get``, or a file's id for a folder link, downloads from a file link.
  * ``POST /u/TOKEN`` with a form of one part, ``file``, sends one file or piped text to an upload link.

Only a POST does anything. The same addresses opened with GET or HEAD are the links' pages, which spend nothing, so a
preview of a link or a scanner that opens it still costs nothing.

Everything a link is asked, on its page or here, is asked by the same functions (app/api/api_server.py:
_publiclink_open, _publiclink_spend, _serve_public_link_download, _receiver_admit, _receiver_open_session,
_receiver_store_piece, _receiver_finish). This module holds what is a terminal's alone:

  * a browser is refused before anything is read (``refuse_a_browser``): no other website can use a visitor's browser to
    guess a link's password from the visitor's address, and no browser ever asks for one here;
  * the link's PIN or password is HTTP Basic's (``password_given``), under one fixed user name, so that curl and wget
    ask for it and it is never in the command;
  * the file is read out of the form as it arrives (``FormFile``). The usual way, Starlette's ``request.form()``, writes
    the whole form to /tmp first, which is memory here. Its size is known before its first byte is stored, from the
    form's length, so space is set aside for what comes and no more;
  * every answer is one line of plain text (``answer``, ``refusal``), which never holds a name somebody else chose.
"""
import asyncio
import base64
import binascii
import uuid
from collections import deque
from datetime import datetime
from typing import Mapping, Optional, Tuple

from fastapi import HTTPException, Response
from python_multipart.exceptions import FormParserError
from python_multipart.multipart import MultipartParser, parse_options_header

from app.core.link_attempts import LOCKED_DETAIL

MiB = 1024 * 1024

# The user name curl and wget are given. Any other name is not for the link: a proxy in front of the vault may ask for a
# password of its own, and that one must not be counted as a wrong one of the link.
USER = b"link"
# The largest file one command sends. The vault encrypts the file again once it is whole and answers only then; a proxy
# that ends a silent request (nginx after 60 seconds) must not end that one. The page sends a file in pieces and has no
# such limit.
MAX_FILE = 1024 * MiB
# What the form around a file of MAX_FILE may add (app/core/body_limit.py).
FORM_ROOM = 64 * 1024
# The pieces a file is staged in, as large as the upload page's.
PIECE = 8 * MiB
# How long a sender may send nothing.
SILENCE_SECONDS = 120
# How long a refusal waits for the first of the file (take_the_first).
FIRST_SECONDS = 5
# The most the form may hold before the file's first byte: its first line and the part's headers.
HEAD_MAX = 8 * 1024
# How long a form's boundary may be: curl's has 40 or more characters, and RFC 2046 ends them at 70.
BOUNDARY = range(16, 71)
# The longest body of a download: ``get`` or a file's id.
ASKED_MAX = 64
# The name a downloaded file is given in the answer. The command names the file; curl told to take the server's name
# (-OJ) would otherwise let whoever made the link choose a name such as .curlrc on the reader's disk.
SAVED_NAME = "download"
# What a busy server asks for before the next try (Retry-After); its lines say "a minute".
BUSY_SECONDS = 60
# In the details of an audit row written for a request of a terminal.
VIA = "terminal"

GONE = "This link is not available."
FROM_A_BROWSER = "Open the link in the browser instead."
NEEDS_PASSWORD = "This link needs a password. Add: -u link (wget: --user=link --ask-password)"
WRONG_PASSWORD = "Wrong password."
LOCKED = "Too many attempts. Wait 15 minutes."
TOO_MANY_REQUESTS = "Too many requests. Wait a minute."
UNREADABLE_PASSWORD = "The password could not be read. Use the page: open the link in a browser."
SEND_GET = "Send the word get: -d get"
IS_A_FOLDER = "This link is a folder. Open it in a browser: each file has its own command there."
NOT_IN_FOLDER = "This file is not available."
NOT_A_FORM = "Send a file like this: -F file=@report.pdf"
PUT_AN_AT = "Put an @ before the file name: -F file=@report.pdf"
ONE_FILE = "One file for each command. Nothing was stored."
EMPTY_FILE = "The file is empty. Nothing was stored."
AS_IT_IS = "Send the file as it is, without an encoder. Nothing was stored."
UNREADABLE_NAME = 'The file name could not be read. Give it one: -F "file=@FILE;filename=report.pdf"'
UNREADABLE_FORM = "The upload could not be read. Nothing was stored."
SIZE_UNKNOWN = "The size is not known. Send a file, or pipe text with file=@-"
TOO_LARGE = "Too large for one command (1 GB). Use the page: open the link in a browser."
SILENT = "Nothing arrived for two minutes. Nothing was stored."
BUSY_DOWNLOAD = "The server is busy. Try again in a minute."
BUSY_UPLOAD = "The server is busy. Nothing was stored. Try again in a minute."
FAILED_DOWNLOAD = "The file could not be sent. Try again in a minute."
FAILED_UPLOAD = "The file could not be stored. Try again in a minute."

_ASK = {"WWW-Authenticate": 'Basic realm="Link password", charset="UTF-8"'}


def answer(status: int, line: str, headers: Optional[Mapping[str, str]] = None) -> Response:
    """One line of plain text. A character a terminal would act on rather than show becomes a question mark."""
    shown = "".join(c if c.isprintable() else "?" for c in line)
    return Response(status_code=status, content=shown + "\n", media_type="text/plain; charset=utf-8",
                    headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow",
                             "X-Content-Type-Options": "nosniff", **(headers or {})})


class Refused(HTTPException):
    """A refusal in a terminal's own words: ``detail`` is the line."""


def refusal(refused: HTTPException, upload: bool) -> Response:
    """The one line for a refusal of the functions the pages use too (or of this module)."""
    status, detail = refused.status_code, refused.detail
    wait = {k: v for k, v in (refused.headers or {}).items() if k.lower() == "retry-after"}
    if isinstance(refused, Refused):
        return answer(status, detail, wait)
    if status == 401:
        wrong = isinstance(detail, dict) and detail.get("error") == "wrong_secret"
        return answer(401, WRONG_PASSWORD if wrong else NEEDS_PASSWORD, _ASK)
    if status == 404:
        return answer(404, GONE)
    if status == 429 and detail == LOCKED_DETAIL:
        return answer(429, LOCKED, wait)
    if status == 429 and detail == "Too many requests.":
        return answer(429, TOO_MANY_REQUESTS, wait)
    if status == 503:
        return answer(503, BUSY_UPLOAD if upload else BUSY_DOWNLOAD, {"Retry-After": str(BUSY_SECONDS), **wait})
    if status >= 500 and status != 507:                 # 507: the volume is full, in the vault's own words
        return answer(status, FAILED_UPLOAD if upload else FAILED_DOWNLOAD)
    if isinstance(detail, dict):
        detail = detail.get("message")
    return answer(status, detail if isinstance(detail, str) and detail else
                  (UNREADABLE_FORM if upload else GONE), wait)


def refuse_a_browser(headers: Mapping[str, str]) -> None:
    """Refuse a request a browser made: it sends Origin with every POST to another site and, a current one,
    Sec-Fetch-Site with every request. curl and wget send neither. Asked before anything else, so the answer says
    nothing about the link."""
    if headers.get("origin") is not None or headers.get("sec-fetch-site") is not None:
        raise Refused(status_code=403, detail=FROM_A_BROWSER)


def password_given(headers: Mapping[str, str]) -> str:
    """The PIN or password of an ``Authorization: Basic`` for the user ``link``; empty when none is given, or one for
    another user name. One that is not UTF-8 is refused without being checked, so it does not count as a wrong one:
    curl on Windows may send what was typed in the console's own encoding."""
    scheme, _, credentials = (headers.get("authorization") or "").partition(" ")
    if scheme.lower() != "basic":
        return ""
    try:
        user, _, password = base64.b64decode(credentials.strip(), validate=True).partition(b":")
    except (binascii.Error, ValueError):
        return ""
    if user != USER:
        return ""
    try:
        return password.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused(status_code=400, detail=UNREADABLE_PASSWORD) from None


def asked_for(body: bytes) -> Optional[uuid.UUID]:
    """What a download's body asks for: None for the word ``get`` (the link's one file), or the id of a file."""
    if len(body) <= ASKED_MAX:
        word = body.strip()
        if word == b"get":
            return None
        try:
            return uuid.UUID(word.decode("ascii"))
        except ValueError:
            pass
    raise Refused(status_code=400, detail=SEND_GET)


def human_size(n: int) -> str:
    """As the upload page writes a size, but for one below 1 KB, in words."""
    if n < 1024:
        return f"{n} byte" if n == 1 else f"{n} bytes"
    size = float(n)
    for unit in ("KB", "MB", "GB"):
        size /= 1024
        if size < 1024 or unit == "GB":
            break
    return f"{size:.1f} {unit}"


def received(size: int, reference: str, made_name: Optional[str] = None) -> str:
    """The receipt: with the file's name only when the vault made it."""
    named = f", as {made_name}" if made_name else ""
    return f"Received, {human_size(size)}{named}. Reference {reference}."


def name_for_text(now: Optional[datetime] = None) -> str:
    """The name of what was sent without one, piped text most of all: the time (UTC) it came."""
    return (now or datetime.utcnow()).strftime("text-%Y%m%d-%H%M.txt")


def waits_to_send(headers: Mapping[str, str]) -> bool:
    """Whether the sender holds the file back until it is told to go on, as curl does with more than 1 MB."""
    return headers.get("expect", "").strip().lower() == "100-continue"


async def take_the_first(receive) -> None:
    """Take the first of a file that will be refused, from a sender that waits to be told to go on. Asking for it is
    what tells it so. Traefik loses most answers of a server that refuses without having asked, and curl then says
    "Empty reply from server" where it should say what was wrong. curl stops sending when it reads the refusal."""
    try:
        await asyncio.wait_for(receive(), FIRST_SECONDS)
    except asyncio.TimeoutError:
        pass


class FormFile:
    """The one file of a form curl sends (``-F file=@NAME``), read as it arrives and never held whole.

    ``open`` reads up to the file's first byte and gives its ``name`` (None when it has none, as piped text) and
    ``size``; ``piece`` gives its next bytes; ``end`` reads the rest and refuses a form that was anything else than that
    one file of that size. The size is the form's length less what comes before the file and the closing line. The
    parser finds where the file really ends, so a second part, or a form closed in another way, is refused and never
    taken for bytes of the file.

    The parser is called for each line that begins as the form's boundary, on the loop that answers everybody, and the
    sender chooses the boundary and the file. A form of one file has one such line, its last, so a second one is refused
    before the parser sees it: a file full of them would hold up every other request."""

    def __init__(self, headers: Mapping[str, str], stream):
        kind, options = parse_options_header(headers.get("content-type"))
        boundary = options.get(b"boundary")
        if kind != b"multipart/form-data" or not boundary or len(boundary) not in BOUNDARY:
            raise Refused(status_code=400, detail=NOT_A_FORM)
        try:
            self._length = int(headers["content-length"])
        except (KeyError, ValueError):
            raise Refused(status_code=411, detail=SIZE_UNKNOWN) from None
        self.name: Optional[str] = None
        self.size = 0
        self._stream = stream.__aiter__()
        self._opening = b"--" + boundary + b"\r\n"
        self._edge = b"\r\n--" + boundary
        self._edges, self._tail = 0, b""        # how many came, and the end of the last bytes: one may be cut in two
        self._closing = self._edge + b"--\r\n"
        self._ready: deque = deque()
        self._seen = 0
        self._parts = 0
        self._closed = False
        self._fields: list = []         # the part's headers, as (name, value) in bytes
        self._field: Tuple[bytes, bytes] = (b"", b"")
        try:
            self._parser = MultipartParser(boundary, {
                "on_part_begin": self._part_begins, "on_header_field": self._header_name,
                "on_header_value": self._header_value, "on_header_end": self._header_ends,
                "on_headers_finished": self._headers_end, "on_part_data": self._data, "on_end": self._form_ends})
        except FormParserError:
            raise Refused(status_code=400, detail=UNREADABLE_FORM) from None

    # What the parser calls, in the form's order.
    def _part_begins(self):
        self._parts += 1
        if self._parts > 1:
            raise Refused(status_code=400, detail=ONE_FILE)

    def _header_name(self, data, start, end):
        self._field = (self._field[0] + data[start:end], self._field[1])

    def _header_value(self, data, start, end):
        self._field = (self._field[0], self._field[1] + data[start:end])

    def _header_ends(self):
        self._fields.append(self._field)
        self._field = (b"", b"")

    def _headers_end(self):
        fields = {name.lower(): value for name, value in self._fields}
        kind, options = parse_options_header(fields.get(b"content-disposition", b""))
        if kind != b"form-data" or options.get(b"name") != b"file":
            raise Refused(status_code=400, detail=NOT_A_FORM)
        if b"filename" not in options:
            # Without the @, curl sends the name's letters as text.
            raise Refused(status_code=400, detail=PUT_AN_AT)
        if b"content-transfer-encoding" in fields:
            raise Refused(status_code=400, detail=AS_IT_IS)
        try:
            name = options[b"filename"].decode("utf-8")
        except UnicodeDecodeError:
            raise Refused(status_code=400, detail=UNREADABLE_NAME) from None
        self.name = None if name in ("", "-") else name         # "-": what curl calls its standard input

    def _data(self, data, start, end):
        self._seen += end - start
        self._ready.append(bytes(data[start:end]))

    def _form_ends(self):
        self._closed = True

    async def _arrives(self) -> Optional[bytes]:
        """The next bytes of the form, or None at its end. A client that left raises (ClientDisconnect)."""
        try:
            return await asyncio.wait_for(self._stream.__anext__(), SILENCE_SECONDS)
        except StopAsyncIteration:
            return None
        except asyncio.TimeoutError:
            raise Refused(status_code=408, detail=SILENT) from None

    def _read(self, data: bytes) -> None:
        joined = self._tail + data
        self._tail = joined[1 - len(self._edge):]
        self._edges += joined.count(self._edge)
        if self._edges > 1:
            raise Refused(status_code=400, detail=ONE_FILE)
        try:
            self._parser.write(data)
        except FormParserError:
            raise Refused(status_code=400, detail=UNREADABLE_FORM) from None

    async def open(self) -> None:
        """Read up to the file's first byte: from here ``name`` and ``size`` are known, and nothing is stored yet."""
        head = bytearray()
        while (at := head.find(b"\r\n\r\n", 0, HEAD_MAX)) < 0:
            if len(head) >= HEAD_MAX:
                raise Refused(status_code=400, detail=UNREADABLE_FORM)
            data = await self._arrives()
            if data is None:
                raise Refused(status_code=400, detail=UNREADABLE_FORM)
            head += data
        if not head.startswith(self._opening):
            raise Refused(status_code=400, detail=UNREADABLE_FORM)
        self._read(bytes(head))
        self.size = self._length - (at + 4) - len(self._closing)
        if self.size > MAX_FILE:
            raise Refused(status_code=413, detail=TOO_LARGE)
        if self.size == 0:
            raise Refused(status_code=400, detail=EMPTY_FILE)
        if self.size < 0:                               # too short for its own closing line
            raise Refused(status_code=400, detail=UNREADABLE_FORM)

    async def piece(self, length: int):
        """The next ``length`` bytes of the file, as they arrive."""
        while length:
            if not self._ready:
                data = None if self._closed else await self._arrives()
                if data is None:
                    raise Refused(status_code=400, detail=UNREADABLE_FORM)
                self._read(data)
                continue
            data = self._ready.popleft()
            if len(data) > length:
                self._ready.appendleft(data[length:])
                data = data[:length]
            length -= len(data)
            yield data

    async def end(self) -> None:
        """Read the rest, which must be the form's closing line."""
        while (data := await self._arrives()) is not None:
            self._read(data)
        if not self._closed or self._seen != self.size:
            raise Refused(status_code=400, detail=UNREADABLE_FORM)
