"""File links from a terminal: what curl and wget send, and what they are answered.

``POST /p/TOKEN`` with the body ``get``, or a file's id for a folder link, downloads from a file link. Only a POST does
anything. The same address opened with GET or HEAD is the link's page, which spends nothing, so a preview of a link or a
scanner that opens it still costs nothing.

Everything a link is asked, on its page or here, is asked by the same functions (app/api/api_server.py:
_publiclink_open, _publiclink_spend, _serve_public_link_download). This module holds what is a terminal's alone:

  * a browser is refused before anything is read (``refuse_a_browser``): no other website can use a visitor's browser to
    guess a link's password from the visitor's address, and no browser ever asks for one here;
  * the link's PIN or password is HTTP Basic's (``password_given``), under one fixed user name, so that curl and wget
    ask for it and it is never in the command;
  * every answer is one line of plain text (``answer``, ``refusal``), which never holds a name somebody else chose.
"""
import base64
import binascii
import uuid
from typing import Mapping, Optional

from fastapi import HTTPException, Response

from app.core.link_attempts import LOCKED_DETAIL

# The user name curl and wget are given. Any other name is not for the link: a proxy in front of the vault may ask for a
# password of its own, and that one must not be counted as a wrong one of the link.
USER = b"link"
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
BUSY_DOWNLOAD = "The server is busy. Try again in a minute."
FAILED_DOWNLOAD = "The file could not be sent. Try again in a minute."

_ASK = {"WWW-Authenticate": 'Basic realm="Link password", charset="UTF-8"'}


def answer(status: int, line: str, headers: Optional[Mapping[str, str]] = None) -> Response:
    """One line of plain text. A character a terminal would act on rather than show becomes a question mark."""
    shown = "".join(c if c.isprintable() else "?" for c in line)
    return Response(status_code=status, content=shown + "\n", media_type="text/plain; charset=utf-8",
                    headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow",
                             "X-Content-Type-Options": "nosniff", **(headers or {})})


class Refused(HTTPException):
    """A refusal in a terminal's own words: ``detail`` is the line."""


def refusal(refused: HTTPException) -> Response:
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
        return answer(503, BUSY_DOWNLOAD, {"Retry-After": str(BUSY_SECONDS), **wait})
    return answer(status, FAILED_DOWNLOAD)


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
