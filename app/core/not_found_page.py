"""What a browser shows at an address where nothing is: a few plain sentences, in place of {"detail":"Not Found"}.

Only for a person who opened the address (a browser asks for a page by name, ``Accept: text/html``; a program, and a
script of the page, ask for anything), and only for the router's own answer, the one an address without a route gets. So
the part of the vault that is not there for somebody (app/core/admin_access.py) still answers as an address that does
not exist does. It is text and not HTML: the vault serves no HTML but the pages its signed list of web files names, and
a browser that checks them would take any other for a page somebody changed (tests/test_documents_listed_only.py).
Like those pages it asks what stands in front of the vault to change nothing in it (``no-transform``).
"""
from starlette.requests import Request
from starlette.responses import PlainTextResponse

SAID = """Page not found

There is nothing at this address. Part of it may be missing, or the page was moved.

To get to the start page, delete everything after the name of this site in the address bar and press Enter.
"""


def wanted(request: Request, detail: object) -> bool:
    return (detail == "Not Found" and request.method in ("GET", "HEAD")
            and "text/html" in request.headers.get("accept", "").lower())


def answer() -> PlainTextResponse:
    return PlainTextResponse(SAID, status_code=404,
                             headers={"Cache-Control": "no-store, no-transform", "Vary": "Accept"})
