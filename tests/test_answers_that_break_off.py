"""An answer without a length that breaks off half way is seen to break off (app/core/true_end.py).

Offline, on the app's own middlewares: the connection ends without the answer's last piece only when that piece is
never sent. Starlette's BaseHTTPMiddleware sent it, and an export cut half way was saved as a complete file.
"""
import asyncio
import re
from pathlib import Path

import pytest
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse, StreamingResponse
from starlette.routing import Route

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from app.api import api_server as api  # noqa: E402
from app.core.true_end import TrueEndMiddleware  # noqa: E402

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parent.parent


class _PassesOn(TrueEndMiddleware):
    """Another one inside, as the rate limit's lies inside the security headers'."""
    async def dispatch(self, request, call_next):
        return await call_next(request)


def _sent(path, layers=(api.SecurityHeadersMiddleware, _PassesOn)):
    """What the server is given to send for ``path``: the messages, and the class of what was raised."""
    def pieces(breaks):
        yield b"one\n"
        yield b"two\n"
        if breaks:
            raise RuntimeError("the database went away")
        yield b"three\n"

    async def whole(request):
        return StreamingResponse(pieces(False))

    async def broken(request):
        return StreamingResponse(pieces(True))

    async def plain(request):
        return PlainTextResponse("ok")
    app = Starlette(routes=[Route("/whole", whole), Route("/broken", broken), Route("/plain", plain)])
    for layer in reversed(layers):
        app = layer(app)
    sent = []

    async def go():
        asked = []

        async def receive():
            if asked:
                await asyncio.Event().wait()            # a client that stays
            asked.append(1)
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            sent.append(message)
        try:
            await app({"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET",
                       "path": path, "raw_path": path.encode(), "query_string": b"", "headers": [],
                       "scheme": "http", "server": ("localhost", 80), "client": ("203.0.113.9", 1), "root_path": ""},
                      receive, send)
        except Exception as failed:  # noqa: BLE001
            return type(failed)
    return sent, run_coroutine(go())


def _ends(sent):
    return sum(1 for m in sent if m["type"] == "http.response.body" and not m.get("more_body", False))


def test_an_answer_that_breaks_off_is_never_closed_as_a_whole_one():
    """Mutation: either middleware on BaseHTTPMiddleware again."""
    sent, raised = _sent("/broken")
    assert b"".join(m.get("body", b"") for m in sent) == b"one\ntwo\n"
    assert raised is not None and _ends(sent) == 0


@pytest.mark.parametrize("path, body", [("/whole", b"one\ntwo\nthree\n"), ("/plain", b"ok")])
def test_a_whole_answer_ends_as_before(path, body):
    sent, raised = _sent(path)
    assert (b"".join(m.get("body", b"") for m in sent), raised, _ends(sent)) == (body, None, 1)


def test_no_middleware_of_the_app_closes_a_broken_answer():
    """One single class on Starlette's own base closes the answer in order for all of them."""
    found = [f"{p.relative_to(ROOT)}: {line.strip()}" for p in (ROOT / "app").rglob("*.py")
             for line in p.read_text(encoding="utf-8").splitlines()
             if re.match(r"\s*class \w+\(.*BaseHTTPMiddleware", line) or re.search(r"@app\.middleware\(.http", line)]
    assert [one for one in found if "class TrueEndMiddleware(" not in one] == []
