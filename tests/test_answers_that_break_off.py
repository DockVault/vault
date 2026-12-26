"""An answer without a length that breaks off half way is seen to break off (app/core/true_end.py).

Offline, on the app's own middlewares: the connection ends without the answer's last piece only when that piece is
never sent. Starlette's BaseHTTPMiddleware sent it, and an export cut half way was saved as a complete file.

And a client that leaves is no failure: a request it left before the answer began writes no error into the log, at
whatever moment it went, while an application that answers nothing to a client still there does. A case's file that was
being shown is closed when its reader goes.
"""
import asyncio
import gc
import re
from pathlib import Path
from types import SimpleNamespace

import anyio.to_thread
import pytest
from starlette.applications import Starlette
from starlette.responses import FileResponse, PlainTextResponse, StreamingResponse
from starlette.routing import Route

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from app.api import api_server as api, compliance_router  # noqa: E402
from app.core import live_session  # noqa: E402
from app.core.body_limit import BodyLimitMiddleware  # noqa: E402
from app.core.response_tripwire import ResponseTripwireMiddleware  # noqa: E402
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


# --------------------------------------------------------------------------- a client that leaves

LAYERS = (api.SecurityHeadersMiddleware, _PassesOn, ResponseTripwireMiddleware, BodyLimitMiddleware)
TURNS = 90          # of the loop: longer than any answer here takes to begin


def _left(answer, after, body=b"", whole=True, then=lambda: None, layers=None):
    """The statuses the server is given for a request to ``answer`` whose client goes ``after`` that many turns of the
    loop. ``body``: what it had sent by then, ``whole`` or a part of it. ``then``: called once the request has ended,
    before anything of it can be collected."""
    app = Starlette(routes=[Route("/", answer, methods=["GET", "POST"])])
    for layer in reversed(layers or LAYERS):
        app = layer(app)
    headers = [(b"content-type", b"application/json"), (b"content-length", b"9")] if body else []
    statuses = []

    async def go():
        gone, asked = asyncio.Event(), []

        async def leaves():
            for _ in range(after):
                await asyncio.sleep(0)
            gone.set()

        async def receive():
            if asked:
                await gone.wait()
                return {"type": "http.disconnect"}
            asked.append(1)
            return {"type": "http.request", "body": body, "more_body": not whole}

        async def send(message):
            if message["type"] == "http.response.start":
                statuses.append(message["status"])
        leaving = asyncio.ensure_future(leaves())
        await app({"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1",
                   "method": "POST" if body else "GET", "path": "/", "raw_path": b"/", "query_string": b"",
                   "headers": headers, "scheme": "http", "server": ("localhost", 80), "client": ("203.0.113.9", 1),
                   "root_path": ""}, receive, send)
        then()
        await leaving
    run_coroutine(go())
    return statuses


def test_a_client_that_leaves_before_its_body_is_whole_is_no_error(capsys):
    """A page left while it still sends. Mutation: no answer made for it; that it left never noted."""
    async def answer(request):
        raise AssertionError("half a request was carried out")
    statuses = {tuple(_left(answer, after, body=b'{"a": ', whole=False)) for after in range(0, TURNS, 9)}
    assert statuses == {(499,)} and "Unhandled exception" not in capsys.readouterr().out


def test_a_client_that_leaves_as_a_held_answer_goes_out_is_no_error(capsys, tmp_path, monkeypatch):
    """A page left while its own files are still on their way: each is held until it was read, and goes out then.
    What works in a thread takes ten turns of the loop here, always: how many a real one takes is the machine's matter,
    and on a busy one no client left at that moment."""
    (tmp_path / "page.js").write_text("x" * 5000)

    async def ten_turns(work, *args, **_):
        for _turn in range(10):
            await asyncio.sleep(0)
        return work(*args)
    monkeypatch.setattr(anyio.to_thread, "run_sync", ten_turns)

    async def answer(request):
        for _ in range(30):
            await asyncio.sleep(0)
        return FileResponse(tmp_path / "page.js")
    statuses = {tuple(_left(answer, after)) for after in range(TURNS)}
    assert (499,) in statuses, "no client left at the moment this is about"
    assert statuses <= {(200,), (499,)} and "Unhandled exception" not in capsys.readouterr().out


@pytest.mark.parametrize("leaves", [False, True])
def test_an_application_that_answers_nothing_is_an_error_while_its_client_is_there(capsys, leaves):
    """Mutation: a missing answer passed over whoever asked."""
    async def nothing(scope, receive, send):
        while leaves and (await receive())["type"] != "http.disconnect":
            pass

    class _Asgi:
        """As an application of its own, which Starlette calls as it is."""
        async def __call__(self, scope, receive, send):
            await nothing(scope, receive, send)
    assert _left(_Asgi(), 5) == ([499] if leaves else [500])
    assert ("Unhandled exception" in capsys.readouterr().out) is not leaves


def test_a_failure_is_an_error_though_its_client_has_left(capsys):
    """The application's own, and one of a layer around a request that ended well. Mutation: the note of one further
    in kept."""
    async def until_it_left(scope, receive, send):
        while (await receive())["type"] != "http.disconnect":
            pass

    async def fails(request):
        await until_it_left(None, request.receive, None)
        raise RuntimeError("the database went away")

    class _FailsAfter(TrueEndMiddleware):
        async def dispatch(self, request, call_next):
            await call_next(request)
            raise RuntimeError("a layer went wrong")

    class _Ends:
        async def __call__(self, scope, receive, send):
            await until_it_left(scope, receive, send)
    with pytest.raises(RuntimeError, match="the database went away"):
        _left(fails, 5)
    assert _left(_Ends(), 5, layers=(api.SecurityHeadersMiddleware, _FailsAfter)) == [500]
    assert "Unhandled exception" in capsys.readouterr().out


@pytest.mark.parametrize("wanted", [None, "bytes=1000-90000"])
def test_a_case_file_is_closed_when_its_reader_goes(monkeypatch, wanted):
    """Not whenever the pieces are collected: the file stayed open until then. Mutation: nothing called at the
    answer's end."""
    closed, begun, at_the_end = [], [], []

    def pieces():
        for _ in range(1000):
            begun.append(1)
            yield b"x" * 100
    monkeypatch.setattr(compliance_router, "limit_statements", lambda db: None)
    monkeypatch.setattr(live_session, "DownloadSession", lambda token: SimpleNamespace(ended=lambda: False))
    monkeypatch.setattr(api, "_bearer_credentials", lambda request: SimpleNamespace(credentials="t"))
    monkeypatch.setattr(api, "_RANGE_WINDOW", 100)
    found = SimpleNamespace(item=SimpleNamespace(original_name="minutes.txt", name="minutes.txt"))

    def answer(request):
        download = SimpleNamespace(close=lambda: closed.append(1), going_out=pieces, total_length=100_000,
                                   content_mac="m", mime_type="text/plain",
                                   read_range=lambda at, much: begun.append(1) or b"x" * much)
        monkeypatch.setattr(compliance_router, "_open", lambda *_, **__: (None, found, download))
        return compliance_router.case_file_content(None, None, request, None, None, None)
    if wanted:
        given = answer
        answer = lambda request: given(SimpleNamespace(headers={"range": wanted}))  # noqa: E731
    gc.disable()
    try:
        cut = 0
        for after in range(0, 400, 7):
            closed.clear(), begun.clear(), at_the_end.clear()
            assert _left(answer, after, then=lambda: at_the_end.append(bool(closed))) in ([200], [206])
            assert at_the_end == [True]
            cut += 0 < len(begun) < 800
    finally:
        gc.enable()
    assert cut, "no client left half way"
