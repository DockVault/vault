"""The response filter (app/core/response_tripwire.py): each response, and the request it answers, read for the decoys.

What it finds and where (a JSON listing, an HTML page, an error), byte for byte unchanged in observe mode, is in
tests/test_response_tripwire_frozen.py. Here: the evidence a detection carries; the routes whose file bytes are not
read, each with the reason that holds and a neighbour that is read; the guard that tells a value the request sent
(presented) from one the response leaked; the filter's own faults, which never reach a response; the switch; the cap;
the place the application installs it; the detectors; and that no decoy's value reaches the audit log, its export or
the error output. The decoys' values are derived from a key made for the test (SECRET), never from a real one.
"""
import asyncio
import importlib.util
import inspect
import json
import re
from collections import Counter
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env
from _route_walk import served_routes

set_bare_api_env()

from fastapi import APIRouter, FastAPI, HTTPException, Request  # noqa: E402
from fastapi.responses import HTMLResponse, Response, StreamingResponse  # noqa: E402

from app.core import net_utils, response_tripwire as rt, tripwire, tripwire_canary  # noqa: E402
from app.core.config import Settings, settings  # noqa: E402
from test_response_tripwire_frozen import SECRET, token  # noqa: E402
from test_tripwire import _rows, db_factory, wired  # noqa: E402,F401

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
KiB, MiB = 1024, 1024 * 1024
HIT, PRESENTED = rt.RESPONSE_HIT_ID, rt.PRESENTED_ID
ENV, ROW, FILE = token("env-variable"), token("database-row"), token("storage-file")
VAULT = "6a4f1a3c-1d2e-4c5b-9a8f-0b1c2d3e4f50"
FILE_ID = "0f9e8d7c-6b5a-4f3e-8d2c-1b0a9f8e7d6c"
CASE = "1b2c3d4e-5f60-4a1b-8c2d-3e4f5a6b7c8d"
ADDRESS = "203.0.113.9"
_SC = []


def scanner():
    if not _SC:
        _SC.append(rt.build_scanner(SECRET))
    return _SC[0]


@pytest.fixture
def state(monkeypatch):
    """Both detectors in observe mode (``modes`` changes them), the switch on at 4 MiB, each detection recorded in
    ``made`` as (detector, severity, evidence) and each fault's alert in ``alerts``; the counts start at zero."""
    modes = {HIT: tripwire.OBSERVE, PRESENTED: tripwire.OBSERVE}
    made, alerts = [], []
    monkeypatch.setattr(tripwire, "mode", lambda detector_id: modes[detector_id])
    monkeypatch.setattr(tripwire, "emit", lambda d, s, e: made.append((d, s, dict(e))))
    monkeypatch.setattr(rt, "raise_fault_alert", lambda stage, error: alerts.append((stage, error)))
    # Reports are sent on the caller's thread, so a test reads them once the request ends; the reporting thread,
    # which nothing that goes out waits for, is tested in test_response_tripwire_streams.py.
    monkeypatch.setattr(rt, "queue_report", rt.report)
    monkeypatch.setattr(rt, "FAULTS", Counter())
    monkeypatch.setattr(rt, "UNREAD", Counter())
    monkeypatch.setattr(rt, "STREAMED", Counter())
    monkeypatch.setattr(rt, "_last_alert", {})
    monkeypatch.setattr(settings, "response_tripwire", "on", raising=False)
    monkeypatch.setattr(settings, "response_tripwire_max_body_mb", 4, raising=False)
    return SimpleNamespace(modes=modes, made=made, alerts=alerts)


def found(state):
    return {(d, e["decoy_id"], e["event"]) for d, _s, e in state.made}


# --------------------------------------------------------------------------- driving an application

def asgi(app, method="GET", path="/", *, query=b"", headers=(), body=b""):
    """(status, headers, body, every message sent) for one request to ``app``, the client at ADDRESS."""
    sent, pieces = [], [body[i:i + 16 * KiB] for i in range(0, len(body), 16 * KiB)] or [b""]
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "path": path,
             "raw_path": path.encode(), "query_string": query, "root_path": "", "scheme": "https",
             "server": ("vault.example", 443), "client": (ADDRESS, 50000),
             "headers": [(b"host", b"vault.example"), *headers]
             + ([(b"content-length", str(len(body)).encode())] if body else [])}

    async def receive():
        if pieces:
            return {"type": "http.request", "body": pieces.pop(0), "more_body": bool(pieces)}
        await asyncio.Event().wait()     # the client stays until the response is done

    async def send(message):
        sent.append(message)

    async def run():
        stamp = net_utils.set_client_ip(ADDRESS)
        try:
            await app(scope, receive, send)
        finally:
            net_utils.reset_client_ip(stamp)

    run_coroutine(run())
    start = next(m for m in sent if m["type"] == "http.response.start")
    data = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start["status"], dict(start["headers"]), data, sent


def a_service(get=scanner):
    """A small application with the filter installed, reading with ``get``'s scanner: a route of each kind (a
    router's route among them) and an exempt route's shape with its neighbour."""
    app = FastAPI()
    router = APIRouter()

    @router.get("/notes/{note_id}")
    def a_note(note_id: str):
        return {"id": note_id, "body": ROW}

    @app.get("/page")
    def a_page():
        import base64
        return HTMLResponse("<p>" + base64.b64encode(("k" + ENV).encode()).decode() + "</p>")

    @app.get("/missing/{name}")
    def missing(name: str):
        raise HTTPException(status_code=404, detail="No such file " + FILE.encode().hex())

    @app.post("/echo")
    async def echo(request: Request):
        return json.loads(await request.body())

    @app.get("/stream")
    def stream():
        return StreamingResponse(iter([b"a,b\n", ROW.encode() + b"\n"]), media_type="text/csv")

    @app.get("/vaults/{vault_id}/files/{file_id}/download")
    def download(vault_id: str, file_id: str, refuse: int = 0):
        if refuse:
            raise HTTPException(status_code=404, detail="Not found " + ROW)
        return Response(b"bytes " + ROW.encode(), media_type="application/octet-stream")

    @app.get("/vaults/{vault_id}/files/{file_id}/info")
    def info(vault_id: str, file_id: str):
        return {"name": "a.txt", "comment": ROW}

    @app.get("/vaults/{vault_id}/files/{file_id}/preview-render")
    def render(vault_id: str, file_id: str):
        # A stored copy of a dump, rendered as the preview renders source: its rows survive the highlighting whole.
        return {"html": '<pre><span class="s">' + ROW + "</span></pre>", "kind": "code"}

    @app.get("/compliance/cases/{case_id}/files/{file_id}/preview-render")
    def case_render(case_id: str, file_id: str):
        return {"html": "<pre>" + ROW + "</pre>", "kind": "code"}

    @app.get("/compliance/cases/{case_id}/exports/{export_id}")
    def case_export(case_id: str, export_id: str):
        # A case's export streams its files' bytes uncompressed: a stored copy of a dump goes out as it is kept.
        return StreamingResponse(iter([b"PK\x03\x04", ROW.encode(), b"PK\x05\x06"]), media_type="application/zip")

    @app.post("/compliance/cases/{case_id}/exports")
    def prepare_export(case_id: str):
        return {"id": "an-export", "note": ROW}

    app.include_router(router)
    app.add_middleware(rt.ResponseTripwireMiddleware, scanner=get)
    return app


# --------------------------------------------------------------------------- what a detection carries

def test_a_decoy_in_a_json_body_is_a_critical_leak_naming_the_route_never_the_path(state):
    status, _headers, data, _sent = asgi(a_service(), "GET", "/notes/n-42")
    assert status == 200 and ROW.encode() in data
    assert state.made == [(HIT, tripwire.CRITICAL, {"decoy_id": "database-row", "event": "response.body",
                                                    "route": "/notes/{note_id}", "method": "GET", "status": 200,
                                                    "client_ip": ADDRESS})]


def test_a_decoy_in_an_html_page_and_in_an_error_is_a_leak(state):
    asgi(a_service(), "GET", "/page")
    status, _h, data, _s = asgi(a_service(), "GET", "/missing/x")
    assert status == 404 and FILE.encode().hex().encode() in data
    assert found(state) == {(HIT, "env-variable", "response.body"), (HIT, "storage-file", "response.body")}
    assert [e["status"] for _d, _s2, e in state.made] == [200, 404]
    assert [e["route"] for _d, _s2, e in state.made] == ["/page", "/missing/{name}"]


def test_the_evidence_is_what_the_detections_filter_keeps_whole(state):
    asgi(a_service(), "POST", "/echo", headers=[(b"content-type", b"application/json")],
         body=json.dumps({"a": ENV, "b": FILE}).encode())
    assert {d for d, _s, _e in state.made} == {PRESENTED}
    for _d, _s, evidence in state.made:
        for field, value in evidence.items():
            assert tripwire.FIELDS[field](value) == value, field


def test_each_value_is_found_wherever_the_body_is_cut_and_a_near_miss_is_not():
    import base64
    for decoy_id, value in (("env-variable", ENV), ("database-row", ROW), ("storage-file", FILE)):
        for body in (b'{"v": "' + value.encode() + b'"}', b"<p>" + base64.b64encode(b"ab" + value.encode()) + b"</p>"):
            for cut in range(len(body) + 1):
                assert set(scanner().find([body[:cut], body[cut:]])) == {decoy_id}, (decoy_id, cut)
            for a in range(0, len(body), 5):
                for b in range(a, len(body) + 1, 7):
                    assert set(scanner().find([body[:a], body[a:b], body[b:]])) == {decoy_id}, (a, b)
        near = b'{"v": "' + value[:-1].encode() + b'"}'
        assert scanner().find([near]) == {} and scanner().find([b"", b""]) == {}


def test_a_stream_is_read_as_it_passes(state):
    status, _h, data, _s = asgi(a_service(), "GET", "/stream")
    assert status == 200 and ROW.encode() in data
    assert state.made == [(HIT, tripwire.CRITICAL, {"decoy_id": "database-row", "event": "response.stream",
                                                    "route": "/stream", "method": "GET", "status": 200,
                                                    "client_ip": ADDRESS})]
    assert rt.STREAMED == Counter({"stream": 1}) and not rt.UNREAD


# --------------------------------------------------------------------------- the routes not read

# Each exemption: the function that answers its route, and what in it shows that the answer is a stored file's bytes.
SERVED_BY = {
    "/vaults/{vault_id}/files/{file_id}/download": ("download_file", "await _serve_file("),
    "/vaults/{vault_id}/files/{file_id}/preview": ("preview_file", "await _serve_file("),
    "/public-links/{token}/download/{file_id}": ("download_public_link", "await _serve_public_link_download("),
    "/p/{token}": ("download_from_a_terminal", "return await _serve_public_link_download("),
    "/compliance/cases/{case_id}/files/{file_id}/content": ("case_file_content", "return StreamingResponse(whole()"),
    "/vaults/{vault_id}/files/{file_id}/preview-render": ("preview_render_file",
                                                          "render_preview_document_within_limit"),
    "/compliance/cases/{case_id}/files/{file_id}/preview-render": ("case_file_preview",
                                                                   "render_preview_document_within_limit("),
    "/compliance/cases/{case_id}/exports/{export_id}": ("fetch_case_export", "case_export.ExportStream("),
}
# Each exemption's neighbour: a route of the same thing that answers in words, which is read.
NEIGHBOUR = {
    "/vaults/{vault_id}/files/{file_id}/download": ("GET", "/vaults/{vault_id}/files/{file_id}/info"),
    "/vaults/{vault_id}/files/{file_id}/preview": ("GET", "/vaults/{vault_id}/files/{file_id}/info"),
    "/public-links/{token}/download/{file_id}": ("POST", "/public-links/{token}/redeem"),
    "/p/{token}": ("GET", "/p/{token}"),
    "/compliance/cases/{case_id}/files/{file_id}/content": ("GET", "/compliance/cases/{case_id}/files/{file_id}"),
    "/vaults/{vault_id}/files/{file_id}/preview-render": ("GET", "/vaults/{vault_id}/files/{file_id}/info"),
    "/compliance/cases/{case_id}/files/{file_id}/preview-render": ("GET",
                                                                   "/compliance/cases/{case_id}/files/{file_id}"),
    "/compliance/cases/{case_id}/exports/{export_id}": ("POST", "/compliance/cases/{case_id}/exports"),
}
VALUES = {"vault_id": VAULT, "file_id": FILE_ID, "case_id": CASE, "token": "a-link-token", "export_id": "an-export"}


def _served():
    from app.api.api_server import app
    out = {}
    for path, route in served_routes(app.router.routes):
        for method in getattr(route, "methods", None) or ():
            out[(method, path)] = route
    return out


def _filled(template):
    return re.sub(r"\{(\w+)\}", lambda m: VALUES[m.group(1)], template)


def test_every_exemption_names_a_served_route_that_answers_with_a_stored_files_bytes():
    served = _served()
    assert set(SERVED_BY) == {e.template for e in rt.EXEMPT} == set(NEIGHBOUR)
    for entry in rt.EXEMPT:
        assert len(entry.reason) >= rt.REASON_MIN and "the bytes of a stored file" in entry.reason, entry.template
        for method in entry.methods:
            route = served[(method, entry.template)]
            name, marker = SERVED_BY[entry.template]
            assert route.endpoint.__name__ == name
            assert marker in inspect.getsource(inspect.unwrap(route.endpoint)), entry.template
    from app.api import api_server
    assert "vault_service.open_download_stream" in inspect.getsource(api_server._serve_file)
    # The export opens each file as the case file's content does: decrypted with its own key, or not at all.
    from app.core import case_export
    assert "._open_stored_file(" in inspect.getsource(case_export._open_stored)
    assert "_open_stored(" in inspect.getsource(case_export.ExportStream)


def test_every_exemption_has_a_served_neighbour_that_is_read():
    served = _served()
    for entry in rt.EXEMPT:
        method, neighbour = NEIGHBOUR[entry.template]
        assert (method, neighbour) in served, neighbour
        assert rt.exemption_for(method, _filled(neighbour)) is None
        for asked in entry.methods:
            assert rt.exemption_for(asked, _filled(entry.template)) is entry
            assert rt.exemption_for(asked, _filled(entry.template) + "/") is entry
            assert rt.exemption_for(asked, _filled(entry.template) + "/more") is None
        assert rt.exemption_for("DELETE", _filled(entry.template)) is None


def test_an_exempt_routes_file_bytes_are_not_read_and_its_neighbour_is(state):
    app = a_service()
    status, _h, data, _s = asgi(app, "GET", f"/vaults/{VAULT}/files/{FILE_ID}/download")
    assert status == 200 and ROW.encode() in data
    assert state.made == [] and rt.UNREAD == Counter({"exempt": 1})
    asgi(app, "GET", f"/vaults/{VAULT}/files/{FILE_ID}/info")
    assert found(state) == {(HIT, "database-row", "response.body")}


def test_rendering_a_stored_file_that_holds_a_decoy_raises_no_alert(state):
    # A person keeps a copy of a dump in a vault and clicks Render: the rendered text holds the decoy's value, and is
    # the file's own content, as its download is. Read, it told every administrator that a decoy leaked.
    app = a_service()
    for path in (f"/vaults/{VAULT}/files/{FILE_ID}/preview-render",
                 f"/compliance/cases/{CASE}/files/{FILE_ID}/preview-render"):
        status, _h, data, _s = asgi(app, "GET", path)
        assert status == 200 and ROW in json.loads(data)["html"]
    assert state.made == [] and rt.UNREAD == Counter({"exempt": 2})


def test_a_case_export_that_holds_a_stored_copy_of_a_decoy_raises_no_alert(state):
    # An auditor exports a case whose files include a copy of a dump: the archive carries it uncompressed, as the
    # case file's content does. Read, it told every administrator that a decoy leaked. Preparing it is read.
    app = a_service()
    status, _h, data, _s = asgi(app, "GET", f"/compliance/cases/{CASE}/exports/an-export")
    assert status == 200 and ROW.encode() in data
    assert state.made == [] and rt.UNREAD == Counter({"exempt": 1})
    asgi(app, "POST", f"/compliance/cases/{CASE}/exports")
    assert found(state) == {(HIT, "database-row", "response.body")}


def test_an_exempt_routes_refusal_is_read(state):
    status, _h, _d, _s = asgi(a_service(), "GET", f"/vaults/{VAULT}/files/{FILE_ID}/download", query=b"refuse=1")
    assert status == 404
    assert found(state) == {(HIT, "database-row", "response.body")}


@pytest.mark.parametrize("entry", [
    rt.Exemption(("GET",), "/a/{b}", ""),
    rt.Exemption(("GET",), "/a/{b}", "   "),
    rt.Exemption(("GET",), "/a/{b}", "Files."),
    rt.Exemption((), "/a/{b}", "x" * 80),
    rt.Exemption(("get",), "/a/{b}", "x" * 80),
    rt.Exemption(("GET",), "a/{b}", "x" * 80),
])
def test_an_exemption_without_its_reason_or_its_route_is_refused(entry):
    with pytest.raises(ValueError):
        rt._check_exemptions([entry])


def test_the_table_is_checked_as_the_module_loads():
    source = inspect.getsource(rt)
    assert "_COMPILED = tuple((frozenset(e.methods), _compile(e.template), e) for e in _check_exemptions(EXEMPT))" \
        in source


# --------------------------------------------------------------------------- presented, not leaked

def test_a_value_the_request_sent_in_its_path_is_presented_and_its_echo_is_no_leak(state):
    asgi(a_service(), "GET", f"/notes/{ROW}")
    assert found(state) == {(PRESENTED, "database-row", "request.path")}
    (_d, severity, evidence), = state.made
    assert severity == tripwire.WARNING and evidence["route"] == "/notes/{note_id}"


def test_a_value_the_request_sent_in_its_body_is_presented(state):
    asgi(a_service(), "POST", "/echo", headers=[(b"content-type", b"application/json")],
         body=json.dumps({"x": ROW}).encode())
    assert found(state) == {(PRESENTED, "database-row", "request.body")}


def test_one_value_presented_and_another_leaked_are_told_apart(state):
    asgi(a_service(), "GET", "/notes/n", headers=[(b"x-probe", ENV.encode())])
    assert found(state) == {(PRESENTED, "env-variable", "request.headers"), (HIT, "database-row", "response.body")}


def test_with_presented_off_an_echo_is_still_no_leak_and_nothing_is_told(state):
    state.modes[PRESENTED] = tripwire.OFF
    asgi(a_service(), "GET", f"/notes/{ROW}")
    assert state.made == []
    asgi(a_service(), "GET", "/notes/n")
    assert found(state) == {(HIT, "database-row", "response.body")}


def test_with_the_leak_detector_off_the_response_is_not_held_and_a_presented_value_is_still_told(state):
    state.modes[HIT] = tripwire.OFF
    app = a_service()
    asgi(app, "GET", "/notes/n")
    assert state.made == [] and not rt.UNREAD
    asgi(app, "GET", f"/notes/{ENV}")
    assert found(state) == {(PRESENTED, "env-variable", "request.path")}


def test_only_the_first_64_kib_of_a_requests_body_is_read():
    seen = []
    cycle = rt._Cycle({}, None, None, response_mode=tripwire.OBSERVE, presented_mode=tripwire.OBSERVE,
                      cap=MiB, get_scanner=scanner)
    pieces = [b"a" * (40 * KiB), b"b" * (40 * KiB), b"c" * KiB]

    async def receive():
        return {"type": "http.request", "body": pieces.pop(0), "more_body": bool(pieces)}

    cycle._receive = receive

    async def run():
        while True:
            message = await cycle.receive()
            seen.append(message)
            if not message["more_body"]:
                return

    run_coroutine(run())
    assert [len(m["body"]) for m in seen] == [40 * KiB, 40 * KiB, KiB]
    assert bytes(cycle.body_read) == b"a" * (40 * KiB) + b"b" * (24 * KiB)
    assert rt.REQUEST_BODY_READ == 64 * KiB


# --------------------------------------------------------------------------- held, read once, let out as it came

def _stand_in(messages, after_start=None):
    async def app(scope, receive, send):
        for i, message in enumerate(messages):
            await send(message)
            if i == 0 and after_start:
                after_start()
    return app


def _run(app, scope=None, sent=None, **kwargs):
    sent = [] if sent is None else sent

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def run():
        await rt.ResponseTripwireMiddleware(app, scanner=kwargs.pop("get", scanner), **kwargs)(
            scope or {"type": "http", "method": "GET", "path": "/x", "headers": []}, receive, send)

    run_coroutine(run())
    return sent


def _response(body, pieces=2, length=None, headers=()):
    step = max(1, -(-len(body) // pieces))
    cuts = [body[i:i + step] for i in range(0, len(body), step)]
    declared = len(body) if length is None else length
    return [{"type": "http.response.start", "status": 200,
             "headers": [(b"content-length", str(declared).encode()), *headers]}] + [
        {"type": "http.response.body", "body": c, "more_body": i < len(cuts) - 1} for i, c in enumerate(cuts)]


def test_a_response_is_held_until_its_body_is_whole_then_let_out_the_same_messages_in_order(state):
    messages = _response(b'{"a": "' + ROW.encode() + b'"}', pieces=3)
    sent, outside = [], []
    _run(_stand_in(messages, after_start=lambda: outside.append(len(sent))), sent=sent)
    assert outside == [0], "the start went out before the body was whole"
    assert len(sent) == len(messages) and all(a is b for a, b in zip(sent, messages))
    assert found(state) == {(HIT, "database-row", "response.body")}


def test_a_body_at_the_cap_is_held_and_one_past_it_is_read_as_it_passes(state):
    settings.response_tripwire_max_body_mb = 1
    at = b"x" * (MiB - len(ROW)) + ROW.encode()
    _run(_stand_in(_response(at, pieces=4)))
    assert found(state) == {(HIT, "database-row", "response.body")} and not rt.STREAMED
    state.made.clear()
    past = at + b"y"
    messages = _response(past, pieces=4)
    sent = _run(_stand_in(messages))
    assert found(state) == {(HIT, "database-row", "response.stream")}
    assert rt.STREAMED == Counter({"over_cap": 1}) and not rt.UNREAD
    assert len(sent) == len(messages) and all(a is b for a, b in zip(sent, messages))


def test_what_is_held_for_readers_that_take_nothing_has_a_bound_together(state, monkeypatch):
    """Past it a response is read as it passes, its decoy found all the same; the first is held whatever its size, and
    what was held is given back when the response ends, whichever way. Mutations: no bound; the bound without the
    first; not given back when the application fails or the client goes: caught."""
    monkeypatch.setattr(rt, "HELD_TOGETHER", 300 * 1024)
    body = b"x" * (200 * 1024 - len(ROW)) + ROW.encode()

    async def go():
        wait, sent = asyncio.Event(), Counter()

        async def reads_nothing(name, message):
            sent[name] += len(message.get("body") or b"")
            if sent[name]:
                await wait.wait()
                if name == "goes":
                    raise OSError("gone")

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        def begin(name):
            app = rt.ResponseTripwireMiddleware(_stand_in(_response(body, pieces=4)), scanner=scanner)
            return asyncio.ensure_future(app({"type": "http", "method": "GET", "path": "/x", "headers": []}, receive,
                                             partial(reads_nothing, name)))
        first = begin("goes")
        await asyncio.sleep(0.05)
        assert rt._held_together == len(body) and not rt.STREAMED
        others = [begin(str(k)) for k in range(5)]
        await asyncio.sleep(0.05)
        assert rt._held_together == len(body) and rt.STREAMED == Counter({"together": 5})
        wait.set()
        await asyncio.gather(first, *others, return_exceptions=True)
        assert rt._held_together == 0
    run_coroutine(go())
    assert found(state) == {(HIT, "database-row", "response.stream"), (HIT, "database-row", "response.body")}
    rt.STREAMED.clear()
    monkeypatch.setattr(rt, "HELD_TOGETHER", 10)
    _run(_stand_in(_response(body, pieces=4)))
    assert not rt.STREAMED and rt._held_together == 0


@pytest.mark.parametrize("pieces", [
    [ROW.encode() + b"z" * (MiB // 2), b"z" * MiB],          # the value in what was held
    [b"z" * MiB, b"z" * 10, b"z" * MiB, ROW.encode()],        # after the piece that crossed the cap
    [b"z" * MiB + ROW.encode()[:10], ROW.encode()[10:]],      # cut where the cap was crossed
], ids=["held", "after", "cut"])
def test_a_body_that_outgrows_what_it_declared_past_the_cap_is_read_as_it_passes(state, pieces):
    """What was held when it grew past the cap is read, then the rest as it comes, after it."""
    settings.response_tripwire_max_body_mb = 1
    messages = [{"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"100")]}] + [
        {"type": "http.response.body", "body": p, "more_body": i < len(pieces) - 1} for i, p in enumerate(pieces)]
    sent = _run(_stand_in(messages))
    assert len(sent) == len(messages) and all(a is b for a, b in zip(sent, messages))
    assert found(state) == {(HIT, "database-row", "response.stream")}
    assert rt.STREAMED == Counter({"overflow": 1}) and not rt.UNREAD


@pytest.mark.parametrize("headers", [[(b"content-type", b"text/csv")], [(b"content-length", b"twelve")]],
                         ids=["no-length", "no-number"])
def test_a_response_with_no_length_it_can_hold_is_read_as_it_passes_and_is_counted(state, headers):
    messages = [{"type": "http.response.start", "status": 200, "headers": headers},
                {"type": "http.response.body", "body": ROW.encode(), "more_body": False}]
    sent = _run(_stand_in(messages))
    assert len(sent) == 2 and all(a is b for a, b in zip(sent, messages))
    assert found(state) == {(HIT, "database-row", "response.stream")}
    assert rt.STREAMED == Counter({"stream": 1}) and not rt.UNREAD


def test_an_encoded_response_goes_out_unread_and_is_counted(state):
    messages = [{"type": "http.response.start", "status": 200,
                 "headers": [(b"content-length", b"32"), (b"content-encoding", b"gzip")]},
                {"type": "http.response.body", "body": ROW.encode(), "more_body": False}]
    sent = _run(_stand_in(messages))
    assert len(sent) == 2 and all(a is b for a, b in zip(sent, messages))
    assert state.made == [] and rt.UNREAD == Counter({"encoded": 1}) and not rt.STREAMED


def test_a_message_other_than_the_body_lets_out_what_is_held_then_goes_out_itself(state):
    messages = _response(b"abc", pieces=1)
    messages[1]["more_body"] = True
    messages.append({"type": "http.response.trailers", "headers": [], "more_trailers": False})
    sent = _run(_stand_in(messages))
    assert len(sent) == 3 and all(a is b for a, b in zip(sent, messages))
    assert rt.UNREAD == Counter({"other": 1})


def test_a_negative_length_is_not_held_but_read_as_it_passes(state):
    """A declared length below zero is no length the filter can hold to: the response is read as it passes, its start
    going out at once."""
    messages = [{"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"-1")]},
                {"type": "http.response.body", "body": ROW.encode(), "more_body": False}]
    sent, outside = [], []
    _run(_stand_in(messages, after_start=lambda: outside.append(len(sent))), sent=sent)
    assert outside == [1], "the start was held"
    assert len(sent) == 2 and all(a is b for a, b in zip(sent, messages))
    assert found(state) == {(HIT, "database-row", "response.stream")}
    assert rt.STREAMED == Counter({"over_cap": 1}) and not rt.UNREAD


def test_the_application_returning_mid_body_lets_out_what_was_held(state):
    """An application that returns before the body it declared is whole: what was held goes out as it came (the client
    gets what it would without the filter), unread, and is counted."""
    messages = _response(b'{"name": "abcdef"}', pieces=3)[:2]
    sent = _run(_stand_in(messages))
    assert len(sent) == 2 and all(a is b for a, b in zip(sent, messages))
    assert rt.UNREAD == Counter({"unfinished": 1}) and state.made == []


def test_trailers_after_a_stream_are_counted_once_however_many_messages_they_take(state):
    """Once trailers start, the rest of the response goes out unread: a second trailers message is not counted as
    another message other than the body."""
    messages = [{"type": "http.response.start", "status": 200, "headers": [], "trailers": True},
                {"type": "http.response.body", "body": ROW.encode(), "more_body": False},
                {"type": "http.response.trailers", "headers": [(b"x-a", b"1")], "more_trailers": True},
                {"type": "http.response.trailers", "headers": [(b"x-b", b"2")], "more_trailers": False}]
    sent = _run(_stand_in(messages))
    assert len(sent) == 4 and all(a is b for a, b in zip(sent, messages))
    assert rt.STREAMED == Counter({"stream": 1}) and rt.UNREAD == Counter({"other": 1})
    assert found(state) == {(HIT, "database-row", "response.stream")}


class _Threads:
    """A scanner that records the thread each read of a body ran on, by the size of what it read."""

    def __init__(self):
        self.reads = []

    def stream(self):
        return scanner().stream()

    def find(self, pieces):
        import threading
        self.reads.append((sum(len(p) for p in pieces), threading.get_ident()))
        return scanner().find(pieces)


@pytest.mark.parametrize("size, off_loop", [(rt.ON_LOOP_BYTES + 1, True), (4 * MiB, True), (rt.ON_LOOP_BYTES, False)],
                         ids=["just-over", "4-mib", "at-the-bound"])
def test_a_held_body_over_the_bound_is_read_in_a_worker_thread_not_on_the_event_loop(state, size, off_loop):
    import threading
    loop = []
    body = b"z" * (size - len(ROW)) + ROW.encode()
    messages = _response(body, pieces=3)

    async def app(scope, receive, send):
        loop.append(threading.get_ident())
        for message in messages:
            await send(message)

    get = _Threads()
    _run(app, get=lambda: get)
    held = [thread for read, thread in get.reads if read == size]
    assert len(held) == 1 and (held[0] != loop[0]) is off_loop
    assert found(state) == {(HIT, "database-row", "response.body")}


def test_a_value_only_the_raw_path_holds_is_presented():
    """The abuse guard reads the path as it came (raw_path) as well as decoded: a value whose start a percent sign
    turns into another character when decoded is found in the raw path only."""
    needle = ROW.encode().hex().encode()
    raw = b"/notes/%" + needle
    decoded = "/notes/" + chr(int(needle[:2], 16)) + needle[2:].decode()
    scope = {"type": "http", "method": "GET", "path": decoded, "raw_path": raw, "headers": []}
    assert scanner().find([decoded.encode("utf-8", "surrogateescape")]) == {}
    assert rt.presented_in(scanner(), scope, b"") == {"database-row": "request.path"}


def test_a_lifespan_passes_straight_through(state):
    seen = []

    async def app(scope, receive, send):
        seen.append((scope["type"], receive, send))

    async def run():
        await rt.ResponseTripwireMiddleware(app, scanner=lambda: 1 / 0)({"type": "lifespan"}, "receive", "send")

    run_coroutine(run())
    assert seen == [("lifespan", "receive", "send")] and not rt.FAULTS


# --------------------------------------------------------------------------- its own faults

def _unfiltered(messages):
    sent = []

    async def send(message):
        sent.append(message)

    run_coroutine(_stand_in(messages)({}, None, send))
    return sent


def test_decoys_that_cannot_be_derived_let_the_response_out_unchanged_and_raise_one_alert(state, capsys):
    def broken():
        raise tripwire_canary.DecoyKeyUnavailable("no key")

    messages = _response(b'{"a": "' + ROW.encode() + b'"}')
    for _ in range(3):
        assert _run(_stand_in(messages), get=broken) == _unfiltered(messages)
    assert state.made == [] and rt.FAULTS == Counter({"derive": 3})
    assert state.alerts == [("derive", "DecoyKeyUnavailable")]
    lines = [line for line in capsys.readouterr().err.splitlines() if line.startswith(tripwire.LINE_PREFIX)]
    assert [json.loads(line[len(tripwire.LINE_PREFIX):]) for line in lines] == [
        {"detector": HIT, "output": "response_filter", "stage": "derive", "failed": "DecoyKeyUnavailable"}]


def test_a_read_that_fails_lets_the_response_out_unchanged(state):
    class Failing:
        def find(self, pieces):
            raise MemoryError("the read ran out")

    messages = _response(b'{"a": "' + ROW.encode() + b'"}')
    assert _run(_stand_in(messages), get=lambda: Failing()) == _unfiltered(messages)
    # The request is read with the same scanner, and fails the same way: a fault at each stage, an alert for each.
    assert state.made == [] and rt.FAULTS == Counter({"read": 1, "request": 1})
    assert state.alerts == [("read", "MemoryError"), ("request", "MemoryError")]


def test_a_large_read_that_fails_off_the_event_loop_lets_the_response_out_unchanged(state):
    class Failing:
        def find(self, pieces):
            raise ValueError("bad")

    messages = _response(b"q" * (rt.ON_LOOP_BYTES + 1), pieces=3)
    assert _run(_stand_in(messages), get=lambda: Failing()) == _unfiltered(messages)
    assert rt.FAULTS == Counter({"read": 1, "request": 1})


def test_a_detection_that_cannot_be_sent_is_counted_and_the_others_still_go_out(state, monkeypatch, capsys):
    sent_out = []

    def first_refused(detector_id, severity, evidence):
        if not sent_out:
            sent_out.append(None)
            raise tripwire.EvidenceRefused("refused")
        sent_out.append((detector_id, evidence["decoy_id"]))

    monkeypatch.setattr(tripwire, "emit", first_refused)
    messages = _response(b'{"a": "' + ROW.encode() + b'"}')
    scope = {"type": "http", "method": "GET", "path": "/x", "headers": [(b"x-probe", ENV.encode())]}
    assert _run(_stand_in(messages), scope=scope) == _unfiltered(messages)
    assert sent_out == [None, (HIT, "database-row")]
    assert rt.FAULTS == Counter({"report": 1}) and state.alerts == [("report", "EvidenceRefused")]
    assert '"stage": "report"' in capsys.readouterr().err


def test_modes_that_cannot_be_read_let_the_request_go_on_unread(state, monkeypatch):
    def unreadable(_detector_id):
        raise RuntimeError("no copy")

    monkeypatch.setattr(tripwire, "mode", unreadable)
    messages = _response(b'{"a": "' + ROW.encode() + b'"}')
    assert _run(_stand_in(messages)) == _unfiltered(messages)
    assert state.made == [] and rt.FAULTS == Counter({"start": 1}) and state.alerts == [("start", "RuntimeError")]


class Stopped(RuntimeError):
    pass


def test_the_applications_error_goes_on_after_what_it_sent_is_let_out(state):
    messages = _response(b'{"name": "' + ROW.encode() + b'"}', pieces=3)[:2]

    async def app(scope, receive, send):
        for message in messages:
            await send(message)
        raise Stopped("the application stopped")

    with pytest.raises(Stopped):
        _run(app)
    assert state.made == [] and not rt.FAULTS


def test_an_error_before_the_start_goes_on_with_nothing_sent(state):
    async def app(scope, receive, send):
        raise Stopped("before anything")

    sent = []

    async def send(message):
        sent.append(message)

    async def run():
        await rt.ResponseTripwireMiddleware(app, scanner=scanner)({"type": "http", "method": "GET", "path": "/"},
                                                                 None, send)

    with pytest.raises(Stopped):
        run_coroutine(run())
    assert sent == []


def _failing_app(how):
    """An application that sends a start and part of a body, then ends by ``how``: an error, or its task
    cancelled."""
    async def app(scope, receive, send):
        for message in _response(b'{"name": "abc"}', pieces=2)[:2]:
            await send(message)
        if how == "cancelled":
            raise asyncio.CancelledError()
        raise Stopped("the application stopped")
    return app


def _run_failing(app, scope=None, get=scanner):
    """Run ``app`` through the filter: the type of what the filter raised (Stopped or CancelledError), or None."""
    async def send(message):
        pass

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def run():
        try:
            await rt.ResponseTripwireMiddleware(app, scanner=get)(
                scope or {"type": "http", "method": "GET", "path": "/x", "headers": []}, receive, send)
        except (Stopped, asyncio.CancelledError) as exc:
            return type(exc)
        return None

    return run_coroutine(run())


@pytest.mark.parametrize("how", ["error", "cancelled"])
def test_a_fault_met_in_a_request_whose_application_fails_is_alerted(state, how):
    """A fault takes its stage's cool-down when it is met: its alert is queued when the application fails too, so the
    first fault after a start (a key that cannot be read, say) is never lost and then silences the next ones."""
    def broken():
        raise tripwire_canary.DecoyKeyUnavailable("no key")

    raised = _run_failing(_failing_app(how), get=broken)
    assert raised is (Stopped if how == "error" else asyncio.CancelledError)
    assert rt.FAULTS == Counter({"derive": 1}) and state.alerts == [("derive", "DecoyKeyUnavailable")]
    # The next fault in the cool-down is counted, and the alert already raised stands for it.
    _run(_stand_in(_response(b"{}")), get=broken)
    assert rt.FAULTS == Counter({"derive": 2}) and state.alerts == [("derive", "DecoyKeyUnavailable")]


@pytest.mark.parametrize("how", ["error", "cancelled"])
def test_a_decoy_presented_in_a_request_whose_application_fails_is_told(state, how):
    scope = {"type": "http", "method": "GET", "path": "/x", "headers": [(b"x-probe", ENV.encode())]}
    assert _run_failing(_failing_app(how), scope=scope) is not None
    assert found(state) == {(PRESENTED, "env-variable", "request.headers")} and not rt.FAULTS


def test_a_socket_whose_application_fails_before_reading_tells_what_its_handshake_held(state):
    async def app(scope, receive, send):
        raise Stopped("the application stopped")

    async def send(message):
        pass

    async def receive():
        return {"type": "websocket.connect"}

    scope = {"type": "websocket", "path": "/ws/monitor", "headers": [], "query_string": b"t=" + ROW.encode(),
             "client": (ADDRESS, 50000)}
    with pytest.raises(Stopped):
        run_coroutine(rt.ResponseTripwireMiddleware(app, scanner=scanner)(scope, receive, send))
    assert found(state) == {(PRESENTED, "database-row", "request.query")} and not rt.FAULTS


def test_a_scanner_that_cannot_be_built_is_not_tried_again_until_the_wait_is_over(monkeypatch):
    calls = []

    def build(secret=None):
        calls.append(1)
        raise tripwire_canary.DecoyKeyUnavailable("no key")

    monkeypatch.setattr(rt, "build_scanner", build)
    rt.forget()
    try:
        for _ in range(3):
            with pytest.raises(rt.ScannerUnavailable):
                rt.scanner()
        assert calls == [1]
        monkeypatch.setitem(rt._built, "until", 0.0)
        with pytest.raises(rt.ScannerUnavailable):
            rt.scanner()
        assert calls == [1, 1]
    finally:
        rt.forget()


def test_the_fault_alert_is_a_warning_of_its_own_that_names_the_stage_and_the_error_only(db_factory, monkeypatch):
    from app.core import database
    from app.core.models import SecurityAlert
    from app.services.security_monitor import SecurityMonitor
    monkeypatch.setattr(database, "started_session", db_factory)
    monkeypatch.setattr(SecurityMonitor, "_broadcast_alert", lambda self, alert: None)
    rt.raise_fault_alert("read", "MemoryError")
    (alert,) = _rows(db_factory, SecurityAlert)
    assert (alert.event_type, alert.severity) == (rt.FAULT_EVENT, "warning")
    assert alert.details["stage"] == "read" and alert.details["error"] == "MemoryError"
    assert "unread" in alert.message
    # Each of its details is classified as what it holds: a fixed stage name, an error's type and a count.
    from app.core import audit_privacy as ap
    assert {key: ap.kind_of(key) for key in alert.details} == {
        "detector": ap.IDENTIFIER, "stage": ap.IDENTIFIER, "error": ap.ERROR, "faults": ap.COUNT}
    assert isinstance(alert.details["faults"], int) and alert.details["stage"] in rt._STAGE_WORDS


# --------------------------------------------------------------------------- the switch

def test_off_reads_nothing_and_needs_no_settings_table(state, monkeypatch):
    settings.response_tripwire = "off"

    def unreadable(_detector_id):
        raise RuntimeError("the settings table cannot be read")

    built = []
    monkeypatch.setattr(tripwire, "mode", unreadable)
    messages = _response(b'{"a": "' + ROW.encode() + b'"}')
    sent = _run(_stand_in(messages), get=lambda: built.append(1) or scanner())
    assert len(sent) == len(messages) and all(a is b for a, b in zip(sent, messages))
    assert built == [] and state.made == [] and not rt.FAULTS and not rt.UNREAD


def test_both_detectors_off_read_nothing(state):
    state.modes.update({HIT: tripwire.OFF, PRESENTED: tripwire.OFF})
    built = []
    _run(_stand_in(_response(ROW.encode())), get=lambda: built.append(1) or scanner(),
         scope={"type": "http", "method": "GET", "path": "/" + ENV, "headers": []})
    assert built == [] and state.made == []


@pytest.mark.parametrize("given, kept", [("on", "on"), ("OFF", "off"), (" Off ", "off"), ("", "on")])
def test_the_switch_is_on_or_off(given, kept):
    assert Settings(response_tripwire=given).response_tripwire == kept


@pytest.mark.parametrize("field, value", [("response_tripwire", "maybe"), ("response_tripwire", "observe"),
                                          ("response_tripwire_max_body_mb", 0),
                                          ("response_tripwire_max_body_mb", 65)])
def test_a_value_out_of_range_stops_the_start(field, value):
    with pytest.raises(ValueError):
        Settings(**{field: value})


def test_the_defaults_are_on_and_4_mib_and_the_cap_is_bounded(state):
    fields = Settings.model_fields
    assert (fields["response_tripwire"].default, fields["response_tripwire_max_body_mb"].default) == ("on", 4)
    assert rt.max_body_bytes() == 4 * MiB and rt.switched_on()
    settings.response_tripwire_max_body_mb = 64
    assert rt.max_body_bytes() == 64 * MiB
    settings.response_tripwire_max_body_mb = "a lot"
    assert rt.max_body_bytes() == 4 * MiB


def _dv():
    spec = importlib.util.spec_from_file_location("dockvault_response_filter", ROOT / "dockvault.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_switch_and_the_cap_are_documented_once_and_kept_by_the_tool(monkeypatch):
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    for line in ("# RESPONSE_TRIPWIRE=on\n", "# RESPONSE_TRIPWIRE_MAX_BODY_MB=4\n"):
        assert example.count("\n" + line) == 1, line
    assert not re.search(r"^RESPONSE_TRIPWIRE", example, re.M)
    dv = _dv()
    assert dv.RESPONSE_FILTER_ENV_KEYS == ("RESPONSE_TRIPWIRE", "RESPONSE_TRIPWIRE_MAX_BODY_MB")
    monkeypatch.setattr(dv, "tighten_secret_file", lambda _path: True)

    def lines(old):
        return dv.build_env_lines({**dv.new_set_config(old, "prefix-1", "dep-1"), "server_name": "localhost"})

    old = {"RESPONSE_TRIPWIRE": "off", "RESPONSE_TRIPWIRE_MAX_BODY_MB": "8"}
    written = dv.parse_env("\n".join(lines(old)))
    assert {k: written.get(k) for k in old} == old
    assert not [line for line in lines({}) if line.startswith("RESPONSE_TRIPWIRE")]


# --------------------------------------------------------------------------- where it sits, and its detectors

def test_the_application_installs_it_right_outside_the_body_limit():
    from app.api import api_server
    from app.core.body_limit import BodyLimitMiddleware
    classes = [m.cls for m in api_server.app.user_middleware]
    assert classes[-1] is BodyLimitMiddleware and classes[-2] is rt.ResponseTripwireMiddleware
    assert classes.count(rt.ResponseTripwireMiddleware) == 1


def test_its_two_detectors_are_registered_with_their_modes_labels_and_self_tests():
    assert "app.core.response_tripwire" in tripwire.DETECTOR_MODULES
    detectors = tripwire.load_detectors()
    for detector_id, action, severity in ((HIT, tripwire.RESPONSE_HIT, tripwire.CRITICAL),
                                          (PRESENTED, tripwire.DECOY_PRESENTED, tripwire.WARNING)):
        detector = detectors[detector_id]
        assert (detector.action, detector.label, rt.SEVERITY[detector_id]) == (
            action, tripwire.MODE_DETECTORS[detector_id][0], severity)
        assert tripwire.self_test_problem(detector.self_test) is None


# --------------------------------------------------------------------------- no value is kept

def test_no_decoys_value_reaches_the_audit_log_its_export_the_alert_or_the_error_output(wired, monkeypatch):
    from app.core.models import AuditLog, SecurityAlert
    from app.services import activity_events
    monkeypatch.setattr(tripwire, "mode", lambda detector_id: tripwire.OBSERVE)
    app = a_service()
    asgi(app, "GET", "/notes/n")
    asgi(app, "GET", f"/notes/{ENV}")      # one value presented, and the note's own leaked again
    asgi(app, "GET", "/stream")            # read as it passes, and queued before its piece goes on
    assert rt.REPORTER.wait(30)            # the reporting thread has sent all three requests' reports
    rows = [r for r in _rows(wired["db"], AuditLog) if r.action in (tripwire.RESPONSE_HIT, tripwire.DECOY_PRESENTED)]
    assert sorted(r.action for r in rows) == sorted([tripwire.RESPONSE_HIT] * 3 + [tripwire.DECOY_PRESENTED])
    hit = next(r for r in rows if r.action == tripwire.RESPONSE_HIT)
    assert hit.details["decoy_id"] == "database-row" and hit.details["route"] == "/notes/{note_id}"
    assert hit.ip_address == ADDRESS
    streamed = [r for r in rows if r.details.get("event") == "response.stream"]
    assert len(streamed) == 1 and streamed[0].details["route"] == "/stream" and streamed[0].ip_address == ADDRESS

    views = [activity_events.row_view(r) for r in rows]
    exported = b""
    for fmt in ("csv", "ndjson"):
        exported += "".join(activity_events.export_lines(lambda after: (views, None) if after is None else ([], None),
                                                         fmt, len(views), head=None)).encode()
    alerts = _rows(wired["db"], SecurityAlert)
    lines = "".join(wired["stderr"].lines)
    kept = [exported, lines.encode(), wired["stderr"].text.encode(),
            json.dumps([(a.message, a.details) for a in alerts], default=str).encode(),
            json.dumps([(r.details, r.endpoint) for r in rows], default=str).encode()]
    assert '"decoy_id": "database-row"' in lines
    assert b"database-row" in exported and alerts
    for data in kept:
        assert scanner().find([data]) == {}
