"""The response filter on a response read as it goes out, a piece at a time, and on a WebSocket's frames.

A response that declares no length (a stream: the Activity page's export, a case's export), one that declares more
than the cap, and one that grows past the cap are not held: each piece is read as it passes, after the end of the
pieces before it, so a value cut between two pieces is found, and then goes on unchanged. A WebSocket's frames are
read the same way, those the server sends for a leak, those the client sends (the first 64 KiB) for the abuse guard.

The responses and frames below were captured once, from the code before the filter read them, as they left the
innermost layer (BodyLimitMiddleware) around a stand-in application: every message the application sent and every
message it received, in order. tests/fixtures/response-tripwire/stream-outputs.json holds them. With the filter
outside that layer, in observe mode, each must still pass exactly as captured; FOUND is what the filter finds in each.
Then: a value cut at every place between two pieces or two frames, found once; the routes whose streams are not read;
a detection queued before the piece that held it goes on, to a reporting thread that nothing going out waits for;
the read of large pieces off the event loop; the abuse guard on a socket; the filter's own faults; and where
compression sits. The decoys' values are derived from a key made for
the test (SECRET), never from a real one.
"""
import asyncio
import base64
import contextvars
import hashlib
import io
import json
import re
import sys
import threading
import time
import uuid
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import response_tripwire as rt, tripwire, tripwire_canary  # noqa: E402
from app.core.config import settings  # noqa: E402
from test_response_tripwire_frozen import SECRET, innermost, token  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "response-tripwire" / "stream-outputs.json"
KiB, MiB = 1024, 1024 * 1024
# Bodies and frames longer than this are kept in the fixture by their hash and length only.
SHOWN = 2048

VAULT = "6a4f1a3c-1d2e-4c5b-9a8f-0b1c2d3e4f50"
FILE = "0f9e8d7c-6b5a-4f3e-8d2c-1b0a9f8e7d6c"
CASE = "1b2c3d4e-5f60-4a1b-8c2d-3e4f5a6b7c8d"
EXPORT = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
ADDRESS = "203.0.113.9"


# --------------------------------------------------------------------------- the scenarios

def _start(status, length=None, content_type=b"text/csv; charset=utf-8", headers=()):
    out = [(b"content-type", content_type)] if content_type else []
    if length is not None:
        out.append((b"content-length", str(length).encode()))
    return {"type": "http.response.start", "status": status, "headers": out + list(headers)}


def _stream(status, pieces, length=None, content_type=b"text/csv; charset=utf-8", headers=(), end="empty"):
    """A response sent in ``pieces``, with no declared length unless ``length`` is given. ``end``: "empty" adds the
    empty last piece a streamed response ends with, "last" ends with the last piece, "open" never ends (the
    application stops)."""
    out = [_start(status, length, content_type, headers)]
    out += [{"type": "http.response.body", "body": piece, "more_body": True} for piece in pieces]
    if end == "empty":
        out.append({"type": "http.response.body", "body": b"", "more_body": False})
    elif end == "last":
        out[-1]["more_body"] = False
    return out


class Http:
    kind = "http"

    def __init__(self, name, method, path, response, *, query=b"", headers=(), request=b"", raises=False):
        self.name, self.method, self.path, self.query = name, method, path, query
        self.headers, self.request, self.response, self.raises = list(headers), request, response, raises


class Socket:
    """A WebSocket: ``steps`` is what the stand-in application does in order, ("in",) to read the client's next
    message, or ("out", message) to send one; ``client`` the messages the client sends after it connects."""
    kind = "websocket"

    def __init__(self, name, steps, *, client=(), query=b"", headers=(), raises=False):
        self.name, self.steps, self.client, self.query = name, list(steps), list(client), query
        self.headers, self.raises = list(headers), raises


def _text(value):
    return {"type": "websocket.send", "text": value}


def _bytes(value):
    return {"type": "websocket.send", "bytes": value}


def _in_text(value):
    return {"type": "websocket.receive", "text": value}


ACCEPT = {"type": "websocket.accept"}
CLOSE = {"type": "websocket.close", "code": 1000}


def http_scenarios():
    env, row, file = token("env-variable"), token("database-row"), token("storage-file")
    lines = [b"timestamp,action,user\n"] + [f"2026-12-11T10:00:{i:02d}Z,sign_in,user{i}\n".encode() for i in range(20)]
    leak = b"2026-12-11T10:01:00Z,note," + row.encode() + b"\n"
    ndjson = b'{"action": "settings", "value": "' + env.encode() + b'"}\n'
    cut = ndjson.index(env.encode()) + 13
    packed = base64.b64encode(b"PK\x03\x04" + file.encode() + b"\x00\x00")
    third = len(packed) // 3
    large = [b"a" * (300 * KiB), b"b" * (300 * KiB), b"c" * (100 * KiB) + file.encode() + b"c" * (200 * KiB)]
    grows = [b"n" * MiB for _ in range(4)] + [b"n" * 1000 + row.encode() + b"n" * 1000]
    over = b"o" * (2 * MiB) + env.encode() + b"o" * (3 * MiB)
    at = 2 * MiB + 11
    return [
        Http("an-export-holds-a-decoy-on-one-line", "GET", "/activity/export",
             _stream(200, lines[:10] + [leak] + lines[10:])),
        Http("an-export-cuts-a-decoy-between-two-pieces", "GET", "/activity/export",
             _stream(200, [b'{"action": "sign_in"}\n', ndjson[:cut], ndjson[cut:]],
                     content_type=b"application/x-ndjson"), query=b"format=ndjson"),
        Http("a-stream-holds-a-decoy-in-base64-in-three-pieces", "GET", "/activity/export",
             _stream(200, [packed[:third], packed[third:2 * third], packed[2 * third:]],
                     content_type=b"application/zip")),
        # A case's export carries its files' bytes as they are kept: a stored copy of a decoy is not a leak.
        Http("an-exempt-case-export-streamed", "GET", f"/compliance/cases/{CASE}/exports/{EXPORT}",
             _stream(200, [packed[:third], packed[third:2 * third], packed[2 * third:]],
                     content_type=b"application/zip")),
        Http("a-stream-of-large-pieces", "GET", "/activity/export", _stream(200, large)),
        Http("a-body-that-outgrows-what-it-declared", "GET", f"/vaults/{VAULT}/files",
             _stream(200, grows, length=100, content_type=b"application/json", end="last")),
        Http("a-body-over-the-cap-cut-at-a-decoy", "GET", f"/vaults/{VAULT}/files",
             _stream(200, [over[:MiB], over[MiB:at], over[at:]], length=len(over),
                     content_type=b"application/json", end="last")),
        Http("an-exempt-download-streamed", "GET", f"/vaults/{VAULT}/files/{FILE}/download",
             _stream(200, [b"file bytes ", row.encode(), b" more file bytes"],
                     content_type=b"application/octet-stream")),
        Http("an-exempt-range", "GET", f"/vaults/{VAULT}/files/{FILE}/preview",
             _stream(206, [b"x" * 10, file.encode(), b"y" * 10], length=10 + len(file) + 10,
                     content_type=b"text/plain", headers=[(b"content-range", b"bytes 0-51/100")], end="last")),
        Http("an-exempt-routes-refusal-streamed", "GET", f"/vaults/{VAULT}/files/{FILE}/download",
             _stream(404, [b'{"detail": "Not found ', row.encode(), b'"}'], content_type=b"application/json")),
        Http("an-encoded-stream", "GET", "/activity/export",
             _stream(200, [b"encoded ", env.encode()], headers=[(b"content-encoding", b"gzip")])),
        Http("a-stream-echoes-what-the-request-sent", "POST", f"/compliance/cases/{CASE}/exports",
             _stream(200, [b'{"note": "', row.encode(), b'"}\n'], content_type=b"application/x-ndjson"),
             headers=[(b"content-type", b"application/json")], request=json.dumps({"note": row}).encode()),
        Http("a-decoy-in-the-query-and-in-the-stream", "GET", "/activity/export",
             _stream(200, [b"q,", file.encode(), b"\n"]), query=f"search={file}".encode()),
        Http("a-stream-holds-two-decoys", "GET", "/activity/export",
             _stream(200, [b"a," + env.upper().encode() + b"\n", b"b," + file.encode().hex().encode() + b"\n"])),
        Http("a-stream-stops-after-a-decoy-went-out", "GET", "/activity/export",
             _stream(200, [b"timestamp,action\n", leak], end="open"), raises=True),
        Http("a-stream-with-no-decoy", "GET", "/activity/export", _stream(200, lines)),
        Http("a-head-of-a-stream", "HEAD", "/activity/export", _stream(200, [])),
    ]


def socket_scenarios():
    env, row, file = token("env-variable"), token("database-row"), token("storage-file")
    auth = '{"type": "auth", "token": "a.b.c"}'
    frame = '{"type": "event", "data": {"message": "' + env + '"}}'
    cut = frame.index(env) + 9
    return [
        Socket("a-frame-holds-a-decoy",
               [ACCEPT, ("in",), _text(json.dumps({"type": "event", "detail": row})), CLOSE],
               client=[_in_text(auth)]),
        Socket("a-bytes-frame-holds-a-decoy-in-hex",
               [ACCEPT, _bytes(b"\x00\x01" + file.encode().hex().encode()), CLOSE]),
        Socket("a-decoy-cut-between-two-frames", [ACCEPT, _text(frame[:cut]), _text(frame[cut:]), CLOSE]),
        Socket("a-client-frame-presents-a-decoy-and-it-is-echoed",
               [ACCEPT, ("in",), _text(json.dumps({"type": "echo", "value": row})), CLOSE],
               client=[_in_text(json.dumps({"type": "ping", "value": row}))]),
        Socket("a-decoy-in-the-handshake-query-and-a-frame", [ACCEPT, _text(json.dumps({"seen": file})), CLOSE],
               query=f"q={file}".encode()),
        Socket("one-decoy-presented-and-another-leaked",
               [ACCEPT, ("in",), _text(json.dumps({"type": "event", "detail": row})), CLOSE],
               client=[_in_text(json.dumps({"type": "ping", "value": env}))]),
        Socket("frames-with-no-decoy", [ACCEPT, ("in",), _text('{"type": "connected"}'), ("in",),
                                        _text('{"type": "pong"}'), CLOSE],
               client=[_in_text(auth), _in_text('{"type": "ping"}')]),
        Socket("a-decoy-only-in-the-close-reason", [ACCEPT, {"type": "websocket.close", "code": 1008,
                                                             "reason": "closed " + row}]),
        Socket("the-application-fails-after-a-frame-holds-a-decoy",
               [ACCEPT, _text(json.dumps({"type": "event", "detail": row}))], raises=True),
    ]


def scenarios():
    return http_scenarios() + socket_scenarios()


# --------------------------------------------------------------------------- driving a layer

class Failed(RuntimeError):
    """What the stand-in application raises in a scenario that fails."""


def _http_scope(scenario):
    headers = [(b"host", b"vault.example")] + scenario.headers
    if scenario.request:
        headers.append((b"content-length", str(len(scenario.request)).encode()))
    return {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": scenario.method,
            "path": scenario.path, "raw_path": scenario.path.encode(), "query_string": scenario.query,
            "root_path": "", "scheme": "https", "server": ("vault.example", 443), "client": (ADDRESS, 50000),
            "headers": headers}


def _socket_scope(scenario):
    return {"type": "websocket", "asgi": {"version": "3.0"}, "http_version": "1.1", "path": "/ws/monitor",
            "raw_path": b"/ws/monitor", "query_string": scenario.query, "root_path": "", "scheme": "wss",
            "server": ("vault.example", 443), "client": (ADDRESS, 50000), "subprotocols": [],
            "headers": [(b"host", b"vault.example"), (b"upgrade", b"websocket")] + scenario.headers}


def stand_in(scenario, received):
    """The application: reads the request's body whole and then sends the scenario's messages (HTTP), or does the
    scenario's steps (a WebSocket); each message it receives is recorded in ``received``; raises when the scenario
    says so."""
    async def http(scope, receive, send):
        while True:
            message = await receive()
            received.append(message)
            if message["type"] != "http.request" or not message.get("more_body"):
                break
        for message in scenario.response:
            await send(dict(message))
        if scenario.raises:
            raise Failed("the application stopped")

    async def socket(scope, receive, send):
        received.append(await receive())
        for step in scenario.steps:
            if step == ("in",):
                received.append(await receive())
            else:
                await send(dict(step))
        if scenario.raises:
            raise Failed("the application stopped")

    return http if scenario.kind == "http" else socket


def _hex_kept(data: bytes, shown: dict, key: str) -> None:
    shown[key + "_sha256"] = hashlib.sha256(data).hexdigest()
    shown[key + "_length"] = len(data)
    if len(data) <= SHOWN:
        shown[key] = data.hex()


def shown(message):
    """A message as the fixture keeps it: every key it has, a body or a frame by its hash and length (and its bytes
    when short)."""
    out = {"type": message["type"]}
    for key in ("status", "more_body", "code", "subprotocol"):
        if key in message:
            out[key] = message[key]
    if "headers" in message:
        out["headers"] = [[name.hex(), value.hex()] for name, value in message["headers"]]
    for key in ("body", "bytes"):
        if message.get(key) is not None:
            _hex_kept(bytes(message[key]), out, key)
    for key in ("text", "reason"):
        if message.get(key) is not None:
            _hex_kept(message[key].encode("utf-8"), out, key)
    return out


def drive(wrap, scenario):
    """What passes ``wrap(application)`` for the scenario: every message the application sent and received, in
    order, and the error raised, if any."""
    log = []
    if scenario.kind == "http":
        scope = _http_scope(scenario)
        pieces = [scenario.request[i:i + 16 * KiB] for i in range(0, len(scenario.request), 16 * KiB)]

        async def receive():
            if pieces:
                return {"type": "http.request", "body": pieces.pop(0), "more_body": bool(pieces)}
            return {"type": "http.request", "body": b"", "more_body": False}
    else:
        scope = _socket_scope(scenario)
        incoming = [{"type": "websocket.connect"}] + scenario.client + [{"type": "websocket.disconnect",
                                                                        "code": 1000}]

        async def receive():
            return incoming.pop(0) if incoming else {"type": "websocket.disconnect", "code": 1000}

    async def send(message):
        log.append(["out", shown(message)])

    async def run():
        try:
            await wrap(stand_in(scenario, _Recording(log)))(scope, receive, send)
        except Failed as exc:
            return type(exc).__name__
        return None

    raised = run_coroutine(run())
    return {"messages": log, "raised": raised}


class _Recording(list):
    """The application's record of what it received, which also writes each message into the shared log."""

    def __init__(self, log):
        super().__init__()
        self._log = log

    def append(self, message):
        self._log.append(["in", shown(message)])
        super().append(message)


def capture():
    """The scenarios as the innermost layer passes them, with no filter around it."""
    return {s.name: drive(innermost, s) for s in scenarios()}


def write_fixture():
    """Write the fixture from the code as it is now: run once, before the filter read streams and frames."""
    FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    FIXTURE.write_text(json.dumps(capture(), indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def frozen():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_the_fixture_is_what_the_innermost_layer_passes_with_no_filter():
    assert capture() == frozen()


def test_the_scenarios_hold_the_decoys_the_filter_is_to_find():
    """The fixture is not vacuous: between them the streams and frames hold every decoy's value, and the frozen
    bodies and frames are those the scenarios send."""
    found = set()
    for decoy_id in ("env-variable", "database-row", "storage-file"):
        matcher = tripwire_canary.matcher([decoy_id], 1, secret=SECRET)
        for s in scenarios():
            sent = s.response if s.kind == "http" else [m for m in s.steps if m != ("in",)]
            data = b"".join(m.get("body") or m.get("bytes") or (m.get("text") or "").encode() for m in sent)
            if matcher.scan(data):
                found.add(decoy_id)
    assert found == {"env-variable", "database-row", "storage-file"}
    for s in http_scenarios():
        out = [m for d, m in frozen()[s.name]["messages"] if d == "out" and m["type"] == "http.response.body"]
        assert [m["body_sha256"] for m in out] == [
            hashlib.sha256(m["body"]).hexdigest() for m in s.response if m["type"] == "http.response.body"], s.name
    names = [s.name for s in scenarios()]
    assert len(names) == len(set(names)) == len(frozen())
    assert uuid.UUID(VAULT) and uuid.UUID(FILE) and uuid.UUID(CASE) and uuid.UUID(EXPORT)


# --------------------------------------------------------------------------- the filter around the same layer

HIT, PRESENTED = rt.RESPONSE_HIT_ID, rt.PRESENTED_ID
ENV, ROW, FILE_VALUE = token("env-variable"), token("database-row"), token("storage-file")
# What the filter finds in each scenario, in observe mode: (detector, decoy, where). A scenario not named finds nothing:
# an exempt route's file bytes and an encoded stream are not read, and the rest hold no decoy.
FOUND = {
    "an-export-holds-a-decoy-on-one-line": {(HIT, "database-row", "response.stream")},
    "an-export-cuts-a-decoy-between-two-pieces": {(HIT, "env-variable", "response.stream")},
    "a-stream-holds-a-decoy-in-base64-in-three-pieces": {(HIT, "storage-file", "response.stream")},
    "a-stream-of-large-pieces": {(HIT, "storage-file", "response.stream")},
    "a-body-that-outgrows-what-it-declared": {(HIT, "database-row", "response.stream")},
    "a-body-over-the-cap-cut-at-a-decoy": {(HIT, "env-variable", "response.stream")},
    "an-exempt-routes-refusal-streamed": {(HIT, "database-row", "response.stream")},
    "a-stream-echoes-what-the-request-sent": {(PRESENTED, "database-row", "request.body")},
    "a-decoy-in-the-query-and-in-the-stream": {(PRESENTED, "storage-file", "request.query")},
    "a-stream-holds-two-decoys": {(HIT, "env-variable", "response.stream"), (HIT, "storage-file", "response.stream")},
    # Told before the piece that held it went on, so the application's failure after it loses nothing.
    "a-stream-stops-after-a-decoy-went-out": {(HIT, "database-row", "response.stream")},
    "a-frame-holds-a-decoy": {(HIT, "database-row", "response.frame")},
    "a-bytes-frame-holds-a-decoy-in-hex": {(HIT, "storage-file", "response.frame")},
    "a-decoy-cut-between-two-frames": {(HIT, "env-variable", "response.frame")},
    "a-client-frame-presents-a-decoy-and-it-is-echoed": {(PRESENTED, "database-row", "request.frame")},
    "a-decoy-in-the-handshake-query-and-a-frame": {(PRESENTED, "storage-file", "request.query")},
    "one-decoy-presented-and-another-leaked": {(PRESENTED, "env-variable", "request.frame"),
                                               (HIT, "database-row", "response.frame")},
    "the-application-fails-after-a-frame-holds-a-decoy": {(HIT, "database-row", "response.frame")},
    # The reason of a close the server sends is read like a frame.
    "a-decoy-only-in-the-close-reason": {(HIT, "database-row", "response.frame")},
}
# How each HTTP scenario is counted: (STREAMED, UNREAD). A socket is counted in neither.
COUNTED = {
    "a-body-that-outgrows-what-it-declared": ({"overflow": 1}, {}),
    "a-body-over-the-cap-cut-at-a-decoy": ({"over_cap": 1}, {}),
    "an-exempt-download-streamed": ({}, {"exempt": 1}),
    "an-exempt-case-export-streamed": ({}, {"exempt": 1}),
    "an-exempt-range": ({}, {"exempt": 1}),
    "an-encoded-stream": ({}, {"encoded": 1}),
}
_SCANNER = []


def _scanner():
    if not _SCANNER:
        _SCANNER.append(rt.build_scanner(SECRET))
    return _SCANNER[0]


def filtered(app, get=_scanner):
    """The filter, as the application installs it: right outside the innermost layer, with the decoys of SECRET."""
    return rt.ResponseTripwireMiddleware(innermost(app), scanner=get)


@pytest.fixture
def state(monkeypatch):
    """Both detectors in observe mode (``modes`` changes them), the switch on at 4 MiB; each detection recorded in
    ``made`` as (detector, decoy, where), with its evidence in ``evidence``, and each fault's alert in ``alerts``; the
    counts start at zero."""
    modes = {HIT: tripwire.OBSERVE, PRESENTED: tripwire.OBSERVE}
    made, evidence, alerts = [], [], []

    def emit(detector_id, severity, kept):
        made.append((detector_id, kept["decoy_id"], kept["event"]))
        evidence.append((detector_id, severity, dict(kept)))

    monkeypatch.setattr(tripwire, "mode", lambda detector_id: modes[detector_id])
    monkeypatch.setattr(tripwire, "emit", emit)
    monkeypatch.setattr(rt, "raise_fault_alert", lambda stage, error: alerts.append((stage, error)))
    # Reports are sent on the caller's thread, so a test reads them once the request ends; the reporting thread is
    # tested on its own, below.
    monkeypatch.setattr(rt, "queue_report", rt.report)
    for name in ("FAULTS", "UNREAD", "STREAMED", "DROPPED"):
        monkeypatch.setattr(rt, name, Counter())
    monkeypatch.setattr(rt, "_last_alert", {})
    monkeypatch.setattr(settings, "response_tripwire", "on", raising=False)
    monkeypatch.setattr(settings, "response_tripwire_max_body_mb", 4, raising=False)
    return SimpleNamespace(modes=modes, made=made, evidence=evidence, alerts=alerts)


@pytest.mark.parametrize("scenario", scenarios(), ids=lambda s: s.name)
def test_in_observe_mode_each_stream_and_frame_passes_as_it_did_before_the_filter(state, scenario):
    assert drive(filtered, scenario) == frozen()[scenario.name]
    assert set(state.made) == FOUND.get(scenario.name, set()) and len(state.made) == len(set(state.made))
    assert state.alerts == [] and not rt.FAULTS
    streamed, unread = COUNTED.get(scenario.name, ({"stream": 1} if scenario.kind == "http" else {}, {}))
    assert (dict(rt.STREAMED), dict(rt.UNREAD)) == (streamed, unread)


def test_found_and_counted_name_only_scenarios_that_exist():
    names = {s.name for s in scenarios()}
    assert set(FOUND) <= names and set(COUNTED) <= names


# --------------------------------------------------------------------------- a value cut anywhere

def _bodies(value):
    """Bodies that hold ``value``: raw in JSON, in base64 at each of the three places a group can start, in hex and
    in upper case."""
    data = value.encode()
    return [b'{"v": "' + data + b'"}'] + [b"<p>" + base64.b64encode(b"ab"[:n] + data) + b"</p>" for n in range(3)] + [
        b"x=" + data.hex().encode() + b";", b"<" + data.upper() + b">"]


def _read_apart(pieces):
    """What a Stream finds reading ``pieces`` one call at a time: decoy id -> the number of calls that found it."""
    stream = _scanner().stream()
    calls = Counter()
    for piece in pieces:
        calls.update(list(stream.read([piece])))
    return calls


@pytest.mark.parametrize("length", [0, 1, 63, 64, 65, 200])
def test_a_view_is_searched_whole_and_in_order(monkeypatch, length):
    monkeypatch.setattr(rt, "VIEW_READ", 64)
    data = bytes(range(length))
    parts = [bytes(part) for part in rt._searched(memoryview(data))]
    assert b"".join(parts) == data and max(map(len, parts), default=0) <= 64
    assert [part is data for part in rt._searched(data)] == [True]


def test_a_value_anywhere_in_a_view_is_found_once(monkeypatch):
    """A long piece of a file goes out as a view of it, read a part at a time: wherever a value lies in it, over one
    cut or several, and cut between it and the piece before, it is found, and found once. Also where a part is a little
    longer than what is kept of the one before, and the next is read into the same buffer. Mutations: what is kept is
    not taken from a buffer; it is a view of it."""
    longest = max(matcher.tail_length for _decoy, matcher in _scanner()._matchers)
    for read in (16, 64, longest + 1, 128, 1024):
        monkeypatch.setattr(rt, "VIEW_READ", read)
        for body in _bodies(ENV):
            for before in range(0, 70, 3):
                piece = b"." * before + body + b"." * 50
                assert _read_apart([memoryview(piece)]) == {"env-variable": 1}, (read, before)
            for cut in range(1, len(body)):
                whole = memoryview(body + b"." * 50)
                assert _read_apart([whole[:cut], whole[cut:]]) == {"env-variable": 1}, (read, cut)
                assert _read_apart([whole[:cut], bytes(whole[cut:])]) == {"env-variable": 1}, (read, cut)


def test_a_value_over_a_border_of_a_long_view_is_found_once():
    """With the length that is used: a file's long record, as it goes out. At, before and after each border."""
    whole = bytearray(b"." * (2 * rt.VIEW_READ + 5000))
    for body in _bodies(ENV):
        for border in (rt.VIEW_READ, 2 * rt.VIEW_READ):
            for at in (border - len(body), border - len(body) + 1, border - len(body) // 2, border - 1, border):
                whole[at:at + len(body)] = body
                assert _read_apart([memoryview(bytes(whole))]) == {"env-variable": 1}, (border, at - border)
                whole[at:at + len(body)] = b"." * len(body)
    assert _read_apart([memoryview(bytes(whole))]) == {}


def test_a_value_cut_anywhere_between_pieces_read_apart_is_found_once():
    for decoy_id, value in (("env-variable", ENV), ("database-row", ROW), ("storage-file", FILE_VALUE)):
        for body in _bodies(value):
            for cut in range(len(body) + 1):
                assert _read_apart([body[:cut], body[cut:]]) == {decoy_id: 1}, (decoy_id, body, cut)
            for a in range(0, len(body) + 1, 3):
                for b in range(a, len(body) + 1, 4):
                    assert _read_apart([body[:a], body[a:b], body[b:]]) == {decoy_id: 1}, (decoy_id, a, b)
            # One byte at a time: the value is carried across as many pieces as it has bytes.
            assert _read_apart([body[i:i + 1] for i in range(len(body))]) == {decoy_id: 1}
        near = b'{"v": "' + value[:-1].encode() + b'"}'
        for cut in range(len(near) + 1):
            assert _read_apart([near[:cut], near[cut:]]) == {}


def _stream_messages(pieces, status=200, headers=()):
    return ([{"type": "http.response.start", "status": status, "headers": [(b"content-type", b"text/csv"),
                                                                           *headers]}]
            + [{"type": "http.response.body", "body": p, "more_body": True} for p in pieces]
            + [{"type": "http.response.body", "body": b"", "more_body": False}])


def test_through_the_filter_a_stream_cut_at_every_place_is_found_once_and_goes_out_as_it_came(state):
    body = b'2026-12-11,note,' + ROW.encode() + b"\n"
    for cut in range(len(body) + 1):
        state.made.clear()
        scenario = Http("cut", "GET", "/activity/export", _stream_messages([body[:cut], body[cut:]]))
        plain = drive(innermost, scenario)
        assert drive(filtered, scenario) == plain, cut
        assert state.made == [(HIT, "database-row", "response.stream")], cut


def test_through_the_filter_a_value_cut_at_every_place_between_two_frames_is_found_once(state):
    frame = '{"type": "event", "detail": "' + ROW + '"}'
    for cut in range(len(frame) + 1):
        state.made.clear()
        scenario = Socket("cut", [ACCEPT, _text(frame[:cut]), _text(frame[cut:]), CLOSE])
        assert drive(filtered, scenario) == drive(innermost, scenario), cut
        assert state.made == [(HIT, "database-row", "response.frame")], cut


def test_a_decoy_is_told_once_a_response_and_once_a_socket(state):
    drive(filtered, Http("thrice", "GET", "/activity/export", _stream_messages([ROW.encode()] * 3)))
    assert state.made == [(HIT, "database-row", "response.stream")]
    state.made.clear()
    drive(filtered, Socket("thrice", [ACCEPT, ("in",), ("in",), _text(ROW), _text(ROW), _bytes(ROW.encode()), CLOSE],
                           client=[_in_text(ENV), _in_text(ENV)]))
    assert state.made == [(PRESENTED, "env-variable", "request.frame"), (HIT, "database-row", "response.frame")]


# --------------------------------------------------------------------------- what is read, and when

class Recording:
    """A scanner that records each piece it reads (and the thread it read it on), then reads it as SECRET's does."""

    def __init__(self):
        self.pieces, self.threads = [], []

    def stream(self):
        inner, outer = _scanner().stream(), self

        class Recorded:
            def read(self, pieces):
                outer.pieces.extend(bytes(p) for p in pieces)
                outer.threads.append(threading.get_ident())
                return inner.read(pieces)
        return Recorded()

    def find(self, pieces):
        return _scanner().find(pieces)


def test_an_exempt_routes_stream_is_not_read_at_all_and_its_refusal_is(state):
    get = Recording()
    download = f"/vaults/{VAULT}/files/{FILE}/download"
    drive(lambda app: filtered(app, get=lambda: get),
          Http("exempt", "GET", download, _stream_messages([b"bytes ", ROW.encode()])))
    assert get.pieces == [] and state.made == [] and rt.UNREAD == Counter({"exempt": 1})
    drive(lambda app: filtered(app, get=lambda: get),
          Http("refused", "GET", download, _stream_messages([b"Not found ", ROW.encode()], status=404)))
    assert b"".join(get.pieces) == b"Not found " + ROW.encode()
    assert state.made == [(HIT, "database-row", "response.stream")]


def test_a_large_piece_is_read_off_the_event_loop_and_a_small_one_on_it(state):
    get = Recording()
    loop_thread = []

    async def app(scope, receive, send):
        loop_thread.append(threading.get_ident())
        for message in _stream_messages([b"s" * 10, b"l" * (rt.ON_LOOP_BYTES + 1), ROW.encode()]):
            await send(message)

    sent = []

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    run_coroutine(rt.ResponseTripwireMiddleware(app, scanner=lambda: get)(
        {"type": "http", "method": "GET", "path": "/activity/export", "headers": []}, receive, send))
    small, large, last, end = get.threads
    assert small == last == end == loop_thread[0] and large != loop_thread[0]
    assert state.made == [(HIT, "database-row", "response.stream")]


@pytest.mark.parametrize("headers, where", [([], "response.stream"), ([(b"content-length", b"%d")], "response.body")],
                         ids=["read as it passes", "held to be read"])
def test_a_worker_thread_keeps_nothing_of_what_it_has_read(state, monkeypatch, headers, where):
    """A thread says that it is done before it lets go of what it was given: on a busy computer it held a piece that
    had gone out beside the next one. So it is given a list that is empty again before the piece goes out."""
    given, held = [], []

    async def in_a_thread(fn, *args):
        given.extend(args)              # and goes on holding them
        return fn(*args)
    monkeypatch.setattr(rt, "_off_loop", in_a_thread)
    pieces = [b"l" * (rt.ON_LOOP_BYTES + 1), ROW.encode() + b"l" * rt.ON_LOOP_BYTES]
    length = b"%d" % sum(map(len, pieces))
    messages = _stream_messages(pieces, headers=[(name, length) for name, _value in headers])
    out = []

    async def app(scope, receive, send):
        for message in messages:
            await send(message)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        out.append(message)
        held.append(sum(map(len, given)))
    run_coroutine(filtered(app)({"type": "http", "method": "GET", "path": "/activity/export", "headers": []},
                                receive, send))
    assert out == messages and state.made == [(HIT, "database-row", where)]
    assert given and held == [0] * len(messages)


def _ordered(app_messages, *, scope, fail_on=None):
    """Run ``app_messages`` through the filter; each message sent and each detection told is written into one log,
    in the order they happen. ``fail_on`` makes the client's side fail (OSError) when a message holding it is sent."""
    log = []

    async def app(scope, receive, send):
        for message in app_messages:
            await send(message)

    async def send(message):
        data = message.get("body") or message.get("bytes") or (message.get("text") or "").encode()
        if fail_on is not None and fail_on in data:
            raise OSError("the client is gone")
        log.append(("sent", message["type"], data))

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def run():
        await rt.ResponseTripwireMiddleware(app, scanner=_scanner)(scope, receive, send)

    told = tripwire.emit

    def emit(detector_id, severity, kept):
        log.append(("told", detector_id, kept["decoy_id"]))
        told(detector_id, severity, kept)

    return log, emit, run


HTTP_SCOPE = {"type": "http", "method": "GET", "path": "/activity/export", "headers": []}
SOCKET_SCOPE = {"type": "websocket", "path": "/ws/monitor", "headers": [], "client": (ADDRESS, 50000)}


def test_a_decoy_in_a_piece_or_a_frame_is_told_before_it_goes_on(state, monkeypatch):
    log, emit, run = _ordered(_stream_messages([b"a,b\n", ROW.encode() + b"\n"]), scope=HTTP_SCOPE)
    monkeypatch.setattr(tripwire, "emit", emit)
    run_coroutine(run())
    assert [entry[0] for entry in log] == ["sent", "sent", "told", "sent", "sent"]
    assert log[3] == ("sent", "http.response.body", ROW.encode() + b"\n")
    log, emit, run = _ordered([ACCEPT, _text("hello"), _text(ROW), CLOSE], scope=SOCKET_SCOPE)
    monkeypatch.setattr(tripwire, "emit", emit)
    run_coroutine(run())
    assert [entry[0] for entry in log] == ["sent", "sent", "told", "sent", "sent"]
    assert log[3] == ("sent", "websocket.send", ROW.encode())


def test_a_client_gone_as_the_piece_holding_a_decoy_goes_out_loses_nothing(state, monkeypatch):
    log, emit, run = _ordered(_stream_messages([b"a,b\n", ROW.encode()]), scope=HTTP_SCOPE, fail_on=ROW.encode())
    monkeypatch.setattr(tripwire, "emit", emit)
    with pytest.raises(OSError):
        run_coroutine(run())
    assert ("told", HIT, "database-row") in log and state.made == [(HIT, "database-row", "response.stream")]


# --------------------------------------------------------------------------- a socket

def test_a_socket_detection_names_its_route_and_the_clients_address_and_no_method_or_status(state):
    from fastapi import FastAPI, WebSocket
    app = FastAPI()

    @app.websocket("/ws/{room}")
    async def room(websocket: WebSocket, room: str):
        await websocket.accept()
        said = await websocket.receive_text()
        await websocket.send_text(json.dumps({"room": room, "said": said, "note": ROW}))
        await websocket.close()

    app.add_middleware(rt.ResponseTripwireMiddleware, scanner=_scanner)
    sent = []
    incoming = [{"type": "websocket.connect"}, _in_text("hello"), {"type": "websocket.disconnect", "code": 1000}]

    async def receive():
        return incoming.pop(0) if incoming else {"type": "websocket.disconnect", "code": 1000}

    async def send(message):
        sent.append(message)

    scope = dict(SOCKET_SCOPE, path="/ws/lobby", raw_path=b"/ws/lobby", query_string=b"", root_path="",
                 scheme="wss", server=("vault.example", 443), subprotocols=[], asgi={"version": "3.0"})
    run_coroutine(app(scope, receive, send))
    assert [m["type"] for m in sent] == ["websocket.accept", "websocket.send", "websocket.close"]
    assert state.evidence == [(HIT, tripwire.CRITICAL, {"decoy_id": "database-row", "event": "response.frame",
                                                        "route": "/ws/{room}", "client_ip": ADDRESS})]


def test_a_decoy_in_the_handshake_is_told_when_the_client_connects_not_when_the_socket_ends(state):
    """A socket may stay open for hours: the handshake is whole once the client connects, and a decoy it holds is
    told then, once, before the application goes on; one the application never read the connect of is told when it
    ends."""
    seen = []

    async def app(scope, receive, send):
        await receive()
        seen.append(list(state.made))
        await send(ACCEPT)
        await send(_text(FILE_VALUE))
        await send(CLOSE)

    async def receive():
        return {"type": "websocket.connect"}

    async def send(message):
        pass

    scope = dict(SOCKET_SCOPE, query_string=f"q={FILE_VALUE}".encode())
    run_coroutine(rt.ResponseTripwireMiddleware(app, scanner=_scanner)(scope, receive, send))
    assert seen == [[(PRESENTED, "storage-file", "request.query")]]
    assert state.made == [(PRESENTED, "storage-file", "request.query")]
    state.made.clear()

    async def never_reads(scope, receive, send):
        await send({"type": "websocket.close", "code": 1008})

    run_coroutine(rt.ResponseTripwireMiddleware(never_reads, scanner=_scanner)(scope, receive, send))
    assert state.made == [(PRESENTED, "storage-file", "request.query")]
    state.made.clear()
    state.modes[PRESENTED] = tripwire.OFF
    seen.clear()
    run_coroutine(rt.ResponseTripwireMiddleware(app, scanner=_scanner)(scope, receive, send))
    assert seen == [[]] and state.made == []


def test_only_the_first_64_kib_of_the_clients_frames_are_read(state):
    filler = [_in_text("a" * (4 * KiB)) for _ in range(rt.REQUEST_BODY_READ // (4 * KiB))]
    steps = [ACCEPT] + [("in",)] * (len(filler) + 1) + [_text(ROW), CLOSE]
    drive(filtered, Socket("past", steps, client=filler + [_in_text(ROW)]))
    # Sent past what is read, the value counts as a leak when the server sends it.
    assert state.made == [(HIT, "database-row", "response.frame")]
    state.made.clear()
    within = filler[:-1] + [_in_text("a" * (4 * KiB - len(ROW)) + ROW)]
    drive(filtered, Socket("within", [ACCEPT] + [("in",)] * len(within) + [_text(ROW), CLOSE], client=within))
    assert state.made == [(PRESENTED, "database-row", "request.frame")]
    state.made.clear()
    # A frame that crosses the 64 KiB is read up to them: a value it holds across that line was not read whole.
    across = filler[:-1] + [_in_text("a" * (4 * KiB - len(ROW) // 2) + ROW)]
    drive(filtered, Socket("across", [ACCEPT] + [("in",)] * len(across) + [_text(ROW), CLOSE], client=across))
    assert state.made == [(HIT, "database-row", "response.frame")]


def test_the_reason_of_a_close_is_read_like_a_frame_the_server_sends(state, monkeypatch):
    """A close's reason (at most 123 bytes) reaches the client, so it is read as one more frame of the socket: a value
    in it alone, or cut between the last frame and it, is a leak, told before the close goes on; one the client sent
    is not; a close without a reason reads nothing."""
    reason = "closed " + ROW
    assert len(reason.encode()) <= 123
    drive(filtered, Socket("reason", [ACCEPT, {"type": "websocket.close", "code": 1008, "reason": reason}]))
    assert state.made == [(HIT, "database-row", "response.frame")]
    for cut in range(len(ROW) + 1):
        state.made.clear()
        scenario = Socket("cut", [ACCEPT, _text("x " + ROW[:cut]),
                                  {"type": "websocket.close", "code": 1000, "reason": ROW[cut:]}])
        assert drive(filtered, scenario) == drive(innermost, scenario), cut
        assert state.made == [(HIT, "database-row", "response.frame")], cut
    state.made.clear()
    drive(filtered, Socket("echo", [ACCEPT, ("in",), {"type": "websocket.close", "code": 1008, "reason": reason}],
                           client=[_in_text(ROW)]))
    assert state.made == [(PRESENTED, "database-row", "request.frame")]
    state.made.clear()
    get = Recording()
    drive(lambda app: filtered(app, get=lambda: get), Socket("plain", [ACCEPT, _text("hi"), CLOSE]))
    assert get.pieces == [b"hi"] and state.made == []
    log, emit, run = _ordered([ACCEPT, {"type": "websocket.close", "code": 1008, "reason": reason}],
                              scope=SOCKET_SCOPE)
    monkeypatch.setattr(tripwire, "emit", emit)
    run_coroutine(run())
    assert [entry[0] for entry in log] == ["sent", "told", "sent"]
    assert log[2] == ("sent", "websocket.close", b"")


def test_with_presented_off_a_frames_echo_is_still_no_leak_and_nothing_is_told(state):
    state.modes[PRESENTED] = tripwire.OFF
    drive(filtered, Socket("echo", [ACCEPT, ("in",), _text(ROW), CLOSE], client=[_in_text(ROW)]))
    drive(filtered, Socket("query", [ACCEPT, _text(FILE_VALUE), CLOSE], query=f"q={FILE_VALUE}".encode()))
    assert state.made == []
    drive(filtered, Socket("leak", [ACCEPT, _text(ROW), CLOSE]))
    assert state.made == [(HIT, "database-row", "response.frame")]


def test_with_the_leak_detector_off_no_frame_is_read_and_a_presented_value_is_still_told(state):
    state.modes[HIT] = tripwire.OFF
    get = Recording()
    drive(lambda app: filtered(app, get=lambda: get),
          Socket("off", [ACCEPT, ("in",), _text(ROW), _bytes(ROW.encode()), CLOSE], client=[_in_text(ENV)]))
    assert get.pieces == [ENV.encode()]
    assert state.made == [(PRESENTED, "env-variable", "request.frame")]


def test_the_switch_off_or_both_detectors_off_leave_a_socket_as_it_is(state):
    got = []

    async def app(scope, receive, send):
        got.append((receive, send))

    async def receive():
        return {"type": "websocket.connect"}

    async def send(message):
        pass

    built = []

    def get():
        built.append(1)
        return _scanner()

    for turn in ("switch", "modes"):
        if turn == "switch":
            settings.response_tripwire = "off"
        else:
            settings.response_tripwire = "on"
            state.modes.update({HIT: tripwire.OFF, PRESENTED: tripwire.OFF})
        run_coroutine(rt.ResponseTripwireMiddleware(app, scanner=get)(dict(SOCKET_SCOPE, query_string=ROW.encode()),
                                                                      receive, send))
    assert got == [(receive, send), (receive, send)] and built == [] and state.made == []


# --------------------------------------------------------------------------- its own faults

class _Broken:
    """A scanner whose stream cannot read: each read raises; a whole body is read as SECRET's is."""

    def __init__(self):
        self.reads = 0

    def stream(self):
        outer = self

        class Failing:
            def read(self, pieces):
                outer.reads += 1
                raise ValueError("the read failed")
        return Failing()

    def find(self, pieces):
        return _scanner().find(pieces)


def test_a_stream_whose_read_fails_goes_out_as_it_came_and_is_read_no_further(state):
    broken = _Broken()
    scenario = Http("broken", "GET", "/activity/export", _stream_messages([b"a", ROW.encode(), b"b"]))
    assert drive(lambda app: filtered(app, get=lambda: broken), scenario) == drive(innermost, scenario)
    assert broken.reads == 1 and state.made == []
    assert rt.FAULTS == Counter({"read": 1}) and state.alerts == [("read", "ValueError")]


def test_a_socket_whose_frames_cannot_be_read_passes_as_it_came_and_its_alert_goes_out_at_once(state):
    broken = _Broken()
    scenario = Socket("broken", [ACCEPT, _text(ROW), ("in",), _text(ROW), CLOSE], client=[_in_text("hello")])
    assert drive(lambda app: filtered(app, get=lambda: broken), scenario) == drive(innermost, scenario)
    assert broken.reads == 2 and state.made == []   # one read of a frame sent, one of a frame received
    assert rt.FAULTS == Counter({"read": 1, "request": 1})
    assert state.alerts == [("read", "ValueError"), ("request", "ValueError")]


def test_a_socket_whose_decoys_cannot_be_derived_passes_as_it_came_with_one_alert(state):
    def underived():
        raise tripwire_canary.DecoyKeyUnavailable("no key")

    scenario = Socket("underived", [ACCEPT, _text(ROW), ("in",), _text(ROW), CLOSE], client=[_in_text(ENV)],
                      query=f"q={FILE_VALUE}".encode())
    assert drive(lambda app: filtered(app, get=underived), scenario) == drive(innermost, scenario)
    assert state.made == [] and rt.FAULTS == Counter({"derive": 1})
    assert state.alerts == [("derive", "DecoyKeyUnavailable")]


def test_a_socket_fault_is_alerted_while_the_socket_stays_open(state):
    """The alert goes out with the frame that met the fault, not when the socket ends, hours later perhaps."""
    alerted_before_next = []

    async def app(scope, receive, send):
        await send(ACCEPT)
        await send(_text(ROW))
        alerted_before_next.append(list(state.alerts))
        await send(CLOSE)

    async def receive():
        return {"type": "websocket.connect"}

    async def send(message):
        pass

    run_coroutine(rt.ResponseTripwireMiddleware(app, scanner=lambda: _Broken())(SOCKET_SCOPE, receive, send))
    assert alerted_before_next == [[("read", "ValueError")]]


# --------------------------------------------------------------------------- where compression sits

def test_nothing_inside_the_filter_compresses_and_the_vault_sets_no_content_encoding():
    """A compressed body hides a value: the vault compresses no answer (the page's own files are sent from copies made
    with the image: tests/test_page_files.py), the only layer inside the filter is the body limit, and the WebSocket server's per-message compression is off (and would work below the filter)."""
    from app.api import api_server
    from app.core import websocket_guard
    from app.core.body_limit import BodyLimitMiddleware
    classes = [m.cls for m in api_server.app.user_middleware]
    inside = classes[classes.index(rt.ResponseTripwireMiddleware) + 1:]
    assert inside == [BodyLimitMiddleware]
    assert not [c for c in classes if re.search(r"gzip|brotli|zstd|deflate|compress", c.__name__, re.I)]
    setting = re.compile(r"content[-_]encoding", re.I)
    sources = {p.relative_to(ROOT).as_posix() for p in (ROOT / "app").rglob("*.py")
               if setting.search(p.read_text(encoding="utf-8"))}
    assert sources == {"app/core/response_tripwire.py", "app/core/web_push.py", "app/core/page_files.py"}
    # The notices to a browser's push service: a request the vault sends (encrypted, RFC 8291), never an answer.
    push = [line.strip() for line in (ROOT / "app" / "core" / "web_push.py").read_text(encoding="utf-8").splitlines()
            if setting.search(line)]
    assert [line for line in push if "b\"Content-Encoding: " not in line] == [
        'request.add_header("Content-Encoding", "aes128gcm")']
    assert websocket_guard.server_options()["ws_per_message_deflate"] is False
    assert "Where compression sits" in rt.__doc__ and "content-encoding" in rt.__doc__


def test_two_reads_of_one_stream_take_turns():
    """A socket's frames may be sent from two tasks, and a large one is read in a worker thread: one Stream's reads take
    turns, so each reads after the whole of the one before it."""
    entered, release = threading.Event(), threading.Event()
    order = []

    class Slow:
        def scan(self, chunk, tail=b""):
            order.append(chunk)
            if chunk == b"first":
                entered.set()
                release.wait(5)
            return None

        def carry(self, chunk, tail=b""):
            return chunk[-3:]

    stream = rt.Stream([("decoy", Slow())])
    first = threading.Thread(target=stream.read, args=([b"first"],))
    first.start()
    assert entered.wait(5)
    second = threading.Thread(target=stream.read, args=([b"second"],))
    second.start()
    second.join(0.3)
    waited = second.is_alive()
    release.set()
    first.join(5)
    second.join(5)
    assert waited and order == [b"first", b"second"]


def test_a_sockets_frames_from_two_tasks_are_read_in_the_order_they_go_out(state):
    """A large frame is read in a worker thread; a frame another task sends meanwhile waits its turn, so the frames
    are read in the order they go out, and nothing is read on the event loop while the worker holds the read."""
    get = Recording()
    large, small = b"L" * (rt.ON_LOOP_BYTES + 1), b"small"
    out = []

    async def app(scope, receive, send):
        await send(ACCEPT)

        async def other():
            await asyncio.sleep(0)
            await send(_bytes(small))

        await asyncio.gather(send(_bytes(large)), other())
        await send(CLOSE)

    async def receive():
        return {"type": "websocket.connect"}

    async def send(message):
        out.append(message.get("bytes"))

    run_coroutine(rt.ResponseTripwireMiddleware(app, scanner=lambda: get)(SOCKET_SCOPE, receive, send))
    assert get.pieces == [large, small] and out == [None, large, small, None]


def test_a_stream_followed_by_trailers_is_read_up_to_them_and_counted(state):
    messages = ([{"type": "http.response.start", "status": 200, "headers": [], "trailers": True}]
                + [{"type": "http.response.body", "body": ROW.encode(), "more_body": False},
                   {"type": "http.response.trailers", "headers": [(b"x-note", FILE_VALUE.encode())],
                    "more_trailers": False}])
    scenario = Http("trailers", "GET", "/activity/export", messages)
    assert drive(filtered, scenario) == drive(innermost, scenario)
    assert state.made == [(HIT, "database-row", "response.stream")]
    assert rt.STREAMED == Counter({"stream": 1}) and rt.UNREAD == Counter({"other": 1})


# --------------------------------------------------------------------------- the reporting thread

QUEUE_REPORT = rt.queue_report      # the real one; the fixtures above send reports on the caller's thread instead
EMIT = tripwire.emit                # the real one; the fixtures replace it
# The longest a piece or frame holding a decoy, or the end of a held response, may take to go out while the alert path
# is slow or failing. Queuing a report is a put on a queue (and, at the first report, a thread's start), well under a
# millisecond; 3 s leaves room for a host as loaded as a full test run across every CPU and is ten times shorter than
# SLOW, so a piece that waited on the alert path fails by far.
BOUND = 3.0
# How long the slow alert path takes to send one detection, unless the test lets it go first (each does, once it has
# measured).
SLOW = 30.0
SEEN = contextvars.ContextVar("seen_by_the_report", default=None)
IN_STREAM, IN_FRAME = rt.IN_STREAM, rt.IN_FRAME


@pytest.fixture
def reporting(state, monkeypatch):
    """The real queue_report, to a reporting thread of the test's own, whose emit waits on ``gate`` (at most SLOW
    seconds) and then raises when ``failing`` is set; each detection it sends is recorded in ``state.made``, with the
    thread and the context it ran in."""
    reporter = rt._Reporter()
    gate, entered = threading.Event(), threading.Event()
    sent_on = []
    out = SimpleNamespace(reporter=reporter, gate=gate, entered=entered, failing=False, sent_on=sent_on)

    def emit(detector_id, severity, kept):
        entered.set()
        gate.wait(SLOW)
        sent_on.append((threading.get_ident(), SEEN.get()))
        if out.failing:
            raise RuntimeError("the alert path is down")
        state.made.append((detector_id, kept["decoy_id"], kept["event"]))

    def alert(stage, error):
        gate.wait(SLOW)
        state.alerts.append((stage, error))
        if out.failing:
            raise RuntimeError("the alert path is down")

    monkeypatch.setattr(rt, "queue_report", QUEUE_REPORT)
    monkeypatch.setattr(rt, "REPORTER", reporter)
    monkeypatch.setattr(tripwire, "emit", emit)
    monkeypatch.setattr(rt, "raise_fault_alert", alert)
    yield out
    gate.set()
    assert reporter.wait(2 * SLOW)


def _timed(app_messages, scope, client=()):
    """Run ``app_messages`` through the filter: (the seconds from the application's sending of each message holding
    ROW to its arrival at the client, longest first; the seconds from the application's last message to the filter's
    return)."""
    took, sent_at, ended = [], {}, {}

    async def app(scope, receive, send):
        for message in app_messages:
            if message == ("in",):
                await receive()
                continue
            sent_at[id(message)] = time.monotonic()
            await send(message)
        ended["at"] = time.monotonic()

    async def send(message):
        data = message.get("body") or message.get("bytes") or (message.get("text") or message.get("reason") or "")
        if ROW in (data.decode() if isinstance(data, bytes) else data):
            took.append(time.monotonic() - sent_at[id(message)])

    incoming = [{"type": "http.request", "body": b"", "more_body": False}] if scope["type"] == "http" else (
        [{"type": "websocket.connect"}] + list(client))

    async def receive():
        return incoming.pop(0) if incoming else {"type": "websocket.disconnect", "code": 1000}

    async def run():
        await rt.ResponseTripwireMiddleware(app, scanner=_scanner)(scope, receive, send)
        return time.monotonic() - ended["at"]

    returned = run_coroutine(run())
    return sorted(took, reverse=True), returned


def _held(body):
    return [_start(200, len(body), b"application/json"), {"type": "http.response.body", "body": body,
                                                          "more_body": False}]


CASES = (
    ("a stream's piece", lambda: _stream_messages([b"a,b\n", ROW.encode() + b"\n", b"c\n"]), HTTP_SCOPE,
     (HIT, "database-row", "response.stream")),
    ("a frame", lambda: [ACCEPT, _text("hello"), _text(ROW), CLOSE], SOCKET_SCOPE,
     (HIT, "database-row", "response.frame")),
    ("a close's reason", lambda: [ACCEPT, {"type": "websocket.close", "code": 1008, "reason": "x " + ROW}],
     SOCKET_SCOPE, (HIT, "database-row", "response.frame")),
    ("a held response", lambda: _held(json.dumps({"value": ROW}).encode()),
     dict(HTTP_SCOPE, path="/notes/n"), (HIT, "database-row", "response.body")),
)


@pytest.mark.parametrize("failing", [False, True], ids=["slow", "failing"])
def test_a_hit_goes_out_at_once_while_the_alert_path_is_slow_or_failing(reporting, state, failing, capsys):
    """A hit is queued for the reporting thread and the piece, frame or response that held it goes on: within BOUND,
    while that thread waits SLOW seconds on the alert path, and when the alert path then fails."""
    reporting.failing = failing
    for name, messages, scope, _found in CASES:
        took, returned = _timed(messages(), scope)
        assert len(took) == 1 and took[0] < BOUND and returned < BOUND, (name, took, returned)
    # Each was still waiting on the alert path when it went out, so the bound above measured something.
    assert reporting.entered.wait(SLOW) and state.made == [] and state.alerts == []
    reporting.gate.set()
    assert reporting.reporter.wait(2 * SLOW)
    # All on the reporting thread, one after the other.
    assert [thread for thread, _seen in reporting.sent_on] == [reporting.reporter._thread.ident] * len(CASES)
    if failing:
        assert state.made == [] and rt.FAULTS == Counter({"report": len(CASES)})
        assert state.alerts == [("report", "RuntimeError")]
        assert '"stage": "report"' in capsys.readouterr().err
    else:
        assert state.made == [found for _name, _messages, _scope, found in CASES] and not rt.FAULTS


def test_the_report_carries_the_requests_context_to_the_reporting_thread(reporting, state):
    """The audit row takes the request's method, route and browser from the request's context: the reporting thread
    sends each report in the context it was queued in."""
    reporting.gate.set()

    async def run():
        SEEN.set("the request")
        rt.queue_report([rt.Detection(HIT, tripwire.CRITICAL, {"decoy_id": "database-row", "event": IN_STREAM})], [])

    run_coroutine(run())
    assert reporting.reporter.wait(SLOW)
    assert [seen for _thread, seen in reporting.sent_on] == ["the request"] and SEEN.get() is None


def _filter_lines(text):
    """The filter's own lines on the error output, as records."""
    out = []
    for line in text.splitlines():
        if line.startswith(tripwire.LINE_PREFIX):
            record = json.loads(line[len(tripwire.LINE_PREFIX):])
            if record.get("output") == "response_filter":
                out.append(record)
    return out


def _hit(decoy_id, event):
    return rt.Detection(HIT, tripwire.CRITICAL, {"decoy_id": decoy_id, "event": event})


def test_a_full_queue_drops_the_new_report_counts_it_and_never_waits(reporting, state, monkeypatch):
    """With REPORTS_WAITING reports waiting, a new report is dropped at once (the ones waiting are kept and sent), each
    drop is counted in DROPPED and written with the count so far, and a hit in the report dropped is still on the error
    output, written before the report was queued."""
    err = io.StringIO()
    monkeypatch.setattr(sys, "stderr", err)
    reporter = rt._Reporter(size=2)
    monkeypatch.setattr(rt, "REPORTER", reporter)
    rt.queue_report([_hit("database-row", IN_STREAM)], [])
    assert reporting.entered.wait(SLOW)          # the thread holds the first; two more wait in the queue
    rt.queue_report([_hit("env-variable", IN_STREAM)], [])
    rt.queue_report([_hit("storage-file", IN_STREAM)], [])
    assert rt.DROPPED == Counter() and _filter_lines(err.getvalue()) == []

    # A piece of a stream holding a decoy, while the queue is full: it goes out at once, its report is dropped, and
    # its hit is written first.
    scope = dict(HTTP_SCOPE, route=SimpleNamespace(path="/activity/export"))
    took, returned = _timed(_stream_messages([b"a,b\n", ROW.encode() + b"\n"]), scope)
    assert len(took) == 1 and took[0] < BOUND and returned < BOUND, (took, returned)
    start = time.monotonic()
    rt.queue_report([_hit("env-variable", IN_FRAME), _hit("storage-file", IN_FRAME)], [])
    assert time.monotonic() - start < BOUND
    assert rt.DROPPED == Counter({"reports": 2, "detections": 3}) and rt.FAULTS == Counter({"report": 2})
    lines = _filter_lines(err.getvalue())
    assert lines == [
        {"message": rt.EARLY_MESSAGE, "detector": HIT, "output": "response_filter", "stage": "found",
         "decoy_id": "database-row", "epoch": 1, "encoding": "raw", "event": IN_STREAM, "route": "/activity/export"},
        {"detector": HIT, "output": "response_filter", "stage": "report", "failed": "Full", "dropped": 1,
         "dropped_detections": 1},
        {"detector": HIT, "output": "response_filter", "stage": "report", "failed": "Full", "dropped": 2,
         "dropped_detections": 3}]
    reporting.gate.set()
    # The three that were waiting are sent, in order; the two new ones are not.
    assert reporter.wait(2 * SLOW) and state.made == [
        (HIT, "database-row", IN_STREAM), (HIT, "env-variable", IN_STREAM), (HIT, "storage-file", IN_STREAM)]


# The decoy's value at an epoch of its own, so a line's epoch is the one found, not a default.
EPOCH = 3
AT_EPOCH = tripwire_canary.token("database-row", EPOCH, tripwire_canary.decoy_key(SECRET))


def _at_epoch():
    key = tripwire_canary.decoy_key(SECRET)
    return rt.Scanner({"database-row": tripwire_canary.Matcher(tripwire_canary.needles("database-row", EPOCH, key))})


def _lines_when_out(app_messages, scope):
    """Run ``app_messages`` through the filter (the decoy at EPOCH), the error output captured: (the filter's lines
    when the message holding the value reached the client, which must be one; the lines when the filter returned;
    the whole error output)."""
    err, found = io.StringIO(), _at_epoch()
    seen = []

    async def app(scope, receive, send):
        for message in app_messages:
            if message == ("in",):
                await receive()
                continue
            await send(message)

    async def send(message):
        data = message.get("body") or message.get("bytes") or (message.get("text") or message.get("reason") or "")
        if found.find([data.encode() if isinstance(data, str) else bytes(data)]):
            seen.append(_filter_lines(err.getvalue()))

    incoming = [{"type": "http.request", "body": b"", "more_body": False}] if scope["type"] == "http" else (
        [{"type": "websocket.connect"}])

    async def receive():
        return incoming.pop(0) if incoming else {"type": "websocket.disconnect", "code": 1000}

    real = sys.stderr
    sys.stderr = err
    try:
        run_coroutine(rt.ResponseTripwireMiddleware(app, scanner=_at_epoch)(scope, receive, send))
    finally:
        sys.stderr = real
    assert len(seen) == 1
    return seen[0], _filter_lines(err.getvalue()), err.getvalue()


def test_a_hits_line_is_written_before_its_piece_goes_on_and_never_holds_the_value(reporting, state):
    """Each hit is written as one line on the error output before the piece, frame or close that held it goes on (a
    held response's, once it has gone out), while its report still waits on the reporting thread: the detector, the
    route's template, the decoy's id, the epoch and the encoding of the value found, and where; never the value, in
    any of the encodings it is looked for in."""
    value = AT_EPOCH.encode()
    http = dict(HTTP_SCOPE, route=SimpleNamespace(path="/activity/export"))
    held = dict(HTTP_SCOPE, path="/notes/n", route=SimpleNamespace(path="/notes/{note_id}"))
    socket = dict(SOCKET_SCOPE, route=SimpleNamespace(path="/ws/monitor"))
    in_base64 = base64.b64encode(b"z" + value).decode()
    cases = (
        ("a stream's piece", _stream_messages([b"a,b\n", b"x," + value + b"\n"]), http, IN_STREAM,
         "/activity/export", "raw", True),
        ("a bytes frame in hex", [ACCEPT, _bytes(b"<" + value.hex().encode() + b">"), CLOSE], socket, IN_FRAME,
         "/ws/monitor", "hex", True),
        ("a close's reason in base64", [ACCEPT, {"type": "websocket.close", "code": 1008, "reason": in_base64}],
         socket, IN_FRAME, "/ws/monitor", next(iter(_at_epoch().find([in_base64.encode()]).values())), True),
        ("a held response in upper case", _held(json.dumps({"v": AT_EPOCH.upper()}).encode()), held,
         rt.IN_RESPONSE, "/notes/{note_id}", "upper", False),
    )
    names = {name for name, _encode in tripwire_canary.ENCODINGS}
    for name, messages, scope, event, route, encoding, before in cases:
        when_out, after, text = _lines_when_out(messages, scope)
        line = {"message": rt.EARLY_MESSAGE, "detector": HIT, "output": "response_filter", "stage": "found",
                "decoy_id": "database-row", "epoch": EPOCH, "encoding": encoding, "event": event, "route": route}
        assert encoding in names, name
        # Written before it went on (a held response is told once it has gone out), and once.
        assert when_out == ([line] if before else []), name
        assert after == [line], name
        # Nothing but those fields, and the value in none of its encodings.
        assert _at_epoch().find([text.encode()]) == {} and AT_EPOCH not in text and AT_EPOCH.upper() not in text, name
        assert _scanner().find([text.encode()]) == {}, name
    # Every report still waited on the reporting thread while its line was written.
    assert state.made == []
    reporting.gate.set()
    assert reporting.reporter.wait(2 * SLOW) and [found for found in state.made] == [
        (HIT, "database-row", IN_STREAM), (HIT, "database-row", IN_FRAME), (HIT, "database-row", IN_FRAME),
        (HIT, "database-row", rt.IN_RESPONSE)]


def test_a_presented_line_holds_no_epoch_or_encoding_and_a_found_without_an_epoch_leaves_it_out(state, monkeypatch):
    err = io.StringIO()
    monkeypatch.setattr(sys, "stderr", err)
    found = rt.Found()
    found.update({"database-row": "raw", "env-variable": "not-an-encoding"})
    found.epochs["database-row"] = 2
    presented = rt.Detection(PRESENTED, tripwire.WARNING, {"decoy_id": "database-row", "event": "request.query"})
    other = rt.Detection("heartbeat", tripwire.WARNING, {"decoy_id": "database-row", "event": "request.query"})
    rt.write_found([presented, other, _hit("env-variable", IN_STREAM)], found)
    assert _filter_lines(err.getvalue()) == [
        {"message": rt.EARLY_MESSAGE, "detector": PRESENTED, "output": "response_filter", "stage": "found",
         "decoy_id": "database-row", "event": "request.query"},
        {"message": rt.EARLY_MESSAGE, "detector": HIT, "output": "response_filter", "stage": "found",
         "decoy_id": "env-variable", "event": IN_STREAM}]


def _all_lines(text):
    return [json.loads(line[len(tripwire.LINE_PREFIX):]) for line in text.splitlines()
            if line.startswith(tripwire.LINE_PREFIX)]


def test_the_early_line_and_the_emit_line_are_named_apart_and_a_hit_makes_one_of_each(state, monkeypatch):
    """Hits are counted from emit's lines (by the detector's audit action) and never from the early lines (by
    EARLY_MESSAGE): a hit makes exactly one of each, and neither carries the other's name."""
    monkeypatch.setattr(tripwire, "emit", EMIT)
    for name in ("_expected_entry", "_write_audit_row", "_raise_alert", "_signal", "_queue_email"):
        monkeypatch.setattr(tripwire, name, lambda *args, **kwargs: None)
    err = io.StringIO()
    monkeypatch.setattr(sys, "stderr", err)
    scope = dict(HTTP_SCOPE, route=SimpleNamespace(path="/activity/export"))
    run_coroutine(rt.ResponseTripwireMiddleware(
        _app(_stream_messages([b"a,b\n", ROW.encode() + b"\n"])), scanner=_scanner)(scope, _no_body, _discard))
    lines = _all_lines(err.getvalue())
    early = [line for line in lines if line.get("message") == rt.EARLY_MESSAGE]
    emitted = [line for line in lines if line.get("action") == tripwire.RESPONSE_HIT]
    assert len(early) == 1 and len(emitted) == 1 and len(lines) == 2, lines
    assert rt.EARLY_MESSAGE not in tripwire.ACTIONS and rt.EARLY_MESSAGE != tripwire.EXPECTED
    assert "action" not in early[0] and "message" not in emitted[0]
    assert early[0]["decoy_id"] == emitted[0]["evidence"]["decoy_id"] == "database-row"


def _app(messages):
    async def app(scope, receive, send):
        for message in messages:
            await send(message)
    return app


async def _no_body():
    return {"type": "http.request", "body": b"", "more_body": False}


async def _discard(message):
    pass


def test_a_value_presented_while_the_queue_is_full_still_has_its_early_line_and_never_its_value(
        reporting, state, monkeypatch):
    """decoy_presented gets the same early line as a hit, before its report is queued: with the queue full the report
    is dropped and the line is there, naming the route, the decoy and where the request held it; never the value
    the request sent, nor its encoding."""
    err = io.StringIO()
    monkeypatch.setattr(sys, "stderr", err)
    reporter = rt._Reporter(size=1)
    monkeypatch.setattr(rt, "REPORTER", reporter)
    rt.queue_report([_hit("env-variable", IN_STREAM)], [])
    assert reporting.entered.wait(SLOW)          # the thread holds the first; one more waits in the queue
    rt.queue_report([_hit("storage-file", IN_STREAM)], [])
    sent = base64.b64encode(b"q" + ROW.encode())
    scope = dict(HTTP_SCOPE, path="/notes/n", route=SimpleNamespace(path="/notes/{note_id}"),
                 headers=[(b"x-probe", sent)])
    run_coroutine(rt.ResponseTripwireMiddleware(_app(_held(b'{"ok": true}')), scanner=_scanner)(
        scope, _no_body, _discard))
    assert rt.DROPPED == Counter({"reports": 1, "detections": 1})
    early = [line for line in _filter_lines(err.getvalue()) if line.get("message") == rt.EARLY_MESSAGE]
    assert early == [{"message": rt.EARLY_MESSAGE, "detector": PRESENTED, "output": "response_filter",
                      "stage": "found", "decoy_id": "database-row", "event": "request.headers",
                      "route": "/notes/{note_id}"}]
    text = err.getvalue()
    assert _scanner().find([text.encode()]) == {} and sent.decode() not in text and ROW not in text
    reporting.gate.set()
    assert reporter.wait(2 * SLOW) and (PRESENTED, "database-row", "request.headers") not in state.made


def test_the_reporting_thread_is_started_again_once_it_is_gone(reporting, state):
    reporting.gate.set()
    gone = threading.Thread(target=lambda: None)
    gone.start()
    gone.join()
    reporting.reporter._thread = gone
    rt.queue_report([rt.Detection(HIT, tripwire.CRITICAL, {"decoy_id": "database-row", "event": IN_STREAM})], [])
    assert reporting.reporter.wait(SLOW) and state.made == [(HIT, "database-row", IN_STREAM)]
    assert reporting.reporter._thread is not gone and reporting.reporter._thread.name == "response-filter-report"
