"""The response filter on a response read as it goes out, a piece at a time, and on a WebSocket's frames.

A response that declares no length (a stream: the Activity page's export, a case's export), one that declares more
than the cap, and one that grows past the cap are not held: each piece is read as it passes, after the end of the
pieces before it, so a value cut between two pieces is found, and then goes on unchanged. A WebSocket's frames are
read the same way, those the server sends for a leak, those the client sends (the first 64 KiB) for the abuse guard.

The responses and frames below were captured once, from the code before the filter read them, as they left the
innermost layer (BodyLimitMiddleware) around a stand-in application: every message the application sent and every
message it received, in order. tests/fixtures/response-tripwire/stream-outputs.json holds them. The decoys' values
are derived from a key made for the test (SECRET), never from a real one.
"""
import base64
import hashlib
import json
import uuid
from pathlib import Path

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import tripwire_canary  # noqa: E402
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
        Http("a-case-export-holds-a-decoy-in-base64-in-three-pieces", "GET",
             f"/compliance/cases/{CASE}/exports/{EXPORT}",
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
