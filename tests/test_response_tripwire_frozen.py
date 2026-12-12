"""In observe mode the response filter lets every response out as it was, byte for byte.

The responses below were captured once, from the code before the filter existed, as they left the innermost
layer (BodyLimitMiddleware) around a stand-in application: every message, in order, with its status, headers, body
(its SHA-256 and length, and the bytes themselves when short) and whether more follows, and the error the application
raised, if it raised one. tests/fixtures/response-tripwire/observe-outputs.json holds them. The filter is registered
right outside that layer, so here it runs outside it, in observe mode, reading every body it reads and finding the
decoys it finds, and each response must still go out exactly as captured.

Each stand-in body is made for the test: the decoys' values in it are derived from a key that is no deployment's
(SECRET), never from a real one. FOUND is what the filter finds in each: a detection of response_hit for a decoy the
response holds and the request did not send, one of decoy_presented for a decoy the request sent.
"""
import hashlib
import json
import uuid
from pathlib import Path

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.core import body_limit, live_session, response_tripwire, tripwire, tripwire_canary  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests" / "fixtures" / "response-tripwire" / "observe-outputs.json"
# A key made for the test, of the form ENCRYPTION_KEY takes; the decoys' values below are derived from it.
SECRET = "dGVzdC1vbmx5LWtleS1mb3ItdGhlLXJlc3BvbnNlLWY="
KiB, MiB = 1024, 1024 * 1024
# Bodies longer than this are kept in the fixture by their hash and length only.
SHOWN = 2048

VAULT = "6a4f1a3c-1d2e-4c5b-9a8f-0b1c2d3e4f50"
FILE = "0f9e8d7c-6b5a-4f3e-8d2c-1b0a9f8e7d6c"
NOTE = "5e4d3c2b-1a09-4f8e-9d7c-6b5a4f3e2d1c"


def token(decoy_id: str) -> str:
    return tripwire_canary.token(decoy_id, 1, tripwire_canary.decoy_key(SECRET))


def _start(status, headers=(), length=None, content_type=b"application/json"):
    out = [(b"content-type", content_type)] if content_type else []
    if length is not None:
        out.append((b"content-length", str(length).encode()))
    return {"type": "http.response.start", "status": status, "headers": out + list(headers)}


def _body(data: bytes, more=False):
    return {"type": "http.response.body", "body": data, "more_body": more}


def _whole(status, data: bytes, pieces=1, content_type=b"application/json", headers=()):
    """A response that declares its length, its body in ``pieces`` pieces as even as can be."""
    step = -(-len(data) // pieces) if data else 0
    cuts = [data[i:i + step] for i in range(0, len(data), step)] if data else [b""]
    return [_start(status, headers, len(data), content_type)] + [
        _body(cut, more=i < len(cuts) - 1) for i, cut in enumerate(cuts)]


class Scenario:
    def __init__(self, name, method, path, response, *, query=b"", headers=(), request=b"", raises=False):
        self.name, self.method, self.path, self.query = name, method, path, query
        self.headers, self.request, self.response, self.raises = list(headers), request, response, raises


def scenarios():
    env, row, file = token("env-variable"), token("database-row"), token("storage-file")
    import base64
    page = (b"<html><body><p>Backup: " + base64.b64encode(b"x" + env.encode() + b"y") + b"</p></body></html>")
    padding = b"a" * (64 * KiB)
    listing = b'{"files": ["' + b"n" * (MiB - 64) + row.encode() + b'"]}'
    large = b"z" * (4 * MiB - 100) + file.encode() + b"z" * 69
    split = b'{"value": "' + env.encode() + b'"}'
    return [
        Scenario("a-listing-holds-a-decoy-raw", "GET", f"/vaults/{VAULT}/files/{FILE}/info",
                 _whole(200, json.dumps({"name": "notes.txt", "comment": row}).encode())),
        Scenario("a-page-holds-a-decoy-in-base64-in-two-pieces", "GET", "/recording-notice",
                 _whole(200, page, pieces=2, content_type=b"text/html; charset=utf-8"), query=b"x=1"),
        Scenario("an-error-holds-a-decoy-in-hex", "GET", f"/notes/{NOTE}",
                 _whole(404, json.dumps({"detail": "No note " + file.encode().hex()}).encode())),
        Scenario("an-echo-of-what-the-request-sent", "POST", "/notes",
                 _whole(201, json.dumps({"id": NOTE, "body": row}).encode()),
                 headers=[(b"content-type", b"application/json")],
                 request=json.dumps({"body": row}).encode()),
        Scenario("a-leak-beside-an-echo", "POST", "/notes",
                 _whole(201, json.dumps({"body": env.upper(), "seen": file}, ensure_ascii=False).encode()
                        + b' {"escaped": "' + "".join("\\u%04x" % ord(c) for c in file).encode() + b'"}'),
                 headers=[(b"content-type", b"application/json")],
                 request=json.dumps({"body": env}).encode()),
        Scenario("no-decoy", "GET", "/settings", _whole(200, b'{"session_timeout": 30}')),
        Scenario("a-stream", "GET", "/activity/export",
                 [_start(200, content_type=b"text/csv; charset=utf-8"), _body(b"a,b\n", True),
                  _body(row.encode() + b",1\n", True), _body(b"", False)]),
        Scenario("over-the-cap", "GET", f"/vaults/{VAULT}/files", _whole(200, large, pieces=5)),
        Scenario("an-exempt-download", "GET", f"/vaults/{VAULT}/files/{FILE}/download",
                 _whole(200, b"file bytes " + row.encode() + b" more file bytes", pieces=2,
                        content_type=b"application/octet-stream")),
        Scenario("a-head-request", "HEAD", "/download-sw.js",
                 [_start(200, length=1234, content_type=b"application/javascript"), _body(b"")]),
        Scenario("no-content", "DELETE", f"/notes/{NOTE}",
                 [_start(204, content_type=None), _body(b"")]),
        Scenario("the-application-fails-mid-body", "GET", f"/vaults/{VAULT}",
                 [_start(200, length=20), _body(b'{"name": "', True)], raises=True),
        Scenario("a-decoy-in-the-query-echoed", "GET", "/search",
                 _whole(200, json.dumps({"q": file}).encode()), query=f"q={file}".encode()),
        Scenario("a-decoy-in-a-header-not-echoed", "GET", "/users/me",
                 _whole(200, b'{"username": "admin"}'), headers=[(b"x-note", env.encode())]),
        Scenario("a-decoy-past-the-first-64-kib-of-the-request", "POST", "/notes",
                 _whole(201, json.dumps({"body": row}).encode()),
                 headers=[(b"content-type", b"application/json")],
                 request=b'{"body": "' + padding + row.encode() + b'"}'),
        Scenario("a-large-listing-holds-a-decoy", "GET", f"/vaults/{VAULT}/files", _whole(200, listing, pieces=4)),
        Scenario("a-decoy-cut-between-two-pieces", "GET", "/notes",
                 [_start(200, length=len(split)), _body(split[:23], True), _body(split[23:])]),
    ]


def _scope(scenario):
    headers = [(b"host", b"vault.example")] + scenario.headers
    if scenario.request:
        headers.append((b"content-length", str(len(scenario.request)).encode()))
    return {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": scenario.method,
            "path": scenario.path, "raw_path": scenario.path.encode(), "query_string": scenario.query,
            "root_path": "", "scheme": "https", "server": ("vault.example", 443),
            "client": ("203.0.113.9", 50000), "headers": headers}


class Failed(RuntimeError):
    """What the stand-in application raises in a scenario that fails."""


def stand_in(scenario):
    """The application: reads the request's body whole, then sends the scenario's messages, then raises when the
    scenario says so."""
    async def app(scope, receive, send):
        while True:
            message = await receive()
            if message["type"] != "http.request" or not message.get("more_body"):
                break
        for message in scenario.response:
            await send(dict(message))
        if scenario.raises:
            raise Failed("the application stopped")
    return app


async def _live(_authorization):
    return live_session.LIVE


def innermost(app):
    """The innermost layer of the application's middleware, as the application installs it."""
    return body_limit.BodyLimitMiddleware(app, caller=_live)


def _shown(message):
    shown = {"type": message["type"]}
    if "status" in message:
        shown["status"] = message["status"]
    if "headers" in message:
        shown["headers"] = [[name.hex(), value.hex()] for name, value in message["headers"]]
    if "body" in message:
        data = bytes(message["body"])
        shown["body_sha256"] = hashlib.sha256(data).hexdigest()
        shown["body_length"] = len(data)
        if len(data) <= SHOWN:
            shown["body"] = data.hex()
    if "more_body" in message:
        shown["more_body"] = message["more_body"]
    return shown


def drive(wrap, scenario):
    """What leaves ``wrap(application)`` for the scenario: every message sent, and the error raised, if any."""
    pieces = [scenario.request[i:i + 16 * KiB] for i in range(0, len(scenario.request), 16 * KiB)]
    sent = []

    async def receive():
        if pieces:
            return {"type": "http.request", "body": pieces.pop(0), "more_body": bool(pieces)}
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(_shown(message))

    async def run():
        try:
            await wrap(stand_in(scenario))(_scope(scenario), receive, send)
        except Failed as exc:
            return type(exc).__name__
        return None

    raised = run_coroutine(run())
    return {"messages": sent, "raised": raised}


def capture():
    """The scenarios' responses as the innermost layer sends them, with no filter around it."""
    return {s.name: drive(innermost, s) for s in scenarios()}


def write_fixture():
    """Write the fixture from the code as it is now: run once, before the filter existed."""
    FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    FIXTURE.write_text(json.dumps(capture(), indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def frozen():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_the_fixture_is_what_the_innermost_layer_sends_with_no_filter():
    assert capture() == frozen()


def test_the_scenarios_hold_the_decoys_the_filter_is_to_find():
    """The fixture is not vacuous: between them the bodies hold every decoy's value, and the frozen bodies are the
    bodies the scenarios send."""
    found = set()
    for decoy_id in ("env-variable", "database-row", "storage-file"):
        matcher = tripwire_canary.matcher([decoy_id], 1, secret=SECRET)
        for s in scenarios():
            data = b"".join(m.get("body", b"") for m in s.response)
            if matcher.scan(data):
                found.add(decoy_id)
    assert found == {"env-variable", "database-row", "storage-file"}
    for s in scenarios():
        sent = [m for m in frozen()[s.name]["messages"] if m["type"] == "http.response.body"]
        assert [m["body_sha256"] for m in sent] == [
            hashlib.sha256(m["body"]).hexdigest() for m in s.response if m["type"] == "http.response.body"], s.name
    names = [s.name for s in scenarios()]
    assert len(names) == len(set(names)) == len(frozen())
    assert uuid.UUID(VAULT) and uuid.UUID(FILE) and uuid.UUID(NOTE)


# --------------------------------------------------------------------------- the filter around the same layer

HIT, PRESENTED = response_tripwire.RESPONSE_HIT_ID, response_tripwire.PRESENTED_ID
# What the filter finds in each scenario, in observe mode: (detector, decoy, where). A scenario not named finds nothing:
# an exempt download's bytes are not read, and the rest hold no decoy. A stream and a body over the cap are read as
# they pass (tests/test_response_tripwire_streams.py).
FOUND = {
    "a-stream": {(HIT, "database-row", "response.stream")},
    "over-the-cap": {(HIT, "storage-file", "response.stream")},
    "a-listing-holds-a-decoy-raw": {(HIT, "database-row", "response.body")},
    "a-page-holds-a-decoy-in-base64-in-two-pieces": {(HIT, "env-variable", "response.body")},
    "an-error-holds-a-decoy-in-hex": {(HIT, "storage-file", "response.body")},
    "an-echo-of-what-the-request-sent": {(PRESENTED, "database-row", "request.body")},
    "a-leak-beside-an-echo": {(PRESENTED, "env-variable", "request.body"), (HIT, "storage-file", "response.body")},
    "a-decoy-in-the-query-echoed": {(PRESENTED, "storage-file", "request.query")},
    "a-decoy-in-a-header-not-echoed": {(PRESENTED, "env-variable", "request.headers")},
    # The request holds the value past the part of its body the filter reads, so the echo counts as a leak.
    "a-decoy-past-the-first-64-kib-of-the-request": {(HIT, "database-row", "response.body")},
    "a-large-listing-holds-a-decoy": {(HIT, "database-row", "response.body")},
    "a-decoy-cut-between-two-pieces": {(HIT, "env-variable", "response.body")},
}
_SCANNER = []


def _scanner():
    if not _SCANNER:
        _SCANNER.append(response_tripwire.build_scanner(SECRET))
    return _SCANNER[0]


def filtered(app):
    """The filter, as the application installs it: right outside the innermost layer, with the decoys of SECRET."""
    return response_tripwire.ResponseTripwireMiddleware(innermost(app), scanner=_scanner)


@pytest.fixture
def observing(monkeypatch):
    """Both detectors in observe mode; each detection recorded as (detector, decoy, where), each fault's alert too."""
    made, alerts = [], []
    monkeypatch.setattr(tripwire, "mode", lambda detector_id: tripwire.OBSERVE)
    monkeypatch.setattr(tripwire, "emit", lambda detector_id, severity, evidence: made.append(
        (detector_id, evidence["decoy_id"], evidence["event"])))
    monkeypatch.setattr(response_tripwire, "raise_fault_alert", lambda stage, error: alerts.append((stage, error)))
    # Reports are sent on the caller's thread, so a test reads them once the request ends.
    monkeypatch.setattr(response_tripwire, "queue_report", response_tripwire.report)
    monkeypatch.setattr(response_tripwire, "FAULTS", response_tripwire.Counter())
    return made, alerts


@pytest.mark.parametrize("scenario", scenarios(), ids=lambda s: s.name)
def test_in_observe_mode_each_response_goes_out_as_it_did_before_the_filter(observing, scenario):
    made, alerts = observing
    assert drive(filtered, scenario) == frozen()[scenario.name]
    assert set(made) == FOUND.get(scenario.name, set()) and len(made) == len(set(made))
    assert alerts == [] and not response_tripwire.FAULTS


def test_found_names_only_scenarios_that_exist():
    assert set(FOUND) <= {s.name for s in scenarios()}
