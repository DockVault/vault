"""What a file on its way out holds, offline, on a real web server with the vault's own settings and middlewares.

A response has one stored record in hand while its client does not read, and none once it has ended, however it ended:
to its last byte, by a client that leaves, by its place being asked back, by a session that ends, by a file that goes,
by the server's stop. What an ended one still held was kept by objects that hold each other (the error that ended the
send, the open file and its reader) until Python looked for such: the tests count with that look switched off.

And what goes out is what was stored: a file changed, cut short or made longer on the disk never looks finished.
"""
import asyncio
import contextlib
import gc
import hashlib
import linecache
import os
import socket
import threading
import time
import tracemalloc
import uuid
import zipfile
from builtins import ExceptionGroup     # named for the check of undefined names, which reads as Python 3.10
from types import SimpleNamespace

import anyio
import pytest
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as Refused
from starlette.responses import PlainTextResponse
from starlette.routing import Route

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

import app.api.api_server as S  # noqa: E402
from _guarded_server import Server  # noqa: E402
from app.api import compliance_router as cr  # noqa: E402
from app.core import case_export, live_session, rate_limiter as R, response_tripwire  # noqa: E402
from app.core.body_limit import BodyLimitMiddleware  # noqa: E402
from app.core.response_tripwire import ResponseTripwireMiddleware  # noqa: E402
from app.core.security import (  # noqa: E402
    EncryptionError, GcmChunkStreamCodec, GcmChunkStreamCodecV2, encrypt_chunk)
from app.core.transfer_admission import TransferAdmission  # noqa: E402
from app.core.true_end import TrueEndMiddleware  # noqa: E402
from app.services import download_stream as ds, vault_service  # noqa: E402
from app.services.vault_service import FileServiceError, VaultService  # noqa: E402

pytestmark = pytest.mark.unit

MIB = 1 << 20
RECORD, RECORDS = 5 * MIB, 4            # as a client that sends a file whole has it stored
SHORTER = MIB                           # as the web app does
LEFT = ds.WHOLE_BYTES + MIB // 2        # a piece not worth cutting, and what the server itself needs
VAULT = uuid.uuid4()


class World:
    """The routes that send a file, with one stored file and nothing else of a vault behind them."""

    def __init__(self, monkeypatch, tmp_path):
        self.root, self.over, self.said = tmp_path, False, []
        self.service = VaultService.__new__(VaultService)
        self.service.storage_path = tmp_path
        self.service._row_went = lambda *a: False
        self.kind = "standard"
        self.gate = TransferAdmission(limit=4, max_waiting=4, wait_seconds=5)
        db = SimpleNamespace(query=self._query, rollback=lambda: None, commit=lambda: None,
                             execute=lambda *a: SimpleNamespace(rowcount=1), get_bind=lambda: None)
        world = self

        class Service:
            def __init__(self, *_):
                pass

            def get_vault(self, *a, **k):
                return world.vault

            def open_download_stream(self, *a, **k):
                return world.open()

            def _open_stored_file(self, *a, **k):
                return world.open()

        class Session:
            def __init__(self, token):
                pass

            def ended(self):
                return world.over

            async def ended_off_loop(self):
                return world.over

            def ended_by_an_administrator(self, db):
                return False
        user = SimpleNamespace(id=uuid.uuid4(), username="uma")
        R._cb_record_success()
        for name, value in {
                "transfer_admission": self.gate, "VaultService": Service, "PermissionService": lambda db: object(),
                "AuditLogger": lambda db: SimpleNamespace(log_action=lambda **row: world.said.append(row)),
                "_vault_credential_fingerprint": lambda *a: None, "require_file_scope": lambda *a: None,
                "require_download_scope": lambda *a: None, "require_preview_scope": lambda *a: None,
                "_admitted_again": lambda *a, **k: (user, world.vault), "broadcast_event": lambda *a, **k: None,
                "get_client_ip": lambda request: "192.0.2.1", "_whose_download": lambda *a: {},
                "folder_ancestry": lambda *a: [], "_publiclink_resolve_live": lambda db, link: (world.vault, object()),
                "_bearer_credentials": lambda request: SimpleNamespace(credentials="t")}.items():
            monkeypatch.setattr(S, name, value)
        monkeypatch.setattr(S.note_link_policy, "public_file_links_enabled", lambda blob: True)
        monkeypatch.setattr(live_session, "DownloadSession", Session)
        monkeypatch.setattr(cr, "limit_statements", lambda db: None)
        monkeypatch.setattr(cr, "_open", lambda *a, **k: (None, SimpleNamespace(item=world.row), world.open()))
        store = {}
        monkeypatch.setattr(R.rate_limiter, "redis", SimpleNamespace(
            set=lambda key, value, ex=None, nx=False: store.__setitem__(key, value.encode()) or True,
            get=store.get, delete=lambda key: 1 if store.pop(key, None) is not None else 0), raising=False)
        monkeypatch.setattr(R.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 0, 0))

        async def signed_in(request):
            return await S._serve_file(VAULT, world.row.id, request, None, user, db, None,
                                       as_preview=request.url.path == "/preview", view_only_ok=False)

        async def link(request):
            token = "tok"
            world.link = SimpleNamespace(
                id=uuid.uuid4(), token_hash=S._publiclink_token_hash(token), revoked=False, expires_at=None,
                max_uses=None, use_count=1, download_count=0, bytes_served=0, target_type="file",
                target_file_id=world.row.id, target_folder_id=None)
            grant = S._publiclink_issue_grant(world.link.id, "192.0.2.1")
            return await S.download_public_link(token, world.row.id, request, db, x_download_grant=grant)

        def case(request):
            return cr.case_file_content(None, None, request, None, None, None)

        class Exported:
            """The stream of a case's export with one file in it, written as the real one writes it."""
            def __init__(self, *a, **k):
                self.gen = self.pieces()

            def pieces(self):
                sink = case_export._Sink()
                with zipfile.ZipFile(sink, "w") as archive:
                    with world.open() as download, archive.open("plan.bin", "w", force_zip64=True) as out:
                        for piece in download.pieces():
                            out.write(piece)
                            del piece
                            yield sink.take()
                yield sink.take()

            def __iter__(self):
                return self

            def __next__(self):
                if world.over:
                    raise case_export.Stopped("session_ended")
                return next(self.gen)

            def close(self):
                self.gen.close()
        monkeypatch.setattr(case_export, "ExportStream", Exported)
        monkeypatch.setattr(case_export, "claim", lambda *a, **k: (
            SimpleNamespace(number="7", id=1), SimpleNamespace(id=uuid.uuid4()), [], [], []))
        monkeypatch.setattr(S, "_current_session_hash", lambda request: "h")

        def export(request):
            return cr.fetch_case_export(uuid.uuid4(), uuid.uuid4(), request, None, user, db)

        async def ok(request):
            return PlainTextResponse("ok")
        app = Starlette(routes=[Route("/download", signed_in), Route("/preview", signed_in), Route("/link", link),
                                Route("/case", case), Route("/export", export), Route("/ok", ok)],
                        exception_handlers={Refused: lambda request, exc: PlainTextResponse(
                            str(exc.detail), status_code=exc.status_code, headers=exc.headers)})
        for layer in (BodyLimitMiddleware, ResponseTripwireMiddleware, S.SecurityHeadersMiddleware):
            app = layer(app)
        self.app = app

    def _query(self, model, *more):
        row = {S.PublicLink: getattr(self, "link", None), S.File: self.row}.get(model)
        asked = SimpleNamespace(first=lambda: row)
        asked.filter = lambda *a, **k: asked
        return asked

    def store(self, records=RECORDS, record=RECORD, kind="standard", last=None):
        """A file of so many records, as a vault stores it, or stored it once ("retained", and before that "oldest").
        The last may be another size."""
        self.kind = kind
        self.vault = SimpleNamespace(id=VAULT, type=kind, password_hash=None, room_id=None, owner_id=uuid.uuid4())
        file_id = uuid.uuid4()
        sizes = [record] * (records - 1) + [record if last is None else last]
        plain = [hashlib.shake_128(b"%d" % n).digest(1 << 16) * (size >> 16) + b"e" * (size & 0xffff)
                 for n, size in enumerate(sizes)]
        whole = b"".join(plain)
        if kind == "zero_knowledge":
            blob = whole
        elif kind == "oldest":
            blob = b"".join(encrypt_chunk(p) for p in plain)
        else:
            codec = (GcmChunkStreamCodecV2 if kind == "standard" else GcmChunkStreamCodec)(VAULT, file_id)
            blob = codec.header() + b"".join(codec.encrypt(p, n) for n, p in enumerate(plain))
            if kind == "standard":
                blob += codec.terminal()
            else:                       # the retained format, which has no terminal
                self.one_more = codec.encrypt(b"more", len(plain))
        (self.root / "stored").write_bytes(blob)
        self.row = SimpleNamespace(
            id=file_id, vault_id=VAULT, folder_id=None, size_bytes=len(whole), storage_path="stored",
            original_name="plan.bin", name="plan.bin", mime_type="application/octet-stream", content_mac="mac",
            password_hash=None, checksum_sha256=hashlib.sha256(whole).hexdigest())
        self.path = self.root / "stored"
        return whole

    def open(self):
        return self.service._open_stored_file(self.row, self.vault, self.row.id, whole=False)


@pytest.fixture
def world(monkeypatch, tmp_path):
    # An error written into the log has the source of every file it names read, and kept: megabytes of ours.
    monkeypatch.setattr(linecache, "updatecache", lambda *a, **k: [])
    return World(monkeypatch, tmp_path)


@contextlib.contextmanager
def _served(world, http="httptools"):
    with Server({"http": http, "timeout_graceful_shutdown": 1}, around=lambda _app: world.app) as server:
        with contextlib.closing(_ask(server, "/ok")) as c:
            assert _all(c).endswith(b"ok")          # what the first request of all loads is loaded
        yield server


def _ask(server, path, headers="", version="1.1"):
    """A client that has asked for ``path`` and has room for next to nothing."""
    c = socket.socket()
    c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    c.settimeout(20)
    c.connect(("127.0.0.1", server.port))
    c.sendall(f"GET {path} HTTP/{version}\r\nHost: localhost\r\nConnection: close\r\n{headers}\r\n".encode())
    return c


def _all(c):
    got = bytearray()
    with contextlib.suppress(ConnectionError):
        while more := c.recv(MIB):
            got += more
    return bytes(got)


def _finished(raw):
    """Whether a browser or curl takes the answer for a whole one, and its body."""
    head, _, body = raw.partition(b"\r\n\r\n")
    fields = dict(line.lower().split(b": ", 1) for line in head.split(b"\r\n")[1:])
    if b"content-length" in fields:
        return len(body) == int(fields[b"content-length"]), body
    if fields.get(b"transfer-encoding") == b"chunked":
        return body.endswith(b"0\r\n\r\n"), body
    return True, body               # ended by the end of the connection: nothing to tell by


def _settled(count, within=3.0):
    """The least ``count`` within so long: what is on its way out of use when the first look is taken."""
    end, least = time.monotonic() + within, count()
    while time.monotonic() < end and least > MIB // 2:
        time.sleep(0.05)
        least = min(least, count())
    return least


@contextlib.contextmanager
def _counting():
    """How many bytes more than now Python holds, with the look for objects that hold each other switched off."""
    gc.collect()
    gc.disable()
    tracemalloc.start(1)
    try:
        before = tracemalloc.get_traced_memory()[0]
        yield lambda: tracemalloc.get_traced_memory()[0] - before
    finally:
        tracemalloc.stop()
        gc.enable()
        gc.collect()


ROADS = {
    "a link": ("/link", "", "standard"),
    "signed in": ("/download", "", "standard"),
    "signed in, a range": ("/download", f"Range: bytes=100-{RECORD * RECORDS - 2}\r\n", "standard"),
    "signed in, continued": ("/download", f"Range: bytes={RECORD + 7}-\r\n", "standard"),
    "a preview": ("/preview", "", "standard"),
    "zero-knowledge": ("/download", "", "zero_knowledge"),
    "zero-knowledge, a range": ("/download", "Range: bytes=9-\r\n", "zero_knowledge"),
    "an auditor's view": ("/case", "", "standard"),
    "an auditor's view, a range": ("/case", "Range: bytes=9-\r\n", "standard"),
    "a case's export": ("/export", "", "standard"),
}


def _held(world, road, ends, first=0, record=RECORD):
    """What a client that takes the head, ``first`` bytes and then nothing has the server hold, and what is left once
    it ended."""
    path, headers, kind = ROADS[road]
    world.store(RECORD * RECORDS // record, record, kind)
    with _served(world) as server, _counting() as held:
        c = _ask(server, path, headers)
        with contextlib.closing(c):
            assert c.recv(15).startswith((b"HTTP/1.1 200", b"HTTP/1.1 206"))
            taken = 0
            while taken < first:
                taken += len(c.recv(MIB))
            time.sleep(0.4)
            standing = held()
            ends(world, server, c)
        left = _settled(held)
    return standing, left


@pytest.mark.parametrize("record", [RECORD, SHORTER], ids=["long records", "short records"])
@pytest.mark.parametrize("road", ROADS)
def test_the_record_that_went_out_is_let_go_of_before_the_next_is_read(world, road, record):
    """What is held at most while a client reads on: a record as it is stored and as it goes out, and not the one before
    as well. Mutations: what is stored cut by a copy; the record named by the reader, by the check of the whole file, by
    the body, by the archive; the one before kept for a range until the next is there."""
    path, headers, kind = ROADS[road]
    world.store(RECORD * RECORDS // record, record, kind)
    with _served(world) as server, _counting() as held:
        with contextlib.closing(_ask(server, path, headers)) as c:
            taken, into = 0, bytearray(65536)
            while taken < 2 * RECORD:
                taken += c.recv_into(into)
            tracemalloc.reset_peak()
            while c.recv_into(into):
                pass
            most = tracemalloc.get_traced_memory()[1] - tracemalloc.get_traced_memory()[0] + held()
    beside = MIB if headers else 0                          # a range goes in windows, a few of them on their way
    assert most < 2 * record + beside + MIB, f"{most:,} bytes at most"


def test_a_window_of_a_zero_knowledge_file_is_let_go_of_before_the_next_is_read():
    """Mutation: the reader's loop keeps its name."""
    before = []

    def read(size):
        before.append(held())
        return os.urandom(size) if len(before) < 4 else b""
    with _counting() as held:
        for window in vault_service._fixed_windows(SimpleNamespace(read=read)):
            assert len(window) == MIB
            del window
    assert len(before) == 4 and max(before) < MIB // 2, before


def _leaves(world, server, c):
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0" if os.name != "nt" else b"\1\0\0\0")
    c.close()


def _reads_on(world, server, c):
    _all(c)


def _place_asked_back(world, server, c):
    for mark in list(world.gate._downloads.values()):
        server.loop.call_soon_threadsafe(mark.reclaim.set)


def _session_ends(world, server, c):
    world.over = True
    _all(c)


def _file_goes(world, server, c):
    with open(world.path, "r+b") as f:
        f.write(os.urandom(world.path.stat().st_size))
    _all(c)


def _server_stops(world, server, c):
    """The process ends here. Python's own loop leaves what it had not sent yet with the connection it closed, which
    nobody else holds; the loop of a vault's server lets go of it."""
    server.stop()
    for connection in server.server.server_state.connections:
        if unsent := getattr(connection.transport, "_buffer", None):
            unsent.clear()


ENDS = {"it was read to its end": _reads_on, "its client left": _leaves, "its session ended": _session_ends,
        "the file went": _file_goes, "the server stopped": _server_stops}


@pytest.mark.parametrize("record", [RECORD, SHORTER], ids=["long records", "short records"])
@pytest.mark.parametrize("first", [0, RECORD + 2 * MIB], ids=["at its start", "further on"])
@pytest.mark.parametrize("road", ROADS)
def test_one_record_while_its_client_stands_and_none_once_it_left(world, road, first, record):
    """Mutations: a second record held back until the checksum is known; a range that keeps the record before; the
    first piece kept for the length of the answer; a body not closed; a file whose pieces are not closed; every part a
    view of its record; a record of 1 MiB sent uncut."""
    standing, left = _held(world, road, _leaves, first, record)
    beside = MIB if ROADS[road][1] else 0                   # a range goes in windows, a few of them on their way
    assert standing < record + beside + MIB, f"{standing:,} bytes while it stands"
    assert left < LEFT, f"{left:,} bytes are still held"


@pytest.mark.parametrize("end", ENDS)
@pytest.mark.parametrize("road", ["a link", "signed in", "signed in, a range", "zero-knowledge", "an auditor's view",
                                  "a case's export"])
def test_nothing_is_held_however_it_ended(world, road, end):
    _standing, left = _held(world, road, ENDS[end])
    assert left < LEFT, f"{left:,} bytes are still held"
    assert not world.gate.stats()["in_flight"], "its place was not given back"


def test_nothing_is_held_once_a_links_place_was_asked_back(world):
    _standing, left = _held(world, "a link", _place_asked_back)
    assert left < LEFT, f"{left:,} bytes are still held"
    assert not world.gate.stats()["in_flight"] and world.said[-1]["details"]["outcome"] == "reclaimed_idle"


@pytest.mark.parametrize("path", ["/link", "/download", "/export"])
def test_nothing_is_held_wherever_the_body_was_when_its_client_left(world, path):
    """The client leaves after so many parts and so many turns of the loop: as a part is sent, as the next record is
    read, and as the body asks between two pieces whether it goes on. Mutations: the piece still named by the body an
    error came through; what was given out not closed with the file."""
    world.store(record=RECORD, records=2)
    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1", "method": "GET",
             "path": path, "raw_path": path.encode(), "query_string": b"", "headers": [], "scheme": "http",
             "server": ("localhost", 80), "client": ("192.0.2.1", 1), "root_path": ""}

    async def go(parts, turns, held=lambda: 0, before=0):
        gone, there, asked, sent = asyncio.Event(), asyncio.Event(), [], []

        async def leaves():
            await there.wait()
            for _ in range(turns):
                await asyncio.sleep(0)
            gone.set()

        async def receive():
            if asked:
                await gone.wait()
                return {"type": "http.disconnect"}
            asked.append(1)
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            if message.get("body"):
                sent.append(len(message["body"]))
            if len(sent) >= parts:
                there.set()
        leaving = asyncio.ensure_future(leaves())
        await world.app(scope, receive, send)
        for _ in range(100):            # what is on its way out of use as the answer ends
            left = held()
            if left - before < MIB:
                break
            await asyncio.sleep(0.005)
        there.set()
        await leaving
        return sent, left
    whole, _ = run_coroutine(go(10_000, 0))
    assert sum(whole) >= 2 * RECORD
    half, cut = len(whole) // 2, 0
    with _counting() as held:
        for parts in (0, 1, half - 1, half, half + 1, len(whole) - 1):
            for turns in (*range(8), 50, 500):
                before = held()
                sent, left = run_coroutine(go(parts, turns, held, before))
                assert left - before < MIB, f"{left - before:,} bytes are still held: {parts} parts, {turns} turns"
                cut += 0 < sum(sent) < 2 * RECORD
    assert cut > 20, "no client left half way"


@pytest.mark.parametrize("path", ["/link", "/download", "/preview", "/case", "/export"])
def test_a_client_that_leaves_while_the_server_waits_for_it_breaks_nothing(world, monkeypatch, path):
    """The client's buffer is full at a part, and it leaves: heard so many turns of the loop before or after the part
    that waited has gone. Between the body and the server are two of the framework's middlewares, as in the vault, each
    with a task that may still be looking at a part when the body has ended. Mutation: the sending's own task not made
    to let go."""
    # In the vault the decoy filter lets each of these addresses through unread.
    monkeypatch.setattr(response_tripwire, "exemption_for", lambda *a: response_tripwire.EXEMPT[0])
    world.store(record=RECORD, records=2)

    async def passes(request, call_next):
        return await call_next(request)
    app = TrueEndMiddleware(world.app, dispatch=passes)
    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1", "method": "GET",
             "path": path, "raw_path": path.encode(), "query_string": b"", "headers": [], "scheme": "http",
             "server": ("localhost", 80), "client": ("192.0.2.1", 1), "root_path": ""}

    async def go(part, turns, held=lambda: 0):
        gone, room, asked, sent = asyncio.Event(), asyncio.Event(), [], []

        async def leaves():
            for _ in range(20):
                await asyncio.sleep(0)
            (gone if turns >= 0 else room).set()
            for _ in range(abs(turns)):
                await asyncio.sleep(0)
            gone.set()
            room.set()

        async def receive():
            if asked:
                await gone.wait()
                return {"type": "http.disconnect"}
            asked.append(1)
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            if message.get("body") and not gone.is_set():
                sent.append(len(message["body"]))
                if len(sent) == part:
                    leaving.append(asyncio.ensure_future(leaves()))
                    await room.wait()
        leaving, before, wrong = [], held(), None
        try:
            await app(scope, receive, send)
        except Exception as e:  # noqa: BLE001 - what the server would write into its log
            wrong = repr(e)
        await asyncio.gather(*leaving)
        for _ in range(60):
            left = held() - before
            if left < MIB // 3:
                break
            await asyncio.sleep(0.005)
        return wrong, left, sum(sent)
    run_coroutine(go(3, 0))
    half_way = 0
    with _counting() as held:
        for part in range(1, 7):
            for turns in range(-14, 15):
                wrong, left, sent = run_coroutine(go(part, turns, held))
                assert wrong is None, f"{wrong}: at part {part}, {turns} turns"
                assert left < MIB // 3, f"{left:,} bytes are still held: at part {part}, {turns} turns"
                half_way += sent < 2 * RECORD
    assert half_way > 100, "no client left half way"


def test_an_export_left_while_a_piece_is_being_read_is_ended_there(world, monkeypatch):
    """Its end is what records it as broken off. Mutation: the end waited for without a shield."""
    reading, ended = threading.Event(), []

    class Parts:
        def __init__(self, *a, **k):
            self.pieces = iter([b"head"])

        def __iter__(self):
            return self

        def __next__(self):
            for piece in self.pieces:
                return piece
            reading.set()
            time.sleep(0.2)
            return b"the next one"

        def close(self):
            ended.append(1)
    monkeypatch.setattr(case_export, "ExportStream", Parts)
    monkeypatch.setattr(cr, "_stream_sessions", lambda db: None)

    async def go():
        async def receive():
            while not reading.is_set():
                await asyncio.sleep(0.005)
            return {"type": "http.disconnect"}

        async def send(message):
            pass
        answer = await run_in_threadpool(
            cr.fetch_case_export, uuid.uuid4(), uuid.uuid4(),
            S.StarletteRequest({"type": "http", "method": "GET", "path": "/export", "headers": [],
                                "query_string": b"", "client": ("192.0.2.1", 1)}),
            None, SimpleNamespace(id=1), SimpleNamespace(rollback=lambda: None, execute=lambda *a, **k: None))
        await answer({"type": "http", "asgi": {"spec_version": "2.3"}}, receive, send)
    run_coroutine(go())
    assert ended == [1]


def test_a_file_open_over_sftp_holds_nothing_once_it_is_closed(world):
    """Its reader keeps two records for the next range, and lets go of them with the file."""
    from app.sftp.sftp_server import VaultSFTPHandle
    world.store()
    with _counting() as held:
        handle = VaultSFTPHandle(0)
        handle.reader = world.service._open_random(world.row, world.vault, world.row.id)
        for at in (0, RECORD, 2 * RECORD):
            assert len(handle.read(at, 32_768)) == 32_768
        assert held() < 2 * RECORD + 2 * MIB
        handle.close()
        assert held() < MIB, "the closed file is still held"


# --------------------------------------------------------------------------- what goes out is what was stored

SMALL, MANY = 100_000, 5                    # so many records of so many bytes, all but the last


def _flip(world, at):
    with open(world.path, "r+b") as f:
        f.seek(at, 0 if at >= 0 else 2)
        was = f.read(1)
        f.seek(at, 0 if at >= 0 else 2)
        f.write(bytes([was[0] ^ 1]))


def _cut(world, records=None):
    size = world.path.stat().st_size
    os.truncate(world.path, size - (SMALL + 32 if records else 1000))


def _longer(world):
    with open(world.path, "ab") as f:
        f.write(getattr(world, "one_more", b"more"))


HARM = {
    "at its beginning": lambda w: _flip(w, 5000), "in its middle": lambda w: _flip(w, 250_000),
    "near its end": lambda w: _flip(w, -5000), "cut in a record": _cut, "cut by a record": lambda w: _cut(w, True),
    "longer": _longer, "another file's checksum": lambda w: setattr(w.row, "checksum_sha256", "0" * 64),
}
WHOLE = {"a link": "/link", "signed in": "/download", "a preview": "/preview", "an auditor's view": "/case"}


@pytest.mark.parametrize("http", ["httptools", "h11"])
@pytest.mark.parametrize("version", ["1.1", "1.0"])
@pytest.mark.parametrize("path", WHOLE.values(), ids=WHOLE)
def test_a_wrong_file_never_looks_finished(world, path, version, http):
    """Read whole, in each format a file is stored in. Mutations: nothing held back; a piece after the promised length
    let through; the checksum compared after the last piece."""
    with _served(world, http) as server:
        for kind in ("standard", "retained", "zero_knowledge"):
            for records, last in ((MANY, SMALL), (MANY, 10), (1, SMALL)):
                for harm in (None, *HARM):
                    whole = world.store(records, SMALL, kind, last)
                    if harm:
                        if records == 1 and harm in ("in its middle", "cut by a record"):
                            continue
                        HARM[harm](world)
                    with contextlib.closing(_ask(server, path, version=version)) as c:
                        raw = _all(c)
                    finished, body = _finished(raw)
                    if raw.startswith(b"HTTP/1.1 200"):
                        assert b"content-length: " in raw.partition(b"\r\n\r\n")[0].lower(), "no length was promised"
                        assert finished is (harm is None), (kind, records, last, harm)
                        assert whole.startswith(body) or harm, (kind, records, last)
                    else:
                        assert harm and raw.split(b" ", 2)[1] in (b"404", b"500"), (kind, records, last, harm, raw[:80])


def test_a_file_of_long_records_arrives_as_it_was_stored(world):
    """Its records go out in views and copies, through the middlewares, to a client that takes a little at a time and to
    one that takes all."""
    whole = world.store(3, RECORD, last=RECORD // 2 + 7)
    with _served(world) as server:
        for path in WHOLE.values():
            for slow in (False, True):
                with contextlib.closing(_ask(server, path)) as c:
                    got = bytearray()
                    while more := c.recv(100_000 if slow else MIB):
                        got += more
                        if slow and len(got) % 7 == 0:
                            time.sleep(0.001)
                finished, body = _finished(bytes(got))
                assert finished and body == whole, path


@pytest.mark.parametrize("path", ["/download", "/case"])
@pytest.mark.parametrize("wanted", ["150000-", "150000-249999"], ids=["to its end", "stopping before it"])
def test_a_range_of_a_wrong_file_is_right_or_not_finished(world, path, wanted):
    """Every record it touches authenticates. A zero-knowledge file's bytes are checked by the browser that asked."""
    with _served(world) as server:
        for kind in ("standard", "retained"):
            for harm in (None, *HARM):
                whole = world.store(MANY, SMALL, kind)
                if harm:
                    HARM[harm](world)
                with contextlib.closing(_ask(server, path, f"Range: bytes={wanted}\r\n")) as c:
                    raw = _all(c)
                finished, body = _finished(raw)
                first, _, last = wanted.partition("-")
                asked = whole[int(first):int(last) + 1 if last else None]
                if raw.startswith(b"HTTP/1.1 206"):
                    assert body == asked if finished else asked.startswith(body), (kind, harm)
                    assert finished or harm, kind
                elif raw.startswith(b"HTTP/1.1 200"):           # not offered in ranges: the whole file, its checksum
                    assert harm and not finished, (kind, harm)
                else:
                    assert harm and raw.split(b" ", 2)[1] in (b"404", b"500"), (kind, harm, raw[:80])


def test_an_export_that_breaks_off_has_no_last_chunk(world):
    """The one answer without a length."""
    with _served(world) as server:
        for harm in (None, "at its beginning", "near its end"):
            world.store(MANY, SMALL)
            if harm:
                HARM[harm](world)
            with contextlib.closing(_ask(server, "/export")) as c:
                raw = _all(c)
            assert b"transfer-encoding: chunked" in raw.partition(b"\r\n\r\n")[0].lower()
            assert _finished(raw)[0] is (harm is None), harm


# --------------------------------------------------------------------------- the pieces themselves

def _checksum(pieces):
    return hashlib.sha256(b"".join(pieces)).hexdigest()


def test_a_piece_goes_out_as_it_is_read_until_one_would_keep_the_promise():
    read = []

    def pieces():
        for piece in (b"aaa", b"", b"bbb", b"c", b""):
            read.append(piece)
            yield piece
    out = ds.verified_stream(pieces(), _checksum([b"aaabbbc"]), 7)
    assert next(out) == b"aaa" and read == [b"aaa"], "it was held back though more is owed"
    assert next(out) == b"bbb" and read == [b"aaa", b"", b"bbb"]
    assert next(out) == b"c" and len(read) == 5, "it went out before the checksum was compared"
    assert next(out, None) is None


@pytest.mark.parametrize("pieces, promised, gone", [
    ([b"aaa", b"bbb"], 6, [b"aaa"]), ([b"aaa"], 3, []), ([b"aaa", b"b", b""], 4, [b"aaa"]), ([], 0, [])])
def test_what_would_keep_the_promise_waits_for_the_checksum(pieces, promised, gone):
    out, got = ds.verified_stream(iter(pieces), "0" * 64, promised), []
    with pytest.raises(ds.ChecksumMismatch):
        for piece in out:
            got.append(piece)
    assert got == gone


def test_a_file_longer_than_promised_does_not_go_out_up_to_its_promise():
    """Its checksum may well be that of all its bytes. Mutation: the piece held back sent once another comes."""
    pieces, got = [b"aaa", b"bbb", b"ccc"], []
    with pytest.raises(ds.ChecksumMismatch):
        for piece in ds.verified_stream(iter(pieces), _checksum(pieces), 6):
            got.append(piece)
    assert got == [b"aaa"]


@pytest.mark.parametrize("pieces, promised, gone", [
    ([b"aaa", b"bbb"], 5, [b"aaa"]), ([b"aaa"], 2, []), ([b"aaa"], 0, [])])
def test_a_last_piece_longer_than_what_is_owed_does_not_go_out(pieces, promised, gone):
    """The server stops at the promised length, where it would look like all there is. Mutation: only a further piece
    refused."""
    out, got = ds.verified_stream(iter(pieces), _checksum(pieces), promised), []
    with pytest.raises(ds.ChecksumMismatch):
        for piece in out:
            got.append(piece)
    assert got == gone


@pytest.mark.parametrize("path", WHOLE.values(), ids=WHOLE)
def test_a_file_recorded_as_shorter_than_it_is_never_looks_finished(world, path):
    """In the oldest form the length is only the recorded one, and the checksum is right: that of all its bytes.
    Mutations: the last piece let through beyond the promise; a file recorded as empty looked at without its length."""
    with _served(world) as server:
        for records, short in ((MANY, 0), (MANY, 10), (MANY, SMALL), (MANY, SMALL + 10), (1, 10), (1, SMALL)):
            whole = world.store(records, SMALL, "oldest")
            world.row.size_bytes -= short
            with contextlib.closing(_ask(server, path)) as c:
                raw = _all(c)
            finished, body = _finished(raw)
            good = raw.startswith(b"HTTP/1.1 200") and finished
            assert good is (short == 0) and (body == whole or not good), (records, short, raw[:60], len(body))


def test_a_copy_still_gets_whole_records(world):
    """It writes a record for each piece it is given."""
    world.store(3, RECORD, last=7)
    with world.open() as download:
        assert [len(piece) for piece in download.chunks()] == [RECORD, RECORD, 7]


@pytest.mark.parametrize("size", [None, ds.PART_BYTES])
def test_what_is_on_the_way_when_the_next_piece_is_read_are_copies(size):
    """And all before it are views, which copy nothing."""
    for long in (ds.WHOLE_BYTES + 5, RECORD, RECORD + 5):
        piece = os.urandom(long)
        parts = list(ds.in_parts(piece, size))
        assert b"".join(parts) == piece
        views, copies = parts[:-ds.ON_THE_WAY], parts[-ds.ON_THE_WAY:]
        assert [(type(part), len(part)) for part in copies] == [(bytes, ds.PART_BYTES)] * ds.ON_THE_WAY
        assert views and all(part.obj is piece and 0 < len(part) <= (size or long) for part in views)
        assert size or len(views) == 1
    short = os.urandom(size or ds.WHOLE_BYTES)
    assert [part is short for part in ds.in_parts(short, size)] == [True]


def test_no_part_is_longer_than_was_asked_for():
    for size in (7, ds.PART_BYTES):
        for long in (size + 1, 2 * size, 3 * size, 3 * size + 1, 9 * size - 1):
            piece = os.urandom(long)
            parts = list(ds.in_parts(piece, size))
            assert b"".join(parts) == piece and max(map(len, parts)) <= size and min(map(len, parts)) > 0


def test_a_view_stays_readable_where_the_sending_ended_half_way():
    """A middleware that was given it may look at it some turns after the body was closed. Mutation: the view released
    there."""
    piece = os.urandom(RECORD)
    parts = ds.in_parts(piece)
    view = next(parts)
    parts.close()
    assert view == piece[:RECORD - ds.ON_THE_WAY * ds.PART_BYTES]


@pytest.mark.parametrize("how", ["itself", "its context", "its cause", "a group", "a cause's context"])
def test_an_error_that_is_passed_on_holds_nothing_of_what_it_came_through(how):
    """Neither do those it came from. Mutations: its frames kept; those of its context, cause or parts."""
    def reads():
        record = os.urandom(RECORD)
        raise EncryptionError(len(record))

    def fails():
        if how == "a group":
            both = []
            for one in (reads, lambda: int("no number")):
                try:
                    one()
                except Exception as e:  # noqa: BLE001 - raised below, with the other
                    both.append(e)
            raise ExceptionGroup("both", both)      # out of the handling: neither is its context
        try:
            reads()
        except EncryptionError as first:
            if how == "itself":
                raise
            if how == "its context":
                raise OSError("while it was handled")
            if how == "its cause":
                raise OSError("from it") from first
            try:
                raise OSError("while it was handled")
            except OSError as second:
                raise ValueError("from that") from second
    with _counting() as held:
        try:
            with ds.letting_go():
                fails()
        except Exception as e:  # noqa: BLE001 - kept, as a log or a task keeps it
            kept = e
        assert held() < MIB, "what it was reading is still held"
        assert kept.__traceback__ is not None


@pytest.mark.parametrize("kind", ["oldest", "zero_knowledge"])
def test_a_file_that_cannot_be_read_at_all_fails_before_there_is_an_answer(world, monkeypatch, kind):
    """A file in the format of today is looked through before; of these two the first piece is read. Mutation: it is
    read only once the answer has begun."""
    world.store(2, SMALL, kind)
    if kind == "oldest":
        _flip(world, 5000)
    else:
        def unreadable(handle):
            raise OSError("the disk")
            yield
        monkeypatch.setattr(vault_service, "_fixed_windows", unreadable)
    with pytest.raises((OSError, FileServiceError)):
        world.open()


@pytest.mark.parametrize("path", ["/download", "/case"])
def test_a_range_that_is_the_whole_file_is_answered_as_the_whole_file(world, path):
    """So its checksum is compared, which that of a range is not. Mutation: answered as a range."""
    with _served(world) as server:
        for harm in (None, "another file's checksum"):
            whole = world.store(MANY, SMALL)
            if harm:
                HARM[harm](world)
            for wanted in ("0-", f"0-{len(whole) - 1}"):
                with contextlib.closing(_ask(server, path, f"Range: bytes={wanted}\r\n")) as c:
                    raw = _all(c)
                assert raw.startswith(b"HTTP/1.1 200") and _finished(raw)[0] is (harm is None), (wanted, harm)


def test_a_body_is_closed_to_its_end_when_its_client_left():
    """What it does as it ends may have to be waited for, and the task it stands in has been ended. Mutation: its
    closing not shielded."""
    ended = []

    async def body():
        try:
            while True:
                yield b"a part"
        finally:
            await asyncio.sleep(0.01)
            ended.append("closed")

    async def go():
        there = asyncio.Event()

        async def receive():
            await there.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            if message.get("body"):
                there.set()
                await asyncio.sleep(0)
        answer = S._ClosingStreamingResponse(body(), on_close=lambda: ended.append("on_close"))
        with anyio.CancelScope() as scope:
            async def asked():
                await there.wait()
                scope.cancel()
            ends = asyncio.ensure_future(asked())
            await answer({"type": "http", "asgi": {"spec_version": "2.3"}}, receive, send)
        await ends
    run_coroutine(go())
    assert ended == ["closed", "on_close"]


def test_the_first_piece_is_read_at_once_and_not_kept():
    with pytest.raises(EncryptionError):
        ds.begun(_fails())
    assert list(ds.begun(iter(()))) == []
    assert list(ds.begun([b"a", b"b"])) == [b"a", b"b"]
    with _counting() as held:
        pieces = ds.begun(os.urandom(RECORD) for _ in range(3))
        next(pieces)
        next(pieces)
        assert held() < RECORD + MIB, "the first is still held"


def _fails():
    raise EncryptionError("the first record")
    yield


def test_a_closed_file_holds_nothing_and_reads_nothing(world):
    world.store()
    with _counting() as held:
        download = world.open()
        out = download.going_out()
        assert len(next(out)) == RECORD and len(download.read_range(RECORD, 10)) == 10
        download.close()
        del out
        assert held() < MIB, "the file lets go only once it is collected"
        with pytest.raises(EncryptionError):
            download.read_range(0, 10)
        assert download.read_range is not None          # whether ranges are offered is asked of it
        download.close()


def test_a_body_that_never_began_gives_back_what_it_was_given(world):
    """A client gone before the head went out: the body's own end is never reached."""
    world.store()

    async def go():
        request = S.StarletteRequest({"type": "http", "method": "GET", "path": "/download", "headers": [],
                                      "query_string": b"", "client": ("192.0.2.1", 1)})
        answer = await S._serve_file(VAULT, world.row.id, request, None, SimpleNamespace(id=1, username="uma"),
                                     SimpleNamespace(query=world._query, rollback=lambda: None), None,
                                     as_preview=False, view_only_ok=False)
        assert world.gate.stats()["in_flight"] == 1

        async def gone(message):
            raise OSError("the client has gone")
        with pytest.raises(Exception):
            await answer({"type": "http", "asgi": {"spec_version": "2.4"}}, None, gone)
        assert world.gate.stats()["in_flight"] == 0
    run_coroutine(go())
