"""One file, or piped text, sent to an upload link with one command of curl: POST /u/TOKEN (app/core/link_terminal.py).

The form is read as it arrives, so the first half holds the reader (FormFile) against forms as curl writes them, cut at
every byte, and against forms that are something else. The second half runs the route: the link is checked before the
form is read, no database connection is held while it arrives, every step is the upload page's own function, and an
upload that ended early leaves neither a reservation nor a row nor a piece.

tests/test_api_link_terminal_upload.py does the same with the real curl against a running vault.
"""
import asyncio
import random
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from starlette.requests import ClientDisconnect

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _link_terminal import Redis, Request, Untouched, basic, line  # noqa: E402
from _pieces_removed import to_the_end  # noqa: E402
from test_account_entitlements import _make, _settings, links, SWITCHES  # noqa: E402,F401
from test_account_limits_enforcement import people  # noqa: E402,F401
from test_host_accounts import world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import body_limit, link_terminal, models as m, surfaces  # noqa: E402
from app.core import rate_limiter as R  # noqa: E402
from app.core.link_terminal import FormFile, Refused  # noqa: E402

pytestmark = pytest.mark.unit

RIGHT = "the-right-1"
EDGE = "------------------------d74496d66958873e"
UNREADABLE = "The upload could not be read. Nothing was stored."


def form(content=b"hello", filename='; filename="report.pdf"', name="file", extra=b"", before=b"", after=b"",
         edge=EDGE):
    """The body curl sends for ``-F file=@report.pdf``, and its headers."""
    body = (before + f'--{edge}\r\nContent-Disposition: form-data; name="{name}"'.encode() + filename.encode()
            + b"\r\nContent-Type: application/octet-stream\r\n" + extra + b"\r\n" + content
            + f"\r\n--{edge}--\r\n".encode() + after)
    return body, {"content-type": f"multipart/form-data; boundary={edge}", "content-length": str(len(body))}


def read(body, headers, cut=None, piece=None):
    """What FormFile makes of it: (name, size, the bytes read in pieces of ``piece``)."""
    each = cut or len(body)
    parts = body if isinstance(body, list) else [body[i:i + each] for i in range(0, len(body), each)]

    async def go():
        file = FormFile(Request(headers=headers).headers, Request(parts).stream())
        await file.open()
        pieces, left = [], file.size
        while left:
            length = min(piece or left, left)
            pieces.append(b"".join([part async for part in file.piece(length)]))
            assert len(pieces[-1]) == length
            left -= length
        await file.end()
        return file.name, file.size, pieces
    return run_coroutine(go())


def refused(body, headers, **kw):
    with pytest.raises(Refused) as answer:
        read(body, headers, **kw)
    return answer.value.status_code, answer.value.detail


# --------------------------------------------------------------------------- the form, as curl sends it

@pytest.mark.parametrize("cut", [None, 1, 2, 7, 64, 200])
def test_a_file_comes_out_whole_however_it_arrives(cut):
    # Bytes that look like the form's own lines, and like the start of its boundary, are the file's.
    content = (b"\r\n--" + EDGE.encode()[:-1] + b"\r\n--\r\n\r\n" + bytes(range(256))) * 3 + b"\r\n--"
    name, size, pieces = read(*form(content), cut=cut, piece=100)
    assert (name, size, b"".join(pieces)) == ("report.pdf", len(content), content)


def test_a_file_comes_out_whole_when_cut_anywhere():
    chance = random.Random(7)
    for _ in range(60):
        content = bytes(chance.choice(b"\r\n-abc") for _ in range(chance.randrange(1, 400)))
        body, headers = form(content)
        cuts = sorted(chance.sample(range(1, len(body)), k=min(9, len(body) - 1)))
        parts = [body[a:b] for a, b in zip([0, *cuts], [*cuts, len(body)])]
        assert b"".join(read(parts, headers, piece=chance.randrange(1, 90))[2]) == content


@pytest.mark.parametrize("filename, name", [
    ('; filename="report.pdf"', "report.pdf"), ('; filename="Ετήσια έκθεση 2026.pdf"', "Ετήσια έκθεση 2026.pdf"),
    ('; filename="a, b; c.pdf"', "a, b; c.pdf"), ('; filename="-"', None), ('; filename=""', None),
    ('; filename="note.txt"', "note.txt"), ("; filename=\"a%22b.txt\"", "a%22b.txt")])
def test_the_name_is_the_one_curl_sends_and_none_for_piped_text(filename, name):
    assert read(*form(filename=filename))[0] == name


def test_text_without_a_name_gets_the_time_it_came():
    assert link_terminal.name_for_text(datetime(2026, 12, 22, 15, 30, 59)) == "text-20261222-1530.txt"


@pytest.mark.parametrize("n, said", [(1, "1 byte"), (214, "214 bytes"), (1023, "1023 bytes"), (1024, "1.0 KB"),
                                     (1258291, "1.2 MB"), (300 * 1024 ** 2, "300.0 MB"), (1024 ** 3, "1.0 GB")])
def test_the_size_is_written_as_people_read_it(n, said):
    assert link_terminal.human_size(n) == said


# --------------------------------------------------------------------------- a form that is something else

def test_what_is_not_the_one_file_is_refused_in_a_line_that_helps():
    help_line = "Send a file like this: -F file=@report.pdf"
    body, headers = form()
    for kind in (None, "text/plain", "application/x-www-form-urlencoded", "multipart/form-data",
                 f"multipart/mixed; boundary={EDGE}"):
        status, said = refused(body, {**headers, "content-type": kind} if kind else {"content-length": "10"})
        assert status == 400 and said.startswith(help_line), kind
    assert refused(*form(name="upload"))[1].startswith(help_line)
    assert refused(*form(content=b"report.pdf", filename="")) == \
        (400, "Put an @ before the file name: -F file=@report.pdf")
    assert refused(*form(content=b"")) == (400, "The file is empty. Nothing was stored.")
    assert refused(body, {"content-type": headers["content-type"]}) == \
        (411, "The size is not known. Send a file, or pipe text with file=@-")
    assert refused(*form(extra=b"Content-Transfer-Encoding: base64\r\n"))[0] == 400


@pytest.mark.parametrize("cut", [None, 1, 50])
def test_two_files_are_refused_whichever_is_read_first(cut):
    second = (f'\r\n--{EDGE}\r\nContent-Disposition: form-data; name="file"; filename="b.txt"\r\n'
              "Content-Type: text/plain\r\n\r\n").encode()
    assert refused(*form(content=b"first" + second + b"second"), cut=cut) == \
        (400, "One file for each command. Nothing was stored.")


@pytest.mark.parametrize("cut", [None, 1])
def test_a_form_that_is_not_whole_or_holds_more_is_refused(cut):
    body, headers = form(b"x" * 500)
    said = (400, UNREADABLE)
    assert refused(body[:300], headers, cut=cut) == said                      # it stopped in the file
    assert refused(body[:-10], headers, cut=cut) == said                      # it stopped in the closing line
    assert refused(body[:40], headers, cut=cut) == said                       # it stopped before the file
    assert refused(*form(b"x" * 500, before=b"hello\r\n"), cut=cut) == said   # something before the file
    assert refused(*form(b"x" * 500, after=b"more"), cut=cut) == said         # something after it
    longer = {**headers, "content-length": str(len(body) + 5)}
    shorter = {**headers, "content-length": str(len(body) - 5)}
    assert refused(body, longer, cut=cut) == said and refused(body, shorter, cut=cut) == said
    assert refused(b"--" + EDGE.encode() + b"\r\n" + b"x: y\r\n" * 5000, headers, cut=cut or 1000) == said


@pytest.mark.parametrize("cut", [None, 1, 1000])
def test_a_file_full_of_the_forms_own_line_never_reaches_the_parser(cut, monkeypatch):
    """The parser calls back for each of them, on the loop that answers everybody: a sender who chose both the boundary
    and the file could hold up every other request. A second one is refused before the parser sees it."""
    seen, write = [], link_terminal.MultipartParser.write

    def counted(self, data):
        seen.append(data)
        return write(self, data)
    monkeypatch.setattr(link_terminal.MultipartParser, "write", counted)
    edge = "a" * 16
    body, headers = form(f"\r\n--{edge}-".encode() * 5000, edge=edge)
    assert refused(body, headers, cut=cut)[0] == 400
    assert b"".join(seen).count(f"\r\n--{edge}".encode()) <= 1


@pytest.mark.parametrize("length, taken", [(1, False), (15, False), (16, True), (70, True), (71, False)])
def test_a_boundary_is_as_long_as_a_real_one(length, taken):
    sent = form(edge="b" * length)
    if taken:
        assert read(*sent)[2] == [b"hello"]
    else:
        assert refused(*sent) == (400, "Send a file like this: -F file=@report.pdf")


def test_nothing_is_read_past_a_form_that_begins_wrong():
    """Refused at its first bytes, before space is set aside for it: lines before the file's own part, which the parser
    itself would step over, and headers without an end, which are not collected in memory."""
    taken = []

    def more(content):
        def part():
            taken.append(1)
            return content
        return part
    body, headers = form(b"x" * 500, before=b"\r\n\r\n")
    assert refused([body[:9], more(body[9:])], headers) == (400, UNREADABLE) and taken == []
    begins = f"--{EDGE}\r\n".encode() + b"x: y\r\n" * 1500
    assert len(begins) > link_terminal.HEAD_MAX
    assert refused([begins, more(b"x: y\r\n" * 1000), more(b"\r\n")], headers) == (400, UNREADABLE) and taken == []


def test_a_name_that_is_not_utf8_is_refused():
    body, headers = form(filename='; filename="r\xe9sum\xe9.pdf"')
    body = body.replace("r\xe9sum\xe9".encode(), "r\xe9sum\xe9".encode("latin-1"))
    headers["content-length"] = str(len(body))
    status, said = refused(body, headers)
    assert status == 400 and "name" in said


def test_more_than_one_command_may_send_is_refused_at_the_files_first_byte():
    body, headers = form(b"x")
    taken = []

    def rest():
        taken.append(1)
        return b"x" * 1000
    headers["content-length"] = str(len(body) + link_terminal.MAX_FILE)
    assert refused([body[:body.index(b"\r\n\r\n") + 4], rest], headers) == \
        (413, "Too large for one command (1 GB). Use the page: open the link in a browser.")
    assert taken == []


def test_a_sender_that_says_nothing_is_given_up(monkeypatch):
    monkeypatch.setattr(link_terminal, "SILENCE_SECONDS", 0.05)
    body, headers = form(b"x" * 500)

    async def go():
        async def stream():
            yield body[:300]
            await asyncio.sleep(30)
        file = FormFile(Request(headers=headers).headers, stream())
        await file.open()
        return [part async for part in file.piece(file.size)]
    with pytest.raises(Refused) as gave_up:
        run_coroutine(go())
    assert gave_up.value.status_code == 408


# --------------------------------------------------------------------------- the route

@pytest.fixture
def upload(links, monkeypatch, tmp_path):  # noqa: F811
    """``upload(token, body, headers)``: the route's answer, with the real checks and rows of an upload link. What
    stores a piece and what ends the upload are stand-ins: they need PostgreSQL, and are the page's own."""
    R._cb_record_success()
    staging = tmp_path / "staging"
    staging.mkdir()
    redis = Redis()
    monkeypatch.setattr(R.rate_limiter, "redis", redis, raising=False)
    monkeypatch.setattr(api, "get_client_ip", lambda request: getattr(request, "address", "192.0.2.10"))

    async def hash_or_check(fn, secret, hashed=None):
        return "a-hash" if hashed is None else secret == RIGHT
    monkeypatch.setattr(api, "_hash_off_the_loop", hash_or_check)
    monkeypatch.setattr(api, "_upload_session_dir", lambda service, sid: staging / sid)
    w = links.w
    pieces, finished, audit = [], [], []

    async def store(token, session_id, index, stream, declared, db):
        data = b"".join([part async for part in stream])
        (staging / str(session_id) / f"chunk_{index:06d}").write_bytes(data)
        pieces.append((index, declared, len(data)))
        if store.fails:
            raise store.fails
        return {}
    store.fails = None

    async def finish(token, session_id, request, db, via=None):
        finished.append(via)
        if finish.fails:
            raise finish.fails.pop(0)
        sdir = staging / str(session_id)
        finish.bytes = b"".join(p.read_bytes() for p in sorted(sdir.iterdir()))
        size = db.get(m.ChunkedUploadSession, session_id).total_size
        api._receiver_refund_upload(db, db.query(m.ReceiverUploadSession).one().receiver_id, session_id, size)
        return {"size": size, "reference": "7F3A2B1C"}
    finish.fails, finish.bytes = [], None
    monkeypatch.setattr(api, "_receiver_store_piece", store)
    monkeypatch.setattr(api, "_receiver_finish", finish)

    class Audit:
        def __init__(self, db):
            pass

        def log_action(self, **row):
            audit.append(row)
    monkeypatch.setattr(api, "AuditLogger", Audit)

    def call(token, body=None, headers=None, sent=None, **kw):
        if sent is None:
            sent, made = form() if body is None else body
            headers = {**made, **(headers or {})}
        call.request = Request(sent, headers, **kw)
        with w.factory() as db:
            call.db = db
            return run_coroutine(to_the_end(api.upload_from_a_terminal(token, call.request, db)))

    def left():
        """What an upload left: (reserved bytes, sessions, bindings, staged folders)."""
        with w.factory() as db:
            return (db.query(m.Receiver).one().reserved_bytes, db.query(m.ChunkedUploadSession).count(),
                    db.query(m.ReceiverUploadSession).count(), len(list(staging.iterdir())))
    call.staging = staging
    call.redis, call.audit, call.links, call.left = redis, audit, links, left
    call.store, call.finish, call.pieces, call.finished, call.w = store, finish, pieces, finished, w
    return call


NOTHING = (0, 0, 0, 0)


@pytest.mark.parametrize("sent", [{"origin": "https://evil.example"}, {"sec-fetch-site": "none"},
                                  {"sec-purpose": "prefetch"}])
@pytest.mark.parametrize("token", ["a-token", "x" * 500])
def test_a_browser_is_refused_before_anything_is_read(sent, token):
    body, headers = form()
    request = Request(body, {**headers, **sent, **basic("a-guess")})
    answer = run_coroutine(api.upload_from_a_terminal(token, request, Untouched()))
    assert answer.status_code == 403 and line(answer) == "Open the link in the browser instead."
    assert "www-authenticate" not in answer.headers and not request.read


def test_what_is_no_form_of_a_file_is_refused_before_the_link_is_looked_at():
    request = Request(b"hello", {"content-type": "application/x-www-form-urlencoded", "content-length": "5"})
    answer = run_coroutine(api.upload_from_a_terminal("a-token", request, Untouched()))
    assert answer.status_code == 400 and line(answer).startswith("Send a file like this: -F file=@report.pdf")
    assert not request.read


def test_a_file_is_stored_in_the_pages_pieces_and_answered_with_a_receipt(upload, monkeypatch):
    monkeypatch.setattr(link_terminal, "PIECE", 1000)
    token = _make(upload.links, "upload")["token"]
    content = bytes(range(256)) * 9 + b"end"
    answer = upload(token, form(content))
    assert answer.status_code == 200 and line(answer) == "Received, 2.3 KB. Reference 7F3A2B1C."
    assert upload.pieces == [(0, "1000", 1000), (1, "1000", 1000), (2, "307", 307)]
    assert upload.finish.bytes == content and upload.finished == ["terminal"]
    (opened,) = [r for r in upload.audit if r["action"] == "receiver_upload_open"]
    assert opened["status"] == "success" and opened["details"] == {"via": "terminal"}
    with upload.w.factory() as db:
        session = db.query(m.ChunkedUploadSession).one()
        assert (session.total_size, session.total_chunks) == (len(content), 3)


def test_piped_text_is_named_by_the_vault_which_says_so(upload, monkeypatch):
    monkeypatch.setattr(link_terminal, "name_for_text", lambda: "text-20261222-1530.txt")
    named = []
    opens = api._receiver_open_session
    monkeypatch.setattr(api, "_receiver_open_session",
                        lambda admitted, db, name, *rest: named.append(name) or opens(admitted, db, name, *rest))
    token = _make(upload.links, "upload")["token"]
    answer = upload(token, form(b"hello", filename='; filename="-"'))
    assert line(answer) == "Received, 5 bytes, as text-20261222-1530.txt. Reference 7F3A2B1C."
    assert "report" not in line(upload(token, form(filename='; filename="report.pdf"')))
    assert named == ["text-20261222-1530.txt", "report.pdf"]


def test_a_wrong_password_is_answered_before_the_file_is_read(upload):
    token = _make(upload.links, "upload", secret_kind="password", password=RIGHT)["token"]
    for headers, said in ((None, "This link needs a password. Add: -u link (wget: --user=link --ask-password)"),
                          (basic("a-guess"), "Wrong password.")):
        answer = upload(token, headers=headers)
        assert answer.status_code == 401 and line(answer) == said and not upload.request.read
    assert upload.redis.wrong == 1 and upload.left() == NOTHING
    for address in ("192.0.2.11", "192.0.2.12", "192.0.2.13"):
        assert upload(token, headers=basic("a-guess"), address=address).status_code == 401
    locked = upload(token, headers=basic("a-guess"), address="192.0.2.14")
    assert locked.status_code == 429 and line(locked) == "Too many attempts. Wait 15 minutes."
    assert upload(token, headers=basic(RIGHT)).status_code == 429 and upload.pieces == []


# curl holds a file of more than 1 MB back until it is told to go on.
WAITS = {"expect": "100-continue"}


def test_a_refusal_first_takes_a_piece_from_a_sender_that_waits_to_send(upload):
    """Traefik loses the answer of a server that refuses without having asked for the file."""
    token = _make(upload.links, "upload", secret_kind="password", password=RIGHT)["token"]
    held = []
    receive = Request.receive

    async def taken(self):
        held.append(upload.db.in_transaction())
        return await receive(self)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(Request, "receive", taken)
        for link, headers, said in ((token, basic("a-guess"), "Wrong password."),
                                    ("no-such-link", {}, "This link is not available."),
                                    (token, {"content-type": "text/plain"}, link_terminal.NOT_A_FORM)):
            answer = upload(link, headers={**headers, **WAITS})
            assert line(answer) == said and upload.request.first_taken and not upload.request.read
    assert held == [False] * 3, "no connection is held while the sender is waited for"
    upload(token, headers=basic("a-guess"))
    assert not upload.request.first_taken, "nothing is waited for where the sender did not ask"


def test_a_file_that_is_taken_is_read_once(upload):
    token = _make(upload.links, "upload")["token"]
    assert upload(token, form(b"x" * 5000), headers=WAITS).status_code == 200
    assert not upload.request.first_taken and upload.finish.bytes == b"x" * 5000
    body, headers = form(filename='')                      # refused once its first lines were read
    assert upload(token, (body, headers), headers=WAITS).status_code == 400 and not upload.request.first_taken


def test_a_sender_that_then_sends_nothing_is_answered_all_the_same(upload, monkeypatch):
    monkeypatch.setattr(link_terminal, "FIRST_SECONDS", 0.01)
    answer = upload("no-such-link", sent=[], headers={**form()[1], **WAITS})
    assert answer.status_code == 404 and upload.request.first_taken
    assert link_terminal.waits_to_send({"expect": "100-Continue"}) and not link_terminal.waits_to_send({})


def test_the_right_password_opens_it(upload):
    token = _make(upload.links, "upload", secret_kind="password", password=RIGHT)["token"]
    assert upload(token, headers=basic(RIGHT)).status_code == 200


def test_an_unknown_link_and_a_switch_that_is_off_are_answered_alike(upload):
    L = upload.links
    token = _make(L, "upload")["token"]
    gone = upload("no-such-link")
    assert gone.status_code == 404 and line(gone) == "This link is not available." and not upload.request.read
    _settings(L.w, **SWITCHES, link_terminal_enabled=False)
    off = upload(token)
    assert (off.status_code, off.body) == (404, gone.body) and not upload.request.read
    assert upload.audit[-1]["details"] == {"reason": "feature_disabled", "via": "terminal"}
    with L.w.factory() as db:
        page = run_coroutine(api.receiver_upload_page_info(token, None, db))
        assert page["terminal"] is False
        opened = run_coroutine(api.open_receiver_upload_session(
            token, api.ReceiverUploadOpen(filename="a.txt", total_size=10, total_chunks=1), None, db))
        assert opened["session_id"], "the page goes on"


def test_the_links_own_rules_answer_in_one_line_and_leave_nothing(upload, monkeypatch):
    L = upload.links
    token = _make(L, "upload")["token"]
    monkeypatch.setattr(api, "_upload_policy", lambda db: (["pdf"], 10 ** 12))
    answer = upload(token, form(filename='; filename="-"'))
    assert answer.status_code == 400 and "pdf" in line(answer).lower(), "piped text has a type too"
    assert upload.left() == NOTHING and upload.pieces == []
    big = upload(token, form(b"x" * (1024 ** 2 + 1)))
    assert big.status_code == 413 and line(big) == "File exceeds the maximum size of 1 MB."
    assert upload.left() == NOTHING and upload.pieces == []


# ---- an upload that ends early leaves nothing

def test_a_sender_that_leaves_half_way_leaves_nothing(upload, monkeypatch):
    monkeypatch.setattr(link_terminal, "PIECE", 1000)
    token = _make(upload.links, "upload")["token"]
    body, headers = form(b"x" * 5000)
    seen = []

    def half():
        seen.append(upload.left())
        return body[1500:3000]
    answer = upload(token, sent=[body[:1500], half, ClientDisconnect()], headers=headers)
    assert seen == [(5000, 1, 1, 1)], "it was being stored"
    assert answer.status_code == 400 and upload.left() == NOTHING and upload.finished == []


@pytest.mark.parametrize("cut, after", [(3, b""), (0, b"y")])
def test_a_form_that_was_not_whole_or_held_more_leaves_nothing(upload, cut, after):
    token = _make(upload.links, "upload")["token"]
    body, headers = form(b"x" * 5000, after=after)
    answer = upload(token, sent=body[:len(body) - cut], headers=headers)
    assert (answer.status_code, line(answer)) == (400, UNREADABLE)
    assert upload.left() == NOTHING and upload.finished == []


@pytest.mark.parametrize("failure, status, said", [
    (api.HTTPException(404, "This upload is not available."), 404, "This link is not available."),
    (api.HTTPException(507, "The vault's storage volume is almost full."), 507,
     "The vault's storage volume is almost full."),
    (RuntimeError("a disk that is gone"), 500, "The file could not be stored. Try again in a minute.")])
def test_a_piece_that_is_refused_ends_the_upload(upload, failure, status, said):
    token = _make(upload.links, "upload")["token"]
    upload.store.fails = failure
    answer = upload(token)
    assert (answer.status_code, line(answer)) == (status, said)
    assert upload.left() == NOTHING and upload.finished == []


def test_a_staging_folder_that_cannot_be_made_leaves_nothing(upload, monkeypatch):
    token = _make(upload.links, "upload")["token"]

    def full(path):
        raise OSError("read-only")
    monkeypatch.setattr(api.durable_write, "make_directories", full)
    answer = upload(token)
    assert (answer.status_code, line(answer)) == (500, "The file could not be stored. Try again in a minute.")
    assert upload.left() == NOTHING and upload.pieces == []


def test_a_switch_turned_off_while_the_file_arrives_ends_the_upload(upload):
    token = _make(upload.links, "upload")["token"]
    body, headers = form(b"x" * 5000)

    def off():
        _settings(upload.w, **SWITCHES, link_terminal_enabled=False)
        return body[2000:]
    answer = upload(token, sent=[body[:2000], off], headers=headers)
    assert answer.status_code == 404 and upload.finished == [] and upload.left() == NOTHING


def test_a_busy_vault_is_asked_once_more_and_then_gives_up(upload):
    token = _make(upload.links, "upload")["token"]
    busy = api.HTTPException(503, "The server is busy.", {"Retry-After": "5"})
    upload.finish.fails = [busy]
    assert upload(token).status_code == 200 and upload.finished == ["terminal"] * 2
    with upload.w.factory() as db:
        db.query(m.ChunkedUploadSession).delete()
        db.commit()
    upload.finished.clear()
    upload.finish.fails = [busy, busy, busy]
    answer = upload(token)
    assert answer.status_code == 503 and answer.headers["retry-after"] == "5" and upload.finished == ["terminal"] * 2
    assert line(answer) == "The server is busy. Nothing was stored. Try again in a minute."
    assert upload.left()[:3] == NOTHING[:3]


def test_a_link_deleted_while_the_form_is_awaited_is_gone(upload):
    L = upload.links
    token = _make(L, "upload")["token"]
    body, headers = form()

    def deleted():
        with L.w.factory() as db:
            db.query(m.Receiver).delete()
            db.commit()
        return body
    answer = upload(token, sent=[deleted], headers=headers)
    assert answer.status_code == 404 and line(answer) == "This link is not available."


def test_no_connection_is_held_while_the_sender_sends(upload):
    token = _make(upload.links, "upload")["token"]
    body, headers = form(b"x" * 5000)
    held = []

    def rest():
        held.append(upload.db.in_transaction())
        return body[10:]
    assert upload(token, sent=[body[:10], rest], headers=headers).status_code == 200
    assert held == [False]


# ---- ending an upload that nobody can finish

@pytest.fixture
def begun(upload):
    """An upload of 5000 bytes that was begun on a link: its ids."""
    L = upload.links
    token = _make(L, "upload")["token"]
    with L.w.factory() as db:
        opened = run_coroutine(api.open_receiver_upload_session(
            token, api.ReceiverUploadOpen(filename="a.txt", total_size=5000, total_chunks=1), None, db))
        receiver = db.query(m.Receiver).one().id
    sid = uuid.UUID(opened["session_id"])
    assert upload.left() == (5000, 1, 1, 1)
    return SimpleNamespace(receiver=receiver, sid=sid, dir=upload.staging / str(sid))


def _drop(upload, begun, times=1):
    async def go():
        with upload.w.factory() as db:
            for _ in range(times):
                await api._receiver_drop_upload(db, begun.receiver, begun.sid, 5000, begun.dir)
    run_coroutine(to_the_end(go()))


def test_the_reservation_is_given_back_once(upload, begun):
    with upload.w.factory() as db:
        db.query(m.Receiver).one().reserved_bytes = 12000          # two more uploads are under way
        db.commit()
    _drop(upload, begun, times=3)
    assert upload.left() == (7000, 0, 0, 0)


def test_the_row_of_an_upload_that_was_finished_or_failed_stays(upload, begun):
    with upload.w.factory() as db:
        db.query(m.ReceiverUploadSession).delete()
        db.query(m.ChunkedUploadSession).one().status = "failed"
        db.commit()
    _drop(upload, begun)
    assert upload.left()[1] == 1


def test_what_cannot_be_ended_now_is_left_to_the_sweep(upload, begun, monkeypatch):
    monkeypatch.setattr(api, "_receiver_refund_upload", lambda *a: False)
    _drop(upload, begun)
    assert upload.left() == (5000, 1, 1, 0), "the row and its binding: the sweep gives the space back by them"


def test_at_most_two_are_ended_at_once(upload, monkeypatch):
    running, most = [], []

    async def slow(db, work):
        running.append(1)
        most.append(len(running))
        await asyncio.sleep(0.01)
        running.pop()
    monkeypatch.setattr(api.off_loop, "run_to_end_on_session", slow)

    class Session:
        def rollback(self):
            pass

    async def go():
        await asyncio.gather(*(api._receiver_drop_upload(Session(), None, None, 1, Path("no-such-folder"))
                               for _ in range(12)))
    run_coroutine(to_the_end(go()))         # a removal cut off by the end of this loop would keep its place for ever
    assert len(most) == 12 and max(most) == 2


# --------------------------------------------------------------------------- the lists, and one way to do each thing

def test_the_lists_know_the_route():
    rule = body_limit.rule_for("POST", "/u/a-token")
    assert rule.stream and rule.limit == link_terminal.MAX_FILE + link_terminal.FORM_ROOM == 1024 ** 3 + 64 * 1024
    assert rule.line == "Too large for one command (1 GB). Use the page: open the link in a browser."
    assert surfaces.ROUTES["POST /u/{token}"] == surfaces.USER


def _too_large(headers, body=()):
    """The body limit's own answer for POST /u/a-token: (status, content type, the body)."""
    answers, left, _too_large.asked = [], list(body), 0

    async def app(scope, receive, send):
        while (await receive())["more_body"]:
            pass
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"stored"})

    async def receive():
        _too_large.asked += 1
        data = left.pop(0) if left else b""
        return {"type": "http.request", "body": data, "more_body": bool(left)}

    async def send(message):
        answers.append(message)
    run_coroutine(body_limit.BodyLimitMiddleware(app)(
        {"type": "http", "method": "POST", "path": "/u/a-token", "headers": headers}, receive, send))
    start = answers[0]
    return start["status"], dict(start["headers"]).get(b"content-type"), b"".join(a.get("body", b"") for a in answers)


def test_too_large_is_said_in_plain_text(monkeypatch):
    said = (413, b"text/plain; charset=utf-8",
            b"Too large for one command (1 GB). Use the page: open the link in a browser.\n")
    limit = body_limit.rule_for("POST", "/u/a-token").limit
    assert _too_large([(b"content-length", str(limit + 1).encode())]) == said and _too_large.asked == 0
    waits = [(b"content-length", str(limit + 1).encode()), (b"expect", b"100-continue")]
    assert _too_large(waits) == said and _too_large.asked == 1
    assert _too_large([(b"content-length", b"6")], [b"abc", b"def"])[0] == 200


def test_the_page_and_the_terminal_take_the_same_steps():
    import inspect

    def code(*functions):
        return "\n".join(ln for fn in functions for ln in inspect.getsource(fn).splitlines()
                         if not ln.strip().startswith("#"))
    page = code(api.open_receiver_upload_session, api.receiver_upload_chunk, api.receiver_complete_upload)
    terminal = code(api.upload_from_a_terminal, api._receiver_take_the_form)
    for step in ("_receiver_admit(", "_receiver_open_session(", "_receiver_store_piece("):
        assert page.count(step) == 1 and terminal.count(step) == 1, step
    assert page.count("_receiver_finish(") == 1 and terminal.count("_receiver_finish(") == 2      # once more when busy
    for own in ("verify_password", "check_rate_limit", "_receiver_attempts", "_receiver_reserve_bytes", "encrypt"):
        assert own not in page and own not in terminal, own


def test_an_expired_link_is_gone(upload):
    L = upload.links
    token = _make(L, "upload")["token"]
    with L.w.factory() as db:
        db.query(m.Receiver).one().expires_at = datetime.utcnow() - timedelta(minutes=1)
        db.commit()
    assert upload(token).status_code == 404 and not upload.request.read
