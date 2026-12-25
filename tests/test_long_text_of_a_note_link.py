"""A note link with a long text, opened by somebody without an account (redeem_note_link, app/core/opened_note.py),
offline on a real database.

  * a long text is answered from a thread with the same bytes, headers and audit rows as a short one;
  * it is counted as what it takes in the answer, not as it is stored, until its reader has it;
  * the view is spent last of all: a vault that is busy, a visitor who leaves and a link that ends meanwhile cost the
    link nothing;
  * asking what the link needs reads none of its text;
  * the page asks again by itself while the vault is busy.
"""
import asyncio
import json
import shutil
import subprocess
import threading
import time
import tracemalloc
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from sqlalchemy import event

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _rows, world  # noqa: E402,F401
from test_link_attempts import redis  # noqa: E402,F401
from test_long_lists_whole import places, text_ids  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import database, forms_in_memory, hash_slots, opened_note, rate_limiter  # noqa: E402
from app.core import long_lists as ll  # noqa: E402
from app.core.security import encrypt_note_field  # noqa: E402

pytestmark = pytest.mark.unit
RIGHT, TOKEN, HOME = "the-right-1", "t" * 24, "192.0.2.10"
TEXTS = {
    "plain": "a line of it\n" * 3000,
    "signs": "\x01\x1f\"\\/\u2028<&\u00e9\u4e2d\U0001f512\x7f" * 9000,
    "wide": "\U0001f512" * (3 * opened_note.SLICE + 1),
    "a whole slice": "x" * opened_note.SLICE,
    "none": "",
}


@pytest.fixture
def link(world, redis, places, monkeypatch):  # noqa: F811
    """A link of olga's note, sealed as the vault stores it, seen once of three times. ``w.write(text)``."""
    w = world
    w.settings, w.places, w.id = {}, places, uuid.uuid4()
    w.olga = _insert(w, "users", username="olga", email="olga@example.com", role=api.RoleEnum.USER.name,
                     is_active=True, password_hash="x")
    _insert(w, "note_public_links", id=w.id, owner_id=w.olga, token_hash=api._notelink_token_hash(TOKEN),
            token_len=24, title_snapshot="", body_snapshot="", secret_kind="none", max_uses=3, use_count=1,
            view_count=1, revoked=False, message="From olga \u2013 \u201chi\u201d", created_at=datetime.utcnow())

    def write(body, title="A \"title\"\n"):
        _set(w, title_snapshot=encrypt_note_field(w.id, title, "title_snapshot"),
             body_snapshot=encrypt_note_field(w.id, body, "body_snapshot"))
    w.write = write
    write(TEXTS["plain"])

    async def checked(fn, secret, hashed):
        return secret == RIGHT
    monkeypatch.setattr(database, "SessionLocal", w.factory)
    monkeypatch.setattr(api, "_global_settings_blob", lambda db: w.settings)
    monkeypatch.setattr(api, "_hash_off_the_loop", checked)
    monkeypatch.setattr(api, "get_client_ip", lambda request: HOME)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **k: (True, 1, 0))
    return w


def _set(w, table="note_public_links", where=None, **values):
    t = w.md.tables[table]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == (where or w.id)).values(**values))


def _uses(w):
    (row,) = _rows(w, "note_public_links")
    assert row["view_count"] == row["use_count"] or row["use_count"] == 3
    return row["use_count"]


def _log(w):
    return [(row["action"], row["status"], (row["details"] or {}).get("reason")) for row in _rows(w, "audit_logs")]


async def _never():
    await asyncio.sleep(3600)


def _ask(w, receive=_never, meanwhile=None, **body):
    """What the visitor is sent: (status, headers, body), and whether it came from a thread."""
    async def go():
        with w.factory() as db:
            answer = await api.redeem_note_link(TOKEN, api.NoteLinkRedeem(**body), None, db)
        long = isinstance(answer, opened_note.OpenedNote)
        if meanwhile:
            meanwhile(answer)
        sent = []

        async def send(message):
            sent.append(message)
        await (answer if long else JSONResponse(jsonable_encoder(answer)))({"type": "http"}, receive, send)
        return (sent[0]["status"], sent[0]["headers"], b"".join(one.get("body", b"") for one in sent[1:])), long
    return run_coroutine(go())


# ---------------------------------------------------------------------------------------------- the same answer

@pytest.mark.parametrize("secret", (None, RIGHT))
@pytest.mark.parametrize("what", TEXTS)
def test_a_long_text_is_the_short_one_to_the_byte(link, monkeypatch, what, secret):
    w, got = link, []
    w.write(TEXTS[what])
    if secret:
        _set(w, secret_kind="pin", password_hash="x")
    for at_once in (1 << 30, -1):
        monkeypatch.setattr(opened_note, "AT_ONCE_BYTES", at_once)
        before = _uses(w)
        answer, long = _ask(w, secret=secret)
        assert long == (at_once < 0)
        got.append((answer, _uses(w) - before, _log(w)[-1]))
    assert got[0] == got[1]
    (status, _, body), spent, logged = got[0]
    said = json.loads(body)
    assert list(said) == ["title", "body", "encrypted", "secret_kind", "message", "brand"]
    assert (status, spent, said["title"], said["body"]) == (200, 1, "A \"title\"\n", TEXTS[what])
    assert said["message"].startswith("From olga") and logged == ("note_link_redeem", "success", None)


def test_a_text_goes_at_once_up_to_a_length_as_it_is_stored(link):
    seen = []
    for characters in (5_000, 7_000):
        link.write("x" * characters)
        seen.append(_ask(link)[1])
    assert seen == [False, True] and opened_note.AT_ONCE_BYTES == 8 * 1024


@pytest.mark.parametrize("asks", ({"peek": True}, {}, {"secret": "a-wrong-one"}))
def test_asking_what_a_link_needs_reads_no_text(link, asks):
    """Nor does a refusal, before or after its audit row is written."""
    said, needs_one = [], "peek" not in asks
    if needs_one:
        _set(link, secret_kind="pin", password_hash="x")
    event.listen(link.engine, "before_cursor_execute", lambda c, cu, sql, *_: said.append(sql))
    if needs_one:
        with pytest.raises(HTTPException) as refused:
            _ask(link, **asks)
        assert refused.value.detail["secret_kind"] == "pin"
    else:
        (status, _, body), long = _ask(link, **asks)
        assert (status, long, json.loads(body)["available"]) == (200, False, True)
    assert any("FROM note_public_links" in sql for sql in said) and not [q for q in said if "_snapshot" in q]
    assert _uses(link) == 1


def test_a_long_text_is_written_only_in_the_thread(link):
    threads = []

    def meanwhile(answer):
        real = answer._texts
        answer._texts = lambda *a: threads.append(threading.current_thread()) or real(*a)
    _ask(link, meanwhile=meanwhile)
    assert len(threads) == 1 and threads[0] is not threading.main_thread()


# -------------------------------------------------------------------------------------- what it is counted as

def test_it_is_counted_as_what_it_takes_in_the_answer(link, monkeypatch):
    link.write("\x01" * 60_000)                 # six characters each in the answer
    sizes, held, written = [], [], opened_note._Written.answer

    def meanwhile(answer):
        lists = answer._lists
        real = lists._room

        async def room(account, size, gone, **more):
            assert answer._written is None      # nothing is kept while it waits
            sizes.append(size)
            await real(account, size, gone, **more)
        lists._room = room
        monkeypatch.setattr(opened_note._Written, "answer",
                            lambda its: held.append((lists._out[0].size, its.size)) or written(its))
    (status, _, body), _ = _ask(link, meanwhile=meanwhile)
    stored, really = sizes
    assert status == 200 and stored < 82_000 and really == len(body) > 360_000 and held == [(really, really)]
    assert _uses(link) == 2 and link.places.held == 0


def test_no_room_for_what_it_really_takes_costs_the_link_nothing(link, monkeypatch):
    link.write("\x01" * 60_000)

    async def none(self, size, gone=None):
        self._owner._out.remove(self)
        raise hash_slots.Busy("no room")
    monkeypatch.setattr(ll.GoingOut, "grows_to", none)
    with pytest.raises(hash_slots.Busy):
        _ask(link)
    assert _uses(link) == 1 and _log(link) == []


@pytest.mark.parametrize("text", ("\x01" * 299_999 + "\U0001f512", "\U0001f512" * 300_000, "x" * 300_000))
def test_the_place_it_is_made_under_holds_what_the_making_takes(link, text):
    link.write(text)
    (row,) = _rows(link, "note_public_links")
    stored = len(row["title_snapshot"]) + len(row["body_snapshot"])
    del row
    with link.factory() as db:
        its = api._notelink_usable(db, api._notelink_token_hash(TOKEN), None)
        tracemalloc.start()
        try:
            opened_note._Written(*api._notelink_shown(db, its))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
    assert stored < peak <= opened_note.MAKING.with_its_body(stored)


def test_a_text_that_this_vault_can_never_hold_is_too_long_and_costs_nothing(link, monkeypatch):
    async def take(*args, **kw):
        raise forms_in_memory.TooMuch(1)
    monkeypatch.setattr(link.places, "take", take)
    with pytest.raises(ll.TooLong) as refused:
        _ask(link)
    assert (refused.value.status_code, refused.value.detail) == (413, opened_note.TOO_LONG)
    assert "Retry-After" not in (refused.value.headers or {}) and _uses(link) == 1 and _log(link) == []


def _line(asked, new):
    """(who has room, who is told busy, who still waits) once ``asked`` came one after the other, each (account, size)
    to stay, and then ``new``."""
    async def go():
        lists, stay, got, busy, waits = ll.Lists(None), asyncio.Event(), [], [], []

        async def one(who, size):
            waits.append(who)
            try:
                async with lists.going_out(who, size):
                    waits.remove(who)
                    got.append(str(who))
                    await stay.wait()
            except hash_slots.Busy:
                waits.remove(who)
                busy.append(str(who))
        tasks = []
        for who, size in (*asked, new):
            tasks.append(asyncio.ensure_future(one(who, size)))
            for _ in range(5):
                await asyncio.sleep(0)
        await asyncio.sleep(0.3)
        seen = list(got), list(busy), sorted(map(str, waits))
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        assert not lists._line and not lists._out
        return seen
    return run_coroutine(go())


KiB = 1024


def test_a_line_that_a_few_fill_does_not_keep_a_new_visitor_from_free_room():
    """Five that have three answers each on their way and seven more in the line, with half of the room free."""
    few = [(ll.Visitor(f"link {i}"), 200 * KiB) for i in range(5) for _ in range(10)]
    got, busy, _ = _line(few, (ll.Visitor("new"), 200 * KiB))
    assert len(got) == 16 and got[-1] == "new" and "new" not in busy
    assert len(busy) == 35 - ll.MOST_VISITORS_WAITING


def test_in_a_full_line_the_last_of_who_has_the_most_makes_room_for_a_new_visitor():
    """What is on its way counts too: each of these has one place in the line and three answers on their way."""
    size = ll.NOT_SIGNED_IN // 96
    many = [(ll.Visitor(f"link {i}"), size) for i in range(32) for _ in range(4)]
    got, busy, waits = _line(many, (ll.Visitor("new"), size))
    assert len(got) == 96 and "new" not in got and busy == ["link 31"] and "new" in waits and len(waits) == 32


def test_who_grows_is_not_put_out_of_a_full_line():
    async def go():
        lists, stay = ll.Lists(None), asyncio.Event()

        async def one(who, size, more=0):
            async with lists.going_out(who, size) as out:
                if more:
                    await out.grows_to(more)
                await stay.wait()
        tasks = [asyncio.ensure_future(one(ll.Visitor(f"link {i}"), ll.ONE_ACCOUNT)) for i in range(40)]
        await asyncio.sleep(0.05)
        assert len(lists._line) == ll.MOST_VISITORS_WAITING
        first = lists._out[0]
        grown = asyncio.ensure_future(first.grows_to(ll.ONE_ACCOUNT + 1))
        await asyncio.sleep(0.05)
        assert not grown.done() and any(me[0] == first.account for me in lists._line)
        for task in (grown, *tasks):
            task.cancel()
        await asyncio.gather(grown, *tasks, return_exceptions=True)
    run_coroutine(go())


def test_visitors_of_any_number_of_links_have_a_short_line():
    """Each looks at the whole line again and again while it waits."""
    async def go():
        lists, let_go, said = ll.Lists(None), asyncio.Event(), []

        async def one(who):
            try:
                async with lists.going_out(who, ll.ONE_ACCOUNT):
                    await let_go.wait()
                    said.append("in")
            except hash_slots.Busy:
                said.append("busy")
        tasks = [asyncio.ensure_future(one(ll.Visitor(f"link {i}"))) for i in range(40)]
        await asyncio.sleep(0.05)
        assert said == ["busy"] * (40 - 2 - 32) and len(lists._line) == ll.MOST_VISITORS_WAITING == 32
        ada = asyncio.ensure_future(one("ada"))
        await asyncio.sleep(0.05)
        assert [out.account for out in lists._out][-1] == "ada"          # the line of visitors is not hers
        let_go.set()
        await asyncio.gather(ada, *tasks)
        assert said.count("in") == 35
    run_coroutine(go())


# ------------------------------------------------------------------------------- the view is spent last of all

def test_a_busy_vault_costs_the_link_nothing(link):
    link.places.none = True
    with pytest.raises(hash_slots.Busy) as busy:
        _ask(link)
    assert busy.value.status_code == 503 and busy.value.headers["Retry-After"]
    assert _uses(link) == 1 and _log(link) == []


@pytest.mark.parametrize("at_once", (-1, 1 << 30))
def test_nothing_is_read_after_the_view_is_spent(link, monkeypatch, at_once):
    """Were it read after, a view could be gone and the visitor told to ask again."""
    monkeypatch.setattr(opened_note, "AT_ONCE_BYTES", at_once)
    spent = []

    def note(_conn, _cursor, sql, *_):
        if spent:
            raise hash_slots.Busy("no database connection was free")
        if sql.startswith("UPDATE note_public_links"):
            spent.append(sql)
    event.listen(link.engine, "before_cursor_execute", note)
    try:
        (status, _, body), long = _ask(link)
    finally:
        event.remove(link.engine, "before_cursor_execute", note)
    said = json.loads(body)
    assert (status, long, len(spent), said["body"]) == (200, at_once < 0, 1, TEXTS["plain"])
    assert said["message"].startswith("From olga") and _uses(link) == 2


def test_who_leaves_while_the_text_is_made_spends_nothing(link):
    left = threading.Event()

    def meanwhile(answer):
        real = answer._write

        def leaves(session):
            real(session)
            left.set()
            time.sleep(0.1)                                 # the event loop learns of it meanwhile
        answer._write = leaves

    async def receive():
        while not left.is_set():
            await asyncio.sleep(0.001)
        return {"type": "http.disconnect"}
    (status, _, body), _ = _ask(link, receive=receive, meanwhile=meanwhile)
    assert (status, body) == (499, b"") and _uses(link) == 1 and _log(link) == []


ENDS = {
    "revoked": lambda w: _set(w, revoked=True),
    "run out": lambda w: _set(w, expires_at=datetime.utcnow() - timedelta(seconds=1)),
    "used up": lambda w: _set(w, use_count=3),
    "its owner is gone": lambda w: _set(w, "users", w.olga, is_active=False),
    "links are switched off": lambda w: w.settings.update(public_note_links_enabled=False),
}
REASONS = {"its owner is gone": "owner_unavailable", "links are switched off": "feature_disabled"}


@pytest.mark.parametrize("at", ("_write", "_at_the_end"))
@pytest.mark.parametrize("what", ENDS)
def test_a_link_that_ends_meanwhile_shows_nothing_and_spends_nothing(link, what, at):
    w = link

    def meanwhile(answer):
        real = getattr(answer, at)

        def changed(session):
            ENDS[what](w)
            return real(session)
        setattr(answer, at, changed)
    with pytest.raises(HTTPException) as refused:
        _ask(w, meanwhile=meanwhile)
    assert (refused.value.status_code, refused.value.detail) == (404, "This link is not available.")
    assert _uses(w) == (3 if what == "used up" else 1)
    assert _log(w) == [("note_link_redeem", "failure", REASONS.get(what, "not_available"))]


def test_the_last_view_goes_to_one_of_two(link):
    """Both were let in; the count is asked again as it is written."""
    with link.factory() as db:
        _set(link, use_count=3)
        with pytest.raises(HTTPException) as refused:
            api._notelink_spend(db, link.id, api._link_audit(db, "note_link_redeem", "note_link", HOME))
    assert refused.value.status_code == 404 and _uses(link) == 3
    assert _log(link) == [("note_link_redeem", "failure", "not_available")]


def test_a_visitor_is_the_link_and_the_address(link):
    _ask(link)
    assert {account for _, account, _ in link.places.taken} == {f"lists:{link.id} {HOME}"} and link.places.held == 0


# ------------------------------------------------------------------------------------------------------ the page

_PAGE = r"""
const fs = require('fs'); const vm = require('vm');
const [file, given, press] = process.argv.slice(2); const answers = JSON.parse(given);
const shown = ['loading']; const words = { 'reveal-btn': 'Show note', 'secret-submit': 'Unlock' }; const made = {};
const element = (id) => { const held = new Set(shown.includes(id) ? [] : ['hidden']);
    return { textContent: words[id] || '', value: '', disabled: false, addEventListener(type, fn) { this[type] = fn; },
        classList: { add: (c) => held.add(c), remove: (c) => held.delete(c), contains: (c) => held.has(c) },
        setAttribute() {}, focus() {} }; };
const get = (id) => (made[id] = made[id] || element(id));
const asked = []; const waits = []; const said = [];
const see = () => ['loading', 'notice', 'reveal', 'content', 'secret-form'].filter((id) =>
    !get(id).classList.contains('hidden')).map((id) => {
        const [btn, err] = { reveal: ['reveal-btn', 'reveal-error'], 'secret-form': ['secret-submit', 'secret-error']
            }[id] || [id, id];
        return id + ': ' + get(btn).textContent + (get(btn).disabled ? ' (off)' : '')
            + (btn !== id && !get(err).classList.contains('hidden') ? ', ' + get(err).textContent : ''); }).join(' | ');
const document = { readyState: 'complete', getElementById: get, querySelector: () => null, addEventListener() {} };
const window = { location: { pathname: '/l/tok', search: '', hash: '' }, addEventListener() {} };
const fetch = async (url, init) => { asked.push(init.body); const [status, body, after] = answers.shift();
    return { status, headers: { get: (n) => n === 'Retry-After' ? after || null : null }, json: async () => body }; };
const wait = (fn, ms) => { waits.push(ms); said.push(see()); setTimeout(fn, 0); };
new vm.Script(fs.readFileSync(file, 'utf8')).runInNewContext({ document, window, fetch, Math, Number,
    setTimeout: wait });
setTimeout(() => { get('secret-input').value = '12'; if (press === 'form') get('secret-form').submit({
    preventDefault() {} }); if (press === 'button') get('reveal-btn').click(); setTimeout(() => process.stdout.write(
    JSON.stringify({ asked, waits, said, at_last: see() })), 60); }, 60);
"""
SCRIPT = Path(__file__).resolve().parents[1] / "static" / "js" / "note-link.js"
BUSY = [503, {}, "5"]
OFFERED, NOTE = [200, {"available": True, "secret_kind": "none"}], [200, {"title": "T", "body": "the note"}]
ASKS_PIN = [401, {"detail": {"error": "secret_required", "secret_kind": "pin"}}]


def _open(*answers, press=""):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-", str(SCRIPT), json.dumps(answers), press], input=_PAGE,
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_the_page_opens_by_itself_once_the_vault_is_free():
    shown = _open(BUSY, BUSY, OFFERED)
    assert shown["asked"] == ['{"peek":true}'] * 3
    first, second = shown["waits"]
    assert 5000 <= first <= 7500 and 10_000 <= second <= 15_000             # later each time
    assert set(shown["said"]) == {"loading: The service is busy. This page opens as soon as it answers."}
    assert shown["at_last"] == "reveal: Show note"


FROM = pytest.mark.parametrize("press, first, sent, there", (
    ("button", OFFERED, "{}", "reveal: Show note"), ("form", ASKS_PIN, '{"secret":"12"}', "secret-form: Unlock")))


@FROM
def test_the_note_is_asked_for_again_while_the_vault_is_busy(press, first, sent, there):
    shown = _open(first, BUSY, BUSY, NOTE, press=press)
    assert shown["asked"] == ['{"peek":true}', sent, sent, sent]
    assert set(shown["said"]) == {there.split(":")[0] + ": Waiting\u2026 (off)"}
    assert shown["at_last"].startswith("content: ")


@FROM
def test_a_vault_that_stays_busy_leaves_the_button_there(press, first, sent, there):
    shown = _open(first, *[BUSY] * 6, press=press)
    assert len(shown["asked"]) == 5         # twice within a minute stays under what one address may ask of a link
    assert shown["at_last"] == there + ", The service is busy. Please try again in a moment."


def test_a_note_too_long_for_the_vault_is_said_in_its_words():
    shown = _open(OFFERED, [413, {"detail": opened_note.TOO_LONG, "reason": ll.TOO_LONG_REASON}], press="button")
    assert shown["at_last"] == "notice: " + opened_note.TOO_LONG


@pytest.mark.parametrize("busy", ([503, {}], [503, {}, "600"], [503, {}, "soon"]))
def test_it_does_not_ask_again_where_it_is_not_told_when(busy):
    shown = _open(busy)
    assert len(shown["asked"]) == 1
    assert shown["at_last"] == "notice: The service is temporarily unavailable. Please try again shortly."
