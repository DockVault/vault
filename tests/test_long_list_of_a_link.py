"""The folder a public link is of, opened by somebody without an account (redeem_public_link, app/core/long_lists.py),
offline on a real database.

  * a long folder is answered from a thread with the same bytes, headers and audit rows as a short one;
  * the use is spent last of all: a vault that is busy, a folder too long to be shown, a visitor who leaves and a link
    that ends while the list is made cost the link nothing, and hand out no grant;
  * ``listing: false`` leaves out the list and nothing else: the same use, the same refusals, the same audit;
  * the visitors of all links together have half of the room and one account's place in the lines, so somebody who is
    signed in waits for one of them at most;
  * the page asks again by itself while the vault is busy, and says in plain words when a folder is too large.
"""
import asyncio
import json
import shutil
import subprocess
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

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
from test_long_lists import _Places  # noqa: E402
from test_long_lists_whole import folder, places, text_ids  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import database, hash_slots, rate_limiter  # noqa: E402
from app.core import long_lists as ll  # noqa: E402

pytestmark = pytest.mark.unit
MiB = 1024 * 1024
RIGHT, TOKEN, HOME = "the-right-1", "t" * 24, "192.0.2.10"


@pytest.fixture
def link(folder, redis, monkeypatch):  # noqa: F811
    """A link of olga's folder Photos (a folder and three files), used once of three times. ``w.issued``: the grants
    that were minted and not taken back."""
    w = folder
    w.issued, w.settings = [], {"public_file_links_enabled": True}
    w.link = _insert(w, "public_links", owner_id=w.olga, token_hash=api._publiclink_token_hash(TOKEN), token_len=24,
                     vault_id=w.V, target_type="folder", target_folder_id=w.top, secret_kind="none", max_uses=3,
                     use_count=1, message="From olga \u2013 \u201chi\u201d", created_at=datetime.utcnow())

    def issue(link_id, address, minted_at=None):
        w.issued.append(link_id)
        return "the-grant"

    async def checked(fn, secret, hashed):
        return secret == RIGHT
    monkeypatch.setattr(database, "SessionLocal", w.factory)
    monkeypatch.setattr(api, "_global_settings_blob", lambda db: w.settings)
    monkeypatch.setattr(api, "_publiclink_issue_grant", issue)
    monkeypatch.setattr(api, "_publiclink_discard_grant", lambda grant: w.issued.pop())
    monkeypatch.setattr(api, "_hash_off_the_loop", checked)
    monkeypatch.setattr(api, "get_client_ip", lambda request: HOME)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda **k: (True, 1, 0))
    return w


def _set(w, table, where, **values):
    t = w.md.tables[table]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == where).values(**values))


def _uses(w):
    return _rows(w, "public_links")[0]["use_count"]


def _log(w):
    return [(row["action"], row["status"], (row["details"] or {}).get("reason")) for row in _rows(w, "audit_logs")]


async def _never():
    await asyncio.sleep(3600)


def _ask(w, receive=_never, meanwhile=None, **body):
    """What the visitor is sent: (status, headers, body), and whether it came from a thread."""
    async def go():
        with w.factory() as db:
            answer = await api.redeem_public_link(TOKEN, api.PublicLinkRedeem(**body), None, db)
        long = isinstance(answer, ll.WholeList)
        if meanwhile:
            meanwhile(answer)
        sent = []

        async def send(message):
            sent.append(message)
        await (answer if long else JSONResponse(jsonable_encoder(answer)))({"type": "http"}, receive, send)
        return (sent[0]["status"], sent[0]["headers"], b"".join(one.get("body", b"") for one in sent[1:])), long
    return run_coroutine(go())


@pytest.fixture
def long(monkeypatch):
    """Every folder is a long one, in parts of two rows."""
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", -1)
    monkeypatch.setattr(ll, "PART_ROWS", 2)


# ---------------------------------------------------------------------------------------------- the same answer

@pytest.mark.parametrize("peek", (True, False))
@pytest.mark.parametrize("what", ("some", "none"))
def test_a_long_folder_is_the_short_one_to_the_byte(link, monkeypatch, peek, what):
    w, got = link, []
    if what == "none":
        with w.engine.begin() as c:
            for name, column in (("files", "folder_id"), ("folders", "parent_folder_id")):
                t = w.md.tables[name]
                c.execute(t.delete().where(t.c[column] == w.top))
    for at_once in (100, -1):
        monkeypatch.setattr(ll, "AT_ONCE_ROWS", at_once)
        monkeypatch.setattr(ll, "PART_ROWS", 2)
        before, _ = _uses(w), w.issued.clear()
        answer, long = _ask(w, peek=peek)
        assert long == (at_once < 0)
        got.append((answer, _uses(w) - before, len(w.issued), _log(w)[-1]))
    assert got[0] == got[1]
    (status, _, body), spent, grants, logged = got[0]
    said = json.loads(body)
    assert list(said) == ["kind", "name", "entries", "message", "brand", "grant"] + ["terminal"] * peek
    assert (status, spent, grants) == (200, 0 if peek else 1, 0 if peek else 1)
    assert logged == ("public_link_redeem", "success", "peek" if peek else None)
    assert (said["kind"], said["name"], said["grant"]) == ("folder", "Photos", None if peek else "the-grant")
    assert said["message"].startswith("From olga")
    assert [(e["name"], e["size"], e["is_folder"]) for e in said["entries"]] == (
        [] if what == "none" else [("2026", 0, True), ("f3.txt", 3, False), ("f4.txt", 4, False), ("f5.txt", 5, False)])


# -------------------------------------------------------------------------------- the use is spent last of all

def _nothing_was_spent(w):
    return _uses(w) == 1 and not w.issued and ("public_link_redeem", "success", None) not in _log(w)


def test_a_busy_vault_costs_the_link_nothing(link, long, places):  # noqa: F811
    places.none = True
    with pytest.raises(hash_slots.Busy):
        _ask(link)
    assert _nothing_was_spent(link)


@pytest.mark.parametrize("parts", (True, False))
def test_a_database_that_is_busy_from_the_use_on_still_leaves_the_visitor_with_the_grant(link, monkeypatch, parts):
    """What the answer says of the link is read before its use is spent: were it read after, a use could be gone and the
    visitor told to ask again."""
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", -1 if parts else 100)
    spent = []

    def note(_conn, _cursor, sql, *_):
        if spent:
            raise hash_slots.Busy("no database connection was free")
        if sql.startswith("UPDATE public_links"):
            spent.append(sql)
    event.listen(link.engine, "before_cursor_execute", note)
    try:
        (status, _, body), long = _ask(link)
    finally:
        event.remove(link.engine, "before_cursor_execute", note)
    said = json.loads(body)
    assert (status, long, len(spent), said["grant"], len(said["entries"])) == (200, parts, 1, "the-grant", 4)
    assert said["message"].startswith("From olga") and _uses(link) == 2


def test_a_folder_too_long_to_be_shown_costs_the_link_nothing(link, long, monkeypatch):
    monkeypatch.setattr(ll, "most_at_once", lambda: 6 * ll.ROW_TEXT)       # half of it is three rows
    with pytest.raises(ll.TooLong) as refused:
        _ask(link)
    assert refused.value.status_code == 413 and refused.value.detail == api.LINKED_FOLDER_TOO_LONG
    assert "memory" not in refused.value.detail and _nothing_was_spent(link)


@pytest.mark.parametrize("at", ("_part", "_look"))
def test_who_leaves_while_the_list_is_made_spends_nothing(link, long, at):
    """Also during the last look over all of it, after which only the use is left to be spent."""
    left = threading.Event()

    def meanwhile(answer):
        real = getattr(answer, at)

        def leaves(*args):
            done = real(*args)
            left.set()
            time.sleep(0.1)                                 # the event loop learns of it meanwhile
            return done
        setattr(answer, at, leaves)

    async def receive():
        while not left.is_set():
            await asyncio.sleep(0.001)
        return {"type": "http.disconnect"}
    (status, _, body), _ = _ask(link, receive=receive, meanwhile=meanwhile)
    assert (status, body) == (499, b"") and _nothing_was_spent(link)


ENDS = {
    "revoked": lambda w: _set(w, "public_links", w.link, revoked=True),
    "run out": lambda w: _set(w, "public_links", w.link, expires_at=datetime.utcnow() - timedelta(seconds=1)),
    "used up": lambda w: _set(w, "public_links", w.link, use_count=3),
    "its owner is gone": lambda w: _set(w, "users", w.olga, is_active=False),
    "its owner lost the vault": lambda w: _set(w, "vaults", w.V, owner_id=w.max),
    "the vault has a password": lambda w: _set(w, "vaults", w.V, password_hash="x"),
    "the vault is deleted": lambda w: _set(w, "vaults", w.V, is_active=False),
    "the folder has a password": lambda w: _set(w, "folders", w.top, password_hash="x"),
    "the folder is in another vault": lambda w: _set(w, "folders", w.top, vault_id=_insert(
        w, "vaults", owner_id=w.olga, name="Other", type="standard", is_active=True)),
    "links are switched off": lambda w: w.settings.update(public_file_links_enabled=False),
}


@pytest.mark.parametrize("at", ("the first part", "the end"))
@pytest.mark.parametrize("what", ENDS)
def test_a_link_that_ends_meanwhile_shows_nothing_and_spends_nothing(link, long, monkeypatch, what, at):
    w, spent_before = link, 1

    def meanwhile(answer):
        name = "_part" if at == "the first part" else "_at_the_end"
        real = getattr(answer, name)

        def changed(*args):
            if not done:
                done.append(ENDS[what](w))
            return real(*args)
        done = []
        monkeypatch.setattr(answer, name, changed)
    with pytest.raises(HTTPException) as refused:
        _ask(w, meanwhile=meanwhile)
    assert (refused.value.status_code, refused.value.detail) == (404, "This link is not available.")
    assert not w.issued and _uses(w) == (3 if what == "used up" else spent_before)
    assert _log(w) == [("public_link_redeem", "failure",
                        "feature_disabled" if what == "links are switched off" else "not_available")]


def test_what_leaves_the_folder_meanwhile_is_not_in_the_list(link, long, monkeypatch):
    w = link

    def meanwhile(answer):
        real, done = answer._look, []

        def look(last):
            if not done:
                done.append(True)
                f3, f4 = (next(r["id"] for r in _rows(w, "files", name=n)) for n in ("f3.txt", "f4.txt"))
                _set(w, "files", f3, folder_id=w.other)
                _set(w, "files", f4, expires_at=datetime.utcnow() - timedelta(seconds=1))
            return real(last)
        monkeypatch.setattr(answer, "_look", look)
    (_, _, body), _ = _ask(w, meanwhile=meanwhile, peek=True)
    assert [e["name"] for e in json.loads(body)["entries"]] == ["2026", "f5.txt"]


# ------------------------------------------------------------------------------------------- without the list

def test_only_false_itself_leaves_the_list_out(link):
    for body in ({}, *({"listing": v} for v in (None, True, 0, "", "false", [], {"a": 1}))):
        assert len(json.loads(_ask(link, peek=True, **body)[0][2])["entries"]) == 4, body
    assert json.loads(_ask(link, peek=True, listing=False)[0][2])["entries"] == []


@pytest.mark.parametrize("peek", (True, False))
def test_without_the_list_all_else_is_the_same_and_no_file_is_read(link, long, monkeypatch, peek):
    w, got = link, []
    for listing in (None, False):
        before, _ = _uses(w), w.issued.clear()
        (status, _, body), made_long = _ask(w, peek=peek, listing=listing)
        got.append((status, {**json.loads(body), "entries": []}, _uses(w) - before, len(w.issued), _log(w)[-1]))
        assert made_long == (listing is None)
        monkeypatch.setattr(api, "_rows_in", lambda *a: (SimpleNamespace(),) * 2)       # the second reads no row
    assert got[0] == got[1] and got[0][2] == (0 if peek else 1)


def test_every_refusal_is_the_same_without_the_list(link, long, redis):  # noqa: F811
    """Also after five wrong guesses: what is counted and what is locked does not depend on it."""
    w, said = link, {}
    for listing in (None, False):
        redis.hashes.clear()
        found = said.setdefault(listing, [])

        def ask(**body):
            logged = len(_log(w))
            try:
                found.append((_ask(w, peek=False, listing=listing, **body)[0][0], _log(w)[logged:]))
            except HTTPException as refused:
                found.append((refused.status_code, refused.detail, refused.headers, _log(w)[logged:],
                              [list(h.values()) for h in redis.hashes.values()], _uses(w)))
        _set(w, "public_links", w.link, secret_kind="pin", password_hash="x")
        for guess in (None, "", "a-wrong-one", RIGHT, *["a-wrong-one"] * 6, RIGHT):
            ask(secret=guess)
        _set(w, "public_links", w.link, secret_kind="none", password_hash=None, use_count=1)
        for change, back in ((dict(revoked=True), dict(revoked=False)), (dict(use_count=3), dict(use_count=1)),
                             (dict(expires_at=datetime(2020, 1, 1)), dict(expires_at=None))):
            _set(w, "public_links", w.link, **change)
            ask()
            _set(w, "public_links", w.link, **back)
        _set(w, "folders", w.top, password_hash="x")
        ask()
        _set(w, "folders", w.top, password_hash=None)
        _set(w, "vaults", w.V, password_hash="x")
        ask()
        _set(w, "vaults", w.V, password_hash=None)
        w.settings["public_file_links_enabled"] = False
        ask()
        w.settings["public_file_links_enabled"] = True
    assert said[None] == said[False]
    assert [one[0] for one in said[False]] == [401, 401, 401, 200, 401, 401, 401, 401, 429, 429, 429] + [404] * 6


def test_two_places_are_two_visitors_where_no_address_is_kept(link, long, monkeypatch):
    """In a vault that keeps no addresses a visitor is told by the place's stand-in, and no address stands in it.
    Mutation: the visitor named by what is recorded, which is nothing there: everybody with the link is one."""
    from app.core import addresses, net_utils
    from app.core.config import settings
    monkeypatch.setattr(settings, "keep_no_addresses", True)
    monkeypatch.setattr(addresses, "_held", None)
    monkeypatch.setattr(addresses, "_made_here", True)
    monkeypatch.setattr(api, "get_client_ip", lambda request: None)
    asked = []
    for place in (HOME, "198.51.100.7", HOME):
        monkeypatch.setattr(net_utils, "current_client_ip", lambda place=place: place)
        _, whole = _ask(link, peek=True, meanwhile=lambda answer: asked.append(answer._account))
        assert whole
    assert asked[0] == asked[2] != asked[1] and all(addresses.STAND_IN_PREFIX in who for who in asked)
    assert not any(place in who for who in asked for place in (HOME, "198.51.100.7"))


# --------------------------------------------------------------------------------- the visitors' part of the room

def _visitor(i):
    return ll.Visitor(f"link {i}")


async def _hold(lists, account, size, got, let_go):
    async with lists.going_out(account, size) as out:
        got.append((account, out))
        await let_go.wait()


async def _turns():
    for _ in range(20):
        await asyncio.sleep(0)


def _room(asked, most=None, monkeypatch=None):
    """Who has room at once, of those that ``asked`` one after the other: (account, size)."""
    if monkeypatch:
        monkeypatch.setattr(ll, "most_at_once", lambda: most)

    async def go():
        lists, got, let_go = ll.Lists(_Places), [], asyncio.Event()
        tasks = []
        for account, size in asked:
            tasks.append(asyncio.ensure_future(_hold(lists, account, size, got, let_go)))
            await _turns()
        held = [str(account) for account, _ in got]
        let_go.set()
        await asyncio.gather(*tasks)
        return held
    return run_coroutine(go())


def test_all_visitors_together_have_half_of_the_room_and_who_is_signed_in_the_rest():
    many = [(_visitor(i), 4 * MiB) for i in range(5)]
    assert _room(many) == ["link 0", "link 1"]
    assert _room([*many, ("ada", 4 * MiB), ("ben", 4 * MiB)]) == ["link 0", "link 1", "ada", "ben"]
    assert ll.NOT_SIGNED_IN == ll.TOGETHER // 2 == 8 * MiB


def test_a_visitors_large_list_goes_beside_somebodys_where_the_vault_can_hold_both(monkeypatch):
    v, large = [_visitor(i) for i in range(3)], 20 * MiB
    both = [(v[0], large), (v[1], large), ("ada", large), ("ben", large)]
    assert _room(both, 40 * MiB, monkeypatch) == ["link 0", "ada"]
    assert _room(both, 40 * MiB - 1, monkeypatch) == ["link 0"]
    assert _room(both, None, monkeypatch) == ["link 0", "ada"]
    assert _room([("ada", large), (v[0], large)], 40 * MiB - 1, monkeypatch) == ["ada"]


def test_a_visitors_longest_list_is_half_of_somebodys(monkeypatch):
    monkeypatch.setattr(ll, "most_at_once", lambda: 100)

    def most(account):
        return ll.WholeList(account, None, None, None, None, view=None)._most
    assert (most("ada"), most(_visitor(1))) == (100, 50)


def test_however_many_visitors_stand_in_the_line_somebody_signed_in_waits_for_one(monkeypatch):
    """Everybody asks for the one large place; ada asks last."""
    monkeypatch.setattr(ll, "most_at_once", lambda: 20 * MiB)
    order = []

    async def go():
        lists = ll.Lists(_Places)

        async def one(account):
            async with lists.going_out(account, 20 * MiB):
                order.append(str(account))
                await asyncio.sleep(0)
        tasks = [asyncio.ensure_future(one(_visitor(i))) for i in range(6)]
        await asyncio.sleep(0)
        tasks.append(asyncio.ensure_future(one("ada")))
        await asyncio.gather(*tasks)
    run_coroutine(go())
    assert order.index("ada") == 1 and sorted(order[2:]) == [f"link {i}" for i in range(1, 6)]


@pytest.mark.parametrize("counts", (False, True))
def test_the_making_of_parts_takes_visitors_as_one_account(monkeypatch, counts):
    """And the counting. (visitors in the line of the counting each on their own: many links keep it from everybody)"""
    order = []
    monkeypatch.setattr(ll, "COUNTED_TOGETHER", 1)
    monkeypatch.setattr(ll, "READY", ((0, 1),))

    async def go():
        lists, begun = ll.Lists(_Places), asyncio.Event()

        async def first():
            async with lists._turn("somebody", counts):
                begun.set()
                await _turns()

        async def one(account):
            async with lists._turn(account, counts):
                order.append(str(account))
                await asyncio.sleep(0)
        tasks = [asyncio.ensure_future(first())]
        await begun.wait()
        for account in (*(_visitor(i) for i in range(5)), "ada", "ben"):
            tasks.append(asyncio.ensure_future(one(account)))
            await asyncio.sleep(0)
        await asyncio.gather(*tasks)
        assert not lists._makers and not lists._visitors.locked()
        assert not lists._making.locked() and not lists._counting.locked()
    run_coroutine(go())
    assert order[:3] == ["link 0", "ada", "ben"] and order[3:] == [f"link {i}" for i in range(1, 5)]


def test_a_visitor_makes_nobody_signed_in_give_way(monkeypatch):
    monkeypatch.setattr(ll, "most_at_once", lambda: 20 * MiB)
    monkeypatch.setattr(ll.GoingOut, "is_slow", lambda self: True)
    lists = ll.Lists(_Places)
    ada, guest = (ll.GoingOut(lists, who, 20 * MiB) for who in ("ada", _visitor(1)))
    for there, asks, goes in ((ada, "ben", [ada]), (ada, _visitor(2), []), (guest, "ben", [guest]),
                              (guest, _visitor(2), [guest])):
        lists._out = [there]
        assert lists._to_go_for(asks, 20 * MiB) == goes, (there.account, asks)


def test_a_visitor_is_the_link_and_the_address(link, long, places):  # noqa: F811
    _ask(link, peek=True)
    assert {account for _, account, _ in places.taken} == {f"lists:{link.link} {HOME}"} and places.held == 0


# ------------------------------------------------------------------------------------------------------ the page

_PAGE = r"""
const fs = require('fs'); const vm = require('vm');
const [file, given, press] = process.argv.slice(2); const answers = JSON.parse(given);
const made = {}; const buttons = [];
const element = () => { const held = new Set(['hidden']); const e = { textContent: '', value: '', disabled: false,
    classList: { add: (c) => held.add(c), remove: (c) => held.delete(c), contains: (c) => held.has(c) },
    addEventListener(type, fn) { this['on' + type] = fn; if (type === 'click') buttons.push(this); },
    appendChild() {}, setAttribute() {}, focus() {}, click() {}, remove() {} }; return e; };
const asked = []; const waits = []; const said = [];
const see = () => { const seen = ['loading', 'notice', 'content', 'dl-error'].filter((id) => made[id]
    && !made[id].classList.contains('hidden')).map((id) => id === 'content' ? id : id + ': ' + made[id].textContent);
    return seen.concat(buttons.map((b) => b.textContent + (b.disabled ? ' (off)' : ''))).join(' | '); };
const document = { readyState: 'complete', getElementById: (id) => (made[id] = made[id] || element()),
    createElement: element, querySelector: () => null, addEventListener() {}, body: element() };
const window = { location: { pathname: '/p/tok', search: '' }, history: { replaceState() {} } };
const fetch = async (url, init) => { asked.push(init.body); const [status, body, after] = answers.shift();
    return { status, headers: { get: (n) => n === 'Retry-After' ? after || null : null }, json: async () => body }; };
const wait = (fn, ms) => { waits.push(ms); said.push(see()); setTimeout(fn, 0); };
new vm.Script(fs.readFileSync(file, 'utf8')).runInNewContext({ document, window, fetch, URLSearchParams,
    setTimeout: wait, Math, Number });
setTimeout(() => { if (press) { buttons[0].onclick(); } setTimeout(() => process.stdout.write(JSON.stringify(
    { asked, waits, said, at_last: see() })), 60); }, 60);
"""
SCRIPT = Path(__file__).resolve().parents[1] / "static" / "js" / "public-link.js"
A_FILE = {"kind": "file", "name": "a.txt", "size": 1, "file_id": "f"}
BUSY = [503, {}, "5"]


def _open(*answers, press=False):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-", str(SCRIPT), json.dumps(answers), "press" if press else ""], input=_PAGE,
                          capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_the_page_opens_by_itself_once_the_vault_is_free():
    """Each wait is longer than the last, so those who were told the same moment do not come back together."""
    shown = _open(BUSY, BUSY, BUSY, [200, A_FILE])
    assert shown["asked"] == ['{"peek":true}'] * 4 and len(shown["waits"]) == 3
    assert all(5000 * n <= ms <= 7500 * n for n, ms in enumerate(shown["waits"], 1)), shown["waits"]
    assert set(shown["said"]) == {"loading: The service is busy. This page opens as soon as it answers."}
    assert shown["at_last"] == "content | Download"


@pytest.mark.parametrize("busy, times", ((BUSY, 4), ([503, {}], 1), ([503, {}, "600"], 1), ([503, {}, "soon"], 1)))
def test_it_does_not_ask_for_ever_nor_where_it_is_not_told_when(busy, times):
    shown = _open(*[busy] * 6)
    assert len(shown["asked"]) == times
    assert shown["at_last"] == "notice: The service is temporarily unavailable. Please try again shortly."


def test_a_download_asks_for_no_list_and_waits_for_a_busy_vault():
    shown = _open([200, A_FILE], BUSY, [200, {**A_FILE, "grant": "g"}], press=True)
    assert shown["asked"] == ['{"peek":true}', '{"listing":false}', '{"listing":false}']
    assert shown["said"][0] == "content | Waiting\u2026 (off)"
    assert shown["at_last"].startswith("content | Download")


def test_a_folder_too_large_is_said_in_the_words_the_vault_has_for_it():
    shown = _open([413, {"detail": api.LINKED_FOLDER_TOO_LONG, "reason": "too_long"}])
    assert shown["at_last"] == "notice: " + api.LINKED_FOLDER_TOO_LONG and len(shown["asked"]) == 1
