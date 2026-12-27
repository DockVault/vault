"""Offline: a list whose answer is sent whole (the last part of app/core/long_lists.py), for the files of a folder and
the shares somebody gave or was given.

  * the answer, written item by item, is byte for byte the one written at once, its ETag too, on the event loop or part
    by part in a thread, for an owner, a member, somebody with a share of a folder and a temporary credential of one;
  * how long a list is, is the number of its rows and the bytes of their names, asked without reading them;
  * a long one is made in parts in a thread while the loop answers others and other lists get their parts in between;
    each part has a session of its own, and nobody who waits holds one;
  * of the very long ones one at a time is made and sent; who waits too long is told "busy", and a client that is gone
    or reads slowly leaves nothing behind that others need;
  * whoever loses the vault, the folder or the account meanwhile is not shown the list;
  * the page asks for the open folder again only when it has its last answer, and the later the longer that took; what
    the person changes themselves is shown at once, and a busy server is waited for.
"""
import asyncio
import json
import re
import threading
import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_a_changed_vault_password import _node  # noqa: E402
from test_host_accounts import _file, _insert, _person, _vault, world  # noqa: E402,F401
from test_long_lists import _Places  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import database, endpoint_permissions, hash_slots, off_loop  # noqa: E402
from app.core import long_lists as ll, response_hash_utils as R, upload_marker  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402

pytestmark = pytest.mark.unit

ON_THE_LOOP, IN_A_THREAD = 10 ** 9, -1       # ll.AT_ONCE_ROWS


@pytest.fixture(autouse=True)
def places(monkeypatch):
    """The long lists of each test's own, and their places in memory."""
    places = _Places()
    monkeypatch.setattr(ll, "_lists", ll.Lists(lambda: places))
    ll._lists._making = asyncio.Semaphore(1)
    return places


@pytest.fixture(autouse=True)
def text_ids(monkeypatch):
    """A scope keeps its ids as text, which PostgreSQL reads as ids; SQLite's id type is taught the same, before the
    database is made (its bind processors are kept per database)."""
    from sqlalchemy.sql import sqltypes
    original = sqltypes.Uuid.bind_processor

    def bind_processor(self, dialect):
        inner = original(self, dialect)
        return inner and (lambda value: inner(uuid.UUID(value) if isinstance(value, str) else value))
    monkeypatch.setattr(sqltypes.Uuid, "bind_processor", bind_processor)


def _raw(endpoint):
    while hasattr(endpoint, "__wrapped__"):
        endpoint = endpoint.__wrapped__
    return endpoint


def _request(**headers):
    return SimpleNamespace(headers={"authorization": "Bearer t", **headers}, method="GET", state=SimpleNamespace(),
                           url=SimpleNamespace(path="/"), client=SimpleNamespace(host="192.0.2.10"))


async def _never():
    await asyncio.sleep(3600)


async def _sent(answer, send=None):
    got = []

    async def keep(message):
        got.append(message)
    await answer({"type": "http"}, _never, send or keep)
    return got


def _got(answer):
    """(status, headers, body) of what the client is sent."""
    sent = run_coroutine(_sent(answer))
    return sent[0]["status"], sent[0]["headers"], b"".join(m["body"] for m in sent[1:])


# --------------------------------------------------------------------------- the same bytes

def _written(answer, items):
    """``items`` written in two parts."""
    answer.add(items[:1])
    answer.add(items[1:])
    return answer.answer()


ITEMS = [
    [],
    [{"id": "1", "name": "Ω «report» \"a\\b\"\n.pdf", "size": 3, "modified": None}],
    [{"z": 1, "a": {"y": [1, 2, {"c": None, "b": True}], "x": 1.5}, "when": datetime(2026, 1, 2, 3, 4, 5)},
     {"id": uuid.UUID(int=5), "name": "\u2028 😀"}, {}],
]


@pytest.mark.parametrize("items", ITEMS, ids=("none", "one", "three"))
@pytest.mark.parametrize("piece", (1, 60, ll.PIECE_BYTES))
def test_a_list_written_item_by_item_is_the_one_written_at_once(monkeypatch, items, piece):
    monkeypatch.setattr(R, "PIECE_BYTES", piece)
    whole = {"items": items}
    digest = R.compute_response_hash(whole)
    old, new = R.create_cached_response(whole, digest), _written(R.ItemsWithETag(_request()), items)
    assert (new.body, new.status_code, new.raw_headers) == (old.body, old.status_code, old.raw_headers)
    again = _written(R.ItemsWithETag(_request(**{"If-None-Match": f'W/"{digest}"'})), items)
    assert (again.status_code, again.body) == (304, b"")
    assert again.raw_headers == R.create_not_modified_response().raw_headers
    framework, ours = JSONResponse(jsonable_encoder(items)), _written(R.JsonList(), items)
    assert (ours.body, ours.raw_headers) == (framework.body, framework.raw_headers)
    if piece == 1 and len(items) == 3:
        assert len(ours.pieces) == 4
        sent = run_coroutine(_sent(ours))
        assert [m.get("more_body") for m in sent[1:]] == [True, True, True, False] and not ours.pieces
        assert b"".join(m["body"] for m in sent[1:]) == framework.body


@pytest.fixture
def folder(world, monkeypatch):
    """olga's vault: a folder of three files and a folder, and beside it one that a scope does not reach. max is a
    member, sam was given a share of the folder."""
    w = world
    monkeypatch.setattr(upload_marker, "list_folder", lambda vault_id, folder_id: [])
    monkeypatch.setattr(PermissionService, "_sharing_enabled", lambda self: True)
    w.caps = ["vault.see_files"]
    w.olga, w.max, w.sam = (_person(w, name) for name in ("olga", "max", "sam"))
    w.V = _vault(w, w.olga, "Plans")
    w.top = _insert(w, "folders", vault_id=w.V, name="Photos")
    w.may = w.top                               # what the credential's scope holds
    w.other = _insert(w, "folders", vault_id=w.V, name="Letters")
    _insert(w, "folders", vault_id=w.V, name="2026", parent_folder_id=w.top)
    for size in (3, 4, 5):
        _file(w, w.V, size, folder=w.top, uploaded_by=w.olga, modified_by=w.max if size == 4 else None)
    _file(w, w.V, 6, folder=w.other, uploaded_by=w.olga)
    _insert(w, "vault_members", vault_id=w.V, user_id=w.max, read_permission=True)
    tag = _insert(w, "share_tags", name="Normal", is_active=True)
    share = _insert(w, "shares", creator_id=w.olga, vault_id=w.V, tag_id=tag, target_type="folder",
                    target_folder_id=w.top, claim_audience="users", audience_user_ids=[str(w.sam)],
                    audience_department_ids=[], expires_at=datetime.utcnow() + timedelta(days=1), view_only=False,
                    view_only_preview=False, status="active", created_at=datetime.utcnow())
    w.claim = _insert(w, "share_claims", share_id=share, user_id=w.sam, claimed_at=datetime.utcnow(),
                      download_count=0, preview_count=0, revoked=False)
    return w


@pytest.fixture
def signed_in(folder, monkeypatch):
    """What a token stands for, asked again in the thread: whoever asks (w.who), until w.ended. Who holds the endpoint
    permission is its own tests' matter (tests/test_endpoint_permission_decision.py)."""
    w = folder
    w.ended = False

    def user_for_token(token, db, *, let_in_before):
        assert let_in_before and threading.current_thread().name.startswith("stored-bytes")
        if w.ended:
            raise HTTPException(status_code=401, detail="Session has been terminated. Please login again.")
        return _viewer(w, db, w.who)
    monkeypatch.setattr(api, "_user_for_token", user_for_token)
    monkeypatch.setattr(endpoint_permissions, "check_endpoint_permission", lambda *a, **k: None)
    monkeypatch.setattr(database, "SessionLocal", w.factory)
    return w


def _viewer(w, db, who):
    if who != "credential":
        return db.get(m.User, getattr(w, who))
    user = db.get(m.User, w.olga)
    user._is_temp_session, user._temp_scope, user._temp_vault_mode = True, {"vault_caps_default": []}, "selected"
    user._temp_vault_caps = {str(w.V): w.caps}
    user._temp_vault_scope = {str(w.V): getattr(w, "scope", None) or {"files": [], "folders": [str(w.may)]}}
    return user


async def _list(w, db, who, folder_id=None):
    return await _raw(api.list_vault_files)(
        request=_request(), vault_id=w.V, folder_id=str(folder_id) if folder_id else None,
        current_user=_viewer(w, db, who), db=db, x_vault_password=None)


class _Now(datetime):
    """The time an upload under way is said to be of, which would else differ between two answers."""

    @classmethod
    def utcnow(cls):
        return cls(2026, 1, 2)


@pytest.mark.parametrize("who, sees", (("olga", 5), ("max", 5), ("sam", 5), ("credential", 5)))
def test_each_kind_of_person_gets_the_same_bytes_from_a_thread(signed_in, monkeypatch, who, sees):
    w, made_in, real = signed_in, [], api._listed_items
    w.who = who
    monkeypatch.setattr(ll, "PART_ROWS", 2)
    monkeypatch.setattr(upload_marker, "list_folder", lambda vault_id, folder_id: [
        {"enc_name": "x" * 30, "member_id": str(w.max), "web": False}])
    monkeypatch.setattr("app.core.security.decrypt_upload_marker_name", lambda vault, folder, name: "coming.bin")
    monkeypatch.setattr(api, "datetime", _Now)

    def noted(*args):
        made_in.append(threading.current_thread().name.rsplit("_", 1)[0])
        return real(*args)
    monkeypatch.setattr(api, "_listed_items", noted)
    answers = {}
    for at_once in (ON_THE_LOOP, IN_A_THREAD):
        monkeypatch.setattr(ll, "AT_ONCE_ROWS", at_once)
        for where in (None, w.top):
            with w.factory() as db:
                out = run_coroutine(_list(w, db, who, where))
                assert isinstance(out, ll.WholeList) == (at_once == IN_A_THREAD) != db.in_transaction()
            answers[at_once, where] = _got(out)
    for where in (None, w.top):
        assert answers[ON_THE_LOOP, where] == answers[IN_A_THREAD, where]
        assert answers[IN_A_THREAD, where][0] == 200
    assert set(made_in[:2]) == {"test-coroutine"} and set(made_in[2:]) == {"stored-bytes"} and len(made_in) == 2 + 1 + 2
    assert len(json.loads(answers[IN_A_THREAD, w.top][2])["items"]) == sees
    top = {i["name"] for i in json.loads(answers[IN_A_THREAD, None][2])["items"]}
    assert top == ({"Photos", "Letters", "coming.bin"} if who in ("olga", "max") else {"Photos"})


@pytest.fixture
def asked(folder, monkeypatch):
    """Whose shares were asked for, and with which departments (w.departments) their cards were made. Every share is
    addressed to everybody, the claimed one too: SQLite cannot look into the lists of people and departments."""
    asked, real, cards, folder.departments = [], api._shares_to, api._shares_received, ["Sales"]

    def noted(db, who):
        gids, claimed, _pushed = real(db, who)
        return gids, claimed, db.query(m.Share).order_by(m.Share.created_at.desc())

    def made(db, who, gids, rows, pushed, *away):
        asked.append((who, gids))
        return cards(db, who, gids, rows, pushed, *away)
    monkeypatch.setattr(api, "_shares_to", noted)
    monkeypatch.setattr(api, "_shares_received", made)
    monkeypatch.setattr(api, "_user_group_ids", lambda db, who: list(folder.departments))
    return asked


@pytest.mark.parametrize("route, who, names", (
    ("list_my_shares", "olga", ["Photos"]), ("list_shared_with_me", "sam", None)))
def test_a_long_list_of_shares_is_the_short_one_written_out(signed_in, asked, monkeypatch, route, who, names):
    w = signed_in
    w.who = who

    def ask():
        with w.factory() as db:
            return run_coroutine(_raw(getattr(api, route))(
                request=_request(), current_user=db.get(m.User, getattr(w, who)), db=db))
    cards = ask()
    assert len(cards) == 1 and (names is None or [c["target_name"] for c in cards] == names)
    whole = JSONResponse(jsonable_encoder(cards))
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)
    assert _got(ask()) == (200, whole.raw_headers, whole.body)


def test_the_length_of_a_list_is_its_rows_and_its_names_of_folders_as_of_files(signed_in, monkeypatch):
    from sqlalchemy import event
    w, seen = signed_in, []
    event.listen(w.engine, "before_cursor_execute", lambda *a: seen.append(a[2]))
    with w.factory() as db:
        def at_once():
            seen.clear()
            says = ll.goes_at_once(db, *api._listed_texts(db, w.V, w.top))
            assert len(seen) == 1, "one question, however many rows"
            return says
        assert at_once()
        for table, column in (("folders", "enc_name"), ("files", "enc_name"), ("files", "enc_mime")):
            t = w.md.tables[table]
            mine = t.c.parent_folder_id if table == "folders" else t.c.folder_id
            with w.engine.begin() as c:
                c.execute(t.update().where(mine == w.top).values({column: "x" * ll.SHORT_BYTES}))
            assert not at_once(), (table, column)
            with w.engine.begin() as c:
                c.execute(t.update().where(mine == w.top).values({column: None}))
        for most, says in ((3, False), (4, True)):
            monkeypatch.setattr(ll, "AT_ONCE_ROWS", most)
            assert at_once() is says
    with w.engine.begin() as c:                 # the parts are of the same bytes
        t = w.md.tables["folders"]
        c.execute(t.update().where(t.c.parent_folder_id == w.top).values(enc_name="é" * 50, name=None))
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)
    w.who = "olga"
    with w.factory() as db:
        answer = run_coroutine(_list(w, db, "olga", w.top))
        rows = run_coroutine(off_loop.run_to_end(ll._on_its_own_session, answer._first))
    assert [size > 0 for _, _, size in rows] == [True] * 4 and rows[0][2] == 100


# --------------------------------------------------------------------------- off the loop, part by part

@pytest.fixture
def sessions(monkeypatch):
    """The sessions the lists open: how many are open now."""
    open_now = []

    class Session:
        def __init__(self):
            open_now.append(self)

        def rollback(self):
            pass

        def get_transaction(self):
            return None

        def get_bind(self):
            return SimpleNamespace(dialect=SimpleNamespace(name="sqlite"))

        def close(self):
            open_now.remove(self)
    monkeypatch.setattr(database, "SessionLocal", Session)
    return open_now


def _whole(account, parts=1, read=None, size=0):
    """A list of ``account`` in so many parts, one row each, of ``size`` bytes."""
    read = read or (lambda s, ids: list(ids))
    return ll.WholeList(account, lambda s: None, lambda s, who: [(n, "", size or ll.PART_BYTES) for n in range(parts)],
                        lambda s, who, ids: {one: one for one in read(s, ids)}, R.JsonList(), view=ll.its_own)


def test_a_list_that_does_not_say_what_decides_who_sees_what_is_not_made():
    """Texts made while somebody might see more would go out after they may not, and nobody would notice."""
    with pytest.raises(TypeError, match="view"):
        ll.WholeList("ada", None, None, None, R.JsonList())
    with pytest.raises(TypeError, match="view"):
        ll.answer(None, "notes", [], None, {}, "ada")


def test_how_each_row_stands_is_asked_once_and_the_text_of_one_that_stands_otherwise_is_made_again(sessions, places):
    """(mutations: the texts kept however their rows stand -> what was 0 while it was shown is sent; all of them made
    again, or asked in every part)"""
    stand, read, asked = {0: "shown", 1: "shown", 2: "hidden", 3: "hidden"}, [], []

    def of(session, who, ids):
        read.append(ids)
        made = {one: (stand[one], one if stand[one] == "shown" else None) for one in ids}
        if len(read) == 4:                                  # all is made once
            stand.update({0: "hidden", 2: "shown"})
        return made

    def stands(session, who):
        asked.append(len(read))
        return dict(stand)
    whole = ll.WholeList("ada", lambda s: None, lambda s, who: [(n, "", ll.PART_BYTES if n < 4 else 0) for n in stand],
                         of, R.JsonList(), view=ll.its_own, stands=stands)
    status, _headers, body = _got(whole)
    assert (status, json.loads(body)) == (200, [1, 2]) and sorted(read[4:]) == [[0], [2]], read
    assert read[:4] == [[0], [1], [2], [3]] and asked == [4, 6] and whole._bytes == 2


VERY_LONG = 1 + ll.ONE_ACCOUNT // ll.PART_BYTES


async def _until(so):
    for _ in range(2000):
        if so():
            return
        await asyncio.sleep(.01)
    raise AssertionError("it did not come to that")


def test_others_are_answered_while_a_list_is_made(sessions, places):
    async def drive():
        free, seen = threading.Event(), []

        def read(session, ids):
            assert free.wait(20), "the loop did nothing while the list was made"
            seen.append((len(sessions), places.held))
            return ids
        asyncio.get_running_loop().call_later(.05, free.set)       # only a loop that goes on sets it
        sent = await _sent(_whole("ada", 3, read))
        assert json.loads(b"".join(m["body"] for m in sent[1:])) == [0, 1, 2]
        assert seen == [(1, 1)] * 3 and not sessions and not places.held
        assert {kind for _body, _account, kind in places.taken} == {ll.PART_OF_ROWS}
        assert [body for body, _account, _kind in places.taken] == [0, 0] + [ll.PART_BYTES] * (3 + 1)
    run_coroutine(drive())


def test_a_list_gets_its_parts_between_those_of_a_longer_one_and_whoever_waits_holds_nothing(sessions, places,
                                                                                               monkeypatch):
    monkeypatch.setattr(ll, "PART_ROWS", 1)

    async def drive():
        done, begun = [], asyncio.Event()
        loop = asyncio.get_running_loop()

        def read(who):
            def of(session, ids):
                loop.call_soon_threadsafe(begun.set)
                time.sleep(.01)
                assert len(sessions) == 1
                done.append(who)
                return ids
            return of
        long = asyncio.create_task(_sent(_whole("ada", 60, read("ada"), 1)))
        await begun.wait()
        await _sent(_whole("bob", 2, read("bob")))
        assert done.count("ada") < 20 and not long.done()
        await long
    run_coroutine(drive())


def test_of_the_very_long_ones_one_at_a_time_and_who_waits_too_long_is_told_busy(sessions, places, monkeypatch):
    async def drive():
        go, making = threading.Event(), []

        def read(who):
            def of(session, ids):
                making.append(who)
                assert go.wait(20)
                return ids
            return of
        first = asyncio.create_task(_sent(_whole("ada", VERY_LONG, read("ada"))))
        await _until(lambda: making)
        monkeypatch.setattr(ll, "WAIT_SECONDS", .05)
        with pytest.raises(hash_slots.Busy):
            # The question for its rows is a part like others, and the first one's part is not over.
            loop = asyncio.get_running_loop()
            loop.call_later(.2, go.set)
            loop.call_later(.2, lambda: monkeypatch.setattr(ll.Lists, "_fits", lambda *a, **k: False))
            await _sent(_whole("bob", VERY_LONG, read("bob")))
        await first
        assert set(making) == {"ada"} and not sessions and not places.held
        monkeypatch.undo()
    run_coroutine(drive())


def test_no_memory_for_a_part_is_busy_and_not_a_shorter_list(sessions, places):
    async def drive():
        def read(session, ids):
            places.none = True
            return ids
        sent = []

        async def send(message):
            sent.append(message)
        with pytest.raises(hash_slots.Busy):
            await _sent(_whole("ada", 3, read), send)
        assert sent == [] and not sessions and not places.held and not ll._lists._out
    run_coroutine(drive())


def test_a_client_that_leaves_ends_the_making(sessions, places):
    async def drive():
        made, gone = [], asyncio.Event()
        loop = asyncio.get_running_loop()

        async def receive():
            await gone.wait()
            return {"type": "http.disconnect"}

        def read(session, ids):
            made.append(ids)
            loop.call_soon_threadsafe(gone.set)
            time.sleep(.05)
            return ids
        sent = []

        async def send(message):
            sent.append(message)
        # (mutation: raised instead -> the log tells of an unhandled exception each time somebody closes the page.)
        await _whole("ada", 50, read)({"type": "http"}, receive, send)
        assert [m.get("status") for m in sent] == [499, None] and sent[1]["body"] == b""
        assert len(made) < 5 and not sessions and not places.held and not ll._lists._out
    run_coroutine(drive())


def test_a_cancelled_request_waits_for_its_part_and_leaves_nothing_behind(sessions, places):
    async def drive():
        go, begun, made = threading.Event(), threading.Event(), []

        def read(session, ids):
            begun.set()
            assert go.wait(20)
            made.append(ids)
            return ids
        task = asyncio.create_task(_sent(_whole("ada", 3, read)))
        await _until(begun.is_set)
        task.cancel()
        await asyncio.sleep(.05)
        assert not task.done() and len(sessions) == 1              # its thread still uses the session
        go.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert len(made) == 1 and not sessions and not places.held and not ll._lists._out
    run_coroutine(drive())


def test_a_client_that_reads_slowly_holds_no_place_and_no_session(sessions, places, monkeypatch):
    monkeypatch.setattr(R, "PIECE_BYTES", 1)

    async def drive():
        taken, held = asyncio.Event(), []

        async def slowly(message):
            held.append(ll._lists._out[0].size)
            await taken.wait()
        slow = asyncio.create_task(_sent(_whole("ada", VERY_LONG), slowly))
        await _until(lambda: held)
        assert not sessions and not places.held and not slow.done()
        assert len(await _sent(_whole("bob"))) == 3                # a shorter one of somebody else goes meanwhile
        taken.set()
        await slow
        assert held[0] > ll.ONE_ACCOUNT and held[1:] == sorted(held[1:], reverse=True) and held[-1] == 1
    run_coroutine(drive())


# --------------------------------------------------------------------------- what changed while it waited

async def _changed_while_it_waits(w, ask, change, when="waiting"):
    """What the answer of ``ask(db)`` is, or raises, when ``change(w)`` happens while it waits for its turn, or while it
    has it and stands ready in its thread, or between two of its parts."""
    with w.factory() as db:
        answer = await ask(db)
        assert isinstance(answer, ll.WholeList) and not db.in_transaction()
    if when == "between two parts":
        rows = answer._first
        answer._first = lambda session: [rows(session), change(w)][0]
        return b"".join(m["body"] for m in (await _sent(answer))[1:])
    if when == "standing ready":
        with ll._lists._at_work:
            waiting = asyncio.create_task(_sent(answer))
            await _until(lambda: ll._lists._out and ll._lists._places().held)      # counted before, and not made
            await asyncio.sleep(.05)
            change(w)
        return b"".join(m["body"] for m in (await waiting)[1:])
    ll._lists._counting = asyncio.Lock()        # of this event loop
    async with ll._lists._counting:
        waiting = asyncio.create_task(_sent(answer))
        await _until(lambda: ll._lists._counting._waiters)
        change(w)
    return b"".join(m["body"] for m in (await waiting)[1:])


def _end(w):
    w.ended = True


@pytest.mark.parametrize("who, change, status", (
    ("max", lambda w: _leave(w), 403),
    ("sam", lambda w: _revoke(w), 403),
    ("olga", lambda w: _empty(w), 404),
    ("olga", _end, 401),
    ("olga", lambda w: _lock_up(w), 401),
    ("credential", lambda w: setattr(w, "caps", ["file.upload"]), 403),
    ("credential", lambda w: setattr(w, "may", w.other), 404),
), ids=("no longer a member", "the share taken back", "the folder deleted", "the session ended", "a vault password set",
        "the credential's right taken away", "the credential's folder taken away"))
@pytest.mark.parametrize("when", ("waiting", "standing ready", "between two parts"))
def test_what_ends_while_a_list_waits_is_not_shown(signed_in, monkeypatch, who, change, status, when):
    w = signed_in
    w.who = who
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)
    with pytest.raises((HTTPException, api.PasswordRequiredError)) as refused:
        run_coroutine(_changed_while_it_waits(w, lambda db: _list(w, db, who, w.top), change, when))
    assert _answered(refused.value)[0] == status, refused.value


def _answered(refused):
    """What the person is answered: a vault's refusal of the password goes to the one handler for it whole."""
    if isinstance(refused, HTTPException):
        return refused.status_code, {"detail": refused.detail}
    answer = run_coroutine(api._file_service_error_handler(None, refused))
    return answer.status_code, json.loads(answer.body)


def test_a_password_set_while_the_door_looks_at_the_old_one_is_not_taken_for_the_one_that_was_right(signed_in,
                                                                                                    monkeypatch):
    """(mutation: read after the door's check -> what it is compared with is the new one, and every part passes.)"""
    w, real, asked = signed_in, api.VaultService.get_vault, []
    w.who = "olga"
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)

    def door(self, *args, **kw):
        vault = real(self, *args, **kw)
        if not asked:
            asked.append(_lock_up(w))
        return vault
    monkeypatch.setattr(api.VaultService, "get_vault", door)
    with w.factory() as db:
        answer = run_coroutine(_list(w, db, "olga", w.top))
    with pytest.raises(api.PasswordRequiredError) as refused:
        _got(answer)
    status, said = _answered(refused.value)
    assert status == 401 and "changed in the meantime" in said["detail"] and said["reason"] == "password_changed"


def test_a_list_that_waited_is_the_one_of_now(signed_in, monkeypatch):
    w = signed_in
    w.who = "olga"
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)
    out = run_coroutine(_changed_while_it_waits(
        w, lambda db: _list(w, db, "olga", w.top), lambda w: _file(w, w.V, 7, folder=w.top, uploaded_by=w.olga)))
    assert len(json.loads(out)["items"]) == 5


def test_a_part_is_read_by_its_ids_and_shows_only_what_is_still_in_the_folder(signed_in, monkeypatch):
    """(mutation: a part asked for its vault and folder too -> with many vaults the database went through the top of
    all of them for every part; not looked at after it is read -> a file that was moved away, or is past its date, is
    shown.)"""
    from sqlalchemy import event
    w, seen = signed_in, []
    w.who = "olga"
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)

    def noted(*asked):
        seen.append(asked[2])
    for where in (w.top, None):
        with w.factory() as db:
            answer = run_coroutine(_list(w, db, "olga", where))
            rows = [one for one, _, _ in run_coroutine(off_loop.run_to_end(ll._on_its_own_session, answer._first))]
        files = [one for of, one in rows if of is m.File]
        if where:
            t = w.md.tables["files"]
            with w.engine.begin() as c:
                c.execute(t.update().where(t.c.id == files[0]).values(folder_id=w.other))
                c.execute(t.update().where(t.c.id == files[1]).values(expires_at=datetime.utcnow() - timedelta(days=1)))
        event.listen(w.engine, "before_cursor_execute", noted)
        shown = run_coroutine(off_loop.run_to_end(ll._on_its_own_session, lambda session: answer._read(
            session, answer._let_in(session), rows))).values()
        event.remove(w.engine, "before_cursor_execute", noted)
        if where:
            assert [i["id"] for i in shown if i["type"] == "file"] == [str(files[2])]
            assert [i["name"] for i in shown if i["type"] == "folder"] == ["2026"]
        else:
            assert {"Photos", "Letters"} <= {i["name"] for i in shown}
    read = [" ".join(one.split("WHERE", 1)[1].split()) for one in seen
            if re.search(r"FROM (files|folders)\s+WHERE", one) and ".enc_name" in one.split("FROM")[0]]
    assert len(read) >= 3 and all(re.fullmatch(r"(files|folders)\.id IN \([^()]*\)", one) for one in read), read


def test_the_shares_of_a_session_that_ended_while_they_waited_are_not_shown(signed_in, monkeypatch):
    w = signed_in
    w.who = "olga"
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)

    def ask(db):
        return _raw(api.list_my_shares)(request=_request(), current_user=db.get(m.User, w.olga), db=db)
    assert len(json.loads(run_coroutine(_changed_while_it_waits(w, ask, lambda w: None)))) == 1
    with pytest.raises(HTTPException) as refused:
        run_coroutine(_changed_while_it_waits(w, ask, _end))
    assert refused.value.status_code == 401


def test_the_shares_addressed_to_somebody_are_asked_again_after_a_wait(signed_in, asked, monkeypatch):
    """The departments among them: read before the wait, they are those of then."""
    w = signed_in
    w.who = "sam"
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", IN_A_THREAD)

    def ask(db):
        return _raw(api.list_shared_with_me)(request=_request(), current_user=db.get(m.User, w.sam), db=db)
    got = run_coroutine(_changed_while_it_waits(w, ask, lambda w: setattr(w, "departments", ["Support"])))
    assert asked[-1] == (w.sam, ["Support"]) and len(json.loads(got)) == 1


@pytest.mark.parametrize("rows", (ON_THE_LOOP, IN_A_THREAD), ids=("short", "long"))
def test_whom_a_share_is_for_is_looked_at_beside_the_query(signed_in, asked, monkeypatch, rows):
    """Here the query gives every share (``asked``), and one for somebody else is still not shown."""
    w = signed_in
    w.who = "sam"
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", rows)
    shares = w.md.tables["shares"]
    with w.engine.begin() as c:
        c.execute(w.md.tables["share_claims"].delete())

    def seen_by_sam(audience):
        with w.engine.begin() as c:
            c.execute(shares.update().values(claim_audience="users", audience_user_ids=[str(audience)]))
        with w.factory() as db:
            got = run_coroutine(_raw(api.list_shared_with_me)(
                request=_request(), current_user=db.get(m.User, w.sam), db=db))
        return [card["status"] for card in (got if isinstance(got, list) else json.loads(_got(got)[2]))]
    assert seen_by_sam(w.sam) == ["available"] and seen_by_sam(w.max) == []


def _lock_up(w):
    t = w.md.tables["vaults"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == w.V).values(password_hash="$argon2id$another"))


def _leave(w):
    t = w.md.tables["vault_members"]
    with w.engine.begin() as c:
        c.execute(t.delete().where(t.c.user_id == w.max))


def _revoke(w):
    t = w.md.tables["share_claims"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == w.claim).values(revoked=True))


def _empty(w):
    f, d = w.md.tables["files"], w.md.tables["folders"]
    with w.engine.begin() as c:
        c.execute(f.update().where(f.c.folder_id == w.top).values(folder_id=w.other, modified_by=None))
        c.execute(d.delete().where(d.c.parent_folder_id == w.top))
        c.execute(w.md.tables["share_claims"].delete())
        c.execute(w.md.tables["shares"].delete())
        c.execute(d.delete().where(d.c.id == w.top))


# --------------------------------------------------------------------------- the page that asks again

# The server takes ``slow`` ms for each answer on the page's clock; while ``hold`` is set, the answer does not come.
PAGE_WITH_A_SLOW_SERVER = """
    let slow = 0, hold = null;
    const quick = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
        const said = await quick(url, opts);
        if (hold) await hold;
        clock += slow;
        return said;
    };
    server.password = null;
    await open(null);
    const asked = async (ticks) => {
        server.sent.length = 0;
        for (let i = 0; i < ticks; i += 1) await tick();
        return server.sent.length;
    };
"""


def test_the_page_asks_every_six_seconds_and_rests_ten_times_as_long_as_an_answer_took():
    got = _node(PAGE_WITH_A_SLOW_SERVER + """
    const quickly = await asked(10);
    slow = 500;                                  // rests 5 s: less than the six seconds it waits anyway
    const middling = await asked(10);
    slow = 3000;                                 // rests 30 s after each answer
    const slowly = await asked(20);
    slow = 0;
    server.items = [{ id: 'g', type: 'file', name: 'new.txt' }];
    server.sent.length = 0;
    await loadVaultFiles();                      // the person's own change
    const own = { asked: server.sent.length, drawn };
    slow = 3000; await asked(6); slow = 0;       // it was asked within these 36 s, and rests
    await tick();
    const rests = state.fileWatch.notBefore > clock + FILE_WATCH_MS;
    state.currentFolderId = 'another';           // another folder is not left alone for the long one's sake
    const elsewhere = [rests, await asked(1)];
    out({ quickly, middling, slowly, own, elsewhere });""")
    assert got["quickly"] == got["middling"] == 10
    # 3 s for an answer and 30 s of rest are 33 of every 39 or so seconds the ticks and the answers take.
    assert 3 <= got["slowly"] <= 5
    assert got["own"] == {"asked": 1, "drawn": ["new.txt"]}
    assert got["elsewhere"] == [True, 1]


# A server that marks each list and answers 304 to whoever has it, as the vault does (ItemsWithETag).
PAGE_WITH_MARKS = """
    const plain = globalThis.fetch, asks = [];
    globalThis.fetch = async (url, opts) => {
        const said = await plain(url, opts);
        if (said.status !== 200) return said;
        const mark = JSON.stringify(server.items), had = ((opts && opts.headers) || {})['If-None-Match'] || null;
        asks.push([had === null ? 'whole' : 'anything new', had === mark ? 304 : 200]);
        if (had === mark) return { status: 304, ok: false, headers: { get: () => null },
                                   json: async () => { throw new Error('nothing to read'); } };
        return { ...said, headers: { get: (h) => (h === 'ETag' ? mark : said.headers.get(h)) } };
    };
    const A = [{ id: 'f', type: 'file', name: 'a.txt' }], B = [...A, { id: 'g', type: 'file', name: 'b.txt' }];
    server.password = null; server.items = A;
    await open(null);
    const turns = async (n) => { asks.length = 0; for (let i = 0; i < n; i += 1) await tick(); return asks.slice(); };
"""


def test_the_page_asks_whether_anything_is_new():
    got = _node(PAGE_WITH_MARKS + """
    const quiet = await turns(4);
    server.items = B;                            // another person adds a file
    const added = [await turns(1), drawn], then = await turns(2);
    const marked = globalThis.fetch;             // "nothing new" takes a long folder's server as long as the list does
    globalThis.fetch = async (url, opts) => { const said = await marked(url, opts); clock += 3000; return said; };
    await turns(1);
    out({ quiet, added, then, rest: state.fileWatch.rest, rested: (await turns(3)).length });""")
    assert got["quiet"] == [["whole", 200]] + [["anything new", 304]] * 3
    assert got["added"] == [[["anything new", 200], ["whole", 200]], ["a.txt", "b.txt"]]
    assert got["then"] == [["anything new", 304]] * 2
    assert (got["rest"], got["rested"]) == (30000, 0)


def test_a_list_read_another_way_takes_its_mark_away():
    """Mutation: the mark sent though the page shows another list: a change taken back is never shown, caught."""
    got = _node(PAGE_WITH_MARKS + """
    await turns(2);                              // the mark of A
    server.items = B; await loadVaultFiles();    // the person's own change: B is on the page
    server.items = A;                            // another person takes it back
    const back = [await turns(1), drawn];
    state.currentFolderId = 'another'; server.items = B; await loadVaultFiles(); server.items = A;
    const elsewhere = [await turns(1), drawn];
    out({ back, elsewhere });""")
    assert got["back"] == [[["whole", 200], ["whole", 200]], ["a.txt"]]
    assert got["elsewhere"] == [[["whole", 200], ["whole", 200]], ["a.txt"]]


def test_a_hidden_tab_asks_nothing_and_asks_at_once_when_it_is_back():
    got = _node(PAGE_WITH_MARKS + """
    await turns(2);
    document.hidden = true; server.items = B;
    const hidden = await turns(5);
    document.hidden = false; asks.length = 0;
    await refreshFilesIfChanged();               // what the page does as the tab is shown again
    out({ hidden, back: [asks.length, drawn] });""")
    assert got == {"hidden": [], "back": [2, ["a.txt", "b.txt"]]}


def test_the_page_does_not_ask_again_while_its_last_question_waits():
    got = _node(PAGE_WITH_A_SLOW_SERVER + """
    let come;
    hold = new Promise((done) => { come = done; });
    server.sent.length = 0;
    const first = tick();
    for (let i = 0; i < 5; i += 1) { clock += FILE_WATCH_MS; await Promise.race([ticks.at(-1)(), Promise.resolve()]); }
    const waiting = server.sent.length;
    hold = null; come(); await first;
    const rested = await asked(3);               // that answer took 36 s
    startVaultFileWatch();                       // the vault opened anew: asked again at the next tick
    out({ waiting, rested, anew: await asked(1) });""")
    assert got == {"waiting": 1, "rested": 0, "anew": 1}


def test_the_page_waits_for_a_busy_server_and_keeps_the_list_it_shows():
    got = _node(PAGE_WITH_A_SLOW_SERVER + """
    let busy = 0;
    _retryAfterMs = (said) => (said ? Number(said) * 1000 : null);
    const answered = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
        if (busy < 1) return answered(url, opts);
        busy -= 1; server.sent.push('busy');
        const no = answer(503, { detail: 'The server is busy.', reason: 'busy' });
        return { ...no, headers: { get: (h) => (h === 'Retry-After' ? '5' : no.headers.get(h)) } };
    };
    server.items = [{ id: 'g', type: 'file', name: 'new.txt' }];
    busy = 2; server.sent.length = 0; waited.length = 0;
    const came = [await loadVaultFiles(), server.sent.length, drawn, waited.filter((ms) => ms >= 5000).length];
    server.items = [{ id: 'h', type: 'file', name: 'newer.txt' }];
    busy = 99;
    await tick();                                // the watch: not a word, and nothing changes
    const watched = [said.slice(), drawn];
    const refused = [await loadVaultFiles(), drawn];
    out({ came, watched, refused });""")
    assert got["came"] == [True, 3, ["new.txt"], 2]
    assert got["watched"] == [[], ["new.txt"]]
    assert got["refused"] == [False, ["new.txt"]]
