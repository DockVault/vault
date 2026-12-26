"""Offline: the lists that make nobody else wait (app/core/made_aside.py), each asked through the whole app.

  * for each kind of person the answer made in a thread is the short one's to the letter, status and headers too, a page
    of it and "you have it already" (304) as well, and holds that person's own rows and nobody else's, in one order;
  * the web app's page, whose session is a cookie's, is let in again as a client with a token is;
  * others are answered while it is made, on a database session of its own that is given back;
  * whatever ends or changes while it waits for its turn is seen, in the same transaction that reads: the answer is then
    the one the changed vault gives, and a refusal is recorded once;
  * its rows are read a handful at a time, what it asks for in memory is what it takes, in the name of who asks, and a
    failing database is the route's own answer;
  * without a turn or room it says "busy", and a client that has left leaves nothing in the log.

tests/test_made_aside_pg.py asks a real PostgreSQL for the same, with a list's rows changed while they are read.
"""
import asyncio
import contextlib
import json
import threading
import time
import uuid
from datetime import datetime, timedelta

import pytest
import sqlalchemy as sa
from fastapi import Depends, HTTPException

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, _rows, _vault, world  # noqa: E402,F401
from test_long_lists_whole import places, text_ids  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.api import chat_router, user_management_api  # noqa: E402
from app.core import chat, contacts, database, endpoint_permissions  # noqa: E402
from app.core import made_aside, paging, session_cookie  # noqa: E402
from app.core import long_lists as ll, models as m, rate_limiter  # noqa: E402
from app.core.session_hash_utils import hash_session_token  # noqa: E402
from app.services import auth_service  # noqa: E402

pytestmark = pytest.mark.unit

AT_ONCE, ASIDE = 10 ** 9, -1             # ll.AT_ONCE_ROWS and chat_router.AT_ONCE_PEOPLE
NOW = datetime(2026, 1, 2, 3, 4, 5)


# --------------------------------------------------------------------------- the people and what they have

def things_of(w, who, name):
    """Three of each kind of thing ``who`` can have many of. Returns their ids by kind."""
    later, ids = datetime.utcnow() + timedelta(days=30), {}

    def three(table, **values):
        falling = sorted((uuid.uuid4() for _ in range(3)), reverse=True)     # so that no order is the ids' by itself
        ids[table] = [str(_insert(w, table, id=falling[n], **{k: v(n) if callable(v) else v
                                                              for k, v in values.items()})) for n in range(3)]
    token = {"token_hash": lambda n: uuid.uuid4().hex, "token_len": 24}
    made = {"created_at": lambda n: NOW + timedelta(minutes=n)}
    three("public_links", owner_id=who, vault_id=lambda n: _vault(w, who, f"{name}'s {n}"), target_type="vault",
          message=lambda n: (None, "Ω «hello» \"you\"\n", "\u2028 plain")[n], expires_at=later, **token, **made)
    three("receivers", owner_id=who, vault_id=lambda n: _vault(w, who, f"drop {n}"), label=lambda n: f"é {n}",
          message=lambda n: None if n else "Send them here", expires_at=later, max_uploads=5, **token, **made)
    three("temporary_credentials", user_id=who, temp_username=lambda n: f"temp_{name}_{n}", credential_hash="x",
          expires_at=later, deactivate_at=later, is_active=True, note=lambda n: f"for {name} {n}", **made)
    three("user_ssh_keys", user_id=who, name=lambda n: f"laptop {n} é", public_key="ssh-ed25519 AAAA",
          fingerprint=lambda n: f"SHA256:{name}{n}", **made)
    _insert(w, "active_sessions", session_token=uuid.uuid4().hex, user_id=who, ip_address="198.51.100.7",
            temp_credential_id=uuid.UUID(ids["temporary_credentials"][1]), is_active=True, revoked=False,
            started_at=NOW, last_activity=datetime.utcnow() + timedelta(days=1))
    return ids


def befriend(w, one, other):
    first, second = contacts.ordered(one, other)
    _insert(w, "contacts", user_a_id=first, user_b_id=second, created_at=NOW)


@pytest.fixture
def desk(world, monkeypatch):
    """ada and nora have three of everything; ada owns a vault that max manages and sam reads, and a share of it both
    claimed; ada, max and sam are in a group chat. root is the administrator."""
    w = world
    w.ada, w.max, w.sam, w.nora = (_person(w, name, email=f"{name}@example.com") for name in
                                   ("ada", "max", "sam", "nora"))
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN)
    w.ids = {who: things_of(w, getattr(w, who), who) for who in ("ada", "nora")}
    w.V = _vault(w, w.ada, "Plans")
    for who, manages in ((w.max, True), (w.sam, False)):
        _insert(w, "vault_members", vault_id=w.V, user_id=who, read_permission=True, write_permission=manages,
                delete_permission=False, manage_permission=manages, added_at=NOW, added_by=w.ada)
        befriend(w, w.ada, who)
    _insert(w, "vault_members", vault_id=_vault(w, w.nora, "Another"), user_id=w.sam, read_permission=True)
    befriend(w, w.nora, w.max)
    tag = _insert(w, "share_tags", name="Normal", is_active=True)
    w.S, other = (_insert(w, "shares", creator_id=w.ada, vault_id=w.V, tag_id=tag, target_type="vault",
                          claim_audience="users", audience_user_ids=[str(w.max), str(w.sam)],
                          audience_department_ids=[], expires_at=datetime.utcnow() + timedelta(days=1),
                          view_only=False, view_only_preview=False, status="active", created_at=NOW)
                  for _ in range(2))
    for n, who in enumerate((w.max, w.sam, w.nora)):
        _insert(w, "share_claims", share_id=w.S if n < 2 else other, user_id=who, download_count=n, preview_count=0,
                revoked=False, claimed_at=NOW + timedelta(minutes=n))
    monkeypatch.setattr(endpoint_permissions, "endpoint_permission_denial", lambda *a, **k: None)
    with w.factory() as db:
        w.C = chat.create_group(db, db.get(m.User, w.ada), "Plans é", [w.max, w.sam]).id
        chat.post(db, db.get(m.User, w.max), w.C, "Hello «all»")
        w.D = chat.open_direct(db, db.get(m.User, w.ada), w.max)[0].id
        w.N = chat.create_group(db, db.get(m.User, w.nora), "Other", [w.max]).id
    w.caps, w.denied, w.ended = ["vault.see_files", "vault.see_permissions"], set(), False

    def let_in(db, user, group, kwargs=None):
        if group in w.denied:
            raise HTTPException(status_code=403, detail=f"You may not use {group}.")
    monkeypatch.setattr(endpoint_permissions, "check_endpoint_permission", let_in)
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 1, 0))
    monkeypatch.setattr(api, "_fire_offloop", lambda *a, **k: None)
    monkeypatch.setattr(database, "SessionLocal", w.factory)
    return w


def viewer(w, db, who):
    """Who asks: an account, or a temporary credential of ada's, which made one of hers."""
    if who != "credential":
        return db.get(m.User, getattr(w, who))
    user, (its_own, _, made) = db.get(m.User, w.ada), map(uuid.UUID, w.ids["ada"]["temporary_credentials"])
    db.query(m.TemporaryCredential).filter(m.TemporaryCredential.id == made).update(
        {"created_by_temp_credential_id": its_own})
    db.commit()
    user._is_temp_session, user._temp_cred_id = True, its_own
    user._temp_scope, user._temp_vault_mode = {"vault_caps_default": []}, "selected"
    user._temp_vault_caps, user._temp_vault_scope = {str(w.V): w.caps}, {}
    return user


def page_of(w, monkeypatch, who):
    """What the web app's page sends with every request of a session of ``who``'s: its cookie and the id it knows the
    session by, and no token in a header."""
    monkeypatch.setattr(auth_service, "is_token_denylisted", lambda _token: False)
    token, now = uuid.uuid4().hex, int(time.time())
    _insert(w, "active_sessions", session_token=hash_session_token(token), user_id=getattr(w, who), is_active=True,
            revoked=False, ip_address="192.0.2.10", started_at=datetime.utcnow(), last_activity=datetime.utcnow())
    cookie = session_cookie.for_the_cookie({"sub": str(getattr(w, who)), "session_token": token, "iat": now,
                                            "exp": now + 3600})
    return [(b"cookie", b"__Host-dv_session=" + cookie.encode()),
            (b"x-dv-session", session_cookie.session_id(token).encode())]


def ask(w, monkeypatch, who, path, *, aside, query=b"", headers=(), receive=None, page=None):
    """(status, headers, body) of a request of ``who`` through the whole app; with ``aside`` no list is a short one, and
    None is as shipped. With ``page`` (page_of) it is the page's, and the app looks for itself who that is."""
    if aside is not None:
        monkeypatch.setattr(ll, "AT_ONCE_ROWS", ASIDE if aside else AT_ONCE)
        monkeypatch.setattr(chat_router, "AT_ONCE_PEOPLE", ASIDE if aside else AT_ONCE)
    monkeypatch.setattr(made_aside, "HANDFUL", 2)

    def session():
        db = w.factory()
        try:
            yield db
        finally:
            db.close()

    def again(token, db, *, let_in_before):
        assert token == "t" and let_in_before and threading.current_thread().name.startswith("stored-bytes")
        if w.ended:
            raise HTTPException(status_code=401, detail="Session has been terminated. Please login again.")
        return viewer(w, db, who)
    if page is None:
        monkeypatch.setattr(api, "_user_for_token", again)
    doors = (api.get_current_user, user_management_api.get_current_user) if page is None else ()
    path = path.format(V=w.V, S=w.S, C=w.C, ada=w.ada)
    sent, asked = [], []

    async def comes():
        if not asked:
            asked.append(1)
            return {"type": "http.request", "body": b"", "more_body": False}
        await (receive() if receive else asyncio.sleep(3600))
        return {"type": "http.disconnect"}

    async def goes(message):
        sent.append(message)
    scope = {"type": "http", "http_version": "1.1", "method": "GET", "path": path, "raw_path": path.encode(),
             "query_string": query, "root_path": "", "client": ("192.0.2.10", 1234), "server": ("testserver", 80),
             "scheme": "https",
             "headers": [(b"host", b"testserver"), *(page or [(b"authorization", b"Bearer t")]), *headers]}
    api.app.dependency_overrides.update({
        api.get_db: session, **{door: lambda db=Depends(api.get_db): viewer(w, db, who) for door in doors}})
    try:
        run_coroutine(api.app(scope, comes, goes), timeout=60)
    finally:
        for one in (api.get_db, *doors):
            api.app.dependency_overrides.pop(one, None)
    assert not w.engine.pool.checkedout()
    start = next(x for x in sent if x["type"] == "http.response.start")
    said = [(k, v) for k, v in start["headers"] if k not in (b"x-request-id", b"date")]
    return start["status"], said, b"".join(x.get("body", b"") for x in sent if x["type"] == "http.response.body")


@pytest.fixture
def made(monkeypatch):
    """The names of the threads in which lists were made aside."""
    threads, real = [], made_aside.InOneGo._in_one_go

    def noted(self, *args):
        threads.append(threading.current_thread().name.rsplit("_", 1)[0])
        return real(self, *args)
    monkeypatch.setattr(made_aside.InOneGo, "_in_one_go", noted)
    return threads


LISTS = {                       # the path, its list, what names a row's thing in it
    "links": ("/public-links", "links", "id"),
    "receivers": ("/receivers", "receivers", "id"),
    "credentials": ("/temp-creds/list", None, "id"),
    "chats": ("/chat/conversations", "conversations", "id"),
    "chat": ("/chat/conversations/{C}", "conversation", "id"),
    "people": ("/vaults/{V}/permissions", None, "user_id"),
    "keys": ("/users/{ada}/ssh-keys", None, "id"),
    "claims": ("/shares/{S}/claims", None, "user_id"),
    "contacts": ("/contacts", "contacts", "id"),
}


def rows_of(name, body):
    _path, inner, key = LISTS[name]
    rows = json.loads(body)
    rows = rows if inner is None else rows[inner]
    return [row[key] for row in ([rows] if isinstance(rows, dict) else rows)]


def shown_to(w, name, who):
    """What ``who`` may see of the list: the ids, in no order, or the refusal's status."""
    kinds = {"links": "public_links", "receivers": "receivers", "credentials": "temporary_credentials",
             "keys": "user_ssh_keys"}
    if name in ("links", "receivers", "credentials"):
        if who == "credential":
            return w.ids["ada"]["temporary_credentials"][2:] if name == "credentials" else 403
        if who == "root" and name == "credentials":
            return w.ids["ada"][kinds[name]] + w.ids["nora"][kinds[name]]
        return w.ids.get(who, {}).get(kinds[name], [])
    ids = {"chats": {"ada": [w.C, w.D], "max": [w.C, w.D, w.N], "sam": [w.C], "nora": [w.N], "root": []},
           "chat": {"ada": [w.C], "max": [w.C], "sam": [w.C], "nora": 404, "root": 404},
           "people": dict.fromkeys(("ada", "max", "root", "credential"), [w.max, w.sam]),
           "keys": dict.fromkeys(("ada", "root"), w.ids["ada"]["user_ssh_keys"]),
           "claims": dict.fromkeys(("ada", "root"), [w.max, w.sam]),
           "contacts": {"ada": [w.max, w.sam], "max": [w.ada, w.nora], "sam": [w.ada], "nora": [w.max], "root": []},
           }[name].get(who, 403)
    return ids if isinstance(ids, int) else [str(i) for i in ids]


PEOPLE = ("ada", "max", "sam", "nora", "root", "credential")


# --------------------------------------------------------------------------- the same answer

@pytest.mark.parametrize("who", PEOPLE)
@pytest.mark.parametrize("name", LISTS)
def test_the_answer_made_in_a_thread_is_the_short_one_and_shows_each_person_what_is_theirs(desk, monkeypatch, made,
                                                                                         name, who):
    """Mutations: whose rows are asked for is left out of a query -> somebody else's are there too; the list made on the
    event loop again -> it is made in no thread."""
    w = desk
    path = LISTS[name][0]
    short = ask(w, monkeypatch, who, path, aside=False)
    assert made == []
    aside = ask(w, monkeypatch, who, path, aside=True)
    assert aside == short
    expected = shown_to(w, name, who)
    if isinstance(expected, int):
        assert short[0] == expected and made == [], "refused where it is asked for"
    else:
        assert short[0] == 200 and sorted(rows_of(name, short[2])) == sorted(expected)
        assert made == ["stored-bytes"]


@pytest.mark.parametrize("name", LISTS)
def test_the_page_is_let_in_again_by_its_cookie(desk, monkeypatch, made, name):
    """The web app's page has no token to send. Mutation: the second ask reads the Authorization header alone -> who
    asks for a long list is told that the session has ended."""
    page, path = page_of(desk, monkeypatch, "ada"), LISTS[name][0]
    short, aside = (ask(desk, monkeypatch, "ada", path, aside=way, page=page) for way in (False, True))
    assert aside == short and short[0] == 200 and made == ["stored-bytes"]
    assert sorted(rows_of(name, short[2])) == sorted(shown_to(desk, name, "ada"))
    change(desk, "active_sessions", revoked=True)
    assert ask(desk, monkeypatch, "ada", path, aside=True, page=page)[0] == 401 and len(made) == 1


@pytest.mark.parametrize("name, table", (("links", "public_links"), ("receivers", "receivers"), ("keys", "user_ssh_keys"),
                                         ("credentials", "temporary_credentials")))
def test_what_was_made_at_the_same_moment_has_an_order_too(desk, monkeypatch, name, table):
    """Mutation: ordered by the time alone -> in the order the database happens to read them."""
    change(desk, table, created_at=NOW)
    short, aside = (ask(desk, monkeypatch, "ada", LISTS[name][0], aside=way) for way in (False, True))
    assert aside == short and rows_of(name, short[2]) == sorted(desk.ids["ada"][table])


@pytest.mark.parametrize("query", (b"limit=2", b"limit=2&skip=1", b"limit=50&skip=1", b"limit=5&skip=9"))
@pytest.mark.parametrize("name", ("credentials", "claims", "contacts"))
def test_a_page_of_a_list_is_the_same_page(desk, monkeypatch, made, name, query):
    path = LISTS[name][0]
    short, aside = (ask(desk, monkeypatch, "ada", path, aside=way, query=query) for way in (False, True))
    assert aside == short and short[0] == 200 and json.loads(short[2])["total"] == (3 if name == "credentials" else 2)
    assert made == ["stored-bytes"]


@pytest.mark.parametrize("name, query", (("credentials", b""), ("credentials", b"limit=2"), ("people", b"")))
def test_a_client_that_has_the_list_already_is_told_so(desk, monkeypatch, made, name, query):
    path = LISTS[name][0]
    etag = dict(ask(desk, monkeypatch, "ada", path, aside=False, query=query)[1])[b"etag"]
    short, aside = (ask(desk, monkeypatch, "ada", path, aside=way, query=query, headers=[(b"if-none-match", etag)])
                    for way in (False, True))
    assert aside == short and (short[0], short[2]) == (304, b"") and made == ["stored-bytes"]


def test_the_people_of_a_zero_knowledge_vault_say_who_has_a_key(desk, monkeypatch, made):
    w = desk
    with w.engine.begin() as c:
        c.execute(w.md.tables["vaults"].update().values(type="zero_knowledge"))
    _insert(w, m.UserKeyPair.__tablename__, user_id=w.sam, public_key="k", fingerprint="f")
    short, aside = (ask(w, monkeypatch, "max", LISTS["people"][0], aside=way) for way in (False, True))
    assert aside == short
    assert {row["username"]: row["has_encryption_key"] for row in json.loads(short[2])} == {"max": False, "sam": True}


@pytest.mark.parametrize("name, who, most", (("people", "ada", 100), ("chat", "sam", 1000), ("chats", "sam", 1000)),
                         ids=("people", "chat", "chats"))
def test_a_list_is_made_in_a_thread_by_how_long_it_is_itself(desk, monkeypatch, made, name, who, most):
    """As shipped. Mutations: many more people let be -> the others wait while all of them are written; those of every
    vault or chat counted -> short lists wait for a turn."""
    table, of, here = (("vault_members", "vault_id", desk.V) if name == "people" else
                       ("chat_members", "conversation_id", desk.C))
    seat, person = _rows(desk, table, user_id=desk.sam, **{of: here})[0], _rows(desk, "users", id=desk.sam)[0]
    elsewhere = next(row[of] for row in _rows(desk, table) if row[of] not in (here, desk.D))

    def join(many, there):
        ids = [uuid.uuid4() for _ in range(many)]
        with desk.engine.begin() as c:
            c.execute(desk.md.tables["users"].insert(), [
                {**person, "id": one, "username": f"p{one.hex}", "email": f"{one.hex}@example.com"} for one in ids])
            c.execute(desk.md.tables[table].insert(), [{**seat, of: there, "user_id": one} for one in ids])

    def people():
        rows = json.loads(ask(desk, monkeypatch, who, LISTS[name][0], aside=None)[2])
        return len(rows if name == "people" else (rows["conversation"] if name == "chat" else
                                                  rows["conversations"][0])["members"])
    join(most, elsewhere)
    join(most - people(), here)
    assert people() == most and made == []
    join(1, here)
    assert people() == most + 1 and made == ["stored-bytes"]


# --------------------------------------------------------------------------- others meanwhile

@pytest.mark.parametrize("name", LISTS)
def test_others_are_answered_while_a_list_is_made(desk, monkeypatch, places, name):
    """The making waits here for what only a loop that goes on can do. Mutation: the route makes its list on the loop
    again -> it is not made aside, or waits in vain; the route's own session left open -> its connection is held."""
    free, waited, held, real = threading.Event(), [], [], made_aside.InOneGo._in_one_go

    def waits(self, *args):
        self._loop.call_soon_threadsafe(self._loop.call_later, .02, free.set)
        waited.append(free.wait(5))
        held.append((places.held, desk.engine.pool.checkedout()))
        return real(self, *args)
    monkeypatch.setattr(made_aside.InOneGo, "_in_one_go", waits)
    call = made_aside.InOneGo.__call__

    async def called(self, *args):
        self._loop = asyncio.get_running_loop()
        return await call(self, *args)
    monkeypatch.setattr(made_aside.InOneGo, "__call__", called)
    assert ask(desk, monkeypatch, "ada", LISTS[name][0], aside=True)[0] == 200
    assert waited == [True] and not places.held
    assert held == [(1, 0)], "a place, and no database connection of the request's own"


# --------------------------------------------------------------------------- what changes while it waits

def change(w, table, where=None, **values):
    t = w.md.tables[table]
    with w.engine.begin() as c:
        statement = t.update().values(**values) if values else t.delete()
        c.execute(statement if where is None else statement.where(where(t.c)))


def _demoted(w):
    change(w, "users", lambda c: c.id == w.root, role=m.RoleEnum.USER)


def _out_of_the_group(w, who):
    change(w, "chat_members", lambda c: sa.and_(c.user_id == who, c.conversation_id == w.C))


MEANWHILE = {
    "the session ended": (LISTS, "ada", lambda w: setattr(w, "ended", True), 401),
    "the right to see credentials taken away": (["credentials"], "ada", lambda w: w.denied.add("TEMP_CREDS_VIEW"), 403),
    "no administrator any more": (["credentials"], "root", _demoted, 200),
    "no administrator who sees another's keys": (["keys", "claims", "people"], "root", _demoted, 403),
    "a link taken away": (["links"], "ada", lambda w: change(w, "public_links", lambda c: c.owner_id == w.ada), 200),
    "an upload link paused": (["receivers"], "ada", lambda w: change(w, "receivers", paused=True), 200),
    "somebody left the group": (["chats", "chat"], "ada", lambda w: _out_of_the_group(w, w.sam), 200),
    "no longer in the group": (["chat"], "max", lambda w: _out_of_the_group(w, w.max), 404),
    "no longer one of its managers": (["people"], "max", lambda w: change(
        w, "vault_members", lambda c: c.user_id == w.max, manage_permission=False), 403),
    "the vault gone": (["people"], "ada", lambda w: change(w, "vaults", lambda c: c.id == w.V), 404),
    "the right to see permissions taken away": (["people"], "ada", lambda w: w.denied.add("VAULT_PERMISSIONS"), 403),
    "the credential may not see them any more": (["people"], "credential", lambda w: setattr(
        w, "caps", ["vault.see_files"]), 403),
    "the share gone": (["claims"], "ada", lambda w: change(w, "shares", lambda c: c.id == w.S), 404),
    "an account from outside": (["contacts", "chats", "chat"], "ada", lambda w: change(
        w, "users", lambda c: c.id == w.ada, role=m.RoleEnum.EXTERNAL), None),
}


@pytest.mark.parametrize("before", (1, 2), ids=("before it is asked how long it is", "before it is made"))
@pytest.mark.parametrize("name, what", [(name, what) for what, (names, *_) in MEANWHILE.items() for name in names])
def test_what_changes_while_a_list_waits_is_seen(desk, monkeypatch, made, name, what, before):
    """The answer is the one the vault gives after the change. Mutation: what the request was let in with is taken for
    what holds in the thread -> the list as it stood, or shown to who may not see it."""
    w, steps, step = desk, [], ll.Lists.made
    _names, who, happens, status = MEANWHILE[what]

    async def one_step(self, *args, **kw):
        steps.append(1)
        if len(steps) == before:
            happens(w)
        return await step(self, *args, **kw)
    monkeypatch.setattr(ll.Lists, "made", one_step)
    got = ask(w, monkeypatch, who, LISTS[name][0], aside=True)
    refused = _rows(w, "audit_logs", action="vault_cap_denied")
    assert len(steps) >= before
    if what == "the session ended":
        assert got[0] == 401
        return
    after = ask(w, monkeypatch, who, LISTS[name][0], aside=False)
    assert got == after and status in (None, got[0])
    if what == "the credential may not see them any more":
        assert len(refused) == 1, "recorded, and once"
        assert len({row["ip_address"] for row in _rows(w, "audit_logs", action="vault_cap_denied")}) == 1


# --------------------------------------------------------------------------- how it is read, and what fails

ROW, PERSON = ll.ROW_TEXT, chat_router.PERSON_TEXT
# What the text of ada's list is taken for: its rows, and its long texts as stored; and where all its rows are kept
# until they are written, what they take meanwhile.
TAKES = {
    "links": 3 * ROW + sum(len(t.encode()) for t in ("Ω «hello» \"you\"\n", "\u2028 plain")),
    "receivers": 3 * ROW + len("Send them here") + 3 * len("é 0".encode()),
    "credentials": 3 * ROW + 3 * len("for ada 0"),
    "people": (2 * ROW, 2 * ROW), "keys": 3 * ROW, "claims": 2 * ROW, "contacts": 2 * ROW,
    "chats": (2 * ROW + 5 * PERSON, 4 * (2 * ROW + 5 * PERSON)),          # the chats, and the people named in them
    "chat": (ROW + 3 * PERSON, 4 * (ROW + 3 * PERSON)),
}


@pytest.fixture
def asked_for(monkeypatch):
    """What a list asked for and in whose name: its turns, with the memory its work may take, and room for its answer."""
    asked, going_out, made = [], ll.Lists.going_out, ll.Lists.made

    def goes(self, account, size, gone=None):
        asked.append((account, "room", size))
        return going_out(self, account, size, gone)

    def is_made(self, make, account, body, kind=ll.LISTED, gone=None, counts=False):
        asked.append((account, "turn", kind.with_its_body(body)))
        return made(self, make, account, body, kind, gone, counts)
    monkeypatch.setattr(ll.Lists, "going_out", goes)
    monkeypatch.setattr(ll.Lists, "made", is_made)
    return asked


@pytest.mark.parametrize("name", TAKES)
def test_a_list_asks_for_the_memory_it_takes_in_the_name_of_who_asks(desk, monkeypatch, asked_for, name):
    """A handful of rows at a time under one place however long it is, or where all rows are kept, a place for them.
    Mutations: no text, or not the long texts -> many answers fill the memory; a list that keeps its rows asks for the
    place of a handful -> so do its rows; one name for everybody -> who asks for many keeps the others waiting."""
    size, kept = TAKES[name] if isinstance(TAKES[name], tuple) else (TAKES[name], None)
    place = made_aside.KEPT_ALWAYS + kept if kept else ll.PART_OF_ROWS.with_its_body(ll.PART_BYTES)

    def asks():
        asked_for.clear()
        assert ask(desk, monkeypatch, "ada", LISTS[name][0], aside=True)[0] == 200
        assert {account for account, *_ in asked_for} == {str(desk.ada)}
        return [what for _account, *what in asked_for]
    first = ["turn", ll.PART_OF_ROWS.with_its_body(0)]                    # it is asked how long the list is
    assert asks() == [first, ["room", size], ["turn", place]]
    if kept:                                           # and never more than a vault that is quiet has
        monkeypatch.setattr(made_aside, "KEPT_MOST", made_aside.KEPT_ALWAYS + 1)
        assert asks()[2] == ["turn", made_aside.KEPT_ALWAYS + 1]


@pytest.mark.parametrize("name", [name for name, takes in TAKES.items() if isinstance(takes, tuple)])
def test_a_list_whose_rows_this_vault_could_not_keep_is_told_so(desk, monkeypatch, name):
    """Its answer alone would fit. Mutation: only the answer looked at -> its rows take more than their place has."""
    kept = TAKES[name][1]
    for most, status in ((kept, 200), (kept - 1, 413)):
        monkeypatch.setattr(ll, "most_at_once", lambda most=most: most)
        assert ask(desk, monkeypatch, "ada", LISTS[name][0], aside=True)[0] == status


def test_a_person_in_a_list_of_chats_is_counted_for_about_what_they_take():
    """No less than the longest that is written of one, and no more than twice an ordinary one. Mutation: a row's 1 KiB
    for a person -> a few such lists fill the room of all, and everybody else who asks is told "busy"."""
    def written(name, photo):
        return len(json.dumps({"id": str(uuid.uuid4()), "username": name, "role": "member", "active": True,
                               "last_read_seq": 12_345_678, **photo}))
    assert written("n" * 50, {"photo": "f" * 16}) <= PERSON <= 2 * written("person0001", {})


@pytest.mark.parametrize("name", ("credentials", "claims", "contacts"))
def test_a_page_asks_for_the_memory_of_its_rows(desk, monkeypatch, asked_for, name):
    assert ask(desk, monkeypatch, "ada", LISTS[name][0], aside=True, query=b"limit=2&skip=1")[0] == 200
    assert asked_for[1] == (str(desk.ada), "room", 2 * ROW)


@pytest.mark.parametrize("name, where, part", (
    ("links", api, "_my_public_links"), ("receivers", api, "_my_receivers"), ("claims", api, "_claims_shown"),
    ("credentials", api, "_temp_credential_items"), ("people", api, "_vault_people"),
    ("chats", chat, "conversation_dict"), ("chat", chat, "conversation_dict")))
def test_what_is_shown_is_asked_for_the_person_of_the_threads_own_session(desk, monkeypatch, made, name, where, part):
    """Mutation: the person the request came with -> read outside the one moment, or no longer to be read at all."""
    asked, real = [], getattr(where, part)

    def noted(session, user, *rest, **named):
        asked.append(sa.orm.object_session(user) is session)
        return real(session, user, *rest, **named)
    monkeypatch.setattr(where, part, noted)
    assert ask(desk, monkeypatch, "ada", LISTS[name][0], aside=True)[0] == 200
    assert made and asked and all(asked)


@pytest.mark.parametrize("name", ("links", "receivers", "credentials", "keys", "claims", "contacts"))
def test_the_rows_are_read_some_at_a_time_and_written_as_they_are_read(desk, monkeypatch, name):
    """Mutation: all of them asked for at once -> the list stands in memory as objects however long it is."""
    w, read, wrote = desk, [], []
    sa.event.listen(w.engine, "before_cursor_execute",
                    lambda *a: read.append(1) if a[4].execution_options.get("yield_per") else None)
    from app.core.response_hash_utils import JsonList
    real = JsonList.add
    monkeypatch.setattr(JsonList, "add", lambda self, items: (wrote.append(len(items)), real(self, items))[1])
    status, _headers, body = ask(w, monkeypatch, "ada", LISTS[name][0], aside=True)
    assert status == 200 and len(read) == 1
    assert max(wrote) <= made_aside.HANDFUL and sum(wrote) == len(rows_of(name, body))


def test_a_short_list_reads_no_more_rows_than_it_takes_to_know(desk, monkeypatch):
    monkeypatch.setattr(ll, "AT_ONCE_ROWS", 2)
    with desk.factory() as db:
        keys = db.query(m.UserSSHKey).order_by(m.UserSSHKey.created_at)
        assert made_aside.few(keys) == (None, None)
        assert [len(made_aside.few(keys.filter(m.UserSSHKey.name.like(f"laptop {n}%")))[0]) for n in (1, 7)] == [2, 0]
        assert not made_aside.at_most(keys, 5) and made_aside.at_most(keys, 6)
        read = []
        sa.event.listen(desk.engine, "before_cursor_execute", lambda *a: read.append((a[2], tuple(a[3]))))
        # Mutations: all rows read, or the whole page -> a long list is read on the event loop after all; all of them
        # counted -> so it is, by the database.
        made_aside.few(keys)
        made_aside.few(keys, paging.Page(1, 500))
        made_aside.at_most(keys, 4)
        limited = [[value for value in values if isinstance(value, int)] for text, values in read if "LIMIT" in text]
        assert [sorted(some, reverse=True)[0] for some in limited] == [3, 3, 5] and len(read) == 4, read
        assert made_aside.text_of(keys, m.UserSSHKey.public_key) == 6 * (ll.ROW_TEXT + len("ssh-ed25519 AAAA"))


@pytest.mark.parametrize("name", ("people", "links"))
@pytest.mark.parametrize("asked", ("how long it is", "for its rows"))
def test_a_database_that_fails_in_the_thread_is_answered_as_one_that_fails_at_once(desk, monkeypatch, capsys, name,
                                                                                   asked):
    """Mutation: the thread's work outside what the route makes of an error -> the log has it as one nobody expected."""
    def fails(*_a, **_k):
        raise sa.exc.OperationalError("SELECT 1", {}, Exception("gone away"))
    if asked == "how long it is":
        monkeypatch.setattr(made_aside, "text_of", fails)
    for part in ("_vault_people", "_my_public_links"):
        monkeypatch.setattr(api, part, fails)
    answers = []
    for aside in (False, True):
        status, _headers, body = ask(desk, monkeypatch, "ada", LISTS[name][0], aside=aside)
        answers.append((status, json.loads(body)["detail"], "Sanitized HTTP 500" in capsys.readouterr().out))
    assert answers[0] == answers[1] and answers[0][::2] == (500, name == "people")


@pytest.mark.parametrize("name", LISTS)
def test_without_room_a_list_says_busy_and_holds_nothing(desk, monkeypatch, places, name):
    places.none = True
    status, headers, body = ask(desk, monkeypatch, "ada", LISTS[name][0], aside=True)
    assert status == 503 and dict(headers)[b"retry-after"] and b"busy" in body
    assert not places.held and not ll._lists._out


@pytest.mark.parametrize("name", LISTS)
def test_a_list_this_vault_could_never_hold_is_told_so(desk, monkeypatch, places, name):
    """(mutation: only waited for its room -> "busy" for ever, or no memory left)"""
    monkeypatch.setattr(ll, "most_at_once", lambda: 1)
    status, _, body = ask(desk, monkeypatch, "ada", LISTS[name][0], aside=True)
    assert (status, json.loads(body)) == (413, {"detail": ll.TOO_LONG, "reason": "too_long"})


@pytest.mark.parametrize("name", ("links", "people"))
def test_a_client_that_leaves_ends_the_making_and_leaves_no_failure(desk, monkeypatch, places, name):
    wrote, gone = [], threading.Event()
    from app.core.response_hash_utils import JsonList
    real = JsonList.add

    def adds(self, items):
        wrote.append(len(items))
        gone.set()
        time.sleep(.2)
        return real(self, items)
    monkeypatch.setattr(JsonList, "add", adds)

    async def left():
        while not gone.is_set():
            await asyncio.sleep(.005)
    monkeypatch.setattr(made_aside, "KEPT_ALWAYS", 0)
    for n in range(3):
        who = _person(desk, f"more{n}")
        _insert(desk, "vault_members", vault_id=desk.V, user_id=who, read_permission=True)
    status, _headers, body = ask(desk, monkeypatch, "ada", LISTS[name][0], aside=True, receive=left)
    assert (status, body) == (499, b"") and wrote == [2]
    assert not places.held and not ll._lists._out


@pytest.mark.parametrize("name", ("links", "people"))
def test_a_client_that_leaves_before_its_turn_comes_has_nothing_made(desk, monkeypatch, made, name):
    gone, real = threading.Event(), ll.Lists.going_out

    @contextlib.asynccontextmanager
    async def room(self, account, size, left=None):
        async with real(self, account, size, left) as out:
            gone.set()
            await asyncio.wait([left])
            yield out
    monkeypatch.setattr(ll.Lists, "going_out", room)

    async def leaves():
        while not gone.is_set():
            await asyncio.sleep(.005)
    status, _headers, body = ask(desk, monkeypatch, "ada", LISTS[name][0], aside=True, receive=leaves)
    assert (status, body, made) == (499, b"", [])
