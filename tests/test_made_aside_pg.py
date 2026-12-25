"""The lists that make nobody else wait (app/core/made_aside.py), on a real PostgreSQL in a throwaway container.

Their rows are read with a cursor of the server's, some at a time, in one transaction. Each list is asked through the
whole app, as a short one is made and as a long one is, and the two answers are the same bytes in the same order; what
others change while it is read is in none of it.
"""
import json
import uuid
from datetime import datetime, timedelta

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _lists_world as lw  # noqa: E402
from test_lists_constant_pg import deployment as _deployment, pg  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.api import chat_router  # noqa: E402
from app.core import contacts, database, long_lists, made_aside, models as m  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

PEOPLE = 260                    # more than are answered at once, and more than are read at a time
assert PEOPLE > made_aside.HANDFUL > long_lists.AT_ONCE_ROWS
NOW = datetime(2026, 1, 2)
deployment = _deployment


@pytest.fixture(scope="module")
def desk(deployment):
    """The people of the lists' tests, and one of them who has as many of everything one person can have."""
    d = deployment
    d.grow(PEOPLE)
    d.one, *others = d.people
    with d.background.begin() as c:
        def one(table, **values):
            return d._ins(c, table, **values)
        d.V = d._vault(c, d.one, "Everybody's")
        d.C = one("chat_conversations", kind="group", created_by=d.one, created_at=NOW, last_seq=0)
        one("chat_members", conversation_id=d.C, user_id=d.one, place="owner", joined_at=NOW)
        tag = one("note_link_tags", name="Confidential", is_active=True)
        for n, who in enumerate(others):
            at = NOW + timedelta(seconds=n // 2)      # two of each at the same moment
            token = {"token_hash": uuid.uuid4().hex, "token_len": 24, "created_at": at, "message": f"é {n}"}
            one("public_links", owner_id=d.one, vault_id=d.V, target_type="vault", tag_id=tag, **token)
            one("receivers", owner_id=d.one, vault_id=d._vault(c, d.one, f"r{n}"), tag_id=d.receiver_tag, **token)
            one("user_ssh_keys", user_id=d.one, name=f"k{n}", public_key="k", fingerprint=str(n), created_at=at)
            one("temporary_credentials", user_id=d.one, temp_username=f"mine_{n}", credential_hash="x", created_at=at,
                expires_at=at, deactivate_at=at, is_active=True)
            one("vault_members", vault_id=d.V, user_id=who, read_permission=True, added_by=others[n // 2], added_at=at)
            one("chat_members", conversation_id=d.C, user_id=who, place="member", joined_at=at)
            if n:                                   # the first is a contact already
                first, second = contacts.ordered(d.one, who)
                one("contacts", user_a_id=first, user_b_id=second, created_at=at)
        c.execute(sa.text("ANALYZE"))
    return d


LISTS = {
    "links": ("one", "/public-links"), "receivers": ("one", "/receivers"),
    "credentials": ("one", "/temp-creds/list"), "everybody's credentials": ("admin", "/temp-creds/list"),
    "chats": ("one", "/chat/conversations"), "chat": ("one", "/chat/conversations/{C}"),
    "people": ("one", "/vaults/{V}/permissions"), "keys": ("one", "/users/{one}/ssh-keys"),
    "claims": ("admin", "/shares/{share}/claims"), "contacts": ("one", "/contacts"),
}


def _ask(d, monkeypatch, name, query=b"", *, aside):
    who, path = LISTS[name]
    most = 100 if aside else 10 ** 9
    monkeypatch.setattr(long_lists, "AT_ONCE_ROWS", most)
    monkeypatch.setattr(chat_router, "AT_ONCE_PEOPLE", most)
    # In the thread the session is asked after by its token, and these people have none.
    monkeypatch.setattr(api, "_user_for_token", lambda _token, db, let_in_before: db.get(m.User, getattr(d, who)))
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=d.request_engine))
    status, headers, body, _took, _seen = lw.answer(d, getattr(d, who), "GET", path.format(**vars(d)), query)
    assert status == 200, body[:300]
    return {k: v for k, v in headers.items() if k != "x-request-id"}, body


@pytest.fixture
def made(monkeypatch):
    """How many lists were made aside."""
    lists, real = [], made_aside.InOneGo._in_one_go
    monkeypatch.setattr(made_aside.InOneGo, "_in_one_go", lambda self, *a: (lists.append(1), real(self, *a))[1])
    return lists


@pytest.mark.parametrize("name", LISTS)
def test_a_long_list_is_the_one_a_short_one_would_be(desk, monkeypatch, made, name):
    short, aside = (_ask(desk, monkeypatch, name, aside=way) for way in (False, True))
    assert aside == short and made == [1]
    assert aside[1].count(b'"id"' if name not in ("people", "claims") else b'"user_id"') >= PEOPLE - 1


@pytest.mark.parametrize("name, newest_first", (("links", True), ("receivers", True), ("keys", False)))
def test_what_was_made_at_the_same_moment_has_an_order_too(desk, monkeypatch, name, newest_first):
    """Mutation: ordered by the time alone -> in the order the database happens to read them."""
    rows = json.loads(_ask(desk, monkeypatch, name, aside=True)[1])
    rows = [(row["created_at"], uuid.UUID(row["id"])) for row in (rows if name == "keys" else rows[name])]
    ordered = sorted(sorted(rows, key=lambda row: row[1]), key=lambda row: row[0], reverse=newest_first)
    assert rows == ordered and len(rows) - len({at for at, _ in rows}) > 100


@pytest.mark.parametrize("name", ("everybody's credentials", "claims", "contacts"))
def test_a_long_page_too(desk, monkeypatch, made, name):
    short, aside = (_ask(desk, monkeypatch, name, b"limit=210&skip=7", aside=way) for way in (False, True))
    assert aside == short and made == [1]
    rows = json.loads(aside[1])
    assert len(next(v for v in rows.values() if isinstance(v, list))) == 210 and rows["skip"] == 7


@pytest.mark.parametrize("name, part, table", (("claims", "_claims_shown", "share_claims"),
                                                ("links", "_my_public_links", "public_links")))
def test_what_others_change_while_it_is_read_is_in_none_of_it(desk, monkeypatch, name, part, table):
    """Mutation: read without the transaction of one moment -> what each handful reads beside its rows is of another."""
    d, real, times = desk, getattr(api, part), []
    before = _ask(d, monkeypatch, name, aside=False)
    assert name != "links" or before[1].count(b"Confidential") == PEOPLE - 1
    t = d.tables[table]
    names = d.tables["users"]
    tags = d.tables["note_link_tags"]
    with d.background.begin() as c:
        kept = [dict(r._mapping) for r in c.execute(sa.select(t))]

    def meanwhile(*args):
        times.append(1)
        if len(times) == 1:
            with d.background.begin() as c:
                c.execute(t.delete())
                c.execute(names.update().values(username=names.c.username + "x"))
                c.execute(tags.update().where(tags.c.name == "Confidential").values(name="renamed"))
        return real(*args)
    monkeypatch.setattr(api, part, meanwhile)
    try:
        assert _ask(d, monkeypatch, name, aside=True) == before
        assert len(times) == 2, "read in two handfuls"
    finally:
        with d.background.begin() as c:
            c.execute(t.insert(), kept)
            c.execute(tags.update().where(tags.c.name == "renamed").values(name="Confidential"))
            c.execute(names.update().values(
                username=sa.func.left(names.c.username, sa.func.length(names.c.username) - 1)))
    assert _ask(d, monkeypatch, name, aside=False) == before, "as it was"


def test_a_connection_a_list_was_read_with_goes_back_as_it_came(desk, monkeypatch, made):
    _ask(desk, monkeypatch, "links", aside=True)
    assert made == [1] and not desk.request_engine.pool.checkedout()
    with desk.request_engine.connect() as c:
        assert c.execute(sa.text("SHOW transaction_isolation")).scalar() == "read committed"
