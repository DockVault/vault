"""The lists' statements do not grow with the number of people, offline on the house's SQLite world.

The deployment of tests/_lists_world.py, seeded at 50 people and grown to 500; each list asked through the whole app
in process, warmed once and counted once at each size: the count at 50 equals the count at 500, as an administrator
and, where the list serves people, as a plain person. The time and bytes of each answer are printed, not asserted.
Every list is made here as a short one is; those that are made in a thread once they are long read the same rows some
at a time (tests/test_made_aside.py).
tests/test_lists_constant_pg.py does the same on PostgreSQL, with the plans of the indexes and the storage sums.
"""
import asyncio
import json
import re
import uuid
from collections import Counter
from datetime import datetime, timedelta

import pytest
import sqlalchemy as sa
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

import _lists_world as lw  # noqa: E402
from test_host_accounts import world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import long_lists  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import rate_limiter as R  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def deployment(world, monkeypatch):
    engine = sa.create_engine(world.engine.url, connect_args={"check_same_thread": False})

    @sa.event.listens_for(engine, "connect")
    def _sqlite(connection, _record):
        connection.execute("PRAGMA foreign_keys=ON")
        connection.create_function("greatest", -1, lambda *values: max(values))
    monkeypatch.setattr(R.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 1, 0))
    monkeypatch.setattr(api, "_fire_offloop", lambda *a, **k: None)
    monkeypatch.setattr(long_lists, "AT_ONCE_ROWS", 10 ** 9)
    d = lw.People(world.engine, world.md.tables, engine)
    yield d
    engine.dispose()


# What SQLite cannot answer: the shares pushed to a person are found by JSONB containment (PostgreSQL's @>).
POSTGRESQL_ONLY = {"GET /shares/shared-with-me (person)"}


def _differ(measured, name):
    """The statements one size sent more often than the other: (at 500 and not 50, at 50 and not 500)."""
    small, large = (Counter(re.sub(r"\((\?|%\(\w+\)s)(, (\?|%\(\w+\)s))*\)", "(...)", statement)
                            for statement in measured.statements[name][size]) for size in lw.SIZES)
    return large - small, small - large


def test_each_lists_statements_at_50_people_equal_those_at_500(deployment):
    measured = lw.measure(deployment)
    assert set(measured.counts) == set(lw.LIST_NAMES)
    grew = {name: (at[lw.SIZES[0]][1], at[lw.SIZES[1]][1], _differ(measured, name))
            for name, at in measured.counts.items()
            if name not in POSTGRESQL_ONLY and at[lw.SIZES[0]][1] != at[lw.SIZES[1]][1]}
    assert grew == {}, grew
    refused = {name: (at[lw.SIZES[0]][0], at[lw.SIZES[1]][0]) for name, at in measured.counts.items()
               if name not in POSTGRESQL_ONLY and (at[lw.SIZES[0]][0] != 200 or at[lw.SIZES[1]][0] != 200)}
    assert refused == {}, refused


def _shares_to_everyone(d, count):
    """``count`` active shares addressed to everyone, each of a vault of its own: a vault, a folder and a file in
    turn, every other one with room for two people and one of them there."""
    now, made = datetime.utcnow(), []
    with d.engine.begin() as c:
        tag = d._ins(c, "share_tags", name=f"Tag {uuid.uuid4().hex}", is_active=True, max_lifetime_minutes=10080,
                     default_lifetime_minutes=1440, auto_enroll_new_users=True)
        for i in range(count):
            vault = d._vault(c, d.hoarder, f"Pushed {i}")
            kind = ("vault", "folder", "file")[i % 3]
            target = {}
            if kind == "folder":
                target["target_folder_id"] = d._ins(c, "folders", name=f"Folder {i}", vault_id=vault,
                                                    created_at=now, updated_at=now)
            elif kind == "file":
                target["target_file_id"] = d._ins(c, "files", name=f"f{i}", original_name=f"File {i}", vault_id=vault,
                                                  size_bytes=1, storage_path=f"p{uuid.uuid4().hex}", is_encrypted=True,
                                                  created_at=now, updated_at=now)
            made.append(_a_share(d, c, tag, vault, kind, max_recipients=2 if i % 2 else None, **target))
            if i % 2:
                d._ins(c, "share_claims", share_id=made[-1], user_id=d.admin, download_count=0, preview_count=0,
                       revoked=False)
    return made


def _a_share(d, c, tag, vault, kind, **values):
    now = datetime.utcnow()
    return d._ins(c, "shares", creator_id=d.admin, vault_id=vault, tag_id=tag, target_type=kind,
                  claim_audience="departments", audience_user_ids=[], audience_department_ids=[str(d.everyone)],
                  expires_at=now + timedelta(days=30), view_only=False, view_only_preview=False, status="active",
                  created_at=now, **values)


def _offered(d, ids):
    """(the cards, the statements) of the shares not opened yet, in the order of ``ids``."""
    seen = []

    def record(_conn, _cursor, statement, *_a):
        seen.append(statement)
    with sessionmaker(bind=d.request_engine)() as db:
        rows = {s.id: s for s in db.query(m.Share).filter(m.Share.id.in_(ids)).all()}
        sa.event.listen(d.request_engine, "before_cursor_execute", record)
        try:
            cards = api._shared_available_dicts(db, [rows[i] for i in ids])
        finally:
            sa.event.remove(d.request_engine, "before_cursor_execute", record)
    return cards, seen


def test_the_shares_not_opened_yet_are_offered_in_as_many_statements_for_600_as_for_60(deployment):
    d = deployment
    one, few, many, most = (_shares_to_everyone(d, count) for count in (1, 6, 60, 600))
    cards, at_one = _offered(d, one)
    assert [c["share_id"] for c in cards] == [str(one[0])] and len(at_one) <= 5, at_one
    cards, _at_six = _offered(d, few)
    assert [(c["vault_name"], c["target_name"], c["status"]) for c in cards] == [
        ("Pushed 0", None, "available"), ("Pushed 1", "Folder 1", "available"), ("Pushed 2", "File 2", "available"),
        ("Pushed 3", None, "available"), ("Pushed 4", "Folder 4", "available"), ("Pushed 5", "File 5", "available")]
    _cards, at_sixty = _offered(d, many)
    cards, at_600 = _offered(d, most)
    assert [c["share_id"] for c in cards] == [str(i) for i in most]
    assert len(at_sixty) == len(at_600) == 5, at_600


def test_a_share_that_could_only_be_refused_is_not_offered(deployment):
    d, now = deployment, datetime.utcnow()
    good = _shares_to_everyone(d, 1)
    t = d.tables
    with d.engine.begin() as c:
        tag = c.execute(sa.select(t["shares"].c.tag_id).where(t["shares"].c.id == good[0])).scalar()
        vaults = {why: d._vault(c, d.hoarder, why, kind="zero_knowledge" if why == "zero-knowledge" else "standard")
                  for why in ("deleted", "password", "zero-knowledge", "expired", "file gone", "full", "kicked")}
        c.execute(t["vaults"].update().where(t["vaults"].c.id == vaults["deleted"]).values(is_active=False))
        c.execute(t["vaults"].update().where(t["vaults"].c.id == vaults["password"]).values(password_hash="x"))
        old = d._ins(c, "files", name="old", original_name="old", vault_id=vaults["expired"], size_bytes=1,
                     storage_path="old", is_encrypted=True, created_at=now, updated_at=now,
                     expires_at=now - timedelta(minutes=1))
        refused = [_a_share(d, c, tag, vaults[why], "vault") for why in ("deleted", "password", "zero-knowledge")]
        refused.append(_a_share(d, c, tag, vaults["expired"], "file", target_file_id=old))
        refused.append(_a_share(d, c, tag, vaults["file gone"], "file"))
        refused.append(_a_share(d, c, tag, vaults["full"], "vault", max_recipients=1))
        d._ins(c, "share_claims", share_id=refused[-1], user_id=d.admin, download_count=0, preview_count=0,
               revoked=False)
        # A person whose access was taken away has given their place back.
        good.append(_a_share(d, c, tag, vaults["kicked"], "vault", max_recipients=1))
        d._ins(c, "share_claims", share_id=good[-1], user_id=d.admin, download_count=0, preview_count=0, revoked=True)
    cards, _seen = _offered(d, refused + good)
    assert [c["share_id"] for c in cards] == [str(i) for i in good]


def test_a_page_of_events_about_fifty_vaults_takes_as_many_statements_as_one_about_five(deployment):
    d, now = deployment, datetime.utcnow()
    d.grow(50)
    with d.engine.begin() as c:
        for n, vault in enumerate(c.execute(sa.select(d.tables["vaults"].c.id).where(
                d.tables["vaults"].c.name.like("Vault %"))).scalars().all()):
            d._ins(c, "audit_logs", user_id=d.admin, username="admin", action="vault_accessed", resource_type="vault",
                   resource_id=str(vault), timestamp=now - timedelta(seconds=n), status="success", channel="web",
                   details={})
    since = b"&from_date=" + (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S").encode()
    lw.ask(d, d.admin, "GET", "/activity/events", b"limit=5" + since)
    counts = {}
    for limit in (5, 50):
        status, _headers, body, _took, seen = lw.answer(d, d.admin, "GET", "/activity/events",
                                                        b"limit=%d" % limit + since)
        assert status == 200, body
        assert body.count(b'"Vault ') == limit, body[:600]
        counts[limit] = len(seen)
    assert counts[5] == counts[50], counts


@pytest.mark.parametrize("path", ("/dashboard/stats", "/api/monitoring/metrics"))
def test_what_reads_every_file_reads_them_once_and_not_on_the_event_loop(deployment, path):
    """Both routes count every file of the deployment, and the first adds up their sizes. Nobody else waits for it:
    not a request that is answered meanwhile. (mutation: counted in the route itself)"""
    d, on_the_loop = deployment, []
    now = datetime.utcnow()
    with d.engine.begin() as c:
        for size in (3, 4):
            d._ins(c, "files", name=f"f{size}", original_name=f"File {size}", vault_id=d.group_vault, size_bytes=size,
                   storage_path=f"p{size}", is_encrypted=True, created_at=now, updated_at=now)

    def record(_conn, _cursor, statement, *_a):
        if "FROM files" in statement:
            try:
                asyncio.get_running_loop()
                on_the_loop.append(True)
            except RuntimeError:
                on_the_loop.append(False)
    sa.event.listen(d.request_engine, "before_cursor_execute", record)
    try:
        status, _headers, body, *_ = lw.answer(d, d.admin, "GET", path)
    finally:
        sa.event.remove(d.request_engine, "before_cursor_execute", record)
    said = json.loads(body)
    assert status == 200 and said.get("total_files", said.get("totalFiles")) == 2
    assert said.get("total_storage_bytes", 7) == 7
    assert on_the_loop == [False]
