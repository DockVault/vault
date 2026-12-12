"""The links' row that stops an earlier release, on a large table: a real PostgreSQL in a throwaway container (docker;
app/core/rollback_markers.py, public-links-withheld-with-live-links).

10,000 people and 50,000 links: two file or folder links, two note links and one upload link each. A link may be
revoked, expired or used up, as each fifth, seventh and eleventh is. The people whose public links are off (each
hundredth) own only revoked links, but one of them owns one live file link: that holds the row.

Printed, not asserted (a time on a shared host says little): EXPLAIN (ANALYZE, BUFFERS) of the row's question, with
the deployment's default on and off, and off with every link revoked (the question then visits every person: its
worst case); and the time of a commit that moves the row (a link revoked and given back; one person's extra turned off
and on; the default saved off and on) against one that moves nothing (a person's last sign-in written).

Asserted: the question finds the person in each state that holds and nobody when every link is revoked; each commit
leaves the row as its state says; and a commit that moves nothing runs no statement of the rows.

tests/test_rollback_markers_pg.py covers the races, tests/test_rollback_markers.py the rest offline.
"""
import secrets
import shutil
import socket
import statistics
import subprocess
import time
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import Boolean, DateTime, bindparam, create_engine, event, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import recording_marker  # noqa: E402
from app.core import rollback_markers as rbm  # noqa: E402
from app.core import settings_store  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-rbscale-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)

PEOPLE = 10_000
# Per person: (table, how many). 20,000 + 20,000 + 10,000 = 50,000 links.
PER_PERSON = (("public_links", 2), ("note_public_links", 2), ("receivers", 1))
OFF_EVERY = 100         # each hundredth person's public links are off
ROUNDS = 7              # each commit is timed this many times; the median is printed


@pytest.fixture(scope="module")
def engine():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=rbscaledb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/rbscaledb"
    made = None
    try:
        last = None
        for _ in range(45):
            try:
                made = create_engine(url)
                with made.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        m.Base.metadata.create_all(made)
        yield made
    finally:
        if made is not None:
            made.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _chunks(rows, size=2000):
    for at in range(0, len(rows), size):
        yield rows[at:at + size]


@pytest.fixture(scope="module")
def world(engine):
    """The people and their links; returns the ids the tests move: the one live link that holds the row, its owner,
    and a person whose extra is on and who owns live links."""
    now = datetime.utcnow()
    tables = m.Base.metadata.tables
    people, vaults, links = [], [], {table: [] for table, _ in PER_PERSON}
    holder = holder_link = other = None
    n = 0
    for i in range(PEOPLE):
        who = uuid.uuid4()
        off = i % OFF_EVERY == 0
        people.append({"id": who, "username": f"p{i:05d}", "email": f"p{i}@example.test", "password_hash": "x",
                       "role": m.RoleEnum.USER, "is_active": True, "is_locked": False, "created_at": now,
                       "updated_at": now, "public_links_entitled": False if off else None})
        own = uuid.uuid4()
        vaults.append({"id": own, "owner_id": who, "name": f"Vault {i}", "type": "standard", "is_active": True,
                       "size_limit": 10 ** 9, "total_size_bytes": 0, "file_count": 0, "team_key_version": 1,
                       "dek_version": 1})
        for table, count in PER_PERSON:
            for _ in range(count):
                n += 1
                link_id = uuid.uuid4()
                row = {"id": link_id, "owner_id": who, "token_hash": uuid.uuid4().hex, "token_len": 24,
                       "created_at": now, "revoked": off or n % 5 == 0,
                       "expires_at": now - timedelta(days=1) if n % 7 == 0 else now + timedelta(days=30)}
                used, most = rbm._USES[table]
                row[most], row[used] = (3, 3) if n % 11 == 0 else (None, 0)
                if table == "public_links":
                    row.update(vault_id=own, target_type="folder")
                elif table == "receivers":
                    drop = uuid.uuid4()
                    vaults.append({"id": drop, "owner_id": who, "name": f"Drop {n}", "type": "standard",
                                   "is_active": True, "size_limit": 10 ** 9, "total_size_bytes": 0, "file_count": 0,
                                   "team_key_version": 1, "dek_version": 1})
                    row["vault_id"] = drop
                if off and holder is None and table == "public_links":
                    holder, holder_link = who, link_id
                    row.update(revoked=False, expires_at=None, max_uses=None, use_count=0)
                links[table].append(row)
        if other is None and not off and i > OFF_EVERY:
            other = who
    with engine.begin() as c:
        c.execute(text("DELETE FROM system_settings"))
        for chunk in _chunks(people):
            c.execute(tables["users"].insert(), chunk)
        for chunk in _chunks(vaults):
            c.execute(tables["vaults"].insert(), chunk)
        for table, rows in links.items():
            for chunk in _chunks(rows):
                c.execute(tables[table].insert(), chunk)
    with engine.begin() as c:
        c.execute(text("ANALYZE"))
        counts = {table: c.execute(text(f"SELECT count(*) FROM {table}")).scalar() for table in rbm.LINK_TABLES}
    assert sum(counts.values()) == 50_000 and len(people) == PEOPLE
    return {"holder": holder, "holder_link": holder_link, "other": other}


@pytest.fixture
def session(engine, world, monkeypatch):
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.37.0")
    return sessionmaker(bind=engine, autoflush=False)


def _rows(engine):
    with engine.connect() as c:
        if c.execute(text("SELECT to_regclass('data_requirements')")).scalar() is None:
            return set()
        return {r[0] for r in c.execute(text("SELECT key FROM data_requirements"))}


def _question(prefix=""):
    return text(prefix + rbm.links_sql()).bindparams(bindparam("now", type_=DateTime()),
                                                    bindparam("default", type_=Boolean()))


def _explain(engine, default, *, revoke_all=False):
    """(whether the row's question finds a person, its EXPLAIN (ANALYZE, BUFFERS) as text); ``revoke_all``: in a
    transaction rolled back after, with every link revoked."""
    params = {"now": datetime.utcnow(), "default": default}
    with engine.connect() as c:
        with c.begin() as tx:
            if revoke_all:
                for table in rbm.LINK_TABLES:
                    c.execute(text(f"UPDATE {table} SET revoked = true"))
            found = c.execute(_question(), params).first() is not None
            plan = c.execute(_question("EXPLAIN (ANALYZE, BUFFERS) "), params).scalars().all()
            tx.rollback()
    return found, "\n".join(plan)


def test_the_question_answers_on_a_large_table_and_its_plans_are_printed(engine, world):
    cases = {"default on": (True, False, True), "default off": (False, False, True),
             "default off, every link revoked": (False, True, False)}
    for name, (default, revoke_all, expected) in cases.items():
        found, plan = _explain(engine, default, revoke_all=revoke_all)
        print(f"\n--- EXPLAIN (ANALYZE, BUFFERS), {name}, {PEOPLE} people, 50,000 links ---\n{plan}")
        assert found is expected, f"{name}: the question found {found}"
    # The revoke of every link, rolled back, left dead rows: cleared, so the times below are not theirs.
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.execute(text("VACUUM ANALYZE"))


def _timed_commit(make, change):
    db = make()
    try:
        change(db)
        db.flush()
        started = time.perf_counter()
        db.commit()
        return (time.perf_counter() - started) * 1000
    finally:
        db.close()


def _statements(engine):
    seen = []

    def record(_conn, _cursor, statement, *_a):
        seen.append(statement)
    event.listen(engine, "before_cursor_execute", record)
    return seen, lambda: event.remove(engine, "before_cursor_execute", record)


def test_the_time_of_a_commit_that_moves_the_row_against_one_that_moves_nothing(engine, world, session):
    with session() as db:
        rbm.sync_all(db)
        db.commit()
    assert rbm.LINKS in _rows(engine), "the one live link of a person whose links are off holds the row"
    link, other = world["holder_link"], world["other"]
    times = {"revoke the one live link": [], "give the link back": [], "turn one person's extra off": [],
             "turn it on again": [], "save the default off": [], "save the default on": [],
             "a change that moves nothing": []}

    def revoked(value):
        return lambda db: setattr(db.get(m.PublicLink, link), "revoked", value)

    def extra(value):
        return lambda db: setattr(db.get(m.User, other), "public_links_entitled", value)

    def default(value):
        return lambda db: settings_store.write(db, "global", {"default_public_links_entitled": value})

    nothing_ran = []
    for round_number in range(ROUNDS):
        times["revoke the one live link"].append(_timed_commit(session, revoked(True)))
        assert rbm.LINKS not in _rows(engine)
        times["turn one person's extra off"].append(_timed_commit(session, extra(False)))
        assert rbm.LINKS in _rows(engine), "a person with live links lost the extra"
        times["turn it on again"].append(_timed_commit(session, extra(None)))
        assert rbm.LINKS not in _rows(engine)
        times["save the default off"].append(_timed_commit(session, default(False)))
        assert rbm.LINKS in _rows(engine), "the default saved off with live links everywhere"
        times["save the default on"].append(_timed_commit(session, default(True)))
        assert rbm.LINKS not in _rows(engine)
        times["give the link back"].append(_timed_commit(session, revoked(False)))
        assert rbm.LINKS in _rows(engine)
        seen, stop = _statements(engine)
        try:
            seen_at = datetime.utcnow() + timedelta(seconds=round_number)
            times["a change that moves nothing"].append(_timed_commit(
                session, lambda db: setattr(db.get(m.User, other), "last_login", seen_at)))
        finally:
            stop()
        nothing_ran.append([s for s in seen if "data_requirements" in s or "pg_advisory_xact_lock" in s])
    print(f"\n--- commit times, ms, median (min..max) of {ROUNDS}, {PEOPLE} people, 50,000 links ---")
    for what, values in times.items():
        print(f"{what:32s} {statistics.median(values):7.2f}  ({min(values):.2f}..{max(values):.2f})")
    assert nothing_ran == [[]] * ROUNDS, "a commit that moves nothing ran a statement of the rows"
