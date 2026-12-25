"""The lists' statements do not grow with the number of people, on a real PostgreSQL in a throwaway container.

One database, seeded at 50 people and then grown to 500. Each person has a department (all of them are in one,
"Everyone", which a share is addressed to and a vault is granted to), a second factor on some, two to four
temporary credentials with a live session each, one invitation, an identity at a provider, a vault of their own
that the administrator is a member of, a vault the hoarder owns, a note sent to the administrator, a public link,
a note link and an upload link of their own on some, and a contact with the person before them. Each list is
asked through the whole app in process, once to warm what a first request reads, then counted (a SQLAlchemy
before_cursor_execute listener on the requests' own engine): the count at 50 equals the count at 500, as an
administrator and, where the list serves people, as a plain person whose own things do not change while the
others grow. The wall time and the bytes of each answer at 50 and 500 are printed, not asserted, and so are the
plans of the temporary credentials' lookups before and after their indexes and of the storage sums read under the
storage turn.

A notice to 500 people is written in as many statements as one to 50 (app/core/notification_rows.py).

tests/test_lists_batched.py holds the rest offline.
"""
import contextlib
import secrets
import shutil
import socket
import subprocess
import threading
import time
import uuid

import pytest
import sqlalchemy as sa
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.api import api_server as api  # noqa: E402
import _dashboard_checks as checks  # noqa: E402
import _lists_world as lw  # noqa: E402
from app.core import audit_privacy, data_requirements, database, one_at_a_time  # noqa: E402
from app.core import long_lists, settings_registry, surfaces  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import rate_limiter as R  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-lists-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
SIZES = lw.SIZES


@pytest.fixture(scope="module")
def pg():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=listsdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/listsdb"
    try:
        last = None
        for _ in range(45):
            try:
                engine = create_engine(url)
                with engine.begin() as c:
                    c.execute(text("SELECT 1"))
                engine.dispose()
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


# --------------------------------------------------------------------------- the people

@pytest.fixture(scope="module")
def deployment(pg):
    with pytest.MonkeyPatch.context() as mp:
        background = create_engine(pg, pool_size=5, max_overflow=5)     # any session the app opens itself
        requests = create_engine(pg, pool_size=5, max_overflow=5)       # the requests', counted
        m.Base.metadata.create_all(background)
        m.KeptBase.metadata.create_all(background)
        factory = sessionmaker(bind=background, autocommit=False, autoflush=False)

        @contextlib.contextmanager
        def context():
            session = factory()
            try:
                yield session
                session.commit()
            except Exception:
                session.rollback()
                raise
            finally:
                session.close()
        mp.setattr(database, "get_db_context", context)
        mp.setattr(database, "SessionLocal", factory)
        mp.setattr(settings_registry, "_cache", settings_registry._Cache())
        mp.setattr(audit_privacy, "_cache", audit_privacy._Cache())
        mp.setattr(surfaces, "_declared", surfaces._declared)
        mp.setattr(R.rate_limiter, "check_rate_limit", lambda *a, **k: (True, 1, 0))
        mp.setattr(api, "_fire_offloop", lambda *a, **k: None)
        mp.setattr(long_lists, "AT_ONCE_ROWS", 10 ** 9)                 # each as a short one is made
        one_at_a_time.mark_ready(data_requirements.running_version(), engine=background)
        d = lw.People(background, m.Base.metadata.tables, requests)
        d.background = background
        yield d
        requests.dispose()
        background.dispose()


@pytest.fixture(scope="module")
def measured(deployment):
    def analyze():
        with deployment.background.connect() as c:
            c.execute(text("ANALYZE"))
            c.commit()
    return lw.measure(deployment, after_growth=analyze)


@pytest.mark.parametrize("name", lw.LIST_NAMES)
def test_each_lists_statements_at_50_people_equal_those_at_500(measured, name):
    at = measured.counts[name]
    small, large = at[lw.SIZES[0]], at[lw.SIZES[1]]
    assert small[0] == 200 and large[0] == 200, (name, small[0], large[0])
    assert small[1] == large[1], (name, small[1], large[1])


# --------------------------------------------------------------------------- plans and timings, printed

def _plan(c, sql, params):
    return "\n".join(row[0] for row in c.execute(text("EXPLAIN " + sql), params))


@pytest.mark.parametrize("who, path", (
    ("person", "/shares/shared-with-me"), ("admin", "/shares"), ("person", "/vaults/{vault}/files")))
def test_a_list_made_in_a_thread_is_the_one_made_on_the_loop(deployment, measured, monkeypatch, who, path):
    """app/core/long_lists.py: the same bytes and headers, for shares given and received and a folder."""
    from app.api import api_server
    from app.core import database, long_lists
    d = deployment
    path, who = path.format(vault=d.group_vault), d.admin if who == "admin" else d.people[0]
    with d.background.begin() as c:
        for name in ("2025", "2026") if path.endswith("/files") else ():
            d._ins(c, "folders", vault_id=d.group_vault, name=name)
    # The session is asked after by its token, and these people have none (tests/test_live_session.py has).
    asked = []
    monkeypatch.setattr(api_server, "_user_for_token",
                        lambda token, db, let_in_before: asked.append(token) or db.get(m.User, who))
    monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=d.request_engine))
    lw.answer(d, who, "GET", path)          # the first opening of a vault in a while is noted
    answers = []
    for at_once, thread in ((10 ** 9, False), (-1, True)):
        monkeypatch.setattr(long_lists, "AT_ONCE_ROWS", at_once)
        status, headers, body, _took, _seen = lw.answer(d, who, "GET", path)
        assert status == 200, body
        assert bool(asked) is thread
        answers.append((body, {k: v for k, v in headers.items() if k != "x-request-id"}))
    assert answers[0] == answers[1] and len(answers[0][0]) > 100


def test_the_dashboards_one_answer_says_what_the_lists_say(deployment, measured):
    """tests/test_dashboard_in_one_answer.py, and here with what was shared with the person."""
    d = deployment
    checks.fill(d, d.people[0])
    checks.upload_links_on(d)
    for who, administrator in ((d.people[0], False), (d.admin, True)):
        mine = checks.plain(checks.get(d, who, checks.PATH))
        lists = checks.from_the_lists(d, who, administrator=administrator)
        assert mine == lists
        assert set(mine) == checks.EVERYBODYS | (checks.ADMINISTRATORS if administrator else set())
    shared = [card["status"] for card in checks.get(d, d.people[0], checks.PATH)["shared_with_me"]]
    assert shared == ["available"] * checks.ROWS + ["active"] * 2, shared


def test_the_credentials_indexes_are_what_their_lookups_read(deployment, measured):
    d = deployment
    someone = d.people[1]
    with d.background.connect() as c:
        cred = c.execute(text("SELECT id FROM temporary_credentials WHERE user_id = :u LIMIT 1"),
                         {"u": someone}).scalar()
        lookups = [("by owner", "SELECT * FROM temporary_credentials WHERE user_id = :u", {"u": someone}),
                   ("made by a session", "SELECT * FROM temporary_credentials WHERE created_by_temp_credential_id = :t",
                    {"t": cred}),
                   ("sessions", "SELECT * FROM active_sessions WHERE temp_credential_id = :t", {"t": cred})]
        for name in ("idx_temp_cred_user", "idx_temp_cred_made_by", "idx_session_temp_cred"):
            c.execute(text(f"DROP INDEX IF EXISTS {name}"))
        c.execute(text("ANALYZE"))
        before = {label: _plan(c, sql, p) for label, sql, p in lookups}
        for statement in m.TEMP_CREDENTIAL_INDEXES:
            c.execute(text(statement))
        c.execute(text("ANALYZE"))
        after = {label: _plan(c, sql, p) for label, sql, p in lookups}
        c.commit()
    for label in before:
        print(f"\n{label} without its index:\n{before[label]}\n{label} with it:\n{after[label]}")
    for label, name in (("by owner", "idx_temp_cred_user"), ("made by a session", "idx_temp_cred_made_by"),
                        ("sessions", "idx_session_temp_cred")):
        assert "Seq Scan" in before[label] and name in after[label], (label, before[label], after[label])


def test_the_storage_sums_read_under_the_storage_turn_are_timed_and_planned(deployment, measured):
    from app.core import account_limits
    from app.services import vault_service as vs
    d = deployment
    owner = d.hoarder
    with sessionmaker(bind=d.background)() as db:
        for label, call in (("deployment", lambda: vs.deployment_storage_used(db)),
                            ("owner", lambda: account_limits.owned_room(db, owner))):
            call()
            started = time.perf_counter()
            for _ in range(50):
                call()
            print(f"\nthe {label}'s storage sum at {len(d.people)} people: "
                  f"{(time.perf_counter() - started) * 1000 / 50:.2f} ms")
    with d.background.connect() as c:
        print("\nEXPLAIN ANALYZE of the deployment's sum:\n" + "\n".join(row[0] for row in c.execute(text(
            "EXPLAIN ANALYZE SELECT coalesce(sum(total_size_bytes), 0) FROM vaults WHERE is_active = true"))))
        owner_plan = "\n".join(row[0] for row in c.execute(text(
            "EXPLAIN ANALYZE SELECT coalesce(sum(total_size_bytes), 0) FROM vaults "
            "WHERE owner_id = :o AND is_active = true"), {"o": owner}))
        print("\nEXPLAIN ANALYZE of the owner's sum:\n" + owner_plan)
        grants_plan = "\n".join(row[0] for row in c.execute(text(
            "EXPLAIN ANALYZE SELECT coalesce(sum(g.granted_bytes), 0) FROM vault_storage_grants g "
            "JOIN vaults v ON v.id = g.vault_id WHERE v.owner_id = :o AND v.is_active = true AND g.user_id <> :o"),
            {"o": owner}))
        print("\nEXPLAIN ANALYZE of the others' grants to the owner's vaults:\n" + grants_plan)


# --------------------------------------------------------------------------- a notice to many

def test_a_notice_to_500_people_is_written_in_as_many_statements_as_one_to_50(deployment, measured):
    d = deployment
    counts, told = {}, {}
    for n in SIZES:
        seen = []

        def record(_conn, _cursor, statement, *_a):
            seen.append(statement)
        sa.event.listen(d.background, "before_cursor_execute", record)
        try:
            told[n] = api._notify_users(d.people[:n], "share_received", f"A share to {n}",
                                        dedup_prefix=f"share-{n}", once=True)
        finally:
            sa.event.remove(d.background, "before_cursor_execute", record)
        counts[n] = len(seen)
    print(f"\na notice's statements: {counts}")
    assert len(told[SIZES[0]]) == SIZES[0] and len(told[SIZES[1]]) == SIZES[1]
    assert counts[SIZES[0]] == counts[SIZES[1]], counts
    # Again: everyone was told once already, and nobody is told twice.
    assert api._notify_users(d.people[:SIZES[0]], "share_received", "again", dedup_prefix=f"share-{SIZES[0]}",
                             once=True) == []
    with d.background.connect() as c:
        assert c.execute(text("SELECT count(*) FROM notifications WHERE dedup_key LIKE :k"),
                         {"k": f"share-{SIZES[1]}:%"}).scalar() == SIZES[1]
        assert c.execute(text("SELECT count(*) FROM notifications WHERE user_id = :a AND dedup_key LIKE 'share-%'"),
                         {"a": d.admin}).scalar() == 0


@pytest.mark.parametrize("goes", [True, False], ids=["deleted", "kept after all"])
def test_a_notice_reaches_the_others_when_one_of_them_is_deleted_at_that_moment(deployment, measured, goes):
    """The deletion of one account has begun as the notice is written: the write waits for it, and then leaves out that
    one alone; an account that stays after all is told too. Mutation: the accounts chosen without their lock, and
    nobody is told."""
    d = deployment
    leaver = uuid.uuid4()
    users = m.Base.metadata.tables["users"]
    with d.background.begin() as c:
        row = dict(c.execute(sa.select(users).where(users.c.id == d.people[0])).mappings().one())
        unique = {"id": leaver, "username": f"leaver-{leaver.hex[:8]}", "email": f"{leaver.hex[:8]}@example.com"}
        c.execute(users.insert().values({**row, **unique}))
    others, told = d.people[:3], []
    prefix = f"leaver-{leaver.hex[:8]}"
    writer = threading.Thread(target=lambda: told.extend(
        api._notify_users([others[0], leaver, *others[1:]], "auditor_right", "A right ended", dedup_prefix=prefix)))
    deletion = d.background.connect()
    try:
        turn = deletion.begin()
        deletion.execute(users.delete().where(users.c.id == leaver))
        writer.start()
        deadline = time.monotonic() + 30
        with d.background.connect() as c:
            while not c.execute(text("SELECT count(*) FROM pg_locks WHERE NOT granted")).scalar():
                c.rollback()
                assert writer.is_alive() and time.monotonic() < deadline, "the notice never waited for the deletion"
                time.sleep(0.05)
        turn.commit() if goes else turn.rollback()
    finally:
        deletion.close()
        writer.join(30)
    reached = [str(who) for who in others] if goes else [str(others[0]), str(leaver), *map(str, others[1:])]
    assert [str(who) for who in told] == reached
    with d.background.begin() as c:
        assert c.execute(text("SELECT count(*) FROM notifications WHERE dedup_key LIKE :k"),
                         {"k": prefix + ":%"}).scalar() == len(reached)
        c.execute(users.delete().where(users.c.id == leaver))


# --------------------------------------------------------------------------- the pages, where ties have no order

PAGED = [("GET /users", "/users", "users", None), ("GET /temp-creds/list", "/temp-creds/list", "credentials", None),
         ("GET /invites", "/invites", "invites", None), ("GET /groups/{id}", "group", "members", "members"),
         ("GET /shares/{id}/claims", "claims", "claims", None)]


def test_walking_each_page_at_500_people_meets_every_row_once(deployment, measured):
    """Every account, credential, invitation, membership and claim of the 500 was made in one transaction with
    one timestamp, so their order column ties: only the id at the end of each paged order keeps the pages from
    repeating and losing rows (PostgreSQL gives tied rows in no fixed order between two LIMITs)."""
    import json
    d = deployment
    paths = {"group": f"/groups/{d.everyone}", "claims": f"/shares/{d.share}/claims"}
    for name, path, key, inner in PAGED:
        path = paths.get(path, path)
        status, _h, body, _t, _s = lw.answer(d, d.admin, "GET", path)
        assert status == 200, (name, status)
        whole = json.loads(body)
        whole = whole if inner is None else whole[inner]
        ids = [row.get("id") or row.get("user_id") for row in whole]
        seen, skip = [], 0
        while skip < len(whole):
            status, _h, body, _t, _s = lw.answer(d, d.admin, "GET", path, f"skip={skip}&limit=37".encode())
            assert status == 200, (name, status, body[:200])
            page = json.loads(body)
            assert page["total"] == len(whole), (name, page["total"], len(whole))
            seen.extend(row.get("id") or row.get("user_id") for row in page[key])
            skip += 37
        assert len(seen) == len(set(seen)) == len(ids) and set(seen) == set(ids), (
            name, len(seen), len(set(seen)), len(ids))


def test_walking_the_users_pages_sorted_by_a_column_at_500_people_meets_every_account_once(deployment, measured):
    """GET /users sorted by a column (sort, dir): the 500 tie on their role and their last sign-in (none), so only
    the id at the end of the order, in the column's direction, keeps the pages from repeating and losing accounts;
    desc is then asc turned round, ties included. Sorted by name, the walk is in the names' order. The role is
    sorted by its name, as on SQLite: an external account between the administrator and the people (PostgreSQL's
    enum, uncast, orders admin, user, external, as declared)."""
    import json
    d = deployment
    with d.background.begin() as c:
        external = d._user(c, "external-one", role=m.RoleEnum.EXTERNAL)
    status, _h, body, _t, _s = lw.answer(d, d.admin, "GET", "/users")
    assert status == 200
    everyone = sorted(row["username"] for row in json.loads(body))
    walks = {}
    for sort in ("role", "created", "last_sign_in", "username"):
        for way in ("asc", "desc"):
            seen, skip = [], 0
            while skip < len(everyone):
                status, _h, body, _t, _s = lw.answer(d, d.admin, "GET", "/users",
                                                     f"skip={skip}&limit=37&sort={sort}&dir={way}".encode())
                assert status == 200, (sort, way, status, body[:200])
                page = json.loads(body)
                assert page["total"] == len(everyone), (sort, way, page["total"])
                seen.extend(row["username"] for row in page["users"])
                skip += 37
            assert len(seen) == len(set(seen)) == len(everyone) and sorted(seen) == everyone, (
                sort, way, len(seen), len(set(seen)), len(everyone))
            walks[sort, way] = seen
        assert walks[sort, "desc"] == walks[sort, "asc"][::-1], sort
    assert walks["username", "asc"] == everyone
    roles = walks["role", "asc"]
    assert roles[0] == "admin" and roles[1] == "external-one", roles[:3]
    with d.background.begin() as c:
        c.execute(sa.delete(m.User.__table__).where(m.User.__table__.c.id == external))
