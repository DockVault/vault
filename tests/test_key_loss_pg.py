"""What giving up a post-quantum key would lose (app/services/key_loss.py), on a real PostgreSQL in a throwaway
container (docker): what only PostgreSQL shows.

- the rule, held to the wire reference on vaults drawn at random, as offline, in PostgreSQL's own SQL;
- the answer is one snapshot: a change committed while it is worked out is in none of it, and its transaction only
  reads, ends with the answer, and leaves the connection as it was;
- a count of files that does not end in time is None, the others are counted, and the time limit goes with it;
- lost_vaults, asked inside a write that holds its locks, takes no lock of its own;
- the places for a look at a loss are the deployment's, not a process's;
- the kept rows are found by their index.

tests/test_key_loss.py holds the rule and the routes offline.
"""
import pytest
from sqlalchemy import event, text
from sqlalchemy.exc import OperationalError

from test_hybrid_key_routes_pg import pg, server  # noqa: F401  (the container, and a database of its own in it)

import _key_loss_worlds as kw
import pq_registration_reference as pr

from app.core import deployment_profile, hash_slots
from app.services import key_loss

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture
def db(pg, monkeypatch):  # noqa: F811
    monkeypatch.setattr(deployment_profile, "is_personal", lambda settings=None: False)
    with pg.factory() as session:
        yield session


def _a_loss(db, vaults=1, files=1):
    """A person with ``vaults`` direct vaults of one epoch that only their key in use opens."""
    me, _c = kw.person(db)
    made = []
    for _n in range(vaults):
        vid = kw.vault(db, me)
        kw.key_row(db, vid, me, 1)
        for _f in range(files):
            kw.file(db, vid)
        made.append(str(vid))
    db.commit()
    return me, sorted(made)


@pytest.mark.parametrize("seed", range(4))
def test_the_loss_is_the_references_on_vaults_drawn_at_random(db, seed):
    lost = 0
    for n in range(20):
        who, vaults, files = kw.drawn(db, 5000 + seed * 100 + n)
        db.commit()
        expected = pr.lost_vaults(vaults, str(who))
        assert key_loss.lost_vaults(db, who) == expected, (seed, n)
        assert key_loss.loss_answer(db, who)["vaults"] == kw.answer_of(vaults, files, who), (seed, n)
        lost += len(expected)
    assert lost


def test_the_answer_is_one_snapshot_of_a_transaction_that_only_reads(pg, db):  # noqa: F811
    me, vaults = _a_loss(db, vaults=2)
    said, seen = [], []

    @event.listens_for(pg.engine, "after_cursor_execute")
    def _between(conn, _cursor, sql, *_a):
        if conn.info.get("other") or "user_key_components" not in sql or said:
            return
        said.append(sql)
        with conn.connection.cursor() as own:
            own.execute("SELECT current_setting('transaction_isolation'), current_setting('transaction_read_only')")
            seen.append(own.fetchone())
        with pg.engine.connect() as other:      # committed after the first question, before all the others
            other.info["other"] = True
            other.execute(text("UPDATE vault_member_keys SET is_active = false WHERE vault_id = :v"), {"v": vaults[0]})
            other.execute(text("DELETE FROM files"))
            other.commit()
    answer = key_loss.loss_answer(db, me)
    event.remove(pg.engine, "after_cursor_execute", _between)
    assert seen == [("repeatable read", "on")]
    assert [(v["vault_id"], v["files"]) for v in answer["vaults"]] == [(v, 1) for v in vaults]
    assert not db.in_transaction()
    assert db.execute(text("SELECT current_setting('transaction_isolation'), "
                           "current_setting('transaction_read_only')")).one() == ("read committed", "off")
    db.rollback()
    assert [(v["vault_id"], v["files"]) for v in key_loss.loss_answer(db, me)["vaults"]] == [(vaults[1], 0)]


def test_a_count_that_runs_out_of_time_is_none_and_ends_nothing_else(pg, db, monkeypatch):  # noqa: F811
    me, vaults = _a_loss(db, vaults=3)
    monkeypatch.setattr(key_loss, "VAULT_COUNT_SECONDS", 0.4)
    slow = vaults[1]

    @event.listens_for(pg.engine, "before_cursor_execute", retval=True)
    def _slowly(_conn, _cursor, sql, params, _context, _many):
        if "FROM files" in sql and slow in map(str, params.values()):
            return "WITH a AS MATERIALIZED (SELECT pg_sleep(20)) " + sql.replace("FROM files", "FROM a, files"), params
        return sql, params
    limits = []

    @event.listens_for(pg.engine, "after_cursor_execute")
    def _limit(conn, _cursor, sql, *_a):
        if sql.startswith("ROLLBACK TO"):
            with conn.connection.cursor() as own:
                own.execute("SHOW statement_timeout")
                limits.append(own.fetchone()[0])
    answer = key_loss.loss_answer(db, me)["vaults"]
    assert [v["files"] for v in answer] == [1, None, 1] and [v["vault_id"] for v in answer] == vaults
    assert db.execute(text("SHOW statement_timeout")).scalar() == "0" and set(limits) <= {"0"}


def test_another_failure_of_a_count_is_not_taken_for_time_running_out(pg, db):  # noqa: F811
    me, _vaults = _a_loss(db)
    db.execute(text("CREATE OR REPLACE FUNCTION disk_is_full() RETURNS int LANGUAGE plpgsql AS $$ BEGIN "
                    "RAISE EXCEPTION 'could not extend file' USING ERRCODE = '53100'; END $$"))
    db.commit()

    @event.listens_for(pg.engine, "before_cursor_execute", retval=True)
    def _wrongly(_conn, _cursor, sql, params, _context, _many):
        return ("SELECT disk_is_full()" if "FROM files" in sql else sql), params
    with pytest.raises(OperationalError) as failed:
        key_loss.loss_answer(db, me)
    assert failed.value.orig.pgcode == "53100" and not db.in_transaction()


def test_the_places_are_counted_over_every_process(pg, db):  # noqa: F811
    me, vaults = _a_loss(db)
    held = text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = :c")
    take, give = (text(f"SELECT pg_advisory_{verb}(:c, :k)") for verb in ("lock", "unlock"))
    with pg.engine.connect() as another:        # as another process of the deployment holds both
        for place in (1, 2):
            another.execute(take, {"c": key_loss.PLACES_LOCK, "k": place})
        with pytest.raises(hash_slots.Busy):
            key_loss.look_ahead(db, me)
        assert [vault["vault_id"] for vault in key_loss.lost_vaults(db, me)] == vaults
        another.execute(give, {"c": key_loss.PLACES_LOCK, "k": 2})
        with key_loss.a_place(db):
            assert db.execute(held, {"c": key_loss.PLACES_LOCK}).scalar() == 2
            with pytest.raises(hash_slots.Busy):
                key_loss.look_ahead(db, me)
        key_loss.look_ahead(db, me)
        assert db.execute(held, {"c": key_loss.PLACES_LOCK}).scalar() == 1
        another.execute(give, {"c": key_loss.PLACES_LOCK, "k": 1})


def test_inside_a_write_it_sees_the_writes_own_changes_and_takes_no_lock(db):
    me, vaults = _a_loss(db, vaults=2)
    db.execute(text("SELECT id FROM vaults ORDER BY id FOR UPDATE")).all()
    db.execute(text("UPDATE vault_member_keys SET is_active = false WHERE vault_id = :v"), {"v": vaults[0]})
    locks = text("SELECT relation::regclass::text, mode FROM pg_locks WHERE pid = pg_backend_pid() "
                 "AND locktype = 'relation' AND mode <> 'AccessShareLock'")
    before = set(db.execute(locks).all())
    assert key_loss.lost_vaults(db, me) == [{"vault_id": vaults[1], "epochs": [1]}]
    assert set(db.execute(locks).all()) == before and db.in_transaction()
    db.rollback()
    assert len(key_loss.lost_vaults(db, me)) == 2


def test_the_kept_rows_are_found_by_their_index_from_any_place(db):
    me, _mine = kw.person(db)
    old = kw.key(db, me, 2, "retired")
    vaults = sorted((kw.vault(db, me) for _n in range(3)), key=str)
    for vid in vaults:
        for n in (1, 2):
            kw.key_row(db, vid, me, n)
            kw.wrap(db, vid, me, old, n, kept=True)
    db.commit()
    asked = []

    @event.listens_for(db.get_bind(), "before_cursor_execute")
    def _asked(_conn, _cursor, sql, params, *_a):
        asked.append((sql, params))
    rows = key_loss.kept_rows(db, me, {"0x0204"})
    rest = key_loss.kept_rows(db, me, {"0x0204"}, after=rows[2])
    event.remove(db.get_bind(), "before_cursor_execute", _asked)
    assert [(r.vault_id, r.epoch) for r in rows] == [(v, n) for v in vaults for n in (1, 2)] and rest == rows[3:]
    plan = db.connection().connection.cursor()
    plan.execute("SET LOCAL enable_seqscan = off")
    for sql, params in asked[-2:]:
        plan.execute("EXPLAIN " + sql, params)
        said = "\n".join(line for line, in plan.fetchall())
        assert "idx_key_wrap_kept" in said, said
    assert "vault_id >=" in said
