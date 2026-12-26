"""What PostgreSQL keeps of the addresses a vault took out of its rows (app/core/address_removal.py ``_statistics``), on a
real PostgreSQL in a throwaway container (docker).

Beside a table the server keeps a sample of each column's values (pg_statistic, read through pg_stats), which it makes
again only once enough rows changed, and never for a table that has none left. So after a removal the old addresses
stood there, and VACUUM FULL left them. Each job that takes them out ends with the statistics of its tables made again;
of a table left empty, and of a column whose sample names an address still, they are dropped. An index over a part of a
column (audit_logs.recorded) has a sample of its own, which goes only with the index: it is built again.
"""
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import address_removal as gone  # noqa: E402
from app.core import background_maintenance as bm  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import retention  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-noaddresses-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
NOW = datetime(2026, 12, 25, 9, 0)
GUIDE = Path(__file__).resolve().parents[1] / "docs" / "guides" / "hardening.md"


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
                         "-e", "POSTGRES_DB=noaddressesdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    made = create_engine(f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/noaddressesdb")
    try:
        last = None
        for _ in range(45):
            try:
                with made.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        m.Base.metadata.create_all(made)
        assert "failed" not in bm.run_steps(made).values(), "the indexes a vault gets once it serves"
        yield made
    finally:
        made.dispose()
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _address(n):
    return f"203.0.113.{n % 200 + 1}"


@pytest.fixture
def full(engine):
    """Rows with addresses in every column the jobs empty, 40 a table, and the statistics PostgreSQL makes of them."""
    with engine.begin() as c:
        c.execute(text("SET session_replication_role = replica"))        # no user, no file, no provider beside them
        for table in {**gone._SAMPLED_STORED, **gone._SAMPLED_RECORDED}:
            c.execute(text(f"TRUNCATE {table} CASCADE"))

        def rows(model, make):
            c.execute(model.__table__.insert(), [make(n) for n in range(40)])
        one = uuid.uuid4
        rows(m.ActiveSession, lambda n: dict(id=one(), user_id=one(), session_token=f"t{n}", ip_address=_address(n),
                                             expires_at=NOW))
        rows(m.ReceiverUploadSession, lambda n: dict(session_id=one(), receiver_id=one(), client_ip=_address(n),
                                                     expires_at=NOW))
        rows(m.PendingLogin, lambda n: dict(id=one(), user_id=one(), client_ip=_address(n), expires_at=NOW))
        rows(m.SignInLockout, lambda n: dict(id=one(), user_id=one(), source=_address(n), failed_attempts=1))
        rows(m.SignInPhantom, lambda n: dict(key=f"{_address(n)}:{n:04x}", state="1", expires_at=NOW))
        rows(m.RateLimitRecord, lambda n: dict(id=one(), identifier=_address(n), action="login", attempt_count=1,
                                               window_start=NOW))
        rows(m.Notification, lambda n: dict(id=one(), user_id=one(), type="temp_login", title="t",
                                            body=f"Your temporary credential was used from {_address(n)}."))
        rows(m.SecurityAlert, lambda n: dict(id=one(), event_type="failed_login", severity="warning",
                                             ip_address=_address(n), message=f"WARNING: 5 failures from {_address(n)}"))
        rows(m.SecurityRecord, lambda n: dict(id=one(), at=NOW, kind="login_failure", name="x", address=_address(n)))
        # Some rows with the address itself, the others with a shortened one, as the recording levels wrote them.
        rows(m.AuditLog, lambda n: dict(id=one(), timestamp=NOW, action="login", status="success",
                                        ip_address=None if n % 2 else _address(n),
                                        recorded={"ip": f"203.0.113.{n}/32"} if n % 2 else None))
    _analyze(engine)
    return engine


def _analyze(engine):
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.execute(text("ANALYZE"))


def _sampled(engine):
    """{"table.column": the sample} of every column whose statistics name an address, whatever the table."""
    with engine.connect() as c:
        read = c.execute(text("SELECT tablename, attname, coalesce(most_common_vals::text, '') || ' ' || "
                              "coalesce(histogram_bounds::text, '') FROM pg_stats WHERE schemaname = 'public'")).all()
    return {f"{table}.{column}": said for table, column, said in read if "203.0.113." in said}


ALL = {"active_sessions.ip_address", "receiver_upload_sessions.client_ip", "pending_logins.client_ip",
       "sign_in_lockouts.source", "sign_in_phantoms.key", "rate_limit_records.identifier", "notifications.body",
       "security_alerts.ip_address", "security_alerts.message", "security_records.address", "audit_logs.ip_address",
       "audit_logs.recorded", "ix_audit_logs_recorded_ip.expr"}
RECORDED = {"security_alerts.ip_address", "security_alerts.message", "security_records.address",
            "audit_logs.ip_address", "audit_logs.recorded", "ix_audit_logs_recorded_ip.expr"}
IP_INDEX = "ix_audit_logs_recorded_ip"


def _removed_from_the_audit_log(engine, but="NULL"):
    """What the removal through the chain does to the rows: ``but`` is what the column keeps beside the address."""
    with engine.begin() as c:
        c.execute(text(f"UPDATE audit_logs SET ip_address = NULL, recorded = {but}"))


def _index(engine):
    """(its number, whether it is valid) of the index over the addresses in audit_logs.recorded, or None."""
    with engine.connect() as c:
        row = c.execute(text("SELECT c.oid, i.indisvalid FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid "
                             "WHERE c.relname = :n"), {"n": IP_INDEX}).first()
        return row and tuple(row)


@pytest.fixture
def jobs(full, monkeypatch):
    """The pass's two jobs on this database, in a vault told to keep none. The cache and the audit chain stand aside:
    the removal through the chain is over as far as the jobs know, and ``.asked`` counts the new ones they ask for."""
    from app.core import audit_integrity, audit_rewrite, audit_value_removal
    from app.core.config import settings
    sessions = sessionmaker(full)
    monkeypatch.setattr(settings, "keep_no_addresses", True)
    monkeypatch.setattr(gone, "_cache_cleared", lambda p: None)
    monkeypatch.setattr(gone, "_audit_log", lambda p, *found: None)
    monkeypatch.setattr(audit_value_removal, "asked_for_no_addresses", lambda view, asked: 1)
    monkeypatch.setitem(audit_integrity.state().view.requests, 1, {})
    monkeypatch.setattr(audit_rewrite, "removal_scope", lambda detail: (None, NOW))
    asked = []
    monkeypatch.setattr(gone, "_ask_for_a_removal", lambda p, st, *found: (asked.append(1), gone.AUDIT_WAITS)[1])
    said = []
    monkeypatch.setattr(retention, "_say", said.append)
    with sessions() as db:
        db.query(m.SystemSetting).filter(m.SystemSetting.key == gone.RECORD_KEY).delete()
        db.commit()
        gone.record(db, new_database=False, now=NOW)

    def run(job, now=NOW):
        return job(retention.Pass(sessions, now=now, batch_rows=500))

    def record():
        with sessions() as db:
            return gone.recorded(db)
    run.record, run.said, run.asked = record, said, asked
    return run


def test_nothing_the_server_sampled_names_an_address_once_the_two_jobs_are_over(full, jobs):
    assert set(_sampled(full)) == ALL, "the control: they stand there before"
    jobs(gone.run_stored)
    assert set(_sampled(full)) == RECORDED and jobs.record()["stored"] is True
    _removed_from_the_audit_log(full)
    jobs(gone.run_recorded)
    assert _sampled(full) == {} and jobs.record()["cleared_at"] and jobs.said[-1].endswith("are gone")
    # The counts by address were deleted: their tables are empty, of which the server takes no sample.
    with full.connect() as c:
        assert [c.execute(text(f"SELECT count(*) FROM {t}")).scalar() for t in
                ("sign_in_lockouts", "sign_in_phantoms", "rate_limit_records", "active_sessions")] == [0, 0, 0, 40]
        kinds = dict(c.execute(text("SELECT table_name || '.' || column_name, data_type FROM information_schema.columns "
                                    "WHERE table_name IN ('sign_in_lockouts', 'sign_in_phantoms')")).all())
    assert kinds["sign_in_lockouts.source"] == "character varying" and kinds["sign_in_phantoms.key"].startswith("character")


_EARLIER = ", timestamp = timestamp - interval '2 hours'"      # in an hour the last removal went through


@pytest.mark.parametrize("left", [
    "ip_address = '203.0.113.7'" + _EARLIER, "recorded = '{\"ip\": \"203.0.113.0/24\"}'" + _EARLIER,
    "details = '{\"client_ip\": \"203.0.113.7\"}'",
], ids=["in-full", "shortened", "in-the-details"])
def test_one_row_of_the_log_that_holds_an_address_all_the_same_is_found(full, jobs, left):
    """Each form of it, as PostgreSQL finds it: one in a place of its own whatever the row's time. Mutations: "gone"
    said without the look, and the shortened form not looked for: caught."""
    jobs(gone.run_stored)
    _removed_from_the_audit_log(full)
    with full.begin() as c:
        c.execute(text(f"UPDATE audit_logs SET {left.replace(':', chr(92) + ':')} "
                       "WHERE id = (SELECT id FROM audit_logs LIMIT 1)"))
    jobs(gone.run_recorded)
    assert jobs.asked == [1] and not jobs.record().get("cleared_at") and jobs.record()["waits"] == [gone.AUDIT_WAITS]
    with full.begin() as c:
        c.execute(text("UPDATE audit_logs SET ip_address = NULL, recorded = NULL, details = NULL"))
    jobs(gone.run_recorded)
    assert jobs.asked == [1] and jobs.record()["cleared_at"]


DAY = timedelta(days=1)


@pytest.mark.parametrize("held", [
    "ip_address = '203.0.113.7'", "recorded = '{\"ip\": \"203.0.113.0/24\"}'",
    "details = '{\"client_ip\": \"203.0.113.7\"}'",
], ids=["in-full", "shortened", "in-the-details"])
def test_an_event_written_after_gone_is_found_by_the_look_of_the_next_day(full, jobs, held):
    """Each form of it, as PostgreSQL finds it. Mutation: no look after "gone", as before: caught."""
    jobs(gone.run_stored)
    _removed_from_the_audit_log(full)
    jobs(gone.run_recorded)
    assert jobs.record()["cleared_at"] and jobs.asked == []
    with full.begin() as c:
        c.execute(text(f"UPDATE audit_logs SET timestamp = :at, {held.replace(':', chr(92) + ':')} "
                       "WHERE id = (SELECT id FROM audit_logs LIMIT 1)"), {"at": NOW + timedelta(hours=3)})
    jobs(gone.run_recorded, NOW + timedelta(hours=23))
    assert jobs.record()["cleared_at"] and jobs.asked == []
    jobs(gone.run_recorded, NOW + DAY)
    assert jobs.record()["cleared_at"] is None and jobs.asked == [1]


def test_the_later_look_reads_the_log_by_the_index_over_its_time(full, jobs):
    """A log of two months, 1000 events a day, of which the look needs one day and two hours. Mutation: the whole table
    looked through, as before "gone": caught."""
    from sqlalchemy import event
    jobs(gone.run_stored)
    _removed_from_the_audit_log(full)
    with full.begin() as c:
        c.execute(text("INSERT INTO audit_logs (id, timestamp, action, status, details) SELECT gen_random_uuid(), "
                       "CAST(:end AS timestamp) - n * interval '86.4 seconds', 'file_downloaded', 'success', "
                       "json_build_object('n', n) FROM generate_series(1, 60000) n"), {"end": NOW + DAY})
    _analyze(full)
    jobs(gone.run_recorded)
    assert jobs.record()["cleared_at"]
    asked = []

    def seen(_conn, _cursor, statement, parameters, *_rest):
        if "FROM audit_logs" in statement:
            asked.append((statement, parameters))
    event.listen(full, "before_cursor_execute", seen)
    try:
        jobs(gone.run_recorded, NOW + DAY)
    finally:
        event.remove(full, "before_cursor_execute", seen)
    assert jobs.record()["looked"] == gone._iso(NOW + DAY) and jobs.asked == []
    ((statement, parameters),) = asked
    with full.begin() as c:
        explained = c.exec_driver_sql("EXPLAIN DECLARE look CURSOR FOR " + statement, parameters)
        plan = "\n".join(line for line, in explained)
    assert "Index Scan using idx_audit_timestamp on audit_logs" in plan and "Seq Scan" not in plan, plan


def test_the_guides_own_lines_list_and_delete_the_events_no_removal_reaches(full, jobs):
    """One dated far ahead and one with no time: what Settings then say sends the reader to the guide."""
    look, delete = re.findall(r'-U sftp_user -d sftp_db -c "((?:SELECT|DELETE) [^"]+)"$',
                              GUIDE.read_text(encoding="utf-8"), re.M)
    jobs(gone.run_stored)
    _removed_from_the_audit_log(full)
    with full.begin() as c:
        ids = [str(i) for (i,) in c.execute(text("SELECT id FROM audit_logs ORDER BY id LIMIT 2"))]
        for row_id, at in zip(ids, (datetime(2099, 1, 2, 3, 4), None)):
            c.execute(text("UPDATE audit_logs SET ip_address = '203.0.113.7', details = '{\"n\" \\: \"203.0.113.7\"}', "
                           "timestamp = :at WHERE id = :id"), {"at": at, "id": row_id})
    jobs(gone.run_recorded)
    assert jobs.asked == [] and jobs.record()["waits"] == [
        gone.DATED_AHEAD.format(rows=1, latest="2099-01-02 03:04"), gone.UNDATED.format(rows=1)]
    with full.begin() as c:
        assert sorted(str(row.id) for row in c.exec_driver_sql(look)) == ids
        for row_id in ids:
            assert c.exec_driver_sql(delete.replace("<the id>", row_id)).rowcount == 1
    jobs(gone.run_recorded)
    assert jobs.asked == [] and jobs.record()["cleared_at"]


def test_the_look_ends_in_its_time_and_the_job_says_so(full, jobs, monkeypatch):
    """A log that is very large, on a slow disk. Mutations: a look with no limit, and its end left to break the job
    off: caught."""
    from app.core import audit_rewrite
    monkeypatch.setattr(gone, "_LOOK_SECONDS", 1)
    real = audit_rewrite.prefilter
    monkeypatch.setattr(audit_rewrite, "prefilter", lambda *a: [text("(SELECT pg_sleep(9)) IS NOT NULL")])
    jobs(gone.run_stored)
    _removed_from_the_audit_log(full)
    begun = time.monotonic()
    jobs(gone.run_recorded)
    assert time.monotonic() - begun < 8, "it slept its nine seconds out"
    assert jobs.record()["waits"] == [gone.LOOK_NOT_ENDED] and not jobs.record().get("cleared_at")
    assert jobs.said[-1] == f"Warning: KEEP_NO_ADDRESSES: {gone.LOOK_NOT_ENDED}" and jobs.asked == []
    monkeypatch.setattr(audit_rewrite, "prefilter", real)
    jobs(gone.run_recorded)
    assert jobs.record()["cleared_at"]


def test_the_index_over_the_shortened_addresses_is_built_again_only_where_its_sample_names_one(full, jobs):
    """No row belongs to it any more, so PostgreSQL makes no new sample of it and keeps the old one, through a VACUUM
    FULL too. Mutation: only the table's own name asked for in pg_stats, as before: caught."""
    jobs(gone.run_stored)
    before = _index(full)
    _removed_from_the_audit_log(full)
    with full.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.execute(text("VACUUM FULL ANALYZE audit_logs"))
    assert set(_sampled(full)) & {"audit_logs.recorded", f"{IP_INDEX}.expr"} == {f"{IP_INDEX}.expr"}, "the control"
    jobs(gone.run_recorded)
    assert _sampled(full) == {} and jobs.record()["cleared_at"]
    after = _index(full)
    assert after[1] is True and after[0] != before[0]
    with full.connect() as c:
        assert c.execute(text("SELECT pg_get_indexdef(CAST(:n AS regclass))"), {"n": IP_INDEX}).scalar().endswith(
            "USING btree (((recorded ->> 'ip'::text))) WHERE (recorded IS NOT NULL)")


def test_an_index_whose_rows_give_it_a_new_sample_is_left_as_it_is(full, jobs):
    jobs(gone.run_stored)
    before = _index(full)
    _removed_from_the_audit_log(full, but="""'{"signin_name": "0a0b0c0d0e0f"}'::jsonb""")
    jobs(gone.run_recorded)
    assert _sampled(full) == {} and jobs.record()["cleared_at"] and _index(full) == before


@pytest.mark.parametrize("broken", ["invalid", "dropped"])
def test_an_index_whose_build_broke_off_is_finished_before_the_vault_says_gone(full, jobs, broken):
    """A stop between the drop and the end of the build leaves none, or one PostgreSQL calls invalid. Its sample is gone
    with it, so only the index itself says that the step was not finished. Mutation: only the sample asked for: caught."""
    jobs(gone.run_stored)
    _removed_from_the_audit_log(full)
    with full.begin() as c:
        c.execute(text(f"DROP INDEX {IP_INDEX}"))
        if broken == "invalid":
            c.execute(text(f"CREATE INDEX {IP_INDEX} ON audit_logs ((recorded->>'ip')) WHERE recorded IS NOT NULL"))
            c.execute(text("UPDATE pg_index SET indisvalid = false WHERE indexrelid = CAST(:n AS regclass)"),
                      {"n": IP_INDEX})
    with full.connect() as reader:                                      # a backup, older than a build may wait for
        reader.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"))
        reader.execute(text("SELECT 1 FROM vaults"))
        monkey = pytest.MonkeyPatch()
        monkey.setattr(bm, "LOCK_TIMEOUT_MS", 200)
        try:
            time.sleep(0.5)
            jobs(gone.run_recorded)
        finally:
            monkey.undo()
        said = jobs.record()
        assert said["cleared_at"] is None and said["waits"] == [gone.STATISTICS_WAIT]
        assert (_index(full) or (0, False))[1] is False
        reader.rollback()
    jobs(gone.run_recorded)
    assert _index(full)[1] is True and jobs.record()["cleared_at"] and _sampled(full) == {}


def test_every_index_over_a_part_of_a_column_is_one_the_step_can_build_again(full):
    """An index with a sample of its own on one of these tables that no step builds would keep its sample for good."""
    with full.connect() as c:
        found = {name for name, in c.execute(text(
            "SELECT c.relname FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_class t ON t.oid = "
            "i.indrelid WHERE i.indexprs IS NOT NULL AND t.relname = ANY(:t)"),
            {"t": list({**gone._SAMPLED_STORED, **gone._SAMPLED_RECORDED})})}
    built = {step.name for step in bm.STEPS if step.kind == bm.CREATE_INDEX and " ON audit_logs " in step.sql}
    assert IP_INDEX in found and found <= built


def _altered(engine):
    """[table, ...] of each try to take a table for itself, from now on."""
    from sqlalchemy import event
    tried = []

    def seen(_conn, _cursor, statement, *_rest):
        if statement.startswith("ALTER TABLE"):
            tried.append(statement.split()[2])
    event.listen(engine, "before_cursor_execute", seen)
    return tried, lambda: event.remove(engine, "before_cursor_execute", seen)


def test_beside_a_backup_nobody_waits_long_and_the_next_pass_does_it(full, jobs):
    """A backup reads every table and holds each until it ends. Dropping a sample needs the table for itself, and while
    that is waited for, whoever asks for the table afterwards waits as well. Mutations: a wait of two seconds, and going
    on to the next table after one that stays busy: caught."""
    empty = ("sign_in_lockouts", "sign_in_phantoms", "rate_limit_records")
    tried, off = _altered(full)
    over, waits = threading.Event(), []

    def people():
        with full.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
            while not over.is_set():
                for table in empty:
                    began = time.monotonic()
                    c.execute(text(f"SELECT 1 FROM {table} LIMIT 1"))
                    waits.append(time.monotonic() - began)
                time.sleep(0.005)
    somebody = threading.Thread(target=people)
    try:
        with full.connect() as backup:
            for table in {**gone._SAMPLED_STORED, **gone._SAMPLED_RECORDED}:
                backup.execute(text(f"LOCK TABLE {table} IN ACCESS SHARE MODE"))
            somebody.start()
            jobs(gone.run_stored)
            over.set()
            somebody.join()
            assert not jobs.record().get("stored")
            assert tried == [empty[0]] * gone._LOCK_TRIES, "a few tries, and none at the tables after the busy one"
            assert max(waits) < 1.0 and sum(w for w in waits if w > 0.05) < 2.0, (max(waits), len(waits))
            assert set(_sampled(full)) >= {"sign_in_lockouts.source", "sign_in_phantoms.key", *RECORDED}
            (said,) = [line for line in jobs.said if "statistics on" in line]
            assert "sign_in_lockouts could not be made again (somebody uses the table for long" in said
            assert not any("203.0.113." in line for line in jobs.said)
            backup.rollback()
        tried.clear()
        jobs(gone.run_stored)
    finally:
        over.set()
        off()
    assert sorted(tried) == sorted(empty) and jobs.record()["stored"] is True and set(_sampled(full)) == RECORDED


def test_a_reader_of_a_moment_is_waited_for_within_the_pass(full, jobs, monkeypatch):
    """Mutation: one try only: caught."""
    with full.connect() as reader:
        reader.execute(text("SELECT 1 FROM sign_in_phantoms LIMIT 1"))
        ended = threading.Timer(2.0, reader.rollback)
        real = gone._sample_dropped
        monkeypatch.setattr(gone, "_sample_dropped", lambda p, table, column: (
            ended.start() if table == "sign_in_phantoms" else None, real(p, table, column))[1])
        monkeypatch.setattr(gone, "_LOCK_PAUSE_SECONDS", 1.0)
        jobs(gone.run_stored)
        ended.join()
    assert jobs.record()["stored"] is True and set(_sampled(full)) == RECORDED


def test_a_column_keeps_its_storage_choice_where_its_sample_is_dropped(full, jobs):
    """The packed audit blocks are stored without the server's own compression, a choice made at each start; dropping
    the sample gave it up until the next one. Mutation: the storage not set again: caught."""
    asked = ("SELECT (SELECT attstorage FROM pg_attribute WHERE attrelid = 'audit_archive_blocks'::regclass AND attname "
             "= 'payload'), (SELECT count(*) FROM pg_stats WHERE tablename = 'audit_archive_blocks' AND attname = "
             "'payload')")
    with full.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
        c.execute(m.AuditArchiveBlock.__table__.insert(), [
            dict(day=NOW.date(), part=n, first_hour=NOW, last_hour=NOW, row_count=1, codec="zstd", format=1,
                 payload=b"packed %d" % (n % 5), raw_bytes=9, aggregates={}, created_at=NOW) for n in range(40)])
        c.execute(text("ANALYZE audit_archive_blocks"))
        c.execute(text("DELETE FROM audit_archive_blocks"))
        assert tuple(c.execute(text(asked)).one()) == ("e", 1), "an old sample of a table with no rows left"
    _removed_from_the_audit_log(full)
    jobs(gone.run_stored)
    jobs(gone.run_recorded)
    with full.connect() as c:
        assert tuple(c.execute(text(asked)).one()) == ("e", 0)


def test_a_persons_own_words_keep_their_sample_and_the_job_still_ends(full, jobs):
    """A notice may hold an address a person wrote to another: theirs, and no reason to go on for ever."""
    with full.begin() as c:
        c.execute(text("UPDATE notifications SET type = 'message', body = 'Ada wrote: ' || body"))
    jobs(gone.run_stored)
    assert jobs.record()["stored"] is True and "notifications.body" in _sampled(full)


def test_the_tables_and_columns_named_are_all_the_jobs_empty(full):
    """Each named column is there, and with every table's statistics made at once no other names an address."""
    for table, columns in {**gone._SAMPLED_STORED, **gone._SAMPLED_RECORDED}.items():
        assert set(columns) <= set(m.Base.metadata.tables[table].columns.keys()), table
    named = {f"{t}.{c}" for t, columns in {**gone._SAMPLED_STORED, **gone._SAMPLED_RECORDED}.items() for c in columns}
    assert set(_sampled(full)) <= {*named, f"{IP_INDEX}.expr"}
