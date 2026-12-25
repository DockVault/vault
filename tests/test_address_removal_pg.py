"""What PostgreSQL keeps of the addresses a vault took out of its rows (app/core/address_removal.py ``_statistics``), on a
real PostgreSQL in a throwaway container (docker).

Beside a table the server keeps a sample of each column's values (pg_statistic, read through pg_stats), which it makes
again only once enough rows changed, and never for a table that has none left. So after a removal the old addresses
stood there, and VACUUM FULL left them. Each job that takes them out ends with the statistics of its tables made again;
of a table left empty, and of a column whose sample names an address still, they are dropped.
"""
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from datetime import datetime

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import address_removal as gone  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import retention  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]

_PG_NAME = "dvhx-pg-noaddresses-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
NOW = datetime(2026, 12, 25, 9, 0)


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
        rows(m.AuditLog, lambda n: dict(id=one(), timestamp=NOW, action="login", status="success",
                                        ip_address=_address(n)))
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
       "security_alerts.ip_address", "security_alerts.message", "security_records.address", "audit_logs.ip_address"}


@pytest.fixture
def jobs(full, monkeypatch):
    """The pass's two jobs on this database, in a vault told to keep none; the cache and the audit chain stand aside."""
    from app.core.config import settings
    sessions = sessionmaker(full)
    monkeypatch.setattr(settings, "keep_no_addresses", True)
    monkeypatch.setattr(gone, "_cache_cleared", lambda: True)
    monkeypatch.setattr(gone, "_audit_log", lambda p: None)
    said = []
    monkeypatch.setattr(retention, "_say", said.append)
    with sessions() as db:
        db.query(m.SystemSetting).filter(m.SystemSetting.key == gone.RECORD_KEY).delete()
        db.commit()
        gone.record(db, new_database=False, now=NOW)

    def run(job):
        return job(retention.Pass(sessions, now=NOW, batch_rows=500))

    def record():
        with sessions() as db:
            return gone.recorded(db)
    run.record, run.said = record, said
    return run


def test_nothing_the_server_sampled_names_an_address_once_the_two_jobs_are_over(full, jobs):
    assert set(_sampled(full)) == ALL, "the control: they stand there before"
    jobs(gone.run_stored)
    left = set(_sampled(full))
    assert left == {"security_alerts.ip_address", "security_alerts.message", "security_records.address",
                    "audit_logs.ip_address"} and jobs.record()["stored"] is True
    with full.begin() as c:                                              # what the removal through the chain does
        c.execute(text("UPDATE audit_logs SET ip_address = NULL"))
    jobs(gone.run_recorded)
    assert _sampled(full) == {} and jobs.record()["cleared_at"] and jobs.said[-1].endswith("are gone")
    # The counts by address were deleted: their tables are empty, of which the server takes no sample.
    with full.connect() as c:
        assert [c.execute(text(f"SELECT count(*) FROM {t}")).scalar() for t in
                ("sign_in_lockouts", "sign_in_phantoms", "rate_limit_records", "active_sessions")] == [0, 0, 0, 40]
        kinds = dict(c.execute(text("SELECT table_name || '.' || column_name, data_type FROM information_schema.columns "
                                    "WHERE table_name IN ('sign_in_lockouts', 'sign_in_phantoms')")).all())
    assert kinds["sign_in_lockouts.source"] == "character varying" and kinds["sign_in_phantoms.key"].startswith("character")


def test_a_table_somebody_reads_for_long_is_asked_again_and_nobody_waits_for_it(full, jobs, monkeypatch):
    """Dropping a column's statistics needs the table for itself for a moment: it gives up after two seconds, and the
    record says over only once it was done."""
    with full.connect() as reader:
        reader.execute(text("SELECT 1 FROM sign_in_phantoms LIMIT 1"))
        began = time.monotonic()
        jobs(gone.run_stored)
        assert time.monotonic() - began < 30
        assert not jobs.record().get("stored") and set(_sampled(full)) & ALL == {
            "sign_in_phantoms.key", "security_alerts.ip_address", "security_alerts.message", "security_records.address",
            "audit_logs.ip_address"}
        assert any("statistics on sign_in_phantoms could not be made again" in line for line in jobs.said)
        assert not any("203.0.113." in line for line in jobs.said)
        reader.rollback()
    jobs(gone.run_stored)
    assert jobs.record()["stored"] is True and "sign_in_phantoms.key" not in _sampled(full)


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
    assert set(_sampled(full)) <= named
