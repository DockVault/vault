"""The summary band and the Events list of an administrator, or an auditor, whom a compliance case concerns, on a real
PostgreSQL (the band's buckets and the search over the details need one; the rest is
tests/test_activity_hidden_cases.py).

The band counts the case's rows in its totals, its categories and its chart as everybody's does, and names neither
the people nor the addresses of those rows among the most active; a filter that reads what is not shown leaves them
out of every block, as it leaves them out of the list.

A throwaway container of its own, removed by its name. Run: `pytest tests/test_activity_hidden_cases_pg.py`.
"""
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.api import api_server as api  # noqa: E402
from app.core import cases  # noqa: E402
from app.core import models as m  # noqa: E402
from app.services import activity_summary as summary  # noqa: E402
from app.services.audit_logger import AuditLogger  # noqa: E402
from test_activity_hidden_cases import call, chain_read, events  # noqa: E402,F401 -- the fixture is used by name

pytestmark = pytest.mark.unit

_PG_NAME = "dvhx-pg-hiddencases-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)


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
                         "-e", "POSTGRES_DB=cases", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    try:
        made = None
        for _ in range(45):
            try:
                made = create_engine(f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/cases")
                with made.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception:  # noqa: BLE001 -- not up yet
                made = None
                time.sleep(1)
        if made is None:
            pytest.skip("throwaway postgres never accepted a connection")
        m.Base.metadata.create_all(made)
        yield made
        made.dispose()
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.fixture(scope="module")
def log(engine):
    """olga, an administrator, owns a vault of a case, and the case names otto, an auditor; ada, another administrator,
    is not concerned by it. Three rows the case's auditor wrote, one of them refused, and two rows of no case."""
    db = sessionmaker(bind=engine, expire_on_commit=False)()

    def person(name, role):
        p = m.User(username=name, password_hash="x", role=role, is_active=True, is_locked=False)
        db.add(p)
        db.flush()
        return p
    olga, ada = person("olga", m.RoleEnum.ADMIN), person("ada", m.RoleEnum.ADMIN)
    uma, otto = person("uma", m.RoleEnum.USER), person("otto", m.RoleEnum.USER)
    vault = m.Vault(id=uuid.uuid4(), name="Payroll", owner_id=olga.id, type="standard", file_count=0,
                    total_size_bytes=0)
    case = m.ComplianceCase(number="C-2026-0001", status="active", purpose="internal_investigation",
                            legal_basis="legal_obligation", justification_enc="x", owner_note_enc="x",
                            auditor_id=uma.id, auditor_username="uma")
    db.add_all([vault, case])
    db.flush()
    db.add(m.ComplianceCaseVault(case_id=case.id, vault_id=vault.id, vault_type_at_approval="standard"))
    db.add(m.ComplianceCasePerson(case_id=case.id, user_id=otto.id, why="named"))

    def row(action, by, ip, of=None, status="success"):
        entry = AuditLogger(db).build_row(action=action, status=status, user=by, ip_address=ip,
                                          details={"case_number": case.number} if of else {"note": "plain"})
        entry.case_id = of.id if of else None
        db.add(entry)
        db.commit()
        return entry
    rows = [row("case_file_viewed", uma, "203.0.113.7", case), row("case_search", uma, "203.0.113.7", case),
            row("case_access_refused", uma, "203.0.113.7", case, "denied")]
    row("login_success", ada, "198.51.100.4")
    row("auditor_events_viewed", uma, "198.51.100.5")
    ids = {str(r.id) for r in rows}
    db.expire_all()                     # each row is read back as the database holds it
    yield SimpleNamespace(db=db, olga=olga, otto=otto, ada=ada, uma=uma, case=case, ids=ids)
    db.close()


@pytest.fixture(autouse=True)
def counted_afresh():
    summary._cache.clear()


@pytest.fixture(params=["olga", "otto"], ids=["administrator", "auditor"])
def reader(request, log):
    return getattr(log, request.param)


def band(log, who, **filters):
    return call(api.activity_summary, current_user=who, db=log.db, **filters)


def test_the_bands_counts_are_everybodys(log, reader):
    mine, theirs = band(log, reader), band(log, log.ada)
    assert cases.hidden_from(log.db, reader) == (log.case.id,) and cases.hidden_from(log.db, log.ada) == ()
    for key in ("total", "failed", "categories", "sign_ins", "no_account"):
        assert mine[key] == theirs[key], key
    assert [b["counts"] for b in mine["buckets"]] == [b["counts"] for b in theirs["buckets"]]
    assert mine["total"] == 5 == events(log.db, reader)["total"]
    assert band(log, reader, category=["compliance"])["total"] == 4


def test_the_most_active_people_and_addresses_are_counted_without_those_rows(log, reader):
    mine, theirs = band(log, reader), band(log, log.ada)
    assert {u["username"]: u["count"] for u in theirs["top_users"]} == {"uma": 4, "ada": 1}
    assert {u["username"]: u["count"] for u in mine["top_users"]} == {"uma": 1, "ada": 1}
    assert "203.0.113.7" in {a["ip_address"] for a in theirs["top_addresses"]}
    assert {a["ip_address"] for a in mine["top_addresses"]} == {"198.51.100.4", "198.51.100.5"}


@pytest.mark.parametrize("filters, others", [
    (dict(q="C-2026-0001"), 0), (dict(q="uma"), 1), (dict(ip="203.0.113.0/24"), 0), (dict(user="uma"), 1),
    (dict(status=["denied"]), 0), (dict(action=["case_search"]), 0), (dict(q="Compliance event"), 3)],
    ids=lambda v: str(v))
def test_a_filter_counts_in_the_band_what_the_list_shows(log, reader, filters, others):
    listed = events(log.db, reader, **filters)
    assert listed["total"] == others
    assert band(log, reader, **filters)["total"] == others
    if "q" in filters and others == 3:
        assert {e["id"] for e in listed["events"]} == log.ids
        assert all(e["withheld"] and e["label"] == "Compliance event" for e in listed["events"])
    else:
        assert not {e["id"] for e in listed["events"]} & log.ids
