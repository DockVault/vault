"""The summary band and the Events list of an administrator, or an auditor, whom a compliance case concerns, on a real
PostgreSQL (the band's buckets and the search over the details need one; the rest is
tests/test_activity_hidden_cases.py).

The band counts the rows about the case in its total, its categories and its chart as everybody's does, and in
nothing else: not that one failed, nor that one had no account, and it names neither the people nor the addresses of
those rows among the most active; a filter that reads what is not shown leaves them out of every block, as it leaves
them out of the list. Two of these rows have no case and are found by the vault they name. An auditor's own refused
requests for a case are counted, and searched, as they were answered.

A throwaway container of its own, removed by its name. Run: `pytest tests/test_activity_hidden_cases_pg.py`.
"""
import secrets
import shutil
import socket
import subprocess
import time
import uuid
from datetime import datetime, timedelta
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
    is not concerned by it. Three rows the case's auditor wrote, one of them refused; two about its vault and one about
    a chat of it that have no case; and three rows of no case, two of them failed sign-ins of a name without an
    account."""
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

    chat = uuid.uuid4()
    db.add(m.ComplianceCaseChat(case_id=case.id, conversation_id=chat, through="person", through_id=otto.id))
    event = uuid.uuid4()
    db.add(m.ComplianceCaseEvent(case_id=case.id, event_id=event, through_id=otto.id, since=datetime(2027, 1, 1)))

    def row(action, by, ip, of=None, status="success", details=None, **kw):
        entry = AuditLogger(db).build_row(action=action, status=status, user=by, ip_address=ip, details=details or (
            {"case_number": case.number} if of else {"note": "plain"}), **kw)
        entry.case_id = of.id if of else None
        db.add(entry)
        db.commit()
        return entry
    rows = [row("case_file_viewed", uma, "203.0.113.7", case), row("case_search", uma, "203.0.113.7", case),
            row("case_access_refused", uma, "203.0.113.7", case, "failure"),
            row("audit_name_revealed", uma, "203.0.113.7", details={"vault_id": str(vault.id)}),
            row("hold_blocked_delete", None, "203.0.113.8", status="failure", username="a name typed",
                details={"vault_id": str(vault.id)}),
            row("held_chat_purged", None, None, resource_type="chat", resource_id=str(chat)),
            row("held_calendar_purged", None, None, resource_type="calendar_event", resource_id=str(event))]
    row("login_success", ada, "198.51.100.4")
    row("auditor_events_viewed", uma, "198.51.100.5")
    row("login_failure", None, "198.51.100.6", status="failure", username="nobody")
    ids = {str(r.id) for r in rows}
    # An hour nothing else was written in: one hidden row stands alone there.
    rows[2].timestamp = rows[2].timestamp - timedelta(hours=3)
    db.commit()
    db.expire_all()                     # each row is read back as the database holds it
    yield SimpleNamespace(db=db, olga=olga, otto=otto, ada=ada, uma=uma, case=case, ids=ids, alone=rows[2])
    db.close()


@pytest.fixture(autouse=True)
def counted_afresh():
    summary._cache.clear()


@pytest.fixture(params=["olga", "otto"], ids=["administrator", "auditor"])
def reader(request, log):
    return getattr(log, request.param)


def band(log, who, **filters):
    return call(api.activity_summary, current_user=who, db=log.db, **filters)


def test_the_total_the_categories_and_the_chart_are_everybodys(log, reader):
    mine, theirs = band(log, reader), band(log, log.ada)
    assert cases.hidden_from(log.db, reader).cases == (log.case.id,) and not cases.hidden_from(log.db, log.ada)
    assert mine["total"] == theirs["total"] == 10 == events(log.db, reader)["total"]
    assert {c["key"]: c["count"] for c in mine["categories"]} == {
        c["key"]: c["count"] for c in theirs["categories"]}
    assert [b["counts"] for b in mine["buckets"]] == [b["counts"] for b in theirs["buckets"]]
    assert mine["sign_ins"] == theirs["sign_ins"]
    assert band(log, reader, category=["compliance"])["total"] == 8


def test_what_a_row_does_not_show_is_in_no_other_number(log, reader):
    """A range around one of these rows would else tell whether it failed, and whether it had an account. Mutations:
    the failed ones and those without an account counted as before: caught."""
    mine, theirs = band(log, reader), band(log, log.ada)
    assert (theirs["failed"], theirs["no_account"]["total"]) == (3, 2)
    assert (mine["failed"], mine["no_account"]["total"]) == (1, 1), "the sign-in of nobody's, which is shown"
    assert mine["no_account"]["failed"] == 1 < theirs["no_account"]["failed"]
    at = log.alone.timestamp
    around = dict(range_="custom", range_from=(at - timedelta(minutes=1)).isoformat(),
                  range_to=(at + timedelta(minutes=1)).isoformat())
    mine, theirs = band(log, reader, **around), band(log, log.ada, **around)
    assert (theirs["total"], theirs["failed"]) == (1, 1) and (mine["total"], mine["failed"]) == (1, 0)
    assert all(c.get("failed", 0) == 0 for c in mine["categories"])


def test_the_most_active_people_and_addresses_are_counted_without_those_rows(log, reader):
    mine, theirs = band(log, reader), band(log, log.ada)
    assert {u["username"]: u["count"] for u in theirs["top_users"]} == {"uma": 5, "ada": 1}
    assert {u["username"]: u["count"] for u in mine["top_users"]} == {"uma": 1, "ada": 1}
    assert "203.0.113.7" in {a["ip_address"] for a in theirs["top_addresses"]}
    assert {a["ip_address"] for a in mine["top_addresses"]} == {"198.51.100.4", "198.51.100.5", "198.51.100.6"}


@pytest.mark.parametrize("filters, others", [
    (dict(q="C-2026-0001"), 0), (dict(q="uma"), 1), (dict(ip="203.0.113.0/24"), 0), (dict(user="uma"), 1),
    (dict(status=["failed"]), 1), (dict(action=["case_search"]), 0), (dict(action=["audit_name_revealed"]), 0),
    (dict(q="Compliance event"), 7)],
    ids=lambda v: str(v))
def test_a_filter_counts_in_the_band_what_the_list_shows(log, reader, filters, others):
    listed = events(log.db, reader, **filters)
    assert listed["total"] == others
    assert band(log, reader, **filters)["total"] == others
    if "q" in filters and others == 7:
        assert {e["id"] for e in listed["events"]} == log.ids
        assert all(e["withheld"] and e["label"] == "Compliance event" for e in listed["events"])
    else:
        assert not {e["id"] for e in listed["events"]} & log.ids


def test_an_auditors_own_refused_requests_are_searched_as_they_were_answered(log):
    """otto asked for the case about him, for another auditor's, and for one that is not there; uma for a file outside
    her case. (The search compares the text PostgreSQL makes of the details.)"""
    db = log.db

    def refused(by, reason, of=None, number="C-2026-0002"):
        entry = AuditLogger(db).build_row(
            action="case_access_refused", status="failure", user=by, resource_type="file",
            resource_id=str(uuid.uuid4()), details={"reason": reason, **({"case_number": number} if number else {})})
        entry.case_id = of
        db.add(entry)
        db.commit()
        return entry
    ottos = [refused(log.otto, "not_your_case", log.case.id, log.case.number), refused(log.otto, "not_your_case"),
             refused(log.otto, "no_case", number=None)]
    umas = refused(log.uma, "out_of_scope", log.case.id, log.case.number)
    try:
        db.expire_all()
        own = {str(r.id) for r in ottos}
        for asked, by_otto, by_ada in (("no_case", own, {str(ottos[2].id)}), ("not_your_case", set(), None),
                                       ("C-2026-000", set(), None), ('"reason": "no', own, None)):
            summary._cache.clear()
            listed = events(db, log.otto, q=asked, limit=200)
            assert {e["id"] for e in listed["events"]} & own == by_otto, asked
            assert band(log, log.otto, q=asked)["total"] == listed["total"], asked
            if by_ada is not None:
                assert {e["id"] for e in events(db, log.ada, q=asked, limit=200)["events"]} == by_ada
        for asked, found in (("out_of_scope", False), ("no_such_file", True), (log.case.number, True)):
            assert (str(umas.id) in {e["id"] for e in events(db, log.uma, q=asked, limit=200)["events"]}) == found
        details = {e["id"]: e["details"] for e in events(db, log.otto, limit=200)["events"]}
        assert [details[i] for i in own] == [{"reason": "no_case"}] * 3
    finally:
        for entry in (*ottos, umas):
            db.delete(entry)
        db.commit()
