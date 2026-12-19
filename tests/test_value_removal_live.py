"""Removing values recorded under earlier levels, and keeping full addresses for a number of days only, on a
running stack (app/api/value_removal_router.py, app/core/audit_value_removal.py, app/core/audit_rewrite.py).

On the stack's own database, through the routes: a user and no session are refused, at every route; at full there
is nothing to remove; with a level lowered the preview counts the rows above it; asking asks for the password every
time, and carries the levels the preview showed (a level changed since is refused, and nothing is asked for); a
removal asked for is
listed with its levels and its scope, its request seal and its audit row are written, every administrator is told,
a second one is refused while it waits, and any administrator cancels it, every administrator told again (each one
asked for here is cancelled, so the stack's rows stay as they are); a cancel of one that is not waiting is refused.
The levels are set back afterwards.

On a throwaway database of its own (tests/_throwaway_db.py), its passes run as a script whose clock is set, on
Postgres: a removal over rows and an archived day, and AUDIT_IP_FULL_DAYS over rows and an archived day; the rows,
the blocks and the seals as they should be, and the chain clean afterwards. Rows dated before the chain's first hour
hold a removal, and are passed over by the shortening, with a finding that counts the rows each must reach; an
acknowledgment does not release the removal, and once the rows are removed it completes.
"""
import json
import time
import uuid

import pytest

from _account_change_helpers import psql, second_admin
from _chain_read import wait_for_chain_read
from _recording_levels import levels_restored, store  # noqa: F401 -- a fixture
from _throwaway_db import PREAMBLE, run_in, throwaway_database

pytestmark = pytest.mark.integration

ACTION = "admin.audit_privacy.write"
FULL = {"names": "full", "signin_names": "full", "emails": "full", "ip": "full", "user_agent": "full"}


def _receipt(client, password):
    r = client.post("/auth/second-factor/step-up", json={"action": ACTION, "method": "password", "code": password})
    assert r.status_code == 200, r.text
    return r.json()["receipt"]


def _wait_for(check, timeout=20.0, step=0.5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(step)
    return check()


ASKED = "A removal of recorded values is waiting"
CANCELLED = "A waiting removal of recorded values was cancelled"


def _notices(username, title, body_start=""):
    """How many in-app notices with ``title`` (and a body starting with ``body_start``) ``username`` holds."""
    like = body_start.replace("'", "''").replace("%", r"\%").replace("_", r"\_") + "%"
    return int(psql("SELECT count(*) FROM notifications n JOIN users u ON u.id = n.user_id "
                    f"WHERE u.username = '{username}' AND n.title = '{title}' AND n.body LIKE '{like}'") or 0)


@pytest.fixture(autouse=True, scope="module")
def chain_started():
    ok = _wait_for(lambda: psql("SELECT count(*) FROM audit_seals WHERE kind = 'policy'") not in ("", "0"),
                   timeout=240, step=3)
    assert ok, "the audit chain never started"


@pytest.fixture(scope="module")
def asker(admin, chain_started):
    """The administrator who asks in these tests: one of their own, so its step-ups are not used up (ten an account
    in five minutes) by the tests before these that confirm as the session's administrator."""
    with second_admin(admin) as (account, client):
        yield client, account["_username"], account["_password"]


def test_a_user_and_no_session_are_refused(temp_user_client, anon):
    for client, status in ((temp_user_client, 403), (anon, 401)):
        assert client.get("/settings/value-removals").status_code == status
        assert client.post("/settings/value-removals/preview").status_code == status
        assert client.post("/settings/value-removals", json={"levels": FULL}).status_code == status
        assert client.post(f"/settings/value-removals/{uuid.uuid4()}/cancel").status_code == status


def test_a_removal_asks_for_the_password_is_listed_and_any_administrator_cancels_it(admin, asker, levels_restored):
    asking, me, password = asker
    store(dict(FULL))
    full = asking.post("/settings/value-removals/preview")
    assert full.status_code == 200 and full.json()["kinds"] == [], full.text
    r = asking.post("/settings/value-removals", json={"levels": full.json()["levels"]},
                   headers={"X-Second-Factor": _receipt(asking, password)})
    assert r.status_code == 400 and "nothing to remove" in r.json()["detail"], r.text
    store(dict(FULL, ip="shortened", user_agent="none"))
    p = asking.post("/settings/value-removals/preview")
    assert p.status_code == 200, p.text
    out = p.json()
    assert {k["key"]: k["level"] for k in out["kinds"]} == {"ip": "shortened", "user_agent": "none"}
    assert out["rows"] > 0 and out["delay_days"] >= 1
    shown = {"levels": out["levels"]}
    r = asking.post("/settings/value-removals", json=shown)
    assert r.status_code == 403 and r.json()["detail"]["action"] == ACTION, r.text
    told = _notices(me, ASKED, me + " asked")
    r = asking.post("/settings/value-removals", json=shown,
                   headers={"X-Second-Factor": _receipt(asking, password)})
    assert r.status_code == 200, r.text
    asked = r.json()["request"]
    try:
        assert _wait_for(lambda: _notices(me, ASKED, me + " asked") == told + 1), "the administrators were not told"
        assert asked["status"] == "pending" and asked["levels"]["ip"] == "shortened" and asked["cancellable"]
        seal = psql("SELECT detail->>'what', detail->'new'->'levels'->>'user_agent', detail->>'request' FROM audit_seals "
                    f"WHERE kind = 'request' AND detail->>'request' = '{asked['id']}'")
        assert seal == f"removal|none|{asked['id']}"
        assert psql("SELECT count(*) FROM audit_logs WHERE action = 'audit_values_removal_requested' "
                    f"AND resource_id = '{asked['id']}'") == "1"
        listed = asking.get("/settings/value-removals").json()
        assert listed["requests"][0]["id"] == asked["id"] and listed["requests"][0]["status"] == "pending"
        again = asking.post("/settings/value-removals", json=shown,
                           headers={"X-Second-Factor": _receipt(asking, password)})
        assert again.status_code == 400 and "already waiting" in again.json()["detail"]
        with second_admin(admin) as (account, client):
            c = client.post(f"/settings/value-removals/{asked['id']}/cancel")
            assert c.status_code == 200 and c.json()["request"]["status"] == "cancelled", c.text
            by = account["_username"] + " cancelled"
            assert _wait_for(lambda: _notices(me, CANCELLED, by) == 1 and _notices(account["_username"], CANCELLED,
                                                                                   by) == 1), "not told of the cancel"
            again = client.post(f"/settings/value-removals/{asked['id']}/cancel")
            assert again.status_code == 409 and "no longer waiting" in again.json()["detail"]
            assert client.post(f"/settings/value-removals/{uuid.uuid4()}/cancel").status_code == 404
        assert psql("SELECT status FROM audit_value_removals WHERE id = '" + asked["id"] + "'") == "cancelled"
        assert psql("SELECT detail->>'by' FROM audit_seals WHERE kind = 'cancel' "
                    f"AND detail->>'request' = '{asked['id']}'") == "admin"
    finally:
        admin.post(f"/settings/value-removals/{asked['id']}/cancel")


def test_a_level_changed_since_the_preview_is_refused_and_nothing_is_asked_for(admin, asker, levels_restored):
    asking, _, password = asker
    store(dict(FULL, ip="shortened"))
    shown = asking.post("/settings/value-removals/preview").json()["levels"]
    assert shown["ip"] == "shortened"
    store(dict(FULL, ip="none"))                 # another administrator, meanwhile
    count = psql("SELECT count(*) FROM audit_value_removals")
    seals = psql("SELECT count(*) FROM audit_seals WHERE kind = 'request'")
    try:
        r = asking.post("/settings/value-removals", json={"levels": shown},
                       headers={"X-Second-Factor": _receipt(asking, password)})
        assert r.status_code == 409 and r.json()["reason"] == "levels-changed", r.text
        assert "changed since the preview" in r.json()["detail"]
        assert psql("SELECT count(*) FROM audit_value_removals") == count
        assert psql("SELECT count(*) FROM audit_seals WHERE kind = 'request'") == seals
        # A body that does not name each kind is refused before the password is asked for.
        bad = asking.post("/settings/value-removals", json={"levels": {"ip": "none"}})
        assert bad.status_code == 400 and "each kind" in bad.json()["detail"], bad.text
    finally:
        # Never one left waiting on the stack, whatever went wrong above.
        for rid in (psql("SELECT string_agg(id::text, ' ') FROM audit_value_removals WHERE status = 'pending'")
                    or "").split():
            admin.post(f"/settings/value-removals/{rid}/cancel")


def test_the_levels_page_and_the_notice_say_how_long_addresses_stay_in_full(admin):
    wait_for_chain_read(admin)                  # the page says the chain's value, once the web process has read it
    out = admin.get("/settings/recording").json()
    assert out["ip_full_days"] == 0
    managed = admin.get("/settings/managed").json()
    keys = {s["key"] for s in managed["settings"]} if isinstance(managed, dict) else set()
    assert "audit_ip_full_days" in keys


# --------------------------------------------------------------------------- the runs, on a database of their own

HELPERS = r'''
from sqlalchemy import func
from app.core import audit_archive as arc, audit_chain_format as fmt, audit_chain_policy_seals as ps
from app.core import audit_chain_verify as v, audit_value_removal as vr
from app.core.models import AuditArchiveBlock, AuditLog, AuditValueRemoval, RoleEnum, User
out = {}
clock = [now]
st = ai.ChainState(clock=lambda: clock[0])
ai.set_state(st)
DAY = (now - timedelta(days=100)).date()
MODE = os.environ.get("SCENARIO")
from app.services import audit_logger as _logger


class _AtTheClock(datetime):
    """The audit rows the app writes itself are dated by the scenario's clock."""
    @classmethod
    def now(cls, tz=None):
        return clock[0].replace(tzinfo=tz) if tz is not None else clock[0]


_logger.datetime = _AtTheClock


def add_row(t, details=None, ip="203.0.113.5"):
    rid = uuid.uuid4()
    with engine.begin() as c:
        c.execute(text(
            "INSERT INTO audit_logs (id, action, status, timestamp, username, ip_address, user_agent, details, "
            "seal_nonce, privacy_version) VALUES (:id, 'file_uploaded', 'success', :t, 'alice', :ip, "
            "'Mozilla/5.0 test', CAST(:d AS json), :n, 3)"),
            {"id": rid, "t": t, "ip": ip, "d": json.dumps(details or {"vault_id": "v1", "count": 1}),
             "n": os.urandom(16)})
    return rid


def passes(when=None):
    clock[0] = when or clock[0]
    r = None
    for _ in range(400):
        r = ai.seal_pass(SessionLocal, st=st, now=clock[0])
        if r.stopped or not r.sealed:
            break
    return r.stopped if r else None


def run_days(days):
    end = clock[0] + timedelta(days=days)
    while clock[0] + timedelta(hours=6) <= end:
        clock[0] += timedelta(hours=6)
        passes()
        retention.run_pass(SessionLocal, engine=engine, now=clock[0])


def at(hour, minute=0):
    return datetime(DAY.year, DAY.month, DAY.day, hour, minute)


def lower_and_ask():
    """The levels lowered (names and emails none, addresses shortened, browsers none), and a removal asked for."""
    with engine.begin() as c:
        c.execute(text("INSERT INTO audit_privacy_policies (version, names, signin_names, emails, ip, user_agent, "
                       "reason, created_at, created_by_name) SELECT coalesce(max(version), 1) + 1, 'none', 'full', "
                       "'none', 'shortened', 'none', 'admin', :t, 'test' FROM audit_privacy_policies"), {"t": clock[0]})
    with SessionLocal() as db:
        admin = User(id=uuid.uuid4(), username="ada-" + uuid.uuid4().hex[:8], email=None, password_hash="x",
                     role=RoleEnum.ADMIN, is_active=True)
        db.add(admin)
        db.commit()
        with SessionLocal() as db2:
            out["preview"] = vr.preview(db2, st, clock[0])
        with ps.change_transaction(engine) as w:
            return vr.request(w, w.db.get(User, admin.id))


def verify_failures():
    held = {k: c.key for k, c in st.keys_held().items()}
    with SessionLocal() as db:
        report = v.verify(db, record=st.head_store().load(), held=held, current_key_id=st.current_key().key_id,
                          now=clock[0])
    return [[f.kind, f.message] for f in report.findings if f.severity == "failure"]


def values_of(ids):
    """[address, browser] of each row, as a row or in an archived day's block."""
    found = {}
    with SessionLocal() as db:
        for r in db.query(AuditLog).filter(AuditLog.id.in_(ids)):
            found[str(r.id)] = [r.ip_address, r.user_agent]
        view = st.view
        for day, part in view.archived_parts():
            for r in arc.PartReader(db, view, day, part).rows():
                found[str(r["id"])] = [r["ip_address"], r["user_agent"]]
    return [found.get(str(i)) for i in ids]
'''

SCRIPT = PREAMBLE + HELPERS + r'''
archived = [add_row(at(3, 5), {"email": "a@example.com", "count": 1}), add_row(at(3, 15))]
old = [add_row(ai.hour_floor(now - timedelta(days=40)) + timedelta(minutes=5), {"client_ip": "198.51.100.4"}),
       add_row(ai.hour_floor(now - timedelta(days=40)) + timedelta(minutes=10))]
young = add_row(ai.hour_floor(now - timedelta(days=10)) + timedelta(minutes=5))
out["stopped"] = passes()
arc.archive_job(retention.Pass(SessionLocal, now=clock[0]))           # archives the day (start after: 0 days)
with SessionLocal() as db:
    out["blocks"] = db.query(func.count()).select_from(AuditArchiveBlock).scalar()
if MODE == "removal":
    with engine.begin() as c:
        c.execute(text("INSERT INTO audit_privacy_policies (version, names, signin_names, emails, ip, user_agent, "
                       "reason, created_at, created_by_name) SELECT coalesce(max(version), 1) + 1, 'none', 'full', 'none', "
                       "'shortened', 'none', 'admin', :t, 'test' FROM audit_privacy_policies"), {"t": clock[0]})
    with SessionLocal() as db:
        admin = User(id=uuid.uuid4(), username="ada-" + uuid.uuid4().hex[:8], email=None, password_hash="x",
                     role=RoleEnum.ADMIN, is_active=True)
        db.add(admin)
        db.commit()
        with SessionLocal() as db2:
            out["preview"] = vr.preview(db2, st, clock[0])
        with ps.change_transaction(engine) as w:
            asked = vr.request(w, w.db.get(User, admin.id))
    later = add_row(ai.hour_floor(clock[0]) + timedelta(hours=1, minutes=5))
    run_days(8)
    with SessionLocal() as db:
        row = db.get(AuditValueRemoval, uuid.UUID(asked["id"]))
        out["status"], out["counts"] = row.status, row.counts
        out["later"] = db.get(AuditLog, later).ip_address
else:
    run_days(1)
with SessionLocal() as db:
    out["rows"] = {str(r.id): [r.ip_address, r.user_agent, r.recorded, r.details]
                   for r in db.query(AuditLog).filter(AuditLog.id.in_(old + [young]))}
    view = st.view
    found = {}
    for day, part in view.archived_parts():
        for r in arc.PartReader(db, view, day, part).rows():
            found[str(r["id"])] = [r["ip_address"], r["user_agent"], r["recorded"], r["details"]]
    out["archived"] = {str(i): found.get(str(i)) for i in archived}
    seals = list(ai.read_seals(db, 0))
    out["rewrites"] = [s.detail for s in seals if s.kind == "rewrite"]
    out["after_rewrite"] = [seals[i + 1].kind + ":" + str((seals[i + 1].detail or {}).get("cause"))
                            for i, s in enumerate(seals[:-1]) if s.kind == "rewrite" and s.detail.get("hours")]
held = {k: c.key for k, c in st.keys_held().items()}
with SessionLocal() as db:
    report = v.verify(db, record=st.head_store().load(), held=held, current_key_id=st.current_key().key_id,
                      now=clock[0])
out["failures"] = [[f.kind, f.message] for f in report.findings if f.severity == "failure"]
out["old"], out["young"], out["archived_ids"] = [str(i) for i in old], str(young), [str(i) for i in archived]
print(json.dumps(out, default=str))
'''

# A day archived over two passes (its first hours in a block, its later hours still rows) when a removal runs, and
# when the archive finishes the day between two of its steps.
HALF = PREAMBLE + HELPERS + r'''
early = [add_row(at(2, m)) for m in (5, 15, 25)]
late = [add_row(at(9, m)) for m in (5, 15, 25)]
out["stopped"] = passes()
arc.PART_ROWS = 3
budget = ai.ROW_BUDGET
ai.ROW_BUDGET = 3
arc.archive_job(retention.Pass(SessionLocal, now=clock[0]))
ai.ROW_BUDGET = budget
with SessionLocal() as db:
    out["late_as_rows"] = db.query(func.count()).select_from(AuditLog).filter(AuditLog.id.in_(late)).scalar()
asked = lower_and_ask()
real = arc.archive_job
arc.archive_job = lambda p: retention.JobResult()      # a day this large takes several of its passes
if MODE == "between":
    from app.core import person_erase as pe
    pe.WAIT_RULES.append(lambda db, now: "held for the test")
    run_days(7.5)
    pe.WAIT_RULES.clear()

    class OneStep(retention.Pass):
        left = 1

        def time_left(self):
            self.left -= 1
            return self.left >= 0
    vr.run_job(OneStep(SessionLocal, now=clock[0]))
    out["after_one_step"] = values_of(early + late)
    arc.archive_job = real
    arc.archive_job(retention.Pass(SessionLocal, now=clock[0]))
    with SessionLocal() as db:
        out["late_as_rows_then"] = db.query(func.count()).select_from(AuditLog).filter(AuditLog.id.in_(late)).scalar()
    arc.archive_job = lambda p: retention.JobResult()
    run_days(1)
else:
    run_days(7.5)
arc.archive_job = real
run_days(1)
with SessionLocal() as db:
    row = db.get(AuditValueRemoval, uuid.UUID(asked["id"]))
    out["status"], out["counts"] = row.status, row.counts
out["early"], out["late"] = values_of(early), values_of(late)
out["failures"] = verify_failures()
print(json.dumps(out, default=str))
'''


# A day archived in a later release's block format, then a removal asked for over it, and one whose scope ends
# before it.
LATER = PREAMBLE + HELPERS + r'''
from app.core import audit_archive_format as af
from app.core.models import AuditSeal
add_row(at(3, 5))
add_row(now - timedelta(hours=30))
out["stopped"] = passes()
af.FORMAT = 2
arc.archive_job(retention.Pass(SessionLocal, now=clock[0]))
af.FORMAT = 1
with SessionLocal() as db:
    out["formats"] = sorted({int(b.format) for b in db.query(AuditArchiveBlock).all()})
    out["before_day"] = vr.later_format_days(db, st.view, arc.day_start(DAY))
    out["seals_before"] = db.query(func.count()).select_from(AuditSeal).scalar()
try:
    lower_and_ask()
    out["asked"] = True
except vr.Refused as exc:
    out["asked"], out["refused"] = False, str(exc)
with SessionLocal() as db:
    out["seals_after"] = db.query(func.count()).select_from(AuditSeal).scalar()
    out["rows"] = db.query(func.count()).select_from(AuditValueRemoval).scalar()
out["day"] = DAY.isoformat()
print(json.dumps(out, default=str))
'''


@pytest.fixture
def throwaway():
    yield from throwaway_database()


def test_a_removal_runs_over_rows_and_an_archived_day_on_postgres_and_the_chain_stays_clean(throwaway):
    out = run_in(throwaway, SCRIPT, env={"AUDIT_ARCHIVE_START_AFTER_DAYS": "0", "SCENARIO": "removal"})
    assert out["stopped"] is None and out["blocks"] >= 1
    assert out["status"] == "completed", out
    assert out["preview"]["rows"] >= 3 and out["preview"]["archived_days"] >= 1
    assert out["counts"]["archived_rows"] == 2 and out["counts"]["rows"] == out["preview"]["rows"]
    for rid in out["old"] + [out["young"]]:
        ip, agent, recorded, details = out["rows"][rid]
        assert ip is None and agent is None and recorded["ip"] == "203.0.113.0/24"
    assert out["rows"][out["old"][0]][2]["details"] == {"client_ip": "198.51.100.0/24"}
    for rid in out["archived_ids"]:
        ip, agent, recorded, details = out["archived"][rid]
        assert ip is None and agent is None and json.loads(recorded)["ip"] == "203.0.113.0/24"
        assert "email" not in (details or "")
    assert out["later"] == "203.0.113.5"
    rewrites = out["rewrites"]
    assert {r["reason"] for r in rewrites} == {"levels"} and [r["final"] for r in rewrites][-1] is True
    assert sum(1 for r in rewrites if r["final"]) == 1 and rewrites[-1]["hours"] == []
    assert "archive:rewrite" in out["after_rewrite"]
    assert out["failures"] == []


def test_full_addresses_are_shortened_after_their_days_on_postgres_and_the_chain_stays_clean(throwaway):
    out = run_in(throwaway, SCRIPT, env={"AUDIT_ARCHIVE_START_AFTER_DAYS": "0", "AUDIT_IP_FULL_DAYS": "30",
                                          "SCENARIO": "shorten"})
    assert out["stopped"] is None and out["blocks"] >= 1
    for rid in out["old"]:
        ip, agent, recorded, _details = out["rows"][rid]
        assert ip is None and agent == "Mozilla/5.0 test" and recorded["ip"] == "203.0.113.0/24"
    assert out["rows"][out["young"]][0] == "203.0.113.5"
    for rid in out["archived_ids"]:
        assert out["archived"][rid][0] is None and json.loads(out["archived"][rid][2])["ip"] == "203.0.113.0/24"
    assert {r["reason"] for r in out["rewrites"]} == {"shorten-ip"}
    assert all(r["request_seq"] is None for r in out["rewrites"])
    assert "archive:rewrite" in out["after_rewrite"]
    assert out["failures"] == []


@pytest.mark.parametrize("scenario", ["half", "between"])
def test_a_removal_over_a_day_archived_in_part_on_postgres_reaches_every_row_of_it(throwaway, scenario):
    out = run_in(throwaway, HALF, env={"AUDIT_ARCHIVE_START_AFTER_DAYS": "0", "SCENARIO": scenario})
    assert out["stopped"] is None and out["late_as_rows"] == 3, out
    assert out["status"] == "completed", out
    assert out["early"] == [[None, None]] * 3 and out["late"] == [[None, None]] * 3, out
    if scenario == "half":
        assert out["preview"]["rows"] == 3 and out["counts"] == {"rows": 3, "archived_rows": 3}, out
    else:
        assert out["after_one_step"] == [[None, None]] * 3 + [["203.0.113.5", "Mozilla/5.0 test"]] * 3, out
        assert out["late_as_rows_then"] == 0 and out["counts"] == {"rows": 0, "archived_rows": 6}, out
    assert out["failures"] == [], out


def test_a_day_a_later_release_archived_is_named_by_the_preview_and_no_removal_is_asked_for_over_it(throwaway):
    out = run_in(throwaway, LATER, env={"AUDIT_ARCHIVE_START_AFTER_DAYS": "0", "SCENARIO": "later"})
    assert out["stopped"] is None and out["formats"] == [2], out
    assert out["day"] in out["preview"]["later_format_days"] and out["before_day"] == [], out
    assert out["asked"] is False and out["refused"].startswith(f"The archived days {out['day']} hold blocks"), out
    assert out["seals_after"] == out["seals_before"] and out["rows"] == 0, out


# Rows dated before the chain's first hour (two days before it, and two in the hour just before it, one of them with
# no address): a removal is held there with a finding that counts the rows it must reach, which the host's
# acknowledgment does not release, and completes once they are removed; the shortening passes over them with a
# finding that counts the rows it must reach (not the one with no address).
BEFORE_FIRST = PREAMBLE + HELPERS + r'''
from app.core import audit_chain_host as host
seen = []
real_report = ai.report_failures


def _report(st_, f, found, *a, **k):
    seen.extend(sorted(found.items()))
    return real_report(st_, f, found, *a, **k)


ai.report_failures = _report


def ours(words):
    return [m for k, m in seen if k == "row-before-genesis" and words in m]


def removal_row(rid):
    with SessionLocal() as db:
        r = db.get(AuditValueRemoval, uuid.UUID(rid))
        return [r.status, r.waiting]


rows = [add_row(ai.hour_floor(now - timedelta(days=d)) + timedelta(minutes=5)) for d in (40, 35)]
out["stopped"] = passes()
first = st.view.first_hour()
out["first"] = fmt.hour_text(first)
pre = [add_row(first - timedelta(days=2)), add_row(first - timedelta(minutes=30)),
       add_row(first - timedelta(minutes=20), ip=None)]
if MODE == "removal":
    asked = lower_and_ask()
    out["seq"] = asked["request_seq"]
    run_days(8)
    out["row1"] = removal_row(asked["id"])
    out["message"] = (ours("the removal of request seal") or [None])[-1]
    read = host.acknowledge(engine, st, seqs=[], failures=True, read=True)
    host.acknowledge(engine, st, seqs=[], failures=True, expect=read["state"])
    told = len(ours("the removal of request seal"))
    run_days(1)
    out["row2"] = removal_row(asked["id"])
    out["told_again"] = len(ours("the removal of request seal")) > told
    with engine.begin() as c:                                    # the host removes the rows
        c.execute(text("DELETE FROM audit_logs WHERE timestamp < :f"), {"f": first})
    run_days(1)
    out["row3"] = removal_row(asked["id"])
    out["values"] = values_of(rows)
    out["held"] = vr.held_by("row-before-genesis")
else:
    run_days(1)
    out["message"] = (ours("its addresses were not shortened") or [None])[-1]
    out["values"] = values_of(rows + pre)
    out["every_pass"] = ai.every_pass_checks(SessionLocal, st, clock[0]).get("row-before-genesis")
out["failures"] = verify_failures()
print(json.dumps(out, default=str))
'''


@pytest.mark.parametrize("scenario", ["removal", "shorten"])
def test_rows_dated_before_the_chains_first_hour_are_counted_in_their_finding_on_postgres(throwaway, scenario):
    env = {"AUDIT_ARCHIVE_START_AFTER_DAYS": "1000", "SCENARIO": scenario}
    if scenario == "shorten":
        env["AUDIT_IP_FULL_DAYS"] = "30"
    out = run_in(throwaway, BEFORE_FIRST, env=env)
    assert out["stopped"] is None, out
    first = out["first"]
    if scenario == "removal":
        assert out["row1"] == ["pending", out["held"]], out
        assert out["message"] == (
            f"audit_logs holds 3 rows dated before the chain's first hour, {first}, that this run must reach, and no "
            f"seal covers them; nothing before it was rewritten; the removal of request seal {out['seq']} waits until "
            "those rows are removed from audit_logs (an acknowledgment of this finding does not release it)"), out
        assert out["row2"] == ["pending", out["held"]] and out["told_again"], out
        assert out["row3"][0] == "completed" and out["values"] == [[None, None]] * 2, out
        assert out["failures"] == [], out
    else:
        assert out["message"] == (
            f"audit_logs holds 2 rows dated before the chain's first hour, {first}, that this run must reach, and no "
            "seal covers them; nothing before it was rewritten; its addresses were not shortened"), out
        assert [v[0] for v in out["values"]] == [None, None, "203.0.113.5", "203.0.113.5", None], out
        assert out["every_pass"].startswith(f"3 audit rows are dated before the chain's first hour, {first}, "), out
        assert [k for k, _m in out["failures"]] == ["row-before-genesis"], out
