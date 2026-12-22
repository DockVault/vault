"""What an administrator, or an auditor, reads in the audit log of a compliance case that concerns them, offline on a
real (SQLite) database (app/core/cases.py: hidden_from, app/services/activity_events.py: hidden_view and withhold, the
routes in app/api/api_server.py, app/api/dashboard_api.py and app/api/user_management_api.py).

Each row written under such a case says "Compliance event" and its time, and nothing else: in the Events list, one
event, the export, the dashboard's feeds and the audit search; no filter and no search finds more in it than that; a
person's own list leaves it out. The number of rows stays what another administrator counts. An auditor the case
concerns read all of it until 0.41.0, in the list and the export they reach. An administrator the case does not
concern, its auditor and an auditor it does not concern read what they always did. The look-up is one for a page of
rows, however many it has. test_activity_hidden_cases_pg.py counts the summary band on PostgreSQL.
"""
# ruff: noqa: F811 -- the fixtures of _case_access_helpers are imported by name and used as parameters
import inspect
import json
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, Response
from sqlalchemy import event

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _case_access_helpers import TEXT, db, people, quiet, settings  # noqa: E402,F401
from _case_access_helpers import case as _case  # noqa: E402
from _case_access_helpers import user as _user  # noqa: E402
from _case_access_helpers import vault as _vault  # noqa: E402
from _case_access_helpers import vaults as _vaults  # noqa: E402
from app.api import api_server as api  # noqa: E402
from app.api import dashboard_api, user_management_api  # noqa: E402
from app.core import audit_catalog, case_eligibility, cases  # noqa: E402
from app.core import models as m  # noqa: E402
from app.services import activity_events as ev  # noqa: E402
from app.services import activity_summary as summary  # noqa: E402
from app.services.audit_logger import AuditLogger  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
SHOWN = {"id", "cursor", "timestamp"}
SAID = {"label": "Compliance event", "category": "compliance", "severity": "info", "withheld": True}


@pytest.fixture(autouse=True)
def chain_read(monkeypatch):
    """The process has read the audit log's integrity chain, a new one with nothing archived."""
    from app.core import audit_integrity
    st = audit_integrity.ChainState()
    st.view_read = True
    monkeypatch.setattr(audit_integrity, "_state", st)
    monkeypatch.setattr(api, "_current_session_hash", lambda request: "session")


def call(fn, **kwargs):
    """A route called as a function: each query parameter left out has its default."""
    values = {}
    for name, p in inspect.signature(fn).parameters.items():
        if name in kwargs:
            values[name] = kwargs[name]
        elif p.default is not inspect.Parameter.empty:
            values[name] = getattr(p.default, "default", p.default)
    out = fn(**values)
    return run_coroutine(out) if inspect.iscoroutine(out) else out


@pytest.fixture
def log(db, people):
    """A case about olga2, an administrator who owns one of its vaults, with four rows under it; bob approved it, and
    it does not concern him. Two rows of no case."""
    olga2 = _user(db, "olga2", m.RoleEnum.ADMIN)
    vault = _vault(db, olga2)
    case = _case(db, people, _vaults(vault))
    db.query(m.AuditLog).delete()                     # what the setup recorded is not what is counted here
    db.commit()

    def row(action, by, *, status="success", ip="203.0.113.7", of=case, **kw):
        entry = AuditLogger(db).build_row(action=action, status=status, user=by, ip_address=ip, **kw)
        entry.case_id = of.id if of is not None else None
        db.add(entry)
        db.commit()
        return entry
    details = {"case_number": case.number, "vault_id": str(vault.id), "purpose": "internal_investigation"}
    rows = [row("case_file_viewed", people.uma, resource_type="file", resource_id=str(uuid.uuid4()), details=details),
            row("case_search", people.uma, resource_type="case", resource_id=str(case.id), details=details),
            row("case_access_refused", people.uma, status="denied", resource_type="case", resource_id=str(case.id),
                details=details, error_message="the vault is outside the case"),
            row("hold_placed", people.bob, resource_type="vault", resource_id=str(vault.id), details=details)]
    others = [row("login_success", people.bob, of=None, ip="198.51.100.4"),
              row("auditor_events_viewed", people.uma, of=None, ip="198.51.100.5")]
    return SimpleNamespace(case=case, vault=vault, olga2=olga2, rows=rows, others=others,
                           ids={str(r.id) for r in rows}, hidden_words=(
                               case.number, str(case.id), "uma", "bob", "203.0.113", str(vault.id), "case_",
                               "hold_placed", "internal_investigation", "denied", "outside the case"))


@pytest.fixture(params=["administrator", "auditor"])
def reader(request, db, people, log):
    """Somebody the case concerns who reads Activity: an administrator who owns a vault of it, or mallory, another
    auditor, whom it names."""
    if request.param == "administrator":
        return log.olga2
    db.add(m.ComplianceCasePerson(case_id=log.case.id, user_id=people.mallory.id, why="named"))
    db.commit()
    return people.mallory


def events(db, who, **filters):
    return call(api.activity_events, current_user=who, db=db, **filters)


def _says_nothing(view, log):
    assert {k: v for k, v in view.items() if k in SAID} == SAID
    left = {k: v for k, v in view.items() if k not in SHOWN and k not in SAID and v not in (None, False, {})}
    assert left == {}
    body = json.dumps(view)
    assert not [word for word in log.hidden_words if word in body]


def test_who_the_case_concerns_reads_only_that_there_was_an_event_and_when(db, people, log, reader):
    """Mutation: hidden_from for administrators alone, as before: caught by the auditor's half of these tests."""
    page = events(db, reader)
    assert page["total"] == 6 == events(db, people.bob)["total"], "the same number as everybody's"
    hidden = [e for e in page["events"] if e["id"] in log.ids]
    assert len(hidden) == 4
    for view in hidden:
        _says_nothing(view, log)
        assert view["timestamp"] and view["cursor"]
    assert {e["action"] for e in page["events"] if e["id"] not in log.ids} == {"login_success",
                                                                               "auditor_events_viewed"}
    one = call(api.activity_event, event_id=str(log.rows[0].id), current_user=reader, db=db)
    _says_nothing(one, log)
    live = events(db, reader, ids=[str(r.id) for r in log.rows])
    assert len(live["events"]) == 4
    for view in live["events"]:
        _says_nothing(view, log)


def test_every_field_of_an_event_is_there_so_a_reader_of_the_list_finds_its_columns(db, log):
    view, whole = ev.hidden_view(log.rows[0]), ev.row_view(log.rows[0])
    assert set(whole) <= set(view) and set(view) - set(whole) == {"names", "recorded_names", "withheld"}


def test_nobody_elses_reading_changes(db, people, log):
    """An administrator the case does not concern, its auditor, and another auditor it does not concern."""
    another = _user(db, "nadia", m.RoleEnum.ADMIN)
    for who in (people.bob, another, people.uma, people.mallory):
        shown = {e["id"]: e for e in events(db, who)["events"]}
        assert {shown[i]["action"] for i in log.ids} == {r.action for r in log.rows}, who.username
        assert not any(e.get("withheld") for e in shown.values())
        assert all(shown[str(r.id)]["username"] == r.username for r in log.rows)
        assert events(db, who, q=log.case.number)["total"] == 4


def test_the_cases_own_auditor_reads_its_rows_though_it_concerns_them(db, log, reader):
    log.case.auditor_id = reader.id
    db.commit()
    assert cases.hidden_from(db, reader) == ()
    assert not any(e.get("withheld") for e in events(db, reader)["events"])


def test_an_auditor_reads_no_more_of_it_by_asking_for_an_events_names(db, people, log):
    """The reveal of an event's recorded names, outside a case: why it was refused told of a hidden event whether it
    is about a vault, and whether they read that vault. Mutation: the reveal without its look: caught."""
    from app.core import name_reveal
    db.add(m.ComplianceCasePerson(case_id=log.case.id, user_id=people.mallory.id, why="named"))
    log.vault.owner_id = people.mallory.id
    db.commit()

    def why(who, event_id):
        with pytest.raises(name_reveal.RevealRefused) as refused:
            name_reveal.reveal(db, who, event_id, reason_category="other", reason_text="A look.")
        return refused.value.reason, refused.value.status, refused.value.text
    gone = why(people.mallory, uuid.uuid4())
    assert gone[:2] == ("no_such_event", 404)
    for row in log.rows:
        assert why(people.mallory, row.id) == gone
    assert why(people.mallory, log.others[0].id)[0] == "no_vault", "an event of no case is answered as before"
    assert name_reveal.reveal(db, people.uma, log.rows[1].id, reason_category="other", reason_text="A look."), \
        "the case's own auditor is given them"


FILTERS = [dict(q="uma"), dict(q="203.0.113"), dict(q="case_search"), dict(q="Case refused"), dict(q="hold"),
           dict(q="internal_investigation"), dict(q="outside the case"), dict(user="uma"),
           dict(user="bob", user_match="exact"), dict(ip="203.0.113.7"), dict(action=["case_file_viewed"]),
           dict(status=["denied"]), dict(status=["success"]), dict(category=["compliance"], status=["success"])]


@pytest.mark.parametrize("filters", FILTERS, ids=lambda f: json.dumps(f)[1:-1])
def test_no_filter_and_no_search_finds_what_is_not_shown(db, people, log, reader, filters):
    found = events(db, reader, **filters)
    assert not {e["id"] for e in found["events"]} & log.ids
    outside = [e for e in events(db, people.bob, **filters)["events"] if e["id"] not in log.ids]
    assert found["total"] == len(outside) == len(found["events"]), "and what is no case's is found as before"
    assert events(db, reader, count_only=True, ids=sorted(log.ids), **filters)["count"] == 0


@pytest.mark.parametrize("word", ["vault_id", "case_id"])
def test_a_filter_on_the_vault_or_the_case_does_not_find_it_either(db, people, log, reader, word):
    if word == "vault_id":
        assert events(db, people.bob, vault_id=str(log.vault.id))["total"] == 4
        assert events(db, reader, vault_id=str(log.vault.id))["total"] == 0
        assert events(db, reader, q=str(log.vault.id))["total"] == 0
    else:
        assert events(db, people.bob, q=log.case.number)["total"] == 4
        assert events(db, reader, q=log.case.number)["total"] == 0
        with pytest.raises(HTTPException) as refused:
            events(db, reader, case=str(log.case.id))
        assert refused.value.status_code == 404


def test_what_is_shown_can_be_filtered_and_searched(db, people, log, reader):
    assert events(db, reader, category=["compliance"])["total"] == 5
    assert events(db, reader, q="Compliance event")["total"] == 4
    assert events(db, reader, q="compliance E")["total"] == 4
    assert events(db, people.bob, q="Compliance event")["total"] == 0, "only where those are the words shown"
    first = min(r.timestamp for r in log.rows)
    assert events(db, reader, from_date=first.isoformat())["total"] == events(
        db, people.bob, from_date=first.isoformat())["total"]


def _exported(db, monkeypatch, who, fmt, **filters):
    from app.core import database
    monkeypatch.setattr(database, "SessionLocal", lambda: _Same(db))
    answer = call(api.activity_export, format=fmt, current_user=who, db=db, request=None, **filters)

    async def read():
        return "".join([part if isinstance(part, str) else part.decode() async for part in answer.body_iterator])
    return run_coroutine(read()), answer


class _Same:
    """The test's session, handed out as a new one whose close() keeps it open."""

    def __init__(self, session):
        self._session = session

    def __getattr__(self, name):
        return getattr(self._session, name)

    def close(self):
        pass


@pytest.mark.parametrize("fmt", ["csv", "ndjson"])
def test_the_export_says_no_more_than_the_list(db, people, log, reader, monkeypatch, fmt):
    text, answer = _exported(db, monkeypatch, reader, fmt)
    assert answer.headers["X-Export-Total"] == "6"
    lines = [line for line in text.splitlines() if "Compliance event" in line]
    assert len(lines) == 4
    if fmt == "ndjson":
        assert {json.loads(line)["id"] for line in lines} == log.ids
    for line in lines:
        assert not [word for word in log.hidden_words if word in line]
    text, answer = _exported(db, monkeypatch, reader, fmt, q=log.case.number)
    assert answer.headers["X-Export-Total"] == "0" and not [i for i in log.ids if i in text]
    text, _answer = _exported(db, monkeypatch, people.bob, fmt)
    assert text.count(log.case.number) >= 4


def test_an_export_keeps_hidden_what_was_hidden_when_it_was_asked_for(db, people, log):
    """The export streams after the request has ended: what says that a request is an administrator's may be gone."""
    views = [ev.row_view(r) for r in log.rows]
    for view in ev.withhold(db, None, log.rows, views, known=(log.case.id,)):
        _says_nothing(view, log)


def _request():
    from starlette.requests import Request
    return Request({"type": "http", "method": "GET", "path": "/", "headers": [], "query_string": b""})


def _answer(out) -> str:
    return out.body.decode() if hasattr(out, "body") else json.dumps(out, default=str)


def test_the_dashboards_feeds_the_audit_search_and_a_persons_list_say_no_more(db, people, log):
    feed = call(api.recent_audit_events, response=Response(), limit=10, current_user=log.olga2, db=db)
    hidden = [e for e in feed if e["description"] == "Compliance event"]
    assert len(feed) == 6 and len(hidden) == 4
    assert all(e["action"] is e["username"] is e["user_id"] is e["details"] is None and e["timestamp"]
               and e["withheld"] for e in hidden)
    page = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert "else who.textContent = event.withheld ? '' : 'System';" in page, "not said to be the system's doing"

    found = call(api.search_audit_log, response=Response(), current_user=log.olga2, db=db)
    hidden = [e for e in found if e["action"] == "Compliance event"]
    assert len(found) == 6 and len(hidden) == 4
    assert all({k for k, v in e.items() if v is not None} == {"action", "timestamp"} for e in hidden)
    for asked in (dict(user_id=str(people.uma.id)), dict(action="case_search")):
        found = call(api.search_audit_log, response=Response(), current_user=log.olga2, db=db, **asked)
        assert not [e for e in found if e["action"] in ("Compliance event", "case_search", "case_file_viewed")]
        assert call(api.search_audit_log, response=Response(), current_user=people.bob, db=db, **asked)

    body = _answer(call(dashboard_api.get_recent_events, request=_request(), current_user=log.olga2, db=db))
    assert body.count("Compliance event") == 4
    assert log.case.number not in body and "203.0.113" not in body and "case_" not in body

    def of_uma(who):
        return _answer(call(user_management_api.get_user_activity, user_id=people.uma.id, request=_request(),
                            current_user=who, db=db))
    assert "case_search" in of_uma(people.bob)
    assert "case_" not in of_uma(log.olga2) and "auditor_events_viewed" in of_uma(log.olga2)


def test_one_look_up_answers_for_a_page_however_many_rows_it_has(db, people, log):
    asked = []

    def count(_conn, _cursor, statement, *_rest):
        if "compliance_case" in statement:
            asked.append(statement)
    event.listen(db.get_bind(), "before_cursor_execute", count)
    try:
        def reads(rows):
            asked.clear()
            views = ev.withhold(db, log.olga2, rows, [ev.row_view(r) for r in rows])
            assert sum(1 for v in views if v.get("withheld")) == sum(1 for r in rows if r.case_id)
            return len(asked)
        one, many = reads(log.rows[:1]), reads(log.rows * 25)
        assert one == many <= 6
        assert reads(log.others) == 0, "none when no row is of a case"
    finally:
        event.remove(db.get_bind(), "before_cursor_execute", count)


def test_a_case_begun_while_the_page_was_read_is_hidden_too(db, people, log):
    """The filters were made before the case; the rows are looked at again as they are."""
    views = ev.withhold(db, log.olga2, log.rows, [ev.row_view(r) for r in log.rows])
    assert all(v["withheld"] for v in views)


# --------------------------------------------------------------------------- whom a case concerns, asked both ways

def _room(db, admins, others=()):
    room = m.Room(id=uuid.uuid4(), enc_name="sealed", state="active")
    db.add(room)
    db.flush()
    for who, role in [(p, "admin") for p in admins] + [(p, "member") for p in others]:
        db.add(m.RoomMember(room_id=room.id, user_id=who.id, room_role=role))
    vault = m.Vault(id=uuid.uuid4(), name="Deal", owner_id=None, room_id=room.id, type="standard", file_count=1,
                    total_size_bytes=10)
    db.add(vault)
    db.commit()
    return SimpleNamespace(id=room.id, vault=vault)


def test_the_cases_that_concern_a_person_are_those_that_say_they_do(db, people):
    """concerning() is concerned() asked the other way round: for every person and every way a case concerns one."""
    admins = [_user(db, f"adm{i}", m.RoleEnum.ADMIN) for i in range(6)]
    room, chat_room, tied = _room(db, [admins[1]], [admins[5]]), _room(db, [admins[2]], [admins[5]]), \
        _room(db, [admins[3]], [admins[5]])
    given = _vault(db, people.olga)
    made = [_case(db, people, _vaults(people.v1)),
            _case(db, people, _vaults(people.v2), named_user_ids=[admins[0].id]),
            _case(db, people, _vaults(room.vault)),
            _case(db, people, _vaults(given))]

    def another(**scope):
        case = m.ComplianceCase(**{c.name: getattr(made[0], c.name) for c in m.ComplianceCase.__table__.columns
                                   if c.name not in ("id", "number", "seq")})
        case.id = uuid.uuid4()
        if hasattr(m.ComplianceCase, "number"):
            case.number = f"C-{case.id.hex[:8]}"
        db.add(case)
        db.flush()
        if scope:
            db.add(m.ComplianceCaseScope(case_id=case.id, **scope))
        db.commit()
        made.append(case)
        return case
    another(kind="person_chats", target_id=admins[4].id)
    another(kind="room_chats", target_id=chat_room.id)
    db.add(m.ComplianceCaseRoom(case_id=another().id, room_id=tied.id))
    given.owner_id = admins[4].id                    # handed over after the case was approved
    db.query(m.RoomMember).filter_by(room_id=room.id, user_id=admins[5].id).update({"room_role": "admin"})   # as late
    db.commit()
    seen = 0
    for who in admins + [people.ada, people.bob, people.uma, people.olga, people.otto, people.mallory]:
        want = {c.id for c in made if cases.concerns(db, c, who)}
        assert case_eligibility.concerning(db, who.id) == want, who.username
        seen += len(want)
        own = {c.id for c in made if cases.is_auditor_of(c, who)}
        assert set(cases.hidden_from(db, who)) == want - own, "of an administrator, an auditor and anybody else alike"
        if who.role == m.RoleEnum.ADMIN:
            assert want - own == {c.id for c in made if not cases.may_see(db, c, who)}
    assert [len(case_eligibility.concerning(db, a.id)) for a in admins] == [1, 1, 1, 1, 2, 1]
    assert seen >= 10


def test_who_no_case_concerns_and_a_vault_without_a_case_ask_nothing_more(db, people):
    assert cases.hidden_from(db, people.bob) == () and cases.hidden_from(db, None) == ()
    assert case_eligibility.concerning(db, None) == set()


# --------------------------------------------------------------------------- the counts

def test_every_row_written_under_a_case_is_a_compliance_event():
    """The hidden rows' category is said: each action the code writes under a case is of it."""
    for action in ("case_file_viewed", "case_search", "case_access_refused", "case_names_viewed", "case_requested",
                   "case_approved", "case_closed", "case_chat_viewed", "case_export_started", "hold_placed",
                   "hold_released", "hold_blocked_delete", "held_file_kept", "owner_notice_written",
                   "owner_notice_seen", "owner_notice_email_sent", "audit_name_revealed"):
        assert audit_catalog.lookup(action).category == ev.HIDDEN_CATEGORY, action


def test_the_archives_counts_answer_only_what_every_administrator_may_count():
    """Aggregates count archived rows without saying which are of a case: with a case hidden, a filter that leaves
    its rows out needs the rows, and an unfiltered count is the one everybody gets."""
    hidden = {"hidden_cases": (uuid.uuid4(),)}
    assert ev.aggregate_countable({**hidden}) and ev.aggregate_countable({**hidden, "categories": ["compliance"]})
    for filters in (dict(statuses=["denied"]), dict(channels=["web"]), dict(actions=["case_search"])):
        assert ev.aggregate_countable(filters) and not ev.aggregate_countable({**hidden, **filters})


def test_the_bands_kept_counts_are_not_shared_between_the_two_views():
    mine, theirs = {"hidden_cases": (uuid.uuid4(),), "statuses": []}, {"statuses": []}
    assert summary.signature(mine) != summary.signature(theirs)
    assert all("hidden_cases" in f for f in summary.block_filters(mine).values())
