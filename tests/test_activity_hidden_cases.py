"""What an administrator, or an auditor, reads in the audit log of a compliance case that concerns them, offline on a
real (SQLite) database (app/core/cases.py: hidden_from, app/services/activity_events.py: hidden_view and withhold, the
routes in app/api/api_server.py, app/api/dashboard_api.py and app/api/user_management_api.py).

Each row written under such a case says "Compliance event" and its time, and nothing else: in the Events list, one
event, the export, the dashboard's feeds and the audit search; no filter and no search finds more in it than that; a
person's own list leaves it out. So does a row that has no case and is about a vault or a conversation of one: what a
hold kept and its purge, and a name revealed (app/core/case_rows.py). The number of rows stays what another
administrator counts. An auditor the case
concerns read all of it until 0.41.0, in the list and the export they reach. An administrator the case does not
concern, its auditor and an auditor it does not concern read what they always did, but for one thing: an auditor's own
refused requests for a case, which say what the answer said (app/core/case_rows.py: as_answered). The look-up is one
for a page of rows, however many it has. test_activity_hidden_cases_pg.py counts the summary band on PostgreSQL.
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

from _case_access_helpers import TEXT, db, people, quiet, settings, storage  # noqa: E402,F401
from _case_access_helpers import case as _case  # noqa: E402
from _case_access_helpers import user as _user  # noqa: E402
from _case_access_helpers import vault as _vault  # noqa: E402
from _case_access_helpers import vaults as _vaults  # noqa: E402
from app.api import api_server as api  # noqa: E402
from app.api import compliance_router, dashboard_api, user_management_api  # noqa: E402
from app.core import (audit_catalog, case_access, case_eligibility, case_rows, cases,  # noqa: E402
                      endpoint_permissions)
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
            row("case_access_refused", people.uma, status="failure", resource_type="case", resource_id=str(case.id),
                details=details, error_message="the vault is outside the case"),
            row("hold_placed", people.bob, resource_type="vault", resource_id=str(vault.id), details=details)]
    others = [row("login_success", people.bob, of=None, ip="198.51.100.4"),
              row("auditor_events_viewed", people.uma, of=None, ip="198.51.100.5")]
    return SimpleNamespace(case=case, vault=vault, olga2=olga2, rows=rows, others=others,
                           ids={str(r.id) for r in rows}, hidden_words=(
                               case.number, str(case.id), "uma", "bob", "203.0.113", str(vault.id), "case_",
                               "hold_placed", "internal_investigation", "failure", "outside the case"))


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
    assert not cases.hidden_from(db, reader)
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
           dict(status=["failed"]), dict(status=["success"]), dict(category=["compliance"], status=["success"])]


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
    for view in ev.withhold(db, None, log.rows, views, known=case_rows.Hidden(cases=(log.case.id,))):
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


@pytest.fixture
def device(db, people, monkeypatch):
    """olga registered a device by a name of her own; ``device.run``: a temporary administrator; the deployment is a
    personal one until ``device.standard()``."""
    from app.core.config import settings as env
    db.query(m.AuditLog).delete()
    row = AuditLogger(db).build_row(action="device_register", status="success", user=people.olga,
                                    resource_type="device", resource_id=str(uuid.uuid4()),
                                    details={"device_id": "d-17", "label": "Olga's laptop at the clinic"})
    # A tag an administrator made carries a label too: that one is nobody's own name for a thing of theirs.
    tag = AuditLogger(db).build_row(action="share_tag_created", status="success", user=people.bob,
                                    details={"label": "clinic partners"})
    db.add_all([row, tag])
    run = _user(db, "run", m.RoleEnum.ADMIN)
    run.admin_run_id = uuid.uuid4().hex
    db.commit()
    monkeypatch.setattr(env, "deployment_profile", "personal")
    return SimpleNamespace(row=row, tag=tag, run=run,
                           standard=lambda: monkeypatch.setattr(env, "deployment_profile", "standard"))


def _said_of_the_device(db, people, monkeypatch, who):
    """What ``who`` is answered about the row of the registration, wherever a row's details are answered."""
    row = db.query(m.AuditLog).filter(m.AuditLog.action == "device_register").one()
    return {
        "the list": _answer(events(db, who)),
        "one event": _answer(call(api.activity_event, event_id=str(row.id), current_user=who, db=db)),
        "the export, csv": _exported(db, monkeypatch, who, "csv")[0],
        "the export, json": _exported(db, monkeypatch, who, "ndjson")[0],
        "the audit search": _answer(call(api.search_audit_log, response=Response(), current_user=who, db=db)),
        "the dashboard's feed": _answer(call(api.recent_audit_events, response=Response(), limit=10, current_user=who,
                                             db=db)),
        "the dashboard's events": _answer(call(dashboard_api.get_recent_events, request=_request(), current_user=who,
                                               db=db)),
        "the person's own list": _answer(call(user_management_api.get_user_activity, user_id=people.olga.id,
                                              request=_request(), current_user=who, db=db)),
    }


def test_what_a_person_named_their_device_is_left_out_for_a_temporary_administrator(db, people, device, monkeypatch):
    """The name is the person's own words. On a personal deployment a temporary administrator reads that a device was
    added, whose and which, and not the name, wherever a row is answered; an administrator with an account of its own
    reads it, and so does a temporary one on a standard deployment."""
    for place, said in _said_of_the_device(db, people, monkeypatch, device.run).items():
        assert "clinic\u0027" not in said and "laptop" not in said, place
        if place != "the dashboard's feed":              # it says what happened, and never a row's details
            assert "d-17" in said, place
        if place in ("the list", "the export, csv", "the audit search", "the dashboard's events"):
            assert "clinic partners" in said, place
    device.standard()
    said = _said_of_the_device(db, people, monkeypatch, device.run)
    assert [place for place, words in said.items() if "laptop" not in words] == ["the dashboard's feed"]


def test_an_administrator_of_its_own_reads_the_devices_name(db, people, device, monkeypatch):
    said = _said_of_the_device(db, people, monkeypatch, people.bob)
    assert [place for place, words in said.items() if "laptop" not in words] == ["the dashboard's feed"]


@pytest.mark.parametrize("word", ["laptop", "at the clinic", "Olga's"])
def test_a_search_does_not_tell_the_name_either(db, people, device, word, monkeypatch):
    """A search that finds the row by a letter of the name tells the name, a letter at a time: for a temporary
    administrator the name is not searched, in the list, the counts and the export; what else the row says still is."""
    def found(who, text):
        body = events(db, who, q=text)
        return [e["id"] for e in body["events"]]
    assert found(device.run, word) == [] and found(people.bob, word) == [str(device.row.id)]
    assert found(device.run, "olga") and found(device.run, "clinic partners") == [str(device.tag.id)]
    assert "device_register" not in _exported(db, monkeypatch, device.run, "ndjson", q=word)[0]
    device.standard()
    assert str(device.row.id) in found(device.run, word)            # beside the export's own row, which keeps the word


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
        assert one == many <= 8
        assert reads(log.others) == 0, "none when no row can be about a case"
    finally:
        event.remove(db.get_bind(), "before_cursor_execute", count)


def test_a_case_begun_while_the_page_was_read_is_hidden_too(db, people, log):
    """The filters were made before the case; the rows are looked at again as they are."""
    views = ev.withhold(db, log.olga2, log.rows, [ev.row_view(r) for r in log.rows])
    assert all(v["withheld"] for v in views)


# --------------------------------------------------------------------------- rows about a case that have none

def _loose(db, action, *, by=None, details=None, **kw):
    """A row of no case, as its writer leaves it."""
    entry = AuditLogger(db).build_row(action=action, user=by, details=details, **{"status": "success", **kw})
    db.add(entry)
    db.commit()
    assert entry.case_id is None
    return entry


@pytest.fixture
def about(db, people, log):
    """Beside ``log``: what a hold of the case kept in its vault and in those of two rooms (one it reads a channel of,
    one tied to it), what its purge deleted (of a calendar event it covers too), and a name uma revealed there with the
    word of it to the owner; and the same about a vault of another case, which does not concern whoever reads."""
    room, tied = _room(db, [_user(db, "rita")]), _room(db, [_user(db, "rolf")])
    chat, no_chat_of_it, plain = uuid.uuid4(), uuid.uuid4(), _vault(db, people.otto)
    db.add(m.ComplianceCaseRoom(case_id=log.case.id, room_id=tied.id))
    db.add(m.ChatConversation(id=chat, kind="group", room_id=room.id, channel="general"))
    db.add(m.ComplianceCaseChat(case_id=log.case.id, conversation_id=chat, through="person", through_id=people.otto.id,
                                from_seq=0))
    event, no_event_of_it = uuid.uuid4(), uuid.uuid4()
    db.add(m.ComplianceCaseEvent(case_id=log.case.id, event_id=event, through_id=people.otto.id,
                                 since=log.rows[0].timestamp))
    held = _vault(db, people.olga)                                  # held under the case, and in no other table of it
    db.add(m.LegalHoldVault(case_id=log.case.id, vault_id=held.id, placed_by_username="bob",
                            placed_at=log.rows[0].timestamp))
    given = _vault(db, people.olga)                                 # given to the case, and never held
    db.add(m.ComplianceCaseVault(case_id=log.case.id, vault_id=given.id, vault_type_at_approval="standard"))
    db.commit()

    def of(vault, auditor):
        named = {"vault_id": str(vault.id)}
        return [_loose(db, "held_file_kept", by=people.olga, details=named, ip_address="203.0.113.9",
                       resource_type="file", resource_id=str(uuid.uuid4())),
                _loose(db, "held_file_purged", details={**named, "kept_reason": "deleted"}, resource_type="file",
                       resource_id=str(uuid.uuid4())),
                _loose(db, "hold_blocked_delete", by=people.olga, status="failure",
                       details={**named, "kind": "vault"}),
                _loose(db, "audit_name_revealed", by=auditor, details={**named, "reason_category": "other"}),
                _loose(db, "owner_notice_written", details={**named, "kind": "reveal",
                                                            "auditor_id": str(auditor.id)})]
    rows = [r for vault in (log.vault, room.vault, tied.vault, held, given) for r in of(vault, people.uma)]
    rows.append(_loose(db, "held_chat_purged", resource_type="chat", resource_id=str(chat),
                       details={"messages": 3, "texts": 0}))
    rows.append(_loose(db, "held_calendar_purged", resource_type="calendar_event", resource_id=str(event),
                       details={"revisions": 2, "answers": 1}))
    others = of(plain, people.uma) + [
        _loose(db, "held_chat_purged", resource_type="chat", resource_id=str(no_chat_of_it), details={"messages": 1}),
        _loose(db, "held_calendar_purged", resource_type="calendar_event", resource_id=str(no_event_of_it),
               details={"revisions": 1}),
        _loose(db, "second_factor_failed", by=people.uma, status="failure"),
        _loose(db, "case_access_refused", by=people.uma, status="failure", details=None),
        _loose(db, "held_file_purged", details=None), _loose(db, "file_deleted", by=people.olga,
                                                             details={"vault_id": str(log.vault.id)})]
    # A row of that other case is shown, whatever it names.
    elsewhere = _loose(db, "hold_blocked_delete", by=people.olga, status="failure",
                       details={"vault_id": str(log.vault.id), "kind": "vault"})
    elsewhere.case_id = _case(db, people, _vaults(plain)).id
    db.commit()
    others.append(elsewhere)
    return SimpleNamespace(rows=rows, others=others, ids={str(r.id) for r in rows}, room=room, chat=chat)


def test_a_row_without_a_case_is_withheld_by_the_vault_or_the_chat_it_names(db, people, log, reader, about):
    """What a hold kept and its purge, and a name revealed outside a case. Mutations: each kind taken out of the list,
    the vaults given or held left out, those of a room tied to the case or read by a channel, the conversations:
    caught."""
    whole = {e["id"]: e for e in events(db, people.bob, limit=200)["events"]}
    shown = {e["id"]: e for e in events(db, reader, limit=200)["events"]}
    assert set(shown) == set(whole), "the same number as everybody's"
    assert {i for i, e in shown.items() if e.get("withheld")} == about.ids | log.ids
    for i in about.ids:
        _says_nothing(shown[i], log)
        assert not whole[i].get("withheld") and whole[i]["action"] in case_rows.OF_A_VAULT + (
            case_rows.OF_A_CHAT, case_rows.OF_AN_EVENT)
    for row in about.others:
        mine, everybodys = shown[str(row.id)], whole[str(row.id)]
        assert not mine.get("withheld") and {k: v for k, v in mine.items() if k != "names"} == {
            k: v for k, v in everybodys.items() if k != "names"}, "but for the names of vaults a reader is no member of"
    one = call(api.activity_event, event_id=str(about.rows[0].id), current_user=reader, db=db)
    _says_nothing(one, log)


@pytest.mark.parametrize("filters", [
    dict(action=["held_file_purged"]), dict(action=["audit_name_revealed"]), dict(action=["held_chat_purged"]),
    dict(action=["held_calendar_purged"]),
    dict(user="olga"), dict(q="kept"), dict(q="revealed"), dict(status=["failed"]), dict(ip="203.0.113.9")],
    ids=lambda f: json.dumps(f)[1:-1])
def test_no_filter_finds_them_either(db, people, log, reader, about, filters):
    hidden = about.ids | log.ids
    everybodys = {e["id"] for e in events(db, people.bob, limit=200, **filters)["events"]}
    assert everybodys & about.ids
    found = events(db, reader, limit=200, **filters)
    assert {e["id"] for e in found["events"]} == everybodys - hidden and found["total"] == len(everybodys - hidden)


def test_a_vault_or_a_chat_picked_as_a_filter_finds_none_of_them(db, people, log, reader, about):
    for vault in (log.vault.id, about.room.vault.id):
        assert events(db, people.bob, vault_id=str(vault), limit=200)["total"]
        assert {e["id"] for e in events(db, reader, vault_id=str(vault), limit=200)["events"]} <= {
            str(r.id) for r in about.others}
    assert events(db, people.bob, q=str(about.chat))["total"] == 1 and events(db, reader, q=str(about.chat))[
        "total"] == 0


def test_they_can_be_found_as_what_they_are_shown_as(db, people, log, reader, about):
    assert events(db, reader, q="Compliance event", limit=200)["total"] == len(about.ids | log.ids)
    assert events(db, reader, category=["compliance"], limit=200)["total"] == events(
        db, people.bob, category=["compliance"], limit=200)["total"]


def test_the_question_to_the_database_and_the_one_of_a_row_answer_alike(db, people, log, reader, about):
    hidden = cases.hidden_from(db, reader)
    rows = db.query(m.AuditLog).all()
    asked = {r.id for r in db.query(m.AuditLog).filter(hidden.rows(m.AuditLog))}
    assert asked == {r.id for r in rows if hidden.holds(r)} == {uuid.UUID(i) for i in about.ids | log.ids}
    rest = {r.id for r in db.query(m.AuditLog).filter(ev.shown_rows(m.AuditLog, hidden))}
    assert rest == {r.id for r in rows} - asked, "never neither: a row without a person or without details is shown"


def test_an_auditor_still_reads_what_they_revealed_themselves(db, people, log, about):
    """Hidden, their own reveal would tell them that the vault is in a case about them. Mutation: the exception taken
    out, for the reveal or for the word of it: caught."""
    db.add(m.ComplianceCasePerson(case_id=log.case.id, user_id=people.mallory.id, why="named"))
    db.commit()
    named = {"vault_id": str(log.vault.id)}
    mine = [_loose(db, "audit_name_revealed", by=people.mallory, details=named),
            _loose(db, "owner_notice_written", details={**named, "auditor_id": str(people.mallory.id)})]
    kept = _loose(db, "held_file_kept", by=people.mallory, details=named)
    shown = {e["id"]: e for e in events(db, people.mallory, limit=200)["events"]}
    assert {r.action for r in mine} == {shown[str(r.id)]["action"] for r in mine}
    assert shown[str(kept.id)]["withheld"], "only a reveal: who deletes a file is not told that a hold kept it"
    assert all(shown[i]["withheld"] for i in about.ids)
    theirs = {e["id"]: e for e in events(db, log.olga2, limit=200)["events"]}
    assert all(theirs[str(r.id)]["withheld"] for r in mine), "to an administrator the case concerns it is as any other"
    hidden = cases.hidden_from(db, people.mallory)
    assert {r.id for r in db.query(m.AuditLog).filter(hidden.rows(m.AuditLog))} == {
        r.id for r in db.query(m.AuditLog) if hidden.holds(r)}


def test_a_reveal_and_the_word_of_it_name_the_vault_and_who_asked(db, people, log):
    """As the reveal writes them: the rows are found by what is in them."""
    from app.core import name_reveal
    at = _loose(db, "file_uploaded", by=people.olga, details={"vault_id": str(people.v1.id)}, resource_type="file",
                resource_id=str(uuid.uuid4()))
    name_reveal.reveal(db, people.mallory, at.id, reason_category="other", reason_text="A look.")
    for action in case_rows.REVEALS:
        (row,) = db.query(m.AuditLog).filter_by(action=action, case_id=None).all()
        assert row.details["vault_id"] == str(people.v1.id)
        assert str(people.mallory.id) in (str(row.user_id), row.details.get("auditor_id")), action
        hidden = case_rows.Hidden(viewer=str(log.olga2.id), cases=(log.case.id,), vaults=(str(people.v1.id),))
        assert hidden.holds(row)


def test_an_event_that_is_withheld_is_no_event_to_a_reveal(db, people, log, about):
    from app.core import name_reveal
    db.add(m.ComplianceCasePerson(case_id=log.case.id, user_id=people.mallory.id, why="named"))
    db.commit()
    for row in about.rows:
        with pytest.raises(name_reveal.RevealRefused) as refused:
            name_reveal.reveal(db, people.mallory, row.id, reason_category="other", reason_text="A look.")
        assert refused.value.reason == "no_such_event", row.action


def test_the_other_lists_say_no_more_of_them(db, people, log, about, monkeypatch):
    loose = len(about.ids)
    feed = call(api.recent_audit_events, response=Response(), limit=100, current_user=log.olga2, db=db)
    assert sum(1 for e in feed if e["description"] == "Compliance event") == loose + 4
    found = call(api.search_audit_log, response=Response(), current_user=log.olga2, db=db)
    assert sum(1 for e in found if e["action"] == "Compliance event") == loose + 4
    for action in ("held_file_purged", "audit_name_revealed", "held_chat_purged", "held_calendar_purged"):
        told = call(api.search_audit_log, response=Response(), action=action, current_user=log.olga2, db=db)
        assert len(told) == sum(1 for r in about.others if r.action == action), "those that are about no case"
    text, answer = _exported(db, monkeypatch, log.olga2, "ndjson")
    lines = [json.loads(line) for line in text.splitlines()]
    assert {line["id"] for line in lines if line["label"] == "Compliance event"} == about.ids | log.ids
    body = _answer(call(dashboard_api.get_recent_events, request=_request(), limit=100, current_user=log.olga2,
                        db=db))
    assert body.count("Compliance event") == loose + 4
    mine = _answer(call(user_management_api.get_user_activity, user_id=people.olga.id, request=_request(),
                        current_user=log.olga2, db=db))
    assert mine.count("held_file_kept") == 1 and "file_deleted" in mine, "the one that is about no case"


# --------------------------------------------------------------------------- an auditor's own refused requests

def _asks(db, who, case_id, **kw):
    """``who`` asks to read a case and is refused; the row, recorded as the routes do (compliance_router.py)."""
    with pytest.raises(case_access.Refused) as refused:
        case_access.case_for(db, case_id, who)
    before = {row[0] for row in db.query(m.AuditLog.id)}
    case_access.record_refused(db, case_id, who, refused.value, **kw)
    (row,) = [r for r in db.query(m.AuditLog).filter_by(action=case_rows.REFUSED) if r.id not in before]
    return row


@pytest.fixture
def refused(db, people, log, storage):
    """mallory, an auditor, asked for three cases: one about her, another auditor's, and one that is not there; for a
    file that is there in the first two, and for one that is not in the last; and once more for each with a temporary
    credential. bob, an administrator, asked for the second too, and so did for the first two somebody whose account
    is gone; and somebody without an account is in the log."""
    from _case_access_helpers import file
    db.add(m.ComplianceCasePerson(case_id=log.case.id, user_id=people.mallory.id, why="named"))
    db.commit()
    other = _case(db, people, _vaults(people.v1))
    there = file(db, storage, people.v1)
    asked = [(log.case.id, there.id), (other.id, there.id), (uuid.uuid4(), uuid.uuid4())]
    rows = [_asks(db, people.mallory, c, resource_type="file", resource_id=f) for c, f in asked]
    people.mallory._is_temp_session = True
    temporary = [_asks(db, people.mallory, c, resource_type="file", resource_id=f) for c, f in asked]
    people.mallory._is_temp_session = False
    db.add(AuditLogger(db).build_row(action="login_failure", status="failure", user=None, username="nobody",
                                     details={"reason": "not_your_case"}))
    gone = [AuditLogger(db).build_row(action=case_rows.REFUSED, status="failure", user=None, username="gone",
                                      details={"reason": "not_your_case"}) for _ in range(2)]
    gone[0].case_id, gone[1].case_id = log.case.id, other.id
    db.add_all(gone)
    endpoint_permissions.grant_default_permissions_for_role(str(people.mallory.id), people.mallory.role, db)
    db.commit()
    return SimpleNamespace(rows=rows, temporary=temporary, other=other, gone=gone, bobs=_asks(db, people.bob, other.id),
                           said=({"reason": "no_case"}, {"reason": "temporary_credential"}))


def _alike(views):
    """Each view without what is every row's own, and without the id its asker sent."""
    return {json.dumps({k: v for k, v in view.items() if k not in SHOWN and k != "resource_id"}, sort_keys=True)
            for view in views}


def test_an_auditor_reads_their_own_refused_requests_as_they_were_answered(db, people, refused, monkeypatch):
    """The answer is the same whether the case is not there, is another auditor's or is about them; the event said
    which. Mutations: the reason, the number or the names left as recorded; the row of the case about her withheld;
    the export left out: caught."""
    assert [r.details["reason"] for r in refused.rows] == ["not_your_case", "not_your_case", "no_case"]
    assert ["case_number" in r.details for r in refused.rows + refused.temporary] == [True, True, False] * 2
    listed = {e["id"]: e for e in events(db, people.mallory, limit=200)["events"]}
    text, _ = _exported(db, monkeypatch, people.mallory, "ndjson")
    lines = {line["id"]: line for line in map(json.loads, text.splitlines()) if "id" in line}
    for rows, said in zip((refused.rows, refused.temporary), refused.said):
        ids = [str(r.id) for r in rows]
        for views in ([listed[i] for i in ids], [lines[i] for i in ids],
                      [call(api.activity_event, event_id=i, current_user=people.mallory, db=db) for i in ids]):
            assert len(_alike(views)) == 1, views
            assert views[0]["details"] in (said, json.dumps(said)) and views[0]["status"] == "failure"
        assert [listed[i]["resource_id"] for i in ids] == [r.resource_id for r in rows], "what she sent"


def test_no_filter_finds_more_in_them(db, people, refused):
    """Mutations: the searched text looked for in what is recorded; a row of nobody's left out with them: caught."""
    own = {str(r.id) for r in refused.rows + refused.temporary}

    def found(who, **filters):
        return {e["id"] for e in events(db, who, limit=200, **filters)["events"]}
    for text in ("not_your_case", "your_c", refused.other.number, "case_number"):
        assert not found(people.mallory, q=text) & own, text
    for text, shown in (("no_case", refused.rows), ('"reason": "no_case"', refused.rows),
                        ("temporary_credential", refused.temporary)):
        assert found(people.mallory, q=text) & own == {str(r.id) for r in shown}, text
    assert len(found(people.mallory, q="not_your_case")) == 3, ("bob's, one of no account, and one of an account that "
                                                                "is gone, are found as before")
    for filters in (dict(q="Case access refused"), dict(action=["case_access_refused"]), dict(status=["failed"]),
                    dict(user="mallory"), dict(category=["compliance"]), dict(ids=sorted(own))):
        assert found(people.mallory, **filters) & own == own, filters
    assert events(db, people.mallory, q="not_your_case", count_only=True, ids=sorted(own))["count"] == 0


def test_a_file_outside_ones_own_case_is_shown_and_found_as_one_that_is_not_there(db, people, log, storage):
    """The auditor of the case: the answer was the same for a file outside it and for none, and so is the event; the
    case is their own, so its number stays. Mutation: searched as it is recorded: caught."""
    from _case_access_helpers import file
    outside = file(db, storage, people.v2)
    rows = []
    for file_id in (outside.id, uuid.uuid4()):
        with pytest.raises(case_access.Refused) as refused:
            case_access.open_file(db, log.case.id, file_id, people.uma)
        case_access.record_refused(db, log.case.id, people.uma, refused.value, resource_type="file",
                                   resource_id=file_id)
        rows += db.query(m.AuditLog).filter_by(action=case_rows.REFUSED, resource_id=str(file_id)).all()
    assert [r.details["reason"] for r in rows] == ["out_of_scope", "no_such_file"]
    ids = {str(r.id) for r in rows}
    shown = {e["id"]: e for e in events(db, people.uma, limit=200)["events"]}
    for i in ids:
        assert shown[i]["details"] == {"reason": "no_such_file", "case_number": log.case.number}
    for text, there in (("out_of_scope", set()), ('"out_of', set()), ("no_such_file", ids), (log.case.number, ids)):
        assert {e["id"] for e in events(db, people.uma, q=text, limit=200)["events"]} & ids == there, text


def test_everybody_else_reads_them_as_they_were_recorded(db, people, log, refused):
    """An administrator, and the auditor whose case it is; and an administrator who asked is told which it was."""
    for who in (people.bob, people.uma):
        shown = {e["id"]: e for e in events(db, who, limit=200)["events"]}
        for row in refused.rows + refused.temporary + [refused.bobs]:
            assert shown[str(row.id)]["details"] == row.details
        assert events(db, who, q="not_your_case")["total"] == 6
    # An administrator a case concerns: withheld, their own request for it as well.
    mine = _asks(db, log.olga2, log.case.id)
    shown = {e["id"]: e for e in events(db, log.olga2, limit=200)["events"]}
    assert shown[str(mine.id)]["withheld"] and shown[str(refused.rows[0].id)]["withheld"]
    assert shown[str(refused.rows[1].id)]["details"] == refused.rows[1].details


def test_the_question_to_the_database_answers_for_them_as_the_one_of_a_row(db, people, log, refused):
    for who in (people.mallory, log.olga2):
        hidden = cases.hidden_from(db, who)
        rows = db.query(m.AuditLog).all()
        asked = {r.id for r in db.query(m.AuditLog).filter(hidden.rows(m.AuditLog))}
        assert asked == {r.id for r in rows if hidden.holds(r)}
        assert (refused.rows[0].id in asked) == (who is log.olga2)
        assert refused.gone[0].id in asked and refused.gone[1].id not in asked, "nobody's own"
        assert {r.id for r in db.query(m.AuditLog).filter(ev.shown_rows(m.AuditLog, hidden))} == {
            r.id for r in rows} - asked


def test_a_persons_own_lists_hold_none_of_them(db, people, refused):
    """The dashboard's recent events and a person's activity, for who is no administrator: the one for a case that is
    not there was in them, and the others were not. Mutation: left in: caught."""
    for body in (_answer(call(dashboard_api.get_recent_events, request=_request(), limit=100,
                              current_user=people.mallory, db=db)),
                 _answer(call(user_management_api.get_user_activity, user_id=people.mallory.id, request=_request(),
                              current_user=people.mallory, db=db))):
        assert "case_access" not in body and "no_case" not in body
    theirs = _answer(call(user_management_api.get_user_activity, user_id=people.mallory.id, request=_request(),
                          current_user=people.bob, db=db))
    assert theirs.count("case_access_refused") == 6, "an administrator reads them all"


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
        assert set(cases.hidden_from(db, who).cases) == want - own, "an administrator, an auditor, anybody else alike"
        if who.role == m.RoleEnum.ADMIN:
            assert want - own == {c.id for c in made if not cases.may_see(db, c, who)}
        listed = {c.id for c in compliance_router._seen_by(db, db.query(m.ComplianceCase), who)}
        assert listed == {c.id for c in made if cases.may_see(db, c, who)}, "the Compliance page's lists"
    assert [len(case_eligibility.concerning(db, a.id)) for a in admins] == [1, 1, 1, 1, 2, 1]
    assert seen >= 10


def test_who_no_case_concerns_and_a_vault_without_a_case_ask_nothing_more(db, people):
    assert cases.hidden_from(db, people.bob) == cases.hidden_from(db, None) == case_rows.Hidden()
    assert not case_rows.Hidden()
    assert case_eligibility.concerning(db, None) == set()


# --------------------------------------------------------------------------- the counts

def test_every_row_written_under_a_case_is_a_compliance_event():
    """The hidden rows' category is said: each action the code writes under a case, or about one, is of it."""
    for action in ("case_file_viewed", "case_search", "case_access_refused", "case_names_viewed", "case_requested",
                   "case_approved", "case_closed", "case_chat_viewed", "case_calendar_viewed", "case_calendars_listed", "case_calendar_exported",
                   "case_export_started", "hold_placed",
                   "hold_released", "hold_blocked_delete", "held_file_kept", "owner_notice_written",
                   "owner_notice_seen", "owner_notice_email_sent", *case_rows.OF_A_VAULT, case_rows.OF_A_CHAT):
        assert audit_catalog.lookup(action).category == ev.HIDDEN_CATEGORY, action


def test_the_archives_counts_answer_only_what_every_administrator_may_count():
    """Aggregates count archived rows without saying which are of a case: with a case hidden, a filter that leaves
    its rows out needs the rows, and an unfiltered count is the one everybody gets."""
    hidden = {"hidden_cases": (uuid.uuid4(),)}
    assert ev.aggregate_countable({**hidden}) and ev.aggregate_countable({**hidden, "categories": ["compliance"]})
    for filters in (dict(statuses=["failed"]), dict(channels=["web"]), dict(actions=["case_search"])):
        assert ev.aggregate_countable(filters) and not ev.aggregate_countable({**hidden, **filters})
        assert ev.aggregate_countable({"own_refusals": str(uuid.uuid4()), **filters}), "shown, but for their details"
    assert ev.aggregate_countable({**hidden, "own_refusals": str(uuid.uuid4())}), "an auditor whom a case concerns"


def test_the_bands_kept_counts_are_not_shared_between_the_two_views():
    mine, theirs = {"hidden_cases": (uuid.uuid4(),), "statuses": []}, {"statuses": []}
    assert summary.signature(mine) != summary.signature(theirs)
    assert all("hidden_cases" in f for f in summary.block_filters(mine).values())
