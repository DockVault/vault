"""Calendars in a compliance case's export (app/core/case_export.py, app/core/case_calendar_export.py): chosen by whose
they are or all of them, told to those people before the first byte, written as JSON, as text and as a calendar file
that never say more than one another, and listed in the manifest with their hashes."""
# ruff: noqa: F811 -- the fixtures are imported by name and used as parameters
import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta

import pytest

from test_case_export import (  # noqa: F401 -- the fixtures are used by name
    SESSION, _archive, _body, _call, _file, _manifest, _refused, _request, _rows, _vaults, codes, db, people, quiet,
    session, settings, storage)
from test_case_calendar_read import AT, FAR, GONE_AT, HOUR, IN_MAY, _again, _answer, _event, _kept
from test_case_events import _calendars, _gone

from _case_access_helpers import case as _case
from app.api import compliance_router as cr
from app.core import calendar_format as cf
from app.core import case_access as ca
from app.core import case_calendar_access as cca
from app.core import case_calendar_export as text_of
from app.core import case_export as ce
from app.core import cases
from app.core import models as m
from app.core import owner_access as oa

pytestmark = pytest.mark.unit
DAY = timedelta(days=1)


def _prepare(db, people, case, *, files=None, whose=None, every=False, all_calendars=False):
    body = cr.ExportRequest(file_ids=[f.id for f in files] if files else None, all=every,
                            calendar_ids=[p.id for p in whose] if whose else None, all_calendars=all_calendars)
    return cr.prepare_case_export(case.id, body, _request(), x_case_unlock=None, current_user=people.uma, db=db)


def _export(db, people, case, **kw):
    prepared = _prepare(db, people, case, **kw)
    return prepared, _archive(_body(cr.fetch_case_export(case.id, uuid.UUID(prepared["export_id"]), _request(),
                                                         x_case_unlock=None, current_user=people.uma, db=db)))


def _note(db, person):
    return db.query(m.Notification).filter_by(user_id=person.id).order_by(m.Notification.created_at.desc()).first()


def _covers(db, people, *whose, more=(), **kw):
    return _case(db, people, _calendars(*whose) + list(more), can_export=True, **kw)


def _names(archive):
    return sorted(n for n in archive.namelist() if n.startswith("calendars/"))


def _three(archive):
    """(the .json, the text, the calendar file) of the one calendar there is, in one part."""
    ics, whole, text = _names(archive)
    return json.loads(archive.read(whole)), archive.read(text).decode(), archive.read(ics).decode()


def _unfolded(ics):
    assert all(len(line.encode()) <= 75 for line in ics.split("\r\n")) and "\n" not in ics.replace("\r\n", "")
    return ics.replace("\r\n ", "").split("\r\n")


# --------------------------------------------------------------------------- what is in it

def test_a_calendar_is_exported_three_ways_and_listed_with_its_hashes(db, people, codes):
    event = _event(db, people.otto, people.olga, people.mallory,
                   text="Bring the figures\n[2027-01-01 09:00 UTC] Forged")
    _answer(db, event, people.olga, "maybe", text="Late\nby an hour", proposes=[cf.seconds(AT), cf.seconds(AT + HOUR)])
    _answer(db, event, people.mallory, "no", text="Not for olga")
    case = _covers(db, people, people.olga)
    prepared, archive = _export(db, people, case, whose=[people.olga])
    assert (prepared["files"], prepared["chats"], prepared["calendars"]) == (0, 0, 1) and codes == ["uma"]
    assert _names(archive) == [f"calendars/olga {str(people.olga.id)[:8]}.{e}" for e in ("ics", "json", "txt")]
    whole, text, ics = _three(archive)
    assert whole["calendar"] == {"id": str(people.olga.id), "username": "olga", "changed": 0, "deleted": 0,
                                 "unknown": 0, "part": 1}
    (said,) = whole["events"]
    assert (said["title"], said["place"], said["why"]) == ("Budget", "Room 4", None) and "text_sha384" not in said
    assert [(n["username"], n["text"], bool(n["proposes"])) for n in said["notes"]] == [
        ("olga", "Late\nby an hour", True)]
    heads = [line for line in text.splitlines() if line.startswith("[")]
    assert heads == ['[2027-05-03 09:00 to 10:00 UTC] "Budget"'], "what somebody wrote never passes for an event"
    for line in ("    where: Room 4", "    organised by: otto", "    in it: olga (maybe, suggested another time)",
                 "    in it: mallory (no)", "        [2027-01-01 09:00 UTC] Forged", "    olga wrote (maybe): Late",
                 "        by an hour (suggests 2027-05-03 09:00 to 10:00 UTC)"):
        assert line in text.splitlines(), line
    assert "Not for olga" not in text + json.dumps(whole), "to anybody but the organiser their own alone"
    lines = _unfolded(ics)
    assert lines[0] == "BEGIN:VCALENDAR" and lines[-2:] == ["END:VCALENDAR", ""]
    for line in ("DTSTART:20270503T090000Z", "DTEND:20270503T100000Z", "SUMMARY:Budget", "STATUS:CONFIRMED",
                 "DESCRIPTION:Bring the figures\\n[2027-01-01 09:00 UTC] Forged"):
        assert line in lines, line
    (listed,) = _manifest(archive)["calendars"]
    assert (listed["username"], listed["status"], listed["events"], listed["not_opened"]) == ("olga", "live", 1, 0)
    sums = dict(reversed(line.split("  ", 1)) for line in archive.read("SHA256SUMS").decode().splitlines())
    assert sorted(e["entry"] for e in listed["entries"]) == _names(archive)
    for entry in listed["entries"]:
        assert hashlib.sha256(archive.read(entry["entry"])).hexdigest() == entry["sha256"] == sums[entry["entry"]]
    document = json.loads(archive.read("case.json"))
    assert document["case"]["calendars"] == {"people": 1} and document["export"]["calendars"] == 1
    assert "olga" not in archive.read("case.json").decode()


def test_an_event_only_its_people_can_read_is_named_by_its_digest_and_never_copied(db, people, codes):
    import base64
    event = _event(db, people.otto, people.olga, readers_="nobody", title="Secret")
    _answer(db, event, people.olga, "no", text="Never", readers_="nobody")
    lost = _event(db, people.olga, at=(AT + DAY,), copy=False)
    case = _covers(db, people, people.olga)
    note = db.query(m.CalendarAnswer).one()
    _out, archive = _export(db, people, case, whose=[people.olga])
    whole, text, ics = _three(archive)
    closed, unopened = whole["events"]
    for entry, sealed, why in ((closed, event.sealed_text, "people_only"), (unopened, lost.sealed_text, "cannot_open"),
                               (closed["notes"][0], note.sealed_note, "people_only")):
        assert (entry["why"], entry["text"], entry["text_revision"], entry["text_bytes"]) == (why, None, 1, len(sealed))
        assert entry["text_sha384"] == hashlib.sha384(sealed).hexdigest()
        for name in archive.namelist():
            assert sealed not in archive.read(name) and base64.b64encode(sealed)[:60] not in archive.read(name), name
    assert {p["username"] for p in closed["people"]} == {"otto", "olga"} and closed["times"]
    for name in archive.namelist():
        for field in (b"sealed_key", b"sender_key", b"sealed_own_key", b"Secret"):
            assert field not in archive.read(name), (name, field)
    assert ("[2027-05-03 09:00 to 10:00 UTC] An event (exists, cannot be opened by administrators: only the people in "
            "it can read what it says)") in text.splitlines()
    assert "    olga wrote (no): cannot be opened by administrators" in text.splitlines()
    assert "BEGIN:VEVENT" not in ics
    (listed,) = _manifest(archive)["calendars"]
    assert (listed["events"], listed["not_opened"]) == (2, 2)
    assert '"text_sha384"' in archive.read("README.txt").decode()


def test_neither_file_tells_who_is_invited_where_the_organiser_hides_it(db, people, codes):
    event = _event(db, people.otto, people.olga, people.mallory, visible=False)
    _answer(db, event, people.mallory)
    _answer(db, event, people.olga, "yes")
    _out, archive = _export(db, people, _covers(db, people, people.olga), whose=[people.olga])
    whole, text, ics = _three(archive)
    assert "mallory" not in json.dumps(whole) + text + ics and str(people.mallory.id) not in json.dumps(whole)
    assert "    who else is invited is shown to the organiser only" in text.splitlines()
    assert "    their answer: yes" in text.splitlines()


def test_each_time_of_a_series_stands_by_itself_and_its_text_once(db, people, codes):
    at = tuple(AT + n * 7 * DAY for n in range(30))
    event = _event(db, people.olga, at=at, title="Round, table; \\ x", text="Ä" * 100)
    db.query(m.CalendarTime).filter_by(event_id=event.id, starts_at=at[1]).update({"what": 1})
    event.cancelled_from = at[-2] - HOUR
    db.commit()
    _out, archive = _export(db, people, _covers(db, people, people.olga), whose=[people.olga])
    whole, text, ics = _three(archive)
    lines = _unfolded(ics)
    assert lines.count("BEGIN:VEVENT") == 30 and lines.count("STATUS:CANCELLED") == 2
    assert lines.count("SUMMARY:Round\\, table\\; \\\\ x") == 30
    assert len({line for line in lines if line.startswith("UID:")}) == 30
    assert lines.count("DESCRIPTION:" + "Ä" * 100) == 1
    assert sum(line.startswith("    also: ") for line in text.splitlines()) == text_of.TIMES_SHOWN - 1
    assert "    and 10 more times: all are in the .json" in text.splitlines()


def test_a_time_left_out_and_whole_days_and_control_characters():
    day = cf.seconds(datetime(2027, 5, 3))
    event = dict(id="e", why=None, title="Trip\x00\x07", place="", text="", state="vote", all_day=True,
                 cancelled_from=None, times=[
                     [day, day + 86400, 0], [day + 86400, day + 172800, 1], [day + 172800, day + 345600, 0]])
    one, two = text_of.ics({**event, "left_at": None}, datetime(2027, 1, 1), "olga")
    assert "DTSTART;VALUE=DATE:20270503\r\nDTEND;VALUE=DATE:20270504\r\nSUMMARY:Trip\r\nSTATUS:TENTATIVE\r\n" in one
    assert "DTSTART;VALUE=DATE:20270505\r\nDTEND;VALUE=DATE:20270507\r\n" in two
    assert [text_of._time(t, True) for t in event["times"][1:]] == [
        "2027-05-04, all day", "2027-05-05 to 2027-05-06, all day"]


def test_an_earlier_version_of_whole_days_is_told_in_days_whatever_the_event_is_now():
    """Mutation: told as the event itself is, with the hours of midnight: caught."""
    day = cf.seconds(datetime(2027, 5, 3))
    before = dict(revision=1, until="2027-05-20T12:00:00Z", why=None, title="Away", place="", text="", state="planned",
                  all_day=True, cancelled_from=None, times=[[day, day + 86400, 0]], organiser=None, people=None)
    told = text_of.kept_text("earlier", before, {"all_day": False, "organiser": {"id": "o", "username": "olga"}})
    assert "        when: 2027-05-03, all day" in told.splitlines()


def test_an_earlier_version_says_who_organised_it_where_the_event_itself_does_not():
    """Mutation: said again with every version of an event that says it: caught."""
    olga = {"id": "o", "username": "olga"}
    before = dict(revision=1, until="2027-05-20T12:00:00Z", why=None, title="Away", place="", text="", state="planned",
                  all_day=False, cancelled_from=None, times=[], organiser=olga, people=None)
    said = [text_of.kept_text("earlier", before, {"organiser": who}) for who in (olga, None)]
    assert ["organised by: olga" in text for text in said] == [False, True]


def test_a_note_that_went_along_from_the_series_stands_with_the_event_it_is_with_now(db, people, codes):
    series = _event(db, people.olga, people.otto, title="Round")
    moved = _event(db, people.olga, people.otto, at=(AT + HOUR,), title="Moved", series=str(uuid.uuid4()))
    db.get(m.CalendarAnswer, _answer(db, series, people.otto, text="Fine")).event_id = moved.id
    moved.series_id, moved.replaces = series.id, AT
    db.commit()
    _out, archive = _export(db, people, _covers(db, people, people.olga), whose=[people.olga])
    whole, text, _ics = _three(archive)
    assert [(e["title"], [n["text"] for n in e["notes"]]) for e in whole["events"]] == [
        ("Round", []), ("Moved", ["Fine"])]
    assert f"    one time of the series {series.id}" in text.splitlines()


def test_nothing_somebody_wrote_begins_a_line_of_the_text_as_an_event_does():
    forged = "x\n[2027-01-01 09:00 UTC] Forged\u2028[2027-01-02 09:00 UTC] Too"
    person = {"id": "p", "username": forged, "answers": []}
    event = dict(id="e", why=None, title=forged, place=forged, text=forged, state="planned", all_day=False,
                 cancelled_from=None, series=None, left_at="2027-01-01T00:00:00Z", months=[202701, 202701],
                 changed_since=None, closed_since=None, moved=None,
                 times=[[0, 3600, 0]], organiser=person, people=[person, {**person, "id": "q"}], people_why=None,
                 answers=None, notes=[dict(id="n", username=forged, answer="yes", time=-1, text=forged, proposes=None,
                                           why=None)])
    lines = text_of.event_text(event, forged).splitlines()
    assert len([line for line in lines if not line.startswith("    ")]) == 1, "its first alone"
    head = text_of.head_text({"id": "p", "username": forged, "changed": 1, "deleted": 2, "unknown": 3})
    assert not [line for line in head.splitlines() if line.startswith("[")]


def test_only_what_is_within_the_cases_dates_is_exported(db, people, codes):
    _event(db, people.olga, title="Early"), _event(db, people.olga, at=(AT + 40 * DAY,), title="Late")
    case = _covers(db, people, people.olga, files_from=AT + 10 * DAY)
    _out, archive = _export(db, people, case, whose=[people.olga])
    assert [e["title"] for e in _three(archive)[0]["events"]] == ["Late"]
    assert "1 event of your calendar" in _note(db, people.olga).body


def test_a_long_calendar_goes_on_in_another_part_and_each_key_is_opened_once(db, people, codes, monkeypatch):
    ids = [str(_event(db, people.olga, at=(AT + n * HOUR,), title=f"Number {n}").id) for n in range(5)]
    case = _covers(db, people, people.olga)
    monkeypatch.setattr(ce, "EVENTS_AT_ONCE", 2)
    monkeypatch.setattr(ce, "CALENDAR_PART_BYTES", 2_000)
    _out, archive = _export(db, people, case, whose=[people.olga])
    parts = [json.loads(archive.read(n)) for n in sorted(
        (n for n in _names(archive) if n.endswith(".json")), key=lambda n: (len(n), n))]
    assert len(parts) > 1 and [p["calendar"]["part"] for p in parts] == list(range(1, len(parts) + 1))
    assert [e["id"] for p in parts for e in p["events"]] == ids, "each once, the earliest first"
    assert len(_names(archive)) == 3 * len(parts)
    for name in _names(archive):
        body = archive.read(name).decode()
        assert not name.endswith(".ics") or body.startswith(text_of.ICS_HEAD) and body.endswith(text_of.ICS_END)
    opened = [i for row in _rows(db, "item_copies_opened") for i in row.details["item_ids"]]
    assert sorted(opened) == sorted(ids)


def test_a_calendar_with_nothing_in_it_is_there_all_the_same(db, people, codes):
    _out, archive = _export(db, people, _covers(db, people, people.olga), whose=[people.olga])
    assert _three(archive)[0]["events"] == [] and _manifest(archive)["calendars"][0]["status"] == "live"
    assert _rows(db, "case_calendar_exported")[0].details["events"] == 0


# --------------------------------------------------------------------------- choosing

def test_files_and_calendars_go_together_and_files_alone_take_no_calendar(db, people, storage, codes):
    _file(db, storage, people.v1), _event(db, people.olga)
    case = _covers(db, people, people.olga, more=_vaults(people.v1))
    prepared, archive = _export(db, people, case, every=True, all_calendars=True)
    assert (prepared["files"], prepared["calendars"]) == (1, 1) and len(_names(archive)) == 3
    assert _note(db, people.olga).title == "Copies of your vaults and your calendar were exported"
    assert "copies of 1 file from your vaults and 1 event of your calendar." in _note(db, people.olga).body
    prepared, archive = _export(db, people, case, every=True)
    assert prepared["calendars"] == 0 and "calendars" not in _manifest(archive) and _names(archive) == []
    assert _note(db, people.olga).title == "Files exported from your vaults"


def test_a_calendar_outside_the_case_is_refused_and_costs_no_code(db, people, codes):
    case = _covers(db, people, people.olga)
    for whose in ([people.otto], [people.olga, people.otto]):
        assert _call(_prepare, db, people, case, whose=whose)[1].status_code == 404
    assert codes == [] and _refused(db) == [cca.NO_SUCH_CALENDAR] * 2
    assert _call(_prepare, db, people, case)[1].status_code == 422
    alone = _case(db, people, _calendars(people.olga))
    assert _call(_prepare, db, people, alone, whose=[people.olga])[1].status_code == 403
    assert _refused(db)[-1] == ce.CASE_NO_EXPORT


def test_only_whose_calendar_it_is_is_told_and_before_the_first_byte(db, people, codes):
    _event(db, people.otto, people.olga)
    case = _covers(db, people, people.olga, people.otto)
    count = {p: db.query(m.Notification).filter_by(user_id=p.id).count() for p in (people.otto, people.olga)}
    out = _prepare(db, people, case, whose=[people.olga])
    resp = cr.fetch_case_export(case.id, uuid.UUID(out["export_id"]), _request(), x_case_unlock=None,
                                current_user=people.uma, db=db)
    assert _note(db, people.olga).title == "Copies of your calendar were exported"
    assert _rows(db, "case_calendar_exported") == [], "nothing read yet"
    _body(resp)
    assert {p: db.query(m.Notification).filter_by(user_id=p.id).count() - n for p, n in count.items()} == {
        people.otto: 0, people.olga: 1}


# --------------------------------------------------------------------------- the stream

def _stream(db, people, case, *whose):
    from sqlalchemy.orm import sessionmaker
    out = _prepare(db, people, case, whose=whose)
    case_, export, entries, _chats, calendars = ce.claim(db, case.id, out["export_id"], people.uma,
                                                         sign_in=SESSION)
    return ce.ExportStream(sessionmaker(bind=db.get_bind(), autoflush=False), case_.id, export.id, people.uma.id,
                           entries, calendars=calendars)


def test_a_calendar_left_out_since_the_fetch_is_listed_and_nothing_of_it_read(db, people, codes):
    _event(db, people.olga)
    case = _covers(db, people, people.olga, people.otto)
    stream = _stream(db, people, case, people.olga)
    cases.narrow(db, case, by=people.uma, calendars=_calendars(people.otto))
    db.commit()
    archive = _archive(b"".join(stream))
    (listed,) = _manifest(archive)["calendars"]
    assert (listed["status"], listed["entries"], listed["username"]) == (ce.LEFT_CASE, [], None)
    assert _names(archive) == [] and _rows(db, "case_calendar_exported") == []
    (end,) = _rows(db, "case_export_completed")
    assert (end.details["calendars"], end.details["events"], end.details["calendars_missing"]) == (0, 0, 1)


@pytest.mark.parametrize("ends", ("access", "narrowed"))
def test_an_export_stops_halfway_through_a_calendar(db, people, codes, monkeypatch, ends):
    for n in range(4):
        _event(db, people.olga, at=(AT + n * HOUR,))
    case = _covers(db, people, people.olga, people.otto)
    monkeypatch.setattr(ce, "EVENTS_AT_ONCE", 2)
    stream = _stream(db, people, case, people.olga)
    next(stream)                                        # the first page is read
    if ends == "access":
        case.access_ends_at = ca.utcnow() - timedelta(seconds=1)
    else:
        cases.narrow(db, case, by=people.uma, calendars=_calendars(people.otto))
    db.commit()
    with pytest.raises(ce.Stopped) as stopped:
        list(stream)
    stream.close()
    assert stopped.value.reason == ("access_ended" if ends == "access" else ce.LEFT_CASE)
    (row,) = _rows(db, "case_export_aborted", "failure")
    assert row.details["calendars"] == 0
    (read,) = oa.page(db, people.olga)["cases"][0]["calendar_read"]
    assert read["events"] == 2 and read["exported"], "what was read is said"


def test_an_event_deleted_while_the_export_runs_is_counted_and_a_new_one_is_not_there(db, people, codes, monkeypatch):
    events = [_event(db, people.olga, at=(AT + n * HOUR,)) for n in range(4)]
    case = _covers(db, people, people.olga)
    monkeypatch.setattr(ce, "EVENTS_AT_ONCE", 2)
    stream = _stream(db, people, case, people.olga)
    out = next(stream)
    left = [str(e.id) for e in events[:3]]
    db.delete(events[3])
    _event(db, people.olga, at=(AT + 9 * HOUR,))
    db.commit()
    archive = _archive(out + b"".join(stream))
    assert [e["id"] for e in _three(archive)[0]["events"]] == left
    (listed,) = _manifest(archive)["calendars"]
    assert (listed["events"], listed["gone_meanwhile"]) == (3, 1)


def test_a_full_page_ends_where_its_people_and_times_are_many(db, people, codes, monkeypatch):
    ids = [str(_event(db, people.olga, people.otto, at=(AT + n * HOUR,)).id) for n in range(4)]
    case = _covers(db, people, people.olga)
    monkeypatch.setattr(cca, "ROWS_AT_ONCE", 6)
    _out, archive = _export(db, people, case, whose=[people.olga])
    assert [e["id"] for e in _three(archive)[0]["events"]] == ids
    assert [row.details["events"] for row in _rows(db, "case_calendar_exported")] == [2, 2]
    assert _manifest(archive)["calendars"][0]["gone_meanwhile"] == 0


def test_no_key_is_opened_without_its_record(db, people, codes, monkeypatch):
    _event(db, people.olga)
    stream = _stream(db, people, _covers(db, people, people.olga), people.olga)
    seen = []

    def opens(db_, items, **kw):
        seen.append(len(_rows(db_, "case_calendar_exported")))
        raise RuntimeError("the row cannot be written")
    monkeypatch.setattr(cca.readers, "open_copies", opens)
    with pytest.raises(ce.Stopped) as stopped:
        list(stream)
    stream.close()
    assert stopped.value.reason == ca.RECORD_FAILED and seen == [1]


def test_the_person_sees_one_export_once_however_many_pages_it_read(db, people, codes, monkeypatch):
    for n in range(5):
        _event(db, people.olga, at=(AT + n * HOUR,))
    case = _covers(db, people, people.olga)
    monkeypatch.setattr(ce, "EVENTS_AT_ONCE", 2)
    for _ in range(2):
        _export(db, people, case, whose=[people.olga])
    cca.page(db, case.id, people.uma, people.olga.id, 202705)
    assert len(_rows(db, "case_calendar_exported")) == 6
    read = oa.page(db, people.olga)["cases"][0]["calendar_read"]
    assert [(r["events"], r["exported"]) for r in read] == [(5, False), (5, True), (5, True)]
    (row,) = [r for r in _rows(db, "case_export_completed")][:1]
    assert (row.details["calendars"], row.details["events"], row.details["calendars_missing"]) == (1, 5, 0)


# --------------------------------------------------------------------------- what a legal hold kept

def test_under_a_hold_a_deleted_event_and_earlier_versions_are_exported_and_the_calendar_file_leaves_out_the_first(
        db, people, codes):
    """The .json and the text carry an event deleted under the hold, as it was kept, and each event's earlier versions;
    the calendar file leaves the deleted one out, which would stand there as if it took place. The record of each page
    names what is shown by a kept version. Mutations: the deleted one in the calendar file, or the earlier versions
    left out of the export: caught."""
    from test_case_calendar_kept import KEPT, _deleted, _now, _version
    gone, kept = _event(db, people.otto, people.olga), _event(db, people.olga, at=(AT + HOUR,))
    case = _covers(db, people, people.olga)
    _deleted(db, gone)
    _version(db, kept, 1, at=(AT + HOUR,), title="First")
    _now(db, kept, 2, at=(AT + HOUR,), title="Second")
    _prepared, archive = _export(db, people, case, whose=[people.olga])
    whole, text, ics = _three(archive)
    by_id = {e["id"]: e for e in whole["events"]}
    deleted = by_id[str(gone.id)]
    assert (deleted["removed_why"], deleted["removed_at"]) == ("deleted", KEPT.isoformat() + "Z")
    assert [(v["revision"], v["title"]) for v in by_id[str(kept.id)]["earlier"]] == [(1, "First")]
    assert by_id[str(kept.id)]["title"] == "Second" and by_id[str(gone.id)]["earlier"] == []
    assert '"Budget" (deleted)' in text
    assert f"    Deleted {KEPT:%Y-%m-%d %H:%M} UTC. Shown as the legal hold last kept it." in text.splitlines()
    assert "earlier version, revision 1, until" in text and "First" in text
    uids = [line for line in _unfolded(ics) if line.startswith("UID:")]
    assert len(uids) == 1 and str(kept.id) in uids[0] and str(gone.id) not in ics, "the deleted one is not there"
    (listed,) = _manifest(archive)["calendars"]
    assert (listed["events"], listed["deleted_since"], listed["gone_meanwhile"]) == (2, 0, 0)
    page, earlier = db.query(m.AuditLog).filter_by(action="case_calendar_exported").order_by(m.AuditLog.timestamp)
    assert page.details["kept_version_ids"] == [str(gone.id)] and page.details["events"] == 2
    assert [earlier.details[k] for k in ("events", "earlier", "item_ids")] == [0, 1, [str(kept.id)]]


def test_an_earlier_version_that_was_cancelled_says_so_in_the_text(db, people, codes):
    """An organiser's account that goes cancels what is to come and saves nothing else: the two versions kept are the
    same but for that. Mutation: said in the .json alone: caught."""
    from test_case_calendar_kept import KEPT, _now, _version
    event = _event(db, people.olga)
    case = _covers(db, people, people.olga)
    _version(db, event, 1)
    for row in (*db.query(m.HeldCalendarEvent), *db.query(m.HeldCalendarTime), *db.query(m.HeldCalendarPerson)):
        its = {c.name: getattr(row, c.name) for c in row.__table__.columns}
        for n, state in enumerate(("cancelled", "vote"), 1):
            db.add(type(row)(**{**its, "kept_at": KEPT + n * HOUR, **({"state": state} if "state" in its else {})}))
    db.query(m.HeldCalendarEvent).filter_by(kept_at=KEPT).update({"cancelled_from": AT})
    _now(db, event, 2)
    _out, archive = _export(db, people, case, whose=[people.olga])
    heads = [line.partition('"Budget"')[2] for line in _three(archive)[1].splitlines() if "earlier version," in line]
    assert heads == [" (cancelled after 2027-05-03 09:00 UTC)", " (cancelled)", " (a vote on the time)"]


def test_thousands_of_earlier_versions_are_read_a_page_at_a_time_and_a_part_may_end_between_them(
        db, people, codes, monkeypatch):
    """What a hold kept beside one event is read KEPT_AT_ONCE at a time, each page recorded and let go before the next,
    and the calendar goes on in another part between two of them: every version and note once and in its order, and the
    event counted once. Mutations: all of them read at once, the rest of the event left out of the next part, or the
    event counted in each: caught."""
    from test_case_calendar_kept import KEPT, _now, _version
    event, last = _event(db, people.olga, people.otto), _event(db, people.olga, at=(AT + DAY,), title="After it")
    case = _covers(db, people, people.olga)
    for revision in range(1, 6):
        _version(db, event, revision, kept_at=KEPT + revision * HOUR, title=f"Version {revision}", text="x" * 3000)
    _now(db, event, 6, title="As it is")
    note = db.get(m.CalendarAnswer, _answer(db, event, people.otto, text="Now"))
    for n in range(3):
        db.add(m.HeldCalendarAnswer(**{c.name: getattr(note, c.name) for c in m.CalendarAnswer.__table__.columns},
                                    kept_at=KEPT + n * HOUR, kept_reason="replaced"))
    db.commit()
    monkeypatch.setattr(ce, "KEPT_AT_ONCE", 2)
    monkeypatch.setattr(ce, "CALENDAR_PART_BYTES", 20_000)
    asked, was = [], cca.kept_beside
    monkeypatch.setattr(cca, "kept_beside", lambda *a, **kw: asked.append((kw["notes"], kw["offset"], *a[4].values()))
                        or was(*a, **kw))
    _out, archive = _export(db, people, case, whose=[people.olga])
    assert asked == [(True, 0, 2), (True, 2, 1), (False, 0, 2), (False, 2, 2), (False, 4, 1)]
    olga = f"calendars/olga {str(people.olga.id)[:8]}"
    parts = [json.loads(archive.read(f"{olga}{part}.json"))["events"] for part in ("", " part 2")]
    assert _names(archive) == [f"{olga}{part}.{end}" for part in (" part 2", "") for end in ("ics", "json", "txt")]
    (first,), (rest, after) = parts
    assert (first["id"], first["title"], first["earlier_count"], first["kept_notes"]) == (
        str(event.id), "As it is", 5, 3)
    assert [n["text"] for n in first["notes"]] == ["Now"] * 4 and [
        bool(n.get("removed_why")) for n in first["notes"]] == [False, True, True, True]
    assert {k: v for k, v in rest.items() if k != "earlier"} == {"id": str(event.id), "goes_on": True}
    assert [v["title"] for v in first["earlier"] + rest["earlier"]] == [f"Version {n}" for n in range(1, 6)]
    assert first["earlier"] and rest["earlier"] and (after["title"], after["earlier"]) == ("After it", [])
    texts = [archive.read(f"{olga}{part}.txt").decode() for part in ("", " part 2")]
    assert f"What a legal hold kept beside event {event.id} goes on from part 1:" in texts[1].splitlines()
    told = [line for text in texts for line in text.splitlines() if "earlier version, revision" in line]
    assert [line[-10:-1] for line in told] == [f"Version {n}" for n in range(1, 6)] and '"After it"' in texts[1]
    (listed,) = _manifest(archive)["calendars"]
    assert (listed["events"], len(listed["entries"])) == (2, 6)
    rows = db.query(m.AuditLog).filter_by(action="case_calendar_exported").order_by(m.AuditLog.timestamp).all()
    assert [(r.details["events"], r.details.get("notes"), r.details.get("earlier")) for r in rows] == [
        (2, None, None), (0, 2, None), (0, 1, None), (0, None, 2), (0, None, 2), (0, None, 1)]
    from app.core import case_events
    (read,) = case_events.read_of(db, case, people.olga.id)
    assert (read["events"], read["earlier"], read["exported"]) == (2, 5, True)


def test_what_a_hold_kept_beside_several_events_is_read_together(db, people, codes, monkeypatch):
    """Most events have a version or two that a legal hold kept: those of several are read and recorded at once, as many
    as one read holds, and each stands with its own event. One that has more is read by itself. Mutations: each event
    read by itself, and more of them at once than one read holds: caught."""
    from test_case_calendar_kept import KEPT, _now, _version
    many = (1, 2, 0, 1, 5, 2, 1)
    events = [_event(db, people.olga, people.otto, at=(AT + n * DAY,), title=f"Event {n}") for n in range(len(many))]
    case = _covers(db, people, people.olga)
    for n, (event, versions) in enumerate(zip(events, many)):
        for revision in range(1, versions + 1):
            _version(db, event, revision, at=(AT + n * DAY,), kept_at=KEPT + revision * HOUR,
                     title=f"{n} as {revision}")
        _now(db, event, versions + 1, at=(AT + n * DAY,), title=f"Event {n}")
    for n in (0, 3):
        note = db.get(m.CalendarAnswer, _answer(db, events[n], people.otto, text=f"To {n}"))
        db.add(m.HeldCalendarAnswer(**{c.name: getattr(note, c.name) for c in m.CalendarAnswer.__table__.columns},
                                    kept_at=KEPT, kept_reason="replaced"))
    db.commit()
    monkeypatch.setattr(ce, "KEPT_AT_ONCE", 4)
    _out, archive = _export(db, people, case, whose=[people.olga])
    whole, text, _ics = _three(archive)
    assert [[v["title"] for v in e["earlier"]] for e in whole["events"]] == [
        [f"{n} as {revision}" for revision in range(1, versions + 1)] for n, versions in enumerate(many)]
    assert [[n["text"] for n in e["notes"] if n.get("removed_why")] for e in whole["events"]] == [
        ["To 0"], [], [], ["To 3"], [], [], []]
    places = [text.index(f'"{title}"') for n, versions in enumerate(many) for title in (
        f"Event {n}", *(f"{n} as {revision}" for revision in range(1, versions + 1)))]
    assert places == sorted(places), "in the text too, each beside its own event"
    ids = [str(e.id) for e in events]
    rows = db.query(m.AuditLog).filter_by(action="case_calendar_exported").order_by(m.AuditLog.timestamp).all()
    assert [(r.details.get("notes"), r.details.get("earlier"), r.details["item_ids"]) for r in rows[1:]] == [
        (2, None, [ids[0], ids[3]]), (None, 4, [ids[0], ids[1], ids[3]]), (None, 4, [ids[4]]), (None, 1, [ids[4]]),
        (None, 3, [ids[5], ids[6]])]


def test_a_case_that_ends_between_two_pages_of_earlier_versions_stops_the_export(db, people, codes, monkeypatch):
    """Each page asks again whether the case still gives its auditor access. Mutation: the case looked at only when the
    event is read: caught."""
    from test_case_calendar_kept import KEPT, _now, _version
    event = _event(db, people.olga)
    case = _covers(db, people, people.olga)
    for revision in range(1, 6):
        _version(db, event, revision, kept_at=KEPT + revision * HOUR)
    _now(db, event, 6)
    monkeypatch.setattr(ce, "KEPT_AT_ONCE", 2)
    was = cca.kept_beside

    def ended(*a, **kw):
        page = was(*a, **kw)
        if kw["offset"] == 2:
            case.access_ends_at = ca.utcnow() - timedelta(seconds=1)
            db.commit()
        return page
    monkeypatch.setattr(cca, "kept_beside", ended)
    stream = _stream(db, people, case, people.olga)
    with pytest.raises(ce.Stopped) as stopped:
        list(stream)
    stream.close()
    assert stopped.value.reason == "access_ended"
    rows = db.query(m.AuditLog).filter_by(action="case_calendar_exported").all()
    assert sum(r.details.get("earlier") or 0 for r in rows) == 4, "the third page was never read"


@pytest.mark.parametrize("leaves", ("between two pages", "as the last page is read"))
def test_a_calendar_that_leaves_the_case_between_its_earlier_versions_stops_the_export(
        db, people, codes, monkeypatch, leaves):
    """What is missing is said: the export stops, and never ends as if it had them all. Mutations: whose calendar it is
    not asked before each page, and a page refused left out without a word: caught."""
    from test_case_calendar_kept import KEPT, _now, _version
    event = _event(db, people.olga)
    case = _covers(db, people, people.olga, people.otto)
    for revision in range(1, 4):
        _version(db, event, revision, kept_at=KEPT + revision * HOUR)
    _now(db, event, 4)
    monkeypatch.setattr(ce, "KEPT_AT_ONCE", 2)
    read, was = [], cca.kept_beside

    def narrowed(*a, **kw):
        if leaves == "between two pages" or kw["offset"] == 2:
            cases.narrow(db, case, by=people.uma, calendars=_calendars(people.otto))
            db.commit()
        read.append(kw["offset"])
        return {event.id: []} if leaves == "between two pages" else was(*a, **kw)
    monkeypatch.setattr(cca, "kept_beside", narrowed)
    stream = _stream(db, people, case, people.olga)
    with pytest.raises(ce.Stopped) as stopped:
        list(stream)
    stream.close()
    assert stopped.value.reason == ce.LEFT_CASE
    assert read == ([0] if leaves == "between two pages" else [0, 2])


def test_an_event_deleted_under_a_hold_while_the_export_runs_comes_out_as_deleted(db, people, codes, monkeypatch):
    """Under a hold an event deleted between its listing and its page is not gone: it is kept, and comes out as deleted.
    Mutation: the kept version not looked for (counted gone meanwhile): caught."""
    from test_case_calendar_kept import _deleted
    events = [_event(db, people.olga, at=(AT + n * HOUR,)) for n in range(4)]
    case = _covers(db, people, people.olga)
    monkeypatch.setattr(ce, "EVENTS_AT_ONCE", 2)
    stream = _stream(db, people, case, people.olga)
    out = next(stream)
    _deleted(db, events[3])
    archive = _archive(out + b"".join(stream))
    shown = _three(archive)[0]["events"]
    assert [e["id"] for e in shown] == [str(e.id) for e in events]
    assert shown[3]["removed_why"] == "deleted" and not any(e["removed_why"] for e in shown[:3])
    (listed,) = _manifest(archive)["calendars"]
    assert (listed["events"], listed["gone_meanwhile"]) == (4, 0)


def test_a_case_shows_what_another_cases_hold_kept_and_does_not_say_whose_it_is(db, people, codes):
    """The approver allowed these people and these dates, whoever had it kept. Neither the page nor a file of the export
    names the case whose hold it is, or who placed it. Mutations: only what the case's own hold kept, or who changed it
    (kept_by) told: caught."""
    from test_case_calendar_kept import _deleted, _now, _version
    from test_case_events import WHY
    from app.core import legal_holds
    theirs = legal_holds.place_hold_only(db, people.ada, [people.v2.id], calendars=_calendars(people.olga), **WHY)
    db.commit()
    gone, kept = _event(db, people.otto, people.olga), _event(db, people.olga, at=(AT + HOUR,))
    case = _covers(db, people, people.olga)
    assert db.query(m.LegalHoldVault).filter_by(case_id=case.id).count() == 0
    _version(db, kept, 1, at=(AT + HOUR,), title="First")
    _now(db, kept, 2, at=(AT + HOUR,), title="Second")
    _deleted(db, gone)
    for table in (m.HeldCalendarEvent, m.HeldCalendarTime, m.HeldCalendarPerson):
        db.query(table).update({"kept_by": "ada"})
    db.commit()
    month = cca.page(db, case.id, people.uma, people.olga.id, month=202705)
    versions = cca.earlier(db, case.id, people.uma, people.olga.id, kept.id)
    assert [e["removed_why"] for e in month["events"]] == ["deleted", None] and len(versions["earlier"]) == 1
    _out, archive = _export(db, people, case, whose=[people.olga])
    assert '"First"' in _three(archive)[1]
    told = [json.dumps([month, versions]).encode()] + [archive.read(name) for name in archive.namelist()]
    told += [json.dumps(r.details).encode() for r in db.query(m.AuditLog).filter_by(case_id=case.id)]
    for said in told:
        for word in (str(theirs.id), theirs.number, "ada", str(people.ada.id)):
            assert not re.search(rb"\b" + re.escape(word.encode()) + rb"\b", said), word


def test_an_event_moved_out_under_a_hold_is_counted_as_moved_and_not_in_the_calendar_file(db, people, codes):
    """It is shown by the version that stood within the dates, and takes place there no more. Mutations: in the
    calendar file all the same, or not counted in the manifest: caught."""
    from test_case_calendar_kept import _now, _version
    moved, stays = _event(db, people.olga), _event(db, people.olga, at=(AT + HOUR,))
    case = _covers(db, people, people.olga, **IN_MAY)
    _version(db, moved, 1, title="Budget")
    _now(db, moved, 2, at=(datetime(2027, 7, 6, 9),), title="Budget, in July")
    _out, archive = _export(db, people, case, whose=[people.olga])
    whole, _text, ics = _three(archive)
    assert [(e["id"], e["moved_since"] is not None) for e in whole["events"]] == [
        (str(moved.id), True), (str(stays.id), False)]
    assert ics.count("BEGIN:VEVENT") == 1 and str(moved.id) not in ics
    (listed,) = _manifest(archive)["calendars"]
    assert (listed["events"], listed["moved_out"]) == (2, 1)


# --------------------------------------------------------------------------- what became of an event since the approval

def test_what_happened_to_an_event_after_the_approval_is_in_each_file_and_counted(db, people, codes):
    moved, changed, closed, same, gone = (
        _event(db, people.olga, at=(AT + n * HOUR,), title=f"Number {n}") for n in range(5))
    case = _covers(db, people, people.olga, **IN_MAY)
    _kept(db, case, moved, people.olga, (AT, AT + HOUR))
    _again(db, moved, FAR, title="Dentist")
    _again(db, changed, (AT + HOUR, AT + 2 * HOUR, 0), title="Rewritten")
    _again(db, closed, (AT + 2 * HOUR, AT + 3 * HOUR, 0), readers_="nobody")
    db.query(m.ComplianceCaseEvent).filter_by(event_id=closed.id).update({"closed_at": GONE_AT})
    _kept(db, case, gone, people.olga, (AT, AT + HOUR))
    db.delete(gone)
    db.commit()
    _out, archive = _export(db, people, case, whose=[people.olga])
    whole, text, ics = _three(archive)
    out, new, shut, old = whole["events"]
    assert [e["id"] for e in whole["events"]] == [str(e.id) for e in (moved, changed, closed, same)]
    assert out["why"] == cca.MOVED and out["title"] is out["text"] is None and out["notes"] == []
    assert "text_sha384" not in out, "its text is not in the case"
    assert (new["changed_since"], shut["closed_since"]) == ("2099-06-01T12:00:00Z",) * 2
    assert old["changed_since"] is None
    lines = text.splitlines()
    assert ("[2027-05-03 09:00 to 10:00 UTC] An event (moved out of the case's dates on 2099-06-01 12:00 UTC, now on "
            "2036-01-01 09:00 to 10:00 UTC: what it says now is not in this export)") in lines
    assert ('[2027-05-03 10:00 to 11:00 UTC] "Rewritten" (changed on 2099-06-01 12:00 UTC, after the case began)'
            in lines)
    assert [line for line in lines if "closed to administrators on 2099-06-01 12:00 UTC, after the case began" in line]
    assert '[2027-05-03 12:00 to 13:00 UTC] "Number 3"' in lines
    for name in archive.namelist():
        assert b"Dentist" not in archive.read(name), name
    assert ics.count("BEGIN:VEVENT") == 2, "the one moved out has no words"
    (listed,) = _manifest(archive)["calendars"]
    assert {k: listed[k] for k in ("events", "not_opened", "moved_out", "changed_after_approval",
                                   "closed_after_approval", "deleted_since", "changed_since", "unknown_since",
                                   "gone_meanwhile", "outside_dates", "outside_with_earlier")} == {
        "events": 4, "not_opened": 1, "moved_out": 1, "changed_after_approval": 2, "closed_after_approval": 1,
        "deleted_since": 1, "changed_since": 0, "unknown_since": 0, "gone_meanwhile": 0, "outside_dates": 0,
        "outside_with_earlier": 0}
    said = archive.read("README.txt").decode()
    assert all(f'"{k}"' in said for k in listed if k not in (
        "person_id", "username", "status", "events", "entries")), "the README names each count"
    assert "4 events of your calendar" in _note(db, people.olga).body


def test_what_is_deleted_or_changed_between_the_record_and_the_reading_is_counted(db, people, codes, monkeypatch):
    """The page is recorded, and one of its events goes before its text is read: the export goes on without it. A text
    written after they had left is never in it."""
    ids = [_event(db, people.otto, people.olga, at=(AT + n * HOUR,), title=f"Number {n}") for n in range(4)]
    _answer(db, ids[0], people.olga, text="Hello"), _answer(db, ids[3], people.olga, text="Hello too")
    _gone(db, ids[1], people.olga, since=AT)
    case = _covers(db, people, people.olga)
    kept, at = ca.record, []

    def record(db_, case_, user, action, **kw):
        kept(db_, case_, user, action, **kw)
        if action == "case_calendar_exported" and not at:
            at.append(1)
            _again(db, ids[1], (AT + HOUR, AT + 2 * HOUR, 0), title="Never seen")
            db.query(m.CalendarAnswer).filter_by(event_id=ids[0].id).delete()
            db.delete(db.get(m.CalendarEvent, ids[0].id))
            db.commit()
    monkeypatch.setattr(ca, "record", record)
    _out, archive = _export(db, people, case, whose=[people.olga])
    whole, *_ = _three(archive)
    assert [(e["title"], [n["text"] for n in e["notes"]]) for e in whole["events"]] == [
        ("Number 2", []), ("Number 3", ["Hello too"])]
    assert not [n for n in archive.namelist() if b"Never seen" in archive.read(n)]
    (listed,) = _manifest(archive)["calendars"]
    assert (listed["status"], listed["events"], listed["gone_meanwhile"]) == ("live", 2, 2)


def test_an_export_that_runs_as_the_dates_are_narrowed_goes_on_with_the_new_ones(db, people, codes, monkeypatch):
    for n in range(6):
        _event(db, people.olga, at=(AT + n * DAY,), title=f"Day {n}")
    case = _covers(db, people, people.olga)
    monkeypatch.setattr(ce, "EVENTS_AT_ONCE", 2)
    kept, reads = ca.record, []

    def record(db_, case_, user, action, **kw):
        kept(db_, case_, user, action, **kw)
        if action == "case_calendar_exported":
            reads.append(kw["details"]["events"])
            if len(reads) == 1:
                cases.narrow(db, db.get(m.ComplianceCase, case.id), by=people.uma, keep_range=False, files_from=AT,
                             files_to=AT + 3 * DAY + HOUR)
                db.commit()
    monkeypatch.setattr(ca, "record", record)
    _out, archive = _export(db, people, case, whose=[people.olga])
    assert reads == [2, 2, 0], "the activity log names what is read, and no more"
    assert [e["title"] for e in _three(archive)[0]["events"]] == ["Day 0", "Day 1", "Day 2", "Day 3"]
    (listed,) = _manifest(archive)["calendars"]
    assert (listed["events"], listed["gone_meanwhile"]) == (4, 2)


def test_an_event_found_outside_the_dates_once_it_is_open_is_only_counted(db, people, codes):
    for day in (10, 20):
        _event(db, people.olga, at=(datetime(2027, 5, day, 9),), months=[202705, 202705], title=f"The {day}")
    case = _covers(db, people, people.olga, files_from=datetime(2027, 5, 9), files_to=datetime(2027, 5, 15))
    _out, archive = _export(db, people, case, whose=[people.olga])
    assert [e["title"] for e in _three(archive)[0]["events"]] == ["The 10"]
    (listed,) = _manifest(archive)["calendars"]
    assert (listed["events"], listed["outside_dates"], listed["gone_meanwhile"]) == (1, 1, 0)
    assert not [n for n in archive.namelist() if b"The 20" in archive.read(n)]


def test_an_event_found_outside_the_dates_is_exported_for_the_earlier_versions_kept_of_it(db, people, codes):
    """In the .json and the .txt without what it says, with each version kept and the notes written to it, and not in
    the .ics. The manifest counts
    it by itself and nowhere else, beside one that is only counted, as nothing was kept of it. Mutations: left out, as
    before; counted among those left out too; what was written with its answers told; its text's digest left out:
    caught."""
    from test_case_calendar_kept import KEPT, _days, _months_alone, _note_kept, _now, _version
    dates = dict(files_from=datetime(2027, 5, 9), files_to=datetime(2027, 5, 15))
    event = _event(db, people.otto, people.olga, people.mallory, at=_days(10), months=[202705, 202705])
    _event(db, people.olga, at=_days(20), months=[202705, 202705], title="The 20")
    _event(db, people.olga, at=_days(12), title="The 12")
    case = _covers(db, people, people.olga, **dates)
    for n, day in enumerate((10, 21)):
        _version(db, event, n + 1, at=_days(day), kept_at=KEPT + n * HOUR, title=f"The {day}")
    _now(db, event, 3, at=_days(22), title="The 22")
    for revision, said in ((1, "On the tenth"), (2, "On the 21st"), (3, "Or the 22nd")):
        _note_kept(db, event, people.olga, said, revision, kept_at=KEPT + revision * HOUR)
    _answer(db, event, people.olga, text="On the 22nd then", revision=3)
    _months_alone(db, event)
    _out, archive = _export(db, people, case, whose=[people.olga])
    whole, text, ics = _three(archive)
    (entry,) = [e for e in whole["events"] if e["id"] == str(event.id)]
    assert (entry["why"], entry["title"], entry["organiser"], entry["people"], entry["answers"]) == (
        cca.OUTSIDE, None, None, None, None)
    assert [(n["text"], n["username"], n["why"], n.get("text_revision")) for n in entry["notes"]] == [
        ("On the tenth", "olga", None, None), (None, None, cca.OUTSIDE, 1)] and entry["kept_notes"] == 2
    assert entry["text_sha384"] == hashlib.sha384(event.sealed_text).hexdigest() and entry["text_revision"] == 3
    assert [(v["title"], v["why"], bool(v["people"])) for v in entry["earlier"]] == [
        ("The 10", None, True), (None, cca.OUTSIDE, False)]
    lines = text.splitlines()
    at = lines.index("[2027-05] An event outside the case's dates")
    assert lines[at + 2].startswith("    It now takes place outside the case's dates, so what it says")
    assert [line.split(" (")[0] for line in lines[at + 3:at + 5]] == ["    olga wrote", "    a note"]
    at += 2
    assert lines[at + 3:at + 7] == [
        '    earlier version, revision 1, until 2027-05-20 12:00 UTC: "The 10"',
        "        when: 2027-05-10 09:00 to 10:00 UTC", "        where: Room 4", "        organised by: otto"]
    assert sorted(lines[at + 7:at + 10]) == [f"        in it: {who}" for who in ("mallory", "olga", "otto")]
    assert ("    earlier version, revision 2, until 2027-05-20 13:00 UTC: an earlier version (took place outside the "
            "case's dates: what it says is not in this export)") in lines
    assert ics.count("BEGIN:VEVENT") == 1 and "SUMMARY:The 12" in ics
    for name in archive.namelist():
        assert not re.search(rb"The 2|21st|22nd", archive.read(name)), name
    (listed,) = _manifest(archive)["calendars"]
    assert {k: v for k, v in listed.items() if k not in ("person_id", "username", "status", "entries") and v} == {
        "events": 2, "outside_with_earlier": 1, "outside_dates": 1}


def test_a_title_cannot_pass_for_what_the_export_says_of_an_event(db, people, codes):
    """It stands in quotation marks, and no mark in it turns the direction of what follows."""
    _event(db, people.olga, title='Lunch" (cancelled)\u202e', text="a\u2066b\u200f", place="\u061cHere")
    _event(db, people.olga, at=(AT + HOUR,), title="\u200e")
    _out, archive = _export(db, people, _covers(db, people, people.olga), whose=[people.olga])
    whole, text, ics = _three(archive)
    assert '[2027-05-03 09:00 to 10:00 UTC] "Lunch\\" (cancelled)"' in text.splitlines()
    assert "[2027-05-03 10:00 to 11:00 UTC] No title" in text.splitlines()
    assert "    where: Here" in text.splitlines() and "        ab" in text.splitlines()
    assert 'SUMMARY:Lunch" (cancelled)' in _unfolded(ics) and "LOCATION:Here" in _unfolded(ics)
    assert not set("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069") & set(text + ics)
    assert whole["events"][0]["title"].endswith("\u202e"), "the .json has it as it is"


def test_the_calendar_file_says_that_they_had_left(db, people, codes):
    left, silent = _event(db, people.otto, people.olga), _event(db, people.otto, people.olga, at=(AT + DAY,), text="")
    for event in (left, silent):
        _gone(db, event, people.olga, since=AT)
    _event(db, people.olga, at=(AT + 2 * DAY,), text="")
    _out, archive = _export(db, people, _covers(db, people, people.olga), whose=[people.olga])
    said = [line for line in _unfolded(_three(archive)[2]) if line.startswith("DESCRIPTION:")]
    until = "DESCRIPTION:olga was in it until 2027-05-03 09:00 UTC"
    assert said == [until + "\\nBring the figures", until]
