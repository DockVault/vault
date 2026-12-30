"""What a case reads of a calendar that a legal hold kept (app/core/case_calendar_access.py): an event deleted, or
changed after its person had left it, is shown as the hold kept it; an event's earlier versions are read on request, as
its notes are; whose versions they are goes by each part of the person's time in the event; an event moved out of the
case's dates is in it by the version that stood within them, and of the event as it is now only where it went. The
kept rows are written here by hand, as the triggers write them on PostgreSQL (tests/test_kept_calendar_pg.py goes the
whole way there)."""
import json
import os
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from test_case_calendar_read import (AT, HOUR, MAY, WORDS, _again, _answer, _case, _event, _month, _seal, _why)
from test_case_events import WHY, _gone
from test_cases import _rows, db, people, settings, told  # noqa: F401

from test_person_card_page import _node

from app.api import compliance_router as cr
from app.core import calendar_format as cf
from app.core import case_calendar_access as cca
from app.core import case_calendar_export as text_of
from app.core import legal_holds as holds
from app.core import models as m
from app.core import owner_access as oa
from app.core import security

pytestmark = pytest.mark.unit

# After everybody here came into the events (test_case_events.THEN), and after olga left one (AT): a hold keeps only
# from its approval on.
KEPT = datetime(2027, 5, 20, 12, 0)


def _held_copy(db, kind, id_, number, text, key):  # noqa: F811
    db.add(m.HeldItemKeyCopy(id=uuid.uuid4(), kind=kind, item_id=id_, number=number, holder="server",
                             sealed_key=security.seal_item_key(key, text, kind=kind, item_id=id_, number=number,
                                                               holder="server"),
                             kept_at=KEPT, kept_reason="replaced"))


def _version(db, event, revision, *, at=(AT,), kept_at=KEPT, why="replaced", people=None, readers_="server",
             visible=True, **words):
    """What a hold kept of ``event`` as it stood at ``revision`` until ``kept_at``: its row, its times and people
    then, and the copy of the key to its text."""
    key = os.urandom(32)
    said = {**WORDS, "times": [[cf.seconds(t), cf.seconds(t + HOUR), 0] for t in at], "people_visible": visible,
            **words}
    text = _seal("event", said, key, event.made_by, event.id, revision, 1 if readers_ == "server" else 0)
    db.add(m.HeldCalendarEvent(
        id=event.id, revision=revision, organiser_id=event.organiser_id, made_by=event.made_by, readers=readers_,
        sealed_text=text, text_sha384="0" * 96, state="planned", all_day=False, people_visible=visible,
        month_from=at[0].year * 100 + at[0].month, month_to=at[-1].year * 100 + at[-1].month, open_since=1,
        changed_at=kept_at - HOUR, kept_at=kept_at, kept_reason=why))
    db.add_all([m.HeldCalendarTime(event_id=event.id, revision=revision, starts_at=t, ends_at=t + HOUR, what=0,
                                   kept_at=kept_at, kept_reason=why) for t in at])
    came = {p.user_id: p.added_at for p in db.query(m.CalendarPerson).filter_by(event_id=event.id)}
    who = people if people is not None else list(came)
    db.add_all([m.HeldCalendarPerson(event_id=event.id, user_id=u, revision=revision, added_at=came.get(
        u, KEPT - timedelta(days=30)), kept_at=kept_at, kept_reason=why) for u in who])
    if readers_ == "server":
        _held_copy(db, "event", event.id, revision, text, key)
    db.commit()


def _now(db, event, revision, *, at=(AT,), **words):
    """``event`` saved again: a new revision, its text and times, and the live copy of its key."""
    key = os.urandom(32)
    said = {**WORDS, "times": [[cf.seconds(t), cf.seconds(t + HOUR), 0] for t in at], **words}
    text = _seal("event", said, key, event.made_by, event.id, revision, 1)
    event.revision, event.sealed_text = revision, text
    event.month_from, event.month_to = at[0].year * 100 + at[0].month, at[-1].year * 100 + at[-1].month
    db.query(m.CalendarTime).filter_by(event_id=event.id).delete()
    db.query(m.ItemKeyCopy).filter_by(kind="event", item_id=event.id).delete()
    db.add_all([m.CalendarTime(event_id=event.id, starts_at=t, ends_at=t + HOUR, what=0) for t in at])
    db.add(m.ItemKeyCopy(kind="event", item_id=event.id, number=revision, holder="server",
                         sealed_key=security.seal_item_key(key, text, kind="event", item_id=event.id, number=revision,
                                                           holder="server")))
    db.commit()


def _deleted(db, event, *, at=KEPT, times=(AT,)):
    """``event`` deleted under a hold: the version kept then, with the answers that stood (kept by the same statement,
    so at the same moment), and the live rows gone."""
    _version(db, event, event.revision, at=times, kept_at=at, why="deleted", title="Budget")
    for a in db.query(m.CalendarAnswer).filter_by(event_id=event.id):
        db.add(m.HeldCalendarAnswer(**{c.name: getattr(a, c.name) for c in m.CalendarAnswer.__table__.columns},
                                    kept_at=at, kept_reason="deleted"))
        for c in db.query(m.ItemKeyCopy).filter_by(kind="answer", item_id=a.id):
            db.add(m.HeldItemKeyCopy(id=uuid.uuid4(), kind="answer", item_id=a.id, number=c.number, holder="server",
                                     sealed_key=c.sealed_key, kept_at=at, kept_reason="deleted"))
    for p in db.query(m.CalendarPastPerson).filter_by(event_id=event.id):
        db.add(m.HeldCalendarPastPerson(**{c.name: getattr(p, c.name) for c in m.CalendarPastPerson.__table__.columns},
                                        kept_at=at, kept_reason="deleted"))
    for table in (m.CalendarAnswer, m.CalendarTime, m.CalendarPerson, m.CalendarPastPerson):
        db.query(table).filter_by(event_id=event.id).delete()
    db.query(m.ItemKeyCopy).filter_by(item_id=event.id).delete()
    db.query(m.CalendarEvent).filter_by(id=event.id).delete()
    db.commit()


def _parts(db, case, event, person, *parts):
    """The case's record of ``person`` in ``event``, as the triggers would have written it: (since, until, first, last)
    for each time they were in it."""
    db.query(m.ComplianceCaseEvent).filter_by(case_id=case.id, event_id=event.id, through_id=person.id).delete()
    db.add_all([m.ComplianceCaseEvent(case_id=case.id, event_id=event.id, through_id=person.id, since=since,
                                      until=until, first_revision=first, last_revision=last)
                for since, until, first, last in parts])
    db.commit()


def _said(event, username="olga"):
    """What the export's text says first of ``event``: its line, the one of what became of it (None: none), and its
    entries in the calendar file."""
    head, _id, *rest = text_of.event_text({**event, "notes": []}, username).splitlines()
    kept = [line for line in rest if "legal hold" in line]
    return head, *(kept or [None]), "".join(text_of.ics(event, KEPT, username))


def _viewed(db):
    return _rows(db, "case_calendar_viewed")[-1].details


# --------------------------------------------------------------------------- deleted, and changed after they left

def test_an_event_deleted_under_a_hold_is_shown_as_the_hold_kept_it(db, people):  # noqa: F811
    """Its people and their answers as they stood when it went, its text by the copy the hold kept, and when it went.
    Mutations: the kept version not looked for (counted as before), no removal, its answers left out: caught."""
    event = _event(db, people.otto, people.olga, people.bob)
    _answer(db, event, people.bob, "maybe", text="I may be late")
    case = _case(db, people, people.olga, people.otto)
    _deleted(db, event)
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["title"], shown["removed_at"], shown["removed_why"]) == ("Budget", KEPT.isoformat() + "Z", "deleted")
    assert {p["username"]: [a["answer"] for a in p["answers"]] for p in shown["people"]} == {
        "otto": [], "olga": [], "bob": ["maybe"]}
    assert shown["moved"] is None and shown["left_at"] is None and shown["kept_notes"] == 0, "bob's note is his own"
    assert _viewed(db)["kept_version_ids"] == [str(event.id)]
    (calendar,) = [c for c in cca.listing(db, case.id, people.uma)["calendars"] if c["username"] == "olga"]
    assert (calendar["events"], calendar["deleted"], calendar["months"]) == (1, 0, [[MAY, 1]])
    # Today's answers are none: the notes the hold kept come by earlier(), to the organiser.
    assert _why(cca.notes, db, case.id, people.uma, people.otto.id, event.id) == cca.NO_SUCH_EVENT
    (his,) = _month(db, case, people, people.otto)["events"]
    assert his["kept_notes"] == 1 and his["earlier_count"] == 0
    out = cca.earlier(db, case.id, people.uma, people.otto.id, event.id)
    (note,) = out["notes"]
    assert (note["username"], note["text"], note["removed_why"]) == ("bob", "I may be late", "deleted")
    assert out["earlier"] == [] and out["more"] is None


def test_somebody_who_left_before_the_deletion_is_not_in_the_deleted_event(db, people):  # noqa: F811
    """A hold keeps their place when they leave, at the event's revision then: they are not in it at its end. Mutation:
    everybody kept of the revision, whenever: caught."""
    event = _event(db, people.otto, people.olga, people.bob)
    case = _case(db, people, people.olga)
    db.add(m.HeldCalendarPerson(event_id=event.id, user_id=people.bob.id, revision=1,
                                added_at=KEPT - timedelta(days=30),
                                kept_at=KEPT - timedelta(days=1), kept_reason="deleted"))
    db.query(m.CalendarPerson).filter_by(event_id=event.id, user_id=people.bob.id).delete()
    db.commit()
    _deleted(db, event)
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert sorted(p["username"] for p in shown["people"]) == ["olga", "otto"]


def test_who_had_left_a_deleted_event_and_when_is_told_in_its_organisers_calendar(db, people):  # noqa: F811
    """As the event's own page tells it: to its organiser alone. Mutation: told to everybody in it: caught."""
    event = _event(db, people.otto, people.olga, people.bob, people.carl)
    case = _case(db, people, people.olga, people.otto)
    _gone(db, event, people.bob, since=KEPT - timedelta(days=2))
    _gone(db, event, people.carl, since=KEPT - timedelta(days=1), left=False)
    _deleted(db, event)
    (his,), (hers,) = (_month(db, case, people, who)["events"] for who in (people.otto, people.olga))
    assert his["had_left"] == [
        {"id": str(people.bob.id), "username": "bob", "at": "2027-05-18T12:00:00Z", "taken_out": False},
        {"id": str(people.carl.id), "username": "carl", "at": "2027-05-19T12:00:00Z", "taken_out": True}]
    assert hers["had_left"] is None and "carl" not in json.dumps(hers)
    said = text_of.event_text({**his, "notes": []}, "otto").splitlines()
    assert [line for line in said if line.startswith("    had ")] == [
        "    had left it: bob, 2027-05-18 12:00 UTC", "    had been taken out of it: carl, 2027-05-19 12:00 UTC"]


def test_an_event_changed_after_they_left_is_shown_as_the_version_they_saw(db, people):  # noqa: F811
    """Not the text that came later: the one that stood when they went, as the hold kept it, and nobody else in it; and
    that it was changed since, and when. Mutations: the version chosen by the latest kept, not theirs, or no word of
    the change: caught."""
    event = _event(db, people.otto, people.olga, title="Budget")
    _gone(db, event, people.olga, since=AT)
    case = _case(db, people, people.olga)
    _version(db, event, 1, title="Budget")
    _now(db, event, 2, title="Budget, moved to Friday")
    _version(db, event, 2, kept_at=KEPT + HOUR, title="Budget, moved to Friday")
    _now(db, event, 3, title="Budget, cancelled")
    db.query(m.ComplianceCaseEvent).filter_by(event_id=event.id).update({"times_kept_at": KEPT})
    db.commit()
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert shown["title"] == "Budget" and shown["left_at"] == AT.isoformat() + "Z"
    assert shown["changed_after"] == {"at": KEPT.isoformat() + "Z"}
    head, kept, ics = _said(shown)
    assert head.endswith('"Budget" (olga was in it until 2027-05-03 09:00 UTC, changed since: 2027-05-20 12:00 UTC)')
    assert kept == "    Shown as the last version that olga saw and the legal hold kept."
    assert "olga was in it until 2027-05-03 09:00 UTC\\, changed since: 2027-05-20 12:00 UTC" in "".join(
        line.lstrip(" ") if n else line for n, line in enumerate(ics.split("\r\n")))
    assert shown["people"] is None and shown["people_why"] == "left" and shown["earlier_count"] == 0
    assert "moved to Friday" not in json.dumps(shown) and "Budget, cancelled" not in json.dumps(shown)
    (calendar,) = cca.listing(db, case.id, people.uma)["calendars"]
    assert (calendar["events"], calendar["changed"]) == (1, 0)


def test_a_case_finds_what_a_hold_placed_before_it_kept_of_a_deleted_event(db, people):  # noqa: F811
    """A hold is placed on olga's calendar, an event of it is deleted, and only then the case is approved: the event is
    on the page as the hold last kept it, with its mark; of bob, who had left it, what he last saw. An event outside
    the case's dates is in no count, nor is one of somebody the case is not about. Mutations: not looked for (no case
    could read what the hold was placed for), or the dates left aside: caught."""
    vault = people.v1
    holds.place_hold_only(db, people.carl, [vault.id], calendars=[
        {"kind": "person_events", "target_id": p.id} for p in (people.olga, people.bob)], **WHY)
    db.commit()
    in_april = (datetime(2027, 4, 2, 9),)
    event, others = _event(db, people.otto, people.olga, people.bob), _event(db, people.otto)
    april = _event(db, people.otto, people.olga, at=in_april)
    # The triggers cover the events that come after the hold; by hand here.
    db.add_all([m.ComplianceCaseEvent(case_id=db.query(m.LegalHoldVault.case_id).scalar(), event_id=e.id,
                                      through_id=people.olga.id, since=KEPT - timedelta(days=30), until=KEPT)
                for e in (event, april, others)])
    _gone(db, event, people.bob, since=KEPT - timedelta(days=1), key_revision=1)
    event.changed_at = KEPT - timedelta(days=3)
    for one, times in ((event, (AT,)), (april, in_april), (others, (AT,))):
        _deleted(db, one, times=times)
    case = _case(db, people, people.olga, people.bob, files_from=datetime(2027, 5, 1), files_to=datetime(2027, 5, 31))
    (approved,) = _rows(db, "case_approved")
    assert approved.details["events"] == 1
    (hers,), (his,) = (_month(db, case, people, who)["events"] for who in (people.olga, people.bob))
    head, kept, _ics = _said(hers)
    assert head.endswith('"Budget" (deleted)')
    assert kept == "    Deleted 2027-05-20 12:00 UTC. Shown as the legal hold last kept it."
    assert his["left_at"] == "2027-05-19T12:00:00Z" and his["removed_at"] == KEPT.isoformat() + "Z"
    listed = {c["username"]: c for c in cca.listing(db, case.id, people.uma)["calendars"]}
    assert {who: [c[k] for k in ("events", "changed", "deleted", "unknown")] for who, c in listed.items()} == {
        "olga": [1, 0, 0, 0], "bob": [1, 0, 0, 0]}


# --------------------------------------------------------------------------- earlier versions

def test_earlier_versions_are_counted_on_the_page_and_read_on_request(db, people, monkeypatch):  # noqa: F811
    """The month's page says how many; each is read by a request of its own, recorded and counted as a month is, the
    oldest first, each with its own people and whether it showed them. Mutations: the earlier versions opened with the
    page, or the newest first, or with today's people_visible: caught."""
    event = _event(db, people.otto, people.olga, people.bob)
    case = _case(db, people, people.olga)
    _version(db, event, 1, title="First", place="Room 1", visible=False)
    _now(db, event, 2, title="Second")
    _version(db, event, 2, kept_at=KEPT + HOUR, title="Second", place="Room 2", people=[people.otto.id, people.olga.id])
    _now(db, event, 3, title="Third")
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["title"], shown["earlier_count"], shown["removed_why"]) == ("Third", 2, None)
    assert "First" not in json.dumps(shown) and "earlier" not in _viewed(db)
    opened_before = len(_rows(db, "item_copies_opened"))
    out = cca.earlier(db, case.id, people.uma, people.olga.id, event.id)
    assert [(v["revision"], v["title"], v["place"]) for v in out["earlier"]] == [(1, "First", "Room 1"),
                                                                                 (2, "Second", "Room 2")]
    first, second = out["earlier"]
    assert first["people"] is None and first["people_why"] == "hidden", "that version did not show them"
    assert sorted(p["username"] for p in second["people"]) == ["olga", "otto"], "its own people, not bob"
    assert first["until"] == KEPT.isoformat() + "Z" and second["times"] == [[cf.seconds(AT), cf.seconds(AT + HOUR), 0]]
    said = _viewed(db)
    assert (said["events"], said["earlier"], said["item_ids"], said["kept_version_ids"]) == (
        1, 2, [str(event.id)], [str(event.id)])
    (opened,) = _rows(db, "item_copies_opened")[opened_before:]
    assert (opened.details["count"], opened.details["kept"]) == (2, 2)
    monkeypatch.setattr(cca, "EARLIER_PAGE", 1)
    page1 = cca.earlier(db, case.id, people.uma, people.olga.id, event.id)
    page2 = cca.earlier(db, case.id, people.uma, people.olga.id, event.id, offset=page1["more"])
    assert [v["revision"] for v in page1["earlier"] + page2["earlier"]] == [1, 2] and page2["more"] is None


def test_a_page_does_not_load_the_texts_of_earlier_versions(db, people, monkeypatch):  # noqa: F811
    """It counts them; a hold may have kept thousands of one event, each with a text of its own. Mutation: they are
    loaded with the page: caught."""
    event = _event(db, people.otto, people.olga)
    case = _case(db, people, people.olga)
    for n in range(1, 6):
        _version(db, event, n, kept_at=KEPT + n * HOUR)
    _now(db, event, 6)
    loaded, was = [], cca._versions
    monkeypatch.setattr(cca, "_versions", lambda db, events: loaded.append(was(db, events)) or was(db, events))
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert shown["earlier_count"] == 5 and [len(rows) for rows in loaded] == [0]


def test_without_a_hold_nothing_is_earlier_and_nothing_is_recorded_for_it(db, people):  # noqa: F811
    event = _event(db, people.olga)
    case = _case(db, people, people.olga)
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["earlier_count"], shown["kept_notes"], shown["removed_at"], shown["moved"]) == (0, 0, None, None)
    assert "earlier" not in _viewed(db) and "kept_version_ids" not in _viewed(db)
    before = len(_rows(db, "case_calendar_viewed"))
    assert cca.earlier(db, case.id, people.uma, people.olga.id, event.id) == {"earlier": [], "notes": [], "more": None}
    assert len(_rows(db, "case_calendar_viewed")) == before


# --------------------------------------------------------------------------- whose versions

def test_whose_versions_go_by_each_part_of_their_time_in_it(db, people):  # noqa: F811
    """Somebody who left and came back: what stood while they were away was never theirs. Mutation: the part taken
    from the lowest revision to the highest: caught."""
    event = _event(db, people.otto, people.olga)
    case = _case(db, people, people.olga)
    for revision, title in ((1, "Hers once"), (2, "While she was away"), (3, "Hers again")):
        _version(db, event, revision, kept_at=KEPT + revision * HOUR, title=title)
    _now(db, event, 4, title="Now")
    _parts(db, case, event, people.olga, (KEPT - timedelta(days=1), KEPT + HOUR, 1, 1),
           (KEPT + 2 * HOUR, None, 3, None))
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert shown["title"] == "Now" and shown["earlier_count"] == 2
    out = cca.earlier(db, case.id, people.uma, people.olga.id, event.id)
    assert [v["title"] for v in out["earlier"]] == ["Hers once", "Hers again"]


def test_an_event_moved_out_and_then_deleted_under_a_hold_says_both(db, people):  # noqa: F811
    """Nothing of it is left to ask where it went: the last version the hold kept says it. Mutation: no word of the
    move for an event that is gone: caught."""
    event = _event(db, people.otto, people.olga, title="Budget")
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 1), files_to=datetime(2027, 5, 31))
    _version(db, event, 1, title="Budget")
    july = datetime(2027, 7, 6, 9)
    _now(db, event, 2, at=(july,), title="Budget, in July")
    _version(db, event, 2, at=(july,), kept_at=KEPT + HOUR, why="deleted", title="Budget, in July")
    for table in (m.CalendarTime, m.CalendarPerson):
        db.query(table).filter_by(event_id=event.id).delete()
    db.query(m.ItemKeyCopy).filter_by(item_id=event.id).delete()
    db.query(m.CalendarEvent).filter_by(id=event.id).delete()
    db.commit()
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["title"], shown["removed_why"], shown["removed_at"]) == (
        "Budget", "deleted", (KEPT + HOUR).isoformat() + "Z")
    assert shown["moved_since"]["times"] == [[cf.seconds(july), cf.seconds(july + HOUR), 0]]
    assert "July" not in json.dumps(shown)
    head, kept, ics = _said(shown)
    assert head.endswith('"Budget" (deleted) (moved out of the case\'s dates)') and ics == ""
    assert kept == ("    Deleted 2027-05-20 13:00 UTC. Moved out of the case's dates 2027-05-20 12:00 UTC, to "
                    "2027-07-06 09:00 to 10:00 UTC. Shown as the legal hold last kept it within them.")


def test_who_was_in_an_earlier_version_is_not_told_of_an_event_they_left(db, people):  # noqa: F811
    """As the event's own entry does not tell it. Mutation: the people of the earlier version named: caught."""
    event = _event(db, people.otto, people.olga, people.bob)
    _gone(db, event, people.olga, since=AT)
    case = _case(db, people, people.olga)
    db.query(m.ComplianceCaseEvent).filter_by(event_id=event.id, through_id=people.olga.id).update({"last_revision": 2})
    db.commit()
    _version(db, event, 1, title="First")
    _version(db, event, 2, kept_at=KEPT + HOUR, title="Second")
    _now(db, event, 3, title="Third")
    (first,) = cca.earlier(db, case.id, people.uma, people.olga.id, event.id)["earlier"]
    assert (first["title"], first["people"], first["people_why"]) == ("First", None, "left")


def test_a_part_whose_last_revision_is_not_known_shows_none(db, people):  # noqa: F811
    event = _event(db, people.otto, people.olga)
    case = _case(db, people, people.olga)
    _version(db, event, 1, title="Budget")
    _now(db, event, 2, title="Later")
    _parts(db, case, event, people.olga, (KEPT - timedelta(days=1), KEPT - HOUR, None, 0))
    assert _month(db, case, people, people.olga)["events"] == []
    assert cca.listing(db, case.id, people.uma)["calendars"][0]["changed"] == 1


def test_a_version_that_went_before_they_came_in_is_not_theirs(db, people):  # noqa: F811
    """Where the first revision of their part is not known, a version counts only where it still stood after they
    came in. Mutation: the time left out: caught."""
    event = _event(db, people.otto, people.olga)
    case = _case(db, people, people.olga)
    _version(db, event, 1, kept_at=KEPT - timedelta(days=5), title="Before her")
    _version(db, event, 2, kept_at=KEPT + HOUR, title="Hers")
    _now(db, event, 3, title="Now")
    _parts(db, case, event, people.olga, (KEPT - timedelta(days=2), None, None, None))
    out = cca.earlier(db, case.id, people.uma, people.olga.id, event.id)
    assert [v["title"] for v in out["earlier"]] == ["Hers"]


def test_where_the_record_knows_their_first_revision_it_goes_by_that_and_not_by_the_clock(db, people):  # noqa: F811
    """When they came in is the vault's clock and when a version went is the database's: a moment apart, a version
    from before them could seem to have stood after. The revision they came in at says it. Mutation: the first
    revision not looked at: caught."""
    event = _event(db, people.otto, people.olga)
    case = _case(db, people, people.olga)
    _version(db, event, 1, kept_at=KEPT + HOUR, title="Before her")
    _version(db, event, 2, kept_at=KEPT + 2 * HOUR, title="Hers")
    _now(db, event, 3, title="Now")
    _parts(db, case, event, people.olga, (KEPT, None, 2, None))
    out = cca.earlier(db, case.id, people.uma, people.olga.id, event.id)
    assert [v["title"] for v in out["earlier"]] == ["Hers"]


# --------------------------------------------------------------------------- the case's dates

def test_an_event_moved_out_of_the_dates_is_in_the_case_by_the_version_within_them(db, people):  # noqa: F811
    """Shown as it was in May; of the event now only where it went and since when, its text never opened, its answers
    never read; the list counts it as moved; the record says it counts by a kept version, and so does the person's page.
    Mutations: the present event opened, or the event dropped from the case, or the record without it: caught."""
    event = _event(db, people.otto, people.olga, title="Budget")
    _answer(db, event, people.olga, "yes", text="Count me in")
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 1), files_to=datetime(2027, 5, 31))
    _version(db, event, 1, title="Budget", place="Room 4")
    july = datetime(2027, 7, 6, 9)
    _now(db, event, 2, at=(july,), title="Budget, in July", place="The roof")
    (calendar,) = cca.listing(db, case.id, people.uma)["calendars"]
    assert calendar["months"] == [[MAY, 1]] and calendar["events"] == 1 and calendar["moved"] == 1
    opened_before = len(_rows(db, "item_copies_opened"))
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["title"], shown["place"]) == ("Budget", "Room 4")
    assert shown["moved"] is None and shown["kept_version"] is True
    assert shown["moved_since"] == {"at": KEPT.isoformat() + "Z", "months": [202707, 202707], "all_day": False,
                                    "times": [[cf.seconds(july), cf.seconds(july + HOUR), 0]]}
    assert "July" not in json.dumps(shown) and "roof" not in json.dumps(shown)
    head, kept, ics = _said(shown)
    assert head.endswith('"Budget" (moved out of the case\'s dates)') and ics == ""
    assert kept == ("    Moved out of the case's dates 2027-05-20 12:00 UTC, to 2027-07-06 09:00 to 10:00 UTC. "
                    "Shown as the legal hold last kept it within them.")
    assert [p["answers"] for p in shown["people"]] == [None, None], "what stood beside it then is not known"
    (opened,) = _rows(db, "item_copies_opened")[opened_before:]
    assert opened.details["kept"] == 1 and opened.details["count"] == 1, "the kept copy alone"
    assert _viewed(db)["kept_version_ids"] == [str(event.id)]
    assert _why(cca.notes, db, case.id, people.uma, people.olga.id, event.id) == cca.NO_SUCH_EVENT
    assert _month(db, case, people, people.olga, 202707)["events"] == []
    (read,) = oa.page(db, people.olga)["cases"][0]["calendar_read"][:1]
    assert (read["events"], read["kept"]) == (1, 1)


def test_an_event_whose_present_times_fall_inside_is_shown_as_it_is_with_the_earlier_within_the_dates_beside(
        db, people):  # noqa: F811
    """Beside it only the earlier versions that take place within the case's dates: the approver allowed those dates
    and nothing else. Mutation: the version of April beside it as well: caught."""
    april = datetime(2027, 4, 2, 9)
    event = _event(db, people.otto, people.olga, at=(april,), title="In April")
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 1), files_to=datetime(2027, 5, 31))
    _version(db, event, 1, at=(april,), title="In April", kept_at=KEPT)
    _version(db, event, 2, title="First in May", kept_at=KEPT + HOUR)
    _now(db, event, 3, title="Moved into May")
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["title"], shown["moved"], shown["moved_since"], shown["earlier_count"]) == (
        "Moved into May", None, None, 1)
    assert "kept_version_ids" not in _viewed(db)
    out = cca.earlier(db, case.id, people.uma, people.olga.id, event.id)
    assert [v["title"] for v in out["earlier"]] == ["First in May"]


def test_an_event_deleted_after_the_hold_was_released_says_that_it_is_gone(db, people):  # noqa: F811
    """The hold kept its first version, was released, and the event was deleted before the purge: what is shown is that
    version, and the event is said to be deleted, when the record of who was in it ended. Mutation: nothing said, as if
    the event stood: caught."""
    event = _event(db, people.otto, people.olga, title="Budget")
    case = _case(db, people, people.olga)
    _version(db, event, 1, title="Budget")
    _now(db, event, 2, title="Budget, the second text")
    gone = KEPT + timedelta(days=2)
    db.query(m.ComplianceCaseEvent).filter_by(event_id=event.id).update({"until": gone, "last_revision": None})
    for table in (m.CalendarTime, m.CalendarPerson):
        db.query(table).filter_by(event_id=event.id).delete()
    db.query(m.CalendarEvent).filter_by(id=event.id).delete()
    db.commit()
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["title"], shown["removed_why"], shown["removed_at"]) == ("Budget", "deleted", gone.isoformat() + "Z")
    assert _said(shown) == ("[2027-05-03 09:00 to 10:00 UTC] \"Budget\" (deleted)",
                            "    Deleted 2027-05-22 12:00 UTC. Shown as the legal hold last kept it.", "")


def test_an_event_moved_out_after_the_hold_was_released_says_when_it_moved(db, people):  # noqa: F811
    """Not when the last version the hold kept was replaced. Mutation: the kept version's moment: caught."""
    event = _event(db, people.otto, people.olga, title="Budget")
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 1), files_to=datetime(2027, 5, 31))
    _version(db, event, 1, title="Budget")
    moved = KEPT + timedelta(days=3)
    db.add(m.ComplianceCaseEventTime(case_id=case.id, through_id=people.olga.id, event_id=event.id, starts_at=AT,
                                     ends_at=AT + HOUR, told=True, all_day=False, gone_at=moved))
    _now(db, event, 3, at=(datetime(2027, 7, 6, 9),), title="Budget, in July")
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert shown["moved_since"]["at"] == moved.isoformat() + "Z" and shown["removed_why"] is None


# --------------------------------------------------------------------------- pages, and the route

def test_a_page_counts_the_version_it_shows_and_not_what_the_hold_kept_beside(db, people, monkeypatch):  # noqa: F811
    """A page is as large as what it reads: of a kept version its times, people and text, and of thousands beside an
    event nothing. Mutations: the version shown not counted, or every one the hold kept: caught."""
    one, two = _event(db, people.olga), _event(db, people.olga, at=(AT + HOUR,))
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 1), files_to=datetime(2027, 5, 31))
    for revision in (1, 2, 3):
        _version(db, one, revision, kept_at=KEPT + revision * HOUR)
    _now(db, one, 4)
    monkeypatch.setattr(cca, "ROWS_AT_ONCE", 4)
    assert len(_month(db, case, people, people.olga)["events"]) == 2, "a time and a person of each"
    _version(db, one, 4, at=(AT, AT + 2 * HOUR), kept_at=KEPT + 4 * HOUR)
    _now(db, one, 5, at=(datetime(2027, 7, 6, 9),))
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert shown["id"] == str(one.id) and shown["kept_version"], "with it two times and a person more"
    monkeypatch.setattr(cca, "ROWS_AT_ONCE", 1000)
    monkeypatch.setattr(cca, "PAGE_BYTES", len(two.sealed_text) + 10)
    assert len(_month(db, case, people, people.olga)["events"]) == 1, "its text counts"


def test_the_notes_a_hold_kept_come_on_a_page_after_the_last_version(db, people, monkeypatch):  # noqa: F811
    """What the hold kept beside an event is one list, its versions and then its notes, read a page at a time: each
    once, whatever a page holds, and a page never of both, since the keys of one kind are opened at a time. Mutations:
    the last page of versions filled with notes, the notes begun again on each page: caught."""
    event = _event(db, people.olga, people.otto)
    case = _case(db, people, people.olga)
    for revision in (1, 2, 3):
        _version(db, event, revision, kept_at=KEPT + revision * HOUR, title=f"Version {revision}")
    _now(db, event, 4)
    note = db.get(m.CalendarAnswer, _answer(db, event, people.otto, text="Late"))
    for n in range(3):
        db.add(m.HeldCalendarAnswer(**{c.name: getattr(note, c.name) for c in m.CalendarAnswer.__table__.columns},
                                    kept_at=KEPT + n * HOUR, kept_reason="replaced"))
    db.commit()
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["earlier_count"], shown["kept_notes"]) == (3, 3)

    def paged():
        versions, notes, offset, pages = [], [], 0, []
        while offset is not None:
            got = cca.earlier(db, case.id, people.uma, people.olga.id, event.id, offset=offset)
            versions, notes, offset = versions + got["earlier"], notes + got["notes"], got["more"]
            pages.append((len(got["earlier"]), len(got["notes"])))
        assert [v["revision"] for v in versions] == [1, 2, 3] and [n["text"] for n in notes] == ["Late"] * 3
        assert len({n["removed_at"] for n in notes}) == 3
        return pages
    assert paged() == [(3, 0), (0, 3)]
    monkeypatch.setattr(cca, "EARLIER_PAGE", 2)
    assert paged() == [(2, 0), (1, 0), (0, 2), (0, 1)]


def test_the_route_answers_and_refuses(db, people):  # noqa: F811
    """It answers as the calendar's other long answers do (in their line, never kept by a cache), and refuses an event
    the case does not show."""
    from fastapi import HTTPException
    from _async_run import run_coroutine
    event = _event(db, people.otto, people.olga)
    case = _case(db, people, people.olga)
    _version(db, event, 1, title="Earlier")
    _now(db, event, 2)
    with_ = dict(current_user=people.uma, db=db)
    answer = run_coroutine(cr.case_calendar_earlier(case.id, people.olga.id, event.id, offset=0, **with_))
    assert answer.headers["Cache-Control"] == "no-store"
    assert [v["title"] for v in json.loads(answer.body)["earlier"]] == ["Earlier"]
    with pytest.raises(HTTPException) as refused:
        run_coroutine(cr.case_calendar_earlier(case.id, people.olga.id, uuid.uuid4(), offset=0, **with_))
    assert refused.value.status_code == 404


def test_an_earlier_version_that_turns_out_to_be_outside_the_dates_is_shown_without_its_words(db, people):  # noqa: F811
    """The vault was told the month alone and the case covers part of it: only the text says when, as for an event. On
    the page, and in what an export reads. Nor who was in it. Mutations: told as any other, and its people told all the
    same: caught."""
    event = _event(db, people.olga, at=(datetime(2027, 5, 10, 9),))
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 9), files_to=datetime(2027, 5, 15))
    for n, day in enumerate((11, 20)):
        _version(db, event, n + 1, at=(datetime(2027, 5, day, 9),), kept_at=KEPT + n * HOUR, title=f"The {day}")
    db.query(m.HeldCalendarTime).delete()
    _now(db, event, 3, at=(datetime(2027, 5, 10, 9),))
    page = cca.earlier(db, case.id, people.uma, people.olga.id, event.id)["earlier"]
    assert page == _beside(db, case, people, people.olga, event, 10)
    assert [(v["title"], v["why"], len(v["times"])) for v in page] == [("The 11", None, 1), (None, cca.OUTSIDE, 0)]
    assert "The 20" not in json.dumps(page)
    assert [(v["people"] is None, v["state"]) for v in page] == [(False, "planned"), (True, None)]


# --------------------------------------------------------------------------- outside the dates, once it is open

def _days(*days):
    return tuple(datetime(2027, 5, day, 9) for day in days)


def _months_alone(db, event):
    """The vault is told only the months of ``event`` and of each version kept: its text says when it is."""
    for table in (m.CalendarTime, m.HeldCalendarTime):
        db.query(table).filter_by(event_id=event.id).delete()
    db.commit()


NOT_SAID = "so what it says, who is in it and what was written with the answers are not in this export. "
THEY_FOLLOW = ("A legal hold kept 2 earlier versions of it that may lie within the dates: they follow, and one that "
               "lies outside them is without its words.")


@pytest.mark.parametrize("became, says, more", (
    ("stands", "It now takes place outside the case's dates, ", {}),
    ("deleted", "Deleted 2027-05-20 14:00 UTC. The last version that a legal hold kept took place outside the case's "
                "dates, ", {"removed_at": "2027-05-20T14:00:00Z", "removed_why": "deleted", "kept_version": True}),
    ("left", "The last version that olga saw and a legal hold kept took place outside the case's dates, ",
     {"left_at": "2027-05-20T14:00:00Z", "changed_after": {"at": None}, "kept_version": True})))
def test_an_event_found_outside_the_dates_stays_in_the_list_for_the_earlier_versions_kept_of_it(  # noqa: F811
        db, people, became, says, more):
    """The vault was told its month alone: whether an earlier version lies within the dates nobody knows before it is
    open. The entry says that it takes place outside them and how many were kept, and nothing else of it; opened, the
    version within the dates is told whole, and by whom, and the other one without. Nor what was written with its
    answers. Mutations: only counted, as where nothing was kept; its people, its organiser or its words told; counted
    among those left out too: caught."""
    event, last = _event(db, people.otto, people.olga, people.bob, at=_days(10)), KEPT + 2 * HOUR
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 9), files_to=datetime(2027, 5, 15))
    for n, day in enumerate((10, 20)):
        _version(db, event, n + 1, at=_days(day), kept_at=KEPT + n * HOUR, title=f"The {day}")
    _now(db, event, 3, at=_days(22), title="The 22")
    _answer(db, event, people.olga, text="On the 22nd then", revision=3)
    if became == "deleted":
        _deleted(db, event, at=last, times=_days(22))
    elif became == "left":
        _gone(db, event, people.olga, since=last)
        _parts(db, case, event, people.olga, (KEPT - timedelta(days=1), last, 1, 3))
        _version(db, event, 3, at=_days(22), kept_at=last, title="The 22")
        _now(db, event, 4, at=_days(23), title="The 23")
    _months_alone(db, event)
    out = _month(db, case, people, people.olga)
    (shown,) = out["events"]
    assert (out["gone"], out["outside"]) == (0, 0)
    assert {k: v for k, v in shown.items() if v} == {
        "id": str(event.id), "months": [MAY, MAY], "why": cca.OUTSIDE, "people_why": cca.OUTSIDE, "earlier_count": 2,
        **more}
    head, kept, ics = _said(shown)
    assert head.startswith("[2027-05] An event outside the case's dates")
    assert kept == "    " + says + NOT_SAID + THEY_FOLLOW and ics == ""
    assert _why(cca.notes, db, case.id, people.uma, people.olga.id, event.id) == cca.NO_SUCH_EVENT
    page = cca.earlier(db, case.id, people.uma, people.olga.id, event.id)
    assert page["earlier"] == _beside(db, case, people, people.olga, event, 10)
    within, outside = page["earlier"]
    assert (within["title"], within["organiser"]["username"], within["why"]) == ("The 10", "otto", None)
    assert within["people"] is None if became == "left" else len(within["people"]) == 3
    assert {k: v for k, v in outside.items() if v} == {
        "revision": 2, "until": (KEPT + HOUR).isoformat() + "Z", "why": cca.OUTSIDE, "people_why": cca.OUTSIDE,
        **{k: outside[k] for k in ("text_sha384", "text_bytes", "text_revision")}}
    text = [text_of.kept_text("earlier", v, shown) for v in page["earlier"]]
    assert "        organised by: otto" in text[0].splitlines() and "organised" not in text[1]
    assert _viewed(db)["earlier"] == 2 and page["more"] is None and page["notes"] == []
    assert all(words not in json.dumps([out, page]) for words in ("The 2", "22nd"))


@pytest.mark.parametrize("with_times", (False, True))
@pytest.mark.parametrize("became", ("stands", "deleted"))
def test_an_event_found_outside_and_moved_to_another_month_since_says_the_month_of_now(  # noqa: F811
        db, people, became, with_times):
    """On another day of its month, which the vault is not told, then in the next month: the last text that may lie
    within the dates is opened and does not, and the event takes place in June, not in May. Mutation: the months of
    the text that was opened: caught."""
    june = datetime(2027, 6, 10, 9)
    event = _event(db, people.otto, people.olga, at=_days(10))
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 9), files_to=datetime(2027, 5, 15))
    for n, day in enumerate((10, 20)):
        _version(db, event, n + 1, at=_days(day), kept_at=KEPT + n * HOUR, title=f"The {day}")
    _now(db, event, 3, at=(june,), title="In June")
    if became == "deleted":
        _deleted(db, event, at=KEPT + 2 * HOUR, times=(june,))
    _months_alone(db, event)
    if with_times:
        table, more = (m.CalendarTime, {}) if became == "stands" else (
            m.HeldCalendarTime, {"revision": 3, "kept_at": KEPT + 2 * HOUR, "kept_reason": "deleted"})
        db.add(table(event_id=event.id, starts_at=june, ends_at=june + HOUR, what=0, **more))
        db.commit()
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["why"], shown["months"], shown["times"], shown["earlier_count"]) == (cca.OUTSIDE, [202706] * 2, [], 1)
    assert _said(shown)[0].startswith("[2027-06] An event outside the case's dates")
    page = cca.earlier(db, case.id, people.uma, people.olga.id, event.id)
    assert [v["title"] for v in page["earlier"]] == ["The 10"]


@pytest.mark.parametrize("became", ("stands", "deleted", "moved and deleted"))
def test_an_event_found_outside_the_dates_tells_nothing_of_what_it_had(db, people, became):  # noqa: F811
    """One that has everything an entry can say: a series, a vote and its end, who had left it, a change after the
    approval, a move to another month. None of it is told, on the page or in the export's text. Mutations: its series,
    the end of its vote, when it was changed, where it was moved to, or who had left it told, each alone: caught."""
    event = _event(db, people.olga, people.bob, at=_days(10))
    _gone(db, event, people.bob, since=KEPT)
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 9), files_to=datetime(2027, 5, 15))
    late, series, kept_at = case.approved_at + HOUR, uuid.uuid4(), KEPT + 2 * HOUR
    for n, day in enumerate((10, 20)):
        _version(db, event, n + 1, at=_days(day), kept_at=KEPT + n * HOUR, title=f"The {day}")
    moved, gone = became.startswith("moved"), became != "stands"
    last = (datetime(2027, 6, 10, 9),) if moved else _days(22)
    _now(db, event, 3, at=last, title="Later")
    if gone:
        _deleted(db, event, at=kept_at, times=last)
        db.query(m.HeldCalendarEvent).filter_by(id=event.id).update(
            {"series_id": series, "state": "vote", "vote_ends": AT, "changed_at": late})
    else:
        event.series_id, event.replaces, event.changed_at = series, AT, late
        event.state, event.vote_ends = "vote", AT
    _months_alone(db, event)
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert {k: v for k, v in shown.items() if v} == {
        "id": str(event.id), "months": [202706 if moved else MAY] * 2, "why": cca.OUTSIDE, "people_why": cca.OUTSIDE,
        "earlier_count": 1 if moved else 2, **({
            "removed_at": kept_at.isoformat() + "Z", "removed_why": "deleted", "kept_version": True} if gone else {})}
    assert "bob" not in text_of.event_text({**shown, "notes": []}, "olga")


def test_their_own_answer_to_an_event_found_outside_the_dates_is_not_told(db, people):  # noqa: F811
    """One that hides its people tells them their own answer beside it; found outside, not even that. Mutation: told:
    caught."""
    event = _event(db, people.otto, people.olga, at=_days(10), visible=False)
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 9), files_to=datetime(2027, 5, 15))
    _version(db, event, 1, at=_days(10), visible=False)
    _now(db, event, 2, at=_days(20), people_visible=False)
    _answer(db, event, people.olga, "maybe", revision=2)
    _months_alone(db, event)
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["why"], shown["answers"], shown["people"], shown["people_why"]) == (
        cca.OUTSIDE, None, None, cca.OUTSIDE)


def test_an_event_that_they_had_left_and_that_stands_is_not_said_to_be_their_last_version():
    """Shown by no kept version, it is the event as it is, not the last one they saw. Mutation: whether a version was
    kept not asked: caught."""
    entry = {"why": cca.OUTSIDE, "removed_why": None, "moved_since": None, "left_at": "2027-05-20T14:00:00Z",
             "kept_version": False, "earlier_count": 1}
    assert text_of.as_kept(entry, "olga").startswith("It now takes place outside the case's dates")
    assert text_of.as_kept({**entry, "kept_version": True}, "olga").startswith("The last version that olga saw")


def _note_kept(db, event, who, text, revision, *, kept_at=KEPT):
    """A note written to ``event`` as it stood at ``revision``, and written over since: only the hold has it."""
    note = db.get(m.CalendarAnswer, _answer(db, event, who, text=text, revision=revision))
    db.add(m.HeldCalendarAnswer(**{c.name: getattr(note, c.name) for c in m.CalendarAnswer.__table__.columns},
                                kept_at=kept_at, kept_reason="replaced"))
    db.delete(note)
    db.commit()


def _beside(db, case, people, who, event, limit, **notes):  # noqa: F811
    """What an export reads of ``event`` beside the version shown, by itself."""
    read = cca.kept_beside(db, case.id, people.uma, who.id, {event.id: limit}, **notes)
    assert list(read) == [event.id]
    return read[event.id]


def _kept_of(db, people, case, event, who):  # noqa: F811
    """What the entry of ``event`` counts of kept versions and notes, those told, page by page, as (revision or None,
    title or text, why), and the notes as an export reads them. The two are the same."""
    entry = next(e for e in _month(db, case, people, who)["events"] if e["id"] == str(event.id))
    versions, notes, offset = [], [], 0
    while offset is not None:
        got = cca.earlier(db, case.id, people.uma, who.id, event.id, offset=offset)
        versions, notes, offset = versions + got["earlier"], notes + got["notes"], got["more"]
    read = _beside(db, case, people, who, event, 100, notes=True)
    assert [{k: n[k] for k in note} for n, note in zip(read, notes)] == notes and len(read) == len(notes)
    assert (len(versions), len(notes)) == (entry["earlier_count"], entry["kept_notes"])
    return entry, [(v["revision"], v["title"], v["why"]) for v in versions], [(n["text"], n["why"]) for n in notes]


SHORT = dict(files_from=datetime(2027, 5, 9), files_to=datetime(2027, 5, 15))


def test_a_note_kept_of_an_event_found_outside_the_dates_is_told_with_the_version_it_was_written_to(  # noqa: F811
        db, people, monkeypatch):
    """The vault was told the month alone. The note to the version within the dates is told; the one to a kept version
    outside them stands there without its words, who wrote it and the key of it asked for; the one to the event as it
    is now is not even counted, nor is one to a version nobody kept. One that turns out to lie within the dates tells
    those to it too. One of which nothing earlier was kept is only counted, and asked for by its id tells nothing.
    Mutations: no note of an event found outside, as before; every note of it; the version's text not asked when it
    is; the note of now counted in the entry: caught."""
    outside, inside = (_event(db, people.olga, people.otto, at=_days(10), months=[MAY, MAY]) for _ in range(2))
    alone = _event(db, people.olga, at=_days(21), months=[MAY, MAY], title="The 21")
    case = _case(db, people, people.olga, **SHORT)
    for event, last in ((outside, 22), (inside, 14)):
        for n, day in enumerate((10, 20)):
            _version(db, event, n + 2, at=_days(day), kept_at=KEPT + n * HOUR, title=f"The {day}")
        _now(db, event, 4, at=_days(last), title="Now")
        for revision, text in enumerate(("Before the hold", "On the tenth", "On the twentieth", "Of now"), 1):
            _note_kept(db, event, people.otto, text, revision, kept_at=KEPT + revision * HOUR)
        _months_alone(db, event)
    _note_kept(db, alone, people.olga, "Nothing earlier", 1)
    asked, was = [], cca.readers.open_kept_copies
    monkeypatch.setattr(cca.readers, "open_kept_copies", lambda db, items, **kw: asked.append(
        [(i.kind, i.number if i.kind == "event" else str(i.id)) for i in items]) or was(db, items, **kw))
    entry, versions, notes = _kept_of(db, people, case, outside, people.olga)
    assert entry["why"] == cca.OUTSIDE and versions == [(2, "The 10", None), (3, None, cca.OUTSIDE)]
    assert notes == [("On the tenth", None), (None, cca.OUTSIDE)]
    opened = {id_ for items in asked for kind, id_ in items if kind == "answer"}
    texts = {str(a.id): a.revision for a in db.query(m.HeldCalendarAnswer).filter_by(event_id=outside.id)}
    assert {texts[id_] for id_ in opened} == {2}
    page = cca.earlier(db, case.id, people.uma, people.olga.id, outside.id, offset=2)
    assert {k: v for k, v in page["notes"][1].items() if v} == {
        "id": next(id_ for id_, r in texts.items() if r == 3), "why": cca.OUTSIDE, "removed_why": "replaced",
        "removed_at": (KEPT + 3 * HOUR).isoformat() + "Z"}
    said = [text_of.kept_text("notes", n, entry) for n in page["notes"]]
    assert said[0].startswith("    otto wrote (") and said[1] == (
        "    a note (written over 2027-05-20 15:00 UTC, kept by a legal hold): written to an earlier version that took "
        "place outside the case's dates, so what it says and who wrote it are not in this export\n")
    assert text_of.as_kept(entry, "olga").endswith(" The same goes for the notes written to them.")
    entry, versions, notes = _kept_of(db, people, case, inside, people.olga)
    assert (entry["title"], versions) == ("Now", [(2, "The 10", None), (3, None, cca.OUTSIDE)])
    assert notes == [("Before the hold", None), ("On the tenth", None), (None, cca.OUTSIDE), ("Of now", None)]
    assert _month(db, case, people, people.olga)["outside"] == 1
    assert cca.earlier(db, case.id, people.uma, people.olga.id, alone.id)["notes"] == []
    assert _beside(db, case, people, people.olga, alone, 10, notes=True) == []


def test_what_was_kept_beside_several_events_is_read_together_as_each_is_read_alone(  # noqa: F811
        db, people, monkeypatch):
    """An export reads the few versions and notes of many events at once: judged by the version each was written to, of
    its own event, and their keys opened with one record of each kind. Mutations: the notes of one event judged by the
    versions of another, one record for each event, and more than the event says: caught."""
    outside, inside = (_event(db, people.olga, people.otto, at=_days(10), months=[MAY, MAY]) for _ in range(2))
    told, moved, none = (_event(db, people.olga, people.otto, at=_days(day)) for day in (12, 13, 14))
    case = _case(db, people, people.olga, **SHORT)
    # The third version of each was written to on another side of the case's dates.
    for event, days, last in ((outside, (10, 20), 22), (inside, (20, 10), 14)):
        for n, day in enumerate(days):
            _version(db, event, n + 2, at=_days(day), kept_at=KEPT + n * HOUR, title=f"The {day}")
        _now(db, event, 4, at=_days(last), title="Now")
        for revision in (2, 3):
            _note_kept(db, event, people.otto, f"To {revision}", revision, kept_at=KEPT + revision * HOUR)
        _months_alone(db, event)
    for event, day in ((told, 12), (moved, 20)):
        _version(db, event, 1, at=_days(day), title=f"The {day}")
        _now(db, event, 2, at=_days(day), title="Now")
        _note_kept(db, event, people.otto, "To 1", 1)
    events = [e.id for e in (outside, inside, told, moved, none)]
    for notes in (False, True):
        opened = len(_rows(db, "item_copies_opened"))
        read = cca.kept_beside(db, case.id, people.uma, people.olga.id, {id_: 5 for id_ in events}, notes=notes)
        opened, asked = len(_rows(db, "item_copies_opened")) - opened, 3 if notes else 1
        assert list(read) == events and opened == asked, "a note's version is opened first, where only it says when"
        assert read == {id_: cca.kept_beside(db, case.id, people.uma, people.olga.id, {id_: 5}, notes=notes)[id_]
                        for id_ in events}
        said = [[(one["text"] if notes else one["title"], one["why"]) for one in read[id_]] for id_ in events]
        a, b = ("To 2", "To 3") if notes else ("The 10", "The 10")
        assert said == [[(a, None), (None, cca.OUTSIDE)], [(None, cca.OUTSIDE), (b, None)],
                        [("To 1" if notes else "The 12", None)], [], []]
        some = cca.kept_beside(db, case.id, people.uma, people.olga.id, {outside.id: 1, inside.id: 2}, notes=notes)
        assert [len(its) for its in some.values()] == [1, 2]


def test_a_note_written_while_an_event_was_out_of_the_dates_is_not_told_once_it_is_back(db, people):  # noqa: F811
    """The version it was written to is not the case's, though the event is. Mutation: every note of an event that is
    shown as it is told: caught."""
    event = _event(db, people.otto, people.olga)
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 1), files_to=datetime(2027, 5, 31))
    _version(db, event, 1, title="Within")
    _version(db, event, 2, at=(datetime(2027, 7, 5, 9),), kept_at=KEPT + HOUR, title="In July")
    _now(db, event, 3, title="Back")
    for revision, text in enumerate(("Said of May", "Said of July", "Said of it back"), 1):
        _note_kept(db, event, people.olga, text, revision, kept_at=KEPT + revision * HOUR)
    entry, versions, notes = _kept_of(db, people, case, event, people.olga)
    assert (entry["title"], versions) == ("Back", [(1, "Within", None)])
    assert notes == [("Said of May", None), ("Said of it back", None)]


def test_the_pages_of_kept_notes_hold_each_once_where_a_version_must_be_opened_first(db, people, monkeypatch):  # noqa: F811
    """Mutation: the notes outside left out instead of standing there without words, so that a page is short: caught."""
    event = _event(db, people.olga, people.otto, at=_days(10), months=[MAY, MAY])
    case = _case(db, people, people.olga, **SHORT)
    for n, day in enumerate((10, 20, 11)):
        _version(db, event, n + 1, at=_days(day), kept_at=KEPT + n * HOUR, title=f"The {day}")
    _now(db, event, 4, at=_days(22), title="Now")
    for n, revision in enumerate((1, 2, 3, 2, 4, 1)):
        _note_kept(db, event, people.otto, f"Note {n}", revision, kept_at=KEPT + n * HOUR)
    _months_alone(db, event)
    monkeypatch.setattr(cca, "EARLIER_PAGE", 2)
    _entry, _versions, notes = _kept_of(db, people, case, event, people.olga)
    assert notes == [("Note 0", None), (None, cca.OUTSIDE), ("Note 2", None), (None, cca.OUTSIDE), ("Note 5", None)]


def test_a_note_written_after_an_event_was_moved_out_of_the_dates_is_not_told(db, people):  # noqa: F811
    """What is said of the event as it is outside them is not the case's, and a note is no less said than its text.
    Mutation: every note the hold kept told, whenever it was written: caught."""
    event = _event(db, people.otto, people.olga)
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 1), files_to=datetime(2027, 5, 31))
    _version(db, event, 1, title="Within")
    _now(db, event, 2, at=(datetime(2027, 7, 5, 9),), title="In July")
    _note_kept(db, event, people.olga, "Said of May", 1)
    _note_kept(db, event, people.olga, "Said of July", 2, kept_at=KEPT + HOUR)
    entry, versions, notes = _kept_of(db, people, case, event, people.olga)
    assert (entry["title"], entry["moved_since"]["months"], versions) == ("Within", [202707] * 2, [])
    assert notes == [("Said of May", None)]


def test_a_note_that_came_in_while_a_version_was_opened_is_not_told(db, people, monkeypatch):  # noqa: F811
    """Its own version was not asked when it is. Mutation: told where that is not known: caught."""
    event = _event(db, people.olga, people.otto, at=_days(10), months=[MAY, MAY])
    case = _case(db, people, people.olga, **SHORT)
    for n, day in enumerate((10, 20)):
        _version(db, event, n + 1, at=_days(day), kept_at=KEPT + n * HOUR, title=f"The {day}")
    _now(db, event, 3, at=_days(11), title="Now")
    _note_kept(db, event, people.otto, "On the tenth", 1)
    _months_alone(db, event)
    was, done = cca._placed_by_text, []

    def opens(*args):
        texts = was(*args)
        if texts and not done:
            done.append(1)
            _note_kept(db, event, people.otto, "On the twentieth", 2, kept_at=KEPT + 5 * HOUR)
        return texts
    monkeypatch.setattr(cca, "_placed_by_text", opens)
    read = _beside(db, case, people, people.olga, event, 10, notes=True)
    assert done and [(n["text"], n["why"]) for n in read] == [("On the tenth", None), (None, cca.OUTSIDE)]


def _note_goes(db, event, who, *, kept_at, why="deleted"):
    """The note of ``who`` goes from ``event``, and a hold keeps it."""
    note = db.query(m.CalendarAnswer).filter_by(event_id=event.id, user_id=who.id).one()
    db.add(m.HeldCalendarAnswer(**{c.name: getattr(note, c.name) for c in m.CalendarAnswer.__table__.columns},
                                kept_at=kept_at, kept_reason=why))
    db.delete(note)
    db.commit()


def _notes_of(db, people, case, event, who):  # noqa: F811
    """[(whose, the note, when they left)] of the notes a hold kept of ``event``, as the calendar of ``who`` has them,
    and how the export's text says each: the page and the export say the same, and as many as are counted."""
    entry = next(e for e in _month(db, case, people, who)["events"] if e["id"] == str(event.id))
    page = cca.earlier(db, case.id, people.uma, who.id, event.id, offset=entry["earlier_count"])["notes"]
    read = _beside(db, case, people, who, event, 10, notes=True)
    assert read == page and len(page) == entry["kept_notes"]
    return [(n["username"], n["text"], n["left_at"]) for n in page], [
        text_of.kept_text("notes", n, entry) for n in read]


@pytest.mark.parametrize("left", (True, False), ids=("left", "taken out"))
def test_the_notes_of_somebody_who_left_stay_in_the_case_with_the_day_they_left(db, people, left):  # noqa: F811
    """What a person wrote stays in a case that a legal hold keeps it for.
    Their own calendar has their own notes, the organiser's has everybody's, and each says when its writer went.
    Mutations: none of an event they are in no more, everybody's told to who left, no day, the day of who is still in
    it: caught."""
    event, went = _event(db, people.otto, people.olga, people.bob), KEPT + HOUR
    _note_kept(db, event, people.olga, "I may be late", 1)
    _answer(db, event, people.olga, "no", text="I cannot come")
    _note_goes(db, event, people.olga, kept_at=went)
    _note_kept(db, event, people.bob, "Me too", 1, kept_at=KEPT + 2 * HOUR)
    if not left:                        # the organiser's save, which is a new version without her
        _version(db, event, 1, kept_at=went)
        _now(db, event, 2)
    _gone(db, event, people.olga, since=went, left=left)
    case, day = _case(db, people, people.olga, people.otto), went.isoformat() + "Z"
    if not left:
        _parts(db, case, event, people.olga, (AT, went, 1, 1))
    (hers,) = _month(db, case, people, people.olga)["events"]
    assert (hers["title"], hers["left_at"], hers["people"]) == ("Budget", day, None)
    told, said = _notes_of(db, people, case, event, people.olga)
    assert told == [("olga", "I may be late", day), ("olga", "I cannot come", day)]
    assert said[1] == ("    olga wrote (no, deleted 2027-05-20 13:00 UTC, kept by a legal hold, was in it until "
                       "2027-05-20 13:00 UTC): I cannot come\n")
    told, said = _notes_of(db, people, case, event, people.otto)
    assert told == [("olga", "I may be late", day), ("olga", "I cannot come", day), ("bob", "Me too", None)]
    assert ["was in it until" in one for one in said] == [True, True, False]


def test_the_page_says_with_a_kept_note_when_its_writer_left():
    """Mutation: the note as any other: caught."""
    js = (Path(__file__).resolve().parent.parent / "static" / "js" / "compliance.js").read_text(encoding="utf-8")
    says = "const noteGone = " + js.split("    const noteGone = ", 1)[1].split(";\n", 1)[0] + ";"
    got = _node("""{
const when = (iso) => 'on ' + iso;
%s
out([{ removed_why: 'deleted', removed_at: 'Monday', left_at: 'Monday' },
     { removed_why: 'replaced', removed_at: 'Sunday', left_at: null }].map(noteGone));
}""" % says)
    assert got == ["deleted on Monday, was in it until on Monday", "written over on Sunday"]
    shown = js.split("function eventEarlier(", 1)[1].split("\n    }\n", 1)[0]
    assert "gone = noteGone(n)" in shown and "answersText([n], e) + ', ' + gone + '): '" in shown


def test_the_notes_of_who_had_left_a_deleted_or_changed_event_are_told_too(db, people):  # noqa: F811
    """Shown by the version they saw, with their own notes; the organiser's calendar says of a deleted one when they
    went as the hold kept it. Of somebody who came back nothing says that they left. Mutation: asked only of the events
    that are still there: caught."""
    went, saved = KEPT + HOUR, KEPT + 2 * HOUR
    changed, deleted, back = (_event(db, people.otto, people.olga) for _n in range(3))
    for event in (changed, deleted, back):
        _answer(db, event, people.olga, text="Late")
        _note_goes(db, event, people.olga, kept_at=went)
    for event in (changed, deleted):
        _gone(db, event, people.olga, since=went)
    case = _case(db, people, people.olga, people.otto)
    _version(db, changed, 1, kept_at=saved, title="As she saw it")
    _now(db, changed, 2, title="Without her")
    _deleted(db, deleted, at=saved)
    db.query(m.ComplianceCaseEvent).filter_by(event_id=deleted.id, through_id=people.olga.id).update(
        {"last_revision": 1})
    db.commit()
    day = went.isoformat() + "Z"
    shown = {e["id"]: (e["title"], e["left_at"]) for e in _month(db, case, people, people.olga)["events"]}
    assert shown == {str(changed.id): ("As she saw it", day), str(deleted.id): ("Budget", day),
                     str(back.id): ("Budget", None)}
    for event, when in ((changed, day), (deleted, day), (back, None)):
        for who in (people.olga, people.otto):
            assert _notes_of(db, people, case, event, who)[0] == [("olga", "Late", when)], (event.id, who.username)


def test_an_organiser_who_is_gone_has_the_notes_kept_until_then_and_none_after(db, people):  # noqa: F811
    """What was written to an event after somebody was in it no more was never theirs to read. Mutation: every note of
    the version shown: caught."""
    event, went = _event(db, people.otto, people.olga), KEPT + HOUR
    case = _case(db, people, people.otto)
    _version(db, event, 1, kept_at=went + timedelta(minutes=5), title="As he left it")
    _now(db, event, 2, title="Later")
    _parts(db, case, event, people.otto, (AT, went, 1, 1))
    _note_kept(db, event, people.olga, "While he was there", 1)
    _note_kept(db, event, people.olga, "Once he had gone", 1, kept_at=went + timedelta(minutes=5))
    told, _said_ = _notes_of(db, people, case, event, people.otto)
    assert told == [("olga", "While he was there", None)]


def test_the_notes_of_an_event_that_became_one_for_its_people_open_by_the_copies_a_hold_kept(db, people):  # noqa: F811
    """The vault gives up its copies of the keys to the notes when the event becomes one that administrators cannot
    open, and the hold keeps them for the case: they open while the note stands too, not only once it is gone. One
    whose copy nobody kept does not open, and one written since is for its people only. Mutations: only live copies
    asked, the copies of the notes gone not told from the others: caught."""
    event = _event(db, people.otto, people.olga, people.bob, people.uma)
    mine = _answer(db, event, people.olga, text="I may be late")
    lost = _answer(db, event, people.bob, "maybe", text="Not kept")
    case = _case(db, people, people.otto, people.olga)
    copy = db.query(m.ItemKeyCopy).filter_by(kind="answer", item_id=mine).one()
    db.add(m.HeldItemKeyCopy(id=uuid.uuid4(), kind="answer", item_id=mine, number=1, holder="server", event_id=event.id,
                             sealed_key=copy.sealed_key, kept_at=KEPT, kept_reason="replaced"))
    _again(db, event, (AT, AT + HOUR, 0), readers_="nobody", title="For us alone")
    db.query(m.ItemKeyCopy).filter(m.ItemKeyCopy.item_id.in_([mine, lost])).delete()
    db.commit()
    _answer(db, event, people.uma, "no", text="Said since", readers_="nobody", revision=2)

    def told(who):
        (shown,) = _month(db, case, people, who)["events"]
        page = cca.notes(db, case.id, people.uma, who.id, event.id)["notes"]
        ((entry, _text),) = cca.whole(db, case.id, people.uma, who.id, [event.id]).shown
        assert shown["why"] == entry["why"] == cca.PEOPLE_ONLY
        said = {n["username"]: (n["text"], n["why"]) for n in page}
        assert said == {n["username"]: (n["text"], n["why"]) for n in entry["notes"]}
        return said
    assert told(people.olga) == {"olga": ("I may be late", None)}
    assert _rows(db, "item_copies_opened")[-1].details["kept"] == 1, "the record says whose copy opened it"
    assert told(people.otto) == {"olga": ("I may be late", None), "bob": (None, cca.CANNOT_OPEN),
                                 "uma": (None, cca.PEOPLE_ONLY)}
