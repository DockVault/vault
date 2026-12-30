"""How a case's auditor reads the calendars it covers (app/core/case_calendar_access.py): what is shown of an event and
what never is, by which dates, in which month, and that the record comes before anything is opened."""
import json
import os
import uuid
from datetime import datetime, timedelta

import pytest

import calendar_reference as ref
from _async_run import run_coroutine
from test_case_events import _calendars, _event as _bare, _gone
from test_cases import _approve, _ask, _rows, _user, db, people, settings, told  # noqa: F401

from app.api import compliance_router as cr
from app.core import calendar_format as cf
from app.core import case_access as ca
from app.core import case_calendar_access as cca
from app.core import case_context
from app.core import case_events as ce
from app.core import case_rules as rules
from app.core import cases
from app.core import models as m
from app.core import owner_access as oa
from app.core import owner_notices as on
from app.core import readers
from app.core import security

pytestmark = pytest.mark.unit

MAY = 202705
AT = datetime(2027, 5, 3, 9, 0)
HOUR = timedelta(hours=1)
GONE_AT = datetime(2099, 6, 1, 12, 0)       # after any approval here
IN_MAY = dict(files_from=datetime(2027, 5, 1), files_to=datetime(2027, 5, 31, 23, 59, 59))
FAR = (datetime(2036, 1, 1, 9), datetime(2036, 1, 1, 10), 0)
WORDS = dict(title="Budget", text="Bring the figures", place="Room 4", icon="", when=[], times=[], months=None,
             all_day=False, people_visible=True, may_propose=True, state="planned", vote_ends=None, people=None,
             series=None, replaces=None, asked=1, along=None, beside=[])


def _seal(kind, words, key, owner, thing, number, copies):
    block = ref.make_block(kind, ref.spell(words), copies=copies, saved_at=0)
    return ref.seal_text(key, block, str(owner), str(thing), number, blob_id=os.urandom(16), nonce=os.urandom(12))


def _copy(db, kind, id_, number, text, key):  # noqa: F811
    db.add(m.ItemKeyCopy(kind=kind, item_id=id_, number=number, holder="server", sealed_key=security.seal_item_key(
        key, text, kind=kind, item_id=id_, number=number, holder="server")))


def _event(db, organiser, *invited, at=(AT,), long=HOUR, readers_="server", visible=True, copy=True,  # noqa: F811
           months=None, **words):
    """An event sealed as a page seals it, with the server's copy of its key where ``readers_`` says so. ``months``: the
    server is told only those."""
    event = _bare(db, organiser, *invited)
    key, times = os.urandom(32), [[cf.seconds(t), cf.seconds(t + long), 0] for t in at]
    said = {**WORDS, "times": times, "months": months, "people_visible": visible, **words}
    text = _seal("event", said, key, organiser.id, event.id, 1, 1 if readers_ == "server" else 0)
    event.sealed_text, event.readers, event.people_visible = text, readers_, visible
    event.month_from, event.month_to = months or (at[0].year * 100 + at[0].month, at[-1].year * 100 + at[-1].month)
    if months is None:
        db.add_all([m.CalendarTime(event_id=event.id, starts_at=t, ends_at=t + long, what=0) for t in at])
    if readers_ == "server" and copy:
        _copy(db, "event", event.id, 1, text, key)
    db.commit()
    return event


def _answer(db, event, who, answer="yes", *, text="", proposes=None, readers_="server", revision=1):  # noqa: F811
    id_, key, time = uuid.uuid4(), os.urandom(32), -1
    words = dict(answer=answer, time=time, revision=revision, to=None, text=text, proposes=proposes)
    note = _seal("note", words, key, who.id, event.id, 1, 1 if readers_ == "server" else 0)
    db.add(m.CalendarAnswer(id=id_, event_id=event.id, user_id=who.id, answer=answer, revision=revision, number=1,
                            time_at=datetime(1970, 1, 1) + timedelta(seconds=time), readers=readers_, sealed_note=note,
                            suggestion="made" if proposes else None, sealed_organiser_key="k", organiser_key_sha384="0",
                            sealed_own_key="k", own_key_sha384="0", sender_key="s"))
    if readers_ == "server":
        _copy(db, "answer", id_, 1, note, key)
    db.commit()
    return id_


def _case(db, people, *whose, **kw):  # noqa: F811
    return _approve(db, _ask(db, people.uma, _calendars(*whose), **kw), people.carl)


def _month(db, case, people, who, month=MAY, **kw):  # noqa: F811
    return cca.page(db, case.id, people.uma, who.id, month, **kw)


def _kept(db, case, event, who, *times, at=GONE_AT, told=True):  # noqa: F811
    """What the database keeps of a version of ``event`` that goes: ``times`` of it, within the case's dates."""
    db.add_all([m.ComplianceCaseEventTime(case_id=case.id, through_id=who.id, event_id=event.id, starts_at=start,
                                          ends_at=end, told=told, gone_at=at) for start, end in times])
    db.query(m.ComplianceCaseEvent).filter_by(case_id=case.id, through_id=who.id, event_id=event.id).update(
        {"times_kept_at": at})
    db.commit()


def _again(db, event, *times, readers_="server", months=None, at=GONE_AT, **words):  # noqa: F811
    """``event`` saved again, as its organiser's page does it: another text, revision and times."""
    key, number = os.urandom(32), event.revision + 1
    said = {**WORDS, "times": [[cf.seconds(a), cf.seconds(b), w] for a, b, w in times], "months": months,
            "people_visible": event.people_visible, **words}
    event.sealed_text = _seal("event", said, key, event.made_by, event.id, number, 1 if readers_ == "server" else 0)
    event.revision, event.readers, event.changed_at = number, readers_, at
    db.query(m.CalendarTime).filter_by(event_id=event.id).delete()
    db.query(m.ItemKeyCopy).filter_by(item_id=event.id).delete()
    if months is None:
        db.add_all([m.CalendarTime(event_id=event.id, starts_at=a, ends_at=b, what=w) for a, b, w in times])
        first, last = min(t[0] for t in times), max(t[1] for t in times)
        months = (first.year * 100 + first.month, last.year * 100 + last.month)
    event.month_from, event.month_to = months
    if readers_ == "server":
        _copy(db, "event", event.id, number, event.sealed_text, key)
    db.commit()


def _why(fn, *args, **kwargs):
    with pytest.raises(ca.Refused) as refused:
        fn(*args, **kwargs)
    return refused.value.reason


# --------------------------------------------------------------------------- what is shown

def test_an_event_is_shown_as_its_person_sees_it(db, people):  # noqa: F811
    event = _event(db, people.otto, people.olga, people.bob)
    _answer(db, event, people.bob, "maybe")
    case = _case(db, people, people.olga)
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["title"], shown["text"], shown["place"], shown["why"]) == (
        "Budget", "Bring the figures", "Room 4", None)
    assert shown["times"] == [[cf.seconds(AT), cf.seconds(AT + HOUR), 0]] and shown["left_at"] is None
    assert shown["organiser"] == {"id": str(people.otto.id), "username": "otto"}
    said = {p["username"]: [a["answer"] for a in p["answers"]] for p in shown["people"]}
    assert said == {"otto": [], "olga": [], "bob": ["maybe"]} and shown["people_why"] is None


def test_who_is_invited_stays_hidden_where_the_organiser_hides_it(db, people):  # noqa: F811
    event = _event(db, people.otto, people.olga, people.bob, visible=False)
    _answer(db, event, people.bob, "no")
    _answer(db, event, people.olga, "yes")
    case = _case(db, people, people.olga, people.otto)
    (hers,) = _month(db, case, people, people.olga)["events"]
    assert hers["people"] is None and hers["people_why"] == "hidden" and hers["title"] == "Budget"
    assert [a["answer"] for a in hers["answers"]] == ["yes"], "her own"
    assert "bob" not in json.dumps(hers) and str(people.bob.id) not in json.dumps(hers)
    (his,) = _month(db, case, people, people.otto)["events"]
    assert {p["username"] for p in his["people"]} == {"otto", "olga", "bob"}, "the organiser sees them"


def test_an_answer_from_before_the_people_were_shown_is_the_organisers_alone(db, people):  # noqa: F811
    event = _event(db, people.otto, people.olga, people.bob)
    _answer(db, event, people.bob, "no", proposes=[1, 2], revision=0)
    case = _case(db, people, people.olga, people.otto)
    (hers,) = _month(db, case, people, people.olga)["events"]
    assert {p["username"]: p["answers"] for p in hers["people"]}["bob"] == []
    (his,) = _month(db, case, people, people.otto)["events"]
    (answer,) = {p["username"]: p["answers"] for p in his["people"]}["bob"]
    assert answer["answer"] == "no" and answer["suggests"] is True


def test_that_somebody_suggested_a_time_is_told_to_them_and_the_organiser(db, people):  # noqa: F811
    event = _event(db, people.otto, people.olga, people.bob)
    _answer(db, event, people.bob, "no", proposes=[1, 2])
    case = _case(db, people, people.olga, people.bob)
    for who, suggests in ((people.olga, False), (people.bob, True)):
        (shown,) = _month(db, case, people, who)["events"]
        assert {p["username"]: p["answers"] for p in shown["people"]}["bob"][0]["suggests"] is suggests


def test_one_for_its_people_only_is_shown_by_what_the_vault_knows(db, people):  # noqa: F811
    _event(db, people.otto, people.olga, readers_="nobody")
    broken = _event(db, people.otto, people.olga, at=(AT + 2 * HOUR,))
    db.query(m.ItemKeyCopy).filter_by(item_id=broken.id).one().sealed_key = "xx"
    _event(db, people.otto, people.olga, at=(AT + 4 * HOUR,), copy=False)
    db.commit()
    case = _case(db, people, people.olga)
    shown = _month(db, case, people, people.olga)["events"]
    assert [e["why"] for e in shown] == ["people_only", "cannot_open", "cannot_open"]
    for one in shown:
        assert one["title"] is one["text"] is one["place"] is None
        assert one["times"] and [p["username"] for p in one["people"]] and one["organiser"]["username"] == "otto"
    (row,) = _rows(db, "item_copies_opened")
    assert row.details["count"] == 0 and row.details["failed"] == 1


def test_who_went_before_a_change_never_has_the_later_text(db, people):  # noqa: F811
    kept, changed = _event(db, people.otto, people.olga), _event(db, people.otto, people.olga)
    later = AT                          # after they were saved
    _gone(db, kept, people.olga, since=later)
    _gone(db, changed, people.olga, since=later)
    case = _case(db, people, people.olga)
    changed.revision = 2
    db.commit()
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert shown["id"] == str(kept.id) and shown["title"] == "Budget"
    assert shown["left_at"] == later.isoformat() + "Z"
    assert shown["people"] is None and shown["people_why"] == "left" and shown["answers"] is None
    (calendar,) = cca.listing(db, case.id, people.uma)["calendars"]
    assert (calendar["events"], calendar["changed"], calendar["deleted"]) == (1, 1, 0)
    assert _why(cca.notes, db, case.id, people.uma, people.olga.id, kept.id) == cca.NO_SUCH_EVENT


def test_a_deleted_event_is_counted(db, people):  # noqa: F811
    event = _event(db, people.olga)
    case = _case(db, people, people.olga)
    db.query(m.CalendarTime).filter_by(event_id=event.id).delete()
    db.query(m.CalendarPerson).filter_by(event_id=event.id).delete()
    db.query(m.CalendarEvent).filter_by(id=event.id).delete()
    db.commit()
    assert _month(db, case, people, people.olga)["events"] == []
    (calendar,) = cca.listing(db, case.id, people.uma)["calendars"]
    assert (calendar["events"], calendar["deleted"], calendar["months"]) == (0, 1, [])


def test_the_event_of_a_deleted_account_still_opens(db, people):  # noqa: F811
    """Its text is bound to who made it, who is its organiser no more."""
    event = _event(db, people.otto, people.olga)
    event.organiser_id = None
    db.commit()
    (shown,) = _month(db, _case(db, people, people.olga), people, people.olga)["events"]
    assert shown["title"] == "Budget"


# --------------------------------------------------------------------------- what became of an event since

def test_an_event_moved_out_of_the_cases_dates_stays_in_the_list_without_its_text(db, people):  # noqa: F811
    event = _event(db, people.olga, people.bob, title="Handover")
    _answer(db, event, people.bob, "yes", text="On my way")
    case = _case_of(db, people, people.olga, **IN_MAY)
    _kept(db, case, event, people.olga, (AT, AT + HOUR))
    _again(db, event, FAR, title="Dentist", text="Nothing", place="Elsewhere")
    out = _month(db, case, people, people.olga)
    (shown,) = out["events"]
    assert (out["gone"], out["outside"]) == (0, 0)
    assert shown["why"] == cca.MOVED and shown["times"] == [[cf.seconds(AT), cf.seconds(AT + HOUR), 0]]
    assert shown["moved"] == {"at": "2099-06-01T12:00:00Z", "all_day": False, "months": [203601, 203601],
                              "times": [[cf.seconds(FAR[0]), cf.seconds(FAR[1]), 0]]}
    assert shown["organiser"]["username"] == "olga" and shown["people"] is shown["answers"] is shown["state"] is None
    for word in ("Dentist", "Nothing", "Elsewhere", "bob", "yes"):
        assert word not in json.dumps(shown), word
    assert _rows(db, "item_copies_opened") == [], "no key is opened for it"
    assert _rows(db, "case_calendar_viewed")[-1].details["item_ids"] == [str(event.id)]
    (calendar,) = cca.listing(db, case.id, people.uma)["calendars"]
    assert (calendar["events"], calendar["moved"], calendar["months"]) == (1, 1, [[MAY, 1]])
    assert _why(cca.notes, db, case.id, people.uma, people.olga.id, event.id) == cca.NO_SUCH_EVENT
    assert _month(db, case, people, people.olga, 203601)["events"] == []


def test_a_series_that_lost_its_one_time_within_the_dates_stays_too(db, people):  # noqa: F811
    june, july = (datetime(2027, n, 7, 9) for n in (6, 7))
    series = _event(db, people.olga, at=(AT, june, july), title="Round")
    case = _case(db, people, people.olga, **IN_MAY)
    _kept(db, case, series, people.olga, (AT, AT + HOUR))
    _again(db, series, *((t, t + HOUR, what) for t, what in ((AT, 1), (june, 0), (july, 0))))
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert shown["why"] == cca.MOVED and shown["times"] == [[cf.seconds(AT), cf.seconds(AT + HOUR), 0]]
    assert [t[2] for t in shown["moved"]["times"]] == [1, 0, 0]


def test_of_an_event_whose_times_the_vault_was_not_told_the_months_are_kept(db, people):  # noqa: F811
    event = _event(db, people.olga, months=[MAY, 202706])
    case = _case(db, people, people.olga, **IN_MAY)
    _kept(db, case, event, people.olga, (datetime(2027, 5, 1), datetime(2027, 7, 1)), told=False)
    _again(db, event, months=[202801, 202801])
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["why"], shown["times"], shown["months"]) == (cca.MOVED, [], [MAY, 202706])
    assert shown["moved"]["times"] == [] and shown["moved"]["months"] == [202801, 202801]
    assert cca.listing(db, case.id, people.uma)["calendars"][0]["months"] == [[MAY, 1]], "within the dates"


def test_an_event_that_is_back_within_the_dates_is_shown_as_it_is(db, people):  # noqa: F811
    event = _event(db, people.olga)
    case = _case(db, people, people.olga, **IN_MAY)
    _kept(db, case, event, people.olga, (AT, AT + HOUR))
    later = AT + timedelta(days=9)
    _again(db, event, (later, later + HOUR, 0), title="Again")
    (shown,) = _month(db, case, people, people.olga)["events"]
    assert (shown["title"], shown["why"], shown["moved"]) == ("Again", None, None)
    assert cca.listing(db, case.id, people.uma)["calendars"][0]["moved"] == 0


def test_what_was_changed_or_closed_after_the_case_began_says_when(db, people):  # noqa: F811
    same, changed, closed = (_event(db, people.olga, at=(AT + n * HOUR,)) for n in range(3))
    before = _event(db, people.olga, at=(AT + 3 * HOUR,))
    _again(db, before, (AT + 3 * HOUR, AT + 4 * HOUR, 0), at=datetime(2020, 1, 1))
    case = _case(db, people, people.olga)
    _again(db, changed, (AT + HOUR, AT + 2 * HOUR, 0), title="Rewritten")
    _again(db, closed, (AT + 2 * HOUR, AT + 3 * HOUR, 0), readers_="nobody", at=GONE_AT + HOUR)
    db.query(m.ComplianceCaseEvent).filter_by(event_id=closed.id).update({"closed_at": GONE_AT + HOUR})
    new = _event(db, people.olga, at=(AT + 5 * HOUR,))
    db.add(m.ComplianceCaseEvent(case_id=case.id, event_id=new.id, through_id=people.olga.id, since=GONE_AT,
                                 first_revision=1))
    new.changed_at = GONE_AT
    db.commit()
    shown = {e["id"]: e for e in _month(db, case, people, people.olga)["events"]}
    said = {id_: (e["changed_since"], e["closed_since"], e["why"]) for id_, e in shown.items()}
    assert said == {str(same.id): (None, None, None), str(before.id): (None, None, None),
                    str(changed.id): ("2099-06-01T12:00:00Z", None, None),
                    str(closed.id): ("2099-06-01T13:00:00Z", "2099-06-01T13:00:00Z", cca.PEOPLE_ONLY),
                    str(new.id): (None, None, None)}, "one that came after the case began, as it came, is not changed"
    _again(db, closed, (AT + 2 * HOUR, AT + 3 * HOUR, 0))
    assert {e["id"]: e["closed_since"] for e in _month(db, case, people, people.olga)["events"]}[str(closed.id)] is None


def test_what_cannot_be_shown_is_counted_by_the_dates_it_had(db, people):  # noqa: F811
    """Deleted, or changed after they had left it: of those outside the case's dates nothing is said; where it is not
    known, that is said."""
    events = [_event(db, people.otto, people.olga, at=(AT + n * HOUR,)) for n in range(6)]
    for event in events[3:]:
        _gone(db, event, people.olga, since=AT)
    case = _case(db, people, people.olga, **IN_MAY)
    june = (AT + timedelta(days=40), AT + timedelta(days=40, hours=1))
    _kept(db, case, events[0], people.olga, (AT, AT + HOUR), june)
    _kept(db, case, events[1], people.olga, june)
    _kept(db, case, events[3], people.olga, (AT, AT + HOUR))
    _kept(db, case, events[4], people.olga, june)
    for event in events[:3]:
        db.delete(event)
    for event in events[3:]:
        event.revision += 1
    db.commit()
    assert cca.not_shown(db, case, people.olga.id) == cca.NotShown(changed=1, deleted=1, unknown=2)
    (calendar,) = cca.listing(db, case.id, people.uma)["calendars"]
    assert (calendar["events"], calendar["changed"], calendar["deleted"], calendar["unknown"]) == (0, 1, 1, 2)
    case.files_from = case.files_to = None
    db.commit()
    assert cca.not_shown(db, case, people.olga.id) == cca.NotShown(changed=3, deleted=3, unknown=0), "every date counts"


def test_a_text_its_key_does_not_open_is_never_an_empty_event(db, people):  # noqa: F811
    """A key that is there, and a text that says it is another event's."""
    event = _event(db, people.olga)
    key = os.urandom(32)
    event.sealed_text = _seal("event", {**WORDS, "times": []}, key, people.olga.id, uuid.uuid4(), 1, 1)
    db.query(m.ItemKeyCopy).filter_by(item_id=event.id).delete()
    _copy(db, "event", event.id, 1, event.sealed_text, key)
    db.commit()
    (shown,) = _month(db, _case(db, people, people.olga), people, people.olga)["events"]
    assert shown["why"] == cca.CANNOT_OPEN and shown["title"] is shown["text"] is shown["place"] is None
    assert shown["times"] == [[cf.seconds(AT), cf.seconds(AT + HOUR), 0]], "as the vault knows them"


# --------------------------------------------------------------------------- between the record and the reading

def _meanwhile(monkeypatch, does):
    """``does`` happens once, as the record of a read is written and before anything of it is read."""
    kept, done = ca.record, []

    def record(db_, *args, **kw):
        kept(db_, *args, **kw)
        if not done:
            done.append(1)
            does()
    monkeypatch.setattr(ca, "record", record)


def test_what_is_changed_as_it_is_read_is_judged_again(db, people, monkeypatch):  # noqa: F811
    """One is deleted, one that they had left is written anew, one is moved out of the dates, one to another month:
    never a text they had not seen, and none passes unsaid."""
    dates = dict(files_from=datetime(2027, 5, 1), files_to=datetime(2027, 6, 30))
    deleted, left, out_, other, same = (
        _event(db, people.otto, people.olga, at=(AT + n * HOUR,), title=f"Number {n}") for n in range(5))
    _gone(db, left, people.olga, since=AT)
    case = _case(db, people, people.olga, **dates)
    june = datetime(2027, 6, 7, 9)

    def meanwhile():
        _kept(db, case, out_, people.olga, (AT + 2 * HOUR, AT + 3 * HOUR))
        _again(db, out_, FAR, title="Never seen")
        _again(db, other, (june, june + HOUR, 0), title="In June")
        _again(db, left, (AT + HOUR, AT + 2 * HOUR, 0), title="Never seen")
        db.delete(db.get(m.CalendarEvent, deleted.id))
        db.commit()
    _meanwhile(monkeypatch, meanwhile)
    out = _month(db, case, people, people.olga)
    assert "Never seen" not in json.dumps(out)
    assert {e["id"]: (e["title"], e["why"]) for e in out["events"]} == {
        str(out_.id): (None, cca.MOVED), str(same.id): ("Number 4", None)}
    assert (out["gone"], out["outside"], out["more"]) == (3, 0, None)


def test_a_case_narrowed_as_it_is_read_shows_what_it_covers_then(db, people, monkeypatch):  # noqa: F811
    event = _event(db, people.olga)
    _answer(db, event, people.olga, text="Hello")
    case = _case(db, people, people.olga, people.otto)

    def meanwhile():
        cases.narrow(db, db.get(m.ComplianceCase, case.id), by=people.uma, calendars=_calendars(people.otto))
        db.commit()
    for read in (lambda: _month(db, case, people, people.olga),
                 lambda: cca.notes(db, case.id, people.uma, people.olga.id, event.id)):
        with monkeypatch.context() as patch:
            _meanwhile(patch, meanwhile)
            assert _why(read) == cca.NO_SUCH_CALENDAR
        db.add(m.ComplianceCaseScope(case_id=case.id, kind="person_events", target_id=people.olga.id))
        db.commit()
    assert _rows(db, "item_copies_opened") == []


@pytest.mark.parametrize("goes", ("deleted", "left", "moved"))
def test_the_notes_of_an_event_that_goes_as_they_are_read_stay_closed(db, people, monkeypatch, goes):  # noqa: F811
    event = _event(db, people.otto, people.olga)
    _answer(db, event, people.olga, text="Hello")
    case = _case(db, people, people.olga, **IN_MAY)

    def meanwhile():
        if goes == "deleted":
            db.query(m.CalendarAnswer).delete()
            db.delete(db.get(m.CalendarEvent, event.id))
        elif goes == "left":
            db.query(m.ComplianceCaseEvent).update({"until": GONE_AT, "last_revision": 1})
        else:
            _again(db, event, FAR)
        db.commit()
    _meanwhile(monkeypatch, meanwhile)
    assert _why(cca.notes, db, case.id, people.uma, people.olga.id, event.id) == cca.NO_SUCH_EVENT
    assert _rows(db, "item_copies_opened") == []


# --------------------------------------------------------------------------- which month, and the case's dates

def test_an_event_that_turns_out_to_be_outside_the_dates_is_only_counted(db, people):  # noqa: F811
    """The vault was told the month alone, and the case covers part of it: only the text says when."""
    late, inside = (_event(db, people.olga, at=(datetime(2027, 5, day, 9),), months=[MAY, MAY], title=f"The {day}")
                    for day in (20, 10))
    _answer(db, late, people.olga, text="Hello"), _answer(db, inside, people.olga, text="Hello")
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 9), files_to=datetime(2027, 5, 15))
    out = _month(db, case, people, people.olga)
    assert [e["title"] for e in out["events"]] == ["The 10"] and (out["gone"], out["outside"]) == (0, 1)
    assert "The 20" not in json.dumps(out) and str(late.id) not in json.dumps(out)
    assert _why(cca.notes, db, case.id, people.uma, people.olga.id, late.id) == cca.NO_SUCH_EVENT
    assert len(cca.notes(db, case.id, people.uma, people.olga.id, inside.id)["notes"]) == 1


def test_the_text_that_says_when_is_the_one_the_notes_are_of(db, people, monkeypatch):  # noqa: F811
    """Written anew after it was looked at, it may take place outside the dates: its answers are not shown on the word
    of the text before."""
    event = _event(db, people.olga, at=(datetime(2027, 5, 10, 9),), months=[MAY, MAY])
    _answer(db, event, people.olga, text="Hello")
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 9), files_to=datetime(2027, 5, 15))
    kept = cca.read

    def read(*args, **kw):
        out, late = kept(*args, **kw), datetime(2027, 5, 20, 9)
        _again(db, db.get(m.CalendarEvent, event.id), (late, late + HOUR, 0), months=[MAY, MAY])
        return out
    monkeypatch.setattr(cca, "read", read)
    assert _why(cca.notes, db, case.id, people.uma, people.olga.id, event.id) == cca.NO_SUCH_EVENT

def test_an_event_stands_in_each_month_it_takes_place_in(db, people):  # noqa: F811
    series = _event(db, people.olga, at=(AT, AT + timedelta(days=7), datetime(2027, 7, 1, 9)), title="Series")
    night = _event(db, people.olga, at=(datetime(2027, 5, 31, 22),), long=timedelta(hours=2), title="Until midnight")
    _event(db, people.olga, at=(datetime(2026, 12, 30),), long=timedelta(days=5), title="Over the year")
    told_ = _event(db, people.olga, at=(datetime(2027, 9, 9),), months=[202709, 202710], title="Months alone")
    case = _case(db, people, people.olga)
    (calendar,) = cca.listing(db, case.id, people.uma)["calendars"]
    assert calendar["username"] == "olga" and calendar["events"] == 4
    assert calendar["months"] == [[202612, 1], [202701, 1], [202705, 2], [202707, 1], [202709, 1], [202710, 1]]
    assert [e["id"] for e in _month(db, case, people, people.olga)["events"]] == [str(series.id), str(night.id)]
    (only,) = _month(db, case, people, people.olga, 202710)["events"]
    assert only["id"] == str(told_.id) and only["times"] == [
        [cf.seconds(datetime(2027, 9, 9)), cf.seconds(datetime(2027, 9, 9, 1)), 0]], "the text says when"
    assert _month(db, case, people, people.olga, 202706)["events"] == []


def test_a_time_that_an_event_of_its_own_stands_for_is_that_events(db, people):  # noqa: F811
    series = _event(db, people.olga, at=(AT, datetime(2027, 6, 7, 9)))
    db.query(m.CalendarTime).filter_by(event_id=series.id, starts_at=datetime(2027, 6, 7, 9)).one().what = 2
    db.commit()
    case = _case(db, people, people.olga)
    assert cca.listing(db, case.id, people.uma)["calendars"][0]["months"] == [[MAY, 1]]


def test_the_cases_dates_are_by_when_it_takes_place(db, people):  # noqa: F811
    _event(db, people.olga, title="Before")
    inside = _event(db, people.olga, at=(datetime(2027, 5, 10, 9),), title="Inside")
    over = _event(db, people.olga, at=(datetime(2027, 5, 7),), long=timedelta(days=30), title="Over it")
    _event(db, people.olga, at=(datetime(2027, 5, 20, 9),), title="After")
    case = _case(db, people, people.olga, files_from=datetime(2027, 5, 9), files_to=datetime(2027, 5, 15))
    assert {e["id"] for e in _month(db, case, people, people.olga)["events"]} == {str(inside.id), str(over.id)}
    (calendar,) = cca.listing(db, case.id, people.uma)["calendars"]
    assert calendar["events"] == 2 and calendar["months"] == [[MAY, 2]]
    out = db.query(m.CalendarEvent).filter(m.CalendarEvent.id.notin_([inside.id, over.id])).first()
    assert _why(cca.notes, db, case.id, people.uma, people.olga.id, out.id) == cca.NO_SUCH_EVENT


def test_a_month_comes_in_pages(db, people, monkeypatch):  # noqa: F811
    ids = [str(_event(db, people.olga, people.bob, at=(AT + n * HOUR,)).id) for n in range(5)]
    case = _case(db, people, people.olga)
    monkeypatch.setattr(cca, "PAGE", 2)
    pages, more = [], None
    while more or not pages:
        out = _month(db, case, people, people.olga, after=cca.place_of(more))
        pages.append([e["id"] for e in out["events"]])
        more = out["more"]
    assert pages == [ids[:2], ids[2:4], ids[4:]]
    monkeypatch.setattr(cca, "ROWS_AT_ONCE", 1)
    out = _month(db, case, people, people.olga)
    assert [e["id"] for e in out["events"]] == ids[:1] and out["more"].endswith(ids[0]), "one always fits"
    monkeypatch.setattr(cca, "ROWS_AT_ONCE", 5_000)
    monkeypatch.setattr(cca, "PAGE_BYTES", 1)
    assert [e["id"] for e in _month(db, case, people, people.olga)["events"]] == ids[:1], "nor by its text"


def test_a_page_goes_on_after_the_last_event_shown(db, people, monkeypatch):  # noqa: F811
    """Whatever came or went before it meanwhile: none is left out, none comes twice. Several at one moment too, and
    those the vault was told only the month of, which begin with it."""
    same = sorted(str(_event(db, people.olga, at=(datetime(2027, 5, 1),)).id) for _ in range(3))
    told_ = sorted(str(_event(db, people.olga, months=[MAY, MAY]).id) for _ in range(3))
    later = [str(_event(db, people.olga, at=(AT + n * HOUR,)).id) for n in range(3)]
    case = _case(db, people, people.olga)
    monkeypatch.setattr(cca, "PAGE", 2)
    seen, more, turns = [], None, 0
    while more or not seen:
        out = _month(db, case, people, people.olga, after=cca.place_of(more))
        seen += [e["id"] for e in out["events"]]
        more, turns = out["more"], turns + 1
        if turns == 2:
            db.query(m.CalendarEvent).filter_by(id=uuid.UUID(seen[0])).delete()         # one read already goes
            db.commit()
    assert seen == [*sorted(same + told_), *later]


# --------------------------------------------------------------------------- the notes

def test_what_was_written_with_the_answers_is_read_event_by_event(db, people, monkeypatch):  # noqa: F811
    event = _event(db, people.otto, people.olga, people.bob, people.carl)
    _answer(db, event, people.olga, "no", text="I am away", proposes=[cf.seconds(AT), cf.seconds(AT + HOUR)])
    _answer(db, event, people.bob, "yes")
    _answer(db, event, people.carl, "maybe", text="Not for you", readers_="nobody")
    case = _case_of(db, people, people.otto, people.olga)

    def read(who, **kw):
        return cca.notes(db, case.id, people.uma, who.id, event.id, **kw)
    his = {n["username"]: n for n in read(people.otto)["notes"]}
    assert set(his) == {"olga", "carl"}, "an answer without words says nothing"
    assert his["olga"]["text"] == "I am away" and his["olga"]["proposes"] and his["olga"]["why"] is None
    assert his["carl"]["text"] is None and his["carl"]["why"] == "people_only"
    assert [n["username"] for n in read(people.olga)["notes"]] == ["olga"], "to anybody else their own"
    row = _rows(db, "case_calendar_viewed")[-1]
    assert row.resource_id == str(people.olga.id)
    assert (row.details["events"], row.details["notes"], row.details["item_ids"]) == (1, 1, [str(event.id)])
    monkeypatch.setattr(cca, "NOTES_PAGE", 1)
    seen, after = [], None
    for _ in range(3):
        out = read(people.otto, after=after)
        seen += [n["username"] for n in out["notes"]]
        after = out["more"]
    assert after is None and sorted(seen) == ["carl", "olga"]


def _case_of(db, people, *whose, **kw):  # noqa: F811
    """As _case, approved by somebody who is in none of the events."""
    dora = _user(db, "dora", m.RoleEnum.ADMIN)
    db.commit()
    return _approve(db, _ask(db, people.uma, _calendars(*whose), **kw), dora)


def test_a_note_that_went_along_from_the_series_opens(db, people):  # noqa: F811
    """The answer stands beside the event of one time, and is still bound to the series."""
    series = _event(db, people.otto, people.olga)
    moved = _event(db, people.otto, people.olga, at=(AT + HOUR,), series=str(uuid.uuid4()))
    id_ = _answer(db, series, people.olga, text="Fine")
    db.get(m.CalendarAnswer, id_).event_id = moved.id
    moved.series_id, moved.replaces = series.id, AT
    db.commit()
    case = _case(db, people, people.olga)
    (note,) = cca.notes(db, case.id, people.uma, people.olga.id, moved.id)["notes"]
    assert note["text"] == "Fine"


# --------------------------------------------------------------------------- who reads, and the record

def test_only_the_auditor_of_the_case_reads_and_only_whom_it_covers(db, people):  # noqa: F811
    _event(db, people.olga)
    waits = _ask(db, people.uma, _calendars(people.otto))
    case = _case(db, people, people.olga)
    assert _why(cca.page, db, case.id, people.ada, people.olga.id, MAY) == ca.NOT_AUDITOR
    assert _why(cca.listing, db, case.id, people.olga) == ca.NOT_AUDITOR
    assert _why(cca.page, db, waits.id, people.uma, people.otto.id, MAY) == "not_active"
    assert _why(cca.page, db, case.id, people.uma, people.otto.id, MAY) == cca.NO_SUCH_CALENDAR
    cases.narrow(db, case, by=people.uma, calendars=_calendars(people.olga))
    cases.close(db, case, by=people.uma, reason="Done with it.")
    db.commit()
    assert _why(cca.page, db, case.id, people.uma, people.olga.id, MAY) == "not_active"
    assert _rows(db, "item_copies_opened") == [] and _rows(db, "case_calendar_viewed") == []


def test_a_narrowing_ends_the_reading_of_who_is_left_out(db, people):  # noqa: F811
    _event(db, people.olga), _event(db, people.otto)
    case = _case(db, people, people.olga, people.otto)
    cases.narrow(db, case, by=people.uma, calendars=_calendars(people.olga))
    db.commit()
    assert _why(cca.page, db, case.id, people.uma, people.otto.id, MAY) == cca.NO_SUCH_CALENDAR
    assert [c["username"] for c in cca.listing(db, case.id, people.uma)["calendars"]] == ["olga"]


def test_every_read_is_recorded_before_a_key_is_opened(db, people, monkeypatch):  # noqa: F811
    event = _event(db, people.olga)
    case = _case(db, people, people.olga)
    kept, seen = readers.open_copies, []

    def opens(db_, items, **kw):
        seen.append((kw["why"], str(case_context.current()), len(_rows(db_, "case_calendar_viewed"))))
        return kept(db_, items, **kw)
    monkeypatch.setattr(cca.readers, "open_copies", opens)
    _month(db, case, people, people.olga)
    assert seen == [("case", str(case.id), 1)]
    (row,), (opened,) = _rows(db, "case_calendar_viewed"), _rows(db, "item_copies_opened")
    assert row.case_id == opened.case_id == case.id and row.user_id == people.uma.id
    assert row.resource_id == str(people.olga.id) and row.details["item_ids"] == [str(event.id)]
    assert "Budget" not in json.dumps([row.details, opened.details])
    _month(db, case, people, people.olga, 202706)
    assert len(_rows(db, "case_calendar_viewed")) == 1, "a month with nothing in it opens nothing"
    cca.listing(db, case.id, people.uma), cca.listing(db, case.id, people.uma)
    assert len(_rows(db, "case_calendars_listed")) == 1, "once in ten minutes"


def test_no_key_without_its_record(db, people, monkeypatch):  # noqa: F811
    _event(db, people.olga)
    case = _case(db, people, people.olga)

    def fails(*_a, **_k):
        raise RuntimeError("the row cannot be written")
    monkeypatch.setattr(cca.readers, "open_copies", fails)
    assert _why(cca.page, db, case.id, people.uma, people.olga.id, MAY) == ca.RECORD_FAILED


def test_the_hourly_limit_holds_for_calendars_too(db, people, monkeypatch):  # noqa: F811
    event = _event(db, people.olga, people.bob)
    _answer(db, event, people.olga)
    case = _case(db, people, people.olga)
    monkeypatch.setattr(ca, "view_rate", lambda _case: 2)
    _month(db, case, people, people.olga)
    cca.notes(db, case.id, people.uma, people.olga.id, event.id)
    assert _why(cca.page, db, case.id, people.uma, people.olga.id, MAY) == ca.VIEW_RATE
    assert _why(cca.notes, db, case.id, people.uma, people.olga.id, event.id) == ca.VIEW_RATE


def test_the_person_sees_when_their_calendar_was_read(db, people):  # noqa: F811
    for n in range(2):
        _event(db, people.olga, at=(AT + n * HOUR,))
    _event(db, people.olga, at=(AT + timedelta(days=40),))
    case = _case(db, people, people.olga, people.otto)
    for month in (MAY, MAY, 202706):
        _month(db, case, people, people.olga, month)
    (hers,), (his,) = oa.page(db, people.olga)["cases"], oa.page(db, people.otto)["cases"]
    assert [r["events"] for r in hers["calendar_read"]] == [1, 2, 2] and his["calendar_read"] == []
    assert not any(r["exported"] or r["notes"] for r in hers["calendar_read"])
    cases.close(db, case, by=people.uma, reason="Done with it.")
    db.commit()
    counts = {str(r.user_id): r.details["events_read"]
              for r in db.query(m.ComplianceNoticeOutbox).filter_by(kind="closed")}
    assert counts == {str(people.olga.id): 3, str(people.otto.id): 0}, "each event once"
    text = " ".join(on.notice_text(on.facts(db, case, on.CLOSED, {"calendar": True, "events_read": 3}))[1])
    assert "Events of your calendar read: 3." in text
    assert "calendar" not in " ".join(on.notice_text(on.facts(db, case, on.CLOSED, {"vaults": 1}))[1])


# --------------------------------------------------------------------------- the routes

def test_the_routes_answer_and_refuse(db, people):  # noqa: F811
    from fastapi import HTTPException
    event = _event(db, people.olga, people.bob)
    _answer(db, event, people.olga, text="Hello")
    case = _case(db, people, people.olga)
    with_ = dict(current_user=people.uma, db=db)
    may = dict(month=MAY, after=None, **with_)

    def said(coroutine):
        answer = run_coroutine(coroutine)
        assert answer.headers["Cache-Control"] == "no-store"
        return json.loads(answer.body)
    assert said(cr.case_calendar_list(case.id, **with_))["calendars"][0]["events"] == 1
    assert len(said(cr.case_calendar_month(case.id, people.olga.id, **may))["events"]) == 1
    (note,) = said(cr.case_calendar_notes(case.id, people.olga.id, event.id, after=None, **with_))["notes"]
    assert note["text"] == "Hello"
    for status, call in ((422, cr.case_calendar_month(case.id, people.olga.id, **{**may, "month": 202713})),
                         (422, cr.case_calendar_month(case.id, people.olga.id, **{**may, "after": "2"})),
                         (404, cr.case_calendar_month(case.id, people.otto.id, **may)),
                         (404, cr.case_calendar_list(uuid.uuid4(), **with_)),
                         (404, cr.case_calendar_notes(case.id, people.olga.id, uuid.uuid4(), after=None, **with_))):
        with pytest.raises(HTTPException) as refused:
            run_coroutine(call)
        assert refused.value.status_code == status


def _reads(case, person, event, **with_):
    """Each of the four reads of a case's calendars."""
    return (cr.case_calendar_list(case, **with_),
            cr.case_calendar_month(case, person, month=MAY, after=None, **with_),
            cr.case_calendar_notes(case, person, event, after=None, **with_),
            cr.case_calendar_earlier(case, person, event, offset=0, **with_))


def test_who_may_not_read_the_case_never_stands_in_the_line(db, people, monkeypatch):  # noqa: F811
    """An administrator who is not the case's auditor, the person whose calendar it is, and the auditor for a case that
    is not there are refused before the line, each recorded. Mutation: the right asked for after the turn alone:
    caught."""
    from fastapi import HTTPException

    from app.core import calendar_lists
    event, case = _event(db, people.olga), _case(db, people, people.olga)
    monkeypatch.setattr(calendar_lists.Line, "turn", lambda _line, _account: pytest.fail("stood in the line"))
    before = len(_rows(db, "case_access_refused"))
    for who, asked, reason in ((people.carl, case.id, ca.NOT_AUDITOR), (people.olga, case.id, ca.NO_CASE),
                               (people.uma, uuid.uuid4(), ca.NO_CASE)):
        for call in _reads(asked, people.olga.id, event.id, current_user=who, db=db):
            with pytest.raises(HTTPException) as refused:
                run_coroutine(call)
            assert refused.value.detail["reason"] == reason
    assert len(_rows(db, "case_access_refused")) - before == 12


def test_a_case_that_ends_while_its_reader_waits_is_not_read(db, people, monkeypatch):  # noqa: F811
    """Mutation: the right asked for before the line alone: caught."""
    import contextlib

    from fastapi import HTTPException

    from app.core import calendar_lists
    event, case = _event(db, people.olga), _case(db, people, people.olga)
    case_id = case.id

    @contextlib.asynccontextmanager
    async def turn(_line, _account):
        db.query(m.ComplianceCase).filter_by(id=case_id).update({"access_ends_at": datetime(2020, 1, 1)})
        db.commit()
        yield
    monkeypatch.setattr(calendar_lists.Line, "turn", turn)
    ends = case.access_ends_at
    for call in _reads(case_id, people.olga.id, event.id, current_user=people.uma, db=db):
        db.query(m.ComplianceCase).filter_by(id=case_id).update({"access_ends_at": ends})
        db.commit()
        with pytest.raises(HTTPException) as refused:
            run_coroutine(call)
        assert refused.value.detail["reason"] == rules.ACCESS_ENDED


def test_a_case_reads_calendars_in_a_line_of_their_own_and_in_the_memory_they_share(
        db, people, monkeypatch):  # noqa: F811
    """One at a time in a process, never two calendars of cases at once, beside those who look at their own; and in the
    memory of the calendar's long answers: a calendar of hundreds of thousands of times, read in two windows at once,
    was more than a small server has."""
    from app.core import calendar_lists
    event, asked = _event(db, people.olga), []
    case, kept = _case(db, people, people.olga), calendar_lists.answer

    async def answers(db_, account, size, make, line=None):
        asked.append((account, size, line))
        return await kept(db_, account, size, make, line)
    monkeypatch.setattr(calendar_lists, "answer", answers)
    with_ = dict(current_user=people.uma, db=db)
    run_coroutine(cr.case_calendar_list(case.id, **with_))
    run_coroutine(cr.case_calendar_month(case.id, people.olga.id, month=MAY, after=None, **with_))
    run_coroutine(cr.case_calendar_notes(case.id, people.olga.id, event.id, after=None, **with_))
    run_coroutine(cr.case_calendar_earlier(case.id, people.olga.id, event.id, offset=0, **with_))
    assert asked == [(people.uma.id, size, calendar_lists.OF_CASES)
                     for size in (cca.LISTING_BYTES, cca.PAGE_BYTES, cca.PAGE_BYTES, cca.PAGE_BYTES)]
    assert calendar_lists.OF_CASES not in (calendar_lists.ANSWERS, calendar_lists.BUSY, calendar_lists.BROUGHT_IN)


def test_the_routes_record_what_they_refuse(db, people):  # noqa: F811
    from fastapi import HTTPException
    case, with_ = _case(db, people, people.olga), dict(current_user=people.uma, db=db)
    for call in (cr.case_calendar_month(case.id, people.otto.id, month=MAY, after=None, **with_),
                 cr.case_calendar_notes(case.id, people.olga.id, uuid.uuid4(), after=None, **with_)):
        with pytest.raises(HTTPException):
            run_coroutine(call)
    refusals = [(r.resource_type, r.details["reason"]) for r in _rows(db, "case_access_refused")]
    assert ("calendar", cca.NO_SUCH_CALENDAR) in refusals and ("calendar", cca.NO_SUCH_EVENT) in refusals
    assert ce.VIEWED == "case_calendar_viewed"
