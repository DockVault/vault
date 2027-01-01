"""The calendars a compliance case covers (app/core/case_events.py): asking for them, the approval's record of who was in
which event and what stood then, narrowing, a hold placed on its own and one undone, and the cover of a case that a
release without them approved. What the database's triggers write is tests/test_case_events_pg.py's.
"""
import contextlib
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from test_cases import (TEXT, _approve, _ask, _refused, _rows, _vaults, db, people, settings, told)  # noqa: F401

from app.api import compliance_router as cr
from app.core import calendar as cal
from app.core import case_chats as cch
from app.core import case_eligibility
from app.core import case_events as ce
from app.core import case_rules as rules
from app.core import cases
from app.core import hold_refusals
from app.core import legal_holds as holds
from app.core import models as m
from app.core import owner_access as oa

pytestmark = pytest.mark.unit

THEN = datetime(2027, 3, 1, 9, 0)
WHY = dict(purpose="litigation_hold", legal_basis="legal_obligation", justification=TEXT["justification"],
           owner_note="A hold.")


def _calendars(*who):
    return [{"kind": "person_events", "target_id": p.id} for p in who]


def _chats(*who):
    return [{"kind": "person_chats", "target_id": p.id} for p in who]


def _event(db, organiser, *invited, revision=1, changed=THEN):  # noqa: F811
    event = m.CalendarEvent(id=uuid.uuid4(), organiser_id=organiser.id, made_by=organiser.id, revision=revision,
                            readers="server", sealed_text=b"sealed", text_sha384="0" * 96, month_from=0, month_to=0,
                            changed_at=changed)
    db.add(event)
    db.flush()
    for who in (organiser, *invited):
        db.add(m.CalendarPerson(event_id=event.id, user_id=who.id, added_at=THEN))
    db.commit()
    return event


def _gone(db, event, who, *, since, left=True, key_revision=None):  # noqa: F811
    """``who`` is in the event no more: they left it, or were taken out."""
    db.query(m.CalendarPerson).filter_by(event_id=event.id, user_id=who.id).delete()
    db.add(m.CalendarPastPerson(event_id=event.id, user_id=who.id, answer_no=0, since=since, key_revision=key_revision,
                                left_with=uuid.uuid4() if left else None))
    db.commit()


def _parts(db, case):  # noqa: F811
    """{(event, person): [(since, until, last revision)]} of what the case recorded."""
    out = {}
    for r in db.query(m.ComplianceCaseEvent).filter_by(case_id=case.id).order_by(m.ComplianceCaseEvent.since):
        out.setdefault((r.event_id, r.through_id), []).append((r.since, r.until, r.last_revision))
    return out


# --------------------------------------------------------------------------- asking and the approval

def test_a_calendar_is_asked_for_by_itself_and_the_approval_records_whose_events(db, people, told):  # noqa: F811
    hers, both, his = (_event(db, people.olga), _event(db, people.otto, people.olga), _event(db, people.otto))
    case = _ask(db, people.uma, _calendars(people.olga))
    assert not case.hold_requested and cases.vault_rows(db, case) == [], "no vault comes with a calendar"
    assert _rows(db, "case_requested")[-1].details["calendars"] == 1
    assert "(calendars, 14 days)" in str(told.cases[-1]) and "vault" not in str(told.cases[-1])
    assert _parts(db, case) == {}, "nothing is recorded before the approval"
    assert {p.user_id: p.why for p in db.query(m.ComplianceCasePerson)} == {people.olga.id: "calendar"}
    _approve(db, case, people.carl)
    assert _parts(db, case) == {(e.id, people.olga.id): [(THEN, None, None)] for e in (hers, both)}
    assert _rows(db, "case_approved")[-1].details["events"] == 2
    assert his.id not in {event for event, _who in _parts(db, case)}


def test_neither_vaults_nor_chats_bring_the_calendar_with_them(db, people):  # noqa: F811
    _event(db, people.olga)
    case = _approve(db, _ask(db, people.uma, _vaults(people.v1) + _chats(people.olga) + [
        {"kind": "custodian", "target_id": people.olga.id}]), people.carl)
    assert _parts(db, case) == {} and not ce.asked(db, case)
    assert "events" not in _rows(db, "case_approved")[-1].details


def test_a_hold_needs_a_vault_beside_the_calendar(db, people):  # noqa: F811
    refused = _refused(cases.request_case, db, people.uma, scope=_calendars(people.olga), hold=True, **TEXT)
    assert refused.reason == rules.HOLD_NEEDS_VAULT and "calendars" in cases.text(refused.reason)
    nobody = [{"kind": "person_events", "target_id": uuid.uuid4()}]
    assert _refused(cases.request_case, db, people.uma, scope=nobody, **TEXT).reason == rules.NO_SUCH_PERSON


@pytest.mark.parametrize("left,changed_after,key_revision,last", [
    (True, False, 3, 5),            # they left by themselves: what stands was there
    (False, False, None, 4),        # taken out with the revision that stands: the one before was theirs
    (True, True, 3, 3),             # saved again since: the one their key opened, at least
    (True, True, None, ce.NOT_KNOWN),
    (False, True, None, ce.NOT_KNOWN),
])
def test_somebody_who_was_in_an_event_before_the_case_is_recorded_with_what_stood_then(  # noqa: F811
        db, people, left, changed_after, key_revision, last):
    """A text written after they had gone is never taken for one they saw. When they came is not known."""
    went = THEN + timedelta(days=3)
    event = _event(db, people.otto, people.olga, revision=5, changed=went + timedelta(days=1 if changed_after else 0))
    _gone(db, event, people.olga, since=went, left=left, key_revision=key_revision)
    case = _approve(db, _ask(db, people.uma, _calendars(people.olga)), people.carl)
    assert _parts(db, case) == {(event.id, people.olga.id): [(went, went, last)]}


def test_who_left_and_is_in_it_again_has_both_parts(db, people):  # noqa: F811
    went = THEN + timedelta(days=3)
    event = _event(db, people.otto, people.olga, revision=2, changed=went)
    _gone(db, event, people.olga, since=went)
    db.add(m.CalendarPerson(event_id=event.id, user_id=people.olga.id, added_at=went + timedelta(days=1)))
    db.commit()
    case = _approve(db, _ask(db, people.uma, _calendars(people.olga)), people.carl)
    assert _parts(db, case) == {(event.id, people.olga.id): [
        (went, went, 2), (went + timedelta(days=1), None, None)]}


def test_whose_calendar_it_is_neither_approves_the_case_nor_reads_about_it(db, people):  # noqa: F811
    case = _ask(db, people.uma, _calendars(people.carl))
    assert _refused(cases.approve, db, case, approver=people.carl).reason
    db.rollback()
    assert people.carl.id in case_eligibility.concerned(db, case)
    _approve(db, case, people.bob)
    assert case.id in case_eligibility.concerning(db, people.carl.id)


def test_the_scope_alone_says_whom_a_calendar_concerns_and_whose_account_is_kept(db, people):  # noqa: F811
    """Without the row that names them beside it."""
    case = holds.place_hold_only(db, people.carl, [people.v1.id], calendars=_calendars(people.otto), **WHY)
    db.query(m.ComplianceCasePerson).filter_by(case_id=case.id).delete()
    db.commit()
    assert people.otto.id in case_eligibility.concerned(db, case)
    assert case_eligibility.concerning(db, people.otto.id) == {case.id}
    assert hold_refusals.custodian_keeping(db, people.otto.id).standing


@pytest.mark.parametrize("asks, why, rooms", [
    (("calendar",), "calendar", False), (("chats",), "custodian", True), (("vaults",), "custodian", True),
    (("calendar", "chats"), "custodian", True), (("calendar", "vaults"), "custodian", True)])
def test_a_hold_on_a_calendar_alone_keeps_the_account_and_none_of_the_persons_rooms(
        db, people, monkeypatch, asks, why, rooms):  # noqa: F811
    """What is tied when the hold is placed and what a room is asked for later say the same, for whoever is in the case
    by their calendar alone, by their chats, by all their vaults, or by two of these; by the scope alone too, and by
    the row that names them alone. Mutations: the calendar left in the list of the rooms, on either side, and out of
    that of the accounts: caught."""
    room = m.Room(id=uuid.uuid4(), enc_name="x", state="active")
    db.add(room)
    db.flush()
    db.add(m.RoomMember(room_id=room.id, user_id=people.otto.id, room_role="member"))
    db.commit()
    kinds = {"calendar": "person_events", "chats": "person_chats", "vaults": "custodian"}
    case = _ask(db, people.uma, _vaults(people.v1) + [{"kind": kinds[one], "target_id": people.otto.id}
                                                      for one in asks], hold=True)
    _approve(db, case, people.carl)
    assert {p.user_id: p.why for p in db.query(m.ComplianceCasePerson)}[people.otto.id] == why
    tied = [(r.room_id, r.user_id) for r in db.query(m.ComplianceCaseRoom)]
    assert tied == ([(room.id, people.otto.id)] if rooms else [])

    def kept():
        return [bool(ask(db, people.otto.id)) for ask in (hold_refusals.custodian_keeping,
                                                          hold_refusals.rooms_of_keeping)]
    assert kept() == [True, rooms]
    named = db.query(m.ComplianceCasePerson).filter_by(user_id=people.otto.id)
    scope = db.query(m.ComplianceCaseScope).filter_by(target_id=people.otto.id)
    named.delete()
    db.flush()
    assert kept() == [True, rooms], "by the scope alone"
    db.rollback()
    scope.delete()
    db.flush()
    assert kept() == [True, rooms], "narrowed: the row that names them alone"
    db.rollback()


# --------------------------------------------------------------------------- narrowing

def test_calendars_are_left_out_on_their_own_and_the_records_stay(db, people):  # noqa: F811
    hers, his = _event(db, people.olga), _event(db, people.otto)
    case = _approve(db, _ask(db, people.uma, _calendars(people.olga, people.otto) + _chats(people.olga)
                             + _vaults(people.v1)), people.carl)
    cases.narrow(db, case, by=people.uma, scope=_vaults(people.v1), chats=[])
    db.commit()
    assert ce.subjects(db, case) == sorted([people.olga.id, people.otto.id]) and not cch.asked(db, case)
    cases.narrow(db, case, by=people.uma, calendars=_calendars(people.otto))
    db.commit()
    assert ce.subjects(db, case) == [people.otto.id] and set(ce.ever(db, case)) == {people.olga.id, people.otto.id}
    assert _rows(db, "case_scope_narrowed")[-1].details["calendars"] == 1
    assert {event for event, _who in _parts(db, case)} == {hers.id, his.id}
    cases.narrow(db, case, by=people.uma, calendars=[])
    db.commit()
    assert not ce.asked(db, case) and ce.recorded(db, case)
    assert [r.vault_id for r in cases.vault_rows(db, case, covering_only=True)] == [people.v1.id]


def test_narrowing_never_adds_a_calendar_and_never_leaves_nothing(db, people):  # noqa: F811
    case = _approve(db, _ask(db, people.uma, _calendars(people.olga) + _vaults(people.v1)), people.carl)
    for args, reason in ((dict(calendars=_calendars(people.olga, people.otto)), rules.WIDENS),
                         (dict(scope=_vaults(people.v1) + _calendars(people.olga)), rules.BAD_SCOPE_KIND),
                         (dict(chats=_calendars(people.olga)), rules.BAD_SCOPE_KIND),
                         (dict(calendars=_chats(people.olga)), rules.BAD_SCOPE_KIND)):
        assert _refused(cases.narrow, db, case, by=people.uma, **args).reason == reason
        db.rollback()
    alone = _approve(db, _ask(db, people.uma, _calendars(people.olga)), people.carl)
    assert _refused(cases.narrow, db, alone, by=people.uma, calendars=[]).reason == rules.NO_SCOPE
    db.rollback()
    cases.narrow(db, case, by=people.uma, scope=[])
    db.commit()
    assert cases.vault_rows(db, case, covering_only=True) == [] and ce.asked(db, case), "the calendar is enough"


# --------------------------------------------------------------------------- the hold

def test_a_hold_placed_on_its_own_covers_calendars_and_keeps_the_account(db, people):  # noqa: F811
    def refused(who, vault, **what):
        with pytest.raises(holds.HoldRefused) as why:
            holds.place_hold_only(db, who, [vault.id], **what, **WHY)
        db.rollback()
        return why.value.reason
    event = _event(db, people.otto)
    assert refused(people.carl, people.v1, calendars=_calendars(people.carl)) == holds.PLACER_CONCERNED
    assert refused(people.carl, people.v1, calendars=_chats(people.otto)) == rules.BAD_SCOPE_KIND
    assert refused(people.carl, people.v1, chats=_calendars(people.otto)) == rules.BAD_SCOPE_KIND
    assert hold_refusals.custodian_keeping(db, people.otto.id) is None
    case = holds.place_hold_only(db, people.carl, [people.v1.id], calendars=_calendars(people.otto), **WHY)
    db.commit()
    assert _parts(db, case) == {(event.id, people.otto.id): [(THEN, None, None)]}
    placed = [r.details for r in _rows(db, "hold_placed") if "events" in (r.details or {})]
    assert [d["events"] for d in placed] == [1] and "chats" not in placed[0]
    assert hold_refusals.custodian_keeping(db, people.otto.id).standing
    holds.release(db, case, by=people.carl, reason="A mistake")
    db.commit()
    assert refused(people.carl, people.v2, calendars=_calendars(people.otto)) == holds.PLACE_BLOCKED


def test_a_release_undone_adds_what_came_since_and_writes_no_part_twice(db, people):  # noqa: F811
    stayed, left, back = (_event(db, people.otto, people.olga) for _ in range(3))
    case = holds.place_hold_only(db, people.carl, [people.v1.id], calendars=_calendars(people.olga), **WHY)
    db.commit()
    holds.confirm(db, case, by=people.ada)
    holds.release(db, case, by=people.ada, reason="Settled")
    db.commit()
    # While it was released: she left two of the three (the triggers end her part), came back to one, and is in another.
    went = THEN + timedelta(days=3)
    for event in (left, back):
        db.query(m.ComplianceCaseEvent).filter_by(case_id=case.id, event_id=event.id).update(
            {"until": went + timedelta(seconds=2), "last_revision": 1})
        _gone(db, event, people.olga, since=went)
    db.add(m.CalendarPerson(event_id=back.id, user_id=people.olga.id, added_at=went + timedelta(days=1)))
    joined = _event(db, people.otto, people.olga)
    assert holds.undo_release(db, case, by=people.ada) == 1
    db.commit()
    ended = (THEN, went + timedelta(seconds=2), 1)
    assert _parts(db, case) == {(e.id, people.olga.id): parts for e, parts in (
        (stayed, [(THEN, None, None)]), (left, [ended]), (joined, [(THEN, None, None)]),
        (back, [ended, (went + timedelta(days=1), None, None)]))}


# --------------------------------------------------------------------------- the order, and what is busy

def test_the_calendars_are_locked_before_the_chats_and_both_before_they_are_covered(  # noqa: F811
        db, people, monkeypatch):
    """The deletion of an account goes through its events first, then its chats: the same order here."""
    _event(db, people.olga)
    order = []
    for module, kw in ((ce, "held"), (cch, "conversations")):
        for name in ("lock", "cover"):
            said = (module.__name__.rsplit("_", 1)[1], name)

            def step(*args, _real=getattr(module, name), _say=said, _kw=kw, **more):
                order.append((*_say, more.get(_kw)))
                return _real(*args, **more)
            monkeypatch.setattr(module, name, step)
    for hold in (True, False):
        order.clear()
        scope = _chats(people.olga) + _calendars(people.olga) + _vaults(people.v1)
        _approve(db, _ask(db, people.uma, scope, hold=hold), people.carl)
        assert order[:2] == [("events", "lock", hold), ("chats", "lock", hold)], hold
        assert sorted(order[2:]) == [("chats", "cover", None), ("events", "cover", None)], hold
    order.clear()
    holds.place_hold_only(db, people.carl, [people.v3.id], chats=_chats(people.otto), calendars=_calendars(people.otto),
                          **WHY)
    assert [step[:2] for step in order[:2]] == [("events", "lock"), ("chats", "lock")]


def test_calendars_that_stay_busy_refuse_the_step_for_now(db, people, monkeypatch):  # noqa: F811
    def busy(*_a, **_k):
        raise ce.Busy()
    monkeypatch.setattr(ce, "lock", busy)
    for hold in (True, False):
        case = _ask(db, people.uma, _calendars(people.olga) + _vaults(people.v1), hold=hold)
        refused = _refused(cases.approve, db, case, approver=people.carl)
        assert refused.reason == rules.EVENTS_BUSY and "try again" in cases.text(refused.reason)
        db.rollback()
        assert db.get(m.ComplianceCase, case.id).status == "pending" and _parts(db, case) == {}
    with pytest.raises(holds.HoldRefused) as why:
        holds.place_hold_only(db, people.carl, [people.v1.id], calendars=_calendars(people.otto), **WHY)
    assert why.value.reason == rules.EVENTS_BUSY and "calendars" in why.value.detail


# --------------------------------------------------------------------------- a case an earlier release approved

def _as_an_earlier_release_left_it(db, *cases_):  # noqa: F811
    for case in cases_:
        db.query(m.ComplianceCaseEvent).filter_by(case_id=case.id).delete()
        for row in db.query(m.AuditLog).filter(m.AuditLog.case_id == case.id):
            if isinstance(row.details, dict) and "events" in row.details:
                row.details = {k: v for k, v in row.details.items() if k != "events"}
    db.commit()


def test_a_case_approved_where_calendars_were_unknown_has_them_covered_once(db, people, monkeypatch):  # noqa: F811
    event = _event(db, people.olga)
    case, closed, fine = (_approve(db, _ask(db, people.uma, _calendars(people.olga) + _vaults(people.v1)), people.carl)
                          for _ in range(3))
    waits = _ask(db, people.uma, _calendars(people.olga))
    chats = _approve(db, _ask(db, people.uma, _chats(people.otto)), people.carl)
    _as_an_earlier_release_left_it(db, case, closed, chats)
    closed.status = "closed"
    db.commit()
    assert ce.unrecorded(db) == [case.id]
    assert ce.cover_unrecorded(db) == [case.id]
    assert _parts(db, case) == {(event.id, people.olga.id): [(THEN, None, None)]}
    assert [(r.case_id, r.details["events"], r.username) for r in _rows(db, ce.COVERED)] == [
        (case.id, 1, cases.SYSTEM)]
    assert _parts(db, waits) == _parts(db, closed) == {} and len(_parts(db, fine)) == 1
    assert ce.cover_unrecorded(db) == [], "once"
    assert cch.unrecorded(db) == [], "the chats' cover has its own count"


# --------------------------------------------------------------------------- who is told

def _notices(db, kind):  # noqa: F811
    return {str(r.user_id): r.details for r in db.query(m.ComplianceNoticeOutbox).filter_by(kind=kind)}


def test_whose_calendar_a_case_covers_is_told_at_every_step_and_nobody_else_in_the_events(db, people):  # noqa: F811
    _event(db, people.otto, people.olga)
    _event(db, people.bob)
    case = _ask(db, people.uma, _vaults(people.v1) + _calendars(people.olga, people.bob))
    assert db.query(m.Notification).filter_by(user_id=people.bob.id).count() == 0, "nothing before the approval"
    _approve(db, case, people.carl)
    told_ = _notices(db, "activation")
    assert set(told_) == {str(people.olga.id), str(people.bob.id)}, "not the one who invited her"
    assert told_[str(people.olga.id)]["calendar"] is True and told_[str(people.olga.id)]["vaults"] == 1
    assert told_[str(people.bob.id)]["vaults"] == 0
    (note,) = db.query(m.Notification).filter_by(user_id=people.bob.id).all()
    assert note.title == "An investigation can open your calendar"
    cases.extend(db, case, by=people.carl, days=2)
    db.commit()
    assert set(_notices(db, "extension")) == set(told_)
    cases.narrow(db, case, by=people.uma, calendars=_calendars(people.olga))
    db.commit()
    assert _notices(db, "scope_removed") == {str(people.bob.id): {"vaults": 0, "calendar": True}}, "who is left out"
    cases.close(db, case, by=people.uma, reason="Done with it.")
    db.commit()
    assert set(_notices(db, "closed")) == set(told_), "also who was left out before"


def test_a_case_is_on_the_page_of_whose_calendar_it_covers(db, people):  # noqa: F811
    case = _ask(db, people.uma, _calendars(people.otto, people.bob))
    assert oa.page(db, people.otto)["cases"] == [] and not cases.owns_a_vault_in(db, case, people.otto)
    _approve(db, case, people.carl)
    (shown,) = oa.page(db, people.otto)["cases"]
    assert shown["calendar"] and shown["calendar_now"] and shown["vaults"] == [] and shown["chats"] is None
    assert shown["number"] == case.number
    assert oa.page(db, people.olga)["cases"] == [] and not cases.owns_a_vault_in(db, case, people.olga)
    assert cases.objection_refusal(db, case, people.otto) is None
    cases.narrow(db, case, by=people.uma, calendars=_calendars(people.bob))
    db.commit()
    assert oa.page(db, people.otto)["cases"] == [], "nothing of theirs was ever recorded"


def test_who_was_left_out_later_goes_on_seeing_the_case(db, people):  # noqa: F811
    _event(db, people.otto)
    case = _approve(db, _ask(db, people.uma, _calendars(people.otto, people.bob)), people.carl)
    cases.narrow(db, case, by=people.uma, calendars=_calendars(people.bob))
    db.commit()
    (shown,) = oa.page(db, people.otto)["cases"]
    assert shown["calendar"] and not shown["calendar_now"]


def test_a_hold_placed_on_its_own_tells_whose_calendar_it_keeps_at_every_step(db, people):  # noqa: F811
    """Nobody reads a calendar through it, and it keeps what is changed or deleted there: the person is told so, as
    the owners are, and finds the case on their page; the hold's card names whose calendar it is and counts the events
    kept and their bytes, for its auditor those kept while it stood. Mutations: the calendar left out of the hold's
    notices, a case without days of access left out of the page, or the bytes without that limit: caught."""
    event = _event(db, people.otto)
    case = holds.place_hold_only(db, people.carl, [people.v1.id], calendars=_calendars(people.otto), **WHY)
    db.commit()
    db.add_all([*(m.HeldCalendarEvent(id=event.id, revision=n, bytes=30_000 + n, kept_reason="replaced",
                                      kept_at=datetime.utcnow() + timedelta(seconds=n)) for n in (1, 2)),
                m.HeldCalendarPerson(event_id=event.id, user_id=people.otto.id, revision=1,
                                     kept_at=datetime.utcnow(), kept_reason="replaced")])
    db.commit()
    view = cr._hold_view(db, case, people.ada, THEN)
    assert view["calendars_of"] == [{"user_id": str(people.otto.id), "username": "otto", "no_longer_read": False}]
    assert (view["kept"]["events"], view["kept"]["event_bytes"]) == (1, 60_003) and "messages" not in view["kept"]
    db.add(m.HeldCalendarEvent(id=event.id, revision=0, bytes=500, kept_at=datetime.utcnow() - timedelta(days=1)))
    db.commit()
    assert cr._hold_view(db, case, people.ada, THEN)["kept"]["event_bytes"] == 60_503
    assert ce.kept_events(db, case, holds=db.query(m.LegalHoldVault).filter_by(case_id=case.id).all()) == (1, 60_003)
    # The notes of answers take room too, also of an event of which nothing else is kept.
    other = _event(db, people.otto)
    db.add_all([m.HeldCalendarAnswer(id=uuid.uuid4(), event_id=event.id, sealed_note=b"n" * 200,
                                     kept_at=datetime.utcnow() + timedelta(seconds=1)),
                m.ComplianceCaseEvent(case_id=case.id, event_id=other.id, through_id=people.otto.id,
                                      since=datetime.utcnow(), first_revision=1),
                m.HeldCalendarAnswer(id=uuid.uuid4(), event_id=other.id, kept_at=datetime.utcnow())])
    db.commit()
    kept = cr._hold_view(db, case, people.ada, THEN)["kept"]
    assert (kept["events"], kept["event_bytes"]) == (2, 60_503 + 200 + 2 * cal.A_NOTE)
    assert _notices(db, "hold_placed")[str(people.otto.id)] == {"vaults": 0, "calendar": True}
    (note,) = db.query(m.Notification).filter_by(user_id=people.otto.id).all()
    assert note.title == "Legal hold on your calendar"
    (shown,) = oa.page(db, people.otto)["cases"]
    assert shown["calendar"] and shown["calendar_held"] and shown["hold_only"] and shown["vaults"] == []
    assert cases.owns_a_vault_in(db, case, people.otto)
    assert set(_notices(db, "hold_placed")) == {str(people.v1.owner_id), str(people.otto.id)}
    assert oa.page(db, people.bob)["cases"] == []
    holds.confirm(db, case, by=people.ada)
    holds.release(db, case, by=people.ada, reason="Settled")
    db.commit()
    for kind in ("hold_confirmed", "hold_released"):
        assert _notices(db, kind)[str(people.otto.id)]["calendar"] is True, kind
    (shown,) = oa.page(db, people.otto)["cases"]
    assert shown["calendar"] and not shown["calendar_held"]


def test_whose_calendars_a_case_covers_is_said_to_who_may_know(db, people):  # noqa: F811
    case = _approve(db, _ask(db, people.uma, _calendars(people.otto)), people.carl)
    view = cases.case_view(db, case, people.uma)
    assert view["calendars"] is True and view["chats"] is False
    assert view["calendars_of"] == [{"user_id": str(people.otto.id), "username": "otto"}]
    his = _approve(db, _ask(db, people.uma, _calendars(people.bob)), people.carl)
    assert "calendars_of" not in cases.case_view(db, his, people.bob), "it is about them"


def test_the_list_of_cases_says_whose_calendars_and_chats_each_covers(db, people):  # noqa: F811
    """Mutations: the list leaves the names out, and gives them to an administrator whom the case concerns: caught."""
    from app.api import compliance_router as routes
    ottos = _approve(db, _ask(db, people.uma, _calendars(people.otto)), people.carl)
    bobs = _ask(db, people.uma, _calendars(people.bob))
    db.commit()

    def listed(viewer):
        return {c["id"]: c.get("calendars_of") for c in routes.list_cases(current_user=viewer, db=db)["cases"]}
    otto, bob = ([{"user_id": str(who.id), "username": name}] for who, name in ((people.otto, "otto"),
                                                                                (people.bob, "bob")))
    assert listed(people.uma) == {str(ottos.id): otto, str(bobs.id): bob}
    assert listed(people.carl) == {str(ottos.id): otto, str(bobs.id): bob}
    assert listed(people.bob) == {str(ottos.id): otto}
    assert cases.case_view(db, bobs, people.bob, light=True).get("calendars_of") is None


# --------------------------------------------------------------------------- the routes

def test_the_events_somebody_is_in_are_counted_for_choosing_and_no_others(db, people):  # noqa: F811
    left = _event(db, people.otto, people.olga)
    for event in (_event(db, people.olga), _event(db, people.otto, people.olga), _event(db, people.otto)):
        assert event.id
    _gone(db, left, people.olga, since=THEN)
    assert (ce.to_pick(db, people.olga), ce.to_pick(db, people.otto), ce.to_pick(db, people.uma)) == (2, 3, 0)


def test_the_routes_take_the_calendars_beside_the_vaults(db, people, monkeypatch):  # noqa: F811
    monkeypatch.setattr(cr, "STEP_UP_HOLD_PLACE", lambda *_a, **_k: None)
    monkeypatch.setattr(cr, "_code_session", lambda: contextlib.nullcontext(db))
    _event(db, people.otto)
    whose = [cr.ScopeItemIn(kind="person_events", target_id=p.id) for p in (people.otto, people.olga)]
    view = cr.place_hold(cr.HoldPlacement(vault_ids=[people.v1.id], calendars=whose[:1], **WHY),
                         SimpleNamespace(headers={}, client=None), people.carl, db)
    placed = db.get(m.ComplianceCase, uuid.UUID(view["id"]))
    assert ce.subjects(db, placed) == [people.otto.id] and len(_parts(db, placed)) == 1
    case = _approve(db, _ask(db, people.uma, _calendars(people.otto, people.olga) + _vaults(people.v1)), people.carl)
    cr.narrow_case(case.id, cr.Narrowing(calendars=whose[1:]), current_user=people.uma, db=db)
    assert ce.subjects(db, case) == [people.olga.id]
    cr.narrow_case(case.id, cr.Narrowing(chats=[]), current_user=people.uma, db=db)
    assert ce.subjects(db, case) == [people.olga.id], "not named: they stay"
