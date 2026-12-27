"""Which events a case shows of a calendar (app/core/case_calendar_access.py): the database picks them out of very many,
and the few that are read are looked at once more. Here both, over hundreds of drawn calendars, say what one plain
reading of the rule says: an event counts when one of its times falls within the dates, over as its end begins; a time
left out only where there is no other; months where the vault was told no time; one that is outside now by the times
kept of it; and, under a legal hold, one that is outside, gone or not theirs any more by the last version the hold kept
that stood while they were in it and takes place within the dates."""
import random
import uuid
from datetime import datetime, timedelta

import pytest

from test_case_calendar_read import _calendars
from test_cases import _approve, _ask, db, people, settings, told  # noqa: F401

from app.core import calendar as cal
from app.core import case_calendar_access as cca
from app.core import models as m

pytestmark = pytest.mark.unit

SECOND, DAY = timedelta(seconds=1), timedelta(days=1)
# The edges are where a rule said twice comes apart: the beginning of a month and of a day, a second beside each.
EDGES = [datetime(2027, n, d, h) for n in (3, 4, 5, 6) for d in (1, 15) for h in (0, 9)]
MONTHS = (202702, 202703, 202704, 202705, 202706, 202707, 202708)


def _moment(draw):
    return draw.choice(EDGES) + draw.choice((-SECOND, timedelta(0), timedelta(0), timedelta(0), SECOND))


def _time(draw):
    start = _moment(draw)
    return start, start + draw.choice((timedelta(0), SECOND, timedelta(hours=1), timedelta(hours=15), timedelta(days=1),
                                       timedelta(days=17), timedelta(days=31)))


def _draw(db, draw, case, who):  # noqa: F811
    """An event of the case: [(start, end, what)], its months, the times kept of it, and whether it can be seen."""
    id_, times, kept = uuid.uuid4(), [], []
    for start, end in {t[0]: t for t in (_time(draw) for _ in range(draw.choice((0, 1, 1, 2, 5))))}.values():
        times.append((start, end, draw.choice((0, 0, 0, 1, 2))))
    first = min((t[0] for t in times), default=_moment(draw))
    last = max((t[1] for t in times), default=first + timedelta(days=draw.choice((0, 40))))
    months, seen = (cal.month_of(first), cal.month_of(last)), draw.random() < 0.85
    db.add(m.CalendarEvent(id=id_, organiser_id=who.id, made_by=who.id, revision=3, readers="nobody", sealed_text=b"x",
                           text_sha384="0" * 96, month_from=months[0], month_to=months[1], changed_at=first))
    db.flush()
    db.add_all([m.CalendarTime(event_id=id_, starts_at=a, ends_at=b, what=w) for a, b, w in times])
    left = draw.random() < 0.3 or not seen
    db.add(m.ComplianceCaseEvent(case_id=case.id, event_id=id_, through_id=who.id, since=first,
                                 until=last if left else None, last_revision=(3 if seen else 2) if left else None))
    if draw.random() < 0.5:
        kept = list({_time(draw) for _ in range(draw.choice((1, 2)))})
        db.add_all([m.ComplianceCaseEventTime(case_id=case.id, through_id=who.id, event_id=id_, starts_at=a, ends_at=b,
                                              gone_at=last) for a, b in kept])
    return id_, times, months, kept, seen


def _when(times, first, last):
    """The first moment within the dates at which one of ``times`` takes place, None where none does."""
    found = [max(a, first) for a, b in times if first <= last and a <= last and (a >= first or b - SECOND >= first)]
    return min(found, default=None)


def _spans(times, months):
    if not times:
        start, after = months[0], months[1] + 1 if months[1] % 100 < 12 else months[1] + 89
        return [(datetime(start // 100, start % 100, 1), datetime(after // 100, after % 100, 1))]
    return [t[:2] for t in times if t[2] == 0] or [t[:2] for t in times]


@pytest.mark.parametrize("seed", range(12))
def test_the_database_and_the_second_look_say_the_same_as_the_rule(db, people, seed):  # noqa: F811
    draw = random.Random(seed)
    dates = [None, None]
    if seed % 4:
        dates = sorted((_moment(draw), _moment(draw)))
        dates = [dates[0] if seed % 4 != 1 else None, dates[1] if seed % 4 != 2 else None]
    case = _approve(db, _ask(db, people.uma, _calendars(people.olga), files_from=dates[0], files_to=dates[1]),
                    people.carl)
    drawn = [_draw(db, draw, case, people.olga) for _ in range(40)]
    db.commit()
    low, high = dates[0] or cal.EARLIEST, dates[1] or datetime.max

    def expected(first, last):
        out = {}
        for id_, times, months, kept, seen in drawn:
            now = _spans(times, months)
            its = now if _when(now, low, high) is not None else kept if dates != [None, None] else []
            at = _when(its, max(first, low), min(last, high)) if seen else None
            if at is not None:
                out[id_] = at
        return out
    whole = expected(datetime.min, datetime.max)
    view = cca.in_view(db, case, people.olga.id)
    assert dict((id_, at) for at, id_ in view) == whole
    assert view == sorted(view, key=lambda one: (one[0], str(one[1])))
    assert cca.how_many(db, case, people.olga.id) == len(whole)
    ids = [one[0] for one in drawn]
    assert set(cca.standing(db, case, people.olga.id, ids)) == set(whole)
    counted = {}
    for month in MONTHS:
        after = month + 1
        want = expected(datetime(month // 100, month % 100, 1), datetime(after // 100, after % 100, 1) - SECOND / 2)
        counted[month] = len(want)
        assert {id_: at for at, id_ in cca.in_view(db, case, people.olga.id, month)} == want, month
        assert set(cca.standing(db, case, people.olga.id, ids, month)) == set(want), month
        paged, some = [], None
        while some is None or len(some) == 3:
            some = cca.in_view(db, case, people.olga.id, month, after=paged[-1] if paged else None, limit=3)
            paged += some
        assert dict((id_, at) for at, id_ in paged) == want and len(paged) == len(want), month
    months, events, moved = cca.months_shown(db, case, people.olga.id)
    assert {k: n for k, n in months.items() if k in counted} == {k: n for k, n in counted.items() if n}
    assert events == len(whole)
    gone_out = sum(_when(_spans(times, its), low, high) is None for id_, times, its, _k, _s in drawn if id_ in whole)
    assert moved == gone_out


def _draw_versions(db, draw, case, who, one):  # noqa: F811
    """What a hold kept of ``one`` (_draw), which may be gone, and the parts of ``who``'s time in it: (event, whether it
    is there, its times and months, whether it can be seen, the times kept of it, its versions the first kept first,
    the parts)."""
    id_, times, months, kept, _seen = one
    db.flush()
    begun, there, versions = datetime(2027, 1, 1), draw.random() < 0.6, []
    for n in range(draw.choice((0, 1, 2, 4))):
        its = [(a, b, draw.choice((0, 0, 1))) for a, b in
               {t[0]: t for t in (_time(draw) for _ in range(draw.choice((0, 1, 2, 3))))}.values()]
        first = min((t[0] for t in its), default=_moment(draw))
        span = cal.month_of(first), cal.month_of(max((t[1] for t in its), default=first))
        # A revision may stand there twice, its state changed between: two versions of it, each with its own times.
        at, revision = begun + timedelta(days=n + 1), max(1, n + draw.choice((0, 1)))
        versions.append((revision, at, its, span))
        db.add(m.HeldCalendarEvent(id=id_, revision=revision, kept_at=at, kept_reason="replaced", month_from=span[0],
                                   month_to=span[1], all_day=False, organiser_id=who.id, made_by=who.id))
        db.add_all([m.HeldCalendarTime(event_id=id_, revision=revision, starts_at=a, ends_at=b, what=w, kept_at=at)
                    for a, b, w in its])
    db.query(m.ComplianceCaseEvent).filter_by(event_id=id_).delete()
    parts = [(begun - DAY, None, None, None)]
    if draw.random() < 0.6:
        cut = begun + timedelta(days=draw.choice((0, 1, 2)), hours=12)
        parts = [(begun - DAY, cut, draw.choice((None, 1)), draw.choice((0, 1, 2, 3, None)))]
        if draw.random() < 0.3:
            parts.append((cut + DAY, None, draw.choice((None, 2)), None))
    known = draw.random() < 0.5
    db.add_all([m.ComplianceCaseEvent(case_id=case.id, event_id=id_, through_id=who.id, since=since, until=until,
                                      first_revision=first, last_revision=last, times_kept_at=begun if known else None)
                for since, until, first, last in parts])
    if not there:
        db.query(m.CalendarTime).filter_by(event_id=id_).delete()
        db.query(m.CalendarEvent).filter_by(id=id_).delete()
    seen = there and any(until is None or (last or 0) >= 3 for _since, until, _first, last in parts)
    return id_, there, times, months, seen, kept, versions, parts, known


def _stood(version, parts):
    """Whether ``version`` stood while they were in it, one part of their time at a time."""
    revision, at = version[:2]
    return any(last != 0 and at > since and (first is None or revision >= first)
               and (revision <= last if last is not None else until is None or at <= until)
               for since, until, first, last in parts)


@pytest.mark.parametrize("seed", range(16))
def test_the_database_picks_the_versions_a_hold_kept_as_the_rule_does(db, people, seed):  # noqa: F811
    draw = random.Random(100 + seed)
    dates = [None, None] if not seed % 4 else sorted((_moment(draw), _moment(draw)))
    case = _approve(db, _ask(db, people.uma, _calendars(people.olga), files_from=dates[0], files_to=dates[1]),
                    people.carl)
    drawn = [_draw_versions(db, draw, case, people.olga, _draw(db, draw, case, people.olga)) for _ in range(40)]
    db.commit()
    low, high = dates[0] or cal.EARLIEST, dates[1] or datetime.max
    # Of each event: when it takes place as it is shown, by which version, how many are earlier, whether it moved out.
    rule, missing = {}, [0, 0, 0]
    for id_, there, times, months, seen, kept, versions, parts, known in drawn:
        theirs = [v for v in versions if _stood(v, parts)]
        inside = [v for v in theirs if _when(_spans(v[2], v[3]), low, high) is not None]
        now = _spans(times, months)
        was = dates != [None, None] and _when(kept, low, high) is not None
        if seen and _when(now, low, high) is not None:
            rule[id_] = now, None, len(inside), False
        elif inside:
            rule[id_] = (_spans(*inside[-1][2:]), inside[-1][:2], len(inside) - 1,
                         seen or theirs[-1] is not inside[-1])
        elif seen and was:
            rule[id_] = kept, None, 0, True
        elif not seen and (was or dates == [None, None]):
            missing[0 if there else 1] += 1
        elif not seen and not known:
            missing[2] += 1

    def expected(first, last):
        return {id_: at for id_, (its, *_) in rule.items()
                if (at := _when(its, max(first, low), min(last, high))) is not None}
    view = cca.in_view(db, case, people.olga.id)
    assert {id_: at for at, id_ in view} == expected(datetime.min, datetime.max) and len(view) == len(rule)
    ids = [one[0] for one in drawn]
    standing = cca.standing(db, case, people.olga.id, ids)
    assert {id_: (t.version and t.version[:2], t.earlier, bool(t.moved or t.moved_since)) for id_, t in
            standing.items()} == {id_: tuple(said) for id_, (_its, *said) in rule.items()}
    assert {id_: by[1:] for id_, by in cca.stands_for(db, case, people.olga.id, ids).items()} == {
        id_: by for id_, (_its, by, *_rest) in rule.items() if by}
    for id_, _there, _t, _m, _s, _k, versions, parts, _known in drawn:
        inside = [v for v in versions if _stood(v, parts) and _when(_spans(v[2], v[3]), low, high) is not None]
        for offset in (0, 1):
            assert [(v.revision, v.kept_at, sorted(v.times)) for v in cca.earlier_versions(
                db, case, people.olga.id, id_, 2, offset=offset)] == [
                (v[0], v[1], sorted(v[2])) for v in inside[offset:offset + 2]]
    assert cca.how_many(db, case, people.olga.id) == len(rule)
    assert list(cca.not_shown(db, case, people.olga.id)) == missing
    counted = {}
    for month in MONTHS:
        after = month + 1
        want = expected(datetime(month // 100, month % 100, 1), datetime(after // 100, after % 100, 1) - SECOND / 2)
        counted[month] = len(want)
        assert set(cca.standing(db, case, people.olga.id, ids, month)) == set(want), month
        paged, some = [], None
        while some is None or len(some) == 3:
            some = cca.in_view(db, case, people.olga.id, month, after=paged[-1] if paged else None, limit=3)
            paged += some
        assert {id_: at for at, id_ in paged} == want and len(paged) == len(want), month
    months, events, moved = cca.months_shown(db, case, people.olga.id)
    assert {k: n for k, n in months.items() if k in counted} == {k: n for k, n in counted.items() if n}
    assert (events, moved) == (len(rule), sum(out for *_its, out in rule.values()))


def test_an_event_without_length_counts_at_its_moment(db, people):  # noqa: F811
    """Also where a month, and the case, begin with it."""
    at = datetime(2027, 5, 1)
    case = _approve(db, _ask(db, people.uma, _calendars(people.olga), files_from=at, files_to=datetime(2027, 5, 31)),
                    people.carl)
    id_ = uuid.uuid4()
    db.add(m.CalendarEvent(id=id_, organiser_id=people.olga.id, made_by=people.olga.id, revision=1, readers="nobody",
                           sealed_text=b"x", text_sha384="0" * 96, month_from=202705, month_to=202705, changed_at=at))
    db.flush()
    db.add(m.CalendarTime(event_id=id_, starts_at=at, ends_at=at, what=0))
    db.add(m.ComplianceCaseEvent(case_id=case.id, event_id=id_, through_id=people.olga.id, since=at))
    db.commit()
    assert cca.in_view(db, case, people.olga.id, 202705) == [(at, id_)]
    assert set(cca.standing(db, case, people.olga.id, [id_], 202705)) == {id_}
    assert cca.months_shown(db, case, people.olga.id) == ({202705: 1}, 1, 0)
