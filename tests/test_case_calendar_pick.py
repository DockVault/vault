"""Which events a case shows of a calendar (app/core/case_calendar_access.py): the database picks them out of very many,
and the few that are read are looked at once more. Here both, over hundreds of drawn calendars, say what one plain
reading of the rule says: an event counts when one of its times falls within the dates, over as its end begins; a time
left out only where there is no other; months where the vault was told no time; and one that is outside now by the
times kept of it."""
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

SECOND = timedelta(seconds=1)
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
