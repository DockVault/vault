"""Past events that are deleted after a while (``calendar_retention_days``, app/core/calendar_settings.py).

Events are kept until whoever made them deletes them, unless an administrator sets an end. Then an event goes, for
everybody in it, that many days after it is over:

- One time: after its end. Several times, a vote: after the last of them, and the end of the vote.
- A series is one text, which nobody but its people can change: it goes as a whole once its last time is over that long,
  and with it the events that stand for single times of it, once those are over that long too.
- An event that told the server only its months: after the last of them.

The pruner (app/core/retention.py) does it, on the value the audit chain honours, in batches with a record of each. It
stops while "Hold all deletion of logs" is on, and waits while a legal hold stands or a compliance case is open.

Whatever is set, an event that is over does not keep when it was before it was moved (``was_at``).
"""
from __future__ import annotations

from datetime import datetime, timedelta

from app.core import calendar_settings as cs
from app.core.calendar import month_of


def _over(event, before: datetime):
    """A condition on ``event`` (the table or an alias of it): nothing of it is at or after ``before``."""
    from sqlalchemy import and_, exists, not_, or_
    from app.core.models import CalendarTime
    its = CalendarTime.__table__.alias()
    timed = exists().where(its.c.event_id == event.id)
    # The months say it for most events, before their times are looked at.
    return and_(event.month_to <= month_of(before), or_(event.vote_ends.is_(None), event.vote_ends < before),
                or_(and_(timed, not_(timed.where(its.c.ends_at >= before))),
                    and_(not_(timed), event.month_to < month_of(before))))


def conditions(model, now: datetime, days: int) -> list:
    """The events that are over for ``days`` days at ``now``, none that belongs to a series: those go with it."""
    from sqlalchemy import exists, not_
    from sqlalchemy.orm import aliased
    before, one = now - timedelta(days=days), aliased(model)
    return [model.series_id.is_(None), _over(model, before),
            not_(exists().where(one.series_id == model.id, not_(_over(one, before))))]


def _forget_when_it_was(p) -> None:
    """Nobody is asked about an event that is over, so nobody has to know what time it had before."""
    from app.core import person_erase
    from app.core.models import CalendarEvent
    while p.time_left() and not p.held_now():
        with p.transaction() as db:
            if person_erase.rule_waits(db, p.now):
                return
            some = [id_ for (id_,) in db.query(CalendarEvent.id).filter(
                CalendarEvent.was_at.isnot(None), _over(CalendarEvent, p.now)).limit(
                p.batch_rows).with_for_update(skip_locked=True)]
            # Asked again, now that the rows are held, as the deletion does (retention.Pass.delete_in_batches): an event
            # that was moved to a time to come while they were looked for is not over.
            db.query(CalendarEvent).filter(CalendarEvent.id.in_(some), _over(CalendarEvent, p.now)).update(
                {"was_at": None}, synchronize_session=False)
        if len(some) < p.batch_rows:
            return


def prune(p):
    from app.core import person_erase, retention
    from app.core import settings_registry as registry
    from app.core.models import CalendarEvent
    _forget_when_it_was(p)
    days = cs.retention_days()
    if days is None:
        registry._say("The pruner's calendar job waits for the audit chain")
    if not days:
        return retention.JobResult()
    return p.delete_in_batches(
        CalendarEvent, retention.deletable(CalendarEvent, p.now, *conditions(CalendarEvent, p.now, days)),
        CalendarEvent.changed_at, waits=person_erase.rule_waits)
