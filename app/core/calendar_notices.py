"""What people are told of the events they are in, beside what their open calendar pages read again: somebody invited
them, the time is another one, it is cancelled, or a vote they have no answer to ends soon. Each is a line in the bell
and a notice on their devices (app/core/push_notices.py); no email.

- Who organises the event is named, as the server knows it; what the event is, or when, is in no notice: the server
  does not know the one, and the page shows both.
- Nobody is told of what is over, of what they did themselves, or twice of one save: whoever is invited is not also
  told that the time is another one. Somebody taken out is not told: their page shows the event no more.
- The bell has one line for each event and kind, the newest; a cancellation takes the others of its event away.
- Best-effort and after the commit: what was saved stands, whatever becomes of its notices.
"""
from __future__ import annotations

import uuid
from typing import Iterable, List, Optional, Set, Tuple

from app.core import calendar as cal

VOTE = "vote"
TARGET = "#calendar"
KEY = "calendar"
_WORDS = {
    cal.INVITED: "{name} invited you to an event",
    cal.NEW_TIME: "{name} changed the time of an event",
    cal.OFF: "{name} cancelled an event",
    cal.SUGGESTED: "{name} suggests another time for an event",
    cal.TAKEN: "{name} took the time you suggested",
    VOTE: "A vote about the time of an event of {name} ends soon",
}
AGAIN = ". Please answer again."                 # to those whose answers a new time took away
ORGANISER_GONE = ("Events in your calendar were cancelled", "The account of whoever organised them was deleted.")


def kind_of(news: str) -> str:
    """What the bell and the devices call it."""
    return f"calendar_{news}"


def send(news: Iterable[cal.News], by_whom=None) -> None:
    """``news`` of one write, once it is committed. ``by_whom``: the organiser's account, or None when it was deleted;
    for a suggestion, the account of who suggests."""
    by = by_whom and (by_whom.id, by_whom.username)
    told: Set[str] = set()
    news = list(news)
    for kind in (cal.INVITED, cal.TAKEN, cal.NEW_TIME, cal.OFF, cal.SUGGESTED):
        for one in news:
            people = sorted(one.people - told) if one.kind == kind else ()
            if people:
                told.update(people)
                for some, again in ((set(people) - one.again, False), (set(people) & one.again, True)):
                    if some:
                        _tell(kind, one.event_id, sorted(some), by, again)


def _tell(kind: str, event_id, people: List[str], by: Optional[tuple], again: bool) -> None:
    from app.api.api_server import _notify_users
    from app.core import push_notices
    title, body = (_WORDS[kind].format(name=by[1]), None) if by else ORGANISER_GONE
    if again:
        title += AGAIN
    # Several people's suggestions for one event stand beside each other; everything else has one line for each event.
    prefix = _prefix(kind, event_id) + (f":{by[0]}" if kind == cal.SUGGESTED else "")
    gone = _WORDS if kind == cal.OFF else (cal.NEW_TIME, cal.TAKEN) if kind in (cal.NEW_TIME, cal.TAKEN) else ()
    people = _make_way(people, [prefix, *(_prefix(one, event_id) for one in gone)])
    _notify_users(people, kind_of(kind), title, body, target=TARGET, dedup_prefix=prefix)
    push_notices.after_event(kind_of(kind), by and by[0], event_id, people)


def tell_of_vote(event_id, ends: int, people: Iterable[str], organiser_id, name: str) -> List[str]:
    """The vote ends soon, for ``people`` who have no answer to it: once for each vote's end, whichever process asks
    (the notice ledger). Who was told."""
    from app.api.api_server import _notify_users
    from app.core import push_notices
    told = _notify_users(_make_way(sorted(people), ()), kind_of(VOTE), _WORDS[VOTE].format(name=name),
                         target=TARGET, dedup_prefix=f"{_prefix(VOTE, event_id)}:{ends}", once=True)
    if told:
        push_notices.after_event(kind_of(VOTE), organiser_id, event_id, told)
    return told


def _prefix(kind: str, event_id) -> str:
    return f"{KEY}-{kind}:{event_id}"


def _make_way(people: List[str], prefixes: Iterable[str]) -> List[str]:
    """Those of ``people`` who have a calendar. The lines that begin with ``prefixes`` in their bells go: another one
    takes their place."""
    from app.core.database import get_db_context
    from app.core.models import Notification, User
    try:
        with get_db_context() as db:
            ids = [uuid.UUID(person) for person in people]
            if ids and prefixes:
                db.query(Notification).filter(
                    Notification.user_id.in_(ids), Notification.dedup_key.in_(
                        [f"{prefix}:{person}" for prefix in prefixes for person in people])).delete(
                    synchronize_session=False)
            return [str(user.id) for user in db.query(User).filter(User.id.in_(ids)).order_by(User.id)
                    if cal.refusal(user) is None]
    except Exception as exc:  # noqa: BLE001 -- what was saved stands
        print(f"⚠ calendar notices not written: {type(exc).__name__}")
        return []


def still_told(db, kind: Optional[str], about: Iterable[Tuple[str, str, int]]) -> Set[str]:
    """Of the people in ``about`` (person, event, nothing), those whose devices are to say it at this moment: with a
    calendar, and in the event as long as it stands, but for a cancellation, which may have deleted it."""
    from app.core import calendar_reminders
    from app.core.models import CalendarEvent, CalendarPerson, User
    about = {(person, event) for person, event, _nothing in about}
    if not about or not calendar_reminders.on():
        return set()
    if kind != kind_of(cal.OFF):
        rows = db.query(CalendarPerson.user_id, CalendarPerson.event_id).join(
            CalendarEvent, CalendarEvent.id == CalendarPerson.event_id).filter(
            CalendarEvent.id.in_({uuid.UUID(event) for _person, event in about}), CalendarEvent.state != cal.CANCELLED)
        about &= {(str(person), str(event)) for person, event in rows}
    people = {uuid.UUID(person) for person, _event in about}
    return {str(user.id) for user in db.query(User).filter(User.id.in_(people)) if cal.refusal(user) is None}
