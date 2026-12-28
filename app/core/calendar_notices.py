"""What people are told of the events they are in, beside what their open calendar pages read again: somebody invited
them, the time is another one, it is cancelled, or a vote they have no answer to ends soon. Each is a line in the bell
and a notice on their devices (app/core/push_notices.py); no email.

- Who organises the event is named to those they invited, as the server knows it. Whoever suggests another time is
  named to the organiser where the member list of a vault would name them, and is "Somebody" else. What the event is,
  or when, is in no notice: the server does not know the one, and the page shows both. One line in the bell says when:
  that an organiser keeps the time, for whoever suggested another one. No device is told it.
- Nobody is told of what is over, of what they did themselves, or twice of one save: whoever is invited is not also
  told that the time is another one. Somebody taken out is not told: their page shows the event no more.
- The bell has one line for each event and kind, the newest; a cancellation takes the others of its event away.
- Best-effort and after the commit: what was saved stands, whatever becomes of its notices.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Set, Tuple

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
    cal.KEPT: "{name} keeps the time",
    VOTE: "A vote about the time of an event of {name} ends soon",
}
AGAIN = ". Please answer again."                 # to those whose answers a new time took away
_OF_THE_TIME = (cal.NEW_TIME, cal.TAKEN, cal.KEPT)          # the newest of these takes the place of the others
SOMEBODY = "Somebody"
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
    for kind in (cal.INVITED, cal.TAKEN, cal.KEPT, cal.NEW_TIME, cal.OFF, cal.SUGGESTED):
        for one in news:
            people = sorted(one.people - told) if one.kind == kind else ()
            if people:
                told.update(people)
                for some, again in ((set(people) - one.again, False), (set(people) & one.again, True)):
                    if some:
                        _tell(kind, one.event_id, sorted(some), by, again, one.starts)


def _tell(kind: str, event_id, people: List[str], by: Optional[tuple], again: bool,
          starts: Optional[datetime] = None) -> None:
    from app.api.api_server import _notify_users
    from app.core import push_notices
    if kind == cal.SUGGESTED:                       # said to one person, the organiser
        title, body = _WORDS[kind].format(name=_name_for(people[0], by)), None
    else:
        title, body = (_WORDS[kind].format(name=by[1]), None) if by else ORGANISER_GONE
    if again:
        title += AGAIN
    if kind == cal.KEPT:                            # said to one person
        title += _when(starts, people[0])
    # Several people's suggestions for one event stand beside each other; everything else has one line for each event.
    prefix = _prefix(kind, event_id) + (f":{by[0]}" if kind == cal.SUGGESTED else "")
    gone = _WORDS if kind == cal.OFF else _OF_THE_TIME if kind in _OF_THE_TIME else ()
    people = _make_way(people, [prefix, *(_prefix(one, event_id) for one in gone)])
    _notify_users(people, kind_of(kind), title, body, target=_of(event_id), dedup_prefix=prefix)
    push_notices.after_event(kind_of(kind), by and by[0], event_id, people)


def shown_to(db, person, account_id, name: str) -> str:
    """``name``, the username of ``account_id``, where the member list of a vault shows it to ``person``
    (contacts.names_shown), and so the event's own page; else "Somebody"."""
    from app.core import contacts, policy_settings
    from app.core.models import User
    viewer = db.get(User, uuid.UUID(str(person)))
    if viewer is None:
        return SOMEBODY
    blob = contacts.stored_settings(db)
    named = contacts.names_shown(db, viewer, [str(account_id)], contacts.policy(blob=blob),
                                 scope=policy_settings.search_scope(blob))
    return name if named is None or str(account_id) in named else SOMEBODY


def _name_for(person: str, by: tuple) -> str:
    from app.core.database import get_db_context
    try:
        with get_db_context() as db:
            return shown_to(db, person, *by)
    except Exception as exc:  # noqa: BLE001 -- a name is not told where it is not known that it may be
        print(f"⚠ calendar notice without a name: {type(exc).__name__}")
        return SOMEBODY


def _when(starts: Optional[datetime], person: str) -> str:
    """": Tue 9 March, 10:00." in the time zone ``person`` gave their calendar; "." where it is not one time or they
    gave none: a time in another zone than theirs would be a wrong one."""
    from zoneinfo import ZoneInfo
    from app.core.database import get_db_context
    from app.core.models import CalendarBook
    try:
        with get_db_context() as db:
            zone = db.query(CalendarBook.zone).filter(CalendarBook.user_id == uuid.UUID(person)).scalar()
        if starts is None or not zone:
            return "."
        there = starts.replace(tzinfo=timezone.utc).astimezone(ZoneInfo(zone))
        return f": {there:%a} {there.day} {there:%B}, {there:%H:%M}."
    except Exception as exc:  # noqa: BLE001 -- the line says who keeps the time, and the page when that is
        print(f"⚠ calendar notice without its time: {type(exc).__name__}")
        return "."


def tell_of_vote(event_id, ends: int, people: Iterable[str], organiser_id, name: str) -> List[str]:
    """The vote ends soon, for ``people`` who have no answer to it: once for each vote's end, whichever process asks
    (the notice ledger). Who was told."""
    from app.api.api_server import _notify_users
    from app.core import push_notices
    told = _notify_users(_make_way(sorted(people), ()), kind_of(VOTE), _WORDS[VOTE].format(name=name),
                         target=_of(event_id), dedup_prefix=f"{_prefix(VOTE, event_id)}:{ends}", once=True)
    if told:
        push_notices.after_event(kind_of(VOTE), organiser_id, event_id, told)
    return told


def _of(event_id) -> str:
    """Where a line in the bell leads: to its event. A notice on a device leads to the calendar and names none."""
    return f"{TARGET}/{event_id}"


def people_named(db, viewer, lines) -> Dict[uuid.UUID, dict]:
    """Whom those of the lines ``lines`` in the bell of ``viewer`` name that are about an event, by the line's id:
    ``{"id", "username", "at"}``, ``at`` being where in its title the name stands, and ``photo`` by the photo's own
    rule. So a page can draw the name as everywhere else. Nobody else than the line names already: one that says
    "Somebody", one of a person who has another name by now, and one of an event ``viewer`` is not in any more are
    text and stay it."""
    from app.core import contacts, policy_settings, profile_photos
    from app.core.models import CalendarEvent, CalendarPerson, User
    about = {}
    for line in lines:
        kind, (where, _slash, event) = str(line.type)[len(KEY) + 1:], (line.target or "").partition("/")
        if where == TARGET and event and kind in _WORDS and kind_of(kind) == line.type:
            about[line.id] = (kind, uuid.UUID(event), line)
    if not about:
        return {}
    organisers = dict(db.query(CalendarEvent.id, CalendarEvent.organiser_id).join(
        CalendarPerson, CalendarPerson.event_id == CalendarEvent.id).filter(
        CalendarPerson.user_id == viewer.id, CalendarEvent.id.in_({event for _kind, event, _line in about.values()})))
    by = {id_: _suggested_by(line) if kind == cal.SUGGESTED else organisers[event]
          for id_, (kind, event, line) in about.items() if event in organisers}
    names = dict(db.query(User.id, User.username).filter(User.id.in_({one for one in by.values() if one})))
    # Whoever invites somebody shows themselves to them; who suggests another time does not (shown_to).
    suggest = [str(who) for id_, who in by.items() if who and about[id_][0] == cal.SUGGESTED]
    blob = contacts.stored_settings(db) if suggest else None
    shown = contacts.names_shown(db, viewer, suggest, contacts.policy(blob=blob),
                                 scope=policy_settings.search_scope(blob)) if suggest else None
    named = {}
    for id_, who in by.items():
        kind, _event, line = about[id_]
        before, after = _WORDS[kind].split("{name}")
        name = names.get(who)
        if name and line.title.startswith(before + name + after) and (
                kind != cal.SUGGESTED or shown is None or str(who) in shown):
            named[id_] = {"id": str(who), "username": name, "at": len(before)}
    profile_photos.add_to(db, viewer, list(named.values()))
    return named


def _suggested_by(line) -> Optional[uuid.UUID]:
    """Who suggested the time a line is about: its key says so (_tell)."""
    parts = (line.dedup_key or "").split(":")
    return uuid.UUID(parts[2]) if len(parts) == 4 else None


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
