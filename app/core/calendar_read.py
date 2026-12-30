"""What a page is told of the calendar (app/core/calendar.py has the rules and the writes).

``window``: the events of at most 62 days, each only as its id and a tag that is another one after any change its
reader can see. ``read``: the events a page does not have, or has with another tag, whole, all as of one moment;
``notes``: what was written to the answers of one. So nothing has to be remembered about what was deleted, and a page
that was away for a week asks the same as any other.

**The tag** carries the revision and the beginning of the text's hash, so a page reads an event again also after a
backup was restored under it, and words drawn anew at every other change. Where the organiser hides who is invited, no
answer and nobody who comes or goes changes the tag of another than the organiser: it does not say how many there are,
nor when one of them answers.
"""
from __future__ import annotations

import base64
import uuid
from datetime import datetime, timedelta
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

from app.core import calendar as cal
from app.core import calendar_format as cf
from app.core import calendar_settings as cs
from app.core import readers
from app.core.calendar import CalendarError, as_id, month_of, require

WINDOW_DAYS = 62
READ_AT_ONCE = 50
NOTES_AT_ONCE = 100
KEYS_AT_ONCE = cal.MOST_PEOPLE
LEFT_SHOWN = 100
WAITING_SHOWN = 20
READ_BYTES = 1024 * 1024            # of one answer; one event always fits
# What an event takes of an answer, about: itself with its key, and each person, time, answer and note beside its text.
AN_EVENT, A_PERSON, A_TIME, AN_ANSWER, A_NOTE = 4096, 240, 32, 80, 7168
A_TAG = 128
AN_EVENT_LEFT = 512
AN_ID = 40
TOO_MANY = "Ask for at most {} at once."


def own(db, user, starts: Optional[Sequence[datetime]] = None) -> List[str]:
    """The ids of the events ``user`` organises: all of them, or those that have a time that begins at one of
    ``starts``, whatever became of it, with those that tell the server no times."""
    from app.core.models import CalendarEvent, CalendarTime
    require(user)
    query = db.query(CalendarEvent.id).filter(CalendarEvent.organiser_id == user.id)
    if starts is not None:
        its = db.query(CalendarTime.event_id).filter(CalendarTime.event_id == CalendarEvent.id)
        query = query.filter(its.filter(CalendarTime.starts_at.in_(starts)).exists() | ~its.exists())
    return [str(id_) for (id_,) in query.order_by(CalendarEvent.id)]


def _within(ids: Sequence, most: int) -> None:
    if len(ids) > most:
        raise CalendarError(422, TOO_MANY.format(most), "too_long")


# --------------------------------------------------------------------------- which events there are

class Tagged(NamedTuple):
    id: str
    tag: str


def _tag(event, mine, own: bool) -> str:
    """Another value after any change that ``mine``'s person can see, but for another username or photo."""
    return _words_of_tag(event, mine.mark, own)


def _words_of_tag(event, mark: str, own: bool) -> str:
    return ".".join((str(event.revision), event.text_sha384[:12], event.mark, *([event.organiser_mark] if own else []),
                     mark))


def _window(db, user, first: datetime, last: datetime):
    from app.core.models import CalendarEvent, CalendarPerson
    require(user)
    if not timedelta(0) <= last - first <= timedelta(days=WINDOW_DAYS):
        raise CalendarError(422, f"Ask for at most {WINDOW_DAYS} days at once.", "too_long")
    return db.query(CalendarEvent, CalendarPerson).join(
        CalendarPerson, CalendarPerson.event_id == CalendarEvent.id).filter(
        CalendarPerson.user_id == user.id, CalendarEvent.month_from <= month_of(last),
        CalendarEvent.month_to >= month_of(first))


def window_size(db, user, first: datetime, last: datetime) -> int:
    """About how many bytes ``window`` takes."""
    return _window(db, user, first, last).count() * A_TAG


def window(db, user, first: datetime, last: datetime) -> List[Tagged]:
    """The events of ``user`` in the months that hold ``first`` to ``last`` (at most 62 days), as (id, tag)."""
    from sqlalchemy.orm import load_only
    from app.core.models import CalendarEvent, CalendarPerson
    rows = _window(db, user, first, last).options(
        load_only(CalendarEvent.revision, CalendarEvent.text_sha384, CalendarEvent.mark, CalendarEvent.organiser_mark,
                  CalendarEvent.organiser_id), load_only(CalendarPerson.mark)).order_by(CalendarEvent.id)
    return [Tagged(str(event.id), _tag(event, mine, event.organiser_id == user.id)) for event, mine in rows]


# --------------------------------------------------------------------------- what waits for somebody

class Waiting(NamedTuple):
    count: int
    events: List[Tagged]                # the soonest, WAITING_SHOWN at most


def waiting_size() -> int:
    """About how many bytes ``waiting`` takes at the most."""
    return 2 * (AN_ID + WAITING_SHOWN * A_TAG)


def waiting(db, user) -> Dict[str, Waiting]:
    """What still to come waits for ``user``: ``answers``, the events they are invited to and have said nothing to
    since it was asked last; ``suggestions``, their own in which somebody suggests another time. An answer to one time
    of a series counts as one, since they have seen what they are invited to. Nothing waits in what is cancelled, or in
    an event whose organiser has no account any more: nobody would hear the answer."""
    from sqlalchemy import and_, exists, func, or_, select
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson, CalendarTime
    require(user)
    now = datetime.utcnow()
    valid = exists().where(CalendarAnswer.event_id == CalendarEvent.id,
                           CalendarAnswer.revision >= CalendarEvent.asked_revision)
    # What is still to come began a month ago at most: of a long series, the many times before that are not looked at.
    soonest = select(CalendarTime.starts_at).where(
        CalendarTime.event_id == CalendarEvent.id, CalendarTime.what == 0, CalendarTime.ends_at > now,
        CalendarTime.starts_at > now - timedelta(days=cal.MOST_DAYS_LONG)).order_by(
        CalendarTime.starts_at).limit(1).scalar_subquery()
    open_ = select(CalendarEvent.id, CalendarEvent.revision, CalendarEvent.text_sha384, CalendarEvent.mark,
                   CalendarEvent.organiser_mark, CalendarPerson.mark.label("mine"), soonest.label("soonest")).join(
        CalendarPerson, CalendarPerson.event_id == CalendarEvent.id).where(
        CalendarPerson.user_id == user.id, CalendarEvent.state != cal.CANCELLED,
        CalendarEvent.month_to >= month_of(now))
    found = {}
    for name, whose in (
            ("answers", and_(CalendarEvent.organiser_id != user.id,                 # and there is one
                             ~valid.where(CalendarAnswer.user_id == user.id))),
            ("suggestions", and_(CalendarEvent.organiser_id == user.id,
                                 valid.where(CalendarAnswer.suggestion == cal.MADE)))):
        # Worked out for this person's events once, and never for everybody's: PostgreSQL is told to keep the two steps
        # apart. The count comes with the rows, so nothing is looked through twice.
        its = open_.where(whose).cte("its").prefix_with("MATERIALIZED", dialect="postgresql")
        rows = db.execute(select(its, func.count().over().label("all")).where(
            or_(its.c.soonest.isnot(None), ~exists().where(CalendarTime.event_id == its.c.id))).order_by(
            its.c.soonest.is_(None), its.c.soonest, its.c.id).limit(WAITING_SHOWN)).all()
        found[name] = Waiting(rows[0].all if rows else 0, [
            Tagged(str(row.id), _words_of_tag(row, row.mine, name == "suggestions")) for row in rows])
    return found


# --------------------------------------------------------------------------- the events

def one_moment(db) -> None:
    """From here to its end, everything on ``db`` is read as the database stood at the next statement: an event's text,
    its key, its times and its people are then of one revision, whatever is written meanwhile. What was open on it ends
    here, unsaved."""
    db.rollback()
    if db.get_bind().dialect.name == "postgresql":
        db.connection(execution_options={"isolation_level": "REPEATABLE READ"})


class _Fits(NamedTuple):
    now: List[uuid.UUID]
    more: List[uuid.UUID]
    bytes: int


def _fits(db, user, ids: Sequence) -> _Fits:
    """Which of ``ids`` one answer takes, and about how many bytes that is."""
    require(user)
    _within(ids, READ_AT_ONCE)
    ids = list(dict.fromkeys(as_id(i) for i in ids))
    sizes = _sizes(db, user, ids)
    now, more, taken = [], [], 0
    for id_ in ids:
        if id_ in sizes:
            fits = not now or taken + sizes[id_] <= READ_BYTES
            (now if fits and not more else more).append(id_)
            taken += sizes[id_] if fits and not more else 0
    return _Fits(now, more, taken)


def read_size(db, user, ids: Sequence) -> int:
    """About how many bytes ``read`` takes."""
    return _fits(db, user, ids).bytes


def read(db, user, ids: Sequence, *, scope: str) -> dict:
    """The events among ``ids`` that ``user`` is in, whole, all of one moment. ``more``: ids left for the next request,
    where these were as much as one answer takes. An id that is in neither is no event of theirs any more."""
    require(user)
    one_moment(db)
    fits = _fits(db, user, ids)
    return {"events": _whole(db, user, fits.now, scope), "more": [str(id_) for id_ in fits.more]}


def _sizes(db, user, ids) -> Dict[uuid.UUID, int]:
    """About how many bytes of an answer each event of ``ids`` takes that ``user`` is in, from numbers the database
    knows without reading the texts. Only what they are shown of it counts (_event): how many events one answer takes
    can be seen, and would else say how many are in one whose people are hidden, and when somebody answers."""
    from sqlalchemy import and_, func, or_
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson, CalendarTime
    sizes = {id_: AN_EVENT + (text + (listed or 0 if organiser == user.id else 0)) * 4 // 3
             for id_, organiser, text, listed in db.query(
        CalendarEvent.id, CalendarEvent.organiser_id, cal.length(db, CalendarEvent.sealed_text),
        cal.length(db, CalendarEvent.list_text)).join(
        CalendarPerson, CalendarPerson.event_id == CalendarEvent.id).filter(
        CalendarPerson.user_id == user.id, CalendarEvent.id.in_(ids))}
    own = CalendarEvent.organiser_id == user.id
    for table, each, shown in (
            (CalendarPerson, A_PERSON, or_(own, CalendarEvent.people_visible, CalendarPerson.user_id.in_(
                (user.id, CalendarEvent.made_by)))),
            (CalendarTime, A_TIME, True),
            (CalendarAnswer, AN_ANSWER, or_(own, CalendarAnswer.user_id == user.id, and_(
                CalendarEvent.people_visible, CalendarAnswer.revision >= CalendarEvent.open_since)))):
        rows = db.query(table.event_id, func.count()).filter(table.event_id.in_(sizes))
        if shown is not True:
            rows = rows.join(CalendarEvent, CalendarEvent.id == table.event_id).filter(shown)
        for id_, count in rows.group_by(table.event_id):
            sizes[id_] += count * each
    return sizes


def _whole(db, user, ids, scope: str) -> List[dict]:
    from sqlalchemy import or_
    from app.core import contacts, profile_photos
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPastPerson, CalendarPerson, CalendarTime, User
    events = {e.id: e for e in db.query(CalendarEvent).filter(CalendarEvent.id.in_(ids))}
    own = [id_ for id_, event in events.items() if event.organiser_id == user.id]
    people, times, answers, left, moved = ({id_: [] for id_ in ids} for _ in range(5))
    # Whom they are not shown is not read either: how long an answer takes would else tell many from few.
    all_of = [id_ for id_, event in events.items() if event.organiser_id == user.id or event.people_visible]
    seen = or_(CalendarPerson.event_id.in_(all_of), CalendarPerson.user_id == user.id,
               CalendarPerson.user_id == CalendarEvent.made_by)
    # Only the reader's own key is read: those of 200 people are many.
    mine = {p.event_id: p for p in db.query(CalendarPerson).filter(
        CalendarPerson.event_id.in_(ids), CalendarPerson.user_id == user.id)}
    for row in db.query(CalendarPerson.event_id, CalendarPerson.user_id, CalendarPerson.key_sha384).join(
            CalendarEvent, CalendarEvent.id == CalendarPerson.event_id).filter(
            CalendarPerson.event_id.in_(ids), seen).order_by(CalendarPerson.added_at, CalendarPerson.user_id):
        people[row.event_id].append(row)
    for row in db.query(CalendarTime).filter(CalendarTime.event_id.in_(ids)).order_by(CalendarTime.starts_at):
        times[row.event_id].append([cf.seconds(row.starts_at), cf.seconds(row.ends_at), row.what])
    for row in db.query(CalendarAnswer.event_id, CalendarAnswer.user_id, CalendarAnswer.time_at, CalendarAnswer.answer,
                        CalendarAnswer.revision, CalendarAnswer.number, CalendarAnswer.suggestion,
                        CalendarAnswer.sealed_note.isnot(None).label("note")).filter(
            CalendarAnswer.event_id.in_(ids), or_(CalendarAnswer.event_id.in_(all_of),
                                                  CalendarAnswer.user_id == user.id)).order_by(CalendarAnswer.time_at):
        answers[row.event_id].append(row)
    for row in db.query(CalendarPastPerson.event_id, CalendarPastPerson.user_id, CalendarPastPerson.closed).filter(
            CalendarPastPerson.event_id.in_(own), CalendarPastPerson.left_with.isnot(None)).order_by(
            CalendarPastPerson.since, CalendarPastPerson.user_id):
        left[row.event_id].append(row)
    for row in db.query(CalendarEvent.series_id, CalendarEvent.replaces, CalendarEvent.id).filter(
            CalendarEvent.series_id.in_(own)).order_by(CalendarEvent.replaces):
        moved[row.series_id].append([cf.seconds(row.replaces), str(row.id)])
    there = _in_its_moved(db, [id_ for id_ in own if moved[id_]])
    listed = {row.user_id for rows in (*people.values(), *left.values()) for row in rows}
    named = contacts.names_shown(db, user, [str(i) for i in listed], contacts.policy(db), scope=scope)
    every = {id_: name for id_, name in db.query(User.id, User.username).filter(User.id.in_(listed))}
    names = {id_: name for id_, name in every.items() if named is None or str(id_) in named or id_ == user.id}
    keys = cal.keys_of(db, {row.user_id for id_ in own for row in people[id_]})
    # That somebody has a key by now is for who may still invite them to know.
    new = {row.user_id for id_ in own for row in people[id_] if keys.get(row.user_id) not in (None, row.key_sha384)}
    may = cal.in_reach(db, user, new, scope, in_it=True)
    keys = {id_: key for id_, key in keys.items() if id_ not in new or id_ == user.id or str(id_) in may}
    # Whoever invites somebody shows themselves to them, here as in the bell. Of the others in the event those are named
    # whom the member list of a vault would name.
    whole = [_event(user, events[id_], mine[id_], people[id_], times[id_], answers[id_], left[id_], moved[id_],
                    {**names, events[id_].made_by: every.get(events[id_].made_by)}, keys, there) for id_ in ids]
    # A photo follows a name that is shown, as in the chats, and is asked for once for all of them.
    profile_photos.add_to(db, user, [row for event in whole for row in (*event["people"], *event.get("left", ()))
                                     if row["name"]])
    return whole


def _in_its_moved(db, series) -> Dict[tuple, int]:
    """In how many of the events that stand for times of each of ``series`` somebody is, or was: (series, person) ->
    number. Who came to the series after a time was moved, or came back to it, was never in that event."""
    from sqlalchemy import func
    from app.core.models import CalendarEvent, CalendarPastPerson, CalendarPerson
    found: Dict[tuple, int] = {}
    for table in (CalendarPerson, CalendarPastPerson) if series else ():
        for one, person, count in db.query(CalendarEvent.series_id, table.user_id, func.count()).join(
                table, table.event_id == CalendarEvent.id).filter(CalendarEvent.series_id.in_(series)).group_by(
                CalendarEvent.series_id, table.user_id):
            found[one, person] = found.get((one, person), 0) + count
    return found


def _event(user, event, mine, people, times, answers, left, moved, names, keys, there) -> dict:
    """One event as ``user`` sees it. ``names``: of those they are shown by name; another one of the ``people`` has an
    account all the same, and None for a name. That somebody suggested another time is said to them and the organiser
    alone. The others in it and what they answered: the organiser always, the invited where the organiser lets them,
    but for answers from before that (_whole reads nobody else). The organiser alone is told how many there are where
    they are hidden, who left (``closed``: and cannot come back), who has no key that opens the event (``stale``: they
    have an encryption key, and the event was not wrapped for that one), which events stand for times of it
    (``moved``), and of how many of those somebody has never been part (``missing``). ``was``: when it began before it
    had these times, for whoever answered it then. ``asked_revision``: the first one whose answers count. Whoever has no
    answer from before the first (0) of their own reads 1 there, or it would say that somebody they are not shown has
    answered."""
    own = event.organiser_id == user.id
    before = any(row.user_id == user.id and row.revision < event.asked_revision for row in answers)
    # 0 says that somebody's answer went along without the others seeing it (cal._take_along).
    along = own or any(row.user_id == user.id and row.revision == 0 for row in answers)
    said: Dict[uuid.UUID, list] = {}
    for row in answers:
        if own or row.user_id == user.id or (event.people_visible and row.revision >= event.open_since):
            said.setdefault(row.user_id, []).append({
                "answer": row.answer, "time": cf.seconds(row.time_at), "revision": row.revision,
                **({"number": row.number, "note": row.note, "suggestion": row.suggestion}
                   if own or row.user_id == user.id else {})})
    return {
        "id": str(event.id), "tag": _tag(event, mine, own), "revision": event.revision,
        "text_sha384": event.text_sha384, "state": event.state, "vote_ends": _at(event.vote_ends),
        "asked_revision": event.asked_revision if along else max(1, event.asked_revision),
        **({"was": _at(event.was_at)} if before and event.was_at else {}),
        "all_day": event.all_day, "own": own,
        "organiser": str(event.made_by), "organiser_deleted": event.organiser_id is None,
        "cancelled_from": _at(event.cancelled_from),
        "readers": event.readers, "people_visible": event.people_visible,
        "series": str(event.series_id) if event.series_id else None, "replaces": _at(event.replaces),
        "text": _b64(event.sealed_text), "key": mine.sealed_key, "key_sha384": mine.key_sha384,
        "key_revision": mine.key_revision, "sender_key": mine.sender_key,
        "times": times, "months": [event.month_from, event.month_to],
        "people": [{"id": str(row.user_id), "name": names.get(row.user_id), "answers": said.get(row.user_id, []),
                    **({"has_key": row.key_sha384 is not None,
                        "stale": keys.get(row.user_id) not in (None, row.key_sha384),
                        "missing": len(moved) - there.get((event.id, row.user_id), 0) if moved else 0} if own else {})}
                   for row in people],
        "invited": sum(row.user_id != event.made_by for row in people) if own or event.people_visible else None,
        "mine": {"shows_as": mine.shows_as, "reminder_minutes": mine.reminder_minutes, "answers": mine.answer_no},
        **({"left": [{"id": str(row.user_id), "name": names.get(row.user_id), "closed": row.closed} for row in left],
            "moved": moved,
            "list": {"number": event.list_number, "text": _b64(event.list_text), "text_sha384": event.list_sha384,
                     "key": event.list_key, "key_sha384": event.list_key_sha384,
                     "sender_key": event.list_sender_key}} if own else {}),
        "changed_at": event.changed_at.isoformat() + "Z"}


def _at(moment: Optional[datetime]) -> Optional[int]:
    return cf.seconds(moment) if moment is not None else None


def _b64(raw: Optional[bytes]) -> Optional[str]:
    return base64.b64encode(raw).decode("ascii") if raw else None


# --------------------------------------------------------------------------- the notes

def _notes(db, user, event_id, after):
    """The notes to one event that ``user`` may read, in the order they are asked for, and whether they are its
    organiser."""
    from sqlalchemy import or_
    from app.core.models import CalendarAnswer, CalendarEvent, CalendarPerson
    require(user)
    row = db.query(CalendarEvent.id, CalendarEvent.organiser_id).join(
        CalendarPerson, CalendarPerson.event_id == CalendarEvent.id).filter(
        CalendarEvent.id == as_id(event_id), CalendarPerson.user_id == user.id).first()
    if row is None:
        raise CalendarError(404, cal.NOT_FOUND)
    own = row.organiser_id == user.id
    return own, db.query(CalendarAnswer).filter(
        CalendarAnswer.event_id == row.id, CalendarAnswer.sealed_note.isnot(None),
        or_(CalendarAnswer.user_id == user.id, own), *([CalendarAnswer.id > as_id(after)] if after else [])).order_by(
        CalendarAnswer.id).limit(NOTES_AT_ONCE + 1)


def notes_size(db, user, event_id, after=None) -> int:
    """About how many bytes ``notes`` takes."""
    return _notes(db, user, event_id, after)[1].count() * A_NOTE


def notes(db, user, event_id, after=None) -> dict:
    """What was written to the answers of one event, for its organiser all of it, for anybody else in it their own:
    each with the key wrapped for the reader. ``more``: what to send as ``after`` for the rest."""
    own, rows = _notes(db, user, event_id, after)
    found = rows.all()
    return {"notes": [{
        "person": str(n.user_id), "time": cf.seconds(n.time_at), "number": n.number, "revision": n.revision,
        "answer": n.answer, "suggestion": n.suggestion, "text": _b64(n.sealed_note),
        "readers": n.readers, "sender_key": n.sender_key,
        "key": n.sealed_organiser_key if own else n.sealed_own_key,
        "key_sha384": n.organiser_key_sha384 if own else n.own_key_sha384} for n in found[:NOTES_AT_ONCE]],
        "more": str(found[NOTES_AT_ONCE - 1].id) if len(found) > NOTES_AT_ONCE else None}


# --------------------------------------------------------------------------- keys

def keys_from_the_vault(db, user, ids: Sequence) -> List[dict]:
    """For somebody in an event that the vault can open too, and who has no encryption key, or another one than the
    event was wrapped for: its key from the server's copy, with the revision it opens; or ``why`` there is none
    (``cannot_open``, never as if there were no text). Who asked is written down before a key is handed out
    (readers.open_copies). An id left out is no event of theirs, one that is for its people only, or one whose key they
    have."""
    from app.core.models import CalendarEvent, CalendarPerson
    require(user)
    _within(ids, READ_AT_ONCE)
    own = cal.keys_of(db, [user.id]).get(user.id)
    items = [readers.Item(cs.EVENT, id_, revision, text) for id_, revision, text, wrapped_for in db.query(
        CalendarEvent.id, CalendarEvent.revision, CalendarEvent.sealed_text, CalendarPerson.key_sha384).join(
            CalendarPerson, CalendarPerson.event_id == CalendarEvent.id).filter(
            CalendarPerson.user_id == user.id, CalendarEvent.readers == readers.SERVER,
            CalendarEvent.id.in_([as_id(i) for i in ids])) if own is None or wrapped_for != own]
    opened = readers.open_copies(db, items, why=readers.FOR_A_PERSON_WITHOUT_A_KEY, person=user)
    return [{"id": str(item.id), "revision": item.number, **(
        {"why": opened[item.id].why} if isinstance(opened[item.id], readers.NoKey)
        else {"key": base64.b64encode(opened[item.id]).decode("ascii")})} for item in items]


def public_keys(db, user, ids: Sequence, *, scope: str) -> List[dict]:
    """The encryption keys ``user``'s page seals for: of people they may invite, of whoever may stay in an event of
    theirs, of the organiser of an event they are in, and their own. Everybody else is answered as somebody without a
    key, for every reason alike: nobody by that id, out of reach, no key set up. When a key was set up, and whether
    that was soon after an administrator changed the account (as the share dialog shows it), is said of people they
    may invite."""
    from sqlalchemy import select
    from sqlalchemy.orm import aliased
    from app.core.models import CalendarEvent, CalendarPerson, UserKeyPair
    from app.services import zk_key_proof
    require(user)
    _within(ids, KEYS_AT_ONCE)
    ids = list(dict.fromkeys(as_id(i) for i in ids))
    may = cal.in_reach(db, user, ids, scope)
    me = aliased(CalendarPerson)
    places = db.query(CalendarPerson.user_id).join(
        CalendarEvent, CalendarEvent.id == CalendarPerson.event_id).filter(CalendarPerson.user_id.in_(ids)).distinct()
    invited = [row[0] for row in places.filter(CalendarEvent.organiser_id == user.id) if str(row[0]) not in may]
    stay = cal.in_reach(db, user, invited, scope, in_it=True)
    known = {id_ for id_ in invited if str(id_) in stay} | {row[0] for row in places.filter(
        CalendarEvent.organiser_id == CalendarPerson.user_id,
        CalendarEvent.id.in_(select(me.event_id).where(me.user_id == user.id)))}
    pairs = {pair.user_id: pair for pair in db.query(UserKeyPair).filter(UserKeyPair.user_id.in_(ids))}
    hashes = cal.keys_of(db, ids)
    found = []
    for id_ in ids:
        pair, reached = pairs.get(id_), str(id_) in may
        if id_ not in hashes or not (reached or id_ in known or id_ == user.id):
            found.append({"id": str(id_), "public_key": None})
            continue
        found.append({
            "id": str(id_), "public_key": base64.b64encode(zk_key_proof.public_point(pair.public_key)).decode("ascii"),
            "key_sha384": hashes[id_], "fingerprint": pair.fingerprint,
            "registered_at": pair.created_at.isoformat() if reached and pair.created_at else None,
            "registered_after_admin_change": pair.registered_after_admin_change if reached else None})
    return found


# --------------------------------------------------------------------------- one's own

def left(db, user, after: Optional[str] = None, *, scope: str) -> dict:
    """The events ``user`` left and can come back to, the last first, LEFT_SHOWN at most: whose it is, when it began and
    when they left it, all as it was then. What became of it since is not theirs to know. Where they cannot come back,
    because the organiser may not reach them any more, closed the way or deleted the event, it is not in the list.
    ``more``: what to send as ``after`` for the rest."""
    from sqlalchemy import and_, or_
    from app.core.models import CalendarEvent, CalendarPastPerson, User
    require(user)
    past = CalendarPastPerson
    rows = db.query(past.event_id, past.since, past.first_at, past.first_month, CalendarEvent.organiser_id).join(
        CalendarEvent, CalendarEvent.id == past.event_id).filter(
        past.user_id == user.id, past.left_with == past.event_id, past.closed.is_(False),
        CalendarEvent.organiser_id.isnot(None))
    if after:
        since, id_ = _place_in_the_list(after)
        rows = rows.filter(or_(past.since < since, and_(past.since == since, past.event_id > id_)))
    rows = rows.order_by(past.since.desc(), past.event_id).limit(LEFT_SHOWN + 1).all()
    shown, more = rows[:LEFT_SHOWN], len(rows) > LEFT_SHOWN
    names = {}
    for organiser in db.query(User).filter(User.id.in_({row.organiser_id for row in shown})):
        if cal.in_reach(db, organiser, [user.id], scope):
            names[organiser.id] = organiser.username
    return {"events": [{
        "id": str(row.event_id), "starts_at": _at(row.first_at), "month": row.first_month,
        "organiser": names[row.organiser_id],
        "left_at": row.since.isoformat() + "Z"} for row in shown if row.organiser_id in names],
        "more": f"{shown[-1].since.isoformat()}~{shown[-1].event_id}" if more else None}


def _place_in_the_list(after: str) -> Tuple[datetime, uuid.UUID]:
    try:
        since, id_ = after.split("~")
        return datetime.fromisoformat(since), uuid.UUID(id_)
    except ValueError:
        raise CalendarError(422, "This is no place in the list.", "not_a_place") from None


def book(db, user) -> dict:
    """``user``'s own calendar: what the server works with, and the sealed part."""
    from app.core.models import CalendarBook
    require(user)
    row = db.get(CalendarBook, user.id)
    starts = {c.name: c.default.arg for c in CalendarBook.__table__.columns if c.default is not None}
    return {**{name: getattr(row, name) if row else starts.get(name) for name in cal.Habits.__dataclass_fields__},
            "revision": row.revision if row else 0, "text": _b64(row.sealed_text) if row else None,
            **{name: getattr(row, column) if row else None for name, column in (
                ("text_sha384", "text_sha384"), ("key", "sealed_key"), ("key_sha384", "key_sha384"),
                ("sender_key", "sender_key"))}}
