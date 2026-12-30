"""The calendar's rules (app/core/calendar.py, calendar_read.py, calendar_gone.py), offline on a real
database with its foreign keys enforced: who may see, change and answer an event, what a write must name, whose keys go
with it, and what a page is told. tests/test_calendar_reach.py: whom one may invite, who hears of whom, the limits.

The sealed texts here are a stand-in of the test's own (``Toy``). What the calendar's pages write is tested with the
page itself (test_calendar_keys_js.py, test_ui_calendar_window.py) and against the vectors (test_calendar_vectors.py).
"""
import base64
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import sqlalchemy as sa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _held_clock import hold  # noqa: E402
from test_host_accounts import _insert, _person, _rows, world  # noqa: E402,F401

from app.core import calendar as cal  # noqa: E402
from app.core import calendar_format as cf  # noqa: E402
from app.core import calendar_gone as gone  # noqa: E402
from app.core import calendar_read as look  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import profile_photo_settings, readers, settings_registry  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.services import zk_key_proof  # noqa: E402

pytestmark = pytest.mark.unit

SCOPE = "deployment"
KEY = b"k" * 32
# What the calendar takes for now, whatever day it is: in the modules that ask for the time, and in the columns that
# fill themselves with it (tests/_held_clock.py).
NOW = datetime(2026, 12, 21, 12)
ASK = (cal, look, gone)
FILLED = (m.CalendarEvent.created_at, m.CalendarPerson.added_at, m.CalendarPastPerson.since,
          m.CalendarAnswer.answered_at, m.CalendarBook.changed_at)
DAY = datetime(2027, 3, 1)
NINE = (DAY + timedelta(hours=9), DAY + timedelta(hours=10), 0)
WEEKLY = tuple((NINE[0] + timedelta(weeks=n), NINE[1] + timedelta(weeks=n), 0) for n in range(4))
LATER = (DAY + timedelta(days=1, hours=10), DAY + timedelta(days=1, hours=11), 0)


class Toy:
    """A sealed text of the test: its own words, the key that opens it, and what stands in it."""

    @staticmethod
    def seal(words, key=KEY, **inside):
        return base64.b64encode(json.dumps([words, key.decode(), inside]).encode()).decode()

    @staticmethod
    def check(_kind, raw):
        if not raw.startswith(b"["):
            raise cf.ShapeError("no toy")

    @staticmethod
    def open(key, text, beside):
        _words, its_key, inside = json.loads(text)
        if key.decode() != its_key or any(str(beside[name]) != value for name, value in inside.items()):
            raise ValueError("does not fit")


def _pair():
    pem = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return pem, hashlib.sha384(zk_key_proof.public_point(pem)).hexdigest()


PAIRS = [_pair() for _ in range(6)]
POINT = {sha: base64.b64encode(zk_key_proof.public_point(pem)).decode() for pem, sha in PAIRS}


def wrap_for(person, words="a key", kind=cf.EVENT):
    head = cf.WRAP[kind] + b"\4"
    said = f"{words[:40]} for {person}".encode()
    return base64.b64encode(head + said.ljust(cf.WRAP_BYTES - len(head), b".")).decode()


@pytest.fixture
def w(world, monkeypatch):  # noqa: F811
    hold(monkeypatch, NOW, *ASK, *FILLED)
    monkeypatch.setattr(cf, "READY", True)
    monkeypatch.setattr(cf, "check_text", Toy.check)
    monkeypatch.setattr(cf, "open_event", Toy.open)
    monkeypatch.setattr(cf, "open_note", Toy.open)
    monkeypatch.setattr(settings, "settings_locked_keys", "")
    world.key = {}
    for name, (pem, sha) in zip(("ada", "bob", "cyd", "dan"), PAIRS):
        setattr(world, name, _person(world, name))
        _insert(world, "user_keypairs", user_id=getattr(world, name), public_key=pem, fingerprint=sha[:64])
        world.key[getattr(world, name)] = sha
    world.eve = _person(world, "eve")                       # has no encryption key

    def rule(value):
        settings_registry._cache.rows = {**settings_registry._cache.rows, "calendar_readers": (value, 1)}
    world.rule = rule
    return world


def _me(db, user_id, **marks):
    user = db.get(m.User, user_id)
    for name, value in marks.items():
        setattr(user, name, value)
    return user


def _wraps(w, *people, **other):
    return {p: (wrap_for(p), w.key[p]) if p in w.key else None for p in people}


def _row(w, id_):
    with w.factory() as db:
        return db.get(m.CalendarEvent, id_)


def _seen(w, id_, revision):
    """What a page read that began from ``revision``: with the text there is now."""
    row = _row(w, id_)
    return cal.Seen(revision, row.text_sha384 if row else None)


def _listed(w, organiser, id_=None):
    row = _row(w, id_) if id_ else None
    return cal.Listed(Toy.seal(f"list of {organiser}"), row.list_number + 1 if row else 1,
                      (wrap_for(organiser, kind=cf.LIST), w.key[organiser]), row.list_sha384 if row else None)


def _asked(w, id_, times, all_day=False, months=None):
    """Since which revision answers count once the event ``id_`` is saved with these times, as a page works it out."""
    row = _row(w, id_) if id_ else None
    if row is None:
        return 1
    was = _times(w, id_)
    had = {time[:2] for time in was if time[2] == 0}
    other = (row.all_day != all_day or bool(was) != bool(times) or (row.month_from, row.month_to) != months
             if not times else row.all_day != all_day or not was
             or any(tuple(time[:2]) not in had for time in times if time[2] == 0))
    return row.revision + 1 if other else max(1, row.asked_revision)


def _save(w, organiser, *invited, words="Lunch", times=(NINE,), readers_="nobody", key=None, before=None, inside=None,
          of=None, **more):
    return cal.Save(**{"text": Toy.seal(words, **(inside or {})), "sender_key": w.key[organiser],
                       "shown": cal.Shown(readers_, before, key), "people": _wraps(w, organiser, *invited),
                       "list": _listed(w, organiser, of), "times": times,
                       "asked": _asked(w, of, times, more.get("all_day", False), more.get("months")), **more})


def _create(w, organiser, *invited, id_=None, series=None, replaces=None, **more):
    with w.factory() as db:
        return cal.create(db, _me(db, organiser), id_ or uuid.uuid4(), _save(w, organiser, *invited, **more),
                          scope=SCOPE, series=series, replaces=replaces)


def _all_but(w, id_, *stay):
    """Whom a page takes out that read the event as it is and keeps ``stay``."""
    with w.factory() as db:
        return frozenset(who for (who,) in db.query(m.CalendarPerson.user_id).filter(
            m.CalendarPerson.event_id == id_)) - set(stay)


def _change(w, organiser, id_, began_from, *invited, before="nobody", drops=(), **more):
    more = {"out": _all_but(w, id_, organiser, *invited), **more}
    with w.factory() as db:
        return cal.change(db, _me(db, organiser), id_, _seen(w, id_, began_from),
                          _save(w, organiser, *invited, before=before, of=id_, **more), scope=SCOPE, drops=drops)


def _times(w, id_, **what):
    """The times of an event as they are, but for those named: ``at_1=2``."""
    with w.factory() as db:
        rows = db.query(m.CalendarTime).filter(m.CalendarTime.event_id == id_).order_by(m.CalendarTime.starts_at)
        return tuple((row.starts_at, row.ends_at, what.get(f"at_{n}", row.what)) for n, row in enumerate(rows))


def _move(w, organiser, series, n, *invited, in_series=(), marked=2, revision=None, **more):
    """An event of its own for the time number ``n`` of ``series``, which is saved with it."""
    times = _times(w, series, **{f"at_{n}": marked})
    whole = cal.Series(series, _seen(w, series, revision or _row(w, series).revision),
                       _save(w, organiser, *in_series, before="nobody", of=series, times=times,
                             out=_all_but(w, series, organiser, *in_series)))
    return _create(w, organiser, *invited, series=whole, replaces=times[n][0], **{"times": (times[n][:2] + (0,),),
                                                                                   **more})


OF_COURSE = object()


def _answer(w, who, id_, revision, word="yes", note=OF_COURSE, **more):
    """The answer with a note, as a page seals one wherever both have a key."""
    if note is OF_COURSE:
        note = _next_note(w, who, id_)
    with w.factory() as db:
        return cal.answer(db, _me(db, who), id_, _seen(w, id_, revision), word, note=note, **more)


def _next_note(w, who, id_):
    with w.factory() as db:
        event, mine = db.get(m.CalendarEvent, id_), db.get(m.CalendarPerson, (id_, who))
    if event is None or event.organiser_id not in w.key or who not in w.key or mine is None:
        return None
    return _note(w, who, event.organiser_id, mine.answer_no + 1, words="", readers_=event.readers,
                 key=KEY if event.readers == "server" else None)


def _window(w, who, first=DAY, last=DAY + timedelta(days=30)):
    with w.factory() as db:
        return dict(look.window(db, _me(db, who), first, last))


def _read(w, who, *ids):
    with w.factory() as db:
        return look.read(db, _me(db, who), [str(i) for i in ids], scope=SCOPE)["events"]


def _one(w, who, id_):
    return _read(w, who, id_)[0]


def _refused(call, *args, **kwargs):
    with pytest.raises(cal.CalendarError) as refused:
        call(*args, **kwargs)
    return refused.value.status, refused.value.code


def _bring_in(w, who, events):
    with w.factory() as db:
        return cal.bring_in(db, _me(db, who), events, scope=SCOPE)


def _several(w, who, n):
    return [(uuid.uuid4(), _save(w, who), "busy") for _ in range(n)]


def test_twenty_events_at_most_are_brought_in_at_once(w):  # noqa: F811
    for n in (0, 21):
        assert _refused(_bring_in, w, w.ada, _several(w, w.ada, n)) == (422, "too_long")
    assert len(_bring_in(w, w.ada, _several(w, w.ada, 20)).ids) == 20


def test_events_that_take_more_than_a_calendar_holds_are_not_brought_in(w, monkeypatch):  # noqa: F811
    with w.factory() as db:
        monkeypatch.setattr(cal, "MOST_BYTES", cal.space_used(db, w.ada) + 3 * cal.AN_EVENT)
    assert _refused(_bring_in, w, w.ada, _several(w, w.ada, 5)) == (422, "full")
    with w.factory() as db:
        assert db.query(m.CalendarEvent).count() == 0
    _bring_in(w, w.ada, _several(w, w.ada, 1))


def test_events_that_stand_for_somebody_else_are_not_said_to_be_ones_own(w):  # noqa: F811
    """The same ids with the same texts are the answer that was lost only for the person who sent them first."""
    events = _several(w, w.ada, 2)
    assert [_bring_in(w, w.ada, events).again for _ in range(2)] == [False, True]
    assert _refused(_bring_in, w, w.bob, [(id_, _save(w, w.bob), as_) for id_, _s, as_ in events]) == (409, "exists")


# --------------------------------------------------------------------------- who has a calendar

def test_who_has_no_calendar(w):
    with w.factory() as db:
        ada = _me(db, w.ada)
        assert cal.refusal(ada) is None
        settings_registry._cache.rows = {"calendar_enabled": (False, 1)}
        assert "turned off" in cal.refusal(ada)
        settings_registry._cache.rows = {}
        ada._is_temp_session = True
        assert "temporary credential" in cal.refusal(ada)
        assert cal.refusal(_me(db, w.bob, is_active=False)) and cal.refusal(_me(db, w.cyd, role=m.RoleEnum.EXTERNAL))
        db.rollback()


def test_every_door_asks_who(w):
    done = _create(w, w.ada, w.bob)
    settings_registry._cache.rows = {"calendar_enabled": (False, 1)}
    with w.factory() as db:
        ada, bob = _me(db, w.ada), _me(db, w.bob)
        save, seen = _save(w, w.ada), _seen(w, done.id, 1)
        for door in (lambda: cal.create(db, ada, uuid.uuid4(), save, scope=SCOPE),
                     lambda: cal.change(db, ada, done.id, seen, save, scope=SCOPE),
                     lambda: cal.add_people(db, ada, done.id, seen, save.shown, {}, save.sender_key, save.list,
                                            scope=SCOPE),
                     lambda: cal.cancel(db, ada, done.id), lambda: cal.delete(db, ada, done.id),
                     lambda: cal.answer(db, bob, done.id, seen, "yes"), lambda: cal.leave(db, bob, done.id),
                     lambda: cal.come_back(db, bob, done.id, scope=SCOPE), lambda: look.left(db, bob, scope=SCOPE),
                     lambda: look.notes(db, bob, done.id), lambda: look.notes_size(db, bob, done.id),
                     lambda: cal.keep_mine(db, bob, done.id, shows_as="free", reminder_minutes=5),
                     lambda: look.keys_from_the_vault(db, bob, [str(done.id)]),
                     lambda: look.public_keys(db, bob, [str(w.ada)], scope=SCOPE),
                     lambda: look.window(db, bob, DAY, DAY), lambda: look.window_size(db, bob, DAY, DAY),
                     lambda: look.read_size(db, bob, [str(done.id)]),
                     lambda: look.read(db, bob, [str(done.id)], scope=SCOPE)):
            assert _refused(door) == (403, None)


def test_somebody_who_is_not_in_an_event_is_told_there_is_none_an_administrator_too(w):
    done = _create(w, w.ada, w.bob)
    with w.factory() as db:
        db.query(m.User).filter(m.User.id == w.dan).update({"role": m.RoleEnum.ADMIN})
        db.commit()
    for stranger in (w.cyd, w.dan):
        assert _window(w, stranger) == {} and _read(w, stranger, done.id) == []
        with w.factory() as db:
            me = _me(db, stranger)
            seen = _seen(w, done.id, 1)
            for door in (lambda: cal.change(db, me, done.id, seen, _save(w, stranger, before="nobody"), scope=SCOPE),
                         lambda: cal.cancel(db, me, done.id), lambda: cal.delete(db, me, done.id),
                         lambda: cal.answer(db, me, done.id, seen, "yes"), lambda: cal.leave(db, me, done.id),
                         lambda: cal.come_back(db, me, done.id, scope=SCOPE), lambda: look.notes(db, me, done.id),
                         lambda: cal.keep_mine(db, me, done.id, shows_as="busy", reminder_minutes=None),
                         lambda: cal.cancel(db, me, uuid.uuid4()), lambda: cal.cancel(db, me, "no id")):
                assert _refused(door) == (404, None)
    # Somebody invited sees it, and changes nothing of it.
    with w.factory() as db:
        bob, save = _me(db, w.bob), _save(w, w.bob, before="nobody")
        for door in (lambda: cal.change(db, bob, done.id, seen, save, scope=SCOPE),
                     lambda: cal.add_people(db, bob, done.id, seen, save.shown, _wraps(w, w.cyd), save.sender_key,
                                            save.list, scope=SCOPE),
                     lambda: cal.cancel(db, bob, done.id), lambda: cal.delete(db, bob, done.id)):
            assert _refused(door) == (404, None)
    assert _one(w, w.ada, done.id)["revision"] == 1


# --------------------------------------------------------------------------- saving

def test_an_event_comes_back_as_it_was_sent_with_each_persons_own_key(w):
    done = _create(w, w.ada, w.bob, times=WEEKLY)
    assert done.tell == {str(w.ada), str(w.bob)} and done.invited == {str(w.bob)}
    for who in (w.ada, w.bob):
        got = _one(w, who, done.id)
        assert got["text"] == Toy.seal("Lunch") and got["key"] == wrap_for(who) and got["key_sha384"] == w.key[who]
        assert (got["revision"], got["key_revision"], got["readers"], got["sender_key"]) == (
            1, 1, "nobody", POINT[w.key[w.ada]])
        assert got["own"] is (who == w.ada) and got["organiser"] == str(w.ada)
        assert [(datetime.fromtimestamp(a, None) - datetime.fromtimestamp(0, None), out) for a, _b, out in
                got["times"]] == [(t[0] - datetime(1970, 1, 1), 0) for t in WEEKLY]
        assert [p["name"] for p in got["people"]] == sorted(
            ["ada", "bob"], key=lambda n: [p["name"] for p in got["people"]].index(n))
        assert got["months"] == [202703, 202703] and got["invited"] == 1


def test_a_second_device_that_began_from_an_older_revision_changes_nothing(w):
    done = _create(w, w.ada, w.bob)
    _change(w, w.ada, done.id, 1, w.bob, words="Dinner")
    assert _refused(_change, w, w.ada, done.id, 1, w.bob, words="Breakfast") == (409, "changed")
    got = _one(w, w.bob, done.id)
    assert got["text"] == Toy.seal("Dinner") and (got["revision"], got["key_revision"]) == (2, 2)
    assert _refused(_create, w, w.ada, id_=done.id) == (409, "exists")
    assert _refused(_create, w, w.cyd, id_=done.id) == (409, "exists")
    assert _one(w, w.ada, done.id)["text"] == Toy.seal("Dinner")


def test_who_is_taken_out_loses_the_event_and_what_they_answered(w):
    done = _create(w, w.ada, w.bob, w.cyd)
    _answer(w, w.bob, done.id, 1)
    changed = _change(w, w.ada, done.id, 1, w.cyd)
    assert changed.tell == {str(w.ada), str(w.bob), str(w.cyd)} and changed.invited == set()
    assert _window(w, w.bob) == {} and _read(w, w.bob, done.id) == [] and _rows(w, "calendar_answers") == []


def test_a_key_must_be_wrapped_for_the_key_each_person_has_now(w):
    done = _create(w, w.ada, w.eve)                          # eve has none, and is invited all the same
    got = _one(w, w.eve, done.id)
    assert got["key"] is None and got["text"] == Toy.seal("Lunch")
    assert [p["has_key"] for p in _one(w, w.ada, done.id)["people"] if p["name"] == "eve"] == [False]
    for wraps in ({w.bob: (wrap_for(w.bob), w.key[w.cyd])}, {w.eve: (wrap_for(w.eve), w.key[w.bob])}):
        save = _save(w, w.ada)
        save = cal.Save(**{**save.__dict__, "people": {**save.people, **wraps}})
        with w.factory() as db, pytest.raises(cal.CalendarError) as refused:
            cal.create(db, _me(db, w.ada), uuid.uuid4(), save, scope=SCOPE)
        assert (refused.value.code, refused.value.more) == ("keys_changed", {"people": [str(next(iter(wraps)))]})
    # The organiser without a key makes none; the key that sealed it is the one they have.
    save = _save(w, w.ada)
    for wrong, code in (({"people": {w.ada: None}}, "not_sealed"), ({"people": _wraps(w, w.bob)}, "not_sealed"),
                        ({"sender_key": w.key[w.bob]}, "keys_changed")):
        with w.factory() as db:
            assert _refused(cal.create, db, _me(db, w.ada), uuid.uuid4(), cal.Save(**{**save.__dict__, **wrong}),
                            scope=SCOPE)[1] == code
    assert len(_rows(w, "calendar_events")) == 1
    # Somebody whose key the organiser did not say yes to is invited without one, and the organiser alone sees it.
    waits = _create(w, w.ada, w.bob, w.cyd, people={**_wraps(w, w.ada, w.cyd), w.bob: None}).id
    assert _one(w, w.bob, waits)["key"] is None
    bob = next(p for p in _one(w, w.ada, waits)["people"] if p["name"] == "bob")
    assert (bob["has_key"], bob["stale"]) == (False, True)
    assert all("has_key" not in p and "stale" not in p for p in _one(w, w.cyd, waits)["people"])


def test_somebody_who_has_a_key_by_now_gets_the_present_one_and_nobody_is_asked_again(w):
    done = _create(w, w.ada, w.bob, w.eve)
    _answer(w, w.bob, done.id, 1)
    _insert(w, "user_keypairs", user_id=w.eve, public_key=PAIRS[4][0], fingerprint="f" * 64)
    w.key[w.eve] = PAIRS[4][1]

    def add(revision=1, shown="nobody", *people, key=None):
        with w.factory() as db:
            return cal.add_people(db, _me(db, w.ada), done.id, _seen(w, done.id, revision), cal.Shown(shown, None, key),
                                  _wraps(w, *people), w.key[w.ada], _listed(w, w.ada, done.id), scope=SCOPE)
    assert _refused(add, 2, "nobody", w.eve) == (409, "changed")
    assert _refused(add, 1, "server", w.eve) == (409, "readers_changed")
    assert _refused(add, 1, None, w.eve) == (409, "readers_not_named")
    assert _refused(add, 1, "nobody", w.eve, key=KEY) == (422, "copy_not_wanted")
    assert _refused(add, 1, "nobody", uuid.uuid4()) == (422, "not_invited")
    w.key[w.eve], keep = w.key[w.dan], w.key[w.eve]
    assert _refused(add, 1, "nobody", w.eve) == (409, "keys_changed")
    w.key[w.eve] = keep
    before = _window(w, w.bob)
    added = add(1, "nobody", w.eve, w.cyd)
    assert added.invited == {str(w.cyd)} and added.tell == {str(i) for i in (w.ada, w.bob, w.cyd, w.eve)}
    for who in (w.eve, w.cyd):
        got = _one(w, who, done.id)
        assert (got["key"], got["key_revision"], got["revision"]) == (wrap_for(who), 1, 1)
    bob = [p for p in _one(w, w.ada, done.id)["people"] if p["name"] == "bob"]
    assert bob[0]["answers"][0]["answer"] == "yes" and _window(w, w.bob) != before


def test_adding_somebody_already_in_the_event_without_a_key_takes_none_from_them(w):
    """Mutation: add_people() takes it, and they have no key to the event any more."""
    done = _create(w, w.ada, w.bob)
    kept = _rows(w, "calendar_people")
    for who in (w.bob, w.ada):
        with w.factory() as db:
            assert _refused(cal.add_people, db, _me(db, w.ada), done.id, _seen(w, done.id, 1), cal.Shown("nobody"),
                            {**_wraps(w, w.cyd), who: None}, w.key[w.ada], _listed(w, w.ada, done.id),
                            scope=SCOPE) == (422, "not_sealed")
    assert _rows(w, "calendar_people") == kept


@pytest.mark.parametrize("times,code", [
    (((NINE[1], NINE[0], 0),), "not_a_time"),
    ((NINE, NINE), "not_sealed"),
    ((WEEKLY[1], NINE), "not_sealed"),
    (((NINE[0], NINE[0] + timedelta(days=32), 0),), "not_a_time"),
    (((NINE[0] + timedelta(seconds=1), NINE[1], 0),), "not_a_time"),
    (((NINE[0], NINE[1] + timedelta(seconds=1), 0),), "not_a_time"),
    (((datetime(1999, 12, 31), datetime(2000, 1, 2), 0),), "not_a_time"),
    (((datetime(2060, 1, 1), datetime(2060, 1, 2), 0),), "too_far"),
    ((NINE,) * 401, "too_many_times"),
    ((WEEKLY[0], (*WEEKLY[1][:2], 2)), "moved_times"),
    ((), "not_a_time"),
])
def test_a_time_no_event_can_have_is_refused(w, times, code):
    assert _refused(_create, w, w.ada, times=times)[1] == code and _rows(w, "calendar_events") == []


def test_whole_days_votes_and_an_event_that_tells_only_its_months(w):
    assert _refused(_create, w, w.ada, all_day=True)[1] == "not_a_time"
    whole = _create(w, w.ada, all_day=True, times=((DAY, DAY + timedelta(days=2), 0),))
    assert _one(w, w.ada, whole.id)["all_day"] is True
    assert _refused(_create, w, w.ada, state="vote", times=(NINE,) * 11)[1] == "too_many_times"
    assert _refused(_create, w, w.ada, state="cancelled")[1] == "not_sealed"
    assert _refused(_create, w, w.ada, months=(202703, 202703))[1] == "not_sealed", "times and months at once"
    # No times at all: stored, delivered and shown in its months, and in no other.
    quiet = _create(w, w.ada, w.bob, times=(), months=(202703, 202705))
    assert _one(w, w.bob, quiet.id)["times"] == [] and _one(w, w.bob, quiet.id)["months"] == [202703, 202705]
    assert set(_window(w, w.bob)) == {str(quiet.id)}
    assert set(_window(w, w.bob, datetime(2027, 5, 31), datetime(2027, 6, 30))) == {str(quiet.id)}
    assert _window(w, w.bob, datetime(2027, 6, 1), datetime(2027, 7, 1)) == {}
    assert _window(w, w.bob, datetime(2027, 1, 1), datetime(2027, 2, 28)) == {}
    for months in ((202713, 202713), (202705, 202703), (202700, 202701), (199912, 200001)):
        assert _refused(_create, w, w.ada, times=(), months=months)[1] == "not_a_time"


# --------------------------------------------------------------------------- whom they may invite

def test_whom_one_may_not_share_with_one_may_not_invite_and_is_not_told_why(w, monkeypatch):
    monkeypatch.setattr(settings, "share_with_contacts_only", True)
    a, b = sorted((w.ada, w.bob))
    _insert(w, "contacts", user_a_id=a, user_b_id=b, created_at=DAY)
    nobody = uuid.uuid4()
    save = _save(w, w.ada, w.bob, w.cyd, w.eve, nobody)
    with w.factory() as db, pytest.raises(cal.CalendarError) as refused:
        cal.create(db, _me(db, w.ada), uuid.uuid4(), save, scope=SCOPE)
    assert (refused.value.status, refused.value.code, refused.value.detail) == (422, "not_invited", cal.NOT_INVITED)
    assert refused.value.more == {"people": [str(w.cyd), str(w.eve), str(nobody)]}


# --------------------------------------------------------------------------- who can open it

def _copies(w):
    return sorted((r["kind"], r["number"]) for r in _rows(w, "item_key_copies"))


def test_with_vault_the_server_opens_the_event_at_once_and_compares(w):
    fits = {"organiser": str(w.ada), "revision": "1", "readers": "server"}
    done = _create(w, w.ada, w.bob, readers_="server", key=KEY, inside=fits)
    assert _copies(w) == [("event", 1)] and _one(w, w.bob, done.id)["readers"] == "server"
    for key, inside, code in ((None, fits, "copy_needed"), (b"x" * 32, fits, "copy_does_not_fit"),
                              (KEY, {**fits, "revision": "2"}, "copy_does_not_fit"),
                              (KEY, {"times": "[]"}, "copy_does_not_fit"),
                              (KEY, {"people": "set()"}, "copy_does_not_fit")):
        assert _refused(_create, w, w.ada, readers_="server", key=key, inside=inside) == (422, code)
    assert _refused(_create, w, w.ada, readers_="nobody", key=KEY) == (422, "copy_not_wanted")
    assert len(_rows(w, "calendar_events")) == 1 and _copies(w) == [("event", 1)]


def test_a_write_names_what_the_page_showed_and_fewer_readers_take_the_copy_away(w):
    done = _create(w, w.ada, w.bob, readers_="server", key=KEY)
    assert _refused(_create, w, w.ada, readers_=None) == (409, "readers_not_named")
    change = (_change, w, w.ada, done.id, 1, w.bob)
    assert _refused(*change, readers_=None, before="server", key=KEY) == (409, "readers_not_named")
    assert _refused(*change, readers_="server", before=None, key=KEY) == (409, "readers_not_named")
    assert _refused(*change, readers_="nobody", before="nobody") == (409, "readers_changed")
    assert _copies(w) == [("event", 1)] and _one(w, w.ada, done.id)["revision"] == 1
    told = {"revision": "2", "readers": "server"}
    assert _refused(*change, readers_="server", before="server", key=KEY, inside={**told, "revision": "1"}) == (
        422, "copy_does_not_fit")
    _change(w, w.ada, done.id, 1, w.bob, readers_="server", before="server", key=KEY, inside=told)
    assert _copies(w) == [("event", 2)]
    _change(w, w.ada, done.id, 2, w.bob, readers_="nobody", before="server")
    assert _copies(w) == [] and _one(w, w.bob, done.id)["readers"] == "nobody"
    w.rule("server")
    assert _refused(_change, w, w.ada, done.id, 3, w.bob, readers_="nobody", before="nobody") == (
        409, "readers_not_allowed")
    _change(w, w.ada, done.id, 3, w.bob, readers_="server", before="nobody", key=KEY)
    assert _copies(w) == [("event", 4)]


def test_a_second_cancel_tells_nobody(w):
    done = _create(w, w.ada, w.bob)
    with w.factory() as db:
        first = cal.cancel(db, _me(db, w.ada), done.id)
        before = _window(w, w.bob)
        again = cal.cancel(db, _me(db, w.ada), done.id)
    assert first.tell == {str(w.ada), str(w.bob)} and first.news
    assert (again.id, set(again.tell), list(again.news)) == (done.id, set(), []) and _window(w, w.bob) == before


def test_an_event_without_its_organiser_among_its_people_is_none(w):
    """With a key they are in it as everybody is; without one they are told to set one up."""
    for who, code in ((w.ada, "not_sealed"), (w.eve, "no_key")):
        w.key.setdefault(w.eve, w.key[w.dan])
        save = _save(w, who, w.bob, people=_wraps(w, w.bob))
        with w.factory() as db:
            assert _refused(cal.create, db, _me(db, who), uuid.uuid4(), save, scope=SCOPE) == (422, code)


def test_nothing_is_stored_where_the_build_does_not_save_the_texts(w, monkeypatch):
    monkeypatch.undo()
    assert cf.READY is True, "this build saves them"
    monkeypatch.setattr(cf, "READY", False)
    for kind in cf.MOST:
        with pytest.raises(cf.NotReady):
            cf.text_of(kind, Toy.seal("x"))


def test_a_text_or_a_wrap_no_page_writes_is_refused(w):
    done = _create(w, w.ada)
    save = _save(w, w.ada)
    text = save.text
    loose = text[:-4] + "QR=="                               # bits set beyond the last byte: a second spelling
    for wrong in ("", "%%%", text + "=", loose, text[:-4] + " " + text[-4:], base64.b64encode(b"no toy").decode(),
                  "A" * (cf.MOST[cf.EVENT] // 3 * 4 + 8), text.encode()):
        with w.factory() as db:
            assert _refused(cal.create, db, _me(db, w.ada), uuid.uuid4(), cal.Save(**{**save.__dict__, "text": wrong}),
                            scope=SCOPE) == (422, "not_sealed"), wrong
    good = base64.b64decode(wrap_for(w.ada))
    for wrong in ("", "x", wrap_for(w.ada, kind=cf.NOTE), wrap_for(w.ada, kind=cf.BOOK), *(
            base64.b64encode(raw).decode() for raw in (
                good[:-1], good + b".", b"DVZ1" + good[4:], good[:4] + b"\3" + good[5:],
                good[:7] + bytes((good[7] ^ 1,)) + good[8:], good[:8] + b"\2" + good[9:],
                b"DVZ2" + b"." * 1717))):
        people = {w.ada: (wrong, w.key[w.ada])}
        with w.factory() as db:
            assert _refused(cal.create, db, _me(db, w.ada), uuid.uuid4(),
                            cal.Save(**{**save.__dict__, "people": people}), scope=SCOPE) == (422, "not_sealed"), wrong
    # The key of the organiser's own list is looked at like everybody's: an event's is none, nor one for another key.
    mine = save.list.key[1]
    for wrong, why in (((wrap_for(w.ada), mine), (422, "not_sealed")), (("x", mine), (422, "not_sealed")),
                       ((save.list.key[0], w.key[w.bob]), (409, "keys_changed"))):
        listed = cal.Listed(**{**save.list.__dict__, "key": wrong})
        with w.factory() as db:
            assert _refused(cal.create, db, _me(db, w.ada), uuid.uuid4(), cal.Save(**{**save.__dict__, "list": listed}),
                            scope=SCOPE) == why, wrong
    assert [r["id"] for r in _rows(w, "calendar_events")] == [done.id]


def _keys(w, who, *ids):
    with w.factory() as db:
        return look.keys_from_the_vault(db, _me(db, who), [str(i) for i in ids])


def test_somebody_without_a_key_reads_through_the_vault_and_it_is_written_down(w, monkeypatch):
    both = _create(w, w.ada, w.bob, w.eve, readers_="server", key=KEY).id
    people_only, not_theirs = _create(w, w.ada, w.eve).id, _create(w, w.ada, w.bob, readers_="server", key=KEY).id
    b64 = base64.b64encode(KEY).decode()
    assert _keys(w, w.eve, both, people_only, not_theirs, uuid.uuid4()) == [
        {"id": str(both), "revision": 1, "key": b64}]
    (row,) = _rows(w, "audit_logs")
    assert (row["action"], row["user_id"], row["details"]["reason"]) == (
        "item_copies_opened", w.eve, "person_without_key")
    assert row["details"]["item_ids"] == [str(both)] and b64 not in json.dumps(row["details"])
    # Who has their key needs no copy, and nothing is opened or written.
    assert _keys(w, w.bob, both, not_theirs) == [] and len(_rows(w, "audit_logs")) == 1
    # With a new key of theirs, the event was wrapped for the one before.
    with w.factory() as db:
        db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == w.bob).update({"public_key": PAIRS[5][0]})
        db.commit()
    assert [k["key"] for k in _keys(w, w.bob, both)] == [b64]
    monkeypatch.setattr(settings, "encryption_key", settings.encryption_key + "x")
    assert _keys(w, w.eve, both) == [{"id": str(both), "revision": 1, "why": "cannot_open"}]
    monkeypatch.setattr(look, "READ_AT_ONCE", 1)
    assert _refused(_keys, w, w.eve, both, people_only) == (422, "too_long")


# --------------------------------------------------------------------------- an account goes

def _leaves(w, monkeypatch, who, now):
    """``who``'s account is deleted, at ``now``. What the pages of the others are told."""
    told = []
    monkeypatch.setattr(gone, "_now", lambda: now)
    monkeypatch.setattr(gone, "nudge", lambda people, event_id=None: told.append((set(people), event_id)))
    with w.factory() as db:
        coming = gone.coming_with_others(db, who)
        gone.person_leaves(db, who)
        assert told == []
        db.delete(db.get(m.User, who))
        db.commit()
    return coming, told


def test_what_an_organiser_leaves_behind(w, monkeypatch):
    week = timedelta(days=7)
    alone, begins_now = _create(w, w.ada, times=(WEEKLY[3],)).id, _create(w, w.ada, w.bob).id
    left_out = _create(w, w.ada, w.bob, times=(NINE, (*WEEKLY[1][:2], 1))).id
    called_off = _create(w, w.ada, w.bob, times=(WEEKLY[3],)).id
    with w.factory() as db:
        cal.cancel(db, _me(db, w.ada), called_off)
    coming = _create(w, w.ada, w.bob, w.cyd, times=(WEEKLY[3],)).id
    past = _create(w, w.ada, w.bob, times=((NINE[0] - 9 * week, NINE[1] - 9 * week, 0),)).id
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    moved = _move(w, w.ada, series, 1, w.cyd, in_series=[w.bob]).id
    others = _create(w, w.bob, w.ada, w.dan, times=(NINE,)).id
    _answer(w, w.bob, coming, 1)
    before = {(who, id_): _one(w, who, id_) for who, id_ in ((w.bob, past), (w.bob, series), (w.dan, others))}
    now = WEEKLY[0][0]                                              # the first of the series begins just now
    count, told = _leaves(w, monkeypatch, w.ada, now)
    assert count == 3                                               # the coming one, the series, the one time of it
    assert told == [({str(w.bob), str(w.cyd), str(w.dan)}, None)]
    with w.factory() as db:
        assert db.get(m.CalendarEvent, alone) is None
    for id_ in (begins_now, left_out):                              # nothing of them is still to come
        assert (_one(w, w.bob, id_)["state"], _one(w, w.bob, id_)["cancelled_from"]) == ("planned", None)
    assert _one(w, w.bob, called_off)["state"] == "cancelled"
    # A past one is as it was, but for the organiser.
    got = _one(w, w.bob, past)
    assert (got["state"], got["cancelled_from"], got["organiser_deleted"], got["own"]) == ("planned", None, True, False)
    for field in ("text", "key", "sender_key", "organiser", "revision", "times", "mine", "invited"):
        assert got[field] == before[w.bob, past][field]
    assert [p["id"] for p in got["people"]] == [str(w.bob)] and got["tag"] != before[w.bob, past]["tag"]
    for who in (w.bob, w.cyd):
        got = _one(w, who, coming)
        assert (got["state"], got["cancelled_from"], got["invited"]) == ("cancelled", None, 2)
    # Of a series only what is still to come is cancelled.
    got = _one(w, w.bob, series)
    assert (got["state"], got["cancelled_from"]) == ("planned", cf.seconds(now)) and len(got["times"]) == len(WEEKLY)
    assert _one(w, w.cyd, moved)["state"] == "cancelled"
    # Somebody else's event they were in goes on, without them.
    got = _one(w, w.dan, others)
    assert (got["state"], got["organiser_deleted"], got["invited"]) == ("planned", False, 1)
    assert got["tag"] != before[w.dan, others]["tag"]


def test_every_deletion_of_an_account_says_so_to_the_calendar_first():
    """The database would only empty the organiser: coming events would stay planned, and nobody could cancel them."""
    root, found = Path(cal.__file__).resolve().parents[1], 0
    for path in root.rglob("*.py"):
        lines = path.read_text(encoding="utf-8").split("\n")
        for n, line in enumerate(lines):
            if line.strip() in ("db.delete(user)", "db.delete(account)", "db.delete(person)"):
                found += 1
                assert "person_leaves(db, " in lines[n - 1], f"{path.name}:{n + 1}"
    assert found == 2


def test_an_event_that_tells_only_its_months_is_to_come_until_the_last_is_over(w, monkeypatch):
    def made(first, last):
        return _create(w, w.ada, w.bob, times=(), months=(first, last)).id
    over, running, to_come = made(202612, 202701), made(202701, 202703), made(202702, 202702)
    assert _leaves(w, monkeypatch, w.ada, datetime(2027, 2, 1))[0] == 2
    got = {id_: _one(w, w.bob, id_) for id_ in (over, running, to_come)}
    assert {id_: (g["state"], bool(g["cancelled_from"])) for id_, g in got.items()} == {
        over: ("planned", False), running: ("planned", True), to_come: ("cancelled", False)}


def test_nobody_answers_or_changes_an_event_without_an_organiser_and_the_last_one_out_takes_it_along(w, monkeypatch):
    id_ = _create(w, w.ada, w.bob, w.cyd).id
    voted = _create(w, w.ada, w.bob, times=WEEKLY, state="vote", vote_ends=WEEKLY[0][0]).id
    called_off = _create(w, w.ada, w.bob).id
    with w.factory() as db:
        cal.cancel(db, _me(db, w.ada), called_off)
    _leaves(w, monkeypatch, w.ada, WEEKLY[0][0])
    assert _one(w, w.bob, voted)["state"] == "cancelled"            # nobody is left who could choose a time
    assert (_one(w, w.bob, called_off)["state"], _one(w, w.bob, called_off)["cancelled_from"]) == ("cancelled", None)
    assert _refused(_answer, w, w.bob, id_, 1)[1] == "no_organiser" and _row(w, voted).vote_ends is None
    assert _refused(_change, w, w.bob, id_, 1)[0] == 404
    with w.factory() as db:
        assert _refused(cal.cancel, db, _me(db, w.bob), id_)[0] == 404
        assert _refused(cal.delete, db, _me(db, w.bob), id_)[0] == 404
        done = cal.leave(db, _me(db, w.bob), id_)
        assert done.tell == {str(w.bob), str(w.cyd)} and _read(w, w.bob, id_) == []
        assert _one(w, w.cyd, id_)["invited"] == 1
        cal.leave(db, _me(db, w.cyd), id_)
        assert db.get(m.CalendarEvent, id_) is None


def test_a_series_nobody_else_was_in_stays_while_somebody_has_one_of_its_times(w, monkeypatch):
    series = _create(w, w.ada, times=WEEKLY).id
    moved = _move(w, w.ada, series, 1, w.cyd).id
    _leaves(w, monkeypatch, w.ada, NINE[0] - timedelta(days=1))
    assert _one(w, w.cyd, moved)["state"] == "cancelled"
    with w.factory() as db:
        assert db.get(m.CalendarEvent, series) is not None
        cal.leave(db, _me(db, w.cyd), moved)
    assert _rows(w, "calendar_events") == []


def test_a_time_that_was_moved_stays_known_to_the_series(w, monkeypatch):
    """Nobody else was in the moved one; its time is not one of the series all the same."""
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    moved = _move(w, w.ada, series, 1, in_series=[w.bob]).id
    _leaves(w, monkeypatch, w.ada, NINE[0] + timedelta(days=400))
    assert [t[2] for t in _one(w, w.bob, series)["times"]] == [0, 2, 0, 0]
    with w.factory() as db:
        assert db.get(m.CalendarEvent, moved) is not None
        cal.leave(db, _me(db, w.bob), series)
        assert _rows(w, "calendar_events") == []


# --------------------------------------------------------------------------- one of a series

def test_an_event_that_stands_for_one_time_of_a_series(w):
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    before = _window(w, w.bob)[str(series)]
    one = _move(w, w.ada, series, 2, w.cyd, in_series=[w.bob])
    assert one.tell == {str(w.ada), str(w.bob), str(w.cyd)}
    # Bob, who is in the series only, reads that this time is another event's: in the sealed text and beside it.
    assert [t[2] for t in _one(w, w.bob, series)["times"]] == [0, 0, 2, 0]
    assert _window(w, w.bob)[str(series)] != before and _one(w, w.bob, series)["revision"] == 2
    got = _one(w, w.cyd, one.id)
    assert (got["series"], got["replaces"]) == (str(series), cf.seconds(WEEKLY[2][0]))
    # The series is another one by now; the time is taken, does not exist, or the series does not say it.
    assert _refused(_move, w, w.ada, series, 1, in_series=[w.bob], revision=1) == (409, "changed")
    assert _refused(_move, w, w.ada, series, 2, in_series=[w.bob]) == (409, "left_out")
    assert _refused(_move, w, w.ada, series, 1, in_series=[w.bob], marked=0) == (409, "moved_times")
    assert _refused(_move, w, w.ada, one.id, 0) == (409, "changed")
    assert _refused(_move, w, w.bob, series, 1) == (404, None)
    for half in ({"replaces": WEEKLY[1][0]}, {"series": cal.Series(series, _seen(w, series, 2), _save(w, w.ada))}):
        assert _refused(_create, w, w.ada, **half) == (422, "not_sealed")
    # Its series cannot give the time back, nor leave it out, nor forget it, while the event is there.
    for times in (WEEKLY, _times(w, series, at_2=1), WEEKLY[:2] + WEEKLY[3:]):
        assert _refused(_change, w, w.ada, series, 2, w.bob, times=times) == (409, "moved_times")
    with w.factory() as db:
        assert _refused(cal.delete, db, _me(db, w.ada), one.id) == (409, "part_of_a_series")
    assert _row(w, series).revision == 2 and _row(w, one.id) is not None


def test_one_time_goes_back_into_its_series_with_a_save_of_the_series(w):
    series, other = _create(w, w.ada, w.bob, times=WEEKLY).id, _create(w, w.ada, w.dan).id
    one = _move(w, w.ada, series, 2, w.cyd, in_series=[w.bob]).id
    assert _refused(_change, w, w.ada, series, 2, w.bob, times=WEEKLY, drops=[one, other]) == (409, "changed")
    assert _refused(_change, w, w.ada, series, 2, w.bob, times=_times(w, series), drops=[one]) == (409, "moved_times")
    many = [uuid.uuid4() for _ in range(4)]
    assert _refused(_change, w, w.ada, series, 2, w.bob, times=WEEKLY, drops=[one, *many]) == (409, "changed")
    done = _change(w, w.ada, series, 2, w.bob, times=WEEKLY, drops=[one])
    assert done.tell == {str(w.ada), str(w.bob), str(w.cyd)} and _row(w, one) is None and _row(w, other) is not None
    assert [t[2] for t in _one(w, w.bob, series)["times"]] == [0, 0, 0, 0]
    _move(w, w.ada, series, 1, w.cyd, in_series=[w.bob])
    with w.factory() as db:
        cal.delete(db, _me(db, w.ada), other)
        assert cal.delete(db, _me(db, w.ada), series).tell == {str(w.ada), str(w.bob), str(w.cyd)}
    assert all(_rows(w, table) == [] for table in ("calendar_events", "calendar_times", "calendar_people"))


def test_whoever_answered_an_earlier_time_reads_when_it_was(w):
    """Mutations: whoever did not answer reads it too, a series has one, whole days and hours are mixed: caught."""
    ten = (NINE[0] + timedelta(hours=1), NINE[1] + timedelta(hours=1), 0)
    id_ = _create(w, w.ada, w.bob, w.cyd).id
    _answer(w, w.bob, id_, 1)
    assert "was" not in _one(w, w.bob, id_)
    _change(w, w.ada, id_, 1, w.bob, w.cyd, times=(ten,))
    assert _one(w, w.bob, id_)["was"] == int(NINE[0].replace(tzinfo=timezone.utc).timestamp())
    assert "was" not in _one(w, w.cyd, id_) and "was" not in _one(w, w.ada, id_)
    _answer(w, w.bob, id_, 2)
    assert "was" not in _one(w, w.bob, id_), "they answered the time it has"
    day = (DAY, DAY + timedelta(days=1), 0)
    _change(w, w.ada, id_, 2, w.bob, w.cyd, times=(day,), all_day=True)
    assert "was" not in _one(w, w.bob, id_), "a whole day was never at an hour"
    series = _create(w, w.ada, w.bob, times=WEEKLY[:2]).id
    _answer(w, w.bob, series, 1)
    _change(w, w.ada, series, 1, w.bob, times=(ten,))
    assert "was" not in _one(w, w.bob, series)


def test_a_move_within_the_months_the_vault_is_told_is_the_organisers_to_say(w):
    """Mutations: ``asked`` is not looked at, so the old yes counts on; nobody is told; when it was stays behind: each
    caught."""
    months = {"times": (), "months": (202703, 202703)}
    id_ = _create(w, w.ada, w.bob, w.cyd, **months).id
    _answer(w, w.bob, id_, 1)
    assert _change(w, w.ada, id_, 1, w.bob, w.cyd, **months).news == [] and _row(w, id_).asked_revision == 1
    [news] = _change(w, w.ada, id_, 2, w.bob, w.cyd, **months, asked=3).news
    assert (news.kind, news.people, news.again) == (cal.NEW_TIME, {str(w.bob), str(w.cyd)}, {str(w.bob)})
    assert _row(w, id_).asked_revision == 3
    id_ = _create(w, w.ada, w.bob).id
    _answer(w, w.bob, id_, 1)
    _change(w, w.ada, id_, 1, w.bob, **months)
    assert _row(w, id_).was_at is None and "was" not in _one(w, w.bob, id_), "no time is to stand here any more"


def test_what_an_event_says_about_the_answers_that_count_has_to_fit(w):
    """Mutation: the vault keeps its own number and says nothing: caught, as a page would then count otherwise."""
    assert _refused(_create, w, w.ada, w.bob, asked=2) == (409, "changed")
    id_ = _create(w, w.ada, w.bob).id
    ten = (NINE[0] + timedelta(hours=1), NINE[1] + timedelta(hours=1), 0)
    assert _refused(_change, w, w.ada, id_, 1, w.bob, times=(ten,), asked=1) == (409, "changed")
    _change(w, w.ada, id_, 1, w.bob, times=(ten,))
    for asked in (1, 4):
        assert _refused(_change, w, w.ada, id_, 2, w.bob, times=(ten,), asked=asked) == (409, "changed")
    _change(w, w.ada, id_, 2, w.bob, times=(ten,))
    assert _row(w, id_).asked_revision == 2


def test_when_it_was_is_kept_only_as_long_as_somebody_has_to_know(w):
    """Until everybody who had answered has answered again, or the event is cancelled, in each of the three ways."""
    ten = (NINE[0] + timedelta(hours=1), NINE[1] + timedelta(hours=1), 0)

    def moved():
        id_ = _create(w, w.ada, w.bob, w.cyd, w.dan).id
        for who in (w.bob, w.cyd):
            _answer(w, who, id_, 1)
        _change(w, w.ada, id_, 1, w.bob, w.cyd, w.dan, times=(ten,))
        assert _row(w, id_).was_at == NINE[0]
        return id_
    id_ = moved()
    _answer(w, w.dan, id_, 2)
    _answer(w, w.bob, id_, 2)
    assert _row(w, id_).was_at == NINE[0]
    _answer(w, w.cyd, id_, 2, time_at=ten[0])
    assert _row(w, id_).was_at == NINE[0], "an answer to one time leaves the old one to all of it"
    _answer(w, w.cyd, id_, 2)
    assert _row(w, id_).was_at is None
    id_ = moved()
    _change(w, w.ada, id_, 2, w.bob, w.cyd, w.dan, times=(ten,), state="cancelled")
    assert _row(w, id_).was_at is None
    id_ = moved()
    with w.factory() as db:
        cal.cancel(db, _me(db, w.ada), id_)
    assert _row(w, id_).was_at is None
    id_ = moved()
    with w.factory() as db:
        gone._cancel(db, m.CalendarEvent.organiser_id == w.ada, DAY - timedelta(days=9))
        db.commit()
    assert _row(w, id_).state == "cancelled" and _row(w, id_).was_at is None


def test_who_said_yes_to_a_series_is_not_asked_again_for_what_was_taken_out_of_it(w):
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    asked = [_row(w, series).asked_revision]
    _move(w, w.ada, series, 1, in_series=[w.bob])
    asked.append(_row(w, series).asked_revision)
    _change(w, w.ada, series, 2, w.bob, times=_times(w, series, at_3=1))
    asked.append(_row(w, series).asked_revision)
    _change(w, w.ada, series, 3, w.bob, times=_times(w, series, at_3=0))
    asked.append(_row(w, series).asked_revision)
    assert asked == [1, 1, 1, 4], "only a time that was not there asks again"


# --------------------------------------------------------------------------- answering

def _note(w, who, organiser, number, words="I am late", readers_="nobody", key=None, inside=None):
    return cal.Note(Toy.seal(words, **(inside or {})), number, (wrap_for(organiser, words, cf.NOTE), w.key[organiser]),
                    (wrap_for(who, words, cf.NOTE), w.key[who]), cal.Shown(readers_, None, key))


def _notes(w, who, id_, after=None):
    with w.factory() as db:
        return look.notes(db, _me(db, who), id_, after)


def test_an_answer_and_its_note_are_read_by_the_organiser_and_the_writer_only(w):
    done = _create(w, w.ada, w.bob, w.cyd)
    said = _answer(w, w.bob, done.id, 1, "maybe", note=_note(w, w.bob, w.ada, 1))
    assert said.tell == {str(i) for i in (w.ada, w.bob, w.cyd)}

    def bobs(who):
        return next(p for p in _one(w, who, done.id)["people"] if p["name"] == "bob")["answers"]
    for who, key in ((w.ada, wrap_for(w.ada, "I am late", cf.NOTE)), (w.bob, wrap_for(w.bob, "I am late", cf.NOTE))):
        assert bobs(who) == [{"answer": "maybe", "time": -1, "revision": 1, "number": 1, "note": True,
                              "suggestion": None}]
        assert _notes(w, who, done.id) == {"more": None, "notes": [{
            "person": str(w.bob), "answer": "maybe", "time": -1, "number": 1, "revision": 1, "suggestion": None,
            "text": Toy.seal("I am late"), "readers": "nobody", "key": key, "key_sha384": w.key[who],
            "sender_key": POINT[w.key[w.bob]]}]}
    assert bobs(w.cyd) == [{"answer": "maybe", "time": -1, "revision": 1}] and _notes(w, w.cyd, done.id)["notes"] == []


def _answers(w, who, id_):
    """Name -> what ``who`` sees that they answered, and with which number and revision."""
    return {p["name"]: [(a["answer"], a["time"], a.get("number"), a["revision"]) for a in p["answers"]]
            for p in _one(w, who, id_)["people"] if p["answers"]}


def test_what_was_said_to_a_time_goes_along_where_its_event_stays_at_that_time(w):
    series = _create(w, w.ada, w.bob, w.cyd, w.dan, times=WEEKLY).id
    second = WEEKLY[1][0]
    _answer(w, w.bob, series, 1, "yes", note=_note(w, w.bob, w.ada, 1, "Gladly"))
    _answer(w, w.cyd, series, 1, "yes")
    _answer(w, w.cyd, series, 1, "no", time_at=second, note=_note(w, w.cyd, w.ada, 2, "Not on this day"))
    _answer(w, w.dan, series, 1, "yes", time_at=WEEKLY[2][0])
    everybody = [w.bob, w.cyd, w.dan]
    one = _move(w, w.ada, series, 1, w.bob, w.cyd, w.dan, in_series=everybody).id
    # Each with what counted for that time, and the note as it was sealed. Dan had said nothing to it.
    assert _answers(w, w.ada, one) == {"bob": [("yes", -1, 1, 1)], "cyd": [("no", -1, 2, 1)]}
    assert {n["person"]: n["text"] for n in _notes(w, w.ada, one)["notes"]} == {
        str(w.bob): Toy.seal("Gladly"), str(w.cyd): Toy.seal("Not on this day")}
    assert _answers(w, w.bob, one)["cyd"] == [("no", -1, None, 1)], "the others see it, as they did"
    assert _answers(w, w.ada, series)["cyd"] == [("yes", -1, 1, 1), ("no", cf.seconds(second), 2, 1)], "and it stays"
    # The number goes on from there, and another time takes these answers away like any others.
    assert _answer(w, w.cyd, one, 1, "maybe").news == [] and _answers(w, w.ada, one)["cyd"] == [("maybe", -1, 3, 1)]
    _change(w, w.ada, one, 1, *everybody, times=((second + timedelta(hours=1), second + timedelta(hours=2), 0),))
    assert _one(w, w.ada, one)["asked_revision"] == 2


@pytest.mark.parametrize("how", ["later", "longer", "vote", "asked anew", "not in it"])
def test_what_was_said_to_another_time_does_not_go_along(w, how):
    series = _create(w, w.ada, w.bob, w.cyd, times=WEEKLY).id
    _answer(w, w.bob, series, 1)
    start, end, _what = WEEKLY[1]
    hour, both, more = timedelta(hours=1), [w.bob, w.cyd], {}
    if how == "asked anew":
        _change(w, w.ada, series, 1, *both, times=(*WEEKLY, (WEEKLY[-1][0] + timedelta(days=7),
                                                             WEEKLY[-1][1] + timedelta(days=7), 0)))
    more = {"later": {"times": ((start + hour, end + hour, 0),)}, "longer": {"times": ((start, end + hour, 0),)},
            "vote": {"state": "vote"}}.get(how, {})
    one = _move(w, w.ada, series, 1, *(both[1:] if how == "not in it" else both), in_series=both, **more).id
    assert _answers(w, w.ada, one) == {} and _rows(w, "calendar_answers", event_id=one) == []


@pytest.mark.parametrize("before, after, along", [(True, True, 1), (True, False, 0), (False, True, 0)])
def test_whole_days_in_the_place_of_the_same_hours_are_another_time(w, before, after, along):
    """Somebody who lives elsewhere said yes to that day, and not to an evening and most of a day. Mutation: only the
    start and the end are looked at: caught."""
    day, week = timedelta(days=1), timedelta(days=7)
    first = WEEKLY[0][0].replace(hour=0, minute=0)
    days = tuple((first + n * week, first + n * week + day, 0) for n in range(3))
    series = _create(w, w.ada, w.bob, times=days, all_day=before).id
    _answer(w, w.bob, series, 1)
    one = _move(w, w.ada, series, 1, w.bob, in_series=[w.bob], all_day=after).id
    assert len(_rows(w, "calendar_answers", event_id=one)) == along


def test_a_time_that_does_not_take_place_in_the_series_gets_no_event_of_its_own(w):
    """Bob says yes to the three evenings that are left, and that is none to the one that was taken out. A page that has
    not seen that it was is told so first. Mutations: whether it takes place is not looked at; the refusal comes before
    what the page has seen: each caught."""
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    old = _row(w, series)
    _change(w, w.ada, series, 1, w.bob, times=_times(w, series, at_1=1))
    _answer(w, w.bob, series, 2)
    assert _refused(_move, w, w.ada, series, 1, w.bob, in_series=[w.bob]) == (409, "left_out")
    assert _refused(_move, w, w.ada, series, 1, w.bob, in_series=[w.bob], revision=old.revision) == (409, "changed")
    assert _row(w, series).revision == 2 and _rows(w, "calendar_events", series_id=series) == []
    # It can once it takes place again, which asks everybody anew, and not a second time.
    _change(w, w.ada, series, 2, w.bob, times=_times(w, series, at_1=0))
    one = _move(w, w.ada, series, 1, w.bob, in_series=[w.bob]).id
    assert _answers(w, w.ada, one) == {}
    assert _refused(_move, w, w.ada, series, 1, w.bob, in_series=[w.bob]) == (409, "left_out")


def test_an_answer_the_others_could_not_see_goes_along_unseen(w):
    series = _create(w, w.ada, w.bob, w.cyd, times=WEEKLY, people_visible=False).id
    _answer(w, w.bob, series, 1)
    one = _move(w, w.ada, series, 1, w.bob, w.cyd, in_series=[w.bob, w.cyd], people_visible=True).id
    assert _one(w, w.cyd, one)["people_visible"] and _answers(w, w.cyd, one) == {}
    [(word, _time, _number, revision)] = _answers(w, w.ada, one)["bob"]
    assert word == "yes" and revision >= _one(w, w.ada, one)["asked_revision"], "and counts for the organiser"
    # What is said from now on is seen.
    _answer(w, w.cyd, one, 1, "maybe")
    assert _answers(w, w.bob, one)["cyd"] == [("maybe", -1, None, 1)]


@pytest.mark.parametrize("visible", [True, False])
def test_which_answers_count_says_nothing_of_an_answer_that_is_not_shown(w, visible):
    """The first revision whose answers count is 0 where one went along unseen: whoever read that knew that somebody
    has answered. Mutation: as it is, for everybody: caught."""
    def asked(answered):
        series = _create(w, w.ada, w.bob, w.cyd, w.dan, times=WEEKLY, people_visible=False).id
        if answered:
            _answer(w, w.bob, series, 1)
        people = [w.bob, w.cyd, w.dan]
        one = _move(w, w.ada, series, 1, *people, in_series=people, people_visible=visible).id
        return one, {name: _one(w, getattr(w, name), one)["asked_revision"] for name in ("ada", "bob", "cyd", "dan")}
    _, without = asked(False)
    one, answered = asked(True)
    assert without == {"ada": 1, "bob": 1, "cyd": 1, "dan": 1}
    assert answered == {"ada": 0, "bob": 0, "cyd": 1, "dan": 1}, "the organiser and whose own it is, for whom it counts"
    if not visible:
        assert _one(w, w.cyd, one)["invited"] is None
    # Whoever answers anew has none of before, and does not learn whether another one has.
    _answer(w, w.bob, one, 1, "no")
    assert _one(w, w.bob, one)["asked_revision"] == 1


@pytest.mark.parametrize("before, after, opens", [("server", "server", True), ("server", "nobody", False)])
def test_the_vault_opens_a_note_that_went_along_only_where_it_may_open_the_event(w, before, after, opens):
    w.rule("choose_server")
    series = _create(w, w.ada, w.bob, times=WEEKLY, readers_="server", key=KEY).id
    _answer(w, w.bob, series, 1, note=_note(w, w.bob, w.ada, 1, readers_="server", key=KEY))
    times = _times(w, series, at_1=2)
    whole = cal.Series(series, _seen(w, series, 1), _save(w, w.ada, w.bob, before="server", readers_="server", key=KEY,
                                                          of=series, times=times))
    one = _create(w, w.ada, w.bob, series=whole, replaces=times[1][0], times=(times[1][:2] + (0,),), readers_=after,
                  **({"key": KEY} if opens else {})).id
    [row] = _rows(w, "calendar_answers", event_id=one)
    with w.factory() as db:
        item = readers.Item("answer", row["id"], 1, row["sealed_note"])
        found = readers.open_copies(db, [item], why=readers.FOR_A_PERSON_WITHOUT_A_KEY, person=_me(db, w.ada))
    assert found == {row["id"]: KEY if opens else readers.MISSING}


def test_notes_are_read_so_many_at_once(w, monkeypatch):
    done = _create(w, w.ada, w.bob, w.cyd, times=WEEKLY)
    for who in (w.bob, w.cyd):
        for time in WEEKLY[:2]:
            _answer(w, who, done.id, 1, time_at=time[0])
    monkeypatch.setattr(look, "NOTES_AT_ONCE", 3)
    first = _notes(w, w.ada, done.id)
    rest = _notes(w, w.ada, done.id, first["more"])
    assert (len(first["notes"]), len(rest["notes"]), rest["more"]) == (3, 1, None)
    assert {(n["person"], n["time"]) for n in first["notes"] + rest["notes"]} == {
        (str(who), cf.seconds(time[0])) for who in (w.bob, w.cyd) for time in WEEKLY[:2]}


def test_the_others_hear_of_an_answer_that_says_something_else_than_before(w):
    done = _create(w, w.ada, w.bob, w.cyd, times=WEEKLY).id
    everybody = {str(i) for i in (w.ada, w.bob, w.cyd)}

    def heard(who, revision, **more):
        before = _window(w, w.cyd)
        told = _answer(w, who, done, revision, **more).tell
        assert (_window(w, w.cyd) != before) is (told == everybody)
        return told == everybody
    assert [heard(w.bob, 1), heard(w.bob, 1)] == [True, False], "the same again, with another note at most"
    assert heard(w.bob, 1, word="no", time_at=NINE[0])
    assert heard(w.bob, 1), "what was said to the one time is gone with it"
    _change(w, w.ada, done, 1, w.bob, w.cyd, words="Dinner", times=WEEKLY)
    assert heard(w.bob, 2), "to what the event says now"


def test_whoever_has_a_key_seals_their_answer(w):
    """Else the answer is only the server's word."""
    done, eves = _create(w, w.ada, w.bob, w.eve).id, _create(w, w.ada, w.eve).id
    assert _refused(_answer, w, w.bob, done, 1, note=None) == (422, "note_needed")
    _answer(w, w.eve, done, 1, note=None)                       # who has none is taken at the server's word
    _answer(w, w.bob, done, 1)
    assert _refused(_answer, w, w.bob, done, 1, note=None) == (422, "note_needed"), "the same answer without its note"
    note = _next_note(w, w.bob, done)
    for name in ("own_key", "organiser_key"):                   # a key wrapped for an event is none for a note
        wrong = cal.Note(**{**note.__dict__, name: (wrap_for(w.bob), getattr(note, name)[1])})
        assert _refused(_answer, w, w.bob, done, 1, note=wrong) == (422, "not_sealed"), name
    said = next(p for p in _one(w, w.ada, done)["people"] if p["name"] == "eve")["answers"]
    assert said == [{"answer": "yes", "time": -1, "revision": 1, "number": 1, "note": False, "suggestion": None}]
    before = _window(w, w.ada)
    assert _answer(w, w.eve, done, 1, note=None).tell == set() and _window(w, w.ada) == before, "the same again"
    assert _answer(w, w.eve, eves, 1, note=None).tell == {str(w.ada), str(w.eve)}


def test_answers_to_single_times_and_to_all(w):
    done = _create(w, w.ada, w.bob, times=WEEKLY)
    at = [cf.seconds(time[0]) for time in WEEKLY]
    for number, word in ((0, "no"), (3, "maybe"), (0, "yes")):
        _answer(w, w.bob, done.id, 1, word, time_at=WEEKLY[number][0])

    def bobs():
        return [(a["time"], a["answer"]) for p in _one(w, w.ada, done.id)["people"] for a in p["answers"]]
    assert bobs() == [(at[0], "yes"), (at[3], "maybe")]
    _answer(w, w.bob, done.id, 1, "no")
    assert bobs() == [(-1, "no")]
    _answer(w, w.bob, done.id, 1, "yes", time_at=WEEKLY[1][0])
    assert bobs() == [(-1, "no"), (at[1], "yes")]
    for more in ({"time_at": WEEKLY[1][1]}, {"time_at": datetime(1969, 12, 31)}, {"word": "perhaps"}):
        assert _refused(_answer, w, w.bob, done.id, 1, **more)[1] == "not_an_answer"
    assert _refused(_answer, w, w.bob, done.id, 2)[1] == "changed"
    assert _refused(_answer, w, w.ada, done.id, 1)[1] == "own_event"
    _change(w, w.ada, done.id, 1, w.bob, times=_times(w, done.id, at_2=1))
    assert _refused(_answer, w, w.bob, done.id, 2, time_at=WEEKLY[2][0])[1] == "not_an_answer", "it is left out"


def test_a_note_names_what_holds_carries_the_next_number_and_goes_to_the_vault_with_the_event(w):
    done = _create(w, w.ada, w.bob, readers_="server", key=KEY)

    def say(number, readers_, key=KEY):
        return _answer(w, w.bob, done.id, 1, note=_note(w, w.bob, w.ada, number, readers_=readers_, key=key))
    assert _refused(say, 1, "nobody", None) == (409, "readers_changed")
    assert _refused(say, 1, None) == (409, "readers_not_named")
    assert _refused(say, 1, "server", None) == (422, "copy_needed")
    assert _refused(say, 2, "server") == (409, "changed")
    fits = {"event": str(done.id), "person": str(w.bob), "number": "1", "revision": "1", "answer": "yes",
            "time": "-1", "readers": "server"}

    def says(inside):
        return _answer(w, w.bob, done.id, 1, note=_note(w, w.bob, w.ada, 1, readers_="server", key=KEY, inside=inside))
    for name in fits:
        assert _refused(says, {**fits, name: "x"}) == (422, "copy_does_not_fit"), name
    says(fits)
    assert _copies(w) == [("answer", 1), ("event", 1)]
    say(2, "server")
    assert _copies(w) == [("answer", 2), ("event", 1)]
    w.key[w.ada], keep = w.key[w.cyd], w.key[w.ada]
    assert _refused(say, 3, "server")[1] == "keys_changed"
    w.key[w.ada] = keep
    # The event is for its people only from now on: the vault's copy of the note goes with that of the event.
    _change(w, w.ada, done.id, 1, w.bob, readers_="nobody", before="server")
    assert _copies(w) == [] and _notes(w, w.bob, done.id)["notes"][0]["readers"] == "server", "what its writer sealed"


def test_a_change_of_the_time_asks_everybody_again_and_a_change_of_the_text_does_not(w):
    done = _create(w, w.ada, w.bob)
    _answer(w, w.bob, done.id, 1)

    def stands():
        got = _one(w, w.ada, done.id)
        (said,) = next(p for p in got["people"] if p["name"] == "bob")["answers"]
        return said["revision"] >= got["asked_revision"]
    _change(w, w.ada, done.id, 1, w.bob, words="Dinner")
    assert stands()
    _change(w, w.ada, done.id, 2, w.bob, times=((NINE[0], NINE[1] + timedelta(minutes=30), 0),))
    assert not stands()
    _answer(w, w.bob, done.id, 3, "no")
    assert stands()


# --------------------------------------------------------------------------- another time, suggested and taken

def _bobs(w, who, id_):
    return next(p for p in _one(w, who, id_)["people"] if p["name"] == "bob")["answers"]


def test_whoever_suggested_the_time_that_is_taken_has_said_yes_and_the_others_are_asked_again(w):
    id_ = _create(w, w.ada, w.bob, w.cyd).id
    _answer(w, w.bob, id_, 1, "no", suggests=True)
    _answer(w, w.cyd, id_, 1, "yes")
    # That there is a suggestion is for the two it is between.
    assert _bobs(w, w.ada, id_)[0]["suggestion"] == "made" == _bobs(w, w.bob, id_)[0]["suggestion"]
    assert "suggestion" not in _bobs(w, w.cyd, id_)[0]
    _change(w, w.ada, id_, 1, w.bob, w.cyd, times=(LATER,), takes=(w.bob, 1))
    got = _one(w, w.ada, id_)
    by = {p["name"]: p["answers"] for p in got["people"]}
    assert [(a["answer"], a["revision"], a["suggestion"]) for a in by["bob"]] == [("yes", 2, "taken")]
    assert got["asked_revision"] == 2 and by["cyd"][0]["revision"] == 1
    # The yes is one to this time: with another one they are asked like everybody.
    _change(w, w.ada, id_, 2, w.bob, w.cyd, words="Dinner", times=(LATER,))
    assert _bobs(w, w.ada, id_)[0]["revision"] >= _one(w, w.ada, id_)["asked_revision"]
    _change(w, w.ada, id_, 3, w.bob, w.cyd, times=(NINE,))
    assert _bobs(w, w.ada, id_)[0]["revision"] < _one(w, w.ada, id_)["asked_revision"]
    _answer(w, w.bob, id_, 4, "maybe")
    assert _bobs(w, w.ada, id_)[0]["suggestion"] is None


@pytest.mark.parametrize("what", ["another answer", "another suggestion", "somebody else", "no suggestion", "the same time", "a vote",
                                  "two times", "not in it", "taken already", "to an earlier time"])
def test_a_suggestion_that_is_not_there_makes_nobody_say_yes(w, what):
    id_ = _create(w, w.ada, w.bob, w.cyd).id
    _answer(w, w.bob, id_, 1, "no", suggests=what != "no suggestion")
    stay, how, revision = [w.bob, w.cyd], {"times": (LATER,), "takes": (w.bob, 1)}, 1
    if what.startswith("another"):
        _answer(w, w.bob, id_, 1, "no", suggests=what == "another suggestion")
    elif what == "somebody else":
        how["takes"] = (w.cyd, 1)
    elif what == "the same time":
        how["times"] = (NINE,)
    elif what == "a vote":
        how.update(state="vote", vote_ends=None)
    elif what == "two times":
        how["times"] = (NINE, LATER)
    elif what == "not in it":
        stay = [w.cyd]
    elif what == "taken already":
        _change(w, w.ada, id_, 1, w.bob, w.cyd, **how)
        how["times"], revision = (NINE,), 2
    elif what == "to an earlier time":
        _change(w, w.ada, id_, 1, w.bob, w.cyd, times=((NINE[0], NINE[1] + timedelta(hours=1), 0),))
        revision = 2
    before = [(a["answer"], a["revision"]) for a in _bobs(w, w.ada, id_)]
    assert _refused(_change, w, w.ada, id_, revision, *stay, **how)[1] == "changed"
    assert _row(w, id_).revision == revision and [
        (a["answer"], a["revision"]) for a in _bobs(w, w.ada, id_)] == before


@pytest.mark.parametrize("what", ["with a yes", "without a note", "to a vote", "to whole days"])
def test_what_is_no_suggestion(w, what):
    whole = (NINE[0].replace(hour=0), NINE[0].replace(hour=0) + timedelta(days=1), 0)
    how = {"to a vote": {"state": "vote"}, "to whole days": {"times": (whole,), "all_day": True}}.get(what, {})
    who = w.eve if what == "without a note" else w.bob
    id_ = _create(w, w.ada, w.bob, w.eve, **how).id
    word = "yes" if what == "with a yes" else "no"
    assert _refused(_answer, w, who, id_, 1, word, suggests=True)[1] == "not_an_answer"
    _answer(w, who, id_, 1, word)


def test_a_cancelled_event_stays_and_takes_nothing_more(w):
    done = _create(w, w.ada, w.bob)
    before = _window(w, w.bob)
    with w.factory() as db:
        assert cal.cancel(db, _me(db, w.ada), done.id).tell == {str(w.ada), str(w.bob)}
    got = _one(w, w.bob, done.id)
    assert got["state"] == "cancelled" and got["text"] == Toy.seal("Lunch") and _window(w, w.bob) != before
    assert _refused(_change, w, w.ada, done.id, 1, w.bob)[1] == "cancelled"
    assert _refused(_answer, w, w.bob, done.id, 1)[1] == "cancelled"
    with w.factory() as db:
        assert _refused(cal.add_people, db, _me(db, w.ada), done.id, _seen(w, done.id, 1), cal.Shown("nobody"),
                        _wraps(w, w.cyd), w.key[w.ada], _listed(w, w.ada, done.id), scope=SCOPE)[1] == "cancelled"
        again = _window(w, w.bob)
        cal.cancel(db, _me(db, w.ada), done.id)
    assert _window(w, w.bob) == again
    # The organiser's own page seals it as cancelled, then or later; nobody new comes into it.
    assert _refused(_change, w, w.ada, done.id, 1, w.bob, w.cyd, state="cancelled")[1] == "cancelled"
    _change(w, w.ada, done.id, 1, w.bob, state="cancelled", inside={"state": "cancelled"})
    assert (_one(w, w.bob, done.id)["state"], _one(w, w.bob, done.id)["revision"]) == ("cancelled", 2)


def test_what_one_keeps_for_oneself_is_told_to_nobody(w):
    done = _create(w, w.ada, w.bob)
    ada, bob = _window(w, w.ada), _window(w, w.bob)
    with w.factory() as db:
        assert cal.keep_mine(db, _me(db, w.bob), done.id, shows_as="free", reminder_minutes=-1).tell == {str(w.bob)}
    assert _one(w, w.bob, done.id)["mine"] == {"shows_as": "free", "reminder_minutes": -1, "answers": 0}
    assert _window(w, w.ada) == ada and _window(w, w.bob) != bob
    assert "free" not in json.dumps(_one(w, w.ada, done.id))


# --------------------------------------------------------------------------- what a page asks

def test_the_tag_is_the_one_the_event_comes_with(w):
    done = _create(w, w.ada, w.bob)
    _answer(w, w.bob, done.id, 1)
    for who in (w.ada, w.bob):
        assert _window(w, who) == {str(done.id): _one(w, who, done.id)["tag"]}


def test_a_window_is_at_most_62_days(w):
    for last in (DAY - timedelta(days=1), DAY + timedelta(days=63)):
        assert _refused(_window, w, w.ada, DAY, last) == (422, "too_long")
    assert _window(w, w.ada, DAY, DAY + timedelta(days=62)) == {}


def test_an_answer_takes_so_much_and_says_what_is_left(w, monkeypatch):
    ids = [_create(w, w.ada, words="x" * 100).id for _ in range(3)]
    monkeypatch.setattr(look, "READ_BYTES", look.AN_EVENT * 3 // 2)
    strangers = _create(w, w.bob).id

    def ask(*asked):
        with w.factory() as db:
            return look.read(db, _me(db, w.ada), [str(i) for i in asked], scope=SCOPE)
    got = ask(ids[0], strangers, ids[1], ids[2], ids[0])
    assert [e["id"] for e in got["events"]] == [str(ids[0])] and got["more"] == [str(ids[1]), str(ids[2])]
    monkeypatch.setattr(look, "READ_BYTES", look.AN_EVENT * 5 // 2)
    long = _create(w, w.ada, words="x" * 6000).id
    assert len(ask(ids[0], ids[1])["events"]) == 2
    got = ask(ids[0], long, ids[1])                             # in the order they were asked for
    assert ([e["id"] for e in got["events"]], got["more"]) == ([str(ids[0])], [str(long), str(ids[1])])
    monkeypatch.setattr(look, "READ_BYTES", 1)
    assert len(ask(ids[2])["events"]) == 1, "one always fits"
    monkeypatch.setattr(look, "READ_AT_ONCE", 2)
    assert _refused(ask, *ids) == (422, "too_long")


def test_what_is_counted_for_an_answer_is_not_less_than_the_answer(w):
    small = _create(w, w.ada, w.bob).id
    large = _create(w, w.ada, w.bob, w.cyd, w.dan, w.eve, times=WEEKLY, words="x" * 400).id
    _answer(w, w.bob, large, 1, note=_note(w, w.bob, w.ada, 1, words="y" * 200))
    for time in WEEKLY:
        _answer(w, w.cyd, large, 1, time_at=time[0])
    with w.factory() as db:
        organisers, bobs = (look._sizes(db, _me(db, who), [large])[large] for who in (w.ada, w.bob))
    assert bobs >= look.AN_EVENT + 5 * look.A_PERSON + len(WEEKLY) * (look.A_TIME + look.AN_ANSWER) + look.AN_ANSWER
    assert organisers > bobs, "with the list only they are given"
    for who in (w.ada, w.bob, w.cyd):
        with w.factory() as db:
            me, ids = _me(db, who), [str(small), str(large), str(uuid.uuid4())]
            assert (small in look._sizes(db, me, [small, large])) is (who != w.cyd)
            counted = look.read_size(db, me, ids)
            assert len(json.dumps(look.read(db, me, ids, scope=SCOPE))) <= counted < 40000
            assert len(json.dumps(look.notes(db, me, large))) <= look.notes_size(db, me, large)
            window = [one._asdict() for one in look.window(db, me, DAY, DAY)]
            assert len(json.dumps(window)) <= look.window_size(db, me, DAY, DAY)


def test_a_name_the_people_search_keeps_from_somebody_is_kept_here_too_but_for_who_invited_them(w, monkeypatch):
    """Whoever invites somebody shows themselves, in that event. Mutations: the organiser goes by the rule as well, they
    are named in every event: each caught."""
    hers, his = _create(w, w.ada, w.bob, w.cyd).id, _create(w, w.bob, w.ada, w.cyd).id
    monkeypatch.setattr(settings, "directory_discovery", "exact_username")

    def named(who, *ids):
        with w.factory() as db:
            read = look.read(db, _me(db, who), list(ids), scope=SCOPE)["events"]
        return [sorted(p["name"] for p in event["people"] if p["name"]) for event in read]
    assert named(w.ada, hers) == [["ada"]] and named(w.bob, hers) == [["ada", "bob"]]
    assert named(w.cyd, hers, his) == [["ada", "cyd"], ["bob", "cyd"]]
    monkeypatch.setattr(settings, "directory_discovery", "prefix")
    assert named(w.cyd, hers) == [["ada", "bob", "cyd"]]


def test_a_photo_stands_beside_the_names_that_are_shown_and_beside_no_other(w, monkeypatch):
    """The version that opens a photo follows the name, as in the chats, for those who left too, and is asked for once
    however many events and people there are. Mutations: it stands beside every row, those who left have none: each
    caught."""
    photo = {who: f"{n:032x}" for n, who in enumerate((w.ada, w.bob, w.cyd, w.dan), 1)}
    for who, version in photo.items():
        _insert(w, "person_photos", user_id=who, version=version, png=b"p", updated_at=DAY)
    hers, his = _create(w, w.ada, w.bob, w.cyd, w.dan, w.eve).id, _create(w, w.bob, w.ada, w.cyd).id
    with w.factory() as db:
        cal.leave(db, _me(db, w.dan), hers)
    asked = []

    def shown(who, *ids):
        asked.clear()
        with w.factory() as db:
            me = _me(db, who)
            listen = sa.event.listens_for(db.get_bind(), "before_cursor_execute")
            listen(lambda c, cu, statement, *rest: asked.append(statement) if "person_photos" in statement else None)
            events = look.read(db, me, list(ids), scope=SCOPE)["events"]
        return [{(p["name"], p.get("photo")) for p in (*event["people"], *event.get("left", ()))} for event in events]
    ada, bob, cyd, dan = zip(("ada", "bob", "cyd", "dan"), photo.values())
    assert shown(w.ada, hers, his) == [{ada, bob, cyd, dan, ("eve", None)}, {ada, bob, cyd}]
    assert len(asked) == 1
    monkeypatch.setattr(settings, "directory_discovery", "exact_username")
    assert shown(w.bob, hers) == [{ada, bob, (None, None)}]
    monkeypatch.setattr(profile_photo_settings, "enabled", lambda: False)
    assert {version for _name, version in shown(w.ada, hers)[0]} == {None}


def test_an_answer_and_a_place_in_an_event_go_with_the_account(w, monkeypatch):
    kept = _create(w, w.ada, w.bob)
    _answer(w, w.bob, kept.id, 1)
    _leaves(w, monkeypatch, w.bob, DAY)
    assert _one(w, w.ada, kept.id)["invited"] == 0 and _rows(w, "calendar_answers") == []


# --------------------------------------------------------------------------- one's own calendar

STARTS = {"working_days": 31, "work_from": 540, "work_to": 1020, "zone": None, "pause_minutes": 0,
          "reminder_minutes": 10, "busy_shown": True}


def _book(w, who):
    with w.factory() as db:
        return look.book(db, _me(db, who))


def test_ones_own_calendar_starts_with_what_the_table_says_and_keeps_what_one_says(w):
    empty = {"revision": 0, "text": None, "text_sha384": None, "key": None, "key_sha384": None, "sender_key": None}
    assert _book(w, w.ada) == {**STARTS, **empty} and _rows(w, "calendar_books") == []
    mine = {"working_days": 15, "work_from": 0, "work_to": 1440, "zone": "Europe/Athens", "pause_minutes": 0,
            "reminder_minutes": -1, "busy_shown": False}
    for _ in range(2):
        with w.factory() as db:
            cal.keep_habits(db, _me(db, w.ada), cal.Habits(**mine))
    assert _book(w, w.ada) == {**mine, **empty} and _book(w, w.bob) == {**STARTS, **empty}
    for zone in ("Mars/Base", "../../etc/passwd", "", "x" * 65):
        with w.factory() as db:
            assert _refused(cal.keep_habits, db, _me(db, w.ada), cal.Habits(**{**mine, "zone": zone})) == (
                422, "not_a_zone")
    assert _book(w, w.ada)["zone"] == "Europe/Athens"


def test_the_sealed_part_of_ones_calendar_is_saved_from_the_revision_it_began_from(w):
    def keep(began_from, words, wrap=(wrap_for(w.ada, kind=cf.BOOK), w.key[w.ada]), saw=OF_COURSE):
        saw = _book(w, w.ada)["text_sha384"] if saw is OF_COURSE else saw
        with w.factory() as db:
            return cal.keep_book(db, _me(db, w.ada), cal.Seen(began_from, saw), Toy.seal(words), wrap)
    assert keep(0, "red: work") == 1 and keep(1, "red: home") == 2
    assert _refused(keep, 1, "blue") == (409, "changed")
    # A database that was restored has the number, and another text under it.
    assert _refused(keep, 2, "blue", saw="0" * 96) == _refused(keep, 2, "blue", saw=None) == (409, "changed")
    assert _refused(keep, 2, "blue", (wrap_for(w.bob, kind=cf.BOOK), w.key[w.bob])) == (409, "keys_changed")
    assert _refused(keep, 2, "blue", (wrap_for(w.ada), w.key[w.ada])) == (422, "not_sealed"), "an event's key"
    got = _book(w, w.ada)
    assert (got["revision"], got["text"], got["key"], got["key_sha384"], got["sender_key"]) == (
        2, Toy.seal("red: home"), wrap_for(w.ada, kind=cf.BOOK), w.key[w.ada], POINT[w.key[w.ada]])
    assert {k: got[k] for k in STARTS} == STARTS and _copies(w) == []
    settings_registry._cache.rows = {"calendar_enabled": (False, 1)}
    with w.factory() as db:
        ada = _me(db, w.ada)
        for door in (lambda: look.book(db, ada), lambda: cal.keep_habits(db, ada, cal.Habits(**STARTS)),
                     lambda: cal.keep_book(db, ada, cal.Seen(2, None), Toy.seal("x"), ("", ""))):
            assert _refused(door) == (403, None)


def test_the_readers_rule_is_asked_for_an_event_and_its_notes():
    assert {"event", "answer"} <= set(readers.kinds())
