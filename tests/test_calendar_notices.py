"""What people are told of the events they are in (app/core/calendar_notices.py), offline on a real database: what a
save has to say and to whom, what stands in the bell, and what goes to their devices (app/core/push_notices.py).
"""
import json
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from _async_run import run_coroutine
from test_calendar_core import (  # noqa: F401
    _insert, DAY, NINE, SCOPE, WEEKLY, _answer, _change, _create, _listed, _me, _move, _one, _refused, _row, _save,
    _seen, _times, _wraps, w)
from test_calendar_reminders import _browsers_host, _phone, _saved, told  # noqa: F401
from test_host_accounts import _rows, world  # noqa: F401
from test_push_notices import _at, _to

from app.api import calendar_router
from app.core import calendar as cal
from app.core import calendar_gone, calendar_notices, settings_registry
from app.core import calendar_reminders as rem
from app.core import models as m
from app.core import push_notices as pn

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
LONG_AGO = (datetime(2026, 1, 5, 9), datetime(2026, 1, 5, 10), 0)
TEN = (DAY + timedelta(hours=10), DAY + timedelta(hours=11), 0)


def _names(told, people):  # noqa: F811
    return {name for name in ("ada", "bob", "cyd", "dan", "eve") if str(getattr(told, name)) in people}


def _news(told, done):  # noqa: F811
    return [(one.kind, one.event_id, _names(told, one.people)) for one in done.news if one.people]


def _send(told, done, organiser=None):  # noqa: F811
    with told.factory() as db:
        calendar_notices.send(done.news, _me(db, organiser or told.ada))
    return done


def _bell(told, who):  # noqa: F811
    return [(row["type"], row["title"]) for row in _rows(told, "notifications", user_id=who)]


def _cancel(told, id_):  # noqa: F811
    with told.factory() as db:
        return cal.cancel(db, _me(db, told.ada), id_)


def _delete(told, id_):  # noqa: F811
    with told.factory() as db:
        return cal.delete(db, _me(db, told.ada), id_)


def _add(told, id_, *people):  # noqa: F811
    with told.factory() as db:
        return cal.add_people(db, _me(db, told.ada), id_, _seen(told, id_, 1), cal.Shown("nobody", "nobody", None),
                              _wraps(told, *people), told.key[told.ada], _listed(told, told.ada, id_), scope=SCOPE)


# --------------------------------------------------------------------------- what a save has to say

def test_whoever_is_new_is_invited_and_the_others_hear_only_of_another_time(told):
    done = _create(told, told.ada, told.bob, told.cyd)
    assert _news(told, done) == [("invited", done.id, {"bob", "cyd"})]               # never the organiser
    assert _news(told, _change(told, told.ada, done.id, 1, told.bob, told.cyd, words="Other words")) == []
    more = _change(told, told.ada, done.id, 2, told.bob, told.cyd, told.dan, times=(TEN,))
    assert _news(told, more) == [("invited", done.id, {"dan"}), ("changed", done.id, {"bob", "cyd"})]
    # Taken out: their page shows the event no more, and nothing is said.
    assert _news(told, _change(told, told.ada, done.id, 3, told.bob, times=(TEN,))) == []


def test_people_added_to_an_event_as_it_stands_are_invited_and_a_new_key_is_no_invitation(told):
    id_ = _create(told, told.ada, told.bob).id
    assert _news(told, _add(told, id_, told.cyd)) == [("invited", id_, {"cyd"})]
    assert _news(told, _add(told, id_, told.cyd)) == []


@pytest.mark.parametrize("change", ["longer", "a day of its own", "whole days", "a vote", "one more", "one fewer"])
def test_what_is_another_time(told, change):
    id_ = _create(told, told.ada, told.bob, times=WEEKLY[:2]).id
    first, second = WEEKLY[:2]
    whole = tuple((DAY + timedelta(weeks=n), DAY + timedelta(weeks=n, days=1), 0) for n in (0, 1))
    how = {"longer": {"times": ((first[0], first[1] + timedelta(minutes=5), 0), second)},
           "a day of its own": {"times": (first, (second[0] + timedelta(days=1), second[1] + timedelta(days=1), 0))},
           "whole days": {"times": whole, "all_day": True}, "a vote": {"times": WEEKLY[:2], "state": "vote"},
           "one more": {"times": WEEKLY[:3]}, "one fewer": {"times": (first, (*second[:2], 1))}}[change]
    assert _news(told, _change(told, told.ada, id_, 1, told.bob, **how)) == [("changed", id_, {"bob"})]


def test_of_what_is_over_nobody_is_told(told):
    done = _create(told, told.ada, told.bob, times=(LONG_AGO,))
    assert done.news == []
    assert _news(told, _add(told, done.id, told.cyd)) == []
    longer = (LONG_AGO[0], LONG_AGO[1] + timedelta(hours=1), 0)
    assert _news(told, _change(told, told.ada, done.id, 1, told.bob, told.cyd, times=(longer,))) == []
    whole = (LONG_AGO[0].replace(hour=0), LONG_AGO[0].replace(hour=0) + timedelta(days=1), 0)
    how = {"times": (whole,), "all_day": True}
    assert _news(told, _change(told, told.ada, done.id, 2, told.bob, told.cyd, **how)) == []
    assert _change(told, told.ada, done.id, 3, told.bob, told.cyd, state="cancelled", **how).news == []
    also = _create(told, told.ada, told.bob, times=(LONG_AGO,)).id
    assert _cancel(told, also).news == []
    # The past of a series that goes on is no news either.
    series = _create(told, told.ada, told.bob, times=(LONG_AGO, NINE)).id
    assert _news(told, _change(told, told.ada, series, 1, told.bob, times=(longer, NINE))) == []
    # What had nothing to come any more has something again.
    over = _create(told, told.ada, told.bob, times=(LONG_AGO,)).id
    assert _news(told, _change(told, told.ada, over, 1, told.bob)) == [("changed", over, {"bob"})]


def test_an_event_that_tells_only_its_months(told):
    months = {"times": (), "months": (202703, 202703)}
    done = _create(told, told.ada, told.bob, **months)
    assert _news(told, done) == [("invited", done.id, {"bob"})]
    assert _news(told, _change(told, told.ada, done.id, 1, told.bob, **months)) == []
    later = {**months, "months": (202703, 202704)}
    assert _news(told, _change(told, told.ada, done.id, 2, told.bob, **later)) == [("changed", done.id, {"bob"})]
    # Its last month has ended: nothing of it is to come, so nobody is told that it does not take place.
    over = _create(told, told.ada, told.bob, times=(), months=(202001, 202002))
    assert _news(told, over) == [] == _news(told, _cancel(told, over.id))


def test_a_cancellation_is_told_once_by_whichever_way_it_comes(told):
    id_ = _create(told, told.ada, told.bob).id
    assert _news(told, _cancel(told, id_)) == [("cancelled", id_, {"bob"})]
    # The page seals it as cancelled right after, and may delete it later.
    assert _news(told, _change(told, told.ada, id_, 1, told.bob, state="cancelled")) == []
    assert _delete(told, id_).news == []
    sealed = _create(told, told.ada, told.bob).id
    assert _news(told, _change(told, told.ada, sealed, 1, told.bob, state="cancelled")) == [
        ("cancelled", sealed, {"bob"})]
    deleted = _create(told, told.ada, told.bob).id
    assert _news(told, _delete(told, deleted)) == [("cancelled", deleted, {"bob"})]


def test_one_time_of_a_series_with_an_event_of_its_own(told):
    series = _create(told, told.ada, told.bob, times=WEEKLY).id
    # At the same time, with somebody more: only they are told.
    same = _move(told, told.ada, series, 1, told.bob, told.cyd, in_series=[told.bob])
    assert _news(told, same) == [("invited", same.id, {"cyd"})]
    # At another time: those of the series hear of one change, not of an invitation.
    later = (WEEKLY[2][0] + timedelta(hours=1), WEEKLY[2][1] + timedelta(hours=1), 0)
    moved = _move(told, told.ada, series, 2, told.bob, told.cyd, in_series=[told.bob], times=(later,))
    assert _news(told, moved) == [("invited", moved.id, {"cyd"}), ("changed", moved.id, {"bob"})]
    # Its event goes and the time is left out.
    left_out = _change(told, told.ada, series, 3, told.bob, times=_times(told, series, at_2=1), drops=[moved.id])
    assert _news(told, left_out) == [("cancelled", moved.id, {"bob", "cyd"})]
    # The whole series goes, with the events of its own.
    everything = _delete(told, series)
    assert sorted(_news(told, everything), key=str) == sorted(
        [("cancelled", series, {"bob"}), ("cancelled", same.id, {"bob", "cyd"})], key=str)


def test_what_is_saved_with_a_time_of_a_series_is_told_with_it(told):
    series = _create(told, told.ada, told.bob, times=WEEKLY).id
    # The same time, and it is a vote now: another time, for those who are in the series already.
    vote = _move(told, told.ada, series, 1, told.bob, in_series=[told.bob], state="vote")
    assert _news(told, vote) == [("changed", vote.id, {"bob"})]
    # Somebody new in the series, by the same request.
    both = _move(told, told.ada, series, 2, told.bob, in_series=[told.bob, told.dan])
    assert _news(told, both) == [("invited", series, {"dan"})]


# --------------------------------------------------------------------------- the bell

def test_the_bell_names_who_organises_it_and_has_one_line_for_each_event_and_kind(told):
    done = _send(told, _create(told, told.ada, told.bob, words="Quince"))
    assert _bell(told, told.bob) == [("calendar_invited", "ada invited you to an event")]
    [row] = _rows(told, "notifications", user_id=told.bob)
    assert row["target"] == f"#calendar/{done.id}" and not row["body"] and "Quince" not in json.dumps(row, default=str)
    _send(told, _change(told, told.ada, done.id, 1, told.bob, times=(TEN,)))
    _send(told, _change(told, told.ada, done.id, 2, told.bob, times=(NINE,)))
    assert sorted(_bell(told, told.bob)) == [("calendar_changed", "ada changed the time of an event"),
                                             ("calendar_invited", "ada invited you to an event")]
    other = _send(told, _create(told, told.ada, told.bob, told.cyd))
    assert len(_bell(told, told.bob)) == 3
    # A cancellation takes the others of its event away, and none of another's.
    _send(told, _cancel(told, done.id))
    assert sorted(_bell(told, told.bob)) == [("calendar_cancelled", "ada cancelled an event"),
                                             ("calendar_invited", "ada invited you to an event")]
    _send(told, _cancel(told, other.id))
    assert _bell(told, told.cyd) == [("calendar_cancelled", "ada cancelled an event")] and _bell(told, told.ada) == []


def test_whose_answer_a_new_time_took_away_is_asked_for_another_one(told):
    id_ = _create(told, told.ada, told.bob, told.cyd).id
    _answer(told, told.bob, id_, 1)
    done = _send(told, _change(told, told.ada, id_, 1, told.bob, told.cyd, times=(TEN,)))
    [news] = done.news
    assert (_names(told, news.people), _names(told, news.again)) == ({"bob", "cyd"}, {"bob"})
    assert _bell(told, told.bob) == [("calendar_changed", "ada changed the time of an event. Please answer again.")]
    assert _bell(told, told.cyd) == [("calendar_changed", "ada changed the time of an event")]
    # What is taken out of a series takes no answer away.
    series = _create(told, told.ada, told.bob, times=WEEKLY[:3]).id
    _answer(told, told.bob, series, 1)
    [news] = _change(told, told.ada, series, 1, told.bob, times=WEEKLY[:2]).news
    assert (news.kind, news.again) == ("changed", frozenset())
    # An event of its own at another time takes no answer along.
    [news] = _move(told, told.ada, series, 1, told.bob, in_series=[told.bob], times=(TEN,)).news[1:]
    assert (news.kind, _names(told, news.again)) == ("changed", {"bob"})


def test_a_suggestion_is_told_to_the_organiser_and_that_it_was_taken_to_who_made_it(told):
    id_ = _create(told, told.ada, told.bob, told.cyd).id
    assert _answer(told, told.bob, id_, 1, "maybe").news == []
    for who, number in ((told.bob, 2), (told.bob, 3), (told.cyd, 1)):
        done = _send(told, _answer(told, who, id_, 1, "no", suggests=True), who)
        assert _news(told, done) == [("suggested", id_, {"ada"})]
    # One line for each of them, however often they suggest something; and nothing of the event or of when.
    assert sorted(_bell(told, told.ada)) == [
        ("calendar_suggested", "bob suggests another time for an event"),
        ("calendar_suggested", "cyd suggests another time for an event")]
    assert [(job.kind, job.actor_id) for job in told.jobs][-1] == ("calendar_suggested", str(told.cyd))
    _send(told, _change(told, told.ada, id_, 1, told.bob, told.cyd, times=(TEN,)))
    _answer(told, told.bob, id_, 2, "no", suggests=True)
    done = _send(told, _change(told, told.ada, id_, 2, told.bob, told.cyd, times=(NINE,), takes=(told.bob, 4)))
    assert _news(told, done) == [("changed", id_, {"cyd"}), ("taken", id_, {"bob"})]
    assert _bell(told, told.bob) == [("calendar_taken", "ada took the time you suggested")], "and no new time as well"
    assert _bell(told, told.cyd) == [("calendar_changed", "ada changed the time of an event")]


@pytest.mark.parametrize("found, says", [("prefix", "bob"), ("exact_username", "Somebody"), ("a friend", "bob")])
def test_who_suggests_another_time_is_named_as_the_event_s_page_names_them(told, monkeypatch, found, says):
    """The invited do not choose to show themselves to the organiser: the name goes by the vault's own rule on who can
    be found, in the bell and on a device as on the page. Mutations: named in the bell, named on the device: each
    caught."""
    from app.core.config import settings
    from test_calendar_reach import _friends
    if found == "a friend":
        _friends(told, told.ada, told.bob)
    monkeypatch.setattr(settings, "directory_discovery", "prefix" if found == "prefix" else "exact_username")
    phones = [_phone(told, who, lives=True) for who in (told.ada, told.bob)]
    told.now = DAY
    id_ = _send(told, _create(told, told.ada, told.bob)).id
    _send(told, _answer(told, told.bob, id_, 1, "no", suggests=True), told.bob)
    told.deliver()
    page = {p["id"]: p["name"] for p in _one(told, told.ada, id_)["people"]}
    assert (page[str(told.bob)] or "Somebody") == says
    assert _bell(told, told.ada) == [("calendar_suggested", f"{says} suggests another time for an event")]
    assert [(n["title"], n["body"]) for n in _to(told, phones[0])] == [(says, "Suggests another time")]
    # Whoever invites somebody shows themselves.
    assert _bell(told, told.bob) == [("calendar_invited", "ada invited you to an event")]
    assert [n["title"] for n in _to(told, phones[1])] == ["ada"]


def _named(told, who):  # noqa: F811
    """What the bell's own route gives ``who`` beside each title: {title: the person in it}."""
    from app.api import api_server
    with told.factory() as db:
        got = run_coroutine(api_server.list_notifications(limit=30, unread_only=False, current_user=_me(db, who),
                                                          db=db))
    return {row["title"]: row.get("person") for row in got["notifications"]}


def test_the_bell_gives_whom_a_line_names_so_that_the_name_opens_their_card(told):
    """With their photo, by the photo's own rule, and where the name stands. Mutations: no photo; the organiser instead
    of whoever suggests; a line about something else is given somebody; the name's place in the line: each caught."""
    id_ = _send(told, _create(told, told.ada, told.bob)).id
    _insert(told, "person_photos", user_id=told.ada, version="0123456789abcdef", png=b"p", updated_at=DAY)
    _send(told, _answer(told, told.bob, id_, 1, "no", suggests=True), told.bob)
    calendar_notices.tell_of_vote(id_, 1, [str(told.bob)], told.ada, "ada")
    _insert(told, "notifications", user_id=told.bob, type="share_received", title="ada shared a file with you",
            target="#shared")
    ada = {"id": str(told.ada), "username": "ada", "photo": "0123456789abcdef"}
    vote = "A vote about the time of an event of "
    assert _named(told, told.bob) == {
        "ada invited you to an event": {**ada, "at": 0}, f"{vote}ada ends soon": {**ada, "at": len(vote)},
        "ada shared a file with you": None}
    assert _named(told, told.ada) == {
        "bob suggests another time for an event": {"id": str(told.bob), "username": "bob", "at": 0}}


@pytest.mark.parametrize("what", ["Somebody", "cannot be found any more", "in another department now", "another name",
                                  "a shorter name", "taken out", "deleted", "the account is gone"])
def test_a_line_that_may_not_tell_who_it_is_gives_nobody(told, monkeypatch, what):
    """An id beside "Somebody" would be the name the search keeps from them. Mutations: it goes by the line's key alone,
    the name is not compared, or found within another word, whoever was taken out is still given it, the search within
    one's departments is not asked: each caught."""
    from app.core.config import settings
    monkeypatch.setattr(settings, "directory_discovery", "exact_username" if what == "Somebody" else "prefix")
    id_ = _send(told, _create(told, told.ada, told.bob)).id
    _send(told, _answer(told, told.bob, id_, 1, "no", suggests=True), told.bob)
    before = [one for who in (told.ada, told.bob) for one in _named(told, who).values()]
    assert [one and one["username"] for one in before] == [None if what == "Somebody" else "bob", "ada"]
    if what == "Somebody":
        return
    if what == "cannot be found any more":
        monkeypatch.setattr(settings, "directory_discovery", "exact_username")
        assert list(_named(told, told.ada).values()) == [None]
        return
    if what == "in another department now":
        group = _insert(told, "groups", name="Sales")
        _insert(told, "user_groups", user_id=told.ada, group_id=group)
        _insert(told, "system_settings", key="global", value={"directory_search_scope": "same_department"})
        assert list(_named(told, told.ada).values()) == [None]
        return
    with told.factory() as db:
        if what in ("another name", "a shorter name"):
            db.get(m.User, told.ada).username = "adam" if what == "another name" else "ad"
        elif what == "taken out":
            db.query(m.CalendarPerson).filter(m.CalendarPerson.user_id == told.bob).delete()
        elif what == "deleted":
            db.query(m.CalendarEvent).delete()
        else:
            db.query(m.CalendarEvent).update({"organiser_id": None})
        db.commit()
    assert list(_named(told, told.bob).values()) == [None]
    if what == "deleted":
        assert list(_named(told, told.ada).values()) == [None], "who suggested a time stands in the line alone"


@pytest.mark.parametrize("why", ["another department", "the rule cannot be read", "the organiser is gone"])
def test_a_name_is_told_only_where_it_is_known_that_it_may_be(told, monkeypatch, why):
    """A vault can hold the search within one's departments, and then the names too. Mutations: that rule is not
    asked, a rule that cannot be read lets the name through, whoever is not there any more reads it: each caught."""
    from app.core import contacts
    from app.core.config import settings
    monkeypatch.setattr(settings, "directory_discovery", "prefix")
    phone = _phone(told, told.ada, lives=True)
    told.now = DAY
    id_ = _send(told, _create(told, told.ada, told.bob)).id
    done = _answer(told, told.bob, id_, 1, "no", suggests=True)
    if why == "another department":
        group = _insert(told, "groups", name="Sales")
        _insert(told, "user_groups", user_id=told.ada, group_id=group)
        _insert(told, "system_settings", key="global", value={"directory_search_scope": "same_department"})
    elif why == "the rule cannot be read":
        def away(*_a, **_k):
            raise RuntimeError("away")
        monkeypatch.setattr(contacts, "names_shown", away)
    else:
        with told.factory() as db:
            assert calendar_notices.shown_to(db, uuid.uuid4(), told.bob, "bob") == "Somebody"
        return
    _send(told, done, told.bob)
    assert _bell(told, told.ada) == [("calendar_suggested", "Somebody suggests another time for an event")]
    if why == "another department":             # where it cannot be read, no device is told at all
        told.deliver()
        assert [n["title"] for n in _to(told, phone)] == ["Somebody"]


def _keep(told, id_, person, number, who=None):  # noqa: F811
    with told.factory() as db:
        return cal.keep_time(db, _me(db, who or told.ada), id_, person, number)


def test_the_organiser_keeps_the_time_and_whoever_suggested_another_one_is_told_when_it_is(told):
    """Mutations: the number is not looked at, told a second time, the time in UTC, the answer goes: caught."""
    id_ = _create(told, told.ada, told.bob, told.cyd).id
    _answer(told, told.bob, id_, 1, "maybe", suggests=True)
    _answer(told, told.bob, id_, 1, "no", suggests=True)
    _answer(told, told.cyd, id_, 1, "no")
    for wrong in ((told.bob, 1), (told.cyd, 1), (told.dan, 1)):
        assert _refused(_keep, told, id_, *wrong) == (409, "changed"), "not the suggestion they have made last, or none"
    assert _refused(_keep, told, id_, told.bob, 2, told.bob)[0] == 404, "only its organiser does"
    with told.factory() as db:
        db.merge(m.CalendarBook(user_id=told.bob, zone="Europe/Athens"))
        db.commit()
    done = _send(told, _keep(told, id_, told.bob, 2))
    assert _news(told, done) == [("kept", id_, {"bob"})] and done.tell == {str(told.ada), str(told.bob)}
    there = (NINE[0] + timedelta(hours=2)).strftime("%a %d %B, %H:%M").replace(" 0", " ")
    assert _bell(told, told.bob) == [("calendar_kept", f"ada keeps the time: {there}.")], "Athens is two hours ahead"
    # A device is told by whom, and not when.
    assert (told.jobs[-1].kind, told.jobs[-1].actor_id) == ("calendar_kept", str(told.ada))
    [row] = [one for one in _rows(told, "calendar_answers", user_id=told.bob)]
    assert (row["answer"], row["number"], row["suggestion"]) == ("no", 2, "kept")
    assert _keep(told, id_, told.bob, 2).news == [], "nobody is told a second time"
    # They suggest a time again: that is a new one. The organiser may also take what they had put aside.
    assert _news(told, _answer(told, told.bob, id_, 1, "no", suggests=True)) == [("suggested", id_, {"ada"})]
    assert _refused(_keep, told, id_, told.bob, 2) == (409, "changed")
    _keep(told, id_, told.bob, 3)
    taken = _change(told, told.ada, id_, 1, told.bob, told.cyd, times=(TEN,), takes=(told.bob, 3))
    assert ("taken", id_, {"bob"}) in _news(told, taken)
    # Without a time zone of theirs it does not say when: that would be a wrong time.
    _answer(told, told.cyd, id_, 2, "no", suggests=True)
    _send(told, _keep(told, id_, told.cyd, 2))
    assert _bell(told, told.cyd) == [("calendar_kept", "ada keeps the time.")]


def test_of_what_is_over_no_suggestion_is_told(told):
    id_ = _create(told, told.ada, told.bob, times=(LONG_AGO,)).id
    assert _answer(told, told.bob, id_, 1, "no", suggests=True).news == []
    assert _keep(told, id_, told.bob, 1).news == [], "nor that it is kept"


def test_one_save_tells_each_person_one_thing(told):
    a, b = uuid.uuid4(), uuid.uuid4()
    bob = frozenset({str(told.bob)})
    with told.factory() as db:
        calendar_notices.send([cal.News(cal.OFF, a, bob), cal.News(cal.NEW_TIME, b, bob),
                               cal.News(cal.INVITED, b, bob | {str(told.cyd)})], _me(db, told.ada))
    assert [kind for kind, _title in _bell(told, told.bob)] == ["calendar_invited"]
    assert [(job.kind, len(job.recipients)) for job in told.jobs] == [("calendar_invited", 2)]


def test_who_has_no_calendar_is_not_told_and_a_failure_undoes_nothing(told, monkeypatch, capsys):
    done = _create(told, told.ada, told.bob, told.cyd)
    with told.factory() as db:
        _me(db, told.cyd, is_active=False)
        db.commit()
    _send(told, done)
    assert _bell(told, told.cyd) == [] and [job.recipients for job in told.jobs] == [(str(told.bob),)]
    from app.core import database

    def broken():
        raise RuntimeError("a secret word")
    monkeypatch.setattr(database, "get_db_context", broken)
    told.jobs.clear()
    calendar_notices.send(done.news, SimpleNamespace(id=told.ada, username="ada"))
    assert not any(job.recipients for job in told.jobs)                  # whoever could not be asked for is not told
    said = capsys.readouterr().out
    assert "RuntimeError" in said and "secret" not in said


def test_when_the_organisers_account_goes_the_others_are_told_that_it_is_off(told):
    _create(told, told.ada, told.bob, told.cyd)
    _create(told, told.ada, told.bob, times=(LONG_AGO,))
    others = _create(told, told.dan, told.ada, told.bob).id
    with told.factory() as db:
        calendar_gone.person_leaves(db, told.ada)
        assert _bell(told, told.bob) == [] and told.jobs == []           # nothing before it is so
        db.query(m.User).filter_by(id=told.ada).delete()
        db.commit()
    for who in (told.bob, told.cyd):
        assert _bell(told, who) == [("calendar_cancelled", "Events in your calendar were cancelled")]
        assert _rows(told, "notifications", user_id=who)[0]["body"] == (
            "The account of whoever organised them was deleted.")
    assert _bell(told, told.dan) == [] and _row(told, others).state == "planned"
    assert [(job.kind, job.actor_id) for job in told.jobs] == [("calendar_cancelled", None)]


def test_the_routes_tell_what_the_organiser_did_and_nothing_else(told, monkeypatch):
    sent = []
    monkeypatch.setattr(calendar_notices, "send", lambda news, organiser: sent.append((news, organiser)))
    done = cal.Done(uuid.uuid4(), {"x"}, news=[cal.News(cal.OFF, uuid.uuid4(), frozenset("x"))])
    assert calendar_router._told(done, "ada") == {"id": str(done.id), "told": {"cancelled": 1}}
    assert sent == [(done.news, "ada")]
    calendar_router._told(cal.Done(uuid.uuid4()), "ada")
    assert len(sent) == 1
    source = (ROOT / "app/api/calendar_router.py").read_text(encoding="utf-8")
    routes = {name: source[source.index(f"\ndef {name}("):].split("\n\n\n")[0] for name in (
        "create_event", "change_event", "add_event_people", "cancel_event", "delete_event", "answer_event")}
    assert all(body.rstrip().endswith(", current_user)") for body in routes.values()), routes


# --------------------------------------------------------------------------- the devices

def test_a_device_reads_who_and_what_kind_and_nothing_of_the_event(told):
    phone, ended = _phone(told, told.bob, lives=True), _phone(told, told.cyd)
    done = _send(told, _create(told, told.ada, told.bob, told.cyd, words="Quince"))
    told.deliver(DAY - timedelta(days=3))                                # cyd's sign-in still lives then
    [notice] = _to(told, phone)
    assert (notice["title"], notice["body"], notice["tag"], notice["url"]) == (
        "ada", "Invitation to an event", "calendar-invited", "/#calendar")
    assert str(done.id) not in json.dumps(told.sent, default=str)
    [(_endpoint, _notice, ttl, urgency)] = [one for one in told.sent if one[0] == phone.endpoint]
    assert (ttl, urgency) == (pn.TTL_MESSAGE, "normal")
    assert ended is not None


def test_names_stay_out_where_the_person_wants_it_and_where_the_sign_in_has_ended(told, monkeypatch):
    hides, ended = _phone(told, told.bob, lives=True), _phone(told, told.cyd)
    monkeypatch.setattr(pn, "hiding_names", lambda db, ids: {str(told.bob)} & set(ids))
    with told.factory() as db:                                           # still told a while after the sign-in ended
        db.query(m.PushSubscription).update({"kept_until": DAY + timedelta(days=1)})
        db.commit()
    done = _send(told, _create(told, told.ada, told.bob, told.cyd))
    told.deliver(DAY)
    assert [(n["title"], n["url"]) for n in _to(told, hides)] == [("Team Vault", "/#calendar")]
    assert [(n["title"], n["url"]) for n in _to(told, ended)] == [("Team Vault", "/")]
    # An address or an id can hold these three letters by chance: what a person reads is looked at.
    read = [n[part] for phone in (hides, ended) for n in _to(told, phone) for part in ("title", "body") if part in n]
    assert read and not any("ada" in text for text in read) and done.news


def test_a_sign_in_that_ends_on_the_way_out_takes_the_name_with_it(told):
    _phone(told, told.bob, lives=True)
    _send(told, _create(told, told.ada, told.bob))
    with told.factory() as db:
        send, = pn._plan_event(db, told.jobs[0], DAY).sends
    assert [json.loads(body)["title"] for body in (send.body, send.ended_body)] == ["ada", "Team Vault"]


def test_a_device_that_only_reminders_still_reach_gets_nothing_else(told):
    phone = _phone(told, told.bob, kept=30)
    _send(told, _create(told, told.ada, told.bob))
    told.deliver(DAY + timedelta(days=5))
    assert _to(told, phone) == []


@pytest.mark.parametrize("what", ["taken out", "deleted", "cancelled", "calendar off", "not saving", "account off",
                                  "no calendar"])
def test_who_is_not_concerned_any_more_when_it_goes_out_gets_none(told, monkeypatch, what):
    phone = _phone(told, told.bob, lives=True)
    done = _send(told, _create(told, told.ada, told.bob, told.cyd))
    if what == "taken out":
        _change(told, told.ada, done.id, 1, told.cyd)
    elif what == "deleted":
        _delete(told, done.id)
    elif what == "cancelled":
        _cancel(told, done.id)
    elif what == "calendar off":
        settings_registry._cache.rows = {"calendar_enabled": (False, 1)}
    elif what == "not saving":
        monkeypatch.setattr(rem.cf, "READY", False)
    else:
        with told.factory() as db:
            _me(db, told.bob, **({"is_active": False} if what == "account off" else {"role": m.RoleEnum.EXTERNAL}))
            db.commit()
    told.deliver(DAY)
    assert _to(told, phone) == []


def test_the_word_of_a_deleted_event_reaches_those_who_were_in_it(told):
    phone = _phone(told, told.bob, lives=True)
    done = _create(told, told.ada, told.bob)
    _send(told, _delete(told, done.id))
    told.deliver(DAY)
    assert [n["body"] for n in _to(told, phone)] == ["Event cancelled"]


def test_one_kind_comes_once_a_minute_and_none_while_a_page_is_in_front(told):
    phone = _phone(told, told.bob, lives=True)
    told.now = DAY
    for _ in range(3):
        _send(told, _create(told, told.ada, told.bob))
        told.deliver()
    assert len(_to(told, phone)) == 1
    done = _create(told, told.ada, told.bob)
    _send(told, _cancel(told, done.id))                                  # another kind is not held back
    told.deliver()
    assert [n["tag"] for n in _to(told, phone)] == ["calendar-invited", "calendar-cancelled"]
    told.redis.now += pn.RATE_SECONDS + 1
    pn.mark_here(told.bob, "page", True)
    _send(told, _create(told, told.ada, told.bob))
    told.deliver()
    assert len(_to(told, phone)) == 2


def test_a_notice_no_device_took_holds_back_no_other(told):
    phone = _phone(told, told.bob, lives=True)
    told.now, told.answer = DAY, {phone.endpoint: "failed"}
    _send(told, _create(told, told.ada, told.bob))
    told.deliver()
    told.answer, before = {}, len(told.sent)
    pn._backoff.clear()
    _send(told, _create(told, told.ada, told.bob))
    told.deliver()
    assert len(told.sent) == before + 1


def test_the_worker_knows_every_kind_and_tag():
    source = (ROOT / "static/js/download-sw.js").read_text(encoding="utf-8")
    kinds = source[source.index("const NOTICE_KINDS"):].split(";")[0]
    tags = source[source.index("const NOTICE_TAG"):].split(";")[0]
    for kind in pn.EVENT_KINDS:
        assert f"'{kind}'" in kinds and pn.EVENT_TAGS[kind].split("-")[1] in tags.split("calendar-(?:")[1]
    assert set(pn.EVENT_WORDS) == {calendar_notices.kind_of(kind) for kind in calendar_notices._WORDS}
    assert all(pn._lane_of(kind) == "events" for kind in pn.EVENT_WORDS)


# --------------------------------------------------------------------------- a vote ends soon

ENDS = DAY - timedelta(days=2)


def _vote(told, *people, opened=None, ends=ENDS, **more):  # noqa: F811
    id_ = _create(told, told.ada, *people, times=WEEKLY[:2], state="vote", vote_ends=ends, **more).id
    return _saved(told, id_, opened or ends - timedelta(days=5))


def _voters(told, now, since=None):  # noqa: F811
    """Whom one look tells: the count, and who has the line in their bell."""
    count = rem.votes(now, since)
    has = {name for name in ("ada", "bob", "cyd", "dan", "eve")
           if any(kind == "calendar_vote" for kind, _title in _bell(told, getattr(told, name)))}
    return count, has


def test_who_has_not_voted_is_told_a_day_before_the_end_once(told):
    id_ = _vote(told, told.bob, told.cyd, told.dan)
    _answer(told, told.bob, id_, 1, "no")
    _answer(told, told.cyd, id_, 1, "yes", time_at=WEEKLY[1][0])
    _saved(told, id_, ENDS - timedelta(days=5))
    moment = ENDS - timedelta(days=1)
    assert _voters(told, moment - timedelta(minutes=1)) == (0, set())
    assert _voters(told, moment) == (1, {"dan"})                         # nor the organiser
    assert _bell(told, told.dan) == [("calendar_vote", "A vote about the time of an event of ada ends soon")]
    assert _voters(told, moment + timedelta(minutes=1)) == (0, {"dan"})
    # Told by one process, it comes to nobody's phone from another one either, and to who is asked for later it does.
    calendar_notices.tell_of_vote(id_, int(ENDS.timestamp()), [str(told.dan), str(told.eve)], told.ada, "ada")
    calendar_notices.tell_of_vote(id_, int(ENDS.timestamp()), [str(told.dan), str(told.eve)], told.ada, "ada")
    assert [job.recipients for job in told.jobs] == [(str(told.dan),), (str(told.eve),)]
    del told.jobs[1:]
    # Put away, it does not come again.
    with told.factory() as db:
        db.query(m.Notification).delete()
        db.commit()
    assert _voters(told, moment + timedelta(minutes=2)) == (0, set())
    assert [(job.kind, job.recipients) for job in told.jobs] == [("calendar_vote", (str(told.dan),))]


def test_an_answer_to_other_times_is_none(told):
    id_ = _vote(told, told.bob)
    _answer(told, told.bob, id_, 1, "yes")
    _change(told, told.ada, id_, 1, told.bob, times=WEEKLY[:3], state="vote", vote_ends=ENDS)
    _saved(told, id_, ENDS - timedelta(days=3))
    assert _voters(told, ENDS - timedelta(days=1)) == (1, {"bob"})


def test_a_vote_opened_shortly_before_its_end_is_told_an_hour_before(told):
    _vote(told, told.bob, opened=ENDS - timedelta(days=2) + timedelta(minutes=1))
    assert _voters(told, ENDS - timedelta(days=1)) == (0, set())
    assert _voters(told, ENDS - timedelta(hours=1)) == (1, {"bob"})
    # Opened less than an hour before: the invitation says enough.
    _vote(told, told.cyd, opened=ENDS - timedelta(minutes=50))
    assert _voters(told, ENDS - timedelta(minutes=49)) == (0, {"bob"})
    # So does the word of a change made then, to who was invited long before.
    changed = _vote(told, told.dan)
    _saved(told, changed, ENDS - timedelta(minutes=50), people=False)
    assert _voters(told, ENDS - timedelta(minutes=49)) == (0, {"bob"})


@pytest.mark.parametrize("what", ["no end", "over", "decided", "no calendar", "late", "invited since", "not saving"])
def test_nobody_is_told_of_a_vote(told, monkeypatch, what):
    id_ = _vote(told, told.bob, ends=None if what == "no end" else ENDS, opened=ENDS - timedelta(days=5))
    moment = ENDS - timedelta(days=1)
    now = {"over": ENDS + timedelta(minutes=1), "late": moment + timedelta(minutes=61)}.get(what, moment)
    if what == "decided":
        _change(told, told.ada, id_, 1, told.bob, times=WEEKLY[:1])
        _saved(told, id_, ENDS - timedelta(days=5))
    elif what == "no calendar":
        with told.factory() as db:
            _me(db, told.bob, is_active=False)
            db.commit()
    elif what == "invited since":
        with told.factory() as db:
            db.query(m.CalendarPerson).filter_by(event_id=id_).update({"added_at": moment + timedelta(minutes=3)})
            db.commit()
        now = moment + timedelta(minutes=4)
    elif what == "not saving":
        monkeypatch.setattr(rem.cf, "READY", False)
    assert _voters(told, now) == (0, set()) and told.jobs == []


def test_the_minutes_look_asks_for_votes_too(told, monkeypatch):
    looked = []
    monkeypatch.setattr(rem, "sweep_once",
                        lambda now, since, held, wait: looked.append(("events", since)) or rem.Swept(0, None))
    monkeypatch.setattr(rem, "votes", lambda now, since: looked.append(("votes", since)))
    monkeypatch.setattr(rem, "_looked", DAY)
    rem._one_round()
    assert looked == [("events", DAY), ("votes", DAY)] and rem._looked != DAY
