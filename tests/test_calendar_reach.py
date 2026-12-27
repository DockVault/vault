"""Whom the calendar lets somebody invite and keep in an event, how people leave one, what is told where the organiser
hides who is invited, and the calendar's limits (app/core/calendar.py, calendar_read.py). The rules beneath and the
stand-in for the sealed texts: tests/test_calendar_core.py."""
import base64
import json
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy.exc import OperationalError

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_calendar_core import (  # noqa: E402,F401
    DAY, NINE, PAIRS, POINT, SCOPE, WEEKLY, Toy, _answer, _change, _create, _insert, _leaves, _listed, _me,
    _move, _one, _read, _refused, _row, _rows, _save, _seen, _times, _window, _wraps, w, world, wrap_for)

from app.core import calendar as cal  # noqa: E402
from app.core import calendar_format as cf  # noqa: E402
from app.core import calendar_gone as gone  # noqa: E402
from app.core import calendar_read as look  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import settings_registry  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit


def _set(who, w, **values):  # noqa: F811
    with w.factory() as db:
        db.query(m.User).filter(m.User.id == who).update(values)
        db.commit()


def _chat_reach(value):
    settings_registry._cache.rows = {**settings_registry._cache.rows, "chat_reach": (value, 1)}


def _friends(w, one, two):  # noqa: F811
    a, b = sorted((one, two))
    _insert(w, "contacts", user_a_id=a, user_b_id=b, created_at=DAY)


def _refusal(call, *args, **more):
    with pytest.raises(cal.CalendarError) as refused:
        call(*args, **more)
    return refused.value.status, refused.value.code, refused.value.more.get("people")


def _add(w, organiser, id_, revision, *people, wraps=None, **more):  # noqa: F811
    with w.factory() as db:
        return cal.add_people(db, _me(db, organiser), id_, _seen(w, id_, revision), cal.Shown("nobody"),
                              wraps or _wraps(w, *people), w.key[organiser], _listed(w, organiser, id_),
                              **{"scope": SCOPE, **more})


def _leave(w, who, id_):  # noqa: F811
    with w.factory() as db:
        return cal.leave(db, _me(db, who), id_)


def _come_back(w, who, id_):  # noqa: F811
    with w.factory() as db:
        return cal.come_back(db, _me(db, who), id_, scope=SCOPE)


# --------------------------------------------------------------------------- who has a calendar

def test_a_temporary_administrator_has_no_calendar(w):  # noqa: F811
    with w.factory() as db:
        ada = _me(db, w.ada)
        ada.admin_run_id = uuid.uuid4()
        assert "no calendar" in cal.refusal(ada)
        db.rollback()


# --------------------------------------------------------------------------- whom one may invite

def test_whom_one_may_not_share_with_one_may_not_invite_and_is_not_told_why(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(settings, "share_with_contacts_only", True)
    _friends(w, w.ada, w.bob)
    nobody = uuid.uuid4()
    assert _refusal(_create, w, w.ada, w.bob, w.cyd, w.eve, nobody) == (
        422, "not_invited", [str(w.cyd), str(w.eve), str(nobody)])
    _create(w, w.ada, w.bob)


def test_an_account_that_is_switched_off_or_from_outside_is_not_invited(w):  # noqa: F811
    _set(w.bob, w, is_active=False)
    _set(w.cyd, w, role=m.RoleEnum.EXTERNAL)
    assert _refusal(_create, w, w.ada, w.bob, w.cyd, w.dan)[1:] == ("not_invited", [str(w.bob), str(w.cyd)])


def test_whom_the_chat_does_not_reach_an_event_does_not_either(w):  # noqa: F811
    _chat_reach("contacts")
    _friends(w, w.ada, w.bob)
    assert _refusal(_create, w, w.ada, w.bob, w.cyd) == (422, "not_invited", [str(w.cyd)])
    done = _create(w, w.ada, w.bob)
    assert _refusal(_add, w, w.ada, done.id, 1, w.cyd) == (422, "not_invited", [str(w.cyd)])
    # Who may put somebody into a group chat is another question, and not asked.
    _set(w.bob, w, group_addable_by="nobody")
    _create(w, w.ada, w.bob)


def test_the_departments_rule_holds_for_invitations_and_for_names(w):  # noqa: F811
    group = _insert(w, "groups", name="Sales")
    for who in (w.ada, w.bob):
        _insert(w, "user_groups", user_id=who, group_id=group)
    with w.factory() as db:
        ada = _me(db, w.ada)
        for call in (lambda *people: cal.create(db, ada, uuid.uuid4(), _save(w, w.ada, *people),
                                                scope="same_department"),
                     lambda *people: cal.add_people(db, ada, done.id, _seen(w, done.id, 1), cal.Shown("nobody"),
                                                    _wraps(w, *people), w.key[w.ada], _listed(w, w.ada, done.id),
                                                    scope="same_department")):
            done = _create(w, w.ada)
            assert _refusal(call, w.bob, w.cyd) == (422, "not_invited", [str(w.cyd)])
            call(w.bob)
    both = _create(w, w.ada, w.bob, w.cyd)
    with w.factory() as db:
        (got,) = look.read(db, _me(db, w.ada), [str(both.id)], scope="same_department")["events"]
    assert {p["id"]: p["name"] for p in got["people"]} == {str(w.ada): "ada", str(w.bob): "bob", str(w.cyd): None}


def test_who_is_out_of_reach_by_now_must_be_taken_out_before_an_event_is_saved(w):  # noqa: F811
    """Somebody who ended the contact gets nothing more to read from the other."""
    done = _create(w, w.ada, w.bob, w.cyd, w.dan)
    _chat_reach("contacts")
    _friends(w, w.ada, w.cyd)
    _set(w.dan, w, is_active=False)
    assert _refusal(_change, w, w.ada, done.id, 1, w.bob, w.cyd, w.dan) == (422, "not_invited", [str(w.bob)])
    assert _refusal(_add, w, w.ada, done.id, 1, w.bob) == (422, "not_invited", [str(w.bob)])
    assert _refusal(_change, w, w.ada, done.id, 1, w.bob, w.cyd, w.dan, state="cancelled")[1] == "not_invited"
    # Everybody can be told that it is off, and an account that is switched off keeps its place.
    with w.factory() as db:
        assert str(w.bob) in cal.cancel(db, _me(db, w.ada), done.id).tell
    _change(w, w.ada, done.id, 1, w.cyd, w.dan, state="cancelled")
    assert {p["name"] for p in _one(w, w.ada, done.id)["people"]} == {"ada", "cyd", "dan"}


def test_the_id_of_somebodys_event_says_nothing_of_who_is_in_it(w):  # noqa: F811
    done = _create(w, w.ada, w.bob, people_visible=False)
    _chat_reach("contacts")
    for who in (w.bob, w.dan, uuid.uuid4()):
        assert _refusal(_create, w, w.cyd, who, id_=done.id) == (409, "exists", None)


def test_the_id_of_a_deleted_event_is_spent(w):  # noqa: F811
    """A page that slept through both would take the second event for the first."""
    spent = _insert(w, "retired_object_ids", id=uuid.uuid4(), kind=m.RetiredObjectId.KIND_CALENDAR_EVENT)
    for who in (w.ada, w.bob):
        assert _refused(_create, w, who, id_=spent) == (409, "exists")


# --------------------------------------------------------------------------- the keys to seal for

def test_whose_key_a_page_gets(w):  # noqa: F811
    _create(w, w.ada, w.bob, w.dan)
    _create(w, w.dan, w.ada)
    _chat_reach("contacts")
    _friends(w, w.ada, w.cyd)
    asked = [w.ada, w.bob, w.cyd, w.dan, w.eve, uuid.uuid4()]

    def keys(who):
        with w.factory() as db:
            return {k["id"]: k for k in look.public_keys(db, _me(db, who), [str(i) for i in asked], scope=SCOPE)}
    with w.factory() as db:
        db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id.in_([w.bob, w.cyd])).update(
            {"registered_after_admin_change": True}, synchronize_session=False)
        db.commit()
    # Bob is in Ada's event, and she may not write to him any more: he cannot stay, so his key is nothing to her. While
    # his account is switched off he does, and she needs it for the next save.
    assert keys(w.ada)[str(w.bob)] == {"id": str(w.bob), "public_key": None}
    _set(w.bob, w, is_active=False)
    got = keys(w.ada)
    for who in (w.ada, w.bob, w.cyd, w.dan):        # oneself, may stay, one may invite, the organiser of one's
        one = got[str(who)]
        assert (one["key_sha384"], one["public_key"]) == (w.key[who], POINT[w.key[who]]) and one["fingerprint"]
    assert got[str(w.cyd)]["registered_after_admin_change"] is True and got[str(w.cyd)]["registered_at"]
    assert (got[str(w.bob)]["registered_at"], got[str(w.bob)]["registered_after_admin_change"]) == (None, None)
    for who in asked[4:]:
        assert got[str(who)] == {"id": str(who), "public_key": None}
    _set(w.bob, w, is_active=True)
    # Bob is in Ada's event, as Dan is: who is given Ada's alone.
    assert [i for i, k in keys(w.bob).items() if k["public_key"]] == [str(w.ada), str(w.bob)]
    with w.factory() as db:
        assert _refused(look.public_keys, db, _me(db, w.ada), [uuid.uuid4()] * 201, scope=SCOPE) == (422, "too_long")


def test_an_organiser_sees_whose_key_changed_and_wraps_the_event_for_the_new_one(w):  # noqa: F811
    done = _create(w, w.ada, w.bob, w.cyd)
    with w.factory() as db:
        db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == w.bob).update({"public_key": PAIRS[5][0]})
        db.commit()

    def bob(who):
        return next(p for p in _one(w, who, done.id)["people"] if p["name"] == "bob")
    assert (bob(w.ada)["has_key"], bob(w.ada)["stale"]) == (True, True) and "stale" not in bob(w.cyd)
    assert _refusal(_add, w, w.ada, done.id, 1, w.bob) == (409, "keys_changed", [str(w.bob)])
    w.key[w.bob] = PAIRS[5][1]
    before = _window(w, w.cyd), _window(w, w.bob)
    assert _add(w, w.ada, done.id, 1, w.bob).tell == {str(w.ada), str(w.bob)}
    assert bob(w.ada)["stale"] is False and _one(w, w.bob, done.id)["key_sha384"] == PAIRS[5][1]
    assert _window(w, w.cyd) == before[0] and _window(w, w.bob) != before[1]
    # The organiser's own: the refusal says that it is theirs.
    w.key[w.ada] = w.key[w.dan]
    assert _refusal(_change, w, w.ada, done.id, 1, w.bob, w.cyd) == (409, "keys_changed", [str(w.ada)])


def test_the_key_somebody_wrapped_with_stands_beside_each_wrap(w):  # noqa: F811
    """The organiser has a new key: whom they add now opens it with that one, and everybody else with the one before."""
    done = _create(w, w.ada, w.bob)
    old = w.key[w.ada]
    with w.factory() as db:
        db.query(m.UserKeyPair).filter(m.UserKeyPair.user_id == w.ada).update({"public_key": PAIRS[5][0]})
        db.commit()
    w.key[w.ada] = PAIRS[5][1]
    _add(w, w.ada, done.id, 1, w.ada, w.cyd)
    assert [_one(w, who, done.id)["sender_key"] for who in (w.bob, w.cyd, w.ada)] == [
        POINT[old], POINT[PAIRS[5][1]], POINT[PAIRS[5][1]]]


# --------------------------------------------------------------------------- the organiser's own list

def test_the_organisers_list_is_theirs_and_goes_up_by_one(w):  # noqa: F811
    done = _create(w, w.ada, w.bob)
    got = _one(w, w.ada, done.id)["list"]
    assert (got["number"], got["text"], got["key"], got["key_sha384"], got["sender_key"]) == (
        1, Toy.seal(f"list of {w.ada}"), wrap_for(w.ada, kind=cf.LIST), w.key[w.ada], POINT[w.key[w.ada]])
    assert "list" not in _one(w, w.bob, done.id) and "left" not in _one(w, w.bob, done.id)
    good = _listed(w, w.ada, done.id)
    assert (good.number, good.before) == (2, got["text_sha384"])
    for wrong in ({"number": 1}, {"number": 3}, {"before": None}, {"before": "0" * 96}):
        listed = cal.Listed(**{**vars(good), **wrong})
        assert _refused(_change, w, w.ada, done.id, 1, w.bob, list=listed) == (409, "changed"), wrong
    for wrong, code in (({"key": (good.key[0], w.key[w.bob])}, "keys_changed"),
                        ({"key": (wrap_for(w.ada), w.key[w.ada])}, "not_sealed"), ({"text": "%"}, "not_sealed")):
        listed = cal.Listed(**{**vars(good), **wrong})
        assert _refused(_change, w, w.ada, done.id, 1, w.bob, list=listed)[1] == code, wrong
    assert _refused(_create, w, w.ada, list=good) == (409, "changed"), "a new event begins with the first"
    _add(w, w.ada, done.id, 1, w.cyd)
    _change(w, w.ada, done.id, 1, w.bob, w.cyd)
    assert (_row(w, done.id).list_number, _row(w, done.id).revision) == (3, 2)


# --------------------------------------------------------------------------- leaving

def _left_by(w, who, after=None):  # noqa: F811
    with w.factory() as db:
        return look.left(db, _me(db, who), after, scope=SCOPE)


def test_who_leaves_is_out_and_only_they_can_come_back(w):  # noqa: F811
    done = _create(w, w.ada, w.bob, w.cyd)
    _answer(w, w.bob, done.id, 1)
    assert _leave(w, w.bob, done.id).tell == {str(w.ada), str(w.bob), str(w.cyd)}
    assert _window(w, w.bob) == {} and _read(w, w.bob, done.id) == [] and _rows(w, "calendar_answers") == []
    got = _one(w, w.ada, done.id)
    assert (got["left"], got["invited"]) == ([{"id": str(w.bob), "name": "bob", "closed": False}], 1)
    # The organiser cannot put them back in, in no way.
    assert _refusal(_change, w, w.ada, done.id, 1, w.bob, w.cyd) == (422, "has_left", [str(w.bob)])
    assert _refusal(_add, w, w.ada, done.id, 1, w.bob) == (422, "has_left", [str(w.bob)])
    with w.factory() as db:
        (left,) = look.left(db, _me(db, w.bob), scope=SCOPE)["events"]
        assert look.left(db, _me(db, w.cyd), scope=SCOPE)["events"] == []
    assert (left["id"], left["organiser"], left["starts_at"], left["month"]) == (
        str(done.id), "ada", cf.seconds(NINE[0]), 202703)
    assert _come_back(w, w.bob, done.id).tell == {str(w.ada), str(w.bob), str(w.cyd)}
    back = _one(w, w.bob, done.id)
    assert (back["key"], back["key_revision"], back["mine"]["answers"]) == (wrap_for(w.bob), 1, 1)
    assert _one(w, w.ada, done.id)["left"] == [] and _refused(_come_back, w, w.bob, done.id) == (404, None)
    _answer(w, w.bob, done.id, 1, "no")             # with the next number, not the first again
    said = next(p for p in _one(w, w.ada, done.id)["people"] if p["name"] == "bob")["answers"]
    assert [one["number"] for one in said] == [2]
    assert _refused(_leave, w, w.ada, done.id) == (409, "own_event")
    assert _refused(_come_back, w, w.dan, done.id) == (404, None)


def test_what_somebody_left_is_shown_as_it_was_then(w):  # noqa: F811
    """No later time, and not that it is off: they left."""
    done = _create(w, w.ada, w.bob)
    _leave(w, w.bob, done.id)
    then = _left_by(w, w.bob)
    assert set(then["events"][0]) == {"id", "organiser", "starts_at", "month", "left_at"}
    later = tuple(at + timedelta(days=90) for at in NINE[:2]) + (0,)
    _change(w, w.ada, done.id, 1, times=(later,))
    assert _left_by(w, w.bob) == then
    _cancelled(w, done.id)
    assert _left_by(w, w.bob) == then


def test_what_somebody_left_is_shown_by_its_beginning(w):  # noqa: F811
    """A series by its first time, and an event known by its months alone by the first of them. Mutations: the last
    time, the last month: caught."""
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    months = _create(w, w.ada, w.bob, times=(), months=(202705, 202707)).id
    for id_ in (series, months):
        _leave(w, w.bob, id_)
    shown = {one["id"]: (one["starts_at"], one["month"]) for one in _left_by(w, w.bob)["events"]}
    assert shown == {str(series): (cf.seconds(WEEKLY[0][0]), cal.month_of(WEEKLY[0][0])), str(months): (None, 202705)}


@pytest.mark.parametrize("who, shown", [("ada", True), ("bob", False)])
def test_what_somebody_left_is_shown_while_its_organiser_may_reach_them(w, who, shown):  # noqa: F811
    """It is the choice of the one who left, not the organiser's; and the way back is open just where it is shown.
    Mutation: whether they reach the organiser: caught."""
    id_ = _create(w, w.ada, w.bob).id
    _leave(w, w.bob, id_)
    _set(getattr(w, who), w, reachable_by="contacts")
    assert bool(_left_by(w, w.bob)["events"]) is shown
    if shown:
        assert _come_back(w, w.bob, id_)
    else:
        assert _refused(_come_back, w, w.bob, id_)


def test_what_one_cannot_come_back_to_is_not_in_the_list(w):  # noqa: F811
    adas, cyds = _create(w, w.ada, w.bob).id, _create(w, w.cyd, w.bob).id
    for id_ in (adas, cyds):
        _leave(w, w.bob, id_)
    assert {one["id"] for one in _left_by(w, w.bob)["events"]} == {str(adas), str(cyds)}
    _chat_reach("contacts")
    _friends(w, w.cyd, w.bob)
    assert _left_by(w, w.bob)["events"] and [one["id"] for one in _left_by(w, w.bob)["events"]] == [str(cyds)]
    with w.factory() as db:
        cal.delete(db, _me(db, w.cyd), cyds)
    assert _left_by(w, w.bob) == {"events": [], "more": None}


def test_the_list_of_what_one_left_goes_on(w, monkeypatch):  # noqa: F811
    """In parts, each once, also what was left in one request."""
    monkeypatch.setattr(look, "LEFT_SHOWN", 2)
    ids = [_create(w, w.ada, w.bob).id for _ in range(5)]
    _leave(w, w.bob, ids[4])
    _leave_all(w, w.bob, w.ada)
    with w.factory() as db:                                 # four of them left at one moment
        db.query(m.CalendarPastPerson).filter(m.CalendarPastPerson.event_id != ids[4]).update({"since": DAY})
        db.commit()
    seen, after = [], None
    for part in (2, 2, 1):
        got = _left_by(w, w.bob, after)
        assert len(got["events"]) == part
        seen, after = [*seen, *(one["id"] for one in got["events"])], got["more"]
    assert after is None and sorted(seen) == sorted(map(str, ids)) and len(set(seen)) == 5
    for wrong in ("x", "2027-01-01~x", "~", f"now~{ids[0]}"):
        assert _refused(_left_by, w, w.bob, wrong) == (422, "not_a_place")


def test_who_comes_back_to_another_text_waits_for_a_key_from_the_organiser(w):  # noqa: F811
    done = _create(w, w.ada, w.bob)
    _leave(w, w.bob, done.id)
    _change(w, w.ada, done.id, 1, words="Dinner")
    _come_back(w, w.bob, done.id)
    assert _one(w, w.bob, done.id)["key"] is None
    bob = next(p for p in _one(w, w.ada, done.id)["people"] if p["name"] == "bob")
    assert (bob["has_key"], bob["stale"]) == (False, True)
    _add(w, w.ada, done.id, 2, w.bob)
    assert _one(w, w.bob, done.id)["key_revision"] == 2


def test_who_leaves_a_series_leaves_what_stands_for_its_times_too(w):  # noqa: F811
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    one = _move(w, w.ada, series, 1, w.bob, in_series=[w.bob]).id
    alone = _move(w, w.ada, series, 2, w.bob, in_series=[w.bob]).id
    _leave(w, w.bob, alone)
    _leave(w, w.bob, series)
    assert _window(w, w.bob) == {}
    with w.factory() as db:
        assert {e["id"] for e in look.left(db, _me(db, w.bob), scope=SCOPE)["events"]} == {str(series), str(alone)}
    assert _refused(_come_back, w, w.bob, one) == (404, None), "it comes back with its series"
    _come_back(w, w.bob, series)
    assert set(_window(w, w.bob)) == {str(series), str(one)}, "what they left by itself stays left"


def test_an_event_without_an_organiser_is_none_to_come_back_to(w):  # noqa: F811
    done = _create(w, w.ada, w.bob, w.cyd)
    _leave(w, w.bob, done.id)
    with w.factory() as db:
        gone.person_leaves(db, w.ada)
        db.commit()
        assert look.left(db, _me(db, w.bob), scope=SCOPE)["events"] == []
    assert _refused(_come_back, w, w.bob, done.id) == (404, None)
    with w.factory() as db:
        row = db.get(m.CalendarEvent, done.id)
    assert row.sealed_text and [getattr(row, name) for name in (
        "list_text", "list_sha384", "list_key", "list_key_sha384", "list_sender_key")] == [None] * 5


@pytest.mark.parametrize("found", ["prefix", "exact_username"])
def test_whoever_left_an_event_reads_who_had_invited_them(w, monkeypatch, found):  # noqa: F811
    """Also where a search would not find them: they had shown themselves with the invitation."""
    monkeypatch.setattr(settings, "directory_discovery", found)
    done = _create(w, w.ada, w.bob)
    _leave(w, w.bob, done.id)
    with w.factory() as db:
        assert look.left(db, _me(db, w.bob), scope=SCOPE)["events"][0]["organiser"] == "ada"


def test_the_organiser_hears_that_somebody_has_a_key_now(w, monkeypatch):  # noqa: F811
    done, other = _create(w, w.ada, w.eve, w.bob), _create(w, w.ada, w.bob)
    told, before = [], {who: _window(w, who) for who in (w.ada, w.bob, w.eve)}
    monkeypatch.setattr(gone, "nudge", told.append)
    with w.factory() as db:
        gone.key_was_made(db, w.eve)
        gone.key_was_made(db, w.dan)                   # in no event: nobody is told
    after = _window(w, w.ada)
    assert told == [{str(w.ada)}]
    assert after[str(done.id)] != before[w.ada][str(done.id)] and after[str(other.id)] == before[w.ada][str(other.id)]
    assert [_window(w, who) for who in (w.bob, w.eve)] == [before[w.bob], before[w.eve]]


def test_setting_up_a_key_waits_for_no_event_on_the_event_loop():
    """It takes the turn of every event the person is in, and somebody may be saving one: every other request would
    wait with it. In the route itself, which needs a whole sign-in to run: the call is given to a worker thread."""
    import ast
    import inspect
    from app.api import ecc_router
    calls = [ast.unparse(node) for node in ast.walk(ast.parse(inspect.getsource(ecc_router)))
             if isinstance(node, (ast.Call, ast.Attribute)) and "key_was_made" in ast.unparse(node)]
    assert "_in_a_worker_thread(db, calendar_gone.key_was_made, db, current_user.id)" in calls
    assert not any(call.startswith("calendar_gone.key_was_made(") for call in calls)


def test_an_organiser_who_may_not_reach_somebody_any_more_does_not_learn_of_their_key(w, monkeypatch):  # noqa: F811
    done, dans, told = _create(w, w.ada, w.eve), _create(w, w.dan, w.eve), []
    _chat_reach("contacts")
    _friends(w, w.dan, w.eve)
    monkeypatch.setattr(gone, "nudge", told.append)
    before = {who: _window(w, who) for who in (w.ada, w.dan)}

    def eve(who, id_):
        return next(p for p in _one(w, who, id_)["people"] if p["id"] == str(w.eve))
    _insert(w, "user_keypairs", id=uuid.uuid4(), user_id=w.eve, public_key=PAIRS[5][0], fingerprint="f",
            encrypted_private_key="x")
    with w.factory() as db:
        gone.key_was_made(db, w.eve)
    assert told == [{str(w.dan)}]
    assert _window(w, w.ada) == before[w.ada] and _window(w, w.dan) != before[w.dan]
    assert (eve(w.ada, done.id)["stale"], eve(w.dan, dans.id)["stale"]) == (False, True)


def test_nobody_comes_back_into_an_event_that_is_full(w, monkeypatch):  # noqa: F811
    done = _create(w, w.ada, w.bob)
    _leave(w, w.bob, done.id)
    _add(w, w.ada, done.id, 1, w.cyd)
    monkeypatch.setattr(cal, "MOST_PEOPLE", 2)
    assert _refused(_come_back, w, w.bob, done.id) == (404, None), "and it does not say that it is full"
    assert _rows(w, "calendar_past_people")[0]["user_id"] == w.bob


def test_who_left_comes_back_only_while_the_organiser_may_still_reach_them(w):  # noqa: F811
    done = _create(w, w.ada, w.bob)
    _leave(w, w.bob, done.id)
    _chat_reach("contacts")
    assert _refused(_come_back, w, w.bob, done.id) == (404, None)
    _friends(w, w.ada, w.bob)
    _set(w.ada, w, is_active=False)                         # an organiser who is away is no reason
    assert _come_back(w, w.bob, done.id).tell == {str(w.ada), str(w.bob)}


def _way_back(w, who, id_, person, open_=False):  # noqa: F811
    with w.factory() as db:
        return cal.way_back(db, _me(db, who), id_, person, open_=open_)


def test_the_organiser_sees_who_left_and_closes_the_way_back_and_opens_it(w):  # noqa: F811
    done = _create(w, w.ada, w.bob, w.cyd)
    for wrong in ((w.ada, w.bob), (w.bob, w.cyd)):          # who is in it, and by somebody who does not organise it
        assert _refused(_way_back, w, wrong[0], done.id, wrong[1])[0] in (404, 409)
    _leave(w, w.bob, done.id)
    before = _window(w, w.ada), _window(w, w.cyd)
    assert _way_back(w, w.ada, done.id, w.bob).tell == {str(w.ada)}
    assert _window(w, w.ada) != before[0] and _window(w, w.cyd) == before[1]
    assert _way_back(w, w.ada, done.id, w.bob).tell == set(), "it is closed already"
    assert _one(w, w.ada, done.id)["left"] == [{"id": str(w.bob), "name": "bob", "closed": True}]
    with w.factory() as db:
        assert look.left(db, _me(db, w.bob), scope=SCOPE)["events"] == []
    assert _refused(_come_back, w, w.bob, done.id) == (404, None)
    # Closed is no invitation the other way: they left, and nobody puts them back.
    assert _refusal(_add, w, w.ada, done.id, 1, w.bob) == (422, "has_left", [str(w.bob)])
    _way_back(w, w.ada, done.id, w.bob, open_=True)
    _come_back(w, w.bob, done.id)
    assert _refused(_way_back, w, w.ada, done.id, w.bob) == (409, "changed"), "they are back"


@pytest.mark.parametrize("by", ["the series", "its time"])
def test_the_way_back_is_closed_for_all_that_was_left_together(w, by):  # noqa: F811
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    one = _move(w, w.ada, series, 1, w.bob, in_series=[w.bob]).id
    alone = _move(w, w.ada, series, 2, w.bob, in_series=[w.bob]).id
    _leave(w, w.bob, alone)
    _leave(w, w.bob, series)
    _way_back(w, w.ada, series if by == "the series" else one, w.bob)
    assert _refused(_come_back, w, w.bob, series) == (404, None)
    assert {row["event_id"]: bool(row["closed"]) for row in _rows(w, "calendar_past_people")} == {
        series: True, one: True, alone: False}
    _come_back(w, w.bob, alone)


# --------------------------------------------------------------------------- leaving all of one person's

def _leave_all(w, who, organiser):  # noqa: F811
    with w.factory() as db:
        done = cal.leave_all(db, _me(db, who), organiser)
    return done.count, done.more, done.tell


def test_all_that_one_person_made_is_left_in_one_go(w):  # noqa: F811
    """What is over and what is cancelled too, and nothing of anybody else's."""
    ids = [_create(w, w.ada, w.bob, w.cyd).id, _create(w, w.ada, w.bob, times=(
        (NINE[0] - timedelta(days=900), NINE[1] - timedelta(days=900), 0),)).id]
    _cancelled(w, _create(w, w.ada, w.bob).id)
    own, cyds, not_in = _create(w, w.bob).id, _create(w, w.cyd, w.bob).id, _create(w, w.ada, w.cyd).id
    _answer(w, w.bob, ids[0], 1)
    assert _leave_all(w, w.bob, w.ada) == (3, False, {str(w.ada), str(w.bob), str(w.cyd)})
    assert {row["event_id"] for row in _rows(w, "calendar_people") if row["user_id"] == w.bob} == {own, cyds}
    assert _rows(w, "calendar_answers") == [] and len(_one(w, w.ada, not_in)["people"]) == 2
    assert _leave_all(w, w.bob, w.ada) == (0, False, set())
    assert _refused(_leave_all, w, w.bob, w.bob) == (409, "own_event")
    _come_back(w, w.bob, ids[0])                            # each by itself, as after leaving it


def test_events_whose_organiser_is_gone_are_left_in_one_go_too(w, monkeypatch):  # noqa: F811
    done, both = _create(w, w.ada, w.bob).id, _create(w, w.ada, w.bob, w.cyd).id
    _leaves(w, monkeypatch, w.ada, DAY)
    assert _leave_all(w, w.bob, w.ada)[0] == 2
    assert _row(w, done) is None and _row(w, both) is not None, "with the last person the event goes"


@pytest.mark.parametrize("at_once", [1, 2, 200])
def test_a_series_left_in_several_requests_comes_back_as_one(w, monkeypatch, at_once):  # noqa: F811
    monkeypatch.setattr(cal, "MOST_LEFT_AT_ONCE", at_once)
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    moved = [_move(w, w.ada, series, n, w.bob, in_series=[w.bob]).id for n in (1, 2)]
    alone = _move(w, w.ada, series, 3, w.bob, in_series=[w.bob]).id
    _leave(w, w.bob, alone)
    left, more = 0, True
    while more:
        count, more, _tell = _leave_all(w, w.bob, w.ada)
        assert 0 < count <= at_once
        left += count
    assert left == 3 and _window(w, w.bob) == {}
    _come_back(w, w.bob, series)
    assert set(_window(w, w.bob)) == {str(series), *map(str, moved)}


def test_an_event_for_one_time_of_a_series_one_is_not_in_is_left_by_itself(w):  # noqa: F811
    series = _create(w, w.ada, times=WEEKLY).id
    one = _move(w, w.ada, series, 1, w.bob).id
    assert _leave_all(w, w.bob, w.ada)[0] == 1
    _come_back(w, w.bob, one)


def test_only_what_really_went_is_counted(w, monkeypatch):  # noqa: F811
    """Two requests at once: the second finds the places gone, and says so."""
    for _ in range(3):
        _create(w, w.ada, w.bob)
    first, real = [], cal._leave

    def beaten(db, user, events, with_):
        if not first:
            first.append(None)
            first[0] = real(db, user, events, with_)
        return real(db, user, events, with_)
    monkeypatch.setattr(cal, "_leave", beaten)
    assert _leave_all(w, w.bob, w.ada) == (0, False, set())
    assert len(first[0][0]) == 3


# --------------------------------------------------------------------------- whom a save takes out

def test_who_is_taken_out_while_they_leave_cannot_come_back(w):  # noqa: F811
    """The organiser's saved list is without them, whichever of the two came first. Their page had shown them in it."""
    series = _create(w, w.ada, w.bob, w.cyd, times=WEEKLY).id
    one = _move(w, w.ada, series, 1, w.bob, w.cyd, in_series=[w.bob, w.cyd]).id
    for who in (w.bob, w.cyd):
        _leave(w, who, series)
    _change(w, w.ada, series, 2, w.dan, times=_times(w, series), out=frozenset({w.bob}))
    assert _refused(_come_back, w, w.bob, series) == (404, None) and _left_by(w, w.bob)["events"] == []
    assert {row["event_id"]: bool(row["closed"]) for row in _rows(w, "calendar_past_people")
            if row["user_id"] == w.bob} == {series: True, one: True}
    _come_back(w, w.cyd, series)                            # whom the organiser had not in the list at all
    _way_back(w, w.ada, series, w.bob, open_=True)          # and may let in again
    _come_back(w, w.bob, series)


def test_of_who_is_taken_out_no_key_is_kept(w):  # noqa: F811
    done = _create(w, w.ada, w.bob, w.cyd)
    _leave(w, w.cyd, done.id)
    _change(w, w.ada, done.id, 1, out=frozenset({w.bob}))
    kept = {row["user_id"]: [row[name] for name in cal.KEY_OF_A_PLACE] for row in _rows(w, "calendar_past_people")}
    assert set(kept[w.bob]) == {None} and None not in kept[w.cyd]


def test_nobody_who_came_back_is_put_out_by_a_page_that_did_not_see_it(w):  # noqa: F811
    """Coming back is no new revision, so the page's number alone would let its save pass."""
    done = _create(w, w.ada, w.bob, w.cyd)
    _leave(w, w.bob, done.id)
    _come_back(w, w.bob, done.id)
    assert _refused(_change, w, w.ada, done.id, 1, w.cyd, out=frozenset()) == (409, "changed")
    assert _row(w, done.id).revision == 1
    _change(w, w.ada, done.id, 1, w.cyd, out=frozenset({w.bob, uuid.uuid4()}))     # and somebody who left by now
    assert {p["name"] for p in _one(w, w.ada, done.id)["people"]} == {"ada", "cyd"}


def test_the_number_of_ones_answers_goes_on_after_one_was_out(w):  # noqa: F811
    done = _create(w, w.ada, w.bob)
    _answer(w, w.bob, done.id, 1)
    _change(w, w.ada, done.id, 1)
    assert _rows(w, "calendar_answers") == [] and _one(w, w.ada, done.id)["left"] == []
    assert _refused(_come_back, w, w.bob, done.id) == (404, None), "they were taken out"
    _change(w, w.ada, done.id, 2, w.bob)
    assert _one(w, w.bob, done.id)["mine"]["answers"] == 1 and _rows(w, "calendar_past_people") == []


def test_others_are_told_when_somebody_leaves_an_event_whose_organiser_is_gone(w, monkeypatch):  # noqa: F811
    done = _create(w, w.ada, w.bob, w.cyd)
    _leaves(w, monkeypatch, w.ada, DAY)
    assert _leave(w, w.bob, done.id).tell == {str(w.bob), str(w.cyd)}


# --------------------------------------------------------------------------- hidden people

def test_where_people_are_hidden_nobody_invited_learns_of_another(w, monkeypatch):  # noqa: F811
    done = _create(w, w.ada, w.bob, w.cyd, w.dan, people_visible=False)
    before = _window(w, w.bob), _one(w, w.bob, done.id)
    assert _answer(w, w.cyd, done.id, 1).tell == {str(w.ada), str(w.cyd)}
    assert _leave(w, w.cyd, done.id).tell == {str(w.ada), str(w.cyd)}
    assert _come_back(w, w.cyd, done.id).tell == {str(w.ada), str(w.cyd)}
    assert _add(w, w.ada, done.id, 1, w.eve).tell == {str(w.ada), str(w.eve)}
    _coming, told = _leaves(w, monkeypatch, w.dan, DAY)
    assert told == [({str(w.ada)}, None)]
    # Nothing of all this is seen by Bob: neither a name, nor a number, nor that something happened.
    assert (_window(w, w.bob), _one(w, w.bob, done.id)) == before
    got = before[1]
    assert {p["name"] for p in got["people"]} == {"ada", "bob"} and got["invited"] is None
    assert not {"left", "list"} & set(got) and str(w.cyd) not in json.dumps(got)
    assert {p["name"] for p in _one(w, w.ada, done.id)["people"]} == {"ada", "bob", "cyd", "eve"}
    assert _one(w, w.ada, done.id)["invited"] == 3


def test_how_much_fits_into_an_answer_does_not_tell_how_many_are_hidden(w, monkeypatch):  # noqa: F811
    """``more`` begins at a size: with a hidden crowd counted, somebody could find out how large it is."""
    few = _create(w, w.ada, w.bob, people_visible=False).id
    many = _create(w, w.ada, w.bob, w.cyd, w.dan, w.eve, people_visible=False).id
    seen = _create(w, w.ada, w.bob, w.cyd, w.dan, w.eve).id
    for who in (w.cyd, w.dan):
        _answer(w, who, many, 1)
        _answer(w, who, seen, 1)

    def sizes(who):
        with w.factory() as db:
            return look._sizes(db, _me(db, who), [few, many, seen])
    bobs, adas = sizes(w.bob), sizes(w.ada)
    assert bobs[few] == bobs[many] == bobs[seen] - 3 * look.A_PERSON - 2 * look.AN_ANSWER
    assert adas[many] == adas[seen] == adas[few] + 3 * look.A_PERSON + 2 * look.AN_ANSWER
    _answer(w, w.bob, many, 1)
    assert sizes(w.bob)[many] == bobs[few] + look.AN_ANSWER, "their own they see"
    # Opened, what was answered before stays between the two, and is not counted either.
    _change(w, w.ada, many, 1, w.bob, w.cyd, w.dan, w.eve, people_visible=True)
    assert sizes(w.bob)[many] == bobs[few] + look.AN_ANSWER + 3 * look.A_PERSON


def test_who_is_hidden_is_not_read_either(w, monkeypatch):  # noqa: F811
    """How long an answer takes would else tell many from few."""
    many = _create(w, w.ada, w.bob, w.cyd, w.dan, w.eve, people_visible=False).id
    seen = _create(w, w.ada, w.bob, w.cyd, w.dan, w.eve).id
    for id_ in (many, seen):
        for who in (w.bob, w.cyd, w.dan):
            _answer(w, who, id_, 1)
    read, real = {}, look._event

    def spied(user, event, mine, people, times, answers, *rest):
        read[user.id, event.id] = len(people), len(answers)
        return real(user, event, mine, people, times, answers, *rest)
    monkeypatch.setattr(look, "_event", spied)
    for who in (w.ada, w.bob):
        for id_ in (many, seen):
            _one(w, who, id_)
    assert read == {(w.ada, many): (5, 3), (w.ada, seen): (5, 3), (w.bob, many): (2, 1), (w.bob, seen): (5, 3)}


def test_the_organiser_hears_of_everything_where_people_are_hidden(w):  # noqa: F811
    done = _create(w, w.ada, w.bob, w.cyd, people_visible=False)
    tags = [_window(w, w.ada)[str(done.id)]]
    for what in (lambda: _answer(w, w.cyd, done.id, 1), lambda: _leave(w, w.cyd, done.id),
                 lambda: _come_back(w, w.cyd, done.id)):
        what()
        tags.append(_window(w, w.ada)[str(done.id)])
    assert len(set(tags)) == 4


def test_what_was_answered_while_people_were_hidden_stays_between_the_two(w):  # noqa: F811
    done = _create(w, w.ada, w.bob, w.cyd, people_visible=False)
    _answer(w, w.bob, done.id, 1, "no")
    _change(w, w.ada, done.id, 1, w.bob, w.cyd, people_visible=True)

    def bobs(who):
        return [a["answer"] for p in _one(w, who, done.id)["people"] if p["name"] == "bob" for a in p["answers"]]
    assert (bobs(w.cyd), bobs(w.ada), bobs(w.bob)) == ([], ["no"], ["no"])
    _answer(w, w.bob, done.id, 2, "maybe")
    assert bobs(w.cyd) == ["maybe"]
    # Saved again as it is, it is open since then, not since now.
    _change(w, w.ada, done.id, 2, w.bob, w.cyd, words="Dinner")
    assert bobs(w.cyd) == ["maybe"]


def test_a_note_alone_is_not_told_to_the_others(w):  # noqa: F811
    done = _create(w, w.ada, w.bob, w.cyd)
    assert str(w.cyd) in _answer(w, w.bob, done.id, 1).tell
    before = _window(w, w.cyd), _window(w, w.ada), _window(w, w.bob)
    assert _answer(w, w.bob, done.id, 1).tell == {str(w.ada), str(w.bob)}, "the same answer, with other words"
    after = _window(w, w.cyd), _window(w, w.ada), _window(w, w.bob)
    assert [one == two for one, two in zip(before, after)] == [True, False, False]


# --------------------------------------------------------------------------- what pages are told

def test_a_tag_carries_the_text_and_not_only_its_number(w):  # noqa: F811
    """After a backup was restored under a page, revision 2 may be another text."""
    done = _create(w, w.ada, w.bob)
    row = _row(w, done.id)
    assert _window(w, w.bob)[str(done.id)].split(".")[:2] == ["1", row.text_sha384[:12]]
    with w.factory() as db:
        assert _refused(cal.change, db, _me(db, w.ada), done.id, cal.Seen(1, "0" * 96),
                        _save(w, w.ada, w.bob, of=done.id, before="nobody"), scope=SCOPE) == (409, "changed")
        assert _refused(cal.answer, db, _me(db, w.bob), done.id, cal.Seen(1, "0" * 96), "yes") == (409, "changed")
        assert _refused(cal.add_people, db, _me(db, w.ada), done.id, cal.Seen(1, "0" * 96), cal.Shown("nobody"), {},
                        w.key[w.ada], _listed(w, w.ada, done.id), scope=SCOPE) == (409, "changed")


def test_what_asks_everybody_again(w):  # noqa: F811
    whole = _create(w, w.ada, w.bob, times=((DAY, DAY + timedelta(days=1), 0),)).id
    _change(w, w.ada, whole, 1, w.bob, times=_times(w, whole), all_day=True)
    quiet = _create(w, w.ada, w.bob, times=(), months=(202703, 202704)).id
    _change(w, w.ada, quiet, 1, w.bob, times=(), months=(202703, 202704), words="Dinner")
    asked = [_row(w, whole).asked_revision, _row(w, quiet).asked_revision]
    _change(w, w.ada, quiet, 2, w.bob, times=(), months=(202703, 202705))
    asked.append(_row(w, quiet).asked_revision)
    _change(w, w.ada, quiet, 3, w.bob, times=((DAY, DAY + timedelta(days=1), 0),))
    asked.append(_row(w, quiet).asked_revision)
    _change(w, w.ada, quiet, 4, w.bob, times=(), months=(202703, 202703))
    assert asked == [2, 1, 3, 4] and _row(w, quiet).asked_revision == 5


def test_one_time_of_a_series_that_was_cancelled_is_not_moved(w):  # noqa: F811
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    with w.factory() as db:
        cal.cancel(db, _me(db, w.ada), series)
    assert _refused(_move, w, w.ada, series, 1, in_series=[w.bob]) == (409, "cancelled")


def test_only_the_organiser_is_told_which_events_stand_for_times_of_a_series(w):  # noqa: F811
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    alone = _move(w, w.ada, series, 1, w.bob, in_series=[w.bob]).id
    assert _one(w, w.ada, series)["moved"] == [[cf.seconds(WEEKLY[1][0]), str(alone)]]
    assert _one(w, w.ada, alone)["moved"] == [] and "moved" not in _one(w, w.bob, series)


def test_the_organiser_learns_who_was_never_part_of_a_moved_time(w):  # noqa: F811
    """Who is invited to a series after a time of it was moved is not in the event that stands for that time."""
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    one = _move(w, w.ada, series, 1, w.bob, in_series=[w.bob]).id
    _move(w, w.ada, series, 2, w.bob, in_series=[w.bob])
    _add(w, w.ada, series, _row(w, series).revision, w.cyd)

    def missing():
        return {p["name"]: p["missing"] for p in _one(w, w.ada, series)["people"]}
    assert missing() == {"ada": 0, "bob": 0, "cyd": 2}
    _add(w, w.ada, one, 1, w.cyd)
    _leave(w, w.bob, one)                                   # who left it was part of it
    assert missing() == {"ada": 0, "bob": 0, "cyd": 1}
    assert all("missing" not in p for p in _one(w, w.bob, series)["people"])


def test_a_calendar_past_its_space_can_still_be_changed_where_that_takes_no_more(w, monkeypatch):  # noqa: F811
    done = _create(w, w.ada, w.bob, words="x" * 3000)
    monkeypatch.setattr(cal, "MOST_BYTES", 10)
    _change(w, w.ada, done.id, 1, w.bob, words="y" * 3000)
    assert _refused(_change, w, w.ada, done.id, 2, w.bob, words="y" * 3001) == (422, "full")


def test_an_event_says_when_it_was_changed_last(w):  # noqa: F811
    done = _create(w, w.ada, w.bob)
    for change in (lambda: _change(w, w.ada, done.id, 1, w.bob), lambda: _cancelled(w, done.id)):
        with w.factory() as db:
            db.query(m.CalendarEvent).update({"changed_at": DAY})
            db.commit()
        change()
        changed = datetime.fromisoformat(_one(w, w.bob, done.id)["changed_at"].rstrip("Z"))
        assert abs(changed - datetime.utcnow()) < timedelta(minutes=5)


def _cancelled(w, id_):  # noqa: F811
    with w.factory() as db:
        cal.cancel(db, _me(db, w.ada), id_)


def test_the_end_of_a_vote_is_shown_and_ends_nothing_by_itself(w):  # noqa: F811
    ends = NINE[0] - timedelta(days=2)
    vote = _create(w, w.ada, w.bob, state="vote", times=WEEKLY, vote_ends=ends).id
    assert _one(w, w.bob, vote)["vote_ends"] == cf.seconds(ends)
    for wrong in ({"vote_ends": ends}, {"state": "vote", "vote_ends": ends + timedelta(seconds=1)},
                  {"state": "vote", "times": (NINE, (*WEEKLY[1][:2], 1))}, {"state": "vote", "times": (), "months": (
                      202703, 202703)}):
        assert _refused(_create, w, w.ada, **{"times": WEEKLY, **wrong})[0] == 422, wrong
    _cancelled(w, vote)
    assert _one(w, w.bob, vote)["vote_ends"] is None


# --------------------------------------------------------------------------- how much

def test_invitations_are_counted_as_they_are_sent(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(cal, "MOST_INVITED_A_DAY", 3)
    done = _create(w, w.ada, w.bob, w.cyd)
    with w.factory() as db:
        cal.delete(db, _me(db, w.ada), done.id)
    done = _create(w, w.ada, w.bob)                             # the third, though two of them are gone again
    assert _refused(_create, w, w.ada, w.dan) == (429, "too_many")
    assert _refused(_add, w, w.ada, done.id, 1, w.dan) == (429, "too_many")
    assert _refused(_change, w, w.ada, done.id, 1, w.bob, w.dan) == (429, "too_many")
    _create(w, w.ada)
    _change(w, w.ada, done.id, 1, w.bob)
    _create(w, w.cyd, w.dan)                                    # each person's own
    with w.factory() as db:                                     # and the next day begins anew
        db.query(m.CalendarBook).filter(m.CalendarBook.user_id == w.ada).update(
            {"invited_on": datetime.utcnow().date() - timedelta(days=1)})
        db.commit()
    _create(w, w.ada, w.dan)


def test_one_person_cannot_fill_anothers_calendar(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(cal, "MOST_OPEN_INVITATIONS", 2)
    first, second = _create(w, w.ada, w.bob).id, _create(w, w.ada, w.bob).id
    assert _refusal(_create, w, w.ada, w.bob) == (422, "not_invited", [str(w.bob)]), "as if out of reach"
    _create(w, w.cyd, w.bob)                                    # somebody else still can
    _answer(w, w.bob, first, 1, "no")
    _create(w, w.ada, w.bob)
    assert _refused(_create, w, w.ada, w.bob)[1] == "not_invited"
    _cancelled(w, second)                                       # one invitation and one word more all the same
    assert _refused(_create, w, w.ada, w.bob)[1] == "not_invited"
    # What is over waits for no answer; what is still to come this month does.
    with w.factory() as db:
        now = cal.month_of(datetime.utcnow())
        db.query(m.CalendarEvent).update({"month_to": now, "month_from": now})
        db.commit()
    assert _refused(_create, w, w.ada, w.bob)[1] == "not_invited"
    with w.factory() as db:
        db.query(m.CalendarEvent).update({"month_to": now - 100, "month_from": now - 100})
        db.commit()
    _create(w, w.ada, w.bob)


def test_a_calendar_is_full_by_what_one_organises_oneself_and_apart_by_what_others_do(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(cal, "MOST_EVENTS", 2)
    for _ in range(2):
        _create(w, w.ada, w.bob)
    assert _refused(_create, w, w.ada) == (422, "full")
    assert _refused(_create, w, w.cyd, w.bob)[1] == "not_invited", "two of others' are to come"
    _create(w, w.bob, w.ada)                                    # and both have room for their own, and others'
    _create(w, w.bob)
    assert _refused(_create, w, w.bob) == (422, "full")


def test_what_is_cancelled_and_was_never_answered_takes_no_room(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(cal, "MOST_EVENTS", 2)
    said, silent = _create(w, w.ada, w.bob).id, _create(w, w.cyd, w.bob).id
    _answer(w, w.bob, said, 1)
    _cancelled(w, said)
    assert _refused(_create, w, w.dan, w.bob)[1] == "not_invited"
    with w.factory() as db:
        cal.cancel(db, _me(db, w.cyd), silent)
    _create(w, w.dan, w.bob)


def test_one_time_of_a_series_is_no_new_invitation_to_who_is_in_it(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(cal, "MOST_INVITED_A_DAY", 3)
    monkeypatch.setattr(cal, "MOST_OPEN_INVITATIONS", 1)
    series = _create(w, w.ada, w.bob, times=WEEKLY).id
    monkeypatch.setattr(cal, "_check_count", lambda *_: None)   # ada's own have room
    monkeypatch.setattr(cal, "MOST_EVENTS", 1)                  # and bob's calendar is full with the series
    assert _refused(_create, w, w.cyd, w.bob)[1] == "not_invited"
    one = _move(w, w.ada, series, 1, w.bob, in_series=[w.bob]).id
    two = _move(w, w.ada, series, 2, w.bob, w.cyd, in_series=[w.bob]).id          # cyd is new, and counts
    with w.factory() as db:
        assert [book.invited for book in db.query(m.CalendarBook).filter_by(user_id=w.ada)] == [2]
    _change(w, w.ada, one, 1)                                   # taken out of the one, and in again
    _change(w, w.ada, one, 2, w.bob)
    _add(w, w.ada, two, 1, w.dan)
    assert _refused(_add, w, w.ada, two, 1, w.eve) == (429, "too_many")
    # In reach they must be all the same.
    _chat_reach("contacts")
    assert _refusal(_move, w, w.ada, series, 3, w.bob, in_series=[]) == (422, "not_invited", [str(w.bob)])


def test_the_most_people_an_event_can_have(w, monkeypatch):  # noqa: F811
    monkeypatch.setattr(cal, "MOST_PEOPLE", 2)
    assert _refused(_create, w, w.cyd, w.bob, w.ada)[1] == "too_many_people"
    done = _create(w, w.cyd, w.bob)
    assert _refused(_add, w, w.cyd, done.id, 1, w.ada)[1] == "too_many_people"


def test_what_a_calendar_takes_is_counted_and_has_an_end(w, monkeypatch):  # noqa: F811
    def used(who):
        with w.factory() as db:
            return cal.space_used(db, who)
    done = _create(w, w.ada, w.bob, words="x" * 3000)
    text = len(base64.b64decode(Toy.seal("x" * 3000)))
    assert text + cal.AN_EVENT < used(w.ada) < text + cal.AN_EVENT + 4 * cal.A_PERSON and used(w.bob) == 0
    before = used(w.ada)
    _add(w, w.ada, done.id, 1, w.cyd)
    assert used(w.ada) == before + cal.A_PERSON
    _answer(w, w.bob, done.id, 1)
    assert cal.A_NOTE < used(w.bob) < 2 * cal.A_NOTE
    monkeypatch.setattr(cal, "MOST_BYTES", used(w.ada))
    assert _refused(_create, w, w.ada) == (422, "full")
    assert _refused(_change, w, w.ada, done.id, 1, w.bob, w.cyd, words="x" * 3001) == (422, "full")
    with w.factory() as db:
        assert _refused(cal.keep_book, db, _me(db, w.ada), cal.Seen(0, None), Toy.seal("red"),
                        (wrap_for(w.ada, kind=cf.BOOK), w.key[w.ada])) == (422, "full")
    monkeypatch.setattr(cal, "MOST_BYTES", 10)
    _change(w, w.ada, done.id, 1, w.bob, w.cyd, words="x" * 2900)          # smaller is always possible
    assert _refused(_answer, w, w.cyd, done.id, 2) == (422, "full")


def test_under_the_personal_profile_the_calendar_is_part_of_the_accounts_space(w, monkeypatch):  # noqa: F811
    from app.core import account_limits, deployment_profile
    _create(w, w.ada, words="x" * 3000)
    with w.factory() as db:
        assert account_limits.owned_room(db, w.ada) == (0, 0)
    with monkeypatch.context() as files:                     # a company's storage is for files, and full
        files.setattr(account_limits, "owned_room", lambda *_: (10 ** 9, 0))
        files.setattr(account_limits, "effective_limits", lambda *_: account_limits.Limits(5, None, 1, False, True))
        _create(w, w.ada, words="x" * 3000)
    with w.factory() as db:
        monkeypatch.setattr(deployment_profile, "is_personal", lambda *_: True)
        keeps = cal.space_used(db, w.ada)
        assert account_limits.owned_room(db, w.ada) == (keeps, 0) and keeps > 6000
        assert account_limits.owned_room(db, w.bob) == (0, 0)
    _set(w.ada, w, storage_quota_bytes=keeps + 100)
    assert _refused(_create, w, w.ada) == (422, "full")
    _set(w.ada, w, storage_quota_bytes=keeps + 100000)
    _create(w, w.ada)


def test_the_notes_of_one_person_to_one_event_have_an_end_together(w, monkeypatch):  # noqa: F811
    done = _create(w, w.ada, w.bob, w.cyd, times=WEEKLY)
    one = len(base64.b64decode(Toy.seal("")))
    monkeypatch.setattr(cf, "SHORTEST", one - 100)
    monkeypatch.setattr(cal, "MOST_NOTE_BYTES", 200)
    _answer(w, w.cyd, done.id, 1)                               # somebody else's do not count
    _answer(w, w.bob, done.id, 1, time_at=WEEKLY[0][0])
    _answer(w, w.bob, done.id, 1, time_at=WEEKLY[1][0])
    _answer(w, w.bob, done.id, 1, time_at=WEEKLY[1][0])         # another in its place
    assert _refused(_answer, w, w.bob, done.id, 1, time_at=WEEKLY[2][0]) == (422, "too_long")
    assert len(_rows(w, "calendar_answers")) == 3
    # An answer without words is of the shortest length, and there may be as many of those as there are times.
    monkeypatch.setattr(cf, "SHORTEST", one)
    for time_at, _end, _what in WEEKLY[2:]:
        _answer(w, w.bob, done.id, 1, time_at=time_at)
    _answer(w, w.bob, done.id, 1)                               # one answer to all, in place of both


def test_no_event_is_longer_farther_or_shorter_than_an_event_can_be(w):  # noqa: F811
    ahead = datetime.utcnow().year * 100 + 1
    for wrong, code in (({"times": (), "months": (ahead, ahead + 1100)}, "too_far"),
                        ({"times": (), "months": (ahead - 500, ahead + 600)}, "too_far"),
                        ({"times": ((DAY, DAY, 0),), "all_day": True}, "not_a_time"),
                        ({"times": ((DAY + timedelta(hours=1), DAY + timedelta(hours=25), 0),), "all_day": True},
                         "not_a_time"),
                        ({"state": "vote", "vote_ends": datetime(2060, 1, 1)}, "too_far"),
                        ({"state": "vote", "vote_ends": DAY + timedelta(seconds=30)}, "not_a_time"),
                        ({"state": "vote", "vote_ends": datetime(1999, 1, 1)}, "not_a_time")):
        assert _refused(_create, w, w.ada, **wrong) == (422, code), wrong
    whole = {"times": ((DAY, DAY + timedelta(days=1), 0),), "all_day": True}
    _create(w, w.ada, state="vote", vote_ends=DAY - timedelta(hours=6), **whole)        # a vote on days ends at an hour
    _create(w, w.ada, times=(NINE[:1] * 2 + (0,),))             # a moment is an event


def test_the_limits_are_what_the_guide_says():
    assert (cal.MOST_PEOPLE, cal.MOST_TIMES, cal.MOST_VOTE_TIMES, cal.MOST_EVENTS, cal.MOST_OPEN_INVITATIONS,
            cal.MOST_INVITED_A_DAY, cal.MOST_BYTES, cal.MOST_NOTE_BYTES, cal.MOST_YEARS_AHEAD, cal.MOST_DAYS_LONG) == (
        200, 400, 10, 5000, 100, 500, 50 * 1024 * 1024, 40 * 1024, 10, 31)
    from app.core import calendar_lists
    assert (look.WINDOW_DAYS, look.READ_AT_ONCE, look.READ_BYTES, calendar_lists.MOST_WAITING_OF_ONE) == (
        62, 50, 1024 * 1024, 16)


# --------------------------------------------------------------------------- after an older release; two at once

def test_the_start_cancels_what_an_older_release_left_behind(w, monkeypatch):  # noqa: F811
    """It deletes the account and knows nothing of the calendar: the database only empties the organiser."""
    over = _create(w, w.ada, w.bob, times=((NINE[0] - timedelta(days=60), NINE[1] - timedelta(days=60), 0),)).id
    coming, running = _create(w, w.ada, w.bob).id, _create(w, w.ada, w.bob, times=WEEKLY).id
    vote = _create(w, w.ada, w.bob, state="vote", times=WEEKLY, vote_ends=NINE[0]).id
    alone, others = _create(w, w.ada).id, _create(w, w.cyd, w.ada, w.bob).id
    with w.factory() as db:
        db.delete(db.get(m.User, w.ada))
        db.commit()
    monkeypatch.setattr(gone, "_now", lambda: NINE[0] - timedelta(minutes=1))
    with w.factory() as db:
        assert gone.after_an_older_release(db) == 3
        db.commit()
    assert {i: _row(w, i).state for i in (over, coming, running, vote, others)} == {
        over: "planned", coming: "cancelled", running: "cancelled", vote: "cancelled", others: "planned"}
    assert _row(w, vote).vote_ends is None and _row(w, alone) is None
    assert {name for i in (over, coming, vote) for name in gone.ITS_LIST if getattr(_row(w, i), name)} == set()
    assert _row(w, others).list_text
    with w.factory() as db:
        assert gone.after_an_older_release(db) == 0, "and the next start finds nothing to do"


def test_each_events_mark_is_its_own_after_an_account_went(w, monkeypatch):  # noqa: F811
    """One that several shared would say that the same person was in all of them."""
    ids = [_create(w, w.ada, w.bob, w.cyd).id for _ in range(3)]
    before = {i: _row(w, i).mark for i in ids}
    _leaves(w, monkeypatch, w.bob, DAY)
    after = {i: _row(w, i).mark for i in ids}
    assert len(set(after.values())) == 3 and not set(after.values()) & set(before.values())
    assert all(len(mark) == 8 and int(mark, 16) >= 0 for mark in after.values())


def test_a_deadlock_is_tried_again(w, monkeypatch):  # noqa: F811
    from app.api import calendar_router
    from app.core import deadlock_retry
    monkeypatch.setattr(deadlock_retry, "WAIT_LOW", 0)
    monkeypatch.setattr(deadlock_retry, "WAIT_HIGH", 0)
    tries = []

    def work():
        tries.append(1)
        if len(tries) == 1:
            ended = Exception("deadlock detected")
            ended.pgcode = "40P01"
            raise OperationalError("select", {}, ended)
        return "done"
    with w.factory() as db:
        assert calendar_router._run(db, _me(db, w.ada), None, work) == "done" and len(tries) == 2
