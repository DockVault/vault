"""The calendar's routes (app/api/calendar_router.py), offline through the app itself on a real database: what a body
may hold, what an answer says, whose pages are told, and that nothing about single events is written down.
tests/test_calendar_core.py covers the rules beneath them."""
import asyncio
import base64
import json
import threading
import time
import uuid
from datetime import timedelta

import pytest
from fastapi import Depends

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from test_calendar_core import (  # noqa: E402,F401
    KEY, NINE, Toy, _all_but, _asked, _listed, _rows, _seen, w, world, wrap_for)
from test_hybrid_key_routes import _asgi  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.api import calendar_router  # noqa: E402
from app.core import body_limit  # noqa: E402
from app.core import calendar as cal  # noqa: E402
from app.core import calendar_format as cf  # noqa: E402
from app.core import (  # noqa: E402
    calendar_lists, calendar_read, calendar_reminders, database, readers, settings_registry, socket_frames)
from app.core import models as m  # noqa: E402
from app.core.rate_limiter import RateLimiterUnavailable, rate_limiter  # noqa: E402

pytestmark = pytest.mark.unit

START = int((NINE[0] - NINE[0].replace(1970, 1, 1, 0)).total_seconds())
MARCH = "/calendar?from=2027-03-01T00:00:00Z&to=2027-03-31T00:00:00Z"


@pytest.fixture
def r(w, monkeypatch):  # noqa: F811
    w.told, w.counted, w.limiter = [], [], "open"

    def count(identifier, limit, window, prefix="", fail_open=None):
        if not prefix.startswith("calendar_"):              # the app's own limit on every request stays open
            return True, limit, 0
        assert fail_open is False
        if w.limiter == "away":
            raise RateLimiterUnavailable("away")
        w.counted.append(prefix)
        return w.limiter == "open", limit, 0
    monkeypatch.setattr(rate_limiter, "check_rate_limit", count)
    monkeypatch.setattr(api, "_guarded_publish_many", lambda channel, frames: w.told.append(
        [json.loads(frame) for frame in frames]) if channel == socket_frames.EVENTS_CHANNEL else None)

    def db_dep():
        with w.factory() as db:
            yield db

    def ask(who, method, path, body=None):
        def user_dep(db=Depends(database.get_db)):
            user = db.get(m.User, who)
            user._is_temp_session = getattr(w, "temp", False)
            return user
        api.app.dependency_overrides[database.get_db] = db_dep
        api.app.dependency_overrides[calendar_router.get_current_user] = user_dep
        try:
            status, _headers, answer = _asgi(method, path, body)
        finally:
            api.app.dependency_overrides.pop(database.get_db, None)
            api.app.dependency_overrides.pop(calendar_router.get_current_user, None)
        return status, answer
    w.ask = ask
    return w


def _person(w, who):  # noqa: F811
    return {"id": str(who), "key": wrap_for(who), "key_sha384": w.key[who]} if who in w.key else {"id": str(who)}


def _list(w, of=None):  # noqa: F811
    listed = _listed(w, w.ada, uuid.UUID(of) if of else None)
    return {"text": listed.text, "number": listed.number, "before": listed.before,
            "own_key": {"key": listed.key[0], "key_sha384": listed.key[1]}}


def _event(w, *invited, id_=None, copies=None, of=None, **more):  # noqa: F811
    return {"id": str(id_ or uuid.uuid4()), "text": Toy.seal("Lunch"), "sender_key_sha384": w.key[w.ada],
            "copies": copies or {"shown": "nobody"}, "people": [_person(w, p) for p in (w.ada, *invited)],
            "list": _list(w, of), "times": [[START, START + 3600, 0]], "asked": 1, **more}


def _saw(w, id_, revision):  # noqa: F811
    seen = _seen(w, uuid.UUID(id_), revision)
    return {"revision": seen.number, "text_sha384": seen.sha384}


def _again(w, id_, revision, *invited, **more):  # noqa: F811
    """What a page sends that saves an event another time."""
    body = _event(w, *invited, of=id_, copies={"shown": "nobody", "before": "nobody"}, **more)
    del body["id"]
    out = _all_but(w, uuid.UUID(id_), *(uuid.UUID(one["id"]) for one in body["people"]))
    times = [(cal.EPOCH + timedelta(seconds=a), cal.EPOCH + timedelta(seconds=b), what) for a, b, what in body["times"]]
    asked = _asked(w, uuid.UUID(id_), times, body.get("all_day", False))
    return {"out": [str(who) for who in out], **body, "asked": asked, **_saw(w, id_, revision)}


def _said(w, who, id_, revision, number, **more):  # noqa: F811
    note = {"text": Toy.seal("late"), "number": number, "copies": {"shown": "nobody"},
            "organiser_key": {"key": wrap_for(w.ada, kind=cf.NOTE), "key_sha384": w.key[w.ada]},
            "own_key": {"key": wrap_for(who, kind=cf.NOTE), "key_sha384": w.key[who]}}
    return {**_saw(w, id_, revision), "answer": "yes", "note": note, **more}


def _made(w, *invited, **more):  # noqa: F811
    body = _event(w, *invited, **more)
    # What stays the organiser's alone is told to nobody.
    told = {"invited": len(invited)} if invited else {}
    assert w.ask(w.ada, "POST", "/calendar/events", body) == (201, {"id": body["id"], "told": told})
    return body["id"]


def _read(w, who, *ids):  # noqa: F811
    status, answer = w.ask(who, "POST", "/calendar/read", {"ids": list(ids)})
    assert status == 200, answer
    return answer["events"]


def test_a_day_of_the_calendar_through_its_routes(r):
    id_ = _made(r, r.bob, r.eve)
    status, answer = r.ask(r.bob, "GET", MARCH)
    (one,) = answer["events"]
    assert status == 200 and one["id"] == id_
    got = _read(r, r.bob, id_)[0]
    assert (got["tag"], got["text"], got["key"]) == (one["tag"], Toy.seal("Lunch"), wrap_for(r.bob))
    assert got["times"] == [[START, START + 3600, 0]]
    said = _said(r, r.bob, id_, 1, 1)
    assert r.ask(r.bob, "PUT", f"/calendar/events/{id_}/answer", said)[0] == 200
    (note,) = r.ask(r.ada, "GET", f"/calendar/events/{id_}/notes")[1]["notes"]
    assert (note["person"], note["text"], note["key"]) == (str(r.bob), Toy.seal("late"), wrap_for(r.ada, kind=cf.NOTE))
    assert r.ask(r.ada, "GET", f"/calendar/events/{id_}/notes?after={uuid.UUID(int=2 ** 128 - 1)}")[1]["notes"] == []
    assert r.ask(r.bob, "PUT", f"/calendar/events/{id_}/mine", {"shows_as": "free", "reminder_minutes": None})[0] == 200
    changed = _again(r, id_, 1, r.bob)
    put = (r.ada, "PUT", f"/calendar/events/{id_}")
    assert r.ask(*put, changed) == (200, {"id": id_, "told": {}})
    assert r.ask(*put, changed) == (409, {"detail": cal.CHANGED, "reason": "changed"})
    assert r.ask(*put, {**_again(r, id_, 2, r.bob), "text_sha384": "0" * 96})[1]["reason"] == "changed"
    more = {**_saw(r, id_, 2), "copies": {"shown": "nobody"}, "people": [_person(r, r.cyd)],
            "sender_key_sha384": r.key[r.ada], "list": _list(r, id_)}
    assert r.ask(r.ada, "POST", f"/calendar/events/{id_}/people", more)[0] == 200
    asked = {"people": [str(r.bob), str(r.eve), str(uuid.uuid4())]}
    keys = r.ask(r.ada, "POST", "/calendar/public-keys", asked)[1]["keys"]
    assert [(k["id"], k.get("key_sha384")) for k in keys] == list(zip(asked["people"], (r.key[r.bob], None, None)))
    assert r.ask(r.bob, "POST", f"/calendar/events/{id_}/leave")[0] == 200
    assert [one["id"] for one in r.ask(r.bob, "GET", "/calendar/left")[1]["events"]] == [id_]
    away = (r.ada, "PUT", f"/calendar/events/{id_}/way-back")
    assert r.ask(*away, {"person": str(r.bob), "open": False}) == (200, {"id": id_, "told": {}})
    assert r.ask(r.bob, "POST", f"/calendar/events/{id_}/come-back") == (404, {"detail": cal.NO_WAY_BACK})
    assert r.ask(*away, {"person": str(r.bob), "open": True})[0] == 200
    assert r.ask(r.bob, "POST", f"/calendar/events/{id_}/come-back")[0] == 200
    # Cyd is in it, and this page says nothing of them: it did not see that they are.
    blind = {**_again(r, id_, 2, r.bob), "out": []}
    assert r.ask(*put, blind) == (409, {"detail": cal.CHANGED, "reason": "changed"})
    assert r.ask(r.ada, "POST", f"/calendar/events/{id_}/cancel")[0] == 200
    leave_all = (r.bob, "POST", "/calendar/leave-all", {"organiser": str(r.ada)})
    r.told.clear()
    assert r.ask(*leave_all) == (200, {"left": 1, "more": False})
    assert len(r.told) == 1 and all(frame["event_id"] is None for frame in r.told[0]), "one word for all of them"
    r.told.clear()
    assert r.ask(*leave_all) == (200, {"left": 0, "more": False}) and r.told == []
    got = _read(r, r.cyd, id_)[0]
    assert (got["state"], got["revision"], got["invited"]) == ("cancelled", 2, 1)
    assert r.ask(r.cyd, "DELETE", f"/calendar/events/{id_}") == (404, {"detail": cal.NOT_FOUND})
    assert r.ask(r.ada, "DELETE", f"/calendar/events/{id_}")[0] == 200
    assert _read(r, r.ada, id_) == [] and r.ask(r.bob, "GET", MARCH)[1] == {"events": []}
    assert _rows(r, "audit_logs") == [], "nothing about single events is written down"
    assert set(r.counted) == {f"calendar_{name}" for name in ("read", "save", "again", "answer", "own", "public_keys")}


def test_all_a_body_says_arrives(r):
    vote = _made(r, r.bob, r.cyd, state="vote", people_visible=False, vote_ends=START - 3600,
                 times=[[START, START + 3600, 0], [START + 7200, START + 9000, 0]])
    said = _said(r, r.bob, vote, 1, 1, answer="maybe", time=START + 7200)
    assert r.ask(r.bob, "PUT", f"/calendar/events/{vote}/answer", said)[0] == 200
    got = _read(r, r.ada, vote)[0]
    assert (got["state"], got["people_visible"], got["vote_ends"]) == ("vote", False, START - 3600)
    assert [(a["answer"], a["time"]) for p in got["people"] for a in p["answers"]] == [("maybe", START + 7200)]
    day = START - 9 * 3600
    whole = _made(r, all_day=True, times=[[day, day + 86400, 0], [day + 604800, day + 691200, 1]])
    quiet = _made(r, times=[], months=[202704, 202705])
    marked = _again(r, whole, 1, all_day=True, times=[[day, day + 86400, 2], [day + 604800, day + 691200, 1]])
    one = _made(r, series={**marked, "id": whole}, replaces=day)
    got = {e["id"]: e for e in _read(r, r.ada, whole, quiet, one)}
    assert got[whole]["all_day"] is True and [t[2] for t in got[whole]["times"]] == [2, 1]
    assert (got[quiet]["times"], got[quiet]["months"]) == ([], [202704, 202705])
    assert (got[one]["series"], got[one]["replaces"], got[one]["all_day"]) == (whole, day, False)
    dropped = _again(r, whole, 2, all_day=True, drops=[one], times=[[day, day + 86400, 0]])
    assert r.ask(r.ada, "PUT", f"/calendar/events/{whole}", dropped)[0] == 200 and _read(r, r.ada, one) == []


def test_whose_open_pages_are_told_and_that_it_is_an_id_alone(r, monkeypatch):
    id_ = _made(r, r.bob)
    assert r.told[0] == [{"type": "calendar", "event_id": id_, "owner_user_id": who}
                         for who in sorted((str(r.ada), str(r.bob)))]
    # And whoever is invited, that something new is in their bell, and where it leads: not what it is.
    [[bell]] = r.told[1:]
    assert bell["event"] == {"type": "notification", "notification_type": "calendar_invited",
                             "target": f"#calendar/{id_}", "owner_user_id": str(r.bob)}
    frame = {**r.told[0][0], "title": "never"}
    viewer = socket_frames.Viewer(frame["owner_user_id"], False, False)
    assert socket_frames.worth_publishing(frame)
    assert socket_frames.frame_for(viewer, socket_frames.EVENTS_CHANNEL, frame)["event"] == r.told[0][0]
    for other in (viewer._replace(user_id="somebody"), viewer._replace(is_temporary=True)):
        assert socket_frames.frame_for(other, socket_frames.EVENTS_CHANNEL, frame) is None
    # A page that could not be told is no reason to say that nothing was saved.
    monkeypatch.setattr(api, "_guarded_publish_many", lambda *_: 1 / 0)
    _made(r, r.bob)


@pytest.mark.parametrize("change", [
    {"title": "Lunch"}, {"copies": {"shown": "nobody", "holder": "somebody"}},
    {"copies": {"shown": "nobody", "key": "x"}},
    {"sender_key_sha384": "x"}, {"times": [[START, START + 3600]]}, {"times": [[START, 2 ** 70, 0]]},
    {"times": [["1", START, 0]]}, {"people": []}, {"people": "all"}, {"times": [[START, START, 3]]},
    {"times": [[START, START, True]]}, {"all_day": "yes"}, {"list": None},
    {"state": "over"}, {"vote_ends": "soon"},
    {"months": [202713, 202713, 1]}, {"replaces": -1}, {"text": None}, {"id": "1"},
])
def test_a_body_holds_what_the_route_reads_and_nothing_else(r, change):
    status, answer = r.ask(r.ada, "POST", "/calendar/events", {**_event(r, r.bob), **change})
    assert status == 422 and _rows(r, "calendar_events") == [] and "Lunch" not in json.dumps(answer)


def test_a_person_twice_or_half_a_key_is_refused(r):
    whole = _person(r, r.bob)
    for people in ([whole, whole], [{**whole, "key": None}], [{"id": str(r.bob), "key_sha384": r.key[r.bob]}]):
        body = _event(r)
        body["people"] += people
        assert r.ask(r.ada, "POST", "/calendar/events", body) == (
            422, {"detail": cal.NOT_A_TEXT, "reason": "not_sealed"})


def test_a_refusal_says_whom_it_is_about(r):
    body = _event(r)
    body["people"].append({"id": str(uuid.uuid4())})
    status, answer = r.ask(r.ada, "POST", "/calendar/events", body)
    assert (status, answer) == (422, {"detail": cal.NOT_INVITED, "reason": "not_invited",
                                      "people": [body["people"][1]["id"]]})


def test_who_can_open_it_is_said_first_and_named_by_every_write(r, monkeypatch):
    status, said = r.ask(r.ada, "GET", "/calendar/config")
    assert status == 200 and said["available"] and said["saving"] is True
    assert [c["readers"] for c in said["readers"]["choices"]] == ["server", "nobody"]
    assert said["readers"]["proposed"] == "server" and said["readers"]["fewer"] == readers.FEWER
    assert said["readers"]["own_labels"] == "Your own labels: only you."
    assert said["limits"]["kept_days"] == 0
    monkeypatch.setitem(settings_registry._cache.rows, "calendar_retention_days", (730, 1))
    assert r.ask(r.ada, "GET", "/calendar/config")[1]["limits"]["kept_days"] == 730
    for copies, reason in (({}, "readers_not_named"), ({"shown": "somebody new"}, "readers_not_named"),
                           ({"shown": "server"}, "copy_needed"),
                           ({"shown": "server", "key": base64.b64encode(b"x" * 32).decode()}, "copy_does_not_fit")):
        body = _event(r)
        body["copies"] = copies
        assert r.ask(r.ada, "POST", "/calendar/events", body)[1]["reason"] == reason
    body = _event(r)
    del body["copies"]
    assert r.ask(r.ada, "POST", "/calendar/events", body)[1]["reason"] == "readers_not_named"
    _made(r, copies={"shown": "server", "key": base64.b64encode(KEY).decode()})
    assert len(_rows(r, "item_key_copies")) == 1


def test_how_many_coming_events_an_account_organises_is_an_administrators_to_ask(r):
    """For the permission to manage people, as the changes it is asked for, and an administrator. Mutations: either of
    the two not asked: caught."""
    from app.core.endpoint_permissions import grant_endpoint_permission
    _made(r, r.bob)
    _made(r)
    for who in (r.ada, r.bob):
        status, said = r.ask(who, "GET", f"/calendar/of/{r.ada}")
        assert status == 403 and said["detail"].endswith("Required permission: USER_MANAGE")
    with r.factory() as db:
        grant_endpoint_permission(str(r.bob), "USER_MANAGE", db)
        db.commit()
    assert r.ask(r.bob, "GET", f"/calendar/of/{r.ada}") == (403, {"detail": "Admin privileges required"})
    with r.factory() as db:
        db.query(m.User).filter(m.User.id == r.cyd).update({"role": m.RoleEnum.ADMIN})
        db.commit()
    assert r.ask(r.cyd, "GET", f"/calendar/of/{r.ada}") == (200, {"coming_with_others": 1})
    for other in (r.bob, uuid.uuid4()):
        assert r.ask(r.cyd, "GET", f"/calendar/of/{other}") == (200, {"coming_with_others": 0})


def test_the_vaults_key_for_somebody_who_has_none(r):
    key = base64.b64encode(KEY).decode()
    id_ = _made(r, r.eve, copies={"shown": "server", "key": key})
    assert r.ask(r.eve, "POST", "/calendar/keys", {"ids": [id_]}) == (200, {
        "keys": [{"id": id_, "revision": 1, "key": key}], "cannot_open": readers.CANNOT_OPEN_SAYS})
    assert r.ask(r.cyd, "POST", "/calendar/keys", {"ids": [id_]})[1]["keys"] == []


def test_the_key_for_the_server_is_in_no_text_of_the_body():
    body = calendar_router.Copies(shown="server", key=base64.b64encode(KEY).decode())
    assert base64.b64encode(KEY).decode() not in repr(body) + str(body)
    assert KEY.decode() not in repr(cal.Shown("server", None, KEY))


def test_a_vault_that_cannot_save_yet_says_so(r, monkeypatch):
    monkeypatch.setattr(cf, "READY", False)
    assert r.ask(r.ada, "GET", "/calendar/config")[1]["saving"] is False
    assert r.ask(r.ada, "POST", "/calendar/events", _event(r)) == (
        503, {"detail": cal.NOT_READY, "reason": "not_ready"})


def test_without_a_calendar_every_route_refuses(r):
    id_ = _made(r, r.bob)
    settings_registry._cache.rows = {"calendar_enabled": (False, 1)}
    assert r.ask(r.ada, "GET", "/calendar/config")[1] == {
        "available": False, "reason": "The calendar is turned off on this vault."}
    note_key = {"key": "x", "key_sha384": "0" * 96}
    event = _event(r)
    tried = [("GET", MARCH, None), ("POST", "/calendar/read", {"ids": [id_]}),
             ("POST", "/calendar/busy", {"people": [str(r.bob)], "from": START, "to": START + 3600}),
             ("POST", "/calendar/keys", {"ids": [id_]}), ("POST", "/calendar/own", {}),
             ("POST", "/calendar/events", event),
             ("POST", "/calendar/events/bring-in", {"events": [event]}),
             ("PUT", f"/calendar/events/{id_}", _again(r, id_, 1)),
             ("DELETE", f"/calendar/events/{id_}", None), ("POST", f"/calendar/events/{id_}/cancel", None),
             ("POST", f"/calendar/events/{id_}/people", {
                 **_saw(r, id_, 1), "people": [{"id": str(r.bob)}], "sender_key_sha384": r.key[r.ada],
                 "list": _list(r, id_)}),
             ("PUT", f"/calendar/events/{id_}/answer", {**_saw(r, id_, 1), "answer": "yes"}),
             ("GET", f"/calendar/events/{id_}/notes", None), ("POST", f"/calendar/events/{id_}/leave", None),
             ("POST", f"/calendar/events/{id_}/come-back", None), ("GET", "/calendar/left", None),
             ("POST", f"/calendar/events/{id_}/reminded", {"starts_at": START}),
             ("GET", "/calendar/waiting", None),
             ("PUT", f"/calendar/events/{id_}/way-back", {"person": str(r.bob), "open": False}),
             ("PUT", f"/calendar/events/{id_}/keep-time", {"person": str(r.bob), "number": 1}),
             ("POST", "/calendar/leave-all", {"organiser": str(r.bob)}),
             ("POST", "/calendar/public-keys", {"people": [str(r.bob)]}),
             ("PUT", f"/calendar/events/{id_}/mine", {"shows_as": "busy", "reminder_minutes": 5}),
             ("GET", "/calendar/book", None),
             ("PUT", "/calendar/book", {"revision": 0, "text_sha384": None, "text": "x", "own_key": note_key}),
             ("PUT", "/calendar/habits", {"working_days": 1, "work_from": 0, "work_to": 1, "zone": None,
                                          "pause_minutes": 0, "reminder_minutes": 0, "busy_shown": True})]
    named = {f"{method} {path.partition('?')[0].replace(id_, '{event_id}')}" for method, path, _body in tried}
    there = [f"{method} {route.path}" for route in calendar_router.router.routes for method in route.methods]
    assert len(there) == len(set(there)), "a route stands there twice"
    others = {"GET /calendar/config", "GET /calendar/of/{user_id}"}
    assert named == set(there) - others, "a route this test does not try"
    r.counted.clear()
    for method, path, body in tried:
        assert r.ask(r.ada, method, path, body)[0] == 403, (method, path)
    settings_registry._cache.rows = {}
    r.temp = True
    for method, path, body in tried:
        assert r.ask(r.ada, method, path, body)[0] == 403, (method, path)
    assert r.counted == [] and len(_rows(r, "calendar_events")) == 1


def test_what_is_written_over_something_has_a_limit_for_the_hour_and_calling_off_has_none(r, monkeypatch):
    """Whoever changes events and answers very often is asked to wait, in words that say nothing was saved, and nothing
    was: what stood goes on standing. A new event, a cancellation and a deletion go through."""
    id_, other = _made(r, r.bob), _made(r, r.bob)
    before = _rows(r, "calendar_events"), _rows(r, "calendar_people"), _rows(r, "calendar_answers")
    monkeypatch.setattr(rate_limiter, "check_rate_limit",
                        lambda *_its, prefix="", **_more: (prefix != "calendar_again", 1, 0))
    more = {**_saw(r, id_, 1), "copies": {"shown": "nobody"}, "people": [_person(r, r.cyd)],
            "sender_key_sha384": r.key[r.ada], "list": _list(r, id_)}
    refused = (429, {"detail": calendar_router.AGAIN})
    assert r.ask(r.ada, "PUT", f"/calendar/events/{id_}", _again(r, id_, 1, r.bob)) == refused
    assert r.ask(r.ada, "POST", f"/calendar/events/{id_}/people", more) == refused
    assert r.ask(r.bob, "PUT", f"/calendar/events/{id_}/answer", _said(r, r.bob, id_, 1, 1)) == refused
    assert (_rows(r, "calendar_events"), _rows(r, "calendar_people"), _rows(r, "calendar_answers")) == before
    _made(r, r.bob)
    assert r.ask(r.ada, "POST", f"/calendar/events/{id_}/cancel")[0] == 200
    assert r.ask(r.ada, "DELETE", f"/calendar/events/{other}")[0] == 200
    limit, window, _name = calendar_router.AGAIN_LIMIT
    assert window == 3600 and limit < 60 * calendar_router.SAVE_LIMIT[0], "or it would never be met"


def test_what_reads_much_waits_for_its_turn(r, monkeypatch):
    """One at a time (app/core/calendar_lists.py); the others read a handful of rows. Mutation: one of them is a plain
    route: caught."""
    id_, lines, real = _made(r, r.bob), [], calendar_lists.answer

    def answer(db, account, size, make, line=None):
        lines.append(line or calendar_lists.ANSWERS)
        assert account == r.ada and size >= 0
        return real(db, account, size, make, line)
    monkeypatch.setattr(calendar_lists, "answer", answer)
    for method, path, body in (("GET", MARCH, None), ("POST", "/calendar/read", {"ids": [id_]}),
                               ("POST", "/calendar/own", {}), ("GET", f"/calendar/events/{id_}/notes", None),
                               ("GET", "/calendar/left", None), ("GET", "/calendar/waiting", None),
                               ("POST", "/calendar/busy", {"people": [str(r.bob)], "from": START, "to": START + 60})):
        assert r.ask(r.ada, method, path, body)[0] == 200, path
    assert lines == [calendar_lists.ANSWERS] * 5 + [calendar_lists.WAITS, calendar_lists.BUSY]


def test_a_flood_and_a_limiter_that_is_away(r):
    r.limiter = "spent"
    assert r.ask(r.ada, "GET", MARCH)[0] == 429 and r.ask(r.ada, "POST", "/calendar/events", _event(r))[0] == 429
    r.limiter = "away"
    assert r.ask(r.ada, "POST", "/calendar/events", _event(r)) == (503, {"detail": calendar_router.UNAVAILABLE})
    assert _rows(r, "calendar_events") == []


def _of_a_file(r, n, **more):  # noqa: F811
    return [_event(r, text=Toy.seal(f"Event {i}"), times=[[START + i * 3600, START + i * 3600 + 1800, 0]], **more)
            for i in range(n)]


def _bring(r, events, who=None):  # noqa: F811
    return r.ask(who or r.ada, "POST", "/calendar/events/bring-in", {"events": events})


def _ids(events):
    return {"ids": [event["id"] for event in events]}


def _held(r):  # noqa: F811
    """Everything the calendar's tables, its spent ids and the audit log hold."""
    return {table: _rows(r, table) for table in (
        "calendar_events", "calendar_times", "calendar_people", "calendar_answers", "retired_object_ids",
        "audit_logs", "notifications")}


def test_events_of_a_file_come_in_together(r, monkeypatch):
    sent = []
    monkeypatch.setattr(calendar_router.calendar_notices, "send", lambda *a: sent.append(a))
    events = _of_a_file(r, cal.MOST_AT_ONCE)
    events[3]["shows_as"] = "free"
    events[5]["times"] = [[1767603600, 1767607200, 0]]                    # over since January 2026
    assert _bring(r, events) == (201, _ids(events))
    # One word to this person's pages for all of them, and nobody is told anything of an event.
    assert r.told == [[{"type": "calendar", "event_id": None, "owner_user_id": str(r.ada)}]]
    assert sent == [] and _rows(r, "notifications") == []
    [row] = _rows(r, "audit_logs")
    assert (row["action"], row["user_id"], row["resource_id"]) == ("calendar_events_brought_in", r.ada, None)
    details = row["details"] if isinstance(row["details"], dict) else json.loads(row["details"])
    assert details["events"] == cal.MOST_AT_ONCE and not any(event["id"] in str(row) for event in events)
    for event in events:
        [one] = _read(r, r.ada, event["id"])
        assert (one["own"], one["text"], one["times"], len(one["people"])) == (
            True, event["text"], event["times"], 1)
        assert one["mine"]["shows_as"] == event.get("shows_as", "busy")
    assert r.counted[0] == "calendar_bring_in"


def test_the_same_request_again_is_answered_as_the_first_was(r):
    """The answer was lost after everything was saved, so the page sends it again."""
    events = _of_a_file(r, 3)
    assert _bring(r, events)[0] == 201
    held, told = _held(r), list(r.told)
    assert _bring(r, events) == (201, _ids(events))
    assert _held(r) == held and r.told == told
    # With another text, one more event or one gone, it is not that request, and nothing of it is saved.
    other = [{**events[0], "text": Toy.seal("Another")}, *events[1:]]
    for again in (other, [*events, *_of_a_file(r, 1)], [events[0], *_of_a_file(r, 1)]):
        assert _bring(r, again)[1]["reason"] == "exists"
    assert _held(r) == held
    assert r.ask(r.ada, "DELETE", f"/calendar/events/{events[0]['id']}")[0] == 200
    held = _held(r)
    assert _bring(r, events)[1]["reason"] == "exists" and _held(r) == held
    # Somebody else's request that names them learns no more than that they are there.
    assert _bring(r, events[1:], r.bob)[0] in (409, 422) and _held(r) == held


@pytest.mark.parametrize("wrong", ["a time", "too far", "the text", "the key", "who can open it", "there already"])
def test_one_bad_event_in_any_place_and_none_is_saved(r, wrong):
    there = _made(r)
    held = _held(r)
    for place in range(cal.MOST_AT_ONCE):
        events = _of_a_file(r, cal.MOST_AT_ONCE)
        bad = events[place]
        bad.update({"a time": {"times": [[START, START - 60, 0]]}, "too far": {"times": [[START + 10 ** 9] * 2 + [0]]},
                    "the text": {"text": "AAAA"}, "the key": {"sender_key_sha384": "0" * 96},
                    "who can open it": {"copies": {"shown": "server"}}, "there already": {"id": there}}[wrong])
        status, answer = _bring(r, events)
        # The refusal is the one a single event gets.
        assert (status, answer) == r.ask(r.ada, "POST", "/calendar/events", bad) and status in (409, 422), place
        assert _held(r) == held, place


@pytest.mark.parametrize("wrong", ["somebody else", "nobody", "a vote", "cancelled", "twice the same", "too many",
                                   "none", "a series"])
def test_only_new_events_of_the_person_alone_are_brought_in(r, wrong):
    events = _of_a_file(r, 2)
    if wrong == "somebody else":
        events[1] = _event(r, r.bob)
    elif wrong == "nobody":
        events[1]["people"] = [_person(r, r.bob)]
    elif wrong in ("a vote", "cancelled"):
        events[1]["state"] = {"a vote": "vote"}.get(wrong, wrong)
    elif wrong == "twice the same":
        events[1]["id"] = events[0]["id"]
    elif wrong == "a series":
        events[1]["replaces"] = START
    else:
        events = _of_a_file(r, 21 if wrong == "too many" else 0)
    assert _bring(r, events)[0] == 422 and _rows(r, "calendar_events") == [] == _rows(r, "audit_logs")


def test_events_past_what_a_calendar_holds_are_not_brought_in_in_part(r, monkeypatch):
    _made(r)
    monkeypatch.setattr(cal, "MOST_EVENTS", 4)
    assert _bring(r, _of_a_file(r, 4))[1]["reason"] == "full"
    assert len(_rows(r, "calendar_events")) == 1
    assert _bring(r, _of_a_file(r, 3))[0] == 201


def test_ones_own_events_are_named_all_or_by_when_they_begin(r):
    HOUR = 3600
    once = _made(r, r.bob)
    series = _made(r, times=[[START + n * 7 * 86400, START + n * 7 * 86400 + HOUR, int(n == 1)] for n in range(3)])
    silent = _made(r, times=[], months=[202703, 202703])
    theirs = _event(r)
    theirs.update(people=[_person(r, r.bob)], sender_key_sha384=r.key[r.bob], list={**theirs["list"], "own_key": {
        "key": wrap_for(r.bob, kind=cf.LIST), "key_sha384": r.key[r.bob]}})
    assert r.ask(r.bob, "POST", "/calendar/events", theirs)[0] == 201

    def own(who, **body):
        status, answer = r.ask(who, "POST", "/calendar/own", body)
        assert status == 200
        return set(answer["ids"])
    assert own(r.ada) == {once, series, silent} and own(r.bob) == {theirs["id"]} and own(r.cyd) == set()
    # By any time of a series, also one that is left out; what tells no times is always among them.
    assert own(r.ada, starts=[START]) == {once, series, silent}
    assert own(r.ada, starts=[5, START + 7 * 86400]) == {series, silent}
    assert own(r.ada, starts=[START + 1]) == own(r.ada, starts=[]) == {silent}
    assert r.ask(r.ada, "POST", "/calendar/own", {"starts": [1] * 2001})[0] == 422


def test_a_request_of_events_has_a_size_that_is_looked_at_before_it_is_read():
    rule = body_limit.rule_for("POST", "/calendar/events/bring-in")
    assert (rule.limit, rule.needs_session, rule.stream) == (512 * 1024, True, False)


def test_a_reminder_is_asked_for_only_at_a_time_the_server_looks_at(r):
    id_ = _made(r, r.bob)
    habits = {"working_days": 31, "work_from": 480, "work_to": 960, "zone": None, "pause_minutes": 0,
              "busy_shown": True}
    for minutes, answer in ((-1, 200), (0, 200), (10080, 200), (7, 422), (-2, 422), (20160, 422), (True, 422)):
        assert r.ask(r.bob, "PUT", f"/calendar/events/{id_}/mine",
                     {"shows_as": "busy", "reminder_minutes": minutes})[0] == answer, minutes
        assert r.ask(r.bob, "PUT", "/calendar/habits", {**habits, "reminder_minutes": minutes})[0] == answer, minutes


def test_ones_own_calendar_through_its_routes(r):
    mine = {"working_days": 31, "work_from": 480, "work_to": 960, "zone": "Europe/Athens", "pause_minutes": 0,
            "reminder_minutes": 15, "busy_shown": False}
    assert r.ask(r.ada, "PUT", "/calendar/habits", mine) == (200, {"status": "saved"})
    assert r.ask(r.ada, "PUT", "/calendar/habits", {**mine, "work_from": 960})[0] == 422
    own = {"key": wrap_for(r.ada, kind=cf.BOOK), "key_sha384": r.key[r.ada]}
    assert r.ask(r.ada, "PUT", "/calendar/book", {
        "revision": 0, "text_sha384": None, "text": Toy.seal("red"), "own_key": own}) == (
        200, {"revision": 1})
    status, got = r.ask(r.ada, "GET", "/calendar/book")
    assert status == 200 and {k: got[k] for k in mine} == mine and got["text"] == Toy.seal("red")
    assert r.ask(r.bob, "GET", "/calendar/book")[1]["text"] is None


def test_a_window_is_asked_in_any_zone(r):
    id_ = _made(r, times=[[START, START + 3600, 0]])
    # The last hour of February in Athens is still February there, and in UTC; the first of April in Kiribati is March.
    for first, last, there in (("2027-02-01T00:00:00Z", "2027-02-28T23:00:00%2B02:00", False),
                               ("2027-04-01T00:00:00%2B14:00", "2027-04-10T00:00:00%2B14:00", True)):
        got = r.ask(r.ada, "GET", f"/calendar?from={first}&to={last}")[1]["events"]
        assert [one["id"] for one in got] == ([id_] if there else [])
    # The first and the last day there is, in another zone, are none in UTC: refused, not an error of the server.
    for edge in ("from=0001-01-01T00:00:00%2B14:00&to=0001-01-02T00:00:00Z",
                 "from=9999-12-31T00:00:00Z&to=9999-12-31T23:59:59-14:00"):
        assert r.ask(r.ada, "GET", f"/calendar?{edge}") == (422, {"detail": cal.NOT_A_TIME, "reason": "not_a_time"})


def test_a_long_answer_is_counted_and_refused_before_it_waits_for_its_turn(r, monkeypatch):
    """A page over its limit, or one that asks for what it may not have, would otherwise hold a place others wait
    for."""
    waited = []
    real = calendar_lists.answer
    monkeypatch.setattr(calendar_lists, "answer", lambda *args: waited.append(args[2]) or real(*args))
    id_ = _made(r, r.bob)
    asked = ((MARCH, None), ("/calendar/read", {"ids": [id_]}), (f"/calendar/events/{id_}/notes", None))
    for path, body in asked:
        assert r.ask(r.bob, "POST" if body else "GET", path, body)[0] == 200
    assert len(waited) == 3 and waited[0] == calendar_read.A_TAG and waited[1] > calendar_read.AN_EVENT
    waited.clear()
    assert r.ask(r.cyd, "GET", f"/calendar/events/{id_}/notes")[0] == 404
    r.limiter = "spent"
    for path, body in asked:
        assert r.ask(r.bob, "POST" if body else "GET", path, body)[0] == 429
    assert waited == []


def test_events_are_brought_in_one_request_at_a_time_beside_the_event_loop(r, monkeypatch):
    now, most, there = [], [], []

    def slow(db, user, events, **_more):
        assert threading.current_thread() is not threading.main_thread()
        now.append(user.id)
        most.append(len(now))
        # Whoever has just come lets go of the connection their limit was counted with.
        until = time.monotonic() + 5
        while (held := sum(session.in_transaction() for session in sessions)) > len(most) and time.monotonic() < until:
            time.sleep(0.01)
        there.append(held)
        time.sleep(0.05)
        now.remove(user.id)
        return cal.Brought([id_ for id_, _save, _as in events], True)
    monkeypatch.setattr(cal, "bring_in", slow)
    monkeypatch.setattr(calendar_lists.ANSWERS, "turn", lambda _account: pytest.fail("waited with those who look"))
    sessions = [r.factory() for _ in range(4)]

    async def scene():
        who = [r.ada, r.bob, r.cyd, r.ada]
        return await asyncio.gather(*(calendar_router.bring_events_in(
            calendar_router.BroughtEvents(events=_of_a_file(r, 1)), None, db.get(m.User, id_), db)
            for db, id_ in zip(sessions, who)))
    try:
        assert [len(one["ids"]) for one in run_coroutine(scene())] == [1] * 4
    finally:
        for session in sessions:
            session.close()
    assert max(most) == 1 and len(most) == 4
    # Those that wait hold no connection: only the one at work, and the ones that were answered.
    assert there == [1, 2, 3, 4]
    r.limiter = "spent"
    monkeypatch.setattr(calendar_lists.BROUGHT_IN, "turn", lambda _account: pytest.fail("waited for a turn"))
    assert r.ask(r.ada, "POST", "/calendar/events/bring-in", {"events": _of_a_file(r, 1)})[0] == 429


def test_a_page_says_that_it_has_shown_a_reminder(r):
    """Its own person's alone, and the answer is the same whether anything waited."""
    id_ = _made(r, r.bob)
    with r.factory() as db:
        key = calendar_reminders.unsent(id_, START)
        db.add_all(m.NoticeLedger(user_id=who, dedup_key=key) for who in (r.ada, r.bob))
        db.commit()
    where = ("POST", f"/calendar/events/{id_}/reminded")
    for who, begins in ((r.eve, START), (r.bob, START + 60), (r.bob, START), (r.bob, START)):
        assert r.ask(who, *where, {"starts_at": begins}) == (200, {"status": "saved"})
        assert {row["user_id"] for row in _rows(r, "notice_ledger")} == (
            {r.ada, r.bob} if (who, begins) != (r.bob, START) else {r.ada})
    for wrong in ({}, {"starts_at": "soon"}, {"starts_at": START, "says": "x"}):
        assert r.ask(r.bob, *where, wrong)[0] == 422


def test_each_kind_of_request_has_a_limit_of_its_own(r):
    """Reading does not use up what a save, an answer or a key from the vault has."""
    id_ = _made(r, r.bob)
    for who, method, path, body, prefix in (
            (r.ada, "GET", MARCH, None, "calendar_read"),
            (r.ada, "POST", "/calendar/read", {"ids": [id_]}, "calendar_read"),
            (r.ada, "POST", "/calendar/own", {}, "calendar_read"),
            (r.ada, "POST", f"/calendar/events/{id_}/cancel", None, "calendar_save"),
            (r.ada, "POST", "/calendar/events/bring-in", {"events": _of_a_file(r, 1)}, "calendar_bring_in"),
            (r.bob, "PUT", f"/calendar/events/{id_}/answer", _said(r, r.bob, id_, 1, 1),
             ("calendar_answer", "calendar_again")),
            (r.bob, "POST", "/calendar/keys", {"ids": [id_]}, "calendar_keys"),
            (r.bob, "POST", "/calendar/public-keys", {"people": [str(r.ada)]}, "calendar_public_keys"),
            (r.bob, "POST", f"/calendar/events/{id_}/reminded", {"starts_at": START}, "calendar_own"),
            (r.bob, "POST", f"/calendar/events/{id_}/leave", None, "calendar_own")):
        r.counted.clear()
        r.ask(who, method, path, body)
        assert r.counted == ([prefix] if isinstance(prefix, str) else list(prefix)), path
    limits = {limit[2]: limit[:2] for limit in vars(calendar_router).values()
              if isinstance(limit, tuple) and len(limit) == 3 and str(limit[2]).startswith("calendar_")}
    assert limits["calendar_read"] == (240, 60) and limits["calendar_save"] == (60, 60)
    assert limits["calendar_bring_in"] == (30, 60)
    assert limits["calendar_answer"] == (30, 60) and limits["calendar_keys"] == (120, 3600)
