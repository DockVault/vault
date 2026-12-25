"""The calendar's routes (app/api/calendar_router.py), offline through the app itself on a real database: what a body
may hold, what an answer says, whose pages are told, and that nothing about single events is written down.
tests/test_calendar_core.py covers the rules beneath them."""
import base64
import json
import uuid

import pytest
from fastapi import Depends

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_calendar_core import KEY, NINE, Toy, _rows, w, world, wrap_for  # noqa: E402,F401
from test_hybrid_key_routes import _asgi  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.api import calendar_router  # noqa: E402
from app.core import calendar as cal  # noqa: E402
from app.core import calendar_format as cf  # noqa: E402
from app.core import database, readers, settings_registry, socket_frames  # noqa: E402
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


def _event(w, *invited, id_=None, copies=None, **more):  # noqa: F811
    return {"id": str(id_ or uuid.uuid4()), "text": Toy.seal("Lunch"), "sender_key_sha384": w.key[w.ada],
            "copies": copies or {"shown": "nobody"}, "people": [_person(w, p) for p in (w.ada, *invited)],
            "times": [[START, START + 3600, False]], **more}


def _made(w, *invited, **more):  # noqa: F811
    body = _event(w, *invited, **more)
    assert w.ask(w.ada, "POST", "/calendar/events", body) == (201, {"id": body["id"]})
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
    assert got["times"] == [[START, START + 3600, False]]
    note = {"text": Toy.seal("late"), "number": 1, "copies": {"shown": "nobody"},
            "organiser_key": {"key": wrap_for(r.ada, kind=cf.NOTE), "key_sha384": r.key[r.ada]},
            "own_key": {"key": wrap_for(r.bob, kind=cf.NOTE), "key_sha384": r.key[r.bob]}}
    said = {"revision": 1, "answer": "yes", "note": note}
    assert r.ask(r.bob, "PUT", f"/calendar/events/{id_}/answer", said)[0] == 200
    assert r.ask(r.bob, "PUT", f"/calendar/events/{id_}/mine", {"shows_as": "free", "reminder_minutes": None})[0] == 200
    changed = {k: v for k, v in _event(r, r.bob).items() if k != "id"}
    changed["copies"] = {"shown": "nobody", "before": "nobody"}
    put = (r.ada, "PUT", f"/calendar/events/{id_}")
    assert r.ask(*put, {**changed, "revision": 1}) == (200, {"id": id_})
    assert r.ask(*put, {**changed, "revision": 1}) == (409, {"detail": cal.CHANGED, "reason": "changed"})
    more = {"revision": 2, "copies": {"shown": "nobody"}, "people": [_person(r, r.cyd)]}
    assert r.ask(r.ada, "POST", f"/calendar/events/{id_}/people", more)[0] == 200
    assert r.ask(r.ada, "POST", f"/calendar/events/{id_}/cancel")[0] == 200
    got = _read(r, r.cyd, id_)[0]
    assert (got["state"], got["revision"], got["invited"]) == ("cancelled", 2, 2)
    assert r.ask(r.cyd, "DELETE", f"/calendar/events/{id_}") == (404, {"detail": cal.NOT_FOUND})
    assert r.ask(r.ada, "DELETE", f"/calendar/events/{id_}")[0] == 200
    assert _read(r, r.ada, id_) == [] and r.ask(r.bob, "GET", MARCH)[1] == {"events": []}
    assert _rows(r, "audit_logs") == [], "nothing about single events is written down"
    assert set(r.counted) == {"calendar_read", "calendar_save"}


def test_all_a_body_says_arrives(r):
    vote = _made(r, r.bob, r.cyd, state="vote", people_visible=False,
                 times=[[START, START + 3600, False], [START + 7200, START + 9000, True]])
    said = {"revision": 1, "answer": "maybe", "time": 1}
    assert r.ask(r.bob, "PUT", f"/calendar/events/{vote}/answer", said)[0] == 200
    got = _read(r, r.ada, vote)[0]
    assert (got["state"], got["people_visible"], [t[2] for t in got["times"]]) == ("vote", False, [False, True])
    assert [(a["answer"], a["time"]) for p in got["people"] for a in p["answers"]] == [("maybe", 1)]
    day = START - 9 * 3600
    whole = _made(r, all_day=True, times=[[day, day + 86400, False]])
    quiet = _made(r, times=[], months=[202704, 202705])
    one = _made(r, series=whole, replaces=0)
    got = {e["id"]: e for e in _read(r, r.ada, whole, quiet, one)}
    assert got[whole]["all_day"] is True and got[whole]["replaced"] == [0]
    assert (got[quiet]["times"], got[quiet]["months"]) == ([], [202704, 202705])
    assert (got[one]["series"], got[one]["replaces"], got[one]["all_day"]) == (whole, 0, False)


def test_whose_open_pages_are_told_and_that_it_is_an_id_alone(r, monkeypatch):
    id_ = _made(r, r.bob)
    assert r.told == [[{"type": "calendar", "event_id": id_, "owner_user_id": who}
                       for who in sorted((str(r.ada), str(r.bob)))]]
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
    {"sender_key_sha384": "x"}, {"times": [[START, START + 3600]]}, {"times": [[START, 2 ** 70, False]]},
    {"times": [["1", START, False]]}, {"people": []}, {"people": "all"}, {"state": "cancelled"}, {"all_day": "yes"},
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


def test_who_can_open_it_is_said_first_and_named_by_every_write(r):
    status, said = r.ask(r.ada, "GET", "/calendar/config")
    assert status == 200 and said["available"] and said["saving"] is True
    assert [c["readers"] for c in said["readers"]["choices"]] == ["server", "nobody"]
    assert said["readers"]["proposed"] == "server" and said["readers"]["fewer"] == readers.FEWER
    assert said["readers"]["own_labels"] == "Your own labels: only you."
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
    _made(r, r.bob)
    _made(r)
    for who in (r.ada, r.bob):
        assert r.ask(who, "GET", f"/calendar/of/{r.ada}")[0] == 403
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
             ("POST", "/calendar/keys", {"ids": [id_]}), ("POST", "/calendar/events", event),
             ("PUT", f"/calendar/events/{id_}", {**{k: v for k, v in event.items() if k != "id"}, "revision": 1}),
             ("DELETE", f"/calendar/events/{id_}", None), ("POST", f"/calendar/events/{id_}/cancel", None),
             ("POST", f"/calendar/events/{id_}/people", {"revision": 1, "people": [{"id": str(r.bob)}]}),
             ("PUT", f"/calendar/events/{id_}/answer", {"revision": 1, "answer": "yes"}),
             ("PUT", f"/calendar/events/{id_}/mine", {"shows_as": "busy", "reminder_minutes": 5}),
             ("GET", "/calendar/book", None),
             ("PUT", "/calendar/book", {"revision": 0, "text": "x", "own_key": note_key}),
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


def test_a_flood_and_a_limiter_that_is_away(r):
    r.limiter = "spent"
    assert r.ask(r.ada, "GET", MARCH)[0] == 429 and r.ask(r.ada, "POST", "/calendar/events", _event(r))[0] == 429
    r.limiter = "away"
    assert r.ask(r.ada, "POST", "/calendar/events", _event(r)) == (503, {"detail": calendar_router.UNAVAILABLE})
    assert _rows(r, "calendar_events") == []


def test_ones_own_calendar_through_its_routes(r):
    mine = {"working_days": 31, "work_from": 480, "work_to": 960, "zone": "Europe/Athens", "pause_minutes": 0,
            "reminder_minutes": 15, "busy_shown": False}
    assert r.ask(r.ada, "PUT", "/calendar/habits", mine) == (200, {"status": "saved"})
    assert r.ask(r.ada, "PUT", "/calendar/habits", {**mine, "work_from": 960})[0] == 422
    own = {"key": wrap_for(r.ada, kind=cf.BOOK), "key_sha384": r.key[r.ada]}
    assert r.ask(r.ada, "PUT", "/calendar/book", {"revision": 0, "text": Toy.seal("red"), "own_key": own}) == (
        200, {"revision": 1})
    status, got = r.ask(r.ada, "GET", "/calendar/book")
    assert status == 200 and {k: got[k] for k in mine} == mine and got["text"] == Toy.seal("red")
    assert r.ask(r.bob, "GET", "/calendar/book")[1]["text"] is None


def test_a_window_is_asked_in_any_zone(r):
    id_ = _made(r, times=[[START, START + 3600, False]])
    # The last hour of February in Athens is still February there, and in UTC; the first of April in Kiribati is March.
    for first, last, there in (("2027-02-01T00:00:00Z", "2027-02-28T23:00:00%2B02:00", False),
                               ("2027-04-01T00:00:00%2B14:00", "2027-04-10T00:00:00%2B14:00", True)):
        got = r.ask(r.ada, "GET", f"/calendar?from={first}&to={last}")[1]["events"]
        assert [one["id"] for one in got] == ([id_] if there else [])
