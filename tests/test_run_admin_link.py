"""A temporary administrator's one-time link (app/core/run_admins.py; the reset routes of app/api/api_server.py),
offline on a real database: tests/test_run_admins.py's world, a throwaway SQLite database holding every table, the
account made by the host command itself (admin-account make), and each request sent through the application.

The host gives the link once, as ``/#reset=<token>``: a fragment, which no server, proxy or access gate sees. The page
reads it when it loads and sends the token in a request's body, to POST /reset/check and POST /reset/use, which answer
as GET and POST /reset/{token} do, with the same throttles. The link sets the account's password once, at the
administration while the run it was made for is the one served there."""
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _host, _person, _rows, world  # noqa: E402,F401
from test_run_admins import _record, running  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.core import admin_run, rate_limiter, surfaces  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

UNKNOWN = {"detail": "This reset link is invalid or has expired."}
CHOSEN = "Run-Admin-Passw0rd!42"
ADDRESS = "203.0.113.9"


@pytest.fixture
def linked(running, monkeypatch):
    """The world of an on-demand deployment whose administration runs, with every throttle the reset routes ask
    recorded (and let through) instead of kept in Redis."""
    w = running
    w.throttled = []

    def check_rate_limit(identifier, limit, window, prefix="rate_limit", fail_open=True, **_kw):
        w.throttled.append({"identifier": identifier, "limit": limit, "window": window, "prefix": prefix,
                            "fail_open": fail_open})
        return True, limit, 0
    monkeypatch.setattr(rate_limiter.rate_limiter, "check_rate_limit", check_rate_limit)
    for name in ("_current", "_stop_reason", "_record_closed"):
        monkeypatch.setattr(admin_run, name, getattr(admin_run, name))
    w.run = _record(w)
    return w


def _serve_the_administration(w, run=None):
    """This process is the administration on demand's, serving ``run`` (the open one by default)."""
    value = _rows(w, "system_settings", key=admin_run.RUN_KEY)[0]["value"]
    until = datetime.strptime(value["until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    surfaces.serve_as(surfaces.ADMIN)
    admin_run.serve(admin_run.Run(id=run or w.run, until=until, boot="b" * 32, run_dir="/nowhere"))


def _serve_the_web_address():
    """This process is the web address's: the user surface, which serves no run."""
    surfaces.serve_as(surfaces.USER)
    admin_run.serve(None)


def _made(capsys):
    """A temporary administrator made from the host for the open run: (its name, its link's token)."""
    answer, code, _err = _host(capsys, "admin-account", "make")
    assert code == 0, answer
    assert answer["path"].startswith("/#reset=")
    return answer["username"], answer["path"][len("/#reset="):]


def _ask(w, method, path, body=None):
    """(status, answer) of one request through the application, on the world's database."""
    factory = w.factory

    def db_dep():
        session = factory()
        try:
            yield session
        finally:
            session.close()
    out = {}

    async def drive():
        payload = json.dumps(body).encode() if body is not None else b""
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(),
                 "query_string": b"", "headers": [(b"content-type", b"application/json")],
                 "client": (ADDRESS, 1234), "server": ("testserver", 80), "scheme": "https"}
        chunks = []

        async def receive():
            return {"type": "http.request", "body": payload, "more_body": False}

        async def send(message):
            if message["type"] == "http.response.start":
                out["status"] = message["status"]
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))
        await api.app(scope, receive, send)
        out["body"] = json.loads(b"".join(chunks) or b"null")
    api.app.dependency_overrides[api.get_db] = db_dep
    try:
        run_coroutine(drive(), timeout=60)
    finally:
        api.app.dependency_overrides.pop(api.get_db, None)
    return out["status"], out["body"]


def _check(w, token):
    return _ask(w, "POST", "/reset/check", {"token": token})


def _use(w, token, password=CHOSEN):
    return _ask(w, "POST", "/reset/use", {"token": token, "new_password": password})


def _account(w, name):
    (row,) = _rows(w, "users", username=name)
    return row


def _link_of(w, user_id):
    return _rows(w, "password_reset_tokens", user_id=user_id)


def _signs_in_with(w, name, password):
    from app.core.security import verify_password
    return verify_password(password, _account(w, name)["password_hash"])


def _nobody_knows(w, name):
    from app.core import password_origin
    with w.factory() as db:
        return password_origin.nobody_knows(db.query(m.User).filter(m.User.username == name).one())


# --------------------------------------------------------------------------- the link at the administration

def test_the_link_sets_a_password_once(linked, capsys):
    """At the administration, during its run: the page asks whether the link is good (the account's name comes
    back) and sets the password with it. The password is the account's own: the server's operator made the link,
    so it was made by no other account, and nobody knew the password before. The link is spent: a second use, and
    a second look, answer as an unknown link, and nothing changes."""
    w = linked
    name, token = _made(capsys)
    _serve_the_administration(w)
    assert _check(w, token) == (200, {"username": name})
    assert _nobody_knows(w, name)
    assert _use(w, token) == (200, {"ok": True})
    assert _signs_in_with(w, name, CHOSEN) and not _nobody_knows(w, name)
    row = _account(w, name)
    assert (row["password_set_by"], row["password_set_by_other_at"], row["is_active"]) == (None, None, True)
    (link,) = _link_of(w, row["id"])
    assert link["consumed_at"] is not None
    (done,) = _rows(w, "audit_logs", action="password_reset_completed")
    assert (done["user_id"], done["details"]) == (row["id"], {"link_made_by_other": False})
    assert _use(w, token, "Another-Passw0rd!43") == (404, UNKNOWN)
    assert _check(w, token) == (404, UNKNOWN)
    assert _signs_in_with(w, name, CHOSEN)
    assert len(_rows(w, "audit_logs", action="password_reset_completed")) == 1


def test_a_used_link_is_refused(linked, capsys):
    """Spent by its use, a link answers as one that never existed, at the look and at the use alike, and is not
    taken for a refusal (no row says it was refused)."""
    w = linked
    name, token = _made(capsys)
    _serve_the_administration(w)
    assert _use(w, token) == (200, {"ok": True})
    before = _account(w, name)
    for asked in (_check(w, token), _use(w, token, "Another-Passw0rd!43")):
        assert asked == (404, UNKNOWN)
    assert _account(w, name) == before
    assert _rows(w, "audit_logs", action="password_reset_link_refused") == []


def test_an_expired_link_is_refused(linked, capsys):
    """Past its end, the link answers as an unknown one, and the password stays one nobody knows."""
    w = linked
    name, token = _made(capsys)
    _serve_the_administration(w)
    t = w.md.tables["password_reset_tokens"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.user_id == _account(w, name)["id"]).values(
            expires_at=datetime.utcnow() - timedelta(seconds=1)))
    assert _check(w, token) == (404, UNKNOWN)
    assert _use(w, token) == (404, UNKNOWN)
    assert _nobody_knows(w, name) and _account(w, name)["password_set_by"] is None


# --------------------------------------------------------------------------- the routes that take the token in a body

def _a_persons_link(w):
    """A reset link the server's operator made for a person, as the host's and an administrator's links are made."""
    uid = _person(w, "ann", email="ann@example.com")
    with w.factory() as db:
        link = api._mint_reset_link(db, db.get(m.User, uid), "https://vault.example", created_by_id=None)
    return link.split("?reset=")[1]


@pytest.mark.parametrize("surface", ["web address", "administration"])
def test_the_body_routes_answer_as_the_path_routes(linked, capsys, surface):
    """POST /reset/check answers as GET /reset/{token}, and POST /reset/use as POST /reset/{token}: the same answer
    for a good link, an unknown one and a spent one, the same refusal of a password too short (``new_password``,
    the path route's own field), and the same throttles, asked under the same names, so the two forms of a route
    share one budget. Served at the web address and at the administration alike."""
    w = linked
    if surface == "administration":
        _serve_the_administration(w)
    else:
        _serve_the_web_address()
    token = _a_persons_link(w)
    unknown = uuid.uuid4().hex

    def asked(call):
        w.throttled.clear()
        answer = call()
        return answer, list(w.throttled)

    for path_route, body_route in (
            (lambda: _ask(w, "GET", f"/reset/{token}"), lambda: _check(w, token)),
            (lambda: _ask(w, "GET", f"/reset/{unknown}"), lambda: _check(w, unknown)),
            (lambda: _ask(w, "POST", f"/reset/{unknown}", {"new_password": CHOSEN}), lambda: _use(w, unknown))):
        assert asked(path_route) == asked(body_route)
    (by_path, throttled_by_path), (by_body, throttled_by_body) = (
        asked(lambda: _ask(w, "POST", f"/reset/{token}", {"new_password": "short"})),
        asked(lambda: _use(w, token, "short")))
    assert by_path[0] == by_body[0] == 422 and by_path[1]["detail"][0]["loc"] == by_body[1]["detail"][0]["loc"] == [
        "body", "new_password"]
    # Refused before the route was reached, as both are: only the application's own throttle was asked.
    assert throttled_by_path == throttled_by_body and [t["prefix"] for t in throttled_by_body] == [
        "rate_limit:api:default"]
    answer, throttled = asked(lambda: _use(w, token))
    assert answer == (200, {"ok": True}) and _signs_in_with(w, "ann", CHOSEN)
    assert [(t["prefix"], t["fail_open"]) for t in throttled] == [
        ("rate_limit:api:default", True), ("reset_do_ip", False), ("reset_do_prefix", False)]
    assert asked(lambda: _ask(w, "POST", f"/reset/{token}", {"new_password": CHOSEN})) == asked(lambda: _use(w, token))
    assert asked(lambda: _use(w, token))[0] == (404, UNKNOWN)
    # The token is the body's: a request with none, or with the field the path route takes alone, is refused.
    assert _ask(w, "POST", "/reset/use", {"new_password": CHOSEN})[0] == 422
    assert _ask(w, "POST", "/reset/check", {})[0] == 422


# --------------------------------------------------------------------------- the link outside its run

def _refused(w):
    return [(row["resource_id"], row["details"]["reason"], row["details"]["target_username"], row["status"])
            for row in _rows(w, "audit_logs", action="password_reset_link_refused")]


def _spent_outside(w, name, token, route):
    """The link is asked for where it may not be used: it answers as an unknown link, is gone, and its refusal is
    recorded once; the password stays one nobody knows."""
    uid = _account(w, name)["id"]
    assert route(w, token) == (404, UNKNOWN)
    assert _link_of(w, uid) == []
    assert _refused(w) == [(str(uid), "outside_its_run", name, "failure")]
    assert _nobody_knows(w, name)
    assert route(w, token) == (404, UNKNOWN)            # gone: an unknown link, refused once
    assert len(_refused(w)) == 1


@pytest.mark.parametrize("route", [_check, _use, lambda w, token: _ask(w, "GET", f"/reset/{token}"),
                                   lambda w, token: _ask(w, "POST", f"/reset/{token}", {"new_password": CHOSEN})],
                         ids=["check", "use", "path look", "path use"])
def test_the_link_outside_its_run_is_revoked_and_recorded(linked, capsys, route):
    """At the web address, which serves no run, a temporary administrator's link is refused by every route that
    takes one: revoked, recorded (``outside_its_run``) and answered as an unknown link, so that whoever holds it learns
    nothing and cannot try it again at the administration."""
    w = linked
    name, token = _made(capsys)
    _serve_the_web_address()
    _spent_outside(w, name, token, route)


def test_a_link_ends_with_its_run(linked, capsys):
    """At the administration, the link of an account made for another run is refused (a run's link is the run's
    alone), and so is the account's own link once the run's record is closed, or once the account is no longer
    active. Each is revoked and recorded; a person's link at the same administration is not touched."""
    w = linked
    name, token = _made(capsys)
    # Served for another run: the link is not this run's.
    _serve_the_administration(w, run="e" * 32)
    _spent_outside(w, name, token, _check)
    # Its own run, after the record closed.
    name, token = _made(capsys)
    _serve_the_administration(w)
    admin_run._record_closed = True
    uid = _account(w, name)["id"]
    assert _use(w, token) == (404, UNKNOWN)
    assert _link_of(w, uid) == [] and _nobody_knows(w, name)
    assert [r[:2] for r in _refused(w)][-1] == (str(uid), "outside_its_run")
    # Its own run, open, the account switched off.
    admin_run._record_closed = False
    name, token = _made(capsys)
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.username == name).values(is_active=False))
    uid = _account(w, name)["id"]
    assert _check(w, token) == (404, UNKNOWN)
    assert _link_of(w, uid) == []
    assert [r[:2] for r in _refused(w)][-1] == (str(uid), "outside_its_run")
    assert len(_refused(w)) == 3
    # A person's link is the person's: the run does not judge it.
    person = _a_persons_link(w)
    assert _check(w, person) == (200, {"username": "ann"})
    assert len(_refused(w)) == 3


def test_may_use_reads_the_run_this_process_serves_and_the_account():
    """``may_use`` is true only on the administration on demand, serving the run the account was made for, with its
    record not closed, for an active account: from memory and the account, without the database."""
    from types import SimpleNamespace
    from app.core import run_admins
    run = "a" * 32

    def account(**kw):
        return SimpleNamespace(**{"admin_run_id": run, "is_active": True, **kw})

    def judged(*, serves=True, current=run, closed=False, user=None):
        saved = (admin_run._current, admin_run._record_closed)
        try:
            admin_run._current = (admin_run.Run(id=current, until=datetime.now(timezone.utc) + timedelta(hours=1),
                                                boot="b" * 32, run_dir="/nowhere") if current else None)
            admin_run._record_closed = closed
            with pytest.MonkeyPatch.context() as mp:
                mp.setattr(admin_run, "signs_in_managers_only", lambda: serves)
                return run_admins.may_use(user if user is not None else account())
        finally:
            admin_run._current, admin_run._record_closed = saved

    assert judged() is True
    assert judged(serves=False) is False
    assert judged(current=None) is False
    assert judged(current="c" * 32) is False
    assert judged(closed=True) is False
    assert judged(user=account(is_active=False)) is False
    assert judged(user=account(admin_run_id=None)) is False
    assert run_admins.OUTSIDE_ITS_RUN == "outside_its_run"


# --------------------------------------------------------------------------- the host's list

def test_list_says_whether_the_link_was_used(linked, capsys):
    """``admin-account list`` says ``link_used`` false while the link waits, true once it set the password, and
    false for a link refused outside its run: spent, but no password was set with it, so nobody knows one."""
    w = linked
    used, used_token = _made(capsys)
    waiting, _waiting_token = _made(capsys)
    refused, refused_token = _made(capsys)
    _serve_the_administration(w)
    assert _use(w, used_token) == (200, {"ok": True})
    _serve_the_web_address()
    assert _check(w, refused_token) == (404, UNKNOWN)
    answer, code, _err = _host(capsys, "admin-account", "list")
    assert code == 0, answer
    by_name = {a["username"]: a["link_used"] for a in answer["accounts"]}
    assert by_name == {used: True, waiting: False, refused: False}
