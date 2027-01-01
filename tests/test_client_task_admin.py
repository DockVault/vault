"""The Client tasks page under Activity (app/api/client_task_admin_router.py, app/core/client_task_admin.py), driven
through the whole app over ASGI, as the page's requests are, on the tests' database.

* every route is refused without a receipt, with a receipt for another action and from a temporary credential, and
  changes nothing then; with its own receipt it answers, and that receipt serves once;
* the counts are the server's: a unit is done when the stored data says so, whatever its app reported, and what the
  apps reported is a hint beside them; the failures by code, the counts per vault and per person, and the people
  not signed in for a number of days while a unit of theirs waits;
* the export holds no position the app reads, no lease and no key material, and a value a spreadsheet would run is
  quoted;
* each action writes its audit row and keeps to the task's rules: only an administrator's task is started here, in
  a mode it allows; a finished unit is not changed; only a task that waits for a person's yes has a deadline;
* the page's button shows only while the app has a handler for a task, and this release's app has none.
"""

from __future__ import annotations

import csv
import dataclasses
import io
import json
import re
import shutil
import subprocess
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import sqlalchemy as sa
from fastapi import Depends

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _person, _vault, world  # noqa: E402,F401 (world is a fixture)
from app.api import api_server as api  # noqa: E402
from app.api import user_management_api  # noqa: E402
from app.core import client_task_admin as cta  # noqa: E402
from app.core import client_tasks as ct  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import otp_service  # noqa: E402
from app.core import second_factor as sf  # noqa: E402
from app.core.database import get_db  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
STEP_UP = "admin.client_task.force"
OTHER = "admin.retention.write"
ROUTES = ["GET /client-tasks/mine"]


class Done:
    """What ``derive_done`` reads: the units the stored data says are done."""

    def __init__(self):
        self.units = set()

    def __call__(self, db, user_id=None, vault_id=None):
        return (user_id, vault_id) in self.units


def _task(key, trigger, scope, mode, done, modes=()):
    return ct.ClientTask(key=key, version=1, trigger=trigger, mode=mode, scope=scope, needs=(),
                         access_before_done=ct.OLD_WAY, steps=(ct.TaskStep("move", tuple(ROUTES)),),
                         audit=("client_task_completed",), derive_done=done, modes=modes,
                         says=f"Your own change {key}.", tells_admins=f"The tests' change {key}.")


@pytest.fixture
def tasks(monkeypatch):
    done = Done()
    made = {
        "admin": _task("test.admin", ct.ADMIN, ct.SCOPE_USER, ct.BLOCKING, done, modes=(ct.BACKGROUND,)),
        "consent": _task("test.consent", ct.CONSENT, ct.SCOPE_USER, ct.BACKGROUND, done),
        "vault": _task("test.vault", ct.PRODUCT, ct.SCOPE_VAULT, ct.BACKGROUND, done),
    }
    monkeypatch.setattr(ct, "CATALOG", tuple(made.values()))
    return made, done


class Signed:
    """Who the requests come from: the administrator, and whether through a temporary credential."""

    def __init__(self, admin):
        self.admin = admin
        self.temp = False


@pytest.fixture
def page(world, monkeypatch):  # noqa: F811
    """The whole app, as the administrator `root` signed in; the step-up's receipts read their session from a test
    header."""
    from app.core import rate_limiter as R
    from app.core.rate_limiter import rate_limiter
    monkeypatch.setattr(rate_limiter, "check_rate_limit", lambda *a, **kw: (True, 1, 0))
    monkeypatch.setattr(R, "redis_circuit_open", lambda *a, **kw: True, raising=False)
    monkeypatch.setattr(otp_service, "_resolve_redis", lambda redis: None)
    monkeypatch.setattr(api, "_current_session_hash", lambda request: request.headers.get("x-test-session"))
    signed = Signed(_person(world, "root", role=m.RoleEnum.ADMIN))

    def db_dep():
        session = world.factory()
        try:
            yield session
        finally:
            session.close()

    def user_dep(db=Depends(get_db)):
        user = db.get(m.User, signed.admin)
        if signed.temp:
            user._is_temp_session = True
        return user
    monkeypatch.setitem(api.app.dependency_overrides, get_db, db_dep)
    monkeypatch.setitem(api.app.dependency_overrides, user_management_api.get_current_user, user_dep)
    return signed


def _call(method, path, body=None, receipt=None, session="s1"):
    """(status, JSON or None, the body as text, the headers) of one request through the whole app."""
    sent = []
    payload = b"" if body is None else json.dumps(body).encode()
    route, _, query = path.partition("?")
    headers = [(b"host", b"testserver"), (b"content-type", b"application/json"),
               (b"content-length", str(len(payload)).encode()), (b"authorization", b"Bearer t"),
               (b"x-requested-with", b"XMLHttpRequest"), (b"x-test-session", session.encode())]
    if receipt:
        headers.append((b"x-second-factor", receipt.encode()))

    async def drive():
        scope = {"type": "http", "http_version": "1.1", "method": method, "path": route, "raw_path": route.encode(),
                 "query_string": query.encode(), "root_path": "", "client": ("192.0.2.10", 1234),
                 "server": ("testserver", 80), "scheme": "https", "headers": headers}
        given = []

        async def receive():
            if given:
                return {"type": "http.disconnect"}
            given.append(True)
            return {"type": "http.request", "body": payload, "more_body": False}

        async def send(message):
            sent.append(message)
        await api.app(scope, receive, send)
    run_coroutine(drive(), timeout=120)
    start = next(x for x in sent if x["type"] == "http.response.start")
    raw = b"".join(x.get("body", b"") for x in sent if x["type"] == "http.response.body").decode("utf-8")
    try:
        data = json.loads(raw) if raw else None
    except ValueError:
        data = None
    return start["status"], data, raw, {k.decode().lower(): v.decode() for k, v in start["headers"]}


def _receipt(world, uid, action=STEP_UP, session="s1"):  # noqa: F811
    with world.factory() as s:
        receipt = sf.issue_step_up_receipt(s, user_id=uid, action=action, session_hash=session)
        s.commit()
        return receipt


def _unit(world, task, user_id=None, vault_id=None, **values):  # noqa: F811
    with world.factory() as s:
        row = ct.start_unit(s, task, user_id=user_id, vault_id=vault_id)
        for key, value in values.items():
            setattr(row, key, value)
        s.commit()
        return row.id


def _table(world, name):  # noqa: F811
    t = world.md.tables[name]
    with world.engine.connect() as c:
        return [dict(r._mapping) for r in c.execute(sa.select(t))]


def _units(world):  # noqa: F811
    return {r["id"]: r for r in _table(world, "client_task_progress")}


def _audit(world, prefix="client_task_"):  # noqa: F811
    return [r for r in _table(world, "audit_logs") if r["action"].startswith(prefix)]


def _signed_in(world, uid, when):  # noqa: F811
    with world.engine.begin() as c:
        c.execute(world.md.tables["users"].update().where(world.md.tables["users"].c.id == uid)
                  .values(last_login=when))


# ------------------------------------------------------------------------------------------------- the step-up

def _scene(world, made):  # noqa: F811
    """A unit for each action to act on, and the request of each route."""
    bob, carol, dan, erin = (_person(world, n) for n in ("bob", "carol", "dan", "erin"))
    running = _unit(world, made["admin"], user_id=carol, state="running")
    asking = _unit(world, made["consent"], user_id=dan)
    cancelling = _unit(world, made["admin"], user_id=erin, state="waiting")
    key = {"key": "test.admin", "version": 1}
    return {
        "GET /admin/client-tasks": None,
        "GET /admin/client-tasks/export": None,
        "POST /admin/client-tasks/start": dict(key, units=[{"user_id": str(bob)}]),
        "POST /admin/client-tasks/mode": dict(key, unit_ids=[str(running)], mode="background"),
        "POST /admin/client-tasks/deadline": {"key": "test.consent", "version": 1, "unit_ids": [str(asking)]},
        "POST /admin/client-tasks/cancel": dict(key, unit_ids=[str(cancelling)]),
    }


ALL_ROUTES = ["GET /admin/client-tasks", "GET /admin/client-tasks/export", "POST /admin/client-tasks/start",
              "POST /admin/client-tasks/mode", "POST /admin/client-tasks/deadline", "POST /admin/client-tasks/cancel"]


def test_the_routes_are_the_administrations_and_the_step_up_is_fixed_last_and_guarded():
    from _route_walk import served_routes
    from app.core import fixed_step_up, second_factor_actions as acts, surfaces
    served = {f"{method} {path}" for path, route in served_routes(api.app.routes)
              for method in getattr(route, "methods", None) or ()}
    assert set(ALL_ROUTES) <= served
    assert list(surfaces.ROUTES)[-len(ALL_ROUTES):] == ALL_ROUTES
    assert {surfaces.ROUTES[r] for r in ALL_ROUTES} == {surfaces.ADMIN}
    fixed = [k for k, (_n, policy) in acts.FIXED_STEP_UP_ACTIONS.items() if policy != "compliance"]
    # Added at the end: after every key of 0.38.0 before it, whose last was the crypto policy (keys added since may
    # follow it).
    assert fixed.index(STEP_UP) == fixed.index("admin.crypto_policy.write") + 1
    assert acts.fixed_policy(STEP_UP) == "password_always"
    assert STEP_UP in fixed_step_up.GUARDED and fixed_step_up.contract_problems() == []


@pytest.mark.parametrize("route", ALL_ROUTES)
def test_every_route_is_refused_without_its_receipt_and_from_a_temporary_credential(world, page, tasks, route):
    made, _done = tasks
    method, path = route.split(" ", 1)
    body = _scene(world, made)[route]
    units_before, audit_before = _units(world), _audit(world)

    status, data, _raw, _h = _call(method, path, body)                                     # no receipt
    assert status == 403 and data["detail"]["second_factor_required"] is True, (status, data)
    assert data["detail"]["action"] == STEP_UP and data["detail"]["reason"] == "step_up_required"

    other = _receipt(world, page.admin, action=OTHER)                                      # another action's
    status, data, _raw, _h = _call(method, path, body, receipt=other)
    assert status == 403 and data["detail"]["action"] == STEP_UP, (status, data)

    elsewhere = _receipt(world, page.admin, session="s2")                                  # another session's
    assert _call(method, path, body, receipt=elsewhere)[0] == 403

    page.temp = True                                                                       # a temporary credential
    status, _data, _raw, _h = _call(method, path, body, receipt=_receipt(world, page.admin))
    assert status == 403
    page.temp = False
    assert _units(world) == units_before and _audit(world) == audit_before

    receipt = _receipt(world, page.admin)                                                  # its own: once
    status, data, _raw, _h = _call(method, path, body, receipt=receipt)
    assert status == 200, (status, data)
    assert _call(method, path, body, receipt=receipt)[0] == 403


def test_every_route_takes_only_an_interactive_administrator_before_the_step_up():
    """A temporary credential is refused twice over: by the route's dependency, before anything runs, and by the
    step-up's own check."""
    from _route_walk import served_routes
    from app.api import client_task_admin_router as router
    seen = {}
    for path, route in served_routes(api.app.routes):
        for method in getattr(route, "methods", None) or ():
            if f"{method} {path}" in ALL_ROUTES:
                seen[f"{method} {path}"] = [d.call for d in route.dependant.dependencies]
    assert set(seen) == set(ALL_ROUTES)
    for route, calls in seen.items():
        assert user_management_api.require_interactive_admin in calls, route
        assert router.require_interactive_admin is user_management_api.require_interactive_admin


def test_a_refusal_after_the_step_up_does_not_give_the_receipt_back(world, page, tasks):
    receipt = _receipt(world, page.admin)
    status, data, _raw, _h = _call("POST", "/admin/client-tasks/start",
                                   {"key": "test.consent", "version": 1, "units": [{"user_id": str(page.admin)}]},
                                   receipt=receipt)
    assert status == 409 and data["code"] == "not_admin_task"
    assert _call("GET", "/admin/client-tasks", receipt=receipt)[0] == 403


# ---------------------------------------------------------------------------------------------- the counts

def test_the_counts_are_the_servers_and_what_the_apps_reported_is_only_a_hint(world, page, tasks):
    made, done = tasks
    now = datetime.utcnow()
    ann, ben, cid, dee, eve, fay = (_person(world, n) for n in ("ann", "ben", "cid", "dee", "eve", "fay"))
    for uid in (ann, ben, cid, dee, eve):
        _signed_in(world, uid, now)
    _signed_in(world, fay, now - timedelta(days=90))
    shared = _vault(world, ann, "shared")
    _unit(world, made["admin"], user_id=ann, state="done", items_done=4, items_total=4)
    done.units.add((ann, None))
    claimed = _unit(world, made["admin"], user_id=ben, state="done", items_done=4, items_total=4)
    _unit(world, made["admin"], user_id=cid, state="running", items_done=2, items_total=4)
    _unit(world, made["admin"], user_id=dee, state="failed", attempts=2, last_error_code="wrap.unreadable")
    _unit(world, made["admin"], user_id=eve, state="cancelled")
    _unit(world, made["admin"], user_id=fay)
    _unit(world, made["vault"], vault_id=shared, state="done")
    with world.engine.begin() as c:
        c.execute(world.md.tables["client_task_progress"].insert().values(
            id=__import__("uuid").uuid4(), task_key="gone.task", task_version=1, user_id=ann, state="running",
            items_done=0, attempts=0, created_at=now, updated_at=now))

    status, data, _raw, _h = _call("GET", "/admin/client-tasks", receipt=_receipt(world, page.admin))
    assert status == 200, data
    admin = next(t for t in data["tasks"] if t["key"] == "test.admin")
    assert admin["counts"] == {"pending": 2, "waiting": 0, "running": 1, "done": 1, "failed": 1, "skipped": 0,
                               "cancelled": 1}
    assert admin["reported"] == {"pending": 1, "waiting": 0, "running": 1, "done": 2, "failed": 1, "skipped": 0,
                                 "cancelled": 1}
    assert admin["failures"] == [{"code": "wrap.unreadable", "units": 1}]
    assert admin["modes"] == ["blocking", "background"] and admin["units"] == 6
    ben_unit = next(u for u in data["units"] if u["id"] == str(claimed))
    assert ben_unit["state"] == "pending" and ben_unit["reported_state"] == "done"
    assert data["unknown_units"] == 1 and all(u["key"] != "gone.task" for u in data["units"])
    vault = next(t for t in data["tasks"] if t["key"] == "test.vault")
    assert vault["counts"]["pending"] == 1 and vault["counts"]["done"] == 0 and vault["reported"]["done"] == 1
    assert data["by_vault"] == [{"vault_id": str(shared), "name": "shared", "counts": dict(
        {s: 0 for s in ct.STATES}, pending=1)}]
    by_person = {p["username"]: p["counts"] for p in data["by_person"]}
    assert by_person["ann"]["done"] == 1 and by_person["ben"]["pending"] == 1 and by_person["dee"]["failed"] == 1
    assert [p["username"] for p in data["inactive"]["people"]] == ["fay"] and data["inactive"]["days"] == 30
    assert data["inactive"]["people"][0]["units_waiting"] == 1

    status, data, _raw, _h = _call("GET", "/admin/client-tasks?inactive_days=120",
                                   receipt=_receipt(world, page.admin))
    assert status == 200 and data["inactive"] == {"days": 120, "people": []}
    status, data, _raw, _h = _call("GET", "/admin/client-tasks?inactive_days=0", receipt=_receipt(world, page.admin))
    assert status == 400 and data["code"] == "invalid"

    done.units.add((ben, None))           # the stored data now bears ben's "done" out
    status, data, _raw, _h = _call("GET", "/admin/client-tasks", receipt=_receipt(world, page.admin))
    admin = next(t for t in data["tasks"] if t["key"] == "test.admin")
    assert admin["counts"]["done"] == 2 and admin["counts"]["pending"] == 1


def test_a_done_check_that_cannot_answer_counts_the_unit_not_done(world, page, tasks, monkeypatch):
    made, _done = tasks

    def cannot_answer(db, user_id=None, vault_id=None):
        raise RuntimeError("the check cannot answer")

    broken = ct.ClientTask(**{**made["admin"].__dict__, "derive_done": cannot_answer})
    monkeypatch.setattr(ct, "CATALOG", (broken, made["consent"], made["vault"]))
    bob = _person(world, "bob")
    _unit(world, broken, user_id=bob, state="done")
    with world.factory() as s:
        [entry] = [t for t in cta.overview(s)["tasks"] if t["key"] == "test.admin"]
    assert (entry["counts"]["done"], entry["counts"]["pending"], entry["reported"]["done"]) == (0, 1, 1)


def test_a_unit_whose_person_cannot_unlock_is_listed_apart_from_the_failures(world, page, tasks, monkeypatch):
    made, _done = tasks
    needs_key = ct.ClientTask(**{**made["admin"].__dict__, "needs": (ct.UNLOCKED_KEY,)})
    monkeypatch.setattr(ct, "CATALOG", (needs_key, made["consent"], made["vault"]))
    bob, carol = _person(world, "bob"), _person(world, "carol")
    stuck = _unit(world, needs_key, user_id=bob, state="waiting", last_error_code="needs.unlocked-key",
                  mode=ct.BACKGROUND)
    _unit(world, needs_key, user_id=carol, state="failed", attempts=1, last_error_code="wrap.failed")
    with world.factory() as s:
        seen = cta.overview(s)
    [entry] = [t for t in seen["tasks"] if t["key"] == "test.admin"]
    assert entry["failures"] == [{"code": "wrap.failed", "units": 1}] and entry["cannot_run"] == 1
    assert [(u["id"], u["person"]["username"], u["need"]) for u in seen["cannot_run"]] == [
        (str(stuck), "bob", "unlocked-key")]


def test_a_person_who_never_signed_in_is_listed_as_inactive(world, page, tasks):
    made, _done = tasks
    now = datetime.utcnow()
    never, lately = _person(world, "never"), _person(world, "lately")
    _signed_in(world, lately, now)
    _unit(world, made["admin"], user_id=never)
    _unit(world, made["admin"], user_id=lately)
    with world.factory() as s:
        listed = cta.overview(s, inactive_days=30, now=now)["inactive"]["people"]
    assert [(p["user_id"], p["last_sign_in"], p["units_waiting"]) for p in listed] == [(str(never), None, 1)]


def test_with_no_task_in_the_catalog_the_page_is_empty(world, page, monkeypatch):
    monkeypatch.setattr(ct, "CATALOG", ())
    status, data, _raw, _h = _call("GET", "/admin/client-tasks", receipt=_receipt(world, page.admin))
    assert status == 200 and data["tasks"] == [] and data["units"] == [] and data["unknown_units"] == 0


# ------------------------------------------------------------------------------------------------- the export

def test_the_export_holds_no_position_lease_or_key_material_and_quotes_what_a_spreadsheet_would_run(world, page,
                                                                                                     tasks):
    made, _done = tasks
    sly = _person(world, "=HYPERLINK(\"http://evil.example\")")
    plain = _person(world, "plain")
    _unit(world, made["admin"], user_id=sly, state="running", cursor={"wrapped_key": "SECRET-KEY-MATERIAL-123"},
          lease_holder="LEASEHOLDER0123456789", lease_until=datetime.utcnow() + timedelta(minutes=2),
          items_done=1, items_total=3)
    _unit(world, made["admin"], user_id=plain, state="failed", attempts=1, last_error_code="wrap.unreadable",
          client_version="1.2.3")
    status, _data, raw, headers = _call("GET", "/admin/client-tasks/export", receipt=_receipt(world, page.admin))
    assert status == 200 and headers["content-type"].startswith("text/csv")
    assert "attachment; filename=client-tasks-" in headers["content-disposition"]
    for secret in ("SECRET-KEY-MATERIAL", "wrapped_key", "LEASEHOLDER", "cursor", "lease", "1.2.3"):
        assert secret not in raw, secret
    rows = list(csv.reader(io.StringIO(raw)))
    assert tuple(rows[0]) == cta.CSV_COLUMNS
    by_person = {r[3]: dict(zip(cta.CSV_COLUMNS, r)) for r in rows[1:]}
    assert set(by_person) == {"'=HYPERLINK(\"http://evil.example\")", "plain"}
    assert by_person["plain"]["last_error_code"] == "wrap.unreadable" and by_person["plain"]["state"] == "failed"
    assert by_person["'=HYPERLINK(\"http://evil.example\")"]["items_done"] == "1"
    assert {r["checked"] for r in by_person.values()} == {"yes"}
    exported = _audit(world, "client_task_exported")
    assert len(exported) == 1 and exported[0]["details"] == {"count": 2, "unchecked": 0, "format": "csv"}


def test_the_export_marks_the_units_its_done_checks_did_not_reach_and_counts_them_in_its_audit_row(world, page,
                                                                                                   tasks,
                                                                                                   monkeypatch):
    """With no time left for the done checks, no unit is checked: each row says so (``checked``: no), shown as its
    app reported it, and the export's audit row counts them."""
    made, _done = tasks
    for name, state in (("finn", "done"), ("gail", "running")):
        _unit(world, made["admin"], user_id=_person(world, name), state=state)
    monkeypatch.setattr(cta, "MAX_DONE_CHECK_SECONDS", 0.0)
    status, _data, raw, _headers = _call("GET", "/admin/client-tasks/export", receipt=_receipt(world, page.admin))
    assert status == 200
    by_person = {r[3]: dict(zip(cta.CSV_COLUMNS, r)) for r in list(csv.reader(io.StringIO(raw)))[1:]}
    assert {p: (r["state"], r["reported_state"], r["checked"]) for p, r in by_person.items()} == {
        "finn": ("pending", "done", "no"), "gail": ("running", "running", "no")}
    (exported,) = _audit(world, "client_task_exported")
    assert exported["details"] == {"count": 2, "unchecked": 2, "format": "csv"}


# ------------------------------------------------------------------------------------------------ the actions

def _act(world, page, path, body):  # noqa: F811
    return _call("POST", path, body, receipt=_receipt(world, page.admin))


def test_starting_an_administrators_task_in_a_mode_it_allows_with_its_audit_row(world, page, tasks):
    bob, carol = _person(world, "bob"), _person(world, "carol")
    body = {"key": "test.admin", "version": 1, "units": [{"user_id": str(bob)}, {"user_id": str(carol)}],
            "mode": "background"}
    status, data, _raw, _h = _act(world, page, "/admin/client-tasks/start", body)
    assert status == 200 and len(data["started"]) == 2 and data["already"] == [] and data["mode"] == "background"
    assert data["overview"]["tasks"][0]["counts"]["pending"] == 2
    rows = [r for r in _units(world).values() if r["task_key"] == "test.admin"]
    assert {r["trigger_actor_id"] for r in rows} == {page.admin} and {r["mode"] for r in rows} == {"background"}
    started = _audit(world, "client_task_started")
    assert len(started) == 1 and started[0]["user_id"] == page.admin
    assert started[0]["details"]["count"] == 2 and started[0]["details"]["mode"] == "background"
    assert started[0]["details"]["kept"] == 0 and len(started[0]["details"]["unit_ids"]) == 2

    status, data, _raw, _h = _act(world, page, "/admin/client-tasks/start", body)       # again: nothing new
    assert status == 200 and data["started"] == [] and len(data["already"]) == 2
    assert len(_audit(world, "client_task_started")) == 1

    refusals = [
        ({"key": "test.consent", "version": 1, "units": [{"user_id": str(bob)}]}, 409, "not_admin_task"),
        ({"key": "test.admin", "version": 1, "units": [{"user_id": str(bob)}], "mode": "sideways"}, 400,
         "mode_not_allowed"),
        ({"key": "test.admin", "version": 2, "units": [{"user_id": str(bob)}]}, 404, "unknown_task"),
        ({"key": "test.admin", "version": 1, "units": [{"vault_id": str(bob)}]}, 400, "invalid"),
        ({"key": "test.admin", "version": 1, "units": []}, 400, "invalid"),
        ({"key": "test.admin", "version": 1, "units": [{"user_id": "not-an-id"}]}, 400, "invalid"),
    ]
    for body, want, code in refusals:
        status, data, _raw, _h = _act(world, page, "/admin/client-tasks/start", body)
        assert (status, data["code"]) == (want, code), body
    assert len(_units(world)) == 2 and len(_audit(world, "client_task_started")) == 1


def test_an_administrator_starts_a_unit_only_for_an_active_person_in_the_vault_chosen(world, page, tasks,
                                                                                       monkeypatch):
    made, done = tasks
    in_vault = _task("test.in-vault", ct.ADMIN, ct.SCOPE_USER_IN_VAULT, ct.BLOCKING, done)
    monkeypatch.setattr(ct, "CATALOG", ct.CATALOG + (in_vault,))
    bob, carol, gone = (_person(world, n) for n in ("bob", "carol", "gone"))
    vault = _vault(world, bob, "b")
    users = world.md.tables["users"]
    with world.engine.begin() as c:
        c.execute(users.update().where(users.c.id == gone).values(is_active=False))
    refusals = [
        ({"key": "test.in-vault", "version": 1, "units": [{"user_id": str(carol), "vault_id": str(vault)}]}, 400,
         "not_member"),
        ({"key": "test.admin", "version": 1, "units": [{"user_id": str(gone)}]}, 404, "no_person"),
    ]
    for body, want, code in refusals:
        status, data, _raw, _h = _act(world, page, "/admin/client-tasks/start", body)
        assert (status, data["code"]) == (want, code), body
    assert _units(world) == {} and _audit(world, "client_task_started") == []
    body = {"key": "test.in-vault", "version": 1, "units": [{"user_id": str(bob), "vault_id": str(vault)}]}
    status, data, _raw, _h = _act(world, page, "/admin/client-tasks/start", body)
    assert status == 200 and len(data["started"]) == 1


def test_a_unit_is_started_for_a_person_only_where_the_starter_may_change_their_account(world, tasks):
    """The rule of whose account a caller may change (app/core/account_authority.py) holds at a task's start too: an
    interactive administrator starts one for anyone, and a caller who does not administer (should anyone but an
    interactive administrator ever reach the start) never for an administrator nor someone whose role is above
    theirs, with nothing started and nothing audited."""
    made, _done = tasks
    boss = _person(world, "boss", role=m.RoleEnum.ADMIN)
    ada = _person(world, "ada", role=m.RoleEnum.ADMIN)
    mia, ext = _person(world, "mia"), _person(world, "ext", role=m.RoleEnum.EXTERNAL)
    key = {"key": "test.admin", "version": 1}

    def start(actor, *targets):
        with world.factory() as s:
            answer = cta.start(s, s.get(m.User, actor), units=[{"user_id": str(t)} for t in targets], **key)
            s.commit()
            return answer
    for target, why in ((ada, "Only an administrator can change an administrator's account."),
                        (mia, "You cannot change the account of someone whose role is above yours.")):
        with pytest.raises(cta.Refused) as refused:
            start(ext if target == mia else mia, target)
        assert (refused.value.status, refused.value.code, refused.value.detail) == (403, "not_yours", why)
    with pytest.raises(cta.Refused):
        start(mia, ext, ada)                                     # one refused unit: none of them is started
    assert _units(world) == {} and _audit(world, "client_task_started") == []
    assert len(start(mia, ext)["started"]) == 1                  # a role not above the caller's
    assert len(start(boss, ada, mia)["started"]) == 2            # an administrator: anyone


def test_the_mode_of_units_not_finished_changes_within_what_the_task_allows(world, page, tasks):
    made, _done = tasks
    carol, dan = _person(world, "carol"), _person(world, "dan")
    running = _unit(world, made["admin"], user_id=carol, state="running")
    finished = _unit(world, made["admin"], user_id=dan, state="done")
    key = {"key": "test.admin", "version": 1}
    status, data, _raw, _h = _act(world, page, "/admin/client-tasks/mode",
                                  dict(key, unit_ids=[str(running)], mode="background"))
    assert status == 200 and data["changed"] == [str(running)] and _units(world)[running]["mode"] == "background"
    status, data, _raw, _h = _act(world, page, "/admin/client-tasks/mode",
                                  dict(key, unit_ids=[str(running)], mode="blocking"))
    assert status == 200 and _units(world)[running]["mode"] is None          # the task's own mode again
    changes = _audit(world, "client_task_mode_changed")
    assert [c["details"]["mode"] for c in changes] == ["background", "blocking"]
    status, data, _raw, _h = _act(world, page, "/admin/client-tasks/mode",
                                  dict(key, unit_ids=[str(running), str(finished)], mode="background"))
    assert (status, data["code"]) == (409, "finished") and _units(world)[running]["mode"] is None
    status, data, _raw, _h = _act(world, page, "/admin/client-tasks/mode",
                                  {"key": "test.consent", "version": 1, "unit_ids": [str(running)],
                                   "mode": "background"})
    assert (status, data["code"]) == (404, "no_unit")
    assert len(_audit(world, "client_task_mode_changed")) == 2


def test_a_deadline_now_lets_a_consent_task_run_without_asking_and_only_a_consent_task(world, page, tasks):
    made, _done = tasks
    dan, erin = _person(world, "dan"), _person(world, "erin")
    asking = _unit(world, made["consent"], user_id=dan)
    other = _unit(world, made["admin"], user_id=erin)
    status, data, _raw, _h = _act(world, page, "/admin/client-tasks/deadline",
                                  {"key": "test.consent", "version": 1, "unit_ids": [str(asking)]})
    assert status == 200 and data["changed"] == [str(asking)] and _units(world)[asking]["consented_at"] is not None
    with world.factory() as s:
        listed = ct.mine(s, s.get(m.User, dan))
    assert listed[0]["consented_at"] is not None              # the person's app runs it without asking
    deadline = _audit(world, "client_task_deadline_set")
    assert len(deadline) == 1 and deadline[0]["details"]["deadline"] == "now"
    status, data, _raw, _h = _act(world, page, "/admin/client-tasks/deadline",
                                  {"key": "test.admin", "version": 1, "unit_ids": [str(other)]})
    assert (status, data["code"]) == (409, "not_consent_task") and _units(world)[other]["consented_at"] is None


def test_cancelling_a_running_unit_clears_its_lease_and_the_person_is_no_longer_held(world, page, tasks):
    made, _done = tasks
    carol = _person(world, "carol")
    running = _unit(world, made["admin"], user_id=carol, state="running", lease_holder="L" * 20,
                    lease_until=datetime.utcnow() + timedelta(minutes=2))
    status, data, _raw, _h = _act(world, page, "/admin/client-tasks/cancel",
                                  {"key": "test.admin", "version": 1, "unit_ids": [str(running)]})
    assert status == 200 and data["cancelled"] == [str(running)]
    row = _units(world)[running]
    assert row["state"] == "cancelled" and row["lease_holder"] is None and row["lease_until"] is None
    assert data["overview"]["tasks"][0]["counts"]["cancelled"] == 1
    with world.factory() as s:
        listed = ct.mine(s, s.get(m.User, carol))
    assert listed[0]["state"] == "cancelled"                  # finished: the person's app holds no one on it
    assert len(_audit(world, "client_task_cancelled")) == 1
    status, data, _raw, _h = _act(world, page, "/admin/client-tasks/cancel",
                                  {"key": "test.admin", "version": 1, "unit_ids": [str(running)]})
    assert (status, data["code"]) == (409, "finished") and len(_audit(world, "client_task_cancelled")) == 1


# ------------------------------------------------------------------------------------------------- the page

def test_holding_a_unit_that_dropped_after_failing_counts_its_failures_again(world, page, tasks):
    made, _done = tasks
    bob = _person(world, "bob")
    dropped = _unit(world, made["admin"], user_id=bob, state="failed", attempts=3, mode=ct.BACKGROUND,
                    last_error_code="wrap.failed")
    body = {"key": "test.admin", "version": 1, "unit_ids": [str(dropped)], "mode": "blocking"}
    status, data, _raw, _h = _act(world, page, "/admin/client-tasks/mode", body)
    assert status == 200 and data["changed"] == [str(dropped)]
    row = _units(world)[dropped]
    assert (row["mode"], row["attempts"], row["last_error_code"]) == (None, 0, "wrap.failed")


def test_a_unit_started_by_an_administrator_says_so_after_their_account_is_deleted(world, page, tasks):
    made, _done = tasks
    bob = _person(world, "bob")
    _unit(world, made["admin"], user_id=bob)
    _unit(world, made["consent"], user_id=bob)
    with world.factory() as s:
        units = cta.overview(s)["units"]
    assert {(u["key"], u["started_by_administrator"]) for u in units} == {("test.admin", True),
                                                                           ("test.consent", False)}


def test_a_unit_started_at_the_same_moment_by_another_request_is_refused_not_an_error(world, page, tasks,
                                                                                        monkeypatch):
    made, _done = tasks
    bob, carol = _person(world, "bob"), _person(world, "carol")
    there = _unit(world, made["admin"], user_id=bob)

    def write_without_looking(db, task, *, user_id=None, vault_id=None, actor_id=None, now=None):
        row = m.ClientTaskProgress(task_key=task.key, task_version=task.version, user_id=user_id, vault_id=vault_id,
                                   state="pending", trigger_actor_id=actor_id, created_at=now, updated_at=now)
        db.add(row)
        db.flush()
        return row

    # The other request's row lands between this one's look and its write.
    monkeypatch.setattr(cta, "_existing", lambda db, task, user_id, vault_id: None)
    monkeypatch.setattr(ct, "start_unit", write_without_looking)
    body = {"key": "test.admin", "version": 1, "units": [{"user_id": str(carol)}, {"user_id": str(bob)}]}
    status, data, _raw, _h = _act(world, page, "/admin/client-tasks/start", body)
    assert (status, data["code"]) == (409, "started_meanwhile")
    assert list(_units(world)) == [there] and _audit(world, "client_task_started") == []


def test_an_administrator_reads_what_a_change_does_to_other_people_and_never_your(world, tasks):
    """The page said "Your notes are being changed so that only you can read them." to an administrator. Mutations: the
    line the person reads is given again, and a task of the catalog without a line for administrators: each caught."""
    with world.factory() as s:
        says = {t["key"]: t["says"] for t in cta.overview(s)["tasks"]}
    assert says == {key: f"The tests' change {key}." for key in ("test.admin", "test.consent", "test.vault")}


def test_every_change_of_the_catalog_has_a_line_for_administrators():
    for task in ct.CATALOG:
        assert task.tells_admins and not re.search(r"\byours?\b|\byou\b", task.tells_admins, re.I), task.key


def test_the_page_reads_at_most_its_limit_of_units_and_says_so(world, page, tasks, monkeypatch):
    made, _done = tasks
    for name in ("bob", "carol", "dan"):
        _unit(world, made["admin"], user_id=_person(world, name))
    monkeypatch.setattr(cta, "MAX_OVERVIEW_UNITS", 3)
    with world.factory() as s:
        whole = cta.overview(s)
    monkeypatch.setattr(cta, "MAX_OVERVIEW_UNITS", 2)
    asked = []
    with world.factory() as s:
        def seen(_conn, _cursor, statement, parameters, _context, _many):
            if m.ClientTaskProgress.__tablename__ in statement:
                asked.append((statement, parameters))
        sa.event.listen(s.get_bind(), "before_cursor_execute", seen)
        try:
            cut = cta.overview(s)
        finally:
            sa.event.remove(s.get_bind(), "before_cursor_execute", seen)
    assert (len(whole["units"]), whole["truncated"]) == (3, False)
    assert (len(cut["units"]), cut["truncated"], cut["max_units"]) == (2, True, 2)
    # The database is asked for one more than the limit, not for every unit.
    [(_statement, parameters)] = [a for a in asked if "LIMIT" in a[0].upper()]
    assert 3 in tuple(parameters)


class Ticking:
    """A clock for the overview's time budget that the done checks move on: each check takes ``step`` seconds."""

    def __init__(self, step):
        self.now, self.step, self.checked = 100.0, step, []

    def __call__(self):
        return self.now


def test_the_done_checks_of_the_overview_stop_at_their_time_budget_and_say_how_many_were_not_checked(world, tasks,
                                                                                                    monkeypatch):
    """The overview asks each unit's done check in turn, within MAX_DONE_CHECK_SECONDS in all: once spent, the units
    left keep the state their apps reported, a reported "done" counted as pending as a check that fails is, and the
    answer says how many (``unchecked``) and marks each (``checked``), as the export does. The clock is the test's:
    nothing sleeps."""
    made, _done = tasks
    clock = Ticking(step=2.0)

    def check(db, user_id=None, vault_id=None):
        clock.checked.append(user_id)
        clock.now += clock.step
        return True
    task = dataclasses.replace(made["admin"], derive_done=check)
    monkeypatch.setattr(ct, "CATALOG", (task,) + tuple(t for t in ct.CATALOG if t is not made["admin"]))
    people = [_person(world, name) for name in ("bob", "carol", "dan", "eve")]
    for uid in people:
        _unit(world, task, user_id=uid, state="done")
    monkeypatch.setattr(cta, "MAX_DONE_CHECK_SECONDS", 5.0)
    with world.factory() as s:
        out = cta.overview(s, clock=clock)
    # Checked at 0, 2 and 4 seconds into the budget; the fourth comes at 6, past it.
    assert len(clock.checked) == 3 and out["unchecked"] == 1
    states = sorted((u["state"], u["checked"]) for u in out["units"])
    assert states == [("done", True), ("done", True), ("done", True), ("pending", False)]
    rows = [dict(zip(cta.CSV_COLUMNS, r)) for r in list(csv.reader(io.StringIO(cta.csv_text(out["units"]))))[1:]]
    assert sorted((r["state"], r["reported_state"], r["checked"]) for r in rows) == [
        ("done", "done", "yes"), ("done", "done", "yes"), ("done", "done", "yes"), ("pending", "done", "no")]
    [entry] = [t for t in out["tasks"] if t["key"] == task.key]
    assert (entry["counts"]["done"], entry["counts"]["pending"]) == (3, 1)
    clock = Ticking(step=0.0)
    with world.factory() as s:
        out = cta.overview(s, clock=clock)
    assert out["unchecked"] == 0 and len(clock.checked) == 4


def test_the_page_says_how_many_units_were_not_checked_only_when_there_are_some():
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = (ROOT / "static" / "js" / "client_task_admin.js").read_text(encoding="utf-8")
    start = js.index("\n    function uncheckedLine(") + 1
    lifted = js[start:js.index("\n    }\n", start) + 7]
    script = lifted + "console.log(JSON.stringify([0, 1, 3, undefined].map(uncheckedLine)));"
    done = subprocess.run([node, "-e", script], capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == [
        None, "1 unit was not checked in time: its state is as its app reported it.",
        "3 units were not checked in time: their state is as their apps reported it.", None]
    render = js[js.index("\n    function render()"):]
    assert render.index("uncheckedLine(data.unchecked)") < render.index("for (const task of data.tasks)")


def test_the_page_read_after_an_action_runs_under_the_statement_limit_again(world, page, tasks, monkeypatch):
    from app.api import client_task_admin_router as admin_routes
    made, _done = tasks
    bob = _person(world, "bob")
    running = _unit(world, made["admin"], user_id=bob, state="running")
    limited = []
    monkeypatch.setattr(admin_routes, "limit_statements", lambda db: limited.append(db))
    body = {"key": "test.admin", "version": 1, "unit_ids": [str(running)], "mode": "background"}
    assert _act(world, page, "/admin/client-tasks/mode", body)[0] == 200
    assert len(limited) == 2


def test_the_page_is_hidden_on_the_activity_page_where_the_app_has_no_handler():
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    assert ('<button type="button" class="btn btn-secondary btn-sm act-client-tasks-btn"\n'
            '                                    id="act-client-tasks" hidden>Client tasks</button>') in html
    assert ('<section class="ct-admin" id="client-task-admin" aria-labelledby="ct-admin-title" hidden></section>'
            in html)
    views, admin = html.index("/static/js/client_task_views.js"), html.index("/static/js/client_task_admin.js")
    assert html.index("/static/js/client_tasks.js") < views < admin
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = """
const button = { hidden: true, dataset: {}, addEventListener() {} };
global.document = { readyState: 'complete', getElementById: (id) => (id === 'act-client-tasks' ? button : null),
                    addEventListener() {} };
const out = {};
const shipped = require(process.argv[1]);
out.shipped = shipped.listed().length;
global.apiRequest = () => { out.asked = true; return Promise.resolve({}); };
const admin = require(process.argv[2]);
out.none = button.hidden;
global.ClientTasks = shipped;
admin.showEntry();
out.shippedHidden = button.hidden;
global.ClientTasks = { listed: () => [{ key: 'test.admin', version: 1, routes: [] }] };
admin.showEntry();
out.withHandler = button.hidden;
global.ClientTasks = { listed: () => [] };
admin.showEntry();
out.noneAgain = button.hidden;
admin.open().then(() => { console.log(JSON.stringify(out)); });
"""
    done = subprocess.run([node, "-e", script, str(ROOT / "static" / "js" / "client_tasks.js"),
                           str(ROOT / "static" / "js" / "client_task_admin.js")],
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    out = json.loads(done.stdout.strip().splitlines()[-1])
    assert out == {"shipped": 1, "none": True, "shippedHidden": False, "withHandler": False, "noneAgain": True}
