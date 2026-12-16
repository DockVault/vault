"""The person's app and its changes in the browser: the list, the lease and the reports (app/api/client_tasks_router.py,
app/core/client_tasks.py), offline on SQLite.

The catalog ships empty, so each test registers its own tasks (the ``catalog`` fixture). The lease taken by two apps
at once on a real PostgreSQL is in tests/test_client_tasks_pg.py: SQLite runs one writer at a time and hides it.
"""
import dataclasses
import json
import uuid
from datetime import datetime, timedelta

import pytest
from fastapi import HTTPException

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, _rows, _vault, world  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.api import client_tasks_router as routes  # noqa: E402
from app.core import client_tasks as ct, surfaces  # noqa: E402
from app.core import models as m  # noqa: E402
from _route_walk import served_routes  # noqa: E402

pytestmark = pytest.mark.unit

T0 = datetime(2026, 12, 1, 9, 0, 0)


class Stored:
    """What ``derive_done`` reads: whether the stored data says a unit is done, and the calls it answered."""

    def __init__(self):
        self.done = False
        self.calls = []

    def __call__(self, db, user_id=None, vault_id=None):
        self.calls.append((user_id, vault_id))
        return self.done


def _task(key, scope, mode, stored):
    return ct.ClientTask(key=key, version=1, trigger=ct.PRODUCT, mode=mode, scope=scope, needs=(ct.UNLOCKED_KEY,),
                         access_before_done=ct.OLD_WAY, steps=(ct.TaskStep("rewrap", ("PUT /test/rewrap",)),),
                         audit=("client_task_completed",), derive_done=stored)


@pytest.fixture
def catalog(monkeypatch):
    """Three tasks of the tests' own, one per scope: the catalog for the test, never a setting or a flag."""
    stored = Stored()
    tasks = {
        "user": _task("test.mine", ct.SCOPE_USER, ct.BLOCKING, stored),
        "vault": _task("test.vault", ct.SCOPE_VAULT, ct.BACKGROUND, stored),
        "in-vault": _task("test.in-vault", ct.SCOPE_USER_IN_VAULT, ct.BLOCKING, stored),
    }
    monkeypatch.setattr(ct, "CATALOG", tuple(tasks.values()))
    return tasks, stored


class Clock:
    def __init__(self, monkeypatch):
        self.now = T0
        monkeypatch.setattr(ct, "_now", lambda now=None: now or self.now)


@pytest.fixture
def clock(monkeypatch):
    return Clock(monkeypatch)


def _user(s, uid, temp=False):
    user = s.get(m.User, uid)
    if temp:
        user._is_temp_session = True
    return user


def _member(w, vault, uid, **permissions):
    with w.engine.begin() as c:
        c.execute(w.md.tables["vault_members"].insert().values(vault_id=vault, user_id=uid, read_permission=True,
                                                               **permissions))


def _start(w, task, **unit):
    with w.factory() as s:
        row = ct.start_unit(s, task, **unit)
        s.commit()
        return row.id


def _body(answer):
    """A route's answer as JSON: a dict, or a refusal's JSONResponse."""
    if isinstance(answer, dict):
        return 200, answer
    return answer.status_code, json.loads(answer.body)


# A step that carries a generation carries the vault's key epoch too: 1 (a new vault's) unless the test says, and
# key_epoch=None sends none.
_EPOCH = object()


def _lease(w, uid, pid, lease=None, generation=None, temp=False, key_epoch=_EPOCH):
    if key_epoch is _EPOCH:
        key_epoch = 1 if generation is not None else None
    with w.factory() as s:
        return _body(routes.take_client_task_lease(
            pid, routes.LeaseRequest(lease=lease, generation=generation, key_epoch=key_epoch),
            current_user=_user(s, uid, temp), db=s))


def _report(w, uid, pid, lease, state, temp=False, **more):
    if "generation" in more and "key_epoch" not in more:
        more["key_epoch"] = 1
    with w.factory() as s:
        return _body(routes.report_client_task_progress(
            pid, routes.ProgressReport(lease=lease, state=state, **more), current_user=_user(s, uid, temp), db=s))


def _mine(w, uid, temp=False):
    with w.factory() as s:
        return routes.my_client_tasks(current_user=_user(s, uid, temp), db=s)["tasks"]


def _row(w, pid):
    return _rows(w, "client_task_progress", id=pid)[0]


def _audit(w, action):
    return [r for r in _rows(w, "audit_logs") if r["action"] == action]


def _alerts(w):
    return [r for r in _rows(w, "security_alerts") if r["event_type"] == "client_task_failing"]


# ----------------------------------------------------------------------------------------------------- the routes


def test_the_three_routes_are_served_for_a_person_and_listed_last_in_the_surfaces():
    served = {(method, path) for path, route in served_routes(api.app.routes)
              for method in getattr(route, "methods", None) or ()}
    mine = [("GET", "/client-tasks/mine"), ("POST", "/client-tasks/{progress_id}/lease"),
            ("POST", "/client-tasks/{progress_id}/progress")]
    assert set(mine) <= served
    listed = list(surfaces.ROUTES)
    at = listed.index("GET /client-tasks/mine")
    assert listed[at:at + 3] == [f"{method} {path}" for method, path in mine]
    assert all(route.startswith(("GET /admin/client-tasks", "POST /admin/client-tasks/"))
               for route in listed[at + 3:])
    assert {surfaces.ROUTES[f"{method} {path}"] for method, path in mine} == {surfaces.USER}


# ------------------------------------------------------------------------------------------------------- the list


def test_the_list_holds_the_persons_units_and_those_of_their_vaults_and_never_a_lease_id(world, catalog, clock):
    tasks, _ = catalog
    ada, bob = _person(world, "ada"), _person(world, "bob")
    owned, joined, other = _vault(world, ada, "a"), _vault(world, bob, "b"), _vault(world, bob, "c")
    _member(world, joined, ada, manage_permission=True)
    mine = {_start(world, tasks["user"], user_id=ada), _start(world, tasks["vault"], vault_id=owned),
            _start(world, tasks["vault"], vault_id=joined),
            _start(world, tasks["in-vault"], user_id=ada, vault_id=owned)}
    others = {_start(world, tasks["user"], user_id=bob), _start(world, tasks["vault"], vault_id=other),
              _start(world, tasks["in-vault"], user_id=bob, vault_id=joined)}
    listed = _mine(world, ada)
    assert {uuid.UUID(t["id"]) for t in listed} == mine
    assert not {uuid.UUID(t["id"]) for t in listed} & others
    vault_unit = next(t for t in listed if t["scope"] == ct.SCOPE_VAULT)
    assert vault_unit["generation"] == 1 and vault_unit["mode"] == ct.BACKGROUND and vault_unit["state"] == "pending"
    status, taken = _lease(world, ada, uuid.UUID(vault_unit["id"]), generation=1)
    assert status == 200
    assert taken["lease"] not in json.dumps(_mine(world, ada)) and taken["lease"] not in json.dumps(_mine(world, bob))


def test_the_list_carries_what_the_person_reads_of_each_task(world, catalog, clock, monkeypatch):
    tasks, _ = catalog
    worded = dataclasses.replace(tasks["user"], says="DockVault adds a newer kind of key to your account.",
                                 why="Newer versions of DockVault read it.", meanwhile="Everything keeps working.")
    monkeypatch.setattr(ct, "CATALOG", (worded, tasks["vault"]))
    ada = _person(world, "ada")
    owned = _vault(world, ada, "a")
    _start(world, worded, user_id=ada)
    _start(world, tasks["vault"], vault_id=owned)
    texts = {t["key"]: t["text"] for t in _mine(world, ada)}
    assert texts == {"test.mine": {"says": "DockVault adds a newer kind of key to your account.",
                                   "why": "Newer versions of DockVault read it.",
                                   "meanwhile": "Everything keeps working."},
                     "test.vault": {"says": "", "why": "", "meanwhile": ""}}


def test_only_the_owner_and_the_managers_run_a_vaults_unit(world, catalog, clock):
    tasks, _ = catalog
    owner, reader, writer, manager = (_person(world, n) for n in ("owner", "reader", "writer", "manager"))
    vault = _vault(world, owner, "v")
    _member(world, vault, reader)
    _member(world, vault, writer, write_permission=True, delete_permission=True)
    _member(world, vault, manager, manage_permission=True)
    pid = _start(world, tasks["vault"], vault_id=vault)
    for uid in (reader, writer):
        assert _mine(world, uid) == []
        with pytest.raises(HTTPException) as refused:
            _lease(world, uid, pid, generation=1)
        assert refused.value.status_code == 404
    for uid in (owner, manager):
        assert [t["id"] for t in _mine(world, uid)] == [str(pid)]
    assert _lease(world, manager, pid, generation=1)[0] == 200
    assert _row(world, pid)["lease_holder"] is not None


def test_only_direct_members_count_access_through_a_group_does_not(world, catalog, clock, monkeypatch):
    """A person who reaches a vault only through a group (vault_group_access, even with write access and as the
    group's manager) is not a member of it for client tasks: their unit in the vault is neither listed nor run, an
    administrator cannot start one for them there, and the vault's own unit is not theirs to run. Made a direct
    member, the same person lists and runs their unit."""
    from app.core import client_task_admin as cta
    tasks, _ = catalog
    owner, gus = _person(world, "owner"), _person(world, "gus")
    vault = _vault(world, owner, "v")
    group = _insert(world, "groups", name="Team")
    _insert(world, "user_groups", user_id=gus, group_id=group, group_role="manager")
    _insert(world, "vault_group_access", vault_id=vault, group_id=group, permission="write")
    with world.factory() as s:
        assert {v for (v,) in s.execute(ct._my_vault_ids(gus))} == set()
        assert {v for (v,) in s.execute(ct._my_vault_ids(gus, managed=True))} == set()
    mine = _start(world, tasks["in-vault"], user_id=gus, vault_id=vault)
    vaults = _start(world, tasks["vault"], vault_id=vault)
    assert _mine(world, gus) == []
    for pid, generation in ((mine, None), (vaults, 1)):
        with pytest.raises(HTTPException) as refused:
            _lease(world, gus, pid, generation=generation)
        assert refused.value.status_code == 404
    admin_task = dataclasses.replace(tasks["in-vault"], key="test.admin-in-vault", trigger=ct.ADMIN)
    monkeypatch.setattr(ct, "CATALOG", ct.CATALOG + (admin_task,))
    with world.factory() as s:
        with pytest.raises(cta.Refused) as refused:
            cta.start(s, None, key="test.admin-in-vault", version=1,
                      units=[{"user_id": str(gus), "vault_id": str(vault)}])
        assert (refused.value.status, refused.value.code) == (400, "not_member")
    _member(world, vault, gus, write_permission=True)
    assert [t["id"] for t in _mine(world, gus)] == [str(mine)]
    assert _lease(world, gus, mine)[0] == 200


def test_a_vault_task_may_narrow_who_runs_its_unit_and_a_rule_that_fails_lets_no_one(world, catalog, clock,
                                                                                    monkeypatch):
    tasks, _ = catalog
    owner, manager = _person(world, "owner"), _person(world, "manager")
    vault = _vault(world, owner, "v")
    _member(world, vault, manager, manage_permission=True)
    rule = {"broken": False}

    def owner_only(db, user, vault_id):
        if rule["broken"]:
            raise RuntimeError("the rule cannot answer")
        return user.id == owner

    narrowed = dataclasses.replace(tasks["vault"], may_run=owner_only)
    monkeypatch.setattr(ct, "CATALOG", (tasks["user"], narrowed, tasks["in-vault"]))
    pid = _start(world, narrowed, vault_id=vault)
    assert _mine(world, manager) == []
    with pytest.raises(HTTPException):
        _lease(world, manager, pid, generation=1)
    assert [t["id"] for t in _mine(world, owner)] == [str(pid)]
    rule["broken"] = True
    assert _mine(world, owner) == []
    with pytest.raises(HTTPException):
        _lease(world, owner, pid, generation=1)


def test_a_unit_in_a_vault_leaves_the_list_and_its_turn_when_the_vault_is_no_longer_theirs(world, catalog, clock):
    tasks, _ = catalog
    ada, bob = _person(world, "ada"), _person(world, "bob")
    vault = _vault(world, bob, "b")
    _member(world, vault, ada)
    pid = _start(world, tasks["in-vault"], user_id=ada, vault_id=vault)
    assert [t["id"] for t in _mine(world, ada)] == [str(pid)]
    with world.engine.begin() as c:
        c.execute(world.md.tables["vault_members"].delete())
    assert _mine(world, ada) == []
    with pytest.raises(HTTPException) as refused:
        _lease(world, ada, pid)
    assert refused.value.status_code == 404


def test_a_member_of_a_vault_switched_off_no_longer_lists_or_runs_its_units(world, catalog, clock):
    tasks, _ = catalog
    ada, bob = _person(world, "ada"), _person(world, "bob")
    vault = _vault(world, bob, "b")
    _member(world, vault, ada)
    pid = _start(world, tasks["in-vault"], user_id=ada, vault_id=vault)
    assert [t["id"] for t in _mine(world, ada)] == [str(pid)]
    vaults = world.md.tables["vaults"]
    with world.engine.begin() as c:
        c.execute(vaults.update().where(vaults.c.id == vault).values(is_active=False))
    assert _mine(world, ada) == []
    with pytest.raises(HTTPException) as refused:
        _lease(world, ada, pid)
    assert refused.value.status_code == 404


def test_a_finished_unit_stays_listed_for_a_day_and_a_task_this_server_does_not_know_is_not_listed(
        world, catalog, clock):
    tasks, stored = catalog
    ada = _person(world, "ada")
    pid = _start(world, tasks["user"], user_id=ada)
    _insert(world, "client_task_progress", task_key="test.gone", task_version=1, user_id=ada, state="pending",
            created_at=T0, updated_at=T0)
    status, taken = _lease(world, ada, pid)
    stored.done = True
    assert _report(world, ada, pid, taken["lease"], "done")[0] == 200
    clock.now = T0 + timedelta(hours=23)
    assert [(t["id"], t["state"]) for t in _mine(world, ada)] == [(str(pid), "done")]
    clock.now = T0 + timedelta(hours=25)
    assert _mine(world, ada) == []


# ------------------------------------------------------------------------------------------------------ the lease


def test_one_app_at_a_time_holds_a_units_lease_and_renews_it_with_its_id(world, catalog, clock):
    tasks, _ = catalog
    ada = _person(world, "ada")
    pid = _start(world, tasks["user"], user_id=ada)
    status, first = _lease(world, ada, pid)
    assert status == 200 and first["lease_seconds"] == ct.LEASE_SECONDS
    status, second = _lease(world, ada, pid)
    assert (status, second["code"]) == (409, "lease_held")
    status, made_up = _lease(world, ada, pid, lease="x" * 32)
    assert (status, made_up["code"]) == (409, "lease_lost")
    clock.now = T0 + timedelta(seconds=60)
    status, renewed = _lease(world, ada, pid, lease=first["lease"])
    assert status == 200 and renewed["lease"] == first["lease"]
    assert _row(world, pid)["lease_until"] == T0 + timedelta(seconds=60 + ct.LEASE_SECONDS)
    assert _row(world, pid)["lease_holder"] == first["lease"]


def test_a_lease_that_ran_out_is_taken_by_the_next_app_and_the_first_one_has_lost_it(world, catalog, clock):
    tasks, _ = catalog
    ada = _person(world, "ada")
    pid = _start(world, tasks["user"], user_id=ada)
    first = _lease(world, ada, pid)[1]["lease"]
    clock.now = T0 + timedelta(seconds=ct.LEASE_SECONDS)
    status, second = _lease(world, ada, pid)
    assert status == 200 and second["lease"] != first
    status, lost = _report(world, ada, pid, first, "running", items_done=3)
    assert (status, lost["code"]) == (409, "lease_lost")
    status, renewed = _lease(world, ada, pid, lease=first)
    assert (status, renewed["code"]) == (409, "lease_lost")
    assert _row(world, pid)["items_done"] == 0 and _row(world, pid)["lease_holder"] == second["lease"]
    clock.now = T0 + timedelta(seconds=2 * ct.LEASE_SECONDS + 1)
    status, ran_out = _report(world, ada, pid, second["lease"], "running", items_done=3)
    assert (status, ran_out["code"]) == (409, "lease_lost")
    status, made_up = _lease(world, ada, pid, lease="z" * 32)
    assert (status, made_up["code"]) == (409, "lease_lost")
    status, renewed = _lease(world, ada, pid, lease=second["lease"])
    assert status == 200 and renewed["lease"] == second["lease"]
    status, freed = _lease(world, ada, pid, lease="y" * 32)
    assert (status, freed["code"]) == (409, "lease_lost")


def test_a_vault_step_on_an_older_team_generation_is_refused_even_while_it_holds_the_lease(world, catalog, clock):
    tasks, _ = catalog
    ada = _person(world, "ada")
    vault = _vault(world, ada, "a")
    pid = _start(world, tasks["vault"], vault_id=vault)
    status, none = _lease(world, ada, pid)
    assert (status, none["code"]) == (400, "generation_required")
    lease = _lease(world, ada, pid, generation=1)[1]["lease"]
    with world.engine.begin() as c:
        vaults = world.md.tables["vaults"]
        c.execute(vaults.update().where(vaults.c.id == vault).values(team_key_version=2))
    status, old = _report(world, ada, pid, lease, "running", items_done=4, generation=1)
    assert (status, old["code"], old["generation"]) == (409, "generation_old", 2)
    assert _row(world, pid)["items_done"] == 0
    status, old = _lease(world, ada, pid, lease=lease, generation=1)
    assert (status, old["code"]) == (409, "generation_old")
    clock.now = T0 + timedelta(seconds=ct.LEASE_SECONDS)
    status, old = _lease(world, ada, pid, generation=1)
    assert (status, old["code"]) == (409, "generation_old")
    status, ahead = _lease(world, ada, pid, generation=3)
    assert (status, ahead["code"]) == (409, "generation_unknown")
    status, current = _lease(world, ada, pid, generation=2)
    assert status == 200
    assert _report(world, ada, pid, current["lease"], "running", items_done=4, generation=2)[0] == 200
    assert _row(world, pid)["items_done"] == 4
    assert _mine(world, ada)[0]["generation"] == 2


def test_a_vault_step_on_an_older_key_epoch_is_refused_and_one_without_an_epoch_never_matches(world, catalog,
                                                                                                clock):
    """The fence holds the vault's data-key epoch (vaults.dek_version, which a member's removal moves) beside its team
    generation, in the same statement: a step that began before a re-key is refused even while it holds the lease,
    and a step that carries no epoch is refused as an old one, never taken as a match. The answer carries both."""
    tasks, _ = catalog
    ada = _person(world, "ada")
    vault = _vault(world, ada, "a")
    pid = _start(world, tasks["vault"], vault_id=vault)
    [listed] = _mine(world, ada)
    assert (listed["generation"], listed["key_epoch"]) == (1, 1)
    status, none = _lease(world, ada, pid, generation=1, key_epoch=None)
    assert (status, none["code"], none["generation"], none["key_epoch"]) == (409, "generation_old", 1, 1)
    assert _row(world, pid)["lease_holder"] is None
    lease = _lease(world, ada, pid, generation=1, key_epoch=1)[1]["lease"]
    status, none = _report(world, ada, pid, lease, "running", items_done=2, generation=1, key_epoch=None)
    assert (status, none["code"]) == (409, "generation_old") and _row(world, pid)["items_done"] == 0
    with world.engine.begin() as c:
        vaults = world.md.tables["vaults"]
        c.execute(vaults.update().where(vaults.c.id == vault).values(dek_version=2))
    status, old = _report(world, ada, pid, lease, "running", items_done=4, generation=1, key_epoch=1)
    assert (status, old["code"], old["generation"], old["key_epoch"]) == (409, "generation_old", 1, 2)
    assert _row(world, pid)["items_done"] == 0
    status, ahead = _lease(world, ada, pid, lease=lease, generation=1, key_epoch=3)
    assert (status, ahead["code"]) == (409, "generation_unknown")
    status, current = _lease(world, ada, pid, lease=lease, generation=1, key_epoch=2)
    assert status == 200
    assert _report(world, ada, pid, current["lease"], "running", items_done=4, generation=1, key_epoch=2)[0] == 200
    assert _row(world, pid)["items_done"] == 4
    assert _mine(world, ada)[0]["key_epoch"] == 2
    # A person's own unit carries neither.
    mine = _start(world, tasks["user"], user_id=ada)
    assert _lease(world, ada, mine)[0] == 200
    assert [t["key_epoch"] for t in _mine(world, ada) if t["id"] == str(mine)] == [None]


def test_a_finished_unit_gives_no_lease(world, catalog, clock):
    tasks, stored = catalog
    ada = _person(world, "ada")
    pid = _start(world, tasks["user"], user_id=ada)
    stored.done = True
    assert _report(world, ada, pid, _lease(world, ada, pid)[1]["lease"], "done")[0] == 200
    status, finished = _lease(world, ada, pid)
    assert (status, finished["code"]) == (409, "finished")


# ------------------------------------------------------------------------------------------------------ "done"


def test_a_done_the_stored_data_does_not_bear_out_is_set_aside_and_recorded_with_counts_only(world, catalog, clock):
    tasks, stored = catalog
    ada = _person(world, "ada")
    pid = _start(world, tasks["user"], user_id=ada)
    lease = _lease(world, ada, pid)[1]["lease"]
    assert _report(world, ada, pid, lease, "running", items_done=6)[1]["task"]["state"] == "running"
    status, answer = _report(world, ada, pid, lease, "done", items_done=7, items_total=9, cursor={"at": 7})
    assert status == 200 and answer["mismatch"] is True and answer["task"]["state"] == "failed"
    assert stored.calls == [(ada, None)]
    row = _row(world, pid)
    assert (row["state"], row["completed_at"], row["lease_holder"], row["lease_until"]) == ("failed", None, None, None)
    assert (row["attempts"], row["last_error_code"]) == (1, ct.MISMATCH_CODE)
    [mismatch] = _audit(world, "client_task_progress_mismatch")
    assert set(mismatch["details"]) <= {"key", "version", "vault_id", "count", "total"}
    assert (mismatch["details"]["count"], mismatch["details"]["total"]) == (7, 9)
    assert not _audit(world, "client_task_completed")
    stored.done = True
    lease = _lease(world, ada, pid)[1]["lease"]
    status, answer = _report(world, ada, pid, lease, "done", items_done=9)
    assert status == 200 and answer["mismatch"] is False and answer["task"]["state"] == "done"
    row = _row(world, pid)
    assert row["state"] == "done" and row["completed_at"] == T0 and row["lease_holder"] is None
    assert len(_audit(world, "client_task_completed")) == 1


def test_a_done_check_that_fails_is_a_mismatch_not_an_error_and_counts_toward_the_background(world, catalog,
                                                                                               clock, caplog,
                                                                                               monkeypatch):
    """The task's own done check raising (a bug, a table it reads gone): the report is set aside as a failure with its
    own code, logged once with the task's key, never a 500 that rolls the report back; three in a row move a blocking
    task to the background, as three set-aside "done"s do."""
    tasks, stored = catalog

    def broken(db, user_id=None, vault_id=None):
        raise RuntimeError("the done check could not read its rows")
    task = dataclasses.replace(tasks["user"], derive_done=broken)
    monkeypatch.setattr(ct, "CATALOG", tuple(task if t is tasks["user"] else t for t in ct.CATALOG))
    ada = _person(world, "ada")
    pid = _start(world, task, user_id=ada)
    for attempt in (1, 2, 3):
        lease = _lease(world, ada, pid)[1]["lease"]
        with caplog.at_level("ERROR", logger=ct.__name__):
            status, answer = _report(world, ada, pid, lease, "done", items_done=attempt)
        assert status == 200 and answer["mismatch"] is True and answer["task"]["state"] == "failed", answer
        row = _row(world, pid)
        assert (row["attempts"], row["last_error_code"]) == (attempt, ct.DONE_CHECK_FAILED_CODE)
    assert answer["dropped_to_background"] is True and _row(world, pid)["mode"] == ct.BACKGROUND
    assert len(_audit(world, "client_task_progress_mismatch")) == 3 and not _audit(world, "client_task_completed")
    logged = [r for r in caplog.records if "test.mine" in r.getMessage()]
    assert len(logged) == 3 and all("could not read its rows" not in r.getMessage() for r in logged)


def test_an_app_reports_only_its_own_states_and_well_formed_values(world, catalog, clock):
    tasks, _ = catalog
    ada = _person(world, "ada")
    pid = _start(world, tasks["user"], user_id=ada)
    lease = _lease(world, ada, pid)[1]["lease"]
    for state, more in (("skipped", {}), ("cancelled", {}), ("pending", {}), ("failed", {}),
                        ("failed", {"error_code": "Not A Code"}), ("running", {"items_done": -1}),
                        ("running", {"cursor": {"x": "y" * ct.MAX_CURSOR_BYTES}}),
                        ("running", {"client_version": "0.38.0 (beta)"})):
        status, refused = _report(world, ada, pid, lease, state, **more)
        assert (status, refused["code"]) == (400, "invalid"), (state, more)
    assert _row(world, pid)["state"] == "pending"
    assert _report(world, ada, pid, lease, "running", items_done=2, cursor={"at": 2}, client_version="0.38.0")[0] == 200
    row = _row(world, pid)
    assert (row["state"], row["items_done"], row["cursor"], row["client_version"]) == ("running", 2, {"at": 2},
                                                                                       "0.38.0")


# ----------------------------------------------------------------------------------------- failures in a row


def _fail(w, uid, pid, code="wrap.failed"):
    lease = _lease(w, uid, pid)[1]["lease"]
    return _report(w, uid, pid, lease, "failed", error_code=code)


def test_three_failures_in_a_row_move_a_blocking_task_to_the_background_with_one_alert(world, catalog, clock):
    tasks, _ = catalog
    ada = _person(world, "ada")
    pid = _start(world, tasks["user"], user_id=ada)
    for attempt in (1, 2):
        status, answer = _fail(world, ada, pid)
        assert status == 200 and answer["dropped_to_background"] is False
        assert answer["task"]["mode"] == ct.BLOCKING and _row(world, pid)["attempts"] == attempt
    assert not _alerts(world) and not _audit(world, "client_task_dropped_to_background")
    status, answer = _fail(world, ada, pid)
    assert answer["dropped_to_background"] is True and answer["task"]["mode"] == ct.BACKGROUND
    row = _row(world, pid)
    assert (row["mode"], row["attempts"], row["last_error_code"], row["state"]) == (ct.BACKGROUND, 3, "wrap.failed",
                                                                                    "failed")
    [alert] = _alerts(world)
    assert alert["severity"] == "warning" and alert["user_id"] == ada
    [dropped] = _audit(world, "client_task_dropped_to_background")
    assert dropped["details"]["attempts"] == 3
    status, answer = _fail(world, ada, pid)
    assert answer["dropped_to_background"] is False and _row(world, pid)["attempts"] == 4
    assert len(_alerts(world)) == 1 and len(_audit(world, "client_task_dropped_to_background")) == 1


def test_a_success_sets_the_failures_back_so_only_three_in_a_row_count(world, catalog, clock):
    tasks, _ = catalog
    ada = _person(world, "ada")
    pid = _start(world, tasks["user"], user_id=ada)
    _fail(world, ada, pid)
    _fail(world, ada, pid)
    lease = _lease(world, ada, pid)[1]["lease"]
    assert _report(world, ada, pid, lease, "running", items_done=1)[0] == 200
    assert _row(world, pid)["attempts"] == 0
    assert _report(world, ada, pid, lease, "running", items_done=1)[0] == 200
    assert _report(world, ada, pid, lease, "failed", error_code="wrap.failed")[0] == 200
    _fail(world, ada, pid)
    assert _row(world, pid)["mode"] is None and not _alerts(world)
    assert _fail(world, ada, pid)[1]["dropped_to_background"] is True


def test_a_done_set_aside_three_times_in_a_row_moves_a_blocking_task_to_the_background(world, catalog, clock):
    tasks, stored = catalog
    ada = _person(world, "ada")
    pid = _start(world, tasks["user"], user_id=ada)
    for attempt in (1, 2, 3):
        lease = _lease(world, ada, pid)[1]["lease"]
        status, answer = _report(world, ada, pid, lease, "done", items_done=attempt)
        assert status == 200 and answer["mismatch"] is True and _row(world, pid)["attempts"] == attempt
        assert answer["dropped_to_background"] is (attempt == 3)
    row = _row(world, pid)
    assert (row["mode"], row["state"], row["last_error_code"]) == (ct.BACKGROUND, "failed", ct.MISMATCH_CODE)
    assert len(_alerts(world)) == 1 and len(_audit(world, "client_task_dropped_to_background")) == 1
    assert len(_audit(world, "client_task_progress_mismatch")) == 3


def test_the_failures_go_back_only_when_work_under_way_moves_the_items_forward(world, catalog, clock):
    tasks, stored = catalog
    ada = _person(world, "ada")
    pid = _start(world, tasks["user"], user_id=ada)
    lease = _lease(world, ada, pid)[1]["lease"]
    assert _report(world, ada, pid, lease, "running", items_done=2)[0] == 200
    assert _report(world, ada, pid, lease, "failed", error_code="wrap.failed")[0] == 200
    _fail(world, ada, pid)
    lease = _lease(world, ada, pid)[1]["lease"]
    # The same count again, and a smaller one, are not a success; the smaller one is not kept either.
    assert _report(world, ada, pid, lease, "running", items_done=2)[0] == 200
    assert _report(world, ada, pid, lease, "running", items_done=1)[0] == 200
    assert (_row(world, pid)["attempts"], _row(world, pid)["items_done"]) == (2, 2)
    # A "done" with more items that the stored data sets aside is a failure, not a success.
    status, answer = _report(world, ada, pid, lease, "done", items_done=5)
    assert answer["mismatch"] is True and answer["dropped_to_background"] is True
    assert (_row(world, pid)["attempts"], _row(world, pid)["items_done"]) == (3, 5)


def test_a_person_who_cannot_unlock_moves_a_blocking_task_to_the_background_without_an_alert(world, catalog,
                                                                                            clock):
    tasks, _ = catalog
    ada = _person(world, "ada")
    pid = _start(world, tasks["user"], user_id=ada)
    lease = _lease(world, ada, pid)[1]["lease"]
    for code in ("needs.online", "wrap.failed", "needs.unlocked", "Needs.Unlocked-Key"):
        status, refused = _report(world, ada, pid, lease, "waiting", error_code=code)
        assert (status, refused["code"]) == (400, "invalid"), code
    assert _row(world, pid)["mode"] is None and _row(world, pid)["last_error_code"] is None
    status, answer = _report(world, ada, pid, lease, "waiting", error_code="needs.unlocked-key")
    assert status == 200 and answer["cannot_meet"] is True and answer["dropped_to_background"] is False
    row = _row(world, pid)
    assert (row["state"], row["mode"], row["last_error_code"], row["lease_holder"], row["attempts"]) == (
        "waiting", ct.BACKGROUND, "needs.unlocked-key", None, 0)
    [dropped] = _audit(world, "client_task_dropped_to_background")
    assert dropped["details"]["reason"] == "needs.unlocked-key" and not _alerts(world)
    [listed] = _mine(world, ada)
    assert (listed["mode"], listed["last_error_code"]) == (ct.BACKGROUND, "needs.unlocked-key")
    # A plain "waiting" carries no code and changes no mode.
    other = _start(world, tasks["in-vault"], user_id=ada, vault_id=_vault(world, ada, "a"))
    lease = _lease(world, ada, other)[1]["lease"]
    assert _report(world, ada, other, lease, "waiting")[1]["cannot_meet"] is False
    assert (_row(world, other)["mode"], _row(world, other)["last_error_code"]) == (None, None)


def test_a_task_already_in_the_background_raises_nothing_when_it_fails(world, catalog, clock):
    tasks, _ = catalog
    ada = _person(world, "ada")
    vault = _vault(world, ada, "a")
    pid = _start(world, tasks["vault"], vault_id=vault)
    for _ in range(4):
        lease = _lease(world, ada, pid, generation=1)[1]["lease"]
        answer = _report(world, ada, pid, lease, "failed", error_code="x", generation=1)[1]
        assert answer["dropped_to_background"] is False
    assert _row(world, pid)["attempts"] == 4 and _row(world, pid)["mode"] is None and not _alerts(world)


# --------------------------------------------------------------------------------------------------- refusals


def test_another_persons_unit_is_not_found_by_the_lease_or_the_report(world, catalog, clock):
    tasks, _ = catalog
    ada, bob = _person(world, "ada"), _person(world, "bob")
    theirs = _start(world, tasks["user"], user_id=bob)
    their_vault = _start(world, tasks["vault"], vault_id=_vault(world, bob, "b"))
    lease = _lease(world, bob, theirs)[1]["lease"]
    for pid in (theirs, their_vault, uuid.uuid4()):
        with pytest.raises(HTTPException) as refused:
            _lease(world, ada, pid, generation=1)
        assert refused.value.status_code == 404
        with pytest.raises(HTTPException) as refused:
            _report(world, ada, pid, lease, "running", items_done=5, generation=1)
        assert refused.value.status_code == 404
    assert _row(world, theirs)["items_done"] == 0 and _row(world, theirs)["lease_holder"] == lease


def test_a_temporary_credential_is_refused_by_all_three_routes(world, catalog, clock):
    tasks, _ = catalog
    ada = _person(world, "ada")
    pid = _start(world, tasks["user"], user_id=ada)
    lease = _lease(world, ada, pid)[1]["lease"]
    for call in (lambda: _mine(world, ada, temp=True), lambda: _lease(world, ada, pid, lease=lease, temp=True),
                 lambda: _report(world, ada, pid, lease, "running", items_done=1, temp=True)):
        with pytest.raises(HTTPException) as refused:
            call()
        assert refused.value.status_code == 403
    assert _row(world, pid)["items_done"] == 0


def test_a_unit_is_started_once_and_only_for_its_own_scope(world, catalog, clock):
    tasks, _ = catalog
    ada = _person(world, "ada")
    vault = _vault(world, ada, "a")
    assert _start(world, tasks["user"], user_id=ada) == _start(world, tasks["user"], user_id=ada)
    for task, unit in ((tasks["user"], {"vault_id": vault}), (tasks["vault"], {"user_id": ada}),
                       (tasks["in-vault"], {"user_id": ada}), (tasks["user"], {"user_id": ada, "vault_id": vault})):
        with pytest.raises(ValueError):
            _start(world, task, **unit)
