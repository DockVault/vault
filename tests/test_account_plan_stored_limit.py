"""My plan tells an administrator the limit their uploads are held to (GET /account/plan, app/core/account_limits.py
answer), offline on a real database.

The person's own plan answers with the exemption a vault's create and resize hold the request to. On the admin
surface of an on-demand deployment an administrator makes vaults with no storage limit there, but what the vaults
they own store is held by the account's exemption (none on demand), so with stored bytes counted their uploads stop
at their storage limit, while the plan said there was none. Where the request's exemption is not the account's own,
the answer now adds ``stored_bytes_limit``: the bound _refuse_over_owner_storage applies (null: none).

Held here, against the answers of the release before, captured from its code into
tests/fixtures/account-plan-answers-0.37.0.json: every answer of the host command's limits and of plan_of (GET
/users/{id}/plan), and every person's own plan where the two exemptions agree, is the same byte for byte; the two
answers that differ are the administrator's own plan from outside the administrator networks of a combined deployment
and on the admin surface of an on-demand one, each with that one key added after stored_bytes_counted and nothing
else changed. What it says is the limit the uploads are refused at. Nothing enforced changes.
"""
import json
from pathlib import Path

import pytest

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _host, _insert, _person, _vault, world  # noqa: E402,F401
from test_account_limits_enforcement import _count_stored  # noqa: E402

from app.api import api_server as api  # noqa: E402
from app.core import account_limits as al  # noqa: E402
from app.core import surfaces  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit

GIB = 1024 ** 3
FROZEN = json.loads((Path(__file__).resolve().parent / "fixtures" / "account-plan-answers-0.37.0.json")
                    .read_text(encoding="utf-8"))
# (name, ADMIN_SURFACE, the surface this process serves, whether the request is refused the administration)
PLACES = [("combined-inside", "combined", None, False), ("combined-outside", "combined", None, True),
          ("on-demand-admin", "on_demand", surfaces.ADMIN, False),
          ("on-demand-user", "on_demand", surfaces.USER, False)]
# The person's own plan where the request's exemption is not the account's, and the limit on what is stored it adds.
TOLD = {"counted/on-demand-admin/ada/own": 2 * GIB, "not-counted/on-demand-admin/ada/own": None,
        "counted/combined-outside/ada/own": None, "not-counted/combined-outside/ada/own": None}


def _frozen(key: str) -> str:
    """The answer the release before gave, as the text it was sent as."""
    return json.dumps(FROZEN["answers"][FROZEN["where"][key]])


def _people(w):
    """ada, an administrator with a storage limit of her own (2 GiB), and bob, with the default: a vault each, with
    what it stores, and the space ada set aside for hers."""
    ada, bob = _person(w, "ada", role=m.RoleEnum.ADMIN), _person(w, "bob")
    mine, one = _vault(w, ada, "Mine"), _vault(w, bob, "One")
    users, vaults = w.md.tables["users"], w.md.tables["vaults"]
    with w.engine.begin() as c:
        c.execute(users.update().where(users.c.id == ada).values(storage_quota_bytes=2 * GIB))
        c.execute(vaults.update().where(vaults.c.id == mine).values(total_size_bytes=300))
        c.execute(vaults.update().where(vaults.c.id == one).values(total_size_bytes=700))
    _insert(w, "vault_storage_grants", vault_id=mine, user_id=ada, granted_bytes=GIB)
    return ada, bob, mine


def _at(monkeypatch, place):
    from app.core import admin_access
    _name, mode, declared, outside = place
    monkeypatch.setattr(settings, "admin_surface", mode)
    if declared is not None:
        monkeypatch.setattr(surfaces, "_declared", declared)
    monkeypatch.setattr(admin_access, "request_refused", lambda: outside)


def _answers(w, capsys, monkeypatch, people) -> dict:
    """Every answer, as the text it is sent as: the person's own plan, plan_of and the host command's limits, for
    each person, each place and the switch that counts stored bytes off and on."""
    got = {}
    for counted in (False, True):
        _count_stored(w, on=counted)
        for place in PLACES:
            _at(monkeypatch, place)
            for who, uid in people:
                key = f"{'counted' if counted else 'not-counted'}/{place[0]}/{who}"
                with w.factory() as db:
                    me = db.get(m.User, uid)
                    got[key + "/own"] = json.dumps(run_coroutine(api.account_plan(current_user=me, db=db)))
                    got[key + "/plan_of"] = json.dumps(al.plan_of(db, me))
                capsys.readouterr()
                answer, code, _err = _host(capsys, "limits", "--username", who)
                assert code == 0, answer
                got[key + "/host"] = json.dumps(answer)
    return got


def test_every_answer_is_the_one_before_but_an_administrators_own_plan_where_the_exemptions_differ(
        world, capsys, monkeypatch):
    monkeypatch.setattr(settings, "max_file_size_mb", 10240)     # the value the answers were captured with
    ada, bob, _mine = _people(world)
    got = _answers(world, capsys, monkeypatch, [("ada", ada), ("bob", bob)])
    assert sorted(got) == sorted(FROZEN["where"]), "the same answers are asked as were captured"
    for key, text in got.items():
        if key not in TOLD:
            assert text == _frozen(key), key
            continue
        before = json.loads(_frozen(key))
        expected = {}
        for name, value in before.items():
            expected[name] = value
            if name == "stored_bytes_counted":
                expected["stored_bytes_limit"] = TOLD[key]
        assert text == json.dumps(expected), key


def test_the_limit_my_plan_tells_is_the_one_an_upload_is_refused_at(world, monkeypatch):
    """On the admin surface of an on-demand deployment, with stored bytes counted: the plan says no limit for making
    vaults (as a create there is held to), and the limit on what is stored is the one an upload into ada's vault
    is held to, the byte past it refused."""
    monkeypatch.setattr(settings, "max_file_size_mb", 10240)
    ada, _bob, mine = _people(world)
    _count_stored(world)
    _at(monkeypatch, PLACES[2])
    with world.factory() as db:
        me = db.get(m.User, ada)
        plan = run_coroutine(api.account_plan(current_user=me, db=db))
        assert (plan["exempt"], plan["limits"]["storage_bytes"], plan["limits"]["vaults"]) == (True, None, None)
        assert api._vault_count_limits(db, me).exempt is True, "a create here is not held to the limits"
        assert plan["stored_bytes_counted"] is True and plan["stored_bytes_limit"] == 2 * GIB
        vault = db.get(m.Vault, mine)
        room = plan["stored_bytes_limit"] - plan["use"]["stored_bytes"]
        api._refuse_over_owner_storage(db, vault, room, me)            # up to the limit: taken
        with pytest.raises(api.HTTPException) as refused:
            api._refuse_over_owner_storage(db, vault, room + 1, me)
        assert refused.value.status_code == 413
    # Off, nothing bounds what is stored, and the plan says so.
    _count_stored(world, on=False)
    with world.factory() as db:
        me = db.get(m.User, ada)
        plan = run_coroutine(api.account_plan(current_user=me, db=db))
        assert (plan["stored_bytes_counted"], plan["stored_bytes_limit"]) == (False, None)
        api._refuse_over_owner_storage(db, db.get(m.Vault, mine), 10 * GIB, me)
