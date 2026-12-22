"""Each setting names the step-up a change of it asks for, and the route that writes it asks for exactly that one.

Every registered setting names a fixed step-up (SettingSpec.step_up, a key of
second_factor_actions.FIXED_STEP_UP_ACTIONS) whose policy is the password every time plus any second factor the
account has enrolled: never an action of the step-up matrix, which an administrator can switch off. PUT
/settings/managed/{key} asks for the key of the setting it writes, through a guard made for each key as its module is
imported; each page with a route of its own is guarded there with the key its settings name; and the boot contract
still pairs every fixed step-up with a guard. Offline, with the step-up answering as it does without a receipt.
"""
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from app.api import admin_access_router  # noqa: E402
from app.api import api_server as api  # noqa: E402
from app.api import managed_settings_router as routes  # noqa: E402
from app.api import sign_in_settings_router  # noqa: E402
from app.core import fixed_step_up  # noqa: E402
from app.core import second_factor_actions as acts  # noqa: E402
from app.core import second_factor_policy as pol  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402

pytestmark = pytest.mark.unit

# What a change of each page's settings asked for before the settings named it, and asks for still.
SHIPPED = {"records": "admin.retention.write", "signin": "admin.auth_policy.write",
           "security": "admin.admin_access.write"}
# The keys a page's settings have named since, each only for the group it was made for: each detector's mode
# (app/core/tripwire.py) and the crypto policy (app/core/crypto_policy.py), both on the managed page.
ADDED = {"records": {"admin.detection.write": "tripwire", "admin.crypto_policy.write": "crypto_policy"}}
# Groups whose settings name a step-up of their own, whatever the step-up of the page they are on, and its key.
OWN_STEP_UP_GROUPS = {group: key for keys in ADDED.values() for key, group in keys.items()}
# Pages added since, each with a key of its own that every setting of it names: the Chat page
# (app/core/chat_settings.py), and Accounts & Access (app/core/profile_photo_settings.py, person_card_settings.py).
NEW_PAGES = {"chat": "admin.chat.write", "accounts": "admin.people.write"}
# The route of each page that has one of its own.
OWN_ROUTES = {"signin": sign_in_settings_router, "security": admin_access_router}
# A second fixed step-up, of the same policy, for a throwaway setting of the managed page.
SECOND = "admin.audit_privacy.write"


def test_every_setting_names_a_fixed_step_up_that_asks_for_the_password_every_time():
    specs = reg.all_specs()
    assert len(specs) >= 40
    for spec in specs:
        assert spec.step_up in acts.FIXED_STEP_UP_ACTIONS, spec.key
        assert spec.step_up not in acts.ACTION_KEYS, spec.key
        assert acts.fixed_policy(spec.step_up) == pol.POLICY_PASSWORD_ALWAYS, spec.key


def test_each_page_names_the_step_up_a_change_of_it_asked_for_before():
    """Every setting of a page asks for what the page asked for before, but a group with a key of its own (ADDED)."""
    found = {}
    for spec in reg.all_specs():
        found.setdefault(spec.page, set()).add(spec.step_up)
    expected = {page: {key} | set(ADDED.get(page, {})) for page, key in SHIPPED.items()}
    expected.update({page: {key} for page, key in NEW_PAGES.items()})
    assert found == expected
    assert reg.MANAGED_STEP_UP == SHIPPED[reg.MANAGED_PAGE] == routes.STEP_UP_ACTION
    # Each added key is named by its group's settings and no other: every other setting's step-up is unchanged.
    added = {key: group for keys in ADDED.values() for key, group in keys.items()}
    for spec in reg.all_specs():
        assert (spec.step_up in added) == (spec.group in added.values()), spec.key
        if spec.step_up in added:
            assert spec.group == added[spec.step_up], spec.key


def test_a_group_with_a_step_up_of_its_own_names_it_for_every_setting_of_it_and_the_route_guards_it():
    for group, key in OWN_STEP_UP_GROUPS.items():
        specs = [spec for spec in reg.all_specs() if spec.group == group]
        assert specs, group
        assert {spec.step_up for spec in specs} == {key}, group
        assert {spec.page for spec in specs} == {reg.MANAGED_PAGE}, group
        assert key != reg.MANAGED_STEP_UP and key in routes.STEP_UPS and key in fixed_step_up.GUARDED
        assert acts.fixed_policy(key) == pol.POLICY_PASSWORD_ALWAYS and key not in acts.ACTION_KEYS


def test_a_page_added_since_names_a_step_up_of_its_own_for_every_setting_of_it_and_the_route_guards_it():
    for page, key in NEW_PAGES.items():
        assert page not in SHIPPED and page not in routes.OWN_ROUTE_PAGES
        specs = [spec for spec in reg.all_specs() if spec.page == page]
        assert specs, page
        assert {spec.step_up for spec in specs} == {key}, page
        assert key not in SHIPPED.values() and key not in OWN_STEP_UP_GROUPS.values()
        assert key in routes.STEP_UPS and key in fixed_step_up.GUARDED
        assert acts.fixed_policy(key) == pol.POLICY_PASSWORD_ALWAYS and key not in acts.ACTION_KEYS
        # Added at the end, after every key of 0.38.0.
        listed = [k for k in acts.FIXED_STEP_UP_ACTIONS if k not in acts.COMPLIANCE_STEP_UPS]
        assert listed.index(key) > listed.index("admin.client_task.force")


# --------------------------------------------------------------------------- the managed route

class _Bind:
    dialect = SimpleNamespace(name="sqlite")


class _Db:
    """Enough of a session for the route to reach its step-up: it bounds its statements first."""
    def get_bind(self):
        return _Bind()


@pytest.fixture
def asked(monkeypatch):
    """The step-up refused, as it is without a receipt, naming the action asked for; each action recorded."""
    seen = []

    def refuse(db, user, request, action):
        seen.append(action)
        raise HTTPException(status_code=403, detail={"second_factor_required": True, "action": action,
                                                    "reason": "step_up_required", "methods": []})

    monkeypatch.setattr(fixed_step_up, "enforce", refuse)
    return seen


@pytest.fixture
def second(monkeypatch):
    """A throwaway setting of the managed page under SECOND, set aside after the test."""
    reg.all_specs()
    spec = reg.register(reg.SettingSpec(key="keep_weeks", kind="int", default=4, minimum=1, maximum=52,
                                        level=reg.ADVANCED, since="0.34.0", step_up=SECOND))
    monkeypatch.setattr(fixed_step_up, "GUARDED", set(fixed_step_up.GUARDED))
    yield spec
    reg._SPECS.pop(spec.key, None)


def _put(key, value):
    return routes.put_managed_setting(key, routes.ManagedValue(value=value), request=None,
                                      current_user=SimpleNamespace(id="x", username="alice"), db=_Db())


def _refused_for(key, value):
    with pytest.raises(HTTPException) as refused:
        _put(key, value)
    assert refused.value.status_code == 403
    return refused.value.detail["action"]


def test_the_managed_route_asks_each_of_its_settings_for_the_step_up_it_names(asked):
    """Every setting the route lets the panel change, set back to the deployment's value (which no check refuses):
    refused by the step-up its own setting names."""
    written = [spec for spec in reg.all_specs()
               if spec.page not in routes.OWN_ROUTE_PAGES and spec.editable == reg.ADMIN and not reg.is_locked(spec)]
    assert len(written) >= 8
    for spec in written:
        assert _refused_for(spec.key, None) == spec.step_up, spec.key
    assert asked == [spec.step_up for spec in written]


def test_the_managed_route_asks_a_setting_under_a_second_key_for_that_key(asked, second, monkeypatch):
    assert SECOND != reg.MANAGED_STEP_UP and acts.fixed_policy(SECOND) == pol.POLICY_PASSWORD_ALWAYS
    monkeypatch.setattr(routes, "_GUARDS", {**routes._GUARDS, SECOND: fixed_step_up.guard(SECOND)})
    assert _refused_for("keep_weeks", 6) == SECOND
    assert _refused_for("audit_max_days", None) == reg.MANAGED_STEP_UP
    assert asked == [SECOND, reg.MANAGED_STEP_UP]


def test_a_setting_under_a_key_the_route_made_no_guard_for_is_never_written(asked, second):
    with pytest.raises(LookupError, match="keep_weeks names the step-up 'admin.audit_privacy.write'"):
        _put("keep_weeks", 6)
    assert asked == []


def test_the_route_makes_a_guard_for_exactly_the_keys_its_settings_name():
    named = {spec.step_up for spec in reg.all_specs() if spec.page not in routes.OWN_ROUTE_PAGES}
    assert set(routes.STEP_UPS) == set(routes._GUARDS) == named
    for key, check in routes._GUARDS.items():
        assert check.action == key and key in fixed_step_up.GUARDED


# --------------------------------------------------------------------------- the pages with a route of their own

def test_each_page_with_a_route_of_its_own_is_guarded_there_with_the_key_its_settings_name(monkeypatch):
    assert set(OWN_ROUTES) == set(routes.OWN_ROUTE_PAGES)
    asked = []
    monkeypatch.setattr(fixed_step_up, "enforce", lambda db, user, request, action: asked.append(action))
    for page, module in OWN_ROUTES.items():
        specs = [spec for spec in reg.all_specs() if spec.page == page]
        assert specs, page
        for spec in specs:
            assert module._step_up.action == spec.step_up, spec.key
        del asked[:]
        module._step_up(None, SimpleNamespace(), None)
        assert asked == [specs[0].step_up], page


# --------------------------------------------------------------------------- the boot contract

def test_the_boot_contract_still_pairs_every_fixed_step_up_with_a_guard():
    assert fixed_step_up.contract_problems() == []
    api._assert_step_up_boot_contract()
    assert {spec.step_up for spec in reg.all_specs()} <= fixed_step_up.GUARDED
