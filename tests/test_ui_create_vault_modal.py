"""Create-vault modal: vault-type chooser + conditional password field.

Drives the three deployment states deterministically by intercepting /zk-enabled,
so the tests don't depend on this instance's plan/force configuration:

  * both types creatable     -> real enabled chooser; password shown for standard,
                                hidden (with team-mode shown) when ZK is picked.
  * zero-knowledge forced     -> a clear message instead of a DEAD disabled dropdown;
                                password hidden.
  * zero-knowledge unavailable-> chooser hidden; standard only; password shown.

And what it says to somebody who owns as many vaults as they may, before the window opens, and of what this deployment
does not have: no SFTP and no temporary credential where there are none.
"""
import json

import pytest
from playwright.sync_api import Page, expect

from conftest import personal

pytestmark = pytest.mark.ui


def _login(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


@pytest.fixture
def fresh_user(admin):
    u = admin.create_user(role="user")
    yield u
    admin.delete_user(u["id"])


@pytest.fixture
def logged_in(page: Page, fresh_user):
    _login(page, fresh_user["_username"], fresh_user["_password"])
    return page


def _stub_zk_enabled(page: Page, payload: dict):
    page.route(
        "**/zk-enabled",
        lambda route: route.fulfill(
            status=200, content_type="application/json", body=json.dumps(payload)
        ),
    )


def _open_create_vault(page: Page):
    page.evaluate("showCreateVault()")
    expect(page.locator("#create-vault-modal.active")).to_be_visible()


def test_both_types_offer_real_choice_and_toggle_password(logged_in: Page):
    page = logged_in
    _stub_zk_enabled(page, {
        "zero_knowledge_enabled": True, "must_use_zk": False,
        "plan_zero_knowledge": True, "allowed_vault_types": ["standard", "zero_knowledge"],
    })
    _open_create_vault(page)

    # The real, enabled chooser is shown; standard is the default; password visible.
    expect(page.locator("#vault-type-group")).to_be_visible()
    expect(page.locator("#vault-type-choice")).to_be_visible()
    expect(page.locator("#vault-type-forced-note")).to_be_hidden()
    assert page.locator("#vault-type").is_enabled()
    expect(page.locator("#vault-password-group")).to_be_visible()
    expect(page.locator("#vault-hierarchical-wrap")).to_be_hidden()  # team mode is ZK-only

    # Type a partial (too-short) password, THEN switch to zero-knowledge: the password
    # group hides AND the input is DISABLED — so its stale, minlength-invalid value can
    # neither silently block the (non-focusable) Create button nor be submitted for a ZK vault.
    page.fill("#vault-password", "abc")
    page.select_option("#vault-type", "zero_knowledge")
    expect(page.locator("#vault-password-group")).to_be_hidden()
    expect(page.locator("#vault-hierarchical-wrap")).to_be_visible()
    assert page.locator("#vault-password").is_disabled()

    # Switching back to standard restores the password field (enabled + visible).
    page.select_option("#vault-type", "standard")
    expect(page.locator("#vault-password-group")).to_be_visible()
    assert page.locator("#vault-password").is_enabled()
    expect(page.locator("#vault-hierarchical-wrap")).to_be_hidden()


def test_forced_zero_knowledge_shows_message_not_dead_dropdown(logged_in: Page):
    page = logged_in
    _stub_zk_enabled(page, {
        "zero_knowledge_enabled": True, "must_use_zk": True,
        "plan_zero_knowledge": True, "allowed_vault_types": ["standard", "zero_knowledge"],
    })
    _open_create_vault(page)

    # A clear "required" message replaces the interactive chooser (no dead dropdown).
    expect(page.locator("#vault-type-group")).to_be_visible()
    expect(page.locator("#vault-type-forced-note")).to_be_visible()
    expect(page.locator("#vault-type-choice")).to_be_hidden()
    # Password is hidden (ZK uses the browser passphrase flow), team mode is available.
    expect(page.locator("#vault-password-group")).to_be_hidden()
    expect(page.locator("#vault-hierarchical-wrap")).to_be_visible()
    # The effective type the form will submit is zero_knowledge.
    assert page.evaluate("effectiveVaultType()") == "zero_knowledge"


def test_allowlist_without_standard_forces_zero_knowledge(logged_in: Page):
    """An allowlist that omits 'standard' is treated like the force policy."""
    page = logged_in
    _stub_zk_enabled(page, {
        "zero_knowledge_enabled": True, "must_use_zk": False,
        "plan_zero_knowledge": True, "allowed_vault_types": ["zero_knowledge"],
    })
    _open_create_vault(page)
    expect(page.locator("#vault-type-forced-note")).to_be_visible()
    expect(page.locator("#vault-type-choice")).to_be_hidden()
    expect(page.locator("#vault-password-group")).to_be_hidden()
    assert page.evaluate("effectiveVaultType()") == "zero_knowledge"


def test_zero_knowledge_unavailable_hides_chooser_and_shows_password(logged_in: Page):
    page = logged_in
    _stub_zk_enabled(page, {
        "zero_knowledge_enabled": False, "must_use_zk": False,
        "plan_zero_knowledge": False, "allowed_vault_types": ["standard"],
    })
    _open_create_vault(page)

    expect(page.locator("#vault-type-group")).to_be_hidden()
    expect(page.locator("#zk-unavailable-note")).to_be_visible()
    expect(page.locator("#vault-password-group")).to_be_visible()
    assert page.evaluate("effectiveVaultType()") == "standard"


# What /zk-enabled answers where zero-knowledge cannot be made, and the reason the form gives. Only the
# administrators' own switch can be turned on in Settings; a plan without zero-knowledge, a plan cap of 0
# and an allowlist without it lock the switches there, so the form names the plan or the deployment.
# test_zero_knowledge_settings_save.py checks that the server answers these four cases this way.
UNAVAILABLE = {
    "switched off": ({"plan_zero_knowledge": True, "max_zk_vaults": -1,
                      "allowed_vault_types": ["standard", "zero_knowledge"]},
                     "Zero-knowledge vaults are turned off for this workspace. "
                     "An administrator can enable them in Settings."),
    "a plan without it": ({"plan_zero_knowledge": False, "max_zk_vaults": -1,
                           "allowed_vault_types": ["standard", "zero_knowledge"]},
                          "Zero-knowledge vaults are not available on your current plan."),
    "a plan cap of 0": ({"plan_zero_knowledge": True, "max_zk_vaults": 0,
                         "allowed_vault_types": ["standard", "zero_knowledge"]},
                        "Zero-knowledge vaults are not available on your current plan."),
    "an allowlist without it": ({"plan_zero_knowledge": True, "max_zk_vaults": -1,
                                 "allowed_vault_types": ["standard"]},
                                "Zero-knowledge vaults are not allowed on this deployment."),
    "an account without it": ({"plan_zero_knowledge": True, "max_zk_vaults": -1, "entitled": False,
                               "allowed_vault_types": ["standard", "zero_knowledge"]},
                              "Your account does not include zero-knowledge vaults. "
                              "Ask an administrator if you need them."),
    "an account without it, run by others": ({"plan_zero_knowledge": True, "max_zk_vaults": -1, "entitled": False,
                                              "run_as_a_service": True,
                                              "allowed_vault_types": ["standard", "zero_knowledge"]},
                                             "Your account does not include zero-knowledge vaults. "
                                             "Ask whoever runs this vault if you need them."),
}


@pytest.mark.parametrize("case", list(UNAVAILABLE))
def test_the_form_says_why_zero_knowledge_is_unavailable(logged_in: Page, case):
    page = logged_in
    fields, reason = UNAVAILABLE[case]
    _stub_zk_enabled(page, {"zero_knowledge_enabled": False, "must_use_zk": False, **fields})
    _open_create_vault(page)
    expect(page.locator("#vault-type-group")).to_be_hidden()
    expect(page.locator("#zk-unavailable-note")).to_have_text(reason)
    assert page.evaluate("effectiveVaultType()") == "standard"
    # Nor is one named under the password.
    under = page.locator("#vault-password-group").inner_text()
    assert "at least 8 characters" in under and "zero-knowledge" not in under, under


@pytest.mark.parametrize("most, service, said", [
    (1, True, "You may own one vault here, and you have it. Ask whoever runs this vault if you need more."),
    (3, False, "You have as many vaults as you may own (3). Delete one you no longer need, or ask an administrator "
               "for more."),
    (0, False, "You may own no vault here. Ask an administrator if you need one."),
])
def test_who_owns_as_many_as_they_may_is_told_before_the_window_opens(logged_in: Page, most, service, said):
    """The server refuses the vault itself (tests/test_account_limits_enforcement.py). Mutations: the limit not asked
    for; the window opened all the same: caught."""
    page = logged_in
    plan = {"exempt": False, "limits": {"vaults": most}, "use": {"vaults": most}}
    page.route("**/account/plan", lambda route: route.fulfill(json=plan))
    _stub_zk_enabled(page, {"zero_knowledge_enabled": False, "must_use_zk": False, "run_as_a_service": service})
    page.evaluate("() => showCreateVault()")
    expect(page.locator(".toast-info", has_text=said)).to_be_visible()
    expect(page.locator("#create-vault-modal")).not_to_be_visible()
    plan["limits"]["vaults"] = most + 1                 # one more allowed since: asked anew each time
    _open_create_vault(page)


def test_the_window_names_sftp_only_where_there_is_any(logged_in: Page):
    page = logged_in
    _stub_zk_enabled(page, {
        "zero_knowledge_enabled": True, "must_use_zk": False,
        "plan_zero_knowledge": True, "allowed_vault_types": ["standard", "zero_knowledge"],
    })
    _open_create_vault(page)
    words = page.locator("#create-vault-form").inner_text()
    assert "Zero-knowledge: only you and the people you add can open the files, in the browser" in words, words
    assert "people type it before they see the files" in words and "make a zero-knowledge vault." in words, words
    assert ("SFTP" in words, "temporary credential" in words) == (not personal(), not personal()), words
