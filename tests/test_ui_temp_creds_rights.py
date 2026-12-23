"""UI: who may only look at temporary credentials is offered nothing to do with them.

The Temporary Credentials page opens with the right to see them. Making, deactivating and deleting one takes the right
to manage them, and the page showed Clean up, Invalidate all active and each row's buttons to everybody: pressed, they
asked "Permanently delete?" and then reported "Deleted 0 of 3". A scoped temporary credential has these rights one by
one, and is shown the buttons of those it has.
"""
import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.ui

ALL = {"generate", "clean up", "invalidate all", "deactivate", "delete"}


def _open(page: Page, username, password, skin="v2", width=1280):
    page.set_viewport_size({"width": width, "height": 812})
    page.goto("/")
    page.evaluate("(ui) => localStorage.setItem('ui', ui)", skin)
    page.reload()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.evaluate("() => navigateToSection('temp-creds')")


def _offered(page: Page, credential) -> set:
    """What the page offers, with the row of ``credential`` open."""
    row = page.locator(f'#active-temp-creds .exp-row[data-id="{credential}"]')
    expect(row).to_be_visible(timeout=10000)
    if "open" not in (row.get_attribute("class") or "").split():
        row.locator(".exp-toggle").click()
    detail = page.locator(f'#active-temp-creds .exp-detail[data-id="{credential}"]')
    expect(detail.locator(".detail-meta")).to_be_visible()
    section = page.locator("#temp-creds-section")
    places = {"generate": section.locator("#generate-temp-creds-btn"), "clean up": section.locator("#tc-cleanup-btn"),
              "invalidate all": section.locator("#tc-invalidate-btn"),
              "deactivate": detail.locator(".deactivate-temp-cred-btn"),
              "delete": detail.locator(".delete-temp-cred-btn")}
    return {name for name, button in places.items() if button.count() and button.is_visible()}


@pytest.mark.parametrize("skin, width", [("v1", 1280), ("v2", 1280), ("v1", 375), ("v2", 375)])
def test_who_may_only_look_is_offered_no_button(page: Page, admin, temp_user, temp_user_client, skin, width):
    made = temp_user_client.post("/auth/temp-credentials", json={"validity_minutes": 60}).json()["temp_username"]
    _open(page, temp_user["_username"], temp_user["_password"], skin, width)
    assert _offered(page, made) == ALL
    admin.delete(f"/permissions/users/{temp_user['id']}/revoke/TEMP_CREDS_MANAGE").raise_for_status()
    page.reload()
    expect(page.locator("#temp-creds-section")).to_be_visible(timeout=15000)
    assert _offered(page, made) == set()
    # The server says the same: what the page no longer offers was refused before.
    assert temp_user_client.post(f"/temp-creds/{made}/delete").status_code == 403
    # The list itself, and the choice of what it shows, stay.
    expect(page.locator("#tc-status-filter")).to_be_visible()
    expect(page.locator("#tc-count")).to_have_text("1 of 1")


@pytest.mark.parametrize("rights, offered", [
    (("view", "create"), {"generate"}),
    (("view", "create", "invalidate"), {"generate", "invalidate all", "deactivate"}),
    (("view", "create", "clear"), {"generate", "clean up", "delete"}),
])
def test_a_scoped_credential_is_offered_what_its_own_rights_allow(page: Page, admin, rights, offered):
    scope = {"v": 1, "pages": ["temp_creds"], "caps": [], "vault_caps_default": [],
             "temp": {right: True for right in rights}}
    minted = admin.post("/auth/temp-credentials", json={"validity_minutes": 60, "scope": scope,
                                                        "can_create_temp_credentials": True})
    assert minted.status_code == 200, minted.text
    outer = minted.json()
    _open(page, outer["temp_username"], outer["credential"])
    inner = page.evaluate("""async () => (await apiRequest('/auth/temp-credentials', { method: 'POST',
        body: JSON.stringify({ validity_minutes: 30, scope: { v: 1, pages: ['temp_creds'], caps: [],
            vault_caps_default: [], temp: { view: true } } }) })).temp_username""")
    page.evaluate("() => loadTempCreds()")
    assert _offered(page, inner) == offered


@pytest.mark.parametrize("may_make", [False, True])
def test_a_credential_without_a_scope_is_offered_generate_only_when_it_may_make_others(page: Page, admin, may_make):
    """It has its maker's rights, and making another is still refused unless it was allowed: Generate was there."""
    made = admin.post("/auth/temp-credentials", json={"validity_minutes": 60,
                                                      "can_create_temp_credentials": may_make})
    assert made.status_code == 200, made.text
    _open(page, made.json()["temp_username"], made.json()["credential"])
    expect(page.locator("#temp-creds-section")).to_be_visible(timeout=15000)
    page.wait_for_function("() => sessionAccess !== null")
    assert page.locator("#generate-temp-creds-btn").is_visible() is may_make
    status = page.evaluate("""async () => (await fetch('/auth/temp-credentials', { method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders(authToken) },
        body: JSON.stringify({ validity_minutes: 30 }) })).status""")
    assert (status != 403) is may_make, status


@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_a_credential_is_offered_no_more_than_the_account_that_made_it(page: Page, admin, temp_user, temp_user_client,
                                                                       skin):
    """Its maker may no longer manage temporary credentials: every button was still there, and each was refused."""
    scope = {"v": 1, "pages": ["temp_creds"], "caps": [], "vault_caps_default": [],
             "temp": {right: True for right in ("view", "create", "invalidate", "clear")}}
    minted = temp_user_client.post("/auth/temp-credentials", json={"validity_minutes": 60, "scope": scope,
                                                                   "can_create_temp_credentials": True})
    assert minted.status_code == 200, minted.text
    outer = minted.json()
    _open(page, outer["temp_username"], outer["credential"], skin)
    inner = page.evaluate("""async () => (await apiRequest('/auth/temp-credentials', { method: 'POST',
        body: JSON.stringify({ validity_minutes: 30, scope: { v: 1, pages: ['temp_creds'], caps: [],
            vault_caps_default: [], temp: { view: true } } }) })).temp_username""")
    page.evaluate("() => loadTempCreds()")
    assert _offered(page, inner) == ALL
    admin.delete(f"/permissions/users/{temp_user['id']}/revoke/TEMP_CREDS_MANAGE").raise_for_status()
    page.reload()
    expect(page.locator("#temp-creds-section")).to_be_visible(timeout=15000)
    assert _offered(page, inner) == set()
    rights = page.evaluate("async () => (await apiRequest('/auth/session')).temp_perms")
    assert {right for right, on in rights.items() if on} == {"view"}, rights
