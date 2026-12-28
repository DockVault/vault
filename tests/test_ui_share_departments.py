"""UI: sharing a vault with a department, by somebody who is not an administrator. The dialog offers the departments
they are in and says nothing of any other; it used to ask for the list of all, which only administrators may read, and
warned about it each time it was opened."""
import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, BASE_URL, personal, unique
from test_ui_people_chips import _login

pytestmark = [pytest.mark.ui, pytest.mark.skipif(personal(), reason="the personal profile has no departments")]


@pytest.fixture
def world(admin):
    """Ada, in the department North, and Bob, in none, each with a vault; South, where neither is."""
    sharing = admin.get("/settings").json().get("sharing_enabled")
    assert admin.put("/settings", json={"sharing_enabled": True}).status_code == 200
    made = {name: admin.post("/groups", json={"name": unique(name)}).json() for name in ("north", "south")}
    tag = admin.post("/share-tags", json={"name": unique("harbour"), "auto_enroll_new_users": True,
                                          "allowed_audiences": ["departments"], "allow_custom": True}).json()
    people, vaults = {}, {}
    for name in ("ada", "bob"):
        people[name] = admin.create_user(username=unique(name), role="user")
        client = ApiClient(BASE_URL)
        client.login(people[name]["_username"], people[name]["_password"])
        vaults[name] = (client, client.create_vault())
    joined = admin.post(f"/groups/{made['north']['id']}/members", json={"user_ids": [people["ada"]["id"]]})
    assert joined.status_code == 200, joined.text
    yield {**people, "vaults": vaults, "tag": tag, **made}
    admin.delete(f"/share-tags/{tag['id']}")
    for client, vault in vaults.values():
        client.delete_vault(vault["id"])
    for one in people.values():
        admin.delete_user(one["id"])
    for one in made.values():
        admin.delete(f"/groups/{one['id']}")
    admin.put("/settings", json={"sharing_enabled": bool(sharing)})


def _open(page, world, name):
    asked = []
    page.on("request", lambda request: asked.append(request.url.removeprefix(BASE_URL)))
    _login(page, world[name]["_username"], world[name]["_password"])
    page.evaluate("(id) => openVault(id)", world["vaults"][name][1]["id"])
    page.wait_for_function("(id) => state.currentVault && state.currentVault.id === id",
                           arg=world["vaults"][name][1]["id"])
    page.evaluate("() => openCreateShareModal('vault', null, null)")
    page.locator("#share-tag-select").select_option(world["tag"]["id"])
    expect(page.locator("#share-depts-group")).to_be_visible()
    # A warning would be there by now, and stays for seconds.
    expect(page.locator(".toast")).to_have_count(0)
    assert "/groups" not in asked, asked
    return page.locator("#share-dept-picker")


def test_whoever_shares_chooses_among_their_own_departments_and_is_not_warned(page: Page, world):
    picker = _open(page, world, "ada")
    offered = picker.locator("select option").all_inner_texts()
    assert offered[1:] == [world["north"]["name"]], offered
    picker.locator("select").select_option(world["north"]["id"])
    expect(picker.locator(".chip")).to_contain_text(world["north"]["name"])
    page.locator("#share-create-submit").click()
    expect(page.locator("#share-create-result")).to_be_visible()


def test_somebody_in_no_department_is_told_so(page: Page, world):
    picker = _open(page, world, "bob")
    expect(picker).to_contain_text("You are in no department.")
    expect(picker.locator("select")).to_have_count(0)
