"""A folder or a vault goes away while somebody else has it open, in a browser.

A deleted folder stood on the screen as an empty one. The page goes to the vault's top, or back to Vaults, and says in
one sentence what happened; with a dialog open it says so and waits. The page's own code, case by case:
test_what_is_gone_leaves_the_page.py.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from conftest import unique
from test_id_scope_enforcement import _mkfolder, _upload
from test_ui_vault_origin import _login

pytestmark = pytest.mark.ui

ROWS = "#vault-files-table-body"
SAID = "#toast-container .toast-message"
ACTIVE = re.compile(r"\bactive\b")


@pytest.fixture
def opened(admin, request, page: Page, base_url):
    """A vault with a folder in it, open in that folder on the page of a person who may write."""
    vault = admin.create_vault()
    left = {"vault": True}
    request.addfinalizer(lambda: left["vault"] and admin.delete_vault(vault["id"]))
    member = admin.create_user(role="user")
    request.addfinalizer(lambda: admin.delete_user(member["id"]))
    given = admin.post(f"/vaults/{vault['id']}/permissions", json={"user_id": member["id"], "level": "write"})
    assert given.status_code in (200, 201), given.text
    folder = _mkfolder(admin, vault["id"], "Plans")
    _upload(admin, vault["id"], "inside.txt", folder_id=folder)
    _upload(admin, vault["id"], "top.txt")
    page.goto(base_url)
    _login(page, member["_username"], member["_password"])
    page.evaluate("(id) => { openVault(id); }", vault["id"])
    page.locator(ROWS).get_by_text("Plans", exact=True).click()
    expect(page.locator(ROWS).get_by_text("inside.txt")).to_be_visible(timeout=15000)

    def delete_vault():
        admin.delete_vault(vault["id"])
        left["vault"] = False

    return vault, member, folder, delete_vault


def test_a_folder_somebody_deletes_gives_way_to_the_top_of_the_vault(page: Page, admin, opened):
    vault, member, folder, _ = opened
    assert admin.post(f"/vaults/{vault['id']}/folders/{folder}/delete").status_code == 200
    expect(page.locator(SAID)).to_have_text(
        "This folder was deleted or moved, so you are back at the top of the vault.", timeout=15000)
    expect(page.locator(ROWS).get_by_text("top.txt")).to_be_visible()
    expect(page.locator("#vault-breadcrumb .breadcrumb-item")).to_have_count(1)
    page.reload()                                                    # and a refresh opens the top, not the folder
    expect(page.locator(ROWS).get_by_text("top.txt")).to_be_visible(timeout=15000)
    expect(page.locator(SAID)).to_have_count(0)


def test_a_dialog_with_something_typed_in_it_stays_until_it_is_closed(page: Page, admin, opened):
    vault, member, folder, _ = opened
    page.click("#create-folder-btn")
    page.fill("#confirm-modal-input", "Half a na")
    assert admin.post(f"/vaults/{vault['id']}/folders/{folder}/delete").status_code == 200
    expect(page.locator(SAID)).to_have_text(
        "This folder was deleted or moved. When you close this window you go back to the top of the vault.",
        timeout=15000)
    page.wait_for_timeout(7_000)                                     # one more look at the vault meanwhile
    expect(page.locator("#confirm-modal-input")).to_have_value("Half a na")
    expect(page.locator(SAID)).to_have_count(1)
    page.keyboard.press("Escape")
    expect(page.locator(ROWS).get_by_text("top.txt")).to_be_visible(timeout=5000)


@pytest.mark.parametrize("what, said", [
    ("deleted", "The vault you had open was deleted."),
    ("taken", "You no longer have access to the vault you had open."),
])
def test_a_vault_that_goes_away_takes_the_person_back_to_vaults(page: Page, admin, opened, what, said):
    vault, member, folder, delete_vault = opened
    if what == "deleted":
        delete_vault()
    else:
        gone = admin.delete(f"/vaults/{vault['id']}/permissions/{member['id']}")
        assert gone.status_code in (200, 204), gone.text
    expect(page.locator(SAID)).to_have_text(said, timeout=15000)
    expect(page.locator("#vaults-section")).to_have_class(ACTIVE)
    expect(page.locator("#vault-view-section")).not_to_have_class(ACTIVE)
