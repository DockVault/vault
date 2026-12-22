"""A vault's password is changed while another person has the vault open, in a browser.

The open page asks for the files every six seconds, and five wrong passwords in five minutes lock a person out of the
vault. A page that kept sending the password it was opened with locked its own reader out in half a minute, so the new
password, typed right, was refused too. The page's own code, step by step: test_a_changed_vault_password.py.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from conftest import unique
from test_ui_vault_origin import _login

pytestmark = pytest.mark.ui

OLD, NEW = "Vault-Pass-2026!", "Vault-Pass-2027!"
COVER = "#vault-covered"


@pytest.fixture
def shared(admin, request):
    """A vault with a password and one file, and a person who may write into it."""
    vault = admin.create_vault(password=OLD)
    held = {"password": OLD}
    request.addfinalizer(lambda: admin.delete_vault(vault["id"], vault_password=held["password"]))
    member = admin.create_user(role="user")
    request.addfinalizer(lambda: admin.delete_user(member["id"]))
    given = admin.post(f"/vaults/{vault['id']}/permissions", json={"user_id": member["id"], "level": "write"},
                       headers={"X-Vault-Password": OLD})
    assert given.status_code in (200, 201), given.text
    name = f"{unique('plan')}.txt"
    sent = admin.post(f"/vaults/{vault['id']}/files", files={"files": (name, b"the plan", "text/plain")},
                      headers={"X-Vault-Password": OLD})
    assert sent.status_code in (200, 201), sent.text

    def change(new):
        answer = admin.put(f"/vaults/{vault['id']}/password",
                           json={"current_password": held["password"], "new_password": new},
                           headers={"X-Vault-Password": held["password"]})
        assert answer.status_code == 200, answer.text
        held["password"] = new

    return vault, member, name, change


def test_a_member_with_the_vault_open_gets_in_with_the_new_password(page: Page, base_url, shared):
    vault, member, name, change = shared
    page.goto(base_url)
    _login(page, member["_username"], member["_password"])
    page.evaluate("(id) => { openVault(id); }", vault["id"])
    page.fill("#confirm-modal-input", OLD)
    page.press("#confirm-modal-input", "Enter")
    row = page.locator("#vault-files-table-body").get_by_text(name)
    expect(row).to_be_visible(timeout=15000)

    refused = []
    page.on("response", lambda r: refused.append(r.status) if r.status in (401, 429) and "/vaults/" in r.url else None)
    change(NEW)
    expect(page.locator(COVER)).to_be_visible(timeout=15000)
    expect(page.locator("#vault-covered-title")).to_have_text("This vault's password was changed")
    expect(row).to_have_count(0)
    page.wait_for_timeout(40_000)                                  # five more of its checks, each a lockout before
    assert refused == [401], "the old password went out again"

    page.fill("#vault-covered-password", OLD)                      # the habit of the hand
    page.press("#vault-covered-password", "Enter")
    expect(page.locator("#vault-covered-error")).to_have_text("That is not the password of this vault.")
    page.fill("#vault-covered-password", NEW)
    page.press("#vault-covered-password", "Enter")
    expect(page.locator(COVER)).to_be_hidden(timeout=15000)
    expect(row).to_be_visible(timeout=15000)
    page.wait_for_timeout(8_000)                                   # and its checks go on with the new one
    assert refused == [401, 401]
    expect(page.locator(COVER)).to_be_hidden()


def test_leaving_the_covered_vault_and_coming_back_asks_for_the_password(page: Page, base_url, shared):
    vault, member, name, change = shared
    page.goto(base_url)
    _login(page, member["_username"], member["_password"])
    page.evaluate("(id) => { openVault(id); }", vault["id"])
    page.fill("#confirm-modal-input", OLD)
    page.press("#confirm-modal-input", "Enter")
    row = page.locator("#vault-files-table-body").get_by_text(name)
    expect(row).to_be_visible(timeout=15000)
    change(NEW)
    expect(page.locator(COVER)).to_be_visible(timeout=15000)
    page.click("#vault-covered-leave")
    expect(page.locator("#vaults-section")).to_have_class(re.compile(r"\bactive\b"))
    page.evaluate("(id) => { openVault(id); }", vault["id"])
    page.fill("#confirm-modal-input", NEW)
    page.press("#confirm-modal-input", "Enter")
    expect(row).to_be_visible(timeout=15000)
    expect(page.locator(COVER)).to_be_hidden()
