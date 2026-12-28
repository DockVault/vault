"""UI: what the page says is so, also where the case is a rare one.

  * a person who was asked to send files and whose upload link takes none is told what may be the matter and whom to
    ask, in the same words whatever the reason: a page that told them apart would tell a stranger which links exist;
  * the vault behind an upload link has the link's name for the person who made the link, not "recv-" and letters;
  * the Security card of a vault names who can open it. "Open access" stood on every vault without a password, the
    zero-knowledge ones with it, as if anybody could walk in.
"""
import pytest
from playwright.sync_api import Page, expect

from conftest import unique

pytestmark = pytest.mark.ui

NOT_NOW = ("This upload link is not available at the moment. It may be paused, ended or full. "
           "Ask the person who sent it to you.")


def _sign_in(page: Page, creds):
    page.goto("/")
    page.fill("#username", creds["username"])
    page.fill("#password", creds["password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


@pytest.fixture
def a_link(admin):
    before = admin.get("/settings").json().get("public_receivers_enabled")
    admin.put("/settings", json={"public_receivers_enabled": True})
    tag = admin.post("/receiver-tags", json={"name": unique("asked"), "min_token_len": 10,
                                             "auto_enroll_new_users": True, "is_active": True}).json()
    made = admin.post("/receivers", json={"tag_id": tag["id"], "label": unique("asked"),
                                          "max_total_bytes": 10 * 1024 * 1024})
    assert made.status_code in (200, 201), made.text
    yield made.json()
    admin.post(f"/receivers/{made.json()['id']}/revoke")
    admin.put("/settings", json={"public_receivers_enabled": bool(before)})


def test_a_paused_upload_link_says_whom_to_ask(page: Page, admin, a_link):
    page.goto(f"/u/{a_link['token']}")
    expect(page.locator("#form")).to_be_visible(timeout=10000)
    assert admin.post(f"/receivers/{a_link['id']}/pause", json={"paused": True}).status_code == 200
    page.reload()
    expect(page.locator("#notice")).to_have_text(NOT_NOW, timeout=10000)
    page.goto("/u/" + "x" * 22)                                         # one that never was: not a word apart
    expect(page.locator("#notice")).to_have_text(NOT_NOW, timeout=10000)


def test_the_vault_of_an_upload_link_is_called_as_the_link(page: Page, admin, admin_creds, a_link):
    """On the dashboard, over its files and in its settings, where saving another thing leaves the vault's own name."""
    stored = admin.get(f"/vaults/{a_link['vault_id']}").json()["name"]
    assert stored.startswith("recv-")
    _sign_in(page, admin_creds)
    row = page.locator("#lane-recent .dashboard-lane-item", has_text=a_link["label"])
    expect(row).to_be_visible(timeout=15000)
    expect(page.locator("#dashboard-section")).not_to_contain_text(stored)
    row.click()
    expect(page.locator("#vault-view-title")).to_have_text(a_link["label"], timeout=15000)
    page.click('[data-vault-tab="settings"]')
    page.click("#edit-vault-info-btn")
    expect(page.locator("#edit-vault-name")).to_have_value(a_link["label"])
    page.fill("#edit-vault-description", "What the bidders send")
    page.locator("#edit-vault-info-form button[type=submit]").click()
    expect(page.locator("#toast-container")).to_contain_text("Vault information updated successfully", timeout=10000)
    expect(page.locator("#vault-view-title")).to_have_text(a_link["label"])
    after = admin.get(f"/vaults/{a_link['vault_id']}").json()
    assert (after["name"], after["description"]) == (stored, "What the bidders send")

    # Its own name from here on, everywhere on the page, and back again if they like.
    def rename(name):
        page.click("#edit-vault-info-btn")
        page.fill("#edit-vault-name", name)
        with page.expect_response(lambda r: r.request.method == "PATCH") as saved:
            page.locator("#edit-vault-info-form button[type=submit]").click()
        expect(page.locator("#edit-vault-info-modal")).to_be_hidden(timeout=10000)
        assert saved.value.json()["name"] == name
        assert page.evaluate("() => vaultDisplayName(state.currentVault)") == name
        assert admin.get(f"/vaults/{a_link['vault_id']}").json()["name"] == name
    rename("Tenders of the year")
    rename(a_link["label"])


def test_the_security_card_says_who_can_open_the_vault(page: Page, admin, admin_creds):
    vault = admin.create_vault(name=unique("card"))
    try:
        _sign_in(page, admin_creds)
        page.click('.sidebar-item[data-section="vaults"]')
        page.locator(f'.vault-card[data-vault-id="{vault["id"]}"] .open-vault-btn').click()
        says = page.locator("#info-has-password")
        for kind, words in (({}, "No password"), ({"has_password": True}, "Password protected"),
                            ({"type": "zero_knowledge"}, "Only its members can open it")):
            page.evaluate("(kind) => { state.currentVault = { ...state.currentVault, has_password: false, "
                          "type: 'standard', ...kind }; return loadVaultInfo(); }", kind)
            assert says.text_content().strip() == words
    finally:
        admin.delete_vault(vault["id"])
