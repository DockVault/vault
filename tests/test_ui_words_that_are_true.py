"""UI: what the page says is so, also where the case is a rare one.

  * a person who was asked to send files and whose upload link takes none is told what may be the matter and whom to
    ask, in the same words whatever the reason: a page that told them apart would tell a stranger which links exist;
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
