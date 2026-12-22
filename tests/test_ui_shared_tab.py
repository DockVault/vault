"""UI — the recipient "Shared" tab: cards for claimed shares, opening one into the vault browser,
and the "Claim a link" box.

Setup is done through the API (enable sharing, create vaults + a file + shares, claim one as the
recipient); the browser then logs in AS the recipient and drives the tab.
"""
import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, unique

pytestmark = pytest.mark.ui


def _login(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _tag(admin):
    r = admin.post("/share-tags", json={"name": unique("uistag"), "auto_enroll_new_users": True,
                                        "allowed_audiences": ["anyone_internal"], "max_recipients_cap": 10})
    assert r.status_code == 200, r.text
    return r.json()


def _share(admin, vid, tag):
    r = admin.post("/shares", json={"vault_id": vid, "tag_id": tag["id"], "target_type": "vault",
                                    "claim_audience": "anyone_internal"})
    assert r.status_code == 200, r.text
    return r.json()


def test_shared_tab_lists_opens_and_claims(page: Page, admin):
    admin.put("/settings", json={"sharing_enabled": True})
    v1 = admin.create_vault(name=unique("uiShareA"))
    v2 = admin.create_vault(name=unique("uiShareB"))
    recipient = admin.create_user(role="user")
    try:
        # a file in v1 so opening the shared vault shows something
        admin.post(f"/vaults/{v1['id']}/files",
                   files=[("files", ("shared-doc.txt", b"hello shared", "text/plain"))])
        tag = _tag(admin)
        s1 = _share(admin, v1["id"], tag)   # pre-claimed via API -> a card should already show
        s2 = _share(admin, v2["id"], tag)   # claimed through the UI box below

        rc = ApiClient()
        rc.login(recipient["_username"], recipient["_password"])
        assert rc.post("/shares/claim", json={"token": s1["link_token"]}).status_code == 200

        # --- log in as the recipient and open the Shared tab ---
        _login(page, recipient["_username"], recipient["_password"])
        page.click('.sidebar-item[data-section="shared"]')
        expect(page.locator("#shared-section")).to_be_visible()
        # the pre-claimed vault's card is present
        card1 = page.locator(f'#shared-list .vault-card[data-share-id="{s1["id"]}"]')
        expect(card1).to_be_visible(timeout=10000)
        expect(card1).to_contain_text(v1["name"])

        # --- open the shared vault: the standard browser shows the file ---
        card1.locator(".open-shared-btn").click()
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
        expect(page.get_by_text("shared-doc.txt")).to_be_visible(timeout=10000)

        # --- back to Shared, claim the second share via the link box ---
        page.click('.sidebar-item[data-section="shared"]')
        expect(page.locator("#shared-section")).to_be_visible()
        page.fill("#claim-link-input", s2["link_token"])
        with page.expect_response(
            lambda r: r.url.rstrip("/").endswith("/shares/claim") and r.request.method == "POST"
        ) as resp:
            page.click("#claim-link-btn")
        assert resp.value.ok, f"claim failed: {resp.value.status}"
        # the newly-claimed vault's card now appears
        expect(page.locator(f'#shared-list .vault-card[data-share-id="{s2["id"]}"]')).to_be_visible(timeout=10000)
    finally:
        admin.delete_user(recipient["id"])
        admin.delete_vault(v1["id"])
        admin.delete_vault(v2["id"])


@pytest.mark.parametrize("size, scheme", [((1440, 900), "light"), ((375, 812), "dark")],
                         ids=["desktop light", "phone dark"])
def test_the_claim_box_sends_a_shares_token_and_nothing_else(page: Page, admin, size, scheme):
    """A public link pasted with its key is named and stays on the page; a share's token goes without what follows
    its #. The forms a paste can take are in tests/test_claim_box_reads_only_the_token.py."""
    page.set_viewport_size({"width": size[0], "height": size[1]})
    admin.put("/settings", json={"sharing_enabled": True})
    vault = admin.create_vault(name=unique("uiClaim"))
    person = admin.create_user(role="user")
    try:
        share = _share(admin, vault["id"], _tag(admin))
        page.goto("/")
        page.evaluate("(theme) => localStorage.setItem('theme', theme)", scheme)
        _login(page, person["_username"], person["_password"])
        assert page.evaluate("() => document.documentElement.getAttribute('data-theme')") == scheme
        page.evaluate("() => document.querySelector('.sidebar-item[data-section=\"shared\"]').click()")
        expect(page.locator("#shared-list")).to_contain_text("Nothing shared with you yet", timeout=10000)
        sent = []
        page.on("request", lambda r: sent.append((r.url, r.post_data)) if r.method == "POST" else None)

        key = "1" + "K" * 48
        pasted = f"https://vault.example/p/{'t' * 43}#{key}"
        page.fill("#claim-link-input", pasted)
        page.click("#claim-link-btn")
        said = page.get_by_text("This is a public link. Open it in a new tab.").first
        expect(said).to_be_visible(timeout=5000)
        box = said.bounding_box()
        assert box["x"] >= 0 and box["x"] + box["width"] <= size[0], box
        expect(page.locator("#claim-link-input")).to_have_value(pasted)
        assert not [s for s in sent if "/shares/claim" in s[0]], sent

        page.fill("#claim-link-input", f"{share['link_token']}#{key}")
        page.press("#claim-link-input", "Enter")
        expect(page.locator(f'#shared-list [data-share-id="{share["id"]}"]')).to_be_visible(timeout=10000)
        assert [body for url, body in sent if "/shares/claim" in url] == [f'{{"token":"{share["link_token"]}"}}']
        assert not [s for s in sent if key in s[0] or key in (s[1] or "")], sent
    finally:
        admin.delete_user(person["id"])
        admin.delete_vault(vault["id"])


def test_shared_tab_empty_state(page: Page, admin):
    """A user with no claimed shares sees the empty state + the claim box."""
    admin.put("/settings", json={"sharing_enabled": True})
    u = admin.create_user(role="user")
    try:
        _login(page, u["_username"], u["_password"])
        page.click('.sidebar-item[data-section="shared"]')
        expect(page.locator("#shared-section")).to_be_visible()
        expect(page.locator("#claim-link-input")).to_be_visible()
        expect(page.locator("#shared-list")).to_contain_text("Nothing shared with you yet", timeout=10000)
    finally:
        admin.delete_user(u["id"])
