"""Extending an expiry from the web app: a shared-by-me card and a drop-vault card offer Extend, the dialog
suggests a week later, a date past the type's ceiling is refused with the server's words, and a date within it
moves the expiry shown on the card. The administrators' list of upload links offers it too, on anyone's link."""
import pytest
from playwright.sync_api import Page, expect

from _settings_ui import open_settings, open_settings_page
from conftest import ApiClient, unique

pytestmark = pytest.mark.ui

_MB = 1024 * 1024


def _login(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _local_input(page: Page, days: int) -> str:
    """Now plus `days`, as a datetime-local field takes it (local time, to the minute), on the page's clock."""
    return page.evaluate(
        "days => { const d = new Date(Date.now() + days * 86400000); const p = n => String(n).padStart(2, '0');"
        " return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`; }",
        days)


@pytest.fixture
def features_on(admin):
    before = admin.get("/settings").json()
    keys = ("sharing_enabled", "public_receivers_enabled", "public_receiver_user_cap")
    admin.put("/settings", json={"sharing_enabled": True, "public_receivers_enabled": True, "public_receiver_user_cap": 50})
    yield
    admin.put("/settings", json={k: before.get(k) for k in keys})


def test_a_share_is_extended_from_its_card(page: Page, admin, admin_creds, features_on):
    tag = admin.post("/share-tags", json={"name": unique("uiext"), "allowed_audiences": ["anyone_internal"],
                                          "max_recipients_cap": 10, "auto_enroll_new_users": True,
                                          "max_lifetime_minutes": 10 * 24 * 60, "default_lifetime_minutes": 24 * 60}).json()
    v = admin.create_vault(name=unique("Extend"))
    try:
        share = admin.post("/shares", json={"vault_id": v["id"], "tag_id": tag["id"], "target_type": "vault",
                                            "claim_audience": "anyone_internal", "lifetime_minutes": 24 * 60}).json()
        _login(page, admin_creds["username"], admin_creds["password"])
        page.click('.sidebar-item[data-section="shared"]')
        page.click('[data-shared-tab="by-me"]')
        card = page.locator(f'[data-share-id="{share["id"]}"]')
        expect(card).to_be_visible(timeout=15000)
        before = card.locator(".shared-expires time.when").get_attribute("datetime")
        card.locator("button.share-extend").click()
        modal = page.locator("#extend-expiry-modal.active")
        expect(modal).to_be_visible()
        expect(page.locator("#extend-expiry-title")).to_contain_text("Extend the share of " + v["name"])
        # Past the ceiling (ten days for this tag; 400 days from now, read on the page's own clock): refused
        # with the server's words, the dialog stays.
        page.fill("#extend-expiry-until", _local_input(page, days=400))
        page.click("#extend-expiry-save")
        expect(page.locator("#extend-expiry-error")).to_contain_text("no later than")
        expect(modal).to_be_visible()
        # The suggested date (a week later) is within it: the card shows the new expiry.
        suggested = page.evaluate("() => { const d = new Date(); d.setDate(d.getDate() + 5); const p = n => String(n).padStart(2, '0');"
                                  " return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`; }")
        page.fill("#extend-expiry-until", suggested)
        page.click("#extend-expiry-save")
        expect(modal).to_be_hidden(timeout=10000)
        expect(page.locator("#toast-container")).to_contain_text("Extended to")
        card = page.locator(f'[data-share-id="{share["id"]}"]')
        expect(card.locator(".shared-expires time.when")).not_to_have_attribute("datetime", before, timeout=15000)
        after = admin.get("/shares").json()
        mine = next(s for s in (after if isinstance(after, list) else after.get("shares", [])) if s["id"] == share["id"])
        assert mine["expires_at"] != share["expires_at"]
    finally:
        admin.delete_vault(v["id"])


def test_an_upload_link_card_offers_extend(page: Page, admin, admin_creds, features_on):
    tag = admin.post("/receiver-tags", json={"name": unique("rtag"), "min_token_len": 6, "require_secret": "none",
                                             "max_total_bytes_cap": 100 * _MB, "auto_enroll_new_users": True,
                                             "default_ttl_hours": 24, "max_ttl_hours": 72}).json()
    rec = admin.post("/receivers", json={"tag_id": tag["id"], "max_total_bytes": 10 * _MB, "label": unique("Drop"), "ttl_hours": 24}).json()
    _login(page, admin_creds["username"], admin_creds["password"])
    page.click('.sidebar-item[data-section="uploadlinks"]')
    page.click('button[data-rc-tab="vaults"]')
    card = page.locator(".rc-vault-card", has_text=rec["label"]).first
    expect(card).to_be_visible(timeout=15000)
    card.locator("button.link-extend").click()
    expect(page.locator("#extend-expiry-modal.active")).to_be_visible()
    expect(page.locator("#extend-expiry-current")).to_contain_text("Expires now")
    page.keyboard.press("Escape")
    expect(page.locator("#extend-expiry-modal.active")).to_be_hidden()


def test_the_suggested_date_is_within_the_ceiling_and_the_server_accepts_it(page: Page, admin, admin_creds, features_on):
    """A share on a seven-day tag: the dialog pre-fills a date the server accepts (clamped to the ceiling), the
    input will not go past the ceiling, and the ceiling is shown in the viewer's own time."""
    tag = admin.post("/share-tags", json={"name": unique("week"), "allowed_audiences": ["anyone_internal"],
                                          "max_recipients_cap": 10, "auto_enroll_new_users": True,
                                          "max_lifetime_minutes": 7 * 24 * 60, "default_lifetime_minutes": 24 * 60}).json()
    v = admin.create_vault(name=unique("Week"))
    try:
        share = admin.post("/shares", json={"vault_id": v["id"], "tag_id": tag["id"], "target_type": "vault",
                                            "claim_audience": "anyone_internal"}).json()
        _login(page, admin_creds["username"], admin_creds["password"])
        page.click('.sidebar-item[data-section="shared"]')
        page.click('[data-shared-tab="by-me"]')
        card = page.locator(f'[data-share-id="{share["id"]}"]')
        expect(card).to_be_visible(timeout=15000)
        card.locator("button.share-extend").click()
        modal = page.locator("#extend-expiry-modal.active")
        expect(modal).to_be_visible()
        listed = admin.get("/shares").json()
        mine = next(s for s in (listed if isinstance(listed, list) else listed.get("shares", [])) if s["id"] == share["id"])
        ceiling_local = page.evaluate("iso => _toLocalInputValue(parseServerTime(iso))", mine["extend_ceiling"])
        attrs = page.evaluate("() => { const i = document.getElementById('extend-expiry-until'); return { value: i.value, max: i.max }; }")
        assert attrs["max"] == ceiling_local, attrs
        assert attrs["value"] == ceiling_local, attrs      # a week later would be past it: clamped
        expect(page.locator("#extend-expiry-current")).to_contain_text("Its type allows no later than")
        expect(page.locator("#extend-expiry-current")).not_to_contain_text("T0")  # a local date and time, not an ISO string
        expect(page.locator("#extend-expiry-error")).to_have_attribute("role", "alert")
        # Extend on the pre-filled date: accepted, no refusal.
        page.click("#extend-expiry-save")
        expect(modal).to_be_hidden(timeout=10000)
        expect(page.locator("#toast-container")).to_contain_text("Extended to")
        after = admin.get("/shares").json()
        mine_after = next(s for s in (after if isinstance(after, list) else after.get("shares", [])) if s["id"] == share["id"])
        assert mine_after["expires_at"] != share["expires_at"]
        # Now at its ceiling: the card offers no Extend any more.
        expect(page.locator(f'[data-share-id="{share["id"]}"]')).to_be_visible(timeout=15000)
        expect(page.locator(f'[data-share-id="{share["id"]}"] button.share-extend')).to_have_count(0, timeout=15000)
    finally:
        admin.delete_vault(v["id"])


def test_a_link_already_at_its_ceiling_offers_no_extend(page: Page, admin, admin_creds, features_on):
    """An upload link made at its tag's default lifetime, where the default is the maximum: every date would be
    refused, so the drop-vault card shows Replace link, Open and Info but no Extend."""
    tag = admin.post("/receiver-tags", json={"name": unique("rmax"), "min_token_len": 6, "require_secret": "none",
                                             "max_total_bytes_cap": 100 * _MB, "auto_enroll_new_users": True,
                                             "default_ttl_hours": 48, "max_ttl_hours": 48}).json()
    rec = admin.post("/receivers", json={"tag_id": tag["id"], "max_total_bytes": 10 * _MB, "label": unique("Full")}).json()
    _login(page, admin_creds["username"], admin_creds["password"])
    page.click('.sidebar-item[data-section="uploadlinks"]')
    page.click('button[data-rc-tab="vaults"]')
    card = page.locator(".rc-vault-card", has_text=rec["label"]).first
    expect(card).to_be_visible(timeout=15000)
    expect(card.locator("button.link-extend")).to_have_count(0)
    expect(card.locator("button", has_text="Info")).to_be_visible()


def test_the_dialog_is_described_and_a_refusal_is_announced(page: Page, admin_creds):
    """The dialog is described by the current expiry, the date field by its help and the current expiry, and a
    refusal is an alert."""
    _login(page, admin_creds["username"], admin_creds["password"])
    page.evaluate("""() => openExtendExpiry('share', '00000000-0000-0000-0000-000000000000',
        new Date(Date.now() + 86400000).toISOString(), 'a share', null, new Date(Date.now() + 7 * 86400000).toISOString())""")
    expect(page.locator("#extend-expiry-modal.active")).to_be_visible()
    modal = page.locator("#extend-expiry-modal")
    expect(modal).to_have_attribute("aria-describedby", "extend-expiry-current")
    expect(page.locator("#extend-expiry-current")).to_contain_text("Expires now")
    described = page.locator("#extend-expiry-until").get_attribute("aria-describedby").split()
    assert "extend-expiry-help" in described and "extend-expiry-current" in described, described
    expect(page.locator("#extend-expiry-help")).to_be_visible()
    expect(page.locator("#extend-expiry-error")).to_have_attribute("role", "alert")
    page.keyboard.press("Escape")


@pytest.fixture
def a_public_link(admin):
    before = admin.get("/settings").json()
    admin.put("/settings", json={"public_file_links_enabled": True})
    v = admin.create_vault(name=unique("ExtLayer"))
    try:
        fid = admin.post(f"/vaults/{v['id']}/files", files=[("files", ("a.txt", b"x", "text/plain"))]).json()["files"][0]["id"]
        tag = admin.post("/note-link-tags", json={"name": unique("el"), "auto_enroll_new_users": True,
                                                  "allowed_targets": ["file", "folder", "note"],
                                                  "default_ttl_hours": 24, "max_ttl_hours": 72})
        assert tag.status_code == 200, tag.text
        link = admin.post("/public-links", json={"vault_id": v["id"], "target_type": "file", "target_file_id": fid,
                                                  "tag_id": tag.json()["id"], "ttl_hours": 24})
        assert link.status_code == 200, link.text
        yield link.json()
    finally:
        admin.delete_vault(v["id"])
        admin.put("/settings", json={"public_file_links_enabled": before.get("public_file_links_enabled")})


def test_extend_opened_from_the_public_links_list_is_on_top_and_closes_alone(page: Page, admin_creds, a_public_link):
    _login(page, admin_creds["username"], admin_creds["password"])
    page.evaluate("() => openPublicLinksManage()")
    manage = page.locator("#public-links-manage-modal.active")
    expect(manage).to_be_visible(timeout=10000)
    row = page.locator(f'#public-links-manage-modal tr[data-link-id="{a_public_link["id"]}"]')
    expect(row).to_be_visible(timeout=15000)
    row.locator("button.link-extend").click()
    expect(page.locator("#extend-expiry-modal.active")).to_be_visible()
    # Painted on top: what is under the Extend button's centre is the button, and focus is inside its dialog.
    save = page.locator("#extend-expiry-save")
    box = save.bounding_box()
    hit = page.evaluate("([x, y]) => { const e = document.elementFromPoint(x, y); return e && e.id; }",
                        [box["x"] + box["width"] / 2, box["y"] + box["height"] / 2])
    assert hit == "extend-expiry-save", hit
    assert page.evaluate("() => document.getElementById('extend-expiry-modal').contains(document.activeElement)")
    assert page.evaluate("() => Dialogs.top() && Dialogs.top().id") == "extend-expiry-modal"
    # Tab stays in the Extend dialog.
    for _ in range(6):
        page.keyboard.press("Tab")
        assert page.evaluate("() => document.getElementById('extend-expiry-modal').contains(document.activeElement)")
    # Cancel closes the Extend dialog alone: the list it came from stays, back on its own layer.
    page.locator("#extend-expiry-modal .btn-secondary.close-modal-btn").click()
    expect(page.locator("#extend-expiry-modal.active")).to_have_count(0)
    expect(manage).to_be_visible()
    assert page.evaluate("() => document.getElementById('extend-expiry-modal').style.zIndex") == ""
    # Opened again and extended: the list stays open and shows the new expiry.
    row.locator("button.link-extend").click()
    expect(page.locator("#extend-expiry-modal.active")).to_be_visible()
    page.fill("#extend-expiry-until", _local_input(page, days=2))
    page.click("#extend-expiry-save")
    expect(page.locator("#extend-expiry-modal.active")).to_have_count(0, timeout=10000)
    expect(manage).to_be_visible()


def test_an_administrator_extends_a_persons_upload_link_from_the_settings_list(page: Page, admin, admin_creds,
                                                                              features_on):
    """Settings, Upload Links, the list of everyone's links: Extend on a person's link whose type leaves room, none on
    one already at its type's longest lifetime; from the list the link is extended, and a date past the type's longest
    lifetime is refused with the server's words."""
    tags = [admin.post("/receiver-tags", json={"name": unique(name), "min_token_len": 6, "require_secret": "none",
                                               "max_total_bytes_cap": 100 * _MB, "auto_enroll_new_users": True,
                                               "default_ttl_hours": default, "max_ttl_hours": longest}).json()
            for name, default, longest in (("aroom", 24, 72), ("afull", 48, 48))]
    owner = admin.create_user(role="user")
    co = ApiClient(); co.login(owner["_username"], owner["_password"])
    made = []
    try:
        for tag, label in zip(tags, ("Roomy", "Full")):
            r = co.post("/receivers", json={"tag_id": tag["id"], "max_total_bytes": 10 * _MB, "label": unique(label)})
            assert r.status_code in (200, 201), r.text
            made.append(r.json())
        roomy, full = made
        _login(page, admin_creds["username"], admin_creds["password"])
        open_settings(page)
        open_settings_page(page, "uploadlinks")
        rows = page.locator("#rc-admin-links table.data-table tbody tr")
        roomy_row, full_row = rows.filter(has_text=roomy["label"]), rows.filter(has_text=full["label"])
        expect(roomy_row).to_have_count(1, timeout=15000)
        expect(full_row).to_have_count(1)
        expect(full_row.locator("button.link-extend")).to_have_count(0)
        roomy_row.locator("button.link-extend").click()
        modal = page.locator("#extend-expiry-modal.active")
        expect(modal).to_be_visible()
        expect(page.locator("#extend-expiry-title")).to_have_text("Extend the upload link of " + owner["_username"])
        page.fill("#extend-expiry-until", _local_input(page, days=400))
        page.click("#extend-expiry-save")
        expect(page.locator("#extend-expiry-error")).to_contain_text("no later than")
        expect(modal).to_be_visible()
        page.fill("#extend-expiry-until", _local_input(page, days=2))
        page.click("#extend-expiry-save")
        expect(modal).to_be_hidden(timeout=10000)
        expect(page.locator("#toast-container")).to_contain_text("Extended to")
        listed = {r["id"]: r for r in admin.get("/admin/receivers").json()["receivers"]}
        assert listed[roomy["id"]]["expires_at"] != roomy["expires_at"]
        assert listed[full["id"]]["expires_at"] == full["expires_at"]
    finally:
        for r in made:
            admin.post(f"/admin/receivers/{r['id']}/revoke")
        admin.delete_user(owner["id"])
