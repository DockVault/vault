"""UI — upload links (receivers): the Settings 'Upload Links' tab exposes the master toggle + per-user
cap + a receiver-tag editor (with MB->bytes size caps) + admin oversight, and the owner 'Upload links'
nav appears (with a working create modal) once the feature is enabled."""
import json

import pytest
from playwright.sync_api import Page, expect

from conftest import unique
from _settings_ui import show_advanced

pytestmark = pytest.mark.ui

_MB = 1048576


def _login(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _open_uploadlinks_settings(page: Page):
    page.click('.sidebar-item[data-section="settings"]')
    page.click('#sidebar .sidebar-settings-item[data-tab="uploadlinks"]')
    show_advanced(page, "uploadlinks")
    expect(page.locator("#settings-tab-uploadlinks")).to_be_visible(timeout=10000)


@pytest.fixture
def restore_receivers(admin):
    """The switch and the cap as they were before the test, put back after it: a test that turns upload links off
    on its way out must not leave them off for the tests after it (a fresh install seeds them on)."""
    before = admin.get("/settings").json()
    snap = {k: before.get(k) for k in ("public_receivers_enabled", "public_receiver_user_cap")}
    yield
    admin.put("/settings", json={k: v for k, v in snap.items() if v is not None})


def test_receivers_toggle_and_cap_persist(page: Page, admin, admin_creds, restore_receivers):
    _login(page, admin_creds["username"], admin_creds["password"])
    _open_uploadlinks_settings(page)
    expect(page.locator("#save-all-settings-btn")).to_be_enabled(timeout=10000)
    page.set_checked("#setting-public-receivers-enabled", True)
    page.fill("#setting-public-receiver-user-cap", "25")
    page.click("#save-all-settings-btn")
    page.wait_for_timeout(1500)
    s = admin.get("/settings").json()
    assert s["public_receivers_enabled"] is True
    assert s["public_receiver_user_cap"] == 25


def test_receiver_tag_editor_persists_with_mb_conversion(page: Page, admin, admin_creds):
    _login(page, admin_creds["username"], admin_creds["password"])
    _open_uploadlinks_settings(page)
    name = unique("RcTag")
    page.click("#rt-tag-add-btn")
    expect(page.locator("#rt-tag-editor")).to_be_visible()
    page.fill("#rt-tag-name", name)
    page.fill("#rt-tag-min-token-len", "12")
    page.select_option("#rt-tag-require-secret", "pin")
    page.select_option("#rt-tag-min-pin-len", "6")
    page.fill("#rt-tag-max-file-mb", "10")
    page.fill("#rt-tag-max-total-mb", "100")
    page.click("#rt-tag-save-btn")
    expect(page.locator("#rt-tags-list", has_text=name)).to_be_visible(timeout=10000)
    tag = next(t for t in admin.get("/receiver-tags").json() if t["name"] == name)
    assert tag["min_token_len"] == 12 and tag["require_secret"] == "pin" and tag["min_pin_len"] == 6
    # MB inputs are stored as bytes.
    assert tag["max_file_bytes_cap"] == 10 * _MB
    assert tag["max_total_bytes_cap"] == 100 * _MB


def test_admin_receivers_oversight_present(page: Page, admin_creds):
    _login(page, admin_creds["username"], admin_creds["password"])
    _open_uploadlinks_settings(page)
    expect(page.locator("#rc-admin-links")).to_be_attached()
    expect(page.locator("#rc-admin-refresh")).to_be_visible()


def test_nav_and_create_modal_when_enabled(page: Page, admin, admin_creds, restore_receivers):
    # Enable + ensure a receiver tag everyone can use, so the owner surface is live.
    admin.put("/settings", json={"public_receivers_enabled": True})
    tag_name = unique("Intake")
    admin.post("/receiver-tags", json={
        "name": tag_name, "min_token_len": 10, "max_total_bytes_cap": 100 * _MB,
        "auto_enroll_new_users": True, "is_active": True,
    })
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        # The nav item appears (revealed by refreshReceiverAvailability on login).
        nav = page.locator("#nav-uploadlinks")
        expect(nav).to_be_visible(timeout=10000)
        nav.click()
        expect(page.locator("#uploadlinks-section")).to_be_visible()
        # Open the create modal -> a real tag reaches the dropdown, so Create is ENABLED (it is disabled
        # only in the no-usable-tag placeholder path). Selecting OUR tag defaults the budget to its cap.
        page.click("#receiver-new-btn")
        expect(page.locator("#receiver-create-modal")).to_be_visible()
        expect(page.locator("#rc-create")).to_be_enabled()
        expect(page.locator("#rc-tag option", has_text=tag_name)).to_have_count(1)
        page.select_option("#rc-tag", label=tag_name)
        expect(page.locator("#rc-max-total-mb")).to_have_value("100")  # from max_total_bytes_cap 100 MB
    finally:
        admin.put("/settings", json={"public_receivers_enabled": False})


def test_create_payload_converts_mb_to_bytes(page: Page, admin, admin_creds, restore_receivers):
    # The most error-prone new logic: MB inputs -> bytes in the POST body. Intercept the POST so no real
    # receiver is created (there is NO DELETE /receivers to clean one up).
    import json as _json
    admin.put("/settings", json={"public_receivers_enabled": True})
    tag_name = unique("Payload")
    admin.post("/receiver-tags", json={"name": tag_name, "min_token_len": 10, "auto_enroll_new_users": True, "is_active": True})
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        expect(page.locator("#nav-uploadlinks")).to_be_visible(timeout=10000)
        page.locator("#nav-uploadlinks").click()
        expect(page.locator("#uploadlinks-section")).to_be_visible()

        captured = {}

        def _handle(route):
            req = route.request
            if req.method == "POST":
                captured["body"] = _json.loads(req.post_data or "{}")
                route.fulfill(status=200, content_type="application/json", body='{"token":"tk","url_path":"/u/tk"}')
            else:
                route.continue_()

        page.route("**/receivers", _handle)
        try:
            page.click("#receiver-new-btn")
            expect(page.locator("#receiver-create-modal")).to_be_visible()
            page.select_option("#rc-tag", label=tag_name)
            page.fill("#rc-max-file-mb", "10")
            page.fill("#rc-max-total-mb", "100")
            page.click("#rc-create")
            page.wait_for_timeout(1000)
            body = captured.get("body")
            assert body, "POST /receivers was never sent"
            assert body["max_total_bytes"] == 100 * _MB, body
            assert body["max_file_bytes"] == 10 * _MB, body
            assert body.get("tag_id")
        finally:
            page.unroute("**/receivers")
    finally:
        admin.put("/settings", json={"public_receivers_enabled": False})


def test_create_requires_total_budget(page: Page, admin, admin_creds, restore_receivers):
    # Clearing the required total budget is refused client-side (no POST is sent).
    admin.put("/settings", json={"public_receivers_enabled": True})
    tag_name = unique("NoBudget")
    admin.post("/receiver-tags", json={"name": tag_name, "min_token_len": 10, "auto_enroll_new_users": True, "is_active": True})
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        expect(page.locator("#nav-uploadlinks")).to_be_visible(timeout=10000)
        page.locator("#nav-uploadlinks").click()
        expect(page.locator("#uploadlinks-section")).to_be_visible()
        page.click("#receiver-new-btn")
        expect(page.locator("#receiver-create-modal")).to_be_visible()
        page.select_option("#rc-tag", label=tag_name)
        page.fill("#rc-max-total-mb", "")  # clear the required budget
        page.click("#rc-create")
        err = page.locator("#rc-error")
        expect(err).to_be_visible()
        expect(err).to_contain_text("budget")
        # The form (not the "link ready" result) is still showing — nothing was created.
        expect(page.locator("#rc-result")).to_be_hidden()
    finally:
        admin.put("/settings", json={"public_receivers_enabled": False})


@pytest.mark.parametrize("a_key", [True, False], ids=["with a key", "without a key"])
def test_a_created_upload_link_says_whether_it_can_be_seen_again(page: Page, admin_creds, admin, restore_receivers,
                                                                 a_key):
    """The owner accepted showing the link once, on the condition that the interface says so.

    Read off the SCREEN, not out of the markup: the point is what a person is told at the moment they are handed a
    credential. The link is kept as a hash. Whoever has an encryption key keeps a copy that only they can open, and
    finds the link again; without one it is gone. The window says the one that is true here and never both: a warning
    "shown only once" stood over "You can show this link again", which named the wrong page besides.
    """
    admin.put("/settings", json={"public_receivers_enabled": True})
    tag_name = unique("OnceOnly")
    admin.post("/receiver-tags", json={"name": tag_name, "min_token_len": 10,
                                       "auto_enroll_new_users": True, "is_active": True})
    try:
        _login(page, admin_creds["username"], admin_creds["password"])
        expect(page.locator("#nav-uploadlinks")).to_be_visible(timeout=10000)
        page.route("**/ecc/keys/public", lambda r: r.fulfill(
            status=200, body=json.dumps({"has_keypair": a_key, "public_key": "stand-in"}),
            headers={"Content-Type": "application/json"}))
        page.route("**/receivers/*/token-copy", lambda r: r.fulfill(
            status=200, body='{"stored": true}', headers={"Content-Type": "application/json"}))
        page.evaluate("() => { window.eccLib = () => ({ importPublicKeyPEM: async () => ({}), "
                      "wrapLinkTokenV2: async () => 'copy' }); }")
        page.locator("#nav-uploadlinks").click()
        page.click("#receiver-new-btn")
        expect(page.locator("#receiver-create-modal")).to_be_visible()
        page.select_option("#rc-tag", label=tag_name)
        page.fill("#rc-max-total-mb", "100")
        page.click("#rc-create")

        result = page.locator("#rc-result")
        expect(result).to_be_visible(timeout=15000)
        # The anchor: a link really was created, so what follows is read on the screen that hands it over rather than
        # on an empty dialog.
        expect(page.locator("#rc-link-value")).not_to_have_value("")
        note = result.locator(".link-recopy-note")
        expect(note).to_have_text(
            "You can see this link again under Upload links." if a_key else
            "Copy this link now: it is shown only once. If you lose it, replace it with a new one. The old link then "
            "stops working. Set up your encryption key to be able to see links again.", timeout=15000)
        shown = result.inner_text()
        assert ("only once" in shown) is not a_key and ("again under" in shown) is a_key, shown
    finally:
        admin.put("/settings", json={"public_receivers_enabled": False})


_STRONG = """(sel) => {
    const probe = document.createElement('span');
    probe.style.color = 'var(--brand-strong)';
    document.body.appendChild(probe);
    const strong = getComputedStyle(probe).color;
    probe.remove();
    return { strong, accent: getComputedStyle(document.querySelector(sel)).accentColor };
}"""


def test_the_retention_editors_keep_box_takes_the_classic_accent(page: Page, admin):
    """In Classic the upload link's "Keep uploads until I delete them" box is drawn in the skin's accent,
    as its other checkboxes are, not the browser's blue. The link is stood in for: only the dialog is
    looked at."""
    user = admin.create_user(role="admin")
    try:
        page.add_init_script("try { localStorage.setItem('ui', 'v1'); } catch (e) {}")
        _login(page, user["_username"], user["_password"])
        page.evaluate("""() => openReceiverInfoModal({ id: 'R', vault_id: 'V', label: 'Drop', tag_name: 'Normal',
            status: 'active', secret_kind: null, expires_at: null, max_uploads: null, upload_count: 0,
            retention_days: 7, retention_limit_days: 3650, retention_may_keep: true, max_total_bytes: null,
            stored_bytes: 0 })""")
        page.click("#rc-info-retention-change")
        expect(page.locator("#rc-info-retention-keep")).to_be_visible()
        got = page.evaluate(_STRONG, "#rc-info-retention-keep")
        assert got["accent"] == got["strong"], got
    finally:
        admin.delete_user(user["id"])
