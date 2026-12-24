"""Browser-driven end-to-end tests (Playwright) against the live UI.

These drive the real SPA at the configured base_url: login, the
temporary-credential validity flow, vault creation, user creation, and logout.

Run only these:   pytest -m ui
Watch the browser: pytest -m ui --headed
"""
import json
import uuid
from pathlib import Path

import pytest
from playwright.sync_api import Page, expect
from _account_menu import open_appearance
from _settings_ui import leave_settings, open_settings, show_advanced
from _sf_helpers import confirm_a_credential_made_in_the_page
from _ui_hand_over import expect_reason, replaced
from _users_ui import search_users
from _ui_encryption_key import without_a_post_quantum_key

pytestmark = pytest.mark.ui


def _u(prefix):
    return f"{prefix}_{uuid.uuid4().hex[:8]}"


def _login(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


@pytest.fixture
def logged_in(page: Page, admin_creds):
    _login(page, admin_creds["username"], admin_creds["password"])
    return page


def test_login_shows_dashboard(page: Page, admin_creds):
    _login(page, admin_creds["username"], admin_creds["password"])
    expect(page.locator("#dashboard-section")).to_be_visible()


def test_login_with_bad_password_shows_error(page: Page, admin_creds):
    page.goto("/")
    page.fill("#username", admin_creds["username"])
    page.fill("#password", "wrong-password-xyz")
    page.click("#login-form button[type=submit]")
    expect(page.locator("#login-error")).to_be_visible(timeout=10000)
    expect(page.locator("#dashboard-screen")).to_be_hidden()


def test_temp_credential_modal_applies_chosen_validity(logged_in: Page, admin_creds):
    page = logged_in
    page.click('.sidebar-item[data-section="temp-creds"]')
    page.click("#generate-temp-creds-btn")

    expect(page.locator("#generate-temp-creds-modal")).to_be_visible()
    page.fill("#temp-cred-validity-minutes", "77")
    page.click("#generate-temp-creds-form button[type=submit]")
    confirm_a_credential_made_in_the_page(page, admin_creds["username"], admin_creds["password"])

    # The one-time credential modal appears with the applied validity.
    modal = page.locator("#temp-creds-modal")
    expect(modal).to_be_visible(timeout=10000)
    expect(modal).to_contain_text("Valid for 77 minutes")
    # The expiry must render as a real date, proving the timestamp is valid.
    expect(modal).not_to_contain_text("Invalid Date")
    # Username + password are shown.
    expect(modal).to_contain_text("temp_")

    page.click("#close-temp-creds-modal")
    expect(modal).to_be_hidden()


def test_temp_credential_end_datetime_overrides_minutes(logged_in: Page, admin_creds):
    page = logged_in
    page.click('.sidebar-item[data-section="temp-creds"]')
    page.click("#generate-temp-creds-btn")
    expect(page.locator("#generate-temp-creds-modal")).to_be_visible()

    # Pick an end ~2 hours in the future via the datetime picker.
    end_iso = page.evaluate(
        "() => { const d = new Date(Date.now() + 2*60*60*1000);"
        " d.setSeconds(0,0);"
        " const p = n => String(n).padStart(2,'0');"
        " return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())}"
        "T${p(d.getHours())}:${p(d.getMinutes())}`; }"
    )
    page.fill("#temp-cred-end-datetime", end_iso)
    page.click("#generate-temp-creds-form button[type=submit]")
    confirm_a_credential_made_in_the_page(page, admin_creds["username"], admin_creds["password"])

    modal = page.locator("#temp-creds-modal")
    expect(modal).to_be_visible(timeout=10000)
    # ~120 minutes (allow the boundary minute).
    expect(modal).to_contain_text("Valid for 1")  # 119 or 120 minutes
    expect(modal).not_to_contain_text("Invalid Date")
    page.click("#close-temp-creds-modal")


def test_directory_search_scope_setting_persists_via_ui(logged_in: Page, admin):
    """The admin 'User Directory' policy select saves through the Settings UI to the backend."""
    page = logged_in
    admin.put("/settings", json={"directory_search_scope": "deployment"})  # deterministic start
    try:
        page.click('.sidebar-item[data-section="settings"]')
        page.click('#sidebar .sidebar-settings-item[data-tab="sftp"]')
        show_advanced(page, "sftp")
        # Wait until loadSettings has populated the control (else its async fetch would reset our
        # selection after select_option and the save would send the stale value).
        expect(page.locator("#setting-directory-search-scope")).to_have_value("deployment")
        expect(page.locator("#save-all-settings-btn")).to_have_attribute(
            "data-settings-ready", "true", timeout=15000
        )
        page.select_option("#setting-directory-search-scope", "same_department")
        with page.expect_response(
            lambda response: response.url.rstrip("/").endswith("/settings")
            and response.request.method == "PUT",
            timeout=15000,
        ) as response_info:
            page.click("#save-all-settings-btn")
        response = response_info.value
        assert response.ok, (
            f"PUT /settings failed: {response.status} {response.text()[:300]}"
        )
        assert (
            admin.get("/settings").json().get("directory_search_scope")
            == "same_department"
        )
        # And the value round-trips back into the control on reload.
        leave_settings(page)   # so the reload does not reopen Settings itself
        page.reload()
        open_settings(page)
        page.click('#sidebar .sidebar-settings-item[data-tab="sftp"]')
        show_advanced(page, "sftp")
        expect(page.locator("#setting-directory-search-scope")).to_have_value("same_department")
    finally:
        admin.put("/settings", json={"directory_search_scope": "deployment"})


def _api_mkfolder(admin, vid, name, parent=None):
    body = {"name": name}
    if parent:
        body["parent_folder_id"] = parent
    return admin.post(f"/vaults/{vid}/folders", json=body).json()["folder"]


def _api_upload(admin, vid, name, folder_id=None):
    params = {"folder_id": folder_id} if folder_id else {}
    admin.post(f"/vaults/{vid}/files", files=[("files", (name, b"data", "text/plain"))], params=params)


def test_temp_cred_file_folder_restriction_picker(logged_in: Page, admin, admin_creds):
    """The mint modal's 'Restrict to specific files/folders' picker attaches selected_vaults[].scope_ids."""
    page = logged_in
    v = admin.create_vault(name=_u("uiscope"))
    vid = v["id"]
    try:
        D = _api_mkfolder(admin, vid, _u("D"))
        _api_upload(admin, vid, "x.txt", folder_id=D["id"])
        _api_upload(admin, vid, "r.txt")  # a root file — must stay hidden from a D-scoped credential

        page.click('.sidebar-item[data-section="temp-creds"]')
        page.click("#generate-temp-creds-btn")
        expect(page.locator("#generate-temp-creds-modal")).to_be_visible()
        page.check("#tc-scope-enable")
        # Restriction is unavailable until exactly one vault is selected.
        expect(page.locator("#tc-restrict-enable")).to_be_disabled()
        page.check(f'.tc-vault-pick[value="{vid}"]')
        expect(page.locator("#tc-restrict-enable")).to_be_enabled()
        page.check("#tc-restrict-enable")
        # The picker loads the vault root; include folder D (its whole subtree).
        page.check(f'.tc-restrict-include[data-id="{D["id"]}"][data-kind="folder"]')
        expect(page.locator("#tc-restrict-summary")).to_contain_text("1 folder")

        # The mint request must carry scope_ids on our vault's entry (files empty, folders=[D]).
        with page.expect_request("**/auth/temp-credentials") as ri:
            page.click("#generate-temp-creds-form button[type=submit]")
        body = ri.value.post_data_json
        sv = [s for s in body["selected_vaults"] if s["vault_id"] == vid]
        assert sv, f"our vault missing from selected_vaults: {body}"
        assert sv[0].get("scope_ids") == {"files": [], "folders": [D["id"]]}, body
        confirm_a_credential_made_in_the_page(page, admin_creds["username"], admin_creds["password"])
        expect(page.locator("#temp-creds-modal")).to_be_visible(timeout=10000)
    finally:
        admin.delete_vault(vid)


def test_create_vault_via_ui(logged_in: Page, admin):
    page = logged_in
    name = _u("uivault")
    page.click('.sidebar-item[data-section="vaults"]')
    page.click("#create-vault-btn")
    expect(page.locator("#create-vault-modal")).to_be_visible()
    page.fill("#vault-name", name)
    page.fill("#vault-desc", "created by playwright")
    page.fill("#vault-password", "ui-vault-pass-123")
    page.click("#create-vault-form button[type=submit]")
    expect(page.locator("#create-vault-modal")).to_be_hidden(timeout=10000)

    try:
        # Confirm via the API that it really exists.
        vaults = admin.get("/vaults").json()
        match = [v for v in vaults if v["name"] == name]
        assert match, f"vault {name} not found via API after UI creation"
    finally:
        for v in match:
            admin.delete_vault(v["id"], vault_password="ui-vault-pass-123")


def test_create_user_via_ui(logged_in: Page, admin):
    page = logged_in
    username = _u("uiuser")
    page.click('.sidebar-item[data-section="users"]')
    page.click("#create-user-btn")
    expect(page.locator("#create-user-modal")).to_be_visible()
    page.fill("#new-username", username)
    page.fill("#new-email", f"{username}@example.com")
    page.fill("#new-password", "ui-user-pass-123456")
    page.select_option("#new-role", "user")
    page.click("#create-user-form button[type=submit]")
    expect(page.locator("#create-user-modal")).to_be_hidden(timeout=10000)

    created = None
    try:
        users = admin.get("/users").json()
        match = [u for u in users if u["username"] == username]
        assert match, f"user {username} not found via API after UI creation"
        created = match[0]
    finally:
        if created:
            admin.delete_user(created["id"])


def test_vault_file_preview_rename_delete(logged_in: Page, admin):
    """Drives the in-vault file browser: preview a file, rename it, delete it.
    These are pure-frontend flows the API tests can't cover."""
    page = logged_in
    vault = admin.create_vault(name=_u("uivault"))  # no password
    vid = vault["id"]
    fname = _u("note") + ".txt"
    admin.post(f"/vaults/{vid}/files",
               files=[("files", (fname, b"preview me please", "text/plain"))])
    try:
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        # Click the file name -> preview modal shows the (decrypted, in-memory) content
        page.click(".file-name[data-file-id]")
        expect(page.locator("#file-preview-modal")).to_be_visible(timeout=10000)
        expect(page.locator("#file-preview-body")).to_contain_text("preview me please")
        page.click("#file-preview-modal .close-modal-btn")
        expect(page.locator("#file-preview-modal")).to_be_hidden()

        # Rename via the row action (uses the dedicated rename modal: separate name + extension fields)
        new_base = _u("renamed")
        new_name = new_base + ".txt"
        # Rename lives in the row's menu; open it via the "more" button.
        page.locator("#vault-files-table-body tr").first.locator('button[data-action="more"]').click()
        page.locator('#file-context-menu button[data-action="rename-file"]').click()
        expect(page.locator("#rename-modal")).to_be_visible(timeout=8000)
        page.fill("#rename-name-input", new_base)   # keep the .txt extension -> no ext-change warning
        page.click("#rename-save")
        page.wait_for_timeout(1200)
        items = admin.get(f"/vaults/{vid}/files").json()["items"]
        assert any(it["name"] == new_name for it in items), "file was not renamed via the UI"

        # Delete via the context menu (opened from the "more" button)
        page.locator("#vault-files-table-body tr").first.locator('button[data-action="more"]').click()
        page.locator('#file-context-menu button[data-action="delete-file"]').click()
        page.click("#confirm-modal-confirm-btn")
        page.wait_for_timeout(1200)
        items = admin.get(f"/vaults/{vid}/files").json()["items"]
        assert not items, "file was not deleted via the UI"
    finally:
        admin.delete_vault(vid)


def test_vault_chunked_upload_via_ui(logged_in: Page, admin):
    """Uploading through the file picker drives the resumable chunked manager
    (init → PUT chunk → complete) and shows the upload tray. Verifies the file
    lands in the vault and that the client flow runs with no uncaught JS errors."""
    page = logged_in
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    vault = admin.create_vault(name=_u("uiupload"))
    vid = vault["id"]
    try:
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        fname = _u("upload") + ".txt"
        page.set_input_files("#file-upload-input", files=[{
            "name": fname,
            "mimeType": "text/plain",
            "buffer": b"chunked upload via ui " * 64,
        }])

        # Tray appears while the upload runs.
        expect(page.locator("#upload-tray.show")).to_be_visible(timeout=8000)

        # File lands in the vault — proves the whole client chunk flow completed.
        landed = False
        for _ in range(30):
            items = admin.get(f"/vaults/{vid}/files").json()["items"]
            if any(it.get("name") == fname for it in items):
                landed = True
                break
            page.wait_for_timeout(500)
        assert landed, "chunked UI upload never appeared in the vault"
        assert not errors, f"uncaught JS errors during upload: {errors}"
    finally:
        admin.delete_vault(vid)


def test_vault_chunked_upload_into_a_password_vault_via_ui(logged_in: Page, admin):
    """Uploading into a password-protected vault the person has unlocked sends its password with every part, and the
    file lands; the password goes only to the vault it was typed for."""
    page = logged_in
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    secret = _u("pw") + "-Aa1!"
    vault = admin.create_vault(name=_u("uipwupload"), password=secret)
    vid = vault["id"]
    try:
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#confirm-modal-input")).to_be_visible(timeout=10000)
        page.fill("#confirm-modal-input", secret)
        page.click("#confirm-modal-confirm-btn")
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        fname = _u("pwupload") + ".txt"
        page.set_input_files("#file-upload-input", files=[{
            "name": fname, "mimeType": "text/plain", "buffer": b"into a password vault " * 64,
        }])
        landed = False
        for _ in range(30):
            r = admin.get(f"/vaults/{vid}/files", headers={"X-Vault-Password": secret})
            if r.ok and any(it.get("name") == fname for it in r.json()["items"]):
                landed = True
                break
            page.wait_for_timeout(500)
        assert landed, "the upload into the password-protected vault never landed"
        assert not errors, f"uncaught JS errors during upload: {errors}"
    finally:
        admin.delete_vault(vid, vault_password=secret)


def test_vault_settings_button_opens_modal(logged_in: Page, admin):
    """The Settings-tab buttons must actually open their modals (regression for the
    missing openModal()/role-case bugs)."""
    page = logged_in
    vault = admin.create_vault(name=_u("uivault"))
    vid = vault["id"]
    try:
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
        page.click('[data-vault-tab="settings"]')
        page.click("#edit-vault-info-btn")
        expect(page.locator("#edit-vault-info-modal")).to_be_visible(timeout=5000)
    finally:
        admin.delete_vault(vid)


def test_vault_favorite_star_via_ui(logged_in: Page, admin):
    """Star a vault from its card; the star fills and the Favorites filter shows it."""
    page = logged_in
    vault = admin.create_vault(name=_u("favui"))
    vid = vault["id"]
    try:
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.vault-card[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.vault-card[data-vault-id="{vid}"] .vault-fav')
        expect(page.locator(f'.vault-card[data-vault-id="{vid}"] .vault-fav.is-fav')).to_be_visible(timeout=5000)

        # persisted server-side
        starred = False
        for _ in range(10):
            if admin.get(f"/vaults/{vid}").json().get("is_favorite"):
                starred = True
                break
            page.wait_for_timeout(300)
        assert starred, "star was not persisted"

        # Favorites filter keeps it visible
        page.click('#vault-filter-fav')
        expect(page.locator(f'.vault-card[data-vault-id="{vid}"]')).to_be_visible(timeout=5000)
    finally:
        admin.delete_vault(vid)


def test_create_folder_via_modal(logged_in: Page, admin):
    """New Folder uses the prompt modal (no native prompt) and creates the folder."""
    page = logged_in
    vault = admin.create_vault(name=_u("foldui"))
    vid = vault["id"]
    try:
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        page.click("#create-folder-btn")
        expect(page.locator("#confirm-modal")).to_be_visible(timeout=5000)
        name = _u("newdir")
        page.fill("#confirm-modal-input", name)
        page.click("#confirm-modal-confirm-btn")
        page.wait_for_timeout(1200)

        items = admin.get(f"/vaults/{vid}/files").json()["items"]
        assert any(it["name"] == name and it["type"] == "folder" for it in items), "folder not created via modal"
    finally:
        admin.delete_vault(vid)


def test_vault_permissions_table_via_ui(logged_in: Page, admin, temp_user):
    """Permissions tab shows a real date (not 'Invalid Date') and the inline level
    selector updates the grant in place."""
    page = logged_in
    vault = admin.create_vault(name=_u("permui"))
    vid = vault["id"]
    admin.post(f"/vaults/{vid}/permissions", json={"user_id": temp_user["id"], "level": "read"})
    try:
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        page.click('[data-vault-tab="permissions"]')
        expect(page.locator("#permissions-table-body select.perm-level-select")).to_be_visible(timeout=5000)
        assert "Invalid Date" not in page.locator("#permissions-table-body").inner_text()

        # Change level inline → persists as write
        page.select_option("#permissions-table-body select.perm-level-select", "write")
        page.wait_for_timeout(1000)
        plist = admin.get(f"/vaults/{vid}/permissions").json()
        assert plist and plist[0]["write_permission"] is True, "inline level change did not persist"
    finally:
        admin.delete_vault(vid)


def test_vault_view_survives_refresh(logged_in: Page, admin):
    """Refreshing while inside a vault restores the vault view (not the dashboard)."""
    page = logged_in
    vault = admin.create_vault(name=_u("refresh"))  # no password → seamless restore
    vid = vault["id"]
    try:
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
        expect(page.locator("#vault-view-title")).to_have_text(vault["name"], timeout=10000)

        page.reload()

        # Still inside the same vault after the refresh.
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
        expect(page.locator("#vault-view-title")).to_have_text(vault["name"], timeout=10000)
    finally:
        admin.delete_vault(vid)


def test_vault_file_list_live_updates(logged_in: Page, admin):
    """A file added by someone else shows up without a manual reload (live poll)."""
    page = logged_in
    vault = admin.create_vault(name=_u("live"))
    vid = vault["id"]
    try:
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        # Simulate another user uploading a file out-of-band.
        name = _u("ext") + ".txt"
        admin.post(f"/vaults/{vid}/files", files=[("files", (name, b"hello", "text/plain"))])

        # The watcher (≈6s poll) should surface it without us reloading.
        expect(page.locator(f'#vault-files-table-body >> text="{name}"')).to_be_visible(timeout=15000)
    finally:
        admin.delete_vault(vid)


def test_logout_returns_to_login(logged_in: Page):
    """The Sign out button signs out, and the page is replaced by a new one on the sign-in screen that says
    nothing (a sign-out by hand gives no reason)."""
    page = logged_in
    with replaced(page):
        page.click("#profile-btn")
        page.click("#dropdown-logout-btn")
    expect_reason(page, None)


# --- June-16 appearance work: background palettes + centered empty states ----

def test_background_palette_picker(logged_in: Page):
    """Appearance in the account menu holds the background palettes; choosing one sets
    [data-bg] on <html> + marks it selected, and Slate (default) clears it.

    Membership of the set is owned by tests/test_ui_theme_palette.py, which
    holds the picker, both skins' CSS and the server allowlist to one list;
    this test pins the picker's own behaviour."""
    page = logged_in
    open_appearance(page)
    swatches = page.locator(".bg-swatch[data-bg]")
    expect(swatches).to_have_count(8)
    expect(swatches.first).to_be_visible()

    page.click('.bg-swatch[data-bg="navy"]')
    expect(page.locator("html")).to_have_attribute("data-bg", "navy")
    assert page.eval_on_selector(
        '.bg-swatch[data-bg="navy"]', "e => e.classList.contains('selected')"
    ), "navy swatch was not marked selected"

    page.click('.bg-swatch[data-bg="slate"]')
    assert page.get_attribute("html", "data-bg") is None, "Slate should clear data-bg (default)"


_CENTER_JS = """([ps, cs]) => {
    const p = document.querySelector(ps), c = document.querySelector(cs);
    if (!p || !c) return null;
    const pr = p.getBoundingClientRect(), cr = c.getBoundingClientRect();
    const leftGap = cr.left - pr.left, rightGap = pr.right - cr.right;
    return { leftGap: Math.round(leftGap), rightGap: Math.round(rightGap),
             centered: Math.abs(leftGap - rightGap) <= 6 };
}"""


def test_the_vaults_empty_state_is_centered(page: Page, admin):
    """A fresh user with none starred (everyone has a main vault) sees it centered in the content area (the shared
    .empty-state-center block), not top-left."""
    user = admin.create_user(role="user")
    try:
        _login(page, user["_username"], user["_password"])

        page.click('.sidebar-item[data-section="vaults"]')
        page.click("#vault-filter-fav")
        page.wait_for_selector("#vaults-list .empty-state-center", timeout=10000)
        # Waited for, not read once: the list is drawn again when its next load comes in.
        vaults = page.wait_for_function(
            _CENTER_JS, arg=["#vaults-list", "#vaults-list .empty-state-center p"], timeout=10000).json_value()
        assert vaults and vaults["centered"], f"vaults empty state not centered: {vaults}"
    finally:
        admin.delete_user(user["id"])


def test_the_temporary_credentials_empty_state_is_centered(page: Page, admin):
    user = admin.create_user(role="user")
    try:
        _login(page, user["_username"], user["_password"])
        page.click('.sidebar-item[data-section="temp-creds"]')
        page.wait_for_selector("#active-temp-creds .empty-state-center", timeout=10000)
        creds = page.wait_for_function(
            _CENTER_JS, arg=["#active-temp-creds", "#active-temp-creds .empty-state-center p"],
            timeout=10000).json_value()
        assert creds and creds["centered"], f"temp-creds empty state not centered: {creds}"
    finally:
        admin.delete_user(user["id"])


# --- Admin SFTP-auth + zero-knowledge policy UI (Settings + Users) -----------

def _gen_ssh_pubkey() -> str:
    """A real, parseable OpenSSH ed25519 public-key line for the add-key form."""
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization
    return ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode()


def _open_sftp_settings_tab(page: Page):
    page.click('.sidebar-item[data-section="settings"]')
    expect(page.locator("#settings-section")).to_be_visible(timeout=10000)
    page.click('#sidebar .sidebar-settings-item[data-tab="sftp"]')
    show_advanced(page, "sftp")
    expect(page.locator("#settings-tab-sftp")).to_be_visible(timeout=5000)
    save = page.locator("#save-all-settings-btn")
    expect(save).to_have_attribute("data-settings-ready", "true", timeout=15000)
    expect(save).to_be_enabled()


def test_settings_zero_knowledge_toggle_persists(logged_in: Page, admin):
    """The SFTP & Encryption tab's zero-knowledge toggle writes the
    zero_knowledge_enabled setting via Save All Changes."""
    page = logged_in
    before = bool(admin.get("/settings").json().get("zero_knowledge_enabled", False))
    try:
        _open_sftp_settings_tab(page)
        cb = page.locator("#setting-zero-knowledge-enabled")
        expect(cb).to_be_visible(timeout=5000)
        cb.check()  # force ON regardless of starting state
        page.click("#save-all-settings-btn")

        ok = False
        for _ in range(12):
            if admin.get("/settings").json().get("zero_knowledge_enabled") is True:
                ok = True
                break
            page.wait_for_timeout(300)
        assert ok, "zero_knowledge_enabled was not persisted from the UI"
    finally:
        admin.put("/settings", json={"zero_knowledge_enabled": before})


def test_settings_sftp_temp_cred_group_picker(logged_in: Page, admin):
    """Picking a department in the policy picker shows a removable chip and Save
    persists it into sftp_require_temp_cred_groups."""
    page = logged_in
    gname = _u("hs")
    gid = admin.post("/groups", json={"name": gname}).json()["id"]
    try:
        _open_sftp_settings_tab(page)
        # The freshly-created department is selectable in the picker.
        page.wait_for_selector('#sftp-temp-cred-group-picker .sftp-group-add', timeout=5000)
        page.select_option('#sftp-temp-cred-group-picker .sftp-group-add', gid)
        expect(page.locator('#sftp-temp-cred-group-picker .chip')).to_contain_text(gname)

        page.click("#save-all-settings-btn")
        ok = False
        for _ in range(12):
            if gid in (admin.get("/settings").json().get("sftp_require_temp_cred_groups") or []):
                ok = True
                break
            page.wait_for_timeout(300)
        assert ok, "picked department did not persist to sftp_require_temp_cred_groups"
    finally:
        admin.put("/settings", json={"sftp_require_temp_cred_groups": []})
        admin.delete(f"/groups/{gid}")


def test_user_sftp_password_auth_toggle_via_ui(logged_in: Page, admin):
    """Expanding a user and unchecking 'Allow password authentication' PATCHes
    sftp_password_auth off."""
    page = logged_in
    user = admin.create_user(role="user")
    uid = user["id"]
    try:
        page.click('.sidebar-item[data-section="users"]')
        search_users(page, user["_username"])
        page.wait_for_selector(f'.exp-row[data-id="{uid}"]', timeout=10000)
        page.click(f'.exp-row[data-id="{uid}"] .exp-toggle')

        toggle = page.locator(f'.sftp-access-toggle[data-user-id="{uid}"][data-field="sftp_password_auth"]')
        expect(toggle).to_be_visible(timeout=5000)
        toggle.uncheck()

        ok = False
        for _ in range(12):
            if admin.get(f"/users/{uid}").json().get("sftp_password_auth") is False:
                ok = True
                break
            page.wait_for_timeout(300)
        assert ok, "sftp_password_auth toggle did not persist"
    finally:
        admin.delete_user(uid)


def test_settings_sftp_group_picker_remove_persists(logged_in: Page, admin):
    """Removing a department chip and saving persists the REMOVAL (the dangerous
    direction: a relaxed department must actually be relaxed in storage)."""
    page = logged_in
    gname = _u("hs")
    gid = admin.post("/groups", json={"name": gname}).json()["id"]
    # Pre-seed the policy with this department via the API.
    admin.put("/settings", json={"sftp_require_temp_cred_groups": [gid]})
    try:
        _open_sftp_settings_tab(page)
        # The seeded department shows as a removable chip; remove it.
        chip = page.locator('#sftp-temp-cred-group-picker .chip', has_text=gname)
        expect(chip).to_be_visible(timeout=5000)
        page.click('#sftp-temp-cred-group-picker .sftp-group-remove')
        expect(page.locator('#sftp-temp-cred-group-picker .chip', has_text=gname)).to_have_count(0)

        page.click("#save-all-settings-btn")
        cleared = False
        for _ in range(12):
            if gid not in (admin.get("/settings").json().get("sftp_require_temp_cred_groups") or []):
                cleared = True
                break
            page.wait_for_timeout(300)
        assert cleared, "removing the department from the picker did not persist"
    finally:
        admin.put("/settings", json={"sftp_require_temp_cred_groups": []})
        admin.delete(f"/groups/{gid}")


def test_settings_sftp_policy_survives_groups_fetch_failure(logged_in: Page, admin):
    """Regression: a transient GET /groups failure must NOT let a later Save wipe
    the stored SFTP temp-cred policy. The picker goes read-only and Save omits the
    key, so the policy is preserved."""
    page = logged_in
    gname = _u("hs")
    gid = admin.post("/groups", json={"name": gname}).json()["id"]
    admin.put("/settings", json={"sftp_require_temp_cred_groups": [gid]})
    try:
        # Make the browser's GET /groups fail for this page.
        page.route("**/groups", lambda route: route.abort())

        page.click('.sidebar-item[data-section="settings"]')
        expect(page.locator("#settings-section")).to_be_visible(timeout=10000)
        page.click('#sidebar .sidebar-settings-item[data-tab="sftp"]')
        show_advanced(page, "sftp")
        # Degraded read-only state is shown, not a silently empty picker.
        expect(page.locator("#sftp-temp-cred-group-picker")).to_contain_text(
            "policy shown read-only", timeout=5000
        )

        # Save — saveAllSettings sends the whole settings object; this is exactly
        # the path that previously serialized an emptied policy and wiped it.
        page.click("#save-all-settings-btn")
        page.wait_for_timeout(1500)

        # The policy is intact.
        groups = admin.get("/settings").json().get("sftp_require_temp_cred_groups") or []
        assert gid in groups, "a /groups fetch failure silently wiped the SFTP policy on save"
    finally:
        page.unroute("**/groups")
        admin.put("/settings", json={"sftp_require_temp_cred_groups": []})
        admin.delete(f"/groups/{gid}")


def test_user_sftp_enabled_toggle_via_ui(logged_in: Page, admin):
    """Unchecking 'SFTP enabled' (the bigger hammer — blocks password AND key)
    PATCHes sftp_enabled off."""
    page = logged_in
    user = admin.create_user(role="user")
    uid = user["id"]
    try:
        page.click('.sidebar-item[data-section="users"]')
        search_users(page, user["_username"])
        page.wait_for_selector(f'.exp-row[data-id="{uid}"]', timeout=10000)
        page.click(f'.exp-row[data-id="{uid}"] .exp-toggle')

        toggle = page.locator(f'.sftp-access-toggle[data-user-id="{uid}"][data-field="sftp_enabled"]')
        expect(toggle).to_be_visible(timeout=5000)
        toggle.uncheck()

        ok = False
        for _ in range(12):
            if admin.get(f"/users/{uid}").json().get("sftp_enabled") is False:
                ok = True
                break
            page.wait_for_timeout(300)
        assert ok, "sftp_enabled toggle did not persist"
    finally:
        admin.delete_user(uid)


def test_zero_knowledge_vault_end_to_end(page: Page, admin):
    """Full browser zero-knowledge round-trip:
      create a ZK vault (passphrase + keypair set up client-side) →
      upload a file (encrypted in the browser) →
      PROVE the server stored ciphertext it cannot read →
      preview it (decrypted back to plaintext in the browser).

    Runs as a FRESH admin user so it always takes the first-time key-setup path
    (the shared admin's keypair may carry a dummy blob from the API tests)."""
    from conftest import ApiClient

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    user = admin.create_user(role="admin")          # fresh => no ECC keypair yet
    owner = ApiClient()                              # API view as the vault owner
    owner.login(user["_username"], user["_password"])

    vname = _u("zkvault")
    passphrase = "zk-pass-phrase-123"
    marker = _u("zkmark")
    secret = (f"ZERO-KNOWLEDGE-PAYLOAD {marker} ").encode() * 4
    fname = _u("secret") + ".txt"
    vid = None
    try:
        _login(page, user["_username"], user["_password"])

        # Set up the account encryption key FIRST, via the standalone flow — creating a
        # zero-knowledge vault now requires an existing key (the app no longer registers it inline
        # mid-create, which users mistook for the vault's password). Acknowledge the irrecoverability
        # warning, then enter+confirm the passphrase.
        page.click("#profile-btn")
        page.click("#encryption-key-btn")
        expect(page.locator("#encryption-key-modal")).to_be_visible(timeout=5000)
        page.click("#encryption-key-setup-btn")
        expect(page.locator("#confirm-modal")).to_be_visible(timeout=5000)
        page.click("#confirm-modal-confirm-btn")
        for _ in range(2):
            expect(page.locator("#confirm-modal-input")).to_be_visible(timeout=5000)
            page.fill("#confirm-modal-input", passphrase)
            page.click("#confirm-modal-confirm-btn")
        without_a_post_quantum_key(page)
        expect(page.locator("#encryption-key-status")).to_contain_text(
            "set up and active", timeout=15000
        )
        page.locator("#encryption-key-modal .close-modal-btn").first.click()
        expect(page.locator("#encryption-key-modal")).to_be_hidden(timeout=5000)

        # Now create the zero-knowledge vault — the key exists, so create proceeds directly (no prompt).
        page.click('.sidebar-item[data-section="vaults"]')
        page.click("#create-vault-btn")
        expect(page.locator("#create-vault-modal")).to_be_visible()
        page.fill("#vault-name", vname)
        expect(page.locator("#vault-type-group")).to_be_visible(timeout=5000)
        page.select_option("#vault-type", "zero_knowledge")
        # A zero-knowledge vault's real name (#vault-name) is now SEALED in the browser; the
        # server-visible name is the non-secret LABEL. Set it (to the same value here for simplicity)
        # so the round-trip can still find the vault by name, and so this exercises the label field.
        expect(page.locator("#vault-label-group")).to_be_visible(timeout=5000)
        page.fill("#vault-label", vname)
        page.click("#create-vault-form button[type=submit]")
        expect(page.locator("#create-vault-modal")).to_be_hidden(timeout=15000)

        match = [v for v in owner.get("/vaults").json() if v["name"] == vname]
        assert match, "ZK vault was not created"
        assert match[0]["type"] == "zero_knowledge"
        vid = match[0]["id"]

        # Open it and upload a file — the client encrypts before the bytes leave.
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
        page.set_input_files("#file-upload-input", files=[{
            "name": fname, "mimeType": "text/plain", "buffer": secret,
        }])

        fid = None
        for _ in range(40):
            items = owner.get(f"/vaults/{vid}/files").json()["items"]
            hit = [it for it in items if it["type"] == "file"]
            if hit:
                fid = hit[0]["id"]
                break
            page.wait_for_timeout(500)
        assert fid, "encrypted file never landed in the ZK vault"

        # PROOF of zero-knowledge CONTENT: what the server stored is NOT the plaintext.
        raw = owner.get(f"/vaults/{vid}/files/{fid}/download").content
        assert raw != secret, "server stored plaintext — NOT zero-knowledge!"
        assert len(raw) >= len(secret) + 12, "no AES-GCM IV/tag overhead — not encrypted"
        assert marker.encode() not in raw, "plaintext marker leaked into stored ciphertext"

        # PROOF of zero-knowledge NAME: the server returns NO plaintext name (only the
        # client ciphertext, ZK-marked) so it can't read the filename either...
        listed = next(it for it in owner.get(f"/vaults/{vid}/files").json()["items"] if it["id"] == fid)
        assert not listed.get("name"), f"server exposed plaintext ZK name: {listed.get('name')!r}"
        # A browser upload seals the name BOUND to the file's own id (v2 / zk2:), so it can't be
        # transposed to another row (the sealed id == this row id, which the browser passed at complete).
        assert (listed.get("enc_name") or "").startswith("zk2:"), "ZK name not stored obj-id-bound at rest"
        assert fname not in (owner.get(f"/vaults/{vid}/files").text), "plaintext name leaked into listing"
        # ...yet the BROWSER decrypts it and shows the real name in the file row.
        page.wait_for_selector(f'.file-name[data-file-name="{fname}"]', timeout=10000)

        # Preview decrypts in-browser back to the original plaintext.
        page.click(".file-name[data-file-id]")
        expect(page.locator("#file-preview-modal")).to_be_visible(timeout=10000)
        expect(page.locator("#file-preview-body")).to_contain_text(marker, timeout=10000)
    finally:
        if vid:
            owner.delete_vault(vid)
        admin.delete_user(user["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": False})


def test_zero_knowledge_upload_resumes_across_reload(page: Page, admin):
    """Zero-knowledge upload resume across a full page reload.

    A ZK upload encrypts the whole file in the browser and streams the CIPHERTEXT
    through the chunked uploader. We start one, upload only the first chunk, persist
    the encrypted blob to IndexedDB exactly as the live uploader does, then RELOAD —
    wiping all in-memory crypto state (DEK + private key + the ciphertext itself).
    Re-opening the vault must restore the upload from IndexedDB and finish it by
    replaying the remaining ciphertext chunks, with the server only ever seeing
    ciphertext (never the plaintext or the DEK) and reassembling the exact bytes."""
    from conftest import ApiClient

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    user = admin.create_user(role="admin")  # fresh => first-time key-setup path
    owner = ApiClient()
    owner.login(user["_username"], user["_password"])

    passphrase = "zk-resume-pass-123"
    marker = _u("zkresume")
    fname = _u("resumed") + ".txt"
    vid = None
    try:
        _login(page, user["_username"], user["_password"])
        vid = _create_zk_vault_via_ui(page, owner, passphrase)

        # Open the vault so the browser holds the unlocked key + DEK.
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        # Encrypt in-browser, start a chunked session, upload ONLY chunk 0, and persist
        # the full ciphertext to IndexedDB — the exact state of an interrupted ZK upload.
        setup = _zk_start_partial_upload(page, vid, fname, marker, persist=True)
        assert setup["totalChunks"] >= 2, "payload must span multiple chunks to prove resume"
        sid = setup["sid"]
        # Only the first chunk is on the server so far.
        assert owner.get(f"/vaults/{vid}/uploads/{sid}").json()["received_chunks"] == [0]

        # Drop the saved-view so restoreLastView() can't auto-open the vault on reload —
        # the EXPLICIT re-open below must be the sole trigger for the resume.
        page.evaluate("() => sessionStorage.removeItem('dv_nav')")

        # RELOAD: wipes in-memory ciphertext, DEK and private key.
        page.reload()
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)

        # Re-open the vault — loadVaultFiles() -> refreshResumable() restores the upload
        # from IndexedDB and auto-resumes it (no passphrase needed: resume just replays bytes).
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        # Opening a ZK vault requires unlocking first, and the reload wiped the in-memory key — so
        # supply the passphrase before the vault view (and the auto-resume behind it) appears.
        expect(page.locator("#confirm-modal-input")).to_be_visible(timeout=10000)
        page.fill("#confirm-modal-input", passphrase)
        page.click("#confirm-modal-confirm-btn")
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        # The resumed upload finishes and the file lands.
        f_item = None
        # Read the rehydrated record BEFORE the resume completes and prunes it.
        restored_blob_id = page.evaluate(
            "async (sid) => { const r = await zkUploadStore.get(sid); return r && r.blobId; }", sid)

        for _ in range(60):
            items = owner.get(f"/vaults/{vid}/files").json()["items"]
            hit = [it for it in items if it["type"] == "file"]  # ZK name is server-opaque
            if hit:
                f_item = hit[0]
                break
            page.wait_for_timeout(500)
        assert f_item, "resumed ZK upload never completed after reload"

        # The attempt token had to survive the same IndexedDB round trip as the object id, or the
        # resume could not have happened at all -- the server refuses a resume that re-declares a
        # different one, and refuses one that declares none. Checked against the tray item the
        # rehydrated page built, which is the value that was actually re-sent.
        assert setup["blobId"], "the setup never minted a token, so the check below is vacuous"
        assert restored_blob_id == setup["blobId"], (
            f"the attempt token did not survive the reload: {restored_blob_id!r} != "
            f"{setup['blobId']!r} -- the resume would have been refused")
        fid = f_item["id"]

        # The resumed upload completed under the SAME client id the name was sealed with (v2),
        # proving clientFileId survived the IndexedDB persist + rehydrate and was sent at complete.
        # Had it been lost, the server would have assigned a fresh id and the v2 name would be
        # undecryptable under the new row id.
        assert fid == setup["clientFileId"], (
            f"resumed file id {fid} != sealed client id {setup['clientFileId']} — the client "
            "file id was lost across resume (the sealed name would be undecryptable)")
        assert f_item.get("enc_name", "").startswith("zk2:"), (
            f"a browser upload must seal an obj-id-bound (zk2:) name, got {f_item.get('enc_name')!r}")

        # Proof: the server stored the EXACT ciphertext (byte-for-byte), not plaintext.
        import base64
        raw = owner.get(f"/vaults/{vid}/files/{fid}/download").content
        assert raw == base64.b64decode(setup["cipherB64"]), "resumed bytes are not the original ciphertext"
        assert raw != setup["plainText"].encode(), "server stored plaintext — NOT zero-knowledge!"
        assert marker.encode() not in raw, "plaintext marker leaked into stored ciphertext"

        # On completion the saved ciphertext is dropped from IndexedDB (no dead blob left).
        left = page.evaluate("async (sid) => await zkUploadStore.get(sid)", sid)
        assert left is None, "completed ZK upload left its ciphertext in IndexedDB"

    finally:
        if vid:
            owner.delete_vault(vid)
        admin.delete_user(user["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": False})


# The blocked-upload test that stood here drove two encryptions of one file into a collision and
# checked the row offered a way out of it. That collision no longer happens: resuming is asked for,
# so a second upload of a file already in flight opens its own session instead of being handed the
# first attempt's. The recovery flow it tested was removed with it, since nothing in this client can
# reach the refusals it rendered -- the server still refuses a mismatched resume, but only for a
# caller that names a session, which this one never does.


# A Standard-vault upload of two chunks, interrupted by the wire after its first chunk landed and
# then continued THE WAY A USER CONTINUES IT: the page is reloaded (so the tray rebuilds the row
# from the server, with no file in hand), the row's "Resume…" is clicked, and the chooser it opens
# is handed a file. Nothing about the row is built by hand -- that is the point: a row built with
# the sync flag beside `isZk: false` proved the run's check, and not that any shipped path reaches
# it, and for a re-pick none did.
_HALF = 5 * 1024 * 1024        # one browser chunk (CHUNK_SIZE); two chunks make the file


def _interrupt_reload_and_repick(page, admin, vid, name, first_half, second_half, repick_second_half,
                                 after_reload_js="() => {}"):
    """Returns {"puts": [...chunk indexes sent after the re-pick], "sid": the session id}."""
    # 1. Drop the file; the wire fails chunk 1's PUT once, so the run stops with chunk 0 landed.
    page.evaluate("""() => {
        const real = window.fetch;
        let failed = false;
        window.fetch = async (url, opts) => {
            if (!failed && opts && opts.method === 'PUT' && String(url).endsWith('/chunks/1')) {
                failed = true; window.fetch = real; throw new TypeError('network interrupted');
            }
            return real(url, opts);
        };
    }""")
    page.set_input_files("#file-upload-input", files=[{
        "name": name, "mimeType": "application/octet-stream", "buffer": first_half + second_half}])
    expect(page.locator("#upload-tray.show")).to_be_visible(timeout=8000)
    # The run stops on the failed PUT: the row is an error, offering Resume.
    expect(page.locator("#upload-tray .up-error")).to_be_visible(timeout=30000)
    sessions = None
    # The server holds exactly the first chunk.
    for _ in range(40):
        sessions = page.evaluate("""async (vid) => {
            const r = await fetch(`${API_BASE}/vaults/${vid}/uploads`, { headers: authHeaders(authToken) });
            const d = await r.json();
            return Array.isArray(d) ? d : (d.sessions || []);
        }""", vid)
        if sessions:
            break
        page.wait_for_timeout(250)
    assert sessions and len(sessions) == 1, sessions
    sid = sessions[0]["session_id"]
    held = page.evaluate("""async ([vid, sid]) => {
        const r = await fetch(`${API_BASE}/vaults/${vid}/uploads/${sid}`, { headers: authHeaders(authToken) });
        return (await r.json()).received_chunks;
    }""", [vid, sid])
    assert held == [0], f"the interruption did not land exactly chunk 0: {held}"

    # 2. Reload: the row comes back from the server with no file, and asks to be picked again.
    page.evaluate("() => sessionStorage.removeItem('dv_nav')")
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.click('.sidebar-item[data-section="vaults"]')
    page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
    page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
    # The rebuilt row: what it TELLS the user (the sentence the tray shows for a Standard row waiting
    # for its file) and what it OFFERS (the re-pick button). The status label is not asserted -- it
    # is not what the row renders for this state, and only a run of this test showed that.
    expect(page.locator("#upload-tray")).to_contain_text("click Resume and re-select the file", timeout=10000)
    expect(page.locator('#upload-tray button[data-up-action="resume"]')).to_be_visible(timeout=10000)
    # Count what the re-pick sends, and let a scenario shape the wire (e.g. strip the digests).
    page.evaluate("""() => {
        const real = window.fetch;
        window.__puts = [];
        window.fetch = async (url, opts) => {
            const m = String(url).match(/[/]chunks[/]([0-9]+)$/);
            if (m && opts && opts.method === 'PUT') window.__puts.push(Number(m[1]));
            return real(url, opts);
        };
    }""")
    page.evaluate(after_reload_js)

    # 3. The user clicks the row's Resume… and picks the file again -- edited or not.
    with page.expect_file_chooser() as chooser:
        page.click('#upload-tray button[data-up-action="resume"]')
    chooser.value.set_files({"name": name, "mimeType": "application/octet-stream",
                             "buffer": first_half + repick_second_half})

    # 4. It finishes and the file lands. Synchronised on the LISTING, which is durable and is the
    # claim: the tray's "Done" is a transient the tray clears a few seconds after, and a wait on it
    # is a race by construction (one run of this waited 118 polls on an already-hidden tray).
    for _ in range(240):
        if any(f.get("name") == name for f in admin.get(f"/vaults/{vid}/files").json()["items"]):
            break
        page.wait_for_timeout(250)
    else:
        raise AssertionError(f"{name} never appeared in the listing after the re-pick")
    return {"puts": page.evaluate("() => window.__puts"), "sid": sid}


@pytest.mark.ui
def test_a_resumed_upload_re_sends_the_parts_that_changed(logged_in: Page, admin):
    """The client half of resume integrity, on the path a user takes.

    The run has held every chunk the server reports to the digest recorded when it arrived, and
    re-sent one that no longer matches -- but only for a row restored across a reload. A re-pick
    fetched the server's list itself and started with it, so a file edited since, to the same
    length, was spliced onto the previous attempt's chunks and committed with a 200. The re-pick
    now defers to the run's check. Driven end to end: interrupt, reload, Resume…, pick the edited
    file, and look at what was sent and what was stored.
    """
    page = logged_in
    vault = admin.create_vault(name=_u("resumeverify"))
    vid = vault["id"]
    try:
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        a, b, z = b"A" * _HALF, b"B" * _HALF, b"Z" * _HALF
        out = _interrupt_reload_and_repick(page, admin, vid, "edited.bin", a, b, z)
        # Only the chunk the server already held is checked; it no longer matches, so it goes
        # again -- and ONLY it: chunk 0 still matches and is not re-sent.
        assert out["puts"] == [1], f"the re-pick sent {out['puts']}, not exactly the chunk that changed"

        listing = admin.get(f"/vaults/{vid}/files").json()["items"]
        fid = next(f["id"] for f in listing if f.get("name") == "edited.bin")
        stored = admin.get(f"/vaults/{vid}/files/{fid}/download").content
        assert stored == a + z, (
            "a resumed upload of an edited file stored the previous attempt's second half -- the "
            "changed chunk was not re-sent, so the object is part old and part new")
    finally:
        admin.delete_vault(vid)


@pytest.mark.ui
def test_a_resume_with_no_recorded_digests_re_sends_everything(logged_in: Page, admin):
    """The degraded case, which is the one that shipped broken.

    A chunk the server holds no digest for cannot be checked, so it has to be sent again. The first
    version skipped it -- and chunks written before this change have no digest at all, so the
    sessions most likely to be mid-resume when it lands were precisely the unprotected ones. The
    same user path as above; the wire is shaped after the reload to answer the session GET as an
    older build's server would, with no digests.
    """
    page = logged_in
    vault = admin.create_vault(name=_u("nodigest"))
    vid = vault["id"]
    try:
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        a, b, z = b"A" * _HALF, b"B" * _HALF, b"Z" * _HALF
        strip_digests = """() => {
            const real = window.fetch;
            window.fetch = async (url, opts) => {
                const r = await real(url, opts);
                if (/[/]uploads[/][^/]+$/.test(String(url)) && (!opts || !opts.method)) {
                    const d = await r.clone().json();
                    delete d.chunk_checksums;
                    return new Response(JSON.stringify(d), { status: 200, headers: { 'Content-Type': 'application/json' } });
                }
                return r;
            };
        }"""
        out = _interrupt_reload_and_repick(page, admin, vid, "legacy.bin", a, b, z, after_reload_js=strip_digests)
        # Nothing can vouch for chunk 0, so it goes again too.
        assert sorted(out["puts"]) == [0, 1], f"with no digests every held chunk must be re-sent; sent {out['puts']}"

        listing = admin.get(f"/vaults/{vid}/files").json()["items"]
        fid = next(f["id"] for f in listing if f.get("name") == "legacy.bin")
        stored = admin.get(f"/vaults/{vid}/files/{fid}/download").content
        assert stored == a + z, f"the re-picked file's bytes were not what landed"
    finally:
        admin.delete_vault(vid)


@pytest.mark.ui
def test_zk_content_v2_survives_a_real_upload_and_download(page: Page, admin):
    """The writer, end to end, through the stack a user actually touches.

    Everything else about this format is proven offline against fixtures, which says the bytes are
    right and says nothing about whether they survive the trip. This uploads a real file into a
    real zero-knowledge vault, and reads it back through the same
    decrypt seam a download uses.

    Three things have to hold and only this test covers all three at once: the server stores the new
    bytes untouched, the reader recognises them from the header without being told, and a file
    written under the OLD format in the same vault still opens afterwards. That last one is the
    whole reason readers ship before writers, and it is worth failing loudly if it stops being true.

    The chunk size is dropped to the grammar's floor so a small payload still spans several chunks.
    That is a writer-side choice by construction -- the size is recorded in each file's header and
    the reader takes it from there -- so this exercises the multi-chunk path without moving
    megabytes through a browser test.
    """
    from conftest import ApiClient

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    user = admin.create_user(role="admin")
    owner = ApiClient()
    owner.login(user["_username"], user["_password"])

    vid = None
    try:
        _login(page, user["_username"], user["_password"])
        vid = _create_zk_vault_via_ui(page, owner, "zk-content-v2-pass-1")
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        def _wait_for_files(count):
            for _ in range(40):
                rows = owner.get(f"/vaults/{vid}/files").json()["items"]
                if len(rows) >= count:
                    return rows
                page.wait_for_timeout(500)
            raise AssertionError(f"only {len(rows)} file(s) landed, expected {count}")

        # A file in the first format to read beside a version-2 one: sealed with the test's own writer,
        # because the page has none, and sent through the server's ordinary upload calls.
        legacy_name = _u("legacy") + ".txt"
        legacy_body = b"written before the version-2 writer\n" * 40
        _zk_upload_first_format(page, vid, legacy_name, legacy_body)
        _wait_for_files(1)

        # Small chunks for this page, so a short file still spans several.
        page.evaluate("""() => {
            const lib = eccLib();
            lib.V2_CONTENT_CHUNK_DEFAULT = lib.V2_CONTENT_CHUNK_MIN;
        }""")

        v2_name = _u("framed") + ".txt"
        v2_body = b"chunk-framed content, written by the browser\n" * 260   # ~11 KB, 3 chunks
        # Watch what the client DECLARES when it opens the session. The token sealed into the file
        # and the token the server matches attempts on have to be the same value, and the library
        # test can only prove the writer hands back what it sealed -- not that the wiring forwards
        # that specific value rather than minting a second one. Nothing caught that before.
        declared = []
        page.on("request", lambda r: (
            declared.append(r.post_data)
            if r.method == "POST" and r.url.endswith("/uploads") else None))
        page.set_input_files("#file-upload-input", files=[
            {"name": v2_name, "mimeType": "text/plain", "buffer": v2_body}])
        rows = _wait_for_files(2)

        # Read every row back through the seam a download calls, and match on CONTENT. The names
        # are sealed client-side, so which row is which is not something the server can be asked.
        found = {}
        for row in rows:
            plain = page.evaluate(
                """async ({ id, kv }) => {
                    const base = `${API_BASE}/vaults/${state.currentVault.id}/files/${id}`;
                    const r = await fetch(base + '/download',
                        { headers: authHeaders(authToken) });
                    const out = await zkMaybeDecryptBlob(await r.blob(), state.currentVault, kv, id);
                    return Array.from(new Uint8Array(await out.arrayBuffer()));
                }""",
                {"id": row["id"], "kv": page.evaluate("(id) => zkFileKeyVersion(id)", row["id"])})
            found[bytes(plain)] = row["id"]

        assert v2_body in found, (
            "the chunk-framed file did not read back as what was sent")
        assert legacy_body in found, (
            "the file written before the switch stopped reading once the v2 writer ran")
        v2_id = found[v2_body]

        # What the server holds. It never had a key, so this is the writer's own output verbatim --
        # and it must carry the new header, or the round trip above passed on the legacy format.
        stored = owner.get(f"/vaults/{vid}/files/{v2_id}/download").content
        assert stored[:6] == b"DVZ2\x02\x04", (
            f"stored bytes do not start with a version-2 content header: {stored[:8]!r}")
        assert v2_body[:60] not in stored, "plaintext reached the server"
        chunk_size = int.from_bytes(stored[8:12], "big")
        assert chunk_size == 4096, chunk_size
        # Exact, not approximate: 28 bytes of file header, then every chunk pays 28 for its nonce
        # and tag. A trailing empty chunk or a missing one both fail here.
        chunks = max(1, -(-len(v2_body) // chunk_size))
        assert len(stored) == 28 + chunks * 28 + len(v2_body), (
            f"{len(stored)} stored bytes for {len(v2_body)} plaintext in {chunks} chunks")

        legacy_stored = owner.get(f"/vaults/{vid}/files/{found[legacy_body]}/download").content
        assert legacy_stored[:4] != b"DVZ2", "the pre-switch file was rewritten"

        sealed = stored[12:28].hex()
        v2_inits = [json.loads(b) for b in declared if b and "blob_id" in b]
        assert v2_inits, f"no upload-init body was captured: {declared}"
        assert any(i.get("blob_id") == sealed for i in v2_inits), (
            f"the session declared {[i.get('blob_id') for i in v2_inits]} but the file header "
            f"seals {sealed} -- the server would be matching attempts on a different token than "
            "the one the bytes are bound to")
    finally:
        if vid:
            owner.delete_vault(vid)
        admin.delete_user(user["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": False})


@pytest.mark.ui
def test_zk_content_v2_written_after_a_rekey_binds_the_new_epoch(browser, admin):
    """The one binding in this format with nothing behind it, until now.

    The content key derives from the DEK epoch and every chunk authenticates it. A review mutation
    replacing the epoch the upload path passes with a hardcoded ``1`` passed the entire suite --
    including the other end-to-end test here, which creates a fresh vault where the current epoch
    *is* 1, so the mutation is a no-op there. Nothing rotated a DEK and then wrote v2 content.

    What that costs if it regresses: the upload is ACCEPTED, because the epoch the server checks is
    declared separately by the client and is correct. The file is stamped at the new epoch, and on
    download the reader passes that epoch and the content fails to authenticate. An intact file,
    the right key, and a permanent "damaged" -- with no path in the UI that would ever retry at the
    old epoch.

    A real rotation is the only way to test it: the epoch cannot be faked, because the server
    re-reads the vault under its own lock and refuses an upload declaring anything else. So this
    revokes a real member, which is what bumps the epoch.
    """
    from conftest import ApiClient, BASE_URL

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    ua = admin.create_user(role="admin")
    ub = admin.create_user(role="admin")
    ca = ApiClient(); ca.login(ua["_username"], ua["_password"])
    cb = ApiClient(); cb.login(ub["_username"], ub["_password"])

    vid_a = vid_b = None
    ctx_a = browser.new_context(base_url=BASE_URL)
    ctx_b = browser.new_context(base_url=BASE_URL)
    page_a = ctx_a.new_page()
    page_b = ctx_b.new_page()
    try:
        _login(page_a, ua["_username"], ua["_password"])
        vid_a = _create_zk_vault_via_ui(page_a, ca, "rotate-pass-A-123")
        page_a.click('.sidebar-item[data-section="vaults"]')
        page_a.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid_a}"]', timeout=10000)
        page_a.click(f'.open-vault-btn[data-vault-id="{vid_a}"]')
        expect(page_a.locator("#vault-view-section")).to_be_visible(timeout=10000)

        # B needs a keypair of their own before A can grant them the DEK.
        _login(page_b, ub["_username"], ub["_password"])
        vid_b = _create_zk_vault_via_ui(page_b, cb, "rotate-pass-B-123")
        page_a.click('[data-vault-tab="permissions"]')
        page_a.click("#add-permission-btn")
        expect(page_a.locator("#vault-grant-modal")).to_be_visible(timeout=5000)
        page_a.fill("#vault-grant-search", ub["_username"])
        page_a.wait_for_selector(f'#vault-grant-list input[value="{ub["id"]}"]', timeout=8000)
        page_a.check(f'#vault-grant-list input[value="{ub["id"]}"]')
        page_a.click("#vault-grant-confirm")
        expect(page_a.locator("#vault-grant-modal")).to_be_hidden(timeout=15000)
        for _ in range(20):
            if cb.get(f"/ecc/vaults/{vid_a}/keys").json().get("has_access"):
                break
            page_a.wait_for_timeout(300)

        # Revoking B rotates the DEK forward. This is what makes the epoch something other than 1.
        page_a.click(
            f'button[data-action="revoke-permission"][data-user-id="{ub["id"]}"]')
        expect(page_a.locator("#confirm-modal")).to_be_visible(timeout=5000)
        page_a.click("#confirm-modal-confirm-btn")
        rotated = False
        for _ in range(40):
            if ca.get(f"/ecc/vaults/{vid_a}/keys").json().get("current_dek_version") == 2:
                rotated = True
                break
            page_a.wait_for_timeout(300)
        assert rotated, "the revoke did not rotate the DEK, so this test would prove nothing"

        page_a.click('[data-vault-tab="files"]')
        page_a.evaluate("""() => {
            const lib = eccLib();
            lib.V2_CONTENT_CHUNK_DEFAULT = lib.V2_CONTENT_CHUNK_MIN;
        }""")
        name = _u("epoch2") + ".txt"
        body = b"written under the second epoch\n" * 200
        page_a.set_input_files("#file-upload-input", files=[
            {"name": name, "mimeType": "text/plain", "buffer": body}])

        row = None
        for _ in range(40):
            hit = [it for it in ca.get(f"/vaults/{vid_a}/files").json()["items"]
                   if it["type"] == "file" and it.get("key_version") == 2]
            if hit:
                row = hit[0]
                break
            page_a.wait_for_timeout(500)
        assert row, "the epoch-2 upload never landed"

        stored = ca.get(f"/vaults/{vid_a}/files/{row['id']}/download").content
        assert stored[:6] == b"DVZ2\x02\x04", (
            f"the file is not chunk-framed: {stored[:8]!r}")

        plain = page_a.evaluate(
            """async ({ id }) => {
                const r = await fetch(
                    `${API_BASE}/vaults/${state.currentVault.id}/files/${id}/download`,
                    { headers: authHeaders(authToken) });
                const out = await zkMaybeDecryptBlob(await r.blob(), state.currentVault,
                    zkFileKeyVersion(id), id);
                return Array.from(new Uint8Array(await out.arrayBuffer()));
            }""",
            {"id": row["id"]})
        assert bytes(plain) == body, (
            "a file written after a rotation did not read back -- the content is bound to an "
            "epoch other than the one the row was stamped with")
    finally:
        for client, v in ((ca, vid_a), (cb, vid_b)):
            if v:
                try:
                    client.delete_vault(v)
                except Exception:                      # noqa: BLE001 - teardown, best effort
                    pass
        admin.delete_user(ua["id"])
        admin.delete_user(ub["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": False})
        ctx_a.close()
        ctx_b.close()


_LEGACY_JS = (Path(__file__).resolve().parent / "js" / "legacy_writers.js").read_text(encoding="utf-8")


def _first_format_writer(page: Page) -> None:
    """Give the page the first-format writer the client no longer has, as the global LegacyWriters."""
    page.evaluate(_LEGACY_JS + "\nundefined;")


def _zk_upload_first_format(page: Page, vid: str, fname: str, body: bytes) -> None:
    """Store a file in the first content format in the open vault, as a page from before version 2 did."""
    _first_format_writer(page)
    status = page.evaluate(
        """async ({ vid, fname, body }) => {
            const kv = await zkGetCurrentDekVersion(vid);
            const dek = await zkGetVaultDek(vid, kv);
            const cipher = await LegacyWriters.encryptFile(new Uint8Array(body), dek);
            const fileId = zkNewObjId();
            const headers = authHeaders(authToken);
            const json = { ...headers, 'Content-Type': 'application/json' };
            const base = `${API_BASE}/vaults/${vid}/uploads`;
            const init = await fetch(base, { method: 'POST', headers: json, body: JSON.stringify({
                total_size: cipher.byteLength, total_chunks: 1, chunk_size: cipher.byteLength,
                folder_id: null, zk_key_version: kv,
                enc_name: await eccLib().encryptName(fname, dek, vid, 'name', kv, fileId),
                enc_mime: await eccLib().encryptName('text/plain', dek, vid, 'mime', kv, fileId),
                name_bi: await eccLib().nameBlindIndex(fname, dek, vid, kv),
                file_id: fileId, blob_id: zkNewObjId().replaceAll('-', '') }) });
            const sid = (await init.json()).session_id;
            const put = await fetch(`${base}/${sid}/chunks/0`, { method: 'PUT',
                headers: { ...headers, 'Content-Type': 'application/octet-stream' }, body: cipher });
            const done = await fetch(`${base}/${sid}/complete`, { method: 'POST', headers: json,
                body: JSON.stringify({ file_id: fileId }) });
            return [init.status, put.status, done.status];
        }""",
        {"vid": vid, "fname": fname, "body": list(body)})
    assert all(200 <= s < 300 for s in status), status


def _zk_start_partial_upload(page: Page, vid: str, fname: str, marker: str,
                             chunk_size: int = 64, persist: bool = True):
    """In-browser: encrypt a known plaintext under the vault DEK, start a chunked upload,
    PUT only chunk 0, and (optionally) persist the full ciphertext to IndexedDB the way the
    live uploader does — i.e. the exact on-disk + in-browser state of an interrupted ZK
    upload. Returns {sid, totalChunks, cipherB64, plainText}. Assumes the vault is open so
    the unlocked key + DEK are in memory."""
    _first_format_writer(page)
    return page.evaluate(
        """async ({ vid, fname, marker, chunkSize, persist }) => {
            const enc = new TextEncoder();
            const plain = enc.encode(('ZK-RESUME-PAYLOAD ' + marker + ' ').repeat(20));
            const kv = await zkGetCurrentDekVersion(vid);
            const dek = await zkGetVaultDek(vid, kv);
            const cipher = new Uint8Array(await LegacyWriters.encryptFile(plain.buffer, dek));
            const total = cipher.byteLength;
            const totalChunks = Math.ceil(total / chunkSize);
            // Zero-knowledge: client-generate the file id and SEAL the name/MIME BOUND to it (v2),
            // exactly as the live uploader does; never send the plaintext. The id is persisted with
            // the ciphertext so a resume can complete under the same id the name was sealed under.
            const clientFileId = zkNewObjId();
            // Which encryption attempt these bytes are from. Persisted with the ciphertext so a
            // resume re-declares the same one -- the server refuses a resume that does not.
            const blobId = zkNewObjId().replaceAll('-', '');
            const encName = await eccLib().encryptName(fname, dek, vid, 'name', kv, clientFileId);
            const encMime = await eccLib().encryptName('text/plain', dek, vid, 'mime', kv, clientFileId);
            const nameBi = await eccLib().nameBlindIndex(fname, dek, vid, kv);
            const auth = authHeaders(authToken);   // the session's cookie, named
            const initRes = await fetch(`${API_BASE}/vaults/${vid}/uploads`, {
                method: 'POST', headers: { ...auth, 'Content-Type': 'application/json' },
                body: JSON.stringify({ total_size: total,
                    total_chunks: totalChunks, chunk_size: chunkSize,
                    folder_id: null, zk_key_version: kv,
                    enc_name: encName, enc_mime: encMime, name_bi: nameBi,
                    file_id: clientFileId, blob_id: blobId }),
            });
            const sid = (await initRes.json()).session_id;
            await fetch(`${API_BASE}/vaults/${vid}/uploads/${sid}/chunks/0`, {
                method: 'PUT', headers: { ...auth, 'Content-Type': 'application/octet-stream' },
                body: cipher.slice(0, Math.min(chunkSize, total)),
            });
            if (persist) {
                await zkUploadStore.put({ sessionId: sid, vaultId: vid, fileName: fname,
                    totalSize: total, mimeType: 'text/plain', folderId: null, keyVersion: kv,
                    totalChunks, chunkSize, blob: new Blob([cipher], { type: 'text/plain' }),
                    encName, encMime, nameBi, clientFileId, blobId, createdAt: Date.now() });
            }
            let bin = ''; for (const b of cipher) bin += String.fromCharCode(b);
            return { sid, totalChunks, cipherB64: btoa(bin), clientFileId, blobId,
                     plainText: new TextDecoder().decode(plain) };
        }""",
        {"vid": vid, "fname": fname, "marker": marker, "chunkSize": chunk_size, "persist": persist},
    )


def test_zero_knowledge_upload_not_resumable_without_local_ciphertext(page: Page, admin):
    """If the encrypted bytes aren't on THIS device (different browser, or storage cleared),
    a ZK upload must NOT silently resume — re-encrypting would not match the server chunks
    and the plaintext is gone. It surfaces as not-resumable and never auto-completes."""
    from conftest import ApiClient

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    user = admin.create_user(role="admin")
    owner = ApiClient()
    owner.login(user["_username"], user["_password"])

    vid = None
    fname = _u("nolocal") + ".txt"
    try:
        _login(page, user["_username"], user["_password"])
        vid = _create_zk_vault_via_ui(page, owner, "zk-nolocal-pass-1")
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        # Partial server-side upload, but DO NOT persist the ciphertext locally.
        setup = _zk_start_partial_upload(page, vid, fname, _u("m"), persist=False)
        sid = setup["sid"]

        page.evaluate("() => sessionStorage.removeItem('dv_nav')")
        page.reload()
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        # Opening a ZK vault requires unlocking first, and the reload wiped the in-memory key.
        expect(page.locator("#confirm-modal-input")).to_be_visible(timeout=10000)
        page.fill("#confirm-modal-input", "zk-nolocal-pass-1")
        page.click("#confirm-modal-confirm-btn")
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        # The tray surfaces it as not-resumable here (no auto-resume, honest message).
        expect(page.locator("#upload-tray")).to_contain_text("isn't on this device", timeout=8000)

        # It must NOT have auto-completed (no plaintext upload, no spurious finish): the
        # file never appears and the server still has only chunk 0.
        page.wait_for_timeout(3000)
        assert not any(it["type"] == "file" for it in owner.get(f"/vaults/{vid}/files").json()["items"]), \
            "ZK upload completed without the local ciphertext — should be impossible"
        assert owner.get(f"/vaults/{vid}/uploads/{sid}").json()["received_chunks"] == [0]
    finally:
        if vid:
            owner.delete_vault(vid)
        admin.delete_user(user["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": False})


def test_zero_knowledge_upload_init_persists_client_file_id(page: Page, admin):
    """The production upload path (_init) MUST persist the client-generated file id to IndexedDB,
    so a resume completes under the SAME id the v2 name was sealed with. This drives the real
    uploadManager._init (not a hand-rolled persist) and asserts the record it writes carries that
    id. Without it, a real UI upload interrupted by a reload would resume, complete under a fresh
    server id, and leave the obj-id-bound (zk2:) name permanently undecryptable."""
    from conftest import ApiClient

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    user = admin.create_user(role="admin")
    owner = ApiClient()
    owner.login(user["_username"], user["_password"])

    vid = None
    fname = _u("initpersist") + ".txt"
    try:
        _login(page, user["_username"], user["_password"])
        vid = _create_zk_vault_via_ui(page, owner, "zk-initpersist-pass-1")
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        _first_format_writer(page)
        out = page.evaluate(
            """async ({ vid, fname }) => {
                const kv = await zkGetCurrentDekVersion(vid);
                const dek = await zkGetVaultDek(vid, kv);
                // Build the item exactly as the ZK seal loop + enqueueNamed do: a client-generated
                // id, a per-attempt token, and a name/MIME SEALED bound to the id (v2).
                const clientFileId = zkNewObjId();
                const blobId = zkNewObjId().replaceAll('-', '');
                const cipher = new Uint8Array(await LegacyWriters.encryptFile(
                    new TextEncoder().encode('INIT-PERSIST ' + fname + ' ').buffer, dek));
                // Watch the wire. Persisting the right value proves nothing on its own -- the
                // record is written from the same object the request is built from, so a client
                // that SENT something else would still persist correctly and pass.
                let sentBlob = null, sentFileId = null;
                const realFetch = window.fetch;
                window.fetch = async (url, opts) => {
                    if (String(url).endsWith('/uploads') && opts && opts.method === 'POST') {
                        try {
                            const b = JSON.parse(opts.body);
                            sentBlob = b.blob_id; sentFileId = b.file_id;
                        } catch (_) { /* not ours */ }
                    }
                    return realFetch(url, opts);
                };
                const it = {
                    id: uploadManager._newId(), file: new File([cipher], fname, { type: 'text/plain' }),
                    vaultId: vid, folderId: null, fileName: fname,
                    totalSize: cipher.byteLength, totalChunks: 1, chunkSize: 1 << 20,
                    sessionId: null, received: new Set(),
                    status: 'queued', error: null, paused: false, cancelled: false,
                    zkKeyVersion: kv, isZk: true,
                    encName: await eccLib().encryptName(fname, dek, vid, 'name', kv, clientFileId),
                    encMime: await eccLib().encryptName('text/plain', dek, vid, 'mime', kv, clientFileId),
                    nameBi: await eccLib().nameBlindIndex(fname, dek, vid, kv),
                    clientFileId, blobId,
                };
                // Drive the PRODUCTION persist path: _init starts the server session and writes the
                // resume record to IndexedDB (the line a resume depends on).
                await uploadManager._init(it);
                const rec = await zkUploadStore.get(it.sessionId);
                // Clean up: abandon the server session + drop the record (we never complete it).
                window.fetch = realFetch;
                try {
                    await fetch(`${API_BASE}/vaults/${vid}/uploads/${it.sessionId}`,
                        { method: 'DELETE', headers: authHeaders(authToken) });
                } catch (_) { /* best effort */ }
                await zkUploadStore.delete(it.sessionId);
                return { expected: clientFileId, persisted: rec && rec.clientFileId,
                         encName: rec && rec.encName,
                         expectedBlob: blobId, persistedBlob: rec && rec.blobId,
                         sentBlob, sentFileId };
            }""",
            {"vid": vid, "fname": fname},
        )
        assert out["persisted"] == out["expected"], (
            "_init did not persist clientFileId to IndexedDB — a resumed UI upload would complete "
            "under a fresh id and the v2 name would be undecryptable")
        # The attempt token, on the wire and in storage. The server refuses a resume that declares
        # a different one, so a client that minted a fresh token per request, or persisted none,
        # would strand every interrupted encrypted upload. Both of those passed before this.
        assert out["expectedBlob"], "the item carried no attempt token, so the checks below are vacuous"
        assert out["sentBlob"] == out["expectedBlob"], (
            f"_init sent attempt token {out['sentBlob']!r}, not the item's {out['expectedBlob']!r} "
            "— a resume would re-declare a value the session never saw and be refused")
        assert out["sentFileId"] == out["expected"], (
            f"_init sent object id {out['sentFileId']!r}, not the item's {out['expected']!r}")
        assert out["persistedBlob"] == out["expectedBlob"], (
            "_init did not persist the attempt token — a resumed upload could not re-declare it")
        assert (out["encName"] or "").startswith("zk2:"), "the persisted resume record holds a non-v2 name"
    finally:
        if vid:
            owner.delete_vault(vid)
        admin.delete_user(user["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": False})


def test_zero_knowledge_upload_cancel_and_prune_clear_indexeddb(page: Page, admin):
    """Cancelling a ZK upload deletes both the server session and the saved ciphertext, and
    the TTL prune evicts stale records — so abandoned uploads leave no dead encrypted blobs."""
    from conftest import ApiClient

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    user = admin.create_user(role="admin")
    owner = ApiClient()
    owner.login(user["_username"], user["_password"])

    vid = None
    fname = _u("cancelled") + ".txt"
    try:
        _login(page, user["_username"], user["_password"])
        vid = _create_zk_vault_via_ui(page, owner, "zk-cancel-pass-1")
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        setup = _zk_start_partial_upload(page, vid, fname, _u("m"), persist=True)
        sid = setup["sid"]
        assert page.evaluate("async (sid) => (await zkUploadStore.get(sid)) != null", sid)

        # Cancel through the manager: it must delete the server session AND the IDB record.
        cancelled = page.evaluate(
            """async ({ sid, vid, fname, total, totalChunks }) => {
                const id = 'test_' + sid;
                uploadManager.items.set(id, { id, file: new Blob([new Uint8Array(total)]),
                    vaultId: vid, folderId: null, fileName: fname, totalSize: total,
                    totalChunks, chunkSize: 64, sessionId: sid, received: new Set(),
                    status: 'paused', paused: true, cancelled: false, isZk: true, zkKeyVersion: 1 });
                await uploadManager.cancel(id);
                return { rec: await zkUploadStore.get(sid) };
            }""",
            {"sid": sid, "vid": vid, "fname": fname,
             "total": setup["totalChunks"] * 64, "totalChunks": setup["totalChunks"]},
        )
        assert cancelled["rec"] is None, "cancel left the ciphertext in IndexedDB"
        # Server-side cancel marks the session failed + drops its chunks, so it's no longer
        # offered as resumable (mirrors test_api_files.test_chunked_upload_cancel).
        assert all(s["session_id"] != sid for s in owner.get(f"/vaults/{vid}/uploads").json()), \
            "cancel left the session resumable"

        # TTL prune: an old record is evicted; a fresh one survives.
        pruned = page.evaluate(
            """async (vid) => {
                await zkUploadStore.put({ sessionId: 'old-sid', vaultId: vid, blob: new Blob(['x']),
                    totalChunks: 1, chunkSize: 64, createdAt: Date.now() - 60 * 60 * 1000 });
                await zkUploadStore.put({ sessionId: 'new-sid', vaultId: vid, blob: new Blob(['y']),
                    totalChunks: 1, chunkSize: 64, createdAt: Date.now() });
                await zkUploadStore.pruneOlderThan(30 * 60 * 1000);
                const o = await zkUploadStore.get('old-sid');
                const n = await zkUploadStore.get('new-sid');
                await zkUploadStore.delete('new-sid');
                return { oldGone: o == null, newKept: n != null };
            }""",
            vid,
        )
        assert pruned["oldGone"], "pruneOlderThan did not evict the stale record"
        assert pruned["newKept"], "pruneOlderThan evicted a fresh record"
    finally:
        if vid:
            owner.delete_vault(vid)
        admin.delete_user(user["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": False})


def test_zero_knowledge_upload_store_cleared_on_logout(logged_in: Page):
    """logout() must wipe the ZK upload store so an interrupted upload's ciphertext can't
    sit at rest on a shared machine after the user leaves (parity with the key scrub)."""
    page = logged_in
    had = page.evaluate(
        """async () => {
            await zkUploadStore.put({ sessionId: 'logout-sid', vaultId: 'v', blob: new Blob(['z']),
                totalChunks: 1, chunkSize: 64, createdAt: Date.now() });
            return (await zkUploadStore.get('logout-sid')) != null;
        }"""
    )
    assert had, "precondition: record was stored"
    # logout() fires zkUploadStore.clear() (fail-soft); the store is read from the page that replaces this one.
    with replaced(page):
        page.evaluate("() => logout()")
    after = page.evaluate("() => zkUploadStore.get('logout-sid')")
    assert after is None, "logout did not clear the ZK upload store"


def test_zk_upload_store_surfaces_quota_exceeded(logged_in: Page):
    """zkUploadStore.put must REPORT a storage failure rather than swallow it — otherwise a
    full IndexedDB silently drops the ciphertext and 'resumable' silently isn't. A normal put
    returns {ok:true}; a put that hits QuotaExceededError returns {ok:false, quota:true}."""
    page = logged_in
    res = page.evaluate(
        """async () => {
            // Baseline: a normal put succeeds and reports ok.
            const ok = await zkUploadStore.put({ sessionId: 'quota-ok', vaultId: 'v',
                blob: new Blob(['x']), createdAt: Date.now() });
            await zkUploadStore.delete('quota-ok');
            // Force the next put to hit a storage-quota error by making the object-store put
            // throw a QuotaExceededError DOMException (engines raise it sync or via the
            // request 'error' event; the sync throw exercises the classifier deterministically).
            const proto = IDBObjectStore.prototype;
            const orig = proto.put;
            proto.put = function () { throw new DOMException('mock quota', 'QuotaExceededError'); };
            let quota;
            try {
                quota = await zkUploadStore.put({ sessionId: 'quota-fail', vaultId: 'v',
                    blob: new Blob(['y']), createdAt: Date.now() });
            } finally {
                proto.put = orig;
            }

            // ASYNC path: the more common real-engine surface for QuotaExceededError is an
            // async IDBRequest 'error' event that aborts the transaction (NOT a sync throw).
            // Simulate it: a stubbed put returns a fake request, then on a microtask fires its
            // onerror with a quota DOMException and aborts the real tx — so put() must resolve
            // {ok:false, quota:true} via the tx.onabort -> _putResult(reqErr) path. (This guards
            // the fix that REMOVED preventDefault(), which previously let the tx commit ok:true.)
            const origAsync = proto.put;
            proto.put = function () {
                const tx = this.transaction;
                const fakeReq = {};
                Promise.resolve().then(() => {
                    fakeReq.error = new DOMException('mock async quota', 'QuotaExceededError');
                    if (fakeReq.onerror) fakeReq.onerror({ target: fakeReq });
                    try { tx.abort(); } catch (_) {}
                });
                return fakeReq;
            };
            let quotaAsync;
            try {
                quotaAsync = await zkUploadStore.put({ sessionId: 'quota-async', vaultId: 'v',
                    blob: new Blob(['z']), createdAt: Date.now() });
            } finally {
                proto.put = origAsync;
            }
            return { ok, quota, quotaAsync };
        }"""
    )
    assert res["ok"]["ok"] is True, res["ok"]
    assert res["quota"]["ok"] is False, res["quota"]
    assert res["quota"]["quota"] is True, "sync quota error was not classified as a quota failure"
    assert res["quotaAsync"]["ok"] is False, res["quotaAsync"]
    assert res["quotaAsync"]["quota"] is True, "async quota error was not classified as a quota failure"


def test_zk_resume_persistence_unavailable_quiet_and_render_note(logged_in: Page):
    """Two UX invariants of the quota change: (a) IndexedDB being entirely unavailable is the
    documented QUIET graceful degrade — no warning toast, but the item is flagged not-persisted;
    (b) render() shows a 'not resumable' note for an in-flight ZK upload whose ciphertext
    persistence failed, and hides it once the upload is done."""
    page = logged_in
    res = page.evaluate(
        """async () => {
            // (a) unavailable -> no warning, but resumePersisted=false and no warning text.
            let warned = null;
            const origWarn = window.showWarning;
            window.showWarning = (m) => { warned = m; };
            const itA = { id: 'note_a', isZk: true };
            try { uploadManager._noteResumePersistence(itA, { ok: false, unavailable: true }); }
            finally { window.showWarning = origWarn; }

            // (b) render() flags an in-flight non-persisted ZK upload, and unflags it when done.
            const itB = { id: 'note_b', isZk: true, file: new Blob(['x']), fileName: 'n.bin',
                totalSize: 1, totalChunks: 1, chunkSize: 1, received: new Set(),
                status: 'uploading', resumePersisted: false, resumeWarning: 'nope', vaultId: 'v' };
            uploadManager.items.set('note_b', itB);
            uploadManager.render();
            const flagged = !!document.querySelector('#upload-tray .up-warn');
            itB.status = 'done';
            uploadManager.render();
            const hiddenWhenDone = !document.querySelector('#upload-tray .up-warn');
            uploadManager.items.delete('note_b');
            uploadManager.render();
            return { warnedUnavailable: warned, aWarning: itA.resumeWarning,
                     aPersisted: itA.resumePersisted, flagged, hiddenWhenDone };
        }"""
    )
    assert res["warnedUnavailable"] is None, "IndexedDB-unavailable wrongly surfaced a warning"
    assert res["aWarning"] is None
    assert res["aPersisted"] is False
    assert res["flagged"], "render did not flag an in-flight non-persisted ZK upload 'not resumable'"
    assert res["hiddenWhenDone"], "the 'not resumable' note must disappear once the upload is done"


def test_zero_knowledge_upload_quota_fallback_completes_and_warns(page: Page, admin):
    """Quota-exceeded FALLBACK: if the ciphertext can't be persisted for resume (storage
    full), the upload must STILL complete and the user must be WARNED that it won't survive a
    reload — rather than the persistence failing silently. Drives a real ZK upload through
    uploadManager with put() forced to report a quota failure."""
    from conftest import ApiClient

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    user = admin.create_user(role="admin")
    owner = ApiClient()
    owner.login(user["_username"], user["_password"])

    vid = None
    fname = _u("quotafallback") + ".txt"
    try:
        _login(page, user["_username"], user["_password"])
        vid = _create_zk_vault_via_ui(page, owner, "zk-quota-pass-1")
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        _first_format_writer(page)
        out = page.evaluate(
            """async ({ vid, fname }) => {
                const kv = await zkGetCurrentDekVersion(vid);
                const dek = await zkGetVaultDek(vid, kv);
                const enc = new TextEncoder();
                const plain = enc.encode(('QUOTA-FALLBACK ' + fname + ' ').repeat(25));
                const cipher = new Uint8Array(await LegacyWriters.encryptFile(plain.buffer, dek));
                const clientFileId = zkNewObjId();
                const blobId = zkNewObjId().replaceAll('-', '');
                const encName = await eccLib().encryptName(fname, dek, vid, 'name', kv, clientFileId);
                const encMime = await eccLib().encryptName('text/plain', dek, vid, 'mime', kv, clientFileId);
                const nameBi = await eccLib().nameBlindIndex(fname, dek, vid, kv);
                const chunkSize = 64;
                const blob = new Blob([cipher], { type: 'text/plain' });

                // Force every resume-persistence to report a storage-quota failure (no save).
                const origPut = zkUploadStore.put;
                let putCalls = 0;
                zkUploadStore.put = async () => { putCalls++; return { ok: false, quota: true }; };
                let warned = null;
                const origWarn = window.showWarning;
                window.showWarning = (m) => { warned = m; };

                const id = uploadManager._newId();
                const it = { id, file: blob, vaultId: vid, folderId: null, fileName: fname,
                    totalSize: cipher.byteLength,
                    totalChunks: Math.ceil(cipher.byteLength / chunkSize), chunkSize,
                    sessionId: null, received: new Set(),
                    status: 'queued', error: null, paused: false, cancelled: false,
                    zkKeyVersion: kv, isZk: true, encName, encMime, nameBi, clientFileId, blobId };
                uploadManager.items.set(id, it);
                try {
                    await uploadManager.run(id);   // resolves when the upload finishes/fails
                } finally {
                    zkUploadStore.put = origPut;
                    window.showWarning = origWarn;
                }
                // Nothing should have been persisted for resume.
                const rec = it.sessionId ? await zkUploadStore.get(it.sessionId) : null;
                let bin = ''; for (const b of cipher) bin += String.fromCharCode(b);
                return { status: it.status, error: it.error, warned,
                         resumeWarning: it.resumeWarning, resumePersisted: it.resumePersisted,
                         putCalls, sid: it.sessionId, persistedRec: rec, cipherB64: btoa(bin),
                         clientFileId, blobId };
            }""",
            {"vid": vid, "fname": fname},
        )

        # Fallback: the upload still finished despite the persistence failure.
        assert out["status"] == "done", f"upload did not complete (status={out['status']}, err={out['error']})"
        assert out["putCalls"] >= 1, "persistence was never attempted"
        # The user was warned and the item is flagged not-resumable.
        assert out["resumePersisted"] is False, "item not flagged as non-persisted"
        assert out["warned"], "no quota warning surfaced to the user"
        assert out["resumeWarning"], "item carries no resume-warning text"
        assert out["persistedRec"] is None, "ciphertext was persisted despite the quota failure"

        # And the server really did receive + store the file (the exact ciphertext).
        import base64
        fid = None
        for _ in range(40):
            items = owner.get(f"/vaults/{vid}/files").json()["items"]
            hit = [it for it in items if it["type"] == "file"]
            if hit:
                fid = hit[0]["id"]
                break
            page.wait_for_timeout(250)
        assert fid, "quota-fallback upload never landed on the server"
        # Even on the quota (no-resume) fallback the upload still binds the sealed name to its id:
        # the completed row id equals the client id the v2 name was sealed under (complete-send).
        assert fid == out["clientFileId"], (
            f"landed file id {fid} != sealed client id {out['clientFileId']} — the v2 name would "
            "be undecryptable")
        raw = owner.get(f"/vaults/{vid}/files/{fid}/download").content
        assert raw == base64.b64decode(out["cipherB64"]), "stored bytes are not the original ciphertext"
    finally:
        if vid:
            owner.delete_vault(vid)
        admin.delete_user(user["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": False})


def _create_zk_vault_via_ui(page: Page, owner_client, passphrase: str) -> str:
    """Create a zero-knowledge vault through the UI and return its id. The account encryption key must
    be set up BEFORE creating a ZK vault — the app no longer registers it inline mid-create (users
    mistook that passphrase prompt for the vault's password). So when the user has no keypair yet, set
    it up first via the standalone flow (under `passphrase`), then create the vault directly. Assumes
    the page is logged in and ZK is enabled."""
    if not owner_client.get("/ecc/keys/public").json().get("has_keypair"):
        # Standalone "Set up encryption key": acknowledge irrecoverability, then enter+confirm the
        # passphrase (this leaves the key registered AND unlocked in the browser for the create).
        page.click("#profile-btn")
        page.click("#encryption-key-btn")
        expect(page.locator("#encryption-key-modal")).to_be_visible(timeout=5000)
        page.click("#encryption-key-setup-btn")
        expect(page.locator("#confirm-modal")).to_be_visible(timeout=5000)
        page.click("#confirm-modal-confirm-btn")
        for _ in range(2):
            expect(page.locator("#confirm-modal-input")).to_be_visible(timeout=5000)
            page.fill("#confirm-modal-input", passphrase)
            page.click("#confirm-modal-confirm-btn")
        without_a_post_quantum_key(page)
        expect(page.locator("#encryption-key-status")).to_contain_text(
            "set up and active", timeout=15000
        )
        page.locator("#encryption-key-modal .close-modal-btn").first.click()
        expect(page.locator("#encryption-key-modal")).to_be_hidden(timeout=5000)

    vname = _u("zk")
    page.click('.sidebar-item[data-section="vaults"]')
    page.click("#create-vault-btn")
    expect(page.locator("#create-vault-modal")).to_be_visible()
    page.fill("#vault-name", vname)
    expect(page.locator("#vault-type-group")).to_be_visible(timeout=5000)
    page.select_option("#vault-type", "zero_knowledge")
    # The ZK real name (#vault-name) is sealed in the browser; the server sees only the non-secret
    # LABEL, so set it (same value here) to keep the by-name lookup below working.
    expect(page.locator("#vault-label-group")).to_be_visible(timeout=5000)
    page.fill("#vault-label", vname)
    page.click("#create-vault-form button[type=submit]")
    expect(page.locator("#create-vault-modal")).to_be_hidden(timeout=15000)
    m = [v for v in owner_client.get("/vaults").json() if v["name"] == vname]
    assert m, "ZK vault was not created via the UI"
    return m[0]["id"]


def test_zero_knowledge_wrong_passphrase_surfaces_error(browser, admin):
    """Opening a ZK vault with the WRONG passphrase must surface a clear error, instead of
    silently showing every file as 'Encrypted name' with the failure only in the console."""
    from conftest import ApiClient, BASE_URL

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    owner = admin.create_user(role="admin")
    c = ApiClient(); c.login(owner["_username"], owner["_password"])
    vid = None
    ctx1 = browser.new_context(base_url=BASE_URL); p1 = ctx1.new_page()
    ctx2 = browser.new_context(base_url=BASE_URL); p2 = ctx2.new_page()
    try:
        # context 1: create the ZK vault (keypair set up under the passphrase) + upload a file
        _login(p1, owner["_username"], owner["_password"])
        vid = _create_zk_vault_via_ui(p1, c, "correct-zk-pass-123")
        p1.click('.sidebar-item[data-section="vaults"]')
        p1.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(p1.locator("#vault-view-section")).to_be_visible(timeout=10000)
        fname = _u("zk") + ".txt"
        p1.set_input_files("#file-upload-input", files=[{"name": fname, "mimeType": "text/plain", "buffer": b"secret data"}])
        for _ in range(40):
            if any(it["type"] == "file" for it in c.get(f"/vaults/{vid}/files").json()["items"]):
                break
            p1.wait_for_timeout(500)

        # context 2: a fresh browser — the private key isn't unlocked, so opening the vault prompts.
        _login(p2, owner["_username"], owner["_password"])
        p2.click('.sidebar-item[data-section="vaults"]')
        p2.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(p2.locator("#confirm-modal-input")).to_be_visible(timeout=10000)
        p2.fill("#confirm-modal-input", "totally-wrong-passphrase")
        p2.click("#confirm-modal-confirm-btn")
        # the wrong passphrase now surfaces a clear error (was swallowed before)
        expect(p2.locator(".toast-error")).to_be_visible(timeout=10000)
        expect(p2.locator(".toast-error")).to_contain_text("passphrase")
    finally:
        if vid:
            c.delete_vault(vid)
        admin.delete_user(owner["id"])
        ctx1.close()
        ctx2.close()


def test_zero_knowledge_vault_sharing_two_users(browser, admin):
    """User A wraps the vault DEK in their browser for user B; B unwraps it in
    their browser and reads the file. The definitive proof that client-side ECDH
    re-sharing (wrapVaultDEK -> unwrapVaultDEK across two keypairs) works."""
    from conftest import ApiClient, BASE_URL

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    ua = admin.create_user(role="admin")
    ub = admin.create_user(role="admin")
    ca = ApiClient(); ca.login(ua["_username"], ua["_password"])
    cb = ApiClient(); cb.login(ub["_username"], ub["_password"])

    marker = _u("shared")
    secret = (f"SHARED-ZK-CONTENT {marker} ").encode() * 4
    fname = _u("shared") + ".txt"
    vidA = vidB = None
    ctxA = browser.new_context(base_url=BASE_URL)
    ctxB = browser.new_context(base_url=BASE_URL)
    pageA = ctxA.new_page()
    pageB = ctxB.new_page()
    try:
        # A: create a ZK vault + upload a secret (sets up A's keypair in-browser).
        _login(pageA, ua["_username"], ua["_password"])
        vidA = _create_zk_vault_via_ui(pageA, ca, "passphrase-A-123")
        pageA.click('.sidebar-item[data-section="vaults"]')
        pageA.wait_for_selector(f'.open-vault-btn[data-vault-id="{vidA}"]', timeout=10000)
        pageA.click(f'.open-vault-btn[data-vault-id="{vidA}"]')
        expect(pageA.locator("#vault-view-section")).to_be_visible(timeout=10000)
        pageA.set_input_files("#file-upload-input", files=[{"name": fname, "mimeType": "text/plain", "buffer": secret}])
        for _ in range(40):
            if any(it["type"] == "file" for it in ca.get(f"/vaults/{vidA}/files").json()["items"]):
                break
            pageA.wait_for_timeout(500)

        # B: create their own ZK vault so B's keypair is generated + registered.
        _login(pageB, ub["_username"], ub["_password"])
        vidB = _create_zk_vault_via_ui(pageB, cb, "passphrase-B-123")

        # A: grant B access to vault A via the searchable grant modal — this
        # re-wraps A's DEK to B's public key in A's browser (confirmVaultGrant).
        pageA.click('[data-vault-tab="permissions"]')
        pageA.click("#add-permission-btn")
        expect(pageA.locator("#vault-grant-modal")).to_be_visible(timeout=5000)
        # the picker is search-driven: type the recipient's username to load their row
        pageA.fill("#vault-grant-search", ub["_username"])
        pageA.wait_for_selector(f'#vault-grant-list input[value="{ub["id"]}"]', timeout=8000)
        pageA.check(f'#vault-grant-list input[value="{ub["id"]}"]')
        pageA.click("#vault-grant-confirm")
        expect(pageA.locator("#vault-grant-modal")).to_be_hidden(timeout=15000)

        # B now holds a wrapped DEK for vault A (wrapped by A's browser).
        got = False
        for _ in range(20):
            k = cb.get(f"/ecc/vaults/{vidA}/keys").json()
            if k.get("has_access") and k.get("wrapped_dek"):
                got = True
                break
            pageA.wait_for_timeout(300)
        assert got, "A did not share a wrapped DEK to B"

        # B: open vault A and preview the file — B's browser unwraps + decrypts it.
        pageB.click('.sidebar-item[data-section="vaults"]')
        pageB.wait_for_selector(f'.open-vault-btn[data-vault-id="{vidA}"]', timeout=10000)
        pageB.click(f'.open-vault-btn[data-vault-id="{vidA}"]')
        expect(pageB.locator("#vault-view-section")).to_be_visible(timeout=10000)
        pageB.click(".file-name[data-file-id]")
        expect(pageB.locator("#file-preview-modal")).to_be_visible(timeout=10000)
        expect(pageB.locator("#file-preview-body")).to_contain_text(marker, timeout=10000)
    finally:
        for ctx in (ctxA, ctxB):
            try: ctx.close()
            except Exception: pass
        if vidA: ca.delete_vault(vidA)
        if vidB: cb.delete_vault(vidB)
        admin.delete_user(ua["id"])
        admin.delete_user(ub["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": False})


def test_zero_knowledge_revoke_rotates_dek(browser, admin):
    """Forward-only DEK rotation on revoke, end-to-end across two real browsers:
      A creates a ZK vault, uploads F1 (epoch 1), shares to B; B reads F1.
      A REVOKES B via the UI — A's browser mints a new DEK, re-wraps it for the
        remaining members, and the server bumps the epoch (POST /ecc/.../rekey).
      A then uploads F2 (epoch 2) and can still read BOTH F1 (old epoch) and F2 (new).
      B can no longer obtain a usable DEK and is locked out.
    This is the definitive proof of the forward-secrecy-for-new-content property."""
    from conftest import ApiClient, BASE_URL

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    ua = admin.create_user(role="admin")
    ub = admin.create_user(role="admin")
    ca = ApiClient(); ca.login(ua["_username"], ua["_password"])
    cb = ApiClient(); cb.login(ub["_username"], ub["_password"])

    m1 = _u("f1"); m2 = _u("f2")
    f1 = (f"EPOCH-ONE {m1} ").encode() * 4
    f2 = (f"EPOCH-TWO {m2} ").encode() * 4
    n1 = _u("f1") + ".txt"; n2 = _u("f2") + ".txt"
    vidA = vidB = None
    ctxA = browser.new_context(base_url=BASE_URL)
    ctxB = browser.new_context(base_url=BASE_URL)
    pageA = ctxA.new_page()
    pageB = ctxB.new_page()
    try:
        # A: create a ZK vault + upload F1, then share to B.
        _login(pageA, ua["_username"], ua["_password"])
        vidA = _create_zk_vault_via_ui(pageA, ca, "passphrase-A-123")
        pageA.click('.sidebar-item[data-section="vaults"]')
        pageA.wait_for_selector(f'.open-vault-btn[data-vault-id="{vidA}"]', timeout=10000)
        pageA.click(f'.open-vault-btn[data-vault-id="{vidA}"]')
        expect(pageA.locator("#vault-view-section")).to_be_visible(timeout=10000)
        pageA.set_input_files("#file-upload-input", files=[{"name": n1, "mimeType": "text/plain", "buffer": f1}])
        for _ in range(40):
            if any(it["type"] == "file" for it in ca.get(f"/vaults/{vidA}/files").json()["items"]):
                break
            pageA.wait_for_timeout(500)

        # B: create their own ZK vault so B's keypair exists; then A grants B access.
        _login(pageB, ub["_username"], ub["_password"])
        vidB = _create_zk_vault_via_ui(pageB, cb, "passphrase-B-123")
        pageA.click('[data-vault-tab="permissions"]')
        pageA.click("#add-permission-btn")
        expect(pageA.locator("#vault-grant-modal")).to_be_visible(timeout=5000)
        # the picker is search-driven: type the recipient's username to load their row
        pageA.fill("#vault-grant-search", ub["_username"])
        pageA.wait_for_selector(f'#vault-grant-list input[value="{ub["id"]}"]', timeout=8000)
        pageA.check(f'#vault-grant-list input[value="{ub["id"]}"]')
        pageA.click("#vault-grant-confirm")
        expect(pageA.locator("#vault-grant-modal")).to_be_hidden(timeout=15000)
        for _ in range(20):
            k = cb.get(f"/ecc/vaults/{vidA}/keys").json()
            if k.get("has_access") and k.get("current_dek_version") == 1:
                break
            pageA.wait_for_timeout(300)
        assert cb.get(f"/ecc/vaults/{vidA}/keys").json().get("has_access"), "B never received the DEK"

        # A: REVOKE B via the permissions UI — drives zkRekeyForRevoke + the rekey endpoint.
        pageA.click(f'button[data-action="revoke-permission"][data-user-id="{ub["id"]}"]')
        expect(pageA.locator("#confirm-modal")).to_be_visible(timeout=5000)
        pageA.click("#confirm-modal-confirm-btn")

        # The vault is now epoch 2 and B has lost access (all epochs).
        rotated = False
        for _ in range(40):
            ak = ca.get(f"/ecc/vaults/{vidA}/keys").json()
            bk = cb.get(f"/ecc/vaults/{vidA}/keys").json()
            if ak.get("current_dek_version") == 2 and not bk.get("has_access"):
                rotated = True
                break
            pageA.wait_for_timeout(300)
        assert rotated, "revoke did not rotate the DEK / B still has access"

        # A: upload F2 (now epoch 2).
        pageA.click('[data-vault-tab="files"]')
        pageA.set_input_files("#file-upload-input", files=[{"name": n2, "mimeType": "text/plain", "buffer": f2}])
        # F2 is the epoch-2 file (F1 is epoch 1) — the clean server-side discriminator now
        # that names are opaque to the server.
        fid2 = None
        for _ in range(40):
            hit = [it for it in ca.get(f"/vaults/{vidA}/files").json()["items"]
                   if it["type"] == "file" and it.get("key_version") == 2]
            if hit:
                fid2 = hit[0]["id"]
                break
            pageA.wait_for_timeout(500)
        assert fid2, "F2 never landed (epoch 2)"

        # A can read BOTH the old-epoch file (F1) and the new-epoch file (F2) — A is still
        # inside the vault view on the files tab; A's DEK cache was cleared by the rotation,
        # so each preview re-fetches the right epoch's DEK and decrypts in-browser.
        for name in (n1, n2):
            pageA.wait_for_selector(f'.file-name[data-file-name="{name}"]', timeout=10000)
        for name, marker in ((n1, m1), (n2, m2)):
            pageA.click(f'.file-name[data-file-name="{name}"]')
            expect(pageA.locator("#file-preview-modal")).to_be_visible(timeout=10000)
            expect(pageA.locator("#file-preview-body")).to_contain_text(marker, timeout=10000)
            pageA.click("#file-preview-modal .modal-close")
            expect(pageA.locator("#file-preview-modal")).to_be_hidden(timeout=5000)

        # B is fully locked out: no usable DEK at any epoch (crypto cut-off), AND the file
        # listing no longer succeeds (authz cut-off). The list endpoint surfaces a denied
        # read as a non-200 (it wraps the PermissionError), so "not a successful listing"
        # is the robust check.
        assert not cb.get(f"/ecc/vaults/{vidA}/keys?key_version=2").json().get("has_access")
        assert not cb.get(f"/ecc/vaults/{vidA}/keys?key_version=1").json().get("has_access")
        bf = cb.get(f"/vaults/{vidA}/files")
        assert bf.status_code != 200 or bf.json().get("items") == [], "revoked B can still list files"
    finally:
        for ctx in (ctxA, ctxB):
            try: ctx.close()
            except Exception: pass
        if vidA: ca.delete_vault(vidA)
        if vidB: cb.delete_vault(vidB)
        admin.delete_user(ua["id"])
        admin.delete_user(ub["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": False})


def test_create_vault_locked_to_zk_under_force_policy(logged_in: Page, admin):
    """When the org forces zero-knowledge (no whitelist), the create-vault modal
    shows a clear 'required' message for a non-exempt user — NOT a dead, disabled
    dropdown — and the effective type submitted is zero-knowledge."""
    page = logged_in
    admin.put("/settings", json={"zero_knowledge_enabled": True, "force_zero_knowledge": True,
                                 "standard_vault_allowed_groups": []})
    try:
        page.click('.sidebar-item[data-section="vaults"]')
        page.click("#create-vault-btn")
        expect(page.locator("#create-vault-modal")).to_be_visible()
        # The interactive chooser is replaced by a clear required-message.
        expect(page.locator("#vault-type-forced-note")).to_be_visible(timeout=5000)
        expect(page.locator("#vault-type-choice")).to_be_hidden()
        # The standard-only password field is hidden; the effective type is ZK.
        expect(page.locator("#vault-password-group")).to_be_hidden()
        assert page.evaluate("effectiveVaultType()") == "zero_knowledge"
    finally:
        admin.put("/settings", json={"force_zero_knowledge": False, "standard_vault_allowed_groups": [],
                                     "zero_knowledge_enabled": False})


def test_user_ssh_key_add_and_delete_via_ui(logged_in: Page, admin):
    """Add an SSH key through the user-detail form, then delete it via the row's
    trash button (which uses the confirm modal)."""
    page = logged_in
    user = admin.create_user(role="user")
    uid = user["id"]
    pub = _gen_ssh_pubkey()
    try:
        page.click('.sidebar-item[data-section="users"]')
        search_users(page, user["_username"])
        page.wait_for_selector(f'.exp-row[data-id="{uid}"]', timeout=10000)
        page.click(f'.exp-row[data-id="{uid}"] .exp-toggle')

        page.fill(f'.ssh-key-name[data-user-id="{uid}"]', "ui-laptop")
        page.fill(f'.ssh-key-public[data-user-id="{uid}"]', pub)
        page.click(f'.ssh-key-add-btn[data-user-id="{uid}"]')

        # Lands via the API -> the whole add flow ran.
        added = None
        for _ in range(15):
            keys = admin.get(f"/users/{uid}/ssh-keys").json()
            if keys:
                added = keys[0]
                break
            page.wait_for_timeout(400)
        assert added and added["name"] == "ui-laptop", "SSH key was not added via the UI"

        # The key item renders; delete it (confirm modal -> confirm).
        expect(page.locator(f'.ssh-keys-list[data-user-id="{uid}"] .ssh-key-item')).to_be_visible(timeout=8000)
        page.click(f'.ssh-key-delete-btn[data-user-id="{uid}"]')
        page.click("#confirm-modal-confirm-btn")

        gone = False
        for _ in range(15):
            if not admin.get(f"/users/{uid}/ssh-keys").json():
                gone = True
                break
            page.wait_for_timeout(400)
        assert gone, "SSH key was not removed via the UI"
    finally:
        admin.delete_user(uid)


def test_set_up_encryption_key_from_profile_menu(page: Page, admin):
    """A user with NO keypair sets one up from the profile menu — without first
    creating a zero-knowledge vault — so others can later share ZK vaults with
    them. Proves the standalone account-level setup wires register/public/private.
    Deliberately does NOT enable ZK at the deployment level: minting a personal
    keypair is independent of the org ZK toggle."""
    from conftest import ApiClient

    user = admin.create_user(role="user")        # fresh => no ECC keypair
    view = ApiClient()
    view.login(user["_username"], user["_password"])
    passphrase = "set-up-key-pass-123"
    try:
        assert view.get("/ecc/keys/public").json().get("has_keypair") is False

        _login(page, user["_username"], user["_password"])
        page.click("#profile-btn")
        page.click("#encryption-key-btn")
        expect(page.locator("#encryption-key-modal")).to_be_visible(timeout=5000)
        # Not-set-up state: the setup button is offered.
        expect(page.locator("#encryption-key-setup-btn")).to_be_visible()
        expect(page.locator("#encryption-key-status")).to_contain_text("don't have an encryption key")

        page.click("#encryption-key-setup-btn")
        # Acknowledge the "passphrase cannot be recovered" warning (a confirm with no input),
        # then enter the passphrase and confirm it (same prompt modal reused).
        expect(page.locator("#confirm-modal")).to_be_visible(timeout=5000)
        page.click("#confirm-modal-confirm-btn")
        expect(page.locator("#confirm-modal-input")).to_be_visible(timeout=5000)
        page.fill("#confirm-modal-input", passphrase)
        page.click("#confirm-modal-confirm-btn")
        page.fill("#confirm-modal-input", passphrase)
        page.click("#confirm-modal-confirm-btn")

        without_a_post_quantum_key(page)
        # Status flips to active and the setup button is hidden (no re-setup).
        expect(page.locator("#encryption-key-status")).to_contain_text("set up and active", timeout=15000)
        expect(page.locator("#encryption-key-setup-btn")).to_be_hidden()

        # The server now holds the keypair (public key + opaque private blob).
        assert view.get("/ecc/keys/public").json().get("has_keypair") is True
        assert view.get("/ecc/keys/private").json().get("has_keypair") is True
    finally:
        admin.delete_user(user["id"])


_NODE_DECRYPT_PROBE = r'''
const { webcrypto } = require('crypto');
global.window = { crypto: webcrypto };
console.log = () => {};
const ECC = require(process.env.ECC_JS);
(async () => {
  const b = JSON.parse(process.env.BLOB);
  const lib = new ECC();
  let goodOk = false, badFails = false;
  try { await lib.decryptPrivateKey(b.encrypted, process.env.PGOOD, b.salt, b.iterations); goodOk = true; } catch (e) {}
  try { await lib.decryptPrivateKey(b.encrypted, process.env.PBAD, b.salt, b.iterations); } catch (e) { badFails = true; }
  process.stdout.write(JSON.stringify({ goodOk, badFails }));
})().catch(e => { console.error(e); process.exit(1); });
'''


def test_change_encryption_passphrase_via_ui(page: Page, admin):
    """Change the ZK passphrase from the profile menu: the flow unlocks with the current
    passphrase, re-wraps the private key under a new one, and PUTs it — the stored blob changes
    while the PUBLIC key is unchanged (a passphrase change, not a key rotation). That the new
    passphrase actually decrypts the re-wrapped key is proven by the Node crypto round-trip."""
    from conftest import ApiClient

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    user = admin.create_user(role="admin")
    owner = ApiClient()
    owner.login(user["_username"], user["_password"])
    P1, P2 = "change-pass-ONE-1", "change-pass-TWO-2"
    vid = None
    try:
        _login(page, user["_username"], user["_password"])
        vid = _create_zk_vault_via_ui(page, owner, P1)   # keypair under P1
        blob_before = owner.get("/ecc/keys/private").json()["encrypted_private_key"]
        fp_before = owner.get("/ecc/keys/public").json()["fingerprint"]

        page.click("#profile-btn")
        page.click("#encryption-key-btn")
        expect(page.locator("#encryption-key-modal")).to_be_visible(timeout=5000)
        expect(page.locator("#encryption-key-status")).to_contain_text("set up and active", timeout=10000)
        expect(page.locator("#encryption-key-change-passphrase-btn")).to_be_visible()
        page.click("#encryption-key-change-passphrase-btn")
        for val in (P1, P2, P2):   # current, new, confirm
            expect(page.locator("#confirm-modal-input")).to_be_visible(timeout=5000)
            page.fill("#confirm-modal-input", val)
            page.click("#confirm-modal-confirm-btn")

        # The stored blob was re-wrapped; the public key (fingerprint) is unchanged.
        blob_after = blob_before
        for _ in range(20):
            blob_after = owner.get("/ecc/keys/private").json()["encrypted_private_key"]
            if blob_after != blob_before:
                break
            page.wait_for_timeout(300)
        assert blob_after != blob_before, "passphrase change did not re-wrap the private-key blob"
        assert owner.get("/ecc/keys/public").json()["fingerprint"] == fp_before
        # Prove the ACTUAL blob the UI wrote is unlockable by the NEW passphrase and NOT the old
        # one — a re-wrap under the wrong passphrase would still flip the blob (fresh salt).
        import json as _json, os as _os, shutil as _shutil, subprocess as _subprocess
        from pathlib import Path as _Path
        node = _shutil.which("node")
        if node:
            ecc_js = str((_Path(__file__).resolve().parent.parent / "static" / "js" / "ecc_crypto.js")).replace("\\", "/")
            proc = _subprocess.run([node, "-"], input=_NODE_DECRYPT_PROBE, capture_output=True, text=True,
                                   encoding="utf-8", timeout=30,
                                   env={**_os.environ, "ECC_JS": ecc_js, "BLOB": blob_after, "PGOOD": P2, "PBAD": P1})
            assert proc.returncode == 0, proc.stderr
            out = _json.loads(proc.stdout)
            assert out["goodOk"] is True, "the NEW passphrase did not unlock the key the UI re-wrapped"
            assert out["badFails"] is True, "the OLD passphrase still unlocked the re-wrapped key"
    finally:
        if vid:
            owner.delete_vault(vid)
        admin.delete_user(user["id"])


_NODE_IDENTITY_PROBE = r'''
const { webcrypto } = require('crypto');
global.window = { crypto: webcrypto };
console.log = () => {};
const ECC = require(process.env.ECC_JS);
(async () => {
  const lib = new ECC();
  const b1 = JSON.parse(process.env.BLOB1), b2 = JSON.parse(process.env.BLOB2);
  const pem1 = await lib.decryptPrivateKey(b1.encrypted, process.env.P1, b1.salt, b1.iterations);
  const pem2 = await lib.decryptPrivateKey(b2.encrypted, process.env.P2, b2.salt, b2.iterations);
  process.stdout.write(JSON.stringify({ same: pem1 === pem2 }));
})().catch(e => { console.error(e); process.exit(1); });
'''


def test_recovery_key_export_and_restore_via_ui(page: Page, admin):
    """Export a recovery key, then restore access from it under a NEW passphrase — end to end via
    the UI (download the kit, upload it back). The restored key is checked cryptographically on the
    ACTUAL blob the UI wrote: it must unlock with the new passphrase and not the original one."""
    import json as _json, os as _os, shutil as _shutil, subprocess as _subprocess
    from pathlib import Path as _Path
    from conftest import ApiClient

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    user = admin.create_user(role="admin")
    owner = ApiClient()
    owner.login(user["_username"], user["_password"])
    P1, R, P2 = "recovery-main-1", "recovery-secret-R", "recovery-new-2"
    vid = None
    try:
        _login(page, user["_username"], user["_password"])
        vid = _create_zk_vault_via_ui(page, owner, P1)          # keypair under P1
        blob_before = owner.get("/ecc/keys/private").json()["encrypted_private_key"]

        page.click("#profile-btn")
        page.click("#encryption-key-btn")
        expect(page.locator("#encryption-key-modal")).to_be_visible(timeout=5000)
        expect(page.locator("#encryption-key-recovery")).to_be_visible(timeout=10000)

        # EXPORT — capture the downloaded recovery kit (prompts: current P1, recovery R, confirm R).
        with page.expect_download() as dl_info:
            page.click("#encryption-key-export-recovery-btn")
            for val in (P1, R, R):
                expect(page.locator("#confirm-modal-input")).to_be_visible(timeout=5000)
                page.fill("#confirm-modal-input", val)
                page.click("#confirm-modal-confirm-btn")
        kit_path = dl_info.value.path()

        # RESTORE from the kit (prompts: recovery R, new main P2, confirm P2).
        page.set_input_files("#encryption-key-restore-input", kit_path)
        for val in (R, P2, P2):
            expect(page.locator("#confirm-modal-input")).to_be_visible(timeout=5000)
            page.fill("#confirm-modal-input", val)
            page.click("#confirm-modal-confirm-btn")

        # The stored blob was replaced; prove it now unlocks with P2 and NOT the original P1.
        blob_after = blob_before
        for _ in range(20):
            blob_after = owner.get("/ecc/keys/private").json()["encrypted_private_key"]
            if blob_after != blob_before:
                break
            page.wait_for_timeout(300)
        assert blob_after != blob_before, "restore did not update the stored key blob"
        node = _shutil.which("node")
        if node:
            ecc_js = str((_Path(__file__).resolve().parent.parent / "static" / "js" / "ecc_crypto.js")).replace("\\", "/")
            proc = _subprocess.run([node, "-"], input=_NODE_DECRYPT_PROBE, capture_output=True, text=True,
                                   encoding="utf-8", timeout=30,
                                   env={**_os.environ, "ECC_JS": ecc_js, "BLOB": blob_after, "PGOOD": P2, "PBAD": P1})
            assert proc.returncode == 0, proc.stderr
            out = _json.loads(proc.stdout)
            assert out["goodOk"] is True, "the restored key did not unlock with the new passphrase"
            assert out["badFails"] is True, "the restored key still unlocked with the original passphrase"
            # Prove the restored key IS the ORIGINAL private key (not a freshly generated one that
            # would silently no longer match the registered public key): decrypt the before-blob
            # with P1 and the after-blob with P2 and assert they are the same private key.
            id_proc = _subprocess.run([node, "-"], input=_NODE_IDENTITY_PROBE, capture_output=True, text=True,
                                      encoding="utf-8", timeout=30,
                                      env={**_os.environ, "ECC_JS": ecc_js, "BLOB1": blob_before, "P1": P1,
                                           "BLOB2": blob_after, "P2": P2})
            assert id_proc.returncode == 0, id_proc.stderr
            assert _json.loads(id_proc.stdout)["same"] is True, "restore produced a DIFFERENT key, not the recovered one"
    finally:
        if vid:
            owner.delete_vault(vid)
        admin.delete_user(user["id"])


def test_zk_invite_prompts_keyless_recipient(browser, admin):
    """ZK team-onboarding (recipient side): a KEYLESS user who's been invited to a
    zero-knowledge vault is prompted on login to set up an encryption key, so the share can
    complete. Setup is via the API (the invite endpoint is unit-tested); this proves the prompt."""
    from conftest import ApiClient, BASE_URL, ensure_ecc_keypair, create_zk_vault, unique

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    b = vid = None
    try:
        ensure_ecc_keypair(admin)                        # owner needs a key to make a ZK vault
        vid = create_zk_vault(admin, name=unique("zk"))["id"]
        b = admin.create_user(role="user")               # a fresh, KEYLESS recipient
        r = admin.post(f"/ecc/vaults/{vid}/invites", json={"user_id": b["id"]})
        assert r.status_code == 200, r.text

        ctx = browser.new_context(base_url=BASE_URL)
        page = ctx.new_page()
        try:
            _login(page, b["_username"], b["_password"])
            # The invite prompt fires after the dashboard loads.
            modal = page.locator("#confirm-modal")
            expect(modal).to_be_visible(timeout=15000)
            expect(page.locator("#confirm-modal-message")).to_contain_text("wants to share")
            expect(page.locator("#confirm-modal-message")).to_contain_text("encryption key")
        finally:
            ctx.close()
    finally:
        if b:
            admin.delete_user(b["id"])
        if vid:
            admin.delete_vault(vid)
        admin.put("/settings", json={"zero_knowledge_enabled": False})


def test_zk_upload_sends_name_bi_candidates(page: Page, admin):
    """A zero-knowledge upload declares the candidate blind-index set (client wiring).

    The server matches a same-name upload against a SET of indices, and the client derives that
    set; this proves the client actually SENDS it. A library test can show the derivation is right
    and cannot show the upload forwards it -- the same gap that let an earlier attempt seal one
    token and send another.

    The multi-epoch behaviour (the actual defect) is covered transitively: the server replaces
    given the old-epoch candidate (test_zk_name_index_dual_read), the derivation produces every
    epoch's candidate (test_zk_name_index_candidates), and this shows the wiring sends what the
    derivation produced. For a never-rotated vault that set is exactly [name_bi] -- one candidate,
    equal to the single value -- which is precisely what proves the field is wired and not empty.
    """
    import json as _json
    from conftest import ApiClient

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    user = admin.create_user(role="admin")
    owner = ApiClient()
    owner.login(user["_username"], user["_password"])
    vid = None
    try:
        _login(page, user["_username"], user["_password"])
        vid = _create_zk_vault_via_ui(page, owner, "zk-cand-pass-1")
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        inits = []
        page.on("request", lambda r: (
            inits.append(r.post_data)
            if r.method == "POST" and r.url.endswith("/uploads") else None))

        fname = _u("cand") + ".txt"
        page.set_input_files("#file-upload-input", files=[
            {"name": fname, "mimeType": "text/plain", "buffer": b"candidate wiring probe\n" * 32}])

        # Wait for the file to land, then read the captured init.
        for _ in range(40):
            if owner.get(f"/vaults/{vid}/files").json()["items"]:
                break
            page.wait_for_timeout(500)
        else:
            raise AssertionError("the upload never completed")

        bodies = [_json.loads(b) for b in inits if b]
        assert bodies, "no /uploads init request was captured"
        body = bodies[-1]

        # The field is present and non-empty -- the wiring sent it.
        cands = body.get("name_bi_candidates")
        assert cands, f"name_bi_candidates missing or empty in the init: {body!r}"
        assert isinstance(cands, list)
        # The single stored value (a legacy per-epoch index) is always among the candidates.
        assert body.get("name_bi") in cands, f"name_bi not in candidates: {cands!r}"
        # A vault with a name-index key also sends the rotation-independent index, so a
        # never-rotated vault sends two: the epoch-1 legacy index and the K_index index. (Before
        # earlier this was exactly one; the K_index one matches nothing until a row is written under it.)
        assert len(cands) == 2, f"expected the legacy + K_index candidates, got {cands!r}"
        assert len(set(cands)) == len(cands), "candidates must be distinct"
    finally:
        if vid:
            admin.delete_vault(vid)
        b = [u for u in admin.get("/users").json() if u["id"] == user["id"]]
        if b:
            admin.delete_user(user["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": False})


def test_zk_vault_create_mints_a_name_index_key(page: Page, admin):
    """Creating a zero-knowledge vault mints its name-index key, wrapped to the owner.

    Proves the client mint flow end to end: after create, GET /index-key returns a wrap (with the
    server-selected recipient), and the browser unwraps it to a 32-byte AES key via the shipped
    zkGetVaultIndexKey. A pure-crypto test proves the wrap round-trips; only this proves the create
    flow actually mints and stores one."""
    import base64 as _b64
    from conftest import ApiClient

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    user = admin.create_user(role="admin")
    owner = ApiClient()
    owner.login(user["_username"], user["_password"])
    vid = None
    try:
        _login(page, user["_username"], user["_password"])
        vid = _create_zk_vault_via_ui(page, owner, "zk-idxkey-pass-1")

        # The server has a wrap for the owner, with the recipient it selected.
        resp = owner.get(f"/ecc/vaults/{vid}/index-key").json()
        assert resp["index_key"], f"no index key was minted at create: {resp!r}"
        assert resp["recipient_user_id"] == str(user["id"])
        # A 68-byte v2 wrap, base64.
        assert len(_b64.b64decode(resp["index_key"])) == 68

        # The browser unwraps it to a 32-byte key through the real helper.
        keylen = page.evaluate(
            """async (vid) => {
                const k = await zkGetVaultIndexKey(vid);
                if (!k) return -1;
                const raw = await crypto.subtle.exportKey('raw', k);
                return new Uint8Array(raw).length;
            }""", vid)
        assert keylen == 32, f"the owner could not unwrap the minted index key (got {keylen})"
    finally:
        if vid:
            admin.delete_vault(vid)
        b = [u for u in admin.get("/users").json() if u["id"] == user["id"]]
        if b:
            admin.delete_user(user["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": False})


def test_zk_upload_candidate_set_includes_the_index_key_index(page: Page, admin):
    """An upload's candidate set carries the rotation-independent K_index index too.

    The vault has a name-index key (minted at create). The upload should send, alongside
    the per-epoch legacy candidates, the index computed under K_index -- so a row written under it
    (a later increment) would be matched. Verified by capturing the /uploads init and recomputing the
    expected K_index index in the page from the unwrapped key."""
    import json as _json
    from conftest import ApiClient

    admin.put("/settings", json={"zero_knowledge_enabled": True})
    user = admin.create_user(role="admin")
    owner = ApiClient()
    owner.login(user["_username"], user["_password"])
    vid = None
    try:
        _login(page, user["_username"], user["_password"])
        vid = _create_zk_vault_via_ui(page, owner, "zk-n3b-pass-1")
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_selector(f'.open-vault-btn[data-vault-id="{vid}"]', timeout=10000)
        page.click(f'.open-vault-btn[data-vault-id="{vid}"]')
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)

        inits = []
        page.on("request", lambda r: (
            inits.append(r.post_data)
            if r.method == "POST" and r.url.endswith("/uploads") else None))

        fname = _u("n3b") + ".txt"
        page.set_input_files("#file-upload-input", files=[
            {"name": fname, "mimeType": "text/plain", "buffer": b"n3b candidate probe\n" * 16}])
        for _ in range(40):
            if owner.get(f"/vaults/{vid}/files").json()["items"]:
                break
            page.wait_for_timeout(500)
        else:
            raise AssertionError("upload never completed")

        body = [_json.loads(b) for b in inits if b][-1]
        cands = body.get("name_bi_candidates") or []
        assert cands, f"no candidates sent: {body!r}"

        # Recompute the expected K_index index in the page and confirm it is among the candidates.
        expected = page.evaluate(
            """async ([vid, name]) => {
                const K = await zkGetVaultIndexKey(vid);
                if (!K) return null;
                return await eccLib().nameIndexKeyBlindIndex(name, K, vid);
            }""", [vid, fname])
        assert expected, "the vault had no index key (mint-at-create should have made one)"
        assert expected in cands, "the K_index index was not in the candidate set the upload sent"
        # It is an ADDITION: the single stored name_bi (a legacy per-epoch index) is still present.
        assert body.get("name_bi") in cands
    finally:
        if vid:
            admin.delete_vault(vid)
        b = [u for u in admin.get("/users").json() if u["id"] == user["id"]]
        if b:
            admin.delete_user(user["id"])
        admin.put("/settings", json={"zero_knowledge_enabled": False})
