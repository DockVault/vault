"""In a real browser: a vault's settings, and what is done to the things in it, go to the vault they were chosen for or
nowhere, and what a vault gave for its password is never sent about another vault, nor kept for one."""
import re

import pytest
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import expect

from conftest import unique
from test_ui_e2e import _login

pytestmark = pytest.mark.ui

NOT_SENT = re.compile("is no longer the open vault, so nothing was changed")
ONE, OTHER = "Pw-of-the-first-1!", "Pw-of-the-other-2!"
NEW = "Pw-new-for-first-3!"


@pytest.fixture
def two(admin):
    """Two vaults, each with a password and a folder."""
    made = []
    try:
        for password in (ONE, OTHER):
            v = admin.create_vault(name=unique("own"), password=password)
            v["password"] = password
            made.append(v)
            r = admin.post(f"/vaults/{v['id']}/folders", json={"name": "Plans"},
                           headers={"X-Vault-Password": password})
            r.raise_for_status()
            v["folder"] = r.json()["folder"]["id"]
        yield made
    finally:
        for v in made:
            for password in (v["password"], NEW, None):
                if admin.delete_vault(v["id"], password).status_code in (200, 404):
                    break


@pytest.fixture
def watched(page, two):
    """Every change sent for a vault, as (method, path), but for the password given for receipts; and no request about
    one of the two carries the other's password or receipt."""
    sent, wrong, carried, given = [], [], [], []
    first, second = two
    not_its = {first["id"]: {OTHER}, second["id"]: {ONE, NEW}}

    def note(q):
        path = q.url.split("/vaults/", 1)[1].split("?")[0] if "/vaults/" in q.url else None
        if path is None:
            return
        if q.headers.get("x-vault-password") in not_its.get(path.split("/")[0], ()):
            wrong.append((q.method, path))
        if q.headers.get("x-vault-receipt"):
            carried.append((q.headers["x-vault-receipt"], path))
        if q.method != "GET" and not path.endswith("/receipts"):
            sent.append((q.method, path))
    page.on("request", note)
    page.on("response", lambda r: given.append(r) if r.url.endswith("/receipts") and r.status == 200 else None)
    yield sent
    whose = {}
    for answer in given:
        try:
            whose[answer.json()["open"]] = answer.url.split("/vaults/", 1)[1].split("/")[0]
        except PlaywrightError:                      # of a page that is gone, and its answers with it
            continue
    wrong += [(receipt[:9], path) for receipt, path in carried if whose.get(receipt, path[:36]) != path[:36]]
    assert wrong == [], "the password or the receipt of another vault was sent"


# The password given before the vault is opened, so nothing is asked.
GIVE_AND_OPEN = """([id, password]) => { window.__opened = (password ? vaultKeyFrom(id, { password })
    : Promise.resolve()).then(() => openVault(id)).then(() => 'done'); }"""


def _open(page, v):
    page.evaluate(GIVE_AND_OPEN, [v["id"], v["password"]])
    page.wait_for_function("(id) => state.unlockedVaultId === id && state.currentVault.id === id", arg=v["id"])


def _still_its_own(page, v):
    """The page is in this vault, with this vault's name and what it gave."""
    expect(page.locator("#vault-view-title")).to_have_text(v["name"])
    now = page.evaluate("(id) => [state.currentVault.id, state.currentVault.has_password, state.vaultKey.vaultId, "
                        "state.vaultKey.good, !!VaultReceipts.stored(id)]", v["id"])
    assert now == [v["id"], True, v["id"], True, True]


def _wait_for(page, held):
    for _ in range(200):
        if held:
            return held.pop()
        page.wait_for_timeout(50)
    raise AssertionError("nothing was sent")


# Each form of a vault's settings: its button, what is filled in, the form, and what goes to the vault.
FORMS = {
    "name": ("#edit-vault-info-btn", {"#edit-vault-name": "Another name"}, "edit-vault-info-form", "PATCH", ""),
    "password": ("#change-vault-password-btn",
                 {"#current-vault-password": ONE, "#new-vault-password": NEW, "#confirm-new-vault-password": NEW},
                 "change-vault-password-form", "PUT", "/password"),
    "no password": ("#change-vault-password-btn", {"#current-vault-password": ONE}, "change-vault-password-form",
                    "PUT", "/password"),
    "policies": ("#set-expiry-btn", {"#expire-files-value": "7", "#unlock-remember-minutes": "30"}, "set-expiry-form",
                 "PATCH", "/settings"),
}
SUBMIT = "(id) => document.getElementById(id).requestSubmit()"


def _fill(page, v, form):
    button, fields, form_id, method, path = FORMS[form]
    page.click('[data-vault-tab="settings"]')
    page.click(button)
    for field, value in fields.items():
        page.fill(field, value)
    return form_id, (method, v["id"] + path)


@pytest.mark.parametrize("form", FORMS)
def test_a_form_filled_in_for_one_vault_is_not_sent_with_another_open(page, admin, admin_creds, two, watched, form):
    first, second = two
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    form_id, _ = _fill(page, first, form)
    _open(page, second)
    page.evaluate(SUBMIT, form_id)
    expect(page.get_by_text(NOT_SENT).first).to_be_visible()
    page.wait_for_timeout(300)
    assert watched == []
    _still_its_own(page, second)


@pytest.mark.parametrize("form", FORMS)
def test_a_form_saved_while_another_vault_is_opened_changes_its_own(page, admin, admin_creds, two, watched, form):
    """The answer comes when the other one is open. The control is in it: the change is there, in the first vault."""
    first, second = two
    held = []
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    form_id, change = _fill(page, first, form)
    page.route(f"**/vaults/{change[1]}", lambda r: held.append(r) if r.request.method != "GET" else r.continue_())
    page.evaluate(SUBMIT, form_id)
    route = _wait_for(page, held)
    _open(page, second)
    route.continue_()
    expect(page.locator(".toast-success").first).to_be_visible(timeout=10000)
    page.wait_for_timeout(300)
    assert watched == [change]
    _still_its_own(page, second)
    now, other = (admin.get(f"/vaults/{v['id']}").json() for v in two)
    assert other["name"] == second["name"] and other["has_password"] and not other["expire_files_after_days"]
    kept = page.evaluate("(id) => !!VaultReceipts.stored(id)", first["id"])
    if form == "name":
        assert now["name"] == "Another name" and kept
    elif form == "password":                         # what was given for the old one is worth nothing any more
        assert now["has_password"] and not kept
        page.evaluate("(id) => { openVault(id); }", first["id"])
        page.fill("#confirm-modal-input", NEW)
        page.click("#confirm-modal-confirm-btn")
        page.wait_for_function("(id) => state.unlockedVaultId === id && state.currentVault.id === id", arg=first["id"])
    elif form == "no password":
        assert not now["has_password"] and not kept
    else:
        assert now["expire_files_after_days"] == 7 and kept


@pytest.fixture
def somebody(admin):
    u = admin.create_user()
    yield u
    admin.delete_user(u["id"])


@pytest.mark.parametrize("asked", ["another name", "access for somebody"])
def test_a_late_answer_leaves_the_dialog_of_another_vault_open(page, admin, admin_creds, two, watched, somebody, asked):
    """The dialog of the first vault was closed while its answer was on its way, and one stands open for the second:
    it stays, with what is typed in it. The first one's change is made."""
    first, second = two
    held = []
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    if asked == "another name":
        form_id, (method, path) = _fill(page, first, "name")
        dialog, send = "#edit-vault-info-modal", lambda: page.evaluate(SUBMIT, form_id)
    else:
        dialog, method, path = "#vault-grant-modal", "POST", first["id"] + "/permissions"
        page.click('[data-vault-tab="permissions"]')
        page.click("#add-permission-btn")
        page.fill("#vault-grant-search", somebody["_username"])
        page.check(f'#vault-grant-list input[value="{somebody["id"]}"]')
        send = lambda: page.click("#vault-grant-confirm")                     # noqa: E731
    page.route(f"**/vaults/{path}", lambda r: held.append(r) if r.request.method == method else r.continue_())
    send()
    route = _wait_for(page, held)
    page.locator(f"{dialog} .close-modal-btn").first.click()
    expect(page.locator(dialog)).to_be_hidden()
    _open(page, second)
    page.click('[data-vault-tab="settings"]')
    page.click("#change-vault-password-btn")
    page.fill("#new-vault-password", "half a pass")
    route.continue_()
    expect(page.locator(".toast-success").first).to_be_visible(timeout=10000)
    page.wait_for_timeout(300)
    expect(page.locator("#change-vault-password-modal")).to_be_visible()
    expect(page.locator("#new-vault-password")).to_have_value("half a pass")
    assert watched == [(method, path)]


@pytest.mark.parametrize("button", ["#edit-vault-info-btn", "#change-vault-password-btn", "#set-expiry-btn",
                                    "#delete-vault-from-settings-btn"])
def test_a_button_of_the_settings_is_for_the_vault_they_were_shown_for(page, admin_creds, two, watched, button):
    first, second = two
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    page.click('[data-vault-tab="settings"]')
    expect(page.locator(button)).to_be_visible()
    _open(page, second)
    page.evaluate("(b) => document.querySelector(b).click()", button)
    expect(page.get_by_text(NOT_SENT).first).to_be_visible()
    assert page.locator(".modal.active").count() == 0
    assert watched == []


@pytest.mark.parametrize("when", ["its vault is open", "pressed with another open", "answered with another open"])
def test_the_storage_given_to_a_vault_is_that_vaults(page, admin, admin_creds, two, watched, when):
    first, second = two
    held = []
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    page.click('[data-vault-tab="info"]')
    expect(page.locator("#vault-storage-editor")).to_be_visible(timeout=10000)
    page.fill("#vault-storage-input", "3")
    page.route(f"**/vaults/{first['id']}/storage",
               lambda r: held.append(r) if r.request.method == "PUT" else r.continue_())
    if when == "pressed with another open":
        _open(page, second)
    page.evaluate("() => document.getElementById('vault-storage-save-btn').click()")
    if when == "pressed with another open":
        expect(page.get_by_text(NOT_SENT).first).to_be_visible()
        page.wait_for_timeout(300)
        assert watched == []
        return
    route = _wait_for(page, held)
    if when == "answered with another open":
        _open(page, second)
    route.continue_()
    expect(page.get_by_text("Vault storage updated").first).to_be_visible(timeout=10000)
    page.wait_for_timeout(300)
    assert watched == [("PUT", f"{first['id']}/storage")]
    _still_its_own(page, first if when == "its vault is open" else second)
    assert admin.get(f"/vaults/{first['id']}").json()["size_limit"] == 3 * 1024 ** 3


def test_late_storage_numbers_are_not_drawn_in_another_vault(page, admin_creds, two, watched):
    first, second = two
    held = []
    _login(page, admin_creds["username"], admin_creds["password"])
    page.route(f"**/vaults/{first['id']}/storage", lambda r: held.append(r))
    _open(page, first)
    page.click('[data-vault-tab="info"]')
    route = _wait_for(page, held)
    _open(page, second)
    page.click('[data-vault-tab="info"]')
    expect(page.locator("#vault-storage-editor")).to_be_visible(timeout=10000)
    page.fill("#vault-storage-input", "2.5")
    with page.expect_event("requestfinished", lambda q: q.url == route.request.url):
        route.continue_()
    page.wait_for_timeout(300)
    expect(page.locator("#vault-storage-input")).to_have_value("2.5")
    page.click("#vault-storage-save-btn")
    expect(page.get_by_text("Vault storage updated").first).to_be_visible(timeout=10000)
    assert watched == [("PUT", f"{second['id']}/storage")]


@pytest.mark.parametrize("switched", [False, True], ids=["its vault is open", "another vault is open"])
def test_the_vault_the_question_names_is_deleted(page, admin, admin_creds, two, watched, switched):
    """The page of the deleted vault is left with it, and the one that was opened meanwhile stays. Mutation: only the
    list read again after it: caught."""
    first, second = two
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    page.click('[data-vault-tab="settings"]')
    page.click("#delete-vault-from-settings-btn")
    expect(page.locator("#confirm-modal")).to_contain_text(f'Delete the vault "{first["name"]}"?')
    if switched:
        _open(page, second)
    page.click("#confirm-modal-confirm-btn")
    # Its password is asked for, by the vault's name: open or not, what the page has opens it and does not delete it.
    expect(page.locator("#confirm-modal-input")).to_be_visible()
    expect(page.locator("#confirm-modal")).to_contain_text(first["name"])
    page.fill("#confirm-modal-input", ONE)
    page.click("#confirm-modal-confirm-btn")
    expect(page.get_by_text("Vault deleted successfully").first).to_be_visible(timeout=10000)
    assert watched == [("POST", f"{first['id']}/delete")]
    assert admin.get(f"/vaults/{first['id']}").status_code == 404
    assert admin.get(f"/vaults/{second['id']}").status_code == 200
    if switched:
        expect(page.locator("#vault-view-section")).to_be_visible()
        assert page.evaluate("() => state.currentVault.id") == second["id"]
    else:
        expect(page.locator("#vault-view-section")).to_be_hidden()
        assert page.evaluate("() => state.currentVault") is None


# What is done to the things in a vault: how it is asked for, how the question is answered, what goes to the vault.
YES = "#confirm-modal-confirm-btn"
ITEMS = {
    "new folder": ("() => { createFolder(); }", ("#confirm-modal-input", "Drafts"), YES, "POST", "/folders"),
    "rename": ("(id) => { renameVaultItem(id, 'Plans', 'folder'); }", ("#rename-name-input", "Drafts"), "#rename-save",
               "PUT", "/files/{id}/rename"),
    "delete": ("(id) => { deleteVaultItem(id, 'Plans', 'folder'); }", None, YES, "POST", "/folders/{id}/delete"),
    "delete several": ("(id) => { state.selectedFileIds.add(id); bulkDeleteFiles(); }", None, YES, "POST",
                       "/folders/{id}/delete"),
}


@pytest.mark.parametrize("act", ITEMS)
@pytest.mark.parametrize("switched", [False, True], ids=["its vault is open", "another vault is open"])
def test_what_is_asked_about_a_vaults_things_is_done_there_or_nowhere(page, admin_creds, two, watched, act, switched):
    first, second = two
    ask, typed, yes, method, path = ITEMS[act]
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    page.evaluate(ask, first["folder"])
    if typed:
        page.fill(*typed)
    expect(page.locator(yes)).to_be_visible()
    if switched:
        _open(page, second)
    page.click(yes)
    if switched:
        expect(page.get_by_text(NOT_SENT).first).to_be_visible()
        page.wait_for_timeout(300)
        assert watched == []
        _still_its_own(page, second)
        return
    expect(page.locator(".toast-success").first).to_be_visible(timeout=10000)
    assert watched == [(method, first["id"] + path.format(id=first["folder"]))]


@pytest.mark.parametrize("meanwhile", ["nothing", "another folder is opened", "another vault is opened"])
def test_copies_and_moves_are_pasted_where_the_dialog_says(page, admin, admin_creds, two, watched, meanwhile):
    """Mutation: the vault and the folder read when the answer is given: caught."""
    first, second = two
    for name in ("copy.txt", "move.txt"):
        admin.post(f"/vaults/{first['id']}/files", files=[("files", (name, b"x", "text/plain"))],
                   headers={"X-Vault-Password": ONE}).raise_for_status()
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    page.evaluate("""() => state.currentFiles.filter(f => f.type !== 'folder').forEach(
        f => stageForMoveCopy(f.id, f.name, 'file', f.name === 'copy.txt' ? 'copy' : 'move', { quiet: true }))""")
    page.click(f'.file-name[data-folder-id="{first["folder"]}"]')
    expect(page.locator("#vault-breadcrumb")).to_contain_text("Plans")
    page.wait_for_function("() => listedHere()")
    page.click("#copied-items-btn")
    page.check("#ci-select-all")
    page.click('#ci-action-buttons button:has-text("Paste/Move")')
    expect(page.locator("#ci-mixed-body")).to_contain_text(f"Into {first['name']} · Root / Plans")
    if meanwhile == "another folder is opened":
        page.evaluate("() => { document.querySelector('#vault-breadcrumb [data-folder-id=\"\"]').click(); }")
        page.wait_for_function("() => !state.currentFolderId && listedHere()")
    elif meanwhile == "another vault is opened":
        _open(page, second)
    page.click("#ci-mixed-confirm")
    expect(page.locator("#ci-mixed-modal")).not_to_be_visible()
    if meanwhile == "another vault is opened":
        expect(page.get_by_text(NOT_SENT).first).to_be_visible()
        page.wait_for_timeout(300)
        assert watched == []
        expect(page.locator("#copied-items-count")).to_have_text("2")       # they are kept for the next paste
        _still_its_own(page, second)
        return
    expect(page.get_by_text("Pasted 2 items").first).to_be_visible(timeout=10000)
    now = admin.get(f"/vaults/{first['id']}/files", params={"folder_id": first["folder"]},
                    headers={"X-Vault-Password": ONE}).json()
    assert sorted(i["name"] for i in now["items"]) == ["copy.txt", "move.txt"]


def test_a_new_folder_goes_into_the_folder_its_button_stood_in(page, admin, admin_creds, two, watched):
    """The name is asked for while another folder is opened. Mutation: the folder open when it is given: caught."""
    first, _ = two
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    page.click(f'.file-name[data-folder-id="{first["folder"]}"]')
    page.wait_for_function("() => !!state.currentFolderId && listedHere()")
    page.click("#create-folder-btn")
    page.fill("#confirm-modal-input", "Drafts")
    page.evaluate("() => { document.querySelector('#vault-breadcrumb [data-folder-id=\"\"]').click(); }")
    page.wait_for_function("() => !state.currentFolderId && listedHere()")
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator(".toast-success").first).to_be_visible(timeout=10000)

    def names(**where):
        return [i["name"] for i in admin.get(f"/vaults/{first['id']}/files", params=where,
                                             headers={"X-Vault-Password": ONE}).json()["items"]]
    assert names(folder_id=first["folder"]) == ["Drafts"] and names() == ["Plans"]


def test_the_dialog_that_moves_files_stays_with_the_vault_it_was_opened_in(page, admin, admin_creds, two, watched):
    """Closed while its list of vaults is on its way, it does not open over another vault; left open there, it moves
    nothing. Mutation: opened when the list has come: caught."""
    first, second = two
    target = admin.create_vault(name=unique("target"))
    try:
        r = admin.post(f"/vaults/{first['id']}/files", files=[("files", ("a.txt", b"a", "text/plain"))],
                       headers={"X-Vault-Password": ONE})
        r.raise_for_status()
        _login(page, admin_creds["username"], admin_creds["password"])
        _open(page, first)
        page.wait_for_function("() => state.currentFiles.some((f) => f.name === 'a.txt')")
        page.evaluate("""() => { const real = window.apiRequest; window.__held = [];
            window.apiRequest = async (path, how) => {
                if (path === '/vaults') await new Promise((go) => window.__held.push(go));
                return real(path, how);
            }; }""")
        page.evaluate("() => { openMoveToVaultModal(); }")
        page.wait_for_function("() => window.__held.length > 0")
        page.locator("#move-to-vault-modal .close-modal-btn, #move-to-vault-modal .modal-close").first.click()
        _open(page, second)
        page.evaluate("() => { window.__held.forEach((go) => go()); window.__held = { push: (go) => go() }; }")
        page.wait_for_timeout(500)
        assert page.locator(".modal.active").count() == 0
        _open(page, first)
        page.wait_for_function("() => state.currentFiles.some((f) => f.name === 'a.txt')")
        page.evaluate("() => { openMoveToVaultModal(); }")
        page.select_option("#mtv-dest", target["id"])
        _open(page, second)
        page.click("#mtv-move")
        expect(page.get_by_text(NOT_SENT).first).to_be_visible()
        page.wait_for_timeout(300)
        assert watched == []
    finally:
        admin.delete_vault(target["id"])


def test_while_a_vault_asks_for_its_password_the_one_held_is_not_sent_to_it(page, admin_creds, two, watched):
    first, second = two
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    page.evaluate("(id) => { openVault(id); }", second["id"])
    expect(page.locator("#confirm-modal")).to_contain_text(f'Unlock "{second["name"]}"')
    with page.expect_request(re.compile("/files/.*/info")):
        page.evaluate("(id) => { copyFileHash(id, 'x'); }", second["folder"])
    page.fill("#confirm-modal-input", OTHER)
    page.click("#confirm-modal-confirm-btn")
    page.wait_for_function("(id) => state.unlockedVaultId === id && state.currentVault.id === id", arg=second["id"])
    _still_its_own(page, second)


@pytest.mark.parametrize("why", ["its password is refused", "its files do not come"])
def test_a_vault_that_does_not_open_gives_the_one_before_back_with_its_password(page, admin_creds, two, watched, why):
    """Mutation: the vault on screen kept without its password (VAULT_ON_SCREEN): caught."""
    first, second = two
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    if why == "its files do not come":
        page.route(re.compile(f"/vaults/{second['id']}/files"),
                   lambda route: route.fulfill(status=500, content_type="application/json", body='{"detail": "No."}'))
        page.evaluate(GIVE_AND_OPEN, [second["id"], second["password"]])
    else:
        page.evaluate("(id) => { window.__opened = openVault(id).then(() => 'done'); }", second["id"])
        page.fill(".modal.active input[type=password]", "neither of them")
        page.keyboard.press("Enter")
        # A wrong password keeps the question, and whoever leaves it is back in the vault before.
        expect(page.locator("#confirm-modal-problem")).to_be_visible()
        page.click("#confirm-modal-cancel-btn")
    assert page.evaluate("() => window.__opened") == "done"
    _still_its_own(page, first)
    # And it goes on working: its files are asked for with what it gave, and come.
    with page.expect_request(re.compile(f"/vaults/{first['id']}/files")) as asked:
        assert page.evaluate("() => loadVaultFiles()") is True
    assert asked.value.headers.get("x-vault-receipt") == page.evaluate("() => state.vaultKey.receipt")
    expect(page.locator("#vault-files-table-body")).to_contain_text("Plans")
    assert watched == []
