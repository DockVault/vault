"""In a real browser: once a vault is left, by whichever way, no name of a file or folder in it stays in the page,
shown or not. That uploads and downloads go on: test_ui_a_transfer_goes_to_its_own_vault.py."""
import pytest
from playwright.sync_api import expect

from conftest import unique
from test_ui_a_transfer_goes_to_its_own_vault import ANSWERS_WAIT, HELD, LET_GO
from test_ui_e2e import _login

pytestmark = pytest.mark.ui

# Where a name with "zebra" in it stands: in what the page holds, in its elements (their text, their attributes and
# what is typed in them), in the browser's stores and in the address.
WHERE = """() => {
    const out = new Set(), hit = (s) => typeof s === 'string' && /zebra/i.test(s), seen = new Set();
    const walk = (x, at, deep) => {
        if (hit(x)) { out.add(at); return; }
        if (!x || typeof x !== 'object' || seen.has(x) || deep > 7 || x instanceof Node) return;
        seen.add(x);
        if (x instanceof Map) for (const [k, v] of x) { walk(k, `${at} key`, deep + 1); walk(v, `${at} of`, deep + 1); }
        else if (x instanceof Set) for (const v of x) walk(v, `${at} one`, deep + 1);
        else for (const k of Object.getOwnPropertyNames(x)) walk(x[k], `${at}.${k}`, deep + 1);
    };
    walk(state, 'state', 0);
    walk(uploadManager, 'uploadManager', 0);
    walk(history.state, 'history', 0);
    for (const el of document.querySelectorAll('*')) {
        const own = [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.data);
        if ([...own, el.value, ...[...el.attributes].map((a) => a.value)].some(hit)) {
            out.add(`<${el.localName}> in #${el.closest('[id]') && el.closest('[id]').id}`);
        }
    }
    for (const store of [sessionStorage, localStorage]) {
        for (let i = 0; i < store.length; i++) if (hit(store.getItem(store.key(i)))) out.add(`kept: ${store.key(i)}`);
    }
    if (hit(location.href)) out.add('address');
    return [...out];
}"""
FILE = "const f = state.currentFiles.find((i) => i.name === 'zebra-plan.txt');"


@pytest.fixture
def vault(admin):
    one = admin.create_vault(name=unique("left"))
    folder = admin.post(f"/vaults/{one['id']}/folders", json={"name": "Zebra folder"}).json()["folder"]["id"]
    for name in ("zebra-plan.txt", "zebra-two.txt"):
        admin.post(f"/vaults/{one['id']}/files", files=[("files", (name, b"stripes", "text/plain"))],
                   params={"folder_id": folder}).raise_for_status()
    other = admin.create_vault(name=unique("next"))
    yield one | {"folder": folder, "other": other["id"]}
    for made in (one, other):
        admin.delete_vault(made["id"])


def _in_the_folder(page, vault):
    page.evaluate("(id) => { openVault(id); }", vault["id"])
    page.locator("#vault-files-table-body .file-name", has_text="Zebra folder").click()
    expect(page.locator("#vault-files-table-body")).to_contain_text("zebra-two.txt", timeout=15000)


def _leave(page, how, vault):
    if how == "the menu":
        page.click('.sidebar-item[data-section="vaults"]')
    elif how == "its own button":
        page.click("#close-vault-btn")
    elif how == "another vault":
        page.evaluate("(id) => { openVault(id); }", vault["other"])
        page.wait_for_function("(id) => state.listed && state.listed.vaultId === id", arg=vault["other"], timeout=15000)
        return
    else:
        page.evaluate("() => { logout(); }")
        expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
        return
    page.wait_for_function("() => !state.currentVault")


@pytest.mark.parametrize("how", ["the menu", "its own button", "another vault", "a sign-out"])
def test_no_name_of_its_files_stays_in_the_page(page, admin_creds, vault, how):
    """Mutations: the lists left as they are; the path left; the search left; each question left with its words."""
    _login(page, admin_creds["username"], admin_creds["password"])
    _in_the_folder(page, vault)
    for asks, window in (("renameVaultItem(f.id, f.name, 'file')", "#rename-modal"),
                         ("deleteVaultItem(f.id, f.name, 'file')", "#confirm-modal"),
                         ("openCreateShareModal('file', f.id, f.name)", "#create-share-modal"),
                         ("openPublicFileLink(state.currentVault.id, 'file', f.id, f.name)", "#public-file-link-modal"),
                         ("resolveUploadConflict(f.name, 'zebra-plan - 1.txt')", "#upload-conflict-modal"),
                         ("openFilePreview(f.id, f.name, 'text/plain')", "#file-preview-modal")):
        page.evaluate("() => { %s %s; }" % (FILE, asks))
        expect(page.locator(window)).to_be_visible(timeout=15000)
        if window == "#file-preview-modal":
            expect(page.locator("#file-preview-body")).to_contain_text("stripes", timeout=15000)
        page.keyboard.press("Escape")
        expect(page.locator(window)).to_be_hidden()
    page.fill("#files-filter", "zebra")
    page.locator("#vault-files-table-body input[type=checkbox]").first.check()
    assert page.evaluate(WHERE), "what is there while the vault is open is seen"
    _leave(page, how, vault)
    assert page.evaluate(WHERE) == []


def test_a_list_that_comes_after_the_vault_was_left_is_not_kept(page, admin_creds, vault):
    _login(page, admin_creds["username"], admin_creds["password"])
    page.evaluate(ANSWERS_WAIT, f"/vaults/{vault['id']}/files")
    page.evaluate("(id) => { openVault(id); }", vault["id"])
    page.wait_for_function(HELD, timeout=15000)
    _leave(page, "the menu", vault)
    page.evaluate(LET_GO)
    page.wait_for_timeout(1500)
    assert page.evaluate(WHERE) == []


def test_a_vault_opened_again_shows_its_files(page, admin_creds, vault):
    """At its top, with nothing searched for and nothing chosen."""
    _login(page, admin_creds["username"], admin_creds["password"])
    _in_the_folder(page, vault)
    page.fill("#files-filter", "two")
    _leave(page, "its own button", vault)
    _in_the_folder(page, vault)
    expect(page.locator("#vault-files-table-body")).to_contain_text("zebra-plan.txt")
    expect(page.locator("#vault-breadcrumb")).to_contain_text("Zebra folder")
    expect(page.locator("#vault-view-title")).to_have_text(vault["name"])
    assert page.input_value("#files-filter") == "" and page.evaluate("() => state.selectedFileIds.size") == 0
