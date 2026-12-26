"""In a real browser: a vault's password is typed once and given once. The page keeps nothing of it, neither in its
memory nor in the tab, and goes on with what the vault gave. The page's code, case by case:
test_vault_receipts_page.py; the server's side: test_vault_receipts.py, test_api_vault_receipts.py."""
import json

import pytest
from playwright.sync_api import Page, expect

from conftest import unique
from test_ui_e2e import _login
from test_ui_what_the_browser_remembers import _on_the_disk

pytestmark = pytest.mark.ui

PASSWORD, NEW = "Lantern-of-this-vault-1!", "Another-Lantern-2!"
QUESTION = "#confirm-modal-input"
LINE = ".stay-line"
# How long what the vault gives is good, for the page alone: the vault goes by its own clock.
SOON_OVER = """(seconds) => { const real = window.fetch; window.fetch = async (url, how) => {
    const answer = await real(url, how);
    if (!String(url).endsWith('/receipts') || !answer.ok) return answer;
    const body = await answer.json();
    if (body.open_seconds > window.__seconds) body.open_seconds = window.__seconds;
    return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } }); };
    window.__seconds = seconds; }"""
# Everything the page can reach from its own state and the open vault's key, and what the browser keeps for it.
EVERYTHING = """async () => {
    const seen = new Set(), found = [];
    const walk = (value, depth) => {
        if (typeof value === 'string') { found.push(value); return; }
        if (!value || typeof value !== 'object' || seen.has(value) || depth > 9) return;
        seen.add(value);
        if (value instanceof Map || value instanceof Set) { for (const one of value) walk(one, depth + 1); return; }
        if (value instanceof Node) { found.push(value.value || '', value.textContent || ''); return; }
        for (const name of Object.getOwnPropertyNames(value)) {
            try { walk(value[name], depth + 1); } catch (_) { /* a getter that needs more */ }
        }
    };
    walk(state, 0); walk(uploadManager, 0); walk(VaultReceipts, 0);
    walk([...document.querySelectorAll('input, textarea')], 0);
    const bases = await indexedDB.databases();
    for (const { name } of bases) {
        const base = await new Promise((ok, no) => { const r = indexedDB.open(name); r.onsuccess = () => ok(r.result);
            r.onerror = no; });
        for (const store of base.objectStoreNames) {
            const rows = await new Promise((ok) => { const r = base.transaction(store).objectStore(store).getAll();
                r.onsuccess = () => ok(r.result); });
            walk(rows, 0);
        }
        base.close();
    }
    return { state: JSON.stringify(found), kept: JSON.stringify([{ ...localStorage }, { ...sessionStorage }]),
             name: window.name, address: location.href, history: JSON.stringify(history.state) }; }"""


@pytest.fixture
def vault(admin, request):
    made = admin.create_vault(name=unique("once"), password=PASSWORD)
    request.addfinalizer(lambda: [admin.delete_vault(made["id"], vault_password=p) for p in (PASSWORD, NEW)])
    admin.post(f"/vaults/{made['id']}/files", files=[("files", ("plan.txt", b"what the plan says", "text/plain"))],
               headers={"X-Vault-Password": PASSWORD}).raise_for_status()
    return made


def _give(page: Page, password=PASSWORD):
    expect(page.locator(QUESTION)).to_be_visible(timeout=15000)
    page.fill(QUESTION, password)
    page.press(QUESTION, "Enter")


def _enter(page: Page, admin_creds, vault, seconds=None):
    _login(page, admin_creds["username"], admin_creds["password"])
    if seconds:
        page.evaluate(SOON_OVER, seconds)
    page.evaluate("(id) => { openVault(id); }", vault["id"])
    _give(page)
    _is_open(page)


def _is_open(page):
    expect(page.locator("#vault-files-table-body")).to_contain_text("plan.txt", timeout=15000)


def test_the_password_goes_out_once_and_is_nowhere_after(page: Page, admin_creds, vault):
    """Not in what the page holds, the fields it shows, the tab, the browser's databases or an address; and the receipt
    that goes with the requests is in no store. Mutations: the password kept in the key beside the receipt, the open
    receipt put into the tab's store: caught."""
    sent = []
    page.on("request", lambda q: sent.append((q.url.split("/vaults/")[-1], q.headers, q.post_data or ""))
            if "/vaults/" in q.url and "/static/" not in q.url else None)
    _enter(page, admin_creds, vault)
    page.locator(".file-name", has_text="plan.txt").first.click()
    expect(page.locator("#file-preview-body")).to_contain_text("what the plan says")
    page.keyboard.press("Escape")
    page.set_input_files("#file-upload-input", files=[
        {"name": "more.txt", "mimeType": "text/plain", "buffer": b"more"}])
    expect(page.locator(".file-name", has_text="more.txt").first).to_be_visible(timeout=15000)
    held = page.evaluate("() => state.vaultKey.receipt")
    now = page.evaluate(EVERYTHING)
    assert held and held in now["state"], "the look finds what the page does hold"
    assert not [where for where, text in now.items() if PASSWORD in text]
    assert "dvv1." in now["kept"] and not [w for w in ("kept", "name", "address", "history") if held in str(now[w])]
    assert [path for path, _, body in sent if PASSWORD in body] == [f"{vault['id']}/receipts"]
    assert not [path for path, head, _ in sent if PASSWORD in json.dumps(head) or PASSWORD in path]
    into = [head.get("x-vault-receipt") for path, head, _ in sent if path.startswith(f"{vault['id']}/files")]
    assert into and set(into) == {held}
    page.click('.sidebar-item[data-section="vaults"]')           # the vault is left, and what opened it with it
    page.wait_for_function("() => !state.currentVault && !state.vaultKey")


def test_neither_the_password_nor_the_open_receipt_reaches_the_disk(playwright, browser_name, browser_type_launch_args,
                                                                    base_url, admin_creds, vault, tmp_path):
    """The browser writes a tab's store and its fields to its profile while it runs. The stored receipt is found there:
    it is the control that this reads what the browser writes. Mutation: the open one put into the store beside it:
    caught."""
    if browser_name == "webkit":
        pytest.skip("WebKit writes no tab's store")
    kind = getattr(playwright, browser_name)
    how = {"channel": "chromium"} if browser_name == "chromium" else {}
    profile = tmp_path / "profile"
    context = kind.launch_persistent_context(str(profile), base_url=base_url, **how, **browser_type_launch_args)
    try:
        page = context.new_page()
        page.goto(base_url)
        _login(page, admin_creds["username"], admin_creds["password"])
        page.evaluate("(id) => { openVault(id); }", vault["id"])
        expect(page.locator(QUESTION)).to_be_visible(timeout=15000)
        page.locator(QUESTION).press_sequentially(PASSWORD)
        page.wait_for_timeout(8000)                                   # what is typed is written after some seconds
        page.press(QUESTION, "Enter")
        _is_open(page)
        page.reload()
        _is_open(page)
        page.wait_for_timeout(16000)
        open_one, stored = page.evaluate("(id) => [state.vaultKey.receipt, VaultReceipts.stored(id)]", vault["id"])
        assert open_one and stored and open_one != stored
        words = [PASSWORD, open_one[-30:], stored[-30:]]
        while_open = _on_the_disk(profile, words)
    finally:
        context.close()
    assert while_open | _on_the_disk(profile, words) == {stored[-30:]}


def test_a_reload_in_the_middle_of_work_does_not_ask(page: Page, admin, admin_creds, vault):
    """Where the password is remembered for a minute, and the vault was open for longer. Left for longer than that, it
    asks. Mutation: nothing is renewed while the vault is open: caught."""
    admin.patch(f"/vaults/{vault['id']}/settings", json={"unlock_remember_minutes": 1},
                headers={"X-Vault-Password": PASSWORD}).raise_for_status()
    _enter(page, admin_creds, vault)
    page.wait_for_timeout(75_000)
    page.reload()
    _is_open(page)
    assert not page.locator(QUESTION).is_visible()
    page.click('.sidebar-item[data-section="vaults"]')
    page.wait_for_timeout(65_000)
    assert page.evaluate("() => sessionStorage.getItem('dv_vault_receipts')") is None
    page.evaluate("(id) => { openVault(id); }", vault["id"])
    expect(page.locator(QUESTION)).to_be_visible(timeout=15000)


def test_a_minute_before_the_end_a_line_asks_and_the_work_goes_on(page: Page, admin_creds, vault):
    """It takes the focus from nothing, and stands in the dialog that is open."""
    _enter(page, admin_creds, vault, seconds=62)
    page.click('[data-vault-tab="settings"]')
    page.click("#edit-vault-info-btn")
    page.fill("#edit-vault-name", "half a na")
    line = page.locator(LINE)
    expect(line).to_be_visible(timeout=15000)
    expect(page.locator("#edit-vault-name")).to_be_focused()
    page.keyboard.type("me")
    expect(page.locator("#edit-vault-info-modal " + LINE)).to_have_count(1)
    page.fill("#stay-line-password", "a typing error")
    page.press("#stay-line-password", "Enter")
    expect(page.locator("#stay-line-says")).to_have_text("That is not the password of this vault.")
    page.evaluate("() => { window.__seconds = 43200; }")
    page.fill("#stay-line-password", PASSWORD)
    page.press("#stay-line-password", "Enter")
    expect(line).to_have_count(0)
    expect(page.locator("#edit-vault-name")).to_have_value("half a name")
    expect(page.locator("#vault-covered")).to_be_hidden()


@pytest.mark.parametrize("width", [1280, 360])
def test_at_the_latest_end_the_vault_asks_and_says_why(page: Page, admin_creds, vault, width):
    """What was begun in the line is in the question, and a file of the vault that is shown is closed. On a phone the
    line and its button are in the screen."""
    _enter(page, admin_creds, vault, seconds=66)
    page.set_viewport_size({"width": width, "height": 740})
    line = page.locator(LINE)
    expect(line).to_be_visible(timeout=15000)
    for part in (line, line.locator("button"), page.locator("#stay-line-password")):
        box = part.bounding_box()
        assert box["x"] >= 0 and box["x"] + box["width"] <= width and box["height"] > 0, box
    assert page.evaluate("() => document.documentElement.scrollWidth <= innerWidth")
    page.locator("#stay-line-password").press_sequentially(PASSWORD[:7])
    expect(page.locator("#vault-covered")).to_be_visible(timeout=80_000)
    expect(page.locator("#vault-covered-title")).to_have_text("Type this vault's password again")
    expect(page.locator("#vault-covered-text")).to_contain_text("since you typed this vault's password.")
    expect(line).to_have_count(0)
    expect(page.locator("#vault-files-table-body")).not_to_contain_text("plan.txt")
    field = page.locator("#vault-covered-password")
    expect(field).to_be_focused()
    expect(field).to_have_value(PASSWORD[:7])
    page.evaluate("() => { window.__seconds = 43200; }")
    page.keyboard.type(PASSWORD[7:])
    page.keyboard.press("Enter")
    _is_open(page)


def test_a_file_that_is_shown_goes_with_its_vault(page: Page, admin, admin_creds, vault):
    _enter(page, admin_creds, vault)
    page.locator(".file-name", has_text="plan.txt").first.click()
    shown = page.locator("#file-preview-modal")
    expect(page.locator("#file-preview-body")).to_contain_text("what the plan says")
    admin.put(f"/vaults/{vault['id']}/password",
              json={"current_password": PASSWORD, "new_password": NEW}).raise_for_status()
    expect(page.locator("#vault-covered-title")).to_have_text("This vault's password was changed", timeout=20000)
    expect(shown).to_be_hidden()
    expect(page.locator("#file-preview-body")).not_to_contain_text("what the plan says")


def test_the_passwords_a_page_of_an_earlier_version_kept_are_given_once(page: Page, admin_creds, vault):
    """Its tab is loaded again with the new page: they are out of the store, and the vault opens without a question."""
    _login(page, admin_creds["username"], admin_creds["password"])
    page.evaluate("""([id, password]) => { sessionStorage.setItem('dv_remembered', JSON.stringify(
        { [id]: { password, since: Date.now(), expiresAt: Date.now() + 600000 } })); }""", [vault["id"], PASSWORD])
    page.reload()
    page.wait_for_function("(id) => !!VaultReceipts.stored(id)", arg=vault["id"], timeout=15000)
    kept = page.evaluate("() => JSON.stringify({ ...sessionStorage })")
    assert PASSWORD not in kept and "dv_remembered" not in kept
    page.evaluate("(id) => { openVault(id); }", vault["id"])
    _is_open(page)
    assert not page.locator(QUESTION).is_visible()


def test_deleting_asks_for_the_password_and_after_a_typing_error_again(page: Page, admin, admin_creds, vault):
    _enter(page, admin_creds, vault)
    page.click('.sidebar-item[data-section="vaults"]')
    page.locator(f'.delete-vault-btn[data-vault-id="{vault["id"]}"]').click()
    page.click("#confirm-modal-confirm-btn")
    _give(page, "a typing error")
    expect(page.locator("#confirm-modal")).to_contain_text("not the password", timeout=15000)
    assert admin.get(f"/vaults/{vault['id']}").status_code == 200
    _give(page)
    expect(page.locator(".toast-success").first).to_be_visible(timeout=15000)
    assert admin.get(f"/vaults/{vault['id']}").status_code in (403, 404)
