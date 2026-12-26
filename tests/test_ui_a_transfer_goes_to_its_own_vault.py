"""In a real browser: a download or an upload belongs to the vault it was started in, to its end. The person opens
another vault while it waits for its turn, for an answer or for a lost connection, and gets the file they asked for.
The page's own code, case by case: test_a_transfer_goes_to_its_own_vault.py."""
import os
from pathlib import Path

import pytest
from playwright.sync_api import expect

from conftest import unique
from test_ui_a_change_goes_to_its_own_vault import NEW, ONE, OTHER, SUBMIT, _open, two, watched  # noqa: F401
from test_ui_e2e import _login
from test_ui_zk_unlocked_names import _login as _login_as
from test_ui_zk_unlocked_names import _answer_passphrase, person, zk_on  # noqa: F401 -- fixtures
from _ui_encryption_key import set_up_a_key
from test_ui_zk_unlocked_names import PASSPHRASE

pytestmark = pytest.mark.ui

# The page's requests whose address and method hold these words wait here, one after the other, until they are let go
# (a route of the browser does not see them all: the page's download worker stands before it).
HOLD = """([words, method]) => { const real = window.fetch; window.__held = [];
    window.fetch = async (url, how) => {
        if (String(url).includes(words) && ((how && how.method) || 'GET') === method) {
            await new Promise((go) => window.__held.push(go));
        }
        return real(url, how);
    }; }"""
# The answers to requests whose address holds these words, likewise: the vault has already answered them.
ANSWERS_WAIT = """(words) => { const real = window.fetch; window.__held = [];
    window.fetch = async (url, how) => {
        const answer = await real(url, how);
        if (String(url).includes(words)) await new Promise((go) => window.__held.push(go));
        return answer;
    }; }"""
HELD = "() => window.__held.length > 0"
LET_GO = """() => { const all = window.__held; window.__held = { push: (go) => go(), length: 0 };
    all.forEach((go) => go()); }"""


def _put(client, vault, name, content, password=None):
    r = client.post(f"/vaults/{vault}/files", files=[("files", (name, content, "text/plain"))],
                    headers={"X-Vault-Password": password} if password else {})
    r.raise_for_status()


def _landed(page):
    """Every file the browser saves, by its name."""
    got = {}
    page.on("download", lambda d: got.__setitem__(d.suggested_filename, d))
    return got


def _all_of(page, landed, want):
    for _ in range(300):
        if len(landed) >= len(want):
            break
        page.wait_for_timeout(50)
    assert {name: Path(d.path()).read_bytes() for name, d in landed.items()} == want


def _no_error(page):
    said = page.locator(".toast-error, .toast-warning")
    assert said.count() == 0, said.all_inner_texts()


def _leave(page, how, other):
    if how == "for the list of vaults":
        page.click('.sidebar-item[data-section="vaults"]')
        page.wait_for_function("() => !state.currentVault")
    else:
        _open(page, other)


@pytest.mark.parametrize("kept", ["remembered", "asked for each time"])
@pytest.mark.parametrize("left", ["for the list of vaults", "for another vault"])
def test_the_rest_of_several_files_still_comes(page, admin, admin_creds, two, watched, left, kept):  # noqa: F811
    first, second = two
    want = {f"{n}.txt": f"file {n} of the first".encode() for n in "abcd"}
    for name, content in want.items():
        _put(admin, first["id"], name, content, ONE)
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    if kept == "asked for each time":
        page.evaluate("(id) => VaultReceipts.forget(id)", first["id"])
    landed = _landed(page)
    page.evaluate(HOLD, ["/download", "GET"])
    page.check("#files-select-all")
    page.click("#files-bulk-download")
    page.wait_for_function(HELD)
    _leave(page, left, second)
    page.evaluate(LET_GO)
    _all_of(page, landed, want)
    _no_error(page)


@pytest.mark.parametrize("before", ["another password", "no password"])
def test_the_rest_comes_when_the_password_is_changed_meanwhile(page, admin, admin_creds, two, watched,  # noqa: F811
                                                               before):
    """In the vault's settings, by the person whose files are on their way."""
    first, _ = two
    if before == "no password":
        admin.put(f"/vaults/{first['id']}/password",
                  json={"current_password": ONE, "new_password": None}).raise_for_status()
        first["password"] = None
    want = {f"{n}.txt": f"file {n} of the first".encode() for n in "abcd"}
    for name, content in want.items():
        _put(admin, first["id"], name, content, first["password"])
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    landed = _landed(page)
    page.evaluate(ANSWERS_WAIT, "/download")
    page.check("#files-select-all")
    page.click("#files-bulk-download")
    page.wait_for_function(HELD)
    page.click('[data-vault-tab="settings"]')
    page.click("#change-vault-password-btn")
    if first["password"]:
        page.fill("#current-vault-password", ONE)
    page.fill("#new-vault-password", NEW)
    page.fill("#confirm-new-vault-password", NEW)
    page.evaluate(SUBMIT, "change-vault-password-form")
    expect(page.locator(".toast-success").first).to_be_visible()
    page.evaluate(LET_GO)
    _all_of(page, landed, want)
    _no_error(page)


def test_the_download_button_of_a_preview_is_for_its_file(page, admin, admin_creds, two, watched):  # noqa: F811
    first, second = two
    _put(admin, first["id"], "shown.txt", b"what the preview shows", ONE)
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    page.locator(".file-name", has_text="shown.txt").first.click()
    expect(page.locator("#file-preview-body")).to_contain_text("what the preview shows")
    page.evaluate("(id) => VaultReceipts.forget(id)", first["id"])
    _open(page, second)
    landed = _landed(page)
    page.click("#file-preview-download")
    _all_of(page, landed, {"shown.txt": b"what the preview shows"})
    _no_error(page)


PARTS = os.urandom(1024) * 12 * 1024                              # 12 MB: three parts


def _stored(page, client, vault, name, password):
    for _ in range(200):
        items = client.get(f"/vaults/{vault}/files", headers={"X-Vault-Password": password}).json()["items"]
        if any(i["name"] == name for i in items):
            return True
        page.wait_for_timeout(100)
    return False


@pytest.mark.parametrize("kept", ["remembered", "asked for each time"])
def test_an_upload_goes_on_in_its_own_vault(page, admin, admin_creds, two, watched, kept):  # noqa: F811
    """With what its vault gave, which the upload has itself: also where the tab keeps nothing."""
    first, second = two
    _login(page, admin_creds["username"], admin_creds["password"])
    _open(page, first)
    if kept == "asked for each time":
        page.evaluate("(id) => VaultReceipts.forget(id)", first["id"])
    page.evaluate(HOLD, ["/chunks/", "PUT"])
    page.set_input_files("#file-upload-input", files=[
        {"name": "long.bin", "mimeType": "application/octet-stream", "buffer": PARTS}])
    page.wait_for_function(HELD)
    page.evaluate("() => window.__held.shift()()")                # the first part goes out, the second waits
    page.wait_for_function(HELD)
    _open(page, second)
    page.evaluate(LET_GO)
    assert _stored(page, admin, first["id"], "long.bin", ONE)
    names = {i["name"] for i in admin.get(f"/vaults/{second['id']}/files",
                                          headers={"X-Vault-Password": OTHER}).json()["items"]}
    assert names == {"Plans"}
    _no_error(page)


@pytest.fixture
def sealed(page, person, request):                                # noqa: F811
    """A zero-knowledge vault, with a password of its own unless a test asks for none, and a file of three pieces, made
    in the browser; and a second vault, with another password."""
    user, client = person
    password = getattr(request, "param", ONE)
    own = client.create_vault(name=unique("plain"), password=OTHER)
    own["password"] = OTHER
    _login_as(page, user)
    set_up_a_key(page, PASSPHRASE)
    page.click('.sidebar-item[data-section="vaults"]')
    page.click("#create-vault-btn")
    expect(page.locator("#vault-type-group")).to_be_visible(timeout=5000)
    page.select_option("#vault-type", "zero_knowledge")
    name = unique("sealed")
    page.fill("#vault-name", name)
    page.click("#create-vault-form button[type=submit]")
    expect(page.locator("#create-vault-modal.active")).to_be_hidden(timeout=15000)
    vault = next(v for v in client.get("/vaults").json() if v["type"] == "zero_knowledge")
    vault["password"], vault["name"] = password, name
    if password:
        client.put(f"/vaults/{vault['id']}/password",
                   json={"current_password": None, "new_password": password}).raise_for_status()
    _open(page, vault)
    content = os.urandom(1024) * 2500                              # 2.5 MB: three pieces of a megabyte
    page.set_input_files("#file-upload-input", files=[
        {"name": "sealed.bin", "mimeType": "application/octet-stream", "buffer": content}])
    expect(page.locator(".file-name", has_text="sealed.bin").first).to_be_visible(timeout=30000)
    page.wait_for_function("() => transferGate.active === 0")
    yield vault, own, content
    client.delete_vault(vault["id"], password)
    client.delete_vault(own["id"], OTHER)


def _download(page):
    page.evaluate("() => { const f = state.currentFiles.find((i) => i.type === 'file'); downloadFile(f.id, f.name); }")


@pytest.mark.parametrize("left", ["for the list of vaults", "for another vault"])
def test_an_encrypted_file_answered_later_is_the_file(page, sealed, left):
    """Saved as it was put in: not refused, and not the encrypted bytes."""
    vault, own, content = sealed
    landed = _landed(page)
    page.evaluate(HOLD, ["/download", "GET"])
    _download(page)
    page.wait_for_function(HELD)
    _leave(page, left, own)
    page.evaluate(LET_GO)
    _all_of(page, landed, {"sealed.bin": content})
    _no_error(page)


@pytest.mark.parametrize("sealed", [ONE, None], ids=["its own password", "no password"], indirect=True)
def test_an_encrypted_download_goes_on_with_its_own_password_after_a_lost_connection(page, sealed):
    """Its own receipt, and none where its vault has no password. Mutation: the open vault's: caught."""
    vault, own, content = sealed
    landed, sent = _landed(page), []
    page.on("request", lambda q: sent.append((q.headers.get("range"), q.headers.get("x-vault-receipt")))
            if q.url.endswith("/download") else None)
    # The first answer is lost after its first piece, once the other vault is open. (Firefox may hand over all of it at
    # once: no more than that is passed on.)
    page.evaluate("""() => { const real = window.fetch; let first = true; window.__lost = null;
        window.fetch = async (url, how) => {
            const r = await real(url, how);
            if (!first || !String(url).endsWith('/download')) return r;
            first = false;
            const reader = r.body.getReader(); let got = 0;
            const body = new ReadableStream({ async pull(c) {
                if (got === 1200000) {
                    await new Promise((go) => { window.__lost = go; });
                    reader.cancel(); c.error(new TypeError('network')); return;
                }
                const { value } = await reader.read(), some = value.slice(0, 1200000 - got);
                got += some.length; c.enqueue(some);
            } });
            return new Response(body, { status: r.status, headers: r.headers });
        }; }""")
    _download(page)
    page.wait_for_function("() => !!window.__lost", timeout=15000)
    _open(page, own)
    page.evaluate("() => window.__lost()")
    _all_of(page, landed, {"sealed.bin": content})
    assert len(sent) == 2 and sent[1][0].startswith("bytes="), [r for r, _ in sent]
    its = page.evaluate("(id) => VaultReceipts.keyOf(id).receipt", vault["id"]) if vault["password"] else None
    assert [p for _, p in sent] == [its, its] and bool(its) is bool(vault["password"]), "not this vault's receipt"
    _no_error(page)


def test_no_download_is_left_open_when_its_key_is_not_given(page, sealed):
    """The key locked meanwhile, and the passphrase not given: nothing begins in the browser that would never end. The
    page shows no file of a locked vault, so the one meant is kept from before."""
    landed = _landed(page)
    page.evaluate("() => { const f = state.currentFiles.find((i) => i.type === 'file'); "
                  "window.__again = () => { downloadFile(f.id, f.name); }; zkIdleLock(); }")
    page.evaluate("() => window.__again()")
    expect(page.locator("#confirm-modal-input")).to_be_visible(timeout=10000)
    page.click("#confirm-modal-cancel-btn")
    expect(page.locator(".toast-error").first).to_be_visible(timeout=10000)
    page.wait_for_timeout(500)
    assert landed == {}
    page.evaluate("() => window.__again()")
    _answer_passphrase(page)
    _all_of(page, landed, {"sealed.bin": sealed[2]})
