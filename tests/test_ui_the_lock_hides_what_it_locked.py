"""The encryption key locks, after inactivity or by hand, over an open zero-knowledge vault, in a real browser.

What the key opened is gone from the page: the names of the files and folders, a file that was shown, the names in the
lists of copied items and of uploads. The vault stands covered. Unlocked, it is as it was: in the same folder, and with
the dialog that was open over it and what was typed there. Whoever reads with the wheel, moves the pointer or listens
is there, and nothing locks under them.
"""
import io
import struct
import wave

import pytest
from playwright.sync_api import Page, expect

from _ui_encryption_key import set_up_a_key
from conftest import unique
from test_ui_zk_unlocked_names import PASSPHRASE, _answer_passphrase, _create_zk, _login, person, zk_on  # noqa: F401

pytestmark = pytest.mark.ui

COVER, PREVIEW, FILES = "#vault-covered", "#file-preview-modal", "#vault-files-tab"
LINE = "a line of the long text"
SECRETS = ("salaries", "takeover", LINE, "sealed-vault")
OPEN = "() => zkKeyUnlocked()"
# Where the page, shown or not, holds one of the secrets: what stands there but for what is typed in a field.
WHERE = """(secrets) => [...document.body.querySelectorAll(':not(script):not(style):not(template)')].flatMap((e) => {
    const own = [...e.childNodes].filter((n) => n.nodeType === 3).map((n) => n.data)
        .concat(e.title || '', e.getAttribute('aria-label') || '').join(' ');
    return secrets.filter((s) => own.includes(s))
        .map((s) => [s, e.tagName + '#' + ((e.closest('[id]') || {}).id || '')]); })"""


def _sound(seconds=20):
    out = io.BytesIO()
    with wave.open(out, "wb") as made:
        made.setnchannels(1)
        made.setsampwidth(1)
        made.setframerate(8000)
        made.writeframes(struct.pack("B", 128) * 8000 * seconds)
    return out.getvalue()


@pytest.fixture
def opened(page: Page, person):  # noqa: F811
    """An open zero-knowledge vault, in a folder with a long text and a sound."""
    user, _ = person
    _login(page, user)
    set_up_a_key(page, PASSPHRASE)
    name = unique("sealed-vault")
    _create_zk(page, name, "", "")
    page.locator(".vault-card", has_text=name).locator(".vault-open").click()
    expect(page.locator("#vault-view-title")).to_have_text(name, timeout=15000)
    page.click("#create-folder-btn")
    page.fill("#confirm-modal-input", "takeover")
    page.click("#confirm-modal-confirm-btn")
    page.locator(f"{FILES} [data-folder-id]", has_text="takeover").first.click()
    expect(page.locator("#vault-breadcrumb")).to_contain_text("takeover", timeout=15000)
    page.wait_for_function("() => listedHere()")
    page.set_input_files("#file-upload-input", files=[
        {"name": "salaries.txt", "mimeType": "text/plain", "buffer": (LINE + "\n").encode() * 3000},
        {"name": "salaries.wav", "mimeType": "audio/wav", "buffer": _sound()}])
    for one in ("salaries.txt", "salaries.wav"):
        expect(page.locator(f"{FILES} [data-file-id]", has_text=one).first).to_be_visible(timeout=30000)
    return page


def _show(page, name):
    page.locator(f"{FILES} .file-name[data-file-id]", has_text=name).first.click()
    expect(page.locator(f"{PREVIEW} .preview-text, {PREVIEW} audio").first).to_be_visible(timeout=15000)


def _unlock(page):
    page.click("#vault-covered-go")
    _answer_passphrase(page)
    expect(page.locator(COVER)).to_be_hidden(timeout=15000)


@pytest.mark.parametrize("lock", ["zkIdleLock()", "zkLockAllVaults()"], ids=["after inactivity", "by hand"])
def test_nothing_the_key_opened_can_be_read_after_the_lock(opened, lock):
    page = opened
    page.evaluate("() => { const i = state.currentFiles[0]; stageForMoveCopy(i.id, i.name, i.type, 'copy');"
                  " openCopiedItems(); }")
    expect(page.locator("#ci-list")).to_contain_text("salaries")
    _show(page, "salaries.txt")
    assert {secret for secret, _ in page.evaluate(WHERE, SECRETS)} == set(SECRETS)
    # The list of the folder is asked for just before, and answered after it: it draws nothing and asks for nothing.
    page.evaluate(f"""() => {{
        const ask = window.fetch;
        window.fetch = async function (url) {{
            const answer = await ask.apply(this, arguments);
            if (String(url).includes('/files')) await new Promise((r) => setTimeout(r, 1500));
            return answer;
        }};
        loadVaultFiles();
        setTimeout(() => {{ {lock}; window.fetch = ask; }}, 100);
    }}""")
    expect(page.locator(COVER)).to_be_visible()
    expect(page.locator("#vault-covered-title")).to_have_text("This vault is locked")
    expect(page.locator("#vault-covered-password")).to_be_hidden()
    expect(page.locator(PREVIEW)).to_be_hidden()
    page.wait_for_timeout(7000)                       # the open folder is asked for again every six seconds
    assert page.evaluate(WHERE, SECRETS) == []
    assert not page.evaluate(OPEN)
    expect(page.locator("#confirm-modal")).to_be_hidden()

    _unlock(page)
    expect(page.locator(f"{FILES} [data-file-id]", has_text="salaries.txt").first).to_be_visible(timeout=15000)
    expect(page.locator("#vault-breadcrumb")).to_contain_text("takeover")
    expect(page.locator("#vault-view-title")).to_contain_text("sealed-vault")
    expect(page.locator("#ci-list")).to_contain_text("salaries")


def test_a_dialog_over_the_vault_keeps_what_is_typed_and_shows_it_after_the_unlock(opened):
    page = opened
    row = page.evaluate("() => state.currentFiles.find((i) => i.name === 'salaries.txt').id")
    page.evaluate("(id) => { renameVaultItem(id, 'salaries.txt', 'file'); }", row)
    dialog = page.locator("#rename-modal")
    expect(dialog).to_be_visible()
    expect(page.locator("#rename-name-input")).to_be_focused()        # the window has placed its caret
    page.fill("#rename-name-input", "half a new na")
    page.evaluate("() => zkLockAllVaults()")
    expect(dialog).to_be_hidden()
    _unlock(page)
    expect(dialog).to_be_visible()
    expect(page.locator("#rename-name-input")).to_have_value("half a new na")
    expect(page.locator("#rename-name-input")).to_be_focused()
    page.fill("#rename-name-input", "a new name")
    page.click("#rename-save")
    expect(page.locator(f"{FILES} [data-file-id]", has_text="a new name.txt").first).to_be_visible(timeout=15000)

    # The wrong passphrase, or none: the cover stays. Whoever leaves the vault instead leaves the dialog with it.
    page.evaluate("(id) => { renameVaultItem(id, 'a new name.txt', 'file'); zkLockAllVaults(); }", row)
    page.click("#vault-covered-go")
    page.click("#confirm-modal-cancel-btn")
    expect(page.locator(COVER)).to_be_visible()
    page.click("#vault-covered-leave")
    expect(page.locator("#vaults-section")).to_be_visible()
    page.evaluate("() => { zkUnlockAllVaults(); }")
    _answer_passphrase(page)
    page.wait_for_function(OPEN)
    expect(page.locator(".modal.active")).to_have_count(0)


@pytest.mark.parametrize("before", [None, "Earlier-Passw0rd!"], ids=["it had none", "it had another"])
def test_a_password_set_while_the_key_was_locked_is_asked_for_after_the_unlock(opened, person, before):  # noqa: F811
    """The key alone does not open the vault then: there is a field for the password, with nothing over it, and the
    dialog that was open is back with its words once the password is typed. Mutation: the unlock says that a password is
    required, with nowhere to type it: caught."""
    page, (_, client) = opened, person
    vault = page.evaluate("() => state.currentVault.id")

    def set_it(old, new):
        client.put(f"/vaults/{vault}/password", json={"current_password": old, "new_password": new}).raise_for_status()

    def give(password):
        page.fill("#vault-covered-password", password)
        page.press("#vault-covered-password", "Enter")
        expect(page.locator(COVER)).to_be_hidden(timeout=15000)
        expect(page.locator(f"{FILES} [data-file-id]", has_text="salaries.txt").first).to_be_visible(timeout=15000)
        expect(page.locator("#vault-view-title")).to_contain_text("sealed-vault")
        expect(page.locator("#vault-breadcrumb")).to_contain_text("takeover")
    try:
        if before:
            set_it(None, before)
            expect(page.locator("#vault-covered-title")).to_have_text("This vault now has a password", timeout=20000)
            give(before)
        row = page.evaluate("() => state.currentFiles.find((i) => i.name === 'salaries.txt').id")
        page.evaluate("(id) => { renameVaultItem(id, 'salaries.txt', 'file'); }", row)
        expect(page.locator("#rename-name-input")).to_be_focused()        # the window has placed its caret
        page.fill("#rename-name-input", "half a new na")
        page.evaluate("() => zkLockAllVaults()")
        set_it(before, "Another-Passw0rd!")
        page.click("#vault-covered-go")
        _answer_passphrase(page)
        expect(page.locator("#vault-covered-title")).to_have_text(
            "This vault's password was changed" if before else "This vault now has a password", timeout=15000)
        expect(page.locator("#vault-covered-password")).to_be_visible()
        expect(page.locator("#rename-name-input")).to_be_hidden()
        give("Another-Passw0rd!")
        expect(page.locator("#rename-name-input")).to_be_visible()
        expect(page.locator("#rename-name-input")).to_have_value("half a new na")
        page.click("#rename-close-btn")
    finally:
        for now in ("Another-Passw0rd!", before):
            client.put(f"/vaults/{vault}/password", json={"current_password": now, "new_password": None})


def _three_seconds(page):
    page.evaluate("() => { _zkIdleLockMinutes = 3 / 60; zkResetIdleLock(); }")


def test_nothing_locks_under_somebody_who_reads(opened):
    page = opened
    _show(page, "salaries.txt")
    _three_seconds(page)
    box = page.locator("#file-preview-body").bounding_box()
    x, y = box["x"] + box["width"] / 2, box["y"] + min(box["height"] / 2, 200)
    page.mouse.move(x, y)
    for _ in range(9):
        page.mouse.wheel(0, 120)
        page.wait_for_timeout(600)
    assert page.evaluate(OPEN), "locked while somebody read with the wheel"
    for step in range(9):
        page.mouse.move(x + step, y)
        page.wait_for_timeout(600)
    assert page.evaluate(OPEN), "locked while somebody moved the pointer"
    page.wait_for_function("() => !zkKeyUnlocked()", timeout=6000)                      # nobody any more
    expect(page.locator(COVER)).to_be_visible()
    expect(page.locator(PREVIEW)).to_be_hidden()


def test_nothing_locks_under_somebody_who_listens(opened, browser_name):
    if browser_name == "webkit":
        pytest.skip("the WebKit of the tests crashes on any sound, on an empty page too")
    page = opened
    _show(page, "salaries.wav")
    _three_seconds(page)
    page.evaluate("() => document.querySelector('#file-preview-body audio').play()")
    page.wait_for_timeout(5500)
    assert page.evaluate(OPEN), "locked while somebody listened"
    page.evaluate("() => document.querySelector('#file-preview-body audio').pause()")
    page.wait_for_function("() => !zkKeyUnlocked()", timeout=6000)
