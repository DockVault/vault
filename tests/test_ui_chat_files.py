"""UI: files in a conversation (static/js/chat.js, chat-picker.js, app.js's page-wide drag guard).

  * a file dragged from the computer onto the conversation becomes a chip of the message being written, before any
    vault has been opened in the session; the page does not navigate away, and the text box keeps the focus and the
    caret; let go anywhere else, it does nothing and the draft stays;
  * a picture in a message cannot be dragged, and a drag that starts in the page is never taken as a file from the
    computer, by the conversation or by a vault's Files tab.
"""
import base64
import re

import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, BASE_URL, unique

pytestmark = pytest.mark.ui

# A 1x1 PNG.
PIXEL = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")

# Drags a file over ``target`` and lets it go there, as the browser does for a file from the computer; ``page_drag``
# starts the drag on ``source`` first (as a drag of something in the page does). Returns whether the page took the
# dragover and the drop (cancelled them), so the browser neither opens the file nor offers to.
DROP = """([target, name, source]) => {
    const dt = new DataTransfer();
    if (source) document.querySelector(source).dispatchEvent(new DragEvent('dragstart', {bubbles: true, cancelable: true, dataTransfer: dt}));
    dt.items.add(new File(['dropped bytes'], name, {type: 'text/plain'}));
    const at = document.querySelector(target);
    const over = new DragEvent('dragover', {bubbles: true, cancelable: true, dataTransfer: dt});
    at.dispatchEvent(over);
    const veil = !!document.querySelector('.chat-main .chat-drop-veil:not([hidden])');
    const drop = new DragEvent('drop', {bubbles: true, cancelable: true, dataTransfer: dt});
    at.dispatchEvent(drop);
    return {over: over.defaultPrevented, drop: drop.defaultPrevented, veil};
}"""


def _login(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _client(user):
    c = ApiClient(BASE_URL)
    c.login(user["_username"], user["_password"])
    return c


@pytest.fixture
def pair(admin):
    ada = admin.create_user(username=unique("ada"))
    bob = admin.create_user(username=unique("bob"))
    yield ada, bob
    for u in (ada, bob):
        try:
            admin.delete_user(u["id"])
        except Exception:  # noqa: BLE001
            pass


@pytest.fixture
def errors(page: Page):
    seen = []
    page.on("console", lambda m: seen.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: seen.append(str(e)))
    return seen


def _open_conversation(page: Page, cid: str):
    expect(page.locator("#nav-chats")).to_be_visible(timeout=10000)
    page.click("#nav-chats")
    expect(page.locator("#chats-section")).to_be_visible()
    page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
    expect(page.locator(".chat-main .chat-input")).to_be_visible()


def _direct(bob_c, ada):
    return bob_c.post("/chat/conversations", json={"people": [ada["id"]]}).json()["conversation"]["id"]


def _caret(page: Page):
    return page.evaluate("""() => { const i = document.querySelector('.chat-main .chat-input');
        return {focused: document.activeElement === i, at: [i.selectionStart, i.selectionEnd], value: i.value}; }""")


def test_a_file_dropped_on_the_conversation_becomes_a_chip_before_any_vault_was_opened(page: Page, pair, errors):
    ada, bob = pair
    cid = _direct(_client(bob), ada)
    _login(page, ada["_username"], ada["_password"])
    _open_conversation(page, cid)
    start = page.url
    box = page.locator(".chat-main .chat-input")
    box.fill("hello world")
    page.evaluate("() => { const i = document.querySelector('.chat-main .chat-input'); i.focus(); i.setSelectionRange(5, 5); }")

    took = page.evaluate(DROP, [".chat-main .chat-scroll", "dropped.txt", None])
    assert took == {"over": True, "drop": True, "veil": True}, took
    chip = page.locator(".chat-main .chat-chip", has_text="dropped.txt")
    expect(chip).to_be_visible(timeout=10000)
    expect(chip).not_to_have_class(re.compile(r"is-uploading"), timeout=15000)
    expect(page.locator(".chat-main .chat-drop-veil")).to_be_hidden()
    assert _caret(page) == {"focused": True, "at": [5, 5], "value": "hello world"}
    assert page.url == start

    # Let go outside the conversation: the page takes the drop (the browser opens nothing) and adds nothing.
    for outside in (".chat-rail", ".sidebar"):
        took = page.evaluate(DROP, [outside, "elsewhere.txt", None])
        assert took["over"] and took["drop"], (outside, took)
    page.wait_for_timeout(800)
    expect(page.locator(".chat-main .chat-chip")).to_have_count(1)
    assert box.input_value() == "hello world"
    assert page.url == start

    # The message goes with the file.
    box.press("End")
    box.press("Enter")
    expect(page.locator(".chat-main .chat-row.is-mine .chat-file-name", has_text="dropped.txt")).to_be_visible(
        timeout=15000)
    assert errors == []


def test_a_drag_that_starts_in_the_page_is_never_a_file(page: Page, pair, admin, errors):
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    vault = ada_c.create_vault(name=unique("Pictures"))
    up = ada_c.post(f"/vaults/{vault['id']}/files", files=[("files", ("pixel.png", PIXEL, "image/png"))])
    up.raise_for_status()
    fid = up.json()["files"][0]["id"]
    cid = _direct(bob_c, ada)
    sent = ada_c.post(f"/chat/conversations/{cid}/messages",
                      json={"text": "a picture", "files": [{"vault_id": vault["id"], "file_id": fid}]})
    assert sent.status_code == 200, sent.text

    _login(page, ada["_username"], ada["_password"])
    _open_conversation(page, cid)
    thumb = page.locator(".chat-main .chat-row.is-mine .chat-file-thumb")
    expect(thumb).to_be_visible(timeout=15000)
    assert thumb.evaluate("img => img.draggable") is False

    uploads = []
    page.on("request", lambda r: uploads.append(r.url) if r.method == "POST" and "/uploads" in r.url else None)
    took = page.evaluate(DROP, [".chat-main .chat-scroll", "pixel.png", ".chat-main .chat-file-thumb"])
    assert took["veil"] is False, took                       # not offered as a drop
    page.wait_for_timeout(1000)
    expect(page.locator(".chat-main .chat-chip")).to_have_count(0)
    assert uploads == []

    # Nor by a vault's Files tab.
    page.click('.sidebar-item[data-section="vaults"]')
    page.click(f'.open-vault-btn[data-vault-id="{vault["id"]}"]')
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=15000)
    page.evaluate("""() => { const img = document.createElement('img'); img.id = 'from-the-page';
        document.body.appendChild(img); }""")
    page.evaluate(DROP, ["#vault-files-tab", "copied.png", "#from-the-page"])
    page.wait_for_timeout(1500)
    assert [i["name"] for i in ada_c.get(f"/vaults/{vault['id']}/files").json()["items"]] == ["pixel.png"]
    assert uploads == []
    assert errors == []
