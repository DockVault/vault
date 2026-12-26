"""UI: files in a conversation (static/js/chat.js, chat-picker.js, app.js's page-wide drag guard).

  * a file dragged from the computer onto the conversation becomes a chip of the message being written, before any
    vault has been opened in the session; the page does not navigate away, and the text box keeps the focus and the
    caret; let go anywhere else, it does nothing and the draft stays;
  * a picture in a message cannot be dragged, and a drag that starts in the page is never taken as a file from the
    computer, by the conversation or by a vault's Files tab;
  * the panel of the person's vaults beside the conversation (docked on a wide screen, over it on a medium one, a
    sheet on a phone): a file dragged from it or added with its button becomes a chip, a vault's password is asked
    once, a zero-knowledge vault and a file with its own password cannot be added, nothing is previewed, and a
    dragged row carries only a mark this page alone can read;
  * the card of a file: "Move to a folder…" files a received copy in the main vault, and a file out of reach says
    whether it is gone or only closed to this person.
"""
import base64
import re
import time

import pytest
from playwright.sync_api import Page, expect

from _chat_settings_live import put_chat_setting
from conftest import ApiClient, BASE_URL, personal, unique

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
    """What the page reports as an error. Not Safari's engine saying that a size changed while sizes were told of (the
    browser's own notice, at a layout that settles a frame later): that text alone."""
    quiet = "ResizeObserver loop completed with undelivered notifications."
    seen = []
    page.on("console", lambda m: seen.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: None if str(e) == quiet else seen.append(str(e)))
    return seen


# Starts a drag of the vault panel's row of a file (by name) and never ends it; returns the token the drag carries.
DRAG_ROW = """(name) => { const row = [...document.querySelectorAll('.chat-vault-file')]
    .find((r) => r.textContent.includes(name));
    const dt = new DataTransfer();
    row.dispatchEvent(new DragEvent('dragstart', {bubbles: true, cancelable: true, dataTransfer: dt}));
    return dt.getData(window.ChatPicker.TYPE); }"""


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
    page.evaluate(DROP, [".chat-main .chat-scroll", "control.txt", None])     # a drop that counts, after them
    control = page.locator(".chat-main .chat-chip", has_text="control.txt")
    expect(control).to_be_visible(timeout=10000)
    expect(page.locator(".chat-main .chat-chip")).to_have_count(2)
    expect(control).not_to_have_class(re.compile(r"is-uploading"), timeout=15000)
    assert box.input_value() == "hello world"
    assert page.url == start

    # The message goes with the file.
    box.press("End")
    box.press("Enter")
    expect(page.locator(".chat-main .chat-row.is-mine .chat-file-name", has_text="dropped.txt")).to_be_visible(
        timeout=15000)
    assert errors == []


DROP_MANY = """([target, count]) => {
    const dt = new DataTransfer();
    for (let i = 1; i <= count; i++) dt.items.add(new File(['bytes ' + i], 'many-' + i + '.txt', {type: 'text/plain'}));
    const at = document.querySelector(target);
    at.dispatchEvent(new DragEvent('dragover', {bubbles: true, cancelable: true, dataTransfer: dt}));
    at.dispatchEvent(new DragEvent('drop', {bubbles: true, cancelable: true, dataTransfer: dt}));
}"""


@pytest.fixture
def attachments_back(admin):
    yield
    put_chat_setting(admin, "chat_attachments_enabled", True)


def test_a_drop_is_refused_while_editing_or_with_files_turned_off_and_past_the_limit_says_so(
        page: Page, pair, admin, errors, attachments_back):
    ada, bob = pair
    ada_c = _client(ada)
    cid = _direct(_client(bob), ada)
    _login(page, ada["_username"], ada["_password"])
    _open_conversation(page, cid)
    box = page.locator(".chat-main .chat-input")
    box.fill("first")
    box.press("Enter")
    expect(page.locator(".chat-main .chat-row.is-mine .chat-receipt")).to_have_count(1, timeout=15000)

    # While a message is edited: not offered, and nothing added.
    box.press("ArrowUp")
    expect(page.locator(".chat-composer-banner")).to_contain_text("Editing your message")
    took = page.evaluate(DROP, [".chat-main .chat-scroll", "while-editing.txt", None])
    assert took["veil"] is False, took
    box.press("Escape")
    expect(page.locator(".chat-composer-banner")).to_be_hidden()

    # More files than a message carries: the first ones, and the page says how many.
    page.evaluate(DROP_MANY, [".chat-main .chat-scroll", 12])
    expect(page.locator(".toast", has_text="A message carries at most 10 files: 10 added.")).to_be_visible()
    expect(page.locator(".chat-main .chat-chip")).to_have_count(10, timeout=15000)
    expect(page.locator(".chat-main .chat-chip", has_text="while-editing.txt")).to_have_count(0)
    expect(page.locator(".chat-main .chat-chip", has_text="many-11.txt")).to_have_count(0)

    # Files turned off by an administrator: once the page knows, a drop is not offered.
    assert put_chat_setting(admin, "chat_attachments_enabled", False).status_code == 200
    end = time.monotonic() + 20                  # each web process reads a changed setting within its refresh interval
    one = {"files": [], "uploads": [{"size": 1, "extension": "txt"}]}
    while time.monotonic() < end and ada_c.post(f"/chat/conversations/{cid}/files/check",
                                                json=one).status_code != 403:
        time.sleep(1)
    page.reload()
    _open_conversation(page, cid)
    took = page.evaluate(DROP, [".chat-main .chat-scroll", "files-off.txt", None])
    assert took["veil"] is False, took
    expect(page.locator(".chat-main .chat-chip")).to_have_count(0)
    assert [e for e in errors if "403" not in e] == []


LINK = """([target]) => {
    const dt = new DataTransfer();
    dt.setData('text/uri-list', 'https://example.org/elsewhere');
    const at = document.querySelector(target);
    const over = new DragEvent('dragover', {bubbles: true, cancelable: true, dataTransfer: dt});
    at.dispatchEvent(over);
    const drop = new DragEvent('drop', {bubbles: true, cancelable: true, dataTransfer: dt});
    at.dispatchEvent(drop);
    return [over.defaultPrevented, drop.defaultPrevented];
}"""


def test_a_link_let_go_on_the_page_does_not_take_the_tab_away(page: Page, pair, errors):
    ada, bob = pair
    cid = _direct(_client(bob), ada)
    _login(page, ada["_username"], ada["_password"])
    _open_conversation(page, cid)
    for where in (".chat-rail", ".chat-main .chat-scroll", ".sidebar"):
        assert page.evaluate(LINK, [where]) == [True, True], where              # the browser does not follow it
    assert page.evaluate(LINK, [".chat-main .chat-input"]) == [False, False]   # a text field takes it as text
    expect(page.locator(".chat-main .chat-chip")).to_have_count(0)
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
    started = re.compile(r"/vaults/[^/]+/uploads$")                      # an upload begun (not its parts or its end)
    page.on("request", lambda r: uploads.append(r.url) if r.method == "POST" and started.search(r.url) else None)
    took = page.evaluate(DROP, [".chat-main .chat-scroll", "pixel.png", ".chat-main .chat-file-thumb"])
    assert took["veil"] is False, took                       # not offered as a drop
    page.evaluate(DROP, [".chat-main .chat-scroll", "control.txt", None])     # a drop that counts, after it
    chip = page.locator(".chat-main .chat-chip")
    expect(chip).to_have_count(1)
    expect(chip).to_contain_text("control.txt")
    expect(chip).not_to_have_class(re.compile(r"is-uploading"), timeout=15000)
    assert len(uploads) == 1, uploads                        # the file from the computer, and nothing else

    # Nor by a vault's Files tab.
    page.click('.sidebar-item[data-section="vaults"]')
    page.click(f'.open-vault-btn[data-vault-id="{vault["id"]}"]')
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=15000)
    page.evaluate("""() => { const img = document.createElement('img'); img.id = 'from-the-page';
        document.body.appendChild(img); }""")
    page.evaluate(DROP, ["#vault-files-tab", "copied.png", "#from-the-page"])
    # Under the personal profile the person's one vault is their main vault, so the conversation's drop above went
    # into this vault too: the drop here gets a name of its own, or it would meet the page's question about a name
    # already taken, and the wait below could be met by the conversation's file.
    dropped = "control-files.txt" if personal() else "control.txt"
    # A drop that counts, after it. Its upload is begun once the page has looked at the vault, after the drop has
    # returned: waited for here, as the listener above hears a request only while the page is being driven.
    with page.expect_request(lambda r: r.method == "POST" and bool(started.search(r.url)), timeout=20000):
        page.evaluate(DROP, ["#vault-files-tab", dropped, None])
    names, end = [], time.monotonic() + 20
    while time.monotonic() < end and dropped not in names:
        names = [i["name"] for i in ada_c.get(f"/vaults/{vault['id']}/files").json()["items"]
                 if not i.get("system_role")]                    # not a main vault's Shared folder
        time.sleep(0.5)
    assert sorted(names) == sorted({"control.txt", dropped, "pixel.png"}), names
    assert len(uploads) == 2, uploads                        # the two files from the computer only
    assert errors == []


# --------------------------------------------------------------------------- the vault beside the conversation

def _vault_with_a_folder(c, name, *, password=None, more=()):
    vault = c.create_vault(name=unique(name), password=password)
    headers = {"X-Vault-Password": password} if password else {}
    folder = c.post(f"/vaults/{vault['id']}/folders", json={"name": "Docs"}, headers=headers)
    assert folder.status_code in (200, 201), folder.text
    fid = folder.json()["folder"]["id"]
    for name_, body, mime in (("plan.txt", b"the plan", "text/plain"), ("secret.txt", b"not to be sent", "text/plain"),
                              *more):
        up = c.post(f"/vaults/{vault['id']}/files", files=[("files", (name_, body, mime))],
                    params={"folder_id": fid}, headers=headers)
        up.raise_for_status()
    return vault


# A small PDF: with a picture, a file the page would open or draw if the panel asked.
PDF = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"


VAULTS = re.compile(r".*/vaults$")
FILES = re.compile(r".*/vaults/[0-9a-f-]{36}/files(\?.*)?$")


def _answer(route, change):
    import json
    resp = route.fetch()
    data = change(resp.json())
    headers = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-encoding")}
    route.fulfill(status=resp.status, body=json.dumps(data), headers={**headers, "content-type": "application/json"})


def _with_a_zero_knowledge_vault(page: Page):
    """The vault list, as the server gives it to someone with a zero-knowledge vault (only while the panel reads
    it: the rest of the page never sees the made-up vault)."""
    def change(data):
        if isinstance(data, list):
            data.append({"id": "00000000-0000-4000-8000-00000000000a", "name": "Sealed notes",
                         "type": "zero_knowledge", "is_active": True, "has_password": False})
        return data
    page.route(VAULTS, lambda route: _answer(route, change))


def _with_a_file_password(page: Page):
    """secret.txt as the server lists a file with a password of its own."""
    def change(data):
        for item in data.get("items", []):
            if item.get("name") == "secret.txt":
                item["has_password"] = True
        return data
    page.route(FILES, lambda route: _answer(route, change))


def _open_panel(page: Page):
    page.locator(".chat-main .chat-vault-toggle").click()
    panel = page.locator("#chat-vault-panel")
    expect(panel).to_be_visible()
    _settled(page)
    return panel


def _settled(page: Page):
    """Once the Chats page's columns have stopped moving: they change over a fifth of a second when the panel opens,
    so a box read before then is between the two layouts."""
    page.wait_for_function("() => [...document.querySelectorAll('.chat-shell')]"
                           ".every(s => s.getAnimations().every(a => a.playState !== 'running'))")


def _wait_delivered(c, cid, name):
    import time
    got = []
    for _ in range(40):
        got = [(f["name"], f.get("state")) for m in c.get(f"/chat/conversations/{cid}/messages").json()["messages"]
               for f in (m.get("files") or [])]
        if (name, "delivered") in got:
            return
        time.sleep(0.5)
    raise AssertionError(got)


def test_the_vault_beside_the_conversation_on_a_wide_screen(page: Page, pair, errors):
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    projects = _vault_with_a_folder(ada_c, "Projects",
                                    more=(("site.png", PIXEL, "image/png"), ("terms.pdf", PDF, "application/pdf")))
    locked = ada_c.create_vault(name=unique("Locked"), password="Vault-Passw0rd!x")
    up = ada_c.post(f"/vaults/{locked['id']}/files", files=[("files", ("inside.txt", b"inside", "text/plain"))],
                    headers={"X-Vault-Password": "Vault-Passw0rd!x"})
    up.raise_for_status()
    cid = _direct(bob_c, ada)
    page.set_viewport_size({"width": 1440, "height": 900})
    previews = []
    page.on("request", lambda r: previews.append(r.url) if "/preview" in r.url or "/thumbnail" in r.url else None)
    _login(page, ada["_username"], ada["_password"])
    _open_conversation(page, cid)
    expect(page.locator("#chats-section .chat-detail")).to_be_visible()

    _with_a_zero_knowledge_vault(page)
    panel = _open_panel(page)
    expect(page.locator("#chats-section .chat-detail")).to_be_hidden()             # one or the other
    assert page.locator(".chat-main .chat-vault-toggle").get_attribute("aria-expanded") == "true"
    box = panel.bounding_box()
    assert box["x"] + box["width"] > 1300 and box["width"] >= 300, box             # the third column
    zk = panel.locator(".chat-picker-vault", has_text="Sealed notes")
    expect(zk).to_be_disabled()
    expect(zk).to_contain_text("its files can be sent only after downloading them")
    # Each row is a button in a list item; the zero-knowledge one takes the focus, so its reason is reached, and
    # does nothing when pressed.
    assert zk.evaluate("b => [b.tagName, b.parentElement.getAttribute('role'), b.closest('[role=list]') !== null]") \
        == ["BUTTON", "listitem", True]
    expect(panel.get_by_role("button", name=re.compile("Sealed notes"))).to_have_count(1)
    zk.focus()
    expect(zk).to_be_focused()
    zk.click(force=True)
    expect(panel.locator(".chat-picker-vault", has_text=projects["name"])).to_be_visible()   # still the vaults
    page.unroute(VAULTS)

    _with_a_file_password(page)
    panel.locator(".chat-picker-vault", has_text=projects["name"]).click()
    panel.locator(".chat-picker-folder", has_text="Docs").click()
    row = panel.locator(".chat-vault-file", has_text="plan.txt")
    expect(row).to_be_visible()
    expect(panel.locator(".chat-vault-file", has_text="site.png")).to_be_visible()  # a picture, drawn as a name
    expect(panel.locator(".chat-vault-file", has_text="terms.pdf")).to_be_visible()
    page.wait_for_timeout(500)
    assert previews == []                                                        # the panel opens no file
    expect(panel.locator(".chat-vault-file", has_text="secret.txt").locator(".chat-vault-add")).to_be_disabled()
    expect(panel.locator(".chat-vault-file", has_text="secret.txt")).to_contain_text("password of its own")
    page.unroute(FILES)

    text = page.locator(".chat-main .chat-input")
    text.fill("see the plan")
    row.drag_to(page.locator(".chat-main .chat-scroll"))
    expect(page.locator(".chat-main .chat-chip", has_text="plan.txt")).to_be_visible()
    expect(page.locator(".chat-main .chat-added")).to_have_text("Added plan.txt to your message")
    page.keyboard.type(" now")                                                   # still writing where it was
    assert text.input_value() == "see the plan now"

    # A vault with a password asks it once.
    panel.locator(".chat-crumb", has_text="Vaults").click()
    panel.locator(".chat-picker-vault", has_text=locked["name"]).click()
    page.locator("#confirm-modal-input").fill("Vault-Passw0rd!x")
    page.locator("#confirm-modal-confirm-btn").click()
    expect(panel.locator(".chat-vault-file", has_text="inside.txt")).to_be_visible()
    panel.locator(".chat-vault-file", has_text="inside.txt").locator(".chat-vault-add").click()
    panel.locator(".chat-crumb", has_text="Vaults").click()
    panel.locator(".chat-picker-vault", has_text=locked["name"]).click()
    expect(panel.locator(".chat-vault-file", has_text="inside.txt")).to_be_visible()
    expect(page.locator("#confirm-modal.active")).to_have_count(0)               # not asked again

    text.press("Enter")
    mine = page.locator(".chat-main .chat-row.is-mine", has_text="see the plan now")
    expect(mine.locator(".chat-file-name", has_text="plan.txt")).to_be_visible(timeout=15000)
    expect(mine.locator(".chat-file-name", has_text="inside.txt")).to_be_visible()
    _wait_delivered(bob_c, cid, "plan.txt")
    _wait_delivered(bob_c, cid, "inside.txt")
    assert previews == []                                                        # the panel opens no file

    # Left open, it is open again next time, in place of the details.
    page.reload()
    _open_conversation(page, cid)
    expect(page.locator("#chat-vault-panel")).to_be_visible()
    expect(page.locator("#chats-section .chat-detail")).to_be_hidden()

    # Closed again, it leaves the details closed (the person chose the panel over them), and stays closed next time.
    panel.locator(".chat-vault-close").click()
    expect(panel).to_be_hidden()
    expect(page.locator("#chats-section .chat-detail")).to_be_hidden()
    page.reload()
    _open_conversation(page, cid)
    expect(page.locator("#chat-vault-panel")).to_be_hidden()
    assert errors == []


def _overlay_leaves_the_message_box(page: Page, panel, within=".chat-main"):
    """The overlay on a medium screen: a usable width at the right of the conversation (``within``: the Chats page's,
    or a room's channel), ending above the message box, whose input and Send stay in sight and take a click."""
    assert panel.evaluate("p => getComputedStyle(p).position") == "absolute"      # over the conversation
    page.locator(f"{within} .chat-composer").scroll_into_view_if_needed()      # in the window, to be hit-tested
    over = panel.bounding_box()
    main = page.locator(within).bounding_box()
    composer = page.locator(f"{within} .chat-composer").bounding_box()
    assert over["width"] >= 300, over
    assert abs((over["x"] + over["width"]) - (main["x"] + main["width"])) <= 2, (over, main)
    assert over["y"] + over["height"] <= composer["y"] + 1, (over, composer)
    on_top = """(sel) => { const e = document.querySelector(sel), r = e.getBoundingClientRect();
        return e.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)); }"""
    assert page.evaluate(on_top, f"{within} .chat-input")                      # nothing over the input
    assert page.evaluate(on_top, f"{within} .chat-send")                       # nor over Send


def test_a_panel_left_open_opens_again_when_chats_is_shown_not_at_sign_in(page: Page, pair, errors):
    ada, bob = pair
    cid = _direct(_client(bob), ada)
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto("/")
    page.evaluate("() => localStorage.setItem('dockvault.chat.vault', 'open')")
    _login(page, ada["_username"], ada["_password"])
    expect(page.locator("#nav-chats")).to_be_visible(timeout=10000)
    page.wait_for_function("() => !!document.querySelector('#chats-section .chat-shell')")   # the page is built
    panel = page.locator("#chat-vault-panel")
    assert panel.evaluate("p => [p.hidden, p.childElementCount]") == [True, 0]   # nothing mounted, nothing listed
    _open_conversation(page, cid)
    expect(panel).to_be_visible()
    expect(panel.locator(".chat-picker-vault").first).to_be_visible()
    assert errors == []


def test_signing_out_drops_what_the_panel_held(page: Page, pair, admin, errors):
    """What a sign-out runs (the chat's reset) drops the panel's drags and what it showed, and closes it; beside a
    room's channel too, where its Escape goes with it."""
    ada, bob = pair
    granted = admin.post(f"/permissions/users/{ada['id']}/grant", json={"endpoint_group": "ROOM_CREATE"})
    assert granted.status_code == 200, granted.text
    ada_c = _client(ada)
    locked = _vault_with_a_folder(ada_c, "Locked", password="Vault-Passw0rd!x")
    cid = _direct(_client(bob), ada)
    made = ada_c.post("/rooms", json={"name": unique("Kestrel deal")})
    assert made.status_code == 200, made.text
    room = made.json()
    cvault = ada_c.post(f"/rooms/{room['id']}/channels/{room['general_id']}/vault", json={})
    assert cvault.status_code == 200, cvault.text
    _upload_one(ada_c, cvault.json()["id"], "terms.txt", b"the terms")
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada["_username"], ada["_password"])
    _open_conversation(page, cid)
    panel = _open_panel(page)
    panel.locator(".chat-picker-vault", has_text=locked["name"]).click()
    page.locator("#confirm-modal-input").fill("Vault-Passw0rd!x")
    page.locator("#confirm-modal-confirm-btn").click()
    panel.locator(".chat-picker-folder", has_text="Docs").click()
    expect(panel.locator(".chat-vault-file", has_text="plan.txt")).to_be_visible()
    token = page.evaluate(DRAG_ROW, "plan.txt")                               # a drag under way: never ended
    held = page.evaluate("""(t) => { const d = window.ChatPicker.dragged(t);
        return d && [d.name, Object.keys(d.key.headers()), 'password' in d]; }""", token)
    assert held == ["plan.txt", ["X-Vault-Receipt"], False], held                  # the drag carries the vault's key
    page.evaluate("() => window.Chat.reset()")
    assert page.evaluate("(t) => window.ChatPicker.dragged(t)", token) is None
    assert page.evaluate("""() => { const p = document.getElementById('chat-vault-panel');
        return !p || (p.hidden && p.childElementCount === 0 && !p.textContent.includes('plan.txt')); }""")

    # A room's channel with its Room files open: the reset drops the drag and what the panel showed, and the panel's
    # Escape goes too (on an overlay's width it would close a panel of a session that ended).
    page.reload()
    # Its entry above too: it may come second, and moves this one down as it does.
    expect(page.locator("#nav-chats")).to_be_visible(timeout=10000)
    expect(page.locator("#nav-rooms")).to_be_visible(timeout=10000)
    page.click("#nav-rooms")
    page.locator(".rooms-card", has_text=room["name"]).click()
    expect(page.locator("#rooms-section .chat-input")).to_be_visible(timeout=15000)
    page.locator("#rooms-section .chat-vault-toggle").click()
    files = page.locator("#chat-channel-vault-panel")
    files.locator(".chat-picker-vault", has_text="Channel files").click()
    expect(files.locator(".chat-vault-file", has_text="terms.txt")).to_be_visible()
    assert page.evaluate("() => localStorage.getItem('dockvault.rooms.vault')") == "open"
    token = page.evaluate(DRAG_ROW, "terms.txt")
    held = page.evaluate("(t) => window.ChatPicker.dragged(t)", token)
    assert held and held["name"] == "terms.txt", held
    page.evaluate("() => window.Chat.reset()")
    assert page.evaluate("(t) => window.ChatPicker.dragged(t)", token) is None
    assert page.evaluate("""() => { const p = document.getElementById('chat-channel-vault-panel');
        return !p || (p.childElementCount === 0 && !p.textContent.includes('terms.txt')); }""")
    page.set_viewport_size({"width": 1000, "height": 800})
    page.keyboard.press("Escape")
    assert page.evaluate("() => localStorage.getItem('dockvault.rooms.vault')") == "open"
    assert errors == []


def test_a_panel_mounted_again_after_it_was_forgotten_closes_once(page: Page, pair, errors):
    """A sign-out forgets the panel and a sign-in mounts it again on the same element: Escape then closes it once,
    not once for every earlier mount."""
    ada, _bob = pair
    page.set_viewport_size({"width": 900, "height": 800})
    _login(page, ada["_username"], ada["_password"])
    closed = page.evaluate("""() => {
        const host = document.createElement('aside');
        document.body.appendChild(host);
        let closed = 0;
        for (let i = 0; i < 3; i++) {
            const panel = window.ChatPicker.mount(host, { title: 'Your vaults', onClose: () => { closed += 1; } });
            if (i < 2) panel.forget();
        }
        host.hidden = false;
        host.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
        host.remove();
        return closed; }""")
    assert closed == 1, closed
    assert errors == []


def test_escape_on_another_page_leaves_the_panel_left_open_in_chats(page: Page, pair, errors):
    """The overlay left open in Chats is on no other page: Escape there neither closes it nor changes what is
    remembered. Back in Chats it is open, and Escape there closes it."""
    ada, bob = pair
    cid = _direct(_client(bob), ada)
    page.set_viewport_size({"width": 1000, "height": 800})
    _login(page, ada["_username"], ada["_password"])
    _open_conversation(page, cid)
    panel = _open_panel(page)
    remembered = "() => localStorage.getItem('dockvault.chat.vault')"
    assert page.evaluate(remembered) == "open"

    page.click('.sidebar-item[data-section="vaults"]')
    expect(page.locator("#vaults-section")).to_be_visible()
    expect(page.locator("#chats-section")).to_be_hidden()
    page.keyboard.press("Escape")
    assert page.evaluate(remembered) == "open"

    page.click("#nav-chats")
    expect(page.locator(".chat-main .chat-input")).to_be_visible()
    expect(panel).to_be_visible()
    page.locator(".chat-main .chat-input").focus()
    page.keyboard.press("Escape")                                              # in Chats, Escape still closes it
    expect(panel).to_be_hidden()
    assert page.evaluate(remembered) == "closed"
    assert errors == []


def test_the_vault_as_an_overlay_and_as_a_phones_sheet(page: Page, pair, browser, errors):
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    projects = _vault_with_a_folder(ada_c, "Projects")
    cid = _direct(bob_c, ada)
    page.set_viewport_size({"width": 900, "height": 800})
    _login(page, ada["_username"], ada["_password"])
    _open_conversation(page, cid)
    panel = _open_panel(page)
    _overlay_leaves_the_message_box(page, panel)
    panel.locator(".chat-picker-vault", has_text=projects["name"]).click()
    panel.locator(".chat-picker-folder", has_text="Docs").click()
    panel.locator(".chat-vault-file", has_text="plan.txt").drag_to(page.locator(".chat-main .chat-input"),
                                                                    target_position={"x": 24, "y": 12})
    expect(page.locator(".chat-main .chat-chip", has_text="plan.txt")).to_be_visible()
    page.locator(".chat-main .chat-input").focus()                             # after a drop the focus is here
    page.keyboard.press("Escape")
    expect(panel).to_be_hidden()
    page.set_viewport_size({"width": 800, "height": 700})                      # near the narrow end of the range
    panel = _open_panel(page)
    _overlay_leaves_the_message_box(page, panel)
    page.keyboard.press("Escape")
    expect(panel).to_be_hidden()

    # A phone: the sheet over the conversation, files added with their button; the draft stays.
    ctx = browser.new_context(base_url=BASE_URL, viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True)
    phone = ctx.new_page()
    try:
        _login(phone, ada["_username"], ada["_password"])
        phone.goto("about:blank")                         # a page that is open may take a link for the way back
        # The menu is folded away on a phone. A link in the page, not an address typed: see test_ui_chat_layout.
        phone.evaluate("(to) => { location.hash = to; }", f"#chat={cid}")
        expect(phone.locator(".chat-main .chat-input")).to_be_visible(timeout=15000)
        phone.locator(".chat-main .chat-input").fill("draft kept")
        sheet = _open_panel(phone)
        expect(sheet.locator(".chat-vault-close")).to_be_focused()
        for key in ["Tab"] * 6 + ["Shift+Tab"] * 8:                            # round the sheet, never behind it
            phone.keyboard.press(key)
            assert phone.evaluate("() => document.getElementById('chat-vault-panel').contains(document.activeElement)"), key
        box, under = sheet.bounding_box(), phone.locator(".chat-shell").bounding_box()
        assert abs(box["x"] - under["x"]) <= 1 and box["width"] >= under["width"] - 2 and box["height"] > 500, (box, under)
        sheet.locator(".chat-picker-vault", has_text=projects["name"]).click()
        sheet.locator(".chat-picker-folder", has_text="Docs").click()
        sheet.locator(".chat-vault-file", has_text="plan.txt").locator(".chat-vault-add").click()
        expect(phone.locator(".chat-main .chat-added")).to_have_text("Added plan.txt to your message")
        started = phone.evaluate("""() => { const row = [...document.querySelectorAll('.chat-vault-file')]
            .find((r) => r.textContent.includes('plan.txt'));
            const e = new DragEvent('dragstart', {bubbles: true, cancelable: true, dataTransfer: new DataTransfer()});
            row.dispatchEvent(e); return !e.defaultPrevented; }""")
        assert started is False                                                  # no dragging on the sheet
        sheet.locator(".chat-vault-close").click()
        expect(sheet).to_be_hidden()
        expect(phone.locator(".chat-main .chat-chip", has_text="plan.txt")).to_be_visible()
        assert phone.locator(".chat-main .chat-input").input_value() == "draft kept"
    finally:
        ctx.close()
    assert errors == []


def test_a_file_added_with_the_keyboard_only(page: Page, pair, errors):
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    projects = _vault_with_a_folder(ada_c, "Projects")
    cid = _direct(bob_c, ada)
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada["_username"], ada["_password"])
    _open_conversation(page, cid)
    page.locator(".chat-main .chat-input").focus()
    for _ in range(4):
        page.keyboard.press("Tab")
        if page.evaluate("() => document.activeElement.classList.contains('chat-vault-toggle')"):
            break
    assert page.evaluate("() => document.activeElement.classList.contains('chat-vault-toggle')")
    page.keyboard.press("Enter")
    panel = page.locator("#chat-vault-panel")
    expect(panel).to_be_visible()
    assert panel.get_attribute("role") == "complementary" and panel.get_attribute("aria-labelledby")

    def tab_to(test, most=30):
        for _ in range(most):
            if page.evaluate(test):
                return
            page.keyboard.press("Tab")
        raise AssertionError("never reached: " + test)

    # The list as a keyboard user meets it: loaded, then reached with Tab from the panel's close button.
    expect(panel.locator(".chat-picker-vault", has_text=projects["name"])).to_be_visible(timeout=15000)
    assert page.evaluate("() => document.activeElement.matches('.chat-vault-close')")
    tab_to("() => document.activeElement.matches('.chat-picker-vault') && "
           f"document.activeElement.textContent.includes({projects['name']!r})")
    page.keyboard.press("Enter")
    expect(panel.locator(".chat-picker-folder", has_text="Docs")).to_be_visible(timeout=15000)
    tab_to("() => document.activeElement.matches('.chat-picker-folder') && "
           "document.activeElement.textContent.includes('Docs')")
    page.keyboard.press("Enter")
    expect(panel.locator(".chat-vault-file", has_text="plan.txt")).to_be_visible(timeout=15000)
    tab_to("() => (document.activeElement.getAttribute('aria-label') || '') === 'Add plan.txt to your message'")
    page.keyboard.press("Enter")
    expect(page.locator(".chat-main .chat-chip", has_text="plan.txt")).to_be_visible()
    expect(page.locator(".chat-main .chat-added")).to_have_text("Added plan.txt to your message")
    assert page.locator(".chat-main .chat-added").get_attribute("aria-live") == "polite"
    assert errors == []


def test_a_dragged_row_carries_nothing_but_a_token_and_a_forged_one_adds_nothing(page: Page, pair, errors):
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    projects = _vault_with_a_folder(ada_c, "Projects")
    cid = _direct(bob_c, ada)
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada["_username"], ada["_password"])
    _open_conversation(page, cid)
    panel = _open_panel(page)
    panel.locator(".chat-picker-vault", has_text=projects["name"]).click()
    panel.locator(".chat-picker-folder", has_text="Docs").click()
    expect(panel.locator(".chat-vault-file", has_text="plan.txt")).to_be_visible()
    file_id = [i for i in ada_c.get(f"/vaults/{projects['id']}/files",
                                    params={"folder_id": ada_c.get(f"/vaults/{projects['id']}/files").json()["items"][0]["id"]}
                                    ).json()["items"] if i["name"] == "plan.txt"][0]["id"]

    # What another page or program would be given by the drag: the two marks of this app's drags, nothing else.
    carried = page.evaluate("""() => { const row = [...document.querySelectorAll('.chat-vault-file')]
        .find((r) => r.textContent.includes('plan.txt'));
        const dt = new DataTransfer();
        row.dispatchEvent(new DragEvent('dragstart', {bubbles: true, cancelable: true, dataTransfer: dt}));
        const out = {}; for (const t of dt.types) out[t] = dt.getData(t);
        row.dispatchEvent(new DragEvent('dragend', {bubbles: true, dataTransfer: dt}));
        return out; }""")
    assert sorted(carried) == ["application/x-dockvault-file", "application/x-dockvault-page"], carried
    token = carried["application/x-dockvault-file"]
    assert re.fullmatch(r"[0-9a-f]{32}", token), token
    for value in carried.values():
        assert "plan" not in value and projects["id"] not in value and file_id not in value

    # The same through the browser's own drag (with whatever the browser adds itself), let go on a place that is not
    # the app's, as another page would be.
    page.evaluate("""() => { const at = document.createElement('div'); at.id = 'not-the-app';
        Object.assign(at.style, {position: 'fixed', left: '0', bottom: '0', width: '220px', height: '140px', zIndex: '99999',
            background: '#eee'});
        at.addEventListener('dragover', (e) => e.preventDefault());
        at.addEventListener('drop', (e) => { e.preventDefault(); const data = {};
            for (const t of e.dataTransfer.types) data[t] = e.dataTransfer.getData(t);
            window.letGo = {data, files: e.dataTransfer.files.length}; });
        document.body.appendChild(at); }""")
    panel.locator(".chat-vault-file", has_text="plan.txt").drag_to(page.locator("#not-the-app"))
    page.wait_for_function("() => !!window.letGo")
    let_go = page.evaluate("() => window.letGo")
    assert sorted(let_go["data"]) == ["application/x-dockvault-file", "application/x-dockvault-page"], let_go
    assert let_go["files"] == 0, let_go
    for value in let_go["data"].values():
        assert "plan" not in value and projects["id"] not in value and file_id not in value
    page.evaluate("() => document.getElementById('not-the-app').remove()")
    expect(page.locator(".chat-main .chat-chip")).to_have_count(0)
    ended = let_go["data"]["application/x-dockvault-file"]
    expect(panel.locator(".chat-vault-file.is-dragging")).to_have_count(0)       # the drag has ended

    # A token from elsewhere, made up or one whose drag has ended (each drag's), adds nothing.
    for forged in ("0" * 32, token, ended):
        page.evaluate("""(token) => { const dt = new DataTransfer(); dt.setData('application/x-dockvault-file', token);
            const at = document.querySelector('.chat-main .chat-scroll');
            at.dispatchEvent(new DragEvent('dragover', {bubbles: true, cancelable: true, dataTransfer: dt}));
            at.dispatchEvent(new DragEvent('drop', {bubbles: true, cancelable: true, dataTransfer: dt})); }""", forged)
    page.evaluate(DROP, [".chat-main .chat-scroll", "control.txt", None])     # a drop that counts, after them
    expect(page.locator(".chat-main .chat-chip", has_text="control.txt")).to_be_visible(timeout=10000)
    expect(page.locator(".chat-main .chat-chip")).to_have_count(1)
    assert errors == []


# --------------------------------------------------------------------------- the card of a file in a message

def _send(c, cid, text, vault_id, file_id):
    r = c.post(f"/chat/conversations/{cid}/messages", json={"text": text, "files": [{"vault_id": vault_id,
                                                                                    "file_id": file_id}]})
    assert r.status_code in (200, 201), r.text
    return r.json()


def _upload_one(c, vault_id, name, body):
    up = c.post(f"/vaults/{vault_id}/files", files=[("files", (name, body, "text/plain"))])
    up.raise_for_status()
    return [i for i in c.get(f"/vaults/{vault_id}/files").json()["items"] if i["name"] == name][0]["id"]


def _copy_of(c, cid, name):
    _wait_delivered(c, cid, name)
    return [f for m in c.get(f"/chat/conversations/{cid}/messages").json()["messages"]
            for f in (m.get("files") or []) if f["name"] == name][0]


def _no_more_room(person, main):
    """The person's main vault takes nothing more. On a personal vault it is as large as their storage limit, and is
    made so again before a copy arrives, so there the limit is what is set."""
    from _account_change_helpers import psql
    psql(f"UPDATE vaults SET size_limit = 20 WHERE id = '{main}'")
    if personal():
        psql(f"UPDATE users SET storage_quota_bytes = 20 WHERE id = '{person['id']}'")


def _names_in(c, vault_id, folder_id):
    return {i["name"]: i["id"] for i in c.get(f"/vaults/{vault_id}/files", params={"folder_id": folder_id}).json()["items"]}


def _menu_goes_to(page: Page, text, where):
    """The message's More menu (a right click on its text) names where its file is, as the card does."""
    page.locator(".chat-main .chat-text", has_text=text).click(button="right")
    menu = page.locator(".chat-menu")
    expect(menu.locator(".chat-menu-item", has_text="Show in")).to_have_text(where)
    page.keyboard.press("Escape")
    expect(menu).to_have_count(0)


def test_the_sender_is_told_who_did_not_get_the_file(page: Page, pair, errors, browser):
    """Bob has no room for it: his chat says so, and Ada's says that he did not get it, on the open page, without the
    reason, which is about his account. One that only broke off she is asked to send again. Mutations: the pages not
    told of a copy that failed (app/core/chat.py deliver_pending), or the card silent (fileCard): caught."""
    from _account_change_helpers import psql
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    vault = ada_c.create_vault(name=unique("Projects"))
    cid = _direct(bob_c, ada)
    _send(ada_c, cid, "the plan", vault["id"], _upload_one(ada_c, vault["id"], "plan.txt", b"the plan"))
    _copy_of(bob_c, cid, "plan.txt")                                    # his main vault is there, and this one arrives
    main = bob_c.get("/vaults/default").json()["vault_id"]
    _no_more_room(bob, main)
    _login(page, ada["_username"], ada["_password"])
    _open_conversation(page, cid)
    sent = page.locator(".chat-main .chat-file")
    expect(sent).to_have_count(1)
    _send(ada_c, cid, "the letter", vault["id"], _upload_one(ada_c, vault["id"], "letter.txt", b"a letter" * 9))
    letter = sent.filter(has_text="letter.txt")
    expect(letter).to_contain_text(f"Not delivered to {bob['_username']}. Their chat says why.", timeout=15000)
    expect(sent.filter(has_text="plan.txt")).not_to_contain_text("Not delivered")
    ctx = browser.new_context(base_url=BASE_URL)
    try:
        his = ctx.new_page()
        _login(his, bob["_username"], bob["_password"])
        _open_conversation(his, cid)
        got = his.locator(".chat-main .chat-file", has_text="letter.txt")
        expect(got).to_contain_text("There was no room for it in the main vault.")
        expect(got).not_to_contain_text("Not delivered to")
    finally:
        ctx.close()
    psql("UPDATE chat_attachments SET reason = 'error' WHERE state = 'failed' AND message_id IN "
         f"(SELECT id FROM chat_messages WHERE conversation_id = '{cid}')")
    page.reload()
    _open_conversation(page, cid)
    expect(letter).to_contain_text(f"Not delivered to {bob['_username']}. Send it again.")
    assert errors == []


def test_the_sender_is_told_also_while_the_page_still_reads_the_message(page: Page, pair, errors):
    """The word that the copy failed comes while the page still reads the message it belongs to, in an answer asked for
    before: on a busy server that answer was taken for the new one, and the file looked on its way for ever.
    Mutation: the load on its way taken for the one after the change (static/js/chat.js loadThread): caught."""
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    vault = ada_c.create_vault(name=unique("Projects"))
    cid = _direct(bob_c, ada)
    _send(ada_c, cid, "the plan", vault["id"], _upload_one(ada_c, vault["id"], "plan.txt", b"the plan"))
    _copy_of(bob_c, cid, "plan.txt")
    main = bob_c.get("/vaults/default").json()["vault_id"]
    page.add_init_script("window.__told = []; window.addEventListener('dockvault:chat', (e) => {"
                         " window.__told.push(e.detail.chat_event); });")
    _login(page, ada["_username"], ada["_password"])
    _open_conversation(page, cid)
    sent = page.locator(".chat-main .chat-file")
    expect(sent).to_have_count(1)
    page.wait_for_timeout(2500)                             # the page's own look for what is newer is over
    kept = []

    def as_it_was(route):
        """The answer of now, given later, with the copy still on its way as it was when the page asked."""
        if kept:
            return route.continue_()
        answer = route.fetch()
        body = answer.json()
        for m in body["messages"]:
            for f in m.get("files") or []:
                f["undelivered"] = []
        return kept.append((route, answer, body))
    page.route(re.compile(rf"/chat/conversations/{cid}/messages\?.*after="), as_it_was)
    _no_more_room(bob, main)
    page.evaluate("() => { window.__told.length = 0; }")
    _send(ada_c, cid, "the letter", vault["id"], _upload_one(ada_c, vault["id"], "letter.txt", b"a letter" * 9))
    page.wait_for_function("() => window.__told.includes('message') && window.__told.includes('update')", timeout=15000)
    end = time.monotonic() + 10
    while not kept and time.monotonic() < end:
        page.wait_for_timeout(50)
    route, answer, body = kept[0]
    route.fulfill(response=answer, json=body)
    letter = sent.filter(has_text="letter.txt")
    expect(letter).to_contain_text(f"Not delivered to {bob['_username']}. Their chat says why.", timeout=15000)
    assert errors == []


def test_a_received_copy_moved_to_a_folder_keeps_its_card(page: Page, pair, admin, errors):
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    vault = ada_c.create_vault(name=unique("Projects"))
    cid = _direct(bob_c, ada)
    _send(ada_c, cid, "the plan", vault["id"], _upload_one(ada_c, vault["id"], "plan.txt", b"the plan"))
    copy = _copy_of(bob_c, cid, "plan.txt")
    home = bob_c.get("/vaults/default").json()
    main, shared = home["vault_id"], home["shared_folder_id"]
    made = bob_c.post(f"/vaults/{main}/folders", json={"name": "Reports"})
    assert made.status_code in (200, 201), made.text
    reports = made.json()["folder"]["id"]
    assert _names_in(bob_c, main, shared)["plan.txt"] == copy["file_id"]
    used = bob_c.get("/account/plan").json()["use"]

    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, bob["_username"], bob["_password"])
    _open_conversation(page, cid)
    card = page.locator(".chat-main .chat-file.is-delivered", has_text="plan.txt")
    expect(card).to_contain_text("in your Shared folder")
    _menu_goes_to(page, "the plan", "Show in Shared")
    card.locator('.chat-file-btn[title="Move to a folder…"]').click()
    picker = page.locator("#chat-picker-modal")
    expect(picker).to_be_visible()
    expect(picker.locator("#chat-picker-title")).to_have_text('Move "plan.txt" to a folder')
    expect(picker.locator(".chat-picker-file")).to_have_count(0)                  # folders only
    picker.locator(".chat-picker-folder", has_text="Reports").click()
    expect(picker.locator(".chat-picker-count")).to_have_text("Into Reports")
    picker.locator(".btn-primary", has_text="Move here").click()
    expect(picker).to_have_count(0)
    expect(page.locator(".toast", has_text="Moved to Reports")).to_be_visible()

    assert "plan.txt" not in _names_in(bob_c, main, shared)
    assert _names_in(bob_c, main, reports) == {"plan.txt": copy["file_id"]}        # the same file, filed
    assert bob_c.get("/account/plan").json()["use"] == used                       # no more stored than before
    expect(card).not_to_contain_text("in your Shared folder")
    card.click()                                                                  # the card still opens it
    preview = page.locator("#file-preview-modal")
    expect(preview.locator("#file-preview-body pre")).to_have_text("the plan", timeout=10000)
    expect(preview.locator("#file-preview-go")).to_contain_text("Show in its vault")
    preview.locator(".modal-close").click()
    expect(card.locator('.chat-file-btn[aria-label="Show in its vault"]')).to_have_count(1)
    _menu_goes_to(page, "the plan", "Show in its vault")                      # the message's menu says so too

    # After a reload, and on the Files tab's own move back into Shared, the card says where the copy is.
    page.reload()
    _open_conversation(page, cid)
    expect(card).to_be_visible()
    expect(card).not_to_contain_text("in your Shared folder")
    expect(card.locator('.chat-file-btn[aria-label="Show in its vault"]')).to_have_count(1)
    _menu_goes_to(page, "the plan", "Show in its vault")
    moved = bob_c.post(f"/vaults/{main}/files/{copy['file_id']}/move",
                       json={"dest_vault_id": main, "dest_folder_id": shared, "replace_same_name": False})
    assert moved.status_code == 200, moved.text
    page.reload()
    _open_conversation(page, cid)
    expect(card).to_contain_text("in your Shared folder")
    expect(card.locator('.chat-file-btn[aria-label="Show in Shared"]')).to_have_count(1)
    _menu_goes_to(page, "the plan", "Show in Shared")

    # Someone who may not delete files may not move them either (the vault's move needs it): no Move is offered.
    expect(card.locator('.chat-file-btn[title="Move to a folder…"]')).to_have_count(1)
    revoked = admin.delete(f"/permissions/users/{bob['id']}/revoke/FILE_DELETE")
    assert revoked.status_code == 200, revoked.text
    page.reload()
    _open_conversation(page, cid)
    expect(card).to_contain_text("in your Shared folder")
    expect(card.locator('.chat-file-btn[aria-label="Show in Shared"]')).to_have_count(1)
    expect(card.locator('.chat-file-btn[title="Move to a folder…"]')).to_have_count(0)
    assert errors == []


def test_a_card_says_when_its_file_is_out_of_reach(page: Page, pair, errors, browser):
    from _account_change_helpers import psql
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    vault = ada_c.create_vault(name=unique("Projects"))
    team = bob_c.create_vault(name=unique("Team"))
    assert bob_c.post(f"/vaults/{team['id']}/permissions", json={"user_id": ada["id"], "level": "read"}).status_code == 200
    cid = _direct(bob_c, ada)
    _send(ada_c, cid, "first", vault["id"], _upload_one(ada_c, vault["id"], "deleted.txt", b"one"))
    _send(ada_c, cid, "second", vault["id"], _upload_one(ada_c, vault["id"], "expired.txt", b"two"))
    _send(ada_c, cid, "third", team["id"], _upload_one(bob_c, team["id"], "team.txt", b"three"))
    main = bob_c.get("/vaults/default").json()["vault_id"]
    gone = _copy_of(bob_c, cid, "deleted.txt")
    assert bob_c.post(f"/vaults/{main}/files/{gone['file_id']}/delete").status_code in (200, 204)
    old = _copy_of(bob_c, cid, "expired.txt")
    # In a vault whose expiry is off, the sweep that runs every minute takes such a deadline away again.
    psql(f"UPDATE vaults SET expire_files_after_days = 30 WHERE id = '{main}'")
    psql(f"UPDATE files SET expires_at = (now() at time zone 'utc') - interval '1 day' WHERE id = '{old['file_id']}'")
    _copy_of(bob_c, cid, "team.txt")

    # bob: the copy he deleted and the one that expired.
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, bob["_username"], bob["_password"])
    _open_conversation(page, cid)
    for name in ("deleted.txt", "expired.txt"):
        card = page.locator(".chat-main .chat-file", has_text=name)
        expect(card).to_have_class(re.compile(r"is-out-of-reach"))
        expect(card).to_contain_text("This file was moved or deleted")
        expect(card.locator(".chat-file-btn")).to_have_count(0)
        assert card.get_attribute("role") is None                                 # nothing opens
    expect(page.locator(".chat-main .chat-file", has_text="team.txt")).not_to_have_class(re.compile("out-of-reach"))

    # ada, once bob no longer lets her into the vault she sent from: her card says so as soon as it is drawn, and
    # offers nothing to open.
    assert bob_c.delete(f"/vaults/{team['id']}/permissions/{ada['id']}").status_code in (200, 204)
    ctx = browser.new_context(base_url=BASE_URL, viewport={"width": 1440, "height": 900})
    try:
        ada_page = ctx.new_page()
        _login(ada_page, ada["_username"], ada["_password"])
        _open_conversation(ada_page, cid)
        mine = ada_page.locator(".chat-main .chat-row.is-mine .chat-file", has_text="team.txt")
        expect(mine).to_have_class(re.compile(r"is-out-of-reach"))
        expect(mine).to_contain_text("You cannot open this file")
        expect(mine.locator(".chat-file-btn")).to_have_count(0)
        assert mine.get_attribute("role") is None
        mine.click()
        expect(ada_page.locator("#file-preview-modal.active")).to_have_count(0)
    finally:
        ctx.close()
    assert errors == []
