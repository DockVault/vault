"""UI: files in a secure room's channel (static/js/chat.js mountChannel and its channel's files, chat-picker.js).

  * the room's files beside a channel (docked on a wide screen, over the conversation on a medium one, a sheet on a
    phone), in two sections: This channel (its own vault, "No files in this channel yet" until it has one) and Room
    vaults; never the person's own vaults; opening it never makes the channel's vault; it stays open or closed;
  * a file dragged from either section, or added with its button, is sent as a pointer to the file where it is:
    every member sees the card, and nothing is copied;
  * a file from the computer goes up only at Send, in order: the check, the channel's vault (made then), the upload
    under a free name (never replacing a file), the message;
  * the check refusing: nothing is uploaded or written, and the chips say why;
  * a message that fails after its file went up: the message keeps Try again, the card says the file is already in
    the channel's files, and Try again sends the message without uploading it again;
  * a file is in the message from the moment it is dropped, also while the page still reads what the channel allows: a
    message sent meanwhile waits for that and has its file, and is not sent where the channel takes none;
  * someone from outside in a read-only channel vault is offered no file from the computer, by drop or by the
    paperclip, and may still send a pointer to a file they can view;
  * the card of a room's file: its picture drawn once it scrolls into view, two at a time, each read recorded as a
    preview; the vault it is in; no Download for someone who may only view it (card, menu, preview); Show in its
    vault, and a file too large to download here, open the vault with Back to the room; a file deleted since says so.
"""
import base64
import json
import os
import re
import subprocess
import time
import uuid

import pytest
from playwright.sync_api import Page, expect

from _chat_settings_live import put_chat_setting
from conftest import ApiClient, BASE_URL, unique
from test_ui_chat_files import _overlay_leaves_the_message_box
from test_ui_sso_sign_in import kept_in

pytestmark = pytest.mark.ui

# A 1x1 PNG.
PIXEL = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")

# A file from the computer dragged over the channel and let go there. Returns whether the page took the dragover and
# the drop (cancelled them) and showed its veil.
DROP = """([name]) => {
    const dt = new DataTransfer();
    dt.items.add(new File(['dropped bytes'], name, {type: 'text/plain'}));
    const at = document.querySelector('#rooms-section .chat-scroll');
    const over = new DragEvent('dragover', {bubbles: true, cancelable: true, dataTransfer: dt});
    at.dispatchEvent(over);
    const veil = !!document.querySelector('#rooms-section .chat-drop-veil:not([hidden])');
    const drop = new DragEvent('drop', {bubbles: true, cancelable: true, dataTransfer: dt});
    at.dispatchEvent(drop);
    return {over: over.defaultPrevented, drop: drop.defaultPrevented, veil};
}"""

# Whether a file held over the channel is offered no place: so it is once the page knows that this person adds none.
# Until then it takes the file and decides afterwards.
REFUSES = """() => {
    const dt = new DataTransfer();
    dt.items.add(new File(['held'], 'held.txt', {type: 'text/plain'}));
    const at = document.querySelector('#rooms-section .chat-scroll');
    const over = new DragEvent('dragover', {bubbles: true, cancelable: true, dataTransfer: dt});
    at.dispatchEvent(over);
    const offered = !!document.querySelector('#rooms-section .chat-drop-veil:not([hidden])');
    at.dispatchEvent(new DragEvent('dragleave', {bubbles: true, dataTransfer: dt}));
    return !offered;
}"""

PANEL = "#chat-channel-vault-panel"
CHANNEL = "#rooms-section .rooms-channel-view"
MESSAGES = re.compile(r".*/chat/conversations/[0-9a-f-]{36}/messages$")


def _ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text)
    return r.json()


def _login(page: Page, user):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


@pytest.fixture
def people(admin):
    made = []

    def make(first="ada", *, role="user", domain="example.com"):
        name = unique(first)
        user = admin.create_user(username=name, role=role, email=f"{name}@{domain}")
        made.append(user["id"])
        if role == "user":
            r = admin.post(f"/permissions/users/{user['id']}/grant", json={"endpoint_group": "ROOM_CREATE"})
            assert r.status_code == 200, (r.status_code, r.text)
        c = ApiClient(BASE_URL)
        c.login(user["_username"], user["_password"])
        return c, user

    yield make
    for uid in made:
        try:
            admin.delete_user(uid)
        except Exception:  # noqa: BLE001 -- best-effort cleanup
            pass


@pytest.fixture
def errors(page: Page):
    seen = []
    page.on("console", lambda m: seen.append(m.text) if m.type == "error" else None)
    page.on("pageerror", kept_in(seen))
    return seen


def _room(owner, member, name):
    room = _ok(owner.post("/rooms", json={"name": name}))
    _ok(owner.post(f"/rooms/{room['id']}/members", json={"user_id": member["id"], "role": "member"}))
    return room


def _channel_vault(c, room):
    return _ok(c.post(f"/rooms/{room['id']}/channels/{room['general_id']}/vault", json={}))["id"]


def _channel_vault_of(c, room):
    found = [v for v in _ok(c.get(f"/rooms/{room['id']}/vaults"))["vaults"] if v["channel_id"] == room["general_id"]]
    return found[0]["id"] if found else None


def _upload(c, vault_id, name, body=b"made up", mime="text/plain"):
    _ok(c.post(f"/vaults/{vault_id}/files", files=[("files", (name, body, mime))]))
    return _names(c, vault_id)[name]


def _names(c, vault_id):
    return {i["name"]: i["id"] for i in _ok(c.get(f"/vaults/{vault_id}/files"))["items"] if i.get("type") != "folder"}


def _files_seen(c, room, text):
    for m in _ok(c.get(f"/chat/conversations/{room['general_id']}/messages"))["messages"]:
        if m.get("text") == text:
            return [(f["name"], f["state"], f["available"]) for f in m.get("files") or []]
    return None


def _open_room(page: Page, name):
    expect(page.locator("#nav-rooms")).to_be_visible(timeout=10000)
    page.click("#nav-rooms")
    expect(page.locator("#rooms-section")).to_be_visible()
    page.locator(".rooms-card", has_text=name).click()
    expect(page.locator("#rooms-section .chat-input")).to_be_visible(timeout=15000)


def _back_in_room(page: Page, name):
    """After a refresh: the rooms page comes back to the room and channel that were open."""
    expect(page.locator(".rooms-room-name")).to_have_text(name, timeout=15000)
    expect(page.locator("#rooms-section .chat-input")).to_be_visible(timeout=15000)


def _open_panel(page: Page):
    page.locator("#rooms-section .chat-vault-toggle").click()
    panel = page.locator(PANEL)
    expect(panel).to_be_visible()
    return panel


def _section(panel, title):
    return panel.locator(f'.chat-picker-group[aria-label="{title}"]')


def _sent(page: Page, text):
    """The message once the server has it (a receipt), not the copy the page shows while it is sent."""
    row = page.locator("#rooms-section .chat-row.is-mine", has_text=text)
    expect(row.locator(".chat-receipt")).to_have_count(1, timeout=20000)
    expect(row.locator(".chat-file").first).to_be_visible()
    return row


def _requests(page: Page):
    """What the page asks, in order: the check, the channel's vault, an upload started, a message posted."""
    seen = []

    def note(r):
        path = r.url.split("?", 1)[0]
        if r.method != "POST":
            return
        if path.endswith("/files/check"):
            seen.append("check")
        elif re.search(r"/rooms/[0-9a-f-]{36}/channels/[0-9a-f-]{36}/vault$", path):
            seen.append("vault")
        elif re.search(r"/vaults/[0-9a-f-]{36}/uploads$", path):
            seen.append("upload")
        elif MESSAGES.match(path):
            seen.append("message")
    page.on("request", note)
    return seen


# --------------------------------------------------------------------------- the room's files beside a channel

def test_room_files_beside_a_channel_are_sent_where_they_are(page: Page, people, errors):
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Falcon deal"))
    cvault = _channel_vault(ada, room)
    terms = _upload(ada, cvault, "terms.txt", b"the terms")
    rvaults = _ok(ada.post(f"/rooms/{room['id']}/vaults", json={"name": "Deal papers"}))["vaults"]
    rvault = [v for v in rvaults if v["name"] == "Deal papers"][0]["id"]
    deck = _upload(ada, rvault, "deck.pdf", b"%PDF-1.4 made up", "application/pdf")
    own = ada.create_vault(name=unique("Private"))
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u)
    _open_room(page, room["name"])
    expect(page.locator('#rooms-section .chat-tool[aria-label="Attach files"]')).to_be_visible()

    panel = _open_panel(page)
    view = page.locator("#rooms-section .rooms-channel-view").bounding_box()
    box = panel.bounding_box()
    conv = page.locator("#rooms-section .chat-channel-conv").bounding_box()
    assert abs((box["x"] + box["width"]) - (view["x"] + view["width"])) <= 2 and box["width"] >= 300, (box, view)
    assert conv["x"] + conv["width"] <= box["x"] + 1, (conv, box)          # beside the conversation, not over it
    expect(_section(panel, "This channel").locator(".chat-picker-vault", has_text="Channel files")).to_be_visible()
    expect(_section(panel, "Room vaults").locator(".chat-picker-vault", has_text="Deal papers")).to_be_visible()
    expect(panel).not_to_contain_text(own["name"])                          # never the person's own vaults
    expect(panel).not_to_contain_text("Your vaults")

    _section(panel, "This channel").locator(".chat-picker-vault", has_text="Channel files").click()
    row = panel.locator(".chat-vault-file", has_text="terms.txt")
    expect(row).to_be_visible()
    row.drag_to(page.locator("#rooms-section .chat-scroll"))
    expect(page.locator("#rooms-section .chat-chip", has_text="terms.txt")).to_be_visible()
    panel.locator(".chat-crumb", has_text="Room files").click()
    _section(panel, "Room vaults").locator(".chat-picker-vault", has_text="Deal papers").click()
    panel.locator(".chat-vault-file", has_text="deck.pdf").locator(".chat-vault-add").click()
    expect(page.locator("#rooms-section .chat-chip", has_text="deck.pdf")).to_be_visible()

    seen = _requests(page)
    text = page.locator("#rooms-section .chat-input")
    text.fill("for the call")
    text.press("Enter")
    mine = _sent(page, "for the call")
    expect(mine.locator(".chat-file-name", has_text="terms.txt")).to_be_visible()
    expect(mine.locator(".chat-file-name", has_text="deck.pdf")).to_be_visible()
    assert seen == ["check", "message"], seen                               # nothing to upload, no vault asked
    assert sorted(_files_seen(bob, room, "for the call")) == [("deck.pdf", "ref", True), ("terms.txt", "ref", True)]
    assert _names(ada, cvault) == {"terms.txt": terms} and _names(ada, rvault) == {"deck.pdf": deck}   # no copy

    # The panel stays open from one visit to the next, and closed once closed.
    page.reload()
    _back_in_room(page, room["name"])
    expect(page.locator(PANEL)).to_be_visible()
    page.locator(PANEL).locator(".chat-vault-close").click()
    expect(page.locator(PANEL)).to_be_hidden()
    page.reload()
    _back_in_room(page, room["name"])
    expect(page.locator(PANEL)).to_be_hidden()
    assert errors == []


def test_room_files_as_an_overlay_and_as_a_phones_sheet(page: Page, people, errors):
    ada, ada_u = people("ada")
    _bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Heron deal"))
    page.set_viewport_size({"width": 1000, "height": 800})
    _login(page, ada_u)
    _open_room(page, room["name"])
    panel = _open_panel(page)
    view = page.locator("#rooms-section .rooms-channel-view").bounding_box()
    box = panel.bounding_box()
    assert box["x"] > view["x"] + 50 and abs((box["x"] + box["width"]) - (view["x"] + view["width"])) <= 2, (box, view)
    _overlay_leaves_the_message_box(page, panel, CHANNEL)                  # the message box stays in sight beside it
    expect(_section(panel, "This channel")).to_contain_text("No files in this channel yet")
    assert _channel_vault_of(ada, room) is None                             # opening the panel made no vault
    page.keyboard.press("Escape")
    expect(panel).to_be_hidden()
    page.set_viewport_size({"width": 800, "height": 700})                  # near the narrow end of the range
    panel = _open_panel(page)
    _overlay_leaves_the_message_box(page, panel, CHANNEL)
    page.keyboard.press("Escape")
    expect(panel).to_be_hidden()

    page.set_viewport_size({"width": 390, "height": 844})
    panel = _open_panel(page)
    view = page.locator("#rooms-section .rooms-channel-view").bounding_box()
    box = panel.bounding_box()
    assert abs(box["x"] - view["x"]) <= 2 and abs(box["width"] - view["width"]) <= 2, (box, view)
    assert errors == []


def test_a_channel_opens_its_files_again_beside_it_never_as_a_phones_sheet(page: Page, people, errors):
    """Left open, the room's files open again with the next channel on a wide screen. On a phone they stay closed
    (the sheet would cover the conversation and its message box) and are still remembered as open."""
    ada, ada_u = people("ada")
    _bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Tern deal"))
    _ok(ada.post(f"/rooms/{room['id']}/channels", json={"name": "Pricing", "people": []}))
    remembered = "() => localStorage.getItem('dockvault.rooms.vault')"
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto("/")
    page.evaluate("() => localStorage.setItem('dockvault.rooms.vault', 'open')")
    _login(page, ada_u)
    _open_room(page, room["name"])
    expect(page.locator(PANEL)).to_be_visible()                             # beside the conversation

    page.set_viewport_size({"width": 390, "height": 844})
    page.locator("#rooms-section .rooms-back").click()                     # a phone: the channel list behind Back
    page.locator("#rooms-section .rooms-channel-item", has_text="Pricing").click()
    expect(page.locator("#rooms-section .rooms-channel-item.active")).to_contain_text("Pricing")
    expect(page.locator("#rooms-section .chat-vault-toggle")).to_have_attribute("aria-expanded", "false")
    expect(page.locator(PANEL)).to_be_hidden()                              # no sheet over the conversation
    expect(page.locator("#rooms-section .chat-input")).to_be_visible()
    assert page.evaluate(remembered) == "open"

    page.set_viewport_size({"width": 1440, "height": 900})
    page.locator("#rooms-section .rooms-channel-item:not(.active)").click()
    expect(page.locator(PANEL)).to_be_visible()                             # wide again: open with the channel
    assert page.evaluate(remembered) == "open"
    assert errors == []


# The panel's list as a screen reader is given it: its role and its name, and, for each list in the panel, the roles
# of what it holds.
LISTS = """(sel) => { const p = document.querySelector(sel), list = p.querySelector('.chat-picker-list');
    return {role: list.getAttribute('role'), name: list.getAttribute('aria-label'),
            lists: [...p.querySelectorAll('[role=list]')].map((l) => [...l.children].map((c) => c.getAttribute('role')))};
}"""


def test_the_panels_sections_are_read_as_lists_of_their_vaults(page: Page, people, errors):
    """Showing sections, the panel's list is only their frame: no list role and no name. A section with vaults is a
    list of them; an empty section's note is in no list. In a vault the panel's list is a named list of rows again."""
    ada, ada_u = people("ada")
    _bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Plover deal"))
    rvaults = _ok(ada.post(f"/rooms/{room['id']}/vaults", json={"name": "Deal papers"}))["vaults"]
    rvault = [v for v in rvaults if v["name"] == "Deal papers"][0]["id"]
    _upload(ada, rvault, "deck.pdf", b"%PDF-1.4 made up", "application/pdf")
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u)
    _open_room(page, room["name"])
    panel = _open_panel(page)
    expect(_section(panel, "Room vaults").locator(".chat-picker-vault", has_text="Deal papers")).to_be_visible()
    expect(_section(panel, "This channel")).to_contain_text("No files in this channel yet")
    seen = page.evaluate(LISTS, PANEL)
    assert seen["role"] == "presentation" and seen["name"] is None, seen
    assert len(seen["lists"]) == 1 and set(seen["lists"][0]) == {"listitem"}, seen     # Room vaults' list only
    expect(_section(panel, "This channel").locator(".chat-picker-rows")).not_to_have_attribute("role", "list")

    _section(panel, "Room vaults").locator(".chat-picker-vault", has_text="Deal papers").click()
    expect(panel.locator(".chat-vault-file", has_text="deck.pdf")).to_be_visible()
    seen = page.evaluate(LISTS, PANEL)
    assert seen["role"] == "list" and seen["name"] == "Files and folders", seen
    assert len(seen["lists"]) == 1 and set(seen["lists"][0]) == {"listitem"}, seen

    panel.locator(".chat-crumb", has_text="Room files").click()                # back to the sections: a frame again
    expect(_section(panel, "Room vaults").locator(".chat-picker-vault", has_text="Deal papers")).to_be_visible()
    seen = page.evaluate(LISTS, PANEL)
    assert seen["role"] == "presentation" and seen["name"] is None, seen
    assert errors == []


# --------------------------------------------------------------------------- files from the computer

def test_a_file_from_the_computer_goes_up_only_at_send_under_a_free_name(page: Page, people, errors):
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Osprey deal"))
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u)
    _open_room(page, room["name"])
    panel = _open_panel(page)
    seen = _requests(page)

    took = page.evaluate(DROP, ["notes.txt"])
    assert took == {"over": True, "drop": True, "veil": True}, took
    expect(page.locator("#rooms-section .chat-chip", has_text="notes.txt")).to_be_visible()
    page.wait_for_timeout(1000)
    assert seen == [] and _channel_vault_of(ada, room) is None              # nothing before Send
    expect(_section(panel, "This channel")).to_contain_text("No files in this channel yet")
    text = page.locator("#rooms-section .chat-input")
    text.fill("first notes")
    text.press("Enter")
    first = _sent(page, "first notes")
    expect(first.locator(".chat-file-name", has_text="notes.txt")).to_be_visible()
    expect(page.locator("#rooms-section .chat-failed")).to_have_count(0)
    assert seen == ["check", "vault", "upload", "message"], seen
    cvault = _channel_vault_of(ada, room)
    names = _names(ada, cvault)
    assert list(names) == ["notes.txt"], names
    assert _files_seen(bob, room, "first notes") == [("notes.txt", "ref", True)]
    expect(_section(panel, "This channel").locator(".chat-picker-vault", has_text="Channel files")).to_be_visible()

    # The same name again: a free name, and the first file is still the one it was.
    took = page.evaluate(DROP, ["notes.txt"])
    assert took["drop"], took
    text.fill("second notes")
    text.press("Enter")
    second = _sent(page, "second notes")
    expect(second.locator(".chat-file-name", has_text="notes - 1.txt")).to_be_visible()
    after = _names(ada, cvault)
    assert after == {"notes.txt": names["notes.txt"], "notes - 1.txt": after["notes - 1.txt"]}, after
    assert _files_seen(bob, room, "second notes") == [("notes - 1.txt", "ref", True)]
    assert errors == []


@pytest.fixture
def attachments_back(admin):
    yield
    put_chat_setting(admin, "chat_attachments_enabled", True)


def test_the_check_refusing_uploads_nothing_and_the_chips_say_why(page: Page, people, admin, errors, attachments_back):
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Plover deal"))
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u)
    _open_room(page, room["name"])
    seen = _requests(page)
    assert page.evaluate(DROP, ["plan.txt"])["drop"]
    expect(page.locator("#rooms-section .chat-chip", has_text="plan.txt")).to_be_visible()

    _ok(put_chat_setting(admin, "chat_attachments_enabled", False))
    why, end = None, time.monotonic() + 20      # each web process reads a changed setting within its refresh interval
    while time.monotonic() < end:
        r = ada.post(f"/chat/conversations/{room['general_id']}/files/check",
                     json={"files": [], "uploads": [{"size": 13, "extension": "txt"}]})
        if r.status_code == 403:
            why = r.json()["detail"]
            break
        time.sleep(1)
    assert why, "the setting did not reach the web process"

    text = page.locator("#rooms-section .chat-input")
    text.fill("the plan")
    text.press("Enter")
    expect(page.locator("#rooms-section .chat-chip", has_text="plan.txt").locator(".chat-chip-why")).to_have_text(why)
    page.wait_for_timeout(800)
    assert seen == ["check"], seen                                          # nothing uploaded, made or posted
    assert _channel_vault_of(ada, room) is None
    assert _files_seen(bob, room, "the plan") is None
    assert text.input_value() == "the plan"                                 # the message is still there to send
    assert [e for e in errors if "403" not in e] == []                      # the browser's line for the refusal


@pytest.fixture
def file_types_back(admin):
    before = admin.get("/settings").json().get("allowed_file_types")
    yield
    admin.put("/settings", json={"allowed_file_types": before if before is not None else []})


def test_a_file_of_a_type_the_vault_refuses_is_refused_at_send_with_nothing_uploaded(page: Page, people, admin, errors,
                                                                                      file_types_back):
    """Only PDFs are allowed: a .txt dropped in a channel is refused at Send in the upload's words, before the
    channel's vault is made or any file uploaded. The page tells the check each file's extension, never its name."""
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Shrike deal"))
    _ok(admin.put("/settings", json={"allowed_file_types": ["pdf"]}))
    why = "File type '.txt' is not permitted here. Allowed: .pdf."
    asked, end = None, time.monotonic() + 20
    while time.monotonic() < end and asked != why:
        r = ada.post(f"/chat/conversations/{room['general_id']}/files/check",
                     json={"files": [], "uploads": [{"size": 13, "extension": "txt"}]})
        asked = r.json().get("detail") if r.status_code == 400 else None
        if asked != why:
            time.sleep(1)
    assert asked == why, "the setting did not reach the web process"
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u)
    _open_room(page, room["name"])
    checks = []
    page.on("request", lambda r: checks.append(r.post_data_json) if r.url.split("?", 1)[0].endswith(
        "/files/check") else None)
    seen = _requests(page)
    assert page.evaluate(DROP, ["plan.txt"])["drop"]
    chip = page.locator("#rooms-section .chat-chip", has_text="plan.txt")
    expect(chip).to_be_visible()
    text = page.locator("#rooms-section .chat-input")
    text.fill("the plan")
    text.press("Enter")
    expect(chip.locator(".chat-chip-why")).to_have_text(why)
    page.wait_for_timeout(800)
    assert seen == ["check"], seen                                          # nothing uploaded, made or posted
    assert checks == [{"files": [], "uploads": [{"size": 13, "extension": "txt"}]}], checks
    assert _channel_vault_of(ada, room) is None
    assert _files_seen(bob, room, "the plan") is None
    assert [e for e in errors if "400" not in e] == []                      # the browser's line for the refusal


def test_a_second_file_of_the_same_dotted_name_is_judged_at_send_by_the_name_it_would_go_up_under(
        page: Page, people, admin, errors, file_types_back):
    """Only .env and .txt files are allowed. Two files named .env in one message: the second would go up as
    ".env - 1", which the vault's file types refuse, so Send refuses before the channel's vault is made or anything
    is uploaded, in the upload's words, and the check is told the extension of the name each file goes up under."""
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Plover deal"))
    _ok(admin.put("/settings", json={"allowed_file_types": ["env", "txt"]}))
    why = "File type '.env - 1' is not permitted here. Allowed: .env, .txt."
    asked, end = None, time.monotonic() + 20
    while time.monotonic() < end and asked != why:
        r = ada.post(f"/chat/conversations/{room['general_id']}/files/check",
                     json={"files": [], "uploads": [{"size": 13, "extension": "env - 1"}]})
        asked = r.json().get("detail") if r.status_code == 400 else None
        if asked != why:
            time.sleep(1)
    assert asked == why, "the setting did not reach the web process"
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u)
    _open_room(page, room["name"])
    checks = []
    page.on("request", lambda r: checks.append(r.post_data_json) if r.url.split("?", 1)[0].endswith(
        "/files/check") else None)
    seen = _requests(page)
    assert page.evaluate(DROP, [".env"])["drop"]
    assert page.evaluate(DROP, [".env"])["drop"]
    chips = page.locator("#rooms-section .chat-chip", has_text=".env")
    expect(chips).to_have_count(2)
    text = page.locator("#rooms-section .chat-input")
    text.fill("the settings")
    text.press("Enter")
    expect(chips.locator(".chat-chip-why")).to_have_text([why, why])
    page.wait_for_timeout(800)
    assert seen == ["check"], seen                                          # nothing uploaded, made or posted
    assert checks == [{"files": [], "uploads": [{"size": 13, "extension": "env"},
                                                {"size": 13, "extension": "env - 1"}]}], checks
    assert _channel_vault_of(ada, room) is None
    assert _files_seen(bob, room, "the settings") is None
    assert [e for e in errors if "400" not in e] == []                      # the browser's line for the refusal


def test_a_message_that_fails_after_its_upload_is_sent_again_without_uploading(page: Page, people, errors):
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Tern deal"))
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u)
    _open_room(page, room["name"])
    seen = _requests(page)
    refused = []

    def once(route):
        if route.request.method == "POST" and not refused:
            refused.append(True)
            route.fulfill(status=409, content_type="application/json",
                          body='{"detail": "The room is read only now."}')
        else:
            route.continue_()
    page.route(MESSAGES, once)

    assert page.evaluate(DROP, ["minutes.txt"])["drop"]
    expect(page.locator("#rooms-section .chat-chip", has_text="minutes.txt")).to_be_visible()
    text = page.locator("#rooms-section .chat-input")
    text.fill("minutes attached")
    text.press("Enter")
    failed = page.locator("#rooms-section .chat-row.is-mine", has_text="minutes attached")
    expect(failed.locator(".chat-failed")).to_contain_text("The room is read only now.", timeout=20000)
    expect(failed.locator(".chat-file-sub")).to_have_text("Already in Channel files")
    cvault = _channel_vault_of(ada, room)
    assert list(_names(ada, cvault)) == ["minutes.txt"]
    assert seen == ["check", "vault", "upload", "message"], seen

    failed.locator(".chat-failed .chat-link", has_text="Try again").click()
    expect(page.locator("#rooms-section .chat-failed")).to_have_count(0, timeout=15000)
    sent = _sent(page, "minutes attached")
    expect(sent.locator(".chat-file-name", has_text="minutes.txt")).to_be_visible()
    # Whether the file is still there, then the message again; not the file.
    assert seen == ["check", "vault", "upload", "message", "check", "message"], seen
    assert list(_names(ada, cvault)) == ["minutes.txt"]
    assert _files_seen(bob, room, "minutes attached") == [("minutes.txt", "ref", True)]
    assert [e for e in errors if "409" not in e] == []


class _Held:
    """One thing the page asks for by ``method`` at ``pattern``, the first after ``past`` others, waits here until it is
    let go, as it is or with an answer. Every other one goes on."""

    def __init__(self, page, pattern, method="GET", past=0):
        self.page, self.method, self.past, self.route = page, method, past, None
        page.route(pattern, self._take)

    def _take(self, route):
        if self.route or route.request.method != self.method or self.past:
            self.past -= bool(self.past and route.request.method == self.method)
            route.fallback()
        else:
            self.route = route

    def until_asked(self):
        end = time.monotonic() + 20
        while not self.route:
            assert time.monotonic() < end, "never asked"
            self.page.wait_for_timeout(50)

    def let_go(self, **answer):
        if answer:
            self.route.fulfill(**answer)
        else:
            self.route.continue_()


ROOM_VAULTS = re.compile(r".*/rooms/[0-9a-f-]{36}/vaults$")


def _channel_read(page):
    """The room's page reads the room's vaults before it is drawn; the channel shown on it reads them once more, for
    what may be added to it. That second one waits."""
    return _Held(page, ROOM_VAULTS, past=1)


READ_ONLY_NOW = {"status": 409, "content_type": "application/json", "body": '{"detail": "The room is read only now."}'}


def _another_channel(ada, room):
    _ok(ada.post(f"/rooms/{room['id']}/channels", json={"name": "elsewhere"}))


def _go_to(page: Page, name):
    page.locator("#rooms-section .rooms-channel-item", has_text=name).click()
    expect(page.locator("#rooms-section .chat-input")).to_be_visible(timeout=15000)


@pytest.mark.parametrize("person", ["presses_once", "presses_twice", "opens_another_channel",
                                    "leaves_the_channels"])
def test_a_message_sent_while_the_channel_is_still_being_read_has_its_file(page: Page, people, errors, person):
    """The file dropped as soon as the channel shows is in the message at once. Sent before the page knows what the
    channel allows, the message waits for that, goes once, and with its file; refused, it still shows it."""
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Dunlin deal"))
    _another_channel(ada, room)
    reading = _channel_read(page)
    refusal = _Held(page, MESSAGES, "POST")
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u)
    _open_room(page, room["name"])
    reading.until_asked()
    seen = _requests(page)
    assert page.evaluate(DROP, ["minutes.txt"])["drop"]
    chip = page.locator("#rooms-section .chat-chip", has_text="minutes.txt")
    expect(chip).to_be_visible(timeout=2000)
    text = page.locator("#rooms-section .chat-input")
    text.fill("minutes attached")
    text.press("Enter")
    if person == "presses_twice":
        text.press("Enter")
        expect(page.locator("#rooms-section .chat-send")).to_be_disabled()
    page.wait_for_timeout(400)
    assert seen == [], "nothing is sent without the file"
    expect(chip).to_be_visible()
    if person == "opens_another_channel":
        _go_to(page, "elsewhere")
    elif person == "leaves_the_channels":
        page.locator('#rooms-section .tab-btn[data-tab="people"]').click()
    if person in ("opens_another_channel", "leaves_the_channels"):
        expect(chip).to_have_count(0)
    reading.let_go()
    refusal.until_asked()
    refusal.let_go(**READ_ONLY_NOW)
    if person in ("opens_another_channel", "leaves_the_channels"):
        expect(page.locator("#toast-container .toast", has_text='"minutes.txt" not sent to ')).to_be_visible()
        if person == "leaves_the_channels":
            page.locator('#rooms-section .tab-btn[data-tab="channels"]').click()
        _go_to(page, "General")
    failed = page.locator("#rooms-section .chat-row.is-mine", has_text="minutes attached")
    expect(failed).to_have_count(1)
    expect(failed.locator(".chat-failed")).to_contain_text("The room is read only now.", timeout=20000)
    expect(failed.locator(".chat-file-name")).to_have_text("minutes.txt")
    expect(failed.locator(".chat-file-sub")).to_have_text("Already in Channel files")
    expect(chip).to_have_count(0)                                          # in the message, not in the box as well
    expect(text).to_have_value("")
    assert seen == ["check", "vault", "upload", "message"], seen
    failed.locator(".chat-failed .chat-link", has_text="Try again").click()
    _sent(page, "minutes attached")
    assert seen == ["check", "vault", "upload", "message", "check", "message"], seen
    assert _files_seen(bob, room, "minutes attached") == [("minutes.txt", "ref", True)]
    assert [e for e in errors if "409" not in e] == []


def test_a_channel_that_takes_no_file_says_so_and_sends_nothing(page: Page, people, errors):
    """Dropped and sent before the page knows that this person adds no files here: the file is taken out again, and
    the message stays in the box instead of going without it."""
    ada, _ada_u = people("ada")
    dom = f"{uuid.uuid4().hex[:10]}.example"
    eve, eve_u = people("eve", role="external", domain=dom)
    room = _ok(ada.post("/rooms", json={"name": unique("Supplier room")}))
    _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": dom}))
    _ok(ada.post(f"/rooms/{room['id']}/members", json={"user_id": eve_u["id"], "role": "member"}))
    cvault = _channel_vault(ada, room)
    _ok(ada.patch(f"/rooms/{room['id']}/vaults/{cvault}", json={"read_only": True}))
    reading = _channel_read(page)
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, eve_u)
    _open_room(page, room["name"])
    reading.until_asked()
    seen = _requests(page)
    page.evaluate(DROP, ["mine.txt"])
    chip = page.locator("#rooms-section .chat-chip")
    expect(chip).to_contain_text("mine.txt")
    text = page.locator("#rooms-section .chat-input")
    text.fill("mine is attached")
    text.press("Enter")
    reading.let_go()
    expect(page.locator("#toast-container .toast", has_text="You cannot add files to this channel’s files.")).to_be_visible()
    expect(chip).to_have_count(0)
    page.wait_for_timeout(400)
    assert seen == [], seen
    expect(text).to_have_value("mine is attached")
    text.press("Enter")                                                    # without it, if the person wants that
    expect(page.locator("#rooms-section .chat-row.is-mine .chat-receipt")).to_have_count(1, timeout=20000)
    assert _files_seen(eve, room, "mine is attached") == []
    assert errors == []


@pytest.mark.parametrize("comes", ["at_once", "once_the_file_is_up", "while_elsewhere", "before_the_row_is_drawn"])
def test_a_refused_message_shows_its_file_whenever_the_refusal_comes(page: Page, people, errors, comes):
    """The refusal held back and let go at one moment after another. Then Try again, pressed twice: the message goes
    once, and the file is not uploaded again."""
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Knot deal"))
    _another_channel(ada, room)
    _ok(bob.post(f"/chat/conversations/{room['general_id']}/messages", json={"text": "any minutes?"}))
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u)
    _open_room(page, room["name"])
    earlier = page.locator("#rooms-section .chat-text", has_text="any minutes?")
    expect(earlier).to_be_visible(timeout=10000)
    seen = _requests(page)
    refusal = _Held(page, MESSAGES, "POST")
    assert page.evaluate(DROP, ["minutes.txt"])["drop"]
    text = page.locator("#rooms-section .chat-input")
    text.fill("minutes attached")
    if comes == "before_the_row_is_drawn":                  # the list is not drawn anew under a press
        earlier.hover()
        page.mouse.down()
    text.press("Enter")
    row = page.locator("#rooms-section .chat-row.is-mine", has_text="minutes attached")
    refusal.until_asked()
    if comes == "once_the_file_is_up":
        expect(row.locator(".chat-file-sub")).to_have_text("Already in Channel files")
        page.wait_for_timeout(300)
    if comes == "while_elsewhere":
        _go_to(page, "elsewhere")
    refusal.let_go(**READ_ONLY_NOW)
    if comes == "while_elsewhere":
        expect(page.locator("#toast-container .toast", has_text='"minutes.txt" not sent to ')).to_be_visible()
        _go_to(page, "General")
    if comes == "before_the_row_is_drawn":
        page.wait_for_timeout(300)
        page.mouse.up()
    expect(row.locator(".chat-failed")).to_contain_text("The room is read only now.", timeout=20000)
    expect(row.locator(".chat-file-name")).to_have_text("minutes.txt")
    expect(row.locator(".chat-file-sub")).to_have_text("Already in Channel files")
    expect(page.locator("#rooms-section .chat-chip")).to_have_count(0)
    assert seen == ["check", "vault", "upload", "message"], seen
    row.locator(".chat-failed .chat-link", has_text="Try again").dblclick()
    _sent(page, "minutes attached")
    page.wait_for_timeout(300)
    assert seen == ["check", "vault", "upload", "message", "check", "message"], seen
    assert list(_names(ada, _channel_vault_of(ada, room))) == ["minutes.txt"]
    said = [m.get("text") for m in _ok(bob.get(f"/chat/conversations/{room['general_id']}/messages"))["messages"]]
    assert said.count("minutes attached") == 1, said
    assert _files_seen(bob, room, "minutes attached") == [("minutes.txt", "ref", True)]
    assert [e for e in errors if "409" not in e] == []


def test_a_message_whose_answer_was_lost_is_there_once_after_a_reload(page: Page, people, errors):
    """The vault had the message and its answer did not arrive. After a reload it stands there once, with its file,
    and nothing is uploaded or sent again."""
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Godwit deal"))
    page.set_viewport_size({"width": 1440, "height": 900})
    page.on("dialog", lambda d: d.accept())                                 # leaving with a message not sent is asked
    _login(page, ada_u)
    _open_room(page, room["name"])
    seen = _requests(page)
    lost = []

    def lose(route):
        if route.request.method != "POST" or lost:
            route.fallback()
            return
        assert route.fetch().ok
        route.abort()
        lost.append(True)
    page.route(MESSAGES, lose)
    assert page.evaluate(DROP, ["minutes.txt"])["drop"]
    text = page.locator("#rooms-section .chat-input")
    text.fill("minutes attached")
    text.press("Enter")
    end = time.monotonic() + 20
    while not lost:
        assert time.monotonic() < end
        page.wait_for_timeout(100)
    assert _files_seen(bob, room, "minutes attached") == [("minutes.txt", "ref", True)]
    page.reload()
    _back_in_room(page, room["name"])
    row = _sent(page, "minutes attached")
    expect(row).to_have_count(1)
    expect(row.locator(".chat-file-name")).to_have_text("minutes.txt")
    page.wait_for_timeout(500)
    assert seen == ["check", "vault", "upload", "message"], seen
    assert list(_names(ada, _channel_vault_of(ada, room))) == ["minutes.txt"]


# --------------------------------------------------------------------------- someone from outside

def test_someone_from_outside_in_a_read_only_channel_vault_gets_no_file_from_the_computer(page: Page, people, errors):
    ada, _ada_u = people("ada")
    dom = f"{uuid.uuid4().hex[:10]}.example"
    eve, eve_u = people("eve", role="external", domain=dom)
    room = _ok(ada.post("/rooms", json={"name": unique("Supplier room")}))
    _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": dom}))
    _ok(ada.post(f"/rooms/{room['id']}/members", json={"user_id": eve_u["id"], "role": "member"}))
    cvault = _channel_vault(ada, room)
    _upload(ada, cvault, "deck.png", PIXEL, "image/png")
    _ok(ada.patch(f"/rooms/{room['id']}/vaults/{cvault}", json={"read_only": True}))
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, eve_u)
    _open_room(page, room["name"])

    page.locator('#rooms-section .chat-tool[aria-label="Attach files"]').click()
    expect(page.locator(".chat-menu-item")).to_have_text(["From the room’s files"])
    page.keyboard.press("Escape")
    page.wait_for_function(REFUSES, timeout=10000)
    took = page.evaluate(DROP, ["mine.txt"])
    assert took["veil"] is False, took                                      # not offered as a drop
    expect(page.locator("#rooms-section .chat-chip")).to_have_count(0)

    panel = _open_panel(page)
    channel_files = _section(panel, "This channel").locator(".chat-picker-vault", has_text="Channel files")
    expect(channel_files).to_contain_text("View only")
    expect(panel).not_to_contain_text("Your vaults")
    channel_files.click()
    panel.locator(".chat-vault-file", has_text="deck.png").locator(".chat-vault-add").click()
    text = page.locator("#rooms-section .chat-input")
    text.fill("this one")
    text.press("Enter")
    _sent(page, "this one")
    assert _files_seen(eve, room, "this one") == [("deck.png", "ref", True)]
    assert errors == []


# --------------------------------------------------------------------------- the card of a room's file

# Each picture read the page asks for, held a moment: how many at once, and how many in all.
PREVIEWS = """(() => {
    const seen = {now: 0, max: 0, total: 0};
    window.__previews = seen;
    const real = window.fetch;
    window.fetch = function (input, init) {
        const url = String((input && input.url) || input);
        if (!/\\/files\\/[0-9a-f-]{36}\\/preview/.test(url)) return real.apply(this, arguments);
        seen.now += 1; seen.total += 1; seen.max = Math.max(seen.max, seen.now);
        return new Promise((r) => setTimeout(r, 600)).then(() => real.call(window, input, init))
            .finally(() => { seen.now -= 1; });
    };
})();"""

ATTACHMENT = re.compile(r".*/chat/attachments/[0-9a-f-]{36}$")
_DB = os.environ.get("VAULT_DB_CONTAINER", "vault-db")


def _previewed(file_id):
    r = subprocess.run(["docker", "exec", _DB, "psql", "-U", "sftp_user", "-d", "sftp_db", "-tAc",
                        f"SELECT count(*) FROM audit_logs WHERE resource_id='{file_id}' AND action='file_previewed'"],
                       capture_output=True, text=True, timeout=20)
    return int((r.stdout or "0").strip() or 0)


def _post(c, room, text, refs):
    return _ok(c.post(f"/chat/conversations/{room['general_id']}/messages",
                      json={"text": text, "files": [{"vault_id": v, "file_id": f} for v, f in refs]}))


def test_room_pictures_are_drawn_when_in_view_two_at_a_time_each_read_recorded(page: Page, people, errors):
    ada, _ada_u = people("ada")
    _bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Kite deal"))
    cvault = _channel_vault(ada, room)
    ids = [_upload(ada, cvault, f"photo-{i}.png", PIXEL, "image/png") for i in range(1, 5)]
    _post(ada, room, "the photos", [(cvault, f) for f in ids])
    for i in range(30):
        _ok(ada.post(f"/chat/conversations/{room['general_id']}/messages", json={"text": f"later {i}"}))
    before = {f: _previewed(f) for f in ids}
    page.add_init_script(PREVIEWS)
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, bob_u)
    _open_room(page, room["name"])
    expect(page.locator("#rooms-section .chat-text", has_text="later 29")).to_be_visible(timeout=15000)
    page.wait_for_timeout(1500)
    where = page.evaluate("""() => { const s = document.querySelector('#rooms-section .chat-scroll');
        return {top: s.scrollTop, height: s.clientHeight, content: s.scrollHeight, page: window.scrollY,
                view: document.querySelector('#rooms-section .rooms-channel-view').getBoundingClientRect().height}; }""")
    assert page.evaluate("window.__previews.total") == 0, where             # nothing read while out of view

    page.locator("#rooms-section .chat-row", has_text="the photos").scroll_into_view_if_needed()
    expect(page.locator("#rooms-section .chat-file-thumb")).to_have_count(4, timeout=20000)
    seen = page.evaluate("window.__previews")
    assert seen["total"] == 4 and seen["max"] == 2, seen
    card = page.locator("#rooms-section .chat-file", has_text="photo-1.png")
    expect(card.locator(".chat-file-sub")).to_contain_text("in Channel files")
    end = time.monotonic() + 10
    while time.monotonic() < end and any(_previewed(f) <= before[f] for f in ids):
        time.sleep(0.5)
    assert {f: _previewed(f) - before[f] for f in ids} == {f: 1 for f in ids}
    assert errors == []


def test_someone_from_outside_views_a_file_they_may_not_download(page: Page, people, errors):
    ada, _ada_u = people("ada")
    dom = f"{uuid.uuid4().hex[:10]}.example"
    _eve, eve_u = people("eve", role="external", domain=dom)
    room = _ok(ada.post("/rooms", json={"name": unique("Supplier room")}))
    _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": dom}))
    _ok(ada.post(f"/rooms/{room['id']}/members", json={"user_id": eve_u["id"], "role": "member"}))
    cvault = _channel_vault(ada, room)
    deck = _upload(ada, cvault, "deck.png", PIXEL, "image/png")
    _ok(ada.patch(f"/rooms/{room['id']}/vaults/{cvault}", json={"read_only": True}))
    _post(ada, room, "the deck", [(cvault, deck)])
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, eve_u)
    _open_room(page, room["name"])

    card = page.locator("#rooms-section .chat-file", has_text="deck.png")
    expect(card.locator(".chat-file-thumb")).to_be_visible(timeout=15000)
    expect(card.locator('.chat-file-btn[aria-label^="Download"]')).to_have_count(0)
    page.locator("#rooms-section .chat-text", has_text="the deck").click(button="right")
    expect(page.locator(".chat-menu-item").first).to_be_visible()
    assert "Download" not in page.locator(".chat-menu-item").all_inner_texts()
    page.keyboard.press("Escape")
    card.locator(".chat-file-name").click()
    expect(page.locator("#file-preview-modal")).to_be_visible(timeout=10000)
    expect(page.locator("#file-preview-download")).to_be_hidden()
    page.locator("#file-preview-modal .close-modal-btn").click()
    expect(page.locator("#file-preview-modal")).to_be_hidden()

    # Its vault, and Back to the room, for someone who has no vault list.
    card.locator('.chat-file-btn[aria-label="Show in its vault"]').click()
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=15000)
    page.click("#close-vault-btn")
    expect(page.locator(".rooms-room-name")).to_have_text(room["name"])
    expect(card).to_be_visible()
    assert errors == []


def test_a_room_file_opened_in_its_vault_comes_back_to_the_room(page: Page, people, errors):
    ada, ada_u = people("ada")
    _bob, bob_u = people("bob")
    room = _room(ada, bob_u, unique("Swift deal"))
    cvault = _channel_vault(ada, room)
    report = _upload(ada, cvault, "report.txt", b"the report")
    old = _upload(ada, cvault, "old.txt", b"an old note")
    _post(ada, room, "the report", [(cvault, report)])
    _post(ada, room, "an old note", [(cvault, old)])
    _ok(ada.post(f"/vaults/{cvault}/files/{old}/delete"))
    downloads = []
    page.on("download", lambda d: downloads.append(d.suggested_filename))
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u)
    _open_room(page, room["name"])

    gone = page.locator("#rooms-section .chat-file", has_text="old.txt")
    expect(gone).to_have_class(re.compile(r"\bis-out-of-reach\b"))
    expect(gone.locator(".chat-file-sub")).to_contain_text("This file was moved or deleted")

    card = page.locator("#rooms-section .chat-file", has_text="report.txt")
    card.locator('.chat-file-btn[aria-label="Show in its vault"]').click()
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=15000)
    expect(page.locator(f'.file-name[data-file-id="{report}"]')).to_be_visible()
    page.click("#close-vault-btn")
    expect(page.locator("#rooms-section")).to_be_visible()
    expect(page.locator(".rooms-room-name")).to_have_text(room["name"])
    expect(card).to_be_visible()

    # A file too large to download here is opened in its vault, with Back to the room.
    def large(route):
        resp = route.fetch()
        data = resp.json()
        data["attachment"]["size"] = 200 * 1024 * 1024
        route.fulfill(status=resp.status, content_type="application/json", body=json.dumps(data))
    page.route(ATTACHMENT, large)
    card.locator('.chat-file-btn[aria-label^="Download"]').click()
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=15000)
    page.click("#close-vault-btn")
    expect(page.locator("#rooms-section")).to_be_visible()
    expect(page.locator(".rooms-room-name")).to_have_text(room["name"])
    assert downloads == []
    assert errors == []
