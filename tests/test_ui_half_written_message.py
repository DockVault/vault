"""UI: a message half written, and one sent just before going elsewhere (static/js/chat.js, in rooms and on Chats).

  * what is written in a conversation (its text, the files chosen, what it answers) is there again when the
    conversation is shown again, each conversation with its own; in the page's memory only, never in the browser's
    storage, and gone once it is sent, at sign-out, and when the conversation is no longer this person's;
  * a message with files is sent wherever the person goes meanwhile; a refusal is said where they are, with the file's
    name and the channel's, and the message is back in that channel's box.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from test_ui_room_changes import _add, _open, _ours
from test_ui_room_own_page import NAME, ROW, _admin_of, _answers, _held, _tab, _wait_for
from test_ui_rooms import (_channel, _channel_bar_button, _login, _ok, _pair,
                           _signed_in_and_listening, _write, errors, people)  # noqa: F401 -- two are fixtures

pytestmark = pytest.mark.ui

BOX = "#rooms-section .chat-input"
CHIP = "#rooms-section .chat-chip"
SENT = ".chat-row[data-message-id]"         # a message the server has: one on its way has another menu
TITLE = ".rooms-channel-title"
TOAST = "#toast-container .toast"
CHATS_BOX = "#chats-section .chat-main .chat-input"
TERMS = {"name": "terms.txt", "mimeType": "text/plain", "buffer": b"terms"}

# Whether the words are anywhere in the browser's storage.
STORED = """(words) => [localStorage, sessionStorage].some((s) => Object.keys(s).some((k) => (s.getItem(k) || '')
    .includes(words)))"""


def _said(who, channel):
    got = _ok(who.get(f"/chat/conversations/{channel}/messages?limit=20"))["messages"]
    return [(m["text"], [f["name"] for f in m.get("files") or []]) for m in got if m["kind"] == "text"]


def _pick(page, name):
    page.locator(".rooms-channel-item", has_text=name).click()
    expect(page.locator(TITLE)).to_have_text(name)


def _with_a_file(page, text):
    page.locator("#rooms-section .chat-composer input[type=file]").set_input_files(TERMS)
    expect(page.locator(CHIP)).to_have_count(1)
    page.locator(BOX).fill(text)


def _signed_out_and_in(page, user):
    """As a person does it. The page is loaded anew at the sign-out."""
    page.evaluate("() => logout()")
    expect(page.locator("#login-screen")).to_be_visible(timeout=10000)
    page.wait_for_timeout(1500)
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


# --------------------------------------------------------------------------- half written, in a room

@pytest.mark.parametrize("press", ["Rooms", "another page", "its files and back", "a tab and back", "the list and back",
                                   "another channel and back"])
def test_what_is_half_written_is_there_again(page: Page, people, errors, press):  # noqa: F811
    """Mutation: the message ended as its window goes (putAway), or not drawn as it is shown again (show): caught."""
    ada, bob_u, room = _admin_of(people, "Jacana deal")
    _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Jacana deal")
    page.locator(BOX).fill("half a sentence")
    if press == "Rooms":
        page.click("#nav-rooms")
    elif press == "another page":
        page.evaluate("() => navigateToSection('dashboard')")
        page.wait_for_timeout(400)
        page.click("#nav-rooms")
    elif press == "its files and back":
        _channel_bar_button(page, "Files").click()
        expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
        page.click("#close-vault-btn")
    elif press == "a tab and back":
        _tab(page, "People")
        _tab(page, "Channels")
    elif press == "the list and back":
        page.locator("#rooms-section").get_by_role("button", name="Back to the rooms").click()
        page.locator(".rooms-card", has_text="Jacana deal").click()
    else:
        _pick(page, "Plans")
        expect(page.locator(BOX)).to_have_value("")                         # each channel has its own
        page.locator(BOX).fill("for Plans")
        page.locator(".rooms-channel-item", has_text="General").click()
    expect(page.locator(TITLE)).to_have_text("General")
    page.wait_for_timeout(1000)
    expect(page.locator(BOX)).to_have_value("half a sentence")
    assert not page.evaluate(STORED, "half a sentence")
    page.locator(BOX).press("Enter")
    _wait_for(page, lambda: ("half a sentence", []) in _said(ada, room["general_id"]))
    _tab(page, "People")
    _tab(page, "Channels")
    expect(page.locator(BOX)).to_have_value("")                             # sent: it does not come again
    if press == "another channel and back":
        _pick(page, "Plans")
        expect(page.locator(BOX)).to_have_value("for Plans")
    assert _ours(errors) == []


def test_the_files_chosen_and_what_is_answered_stay_too(page: Page, people, errors):  # noqa: F811
    """Mutation: the files, or the answered message, left out of what is kept: caught."""
    ada, bob_u, room = _admin_of(people, "Knot deal")
    _write(ada, room["general_id"], "do we take it?")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Knot deal")
    row = page.locator("#rooms-section .chat-row", has_text="do we take it?")
    row.hover()
    row.locator('[title="Reply"], [aria-label="Reply"]').first.click()
    expect(page.locator("#rooms-section .chat-composer-banner, #rooms-section .chat-banner").first).to_be_visible()
    _with_a_file(page, "yes, see the terms")
    _tab(page, "People")
    _tab(page, "Channels")
    expect(page.locator(BOX)).to_have_value("yes, see the terms")
    expect(page.locator(CHIP)).to_contain_text("terms.txt")
    page.locator(BOX).press("Enter")
    _wait_for(page, lambda: ("yes, see the terms", ["terms.txt"]) in _said(ada, room["general_id"]), 20)
    got = _ok(ada.get(f"/chat/conversations/{room['general_id']}/messages?limit=20"))["messages"]
    answer = [m for m in got if m.get("text") == "yes, see the terms"][0]
    assert answer["reply_to"]["text"] == "do we take it?"


def test_an_edit_thought_better_of_gives_the_half_written_message_back(page: Page, people, errors):  # noqa: F811
    """Mutation: the box emptied after an edit (cancelMode): caught."""
    ada, bob_u, room = _admin_of(people, "Linnet deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Linnet deal")
    box = page.locator(BOX)
    box.fill("the price is 12")
    box.press("Enter")
    _wait_for(page, lambda: _said(ada, room["general_id"]) == [("the price is 12", [])])
    box.fill("half a sentence")
    row = page.locator(f"#rooms-section {SENT}", has_text="the price is 12")
    row.click(button="right")
    page.locator(".chat-menu .chat-menu-item", has_text="Edit").click()
    expect(box).to_have_value("the price is 12")
    box.press("Escape")
    expect(box).to_have_value("half a sentence")
    assert _ours(errors) == []


def test_a_half_written_message_goes_with_the_channel(page: Page, people, errors):  # noqa: F811
    """Taken out of the channel and added again: the box is empty. Mutation: kept when the channel is lost: caught."""
    ada, _bob, bob_u, room = _pair(people, "Merganser deal")        # an admin would be in every channel
    plans = _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Merganser deal")
    _pick(page, "Plans")
    page.locator(BOX).fill("half a sentence")
    page.locator(".rooms-channel-item", has_text="General").click()
    expect(page.locator(TITLE)).to_have_text("General")
    page.wait_for_timeout(2500)
    _ok(ada.delete(f"/rooms/{room['id']}/channels/{plans}/members/{bob_u['id']}"))
    expect(page.locator(".rooms-channel-item", has_text="Plans")).to_have_count(0, timeout=8000)
    page.wait_for_timeout(2500)
    _ok(ada.post(f"/rooms/{room['id']}/channels/{plans}/members", json={"people": [bob_u["id"]]}))
    expect(page.locator(".rooms-channel-item", has_text="Plans")).to_be_visible(timeout=8000)
    _pick(page, "Plans")
    page.wait_for_timeout(500)
    expect(page.locator(BOX)).to_have_value("")


def test_a_half_written_message_goes_with_the_session(page: Page, people, errors):  # noqa: F811
    """Signed out and in again as the same person: the box is empty. The page is loaded anew at a sign-out, and what is
    kept goes before that, for a page that has to wait for the server. Mutation: the drafts kept (reset): caught."""
    _ada, bob_u, _room = _admin_of(people, "Nightjar deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Nightjar deal")
    page.locator(BOX).fill("half a sentence")
    _tab(page, "People")                                                    # kept, for when they come back
    assert page.evaluate("() => Chat._state.drafts.size") == 1
    assert page.evaluate("() => { Chat.reset(); return Chat._state.drafts.size; }") == 0
    _signed_out_and_in(page, bob_u)
    expect(page.locator("#nav-rooms")).to_be_visible(timeout=10000)
    page.click("#nav-rooms")
    page.locator(".rooms-card", has_text="Nightjar deal").or_(page.locator(NAME)).first.click()
    expect(page.locator(BOX)).to_be_visible(timeout=10000)
    page.wait_for_timeout(500)
    expect(page.locator(BOX)).to_have_value("")


# --------------------------------------------------------------------------- half written, on the Chats page

@pytest.mark.parametrize("press", ["Chats", "another page", "another chat and back"])
def test_what_is_half_written_in_a_chat_is_there_again(page: Page, people, errors, press):  # noqa: F811
    """Mutation: as in a room: caught."""
    ada, _ada_u = people("ada")
    cy, _cy_u = people("cy")
    _bob, bob_u = people("bob")
    first, second = (_ok(c.post("/chat/conversations", json={"people": [bob_u["id"]]}))["conversation"]["id"]
                     for c in (ada, cy))
    _write(ada, first, "hello bob")
    _write(cy, second, "hello from cy")
    _login(page, bob_u["_username"], bob_u["_password"])
    expect(page.locator("#nav-chats")).to_be_visible(timeout=10000)
    page.click("#nav-chats")
    page.locator(f'.chat-item[data-conversation-id="{first}"]').click()
    box = page.locator(CHATS_BOX)
    box.fill("half a sentence")
    if press == "Chats":
        page.click("#nav-chats")
    elif press == "another page":
        page.evaluate("() => navigateToSection('dashboard')")
        page.wait_for_timeout(400)
        page.click("#nav-chats")
    else:
        page.locator(f'.chat-item[data-conversation-id="{second}"]').click()
        expect(page.locator(".chat-main .chat-text", has_text="hello from cy")).to_be_visible(timeout=8000)
        expect(box).to_have_value("")
        page.locator(f'.chat-item[data-conversation-id="{first}"]').click()
    expect(page.locator(".chat-main .chat-text", has_text="hello bob")).to_be_visible(timeout=8000)
    page.wait_for_timeout(800)
    expect(box).to_have_value("half a sentence")
    assert not page.evaluate(STORED, "half a sentence")
    box.press("Enter")
    _wait_for(page, lambda: ("half a sentence", []) in _said(ada, first))
    page.locator(f'.chat-item[data-conversation-id="{second}"]').click()
    expect(page.locator(".chat-main .chat-text", has_text="hello from cy")).to_be_visible(timeout=8000)
    page.locator(f'.chat-item[data-conversation-id="{first}"]').click()
    page.wait_for_timeout(500)
    expect(box).to_have_value("")
    assert errors == []


def _two_chats(page, people, ada=None):
    """Bob, signed in on the Chats page with the first of his two chats open: one with Ada, one with Cy."""
    ada = ada or people("ada")[0]
    cy, _cy_u = people("cy")
    bob, bob_u = people("bob")
    first, second = (_ok(c.post("/chat/conversations", json={"people": [bob_u["id"]]}))["conversation"]["id"]
                     for c in (ada, cy))
    _write(ada, first, "hello bob")
    _write(cy, second, "do we take it?")
    _login(page, bob_u["_username"], bob_u["_password"])
    expect(page.locator("#nav-chats")).to_be_visible(timeout=10000)
    page.click("#nav-chats")
    page.locator(f'.chat-item[data-conversation-id="{first}"]').click()
    expect(page.locator(".chat-main .chat-text", has_text="hello bob")).to_be_visible(timeout=8000)
    return ada, cy, bob, first, second


def test_a_list_that_comes_late_leaves_the_cursor_where_it_is(page: Page, people, errors):  # noqa: F811
    """A chat is opened from the list the page had already, and the search in it, while the list is still being read
    anew: once that is in, the cursor is still in the search. Mutation: the chat opened again then (openPage):
    caught."""
    ada, _ada_u = people("ada")
    _bob, bob_u = people("bob")
    first = _ok(ada.post("/chat/conversations", json={"people": [bob_u["id"]]}))["conversation"]["id"]
    _write(ada, first, "hello bob")
    _login(page, bob_u["_username"], bob_u["_password"])
    expect(page.locator("#nav-chats")).to_be_visible(timeout=10000)
    _wait_for(page, lambda: page.evaluate("(id) => Chat._state.byId.has(id)", first))
    held = _held(page, r"/chat/conversations$")
    page.click("#nav-chats")
    page.locator(f'.chat-item[data-conversation-id="{first}"]').click()
    expect(page.locator(".chat-main .chat-text", has_text="hello bob")).to_be_visible(timeout=8000)
    page.locator("#chats-section").get_by_role("button", name="Search in this conversation").click()
    find = page.locator("#chats-section .chat-main .chat-find input")
    expect(find).to_be_focused()
    page.keyboard.type("hel")
    _wait_for(page, lambda: held)
    while held:
        held.pop(0).continue_()
    page.unroute_all(behavior="ignoreErrors")
    page.wait_for_timeout(1500)
    page.keyboard.type("lo")
    expect(find).to_be_focused()
    expect(find).to_have_value("hello")
    expect(page.locator(CHATS_BOX)).to_have_value("")
    assert errors == []


def test_the_next_person_does_not_find_what_was_half_written(page: Page, people, errors):  # noqa: F811
    """Bob looks at another chat with a message to Ada half written, and signs out; Ada signs in in the same tab: her
    box is empty, and nothing on the page or in the browser's storage holds his words."""
    ada, ada_u = people("ada")
    _ada, _cy, _bob, first, second = _two_chats(page, people, ada)
    page.locator(CHATS_BOX).fill("what I think of you")
    page.locator(f'.chat-item[data-conversation-id="{second}"]').click()
    expect(page.locator(".chat-main .chat-text", has_text="do we take it?")).to_be_visible(timeout=8000)
    _signed_out_and_in(page, ada_u)
    expect(page.locator("#nav-chats")).to_be_visible(timeout=10000)
    page.click("#nav-chats")
    page.locator(f'.chat-item[data-conversation-id="{first}"]').click()
    expect(page.locator(".chat-main .chat-text", has_text="hello bob")).to_be_visible(timeout=8000)
    page.wait_for_timeout(500)
    expect(page.locator(CHATS_BOX)).to_have_value("")
    assert "what I think of you" not in page.content()
    assert page.evaluate(STORED, "what I think of you") is False


def test_an_edit_saved_late_leaves_the_answer_begun_since(page: Page, people, errors):  # noqa: F811
    """An edit is on its way to the server as the person goes to another chat and answers somebody there. Mutation: the
    edit ended on whatever is being written by then (sendNow): caught."""
    ada, cy, _bob, first, second = _two_chats(page, people)
    box = page.locator(CHATS_BOX)
    box.fill("the price is 12")
    box.press("Enter")
    _wait_for(page, lambda: ("the price is 12", []) in _said(ada, first))
    held = _held(page, r"/chat/messages/[0-9a-f-]+$", "PATCH")
    page.locator(f".chat-main {SENT}", has_text="the price is 12").click(button="right")
    page.locator(".chat-menu .chat-menu-item", has_text="Edit").click()
    box.fill("the price is 14")
    box.press("Enter")
    _wait_for(page, lambda: held)
    page.locator(f'.chat-item[data-conversation-id="{second}"]').click()
    row = page.locator(".chat-main .chat-row", has_text="do we take it?")
    row.hover()
    row.locator('[title="Reply"], [aria-label="Reply"]').first.click()
    box.fill("yes")
    held.pop().continue_()
    _wait_for(page, lambda: ("the price is 14", []) in _said(ada, first))
    page.wait_for_timeout(500)
    expect(box).to_have_value("yes")
    box.press("Enter")
    _wait_for(page, lambda: ("yes", []) in _said(cy, second))
    got = _ok(cy.get(f"/chat/conversations/{second}/messages?limit=20"))["messages"]
    assert [m["reply_to"] and m["reply_to"]["text"] for m in got if m.get("text") == "yes"] == ["do we take it?"]
    assert errors == []


def test_files_picked_for_one_chat_do_not_go_into_another(page: Page, people, errors):  # noqa: F811
    """The picker is open as another chat is shown (a notice pressed): what is attached then is in neither message.
    Mutation: the chat not looked at after the picker (pickFiles): caught."""
    _ada, _cy, bob, first, second = _two_chats(page, people)
    vault = _ok(bob.post("/vaults", json={"name": "Contracts"}))
    _ok(bob.post(f"/vaults/{vault['id']}/files", files=[("files", ("terms.txt", b"terms", "text/plain"))]))
    page.locator('.chat-main .chat-tool[title="Attach files"]').click()
    page.locator(".chat-menu .chat-menu-item", has_text="From your vaults").click()
    picker = page.locator("#chat-picker-modal")
    picker.locator(".chat-picker-vault", has_text="Contracts").click()
    picker.locator(".chat-picker-file", has_text="terms.txt").locator("input").check()
    page.evaluate("""(id) => document.querySelector(`.chat-item[data-conversation-id="${id}"]`).click()""", second)
    expect(page.locator(".chat-main .chat-text", has_text="do we take it?")).to_be_visible(timeout=8000)
    picker.locator(".btn-primary", has_text="Attach").click()
    expect(picker).to_be_hidden()
    page.wait_for_timeout(500)
    assert page.locator(".chat-main .chat-chip").count() == 0
    page.locator(f'.chat-item[data-conversation-id="{first}"]').click()
    expect(page.locator(".chat-main .chat-text", has_text="hello bob")).to_be_visible(timeout=8000)
    assert errors == []


def test_a_file_uploaded_for_one_chat_stays_with_it(page: Page, people, errors):  # noqa: F811
    """The upload ends while another chat is open: the file is in the message of the first one, and not in this one's.
    Mutation: the file put into whichever message is on the page (uploadFiles): caught."""
    ada, cy, _bob, first, second = _two_chats(page, people)
    held = _held(page, r"/main-vault|/vaults/[0-9a-f-]{36}/files$")         # what is asked before the upload starts
    page.locator(".chat-main .chat-composer input[type=file]").set_input_files(TERMS)
    _wait_for(page, lambda: held)
    page.locator(f'.chat-item[data-conversation-id="{second}"]').click()
    expect(page.locator(".chat-main .chat-text", has_text="do we take it?")).to_be_visible(timeout=8000)
    for _ in range(30):
        while held:
            held.pop(0).continue_()
        page.wait_for_timeout(100)
    chip = page.locator(".chat-main .chat-chip")
    expect(chip).to_have_count(0)
    page.locator(f'.chat-item[data-conversation-id="{first}"]').click()
    expect(chip).to_contain_text("terms.txt", timeout=8000)
    expect(chip).not_to_have_class(re.compile(r"is-uploading"), timeout=15000)
    page.locator(CHATS_BOX).fill("here it is")
    page.locator(CHATS_BOX).press("Enter")
    _wait_for(page, lambda: ("here it is", ["terms.txt"]) in _said(ada, first), 15)
    assert ("here it is", ["terms.txt"]) not in _said(cy, second)


def test_a_message_in_a_chat_does_not_go_without_the_file_chosen_for_it(page: Page, people, errors):  # noqa: F811
    """Sent as soon as the file was chosen, while the page still asks about the vault it goes up into: the file is in
    the message already, and nothing is sent without it. Taken out again meanwhile, it does not go up at all.
    Mutation: the file put into the message once the vault is known (uploadFiles): caught."""
    ada, _cy, bob, first, _second = _two_chats(page, people)
    held = _held(page, r"/main-vault|/vaults/[0-9a-f-]{36}/files$")
    choose = page.locator(".chat-main .chat-composer input[type=file]")
    choose.set_input_files([TERMS, {"name": "wrong.txt", "mimeType": "text/plain", "buffer": b"wrong"}])
    chips = page.locator(".chat-main .chat-chip")
    expect(chips).to_have_count(2)
    page.locator(CHATS_BOX).fill("here it is")
    page.locator(CHATS_BOX).press("Enter")
    expect(page.locator(TOAST, has_text="Wait for the upload to finish, then send.")).to_be_visible()
    page.get_by_role("button", name="Remove wrong.txt").click()
    _wait_for(page, lambda: held)
    assert "here it is" not in [text for text, _files in _said(ada, first)]
    for _ in range(30):
        while held:
            held.pop(0).continue_()
        page.wait_for_timeout(100)
    expect(chips).to_have_count(1)
    expect(chips).not_to_have_class(re.compile(r"is-uploading"), timeout=15000)
    page.locator(CHATS_BOX).press("Enter")
    _wait_for(page, lambda: ("here it is", ["terms.txt"]) in _said(ada, first), 15)
    assert [text for text, _files in _said(ada, first)].count("here it is") == 1
    own = _ok(bob.get("/vaults/default"))["vault_id"]
    names = [item["name"] for item in _ok(bob.get(f"/vaults/{own}/files"))["items"]]
    assert "terms.txt" in names and "wrong.txt" not in names, names
    assert errors == []


def _chat(page, cid, line):
    page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
    expect(page.locator(".chat-main .chat-text", has_text=line)).to_be_visible(timeout=8000)


def _cleared_and_opened_again(page, people):
    """Bob deletes his chat with Ada for himself and opens one with her again: it is in no list until something is
    said in it."""
    ada, ada_u = people("ada")
    ada, cy, _bob, first, second = _two_chats(page, people, ada)
    page.locator("#chat-main-head").get_by_role("button", name="More options").click()
    page.locator(".chat-menu .chat-menu-item", has_text="Delete chat").click()
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator(f'.chat-item[data-conversation-id="{first}"]')).to_have_count(0, timeout=8000)

    def find():
        page.locator("#chats-section .chat-search").fill(ada_u["_username"])
        page.wait_for_timeout(600)
        found = page.locator("#chats-section .chat-item, #chats-section .chat-person", has_text=ada_u["_username"])
        found.first.click()
        expect(page.locator("#chat-main-head")).to_contain_text(ada_u["_username"], timeout=8000)
    find()
    page.wait_for_timeout(600)
    # What arrives elsewhere has the list read again, in which this chat is not.
    _write(cy, second, "news from cy")
    expect(page.locator(".chat-item", has_text="news from cy")).to_be_visible(timeout=8000)
    page.wait_for_timeout(600)
    return ada, cy, first, second, find


def test_a_chat_deleted_for_oneself_and_opened_again_keeps_what_is_written(page: Page, people, errors):  # noqa: F811
    """Mutation: a chat that is in no list forgotten though it is open (setConversations, inUse), and one with a
    message begun in it (inUse without the drafts): each caught."""
    ada, cy, first, second, find = _cleared_and_opened_again(page, people)
    box = page.locator(CHATS_BOX)
    box.fill("half a sentence")
    _chat(page, second, "news from cy")
    _write(cy, second, "and more")
    expect(page.locator(".chat-main .chat-text", has_text="and more")).to_be_visible(timeout=8000)
    page.wait_for_timeout(1500)
    find()
    expect(box).to_have_value("half a sentence", timeout=8000)
    box.press("Enter")
    _wait_for(page, lambda: _said(ada, first)[-1:] == [("half a sentence", [])])
    assert errors == []


def test_a_file_picked_in_a_chat_opened_again_goes_with_its_message(page: Page, people, errors):  # noqa: F811
    """Mutation: as above: caught (no file on the page and none in the message, without a word)."""
    ada, cy, first, second, find = _cleared_and_opened_again(page, people)
    page.locator("#chats-section .chat-main .chat-composer input[type=file]").set_input_files(TERMS)
    chip = page.locator(".chat-main .chat-chip")
    expect(chip).to_contain_text("terms.txt", timeout=8000)
    _chat(page, second, "news from cy")
    expect(chip).to_have_count(0)
    find()
    expect(chip).to_contain_text("terms.txt", timeout=8000)
    expect(chip).not_to_have_class(re.compile(r"is-uploading"), timeout=15000)      # until then nothing is sent
    page.locator(CHATS_BOX).fill("see the terms")
    page.locator(CHATS_BOX).press("Enter")
    _wait_for(page, lambda: _said(ada, first)[-1:] == [("see the terms", ["terms.txt"])], 15)
    assert errors == []


@pytest.mark.parametrize("heard", ["told", "caught up", "said elsewhere"])
def test_what_was_written_in_a_group_goes_when_one_is_taken_out_of_it(page: Page, people, errors, heard):  # noqa: F811
    """It has nowhere to go any more, and is not for this person to keep. The page hears of it at once. If it missed
    that, it finds the group gone from the list: when its connection is back, or when something is said in another chat
    and the list was read more than ten minutes ago. A list read since is not asked for: that is what makes a message
    cheap. Mutations: what was written stays in the page's memory (setConversations), the group stays known as a chat
    with one person does, an old list is left as it is, and a list just read is asked for all the same
    (refreshOldList): each caught."""
    ada, _ada_u = people("ada")
    ada, cy, _bob, _first, second = _two_chats(page, people, ada)
    me = page.evaluate("() => currentUser.id")
    team = _ok(ada.post("/chat/conversations", json={"title": "Alpha team", "people": [me]}))["conversation"]["id"]
    _write(ada, team, "hello team")
    _chat(page, team, "hello team")
    page.locator(CHATS_BOX).fill("half a sentence")
    _chat(page, second, "do we take it?")
    assert page.evaluate("(id) => Chat._state.drafts.has(id)", team)
    if heard != "told":
        page.evaluate("() => { window.heard = window.handleSocketFrame; window.handleSocketFrame = () => {}; }")
        page.wait_for_timeout(1500)                 # the list is read once more after the other chat was
    _ok(ada.delete(f"/chat/conversations/{team}/members/{me}"))
    if heard != "told":
        page.wait_for_timeout(1000)
        assert page.evaluate("(id) => Chat._state.drafts.has(id)", team), "the page was told all the same"
        lists = []
        page.on("request", lambda r: lists.append(r.url) if r.url.endswith("/chat/conversations") else None)
        # Whatever waits by chance waits next to nothing, so that a list asked for is seen.
        page.evaluate("() => { window.handleSocketFrame = window.heard; Math.random = () => 0.01; }")
        # The list is from a moment ago: what is said elsewhere asks for that chat alone.
        _write(cy, second, "and more")
        expect(page.locator(".chat-main")).to_contain_text("and more", timeout=8000)
        page.wait_for_timeout(1500)
        assert lists == [] and page.evaluate("(id) => Chat._state.drafts.has(id)", team)
    if heard == "caught up":
        page.evaluate("() => window.dispatchEvent(new Event('dockvault:catch-up'))")
    if heard == "said elsewhere":
        page.evaluate("() => { Chat._state.listAt -= 11 * 60 * 1000; }")
        _write(cy, second, "and still more")
    expect(page.locator(".chat-item", has_text="Alpha team")).to_have_count(0, timeout=8000)
    _wait_for(page, lambda: not page.evaluate("(id) => Chat._state.drafts.has(id)", team))
    assert page.evaluate("() => Chat.unsent()") is False


# --------------------------------------------------------------------------- a message being changed

ASK = "#confirm-modal"
BANNER = ".chat-composer-banner"


def _own_message(page, box, text, said):
    box.fill(text)
    box.press("Enter")
    _wait_for(page, lambda: (text, []) in said())


def _edit(page, root, was, now):
    page.locator(f"{root} {SENT}", has_text=was).click(button="right")
    page.locator(".chat-menu .chat-menu-item", has_text="Edit").click()
    expect(page.locator(f"{root} .chat-input")).to_have_value(was)
    if now is not None:
        page.locator(f"{root} .chat-input").fill(now)


def _reply(page, root, to):
    row = page.locator(f"{root} {SENT}", has_text=to)
    row.hover()
    row.locator('[title="Reply"], [aria-label="Reply"]').first.click()


@pytest.mark.parametrize("press", ["Rooms", "a tab and back", "another channel and back", "a rename by another"])
def test_a_change_under_way_goes_on_as_a_change(page: Page, people, errors, press):  # noqa: F811
    """It is there again, saved as the change it was, and the message half written before it is there after that.
    Mutation: the change left out of what is kept, and kept as a new message instead: each caught."""
    ada, bob_u, room = _admin_of(people, "Knot deal")
    _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Knot deal")
    box = page.locator(BOX)
    _own_message(page, box, "the price is 12", lambda: _said(ada, room["general_id"]))
    box.fill("half a sentence")
    _edit(page, "#rooms-section", "the price is 12", "the price is 14")
    if press == "Rooms":
        page.click("#nav-rooms")
        page.wait_for_timeout(1200)
    elif press == "a tab and back":
        _tab(page, "People")
        _tab(page, "Channels")
    elif press == "another channel and back":
        _pick(page, "Plans")
        expect(box).to_have_value("")
        _pick(page, "General")
    else:
        _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Knot deal two"}))
        expect(page.locator(NAME)).to_have_text("Knot deal two", timeout=8000)
        page.wait_for_timeout(600)
    expect(box).to_have_value("the price is 14")
    expect(page.locator(f"#rooms-section {BANNER}")).to_contain_text("Editing")
    box.press("Enter")
    _wait_for(page, lambda: _said(ada, room["general_id"]) == [("the price is 14", [])])
    expect(box).to_have_value("half a sentence")
    expect(page.locator(f"#rooms-section {BANNER}")).to_be_hidden()
    assert _ours(errors) == []


def test_a_change_that_changed_nothing_is_over_once_the_chat_is_left(page: Page, people, errors):  # noqa: F811
    """Mutation: kept all the same (putAway): caught."""
    ada, _cy, _bob, first, second = _two_chats(page, people)
    box = page.locator(CHATS_BOX)
    _own_message(page, box, "the price is 12", lambda: _said(ada, first))
    box.fill("half a sentence")
    _edit(page, ".chat-main", "the price is 12", None)
    _chat(page, second, "do we take it?")
    _chat(page, first, "hello bob")
    expect(box).to_have_value("half a sentence")
    expect(page.locator(f".chat-main {BANNER}")).to_be_hidden()


@pytest.mark.parametrize("answer", ["Stop editing", "Cancel"])
def test_reply_pressed_while_a_message_is_changed(page: Page, people, errors, answer):  # noqa: F811
    """The changed text of the one never becomes the answer to the other: asked first, naming the message. Mutation:
    the change ended without a question (endEdit), and the box left as it is (startReply): each caught."""
    ada, _cy, _bob, first, _second = _two_chats(page, people)
    box = page.locator(CHATS_BOX)
    _own_message(page, box, "the price is 12", lambda: _said(ada, first))
    box.fill("half a sentence")
    _edit(page, ".chat-main", "the price is 12", "the price is 14")
    _reply(page, ".chat-main", "hello bob")
    ask = page.locator(ASK)
    expect(ask).to_be_visible()
    expect(ask).to_contain_text('What you changed in "the price is 12" is not saved.')
    ask.get_by_role("button", name=answer, exact=True).click()
    banner = page.locator(f".chat-main {BANNER}")
    if answer == "Cancel":
        expect(box).to_have_value("the price is 14")
        expect(banner).to_contain_text("Editing")
        box.press("Enter")
        _wait_for(page, lambda: ("the price is 14", []) in _said(ada, first))
    else:
        expect(box).to_have_value("half a sentence")
        expect(banner).to_contain_text("hello bob")
        box.press("Enter")
        _wait_for(page, lambda: ("half a sentence", []) in _said(ada, first))
        assert ("the price is 12", []) in _said(ada, first)
    assert errors == []


def test_reply_after_a_change_of_nothing_asks_nothing(page: Page, people, errors):  # noqa: F811
    ada, _cy, _bob, first, _second = _two_chats(page, people)
    box = page.locator(CHATS_BOX)
    _own_message(page, box, "the price is 12", lambda: _said(ada, first))
    box.fill("half a sentence")
    _edit(page, ".chat-main", "the price is 12", None)
    _reply(page, ".chat-main", "hello bob")
    expect(page.locator(f".chat-main {BANNER}")).to_contain_text("hello bob")
    expect(page.locator(ASK)).to_be_hidden()
    expect(box).to_have_value("half a sentence")


def test_a_change_refused_after_going_on_says_which_and_keeps_the_text(page: Page, people, errors):  # noqa: F811
    """Mutation: the refusal alone in the line (editMessage), and the change over though it was refused (sendNow): each
    caught."""
    ada, ada_u = people("ada")
    ada, _cy, _bob, first, second = _two_chats(page, people, ada)
    box = page.locator(CHATS_BOX)
    _own_message(page, box, "the price is 12", lambda: _said(ada, first))
    held = _held(page, r"/chat/messages/[0-9a-f-]+$", "PATCH")
    _edit(page, ".chat-main", "the price is 12", "the price is 14")
    box.press("Enter")
    _wait_for(page, lambda: held)
    _chat(page, second, "do we take it?")
    box.fill("for cy")
    held.pop().fulfill(status=503, json={"detail": "Try again."})
    expect(page.locator(TOAST)).to_contain_text(
        f'Your change to "the price is 12" in your chat with {ada_u["_username"]} was not saved: Try again.')
    expect(box).to_have_value("for cy")
    page.unroute_all(behavior="ignoreErrors")
    _chat(page, first, "hello bob")
    expect(box).to_have_value("the price is 14")
    expect(page.locator(f".chat-main {BANNER}")).to_contain_text("Editing")
    box.press("Enter")
    _wait_for(page, lambda: _said(ada, first)[-1:] == [("the price is 14", [])])


def test_a_change_the_vault_cannot_say_it_saved_is_told_in_its_own_words(page: Page, people, errors):  # noqa: F811
    """The vault lost its database while it saved the change, and cannot tell whether it did: its sentence alone, not
    "was not saved". Mutation: the words of a refusal before it (editMessage): caught."""
    unsure = ("The vault lost its database while it was saving this, and cannot tell whether it was saved. "
              "Look before you try again.")
    ada, _ada_u = people("ada")
    ada, _cy, _bob, first, second = _two_chats(page, people, ada)
    box = page.locator(CHATS_BOX)
    _own_message(page, box, "the price is 12", lambda: _said(ada, first))
    held = _held(page, r"/chat/messages/[0-9a-f-]+$", "PATCH")
    _edit(page, ".chat-main", "the price is 12", "the price is 14")
    box.press("Enter")
    _wait_for(page, lambda: held)
    _chat(page, second, "do we take it?")
    held.pop().fulfill(status=503, json={"detail": unsure, "reason": "database-unsure"})
    expect(page.locator(TOAST)).to_contain_text(unsure)
    expect(page.locator(TOAST)).not_to_contain_text("was not saved")
    page.unroute_all(behavior="ignoreErrors")


def test_a_file_that_took_a_while_is_not_part_of_a_change(page: Page, people, errors):  # noqa: F811
    """Its upload ends while an older message is being changed: the change is saved, and the file waits in the message
    it was chosen for. Mutation: the file sent for with the change (sendNow, renderChips): caught."""
    ada, _cy, _bob, first, _second = _two_chats(page, people)
    box = page.locator(CHATS_BOX)
    _own_message(page, box, "the price is 12", lambda: _said(ada, first))
    held = _held(page, r"/main-vault|/vaults/[0-9a-f-]{36}/files$")
    page.locator(".chat-main .chat-composer input[type=file]").set_input_files(TERMS)
    _wait_for(page, lambda: held)
    _edit(page, ".chat-main", "the price is 12", "the price is 14")
    for _ in range(30):
        while held:
            held.pop(0).continue_()
        page.wait_for_timeout(100)
    chip = page.locator(".chat-main .chat-chip")
    expect(chip).to_have_count(0)
    box.press("Enter")
    _wait_for(page, lambda: _said(ada, first)[-1:] == [("the price is 14", [])])
    expect(chip).to_contain_text("terms.txt", timeout=8000)
    expect(chip).not_to_have_class(re.compile(r"is-uploading"), timeout=15000)
    box.fill("here it is")
    box.press("Enter")
    _wait_for(page, lambda: _said(ada, first)[-1:] == [("here it is", ["terms.txt"])], 15)


# --------------------------------------------------------------------------- what is gone, and two windows

def test_an_answer_chosen_and_nothing_written_yet_is_kept(page: Page, people, errors):  # noqa: F811
    """Mutation: a message with no text and no file in it not kept (putAway): caught."""
    ada, _cy, _bob, first, second = _two_chats(page, people)
    banner = page.locator(f".chat-main {BANNER}")
    _reply(page, ".chat-main", "hello bob")
    expect(banner).to_contain_text("hello bob")
    _chat(page, second, "do we take it?")
    expect(banner).to_be_hidden()
    _chat(page, first, "hello bob")
    expect(banner).to_contain_text("hello bob")
    page.locator(CHATS_BOX).fill("hello yourself")
    page.locator(CHATS_BOX).press("Enter")
    _wait_for(page, lambda: ("hello yourself", []) in _said(ada, first))
    got = _ok(ada.get(f"/chat/conversations/{first}/messages"))["messages"][-1]
    assert got["reply_to"]["text"] == "hello bob"


def test_the_text_of_a_deleted_message_leaves_the_answer_to_it(page: Page, people, errors):  # noqa: F811
    """Deleted while the person is in another chat, and while they look at it: what they wrote stays, and the message
    is nowhere on the page, nor in what a screen reader was told of it. Mutations: the answered message kept
    (dropDeleted), and the words said once left where they were (render): each caught."""
    ada, _cy, _bob, first, second = _two_chats(page, people)
    banner = page.locator(f".chat-main {BANNER}")
    box = page.locator(CHATS_BOX)
    for away in (True, False):
        _write(ada, first, "the secret number is 4711")
        expect(page.locator(".chat-main .chat-row", has_text="4711")).to_be_visible(timeout=8000)
        mid = [m["id"] for m in _ok(ada.get(f"/chat/conversations/{first}/messages"))["messages"]
               if "4711" in (m["text"] or "")][0]
        _reply(page, ".chat-main", "4711")
        box.fill("thanks")
        expect(banner).to_contain_text("4711")
        if away:
            _chat(page, second, "do we take it?")
        _ok(ada.post(f"/chat/messages/{mid}/delete", json={"scope": "everyone"}))
        page.wait_for_timeout(1500)
        if away:
            _chat(page, first, "hello bob")
        expect(banner).to_be_hidden(timeout=8000)
        expect(box).to_have_value("thanks")
        _wait_for(page, lambda: "4711" not in page.content(), 12)
    assert errors == []


def test_a_change_to_a_message_deleted_elsewhere_ends_and_says_so(page: Page, people, errors):  # noqa: F811
    """Mutation: the change goes on (dropDeleted): caught."""
    ada, _cy, bob, first, _second = _two_chats(page, people)
    box = page.locator(CHATS_BOX)
    _own_message(page, box, "the price is 12", lambda: _said(ada, first))
    box.fill("half a sentence")
    _edit(page, ".chat-main", "the price is 12", "the price is 14")
    mid = [m["id"] for m in _ok(bob.get(f"/chat/conversations/{first}/messages"))["messages"]
           if m["text"] == "the price is 12"][0]
    _ok(bob.post(f"/chat/messages/{mid}/delete", json={"scope": "everyone"}))       # on their phone
    expect(page.locator(TOAST)).to_contain_text("The message you were changing was deleted.", timeout=8000)
    expect(page.locator(f".chat-main {BANNER}")).to_be_hidden()
    expect(box).to_have_value("half a sentence")


def test_two_windows_on_one_chat_hold_one_message(page: Page, people, errors):  # noqa: F811
    """The chat open on the page and in a small window over it: what is written in one shows in the other, and neither
    takes the place of the other when one goes. Mutation: the other window not drawn (wrote): caught."""
    ada, _cy, _bob, first, second = _two_chats(page, people)
    page.evaluate("(id) => Chat.openFloat(id)", first)
    big, small = page.locator(CHATS_BOX), page.locator(".chat-float .chat-input")
    expect(small).to_be_visible(timeout=8000)
    big.fill("a long letter in the big one")
    expect(small).to_have_value("a long letter in the big one")
    small.press("End")
    small.press_sequentially(", ended in the small one")
    whole = "a long letter in the big one, ended in the small one"
    expect(big).to_have_value(whole)
    page.locator(".chat-float").get_by_role("button", name=re.compile("Close", re.I)).first.click()
    _chat(page, second, "do we take it?")
    _chat(page, first, "hello bob")
    expect(big).to_have_value(whole)
    big.press("Enter")
    _wait_for(page, lambda: _said(ada, first)[-1:] == [(whole, [])])
    expect(big).to_have_value("")
    assert errors == []


@pytest.mark.parametrize("at", ["the channel", "another tab"])
def test_a_room_closed_gives_back_what_was_being_written(page: Page, people, errors, at):  # noqa: F811
    """There is no box any more: the text stands under the line that the room is closed, to be copied, and the page
    does not hold the person back for a message nobody can send. Mutation: the text not shown (drawClosedDraft), and
    counted as unsent (unsent): each caught."""
    ada, bob_u, room = _admin_of(people, "Ruff deal")
    page.add_init_script("""window.__copied = []; Object.defineProperty(navigator, 'clipboard',
        { configurable: true, value: { writeText: async (t) => { window.__copied.push(t); } } });""")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Ruff deal")
    page.locator(BOX).fill("half a sentence")
    assert page.evaluate("() => Chat.unsent()") is True
    if at == "another tab":
        _tab(page, "People")
    _ok(ada.post(f"/rooms/{room['id']}/close", json={}))
    page.wait_for_timeout(1500)
    if at == "another tab":
        _tab(page, "Channels")
    expect(page.locator("#rooms-section .chat-closed")).to_have_text("This room was closed.", timeout=8000)
    left = page.locator("#rooms-section .chat-closed-draft")
    expect(left).to_contain_text("What you were writing was not sent:")
    expect(left.locator(".chat-closed-text")).to_have_text("half a sentence")
    left.get_by_role("button", name="Copy what you were writing").press("Enter")
    _wait_for(page, lambda: page.evaluate("() => window.__copied") == ["half a sentence"])
    assert page.evaluate("() => Chat.unsent()") is False
    assert _ours(errors) == []


# --------------------------------------------------------------------------- sent, and then elsewhere

def _go_to(page, where):
    if where == "the list":
        page.locator("#rooms-section").get_by_role("button", name="Back to the rooms").click()
        expect(page.locator(".rooms-card").first).to_be_visible(timeout=8000)
    elif where == "another channel":
        _pick(page, "Berths")
    elif where == "People":
        _tab(page, "People")
    else:
        page.evaluate("() => navigateToSection('dashboard')")


@pytest.mark.parametrize("where", ["the list", "another channel", "People", "another page"])
def test_a_message_with_a_file_is_sent_wherever_the_person_goes(page: Page, people, errors, where):  # noqa: F811
    """Enter, and away before its files were checked: it was not sent, and nothing said so. Mutation: given up once
    another conversation is on the page (sendInChannel): caught in each."""
    ada, bob_u, room = _admin_of(people, "Sorrel deal")
    berths = _channel(ada, room["id"], "Berths", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Sorrel deal")
    _with_a_file(page, "the terms as agreed")
    held = _held(page, r"/files/check$", "POST")
    page.keyboard.press("Enter")
    _wait_for(page, lambda: held)
    _go_to(page, where)
    if where == "another channel":
        page.locator(BOX).fill("for Berths")
    held.pop().continue_()
    _wait_for(page, lambda: _said(ada, room["general_id"]) == [("the terms as agreed", ["terms.txt"])], 20)
    assert _said(ada, berths) == []
    if where == "another channel":
        expect(page.locator(BOX)).to_have_value("for Berths")
        expect(page.locator(CHIP)).to_have_count(0)
    page.evaluate("() => navigateToSection('rooms')")
    if where == "the list":
        page.locator(".rooms-card", has_text="Sorrel deal").click()
    elif where == "People":
        _tab(page, "Channels")
    elif where == "another channel":
        page.locator(".rooms-channel-item", has_text="General").click()
    expect(page.locator("#rooms-section .chat-text", has_text="the terms as agreed")).to_be_visible(timeout=10000)
    expect(page.locator(BOX)).to_have_value("")
    expect(page.locator(CHIP)).to_have_count(0)
    page.wait_for_timeout(1000)
    assert len(_said(ada, room["general_id"])) == 1             # once
    assert _ours(errors) == []


@pytest.mark.parametrize("where", ["the list", "another channel", "People", "another page", "People, on its way"])
def test_a_refusal_is_said_where_the_person_is_and_the_message_is_kept(page: Page, people, errors, where):  # noqa: F811
    """Mutations: nothing said, or the message not kept: caught in each; a page that is just being left taken for the
    one the person is on (refusedElsewhere): caught in the last."""
    ada, bob_u, room = _admin_of(people, "Teasel deal")
    _channel(ada, room["id"], "Berths", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Teasel deal")
    _with_a_file(page, "the terms as agreed")
    held = _held(page, r"/files/check$", "POST")
    page.keyboard.press("Enter")
    _wait_for(page, lambda: held)
    leaving = []
    if where == "People, on its way":
        leaving = _held(page, rf"/rooms/{room['id']}/members$")
        page.locator(".rooms-tabs .tab-btn", has_text="People").click()
        _wait_for(page, lambda: leaving)
    else:
        _go_to(page, where)
    held.pop().fulfill(status=400, json={"detail": "Files of this type are not taken here."})
    said = page.locator(TOAST, has_text="Files of this type are not taken here.")
    expect(said).to_contain_text("terms.txt", timeout=8000)
    expect(said).to_contain_text("General")
    if leaving:
        leaving.pop().continue_()
        expect(page.locator(ROW).first).to_be_visible(timeout=8000)
    else:
        page.evaluate("() => navigateToSection('rooms')")
    if where == "the list":
        page.locator(".rooms-card", has_text="Teasel deal").click()
    elif where.startswith("People"):
        _tab(page, "Channels")
    elif where == "another channel":
        page.locator(".rooms-channel-item", has_text="General").click()
    expect(page.locator(TITLE)).to_have_text("General")
    expect(page.locator(BOX)).to_have_value("the terms as agreed", timeout=8000)
    expect(page.locator(CHIP)).to_contain_text("terms.txt")
    expect(page.locator(f"{CHIP} .chat-chip-why")).to_have_text("Files of this type are not taken here.")
    assert _said(ada, room["general_id"]) == []


def test_a_message_that_fails_with_its_channel_gone_from_the_page_says_so(page: Page, people, errors):  # noqa: F811
    """Its text only: said, and Try again is there with it. Mutation: nothing said of it (send): caught."""
    ada, bob_u, room = _admin_of(people, "Ruff deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Ruff deal")
    page.locator(BOX).fill("the price is 12")
    held = _held(page, rf"/chat/conversations/{room['general_id']}/messages$", "POST")
    page.keyboard.press("Enter")
    _wait_for(page, lambda: held)
    _tab(page, "People")
    held.pop().fulfill(status=503, json={"detail": "Try again."})
    page.unroute(re.compile(rf"/chat/conversations/{room['general_id']}/messages$"))
    said = page.locator(TOAST, has_text="Your message not sent")
    expect(said).to_contain_text("General", timeout=8000)
    # The channel's messages are read again as it opens, and its rows drawn anew: a press just then would go to a row
    # that is no longer there.
    with page.expect_response(lambda r: r.request.method == "GET"
                              and f"/chat/conversations/{room['general_id']}/messages" in r.url):
        _tab(page, "Channels")
    page.wait_for_timeout(300)
    row = page.locator("#rooms-section .chat-row", has_text="the price is 12")
    expect(row).to_be_visible(timeout=8000)
    row.get_by_role("button", name="Try again").click()
    _wait_for(page, lambda: _said(ada, room["general_id"]) == [("the price is 12", [])])


def test_a_refusal_on_the_page_is_not_said_twice(page: Page, people, errors):  # noqa: F811
    """The chips say it already. Mutation: the toast in any case: caught."""
    _ada, bob_u, _room = _admin_of(people, "Whinchat deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Whinchat deal")
    _with_a_file(page, "the terms as agreed")
    _answers(page, r"/files/check$", lambda route: route.fulfill(
        status=400, json={"detail": "Files of this type are not taken here."}))
    page.keyboard.press("Enter")
    expect(page.locator(f"{CHIP} .chat-chip-why")).to_have_count(1, timeout=8000)
    page.wait_for_timeout(500)
    assert page.locator(TOAST, has_text="Files of this type").count() == 0      # looked at now: it would go by itself
    expect(page.locator(BOX)).to_have_value("the terms as agreed")


def test_what_is_written_on_after_send_stays(page: Page, people, errors):  # noqa: F811
    """The person writes on while the files are checked: the message of the press goes, the rest stays in the box.
    Mutation: the box emptied after the check (takeOut): caught."""
    ada, bob_u, room = _admin_of(people, "Smew deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Smew deal")
    _with_a_file(page, "the terms as agreed")
    held = _held(page, r"/files/check$", "POST")
    page.keyboard.press("Enter")
    _wait_for(page, lambda: held)
    page.keyboard.type(" and the next one")
    held.pop().continue_()
    _wait_for(page, lambda: _said(ada, room["general_id"]) == [("the terms as agreed", ["terms.txt"])], 20)
    expect(page.locator(BOX)).to_have_value("and the next one")
    assert _ours(errors) == []


def test_enter_again_while_the_files_are_checked_sends_once(page: Page, people, errors):  # noqa: F811
    """Mutation: a check under way not looked at (sendInChannel): caught."""
    ada, bob_u, room = _admin_of(people, "Goosander deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Goosander deal")
    _with_a_file(page, "the terms as agreed")
    held = _held(page, r"/files/check$", "POST")
    page.keyboard.press("Enter")
    _wait_for(page, lambda: held)
    page.keyboard.press("Enter")
    page.wait_for_timeout(800)
    for route in held:
        route.continue_()
    _wait_for(page, lambda: _said(ada, room["general_id"]), 20)
    page.wait_for_timeout(2500)
    assert _said(ada, room["general_id"]) == [("the terms as agreed", ["terms.txt"])]
    assert _ours(errors) == []


def test_a_message_of_the_session_before_is_not_sent(page: Page, people, errors):  # noqa: F811
    """Signed out while its files were checked, and somebody else of the room in in the same tab: nothing goes out in
    their name. More than one thing sees to it: the page is loaded anew, the answers to a session that has ended are
    dropped (apiRequest), and the message looks at the session itself (sendInChannel)."""
    ada, ada_u = people("ada")
    _bob, bob_u = people("bob")
    room = _ok(ada.post("/rooms", json={"name": "Dotterel deal"}))
    _add(ada, room, bob_u, "member")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Dotterel deal")
    _with_a_file(page, "the terms as agreed")
    held = _held(page, r"/files/check$", "POST")
    page.keyboard.press("Enter")
    _wait_for(page, lambda: held)
    _signed_out_and_in(page, ada_u)
    page.click("#nav-rooms")
    page.locator(".rooms-card", has_text="Dotterel deal").click()
    expect(page.locator(BOX)).to_be_visible(timeout=10000)
    held.pop().fulfill(status=200, json={"ok": True})
    page.wait_for_timeout(2500)
    assert page.locator(TOAST, has_text="terms.txt").count() == 0
    assert _said(ada, room["general_id"]) == []
    expect(page.locator(BOX)).to_have_value("")


# --------------------------------------------------------------------------- not sent, and tried again

AGAIN = ".chat-failed"


@pytest.mark.parametrize("deleted", ["after the message failed", "as the message goes"])
def test_a_file_deleted_before_trying_again_goes_up_once_more(page: Page, people, errors, deleted):  # noqa: F811
    """It was in the channel's files already as the message failed, and somebody deleted it there: the page still has
    the file. Mutations: a file that went up once is not looked at again (uploadIntoChannel): "Try again" never works;
    or one from this computer taken for one that is gone for good (pickedGone): each caught."""
    ada, bob_u, room = _admin_of(people, "Wren deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Wren deal")
    _with_a_file(page, "the terms as agreed")
    held = _held(page, r"/messages$", "POST")
    page.locator(BOX).press("Enter")
    _wait_for(page, lambda: held, 20)
    vault = _ok(ada.get(f"/rooms/{room['id']}/vaults"))["vaults"][0]["id"]
    item = _ok(ada.get(f"/vaults/{vault}/files"))["items"][0]
    failed = page.locator(f"#rooms-section {AGAIN}")
    if deleted == "after the message failed":
        held.pop().fulfill(status=503, json={"detail": "This is not available for the moment. Try again shortly."})
        expect(failed).to_contain_text("not available")
    assert ada.post(f"/vaults/{vault}/files/{item['id']}/delete").status_code == 200
    if held:
        held.pop().continue_()
        expect(failed).to_contain_text("No such file")
    page.unroute_all(behavior="ignoreErrors")
    failed.get_by_role("button", name="Try again").click()
    _wait_for(page, lambda: _said(ada, room["general_id"]) == [("the terms as agreed", ["terms.txt"])], 15)
    expect(failed).to_have_count(0)
    assert [i["name"] for i in _ok(ada.get(f"/vaults/{vault}/files"))["items"]] == ["terms.txt"]


def test_a_file_still_there_is_not_sent_again(page: Page, people, errors):  # noqa: F811
    """Mutation: every file goes up anew at each try (uploadIntoChannel): caught."""
    ada, bob_u, room = _admin_of(people, "Wren deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Wren deal")
    _with_a_file(page, "the terms as agreed")
    held = _held(page, r"/messages$", "POST")
    page.locator(BOX).press("Enter")
    _wait_for(page, lambda: held, 20)
    held.pop().fulfill(status=503, json={"detail": "This is not available for the moment. Try again shortly."})
    page.unroute_all(behavior="ignoreErrors")
    page.locator(f"#rooms-section {AGAIN}").get_by_role("button", name="Try again").click()
    _wait_for(page, lambda: _said(ada, room["general_id"]) == [("the terms as agreed", ["terms.txt"])], 15)
    vault = _ok(ada.get(f"/rooms/{room['id']}/vaults"))["vaults"][0]["id"]
    assert [i["name"] for i in _ok(ada.get(f"/vaults/{vault}/files"))["items"]] == ["terms.txt"]


def _picked_from_the_rooms_files(page, vault, *names):
    """The files called ``names``, added from the room's files beside the channel: from ``vault`` (its name there)."""
    page.locator('#rooms-section .chat-tool[title="Attach files"]').click()
    page.locator(".chat-menu .chat-menu-item", has_text="From the room’s files").click()
    panel = page.locator("#rooms-section .chat-vault-panel")
    panel.locator(".chat-picker-vault", has_text=vault).click()
    for name in names:
        panel.locator(".chat-vault-file", has_text=name).locator(".chat-vault-add").click()


def _picked_from_a_vault(page, vault, *names):
    """The files called ``names``, picked from ``vault`` (its name) for the message being written on the page shown."""
    page.locator('.chat-tool[title="Attach files"]:visible').click()
    page.locator(".chat-menu .chat-menu-item", has_text="From your vaults").click()
    picker = page.locator("#chat-picker-modal")
    picker.locator(".chat-picker-vault", has_text=vault).click()
    for name in names:
        picker.locator(".chat-picker-file", has_text=name).locator("input").check()
    picker.locator(".btn-primary", has_text="Attach").click()
    expect(picker).to_be_hidden()


def _wren(page, people, files):  # noqa: F811
    """Bob in a channel, with "terms.txt" of its files picked for a message, and what ``files`` says besides. Returns
    (ada, the channel, a call that has ada delete that file)."""
    ada, bob_u, room = _admin_of(people, "Wren deal")
    vault = _ok(ada.post(f"/rooms/{room['id']}/channels/{room['general_id']}/vault", json={}))
    for name in ("terms.txt", "plan.txt"):
        _ok(ada.post(f"/vaults/{vault['id']}/files", files=[("files", (name, b"words", "text/plain"))]))
    ids = {item["name"]: item["id"] for item in _ok(ada.get(f"/vaults/{vault['id']}/files"))["items"]}
    _signed_in_and_listening(page, bob_u)
    _open(page, "Wren deal")
    _picked_from_the_rooms_files(page, "Channel files",
                                 *(["terms.txt", "plan.txt"] if files == "one of two" else ["terms.txt"]))
    if files == "with one from the computer":
        page.locator("#rooms-section .chat-composer input[type=file]").set_input_files(
            {"name": "notes.txt", "mimeType": "text/plain", "buffer": b"notes"})
    expect(page.locator(CHIP)).to_have_count(1 if files == "one" else 2)
    page.locator(BOX).fill("a long letter that goes with the terms")

    def deleted():
        assert ada.post(f"/vaults/{vault['id']}/files/{ids['terms.txt']}/delete").status_code == 200
    return ada, room["general_id"], deleted


@pytest.mark.parametrize("files, left", [("one", []), ("one of two", ["plan.txt"]),
                                         ("with one from the computer", ["notes.txt"])])
def test_a_channels_file_deleted_before_it_is_sent_is_named(page: Page, people, errors, files, left):  # noqa: F811
    """Every file of the message said "No such file.", those that were there too. Now the one that is gone says so and
    what to do, and the message goes without it. Mutation: each of them marked (sendInChannel): caught."""
    ada, channel, deleted = _wren(page, people, files)
    deleted()
    page.locator(BOX).press("Enter")
    chips = page.locator(CHIP)
    expect(chips.filter(has_text="terms.txt")).to_contain_text(
        "This file is no longer there. Take it out to send your message.", timeout=15000)
    expect(chips.filter(has_text="no longer there")).to_have_count(1)
    expect(page.locator(f"#rooms-section {AGAIN}")).to_have_count(0)
    expect(page.locator(BOX)).to_have_value("a long letter that goes with the terms")
    page.locator("#rooms-section").get_by_role("button", name="Remove terms.txt").click()
    page.locator(BOX).press("Enter")
    _wait_for(page, lambda: _said(ada, channel) == [("a long letter that goes with the terms", left)], 20)


@pytest.mark.parametrize("files", ["one", "one of two", "with one from the computer"])
def test_a_channels_file_deleted_meanwhile_is_not_tried_again(page: Page, people, errors, files):  # noqa: F811
    """It was picked from the channel's files, and somebody deleted it: "Try again" was offered, and every try was
    refused. Now the message says that the file is gone, and which, and offers to copy the text and to discard it.
    Mutations: the files not looked at (pickedGone), or "Try again" offered all the same: caught."""
    ada, channel, deleted = _wren(page, people, files)
    failed = page.locator(f"#rooms-section {AGAIN}")
    held = _held(page, r"/messages$", "POST")
    page.locator(BOX).press("Enter")
    _wait_for(page, lambda: held, 20)
    held.pop().fulfill(status=503, json={"detail": "This is not available for the moment. Try again shortly."})
    page.unroute_all(behavior="ignoreErrors")
    expect(failed).to_contain_text("Try again")
    deleted()
    failed.get_by_role("button", name="Try again").click()
    what, without = (("The file of this message", "it") if files == "one" else ("A file of this message", "that file"))
    expect(failed).to_contain_text(f"{what} is no longer there. Trying again will not help: copy the text, discard "
                                   f"this message and write it again without {without}.", timeout=15000)
    assert [b.inner_text() for b in failed.get_by_role("button").all()] == ["Copy text", "Discard"]
    cards = page.locator("#rooms-section .chat-file")
    expect(cards.filter(has_text="terms.txt")).to_contain_text("No longer there")
    expect(cards.filter(has_text="No longer there")).to_have_count(1)
    expect(cards.filter(has_text="Sending")).to_have_count(0)
    assert _said(ada, channel) == []
    failed.get_by_role("button", name="Discard").click()
    expect(failed).to_have_count(0)


def test_a_message_whose_vault_is_gone_says_what_to_do(page: Page, people, errors):  # noqa: F811
    """No number of tries sends it: it says so, offers none, and gives the text to copy. Mutation: only "Try again"
    and "Discard" (notSent): caught."""
    ada, _cy, bob, first, _second = _two_chats(page, people)
    page.evaluate("""() => { window.__copied = []; Object.defineProperty(navigator, 'clipboard',
        { configurable: true, value: { writeText: async (t) => { window.__copied.push(t); } } }); }""")
    vault = _ok(bob.post("/vaults", json={"name": "Contracts"}))["id"]
    _ok(bob.post(f"/vaults/{vault}/files", files=[("files", ("terms.txt", b"terms", "text/plain"))]))
    _picked_from_a_vault(page, "Contracts", "terms.txt")
    box = page.locator(CHATS_BOX)
    box.fill("a long letter that goes with the terms")
    assert bob.post(f"/vaults/{vault}/delete").status_code == 200
    box.press("Enter")
    failed = page.locator(f".chat-main {AGAIN}")
    expect(failed).to_contain_text("The vault this message’s files are in is no longer there. Trying again will not "
                                   "help: copy the text, discard this message and write it again without them.",
                                   timeout=8000)
    expect(failed.get_by_role("button", name="Try again")).to_have_count(0)
    failed.get_by_role("button", name="Copy text").press("Enter")
    _wait_for(page, lambda: page.evaluate("() => window.__copied") == ["a long letter that goes with the terms"])
    failed.get_by_role("button", name="Discard").click()
    expect(failed).to_have_count(0)
    box.fill("a long letter without them")
    box.press("Enter")
    _wait_for(page, lambda: _said(ada, first)[-1:] == [("a long letter without them", [])])
