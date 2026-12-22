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
    """Mutation: the draft not kept as the view goes (destroy, show), or not put back (show): caught."""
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
    row = page.locator("#rooms-section .chat-row", has_text="the price is 12")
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
    page.locator(".chat-main .chat-row", has_text="the price is 12").click(button="right")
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
    _tab(page, "Channels")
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
