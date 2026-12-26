"""UI: a press counts although the list it is in was to be drawn anew at that moment (static/js/follow.js, hold).

A press is a click only where it ends on the element it began on. A message that arrived between the button going down
and coming up drew the list anew, and "Try again" did nothing. What comes meanwhile is now drawn as the press ends.
The same for a menu that is open: it stays until the person is done with it.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from _call_keyed import V1, key_of
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_group_calls import TAB_A, TAB_B, _start_call, group_calls_on  # noqa: F401 -- and group calls, besides
from test_ui_half_written_message import (AGAIN, BOX, CHATS_BOX, TERMS, _said, _two_chats)
from test_ui_room_changes import _open, _ours
from test_ui_room_own_page import _admin_of, _held, _wait_for
from test_ui_rooms import _ok, _signed_in_and_listening, _write, errors, people  # noqa: F401 -- two are fixtures

pytestmark = pytest.mark.ui


def _down(page: Page, control, by="mouse"):
    """The press begins: the button (or the space bar) goes down on ``control`` and stays down."""
    if by == "space":
        control.focus()
        page.keyboard.down(" ")
        return
    control.scroll_into_view_if_needed()
    box = control.bounding_box()
    page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    page.mouse.down()


def _up(page: Page, by="mouse"):
    page.keyboard.up(" ") if by == "space" else page.mouse.up()


def _arrives(page: Page, who, conversation, text):
    """``who`` says ``text``, and the page has read it."""
    with page.expect_response(re.compile(rf"/chat/conversations/{conversation}/messages\?.*after=")):
        _write(who, conversation, text)
    page.wait_for_timeout(300)


def _not_sent(page: Page, box, text):
    """``text`` sent and refused: its bubble offers to try again."""
    held = _held(page, r"/messages$", "POST")
    page.locator(box).fill(text)
    page.locator(box).press("Enter")
    _wait_for(page, lambda: held)
    held.pop().fulfill(status=503, json={"detail": "This is not available for the moment. Try again shortly."})
    page.unroute_all(behavior="ignoreErrors")
    failed = page.locator(AGAIN)
    expect(failed).to_contain_text("Try again")
    return failed


@pytest.mark.parametrize("by", ["mouse", "space"])
@pytest.mark.parametrize("where", ["rooms", "chats"])
def test_try_again_counts_as_a_message_arrives(page: Page, people, errors, where, by):  # noqa: F811
    """Mutations: the conversation drawn without asking (ConversationView.render), or what was held back never drawn
    (pressOver): caught."""
    if where == "rooms":
        ada, bob_u, room = _admin_of(people, "Wren deal")
        cid = room["general_id"]
        _signed_in_and_listening(page, bob_u)
        _open(page, "Wren deal")
    else:
        ada, _cy, _bob, cid, _second = _two_chats(page, people)
    failed = _not_sent(page, BOX if where == "rooms" else CHATS_BOX, "the terms as agreed")
    news = page.locator(".chat-text", has_text="news from ada")
    _down(page, failed.get_by_role("button", name="Try again"), by)
    _arrives(page, ada, cid, "news from ada")
    expect(news).to_have_count(0)
    _up(page, by)
    _wait_for(page, lambda: _said(ada, cid)[-1:] == [("the terms as agreed", [])])
    expect(news).to_be_visible()
    expect(failed).to_have_count(0)


def test_a_press_thought_better_of_lets_the_list_be_drawn(page: Page, people, errors):  # noqa: F811
    """The pointer goes elsewhere and the button comes up there, or the space bar once another field has the keyboard:
    nothing is tried again, and what came is shown at once. One that never ends holds nothing back for longer than a
    few seconds. Mutations: only a click ends a press (pressLifted; a mouse gives one to what holds both places, a key
    none), or nothing ends one whose end never comes (PRESS_AT_MOST_MS): caught."""
    ada, bob_u, room = _admin_of(people, "Wren deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Wren deal")
    failed = _not_sent(page, BOX, "the terms as agreed")
    again = failed.get_by_role("button", name="Try again")
    for by in ("mouse", "space"):
        news = page.locator(".chat-text", has_text=f"news by the {by}")
        _down(page, again, by)
        _arrives(page, ada, room["general_id"], f"news by the {by}")
        expect(news).to_have_count(0)
        if by == "mouse":
            title = page.locator(".rooms-channel-title").bounding_box()
            page.mouse.move(title["x"] + 4, title["y"] + 4)
        else:
            page.locator(BOX).focus()
        _up(page, by)
        expect(news).to_be_visible(timeout=1500)
    _down(page, again)
    _arrives(page, ada, room["general_id"], "second news")
    expect(page.locator(".chat-text", has_text="second news")).to_have_count(0)
    expect(page.locator(".chat-text", has_text="second news")).to_be_visible(timeout=6000)
    _up(page)
    assert ("the terms as agreed", []) not in _said(ada, room["general_id"])


@pytest.mark.parametrize("of", ["the message box", "a message"])
def test_an_open_menu_stays_as_a_message_arrives(page: Page, people, errors, of):  # noqa: F811
    """The list scrolls to what arrived, and the menu went away under the pointer. It goes as the person scrolls, or
    another conversation is shown. Mutations: any scrolling closes it, the person's does not (popMenu), or the chat
    changes under it (ConversationView.show): caught."""
    ada, _cy, _bob, cid, second = _two_chats(page, people)
    _write(ada, cid, "\n".join(f"line {n}" for n in range(60)))      # more than the page holds: the list scrolls
    _write(ada, cid, "what do you say?")
    expect(page.locator(".chat-main .chat-row", has_text="what do you say?")).to_be_in_viewport(timeout=8000)
    entry = page.locator(".chat-menu .chat-menu-item", has_text="Reply" if of == "a message" else "From your vaults")

    def opened():
        if of == "a message":
            page.locator(".chat-main .chat-row").last.click(button="right")
        else:
            page.locator('.chat-main .chat-tool[title="Attach files"]').click()
        expect(entry).to_be_visible()
    opened()
    _arrives(page, ada, cid, "news from ada")
    expect(page.locator(".chat-main .chat-row", has_text="news from ada")).to_be_in_viewport()
    entry.click(timeout=3000)
    if of == "a message":
        expect(page.locator(".chat-main .chat-composer")).to_contain_text("what do you say?")
        page.locator(CHATS_BOX).press("Escape")
    else:
        expect(page.locator("#chat-picker-modal")).to_be_visible()
        page.keyboard.press("Escape")
        expect(page.locator("#chat-picker-modal")).to_be_hidden()
    opened()
    box = page.locator(".chat-main .chat-scroll").bounding_box()
    page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    page.mouse.wheel(0, -200)
    expect(entry).to_have_count(0)
    page.wait_for_timeout(500)
    opened()
    page.evaluate("(id) => window.Chat.openConversation(id)", second)
    expect(entry).to_have_count(0, timeout=8000)
    assert _ours(errors) == []


def test_a_chat_pressed_in_the_list_opens_as_the_list_changes(page: Page, people, errors):  # noqa: F811
    """A message puts another chat first in the list as the press is under way: the chat pressed is the one that
    opens. Mutation: the list drawn without asking (renderList): caught."""
    ada, cy, _bob, first, second = _two_chats(page, people)
    _write(ada, first, "the first is on top")
    top = page.locator("#chat-list .chat-item").first
    expect(top).to_have_attribute("data-conversation-id", first, timeout=8000)
    _down(page, page.locator(f'.chat-item[data-conversation-id="{second}"]'))
    _write(cy, second, "news from cy")
    page.wait_for_timeout(1500)
    expect(top).to_have_attribute("data-conversation-id", first)
    _up(page)
    expect(page.locator(".chat-main .chat-text", has_text="news from cy")).to_be_visible(timeout=8000)
    expect(top).to_have_attribute("data-conversation-id", second, timeout=8000)


def test_a_file_taken_out_as_another_is_there_is_the_one_pressed(page: Page, people, errors):  # noqa: F811
    """Mutations: the files over the message box drawn without asking (renderChips), or the file taken out by its
    place in the row: caught."""
    ada, _cy, _bob, first, _second = _two_chats(page, people)
    pick = page.locator(".chat-main .chat-composer input[type=file]")
    chips = page.locator(".chat-main .chat-chip")
    pick.set_input_files(TERMS)
    expect(chips).to_have_count(1)
    expect(chips).not_to_have_class(re.compile(r"is-uploading"), timeout=15000)
    held = _held(page, r"/vaults/[0-9a-f-]{36}/uploads$", "POST")
    pick.set_input_files({"name": "plan.txt", "mimeType": "text/plain", "buffer": b"the plan"})
    expect(chips).to_have_count(2)
    _wait_for(page, lambda: held)
    _down(page, page.get_by_role("button", name="Remove terms.txt"))
    held.pop().continue_()
    page.unroute_all(behavior="ignoreErrors")
    page.wait_for_timeout(1500)
    expect(chips.nth(1)).to_have_class(re.compile(r"is-uploading"))                    # as it was drawn
    _up(page)
    expect(chips).to_have_count(1)
    expect(chips).to_contain_text("plan.txt")
    expect(chips).not_to_have_class(re.compile(r"is-uploading"), timeout=15000)
    page.locator(CHATS_BOX).fill("here it is")
    page.locator(CHATS_BOX).press("Enter")
    _wait_for(page, lambda: _said(ada, first)[-1:] == [("here it is", ["plan.txt"])], 15)


def test_the_card_of_a_group_call_is_put_away_as_someone_joins(page: Page, people, errors):  # noqa: F811
    """Mutation: the card over the conversation drawn without asking (renderBar): caught."""
    ada, _ada_u = people("ada")
    cy, cy_u = people("cy")
    _bob, bob_u = people("bob")
    cid = _ok(ada.post("/chat/conversations", json={"people": [bob_u["id"], cy_u["id"]],
                                                    "title": "The deal"}))["conversation"]["id"]
    _write(ada, cid, "shall we talk?")
    call = _ok(_start_call(ada, cid, device=TAB_A))["call"]["id"]
    _signed_in_and_listening(page, bob_u)
    page.click("#nav-chats")
    page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
    card = page.locator(".chat-main .group-call-card")
    expect(card).to_contain_text("1 of 6", timeout=8000)
    _down(page, card.get_by_role("button", name="Put away the call card"))
    with page.expect_response(re.compile(r"/group-call$")):
        _ok(cy.post(f"/chat/group-calls/{call}/join", json={"device": TAB_B, "media": V1, "key": key_of(TAB_B)}))
    page.wait_for_timeout(300)
    expect(card).to_contain_text("1 of 6")
    _up(page)
    expect(card).to_have_count(0)
    expect(page.locator(".chat-main .group-call-quiet")).to_contain_text("2 in it")
    for c, tab in ((ada, TAB_A), (cy, TAB_B)):
        c.post(f"/chat/group-calls/{call}/leave", json={"device": tab})
