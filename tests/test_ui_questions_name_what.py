"""UI: a question says what it is about, and its answer acts on what was seen (static/js/chat.js, static/js/rooms.js).

  * every question of the Chats page names its chat, group or person: another chat may stand behind it by the time it is
    answered;
  * "Delete chat for me" clears what was on the page as the question was asked, never a message that came meanwhile;
  * a room or a channel somebody renames while a question about it stands: asked again under the new name; and Enter in
    a rename that changed nothing renames nothing;
  * the warning about an overseer from outside goes by whom the room lets in at the press;
  * the table of every room: read again at a press in it and when its reader comes back; the search for whom to hand a
    room to shows the answer to what is in the field;
  * a long name of one word stays inside its question on a phone.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from test_ui_half_written_message import _pick, _said, _two_chats
from test_ui_room_changes import _open, _ours
from test_ui_room_own_page import NAME, ROW, _admin_of, _answers, _tab, _wait_for
from test_ui_rooms import (_channel, _channel_bar_button, _domain, _ok, _signed_in_and_listening, _write, errors,
                           people)  # noqa: F401 -- two are fixtures

pytestmark = pytest.mark.ui

ASK = "#confirm-modal"
ASKED = "#confirm-modal-message"
TITLE = "#confirm-modal-title"
YES = "#confirm-modal-confirm-btn"
TOAST = "#toast-container .toast"


# --------------------------------------------------------------------------- the Chats page

def _team(page, people, title="Alpha team"):
    """Bob, signed in on the Chats page with his own group open, in which Ada and Cy are; and a second one, Ada's."""
    ada, ada_u = people("ada")
    _cy, cy_u = people("cy")
    bob, bob_u = people("bob")
    team = _ok(bob.post("/chat/conversations", json={"title": title, "people": [ada_u["id"], cy_u["id"]]}))
    other = _ok(ada.post("/chat/conversations", json={"title": "Beta team", "people": [bob_u["id"], cy_u["id"]]}))
    team, other = team["conversation"]["id"], other["conversation"]["id"]
    _write(ada, team, "hello alpha")
    _write(ada, other, "hello beta")
    _signed_in_and_listening(page, bob_u)
    page.click("#nav-chats")
    page.locator(f'.chat-item[data-conversation-id="{team}"]').click()
    expect(page.locator(".chat-main .chat-text", has_text="hello alpha")).to_be_visible(timeout=8000)
    return ada, bob, ada_u, team, other


def _more(page, label):
    page.locator("#chat-main-head").get_by_role("button", name="More options").click()
    page.locator(".chat-menu .chat-menu-item", has_text=label).click()


def test_each_question_about_a_group_names_it(page: Page, people, errors):  # noqa: F811
    """Mutation: the name taken out of any one of them: caught."""
    _ada, _bob, ada_u, _team_id, _other = _team(page, people)
    for label, title in (("Rename group", 'Rename "Alpha team"'), ("Leave group", 'Leave "Alpha team"?'),
                         ("Delete chat for me", 'Delete "Alpha team" for you?')):
        _more(page, label)
        expect(page.locator(TITLE)).to_have_text(title)
        page.keyboard.press("Escape")
        expect(page.locator(ASK)).to_be_hidden()
    _more(page, "Add people")
    expect(page.locator(".modal.active").last).to_contain_text('Add people to "Alpha team"')
    page.keyboard.press("Escape")
    _more(page, "People in this group")
    page.get_by_role("button", name=f"Remove {ada_u['_username']}").click()
    expect(page.locator(TITLE)).to_have_text(f'Remove {ada_u["_username"]} from "Alpha team"?')
    page.keyboard.press("Escape")
    assert errors == []


def test_a_question_about_a_message_names_it_and_its_chat(page: Page, people, errors):  # noqa: F811
    """One of somebody else's, one of the person's own, and a long one by how it begins. Mutation: the name of the
    chat, or of the message, taken out: caught."""
    ada, ada_u = people("ada")
    _ada, _cy, bob, first, _second = _two_chats(page, people, ada)
    whose = f"your chat with {ada_u['_username']}"
    long = "the price we spoke about is 12 for each of the forty boxes, and the papers come on Monday"
    _write(bob, first, long)

    def ask(text):
        row = page.locator(".chat-main .chat-row", has_text=text)
        expect(row).to_be_visible(timeout=8000)
        row.click(button="right")
        page.locator(".chat-menu .chat-menu-item", has_text="Delete").click()
    ask("hello bob")
    expect(page.locator(TITLE)).to_have_text("Delete this message for you?")
    expect(page.locator(ASKED)).to_contain_text(f'"hello bob", in {whose}: removed from your view of it.')
    page.keyboard.press("Escape")
    ask("the price we spoke about")
    dialog = page.locator(".chat-delete-modal")
    expect(dialog.locator(".chat-delete-which")).to_have_text(f'"{long[:60].rstrip()}…", in {whose}')
    page.keyboard.press("Escape")
    expect(dialog).to_have_count(0)
    _more(page, "Delete chat for me")
    expect(page.locator(TITLE)).to_have_text(f"Delete {whose} for you?")
    expect(page.locator(ASKED)).to_contain_text(f"{ada_u['_username']} keeps the chat as it is")


def test_another_chat_behind_a_question_changes_nothing_of_it(page: Page, people, errors):  # noqa: F811
    """A line about the second group is pressed while the question about the first one stands: it still says which one
    it is about, and acts on that one. Mutation: the group's name not in the question: caught."""
    ada, bob, _ada_u, team, other = _team(page, people)
    _more(page, "Leave group")
    _write(ada, other, "look here")
    line = page.locator("#toast-container .toast-news")
    expect(line).to_be_visible(timeout=8000)
    line.locator(".toast-open").click()
    expect(page.locator("#chat-main-head")).to_contain_text("Beta team", timeout=8000)
    expect(page.locator(TITLE)).to_have_text('Leave "Alpha team"?')
    page.click(YES)
    _wait_for(page, lambda: [c["id"] for c in _ok(bob.get("/chat/conversations"))["conversations"]] == [other])
    expect(page.locator("#chat-main-head")).to_contain_text("Beta team")


def test_enter_in_a_groups_rename_that_changed_nothing_renames_nothing(page: Page, people, errors):  # noqa: F811
    """Somebody else renamed it while the question stood. It was so before the questions named their group, and stays
    so. Mutation: compared with the name it has by then (renameGroup): caught."""
    _ada, bob, _ada_u, team, _other = _team(page, people)
    _more(page, "Rename group")
    expect(page.locator("#confirm-modal-input")).to_have_value("Alpha team")
    _ok(bob.patch(f"/chat/conversations/{team}", json={"title": "Gamma team"}))              # on their phone
    expect(page.locator("#chat-main-head")).to_contain_text("Gamma team", timeout=8000)
    page.keyboard.press("Enter")
    expect(page.locator(ASK)).to_be_hidden()
    page.wait_for_timeout(1000)
    assert _ok(bob.get(f"/chat/conversations/{team}"))["conversation"]["title"] == "Gamma team"


def test_deleting_a_chat_for_oneself_leaves_what_came_meanwhile(page: Page, people, errors):  # noqa: F811
    """Ada writes while Bob reads the question: he has not seen it, so it stays, unread, and so does the chat.
    Mutations: the page sends no number, or the last one at the answer (clearForMe), and the server clears up to its
    last message all the same (clear_for_me): each caught."""
    ada, _cy, bob, first, _second = _two_chats(page, people)
    _more(page, "Delete chat for me")
    expect(page.locator(ASK)).to_be_visible()
    _write(ada, first, "the new price is 9")
    expect(page.locator(".chat-main .chat-text", has_text="the new price is 9")).to_be_visible(timeout=8000)
    page.click(YES)
    _wait_for(page, lambda: _said(bob, first) == [("the new price is 9", [])])
    item = page.locator(f'.chat-item[data-conversation-id="{first}"]')
    expect(item).to_contain_text("the new price is 9", timeout=8000)
    item.click()
    expect(page.locator(".chat-main .chat-text")).to_have_text(["the new price is 9"], timeout=8000)
    assert [t for t, _f in _said(ada, first)] == ["hello bob", "the new price is 9"]
    assert errors == []


# --------------------------------------------------------------------------- rooms

def test_a_long_name_of_one_word_stays_inside_its_question(page: Page, people, errors):  # noqa: F811
    """In its text and in its title, at 360 pixels. Mutation: the words not broken (components.css): caught."""
    page.set_viewport_size({"width": 360, "height": 780})
    ada, bob_u, room = _admin_of(people, "2026_Falcon_SharePurchaseAgreement_Negotiation_Final_v3")
    _channel(ada, room["id"], "Vertragsverhandlungsunterlagen_Entwurf_Nr_12", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    page.evaluate("() => navigateToSection('rooms')")
    page.locator(".rooms-card").first.click()
    page.locator(".rooms-channel-item", has_text="Vertrag").click()
    for button in ("Delete", "Rename"):
        _channel_bar_button(page, button).click()
        expect(page.locator(ASK)).to_be_visible()
        page.wait_for_timeout(300)
        assert page.evaluate(OUT) == [], button
        page.keyboard.press("Escape")
        expect(page.locator(ASK)).to_be_hidden()
