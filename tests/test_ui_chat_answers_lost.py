"""UI: a list of conversations, or a conversation, whose first answer was lost says so (static/js/chat.js).

The list stood there as if there were no conversations, and a chat or a channel as if nothing had been said in it.
Each now says that it could not be read and offers to try again, and reads it by itself once the connection stands.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from test_ui_half_written_message import BOX, CHATS_BOX, _said, _with_a_file
from test_ui_room_changes import _open
from test_ui_room_own_page import _admin_of, _held, _wait_for
from test_ui_rooms import (_login, _ok, _signed_in_and_listening, _write,
                           errors, people)  # noqa: F401 -- two are fixtures

pytestmark = pytest.mark.ui

LIST = re.compile(r"/chat/conversations$")
MESSAGES = re.compile(r"/chat/conversations/[0-9a-f-]{36}/messages\?")
NO_LIST = "Your chats could not be loaded."
NO_MESSAGES = "The messages could not be loaded."


def _lost(page: Page, pattern, how="gone"):
    """The answers to what is read at ``pattern`` do not come (``gone``), or the server has none to give."""
    asked = []

    def answer(route):
        if route.request.method != "GET":
            return route.fallback()
        asked.append(route.request.url)
        return route.abort() if how == "gone" else route.fulfill(status=int(how), json={"detail": "Try later."})
    page.route(pattern, answer)
    return asked


def _back(page: Page, pattern):
    page.unroute(pattern)
    page.wait_for_timeout(100)


def _chat(page: Page, people, texts=("hello bob",)):  # noqa: F811
    """Bob on the Chats page, with one chat, in which Ada said ``texts``: (ada, the chat)."""
    ada, _ = people("ada")
    _bob, bob_u = people("bob")
    cid = _ok(ada.post("/chat/conversations", json={"people": [bob_u["id"]]}))["conversation"]["id"]
    for text in texts:
        _write(ada, cid, text)
    return ada, bob_u, cid


@pytest.mark.parametrize("how", ["gone", "503"])
def test_a_list_that_could_not_be_read_says_so(page: Page, people, errors, how):  # noqa: F811
    """Mutations: the lost answer not kept (loadConversations), or the focus let go as the button is drawn anew
    (renderList): caught."""
    _ada, bob_u, _cid = _chat(page, people)
    asked = _lost(page, LIST, how)
    page.add_init_script("window.__none = false; new MutationObserver(() => { window.__none = window.__none ||"
                         " /No conversations yet/.test((document.getElementById('chat-list') || {}).textContent); })"
                         ".observe(document, { subtree: true, childList: true });")
    _login_there(page, bob_u)
    note = page.locator("#chat-list [role=alert]")
    expect(note).to_contain_text(NO_LIST, timeout=10000)
    again = note.get_by_role("button", name="Try again")
    before = len(asked)
    again.focus()
    page.keyboard.press("Enter")                             # lost once more: it says so again, where the person is
    _wait_for(page, lambda: len(asked) > before)
    expect(again).to_have_text("Try again")
    expect(again).to_be_focused()
    _back(page, LIST)
    page.keyboard.press("Enter")
    item = page.locator("#chat-list .chat-item")
    expect(item).to_have_count(1, timeout=8000)
    expect(item).to_contain_text("hello bob")
    expect(item).to_be_focused()
    expect(note).to_have_count(0)
    assert page.evaluate("() => window.__none") is False


def _login_there(page: Page, user):
    _login(page, user["_username"], user["_password"])
    expect(page.locator("#nav-chats")).to_be_visible(timeout=10000)
    page.click("#nav-chats")


def test_a_list_that_takes_a_while_is_not_shown_as_an_empty_one(page: Page, people, errors):  # noqa: F811
    """Searched while its answer is on its way, it said that there were no conversations. Mutation: that it was asked
    for not looked at (renderList): caught."""
    _ada, bob_u, _cid = _chat(page, people)
    held = _held(page, LIST.pattern)
    _login_there(page, bob_u)
    _wait_for(page, lambda: held)
    search = page.locator("#chats-section .chat-search")
    search.fill("hello")
    search.fill("")
    rows = page.locator("#chat-list")
    expect(rows.locator(".chat-list-empty")).to_have_text("Loading\u2026")
    while held:
        held.pop().continue_()
    page.unroute_all(behavior="ignoreErrors")
    expect(rows.locator(".chat-item")).to_have_count(1, timeout=8000)
    expect(rows).not_to_contain_text("Loading")


def test_a_list_is_read_by_itself_once_the_connection_stands(page: Page, people, errors):  # noqa: F811
    """And what a link asked for is opened with it. Mutation: the list read alone (catchUpThreads): caught."""
    _ada, bob_u, cid = _chat(page, people)
    _login(page, bob_u["_username"], bob_u["_password"])
    expect(page.locator("#nav-chats")).to_be_visible(timeout=10000)
    _lost(page, LIST)
    page.goto(f"/?loaded#chat={cid}")          # loaded on the link: an open page would have taken it already
    expect(page.locator("#chat-list")).to_contain_text(NO_LIST, timeout=15000)
    _back(page, LIST)
    page.evaluate("() => window.dispatchEvent(new Event('dockvault:catch-up'))")
    expect(page.locator("#chat-list .chat-item")).to_contain_text("hello bob", timeout=8000)
    expect(page.locator("#chat-list")).not_to_contain_text(NO_LIST)
    expect(page.locator(".chat-main .chat-text", has_text="hello bob")).to_be_visible(timeout=8000)


@pytest.mark.parametrize("how", ["gone", "503"])
@pytest.mark.parametrize("where", ["chats", "rooms"])
def test_a_conversation_that_could_not_be_read_says_so(page: Page, people, errors, where, how):  # noqa: F811
    """What came in it stays unread until it is read: nobody has seen it. Mutations: the lost answer not kept
    (loadThread), nothing said of it (ConversationView.render), or the chat counted as read (readIn): caught."""
    if where == "chats":
        ada, bob_u, cid = _chat(page, people, ("one", "two"))
        _signed_in_and_listening(page, bob_u)
        page.click("#nav-chats")
        asked = _lost(page, MESSAGES, how)
        page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
        place, box = page.locator(".chat-main .chat-scroll"), CHATS_BOX
    else:
        ada, bob_u, room = _admin_of(people, "Heron deal")
        cid = room["general_id"]
        _write(ada, cid, "one")
        _write(ada, cid, "two")
        _signed_in_and_listening(page, bob_u)
        asked = _lost(page, MESSAGES, how)
        _open(page, "Heron deal")
        place, box = page.locator("#rooms-section .chat-scroll"), BOX
    note = place.locator("[role=alert]")
    expect(note).to_contain_text(NO_MESSAGES, timeout=8000)
    expect(place.locator("[aria-busy=true]")).to_have_count(0)
    if where == "chats":
        expect(page.locator(".chat-item .chat-item-count")).to_have_text("2")
    before = len(asked)
    note.get_by_role("button", name="Try again").press("Enter")
    _wait_for(page, lambda: len(asked) > before)
    expect(note).to_contain_text(NO_MESSAGES, timeout=8000)
    expect(note.get_by_role("button", name="Try again")).to_be_focused()
    _back(page, MESSAGES)
    note.get_by_role("button", name="Try again").press("Enter")
    expect(place.locator(".chat-text")).to_have_text(["one", "two"], timeout=8000)
    expect(note).to_have_count(0)
    if where == "chats":
        expect(page.locator(".chat-item .chat-item-count")).to_have_count(0, timeout=8000)
    page.locator(box).fill("three")
    page.locator(box).press("Enter")
    _wait_for(page, lambda: _said(ada, cid)[-1:] == [("three", [])])


@pytest.mark.parametrize("where", ["chats", "rooms"])
def test_what_is_still_on_its_way_stays_unread(page: Page, people, errors, where):  # noqa: F811
    """The conversation was opened and its messages took a while: the number beside it went at once, and stayed away
    when they never came. Mutations: a chat (setConversations, markRead) or a channel (rooms.js counted) read as soon
    as it is open: caught."""
    if where == "chats":
        ada, bob_u, cid = _chat(page, people, ("one", "two"))
        number = page.locator(f'.chat-item[data-conversation-id="{cid}"] .chat-item-count')
        place = page.locator(".chat-main .chat-scroll")
    else:
        ada, bob_u, room = _admin_of(people, "Heron deal")
        cid = room["general_id"]
        _write(ada, cid, "one")
        _write(ada, cid, "two")
        number = page.locator(f'.rooms-channel-item[data-channel="{cid}"] .rooms-badge')
        place = page.locator("#rooms-section .chat-scroll")
    _signed_in_and_listening(page, bob_u)
    held = _held(page, MESSAGES)
    if where == "chats":
        page.click("#nav-chats")
        page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
    else:
        _open(page, "Heron deal")
    _wait_for(page, lambda: held)
    expect(number).to_have_text("2", timeout=8000)
    _write(ada, cid, "three")                                # the numbers are read again meanwhile
    expect(number).to_have_text("3", timeout=8000)
    page.evaluate("() => window.dispatchEvent(new Event('focus'))")          # as on coming back to the window
    page.wait_for_timeout(300)
    expect(number).to_have_text("3")
    held.pop(0).abort()
    note = place.locator("[role=alert]")
    expect(note).to_contain_text(NO_MESSAGES, timeout=8000)
    expect(number).to_have_text("3")
    _back(page, MESSAGES)
    note.get_by_role("button", name="Try again").click()
    expect(place.locator(".chat-text")).to_have_text(["one", "two", "three"], timeout=8000)
    expect(number).to_have_count(0, timeout=8000)


def test_a_conversation_is_read_by_itself_once_the_connection_stands(page: Page, people, errors):  # noqa: F811
    """Mutation: the conversations read again are those read before alone (catchUpThreads): caught."""
    _ada, bob_u, cid = _chat(page, people)
    _signed_in_and_listening(page, bob_u)
    page.click("#nav-chats")
    _lost(page, MESSAGES)
    page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
    expect(page.locator(".chat-main .chat-scroll")).to_contain_text(NO_MESSAGES, timeout=8000)
    _back(page, MESSAGES)
    page.evaluate("() => window.dispatchEvent(new Event('dockvault:catch-up'))")
    expect(page.locator(".chat-main .chat-text")).to_have_text(["hello bob"], timeout=8000)
    expect(page.locator(".chat-main .chat-scroll")).not_to_contain_text(NO_MESSAGES)


@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("where", ["chats", "rooms", "a file in a room"])
def test_what_is_sent_while_the_vault_is_away_says_so_and_goes_out_again(page: Page, people, errors,  # noqa: F811
                                                                         where, skin):
    """The vault is being updated, or the network is gone. The message stands there with why, in words a person knows,
    and goes out once by "Try again"; a change of a message says the same. It said the browser's own "Failed to
    fetch". Mutations: that shown, or "Resume" named on a message's file, which has "Try again": caught."""
    page.add_init_script(f"localStorage.setItem('ui', '{skin}')")
    in_chats, with_file = where == "chats", where == "a file in a room"
    if in_chats:
        ada, bob_u, cid = _chat(page, people, ())
        _signed_in_and_listening(page, bob_u)
        page.click("#nav-chats")
        page.locator(f'.chat-item[data-conversation-id="{cid}"]').click()
    else:
        ada, bob_u, room = _admin_of(people, "Plover deal")
        cid = room["general_id"]
        _signed_in_and_listening(page, bob_u)
        _open(page, "Plover deal")
    at, box = ("#chats-section .chat-main", CHATS_BOX) if in_chats else ("#rooms-section", BOX)
    away = re.compile(r"/vaults/[0-9a-f-]{36}/uploads$" if with_file
                      else r"/chat/(conversations|messages)/[0-9a-f-]{36}")
    page.route(away, lambda route: route.fallback() if route.request.method == "GET" else route.abort())
    if with_file:
        _with_a_file(page, "are you there")
    else:
        page.locator(box).fill("are you there")
    page.locator(box).press("Enter")
    row = page.locator(f"{at} .chat-row", has_text="are you there")
    said = row.locator(".chat-failed")
    expect(said.locator("span").first).to_have_text("The vault could not be reached.", timeout=15000)
    expect(row).not_to_contain_text("Resume")
    assert _said(ada, cid) == []
    _back(page, away)
    said.get_by_role("button", name="Try again").press("Enter")
    expect(page.locator(f"{at} .chat-row[data-message-id]", has_text="are you there")).to_have_count(1, timeout=15000)
    assert _said(ada, cid) == [("are you there", ["terms.txt"] if with_file else [])]
    if with_file:
        return
    page.route(away, lambda route: route.abort() if route.request.method == "PATCH" else route.fallback())
    page.locator(box).press("ArrowUp")
    page.locator(box).fill("are you there now")
    page.locator(box).press("Enter")
    toast = page.locator("#toast-container .toast", has_text="could not be reached")
    expect(toast).to_have_text(re.compile(r"The vault could not be reached\."), timeout=8000)
    assert _said(ada, cid) == [("are you there", [])]
