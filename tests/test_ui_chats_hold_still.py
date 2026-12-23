"""UI: the list of chats, the files of a message and a room's channel hold still under the person's hands
(static/js/chat.js, static/js/rooms.js).

  * an invitation that did not change stays in the page when another chat gets a message: the keyboard on it, or a
    press under way, is not lost;
  * a screen reader is told of a list of conversations with nothing in it but conversations;
  * a list of chats that never came says so, and Try again brings it;
  * Remove on a file of the message being written keeps the keyboard while another file's upload ends;
  * the buttons over a channel's conversation do not move once they are there, and Leave is offered only where the
    server takes it;
  * half a date typed in a room's Settings stays when another field is saved.
"""
import re

import pytest
from playwright.sync_api import Page, expect

from test_ui_room_own_page import _admin_of, _answers, _held, _tab, _wait_for
from test_ui_room_changes import _open, _ours
from test_ui_rooms import (_channel, _channel_bar_button, _domain, _login, _ok, _pair, _signed_in_and_listening,
                           _write, errors, people)  # noqa: F401 -- two are fixtures

pytestmark = pytest.mark.ui

INVITATION = "#chat-list .chat-invitation"
ACTIVE = """() => { const a = document.activeElement; const i = a.closest('.chat-invitation, .chat-chip');
    return [a.getAttribute('aria-label') || a.textContent.trim(), i ? i.firstElementChild.textContent.trim() : '']; }"""
SENDS = "#chats-section .chat-main .chat-composer"


def _asked_into(page, people, *titles):  # noqa: F811
    """Bob on the Chats page: in a chat with Cy, and asked into Ada's group chats ``titles``."""
    ada, _ = people("ada")
    cy, _ = people("cy")
    bob, bob_u = people("bob")
    _ok(bob.put("/account/privacy", json={"group_addable_by": "nobody"}))
    groups = [_ok(ada.post("/chat/conversations", json={"title": title, "people": [bob_u["id"]]}))["conversation"]["id"]
              for title in titles]
    chat = _ok(cy.post("/chat/conversations", json={"people": [bob_u["id"]]}))["conversation"]["id"]
    _write(cy, chat, "hello bob")
    _signed_in_and_listening(page, bob_u)
    page.click("#nav-chats")
    expect(page.locator(INVITATION)).to_have_count(len(titles), timeout=10000)
    page.wait_for_timeout(1000)
    return ada, cy, bob, chat, groups


def _button(page, title, name):
    return page.locator(INVITATION, has_text=title).get_by_role("button", name=name)


def test_a_message_in_another_chat_leaves_an_invitation_where_it_is(page: Page, people, errors):  # noqa: F811
    """The keyboard stays on Decline, and a press on Join that a message comes into still counts. Mutation: the
    invitations drawn anew with the list (drawInvitations): caught."""
    ada, cy, bob, chat, groups = _asked_into(page, people, "Launch", "Harbour")
    preview = page.locator(f'.chat-item[data-conversation-id="{chat}"] .chat-item-preview')
    _button(page, "Harbour", "Decline").focus()
    _write(cy, chat, "one more thing")
    expect(preview).to_have_text("one more thing", timeout=8000)
    page.wait_for_timeout(600)
    assert page.evaluate(ACTIVE) == ["Decline", "Harbour"]
    box = _button(page, "Launch", "Join").bounding_box()
    page.mouse.move(box["x"] + 9, box["y"] + 9)
    page.mouse.down()
    with page.expect_response(re.compile(r"/chat/conversations$")):         # the list is drawn as the press ends
        _write(cy, chat, "and another")
    page.wait_for_timeout(600)
    page.mouse.up()
    expect(page.locator(INVITATION)).to_have_count(1, timeout=8000)
    expect(preview).to_have_text("and another")
    assert [i["title"] for i in _ok(bob.get("/chat/conversations"))["invitations"]] == ["Harbour"]
    # One that changed is drawn as it is now, and the others stay.
    _button(page, "Harbour", "Decline").focus()
    _ok(ada.patch(f"/chat/conversations/{groups[1]}", json={"title": "Harbour two"}))
    _write(cy, chat, "a third")
    expect(page.locator(INVITATION)).to_contain_text("Harbour two", timeout=8000)
    assert page.evaluate(ACTIVE) == ["Decline", "Harbour two"]
    assert errors == []


def test_after_an_invitation_the_keyboard_is_on_the_next_one(page: Page, people, errors):  # noqa: F811
    """On the invitation itself, not on a button of it: a second press was not meant for this one. And on the search
    over the list when none is left. Mutation: nothing given the keyboard as one goes (drawInvitations): caught."""
    _asked_into(page, people, "Launch", "Harbour")
    first = page.locator(INVITATION).first.locator(".chat-item-title").inner_text()
    other = {"Launch": "Harbour", "Harbour": "Launch"}[first]
    _button(page, first, "Decline").focus()
    page.keyboard.press("Enter")
    expect(page.locator(INVITATION)).to_have_count(1, timeout=8000)
    said = page.evaluate(ACTIVE)
    assert said[1] == other and said[0].startswith(f"Invitation to {other} from ")
    page.keyboard.press("Tab")
    assert page.evaluate(ACTIVE)[0] != "Decline"
    _button(page, other, "Decline").focus()
    page.keyboard.press("Enter")
    expect(page.locator(INVITATION)).to_have_count(0, timeout=8000)
    expect(page.locator("#chats-section .chat-search")).to_be_focused()
    expect(page.locator("#chat-list").get_by_text("Invitations", exact=True)).to_be_hidden()
    assert errors == []


def test_an_answer_that_did_not_arrive_can_be_given_again(page: Page, people, errors):  # noqa: F811
    """The invitation is still there, its buttons work and the keyboard is on the one that was pressed. Mutations: its
    buttons left as they were pressed, or the keyboard not given back (invitationItem): caught."""
    _asked_into(page, people, "Launch")
    lost = []

    def once(route):
        if lost:
            return route.continue_()
        lost.append(1)
        return route.fulfill(status=503, json={"detail": "Try again in a moment."})
    _answers(page, r"/chat/invitations/", once)
    join = _button(page, "Launch", "Join")
    join.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#toast-container .toast")).to_contain_text("Try again in a moment.", timeout=8000)
    expect(join).to_be_enabled(timeout=8000)
    expect(join).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.locator(INVITATION)).to_have_count(0, timeout=8000)
    assert [e for e in errors if "503" not in e] == []


def test_a_list_of_conversations_holds_conversations(page: Page, people, errors):  # noqa: F811
    """Mutation: the invitations and headings in the list box, or an empty list box left on the page: caught."""
    _ada, _cy, _bob, chat, _groups = _asked_into(page, people, "Launch")
    boxes = """() => [...document.querySelectorAll('#chats-section [role=listbox]')].map((b) =>
        [b.getAttribute('aria-label'), b.children.length > 0,
         [...b.children].every((n) => n.getAttribute('role') === 'option')])"""
    assert page.evaluate(boxes) == [["Conversations", True, True]]
    assert page.evaluate("() => !!document.querySelector('[role=listbox] .chat-invitation')") is False
    page.fill("#chats-section .chat-search", "nobody has this name")
    page.wait_for_timeout(900)
    assert page.evaluate(boxes) == []
    page.fill("#chats-section .chat-search", "")
    expect(page.locator(f'.chat-item[data-conversation-id="{chat}"]')).to_be_visible()
    assert errors == []


def test_a_list_of_chats_that_never_came_says_so(page: Page, people, errors):  # noqa: F811
    """With Try again, on which the keyboard stays while it is lost once more, and which then brings the list and what
    a link asked for. Mutations: the lost list not kept in mind (loadConversations), or Try again reading the list
    alone: caught."""
    ada, _ = people("ada")
    _bob, bob_u = people("bob")
    first = _ok(ada.post("/chat/conversations", json={"people": [bob_u["id"]]}))["conversation"]["id"]
    _write(ada, first, "hello bob")
    _login(page, bob_u["_username"], bob_u["_password"])
    expect(page.locator("#nav-chats")).to_be_visible(timeout=10000)
    lose = [True]
    _answers(page, r"/chat/conversations(\?.*)?$", lambda route: route.abort() if lose[0] else route.continue_())
    page.goto(f"/?loaded#chat={first}")         # loaded on the link: an open page would have taken it already
    said = page.locator("#chat-list .chat-list-empty")
    expect(said).to_contain_text("Your chats could not be loaded.", timeout=15000)
    expect(said).not_to_contain_text("No conversations yet")
    expect(page.locator("#toast-container .toast", has_text="not one of yours")).to_have_count(0)
    again = said.get_by_role("button", name="Try again")
    page.wait_for_timeout(500)
    again.focus()
    page.keyboard.press("Enter")
    page.wait_for_timeout(1500)
    expect(again).to_be_focused()
    lose[0] = False
    page.keyboard.press("Enter")
    expect(page.locator(".chat-main .chat-text", has_text="hello bob")).to_be_visible(timeout=10000)
    expect(said).to_have_count(0)
    assert page.evaluate("() => document.activeElement !== document.body")


def test_remove_keeps_the_keyboard_as_an_upload_ends(page: Page, people, errors):  # noqa: F811
    """Two files: the keyboard is on the second one's Remove as the first one's upload ends, and then on what takes
    its place. Mutation: the files drawn anew (renderChips): caught."""
    ada, _ = people("ada")
    _bob, bob_u = people("bob")
    first = _ok(ada.post("/chat/conversations", json={"people": [bob_u["id"]]}))["conversation"]["id"]
    _write(ada, first, "hello bob")
    _login(page, bob_u["_username"], bob_u["_password"])
    page.click("#nav-chats")
    page.locator(f'.chat-item[data-conversation-id="{first}"]').click()
    expect(page.locator(".chat-main .chat-text", has_text="hello bob")).to_be_visible(timeout=8000)
    held = _held(page, r"/vaults/[0-9a-f-]{36}/uploads$", method="POST")
    files = [{"name": n, "mimeType": "text/plain", "buffer": n.encode()} for n in ("one.txt", "two.txt")]
    page.locator(f"{SENDS} input[type=file]").set_input_files(files)
    _wait_for(page, lambda: held, 15)
    chip = page.locator(f"{SENDS} .chat-chip")
    expect(chip).to_have_count(2)
    page.locator(SENDS).get_by_role("button", name="Remove two.txt").focus()
    page.evaluate("() => { document.activeElement.__before = true; }")
    held.pop(0).continue_()
    expect(chip.first).not_to_have_class(re.compile("is-uploading"), timeout=15000)
    assert page.evaluate(ACTIVE)[0] == "Remove two.txt"
    assert page.evaluate("() => document.activeElement.__before") is True, "a press under way on it is lost"
    for _ in range(40):
        while held:
            held.pop(0).continue_()
        page.wait_for_timeout(100)
    expect(chip.last).not_to_have_class(re.compile("is-uploading"), timeout=15000)
    assert page.evaluate(ACTIVE)[0] == "Remove two.txt"
    page.keyboard.press("Enter")
    expect(chip).to_have_count(1)
    assert page.evaluate(ACTIVE)[0] == "Remove one.txt"
    page.keyboard.press("Enter")
    expect(chip).to_have_count(0)
    expect(page.locator(f"{SENDS} .chat-input")).to_be_focused()
    assert errors == []


# --------------------------------------------------------------------------- in a room

BAR = """() => [...document.querySelectorAll('.rooms-channel-bar button')].filter((b) => b.getClientRects().length)
    .map((b) => [b.textContent.trim() || b.getAttribute('aria-label'), Math.round(b.getBoundingClientRect().left),
                 Math.round(b.getBoundingClientRect().top)])"""


def test_the_buttons_over_a_channel_do_not_move(page: Page, people, errors):  # noqa: F811
    """What the room says of its files comes a second late: the bar is there with Add files in its place, or not yet
    there. Mutation: the button shown once the answer is there (readTab): caught."""
    _ada, bob_u, room = _admin_of(people, "Curlew deal")
    _channel(_ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    late = _held(page, rf"/rooms/{room['id']}/vaults$")
    page.click("#nav-rooms")
    page.locator(".rooms-card", has_text="Curlew deal").click()
    seen = []
    for n in range(25):
        page.wait_for_timeout(100)
        if n == 12:
            while late:
                late.pop(0).continue_()
        bar = page.evaluate(BAR)
        if bar and bar not in seen:
            seen.append(bar)
        if n > 12:
            while late:
                late.pop(0).continue_()
    # The conversation's own Search may come with it; what is after Add files stays where it is.
    at = [[b for b in bar if b[0] in ("Add files",)] for bar in seen]
    assert seen and all(at) and all(a == at[-1] for a in at), seen
    assert _ours(errors) == []


@pytest.mark.parametrize("who", ["admin", "overseer", "manager", "member"])
def test_leave_is_offered_where_the_server_takes_it(page: Page, people, errors, who):  # noqa: F811
    """Mutation: Leave offered to everyone (channelBar), or the server's word on it left out (rooms.channels):
    caught."""
    ada, bob, bob_u, room = _pair(people, "Dunlin deal")
    if who != "member":
        role = "admin" if who == "admin" else "manager"
        _ok(ada.patch(f"/rooms/{room['id']}/members/{bob_u['id']}", json={"role": role, "overseer": who == "overseer"}))
    by_role = who in ("admin", "overseer")
    plans = _channel(ada, room["id"], "Plans", [] if by_role else [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Dunlin deal")
    expect(_channel_bar_button(page, "Files")).to_be_visible()
    expect(_channel_bar_button(page, "Leave")).to_have_count(0)                 # nobody leaves General alone
    page.locator(".rooms-channel-item", has_text="Plans").click()
    expect(page.locator(".rooms-channel-title")).to_have_text("Plans")
    expect(_channel_bar_button(page, "Leave")).to_have_count(0 if by_role else 1)
    r = bob.delete(f"/rooms/{room['id']}/channels/{plans}/members/{bob_u['id']}")
    assert r.status_code == (409 if by_role else 200), r.text
    assert _ours(errors) == []


def test_leave_comes_and_goes_with_the_role(page: Page, people, errors):  # noqa: F811
    """A manager in the channel is made an overseer while it is open. And with what the channel says alone, their role
    as it was: for an overseer from outside it hangs on who else is in it. Mutation: the bar drawn again only where the
    channel was made internal or the role changed (followChannels): caught."""
    ada, _bob, bob_u, room = _pair(people, "Ruff deal")
    member = f"/rooms/{room['id']}/members/{bob_u['id']}"
    _ok(ada.patch(member, json={"role": "manager"}))
    _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Ruff deal")
    page.locator(".rooms-channel-item", has_text="Plans").click()
    leave = _channel_bar_button(page, "Leave")
    expect(leave).to_have_class(re.compile(r"\brooms-danger\b"))
    _ok(ada.patch(member, json={"overseer": True}))
    expect(_channel_bar_button(page, "Leave")).to_have_count(0, timeout=8000)
    _ok(ada.patch(member, json={"overseer": False}))
    expect(_channel_bar_button(page, "Leave")).to_have_count(1, timeout=8000)
    page.wait_for_timeout(1000)

    def not_now(route):
        answer = route.fetch()
        route.fulfill(response=answer, body=answer.text().replace('"may_leave":true', '"may_leave":false'))
    _answers(page, r"/rooms/[0-9a-f-]{36}/channels$", not_now)
    _channel(ada, room["id"], "Terms", [bob_u["id"]])
    expect(page.locator(".rooms-channel-item", has_text="Terms")).to_be_visible(timeout=8000)
    expect(_channel_bar_button(page, "Leave")).to_have_count(0)
    assert _ours(errors) == []


def test_half_a_date_stays_when_another_field_is_saved(page: Page, people, errors, browser_name):  # noqa: F811
    """And is finished then, and saved. Mutation: the field left out of what goes along (carry): caught."""
    if browser_name == "webkit":
        pytest.skip("this WebKit does not say that a date is typed by half")
    ada, bob_u, room = _admin_of(people, "Gannet deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Gannet deal")
    _tab(page, "Settings")
    page.wait_for_timeout(500)
    half = "() => { const f = document.querySelector('[aria-label=\"Close the room by itself at\"]');" \
           " return [f.validity.badInput, f.value]; }"
    when = page.get_by_label("Close the room by itself at")
    when.focus()
    page.keyboard.type("1")
    page.keyboard.press("Tab")
    page.keyboard.type("2")
    page.wait_for_timeout(200)
    assert page.evaluate(half) == [True, ""]
    days = page.get_by_label("Days to keep the room after closing")
    days.fill("30")
    page.get_by_role("button", name="Save the days").click()
    _wait_for(page, lambda: _ok(ada.get(f"/rooms/{room['id']}"))["retention_days"] == 30)
    page.wait_for_timeout(2000)
    assert page.evaluate(half) == [True, ""]
    expect(days).to_have_value("30")
    expect(page.get_by_role("button", name="Save the date")).to_have_count(1)
    when.fill("2031-05-06T07:08")
    page.get_by_role("button", name="Save the date").click()
    _wait_for(page, lambda: str(_ok(ada.get(f"/rooms/{room['id']}"))["closes_at"]).startswith("2031-05-0"))
    assert _ours(errors) == []
