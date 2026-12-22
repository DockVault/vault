"""UI: one line for something new that the person is not looking at (static/js/live.js), from the chats, the secure
rooms and the bell.

  * a line names the conversation, opens it on a click, and goes when it is read, here or in another tab;
  * a slow answer still tells, and a change that is no message (a new name for a group) tells nothing;
  * a muted channel is in no number and tells nothing, in the person's other tabs too;
  * an invitation to a group chat is in the number until it is answered;
  * a conversation on the screen counts as read only in front of the person: behind another window it is counted and
    told, and the line waits until they are back;
  * three lines at most;
  * the bell's spoken name says its number, and reading all in one tab clears the other's.
"""
import re
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, expect

from conftest import unique
from test_ui_rooms import (NUMBER, _channel, _ok, _open_rooms, _pair, _signed_in_and_listening, _write,
                           errors, people)  # noqa: F401 -- errors and people are fixtures

pytestmark = pytest.mark.ui

LINE = "#toast-container .toast-news"      # goes by itself after a while: that none is there is asked at once
CHATS = "#nav-chats-count"
# The window has lost the keys (another window is in front): a driven page always says it has them.
BEHIND = "(on) => { document.hasFocus = () => !on; if (!on) window.dispatchEvent(new Event('focus')); }"


def _direct(who, other_id):
    return _ok(who.post("/chat/conversations", json={"people": [other_id]}))["conversation"]["id"]


def _two(people):
    """(ada, bob, bob's account, ada's account): they have written to each other, and bob has read it."""
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    cid = _direct(ada, bob_u["id"])
    seq = _write(ada, cid, "first")["message"]["seq"]
    _ok(bob.post(f"/chat/conversations/{cid}/read", json={"seq": seq}))
    return ada, bob, ada_u, bob_u, cid


def _slowly(page: Page, path, ms=2000):
    def later(route):
        page.wait_for_timeout(ms)
        route.continue_()
    page.route(lambda url: urlparse(url).path == path, later)


def test_a_line_about_a_channel_names_it_and_opens_it(page: Page, people, errors):  # noqa: F811
    ada, _bob, bob_u, room = _pair(people, "Lapwing deal")
    plans = _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _write(ada, plans, "the first draft")
    line = page.locator(LINE)
    expect(line).to_have_text(re.compile("Secure rooms.*New message in Plans, Lapwing deal"), timeout=5000)
    _write(ada, plans, "the second draft")
    expect(line).to_have_text(re.compile("2 new messages in Plans, Lapwing deal"), timeout=5000)
    expect(line).to_have_count(1)
    line.locator(".toast-open").click()
    expect(page.locator("#rooms-section .chat-text", has_text="the second draft")).to_be_visible(timeout=10000)
    expect(page.locator(".rooms-channel-title")).to_have_text("Plans")
    expect(line).to_have_count(0, timeout=1000)
    expect(page.locator(NUMBER)).to_be_hidden(timeout=5000)
    assert errors == []


def test_a_slow_answer_still_tells_and_a_new_name_does_not(page: Page, people, errors):  # noqa: F811
    ada, bob, ada_u, bob_u, cid = _two(people)
    group = _ok(ada.post("/chat/conversations",
                         json={"title": "Tides", "people": [bob_u["id"]]}))["conversation"]["id"]
    _signed_in_and_listening(page, bob_u)
    line = page.locator(LINE)
    _ok(ada.patch(f"/chat/conversations/{group}", json={"title": "Tides and winds"}))
    page.wait_for_timeout(2500)
    assert line.count() == 0
    _slowly(page, "/chat/conversations")
    _write(ada, cid, "second")
    expect(line).to_have_text(re.compile(f"Chats.*New message from {ada_u['_username']}"), timeout=10000)
    expect(page.locator(CHATS)).to_have_text("1")
    line.locator(".toast-open").click()
    expect(page.locator("#chats-section .chat-text", has_text="second")).to_be_visible(timeout=15000)
    expect(line).to_have_count(0, timeout=1000)
    page.unroute_all(behavior="ignoreErrors")           # an answer still held as the page closes
    assert errors == []


def test_a_muted_channel_is_in_no_number_and_tells_nothing(page: Page, people, errors):  # noqa: F811
    ada, _bob, bob_u, room = _pair(people, "Dunlin deal")
    plans = _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    other = page.context.new_page()
    other.goto("/")
    expect(other.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    other.wait_for_timeout(2500)
    _write(ada, plans)
    expect(other.locator(NUMBER)).to_have_text("1", timeout=5000)
    page.bring_to_front()
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Dunlin deal").click()
    # A channel picked is on the page once it is read: until then the page, and its Mute, are the one's before.
    title = page.locator(".rooms-channel-title")
    page.locator(f'.rooms-channel-item[data-channel="{plans}"]').click()
    expect(title).to_have_text("Plans")
    mute = page.locator(".rooms-channel-bar .rooms-mute")
    expect(mute).to_have_text("Mute")
    mute.click()
    expect(mute).to_have_text("Unmute")
    expect(page.locator(f'.rooms-channel-item[data-channel="{plans}"] .rooms-muted')).to_be_visible()
    page.locator(".rooms-channel-item", has_text="# ").first.click()
    expect(title).to_have_text("General")
    page.locator(LINE).evaluate_all("(all) => all.forEach((n) => n.remove())")
    _write(ada, plans, "unheard")
    page.wait_for_timeout(3500)
    for tab in (page, other):
        expect(tab.locator(NUMBER)).to_be_hidden()
        assert tab.locator(LINE).count() == 0
    page.locator(f'.rooms-channel-item[data-channel="{plans}"]').click()
    expect(title).to_have_text("Plans")
    mute.click()
    expect(mute).to_have_text("Mute")
    other.close()
    assert errors == []


def test_muting_in_one_tab_takes_the_number_away_in_the_other(page: Page, people, errors):  # noqa: F811
    ada, bob, _ada_u, bob_u, cid = _two(people)
    _signed_in_and_listening(page, bob_u)
    _write(ada, cid, "second")
    expect(page.locator(CHATS)).to_have_text("1", timeout=5000)
    expect(page.locator(LINE)).to_have_count(1)
    _ok(bob.patch(f"/chat/conversations/{cid}", json={"muted": True}))
    expect(page.locator(CHATS)).to_be_hidden(timeout=5000)
    expect(page.locator(LINE)).to_have_count(0, timeout=1000)
    assert errors == []


def test_an_invitation_to_a_group_chat_is_in_the_number_until_it_is_answered(page: Page, people, errors):  # noqa: F811
    """Someone who lets nobody put them into a group is asked, and Chats says so in the menu. Mutation: the
    invitations left out of the number (updateBadge): caught."""
    ada, _ada_u = people("ada")
    bob, bob_u = people("bob")
    _cy, cy_u = people("cy")
    _ok(bob.put("/account/privacy", json={"group_addable_by": "nobody"}))
    _signed_in_and_listening(page, bob_u)
    expect(page.locator(CHATS)).to_be_hidden()
    made = _ok(ada.post("/chat/conversations", json={"title": "Reed bed", "people": [bob_u["id"], cy_u["id"]]}))
    assert len(made["invited"]) == 1
    expect(page.locator(CHATS)).to_have_text("1", timeout=5000)
    page.click("#nav-chats")
    asked = page.get_by_role("group", name="Invitation to Reed bed")
    expect(asked).to_be_visible()
    expect(page.locator(CHATS)).to_have_text("1")               # looked at, and not answered
    asked.get_by_role("button", name="Decline").click()
    expect(asked).to_have_count(0)
    expect(page.locator(CHATS)).to_be_hidden()
    assert errors == []


def test_behind_another_window_nothing_is_read_and_the_line_waits(page: Page, people, errors):  # noqa: F811
    ada, bob, ada_u, bob_u, cid = _two(people)
    _signed_in_and_listening(page, bob_u)
    page.click("#nav-chats")
    page.locator(".chat-item", has_text=ada_u["_username"]).click()
    expect(page.locator("#chats-section .chat-text", has_text="first")).to_be_visible(timeout=10000)
    page.evaluate(BEHIND, True)
    _write(ada, cid, "while away from the desk")
    expect(page.locator("#chats-section .chat-text", has_text="while away")).to_be_visible(timeout=5000)
    expect(page.locator(CHATS)).to_have_text("1", timeout=5000)
    expect(page.locator(LINE)).to_have_count(1)
    page.wait_for_timeout(7000)                         # longer than a line stays in front of the person
    expect(page.locator(LINE)).to_have_count(1)
    unread = [c["unread"] for c in _ok(bob.get("/chat/conversations"))["conversations"] if c["id"] == cid]
    assert unread == [1]
    page.evaluate(BEHIND, False)
    expect(page.locator(CHATS)).to_be_hidden(timeout=5000)
    expect(page.locator(LINE)).to_have_count(0, timeout=1000)
    assert errors == []


def test_a_rooms_channel_is_read_again_when_the_person_is_back(page: Page, people, errors):  # noqa: F811
    ada, _bob, bob_u, room = _pair(people, "Plover deal")
    _signed_in_and_listening(page, bob_u)
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Plover deal").click()
    expect(page.locator(".rooms-channel-title")).to_be_visible(timeout=10000)
    page.wait_for_timeout(500)
    page.evaluate(BEHIND, True)
    _write(ada, room["general_id"])
    expect(page.locator(NUMBER)).to_have_text("1", timeout=5000)
    page.evaluate(BEHIND, False)
    expect(page.locator(NUMBER)).to_be_hidden(timeout=5000)
    assert errors == []


def test_no_more_than_three_lines_and_each_goes_by_itself(page: Page, people, errors):  # noqa: F811
    ada, _bob, bob_u, room = _pair(people, "Curlew deal")
    ids = [_channel(ada, room["id"], f"Part {i}", [bob_u["id"]]) for i in range(4)]
    _signed_in_and_listening(page, bob_u)
    for cid in ids:
        _write(ada, cid)
    expect(page.locator(NUMBER)).to_have_text("4", timeout=8000)
    page.wait_for_timeout(1000)
    expect(page.locator(LINE)).to_have_count(3)
    expect(page.locator(LINE)).to_have_count(0, timeout=9000)
    expect(page.locator(NUMBER)).to_have_text("4")
    assert errors == []


def test_the_bell_tells_says_its_number_and_follows_another_tab(page: Page, admin, people, errors):  # noqa: F811
    _bob, bob_u = people("bob")
    _signed_in_and_listening(page, bob_u)
    bell = page.locator("#notif-btn")
    expect(bell).to_have_attribute("aria-label", "Notifications")
    assert admin.post(f"/users/{bob_u['id']}/reset-link").status_code == 200
    expect(bell).to_have_attribute("aria-label", "Notifications, 1 new", timeout=5000)
    expect(page.locator(LINE)).to_have_text(re.compile("Notifications.*password reset link was created", re.I))
    other = page.context.new_page()
    other.goto("/")
    expect(other.locator("#notif-badge")).to_have_text("1", timeout=15000)
    other.wait_for_timeout(2500)
    assert other.locator(LINE).count() == 0        # what waited at the sign-in is counted, not told
    other.locator("#notif-btn").click()
    other.locator("#notif-mark-all").click()
    expect(page.locator("#notif-badge")).to_be_hidden(timeout=5000)
    expect(page.locator(LINE)).to_have_count(0, timeout=1000)
    expect(bell).to_have_attribute("aria-label", "Notifications")
    other.close()
    # Several at once: one line, which opens the bell.
    page.evaluate("""() => {
        const later = new Date(Date.now() + 60000).toISOString();
        notifItems = ['a', 'b'].map((id) => ({ id, type: 'info', title: id, is_read: false, created_at: later }));
        notifUnread = 2;
        tellNewNotifications();
    }""")
    expect(page.locator(LINE)).to_contain_text("2 new notifications")
    page.locator(LINE).locator(".toast-open").click()
    page.wait_for_timeout(500)
    expect(page.locator("#notif-menu")).to_have_class(re.compile(r"\bactive\b"))
    assert errors == []
