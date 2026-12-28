"""UI: a secure room's page is one room's (static/js/rooms.js).

  * a question asked on it is about the room it shows, whichever is open when it is answered (what is pressed while
    another room is on its way: test_ui_room_next_press.py);
  * it is drawn whole or not at all: where a part cannot be read the page before it stays, and is asked for again;
  * a message that comes into a conversation no longer on the page is not read;
  * where nothing on it changed nothing is drawn again, and nothing is under an open dialog, so that the button the
    dialog came from has the focus back;
  * a change of the person's own leaves the message they are writing, as somebody else's does;
  * the link of an invitation, which is shown once, stays through everything that leaves it good;
  * of two readings of a room the later one stands, whichever answer comes last;
  * a click that fails as one is taken out of the room does not leave the room on the page;
  * a face keeps its width beside a long name.
"""
import re
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, expect

from test_ui_room_changes import GONE, LINE, SAID, _add, _again, _open, _ours
from test_ui_rooms import (NUMBER, _channel, _channel_bar_button, _domain, _ok, _pair,
                           _signed_in_and_listening, _write, errors, people)  # noqa: F401 -- two are fixtures

pytestmark = pytest.mark.ui

NAME = ".rooms-room-name"
ROW = ".rooms-people tbody tr"
LINK = "#rooms-section .rooms-link input"


def _tab(page: Page, name):
    """The tab opened, and its page there: the tab is marked at once, and the page before it is set off until then."""
    now = page.locator(".rooms-tabs .tab-btn.active")
    if now.inner_text() != name:
        page.locator(".rooms-tabs .tab-btn", has_text=name).click()
    expect(now).to_have_text(name)
    expect(page.locator("#rooms-section [aria-busy]")).to_have_count(0, timeout=8000)


def _role(who, room, user, role):
    _ok(who.patch(f"/rooms/{room['id']}/members/{user['id']}", json={"role": role}))


def _admin_of(people, name):  # noqa: F811
    """(ada, bob's account, the room): bob is an admin of a room of ada's."""
    ada, _bob, bob_u, room = _pair(people, name)
    _role(ada, room, bob_u, "admin")
    return ada, bob_u, room


def _answers(page: Page, pattern, answer):
    """``answer`` is given the requests that match, from the next press on."""
    page.route(re.compile(pattern), answer)
    # While the page still reads what it opened with, a request made at once after this went past it now and then
    # (2 of 40 times), and none did after a short wait.
    page.wait_for_timeout(100)


def _held(page: Page, pattern, method="GET"):
    """The requests that match wait in the list, for the test to let them go on."""
    held = []
    _answers(page, pattern, lambda route: held.append(route) if route.request.method == method else route.fallback())
    return held


def _wait_for(page: Page, what, seconds=8):
    for _ in range(seconds * 10):
        if what():
            return
        page.wait_for_timeout(100)
    assert what()


def _once(page: Page, pattern):
    """The first request that matches is refused with a 503, the rest go on. The list of those refused."""
    refused = []

    def answer(route):
        if refused:
            return route.continue_()
        refused.append(route.request.url)
        return route.fulfill(status=503, json={"detail": "Try again."})
    _answers(page, pattern, answer)
    return refused


def _marked(page: Page):
    """Marks what the open tab shows; the answer says whether the very same parts are still there."""
    parts = ".rooms-body, .rooms-channels, .rooms-channel-bar, .rooms-room-head, .rooms-tabs, .rooms-list"
    page.evaluate("(parts) => { window.__was = [...document.querySelectorAll(parts)]; }", parts)
    return lambda: page.evaluate("() => window.__was.length > 0 && window.__was.every((n) => n.isConnected)")


# --------------------------------------------------------------------------- the room of the page

@pytest.mark.parametrize("act", ["close", "erase"])
def test_a_question_asked_on_a_rooms_page_is_about_that_room(page: Page, people, errors, act):  # noqa: F811
    """Asked on Yarrow's page, answered with Xenon's behind it, which a line about a new message opened: the question
    names Yarrow, and Yarrow is what closes. Mutation: the room open now taken as the one asked about (closeRoom,
    eraseRoom): caught in both."""
    ada, bob_u, here = _admin_of(people, "Yarrow deal")
    there = _ok(ada.post("/rooms", json={"name": "Xenon deal"}))
    _add(ada, there, bob_u, "admin")
    if act == "erase":
        _ok(ada.post(f"/rooms/{here['id']}/close", json={}))
    before = _ok(ada.get(f"/rooms/{there['id']}"))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    _tab(page, "Settings")
    page.get_by_role("button", name="Close the room" if act == "close" else "Delete the room now").click()
    ask = page.locator("#confirm-modal")
    expect(ask).to_contain_text("Yarrow deal")
    _write(ada, there["general_id"])
    line = page.locator(LINE, has_text="Xenon deal")
    expect(line).to_be_visible(timeout=6000)
    line.locator(".toast-open").click()
    expect(page.locator(NAME)).to_have_text("Xenon deal", timeout=8000)
    sent = []
    page.on("request", lambda r: sent.append(urlparse(r.url).path) if r.method != "GET" else None)
    if act == "erase":
        ask.locator("input").fill("Yarrow deal")
    page.click("#confirm-modal-confirm-btn")
    _wait_for(page, lambda: any(here["id"] in path for path in sent))
    page.wait_for_timeout(1000)
    expect(page.locator(NAME)).to_have_text("Xenon deal")
    assert [path for path in sent if there["id"] in path] == []
    now = _ok(ada.get(f"/rooms/{there['id']}"))
    assert (now["name"], now["state"], now["members"]) == ("Xenon deal", "active", before["members"])
    if act == "erase":
        assert ada.get(f"/rooms/{here['id']}").status_code == 404
    else:
        assert _ok(ada.get(f"/rooms/{here['id']}"))["state"] == "closed"
    assert _ours(errors) == []


def test_a_late_answer_about_the_room_before_does_not_become_the_room_of_the_page(page: Page, people, errors):  # noqa: F811,E501
    """The page reads the open room again as something in it changes; another room is opened before that answer. The
    page, its next request and its own button stay the second room's. Mutation: the check after the room's answer
    taken out (followRoom): caught."""
    ada, bob_u, first = _admin_of(people, "Merlin deal")
    second = _ok(ada.post("/rooms", json={"name": "Hobby deal"}))
    _add(ada, second, bob_u, "admin")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Merlin deal")
    page.wait_for_timeout(2500)
    held = _held(page, rf"/rooms/{first['id']}$")
    _ok(ada.patch(f"/rooms/{first['id']}", json={"name": "Merlin two"}))
    _wait_for(page, lambda: held)
    page.locator("#rooms-section").get_by_role("button", name="Back to the rooms").click()
    page.locator(".rooms-card", has_text="Hobby deal").click()
    expect(page.locator(NAME)).to_have_text("Hobby deal")
    asked = []
    page.on("request", lambda r: asked.append(urlparse(r.url).path))
    for route in held:
        route.continue_()
    page.wait_for_timeout(1500)
    expect(page.locator(NAME)).to_have_text("Hobby deal")
    assert [path for path in asked if first["id"] in path] == []
    _tab(page, "Settings")
    expect(page.get_by_label("Name of the room")).to_have_value("Hobby deal")
    assert errors == []


def test_what_was_asked_for_stands_when_rooms_is_pressed_before_it_is_there(page: Page, people, errors):  # noqa: F811
    """A line opens a channel; Rooms is pressed in the menu before the room's answer: the channel comes all the same,
    not General. Mutation: the tab and channel asked for dropped as the room is asked for again: caught."""
    ada, _bob, bob_u, room = _pair(people, "Sorrel deal")
    plans = _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _write(ada, plans)
    line = page.locator(LINE)
    expect(line).to_have_text(re.compile("Plans"), timeout=6000)
    held = _held(page, rf"/rooms/{room['id']}$")
    line.locator(".toast-open").click()
    _wait_for(page, lambda: held)
    page.click("#nav-rooms")
    page.wait_for_timeout(500)
    for route in held:
        route.continue_()
    expect(page.locator(".rooms-channel-title")).to_have_text("Plans", timeout=8000)
    assert errors == []


# --------------------------------------------------------------------------- whole, or not at all

@pytest.mark.parametrize("why", ["closed", "channel gone", "click"])
def test_a_room_whose_channels_cannot_be_read_stays_as_it_was_until_they_can(page: Page, people, errors, why):  # noqa: F811,E501
    """The room's answer came and its channels' did not: the page had the room's name and nothing under it, for good.
    Mutation: the room's page drawn before the tab's own answer is there: caught."""
    ada, _bob, bob_u, room = _pair(people, "Plover deal")
    plans = _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Plover deal")
    title = page.locator(".rooms-channel-title")
    if why == "channel gone":
        page.locator(".rooms-channel-item", has_text="Plans").click()
        expect(title).to_have_text("Plans")
    box = page.locator("#rooms-section .chat-input")
    box.fill("half a sentence")
    page.wait_for_timeout(2500)
    refused = _once(page, rf"/rooms/{room['id']}/channels$")
    if why == "closed":
        _ok(ada.post(f"/rooms/{room['id']}/close", json={}))
    elif why == "channel gone":
        _ok(ada.delete(f"/rooms/{room['id']}/channels/{plans}/members/{bob_u['id']}"))
    else:
        page.locator(".rooms-channel-item", has_text="Plans").click()
    _wait_for(page, lambda: refused)
    page.wait_for_timeout(300)
    expect(page.locator(".rooms-channel-item")).to_have_count(2)
    if why != "channel gone":                                   # what was written goes with its channel
        expect(box).to_have_value("half a sentence")
    if why == "closed":
        expect(page.locator("#rooms-section .chat-closed")).to_have_text("This room was closed.", timeout=9000)
        expect(page.locator(".rooms-channel-item")).to_have_count(2)
    elif why == "channel gone":
        expect(page.locator(SAID)).to_have_text("That channel is no longer available to you.", timeout=9000)
        expect(page.locator(".rooms-channel-item")).to_have_count(1)
        expect(title).to_have_text("General")
    else:
        expect(title).to_have_text("General")
        page.locator(".rooms-channel-item", has_text="Plans").click()
        expect(title).to_have_text("Plans")
    assert len(refused) == 1
    assert _ours(errors) == []


def test_a_message_into_a_conversation_no_longer_on_the_page_is_not_read(page: Page, people, errors):  # noqa: F811
    """Mutation: the check that the conversation is still on the page taken out (visibleIn): caught."""
    ada, bob, bob_u, room = _pair(people, "Bittern deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Bittern deal")
    expect(page.locator("#rooms-section .chat-input")).to_be_visible()
    page.evaluate("() => document.getElementById('rooms-root').replaceChildren()")
    _write(ada, room["general_id"], "nobody saw this")
    expect(page.locator(NUMBER)).to_have_text("1", timeout=6000)
    unread = _ok(bob.get("/rooms/unread"))["rooms"]
    assert [c["unread"] for r in unread for c in r["channels"]] == [1]
    assert errors == []


# --------------------------------------------------------------------------- only what changed

def test_a_page_that_did_not_change_is_not_drawn_again(page: Page, people, errors):  # noqa: F811
    """The live connection comes back: everything on the page is read again, and none of it was new. Mutation: a tab,
    or the channels, drawn again whatever was read: caught."""
    ada, bob_u, room = _admin_of(people, "Bunting deal")
    _ok(ada.post(f"/rooms/{room['id']}/vaults", json={"name": "Contracts"}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Bunting deal")
    for tab in ("Channels", "People", "Files", "Invitations", "Settings"):
        _tab(page, tab)
        same = _marked(page)
        _again(page)
        assert same(), tab
    page.locator("#rooms-section").get_by_role("button", name="Back to the rooms").click()
    expect(page.locator(".rooms-card")).to_have_count(1)
    page.evaluate("() => { window.__card = document.querySelector('.rooms-card'); }")
    _again(page)
    assert page.evaluate("() => window.__card.isConnected")
    assert errors == []


def test_a_change_waits_for_an_open_dialog_whose_button_has_the_focus_back(page: Page, people, errors):  # noqa: F811
    """Someone else comes into the room, or the connection comes back, while a dialog is open over its people: the
    page under it stays, the button the dialog came from has the focus back, and then the page follows, the focus on
    the same button. Mutation: the page drawn again under a dialog: caught."""
    ada, bob_u, room = _admin_of(people, "Lapwing deal")
    _cy, cy_u = people("cy")
    _dan, dan_u = people("dan")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Lapwing deal")
    _tab(page, "People")
    add = page.get_by_role("button", name="Add someone from this vault")
    for user, rows in ((cy_u, 3), (dan_u, 4)):
        add.focus()
        page.keyboard.press("Enter")
        dialog = page.locator(".modal.active")
        expect(dialog).to_be_visible()
        same = _marked(page)
        _add(ada, room, user)
        _again(page)
        page.wait_for_timeout(1000)
        assert same()
        expect(page.locator(ROW)).to_have_count(rows - 1)
        page.keyboard.press("Escape")
        expect(dialog).to_have_count(0)
        expect(add).to_be_focused(timeout=500)
        expect(page.locator(ROW)).to_have_count(rows, timeout=6000)
        expect(add).to_be_focused()
    assert errors == []


def test_a_form_filled_in_stays_with_the_focus_on_a_button(page: Page, people, errors):  # noqa: F811
    """An address typed, then the focus moved on to a button: the page is being filled in all the same. Mutation: only
    the focus in a field asked about: caught."""
    ada, bob_u, room = _admin_of(people, "Godwit deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Godwit deal")
    _tab(page, "Settings")
    let_in = page.get_by_label("Domain or address to let in")
    let_in.fill("company.exam")
    page.get_by_role("button", name="Let in").focus()
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Godwit two"}))
    said = page.locator(SAID)
    expect(said).to_contain_text("This room changed", timeout=6000)
    assert let_in.input_value() == "company.exam"
    said.get_by_role("button", name="Show the changes").click()
    expect(page.get_by_label("Name of the room")).to_have_value("Godwit two")
    assert errors == []


@pytest.mark.parametrize("what", ["people", "name", "internal"])
def test_an_own_change_keeps_the_message_half_written(page: Page, people, errors, what):  # noqa: F811
    """Mutation: the room opened again after a change made here: caught."""
    ada, bob_u, room = _admin_of(people, "Whimbrel deal")
    _cy, cy_u = people("cy")
    _add(ada, room, cy_u)
    _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Whimbrel deal")
    page.locator(".rooms-channel-item", has_text="Plans").click()
    title = page.locator(".rooms-channel-title")
    expect(title).to_have_text("Plans")
    box = page.locator("#rooms-section .chat-input")
    box.fill("half a sentence")
    if what == "people":
        many = page.locator(".rooms-channel-count")
        before = many.inner_text()
        _channel_bar_button(page, "Add people").click()
        pick = page.locator(".modal.active")
        pick.locator(".rooms-pick .person-row", has_text=cy_u["_username"]).locator("input").check()
        pick.get_by_role("button", name="Add").click()
        expect(many).not_to_have_text(before, timeout=6000)
    elif what == "name":
        _channel_bar_button(page, "Rename").click()
        page.locator(".modal.active input").fill("Plans for spring")
        page.keyboard.press("Enter")
        expect(title).to_have_text("Plans for spring", timeout=6000)
        expect(page.locator(".rooms-channel-item.active")).to_contain_text("Plans for spring")
    else:
        _channel_bar_button(page, "Make internal").click()
        page.click("#confirm-modal-confirm-btn")
        expect(page.locator(".rooms-channel-item.active .rooms-chip")).to_have_text("Internal", timeout=6000)
        expect(_channel_bar_button(page, "Make internal")).to_have_count(0)
    expect(box).to_have_value("half a sentence")
    assert errors == []


def test_a_role_the_server_refuses_goes_back(page: Page, people, errors):  # noqa: F811
    """Nothing in the room changed then, and the choice is drawn again all the same. Mutation: only what changed
    drawn after a change made here: caught."""
    _ada, bob_u, room = _admin_of(people, "Ortolan deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Ortolan deal")
    _tab(page, "People")
    role = page.locator(f"{ROW} select")
    expect(role).to_have_value("admin")
    _answers(page, rf"/rooms/{room['id']}/members/[^/]+$",
             lambda route: route.fulfill(status=409, json={"detail": "Not now."}))
    role.select_option("member")
    expect(page.locator("#toast-container", has_text="Not now.")).to_be_visible()
    expect(role).to_have_value("admin", timeout=6000)
    assert [e for e in errors if "409" not in e] == []


# --------------------------------------------------------------------------- the invitation's link

def _invite(page: Page, address):
    page.get_by_label("Email address to invite").fill(address)
    page.get_by_role("button", name="Invite", exact=True).click()


def test_the_link_of_an_invitation_stays_while_it_opens_the_room(page: Page, people, errors):  # noqa: F811
    """The link is told once. The connection comes back; the room gets another channel, another name, another
    invitation; the page is drawn again when asked; Rooms is pressed again: the link stays through all of it, and goes
    as the room closes (what else ends it: test_ui_room_page_in_step.py). Mutations: the link not carried over; the
    page's words not taken anew after the invitation: caught."""
    ada, bob_u, room = _admin_of(people, "Dotterel deal")
    domain = _domain()
    _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": domain}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Dotterel deal")
    _tab(page, "Invitations")
    _invite(page, f"eve@{domain}")
    link = page.locator(LINK)
    expect(link).to_be_visible()
    words = link.input_value()
    assert "http" in words
    table = page.locator("#rooms-section .rooms-body tbody tr")
    expect(table).to_have_count(1)
    said = page.locator(SAID)
    same = _marked(page)
    _again(page)
    assert same()                                       # the invitation is on the page: nothing about it is news
    _channel(ada, room["id"], "Tides")
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Dotterel two"}))
    expect(page.locator(NAME)).to_have_text("Dotterel two", timeout=6000)
    page.wait_for_timeout(1000)
    assert said.count() == 0 and link.input_value() == words
    # The list follows, and with it the page: the link beside it.
    _ok(ada.post(f"/rooms/{room['id']}/invitations", json={"email": f"pat@{domain}", "role": "member", "send": False}))
    _again(page)
    expect(table).to_have_count(2, timeout=6000)
    assert link.input_value() == words
    # The next address half written: the page waits to be asked.
    page.get_by_label("Email address to invite").fill("sam")
    _ok(ada.post(f"/rooms/{room['id']}/invitations", json={"email": f"kim@{domain}", "role": "member", "send": False}))
    _again(page)
    expect(said).to_contain_text("This room changed", timeout=6000)
    assert page.get_by_label("Email address to invite").input_value() == "sam"
    said.get_by_role("button", name="Show the changes").click()
    expect(table).to_have_count(3)
    assert link.input_value() == words
    page.click("#nav-rooms")
    page.wait_for_timeout(1000)
    assert link.input_value() == words
    _ok(ada.post(f"/rooms/{room['id']}/close", json={}))
    expect(page.locator(".rooms-room-head .rooms-chip", has_text="Closed")).to_be_visible(timeout=6000)
    expect(link).to_have_count(0)
    assert errors == []


def test_the_link_of_an_invitation_left_behind_comes_in_a_dialog(page: Page, people, errors):  # noqa: F811
    """Invite is pressed, and another room opened before the answer: it was an error in the console, and a link that
    nobody ever saw. Mutation: the link shown only on the invitations' page: caught."""
    ada, bob_u, room = _admin_of(people, "Phalarope deal")
    domain = _domain()
    _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": domain}))
    _add(ada, _ok(ada.post("/rooms", json={"name": "Turnstone deal"})), bob_u)
    _signed_in_and_listening(page, bob_u)
    _open(page, "Phalarope deal")
    _tab(page, "Invitations")
    held = _held(page, rf"/rooms/{room['id']}/invitations$", "POST")
    _invite(page, f"eve@{domain}")
    _wait_for(page, lambda: held)
    page.locator("#rooms-section").get_by_role("button", name="Back to the rooms").click()
    page.locator(".rooms-card", has_text="Turnstone deal").click()
    expect(page.locator(NAME)).to_have_text("Turnstone deal")
    held[0].continue_()
    dialog = page.locator(".modal.active")
    expect(dialog).to_contain_text(f"Invitation link for eve@{domain}")
    assert "http" in dialog.get_by_label("Invitation link").input_value()
    dialog.get_by_role("button", name="I've saved it").click()
    expect(dialog).to_have_count(0)
    expect(page.locator(NAME)).to_have_text("Turnstone deal")
    assert [i["email"] for i in _ok(ada.get(f"/rooms/{room['id']}/invitations"))["invitations"]] == [f"eve@{domain}"]
    assert errors == []


# --------------------------------------------------------------------------- readings that cross

def test_an_older_reading_that_comes_last_is_dropped(page: Page, people, errors):  # noqa: F811
    """The room is read twice; the first answer comes after the second. Mutation: the readings not told apart:
    caught."""
    ada, _bob, bob_u, room = _pair(people, "Dovekie deal")
    _role(ada, room, bob_u, "manager")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Dovekie deal")
    page.wait_for_timeout(2500)
    late = []

    def first_is_late(route):
        if late:
            return route.continue_()
        return late.append((route, route.fetch()))
    page.route(re.compile(rf"/rooms/{room['id']}$"), first_is_late)
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Dovekie one"}))
    _wait_for(page, lambda: late)
    _role(ada, room, bob_u, "member")
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Dovekie two"}))
    expect(page.locator(NAME)).to_have_text("Dovekie two", timeout=8000)
    tabs = page.locator(".rooms-tabs .tab-btn")
    expect(tabs).to_have_text(["Channels", "People", "Files"])
    late[0][0].fulfill(response=late[0][1])
    page.wait_for_timeout(1000)
    expect(page.locator(NAME)).to_have_text("Dovekie two")
    expect(tabs).to_have_text(["Channels", "People", "Files"])
    assert errors == []


@pytest.mark.parametrize("then", ["a later reading", "a room opened"])
def test_an_older_reading_of_the_list_is_dropped(page: Page, people, errors, then):  # noqa: F811
    """The list of rooms is read again for a room this person was added to, and that answer comes after a later one, or
    once a room is open. Mutation: followList's check of the turn and of the later reading taken out: caught in each."""
    ada, _bob, bob_u, _room = _pair(people, "Godwit deal")
    _signed_in_and_listening(page, bob_u)
    page.click("#nav-rooms")
    expect(page.locator(".rooms-card")).to_have_count(1)
    page.wait_for_timeout(2500)
    late = []

    def first_is_late(route):
        if late:
            return route.continue_()
        return late.append((route, route.fetch()))
    page.route(re.compile(r"/rooms$"), first_is_late)
    _add(ada, _ok(ada.post("/rooms", json={"name": "Whimbrel deal"})), bob_u)
    _wait_for(page, lambda: late)
    if then == "a room opened":
        page.locator(".rooms-card", has_text="Godwit deal").click()
        expect(page.locator(NAME)).to_have_text("Godwit deal", timeout=8000)
    else:
        _add(ada, _ok(ada.post("/rooms", json={"name": "Curlew deal"})), bob_u)
        expect(page.locator(".rooms-card")).to_have_count(3, timeout=8000)
    late[0][0].fulfill(response=late[0][1])
    page.wait_for_timeout(1000)
    if then == "a room opened":
        expect(page.locator(NAME)).to_have_text("Godwit deal")
        expect(page.locator(".rooms-card")).to_have_count(0)
    else:
        expect(page.locator(".rooms-card")).to_have_count(3)
    assert errors == []


def test_taken_out_while_a_click_fails_the_room_goes_from_the_page(page: Page, people, errors):  # noqa: F811
    """Mutation: nothing asked again after a click that failed: caught."""
    ada, _bob, bob_u, room = _pair(people, "Sanderling deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Sanderling deal")
    page.wait_for_timeout(2500)
    held = _held(page, rf"/rooms/{room['id']}$")
    _ok(ada.delete(f"/rooms/{room['id']}/members/{bob_u['id']}"))
    _wait_for(page, lambda: held)                               # the page asks whether it is still theirs
    page.locator(".rooms-tabs .tab-btn", has_text="People").click()
    _wait_for(page, lambda: len(held) > 1)
    held[1].fulfill(status=503, json={"detail": "Try again."})
    page.wait_for_timeout(300)
    held[0].continue_()
    page.unroute(re.compile(rf"/rooms/{room['id']}$"))
    expect(page.locator(SAID)).to_have_text(GONE, timeout=9000)
    expect(page.locator("#rooms-section .chat-input")).to_have_count(0)
    assert _ours(errors) == []


def test_a_long_name_leaves_the_face_its_width(page: Page, people, errors):  # noqa: F811
    """In the list to pick people from: a name longer than the dialog wraps, and starts where the others do. Mutation:
    the rule for the face taken out (people.css): caught."""
    ada, bob_u, room = _admin_of(people, "Shoveler deal")
    _long, long_u = people("a" * 36)
    _short, short_u = people("cy")
    for user in (long_u, short_u):
        _add(ada, room, user)
    _channel(ada, room["id"], "Plans", [bob_u["id"]])
    page.set_viewport_size({"width": 375, "height": 740})
    _signed_in_and_listening(page, bob_u)
    page.evaluate("() => navigateToSection('rooms')")
    page.locator(".rooms-card", has_text="Shoveler deal").click()
    page.locator(".rooms-channel-item", has_text="Plans").click()
    expect(page.locator(".rooms-channel-title")).to_have_text("Plans")
    _channel_bar_button(page, "Add people").click()
    pick = page.locator(".modal.active .person-row")
    expect(pick).to_have_count(2)
    wide = [row.locator(".person-avatar").bounding_box()["width"] for row in pick.all()]
    starts = [row.locator(".person-row-text").bounding_box()["x"] for row in pick.all()]
    assert wide[0] == wide[1] and starts[0] == starts[1], (wide, starts)
    assert errors == []
