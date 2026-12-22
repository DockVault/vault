"""UI: a press in a secure room acts on what the person saw, and says where it went (static/js/rooms.js, app.js).

  * from a pick (a tab, a channel, a room, a line about a message) until its page is there, the page being left takes
    no press and no key, what was picked is marked, and after a moment a small sign says that it is opening; when it
    cannot be opened the page works again, with what was written on it, and a line says so;
  * a question names its room or channel, and none opens over a page the person has gone on to;
  * an answer that comes late changes nothing on the page the person is on by then; it says which room it was about;
  * the files chosen in a picker go into the vault it was opened for, or nowhere.
"""
import json
import re
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, expect

from test_ui_room_changes import LINE, SAID, _add, _open, _ours
from test_ui_room_own_page import LINK, NAME, ROW, _admin_of, _answers, _held, _role, _tab, _wait_for
from test_ui_rooms import (_channel, _channel_bar_button, _domain, _ok, _pair,
                           _signed_in_and_listening, _write, errors, people)  # noqa: F401 -- two are fixtures

pytestmark = pytest.mark.ui

BOX = "#rooms-section .chat-input"
TITLE = ".rooms-channel-title"
SIGN = "#rooms-status .rooms-opening"
TOAST = "#toast-container .toast"
QUESTION = "#confirm-modal"


def _two(people, one="Yarrow deal", other="Xenon deal"):  # noqa: F811
    """(ada, bob's account, two rooms of ada's that bob is an admin of)."""
    ada, bob_u, here = _admin_of(people, one)
    there = _ok(ada.post("/rooms", json={"name": other}))
    _add(ada, there, bob_u, "admin")
    return ada, bob_u, here, there


def _go(held):
    while held:
        held.pop(0).continue_()


def _back(page):
    page.locator("#rooms-section").get_by_role("button", name="Back to the rooms").click()
    expect(page.locator(".rooms-card").first).to_be_visible(timeout=8000)


def _card(page, name):
    page.locator(".rooms-card", has_text=name).click()
    expect(page.locator(NAME)).to_have_text(name, timeout=8000)


def _line_of(page, ada, room, name):
    _write(ada, room["general_id"])
    line = page.locator(LINE, has_text=name)
    expect(line).to_be_visible(timeout=8000)
    return line.locator(".toast-open")


def _quay_and_berths(page, people, name="Pintail deal", role="admin"):  # noqa: F811
    """(ada, bob's account, the room, its two channels): Quay is open, Berths is in the list beside it."""
    ada, _bob, bob_u, room = _pair(people, name)
    if role != "member":
        _role(ada, room, bob_u, role)
    quay, berths = (_channel(ada, room["id"], n, [bob_u["id"]]) for n in ("Quay", "Berths"))
    _signed_in_and_listening(page, bob_u)
    _open(page, name)
    page.locator(".rooms-channel-item", has_text="Quay").click()
    expect(page.locator(TITLE)).to_have_text("Quay")
    page.wait_for_timeout(500)
    return ada, bob_u, room, quay, berths


def _spot(locator):
    box = locator.bounding_box()
    return box["x"] + box["width"] / 2, box["y"] + box["height"] / 2


def _said(who, channel):
    got = _ok(who.get(f"/chat/conversations/{channel}/messages?limit=20"))["messages"]
    return [m["text"] for m in got if m["kind"] == "text"]


# --------------------------------------------------------------------------- the next press after a pick

@pytest.mark.parametrize("press", ["Add people", "Rename", "Delete", "Leave", "the message box"])
def test_after_a_channel_is_picked_nothing_is_done_to_the_one_before(page: Page, people, errors, press):  # noqa: F811
    """Berths is picked; where Quay's button was, or its message box, is pressed before Berths is there. It went to
    Quay. Mutation: the part of the page being left not made inert (setOff): caught in each."""
    ada, bob_u, room, quay, berths = _quay_and_berths(page, people)
    spot = _spot(page.locator(BOX) if press == "the message box" else _channel_bar_button(page, press))
    held = _held(page, rf"/rooms/{room['id']}$")
    sent = []
    page.on("request", lambda r: sent.append((r.method, urlparse(r.url).path)) if r.method != "GET" else None)
    page.locator(".rooms-channel-item", has_text="Berths").click()
    _wait_for(page, lambda: held)
    expect(page.locator(".rooms-channel-item.active")).to_have_text(re.compile("Berths"))       # marked at once
    assert page.locator(".rooms-channel-item[aria-current]").count() == 1
    expect(page.locator(".rooms-channel")).to_have_attribute("aria-busy", "true")
    expect(page.locator(TITLE)).to_have_text("Quay")
    page.mouse.click(*spot)
    page.keyboard.type("ok")
    page.keyboard.press("Enter")
    page.wait_for_timeout(400)
    assert page.locator(".modal.active").count() == 0
    _go(held)
    expect(page.locator(TITLE)).to_have_text("Berths", timeout=8000)
    expect(page.locator(".rooms-channel")).not_to_have_attribute("aria-busy", "true")
    page.wait_for_timeout(400)
    assert [path for _method, path in sent if quay in path and not path.endswith("/read")] == []
    assert _said(ada, quay) == [] and page.locator(BOX).input_value() == ""
    page.locator(BOX).fill("for Berths")                        # and the new page works
    page.keyboard.press("Enter")
    _wait_for(page, lambda: _said(ada, berths) == ["for Berths"])
    assert _ours(errors) == []


@pytest.mark.parametrize("act", ["rename", "let in", "days", "close", "invite", "role", "remove", "new channel"])
def test_after_a_line_is_pressed_nothing_is_done_to_the_room_before(page: Page, people, errors, act):  # noqa: F811
    """Yarrow is open; Open is pressed on the line about a message in Xenon, and Yarrow's page is pressed before Xenon
    is there: nothing happens, in neither room. Mutation: as above: caught in each."""
    ada, bob_u, here, there = _two(people)
    _cy, cy_u = people("cy")
    _add(ada, here, cy_u)
    domain = _domain()
    _ok(ada.post(f"/rooms/{here['id']}/allow", json={"kind": "domain", "value": domain}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    _tab(page, {"invite": "Invitations", "role": "People", "remove": "People",
                "new channel": "Channels"}.get(act, "Settings"))
    if act == "rename":
        page.get_by_label("Name of the room").fill("Yarrow phase two")
    elif act == "let in":
        page.get_by_label("Domain or address to let in").fill("example.net")
    elif act == "days":
        page.get_by_label("Days to keep the room after closing").fill("30")
    elif act == "invite":
        page.get_by_label("Email address to invite").fill(f"eve@{domain}")
    button = {
        "rename": page.get_by_role("button", name="Rename", exact=True),
        "let in": page.get_by_role("button", name="Let in", exact=True),
        "days": page.get_by_role("button", name="Save the days"),
        "close": page.get_by_role("button", name="Close the room"),
        "invite": page.get_by_role("button", name="Invite", exact=True),
        "role": page.get_by_label(f"Role of {cy_u['_username']}"),
        "remove": page.get_by_role("button", name=f"Remove {cy_u['_username']}"),
        "new channel": page.locator(".rooms-new-channel"),
    }[act]
    button.scroll_into_view_if_needed()
    spot = _spot(button)
    line = _line_of(page, ada, there, "Xenon deal")
    held = _held(page, rf"/rooms/{there['id']}$")
    sent = []
    page.on("request", lambda r: sent.append((r.method, urlparse(r.url).path)) if r.method != "GET" else None)
    line.click()
    _wait_for(page, lambda: held)
    page.mouse.click(*spot)
    page.keyboard.press("Enter")
    page.wait_for_timeout(500)
    assert page.locator(".modal.active, #confirm-modal.active").count() == 0
    _go(held)
    expect(page.locator(NAME)).to_have_text("Xenon deal", timeout=8000)
    assert [path for _method, path in sent if path.startswith("/rooms/")] == []
    assert _ours(errors) == []


def test_a_sign_says_that_it_is_opening_only_when_that_takes_a_while(page: Page, people, errors):  # noqa: F811
    """Mutation: the sign shown at once, or never: caught."""
    _ada, _bob_u, room, _quay, _berths = _quay_and_berths(page, people)
    page.evaluate("""() => { window.__signs = 0; new MutationObserver((all) => all.forEach((m) => m.addedNodes.forEach(
        (n) => { if (n.classList && n.classList.contains('rooms-opening')) window.__signs += 1; })))
        .observe(document.getElementById('rooms-status'), { childList: true }); }""")
    _tab(page, "People")
    _tab(page, "Channels")
    assert page.evaluate("() => window.__signs") == 0
    frame = page.locator(".rooms-body").bounding_box()
    held = _held(page, rf"/rooms/{room['id']}$")
    page.locator(".rooms-tabs .tab-btn", has_text="People").click()
    _wait_for(page, lambda: held)
    expect(page.locator(".rooms-tabs .tab-btn.active")).to_have_text("People")
    expect(page.locator(SIGN)).to_have_text("Opening…")
    assert page.locator(".rooms-body").bounding_box() == frame              # it lies over the page and moves nothing
    _go(held)
    expect(page.locator(ROW).first).to_be_visible()
    expect(page.locator(SIGN)).to_have_count(0)
    assert _ours(errors) == []


@pytest.mark.parametrize("what", ["channel", "tab", "room", "list"])
def test_what_cannot_be_opened_leaves_the_page_as_it_was(page: Page, people, errors, what):  # noqa: F811
    """The answer is a 503: the page is alive again with its text and the caret in it, the mark goes back, and a line
    says it. Mutation: the page left inert after a refusal (stay): caught in each."""
    ada, bob_u, room, quay, _berths = _quay_and_berths(page, people)
    there = _ok(ada.post("/rooms", json={"name": "Xenon deal"}))
    _add(ada, there, bob_u, "admin")
    line = _line_of(page, ada, there, "Xenon deal") if what == "room" else None
    box = page.locator(BOX)
    box.fill("half a sentence")
    asked = {"channel": rf"/rooms/{room['id']}/channels$", "tab": rf"/rooms/{room['id']}/members$",
             "room": rf"/rooms/{there['id']}$", "list": r"/rooms$"}[what]
    _answers(page, asked, lambda route: route.fulfill(status=503, json={"detail": "Try again."})
             if route.request.method == "GET" else route.fallback())
    if what == "channel":
        page.locator(".rooms-channel-item", has_text="Berths").click()
    elif what == "tab":
        page.locator(".rooms-tabs .tab-btn", has_text="People").click()
    elif what == "room":
        line.click()
    else:
        page.locator("#rooms-section").get_by_role("button", name="Back to the rooms").click()
    expect(page.locator(TOAST, has_text="Try again").or_(page.locator(TOAST, has_text="could not be")).first
           ).to_be_visible(timeout=8000)
    page.wait_for_timeout(300)
    expect(page.locator(NAME)).to_have_text("Pintail deal")
    expect(page.locator(".rooms-channel-item.active")).to_have_text(re.compile("Quay"))
    expect(page.locator(".rooms-tabs .tab-btn.active")).to_have_text("Channels")
    expect(page.locator("#rooms-section [aria-busy], #rooms-section [inert]")).to_have_count(0)
    expect(page.locator(SIGN)).to_have_count(0)
    expect(box).to_have_value("half a sentence")
    box.press("End")
    page.keyboard.type(" more")
    page.keyboard.press("Enter")
    _wait_for(page, lambda: _said(ada, quay) == ["half a sentence more"])


def test_a_refused_opening_gives_the_focus_back(page: Page, people, errors):  # noqa: F811
    """A button of the page being left was pressed by keyboard: the page takes no key meanwhile, and once the answer is
    a refusal the button has the focus again and the sign is gone. Mutations: the focus not given back, the sign left
    standing (stay, arrived): caught."""
    _ada, bob_u, room = _admin_of(people, "Smew deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Smew deal")
    _tab(page, "People")
    held = _held(page, rf"/rooms/{room['id']}/invitations$")
    button = page.get_by_role("button", name="Invite by email")
    button.press("Enter")
    _wait_for(page, lambda: held)
    expect(page.locator(SIGN)).to_be_visible()
    expect(button).not_to_be_focused()
    held.pop(0).fulfill(status=503, json={"detail": "Try again."})
    expect(page.locator(TOAST, has_text="Try again")).to_be_visible(timeout=8000)
    expect(button).to_be_focused()
    expect(page.locator(SIGN)).to_have_count(0)
    expect(page.locator(".rooms-tabs .tab-btn.active")).to_have_text("People")


def test_another_pick_while_one_is_on_its_way_is_the_one_that_opens(page: Page, people, errors):  # noqa: F811
    """The way on stays open: the tabs, the channels, the way back. Mutation: the whole page made inert: caught."""
    _ada, _bob_u, room, _quay, _berths = _quay_and_berths(page, people)
    held = _held(page, rf"/rooms/{room['id']}$")
    page.locator(".rooms-channel-item", has_text="Berths").click()
    _wait_for(page, lambda: held)
    page.locator(".rooms-tabs .tab-btn", has_text="Files").click()
    _wait_for(page, lambda: len(held) > 1)
    expect(page.locator(".rooms-tabs .tab-btn.active")).to_have_text("Files")
    expect(page.locator(".rooms-channel-item.active")).to_have_text(re.compile("Quay"))     # that pick is given up
    _go(held)
    expect(page.locator(".rooms-channel-item")).to_have_count(0, timeout=8000)
    expect(page.locator(".rooms-tabs .tab-btn.active")).to_have_text("Files")
    page.wait_for_timeout(500)
    expect(page.locator(TITLE)).to_have_count(0)
    assert _ours(errors) == []


def test_a_change_on_the_way_does_not_bring_the_page_before_to_life(page: Page, people, errors):  # noqa: F811
    """Somebody is added while the person is on the way from People to Channels: the page being left is not drawn anew,
    with buttons that would work. Mutation: what changed read while something is asked for (follow): caught."""
    ada, bob_u, room = _admin_of(people, "Gadwall deal")
    _cy, cy_u = people("cy")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Gadwall deal")
    _tab(page, "People")
    page.wait_for_timeout(2500)
    held = _held(page, rf"/rooms/{room['id']}/channels$")
    page.locator(".rooms-tabs .tab-btn", has_text="Channels").click()
    _wait_for(page, lambda: held)
    _add(ada, room, cy_u)
    page.wait_for_timeout(2500)
    assert page.locator(".rooms-body").evaluate("(n) => n.inert")
    expect(page.locator(ROW)).to_have_count(2)
    _go(held)
    expect(page.locator(TITLE)).to_have_text("General", timeout=8000)
    _tab(page, "People")
    expect(page.locator(ROW)).to_have_count(3)
    assert _ours(errors) == []


def test_the_refusal_of_a_pick_given_up_changes_nothing(page: Page, people, errors):  # noqa: F811
    """Mutation: openRoom's check in its catch taken out (the page before comes alive under the one asked for, and a
    line speaks of the pick given up): caught."""
    _ada, _bob_u, room, _quay, _berths = _quay_and_berths(page, people)
    held = _held(page, rf"/rooms/{room['id']}$")
    page.locator(".rooms-channel-item", has_text="Berths").click()
    _wait_for(page, lambda: held)
    page.locator(".rooms-tabs .tab-btn", has_text="Files").click()
    _wait_for(page, lambda: len(held) > 1)
    held.pop(0).fulfill(status=503, json={"detail": "Try again."})
    page.wait_for_timeout(800)
    assert page.locator(TOAST).count() == 0                     # looked at now: a toast goes by itself
    expect(page.locator(".rooms-tabs .tab-btn.active")).to_have_text("Files")
    expect(page.locator("#rooms-section [inert]")).not_to_have_count(0)
    _go(held)
    expect(page.locator(".rooms-channel-item")).to_have_count(0, timeout=8000)
    expect(page.locator("#rooms-section [inert]")).to_have_count(0)


# --------------------------------------------------------------------------- a question names its room

def test_every_question_names_its_room_or_channel(page: Page, people, errors):  # noqa: F811
    """Mutations: the name taken out of any of them; a question for a text with the button of the one before it
    ("Leave" under "Add someone", showPrompt): caught there."""
    ada, bob_u, room = _admin_of(people, "Teal deal")
    _cy, cy_u = people("cy")
    _add(ada, room, cy_u)
    dom, other = _domain(), _domain()
    for d in (dom, other):
        _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": d}))
    _eve, eve_u = people("eve", role="external", domain=dom)
    _ok(ada.post(f"/rooms/{room['id']}/members", json={"user_id": eve_u["id"], "role": "manager"}))
    _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Teal deal")
    page.locator(".rooms-channel-item", has_text="Plans").click()
    expect(page.locator(TITLE)).to_have_text("Plans")

    def asks(words, button=None):
        dialog = page.locator(".modal.active, #confirm-modal.active").first
        expect(dialog).to_be_visible(timeout=8000)
        page.wait_for_timeout(150)
        text = dialog.inner_text()
        for word in words:
            assert word in text, (word, text)
        if button:
            expect(dialog.locator(".modal-footer .btn-primary")).to_have_text(button)
        page.keyboard.press("Escape")
        expect(dialog).to_be_hidden()

    page.locator(".rooms-new-channel").click()
    asks(['New channel in "Teal deal"'])
    for name, words in {"Add people": ['Add people to "Plans"', "Teal deal"], "Rename": ["Plans", "Teal deal"],
                        "Make internal": ["Plans", "Teal deal"], "Delete": ["Plans", "Teal deal"],
                        "Leave": ['Leave "Plans" in "Teal deal"?']}.items():
        _channel_bar_button(page, name).click()
        asks(words)
    _tab(page, "People")
    page.get_by_role("button", name="Add someone from this vault").click()
    asks(["Teal deal"], "Confirm")
    page.get_by_role("button", name=f"Remove {cy_u['_username']}").click()
    asks([cy_u["_username"], "Teal deal"], "Remove")
    page.locator(ROW, has_text=eve_u["_username"]).get_by_label("Overseer").click()
    asks([eve_u["_username"], "Teal deal"])
    page.get_by_role("button", name="Leave the room").click()
    asks(['Leave "Teal deal"?'], "Leave")
    _tab(page, "Files")
    page.get_by_role("button", name="New room vault").click()
    asks(["Teal deal"], "Confirm")
    _tab(page, "Settings")
    page.get_by_label("Domain or address to let in").fill("gmail.com")
    page.get_by_role("button", name="Let in", exact=True).click()
    asks(["gmail.com", "Teal deal"])
    page.get_by_role("button", name="Close the room").click()
    asks(["Teal deal"])
    assert [e for e in _ours(errors) if "409" not in e] == []       # gmail.com: refused until the question is answered


@pytest.mark.parametrize("answer", [True, False])
def test_leave_a_channel_asks_first(page: Page, people, errors, answer):  # noqa: F811
    """Mutation: left without the question (leaveChannel): caught."""
    ada, bob_u, room, quay, _berths = _quay_and_berths(page, people, role="member")     # an admin is in every channel
    _channel_bar_button(page, "Leave").click()
    expect(page.locator(QUESTION)).to_contain_text('Leave "Quay" in "Pintail deal"?')
    if answer:
        page.click("#confirm-modal-confirm-btn")
        expect(page.locator(".rooms-channel-item", has_text="Quay")).to_have_count(0, timeout=8000)
    else:
        page.keyboard.press("Escape")
        page.wait_for_timeout(600)
        expect(page.locator(TITLE)).to_have_text("Quay")
    there = [c for c in _ok(ada.get(f"/rooms/{room['id']}/channels"))["channels"] if c["id"] == quay]
    assert (bob_u["id"] in [p["id"] for p in there[0]["members"]]) is not answer
    assert _ours(errors) == []


@pytest.mark.parametrize("to", ["another room", "the chats"])
@pytest.mark.parametrize("what", ["add someone", "add people", "public domain"])
def test_no_question_opens_over_a_page_gone_on_to(page: Page, people, errors, what, to):  # noqa: F811
    """What a question needs is still being read; the person opens another room meanwhile, or another page of the app.
    The question opened over that one, and its answer went to the first room. Mutations: the check whether the person
    has gone on taken out of each, or the open page not looked at (goneOn): caught."""
    ada, bob_u, here, _there = _two(people)
    _cy, cy_u = people("cy")
    _add(ada, here, cy_u)
    _channel(ada, here["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    if what == "add someone":
        _tab(page, "People")
        held = _held(page, rf"/rooms/{here['id']}/people")
        page.get_by_role("button", name="Add someone from this vault").click()
        prompt = page.locator(".modal.active, #confirm-modal.active").first
        page.wait_for_timeout(400)
        if prompt.count():
            prompt.locator("input").fill("c")
            page.keyboard.press("Enter")
    elif what == "add people":
        page.locator(".rooms-channel-item", has_text="Plans").click()
        expect(page.locator(TITLE)).to_have_text("Plans")
        held = _held(page, rf"/rooms/{here['id']}/(members|people)")
        _channel_bar_button(page, "Add people").click()
    else:
        _tab(page, "Settings")
        held = _held(page, rf"/rooms/{here['id']}/allow$", "POST")
        page.get_by_label("Domain or address to let in").fill("gmail.com")
        page.get_by_role("button", name="Let in", exact=True).click()
    _wait_for(page, lambda: held)
    if to == "another room":
        _back(page)
        _card(page, "Xenon deal")
    else:
        page.click("#nav-chats")
        expect(page.locator("#chats-section")).to_be_visible()
    _go(held)
    page.wait_for_timeout(1500)
    assert page.locator(".modal.active, #confirm-modal.active").count() == 0
    if to == "another room":
        expect(page.locator(NAME)).to_have_text("Xenon deal")


def test_no_question_takes_the_place_of_another_one(page: Page, people, errors):  # noqa: F811
    """The people who may be added are still looked up as the person asks to leave the room: that question stays, and is
    the one answered. Mutation: an open dialog not looked at (tooLate): caught."""
    _ada, bob_u, room = _admin_of(people, "Sheldrake deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Sheldrake deal")
    _tab(page, "People")
    held = _held(page, rf"/rooms/{room['id']}/people")
    page.get_by_role("button", name="Add someone from this vault").click()
    _wait_for(page, lambda: held)
    page.get_by_role("button", name="Leave the room").click()
    expect(page.locator(QUESTION)).to_contain_text('Leave "Sheldrake deal"?')
    _go(held)
    page.wait_for_timeout(1000)
    expect(page.locator(QUESTION)).to_contain_text('Leave "Sheldrake deal"?')
    expect(page.locator("#confirm-modal-input")).to_be_hidden()
    page.keyboard.press("Escape")


# --------------------------------------------------------------------------- an answer that comes late

@pytest.mark.parametrize("part", ["room", "channels"])
def test_a_late_reading_does_not_bring_the_room_before_back(page: Page, people, errors, part):  # noqa: F811
    """The room is read again as another one is opened from a line, so no list is read in between. Mutation: either
    check after an answer taken out (followRoom): caught in its own case."""
    ada, bob_u, first, second = _two(people, "Merlin deal", "Hobby deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Merlin deal")
    page.wait_for_timeout(2500)
    line = _line_of(page, ada, second, "Hobby deal")
    held = _held(page, rf"/rooms/{first['id']}{'/channels' if part == 'channels' else ''}$")
    _ok(ada.patch(f"/rooms/{first['id']}", json={"name": "Merlin two"}))
    _wait_for(page, lambda: held)
    line.click()
    expect(page.locator(NAME)).to_have_text("Hobby deal", timeout=8000)
    page.locator(BOX).fill("for Hobby")
    _go(held)
    page.wait_for_timeout(1500)
    expect(page.locator(NAME)).to_have_text("Hobby deal")
    expect(page.locator(BOX)).to_have_value("for Hobby")


@pytest.mark.parametrize("part", ["room", "channels"])
def test_of_two_rooms_asked_for_the_last_one_stays(page: Page, people, errors, part):  # noqa: F811
    """Nor is more of the first one read. Mutation: openRoom's check after either answer taken out: caught there."""
    _ada, bob_u, here, _there = _two(people)
    _signed_in_and_listening(page, bob_u)
    page.click("#nav-rooms")
    more = []
    page.on("request", lambda r: more.append(r.url) if r.url.endswith(f"/rooms/{here['id']}/channels") else None)
    held = _held(page, rf"/rooms/{here['id']}$" if part == "room" else rf"/rooms/{here['id']}/channels$")
    page.locator(".rooms-card", has_text="Yarrow deal").click()
    _wait_for(page, lambda: held)
    _card(page, "Xenon deal")
    page.locator(BOX).fill("for Xenon")
    _go(held)
    page.wait_for_timeout(1500)
    expect(page.locator(NAME)).to_have_text("Xenon deal")
    expect(page.locator(BOX)).to_have_value("for Xenon")
    assert len(more) == (0 if part == "room" else 1), more


def test_back_to_the_rooms_as_one_is_on_its_way(page: Page, people, errors):  # noqa: F811
    """The room does not come over the list, and the list follows changes. Mutation: the list without a turn of its
    own, or the room still taken as asked for: caught."""
    ada, bob_u, here, there = _two(people)
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    page.wait_for_timeout(2500)
    line = _line_of(page, ada, there, "Xenon deal")
    held = _held(page, rf"/rooms/{there['id']}$")
    line.click()
    _wait_for(page, lambda: held)
    _back(page)
    expect(page.locator(".rooms-card")).to_have_count(2)
    _go(held)
    page.wait_for_timeout(1500)
    expect(page.locator(".rooms-list")).to_have_count(1)
    expect(page.locator(NAME)).to_have_count(0)
    _ok(ada.patch(f"/rooms/{here['id']}", json={"name": "Yarrow two"}))
    expect(page.locator(".rooms-card", has_text="Yarrow two")).to_have_count(1, timeout=8000)


def test_the_list_does_not_come_over_a_tab_picked_after_it(page: Page, people, errors):  # noqa: F811
    """Mutation: showList's check of its turn taken out: caught."""
    _quay_and_berths(page, people)
    held = _held(page, r"/rooms$")
    page.locator("#rooms-section").get_by_role("button", name="Back to the rooms").click()
    _wait_for(page, lambda: held)
    _tab(page, "People")
    expect(page.locator(ROW).first).to_be_visible()
    _go(held)
    page.wait_for_timeout(800)
    expect(page.locator(NAME)).to_have_text("Pintail deal")
    expect(page.locator(ROW).first).to_be_visible()
    assert _ours(errors) == []


def test_rooms_pressed_later_stays_where_the_person_is(page: Page, people, errors):  # noqa: F811
    """A room opened from a line is not opened again by the next press on Rooms. Mutation: what was asked for from
    elsewhere kept after it was followed (openPage): caught."""
    ada, bob_u, _here, there = _two(people)
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    page.wait_for_timeout(2500)
    _line_of(page, ada, there, "Xenon deal").click()
    expect(page.locator(NAME)).to_have_text("Xenon deal", timeout=8000)
    _back(page)
    _card(page, "Yarrow deal")
    page.click("#nav-rooms")
    page.wait_for_timeout(1500)
    expect(page.locator(NAME)).to_have_text("Yarrow deal")


def test_a_room_left_late_leaves_the_other_one_open(page: Page, people, errors):  # noqa: F811
    """And says which room was left. Mutation: the room not looked at (outOfTheRoom), or nothing said: caught."""
    _ada, bob_u, here, _there = _two(people)
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    _tab(page, "People")
    held = _held(page, rf"/rooms/{here['id']}/members/{bob_u['id']}$", "DELETE")
    page.get_by_role("button", name="Leave the room").click()
    page.click("#confirm-modal-confirm-btn")
    _wait_for(page, lambda: held)
    _back(page)
    _card(page, "Xenon deal")
    page.locator(BOX).fill("for Xenon")
    _go(held)
    expect(page.locator(TOAST, has_text='You left "Yarrow deal".')).to_be_visible(timeout=8000)
    page.wait_for_timeout(1000)
    expect(page.locator(NAME)).to_have_text("Xenon deal")
    expect(page.locator(BOX)).to_have_value("for Xenon")


@pytest.mark.parametrize("since", ["a tab", "a channel on its way"])
def test_a_channel_left_late_leaves_what_was_picked_since(page: Page, people, errors, since):  # noqa: F811
    """Mutation: the room's first channel opened whether or not the person has gone on (again): caught in the second."""
    ada, bob_u, room, quay, _berths = _quay_and_berths(page, people, role="member")
    held = _held(page, rf"/rooms/{room['id']}/channels/{quay}/members/{bob_u['id']}$", "DELETE")
    _channel_bar_button(page, "Leave").click()
    page.click("#confirm-modal-confirm-btn")
    _wait_for(page, lambda: held)
    if since == "a tab":
        _tab(page, "People")
        _go(held)
        expect(page.locator(TOAST, has_text='You left "Quay".')).to_be_visible(timeout=8000)
        page.wait_for_timeout(1000)
        expect(page.locator(".rooms-tabs .tab-btn.active")).to_have_text("People")
        expect(page.locator(ROW).first).to_be_visible()
    else:
        opening = _held(page, rf"/rooms/{room['id']}$")
        page.locator(".rooms-channel-item", has_text="Berths").click()
        _wait_for(page, lambda: opening)
        _go(held)
        expect(page.locator(TOAST, has_text='You left "Quay".')).to_be_visible(timeout=8000)
        for _ in range(20):
            _go(opening)
            page.wait_for_timeout(100)
        expect(page.locator(TITLE)).to_have_text("Berths")
    there = [c for c in _ok(ada.get(f"/rooms/{room['id']}/channels"))["channels"] if c["id"] == quay]
    assert bob_u["id"] not in [p["id"] for p in there[0]["members"]]
    assert _ours(errors) == []


@pytest.mark.parametrize("answered", ["before the page is drawn", "after it is drawn", "never"])
def test_a_channel_deleted_late_goes_from_the_list_read_before(page: Page, people, errors, answered):  # noqa: F811
    """Quay is deleted, Berths is picked, and the list of channels that comes with Berths was read while Quay was still
    there: Quay goes from it all the same, also when the answer to the deletion is lost on its way. Mutation: what
    changed while a page was on its way forgotten once it is drawn (drawRoom): caught in the first."""
    ada, _bob_u, room, quay, _berths = _quay_and_berths(page, people)
    deletion = _held(page, rf"/rooms/{room['id']}/channels/{quay}$", "DELETE")
    _channel_bar_button(page, "Delete").click()
    page.click("#confirm-modal-confirm-btn")
    _wait_for(page, lambda: deletion)
    lists = []
    page.route(re.compile(rf"/rooms/{room['id']}/channels$"), lambda r: lists.append((r, r.fetch())), times=1)
    page.locator(".rooms-channel-item", has_text="Berths").click()
    _wait_for(page, lambda: lists)
    route, read = lists[0]
    assert len(read.json()["channels"]) == 3
    if answered == "before the page is drawn":
        _go(deletion)
        page.wait_for_timeout(700)
    route.fulfill(response=read)
    expect(page.locator(TITLE)).to_have_text("Berths", timeout=8000)
    if answered == "after it is drawn":
        expect(page.locator(".rooms-channel-item")).to_have_count(3)
        _go(deletion)
    elif answered == "never":
        lost = deletion.pop()
        lost.fetch()
        lost.abort()
    expect(page.locator(".rooms-channel-item")).to_have_count(2, timeout=15000)
    expect(page.locator(".rooms-channel-item", has_text="Quay")).to_have_count(0)
    assert len(_ok(ada.get(f"/rooms/{room['id']}/channels"))["channels"]) == 2
    assert [e for e in _ours(errors) if answered != "never" or "ERR_FAILED" not in str(e)] == []


def test_a_link_is_not_shown_on_another_rooms_invitations(page: Page, people, errors):  # noqa: F811
    """The other room's Invitations are open as the answer comes: the link comes in a window of its own, with the
    address and the room. Mutation: the room not looked at (showLink): caught."""
    ada, bob_u, here, _there = _two(people)
    domain = _domain()
    _ok(ada.post(f"/rooms/{here['id']}/allow", json={"kind": "domain", "value": domain}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    _tab(page, "Invitations")
    held = _held(page, rf"/rooms/{here['id']}/invitations$", "POST")
    page.get_by_label("Email address to invite").fill(f"eve@{domain}")
    page.get_by_role("button", name="Invite", exact=True).click()
    _wait_for(page, lambda: held)
    _back(page)
    _card(page, "Xenon deal")
    _tab(page, "Invitations")
    _go(held)
    dialog = page.locator(".modal.active")
    expect(dialog).to_contain_text(f"Invitation link for eve@{domain}", timeout=8000)
    expect(dialog).to_contain_text("Yarrow deal")
    expect(page.locator(LINK)).to_have_count(0)


def test_the_next_address_stays_as_the_link_comes(page: Page, people, errors):  # noqa: F811
    """Mutation: the box emptied whatever is in it by then: caught."""
    ada, bob_u, here, _there = _two(people)
    domain = _domain()
    _ok(ada.post(f"/rooms/{here['id']}/allow", json={"kind": "domain", "value": domain}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    _tab(page, "Invitations")
    held = _held(page, rf"/rooms/{here['id']}/invitations$", "POST")
    box = page.get_by_label("Email address to invite")
    box.fill(f"eve@{domain}")
    page.get_by_role("button", name="Invite", exact=True).click()
    _wait_for(page, lambda: held)
    box.fill(f"pat@{domain}")
    _go(held)
    expect(page.locator(LINK)).to_have_count(1, timeout=8000)
    expect(page.locator("#rooms-section .rooms-link")).to_contain_text(f"Invitation link for eve@{domain}")
    page.wait_for_timeout(1000)
    expect(box).to_have_value(f"pat@{domain}")


def test_the_second_factor_of_another_room_is_not_said_here(page: Page, people, errors):  # noqa: F811
    """Mutation: the room not looked at (factorIs): caught."""
    _ada, bob_u, here, _there = _two(people)
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    _tab(page, "Settings")
    held = _held(page, rf"/rooms/{here['id']}/second-factor$", "PUT")
    page.get_by_label("Ask for a sign-in with a second factor").check()
    _wait_for(page, lambda: held)
    _back(page)
    _card(page, "Xenon deal")
    held.pop().fulfill(status=200, json={"required": True, "without_factor": 0})
    expect(page.locator(TOAST, has_text="Yarrow deal")).to_be_visible(timeout=8000)
    page.wait_for_timeout(500)
    expect(page.locator(".rooms-room-head")).not_to_contain_text("Second factor")


def test_the_last_press_on_the_second_factor_decides(page: Page, people, errors):  # noqa: F811
    """Ticked and unticked while the first answer is on its way: the answers crossed, and the box said one thing, the
    room another. Now one is sent after the other. Mutation: each press sent at once: caught."""
    _ada, bob_u, room = _admin_of(people, "Curlew deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Curlew deal")
    _tab(page, "Settings")
    sent = []
    held = []

    def answer(route):
        if route.request.method != "PUT":
            return route.fallback()
        sent.append(json.loads(route.request.post_data)["required"])
        return held.append(route)
    _answers(page, rf"/rooms/{room['id']}/second-factor$", answer)
    box = page.get_by_label("Ask for a sign-in with a second factor")
    box.click()
    _wait_for(page, lambda: held)
    box.click()
    page.wait_for_timeout(400)
    assert sent == [True]                                       # the second one waits for the first one's answer
    held.pop().fulfill(status=200, json={"required": True, "without_factor": 0})
    _wait_for(page, lambda: held)
    assert sent == [True, False]
    held.pop().fulfill(status=200, json={"required": False, "without_factor": 0})
    page.wait_for_timeout(600)
    expect(box).not_to_be_checked()
    expect(page.locator(".rooms-room-head")).not_to_contain_text("Second factor")
    assert len(sent) == 2 and _ours(errors) == []


def test_a_channel_made_late_leaves_the_other_room_open(page: Page, people, errors):  # noqa: F811
    """And is said. Mutation: the room not looked at (again), or nothing said: caught."""
    _ada, bob_u, here, _there = _two(people)
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    held = _held(page, rf"/rooms/{here['id']}/channels$", "POST")
    page.locator(".rooms-new-channel").click()
    page.get_by_label("Name of the channel").fill("Terms")
    page.get_by_role("button", name="Make the channel").click()
    _wait_for(page, lambda: held)
    _back(page)
    _card(page, "Xenon deal")
    page.locator(BOX).fill("for Xenon")
    _go(held)
    said = page.locator(TOAST, has_text="Terms")
    expect(said).to_be_visible(timeout=8000)
    expect(said).to_contain_text("Yarrow deal")
    page.wait_for_timeout(1000)
    expect(page.locator(NAME)).to_have_text("Xenon deal")
    expect(page.locator(BOX)).to_have_value("for Xenon")


def test_a_channel_made_late_does_not_take_the_pick(page: Page, people, errors):  # noqa: F811
    """Another channel was picked meanwhile and is on its way. Mutation: the new channel opened whatever was pressed
    since (again): caught."""
    ada, bob_u, here, _there = _two(people)
    _channel(ada, here["id"], "Berths", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    made = _held(page, rf"/rooms/{here['id']}/channels$", "POST")
    page.locator(".rooms-new-channel").click()
    page.get_by_label("Name of the channel").fill("Terms")
    page.get_by_role("button", name="Make the channel").click()
    _wait_for(page, lambda: made)
    held = _held(page, rf"/rooms/{here['id']}$")
    page.locator(".rooms-channel-item", has_text="Berths").click()
    _wait_for(page, lambda: held)
    _go(made)
    page.wait_for_timeout(1000)
    for _ in range(20):
        _go(held)
        page.wait_for_timeout(100)
    expect(page.locator(TITLE)).to_have_text("Berths")


def test_a_channel_made_late_leaves_who_is_writing_where_they_are(page: Page, people, errors):  # noqa: F811
    """They went on to write in the open channel while the new one was made: it is said and stands in the list.
    Mutation: the message box not looked at (R.wrote): caught."""
    ada, bob_u, room, quay, _berths = _quay_and_berths(page, people)
    made = _held(page, rf"/rooms/{room['id']}/channels$", "POST")
    page.locator(".rooms-new-channel").click()
    page.get_by_label("Name of the channel").fill("Terms")
    page.get_by_role("button", name="Make the channel").click()
    _wait_for(page, lambda: made)
    page.locator(BOX).click()
    page.keyboard.type("as I was say")
    _go(made)
    expect(page.locator(TOAST, has_text='The channel "Terms" is made.')).to_be_visible(timeout=8000)
    expect(page.locator(".rooms-channel-item", has_text="Terms")).to_be_visible(timeout=8000)
    page.keyboard.type("ing")
    page.keyboard.press("Enter")
    _wait_for(page, lambda: _said(ada, quay) == ["as I was saying"])
    expect(page.locator(TITLE)).to_have_text("Quay")
    assert _ours(errors) == []


def test_a_room_made_late_does_not_take_the_page(page: Page, people, errors):  # noqa: F811
    """New room, and while it is made another one is opened. Mutation: the new room opened all the same: caught."""
    ada, ada_u = people("ada")
    _ok(ada.post("/rooms", json={"name": "Xenon deal"}))
    _signed_in_and_listening(page, ada_u)
    page.click("#nav-rooms")
    held = _held(page, r"/rooms$", "POST")
    page.locator(".rooms-new-room").first.click()
    page.fill("#confirm-modal-input", "Terms deal")
    page.click("#confirm-modal-confirm-btn")
    _wait_for(page, lambda: held)
    _card(page, "Xenon deal")
    page.locator(BOX).fill("for Xenon")
    _go(held)
    expect(page.locator(TOAST, has_text='The room "Terms deal" is made.')).to_be_visible(timeout=8000)
    page.wait_for_timeout(1000)
    expect(page.locator(NAME)).to_have_text("Xenon deal")
    expect(page.locator(BOX)).to_have_value("for Xenon")


def test_a_room_handed_over_late_takes_nobody_away(page: Page, people, errors):  # noqa: F811
    """An administrator hands a room over and opens another one while that is done. Mutation: the list of every room
    opened all the same (handOver): caught."""
    ada, ada_u = people("ada", role="admin")
    here, _there = (_ok(ada.post("/rooms", json={"name": name})) for name in ("Yarrow deal", "Xenon deal"))
    someone = {"id": "someone", "username": "maximiliane", "email": "maximiliane@example.com"}
    held = []
    who = {"people": [someone], "who": "", "missing": []}
    page.route(re.compile(rf"/admin/rooms/{here['id']}/hand-over"), lambda route: held.append(route)
               if route.request.method == "POST" else route.fulfill(json=who))
    _signed_in_and_listening(page, ada_u)
    page.click("#nav-rooms")
    page.get_by_role("button", name="Every room").click()
    row = page.locator(f'.rooms-table tr[data-room="{here["id"]}"]')
    row.get_by_role("button", name="Hand Yarrow deal over").click()
    page.locator(".rooms-pick-row", has_text="maximiliane").locator("input").check()
    page.locator(".rooms-modal").get_by_role("button", name="Hand over", exact=True).click()
    page.click("#confirm-modal-confirm-btn")
    _wait_for(page, lambda: held)
    _back(page)
    _card(page, "Xenon deal")
    page.locator(BOX).fill("for Xenon")
    held.pop().fulfill(json={})
    expect(page.locator(TOAST, has_text='maximiliane is an admin of "Yarrow deal".')).to_be_visible(timeout=8000)
    page.wait_for_timeout(1000)
    expect(page.locator(NAME)).to_have_text("Xenon deal")
    expect(page.locator(BOX)).to_have_value("for Xenon")
    assert _ours(errors) == []


@pytest.mark.parametrize("button", ["Files", "Add files"])
def test_a_channels_files_do_not_open_over_a_page_gone_on_to(page: Page, people, errors, button):  # noqa: F811
    """Mutation: the check whether the person has gone on taken out (channelFiles, and still() of openVault): caught."""
    ada, bob_u, here, _there = _two(people)
    _ok(ada.post(f"/rooms/{here['id']}/channels/{here['general_id']}/vault", json={}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    expect(_channel_bar_button(page, "Add files")).to_be_visible(timeout=8000)
    held = _held(page, r"/vaults/[0-9a-f-]{36}$")
    _channel_bar_button(page, button).click()
    _wait_for(page, lambda: held)
    _back(page)
    _card(page, "Xenon deal")
    page.locator(BOX).fill("for Xenon")
    _go(held)
    page.wait_for_timeout(2000)
    expect(page.locator(NAME)).to_be_visible()
    expect(page.locator(NAME)).to_have_text("Xenon deal")
    expect(page.locator(BOX)).to_have_value("for Xenon")
    expect(page.locator("#vault-view-section")).to_be_hidden()


def test_a_late_vault_does_not_come_under_an_open_picker(page: Page, people, errors):  # noqa: F811
    """Add files in Quay is slow; the files of Berths are opened instead, and its picker. Quay's answer came then, and
    the files chosen went into Quay's vault. Mutation: the order of the openings not looked at (openVault): caught."""
    ada, _bob_u, room, quay, berths = _quay_and_berths(page, people)
    vaults = {c: _ok(ada.post(f"/rooms/{room['id']}/channels/{c}/vault", json={}))["id"] for c in (quay, berths)}
    held = _held(page, rf"/vaults/{vaults[quay]}$")
    _channel_bar_button(page, "Files").click()
    _wait_for(page, lambda: held)
    page.evaluate("(id) => { openVault(id, { from: 'vaults' }); }", vaults[berths])
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
    with page.expect_file_chooser() as chooser:
        page.click("#upload-file-btn")
    _go(held)
    page.wait_for_timeout(1500)
    chooser.value.set_files({"name": "terms.txt", "mimeType": "text/plain", "buffer": b"terms"})

    def names(vault):
        return [f["name"] for f in _ok(ada.get(f"/vaults/{vault}/files"))["items"]]
    _wait_for(page, lambda: names(vaults[berths]) == ["terms.txt"], 15)
    assert names(vaults[quay]) == []


def test_files_chosen_for_another_folder_are_not_added(page: Page, people, errors):  # noqa: F811
    """The picker was opened for one vault and another is open as the files are chosen: they go nowhere, and that is
    said. Mutation: the place not looked at as they are chosen: caught."""
    ada, _bob_u, room, quay, berths = _quay_and_berths(page, people)
    vaults = {c: _ok(ada.post(f"/rooms/{room['id']}/channels/{c}/vault", json={}))["id"] for c in (quay, berths)}
    page.evaluate("(id) => openVault(id)", vaults[quay])
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
    with page.expect_file_chooser() as chooser:
        page.click("#upload-file-btn")
    page.evaluate("(id) => openVault(id)", vaults[berths])
    page.wait_for_function("(id) => state.currentVaultId === id && state.unlockedVaultId === id", arg=vaults[berths])
    chooser.value.set_files({"name": "terms.txt", "mimeType": "text/plain", "buffer": b"terms"})
    expect(page.locator(TOAST, has_text="Another folder is open now")).to_be_visible(timeout=5000)
    page.wait_for_timeout(1500)
    for vault in vaults.values():
        assert _ok(ada.get(f"/vaults/{vault}/files"))["items"] == []


def test_a_channel_renamed_late_says_where(page: Page, people, errors):  # noqa: F811
    """A refusal that comes with another room on the page names the room it was about. Mutation: the name left out of
    what a refusal says (fail): caught."""
    _ada, bob_u, here, _there = _two(people)
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    _tab(page, "Settings")
    held = _held(page, rf"/rooms/{here['id']}$", "PATCH")
    page.get_by_label("Name of the room").fill("Yarrow phase two")
    page.get_by_role("button", name="Rename", exact=True).click()
    _wait_for(page, lambda: held)
    _back(page)
    _card(page, "Xenon deal")
    held.pop().fulfill(status=409, json={"detail": "This room is closed."})
    expect(page.locator(TOAST, has_text="This room is closed.")).to_contain_text("Yarrow deal", timeout=8000)


def test_a_change_saved_late_is_not_the_other_rooms_own(page: Page, people, errors):  # noqa: F811
    """The name of one room is saved once the settings of another are being filled in; what somebody else changes there
    is still told and not drawn over it. Mutation: the late change counted for the room on the page (again): caught."""
    ada, bob_u, here, there = _two(people)
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    _tab(page, "Settings")
    held = _held(page, rf"/rooms/{here['id']}$", "PATCH")
    page.get_by_label("Name of the room").fill("Yarrow phase two")
    page.get_by_role("button", name="Rename", exact=True).click()
    _wait_for(page, lambda: held)
    _back(page)
    _card(page, "Xenon deal")
    _tab(page, "Settings")
    page.get_by_label("Domain or address to let in").fill("company.exam")
    _go(held)
    expect(page.locator(TOAST, has_text="Saved.")).to_contain_text("Yarrow deal", timeout=8000)
    page.wait_for_timeout(2500)
    _ok(ada.patch(f"/rooms/{there['id']}", json={"name": "Xenon phase two"}))
    expect(page.locator(SAID)).to_contain_text("This room changed while you were filling this in.", timeout=8000)
    expect(page.get_by_label("Domain or address to let in")).to_have_value("company.exam")
    assert _ours(errors) == []


def test_an_invitation_of_the_account_signed_out_is_not_shown_to_the_next(page: Page, people, errors):  # noqa: F811
    """Signed out as the invitation is made, and another person in: its link is not shown to them. More than one thing
    sees to it: the page is loaded anew, the answers to a session that has ended are dropped (apiRequest), and the
    dialog looks at the session itself."""
    ada, bob_u, here, _there = _two(people)
    _dan, dan_u = people("dan")
    domain = _domain()
    _ok(ada.post(f"/rooms/{here['id']}/allow", json={"kind": "domain", "value": domain}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    _tab(page, "Invitations")
    held = _held(page, rf"/rooms/{here['id']}/invitations$", "POST")
    page.get_by_label("Email address to invite").fill(f"eve@{domain}")
    page.get_by_role("button", name="Invite", exact=True).click()
    _wait_for(page, lambda: held)
    page.evaluate("() => logout()")
    expect(page.locator("#login-screen")).to_be_visible(timeout=10000)
    page.wait_for_timeout(2000)
    page.fill("#username", dan_u["_username"])
    page.fill("#password", dan_u["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    held.pop().fulfill(status=200, json={"sent": False, "link": "/#room-invite=not-a-real-link"})
    page.wait_for_timeout(1500)
    expect(page.locator(".modal.active")).to_have_count(0)


def test_settings_go_with_the_role(page: Page, people, errors):  # noqa: F811
    """No longer an admin of the room, on its Settings. Mutation: the tab kept (followRoom): caught."""
    ada, bob_u, here, _there = _two(people)
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    _tab(page, "Settings")
    page.wait_for_timeout(2500)
    _role(ada, here, bob_u, "member")
    expect(page.locator(".rooms-tabs .tab-btn", has_text="Settings")).to_have_count(0, timeout=8000)
    page.wait_for_timeout(500)
    expect(page.locator(".rooms-tabs .tab-btn.active")).to_have_text("Channels")
    expect(page.get_by_label("Name of the room")).to_have_count(0)


def test_a_message_goes_to_the_channel_it_was_written_in(page: Page, people, errors):  # noqa: F811
    """A line about Xenon is pressed as a member of both, and an answer is written in it: it goes to Xenon."""
    ada, _bob, bob_u, here = _pair(people, "Yarrow deal")
    there = _ok(ada.post("/rooms", json={"name": "Xenon deal"}))
    _add(ada, there, bob_u, "member")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    line = _line_of(page, ada, there, "Xenon deal")
    line.click()
    expect(page.locator(NAME)).to_have_text("Xenon deal", timeout=8000)
    page.locator(BOX).fill("yes, we take it")
    page.keyboard.press("Enter")
    _wait_for(page, lambda: "yes, we take it" in _said(ada, there["general_id"]))
    assert _said(ada, here["general_id"]) == []
    assert _ours(errors) == []
