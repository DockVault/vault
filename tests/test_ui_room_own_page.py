"""UI: a secure room's page is one room's (static/js/rooms.js).

  * what is pressed on it goes to the room it shows, also while another room is on its way; closing and erasing name it;
  * a face keeps its width beside a long name.
"""
import re
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, expect

from test_ui_room_changes import LINE, _add, _open, _ours
from test_ui_rooms import (_channel, _channel_bar_button, _ok, _pair, _signed_in_and_listening, _write, errors, people)  # noqa: F401 -- two are fixtures

pytestmark = pytest.mark.ui

NAME = ".rooms-room-name"
ROW = ".rooms-people tbody tr"


def _tab(page: Page, name):
    now = page.locator(".rooms-tabs .tab-btn.active")
    if now.inner_text() != name:
        page.locator(".rooms-tabs .tab-btn", has_text=name).click()
    expect(now).to_have_text(name)


def _role(who, room, user, role):
    _ok(who.patch(f"/rooms/{room['id']}/members/{user['id']}", json={"role": role}))


def _admin_of(people, name):  # noqa: F811
    """(ada, bob's account, the room): bob is an admin of a room of ada's."""
    ada, _bob, bob_u, room = _pair(people, name)
    _role(ada, room, bob_u, "admin")
    return ada, bob_u, room


def _held(page: Page, pattern, method="GET"):
    """The requests that match wait in the list, for the test to let them go on."""
    held = []
    page.route(re.compile(pattern),
               lambda route: held.append(route) if route.request.method == method else route.fallback())
    return held


def _wait_for(page: Page, what, seconds=8):
    for _ in range(seconds * 10):
        if what():
            return
        page.wait_for_timeout(100)
    assert what()


@pytest.mark.parametrize("act", ["rename", "add someone", "remove", "new channel", "message", "close", "erase"])
def test_what_is_pressed_goes_to_the_room_on_the_page_while_another_is_on_its_way(page: Page, people, errors, act):  # noqa: F811,E501
    """A new message in Xenon is told in a line; Open is pressed on it, and before Xenon's answer is there something
    is done on Yarrow's page. It went to Xenon: renamed, someone let in, or closed for good. Mutation: the room asked
    for taken as the room of the page (want): caught in each but the message, which went to its own channel before."""
    ada, bob_u, here = _admin_of(people, "Yarrow deal")
    there = _ok(ada.post("/rooms", json={"name": "Xenon deal"}))
    _add(ada, there, bob_u, "admin")
    _cy, cy_u = people("cy")
    _add(ada, here, cy_u)
    _dan, dan_u = people("dan")
    if act == "erase":
        _ok(ada.post(f"/rooms/{here['id']}/close", json={}))
    before = _ok(ada.get(f"/rooms/{there['id']}"))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Yarrow deal")
    tab = {"add someone": "People", "remove": "People", "new channel": "Channels",
           "message": "Channels"}.get(act, "Settings")
    _tab(page, tab)
    row = page.locator(ROW, has_text=cy_u["_username"])
    _write(ada, there["general_id"])
    line = page.locator(LINE)
    expect(line).to_have_text(re.compile("Xenon deal"), timeout=6000)
    held = _held(page, rf"/rooms/{there['id']}$")
    sent = []
    page.on("request", lambda r: sent.append((r.method, urlparse(r.url).path)) if r.method != "GET" else None)
    line.locator(".toast-open").click()
    _wait_for(page, lambda: held)
    expect(page.locator(NAME)).to_have_text("Yarrow deal")
    ask = page.locator("#confirm-modal")
    if act == "rename":
        page.get_by_label("Name of the room").fill("Yarrow phase two")
        page.get_by_role("button", name="Rename", exact=True).click()
    elif act == "add someone":
        page.get_by_role("button", name="Add someone from this vault").click()
        prompt = page.locator(".modal.active")
        prompt.locator("input").fill(dan_u["_username"])
        page.keyboard.press("Enter")
        pick = page.locator(".modal.active", has=page.locator(".rooms-pick"))
        pick.locator(".rooms-pick-row", has_text=dan_u["_username"]).locator("input").check()
        pick.get_by_role("button", name="Add").click()
    elif act == "remove":
        row.get_by_role("button", name=f"Remove {cy_u['_username']}").click()
        page.click("#confirm-modal-confirm-btn")
    elif act == "new channel":
        page.locator(".rooms-new-channel").click()
        page.get_by_label("Name of the channel").fill("Terms")
        page.get_by_role("button", name="Make the channel").click()
    elif act == "message":
        page.locator("#rooms-section .chat-input").fill("for Yarrow")
        page.keyboard.press("Enter")
    else:
        # Asked on Yarrow's page, answered with Xenon's behind it: the question says which room it is about.
        page.get_by_role("button", name="Close the room" if act == "close" else "Delete the room now").click()
        expect(ask).to_contain_text("Yarrow deal")
        held.pop().continue_()
        expect(page.locator(NAME)).to_have_text("Xenon deal", timeout=8000)
        if act == "erase":
            ask.locator("input").fill("Yarrow deal")
        page.click("#confirm-modal-confirm-btn")
    its = {here["id"], here["general_id"]}

    def done_here():
        return any(part in its for _method, path in sent for part in path.split("/"))
    _wait_for(page, done_here)
    for route in held:
        route.continue_()
    expect(page.locator(NAME)).to_have_text("Xenon deal", timeout=8000)
    page.wait_for_timeout(500)
    other = {there["id"], there["general_id"]}
    assert [path for _method, path in sent if other & set(path.split("/")) and not path.endswith("/read")] == []
    now = _ok(ada.get(f"/rooms/{there['id']}"))
    assert (now["name"], now["state"], now["members"]) == ("Xenon deal", "active", before["members"])
    assert _ok(ada.get(f"/rooms/{there['id']}/invitations"))["invitations"] == []
    if act == "erase":
        assert ada.get(f"/rooms/{here['id']}").status_code == 404
    elif act in ("rename", "close"):
        its_own = _ok(ada.get(f"/rooms/{here['id']}"))
        assert (its_own["name"], its_own["state"]) == (("Yarrow phase two", "active") if act == "rename"
                                                       else ("Yarrow deal", "closed"))
    assert _ours(errors) == []


def test_a_long_name_leaves_the_face_its_width(page: Page, people, errors):  # noqa: F811
    """In the list to pick people from: a name longer than the dialog wraps, and starts where the others do. Mutation:
    the rule for the face taken out (rooms.css): caught."""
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
    pick = page.locator(".modal.active .rooms-pick-row")
    expect(pick).to_have_count(2)
    wide = [row.locator(".rooms-face").bounding_box()["width"] for row in pick.all()]
    starts = [row.locator(".rooms-face + span").bounding_box()["x"] for row in pick.all()]
    assert wide[0] == wide[1] and starts[0] == starts[1], (wide, starts)
    assert errors == []
