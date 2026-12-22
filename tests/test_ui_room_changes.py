"""UI: a secure room that comes, changes or goes reaches the open page of its people by itself, with no reload
(static/js/rooms.js, app/api/rooms_router.py).

  * someone added is told in one line that opens the room, and its card appears in the open list;
  * someone who makes a room, or is in the room it happens in, is told nothing;
  * a room taken away says only that it is no longer available, and a channel likewise, the room staying open;
  * a new name, another channel, other people and another role are drawn where they stand, and what was being written
    stays: a page being filled in is not drawn again, and says that something changed;
  * a slow answer about a room does not come over what was opened since;
  * a click with no answer leaves the page on what it shows, and what could not be read is asked for again;
  * a closed room says so in place of the message box, and is gone for people from outside;
  * a new admin is told in the bell, whose row opens Rooms and names no room;
  * a group chat says who it added and whom it took out.
"""
import re
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, expect

from test_ui_rooms import (_channel, _domain, _ok, _open_rooms, _pair, _signed_in_and_listening,
                           errors, people)  # noqa: F401 -- errors and people are fixtures

pytestmark = pytest.mark.ui

LINE = "#toast-container .toast-news"      # goes by itself after a while: that none is there is asked at once
SAID = "#rooms-section .rooms-said"
GONE = "This room is no longer available to you."


def _card(page: Page, name):
    return page.locator("#rooms-section .rooms-card", has_text=name)


def _open(page: Page, name):
    _open_rooms(page)
    _card(page, name).click()
    expect(page.locator(".rooms-room-name")).to_have_text(name)


def _add(who, room, user, role="member"):
    return _ok(who.post(f"/rooms/{room['id']}/members", json={"user_id": user["id"], "role": role}))


def test_someone_added_is_told_and_the_open_list_shows_the_room(page: Page, people, errors):  # noqa: F811
    ada, _ = people("ada")
    _bob, bob_u = people("bob")
    room = _ok(ada.post("/rooms", json={"name": "Curlew deal"}))
    other = _ok(ada.post("/rooms", json={"name": "Dunlin deal"}))
    _signed_in_and_listening(page, bob_u)
    _add(ada, room, bob_u)
    line = page.locator(LINE)
    expect(line).to_have_text(re.compile("Secure rooms.*You were added to Curlew deal"), timeout=5000)
    line.locator(".toast-open").click()
    expect(page.locator(".rooms-room-name")).to_have_text("Curlew deal", timeout=5000)
    expect(line).to_have_count(0, timeout=1000)
    page.locator("#rooms-section").get_by_role("button", name="Back to the rooms").click()
    expect(_card(page, "Curlew deal")).to_be_visible()
    _card(page, "Curlew deal").focus()
    _add(ada, other, bob_u)
    expect(_card(page, "Dunlin deal")).to_be_visible(timeout=5000)
    expect(_card(page, "Curlew deal")).to_be_focused()          # the list was drawn again around them
    assert errors == []


def test_someone_added_to_a_channel_is_told_its_name_and_the_maker_of_a_room_nothing(page: Page, people, errors):  # noqa: F811,E501
    ada, bob, bob_u, room = _pair(people, "Siskin deal")
    _signed_in_and_listening(page, bob_u)
    _ok(bob.post("/rooms", json={"name": "Mine alone"}))        # by the same person elsewhere
    line = page.locator(LINE)
    page.wait_for_timeout(3000)
    assert line.count() == 0
    _channel(ada, room["id"], "Prices", [bob_u["id"]])
    expect(line).to_have_text(re.compile("You were added to Prices, Siskin deal"), timeout=5000)
    line.locator(".toast-open").click()
    expect(page.locator(".rooms-channel-title")).to_have_text("Prices", timeout=5000)
    expect(line).to_have_count(0, timeout=1000)
    page.evaluate("() => navigateToSection('dashboard')")       # the room stays the last one opened
    _channel(ada, room["id"], "Terms", [bob_u["id"]])
    expect(line).to_have_text(re.compile("You were added to Terms, Siskin deal"), timeout=5000)
    assert errors == []


def test_a_room_made_while_a_count_is_on_its_way_is_not_told_to_its_maker(page: Page, people, errors):  # noqa: F811
    ada, bob, bob_u, room = _pair(people, "Pipit deal")
    _signed_in_and_listening(page, bob_u)
    page.wait_for_timeout(2500)
    held = []

    def hold(route):
        if held:
            route.continue_()
        else:
            held.append((route, route.fetch()))
    page.route("**/rooms/unread", hold)
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Meadow pipit deal"}))
    for _ in range(80):
        if held:
            break
        page.wait_for_timeout(100)
    assert len(held) == 1
    _ok(bob.post("/rooms", json={"name": "Mine alone"}))        # after what the first answer says
    page.wait_for_timeout(1000)
    held[0][0].fulfill(response=held[0][1])
    page.wait_for_timeout(4000)
    expect(page.locator("#nav-rooms")).to_be_visible()
    assert page.locator(LINE).count() == 0
    assert errors == []


def test_a_slow_answer_does_not_come_over_the_room_opened_since(page: Page, people, errors):  # noqa: F811
    ada, _bob, bob_u, room = _pair(people, "Knot deal")
    _add(ada, _ok(ada.post("/rooms", json={"name": "Ruff deal"})), bob_u)
    _signed_in_and_listening(page, bob_u)
    _open_rooms(page)
    held = []
    page.route(re.compile(rf"/rooms/{room['id']}$"), lambda route: held.append(route))
    _card(page, "Knot deal").click()
    _card(page, "Ruff deal").click()
    expect(page.locator(".rooms-room-name")).to_have_text("Ruff deal")
    expect(page.locator("#rooms-section .chat-input")).to_be_visible()
    assert len(held) == 1
    held[0].continue_()
    page.wait_for_timeout(1500)
    expect(page.locator(".rooms-room-name")).to_have_text("Ruff deal")
    expect(page.locator("#rooms-section .chat-input")).to_be_visible()
    assert errors == []


def test_the_open_people_follow_and_a_page_being_filled_in_stays(page: Page, people, errors):  # noqa: F811
    ada, _bob, bob_u, room = _pair(people, "Turnstone deal")
    _cy, cy_u = people("cy")
    _ok(ada.patch(f"/rooms/{room['id']}/members/{bob_u['id']}", json={"role": "admin"}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Turnstone deal")
    tab = page.locator(".rooms-tabs .tab-btn")
    tab.filter(has_text="People").click()
    row = page.locator(".rooms-people tr", has_text=cy_u["_username"])
    expect(page.locator(".rooms-people tbody tr")).to_have_count(2)
    page.get_by_role("button", name="Leave the room").focus()
    _add(ada, room, cy_u)
    expect(row).to_be_visible(timeout=5000)
    expect(page.get_by_role("button", name="Leave the room")).to_be_focused()
    _ok(ada.patch(f"/rooms/{room['id']}/members/{cy_u['id']}", json={"role": "manager"}))
    expect(row.locator("select")).to_have_value("manager", timeout=5000)
    _ok(ada.delete(f"/rooms/{room['id']}/members/{cy_u['id']}"))
    expect(row).to_have_count(0, timeout=5000)
    tab.filter(has_text="Settings").click()
    let_in = page.get_by_label("Domain or address to let in")
    let_in.fill("company.exam")
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Dotterel deal"}))
    expect(page.locator(".rooms-room-name")).to_have_text("Dotterel deal", timeout=5000)
    expect(page.locator(SAID)).to_contain_text("This room changed while you were filling this in.", timeout=5000)
    assert let_in.input_value() == "company.exam"
    page.get_by_role("button", name="Show the changes").click()
    expect(page.get_by_label("Name of the room")).to_have_value("Dotterel deal", timeout=5000)
    expect(page.locator(SAID)).to_have_count(0)
    assert errors == []


@pytest.mark.parametrize("how", ["removed", "second factor", "erased"])
def test_a_room_taken_away_says_only_that_it_is_not_available(page: Page, people, errors, how):  # noqa: F811
    ada, _bob, bob_u, room = _pair(people, "Whimbrel deal")
    if how == "erased":
        _ok(ada.post(f"/rooms/{room['id']}/close", json={}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Whimbrel deal")
    if how == "removed":
        _ok(ada.delete(f"/rooms/{room['id']}/members/{bob_u['id']}"))
    elif how == "erased":
        _ok(ada.delete(f"/rooms/{room['id']}"))
    else:
        # Asked for by an admin whose own sign-in has a second factor: here the answer the page then gets.
        page.route(re.compile(rf"/rooms/{room['id']}$"), lambda route: route.fulfill(
            status=403, json={"detail": "This room asks for a sign-in with a second factor."}))
        _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Whimbrel deal 2"}))
    said = page.locator(SAID)
    expect(said).to_have_text(GONE, timeout=5000)
    expect(page.locator(".rooms-room-name")).to_have_count(0)
    assert "ada" not in page.locator("#rooms-section").inner_text().lower()
    if how == "removed":
        expect(_card(page, "Whimbrel deal")).to_have_count(0)
        _add(ada, room, bob_u)
        expect(_card(page, "Whimbrel deal")).to_be_visible(timeout=5000)
    assert [e for e in errors if "403" not in e and "404" not in e] == []


def test_a_channel_taken_away_leaves_the_room_open(page: Page, people, errors):  # noqa: F811
    ada, _bob, bob_u, room = _pair(people, "Godwit deal")
    plans = _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Godwit deal")
    page.locator(".rooms-channel-item", has_text="Plans").click()
    expect(page.locator(".rooms-channel-title")).to_have_text("Plans")
    _ok(ada.delete(f"/rooms/{room['id']}/channels/{plans}/members/{bob_u['id']}"))
    expect(page.locator(SAID)).to_have_text("That channel is no longer available to you.", timeout=5000)
    expect(page.locator(".rooms-room-name")).to_have_text("Godwit deal")
    expect(page.locator(".rooms-channel-item")).to_have_count(1)
    expect(page.locator("#rooms-section .chat-input")).to_be_visible()
    assert [e for e in errors if "404" not in e] == []


def test_names_channels_and_a_role_change_around_what_is_being_written(page: Page, people, errors):  # noqa: F811
    ada, _bob, bob_u, room = _pair(people, "Redshank deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Redshank deal")
    box = page.locator("#rooms-section .chat-input")
    box.fill("half a sen")
    page.evaluate("() => { document.querySelector('#rooms-section .chat-input').dataset.same = 'yes'; }")
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Greenshank deal"}))
    expect(page.locator(".rooms-room-name")).to_have_text("Greenshank deal", timeout=5000)
    cid = _channel(ada, room["id"], "Tides", [bob_u["id"]])
    row = page.locator(".rooms-channel-item", has_text="Tides")
    expect(row).to_be_visible(timeout=5000)
    _ok(ada.patch(f"/rooms/{room['id']}/channels/{cid}", json={"name": "Winds"}))
    expect(page.locator(".rooms-channel-item", has_text="Winds")).to_be_visible(timeout=5000)
    expect(row).to_have_count(0)
    assert box.input_value() == "half a sen" and box.get_attribute("data-same") == "yes"    # the very same box
    assert page.locator(LINE).count() == 0                 # they are in the room: nothing to tell
    box.focus()
    page.keyboard.press("ArrowLeft")
    _ok(ada.patch(f"/rooms/{room['id']}/members/{bob_u['id']}", json={"role": "manager"}))
    expect(page.locator(".rooms-tabs .tab-btn", has_text="Invitations")).to_be_visible(timeout=5000)
    expect(page.locator(".rooms-rail").get_by_role("button", name="New channel")).to_have_count(1)
    page.keyboard.type("!")                                     # the hands never left it
    expect(box).to_have_value("half a se!n")
    assert box.get_attribute("data-same") == "yes"
    page.locator(".rooms-search").click()                       # the bar drawn again still searches this channel
    expect(page.locator("#rooms-section .chat-find input")).to_be_visible()
    assert errors == []


@pytest.mark.parametrize("outside", [False, True])
def test_a_room_that_closes_says_so_where_the_message_box_was(page: Page, people, errors, outside):  # noqa: F811
    domain = _domain() if outside else "example.com"
    ada, _bob, bob_u, room = _pair(people, "Avocet deal", role="external" if outside else "user", domain=domain)
    _signed_in_and_listening(page, bob_u)
    _open(page, "Avocet deal")
    expect(page.locator("#rooms-section .chat-composer")).to_be_visible()
    _ok(ada.post(f"/rooms/{room['id']}/close", json={}))
    if outside:
        expect(page.locator(SAID)).to_have_text(GONE, timeout=5000)
        expect(_card(page, "Avocet deal")).to_have_count(0)
    else:
        expect(page.locator("#rooms-section .chat-closed")).to_have_text("This room was closed.", timeout=5000)
        expect(page.locator("#rooms-section .chat-composer")).to_be_hidden()
        expect(page.locator(".rooms-room-head .rooms-chip", has_text="Closed")).to_be_visible()
    assert [e for e in errors if "404" not in e] == []


def _again(page: Page):
    """The live connection was gone: the page looks at everything again."""
    with page.expect_response(re.compile(r"/rooms/unread$")):
        page.evaluate("() => window.dispatchEvent(new Event('dockvault:catch-up'))")
    page.wait_for_timeout(1500)


def _ours(errors):
    return [e for e in errors if "503" not in e and "404" not in e]


def test_a_closed_room_looked_at_again_offers_no_new_channel(page: Page, people, errors):  # noqa: F811
    ada, _bob, bob_u, room = _pair(people, "Gadwall deal")
    _ok(ada.patch(f"/rooms/{room['id']}/members/{bob_u['id']}", json={"role": "admin"}))
    _ok(ada.post(f"/rooms/{room['id']}/close", json={}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Gadwall deal")
    expect(page.locator(".rooms-channel-item")).to_have_count(1)
    _again(page)
    assert page.locator(".rooms-new-channel").count() == 0
    assert errors == []


@pytest.mark.parametrize("what", ["channel", "tab"])
def test_a_click_that_failed_leaves_the_page_and_what_follows_on_what_it_shows(page: Page, people, errors, what):  # noqa: F811,E501
    ada, _bob, bob_u, room = _pair(people, "Pintail deal")
    _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Pintail deal")
    box = page.locator("#rooms-section .chat-input")
    expect(box).to_be_visible()
    its = re.compile(rf"/rooms/{room['id']}$")
    page.route(its, lambda route: route.fulfill(status=503, json={"detail": "Try again."}))
    with page.expect_response(its):
        if what == "channel":
            page.locator(".rooms-channel-item", has_text="Plans").click()
        else:
            page.locator(".rooms-tabs .tab-btn", has_text="People").click()
    page.wait_for_timeout(300)
    page.unroute(its)
    _again(page)
    expect(page.locator(".rooms-channel-title")).to_have_text("General")
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("General")
    expect(page.locator(".rooms-tabs .tab-btn.active")).to_have_text("Channels")
    assert page.locator(".rooms-people").count() == 0
    box.fill("for General")
    box.press("Enter")
    page.wait_for_timeout(1000)
    kept = _ok(ada.get(f"/chat/conversations/{room['general_id']}/messages"))["messages"]
    assert [m["text"] for m in kept if m.get("text") == "for General"] == ["for General"]
    page.locator(".rooms-tabs .tab-btn", has_text="People").click()
    expect(page.locator(".rooms-people tbody tr")).to_have_count(2)
    assert _ours(errors) == []


def test_only_a_change_of_what_is_on_the_page_is_told_to_someone_filling_it_in(page: Page, people, errors):  # noqa: F811,E501
    ada, _bob, bob_u, room = _pair(people, "Wigeon deal")
    _ok(ada.patch(f"/rooms/{room['id']}/members/{bob_u['id']}", json={"role": "admin"}))
    _signed_in_and_listening(page, bob_u)
    # The room's answer once this page itself has turned the rule on (a session without a second factor may not).
    on = []
    page.route(re.compile(rf"/rooms/{room['id']}$"), lambda route: (lambda got: route.fulfill(
        response=got, json={**got.json(), "require_second_factor": bool(on)}))(route.fetch()))
    page.route("**/second-factor", lambda route: (on.append(1), route.fulfill(
        json={"required": True, "without_factor": 0})))
    _open(page, "Wigeon deal")
    page.locator(".rooms-tabs .tab-btn", has_text="Settings").click()
    let_in = page.get_by_label("Domain or address to let in")
    let_in.fill("company.exam")
    _channel(ada, room["id"], "Tides", [bob_u["id"]])                       # nothing that Settings shows
    page.wait_for_timeout(4000)
    assert page.locator(SAID).count() == 0
    page.get_by_label("Ask for a sign-in with a second factor").click()     # their own change
    expect(page.locator(".rooms-room-head .rooms-chip", has_text="Second factor")).to_be_visible()
    _again(page)
    assert page.locator(SAID).count() == 0 and let_in.input_value() == "company.exam"
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Teal deal"}))
    expect(page.locator(SAID)).to_contain_text("This room changed", timeout=5000)
    assert let_in.input_value() == "company.exam"
    assert errors == []


@pytest.mark.parametrize("what", ["removed", "a lesser role"])
def test_what_could_not_be_read_once_is_asked_again(page: Page, people, errors, what):  # noqa: F811
    ada, _bob, bob_u, room = _pair(people, "Garganey deal")
    _ok(ada.patch(f"/rooms/{room['id']}/members/{bob_u['id']}", json={"role": "manager"}))
    _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Garganey deal")
    page.locator(".rooms-channel-item", has_text="Plans").click()
    delete = page.locator(".rooms-channel-bar").get_by_role("button", name="Delete", exact=True)
    expect(delete).to_be_visible()
    expect(page.locator(".rooms-new-channel")).to_be_visible()
    page.wait_for_timeout(2500)
    failed = []

    def once(route):
        if failed:
            return route.continue_()
        failed.append(route.request.url)
        return route.fulfill(status=503, json={"detail": "Try again."})
    page.route(re.compile(rf"/rooms/{room['id']}" + ("$" if what == "removed" else "/channels$")), once)
    if what == "removed":
        _ok(ada.delete(f"/rooms/{room['id']}/members/{bob_u['id']}"))
        expect(page.locator(SAID)).to_have_text(GONE, timeout=9000)
    else:
        _ok(ada.patch(f"/rooms/{room['id']}/members/{bob_u['id']}", json={"role": "member"}))
        expect(page.locator(".rooms-new-channel")).to_have_count(0, timeout=9000)
        expect(delete).to_have_count(0)                          # nor over the open channel
        expect(page.locator(".rooms-channel-title")).to_have_text("Plans")
    assert len(failed) == 1
    assert _ours(errors) == []


def test_a_slow_room_does_not_come_over_the_list_of_every_room(page: Page, people, errors):  # noqa: F811
    boss, boss_u = people("boss", role="admin")
    room = _ok(boss.post("/rooms", json={"name": "Shoveler deal"}))
    _signed_in_and_listening(page, boss_u)
    _open_rooms(page)
    held = []
    page.route(re.compile(rf"/rooms/{room['id']}$"), lambda route: held.append(route))
    _card(page, "Shoveler deal").click()
    page.get_by_role("button", name="Every room").click()
    expect(page.locator(".rooms-table")).to_be_visible()
    held[0].continue_()
    page.wait_for_timeout(1500)
    expect(page.locator(".rooms-table")).to_be_visible()
    assert page.locator(".rooms-room-name").count() == 0
    assert errors == []


def test_a_new_admin_is_told_in_the_bell_which_opens_rooms(page: Page, people, errors):  # noqa: F811
    ada, bob, bob_u, room = _pair(people, "Phalarope deal")
    _signed_in_and_listening(page, bob_u)
    _ok(ada.patch(f"/rooms/{room['id']}/members/{bob_u['id']}", json={"role": "admin"}))
    expect(page.locator("#notif-badge")).to_have_text("1", timeout=5000)
    (kept,) = [n for n in _ok(bob.get("/notifications"))["notifications"] if n["type"] == "room_role"]
    assert kept["title"] == "You are now an admin of a secure room" and "Phalarope" not in str(kept)
    page.click("#notif-btn")
    page.locator("#notif-dropdown").get_by_text("You are now an admin of a secure room").click()
    expect(page.locator("#rooms-section")).to_be_visible(timeout=5000)
    expect(_card(page, "Phalarope deal")).to_contain_text("Admin", timeout=5000)
    assert errors == []


def test_the_address_of_a_rooms_notice_opens_rooms(page: Page, people, errors):  # noqa: F811
    _ada, _bob, bob_u, _room = _pair(people, "Sanderling deal")
    page.goto("/#rooms")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", bob_u["_username"])
    page.fill("#password", bob_u["_password"])
    page.click("#login-form button[type=submit]")
    expect(_card(page, "Sanderling deal")).to_be_visible(timeout=15000)
    assert urlparse(page.url).fragment == ""
    assert errors == []


def test_a_group_chat_says_whom_it_added_and_took_out(page: Page, people, errors):  # noqa: F811
    ada, _ = people("ada")
    _bob, bob_u = people("bob")
    _cy, cy_u = people("cy")
    _signed_in_and_listening(page, bob_u)
    cid = _ok(ada.post("/chat/conversations",
                       json={"title": "Reed bed", "people": [bob_u["id"], cy_u["id"]]}))["conversation"]["id"]
    line = page.locator(LINE)
    expect(line).to_have_text(re.compile("Chats.*You were added to Reed bed"), timeout=5000)
    _ok(ada.delete(f"/chat/conversations/{cid}/members/{cy_u['id']}"))      # someone else's leaving is no line
    page.wait_for_timeout(1500)
    expect(line).to_have_count(1)
    _ok(ada.delete(f"/chat/conversations/{cid}/members/{bob_u['id']}"))
    expect(line).to_have_text(re.compile("You are no longer in Reed bed"), timeout=5000)
    assert [e for e in errors if "404" not in e] == []
