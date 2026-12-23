"""UI: a secure room's page follows what changes, and leaves the person's hands where they are (static/js/rooms.js).

  * every control in a list says whose it is, and the focus never goes to another one's as the list is drawn again;
  * the focus a redrawn page gave back, a refused tick or a question thought better of are not "filling in"; what is
    typed in the other fields stays after an own save;
  * taken out of the room, its page goes, also under an open dialog; the link of an invitation goes once it opens
    nothing;
  * the window and the list of channels stay where they were scrolled to; a press that began before the page was drawn
    again still counts;
  * after a press on a tab, a channel or Remove the focus is on what it led to; what happened is said in one place
    that stays;
  * what is typed only in part (a date without its year) stays too;
  * a change that no message told of is seen once the connection stands;
  * on a phone nothing of the People page is beside the window.
"""
import json
import re
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, expect

from test_ui_room_changes import GONE, LINE, SAID, _add, _again, _open, _ours
from test_ui_room_own_page import LINK, NAME, ROW, _admin_of, _answers, _held, _role, _tab, _wait_for
from test_ui_rooms import (_channel, _channel_bar_button, _domain, _login, _ok, _pair,
                           _signed_in_and_listening, _write, errors, people)  # noqa: F401 -- two are fixtures

pytestmark = pytest.mark.ui

BOX = "#rooms-section .chat-input"
TITLE = ".rooms-channel-title"
FACTOR = "Ask for a sign-in with a second factor"
KEPT = "() => sessionStorage.getItem('dv_room')"

# What has the focus: its name, and the person or channel of its row.
ACTIVE = """() => { const a = document.activeElement; if (!a || a === document.body) return ['BODY', ''];
    const row = a.closest('[data-member], [data-channel], [data-room], [data-entry]');
    return [a.getAttribute('aria-label') || (a.tagName === 'TR' ? 'the row' : a.textContent.trim()),
            row ? Object.values(row.dataset)[0] : '']; }"""

# The names of what can be pressed or filled in on the page, as a screen reader says them.
NAMES = """() => [...document.querySelectorAll('#rooms-root :is(button, input, select, textarea)')]
    .filter((n) => n.getClientRects().length).map((n) => (n.getAttribute('aria-label')
        || (n.labels && n.labels[0] && n.labels[0].textContent) || n.textContent || n.placeholder || '').trim())"""


def _overseers(who, room, made):
    got = {m["id"]: m["overseer"] for m in _ok(who.get(f"/rooms/{room['id']}/members"))["members"]}
    return {name: got[user["id"]] for name, user in made.items()}


def _invited(page, name):
    page.get_by_label("Email address to invite").fill(name)
    page.get_by_role("button", name="Invite", exact=True).click()
    link = page.locator(LINK)
    expect(link).to_be_visible(timeout=8000)
    return link.input_value().split("room_invitation=")[1].split("&")[0]


# --------------------------------------------------------------------------- whose control it is

@pytest.mark.parametrize("by", ["keyboard", "mouse"])
def test_a_second_press_on_an_overseer_box_is_about_the_same_person(page: Page, people, errors, by):  # noqa: F811
    """Three managers; the last one's box is ticked, and Space is pressed once more. It made the first one an overseer.
    Mutation: the box without a name of its own, and swap giving the focus to the first such control: caught; either
    alone is held by the other."""
    ada, bob_u, room = _admin_of(people, "Avocet deal")
    made = {}
    for name in ("cy", "dan", "eve"):
        _c, made[name] = people(name)
        _add(ada, room, made[name], "manager")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Avocet deal")
    _tab(page, "People")
    box = page.locator(ROW, has_text=made["eve"]["_username"]).get_by_label("Overseer")
    if by == "mouse":
        box.click()
    else:
        box.focus()
        page.keyboard.press("Space")
    _wait_for(page, lambda: _overseers(ada, room, made) == {"cy": False, "dan": False, "eve": True})
    page.wait_for_timeout(1500)
    assert page.evaluate(ACTIVE) == [f"Overseer: {made['eve']['_username']}", made["eve"]["id"]]
    page.keyboard.press("Space")
    _wait_for(page, lambda: not any(_overseers(ada, room, made).values()))
    page.wait_for_timeout(1000)
    assert not any(_overseers(ada, room, made).values())
    assert _ours(errors) == []


def test_every_control_of_a_list_has_a_name_of_its_own(page: Page, people, errors):  # noqa: F811
    """No two on a page are called the same, and none has no name. Mutation: a name without whose it is: caught."""
    ada, bob_u, room = _admin_of(people, "Bunting deal")
    for name in ("cy", "dan"):
        _c, user = people(name)
        _add(ada, room, user, "manager")
    domain = _domain()
    for value in (domain, _domain()):
        _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": value}))
    for name in ("eve", "pat"):
        _ok(ada.post(f"/rooms/{room['id']}/invitations", json={"email": f"{name}@{domain}"}))
    for name in ("Contracts", "Drawings"):
        _ok(ada.post(f"/rooms/{room['id']}/vaults", json={"name": name}))
    _ok(ada.post(f"/rooms/{room['id']}/channels/{room['general_id']}/vault", json={}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Bunting deal")
    for tab in ("People", "Files", "Invitations", "Settings"):
        _tab(page, tab)
        page.wait_for_timeout(500)
        names = page.evaluate(NAMES)
        assert "" not in names, (tab, names)
        assert len(names) == len(set(names)), (tab, sorted(n for n in names if names.count(n) > 1))
    assert _ours(errors) == []


def test_the_focus_stays_with_the_same_of_two_vaults_with_one_name(page: Page, people, errors):  # noqa: F811
    """Mutation: a control looked for by its name alone, not by whose it is (word): caught."""
    ada, bob_u, room = _admin_of(people, "Garganey deal")
    for _ in range(2):
        _ok(ada.post(f"/rooms/{room['id']}/vaults", json={"name": "Contracts"}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Garganey deal")
    _tab(page, "Files")
    cards = page.locator("#rooms-section [data-vault]")
    expect(cards).to_have_count(2)
    page.wait_for_timeout(500)
    cards.nth(1).get_by_role("button").last.focus()
    at = """() => { const at = document.activeElement, card = at.closest('[data-vault]');
        return card && at !== card ? [card.dataset.vault, at.getAttribute('aria-label') || at.textContent] : null; }"""
    before = page.evaluate(at)
    assert before
    _ok(ada.post(f"/rooms/{room['id']}/vaults", json={"name": "Drawings"}))
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Garganey two"}))      # the change that is told
    expect(cards).to_have_count(3, timeout=8000)
    assert page.evaluate(at) == before
    assert _ours(errors) == []


# --------------------------------------------------------------------------- filling in

def test_a_page_goes_on_following_after_a_role_was_set(page: Page, people, errors):  # noqa: F811
    """The focus stays on the choice after it was made; the page took that for filling in and said so for ever, with
    the old people on it. Mutation: the focus that swap gave counted as the person's (filling): caught."""
    ada, bob_u, room = _admin_of(people, "Merlin deal")
    _cy, cy_u = people("cy")
    _add(ada, room, cy_u)
    _dan, dan_u = people("dan")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Merlin deal")
    _tab(page, "People")
    choice = page.get_by_label(f"Role of {cy_u['_username']}")
    choice.focus()
    choice.select_option("manager")
    expect(page.locator(ROW, has_text=cy_u["_username"]).get_by_label("Overseer")).to_be_visible(timeout=8000)
    assert page.evaluate(ACTIVE) == [f"Role of {cy_u['_username']}", cy_u["id"]]
    _add(ada, room, dan_u)
    expect(page.locator(ROW)).to_have_count(4, timeout=8000)
    expect(page.locator(SAID)).to_have_count(0)
    _ok(ada.delete(f"/rooms/{room['id']}/members/{cy_u['id']}"))
    expect(page.locator(ROW)).to_have_count(3, timeout=8000)
    assert _ours(errors) == []


@pytest.mark.parametrize("what", ["a refused tick", "a question thought better of", "the link's own field"])
def test_what_was_not_changed_is_not_filling_in(page: Page, people, errors, what):  # noqa: F811
    """Mutations: a field that was touched taken as filled in whatever it holds (edited, filling), or a form still
    taken for half written once it was sent (showInvitations): caught."""
    ada, bob_u, room = _admin_of(people, "Curlew deal")
    dom, other = _domain(), _domain()
    for d in (dom, other):
        _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": d}))
    _eve, eve_u = people("eve", role="external", domain=dom)
    _ok(ada.post(f"/rooms/{room['id']}/members", json={"user_id": eve_u["id"], "role": "manager"}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Curlew deal")
    if what == "a refused tick":
        _tab(page, "Settings")
        _answers(page, r"/second-factor$", lambda r: r.fulfill(status=409, json={"detail": "Not here."}))
        page.get_by_label(FACTOR).click()
        expect(page.locator("#toast-container .toast", has_text="Not here.")).to_be_visible(timeout=8000)
        expect(page.get_by_label(FACTOR)).not_to_be_checked()
    elif what == "a question thought better of":
        _tab(page, "People")
        box = page.locator(ROW, has_text=eve_u["_username"]).get_by_label("Overseer")
        box.click()
        expect(page.locator("#confirm-modal")).to_be_visible()
        page.keyboard.press("Escape")
        expect(page.locator("#confirm-modal")).to_be_hidden()
        expect(box).not_to_be_checked()
    else:
        _tab(page, "Invitations")
        page.locator("#rooms-section").get_by_label("Role", exact=True).select_option(index=1)
        _invited(page, f"pat@{dom}")                            # sent: the form is no longer half written
        page.locator(LINK).click()
    page.wait_for_timeout(500)
    if what == "a refused tick":
        _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Curlew two"}))
        expect(page.get_by_label("Name of the room")).to_have_value("Curlew two", timeout=8000)
    elif what == "a question thought better of":
        _cy, cy_u = people("cy")
        _add(ada, room, cy_u)
        expect(page.locator(ROW)).to_have_count(4, timeout=8000)
    else:
        _ok(ada.post(f"/rooms/{room['id']}/invitations", json={"email": f"sam@{dom}"}))
        _again(page)                                            # nothing tells of an invitation made elsewhere
        expect(page.locator(".rooms-invitations")).to_contain_text(f"sam@{dom}", timeout=8000)
        expect(page.locator(LINK)).to_have_count(1)
    expect(page.locator(SAID)).to_have_count(0)


@pytest.mark.parametrize("how", ["days", "guests", "let in", "rename"])
def test_an_own_save_leaves_what_is_typed_in_the_other_fields(page: Page, people, errors, how):  # noqa: F811
    """And the saved field shows what was saved. What somebody else changes afterwards is told, and not drawn over what
    is typed. Mutations: the fields not carried over (followTab, carry), the saved one carried too, or every later
    change taken for the person's own (followRoom): caught."""
    ada, bob_u, room = _admin_of(people, "Brant deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Brant deal")
    _tab(page, "Settings")
    page.wait_for_timeout(500)
    name = page.get_by_label("Name of the room")
    let_in = page.get_by_label("Domain or address to let in")
    days = page.get_by_label("Days to keep the room after closing")
    domain = _domain()
    if how == "let in":
        name.fill("Brant deal, second")
        let_in.fill(domain)
        page.get_by_role("button", name="Let in", exact=True).click()
        expect(page.locator(".rooms-allow li button")).to_have_count(1, timeout=8000)
        page.wait_for_timeout(1000)
        expect(name).to_have_value("Brant deal, second")
        expect(let_in).to_have_value("")
    else:
        let_in.fill("half@typed.exam")
        if how == "days":
            days.fill("30")
            page.get_by_role("button", name="Save the days").click()
        elif how == "guests":
            page.get_by_label("Most guests in this room").fill("3")
            page.get_by_role("button", name="Save", exact=True).click()
        else:
            name.fill("  Brant   two ")
            page.get_by_role("button", name="Rename", exact=True).click()
            expect(page.locator(NAME)).to_have_text("Brant two", timeout=8000)
        page.wait_for_timeout(2500)
        expect(let_in).to_have_value("half@typed.exam")
        if how == "days":
            expect(days).to_have_value("30")
        elif how == "rename":
            expect(name).to_have_value("Brant two")             # as the server cleaned it
    expect(page.locator(SAID)).to_have_count(0)
    if how == "days":
        _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Brant three"}))
        expect(page.locator(SAID)).to_contain_text("This room changed while you were filling this in.", timeout=8000)
        expect(let_in).to_have_value("half@typed.exam")
    assert _ours(errors) == []


def test_rooms_pressed_again_leaves_what_is_typed(page: Page, people, errors):  # noqa: F811
    """And "Show the changes" after somebody else's change leaves it too, with the change drawn beside it. Mutation:
    nothing carried over as the same page is drawn again (drawRoom): caught."""
    ada, bob_u, room = _admin_of(people, "Dabchick deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Dabchick deal")
    _tab(page, "Settings")
    let_in = page.get_by_label("Domain or address to let in")
    let_in.fill("half@typed.exam")
    page.click("#nav-rooms")
    page.wait_for_timeout(1000)
    expect(let_in).to_have_value("half@typed.exam")
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Dabchick two"}))
    page.get_by_role("button", name="Show the changes").click(timeout=8000)
    expect(page.get_by_label("Name of the room")).to_have_value("Dabchick two", timeout=8000)
    expect(let_in).to_have_value("half@typed.exam")
    assert _ours(errors) == []


# --------------------------------------------------------------------------- the room, or its link, is gone

@pytest.mark.parametrize("tab", ["Channels", "People"])
def test_taken_out_under_an_open_dialog_the_room_goes(page: Page, people, errors, tab):  # noqa: F811
    """Its messages stayed on the page for as long as the dialog was open. The dialog stays, and what it asks for is
    refused by name. Mutation: the page kept while a dialog is open whatever the count says (follow, followRoom):
    caught."""
    ada, bob_u, room = _admin_of(people, "Fulmar deal")
    _write(ada, room["general_id"], "the price is 12 a crate")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Fulmar deal")
    if tab == "People":
        _tab(page, "People")
        page.get_by_role("button", name="Leave the room").click()
        dialog = page.locator("#confirm-modal")
    else:
        expect(page.locator("#rooms-section .chat-text", has_text="12 a crate")).to_be_visible()
        page.locator(".rooms-new-channel").click()
        dialog = page.locator(".modal.active")
        dialog.get_by_label("Name of the channel").fill("Terms")
    expect(dialog).to_be_visible()
    page.wait_for_timeout(1000)
    _ok(ada.delete(f"/rooms/{room['id']}/members/{bob_u['id']}"))
    expect(page.locator(NAME)).to_have_count(0, timeout=8000)
    expect(page.locator("#rooms-section .chat-text")).to_have_count(0)
    expect(page.locator(SAID)).to_have_text(GONE)
    assert page.evaluate(KEPT) is None
    expect(dialog).to_be_visible()
    page.click("#confirm-modal-confirm-btn") if tab == "People" else dialog.get_by_role(
        "button", name="Make the channel").click()
    expect(page.locator("#toast-container .toast", has_text="Fulmar deal")).to_be_visible(timeout=8000)


@pytest.mark.parametrize("what", ["withdrawn here", "withdrawn elsewhere", "closed", "taken out", "a member now"])
def test_a_link_goes_once_it_opens_nothing(page: Page, people, errors, what):  # noqa: F811
    """Mutation: the link kept whatever became of its invitation (linkOpens), or of the room: caught."""
    ada, bob_u, room = _admin_of(people, "Heron deal")
    domain = _domain()
    _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": domain}))
    _signed_in_and_listening(page, bob_u)
    _open(page, "Heron deal")
    _tab(page, "Invitations")
    token = _invited(page, f"eve@{domain}")
    expect(page.locator("#rooms-section .rooms-link")).to_contain_text(f"Invitation link for eve@{domain}")
    page.wait_for_timeout(1000)
    if what == "withdrawn here":
        page.get_by_role("button", name=f"Withdraw the invitation to eve@{domain}").click()
    elif what == "withdrawn elsewhere":
        page.get_by_label("Email address to invite").fill(f"pat@{domain}")           # the page is being filled in
        made = _ok(ada.get(f"/rooms/{room['id']}/invitations"))["invitations"][0]
        _ok(ada.delete(f"/rooms/{room['id']}/invitations/{made['id']}"))
        _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Heron two"}))
    elif what == "closed":
        _ok(ada.post(f"/rooms/{room['id']}/close", json={}))
    elif what == "taken out":
        _ok(ada.delete(f"/rooms/{room['id']}/members/{bob_u['id']}"))
    else:
        _role(ada, room, bob_u, "member")
    expect(page.locator(LINK)).to_have_count(0, timeout=8000)
    assert ada.post("/room-invitations/look", json={"token": token}).status_code != 200
    if what == "withdrawn elsewhere":
        expect(page.get_by_label("Email address to invite")).to_have_value(f"pat@{domain}")


# --------------------------------------------------------------------------- the hands and the window

def test_the_window_stays_where_it_was_scrolled_to(page: Page, people, errors):  # noqa: F811
    """The focus is on a row above; somebody is added. Mutation: focus() without preventScroll (focusOn): caught."""
    ada, bob_u, room = _admin_of(people, "Dunlin deal")
    crowd = {"n": 60}

    def members(route):
        if route.request.method != "GET":
            return route.fallback()
        got = route.fetch()
        body = got.json()
        body["members"] += [{"id": f"00000000-0000-4000-8000-{i:012d}", "username": f"guest{i:03d}",
                             "name": f"guest{i:03d}", "role": "member", "overseer": False, "external": False,
                             "side": None, "active": True, "email": f"guest{i:03d}@example.com"}
                            for i in range(crowd["n"])]
        return route.fulfill(response=got, json=body)
    page.route(re.compile(rf"/rooms/{room['id']}/members$"), members)
    _signed_in_and_listening(page, bob_u)
    _open(page, "Dunlin deal")
    _tab(page, "People")
    page.get_by_role("button", name="Remove guest001").click()
    page.keyboard.press("Escape")
    page.wait_for_timeout(400)
    page.mouse.move(700, 400)
    page.mouse.wheel(0, 2000)
    page.wait_for_timeout(600)
    before = page.evaluate("() => scrollY")
    assert before > 500
    crowd["n"] = 61
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Dunlin two"}))
    expect(page.locator(ROW)).to_have_count(63, timeout=8000)
    page.wait_for_timeout(300)
    assert abs(page.evaluate("() => scrollY") - before) < 80
    assert page.evaluate(ACTIVE)[0] == "Remove guest001"
    assert _ours(errors) == []


def test_the_list_of_channels_stays_where_it_was_scrolled_to(page: Page, people, errors):  # noqa: F811
    """Mutation: as above: caught."""
    ada, bob_u, room = _admin_of(people, "Egret deal")
    for i in range(24):
        _channel(ada, room["id"], f"Channel {i:02d}", [bob_u["id"]])
    page.set_viewport_size({"width": 1200, "height": 640})
    _signed_in_and_listening(page, bob_u)
    _open(page, "Egret deal")
    expect(page.locator(".rooms-channel-item")).to_have_count(25)
    rail = "() => document.querySelector('.rooms-rail').scrollTop"
    page.locator(".rooms-channel-item").nth(1).focus()
    page.locator(".rooms-rail").hover()
    page.mouse.wheel(0, 600)
    page.wait_for_timeout(500)
    before = page.evaluate(rail)
    assert before > 100
    _channel(ada, room["id"], "One more", [bob_u["id"]])
    expect(page.locator(".rooms-channel-item")).to_have_count(26, timeout=8000)
    page.wait_for_timeout(300)
    assert abs(before - page.evaluate(rail)) < 60


def test_a_press_that_began_before_the_list_was_drawn_again_counts(page: Page, people, errors):  # noqa: F811
    """The button goes down on Plans, the list of channels changes, the button comes up: Plans opens. The list was
    drawn again under the pointer, and the click was nobody's. Mutation: drawn while a button is down (follow):
    caught."""
    ada, bob_u, room = _admin_of(people, "Gannet deal")
    _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open(page, "Gannet deal")
    row = page.locator(".rooms-channel-item", has_text="Plans").bounding_box()
    page.mouse.move(row["x"] + 20, row["y"] + row["height"] / 2)
    page.mouse.down()
    _channel(ada, room["id"], "Berths", [bob_u["id"]])
    page.wait_for_timeout(3000)
    page.mouse.up()
    expect(page.locator(TITLE)).to_have_text("Plans", timeout=5000)
    expect(page.locator(".rooms-channel-item", has_text="Berths")).to_be_visible(timeout=8000)
    assert _ours(errors) == []


def test_a_button_held_down_for_long_does_not_stop_the_page(page: Page, people, errors):  # noqa: F811
    """Mutation: no end to a press that never ends (PRESS_AT_MOST_MS): caught."""
    ada, bob_u, room = _admin_of(people, "Gannet deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Gannet deal")
    title = page.locator(NAME).bounding_box()
    page.mouse.move(title["x"] + 10, title["y"] + 10)
    page.mouse.down()
    _channel(ada, room["id"], "Berths", [bob_u["id"]])
    expect(page.locator(".rooms-channel-item", has_text="Berths")).to_be_visible(timeout=12000)
    page.mouse.up()


def test_the_focus_is_on_what_a_press_led_to(page: Page, people, errors):  # noqa: F811
    """A tab, a channel, a room, the way back, Remove. Mutation: nothing done with it after the page is drawn (land),
    or after a row went (give): caught."""
    ada, bob_u, room = _admin_of(people, "Gadwall deal")
    plans = _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _cy, cy_u = people("cy")
    _add(ada, room, cy_u)
    _signed_in_and_listening(page, bob_u)
    _open(page, "Gadwall deal")
    for tab in ("People", "Files", "Invitations", "Settings", "Channels"):
        page.locator(".rooms-tabs .tab-btn", has_text=tab).focus()
        page.keyboard.press("Enter")
        expect(page.locator(".rooms-tabs .tab-btn.active")).to_have_text(tab)
        expect(page.locator("#rooms-section [aria-busy]")).to_have_count(0)
        page.wait_for_timeout(300)
        assert page.evaluate(ACTIVE) == [tab, ""]
    page.locator(f'.rooms-channel-item[data-channel="{plans}"]').focus()
    page.keyboard.press("Enter")
    expect(page.locator(TITLE)).to_have_text("Plans")
    page.wait_for_timeout(300)
    assert page.evaluate(ACTIVE)[0] == "Plans"
    page.locator("#rooms-section").get_by_role("button", name="Back to the rooms").focus()
    page.keyboard.press("Enter")
    expect(page.locator(".rooms-card", has_text="Gadwall deal")).to_be_visible(timeout=8000)
    page.wait_for_timeout(300)
    assert page.evaluate(ACTIVE)[1] == room["id"]
    page.keyboard.press("Enter")
    expect(page.locator(NAME)).to_have_text("Gadwall deal", timeout=8000)
    page.wait_for_timeout(300)
    assert page.evaluate(ACTIVE)[0] == "Gadwall deal"
    _tab(page, "People")
    page.get_by_role("button", name=f"Remove {cy_u['_username']}").focus()
    page.keyboard.press("Enter")
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator(ROW)).to_have_count(2, timeout=8000)
    page.wait_for_timeout(500)
    at = page.evaluate(ACTIVE)
    assert at[0] == "the row" and at[1]                         # never on the button of another person
    assert _ours(errors) == []


def test_what_happened_is_said_in_one_place_that_stays(page: Page, people, errors):  # noqa: F811
    """A status that comes with its words is often not read out. Mutation: made anew with each sentence (lines), or a
    new name of the room not said: caught."""
    ada, bob_u, room = _admin_of(people, "Garganey deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Garganey deal")
    status = page.locator("#rooms-status")
    expect(status).to_have_attribute("role", "status")
    assert status.inner_text().strip() == ""
    page.evaluate("() => { document.getElementById('rooms-status').dataset.same = 'yes'; }")
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Garganey two"}))
    expect(status).to_contain_text('This room is now called "Garganey two".', timeout=8000)
    expect(page.locator(SAID)).to_have_count(0)                 # for a screen reader: everybody else sees the name
    _tab(page, "People")
    assert status.inner_text().strip() == ""
    _ok(ada.delete(f"/rooms/{room['id']}/members/{bob_u['id']}"))
    expect(page.locator(SAID)).to_have_text(GONE, timeout=8000)
    expect(page.locator("#rooms-status[role=status] .rooms-said")).to_have_count(1)
    expect(status).to_have_attribute("data-same", "yes")
    assert page.locator("[role=status]", has=page.locator("[role=status]")).count() == 0


# --------------------------------------------------------------------------- what it shows

def test_add_files_goes_when_the_vault_is_made_read_only(page: Page, people, errors):  # noqa: F811
    """And comes back. Of two askings the later one counts, whichever answer comes last. Mutations: not asked again as
    the page follows (followChannels), or the askings not told apart (offerFiles): caught."""
    ada, _ = people("ada")
    dom = _domain()
    _eve, eve_u = people("eve", role="external", domain=dom)
    room = _ok(ada.post("/rooms", json={"name": "Lark deal"}))
    _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": dom}))
    _add(ada, room, eve_u)
    vault = _ok(ada.post(f"/rooms/{room['id']}/channels/{room['general_id']}/vault", json={}))
    _signed_in_and_listening(page, eve_u)
    page.evaluate("() => navigateToSection('rooms')")
    page.locator(".rooms-card", has_text="Lark deal").click()
    add = _channel_bar_button(page, "Add files")
    expect(add).to_be_visible(timeout=8000)
    for read_only, name in ((True, "Lark two"), (False, "Lark three")):
        _ok(ada.patch(f"/rooms/{room['id']}/vaults/{vault['id']}", json={"read_only": read_only}))
        _ok(ada.patch(f"/rooms/{room['id']}", json={"name": name}))
        expect(page.locator(NAME)).to_have_text(name, timeout=8000)
        expect(page.locator(".rooms-add-files")).to_be_visible(visible=not read_only, timeout=8000)
    late = []

    def first_is_late(route):
        if late or route.request.method != "GET":
            return route.continue_()
        return late.append((route, route.fetch()))
    page.route(re.compile(rf"/rooms/{room['id']}/vaults$"), first_is_late)
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Lark four"}))
    _wait_for(page, lambda: late)
    _ok(ada.patch(f"/rooms/{room['id']}/vaults/{vault['id']}", json={"read_only": True}))
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Lark five"}))
    expect(page.locator(NAME)).to_have_text("Lark five", timeout=8000)
    expect(page.locator(".rooms-add-files")).to_be_hidden(timeout=8000)
    late[0][0].fulfill(response=late[0][1])
    page.wait_for_timeout(800)
    expect(page.locator(".rooms-add-files")).to_be_hidden()


@pytest.mark.parametrize("what", ["somebody let in", "a vault", "an invitation"])
def test_what_another_admin_does_in_the_room_is_on_the_open_page(page: Page, people, errors, what):  # noqa: F811
    """Two admins, one with the page open: what the other added was not on it, and what the other took away stood
    there, until something else happened in the room. Mutation: any of them told to nobody (app/api/rooms_router.py):
    caught."""
    ada, bob_u, room = _admin_of(people, "Lark deal")
    rid, dom = room["id"], _domain()
    _signed_in_and_listening(page, bob_u)
    _open(page, "Lark deal")
    if what == "somebody let in":
        _tab(page, "Settings")
        shown = page.locator(".rooms-allow li", has_text=dom)
        expect(page.locator(".rooms-allow")).to_contain_text("Nobody from outside yet.")
        there = _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))["allow"]
        gone = f"/rooms/{rid}/allow/{there[0]['id']}"
    elif what == "a vault":
        _tab(page, "Files")
        shown = page.locator(".rooms-body", has_text="Papers of the deal")
        (made,) = _ok(ada.post(f"/rooms/{rid}/vaults", json={"name": "Papers of the deal"}))["vaults"]
        gone = f"/rooms/{rid}/vaults/{made['id']}"
    else:
        _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
        _tab(page, "Invitations")
        shown = page.locator(".rooms-body", has_text=f"ines@{dom}")
        gone = f"/rooms/{rid}/invitations/" + _ok(ada.post(f"/rooms/{rid}/invitations",
                                                           json={"email": f"ines@{dom}"}))["id"]
    expect(shown).to_have_count(1, timeout=8000)
    _ok(ada.delete(gone))
    if what == "an invitation":                              # it stays in the list, as one taken back
        expect(page.locator(".rooms-body").get_by_role("button", name="Withdraw")).to_have_count(0, timeout=8000)
    else:
        expect(shown).to_have_count(0, timeout=8000)
    assert _ours(errors) == []


@pytest.mark.parametrize("how", ["another field is saved", "Rooms is pressed"])
@pytest.mark.parametrize("field", ["a number", "a date"])
def test_what_is_typed_only_in_part_stays(page: Page, people, errors, field, how, browser_name):  # noqa: F811
    """A date without its year has no value yet: as the name was saved, or Rooms pressed once more, the page was drawn
    anew and the field stood empty. It goes on from where the person was. Mutations: only a value carried over
    (carry), the field taken off the page and put back (drawAround), which Firefox does not forgive, or what stayed
    left without use (drawRoom): caught."""
    if field == "a date" and browser_name == "webkit":
        pytest.skip("this WebKit shows one empty box for a date, with nothing typed in part")
    _ada, bob_u, _room = _admin_of(people, "Lark deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Lark deal")
    _tab(page, "Settings")
    if field == "a number":
        half = page.get_by_label("Days to keep the room after closing")
        half.focus()
        page.keyboard.type("1e")
    else:
        half = page.get_by_label("Close the room by itself at")
        half.focus()
        page.keyboard.type("1224")
    assert half.evaluate("(n) => [n.value, n.validity.badInput]") == ["", True]
    name = page.get_by_label("Name of the room")
    if how == "another field is saved":
        name.fill("Lark two")
        page.get_by_role("button", name="Rename", exact=True).click()
        expect(page.locator(NAME)).to_have_text("Lark two", timeout=8000)
    else:
        name.fill("Lark tw")
        page.evaluate("() => { document.querySelector('.rooms-room-head').id = 'the-head-before'; }")
        page.click("#nav-rooms")
        expect(page.locator("#the-head-before")).to_have_count(0, timeout=15000)          # drawn anew
        expect(name).to_have_value("Lark tw")
    page.wait_for_timeout(500)
    assert half.count() == 1 and half.evaluate("(n) => [n.value, n.validity.badInput]") == ["", True]
    if field == "a number":
        half.focus()
        page.keyboard.press("End")
        page.keyboard.type("1")
        expect(half).to_have_value("1e1")
    else:
        # From the first part on to the year, which was not typed yet, and the time. Firefox goes on by itself once a
        # year has four digits.
        half.focus()
        on = [] if browser_name == "firefox" else ["ArrowRight"]
        for keys in (["ArrowRight"] * 2, "2031", on, "0915AM"):
            for key in keys:
                page.keyboard.press(key)
        expect(half).to_have_value("2031-12-24T09:15")
    assert _ours(errors) == []


def test_the_page_stays_until_the_list_of_rooms_is_there(page: Page, people, errors):  # noqa: F811
    """The list's page came at once, empty. Mutation: drawn before the answer (showList): caught."""
    _ada, _bob, bob_u, _room = _pair(people, "Scaup deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Scaup deal")
    held = _held(page, r"/rooms$")
    page.locator("#rooms-section").get_by_role("button", name="Back to the rooms").click()
    _wait_for(page, lambda: held)
    page.wait_for_timeout(500)
    expect(page.locator(NAME)).to_have_text("Scaup deal")
    expect(page.locator("#rooms-status .rooms-opening")).to_have_text("Opening…")
    while held:
        held.pop(0).continue_()
    expect(page.locator(".rooms-card", has_text="Scaup deal")).to_be_visible(timeout=8000)
    expect(page.locator(NAME)).to_have_count(0)
    expect(page.locator("#rooms-status .rooms-opening")).to_have_count(0)
    assert _ours(errors) == []


@pytest.mark.parametrize("what", ["a channel deleted", "taken out of the room"])
def test_what_changed_before_the_page_listened_is_seen(page: Page, people, errors, what):  # noqa: F811
    """A channel deleted by somebody else stayed on the page now and then: the server told of it after the page was
    drawn and before its connection was subscribed, and the first count of new messages was still on its way, so
    nothing remembered that something may have been missed. Here nothing is told at all, and the first count is held
    until the connection has stood for a while. Mutation: a gap before the first count forgotten (countAfterAGap):
    caught."""
    ada, bob_u, room = _admin_of(people, "Osprey deal")
    plans = _channel(ada, room["id"], "Plans", [bob_u["id"]])

    def quiet(ws):
        server = ws.connect_to_server()
        server.on_message(lambda message: ws.send(message) if "connected" in str(message) else None)
        ws.on_message(server.send)
    page.route_web_socket(re.compile(r"/ws/monitor"), quiet)
    held = _held(page, r"/rooms/unread$")
    _login(page, bob_u["_username"], bob_u["_password"])
    expect(page.locator("#nav-rooms")).to_be_visible(timeout=10000)
    _wait_for(page, lambda: held, 15)
    page.click("#nav-rooms")
    page.locator(".rooms-card", has_text="Osprey deal").click()
    expect(page.locator(".rooms-channel-item", has_text="Plans")).to_be_visible(timeout=10000)
    _ok(ada.delete(f"/rooms/{room['id']}/channels/{plans}" if what == "a channel deleted"
                   else f"/rooms/{room['id']}/members/{bob_u['id']}"))
    page.wait_for_timeout(3000)
    for route in list(held):
        route.continue_()
    page.unroute(re.compile(r"/rooms/unread$"))
    if what == "a channel deleted":
        expect(page.locator(".rooms-channel-item", has_text="Plans")).to_have_count(0, timeout=10000)
        expect(page.locator(".rooms-channel-item")).to_have_count(1)
    else:
        expect(page.locator(NAME)).to_have_count(0, timeout=10000)


@pytest.mark.parametrize("tab", ["Settings", "Files", "Invitations"])
def test_an_open_page_shows_what_somebody_else_changed(page: Page, people, errors, tab):  # noqa: F811
    """A limit of the room with its settings open, and this person's own role with its files or invitations open: the
    name and the lists alone are not all that a page shows. Mutations: the settings followed only by the name (seen):
    caught in the first; the role left out: caught in the last."""
    ada, bob_u, room = _admin_of(people, "Wheatear deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Wheatear deal")
    _tab(page, tab)
    page.wait_for_timeout(500)
    if tab == "Settings":
        days = page.get_by_label("Days to keep the room after closing")
        _ok(ada.put(f"/rooms/{room['id']}/life", json={"retention_days": 7}))
        expect(days).to_have_value("7", timeout=8000)
    elif tab == "Invitations":
        roles = page.locator("#rooms-section").get_by_label("Role", exact=True).locator("option")
        expect(roles).to_have_count(2)
        _ok(ada.patch(f"/rooms/{room['id']}/members/{bob_u['id']}", json={"role": "manager"}))
        expect(roles).to_have_count(1, timeout=8000)                        # a manager invites members only
    else:
        make = page.get_by_role("button", name="New room vault")
        expect(make).to_be_visible()
        for role, shown in (("member", False), ("admin", True)):
            _ok(ada.patch(f"/rooms/{room['id']}/members/{bob_u['id']}", json={"role": role}))
            expect(make).to_be_visible(visible=shown, timeout=8000)
    assert _ours(errors) == []


def test_a_reading_that_fails_leaves_the_person_in_the_room(page: Page, people, errors):  # noqa: F811
    """The server is busy for a moment as the page follows a change: the room and what is written there stay, and the
    change is shown a little later. Mutation: any answer but a good one taken for "not yours" (followRoom): caught."""
    ada, bob_u, room = _admin_of(people, "Whinchat deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Whinchat deal")
    page.locator(BOX).fill("half a sentence")
    page.wait_for_timeout(500)
    failed = []

    def once(route):
        if failed:
            return route.continue_()
        failed.append(1)
        return route.fulfill(status=503, json={"detail": "Try again."})
    page.route(re.compile(rf"/rooms/{room['id']}$"), once)
    _ok(ada.patch(f"/rooms/{room['id']}", json={"name": "Whinchat two"}))
    _wait_for(page, lambda: failed)
    page.wait_for_timeout(700)
    expect(page.locator(NAME)).to_have_text(re.compile("^Whinchat (deal|two)$"))
    expect(page.locator(NAME)).to_have_text("Whinchat two", timeout=9000)
    expect(page.locator(BOX)).to_have_value("half a sentence")
    assert _ours(errors) == []


def test_a_channel_the_count_no_longer_names_goes(page: Page, people, errors):  # noqa: F811
    """The open channel is taken away and nothing tells of it: the next count of new messages, asked for a message in
    another room, no longer names it. Mutation: the count not compared with the page (lookedLost): caught."""
    ada, bob_u, room = _admin_of(people, "Pochard deal")
    plans = _channel(ada, room["id"], "Plans", [bob_u["id"]])
    there = _ok(ada.post("/rooms", json={"name": "Teal deal"}))
    _add(ada, there, bob_u, "member")
    dropped = []

    def quiet(ws):
        server = ws.connect_to_server()

        def tell(message):
            if "connected" in str(message) or there["id"] in str(message) or there["general_id"] in str(message):
                ws.send(message)
            else:
                dropped.append(message)
        server.on_message(tell)
        ws.on_message(server.send)
    page.route_web_socket(re.compile(r"/ws/monitor"), quiet)
    _signed_in_and_listening(page, bob_u)
    _open(page, "Pochard deal")
    page.locator(".rooms-channel-item", has_text="Plans").click()
    expect(page.locator(TITLE)).to_have_text("Plans")
    page.wait_for_timeout(2500)                                 # the count once the live connection opened is over
    _ok(ada.delete(f"/rooms/{room['id']}/channels/{plans}"))
    page.wait_for_timeout(1500)
    expect(page.locator(TITLE)).to_have_text("Plans")           # nothing told of it
    assert dropped
    _write(ada, there["general_id"])
    expect(page.locator(SAID)).to_have_text("That channel is no longer available to you.", timeout=8000)
    expect(page.locator(".rooms-channel-item", has_text="Plans")).to_have_count(0)
    expect(page.locator(LINE)).to_have_count(1)


# --------------------------------------------------------------------------- a phone

def test_the_people_page_fits_a_phone(page: Page, people, errors):  # noqa: F811
    """At 375 px: nothing wider than the window, the role readable, Remove in sight, and a table to a screen reader.
    Mutations: the rows' layout for a phone taken out (rooms.css); the last person's row with a line under each of
    its lines (`tr:last-child td`): caught."""
    ada, bob_u, room = _admin_of(people, "Egret deal")
    dom = _domain()
    for d in (dom, _domain()):
        _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": d}))
    _cy, cy_u = people("cy")
    _add(ada, room, cy_u, "manager")
    _eve, eve_u = people("maximiliane.oberhuber.northern.freig", role="external", domain=dom)
    _ok(ada.post(f"/rooms/{room['id']}/members", json={"user_id": eve_u["id"], "role": "manager"}))
    page.set_viewport_size({"width": 375, "height": 812})
    _signed_in_and_listening(page, bob_u)
    page.evaluate("() => navigateToSection('rooms')")
    page.locator(".rooms-card", has_text="Egret deal").click()
    _tab(page, "People")
    expect(page.locator(ROW)).to_have_count(4)
    assert page.evaluate("() => document.documentElement.scrollWidth") <= 375
    frame = page.locator(".rooms-people-frame")
    assert frame.evaluate("(n) => n.scrollWidth <= n.clientWidth")
    for user in (cy_u, eve_u):
        row = page.locator(ROW, has_text=user["_username"])
        choice = row.locator("select")
        assert choice.input_value() == "manager"
        remove = row.get_by_role("button", name=f"Remove {user['_username']}")
        for part in (choice, row.get_by_label("Overseer"), remove):
            box = part.bounding_box()
            assert box["x"] >= 0 and box["x"] + box["width"] <= 375, box
        assert choice.bounding_box()["width"] >= 120
    lines = page.locator(f"{ROW} td").evaluate_all("(cells) => cells.map((c) => getComputedStyle(c).borderBottomWidth)")
    assert set(lines) == {"0px"}, lines                             # one line under a person, not one under each cell
    table = page.get_by_role("table")
    assert table.get_by_role("row").count() == 5
    assert table.get_by_role("columnheader").count() == 5
    assert _ours(errors) == []


@pytest.mark.parametrize("width", [800, 1000])
def test_a_long_list_of_people_scrolls_in_its_own_frame(page: Page, people, errors, width):  # noqa: F811
    """Mutation: the frame taken off the table: caught at one of the widths."""
    ada, bob_u, room = _admin_of(people, "Eider deal")
    dom = _domain()
    _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": dom}))
    _eve, eve_u = people("maximiliane.oberhuber.northern.freig", role="external", domain=dom)
    _ok(ada.post(f"/rooms/{room['id']}/members", json={"user_id": eve_u["id"], "role": "manager"}))
    page.set_viewport_size({"width": width, "height": 800})
    _signed_in_and_listening(page, bob_u)
    page.evaluate("() => navigateToSection('rooms')")
    page.locator(".rooms-card", has_text="Eider deal").click()
    _tab(page, "People")
    expect(page.locator(ROW)).to_have_count(3)
    assert page.evaluate("() => document.documentElement.scrollWidth") <= width


def test_the_requests_of_a_quiet_page_are_none(page: Page, people, errors):  # noqa: F811
    """A page nothing changes on asks for nothing: what looks after the page must not ask in a circle."""
    _ada, bob_u, _room = _admin_of(people, "Quail deal")
    _signed_in_and_listening(page, bob_u)
    _open(page, "Quail deal")
    _tab(page, "People")
    page.wait_for_timeout(4000)
    asked = []
    page.on("request", lambda r: asked.append(urlparse(r.url).path) if "/rooms" in r.url else None)
    page.wait_for_timeout(6000)
    assert asked == [], json.dumps(asked)
