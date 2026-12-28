"""UI: what can be done with a message is reached on a phone too (static/css/chat.css, chat.js).

A mouse brings a message's buttons by hovering. On a phone's width, and on any screen where nothing hovers, one button
stands beside every message instead and opens the menu with all of them: in a conversation of two, in a group and in a
room's channel, with a finger and with the keyboard. It used to open only by holding the message, which an iPhone does
not tell a page.
"""
import pytest
from playwright.sync_api import Page, expect

from conftest import BASE_URL, unique
from test_ui_chat import _client, _direct, _login, errors, pair  # noqa: F401

pytestmark = pytest.mark.ui

PHONE = {"width": 390, "height": 844}
MORE = ".chat-act[aria-haspopup=menu]"
# Of every message: the names of the buttons in sight beside it, the size of the smallest, and whether it stands clear
# of the bubble and inside the list.
BESIDE = """(within) => [...document.querySelectorAll(within + ' .chat-row[data-message-id]')].map((row) => {
    const list = row.closest('.chat-scroll').getBoundingClientRect();
    const bubble = row.querySelector('.chat-bubble').getBoundingClientRect();
    const seen = [...row.querySelectorAll('.chat-actions button')].filter((b) => b.checkVisibility(
        { opacityProperty: true, visibilityProperty: true }) && b.getBoundingClientRect().width);
    const at = seen.map((b) => b.getBoundingClientRect());
    return { names: seen.map((b) => b.getAttribute('aria-label') || b.title), press: seen.map(
                 (b) => getComputedStyle(b.parentElement).pointerEvents),
             small: Math.min(...at.map((r) => Math.min(r.width, r.height))),
             clear: at.every((r) => r.left >= list.left && r.right <= list.right
                 && (r.right <= bubble.left + 1 || r.left >= bubble.right - 1)) };
})"""
ONE = {"names": ["More actions"], "press": ["auto"], "clear": True}


def _messages(within, page: Page, n: int):
    expect(page.locator(f"{within} .chat-row[data-message-id]")).to_have_count(n, timeout=15000)
    return [{k: v for k, v in m.items() if k != "small"} for m in page.evaluate(BESIDE, within)
            if m["small"] >= 32]


def _phone(page: Page, user, address: str):
    page.set_viewport_size(PHONE)
    _login(page, user["_username"], user["_password"])
    page.evaluate("(to) => { location.hash = to; }", address)       # the menu is folded away on a phone


def _write(c, cid, *texts):
    for text in texts:
        assert c.post(f"/chat/conversations/{cid}/messages", json={"text": text}).status_code == 200


LONG = "A long message that fills its bubble from side to side on a phone, over more than two lines of it."


@pytest.mark.parametrize("kind", ["two", "group"])
def test_on_a_phone_every_message_has_one_button_that_opens_its_menu(page: Page, pair, errors, kind):  # noqa: F811
    """(mutation: hide .chat-actions on a narrow screen again -> no button beside any message.)"""
    ada, bob = pair
    ada_c, bob_c = _client(ada), _client(bob)
    if kind == "two":
        cid = _direct(bob_c, ada)
    else:
        cid = bob_c.post("/chat/conversations", json={"people": [ada["id"]], "title": "Both of us"}
                         ).json()["conversation"]["id"]
    _write(bob_c, cid, "short", LONG)
    _write(ada_c, cid, "mine", LONG)
    _phone(page, ada, f"#chat={cid}")
    assert _messages(".chat-main", page, 4) == [ONE] * 4
    assert page.evaluate("() => document.documentElement.scrollWidth") <= PHONE["width"]

    # Theirs and one's own, by a press; what the menu says is what the message allows.
    for mine, says in ((False, ["Reply", "Copy text", "Delete…"]),
                       (True, ["Reply", "Copy text", "Edit", "Delete…"])):
        row = page.locator(".chat-main .chat-row" + (".is-mine" if mine else ":not(.is-mine)")).first
        row.locator(MORE).click()
        menu = page.locator(".chat-menu")
        expect(menu.locator(".chat-menu-item")).to_have_text(says)
        box = menu.bounding_box()
        assert box["x"] >= 0 and box["x"] + box["width"] <= PHONE["width"], box
        page.keyboard.press("Escape")
        expect(menu).to_have_count(0)
        # With the keyboard: the focus is back on the button, Enter opens the menu again.
        assert page.evaluate("() => document.activeElement.getAttribute('aria-haspopup')") == "menu"
        page.keyboard.press("Enter")
        expect(menu.locator(".chat-menu-item").first).to_be_focused()
        page.keyboard.press("Escape")
        # Opened by holding the message, as Android tells the page: the focus goes to the button in sight.
        row.locator(".chat-bubble").click(button="right")
        expect(menu.locator(".chat-menu-item").first).to_be_focused()
        page.keyboard.press("Escape")
        assert page.evaluate("() => document.activeElement.getAttribute('aria-haspopup')") == "menu"
    page.locator(".chat-main .chat-row:not(.is-mine)").first.locator(MORE).click()
    page.locator(".chat-menu-item", has_text="Reply").click()
    expect(page.locator(".chat-main .chat-composer-banner")).to_contain_text("short")
    assert errors == []


def test_a_message_stays_as_wide_when_its_button_comes(page: Page, pair, errors):  # noqa: F811
    """A message has no button until the vault has it: the bubble must not be written anew, narrower, when it comes."""
    ada, bob = pair
    cid = _direct(_client(bob), ada)
    _phone(page, ada, f"#chat={cid}")
    page.set_viewport_size({"width": 340, "height": 740})           # a narrow one, where the button takes from it
    box = page.locator(".chat-main .chat-input")
    expect(box).to_be_visible(timeout=15000)
    held = []
    page.route(f"**/chat/conversations/{cid}/messages", lambda route: held.append(route)
               if route.request.method == "POST" else route.continue_())
    box.fill(LONG)
    page.locator(".chat-main .chat-send").click()
    expect(page.locator(".chat-main .chat-row.is-mine .chat-bubble")).to_be_visible()
    # Looked up and measured at once, since the page writes the row anew. Not the size it grows from.
    size = """() => { const b = document.querySelector('.chat-main .chat-row.is-mine .chat-bubble');
        return [b.offsetWidth, b.querySelector('.chat-text').offsetHeight]; }"""
    page.evaluate("() => document.fonts.ready.then(() => 1)")
    before = page.evaluate(size)
    assert page.locator(f".chat-main {MORE}").count() == 0 and held
    held.pop().continue_()
    expect(page.locator(f".chat-main .chat-row.is-mine {MORE}")).to_be_visible(timeout=15000)
    assert page.evaluate(size) == before and min(before) > 0
    assert errors == []


def test_a_rooms_channel_has_the_button_too(page: Page, admin, errors):  # noqa: F811
    person = admin.create_user(username=unique("roo"))
    try:
        admin.post(f"/permissions/users/{person['id']}/grant", json={"endpoint_group": "ROOM_CREATE"})
        c = _client(person)
        room = c.post("/rooms", json={"name": unique("quay")}).json()
        _write(c, room["general_id"], "first", LONG)
        _login(page, person["_username"], person["_password"])
        page.click("#nav-rooms")
        page.locator(".rooms-card", has_text=room["name"]).click()
        expect(page.locator("#rooms-section .chat-input")).to_be_visible(timeout=15000)
        page.set_viewport_size(PHONE)
        assert _messages("#rooms-section", page, 2) == [ONE] * 2
        page.locator(f"#rooms-section {MORE}").first.click()
        expect(page.locator(".chat-menu-item").first).to_have_text("Reply")
        assert errors == []
    finally:
        admin.delete_user(person["id"])


def test_a_closed_room_offers_only_what_still_works(page: Page, admin, errors):  # noqa: F811
    """Nothing is written in a closed room: its menus offered an answer and a change that did nothing, and a deletion
    for everybody that the vault refuses. (mutation: isClosed() answers false -> Reply and Edit are back.)"""
    person = admin.create_user(username=unique("roc"))
    try:
        admin.post(f"/permissions/users/{person['id']}/grant", json={"endpoint_group": "ROOM_CREATE"})
        c = _client(person)
        room = c.post("/rooms", json={"name": unique("quay")}).json()
        _write(c, room["general_id"], "first", LONG)
        assert c.post(f"/rooms/{room['id']}/close", json={}).status_code == 200
        _login(page, person["_username"], person["_password"])
        page.click("#nav-rooms")
        page.locator(".rooms-card", has_text=room["name"]).click()
        expect(page.locator("#rooms-section .chat-closed")).to_be_visible(timeout=15000)
        row = page.locator("#rooms-section .chat-row[data-message-id]").first
        row.hover()
        expect(row.locator(".chat-act")).to_have_count(2)
        page.set_viewport_size(PHONE)
        assert _messages("#rooms-section", page, 2) == [ONE] * 2
        row.locator(MORE).click()
        expect(page.locator(".chat-menu-item")).to_have_text(["Copy text", "Delete…"])
        page.locator(".chat-menu-item", has_text="Delete").click()
        expect(page.locator("#confirm-modal-title")).to_have_text("Delete this message for you?")
        page.click("#confirm-modal-confirm-btn")
        expect(page.locator("#rooms-section .chat-row[data-message-id]")).to_have_count(1)
        assert errors == []
    finally:
        admin.delete_user(person["id"])


def test_a_wide_screen_has_the_one_button_only_where_nothing_hovers(  # noqa: F811
        browser, browser_name, page: Page, pair):
    ada, bob = pair
    bob_c = _client(bob)
    cid = _direct(bob_c, ada)
    _write(bob_c, cid, "one", "two")
    _login(page, ada["_username"], ada["_password"])
    page.evaluate("(to) => { location.hash = to; }", f"#chat={cid}")
    row = page.locator(".chat-main .chat-row[data-message-id]").first
    expect(row).to_be_visible(timeout=15000)
    page.locator(".chat-main .chat-input").hover()
    page.wait_for_timeout(300)
    assert [m["names"] for m in page.evaluate(BESIDE, ".chat-main")] == [[], []]
    row.hover()
    expect(row.locator(".chat-act")).to_have_count(3)
    page.wait_for_timeout(300)
    assert page.evaluate(BESIDE, ".chat-main")[0]["names"] == ["Reply", "Delete", "More actions"]
    if browser_name == "firefox":
        return                                                      # it plays no tablet
    tablet = browser.new_context(base_url=BASE_URL, viewport={"width": 1024, "height": 768}, has_touch=True,
                                 is_mobile=True)
    try:
        there = tablet.new_page()
        _login(there, ada["_username"], ada["_password"])
        there.evaluate("(to) => { location.hash = to; }", f"#chat={cid}")
        assert there.evaluate("() => matchMedia('(hover: none)').matches")
        assert _messages(".chat-main", there, 2) == [ONE] * 2
        there.locator(f".chat-main {MORE}").first.tap()
        expect(there.locator(".chat-menu-item").first).to_have_text("Reply")
    finally:
        tablet.close()
