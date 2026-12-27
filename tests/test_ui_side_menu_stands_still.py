"""The side menu stands still (static/js/side-menu.js): it appears once, complete, and no entry moves under a pointer.

Several answers of the vault decide which entries a person has. Shown as they came, each pushed down what stood below
it: a mouse went down on Settings, the menu moved, the mouse came up on another entry, and the press was lost.

An answer is held back by routing it, and let go by the test; the waits are on state, never on time, but where the test
says that nothing more happens.
"""
import json
import re

import pytest
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.ui

ACTIVE = re.compile(r"\bactive\b")
MENU = ".sidebar-nav:not(.sidebar-settings-nav)"

# The five answers that come after a sign-in: the entry each decides, the question, and an answer for yes and for no.
LATE = {
    "uploadlinks": ("**/receiver-policy", {"enabled": True, "tags": [{"id": "t", "name": "T"}]},
                    {"enabled": False, "tags": []}),
    "chats": ("**/chat/config", {"available": True}, {"available": False}),
    "rooms": ("**/rooms/config", {"available": True}, {"available": False}),
    "calendar": ("**/calendar/config", {"available": True, "saving": True},
                 {"available": False, "reason": "There is no calendar here."}),
    "compliance": ("**/compliance/me", None, None),      # an administrator has it whatever the answer says
}

# What can come above the menu, which pushes the whole of it down: the question, an answer that brings it, where it is,
# and the person's own button that takes it away.
ABOVE = {
    "notice": ("**/privacy/recording/status", {"show": True, "text": "What is recorded has changed.", "version": 7},
               '.notice-banner[data-notice="recording-levels"]', ".notice-banner-read"),
    "key-line": ("**/zk-enabled", {"encryption_key": "missing"}, "#key-line", "#key-line-not-now"),
}

# Every menu the page showed, one line each: the entries one could see, with their height on the page.
WATCH = """() => {
  const seen = window.__menus = [];
  const look = () => {
    const menu = '#dashboard-screen.active .sidebar-nav:not(.sidebar-settings-nav) ';
    const now = [...document.querySelectorAll(menu + '.sidebar-item')]
      .filter((i) => getComputedStyle(i).visibility === 'visible' && i.getClientRects().length)
      .map((i) => i.dataset.section + '@' + Math.round(i.getBoundingClientRect().top)).join(' ');
    if (now !== (seen.length ? seen[seen.length - 1] : '')) seen.push(now);
    requestAnimationFrame(look);
  };
  look();
}"""


@pytest.fixture(autouse=True)
def _high_window(page: Page):
    """High enough for the whole menu: a press scrolls nothing."""
    page.set_viewport_size({"width": 1280, "height": 1000})


@pytest.fixture(scope="module")
def boss(admin):
    """An administrator of the test's own: no look or page saved by another test."""
    made = admin.create_user(role="admin")
    yield made
    admin.delete_user(made["id"])


@pytest.fixture(scope="module")
def person(admin):
    made = admin.create_user(role="user")
    yield made
    admin.delete_user(made["id"])


def _sign_in(page: Page, who, look=None, watch=False):
    if look:
        page.add_init_script(f"localStorage.setItem('ui', '{look}')")
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    if watch:
        page.evaluate(WATCH)
    page.fill("#username", who["_username"])
    page.fill("#password", who["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _answer(route, body, status=200, headers=None):
    route.fulfill(status=status, content_type="application/json", body=json.dumps(body), headers=headers or {})


class _Held:
    """A question's answer, held back until the test gives one."""

    def __init__(self, page: Page, name: str):
        self.page, self.name, self.routes, self.said = page, name, [], None
        page.route(LATE[name][0], self._asked)

    def _asked(self, route):
        if self.said is None:
            self.routes.append(route)
        else:
            _answer(route, self.said)

    def say(self, answer: dict):
        self.said = answer
        for route in self.routes:
            _answer(route, answer)
        self.page.wait_for_function("(name) => !navDeciding.has(name)", arg=self.name, timeout=15000)

    def give(self, yes: bool):
        self.say(LATE[self.name][1 if yes else 2] or {"grant": None})


def _item(page: Page, section: str):
    return page.locator(f'{MENU} .sidebar-item[data-section="{section}"]')


def _row(page: Page, section: str):
    return _item(page, section).get_attribute("data-row")


def _menu_is_there(page: Page):
    page.wait_for_function("() => !document.getElementById('sidebar').classList.contains('menu-held')", timeout=15000)


def _all_decided(page: Page):
    page.wait_for_function("() => navDeciding.size === 0", timeout=30000)


def _tops(page: Page) -> dict:
    """Where every entry one can see stands."""
    return page.evaluate("""(menu) => Object.fromEntries([...document.querySelectorAll(menu + ' .sidebar-item')]
        .filter((i) => getComputedStyle(i).visibility === 'visible' && i.getClientRects().length)
        .map((i) => [i.dataset.section, i.getBoundingClientRect().top]))""", MENU)


def _menus(page: Page) -> list:
    """The menus the page showed, one after the other. What is new to the person has an answer and a place of its own,
    at the foot, where nothing moves for it: it is left out."""
    shown = []
    for menu in page.evaluate("() => window.__menus"):
        menu = " ".join(entry for entry in menu.split() if not entry.startswith("whats-new@"))
        if menu and menu != (shown or [""])[-1]:
            shown.append(menu)
    return shown


def _in_the_background(page: Page, on: bool):
    page.evaluate("""(on) => { Object.defineProperty(document, 'hidden', { configurable: true, get: () => on });
        document.dispatchEvent(new Event('visibilitychange')); }""", on)


def _reached_with_the_keyboard(page: Page) -> list:
    """The entries of the menu that Tab stops at, going once through the page."""
    page.evaluate("() => { document.activeElement.blur(); window.getSelection().removeAllRanges(); }")
    seen = []
    for _ in range(40):
        page.keyboard.press("Tab")
        at = page.evaluate("() => (document.activeElement.closest('.sidebar-item') || { dataset: {} }).dataset.section")
        if at and at in seen:
            break
        if at:
            seen.append(at)
    return seen


@pytest.mark.parametrize("look", ["v1", "v2"])
def test_the_menu_appears_once_and_complete(page: Page, boss, look):
    _sign_in(page, boss, look, watch=True)
    _menu_is_there(page)
    _all_decided(page)
    page.wait_for_timeout(1500)
    menus = _menus(page)
    assert len(menus) == 1, "the menu changed: " + "\n".join(menus)
    entries = [x.split("@")[0] for x in menus[0].split()]
    assert entries[0] == "dashboard" and entries[-2:] == ["compliance", "settings"], entries


@pytest.mark.parametrize("there", [True, False], ids=["a calendar", "none"])
def test_the_menu_appears_once_with_a_calendar_and_without_one(page: Page, boss, there):
    """Mutation: the calendar shows its entry past the menu, or does not say that it has answered: caught."""
    held = _Held(page, "calendar")
    held.said = LATE["calendar"][1 if there else 2]
    _sign_in(page, boss, watch=True)
    _all_decided(page)
    page.wait_for_timeout(1500)
    menus = _menus(page)
    assert len(menus) == 1, "the menu changed: " + "\n".join(menus)
    assert ("calendar@" in menus[0]) is there and _row(page, "calendar") is None


def test_each_answer_is_asked_for_once(page: Page, boss):
    """They are asked for as the sign-in is accepted, and the parts of the page they belong to take that answer."""
    asked = []
    page.on("request", lambda r: asked.append(r.url.split("?")[0].rstrip("/")))
    _sign_in(page, boss)
    _all_decided(page)
    page.wait_for_timeout(1500)
    for path in ("/receiver-policy", "/chat/config", "/rooms/config", "/calendar/config", "/compliance/me"):
        assert sum(url.endswith(path) for url in asked) == 1, (path, [u for u in asked if u.endswith(path)])


@pytest.mark.parametrize("look", ["v1", "v2"])
@pytest.mark.parametrize("name", list(LATE))
def test_a_late_yes_comes_into_its_own_row(page: Page, boss, name, look):
    held = _Held(page, name)
    _sign_in(page, boss, look)
    _menu_is_there(page)
    before = _tops(page)
    assert name not in before and {"dashboard", "vaults", "users", "settings"} <= set(before), before
    assert _row(page, name) == "waits"
    held.give(True)
    expect(_item(page, name)).to_be_visible()
    assert _row(page, name) is None
    after = _tops(page)
    assert {k: v for k, v in after.items() if k in before} == before, "the entries moved"
    top = after[name]
    assert any(v < top for v in before.values()) and all(abs(v - top) > 10 for v in before.values()), after


@pytest.mark.parametrize("look", ["v1", "v2"])
@pytest.mark.parametrize("name", [n for n in LATE if n != "compliance"])
def test_after_a_late_no_the_row_stays_until_nobody_can_be_pressing(page: Page, boss, name, look):
    page.route("**/receivers", lambda route: _answer(route, {"receivers": []}))
    held = _Held(page, name)
    _sign_in(page, boss, look)
    _menu_is_there(page)
    _all = _tops(page)
    held.give(False)
    assert _row(page, name) == "gap"
    assert _tops(page) == _all, "the entries moved"
    # Nobody meets the empty row: not the mouse, not the keyboard, not a screen reader.
    expect(_item(page, name)).to_be_hidden()
    assert page.evaluate("(i) => getComputedStyle(i).pointerEvents", _item(page, name).element_handle()) == "none"
    assert name not in _reached_with_the_keyboard(page)
    label = _item(page, name).locator(".sidebar-text").text_content()
    assert page.get_by_role("link", name=label, exact=True).count() == 0
    page.evaluate("(s) => navigateToSection(s)", name)
    expect(page.locator("#dashboard-section")).to_have_class(ACTIVE)       # refused, as any entry one does not have
    # The window goes to the background: the row closes, and what stood below it moves up.
    page.evaluate("() => document.activeElement.blur()")
    _in_the_background(page, True)
    assert _row(page, name) is None
    _in_the_background(page, False)
    assert _tops(page)["settings"] < _all["settings"]


def test_a_group_with_nothing_but_empty_rows_has_no_heading(page: Page, boss):
    chats, rooms, calendar = _Held(page, "chats"), _Held(page, "rooms"), _Held(page, "calendar")
    _sign_in(page, boss, "v2")
    _menu_is_there(page)
    heading = page.locator(f"{MENU} .nav-group-label", has_text="Collaborate")
    expect(heading).to_be_hidden()
    before = _tops(page)
    chats.give(False)
    calendar.give(False)
    rooms.give(True)
    expect(heading).to_be_visible()
    after = _tops(page)
    assert {k: v for k, v in after.items() if k in before} == before, "the heading moved the entries"


@pytest.mark.parametrize("yes", [True, False], ids=["yes", "no"])
def test_a_press_on_settings_opens_it_with_an_answer_between_down_and_up(page: Page, boss, yes):
    chats, rooms = _Held(page, "chats"), _Held(page, "rooms")
    _sign_in(page, boss)
    _menu_is_there(page)
    box = _item(page, "settings").bounding_box()
    page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    page.mouse.down()
    chats.give(yes)
    rooms.give(yes)
    page.wait_for_timeout(100)      # a frame or two: the page draws what the answers changed
    page.mouse.up()
    expect(page.locator("#settings-section")).to_have_class(ACTIVE)


@pytest.mark.parametrize("name", list(LATE))
def test_a_busy_vault_is_asked_again_and_the_entry_comes_into_its_row(page: Page, boss, name):
    glob, yes, _no = LATE[name]
    vault = {"busy": True, "asked": 0}

    def ask(route):
        vault["asked"] += 1
        if vault["busy"]:
            _answer(route, {"detail": "busy", "reason": "busy"}, 503, {"Retry-After": "1"})
        else:
            _answer(route, yes or {"grant": None})

    page.route(glob, ask)
    _sign_in(page, boss)
    _menu_is_there(page)
    before = _tops(page)
    # An administrator's Compliance does not hang on the answer: it is in the first menu.
    assert (name in before) == (name == "compliance"), before
    # Busy once more while the menu stands there: still nothing is known, and the row waits on.
    until_now = vault["asked"]
    for _ in range(200):
        if vault["asked"] > until_now:
            break
        page.wait_for_timeout(50)
    assert vault["asked"] > until_now, "the vault was not asked again"
    page.wait_for_timeout(300)
    assert _row(page, name) == (None if name == "compliance" else "waits"), "the row did not wait for the next try"
    vault["busy"] = False
    _all_decided(page)
    expect(_item(page, name)).to_be_visible(timeout=15000)
    assert {k: v for k, v in _tops(page).items() if k in before} == before, "the entries moved"


@pytest.mark.parametrize("name", [n for n in LATE if n != "compliance"])
def test_an_answer_that_fails_leaves_its_entry_out_of_the_first_menu(page: Page, boss, name):
    page.route("**/receivers", lambda route: _answer(route, {"receivers": []}))
    page.route(LATE[name][0], lambda route: _answer(route, {"detail": "broken"}, 500))
    _sign_in(page, boss, watch=True)
    _menu_is_there(page)
    _all_decided(page)
    page.wait_for_timeout(1300)
    menus = page.evaluate("() => window.__menus")
    assert name + "@" not in " ".join(menus)
    assert _row(page, name) is None, "a row is kept for an entry that was decided in time"


def test_rights_that_come_late_come_into_their_rows(page: Page, person):
    """The vault was busy as the person's rights were asked for: what needs none stands there, the rest comes later."""
    vault = {"busy": True}

    def ask(route):
        if vault["busy"]:
            _answer(route, {"detail": "busy", "reason": "busy"}, 503, {"Retry-After": "2"})
        else:
            route.continue_()

    page.route(re.compile(r"/permissions/users/"), ask)
    _sign_in(page, person)
    _menu_is_there(page)
    before = _tops(page)
    vault["busy"] = False
    assert "vaults" not in before and {"dashboard", "shared", "notes"} <= set(before), before
    assert _row(page, "vaults") == "waits"
    expect(_item(page, "vaults")).to_be_visible(timeout=20000)
    after = _tops(page)
    assert {k: v for k, v in after.items() if k in before} == before, "the entries moved"
    assert before["dashboard"] < after["vaults"] < before["shared"]


def test_temporary_credentials_that_are_not_offered_leave_an_empty_row_when_that_is_heard_late(page: Page, boss):
    """Whether they are offered here is asked as the page opens. The vault was busy then: the entry is not shown first
    and taken away later."""
    vault = {"busy": True}

    def ask(route):
        if vault["busy"]:
            _answer(route, {"detail": "busy", "reason": "busy"}, 503, {"Retry-After": "2"})
        else:
            _answer(route, {"services": {"temp_credentials": False}})

    page.route("**/features", ask)
    _sign_in(page, boss)
    _menu_is_there(page)
    before = _tops(page)
    assert "temp-creds" not in before and _row(page, "temp-creds") == "waits", before
    vault["busy"] = False
    _all_decided(page)
    assert _row(page, "temp-creds") == "gap"
    assert _tops(page) == before, "the entries moved"


def test_a_right_that_changes_waits_until_the_pointer_has_left_the_menu(page: Page, boss):
    _sign_in(page, boss)
    _menu_is_there(page)
    _all_decided(page)
    before = _tops(page)
    _item(page, "settings").hover()
    page.evaluate("() => navShow('groups', false)")
    assert _tops(page) == before, "the entries moved under the pointer"
    # The entry is refused already, although it still stands there.
    page.evaluate("() => navigateToSection('groups')")
    expect(page.locator("#dashboard-section")).to_have_class(ACTIVE)
    page.mouse.move(700, 400)
    expect(_item(page, "groups")).to_be_hidden()
    assert _tops(page)["settings"] < before["settings"]
    # Given back while nobody is in the menu: at once.
    page.evaluate("() => navShow('groups', true)")
    assert _tops(page) == before


@pytest.mark.parametrize("name", list(ABOVE))
def test_what_comes_above_the_menu_waits_until_the_pointer_has_left_it(page: Page, boss, name):
    """The vault was busy, and the answer comes while the mouse button is down on Settings."""
    glob, brings, where, _button = ABOVE[name]
    vault = {"busy": True, "told": 0}

    def ask(route):
        if vault["busy"]:
            _answer(route, {"detail": "busy", "reason": "busy"}, 503, {"Retry-After": "1"})
        else:
            _answer(route, brings)
            vault["told"] += 1

    page.route(glob, ask)
    _sign_in(page, boss)
    _menu_is_there(page)
    _all_decided(page)
    expect(page.locator(where)).to_be_hidden()
    before = _tops(page)
    _item(page, "settings").hover()
    page.mouse.down()
    vault["busy"] = False
    for _ in range(600):
        if vault["told"]:
            break
        page.wait_for_timeout(50)
    assert vault["told"], "the vault was not asked again"
    page.wait_for_timeout(200)      # a few frames: the page draws what the answer brought
    assert _tops(page) == before, "the menu moved under the pointer"
    page.mouse.up()
    expect(page.locator("#settings-section")).to_have_class(ACTIVE)
    expect(page.locator(where)).to_be_hidden()
    page.mouse.move(700, 400)
    expect(page.locator(where)).to_be_visible()


def test_a_notice_does_not_wait_for_a_pointer_that_only_rests_on_the_menu(page: Page, boss):
    """It has to be read: it comes once the pointer has neither moved nor pressed for ten seconds. The line about the
    encryption key goes on waiting."""
    glob, brings, notice, _button = ABOVE["notice"]
    vault = {"changed": False, "told": 0}

    def ask(route):
        _answer(route, brings if vault["changed"] else {"show": False})
        vault["told"] += vault["changed"]

    page.route(glob, ask)
    page.route(ABOVE["key-line"][0], lambda route: _answer(route, {}))
    page.clock.install()
    _sign_in(page, boss)
    _menu_is_there(page)
    _all_decided(page)
    before, entry = _tops(page), _item(page, "dashboard")
    page.evaluate("""() => document.getElementById('sidebar').addEventListener('pointerup', (e) => {
        const { clientX, clientY, buttons, pointerType } = e;
        window.__last = { clientX, clientY, buttons, pointerType, bubbles: true }; })""")
    entry.hover()
    vault["changed"] = True
    page.evaluate("""() => { KeyReminder.update('missing');
        window.dispatchEvent(new Event('dockvault:recording-levels')); }""")
    for _ in range(300):
        if vault["told"]:
            break
        page.wait_for_timeout(50)
    page.wait_for_timeout(200)      # a few frames: the page draws what the answer brought

    def still_waits(seconds, why):
        page.clock.fast_forward(seconds * 1000)
        page.wait_for_timeout(100)
        assert page.locator(notice).count() == 0 and _tops(page) == before, why

    still_waits(6, "it came although the pointer had just come")
    entry.hover(position={"x": 9, "y": 9})
    still_waits(6, "it came although the pointer had just moved")
    page.mouse.down()
    still_waits(30, "it came between the mouse going down and coming up")
    page.mouse.up()
    still_waits(6, "it came although the pointer had just pressed")
    # The page moves under a mouse that lies still, and the browser may tell of a move: that is not one.
    entry.dispatch_event("pointermove", page.evaluate("() => window.__last"))
    page.clock.fast_forward(5000)
    expect(page.locator(notice)).to_be_visible()
    # Under a notice the line is not seen (static/css): whether it has come is told by its attribute.
    assert page.locator("#key-line").get_attribute("hidden") is not None, "the line did not wait"
    page.mouse.move(700, 400)
    expect(page.locator("#key-line")).not_to_have_attribute("hidden", "")


@pytest.mark.only_browser("chromium")            # the device's own fingerprint reader is Chromium's
def test_the_offer_of_a_passkey_waits_until_the_pointer_has_left_the_menu(page: Page, person):
    """It comes two seconds after a sign-in, when a hand is on its way to the menu, and takes the place of the line
    about the encryption key."""
    tools = page.context.new_cdp_session(page)
    tools.send("WebAuthn.enable")
    tools.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True,
        "isUserVerified": True}})
    asked = []

    def offer(route):
        asked.append(route.request.method)
        _answer(route, {"offer": True, "ticket": "0" * 64, "origin": page.evaluate("location.origin")})

    page.route("**/users/me/passkeys/offer", offer)
    page.route(ABOVE["key-line"][0], lambda route: _answer(route, ABOVE["key-line"][1]))
    _sign_in(page, person)
    _menu_is_there(page)
    _all_decided(page)
    expect(page.locator("#key-line")).to_be_visible()
    before = _tops(page)
    _item(page, "shared").hover()
    page.wait_for_timeout(4000)     # longer than the card takes to come
    assert asked == ["POST"], asked
    expect(page.locator("#passkey-offer")).to_be_hidden()
    assert _tops(page) == before, "the menu moved under the pointer"
    page.mouse.move(700, 400)
    expect(page.locator("#passkey-offer")).to_be_visible()
    expect(page.locator("#key-line")).to_be_hidden()


@pytest.mark.parametrize("name", list(ABOVE))
def test_what_the_person_takes_away_above_the_menu_goes_at_once(page: Page, boss, name):
    """With the keyboard, while the mouse rests on the menu."""
    glob, brings, where, button = ABOVE[name]
    page.route(glob, lambda route: _answer(route, brings))
    page.route("**/privacy/recording/seen", lambda route: _answer(route, {}))
    _sign_in(page, boss)
    _menu_is_there(page)
    expect(page.locator(where)).to_be_visible()
    _item(page, "settings").hover()
    page.locator(where).locator(button).press("Enter")
    expect(page.locator(where)).to_be_hidden()


def test_the_line_above_the_menu_goes_with_the_session(page: Page, boss):
    """The session ends while the pointer is on the menu: nothing of the person waits for the pointer."""
    glob, brings, where, _button = ABOVE["key-line"]
    page.route(glob, lambda route: _answer(route, brings))
    _sign_in(page, boss)
    _menu_is_there(page)
    expect(page.locator(where)).to_be_visible()
    _item(page, "settings").hover()
    page.evaluate("() => KeyReminder.reset()")      # what a sign-out calls (static/js/app.js)
    assert page.locator(where).is_hidden()


def test_a_right_that_changes_waits_until_the_keyboard_has_left_the_menu(page: Page, boss):
    _sign_in(page, boss)
    _menu_is_there(page)
    _all_decided(page)
    before = _tops(page)
    _item(page, "dashboard").focus()
    page.keyboard.press("Tab")
    assert page.evaluate("() => document.activeElement.dataset.section") == "vaults"
    page.evaluate("() => { navShow('groups', false); navShow('vaults', false); }")
    assert _tops(page) == before, "the entry somebody stands on, or one beside it, went"
    # Neither does it go behind the person's back, with the window in the background.
    _in_the_background(page, True)
    assert _tops(page) == before
    _in_the_background(page, False)
    assert page.evaluate("() => document.activeElement.dataset.section") == "vaults"
    page.evaluate("() => document.activeElement.blur()")
    expect(_item(page, "vaults")).to_be_hidden()
    expect(_item(page, "groups")).to_be_hidden()


def test_a_right_that_changes_waits_until_the_finger_has_been_lifted(page: Page, boss):
    _sign_in(page, boss)
    _menu_is_there(page)
    _all_decided(page)
    page.mouse.move(700, 400)
    before = _tops(page)
    touch = """([section, kind]) => document.querySelector(`.sidebar-item[data-section="${section}"]`)
        .dispatchEvent(new PointerEvent(kind, { bubbles: true, pointerType: 'touch' }))"""
    page.evaluate(touch, ["settings", "pointerdown"])
    page.evaluate("() => navShow('groups', false)")
    page.evaluate(touch, ["settings", "pointerup"])
    assert _tops(page) == before, "the entries moved before the finger's press had arrived"
    expect(_item(page, "groups")).to_be_hidden()
    assert _tops(page)["settings"] < before["settings"]


def test_the_phones_menu_stands_still_while_it_is_open(page: Page, boss):
    page.set_viewport_size({"width": 360, "height": 740})
    chats, rooms = _Held(page, "chats"), _Held(page, "rooms")
    _sign_in(page, boss)
    page.click("#mobile-nav-toggle")
    _menu_is_there(page)
    # Opened before there was an entry to go to: the focus is in the menu once it is there.
    page.wait_for_function("() => document.activeElement.dataset.section === 'dashboard'", timeout=5000)
    before = _tops(page)
    assert "settings" in before and "rooms" not in before
    chats.give(True)
    rooms.give(False)
    expect(_item(page, "chats")).to_be_visible()
    assert _row(page, "rooms") == "gap"
    after = _tops(page)
    assert {k: v for k, v in after.items() if k in before} == before, "the entries moved"
    page.evaluate("() => navShow('groups', false)")
    assert "groups" in _tops(page), "an entry went while the menu was open"
    _item(page, "settings").click()
    expect(page.locator("#settings-section")).to_have_class(ACTIVE)
    # Choosing an entry closed the menu: its empty row, and the entry that waited to go, are gone.
    assert _row(page, "rooms") is None
    assert _item(page, "rooms").evaluate("(i) => i.style.display") == "none"
    assert _item(page, "groups").evaluate("(i) => i.style.display") == "none"


def test_a_temporary_login_sees_no_entry_before_its_pages_are_known(page: Page, admin):
    scope = {"v": 1, "pages": ["dashboard", "vaults"], "caps": [], "vault_caps_default": ["vault.see_info"], "temp": {}}
    made = admin.post("/auth/temp-credentials", json={
        "validity_minutes": 60, "scope": scope, "vault_access_mode": "all", "selected_vaults": []}).json()
    vault = {"busy": True}

    def ask(route):
        if vault["busy"]:
            _answer(route, {"detail": "busy", "reason": "busy"}, 503, {"Retry-After": "2"})
        else:
            route.continue_()

    page.route("**/auth/session", ask)
    _sign_in(page, {"_username": made["temp_username"], "_password": made["credential"]}, watch=True)
    page.wait_for_function("() => navDeciding.has('session') && !['chats', 'rooms'].some((n) => navDeciding.has(n))",
                           timeout=15000)
    page.wait_for_timeout(1300)                 # longer than the menu waits for anybody else
    assert page.evaluate("() => window.__menus") == [], "entries were shown before it was known which are this login's"
    # Its place is kept, and there is nothing in it: not for Tab, not for a screen reader.
    assert page.locator("#sidebar").bounding_box()["width"] > 40
    assert _reached_with_the_keyboard(page) == [], "Tab stops in a menu that is not there"
    assert page.get_by_role("link", name="Dashboard", exact=True).count() == 0, "a screen reader finds the entries"
    vault["busy"] = False
    expect(_item(page, "vaults")).to_be_visible(timeout=30000)
    assert set(_tops(page)) == {"dashboard", "vaults"}
    page.wait_for_timeout(500)
    assert len(page.evaluate("() => window.__menus")) == 1


def test_somebody_from_outside_sees_no_entry_before_the_rooms_have_answered(page: Page, admin):
    made = admin.create_user(role="external")
    try:
        held = _Held(page, "rooms")
        _sign_in(page, made, watch=True)
        page.wait_for_function("() => [...navDeciding.keys()].join() === 'rooms'", timeout=15000)
        page.wait_for_timeout(1500)
        assert page.evaluate("() => window.__menus") == []
        held.say({"available": True, "guest_shell": True})
        expect(_item(page, "rooms")).to_be_visible(timeout=15000)
        assert set(_tops(page)) == {"rooms"}
    finally:
        admin.delete_user(made["id"])


def test_a_reload_brings_the_menu_back_at_once_and_complete(page: Page, boss):
    page.add_init_script("document.addEventListener('DOMContentLoaded', () => (" + WATCH + ")());")
    _sign_in(page, boss)
    _all_decided(page)
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    _menu_is_there(page)
    _all_decided(page)
    page.wait_for_timeout(1500)
    menus = _menus(page)
    assert len(menus) == 1, "the menu changed: " + "\n".join(menus)
