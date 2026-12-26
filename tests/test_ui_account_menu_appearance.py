"""The account menu keeps the four looks (accent, background, interface, density) behind one row, "Appearance".

The row opens them in a panel of its own, beside the menu on a wide screen and inside the menu on a phone, so the
menu itself is short enough for a small laptop's window. What a choice does and where it is kept is not this file's:
tests/test_ui_skin_switch.py and tests/test_ui_tables.py.
"""
import pytest
from playwright.sync_api import Page, expect

from _account_menu import APPEARANCE_PANEL, APPEARANCE_ROW, MENU, open_account_menu, open_appearance
from conftest import personal

pytestmark = pytest.mark.ui

SKINS = pytest.mark.parametrize("skin", ["v1", "v2"])
PHONE = {"width": 375, "height": 812}
# The four controls, by the name a screen reader gives each group.
GROUPS = ("Accent color", "Background color", "Interface style", "Table density")


@pytest.fixture
def fresh_user(admin):
    u = admin.create_user(role="user")
    yield u
    admin.delete_user(u["id"])


def _login(page: Page, user, skin: str):
    page.add_init_script(f"if (!localStorage.getItem('ui')) localStorage.setItem('ui', '{skin}');")
    page.goto("/")
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    # The items of the account's own come once the session is known.
    expect(page.locator("#contacts-btn")).to_have_js_property("hidden", False, timeout=15000)
    expect(page.locator("#welcome-tour-btn")).to_have_js_property("hidden", False, timeout=15000)
    if personal():                                       # a person's own plan is one more row there
        expect(page.locator("#my-plan-btn")).to_have_js_property("hidden", False, timeout=15000)


def _box(page: Page, selector: str):
    return page.locator(selector).bounding_box()


def _even(page: Page):
    """What makes the menu read as one: each group of colours in one line, and every row in the page's own letters."""
    lines = page.evaluate("""() => Array.from(document.querySelectorAll('#appearance-panel .accent-swatches'), (g) =>
        [g.children.length, new Set(Array.from(g.children, (c) => c.offsetTop)).size])""")
    assert lines == [[6, 1], [8, 1]], f"colours over more than one line: {lines}"
    fonts = page.evaluate("""() => Array.from(new Set(Array.from(document.querySelectorAll('.profile-dropdown-item'),
        (i) => getComputedStyle(i).fontFamily).concat(getComputedStyle(document.body).fontFamily)))""")
    assert len(fonts) == 1, fonts


@SKINS
def test_the_looks_are_behind_one_row(page: Page, fresh_user, skin):
    page.set_viewport_size({"width": 1280, "height": 800})
    _login(page, fresh_user, skin)
    open_account_menu(page)
    row = page.get_by_role("button", name="Appearance", exact=True)
    expect(row).to_be_visible()
    expect(row).to_have_attribute("aria-expanded", "false")
    for name in GROUPS:
        expect(page.get_by_role("group", name=name)).to_be_hidden()

    menu = _box(page, MENU)
    row.click()
    expect(row).to_have_attribute("aria-expanded", "true")
    expect(row).to_have_attribute("aria-controls", "appearance-panel")
    for name in GROUPS:
        expect(page.get_by_role("group", name=name)).to_be_visible()

    # Beside the menu, which stays as it was; whole on the screen.
    panel = _box(page, APPEARANCE_PANEL)
    assert _box(page, MENU) == menu, "the menu moved or grew"
    assert panel["x"] >= 0 and panel["x"] + panel["width"] <= menu["x"] + 1, f"over the menu: {panel} {menu}"
    assert panel["y"] >= 0 and panel["y"] + panel["height"] <= 800, f"off the screen: {panel}"
    assert page.evaluate("""() => {
        const p = document.getElementById('appearance-panel').getBoundingClientRect();
        const at = document.elementFromPoint(p.left + p.width / 2, p.top + p.height / 2);
        return !!at && !!at.closest('#appearance-panel');
    }"""), "something covers the panel"

    _even(page)

    # A choice applies at once and leaves the menu and the panel open; the row folds the panel again.
    page.click('.accent-swatch[data-accent="indigo"]')
    expect(page.locator("html")).to_have_attribute("data-accent", "indigo")
    expect(page.locator(APPEARANCE_PANEL)).to_be_visible()
    row.click()
    expect(row).to_have_attribute("aria-expanded", "false")
    expect(page.locator(APPEARANCE_PANEL)).to_be_hidden()
    expect(page.locator(MENU)).to_be_visible()


@SKINS
def test_the_menu_fits_a_small_laptop_without_scrolling(page: Page, admin, skin):
    """An administrator's menu, the one with every item there is."""
    page.set_viewport_size({"width": 1366, "height": 768})
    user = admin.create_user(role="admin")
    try:
        _login(page, user, skin)
        open_account_menu(page)
        fit = page.evaluate("""() => {
            const menu = document.getElementById('profile-dropdown');
            const scrolls = [menu, ...menu.querySelectorAll('*')].filter((el) => {
                const o = getComputedStyle(el).overflowY;
                return (o === 'auto' || o === 'scroll') && el.scrollHeight > el.clientHeight + 1;
            });
            return {bottom: menu.getBoundingClientRect().bottom, scrolls: scrolls.map((e) => e.id || e.className),
                    last: document.getElementById('dropdown-logout-btn').getBoundingClientRect().bottom};
        }""")
        assert fit["scrolls"] == [], fit
        assert fit["bottom"] <= 768 and fit["last"] <= fit["bottom"], fit
    finally:
        admin.delete_user(user["id"])


@SKINS
def test_on_a_phone_the_panel_opens_inside_the_menu(page: Page, fresh_user, skin):
    page.set_viewport_size(PHONE)
    _login(page, fresh_user, skin)
    open_appearance(page)
    menu, row, panel = (_box(page, s) for s in (MENU, APPEARANCE_ROW, APPEARANCE_PANEL))
    assert menu["x"] >= 0 and menu["x"] + menu["width"] <= PHONE["width"], menu
    assert panel["x"] >= menu["x"] - 1 and panel["x"] + panel["width"] <= menu["x"] + menu["width"] + 1, (menu, panel)
    assert abs(panel["y"] - (row["y"] + row["height"])) <= 2, f"not under its row: {row} {panel}"
    assert page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth"), "the page scrolls sideways"
    _even(page)
    # What follows it moves down and is reached by scrolling the menu.
    page.locator("#dropdown-logout-btn").scroll_into_view_if_needed()
    last = _box(page, "#dropdown-logout-btn")
    assert last["y"] + last["height"] <= PHONE["height"], last
    assert page.evaluate("""() => {
        const b = document.getElementById('dropdown-logout-btn').getBoundingClientRect();
        const at = document.elementFromPoint(b.left + b.width / 2, b.top + b.height / 2);
        return !!at && !!at.closest('#dropdown-logout-btn');
    }"""), "Logout cannot be pressed"


def test_a_phone_on_its_side_reaches_every_item_with_the_panel_open(page: Page, fresh_user):
    page.set_viewport_size({"width": 812, "height": 375})
    _login(page, fresh_user, "v2")
    open_appearance(page)
    for selector in ('.density-choice[data-density="compact"]', "#dropdown-logout-btn"):
        page.locator(selector).scroll_into_view_if_needed()
        box = _box(page, selector)
        assert box["y"] >= 0 and box["y"] + box["height"] <= 375, (selector, box)


@SKINS
def test_the_menu_and_the_panel_by_keyboard(page: Page, fresh_user, skin):
    page.set_viewport_size({"width": 1280, "height": 800})
    _login(page, fresh_user, skin)
    button = page.get_by_role("button", name="Account menu")
    expect(button).to_have_attribute("aria-expanded", "false")
    button.focus()
    page.keyboard.press("Enter")
    expect(button).to_have_attribute("aria-expanded", "true")
    open_account_menu(page)                                  # open already: waits until it has come in (Classic)
    page.keyboard.press("Tab")
    expect(page.locator(APPEARANCE_ROW)).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.locator(APPEARANCE_PANEL)).to_be_visible()
    # The panel comes next, then the rest of the menu.
    page.keyboard.press("Tab")
    expect(page.locator('.accent-swatch[data-accent="teal"]')).to_be_focused()
    page.locator('.density-choice[data-density="compact"]').focus()
    page.keyboard.press("Tab")
    expect(page.locator("#encryption-key-btn")).to_be_focused()

    # Escape goes back one step at a time, and the focus with it.
    page.locator('.bg-swatch[data-bg="navy"]').focus()
    page.keyboard.press("Escape")
    expect(page.locator(APPEARANCE_PANEL)).to_be_hidden()
    expect(page.locator(APPEARANCE_ROW)).to_be_focused()
    expect(page.locator(MENU)).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator(MENU)).to_be_hidden()
    expect(button).to_be_focused()
    expect(button).to_have_attribute("aria-expanded", "false")


def test_the_menu_opens_with_the_panel_folded_again(page: Page, fresh_user):
    page.set_viewport_size({"width": 1280, "height": 800})
    _login(page, fresh_user, "v2")
    open_appearance(page)
    page.click("#dashboard-section h2, #dashboard-section h1")           # anywhere outside the menu
    expect(page.locator(MENU)).to_be_hidden()
    expect(page.locator("#profile-btn")).to_have_attribute("aria-expanded", "false")
    open_account_menu(page)
    expect(page.locator(APPEARANCE_ROW)).to_have_attribute("aria-expanded", "false")
    expect(page.locator(APPEARANCE_PANEL)).to_be_hidden()


@SKINS
def test_the_colour_the_keyboard_is_on_can_be_seen_also_on_the_chosen_one(page: Page, fresh_user, skin):
    """The mark of the chosen colour and background took the place of the keyboard's own."""
    page.set_viewport_size({"width": 1280, "height": 800})
    _login(page, fresh_user, skin)
    open_appearance(page)
    looks = """(s) => { const c = getComputedStyle(document.querySelector(s));
        const line = c.outlineStyle === 'none' ? 'none' : [c.outlineWidth, c.outlineColor, c.outlineOffset].join();
        return [c.boxShadow, line]; }"""
    for what in (".accent-swatch.selected", ".bg-swatch.selected",
                 ".accent-swatch:not(.selected)", ".bg-swatch:not(.selected)"):
        page.locator(APPEARANCE_ROW).focus()
        page.wait_for_timeout(250)                       # a change of look takes a moment
        without = page.evaluate(looks, what)
        for _ in range(20):                              # by the keyboard itself: a browser asks for that
            page.keyboard.press("Tab")
            if page.locator(what).first.evaluate("(e) => e === document.activeElement"):
                break
        page.wait_for_timeout(250)
        assert page.locator(what).first.evaluate("(e) => e.matches(':focus-visible')"), what
        assert page.evaluate(looks, what) != without, f"{what} looks the same with the keyboard on it"


@SKINS
def test_every_search_field_is_drawn_like_the_other_fields_of_its_look(page: Page, fresh_user, skin):
    """In the classic look the search in the top bar had the browser's own look: a sunken grey line, square, Arial."""
    page.set_viewport_size({"width": 1280, "height": 800})
    _login(page, fresh_user, skin)
    drawn = page.evaluate("""() => {
        const look = (e) => { const c = getComputedStyle(e);
            return [c.borderTopStyle, c.borderTopWidth, c.borderTopLeftRadius, c.fontFamily, c.color].join(' | '); };
        const field = document.createElement('input');
        field.type = 'text';
        document.querySelector('main, body').append(field);
        const want = look(field), got = {};
        document.querySelectorAll('input[type=search]').forEach((e) => { got[e.id] = look(e); });
        field.remove();
        return { want, got }; }""")
    assert "topsearch-input" in drawn["got"]
    assert set(drawn["got"].values()) == {drawn["want"]}, drawn
