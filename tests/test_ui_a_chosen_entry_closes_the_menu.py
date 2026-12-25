"""Whatever is chosen in the account menu, or in the drawer a phone has for its side menu, the menu closes.

An entry which forgets it leaves the menu open behind the window it opened, and still open when that window is closed.
The entries are read from the page and not listed here, so an entry added later is asked too. The one row left out is
Appearance: it opens its panel inside the menu, and says so by aria-expanded
(tests/test_ui_account_menu_appearance.py).
"""
import pytest
from playwright.sync_api import Page, expect

from _account_menu import open_account_menu

pytestmark = pytest.mark.ui

WIDE = {"width": 1280, "height": 800}
PHONE = {"width": 375, "height": 812}
HOW = pytest.mark.parametrize("how", ["pressed", "by keyboard"])

ENTRY = "#profile-dropdown .profile-dropdown-item:not([aria-expanded])"
LOGOUT = "dropdown-logout-btn"
OPENED = ".modal.active, #welcome-tour"       # what an entry opens over the page: a window, or the tour


@pytest.fixture
def person(admin, request):
    user = admin.create_user(role=getattr(request, "param", "user"))
    yield user
    admin.delete_user(user["id"])


def _sign_in(page: Page, user, size):
    page.set_viewport_size(size)
    page.goto("/")
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _choose(entry, how):
    if how == "pressed":
        entry.click()
    else:
        entry.focus()
        entry.press("Enter")


@HOW
@pytest.mark.parametrize("size", [WIDE, PHONE], ids=["wide", "phone"])
def test_every_entry_of_the_account_menu_closes_it(page: Page, person, size, how):
    _sign_in(page, person, size)
    entries = page.evaluate("(entry) => Array.from(document.querySelectorAll(entry), (e) => e.id)", ENTRY)
    assert all(entries) and {"my-access-btn", "settings-btn", LOGOUT} <= set(entries), entries
    for ident in entries:                       # some come once the session is known
        expect(page.locator(f"#{ident}")).to_have_js_property("hidden", False, timeout=15000)

    menu, button = page.locator(".profile-menu.active"), page.locator("#profile-btn")
    stayed, lost = [], []
    for ident in [i for i in entries if i != LOGOUT]:
        open_account_menu(page)
        entry = page.locator(f"#{ident}")
        if entry.get_attribute("target") == "_blank":
            with page.context.expect_page() as tab:
                _choose(entry, how)
            tab.value.close()
        else:
            _choose(entry, how)
            expect(page.locator(OPENED), f"{ident} opened nothing").to_be_visible(timeout=15000)
            if menu.count():
                stayed.append(f"{ident}, behind what it opened")
            page.keyboard.press("Escape")
            expect(page.locator(OPENED), f"{ident}: Escape did not close it").to_have_count(0)
        if menu.count():
            stayed.append(ident)
            page.evaluate("() => document.querySelector('.profile-menu').classList.remove('active')")
        # The entry chosen is out of sight now: the menu's button has the focus, not the top of the page.
        if not button.evaluate("(b) => b === document.activeElement"):
            lost.append(ident)
    assert not stayed, f"the menu stayed open: {stayed}"
    assert not lost, f"the focus did not come back to the menu's button: {lost}"

    open_account_menu(page)
    _choose(page.locator(f"#{LOGOUT}"), how)
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    expect(menu).to_have_count(0)


@HOW
@pytest.mark.parametrize("person", ["admin"], indirect=True)      # who has every section there is
def test_every_entry_of_a_phones_side_menu_closes_it(page: Page, person, how):
    _sign_in(page, person, PHONE)
    drawer, toggle = page.locator("#sidebar.mobile-open"), page.locator("#mobile-nav-toggle")
    expect(page.locator('.sidebar-item[data-section="settings"]')).not_to_have_css("display", "none", timeout=15000)

    def open_drawer():
        toggle.click()
        page.wait_for_function("""() => {
            const s = document.getElementById('sidebar');
            return s.classList.contains('mobile-open') && s.getBoundingClientRect().left >= 0;
        }""", timeout=5000)

    def shown(kind):
        return page.evaluate("""(kind) => Array.from(document.querySelectorAll('#sidebar ' + kind))
            .map((e, i) => [i, e.dataset.section || e.textContent.trim(), e.getClientRects().length > 0])
            .filter((e) => e[2]).map((e) => [e[0], e[1]])""", kind)

    def choose_each(kind, left_out=()):
        open_drawer()
        entries = [e for e in shown(kind) if e[1] not in left_out]
        for at, name in entries:
            if not drawer.count():
                open_drawer()
            _choose(page.locator(f"#sidebar {kind}").nth(at), how)
            expect(drawer, f"the side menu stayed open after {name}").to_have_count(0)
            expect(toggle).to_have_attribute("aria-expanded", "false")
            assert page.evaluate("() => document.querySelector('.main-content').inert") is False, name
        return [name for _at, name in entries]

    sections = choose_each(".sidebar-item[data-section]", left_out=("settings",))
    assert {"dashboard", "vaults", "users", "whats-new"} <= set(sections), sections
    # In Settings the drawer has its pages in place of the sections, and a way back over them.
    open_drawer()
    _choose(page.locator('.sidebar-item[data-section="settings"]'), how)
    expect(drawer).to_have_count(0)
    pages = choose_each(".sidebar-settings-item")
    assert len(pages) > 5, pages
    open_drawer()
    assert shown(".sidebar-item[data-section]") == []
    _choose(page.locator("#sidebar .sidebar-back"), how)
    expect(drawer).to_have_count(0)
    expect(page.locator("#settings-section")).to_be_hidden()
