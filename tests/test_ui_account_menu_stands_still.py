"""The account menu stands still while it is open (static/js/account-menu.js: show, hold; static/css/account-menu.css).

Some of its entries are the person's or not by an answer that comes after the sign-in. Shown as they came, each pushed
down what stood below it: a mouse went down on Logout, and came up on the entry above. An answer is held back by
routing it, and let go by the test; the waits are on state, never on time. The rule itself, without a browser:
tests/test_account_menu_rows.py.
"""
import json

import pytest
from playwright.sync_api import Page, expect

from _account_menu import MENU, open_account_menu

pytestmark = pytest.mark.ui

LOGOUT = "#dropdown-logout-btn"
PHOTO, TOUR = "my-photo-btn", "welcome-tour-btn"         # the two whose answers come after the app is shown
PHOTOS = {"enabled": True, "photo": None, "size": 256, "max_bytes": 102400}
WIDE, PHONE = {"width": 1280, "height": 1000}, {"width": 375, "height": 812}
SIZES = pytest.mark.parametrize("size", [WIDE, PHONE], ids=["wide", "phone"])
SKINS = pytest.mark.parametrize("skin", ["v1", "v2"])


@pytest.fixture(scope="module")
def person(admin):
    made = admin.create_user(role="user")
    yield made
    admin.delete_user(made["id"])


class _Held:
    """The answer to one question, held back until the test lets it go: the vault's own, or ``instead``. The first
    ``through`` times it is asked, the answer goes through."""

    def __init__(self, page: Page, question: str, instead=None, through=0):
        self.waiting, self.free, self.instead, self.through = [], False, instead, through
        page.route(question, self._asked)

    def _asked(self, route):
        if self.free or self.through > 0:
            self.through -= 1
            self._answer(route)
        else:
            self.waiting.append(route)

    def _answer(self, route):
        if self.instead is None:
            route.continue_()
        else:
            route.fulfill(status=200, content_type="application/json", body=json.dumps(self.instead))

    def go(self):
        self.free = True
        for route in self.waiting:
            self._answer(route)


def _sign_in(page: Page, who, size, skin="v2"):
    page.set_viewport_size(size)
    page.add_init_script(f"localStorage.setItem('ui', '{skin}')")
    page.goto("/")
    page.fill("#username", who["_username"])
    page.fill("#password", who["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _held_tour(page: Page):
    """The session as the tour asks for it, a moment after the sign-in: the app itself asked first, before it showed."""
    return _Held(page, "**/auth/session", through=1)


def _rows(page: Page) -> dict:
    """Every row of the menu, from the top: where it stands, and what is in it ('entry', or an empty row's kind)."""
    return page.evaluate("""(menu) => Object.fromEntries([...document.querySelectorAll(menu + ' .profile-dropdown-item')]
        .filter((i) => i.getClientRects().length)
        .map((i) => [i.id, [Math.round(i.getBoundingClientRect().top * 10), i.dataset.row || 'entry']]))""", MENU)


def _tops(rows: dict) -> dict:
    return {name: top for name, (top, _) in rows.items()}


def _entry(page: Page, name: str):
    """The entry is there to be pressed."""
    page.wait_for_function("(id) => { const i = document.getElementById(id); return !i.hidden && !i.dataset.row; }",
                           arg=name, timeout=15000)


@SIZES
@SKINS
def test_a_press_on_logout_is_one_though_the_answers_come_in_the_middle_of_it(page: Page, person, size, skin):
    tour, photo = _held_tour(page), _Held(page, "**/account/photo", PHOTOS)
    _sign_in(page, person, size, skin)
    open_account_menu(page)
    page.locator(LOGOUT).scroll_into_view_if_needed()
    before = _rows(page)
    assert [name for name, (_, kind) in before.items() if kind == "waits"] == [PHOTO, TOUR], before
    page.locator(LOGOUT).hover()
    page.mouse.down()
    photo.go()
    _entry(page, PHOTO)
    tour.go()
    _entry(page, TOUR)
    after = _rows(page)
    assert _tops(after) == _tops(before), "an entry moved while the menu was open"
    assert {kind for _, kind in after.values()} == {"entry"}, after
    page.mouse.up()
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)


@SIZES
def test_an_entry_that_is_not_the_persons_leaves_no_room_once_the_menu_was_closed(page: Page, person, size):
    photo = _Held(page, "**/account/photo", dict(PHOTOS, enabled=False))
    _sign_in(page, person, size)
    _entry(page, TOUR)
    open_account_menu(page)
    before = _rows(page)
    assert before[PHOTO][1] == "waits", before
    photo.go()
    expect(page.locator(f"#{PHOTO}")).to_have_attribute("data-row", "gap", timeout=15000)
    assert _tops(_rows(page)) == _tops(before), "an entry moved while the menu was open"
    page.keyboard.press("Escape")
    expect(page.locator(".profile-menu.active")).to_have_count(0)
    open_account_menu(page)
    rows = _rows(page)
    assert PHOTO not in rows and {kind for _, kind in rows.values()} == {"entry"}, rows
    tops = list(_tops(rows).values())
    assert tops == sorted(tops) and len(rows) == len(before) - 1


def test_a_row_that_waits_is_nothing_to_press_and_nothing_the_keyboard_or_a_screen_reader_finds(page: Page, person):
    tour, photo = _held_tour(page), _Held(page, "**/account/photo", PHOTOS)
    _sign_in(page, person, WIDE)
    open_account_menu(page)
    rows = _rows(page)
    waits = [name for name, (_, kind) in rows.items() if kind == "waits"]
    assert waits == [PHOTO, TOUR], rows
    for name in waits:
        box = page.locator(f"#{name}").bounding_box()
        page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
    expect(page.locator(".profile-menu.active")).to_be_visible()
    expect(page.locator(".modal.active, .tour-card, .wt-card")).to_have_count(0)
    spoken = [b for b in page.locator(MENU).get_by_role("button").all_inner_texts()]
    assert not any(b in ("My photo", "Take the tour") for b in map(str.strip, spoken)), spoken
    assert any("Logout" in b for b in spoken), spoken
    page.locator("#profile-btn").focus()
    reached = set()
    for _ in range(len(rows) + 4):
        page.keyboard.press("Tab")
        reached.add(page.evaluate("() => document.activeElement.id"))
    assert "dropdown-logout-btn" in reached and not reached & set(waits), reached
    tour.go()
    photo.go()
    _entry(page, PHOTO)
    page.click(f"#{PHOTO}")
    expect(page.locator(".my-photo-modal")).to_be_visible(timeout=15000)
