"""The account menu in the browser tests: open it, and open Appearance in it (accent, background, interface,
density), which it keeps folded away."""
from playwright.sync_api import Page, expect

MENU = "#profile-dropdown"
APPEARANCE_ROW = "#appearance-btn"
APPEARANCE_PANEL = "#appearance-panel"


def open_account_menu(page: Page) -> None:
    if not page.locator(".profile-menu.active").count():
        page.click("#profile-btn")
    expect(page.locator(".profile-menu.active")).to_be_visible()
    # Its open transition (Classic): what is measured or pressed next stands still.
    page.wait_for_function(
        "() => getComputedStyle(document.getElementById('profile-dropdown')).opacity === '1'", timeout=5000)


def open_appearance(page: Page) -> None:
    open_account_menu(page)
    if not page.locator(APPEARANCE_PANEL).is_visible():
        page.click(APPEARANCE_ROW)
    expect(page.locator(APPEARANCE_PANEL)).to_be_visible()
