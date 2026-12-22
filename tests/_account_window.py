"""Finding a way round "Your account" (static/js/account-window.js) in a browser test: its tabs, and the forms that open
under their line."""
from playwright.sync_api import Page, expect

WINDOW = "#user-settings-modal"


def open_account(page: Page, tab: str = None):
    """From the menu under the person's name, on ``tab`` ("profile", "sign-in", "sftp", "preferences")."""
    page.click("#profile-btn")
    page.click("#settings-btn")
    expect(page.locator(f"{WINDOW}.active")).to_be_visible(timeout=10000)
    if tab:
        show_tab(page, tab)


def show_tab(page: Page, tab: str):
    page.click(f"#us-tab-{tab}")
    expect(page.locator(f"#us-tab-{tab}")).to_have_attribute("aria-selected", "true")
    expect(page.locator(f"#us-page-{tab}")).to_be_visible()


def change_password_form(page: Page):
    show_tab(page, "sign-in")
    page.click("#us-password-change")
    expect(page.locator("#us-password-form")).to_be_visible()


def change_email_form(page: Page):
    show_tab(page, "profile")
    page.click("#us-email-change")
    expect(page.locator("#us-email-form")).to_be_visible()
