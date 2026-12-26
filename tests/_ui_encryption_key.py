"""In real browsers: the window "Set up your encryption key", and a key set up in it."""
from playwright.sync_api import Page, expect

from _account_menu import open_account_menu

WINDOW = "#key-window"
MAIN, OTHER, LATER = f"{WINDOW}-main", f"{WINDOW}-other", f"{WINDOW}-later"
SAYS, STANDS = f"{WINDOW}-says", f"{WINDOW}-stands"
ACCOUNTS, STATUS = "#encryption-key-modal", "#encryption-key-status"      # "Encryption key" in the account menu


def at(page: Page, step: str, form: str = "only"):
    """The window, once it has come to this step and waits for the person."""
    window = page.locator(f'{WINDOW}[data-step="{step}"][data-form="{form}"][aria-busy="false"]')
    expect(window).to_be_visible(timeout=20000)
    return window


def enter(page: Page, press: str = MAIN, **fields):
    """Type into the step's fields (current, new, again) and press its main button, or another."""
    for name, text in fields.items():
        page.fill(f"{WINDOW}-{name}", text)
    page.click(press)


def open_the_accounts_key(page: Page):
    open_account_menu(page)
    page.click("#encryption-key-btn")
    expect(page.locator(ACCOUNTS)).to_be_visible(timeout=5000)


def open_the_set_up(page: Page):
    """From the account menu."""
    open_the_accounts_key(page)
    expect(page.locator(STATUS)).not_to_be_empty()
    page.locator("#encryption-key-setup-btn").press("Enter")
    at(page, "passphrase")


def leave_the_rest(page: Page):
    """After the passphrase: no post-quantum key now (it comes at a later unlock) and no recovery file."""
    at(page, "post-quantum", "choice")
    page.check(f"{WINDOW}-choose-later")
    page.click(MAIN)
    at(page, "file", "new")
    page.click(OTHER)
    at(page, "done")
    page.click(MAIN)
    expect(page.locator(WINDOW)).to_have_count(0)


def close_the_accounts_key(page: Page):
    # By the keyboard: the window grows as its lines come in, and its buttons move away from a pointer.
    page.locator(f"{ACCOUNTS} .close-modal-btn").first.press("Enter")
    expect(page.locator(ACCOUNTS)).to_be_hidden(timeout=5000)


def set_up_a_key(page: Page, passphrase: str):
    """An encryption key alone, made and open in this page; every window is closed again."""
    open_the_set_up(page)
    enter(page, new=passphrase, again=passphrase)
    leave_the_rest(page)
    expect(page.locator(STATUS)).to_contain_text("set up and active", timeout=15000)
    close_the_accounts_key(page)
