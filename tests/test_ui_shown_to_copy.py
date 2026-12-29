"""A link the browser would not copy is shown in a window of its own, where it is copied by hand or with a button, and
not in a message in the corner. The window is emptied whichever way it closes, at a sign-out and by the lock after
inactivity.
"""
import pytest
from playwright.sync_api import Page, expect

from test_ui_chat import _login
from test_ui_dialogs_behave import _backdrop_point

pytestmark = pytest.mark.ui

WINDOW, FIELD, SAYS = "#to-copy-modal", "#to-copy-value", "#to-copy-modal [role=status]"
TOKEN = "only-for-ben"
# The browser's clipboard, written down: what was copied, and whether it lets the page copy.
CLIPBOARD = """() => { window.__copied = []; window.__lets = false;
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: (text) => {
        if (!window.__lets) return Promise.reject(new Error('refused'));
        window.__copied.push(text); return Promise.resolve(); } } }); }"""


@pytest.fixture
def shown(page: Page, admin):
    """A link that was not copied, shown. Gives what shows it again."""
    user = admin.create_user(role="user")
    _login(page, user["_username"], user["_password"])
    page.evaluate(CLIPBOARD)

    def show():
        page.evaluate("() => { window.__lets = false; }")
        page.evaluate("(token) => copyNoteLinkUrl({ token })", TOKEN)
        expect(page.locator(FIELD)).to_have_value(_link(page), timeout=10000)
    show()
    # The field itself is kept hold of: emptied, not only taken off the page.
    page.evaluate("(at) => { window.__field = document.querySelector(at); }", FIELD)
    yield show
    admin.delete_user(user["id"])


def _link(page: Page) -> str:
    return page.evaluate("() => location.origin") + "/l/" + TOKEN


def _gone(page: Page):
    expect(page.locator(WINDOW)).to_have_count(0, timeout=10000)
    assert page.evaluate("() => window.__field.value") == ""
    assert TOKEN not in page.content()


def _marked(page: Page):
    return page.evaluate("() => window.__field === document.activeElement && "
                         "window.__field.selectionEnd - window.__field.selectionStart") == len(_link(page))


def test_it_is_marked_to_be_copied_and_in_no_message(page: Page, shown):
    """Mutations, each caught: "Copied." said before the browser did; nothing said when refused; the link in a message
    again."""
    expect(page.locator(SAYS)).to_contain_text("The link is marked")
    assert _marked(page) and page.evaluate("() => window.__copied") == []
    assert TOKEN not in page.locator("body").inner_text()
    expect(page.locator(FIELD)).to_have_attribute("autocomplete", "off")
    page.evaluate("() => { window.__lets = true; }")
    page.get_by_role("button", name="Copy", exact=True).click()
    expect(page.locator(SAYS)).to_have_text("Copied.")
    assert page.evaluate("() => window.__copied") == [_link(page)]
    page.evaluate("() => { window.__lets = false; }")
    page.get_by_role("button", name="Copy", exact=True).click()
    expect(page.locator(SAYS)).to_contain_text("did not copy it")
    assert _marked(page)
    # Where it was not the browser that did not copy it, that is said instead.
    page.evaluate("(url) => showLinkToCopy(url, 'Your words stay copied.')", _link(page))
    expect(page.locator(SAYS)).to_have_text("Your words stay copied. The link is marked: copy it with your keyboard.")


def test_an_address_without_https_has_no_clipboard_and_shows_it_too(page: Page, shown):
    page.keyboard.press("Escape")
    _gone(page)
    page.evaluate("() => Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined })")
    page.evaluate("(token) => copyNoteLinkUrl({ token })", TOKEN)
    expect(page.locator(FIELD)).to_have_value(_link(page))
    expect(page.locator(SAYS)).to_contain_text("The link is marked")
    page.get_by_role("button", name="Copy", exact=True).click()
    expect(page.locator(SAYS)).to_contain_text("did not copy it")


@pytest.mark.parametrize("how", ["Close", "X", "Escape", "beside it"])
def test_it_is_emptied_whichever_way_it_closes(page: Page, shown, how):
    if how == "Close":
        page.locator(f"{WINDOW} .modal-footer").get_by_role("button", name="Close").click()
    elif how == "X":
        page.locator(f"{WINDOW} .modal-close").click()
    elif how == "Escape":
        page.keyboard.press("Escape")
    else:
        page.mouse.click(*_backdrop_point(page, WINDOW))
    _gone(page)
    shown()                                                    # and it can be asked for again


def test_a_sign_out_empties_it(page: Page, shown):
    """At once, on the page that is still there. Mutation: the sign-out leaves the window: caught."""
    page.evaluate("() => { window._replacePageAfterSignOut = () => {}; }")
    page.evaluate("() => { logout(); }")
    page.wait_for_function("() => !authToken", timeout=10000)
    page.wait_for_function("() => typeof window.__field === 'undefined' || window.__field.value === ''", timeout=3000)
    expect(page.locator(WINDOW)).to_have_count(0)


def test_the_lock_after_inactivity_empties_it(page: Page, shown):
    """Also where no encryption key is open, which is what that lock was made for. Mutation: that left out: caught."""
    assert page.evaluate("() => !zkState.privateKey")
    page.evaluate("() => { _zkIdleLockMinutes = 2 / 60; zkResetIdleLock(); }")
    _gone(page)
    expect(page.get_by_text("The link was hidden after inactivity.")).to_be_visible()
    assert page.evaluate("() => _zkIdleTimer") is None


def test_a_refusal_that_comes_after_a_sign_out_shows_nothing(page: Page, shown):
    page.keyboard.press("Escape")
    page.evaluate("""() => { navigator.clipboard.writeText = () => new Promise((_, no) => { window.__no = no; });
        copyNoteLinkUrl({ token: 'only-for-ben' }); _sessionsEnded += 1; window.__no(new Error('refused')); }""")
    page.wait_for_timeout(300)
    expect(page.locator(WINDOW)).to_have_count(0)
