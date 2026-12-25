"""The password of a temporary login, asked for by who made it: shown in a window of its own and copied when its button
is pressed, never by itself. What is copied stays on the clipboard for every other program of the computer. A link the
browser would not copy is shown in the same window, and not in a message in the corner.
"""
import pytest
from playwright.sync_api import Page, expect

from test_ui_chat import _login
from test_ui_dialogs_behave import _backdrop_point

pytestmark = pytest.mark.ui

WINDOW, FIELD, SAYS = "#to-copy-modal", "#to-copy-value", "#to-copy-modal [role=status]"
PASSWORD = "sunny-Harbour-41"
# The browser's clipboard, written down: what was copied, and whether it lets the page copy.
CLIPBOARD = """() => { window.__copied = []; window.__lets = true;
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: (text) => {
        if (!window.__lets) return Promise.reject(new Error('refused'));
        window.__copied.push(text); return Promise.resolve(); } } }); }"""


@pytest.fixture
def shown(page: Page, admin):
    """The list of temporary logins with one in it, and "Show Password" pressed."""
    user = admin.create_user(role="admin")
    client = admin.clone_anonymous()
    client.login(user["_username"], user["_password"])
    made = client.post("/auth/temp-credentials", json={"validity_minutes": 60})
    made.raise_for_status()
    name = made.json()["temp_username"]
    # The vault keeps no such password and says so for each login; here it says it has one.
    def has_one(route):
        got = route.fetch()
        route.fulfill(response=got, json=[{**one, "has_password": True} for one in got.json()])
    page.route("**/temp-creds/list*", has_one)
    page.route("**/temp-creds/*/password", lambda route: route.fulfill(json={"password": PASSWORD}))
    _login(page, user["_username"], user["_password"])
    page.evaluate(CLIPBOARD)
    page.click('.sidebar-item[data-section="temp-creds"]')

    def show():
        page.locator(f'.show-password-btn[data-username="{name}"]').click()
        expect(page.locator(FIELD)).to_have_value(PASSWORD, timeout=10000)
    page.locator(f'.cred-row[data-id="{name}"] .exp-toggle').click(timeout=15000)       # its row, folded at first
    show()
    # The field itself is kept hold of: emptied, not only taken off the page.
    page.evaluate("(at) => { window.__field = document.querySelector(at); }", FIELD)
    yield show
    admin.delete_user(user["id"])


def _gone(page: Page):
    expect(page.locator(WINDOW)).to_have_count(0, timeout=10000)
    assert page.evaluate("() => window.__field.value") == ""
    assert PASSWORD not in page.content()


def test_it_is_copied_by_its_button_alone(page: Page, shown):
    """Mutations, each caught: copied as it opens; "Copied." said before the browser did; nothing said when refused."""
    page.wait_for_timeout(500)
    assert page.evaluate("() => window.__copied") == []
    assert PASSWORD not in page.locator("body").inner_text(), "a message in the corner shows it"
    expect(page.locator(FIELD)).to_have_attribute("autocomplete", "off")
    page.evaluate("() => { window.__lets = false; }")
    page.get_by_role("button", name="Copy", exact=True).click()
    expect(page.locator(SAYS)).to_contain_text("did not copy it")
    assert page.evaluate("() => [window.__field === document.activeElement, "
                         "window.__field.selectionEnd - window.__field.selectionStart]") == [True, len(PASSWORD)]
    page.evaluate("() => { window.__lets = true; }")
    page.get_by_role("button", name="Copy", exact=True).click()
    expect(page.locator(SAYS)).to_have_text("Copied.")
    assert page.evaluate("() => window.__copied") == [PASSWORD]
    # An address without https has no clipboard at all.
    page.evaluate("() => Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined })")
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
    expect(page.get_by_text("The password was hidden after inactivity.")).to_be_visible()
    assert page.evaluate("() => _zkIdleTimer") is None


def test_an_answer_that_comes_after_a_sign_out_shows_nothing(page: Page, shown):
    page.keyboard.press("Escape")
    held = []
    page.route("**/temp-creds/*/password", lambda route: held.append(route))
    page.evaluate("() => { showTempCredPassword('somebody'); }")
    for _ in range(50):
        if held:
            break
        page.wait_for_timeout(100)
    page.evaluate("() => { _sessionsEnded += 1; }")
    held[0].fulfill(json={"password": PASSWORD})
    page.wait_for_timeout(1000)                 # what was asked before a sign-out is never answered to the page
    expect(page.locator(WINDOW)).to_have_count(0)


@pytest.mark.parametrize("clipboard", ["refuses", "is not there"])
def test_a_link_that_is_not_copied_is_shown_there_and_in_no_message(page: Page, shown, clipboard):
    """Mutation: the link written into the message again: caught."""
    page.keyboard.press("Escape")
    _gone(page)
    if clipboard == "refuses":
        page.evaluate("() => { window.__lets = false; }")
    else:
        page.evaluate("() => Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined })")
    page.evaluate("() => copyNoteLinkUrl({ token: 'only-for-ben' })")
    expect(page.locator(FIELD)).to_have_value(page.evaluate("() => location.origin") + "/l/only-for-ben")
    expect(page.locator(SAYS)).to_contain_text("The link is marked")
    assert "only-for-ben" not in page.locator("body").inner_text()
    page.evaluate("(at) => { window.__field = document.querySelector(at); }", FIELD)
    page.keyboard.press("Escape")
    expect(page.locator(WINDOW)).to_have_count(0)
    assert page.evaluate("() => window.__field.value") == ""
    if clipboard == "refuses":
        page.evaluate("() => { window.__lets = true; copyNoteLinkUrl({ token: 'only-for-ben' }); }")
        expect(page.get_by_text("Link copied")).to_be_visible()
        expect(page.locator(WINDOW)).to_have_count(0)
