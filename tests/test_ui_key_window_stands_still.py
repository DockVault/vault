"""The "Encryption key" window opens with what it has to say, and keeps its top where it is (static/js/app.js:
openEncryptionKeyModal, refreshEncryptionKeyStatus; static/js/dialogs.js: holdTop).

It was drawn a line at a time in an open window. A dialog stands in the middle of the page, so each line moved all of
it: the mouse went down on the ×, and came up beside it. An answer is held back by routing it, and let go by the test;
the waits are on state, never on time.
"""
import pytest
from playwright.sync_api import Page, expect

from _account_menu import open_account_menu
from _ui_encryption_key import set_up_a_key

pytestmark = pytest.mark.ui

WINDOW, STATUS = "#encryption-key-modal", "#encryption-key-status"
CLOSE = f"{WINDOW} .modal-header .close-modal-btn"
WIDE, PHONE = {"width": 1280, "height": 900}, {"width": 375, "height": 667}
SIZES = pytest.mark.parametrize("size", [WIDE, PHONE], ids=["wide", "phone"])

# Every picture the window showed since it opened: where its × is, and what it says.
WATCH = """() => {
  const seen = window.__pictures = [];
  const look = () => {
    const w = document.querySelector('#encryption-key-modal.active');
    if (w) {
      const at = w.querySelector('.modal-content').offsetTop
        + w.querySelector('.modal-header .close-modal-btn').offsetTop;
      const now = JSON.stringify([at, document.getElementById('encryption-key-status').textContent]);
      if (now !== seen[seen.length - 1]) seen.push(now);
    }
    requestAnimationFrame(look);
  };
  look();
}"""


@pytest.fixture
def person(admin):
    made = admin.create_user(role="user")
    yield made
    admin.delete_user(made["id"])


def _sign_in(page: Page, who, size):
    page.set_viewport_size(size)
    page.goto("/")
    page.fill("#username", who["_username"])
    page.fill("#password", who["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _open(page: Page):
    open_account_menu(page)
    page.click("#encryption-key-btn")


def _pictures(page: Page) -> list:
    return page.evaluate("() => window.__pictures.map((p) => JSON.parse(p))")


@SIZES
def test_the_window_opens_with_everything_it_says(page: Page, person, size):
    """With answers as quick as they are here it shows one picture: without a key, and with one."""
    _sign_in(page, person, size)
    page.evaluate(WATCH)
    _open(page)
    expect(page.locator(STATUS)).to_contain_text("don't have an encryption key yet", timeout=15000)
    expect(page.locator("#encryption-key-setup-btn")).to_be_visible()
    page.wait_for_timeout(500)                      # nothing more comes
    pictures = _pictures(page)
    assert len(pictures) == 1, pictures
    page.click(CLOSE)
    set_up_a_key(page, "a passphrase kept for this test 7")
    page.evaluate("() => { window.__pictures.length = 0; }")
    _open(page)
    expect(page.locator(STATUS)).to_contain_text("Key fingerprint", timeout=15000)
    expect(page.locator("#encryption-key-recovery")).to_be_visible()
    page.wait_for_timeout(500)
    pictures = _pictures(page)
    assert len(pictures) == 1 and "set up and active" in pictures[0][1], pictures


@SIZES
def test_a_press_on_the_close_button_closes_it_though_the_answer_comes_in_the_middle_of_it(page: Page, person, size):
    """An answer that takes long: the window opens saying so, and offers nothing yet that would move away."""
    _sign_in(page, person, size)
    page.wait_for_function("() => navDeciding.size === 0", timeout=30000)
    held = []
    page.route("**/ecc/keys/public", lambda route: held.append(route))
    page.evaluate(WATCH)
    _open(page)
    expect(page.locator(STATUS)).to_have_text("Checking your encryption key…", timeout=15000)
    expect(page.locator(WINDOW)).to_be_visible()
    expect(page.locator(f"{WINDOW} .modal-footer")).to_be_hidden()
    expect(page.locator("#encryption-key-setup-btn")).to_be_hidden()
    page.wait_for_function("""() => document.querySelector('#encryption-key-modal .modal-content').getAnimations()
        .every((a) => a.playState === 'finished')""", timeout=5000)
    before = page.locator(CLOSE).bounding_box()
    low = page.evaluate("() => document.querySelector('#encryption-key-modal .modal-content').offsetHeight")
    page.mouse.move(before["x"] + before["width"] / 2, before["y"] + before["height"] / 2)
    page.mouse.down()
    for route in held:
        route.continue_()
    page.unroute("**/ecc/keys/public")
    expect(page.locator("#encryption-key-setup-btn")).to_be_visible(timeout=15000)
    now = page.locator(CLOSE).bounding_box()
    assert abs(now["x"] - before["x"]) < 1 and abs(now["y"] - before["y"]) < 1, f"the × moved: {before} -> {now}"
    grown = page.evaluate("""() => { const c = document.querySelector('#encryption-key-modal .modal-content');
        return [c.offsetHeight, Math.round(c.getBoundingClientRect().bottom), innerHeight]; }""")
    assert grown[0] > low and grown[1] <= grown[2], f"it grew downwards, inside the page: {low} -> {grown}"
    page.mouse.up()
    expect(page.locator(WINDOW)).to_be_hidden()
    # The next time it is in the middle again.
    _open(page)
    expect(page.locator("#encryption-key-setup-btn")).to_be_visible(timeout=15000)
    room = page.evaluate("""() => { const c = document.querySelector('#encryption-key-modal .modal-content');
        return [c.offsetTop, innerHeight - c.offsetTop - c.offsetHeight, c.style.maxHeight]; }""")
    assert abs(room[0] - room[1]) <= 2 and not room[2], room


@pytest.mark.parametrize("height", [300, 440])
def test_in_a_low_window_it_grows_no_further_than_the_page(page: Page, person, height):
    """A phone on its side, and a page about twice as high as the window is while it asks, where its top is held far
    down: what does not fit is scrolled to, inside the window."""
    _sign_in(page, person, {"width": 740, "height": height})
    page.wait_for_function("() => navDeciding.size === 0", timeout=30000)
    held = []
    page.route("**/ecc/keys/public", lambda route: held.append(route))
    _open(page)
    expect(page.locator(STATUS)).to_have_text("Checking your encryption key…", timeout=15000)
    expect(page.locator(WINDOW)).to_be_visible()
    for route in held:
        route.continue_()
    button = page.locator("#encryption-key-setup-btn")
    expect(button).to_be_visible(timeout=15000)
    asks = "(c) => [c.scrollHeight - c.clientHeight, Math.round(c.getBoundingClientRect().bottom), innerHeight]"
    more, bottom, low = page.locator(f"{WINDOW} .modal-content").evaluate(asks)
    assert more > 0, "all of it fits: the page is not low enough to say anything"
    assert bottom <= low, f"it ends below the page: {bottom} of {low}"
    button.evaluate("(b) => b.scrollIntoView({ block: 'center' })")
    expect(button).to_be_in_viewport(ratio=1)


def test_it_goes_back_to_the_middle_when_the_page_changes_its_size(page: Page, person):
    _sign_in(page, person, WIDE)
    page.wait_for_function("() => navDeciding.size === 0", timeout=30000)
    held = []
    page.route("**/ecc/keys/public", lambda route: held.append(route))
    _open(page)
    expect(page.locator(WINDOW)).to_be_visible(timeout=15000)
    for route in held:
        route.continue_()
    expect(page.locator("#encryption-key-setup-btn")).to_be_visible(timeout=15000)
    content = page.locator(f"{WINDOW} .modal-content")
    assert content.evaluate("(c) => c.style.marginTop"), "its top was held as it grew"
    page.set_viewport_size({"width": 700, "height": 600})
    page.wait_for_function("""() => { const c = document.querySelector('#encryption-key-modal .modal-content');
        return !c.style.marginTop && Math.abs(2 * c.offsetTop + c.offsetHeight - innerHeight) <= 2; }""", timeout=5000)
