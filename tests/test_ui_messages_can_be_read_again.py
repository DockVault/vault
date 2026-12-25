"""UI: a message in the corner of the page can be read before it goes, and a warning or an error again after it.

  * it stays as long as its text takes to read, never less than the caller asked for, and none stays for ever; a
    warning or an error said again is there once, and of many the five newest (showToast in static/js/app.js);
  * its time stands still under the pointer, under a finger and with the keyboard in it, and goes on after;
  * after that nothing of it lies over the page, and a warning or an error can be read at the top of the bell's list,
    in full and with its time: the last 20, newest first, and the bell says that there is one not seen yet;
  * one closed in a dialog leaves the keyboard in the field it was in;
  * several at once on a phone, in both looks, light and dark: the newest is read in full, each can be closed with a
    finger, and none lies over the buttons of a question or of the encryption key window;
  * while a call rings, its card lies over them;
  * a sign-out takes them all away, and the next person in the tab finds none, nor what was said on the sign-in screen.
"""
import re

import pytest
from playwright.sync_api import Browser, Page, expect

from conftest import BASE_URL

pytestmark = pytest.mark.ui

TOAST = "#toast-container .toast"
KEPT = "#notif-page-list .notif-page-item"
CLOSE = "Close this message"
PHONE = {"width": 360, "height": 640}
KEY_WARNING = (
    "Your encryption key is ready. A post-quantum key may have been added to it, but the server did not say so. "
    "DockVault looks again, and finishes what is left, the next time you unlock your key.")
OTHER_ERROR = ("Your encryption key is ready, but no recovery key was saved. The server's check of it could not be "
               "read. Try again later.")


@pytest.fixture(scope="module")
def person(admin):
    user = admin.create_user(role="user")
    yield user
    admin.delete_user(user["id"])


@pytest.fixture(scope="module")
def the_next_person(admin):
    user = admin.create_user(role="user")
    yield user
    admin.delete_user(user["id"])


def _sign_in(page: Page, person):
    page.fill("#username", person["_username"])
    page.fill("#password", person["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.wait_for_load_state("networkidle")


@pytest.fixture
def signed_in(browser: Browser, person):
    contexts = []

    def one(skin="v2", theme="light", viewport=None, touch=False) -> Page:
        context = browser.new_context(base_url=BASE_URL, viewport=viewport or {"width": 1280, "height": 800},
                                      has_touch=touch, reduced_motion="reduce")
        contexts.append(context)
        page = context.new_page()
        page.add_init_script(f"localStorage.setItem('ui', '{skin}'); localStorage.setItem('theme', '{theme}');")
        page.goto("/")
        _sign_in(page, person)
        return page

    yield one
    for context in contexts:
        context.close()


def _say(page: Page, text, kind="info", *named):
    page.evaluate("([text, kind, named]) => { showToast(text, kind, ...named); }", [text, kind, list(named)])


def _there_until(page: Page, ms, what):
    """The message is there just before ``ms`` have passed and is gone just after. The page's clock is the test's."""
    page.clock.run_for(ms - 400)
    assert page.locator(TOAST).count() == 1, f"{what}: gone before {ms} ms"
    page.clock.run_for(1200)                    # with the third of a second in which it slides out
    assert page.locator(TOAST).count() == 0, f"{what}: still there after {ms} ms"


def test_a_message_stays_as_long_as_its_text_takes_to_read(signed_in):
    """(mutations: five seconds for every text, the caller's time as it is, or a long error for ever -> red.)"""
    page = signed_in()
    page.clock.install()
    for what, ms, *said in (
            ("a short one", 5000, "Copied", "success"),
            ("a short error", 5000, "Could not copy", "error"),
            ("two hundred characters", 18667, "x" * 200, "info"),
            ("a warning, for which nobody asks a time", 18667, "x" * 200, "warning"),
            ("an error that is to stay for ever", 18667, "x" * 200, "error", 0),
            ("a caller that asks for less", 5000, "The server is busy.", "info", 1000),
            ("a caller that asks for more", 20000, "Open the link in a new tab.", "warning", 20000)):
        _say(page, *said)
        _there_until(page, ms, what)


def test_a_warning_or_error_said_again_is_there_once(signed_in):
    """(mutation: let it pile up -> red.)"""
    page = signed_in()
    page.clock.install()
    _say(page, KEY_WARNING, "warning")
    _say(page, OTHER_ERROR, "error")
    _say(page, KEY_WARNING, "warning")
    expect(page.locator(TOAST)).to_have_count(2)
    expect(page.locator(TOAST).last).to_contain_text(KEY_WARNING)       # it is the newest now
    for left in (1, 0):
        page.locator(TOAST).last.get_by_role("button", name=CLOSE).click()
        expect(page.locator(TOAST)).to_have_count(left)


def test_of_many_errors_the_five_newest_are_in_the_corner_and_the_rest_under_the_bell(signed_in):
    """An upload of fifty files may fail file by file. (mutations: no end to how many there are at once, or the oldest
    gone for good -> red.)"""
    page = signed_in()
    for n in range(10):
        _say(page, f"File {n} could not be uploaded, so nothing of it was stored. Make room in the vault and add it "
             "again.", "error")
    _say(page, "Copied", "success")                                     # takes the place of none
    said = page.locator(f"{TOAST} .toast-message").all_inner_texts()
    assert [text.split(" could")[0] for text in said] == [*(f"File {n}" for n in range(5, 10)), "Copied"]
    page.click("#notif-btn")
    expect(page.locator(KEPT).first).to_be_visible()
    said = page.locator(f"{KEPT} .notif-item-text").all_text_contents()
    assert [text.split(" could")[0] for text in said] == [f"File {n}" for n in range(4, -1, -1)]


def test_the_time_stands_still_while_the_person_is_at_the_message(signed_in):
    """(mutation: take one of the three conditions out -> red.)"""
    page = signed_in(touch=True)
    page.clock.install()
    chromium = page.context.browser.browser_type.name == "chromium"         # the others have no finger for a test
    finger = page.context.new_cdp_session(page) if chromium else None

    def touch(kind, *points):
        finger.send("Input.dispatchTouchEvent", {"type": kind, "touchPoints": list(points)})

    def middle():
        box = page.locator(f"{TOAST} .toast-message").bounding_box()
        return {"x": box["x"] + box["width"] / 2, "y": box["y"] + box["height"] / 2}

    at_it = {
        "the pointer": (lambda: page.mouse.move(*middle().values()), lambda: page.mouse.move(5, 5)),
        "a finger": (lambda: touch("touchStart", middle()), lambda: touch("touchEnd")),
        "the keyboard": (lambda: page.get_by_role("button", name=CLOSE).focus(),
                         lambda: page.evaluate("() => document.activeElement.blur()")),
    }
    if not chromium:
        del at_it["a finger"]
    for who, (comes, goes) in at_it.items():
        _say(page, "Moved to Reports", "success")
        page.clock.run_for(3000)
        comes()
        page.clock.run_for(60000)
        assert page.locator(TOAST).count() == 1, f"it went while {who} was at it"
        goes()
        _there_until(page, 2000, f"after {who}")


# What stands in the way on a phone: for each message whether its cross is large enough and takes the press once it is
# scrolled to, whether the newest is all in the window and uncut, how many lines each before it takes, so that the pile
# stays short, and which of ``buttons`` a message covers.
SEEN = """async (buttons) => {
    await new Promise((done) => { setTimeout(done, 200); });        // Safari's engine draws a change a moment later
    const toasts = [...document.querySelectorAll('#toast-container .toast')];
    await Promise.all(toasts.flatMap((t) => t.getAnimations()).map((a) => a.finished));
    const at = (box) => document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
    const newest = toasts[toasts.length - 1], all = newest.getBoundingClientRect();
    const text = newest.querySelector('.toast-message');
    const seen = { width: document.documentElement.scrollWidth, cut: text.scrollHeight > text.clientHeight,
        inside: all.top >= 0 && all.bottom <= innerHeight && all.left >= 0 && all.right <= innerWidth };
    seen.lines = toasts.slice(0, -1).map((t) => t.querySelector('.toast-message')).map((m) => Math.round(
        m.getBoundingClientRect().height / parseFloat(getComputedStyle(m).lineHeight)));
    const box = document.getElementById('toast-container').getBoundingClientRect();
    seen.inView = all.top >= box.top && all.bottom <= box.bottom;
    seen.covered = buttons.filter((id) => at(document.getElementById(id).getBoundingClientRect()).closest('.toast'));
    seen.crosses = toasts.map((t) => {
        t.scrollIntoView({ block: 'nearest' });
        const cross = t.querySelector('.toast-close'), its = cross.getBoundingClientRect();
        return its.width >= 44 && its.height >= 44 && cross.contains(at(its));
    });
    return seen;
}"""
OPENS = {
    "the page": ("", []),
    "a question": ("() => { showConfirm('Delete the group Travel?', 'Delete group'); }",
                   ["confirm-modal-confirm-btn", "confirm-modal-cancel-btn"]),
    "the key window": ("() => openEncryptionKeyModal()", ["encryption-key-setup-btn"]),
}


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_several_at_once_on_a_phone(signed_in, skin, theme):
    """(mutations: no height for the pile, all of them in full, or the cross as small as it was -> red.)"""
    page = signed_in(skin, theme, PHONE, touch=True)
    for where, (opens, buttons) in OPENS.items():
        if opens:
            page.evaluate(opens)
            expect(page.locator(f"#{buttons[0]}")).to_be_visible()
        for text, kind in ((OTHER_ERROR, "error"), ("Copied", "success"), ("You did not leave. " * 6, "error"),
                           (KEY_WARNING, "warning")):
            _say(page, text, kind, 60000)
        seen = page.evaluate(SEEN, buttons)
        assert seen == {"width": 360, "cut": False, "inside": True, "inView": True, "covered": [],
                        "lines": [1] * 3, "crosses": [True] * 4}, (where, seen)
        # Each before the newest is read in full once it is the newest.
        for _ in range(3):
            page.locator(TOAST).last.get_by_role("button", name=CLOSE).tap()
            seen = page.evaluate(SEEN, buttons)
            assert (seen["cut"], seen["inView"]) == (False, True), (where, seen)
        page.locator(TOAST).get_by_role("button", name=CLOSE).tap()
        expect(page.locator(TOAST)).to_have_count(0)
        if opens:
            page.keyboard.press("Escape")
            expect(page.locator(".modal.active")).to_have_count(0)


def test_a_message_cut_short_by_a_newer_one_waits_until_it_can_be_read(signed_in):
    """(mutation: let its time run on meanwhile -> red.)"""
    page = signed_in(viewport=PHONE, touch=True)
    page.clock.install()
    _say(page, "The group Travel was changed on another device. " * 3)          # 14 seconds
    _say(page, KEY_WARNING, "warning", 120000)
    page.clock.run_for(60000)
    expect(page.locator(TOAST)).to_have_count(2)
    page.locator(TOAST).last.get_by_role("button", name=CLOSE).tap()
    page.clock.run_for(10000)
    expect(page.locator(TOAST)).to_have_count(1)
    page.clock.run_for(5000)
    expect(page.locator(TOAST)).to_have_count(0)


# What was said last, under the bell: whether it is all in the window and uncut, what a press on it meets, how it is
# drawn, and whether anything around it is announced to a screen reader, which has said it already.
READ_AGAIN = """(text) => {
    const row = document.querySelector('#notif-page-list .notif-page-item'), r = row.getBoundingClientRect();
    const list = document.getElementById('notif-page-list').getBoundingClientRect();
    const all = document.getElementById('notif-dropdown').getBoundingClientRect();
    return { said: row.querySelector('.notif-item-text').textContent === text,
        time: row.querySelector('.notif-item-time').textContent.length > 5,
        inView: r.top >= list.top - 1 && r.bottom <= list.bottom + 1 && r.left >= 0 && r.right <= innerWidth,
        panelInside: all.top >= 0 && all.bottom <= innerHeight,
        press: row.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)),
        announced: !!row.closest('[aria-live], [role=alert], [role=status], [role=log]') };
}"""


@pytest.mark.parametrize("size", [{"width": 1280, "height": 800}, PHONE], ids=["1280", "360"])
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_after_its_time_it_lies_over_nothing_and_can_be_read_under_the_bell(signed_in, skin, size):
    """At the page's main button, which the messages lie over on a wide window. (mutations: let a long one stay for
    ever, or do not keep it -> red.)"""
    page = signed_in(skin, viewport=size)
    page.evaluate("() => navigateToSection('settings')")
    page.clock.install()
    assert page.locator("#notif-btn").get_attribute("aria-label") == "Notifications"
    expect(page.locator("#notif-page-dot")).to_be_hidden()
    _say(page, OTHER_ERROR, "error")
    page.clock.run_for(3000)
    _say(page, KEY_WARNING, "warning")
    _say(page, "Copied", "success")
    page.clock.run_for(60000)
    assert page.locator("#toast-container > *").count() == 0
    expect(page.locator("#notif-page-dot")).to_be_visible()
    expect(page.locator("#notif-badge")).to_be_hidden()                     # its number is the server's
    assert page.locator("#notif-btn").get_attribute("aria-label") == "Notifications, and a message from this page"

    page.click("#notif-btn")
    expect(page.locator("#notif-page-title")).to_have_text("Messages from this page")
    expect(page.locator(KEPT)).to_have_count(2)                             # the newest first; "Copied" is not kept
    expect(page.locator(KEPT).last).to_contain_text(OTHER_ERROR)
    page.clock.run_for(1000)
    expect(page.locator(KEPT).first).to_be_visible()
    assert page.evaluate(READ_AGAIN, KEY_WARNING) == {
        "said": True, "time": True, "inView": True, "panelInside": True, "press": True, "announced": False}
    expect(page.locator(f"{KEPT}.unread")).to_have_count(2)
    # Seen now. They are still there at the next look, and are marked no more.
    expect(page.locator("#notif-page-dot")).to_be_hidden()
    assert page.locator("#notif-btn").get_attribute("aria-label") == "Notifications"
    page.keyboard.press("Escape")
    page.click("#notif-btn")
    expect(page.locator(KEPT)).to_have_count(2)
    expect(page.locator(f"{KEPT}.unread")).to_have_count(0)


# Which of two is seen where they lie over each other.
LIES_OVER = """(ids) => {
    const [a, b] = ids.map((id) => document.getElementById(id).getBoundingClientRect());
    const [left, right] = [Math.max(a.left, b.left), Math.min(a.right, b.right)];
    const [top, bottom] = [Math.max(a.top, b.top), Math.min(a.bottom, b.bottom)];
    if (right - left < 20 || bottom - top < 20) return 'they lie apart';
    const seen = document.elementFromPoint((left + right) / 2, (top + bottom) / 2);
    return ['the first', 'the second'][ids.findIndex((id) => seen.closest(`#${id}`))] || 'neither';
}"""


def test_one_that_was_closed_is_in_the_list_and_counts_as_seen(signed_in):
    """So does one that comes while the list is open, which lies over the corner then. (mutations: a dot for it too, not
    in the list, or the messages over the open list -> red.)"""
    page = signed_in()
    page.clock.install()
    _say(page, KEY_WARNING, "warning")
    page.locator(TOAST).get_by_role("button", name=CLOSE).click()
    expect(page.locator(KEPT)).to_have_count(1)
    expect(page.locator("#notif-page-dot")).to_be_hidden()
    # A message with a button of its own, which was used.
    page.evaluate("() => { showToast(SET_UP_TWO_FACTOR, 'error'); }")
    page.locator(f"{TOAST} .toast-action").click()
    expect(page.locator(".modal.active")).to_be_visible()
    page.clock.run_for(1000)
    page.keyboard.press("Escape")
    expect(page.locator(".modal.active")).to_have_count(0)
    expect(page.locator(KEPT)).to_have_count(2)
    expect(page.locator("#notif-page-dot")).to_be_hidden()

    page.click("#notif-btn")
    expect(page.locator("#notif-dropdown")).to_be_visible()
    _say(page, OTHER_ERROR, "error")
    page.clock.run_for(1000)
    assert page.evaluate(LIES_OVER, ["notif-dropdown", "toast-container"]) == "the first"
    page.clock.run_for(60000)
    expect(page.locator(KEPT)).to_have_count(3)
    expect(page.locator(KEPT).first).to_contain_text(OTHER_ERROR)
    expect(page.locator("#notif-page-dot")).to_be_hidden()


def test_the_last_twenty_are_kept_and_one_said_again_once(signed_in):
    """(mutations: no end to the list, or each time it is said -> red.)"""
    page = signed_in()
    page.clock.install()
    for n in range(23):
        _say(page, f"File {n} could not be uploaded.", "error")
        page.clock.run_for(1000)
    page.clock.run_for(60000)
    _say(page, "File 20 could not be uploaded.", "error")
    page.clock.run_for(60000)
    said = [text.split()[1] for text in page.locator(f"{KEPT} .notif-item-text").all_text_contents()]
    assert said == [str(n) for n in (20, 22, 21, *range(19, 2, -1))]


def test_closing_one_leaves_the_keyboard_in_the_dialogs_field(signed_in):
    """(mutation: let the press take the focus -> red.)"""
    page = signed_in()
    page.evaluate("() => showCreateVault()")
    field = page.locator("#vault-name")
    field.fill("Contracts")
    for closes in ("the pointer", "the keyboard"):
        _say(page, KEY_WARNING, "warning")
        cross = page.locator(TOAST).get_by_role("button", name=CLOSE)
        if closes == "the pointer":
            cross.click()
        else:
            cross.focus()
            page.keyboard.press("Enter")
        expect(page.locator(TOAST)).to_have_count(0)
        expect(field).to_be_focused()
        expect(field).to_have_value("Contracts")
        expect(page.locator("#create-vault-modal")).to_be_visible()


@pytest.mark.parametrize("how", ["by hand", "by the server"])
def test_a_sign_out_takes_the_messages_away(signed_in, admin, person, the_next_person, how):
    """One may name a file or a person, and would stay for the next person on this computer. The page is held after the
    sign-out, as while the server is not reached: what work of the session says late is not shown and not kept either.
    Then somebody else signs in, in the same tab. (mutations: leave the signed-in page in the document, or what the
    page has kept of the messages -> red.)"""
    page = signed_in()
    _say(page, "Annual report 2025.pdf could not be uploaded.", "error")
    page.locator(TOAST).get_by_role("button", name=CLOSE).click()
    expect(page.locator(KEPT)).to_have_count(1)
    held = re.compile(r"/health$")
    page.route(held, lambda route: route.abort())
    page.evaluate("() => { window.__oldPage = true; }")
    _say(page, "Annual report 2026.pdf could not be uploaded: " + "the vault is full. " * 4, "error")
    _say(page, "Annual report 2024.pdf was moved", "success")
    expect(page.locator(TOAST)).to_have_count(2)
    if how == "by hand":
        page.click("#profile-btn")
        page.click("#dropdown-logout-btn")
    else:
        assert admin.post(f"/users/{person['id']}/terminate-sessions").status_code == 200
        page.evaluate("() => { refreshNotifUnread(); }")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    if how == "by the server":
        # Why, on the sign-in screen's own line and in nobody's list.
        expect(page.locator("#login-error")).to_have_text("You were signed out on all your devices. Sign in again.")
    expect(page.locator(".toast")).to_have_count(0)
    assert "Annual report" not in page.content()
    assert page.evaluate("() => [pageMessages.length, _toastsThatGo.size]") == [0, 0]
    _say(page, "Annual report 2026.pdf could not be moved", "error")        # from work that ends only now
    expect(page.locator(".toast")).to_have_count(0)
    assert page.evaluate("() => [pageMessages.length, _toastsThatGo.size]") == [0, 0]
    page.unroute(held)
    page.evaluate("() => { window.dispatchEvent(new Event('online')); }")
    page.wait_for_function("() => !window.__oldPage", timeout=15000)
    page.wait_for_load_state()      # the page loads itself again, and its sign-in form does nothing before that
    _sign_in(page, the_next_person)
    expect(page.locator("#notif-page-dot")).to_be_hidden()
    assert "Annual report" not in page.content()
    assert page.evaluate("() => pageMessages.length") == 0


def test_what_is_said_on_the_sign_in_screen_is_kept_for_nobody(browser: Browser, the_next_person):
    """Nobody is signed in there: whoever signs in next in that page may be somebody else. (mutation: keep it as any
    other -> red.)"""
    context = browser.new_context(base_url=BASE_URL)
    try:
        page = context.new_page()
        page.clock.install()
        page.goto("/")
        expect(page.locator("#login-screen")).to_be_visible()
        _say(page, "The invitation of ana@example.com could not be used.", "error")
        assert page.locator(TOAST).count() == 1
        page.clock.run_for(30000)
        assert page.locator(TOAST).count() == 0
        _sign_in(page, the_next_person)
        assert page.evaluate("() => pageMessages.length") == 0
        expect(page.locator("#notif-page-dot")).to_be_hidden()
        _say(page, "Could not copy", "error")                               # one of their own is
        page.clock.run_for(30000)
        expect(page.locator(KEPT)).to_have_count(1)
    finally:
        context.close()
