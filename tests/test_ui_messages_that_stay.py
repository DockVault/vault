"""UI: a message at the edge of the page can be read before it goes (showToast in static/js/app.js).

  * it stays as long as its text takes to read, never less than the caller asked for, and a warning or an error of more
    than a line or two stays until it is closed; said again, it is there once, and of many the five newest stay;
  * its time stands still under the pointer, under a finger and with the keyboard in it, and goes on after;
  * several at once on a phone, in both looks, light and dark: the newest is read in full, each can be closed with a
    finger, and none lies over the buttons of a question or of the encryption key window;
  * while a call rings, its card lies over them;
  * a sign-out takes them all away.
"""
import re

import pytest
from playwright.sync_api import Browser, Page, expect

from conftest import BASE_URL

pytestmark = pytest.mark.ui

TOAST = "#toast-container .toast"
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
        page.fill("#username", person["_username"])
        page.fill("#password", person["_password"])
        page.click("#login-form button[type=submit]")
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        page.wait_for_load_state("networkidle")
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
    """(mutations: five seconds for every text, or the caller's time as it is -> red.)"""
    page = signed_in()
    page.clock.install()
    for what, ms, *said in (
            ("a short one", 5000, "Copied", "success"),
            ("a short error", 5000, "Could not copy", "error"),
            ("two hundred characters", 18667, "x" * 200, "info"),
            ("an error as long as goes by itself", 8667, "x" * 80, "error"),
            ("a caller that asks for less", 5000, "The server is busy.", "info", 1000),
            ("a caller that asks for more", 20000, "Open the link in a new tab.", "warning", 20000)):
        _say(page, *said)
        _there_until(page, ms, what)


def test_a_long_warning_or_error_stays_until_it_is_closed_and_is_there_once(signed_in):
    """(mutations: let it go by itself, with the caller's time or without, or let it pile up -> red.)"""
    page = signed_in()
    page.clock.install()
    _say(page, KEY_WARNING, "warning")
    _say(page, OTHER_ERROR, "error", 12000)
    page.clock.run_for(120000)
    expect(page.locator(TOAST)).to_have_count(2)
    _say(page, KEY_WARNING, "warning")
    expect(page.locator(TOAST)).to_have_count(2)
    expect(page.locator(TOAST).last).to_contain_text(KEY_WARNING)       # it is the newest now
    for left in (1, 0):
        page.locator(TOAST).last.get_by_role("button", name=CLOSE).click()
        expect(page.locator(TOAST)).to_have_count(left)


def test_of_many_long_errors_the_five_newest_stay(signed_in):
    """An upload of fifty files may fail file by file, and each message that stays wants a press. (mutation: no end to
    how many stay -> red.)"""
    page = signed_in()
    for n in range(10):
        _say(page, f"File {n} could not be uploaded, so nothing of it was stored. Make room in the vault and add it "
             "again.", "error")
    _say(page, "Copied", "success")                                     # takes the place of none
    said = page.locator(f"{TOAST} .toast-message").all_inner_texts()
    assert [text.split(" could")[0] for text in said] == [*(f"File {n}" for n in range(5, 10)), "Copied"]


def test_the_time_stands_still_while_the_person_is_at_the_message(signed_in):
    """(mutation: take one of the three conditions out -> red.)"""
    page = signed_in(touch=True)
    page.clock.install()
    finger = page.context.new_cdp_session(page)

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
    _say(page, KEY_WARNING, "warning")
    page.clock.run_for(60000)
    expect(page.locator(TOAST)).to_have_count(2)
    page.locator(TOAST).last.get_by_role("button", name=CLOSE).tap()
    page.clock.run_for(10000)
    expect(page.locator(TOAST)).to_have_count(1)
    page.clock.run_for(5000)
    expect(page.locator(TOAST)).to_have_count(0)


def test_a_sign_out_takes_the_messages_away(signed_in):
    """One may name a file or a person, and would stay for the next person on this computer. The page is not replaced
    here, as while the server is not reached. (mutation: leave the signed-in page in the document -> red.)"""
    page = signed_in()
    page.route(re.compile(r"/health$"), lambda route: route.abort())
    _say(page, "Annual report 2026.pdf could not be uploaded: " + "the vault is full. " * 4, "error")
    _say(page, "Moved to Reports", "success")
    expect(page.locator(TOAST)).to_have_count(2)
    page.evaluate("() => { logout(SIGN_OUT_ASKED); }")
    expect(page.locator("#login-screen")).to_be_visible()
    expect(page.locator(".toast")).to_have_count(0)
    assert "Annual report" not in page.content()
    _say(page, "Annual report 2026.pdf was moved", "success")               # from work that ends only now
    expect(page.locator(".toast")).to_have_count(0)
