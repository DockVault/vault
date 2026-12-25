"""In a real browser: a post-quantum key added in the window that sets the encryption key up, or finished later.

It takes some seconds on a phone with a slow line, and the person may close the window meanwhile: the work goes on, and
Your account says so. What is said at every step of it, and to whom, is tests/test_zk_hybrid_page_js.py's.
"""

import json

import pytest
from playwright.sync_api import Page, expect

from _ui_encryption_key import (ACCOUNTS, MAIN, OTHER, SAYS, STANDS, STATUS, WINDOW, at, close_the_accounts_key, enter,
                                leave_the_rest, open_the_accounts_key, open_the_set_up)
from test_ui_accessibility import _findings, _said
from test_ui_key_reminder import _enter, _look, _told, _not_told, allowed, person  # noqa: F401 - two are fixtures

pytestmark = pytest.mark.ui

PASSPHRASE = "orchid-lantern-72"
WORKING = "Adding your post-quantum key. This takes a few seconds."
READY = "Your encryption key is set up and active."


def _until_the_choice(page: Page):
    open_the_set_up(page)
    enter(page, new=PASSPHRASE, again=PASSPHRASE)
    at(page, "post-quantum", "choice")


def _choose_now(page: Page):
    page.check(f"{WINDOW}-choose-now")
    page.click(MAIN)


def _on_the_key(page: Page, answer):
    """``answer(route)`` for the request that gives the server the new key."""
    page.route("**/ecc/keys/hybrid", lambda route: answer(route) if route.request.method == "POST"
               else route.continue_())


def _part(page: Page, part: str, state: str, within=f"{WINDOW}-done"):
    return page.locator(f'{within} [data-part="{part}"][data-state="{state}"]')


@pytest.mark.parametrize("size, opened_again", [((1280, 800), False), ((375, 812), True)], ids=["desktop", "phone"])
def test_the_window_may_be_closed_while_the_key_is_added(page: Page, person, size, opened_again):  # noqa: F811
    page.set_viewport_size({"width": size[0], "height": size[1]})
    _look(page)
    _enter(page, person())
    _told(page)
    held = []
    _on_the_key(page, held.append)
    _until_the_choice(page)
    _not_told(page)
    _choose_now(page)
    working = page.locator(f'{WINDOW}[data-form="working"][aria-busy="true"]')
    expect(working).to_contain_text("Adding your post-quantum key")
    expect(page.locator(MAIN)).to_be_disabled()
    found = _findings(page, "the key is added", WINDOW)
    assert found == [], _said(found)

    page.locator(f"{WINDOW} .modal-close").click()
    expect(page.locator(WINDOW)).to_have_count(0)
    says = page.locator(STATUS).get_by_role("status")
    for _ in range(2):          # under the window, and opened anew
        expect(says).to_have_text(WORKING)
        expect(page.locator("#encryption-key-setup-btn")).to_be_hidden()
        close_the_accounts_key(page)
        open_the_accounts_key(page)
    expect(page.locator(STATUS)).not_to_contain_text("You don't have an encryption key yet")

    for _ in range(100):
        if held:
            break
        page.wait_for_timeout(100)
    if opened_again:
        # Whatever opens the window now shows what is at work, and no second one is begun.
        page.evaluate("() => openKeySetUp()")
        expect(working).to_contain_text("Adding your post-quantum key")
    held[0].continue_()
    if opened_again:
        at(page, "file", "export")      # it asks for the passphrase, which went when the window was closed
        assert len(held) == 1, "the key was added twice"
        page.click(OTHER)
        at(page, "done")
        page.click(MAIN)
    expect(page.locator(STATUS)).to_contain_text("Your post-quantum key is active.", timeout=20000)
    expect(page.locator(STATUS)).to_contain_text(READY)
    expect(page.locator(STATUS)).not_to_contain_text(WORKING)


def test_a_refused_key_leaves_what_is_true(page: Page, person):  # noqa: F811
    _look(page)
    _enter(page, person())
    _told(page)
    _on_the_key(page, lambda route: route.fulfill(status=409, content_type="application/json", body=json.dumps(
        {"detail": "No new key is made here now.", "reason": "pq-key-writes-off"})))
    _until_the_choice(page)
    _choose_now(page)
    at(page, "post-quantum", "again")
    expect(page.locator(SAYS)).to_have_text("No new key is made here now.")
    # In the same place: what is stored all the same, and what is not.
    expect(_part(page, "key", "done", STANDS)).to_contain_text("Ready.")
    expect(_part(page, "post-quantum", "begun", STANDS)).to_contain_text("Not finished yet.")
    expect(page.locator("#toast-container .toast")).to_have_count(0)
    page.click(MAIN)            # and once more
    at(page, "post-quantum", "again")
    page.click(OTHER)
    at(page, "file", "new")
    page.click(OTHER)
    at(page, "done")
    expect(_part(page, "post-quantum", "begun").get_by_role("button", name="Finish it now")).to_be_visible()
    page.click(MAIN)
    expect(page.locator(STATUS)).to_contain_text(READY, timeout=10000)
    expect(page.locator(STATUS)).not_to_contain_text(WORKING)


@pytest.mark.parametrize("size", [(1280, 800), (360, 640)], ids=["desktop", "phone"])
def test_a_key_that_was_begun_is_finished_from_your_account(page: Page, person, size):  # noqa: F811
    """This person has no zero-knowledge vault, so nothing else would ask for the passphrase that finishes it.
    (mutation: no button for a key that was begun -> red.)"""
    page.set_viewport_size({"width": size[0], "height": size[1]})
    page.emulate_media(reduced_motion="reduce")     # a message that is still fading in has no colour to measure
    _look(page)
    _enter(page, person())
    _told(page)
    last = "**/ecc/keys/hybrid/pop"
    page.route(last, lambda route: route.fulfill(status=403, content_type="application/json",
                                                 body=json.dumps({"detail": "Not taken now."})))
    _until_the_choice(page)
    _choose_now(page)
    expect(at(page, "post-quantum", "again")).to_contain_text("Your post-quantum key is not finished yet")
    expect(page.locator(SAYS)).to_have_text("Not taken now.")
    expect(_part(page, "key", "done", STANDS)).to_be_visible()
    expect(_part(page, "post-quantum", "begun", STANDS)).to_be_visible()

    page.reload()
    page.wait_for_load_state("networkidle")
    open_the_accounts_key(page)
    status = page.locator(STATUS)
    expect(status).to_contain_text("Your post-quantum key is not finished yet. Your encryption key works as before.",
                                   timeout=10000)
    found = _findings(page, "Your account's encryption key", ACCOUNTS)
    assert found == [], _said(found)
    button = status.get_by_role("button", name="Finish it now")
    button.click()
    at(page, "post-quantum", "finish")
    enter(page, current="wrong-lantern-72")
    expect(page.locator(f"{WINDOW}-current-error")).to_have_text("This is not your encryption passphrase. Try again.",
                                                                 timeout=20000)
    expect(page.locator(f"{WINDOW}-current")).to_be_focused()
    enter(page, current=PASSPHRASE)
    at(page, "post-quantum", "finish")
    expect(page.locator(SAYS)).to_have_text("Not taken now.", timeout=20000)
    page.wait_for_timeout(200)      # Safari's engine draws a change a moment later
    found = _findings(page, "a key that is not finished", WINDOW)
    assert found == [], _said(found)
    page.unroute(last)
    enter(page, current=PASSPHRASE)
    at(page, "file", "new")     # an earlier file would not hold the new key
    page.click(OTHER)
    expect(page.locator(WINDOW)).to_have_count(0)
    expect(status).to_contain_text("Your post-quantum key is active.", timeout=10000)
    expect(button).to_have_count(0)


def test_a_person_who_does_not_choose_it_is_told_nothing_of_it(page: Page, person):  # noqa: F811
    _look(page)
    _enter(page, person())
    _told(page)
    _until_the_choice(page)
    page.evaluate("""() => { window.__said = []; new MutationObserver(() => window.__said.push(document.body.innerText))
        .observe(document.body, { childList: true, characterData: true, subtree: true, attributes: true }); }""")
    leave_the_rest(page)
    expect(page.locator(STATUS)).to_contain_text(READY, timeout=10000)
    expect(page.locator(STATUS)).to_contain_text("DockVault adds your post-quantum key by itself, on ", timeout=10000)
    said = page.evaluate("() => window.__said")
    assert said and not any("Adding your post-quantum key" in one for one in said)
