"""In a real browser: while a post-quantum key is added to a person's new encryption key, the key window says so.

On a phone with a slow line that takes some seconds, and the window used to say all the while that there is no
encryption key yet. What it says at every step, and to whom, is tests/test_zk_hybrid_page_js.py's.
"""

import json

import pytest
from playwright.sync_api import Page, expect

from _account_menu import open_account_menu
from _ui_encryption_key import QUESTION, without_a_post_quantum_key
from test_ui_accessibility import _findings, _said
from test_ui_key_reminder import _enter, _look, _told, _not_told, allowed, person  # noqa: F401 - two are fixtures
from test_ui_zk_passphrase_and_hold import _type

pytestmark = pytest.mark.ui

WINDOW, STATUS = "#encryption-key-modal", "#encryption-key-status"
WORKING = "Adding your post-quantum key. This takes a few seconds."
NONE_YET = "You don't have an encryption key yet"
STANDS = "Your encryption key is set up and active."


def _open(page: Page):
    open_account_menu(page)
    page.click("#encryption-key-btn")
    expect(page.locator(WINDOW)).to_be_visible(timeout=5000)


def _until_the_question(page: Page):
    _open(page)
    # Everything the window says from here on, in turn.
    page.evaluate("""(status) => { const box = document.querySelector(status); window.__said = [];
        new MutationObserver(() => window.__said.push(box.textContent)).observe(box,
            { childList: true, characterData: true, subtree: true }); }""", STATUS)
    page.click("#encryption-key-setup-btn")
    page.click("#confirm-modal-confirm-btn")
    _type(page, "orchid-lantern-72")
    _type(page, "orchid-lantern-72")
    expect(page.locator("#confirm-modal-title")).to_have_text(QUESTION, timeout=20000)
    # Behind the question it is said already that the encryption key stands.
    expect(page.locator(STATUS)).to_contain_text(STANDS, timeout=10000)


def _on_the_key(page: Page, answer):
    """``answer(route)`` for the request that gives the server the new key."""
    page.route("**/ecc/keys/hybrid", lambda route: answer(route) if route.request.method == "POST"
               else route.continue_())


@pytest.mark.parametrize("size", [(1280, 800), (375, 812)], ids=["desktop", "phone"])
def test_the_window_says_what_goes_on_also_when_it_is_opened_again(page: Page, person, size):  # noqa: F811
    page.set_viewport_size({"width": size[0], "height": size[1]})
    _look(page)
    _enter(page, person())
    _told(page)
    held = []
    _on_the_key(page, held.append)
    _until_the_question(page)
    page.click("#confirm-modal-confirm-btn")
    says = page.locator(STATUS).get_by_role("status")
    expect(says).to_have_text(WORKING)
    expect(page.locator(STATUS)).not_to_contain_text(NONE_YET)
    expect(page.locator("#encryption-key-setup-btn")).to_be_hidden()
    _not_told(page)
    found = _findings(page, "the key window", WINDOW)
    assert found == [], _said(found)

    page.locator(f"{WINDOW} .modal-footer .close-modal-btn").click()
    expect(page.locator(WINDOW)).to_be_hidden()
    _open(page)
    expect(says).to_have_text(WORKING)
    expect(page.locator("#encryption-key-setup-btn")).to_be_hidden()

    for _ in range(100):
        if held:
            break
        page.wait_for_timeout(100)
    held[0].continue_()
    expect(page.locator("#confirm-modal-title")).to_have_text("Save a recovery key", timeout=20000)
    expect(page.locator(STATUS)).not_to_contain_text(WORKING)
    page.click("#confirm-modal-cancel-btn")
    expect(page.locator(STATUS)).to_contain_text(STANDS, timeout=10000)
    expect(page.locator(STATUS)).to_contain_text("Your post-quantum key is active.")


def test_a_refused_key_leaves_what_is_true(page: Page, person):  # noqa: F811
    _look(page)
    _enter(page, person())
    _told(page)
    _on_the_key(page, lambda route: route.fulfill(status=409, content_type="application/json", body=json.dumps(
        {"detail": "No new key is made here now.", "reason": "pq-key-writes-off"})))
    _until_the_question(page)
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator("#toast-container")).to_contain_text(
        "Your encryption key is ready, but a post-quantum key could not be added to it. You can finish it under Your "
        "account, Encryption key. No new key is made here now.", timeout=20000)
    expect(page.locator(STATUS)).to_contain_text(STANDS, timeout=10000)
    expect(page.locator(STATUS)).not_to_contain_text(WORKING)
    assert any(WORKING in said for said in page.evaluate("() => window.__said"))


@pytest.mark.parametrize("size", [(1280, 800), (360, 640)], ids=["desktop", "phone"])
def test_a_key_that_was_begun_is_finished_from_the_window(page: Page, person, size):  # noqa: F811
    """This person has no zero-knowledge vault, so nothing else would ask for the passphrase that finishes it.
    (mutation: no button for a key that was begun -> red.)"""
    page.set_viewport_size({"width": size[0], "height": size[1]})
    _look(page)
    _enter(page, person())
    _told(page)
    last = "**/ecc/keys/hybrid/pop"
    page.route(last, lambda route: route.fulfill(status=403, content_type="application/json",
                                                 body=json.dumps({"detail": "Not taken now."})))
    _until_the_question(page)
    page.click("#confirm-modal-confirm-btn")
    message = page.locator("#toast-container .toast-stays")
    expect(message).to_contain_text("You can finish it under Your account, Encryption key. Not taken now.",
                                    timeout=20000)
    message.get_by_role("button", name="Close this message").click()

    page.reload()
    page.wait_for_load_state("networkidle")
    _open(page)
    status = page.locator(STATUS)
    expect(status).to_contain_text("Your post-quantum key is not finished yet. Your encryption key works as before.",
                                   timeout=10000)
    button = status.get_by_role("button", name="Finish it now")
    found = _findings(page, "the key window", WINDOW)
    assert found == [], _said(found)
    for passphrase, says in (("wrong-lantern-72", "Incorrect passphrase"), ("orchid-lantern-72", "Not taken now.")):
        button.click()
        expect(page.locator("#confirm-modal-title")).to_have_text("Finish your post-quantum key")
        _type(page, passphrase)
        expect(message).to_contain_text(f"Your post-quantum key is not finished yet. {says}", timeout=20000)
        message.get_by_role("button", name="Close this message").click()
        expect(button).to_be_enabled(timeout=10000)
    page.unroute(last)
    button.click()
    _type(page, "orchid-lantern-72")
    expect(page.locator("#confirm-modal-title")).to_have_text("Save a recovery key", timeout=20000)
    page.click("#confirm-modal-cancel-btn")
    expect(status).to_contain_text("Your post-quantum key is active.", timeout=10000)
    expect(button).to_have_count(0)


def test_a_person_who_does_not_choose_it_is_told_nothing_of_it(page: Page, person):  # noqa: F811
    _look(page)
    _enter(page, person())
    _told(page)
    _until_the_question(page)
    without_a_post_quantum_key(page)
    expect(page.locator(STATUS)).to_contain_text(STANDS, timeout=10000)
    expect(page.locator(STATUS)).to_contain_text("Your post-quantum key can be made on ", timeout=10000)
    assert not any(WORKING in said for said in page.evaluate("() => window.__said"))
