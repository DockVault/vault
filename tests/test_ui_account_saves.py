"""Your account while something in it is being saved (static/js/account-saves.js): the answer is held back by the test,
and the person closes the window, looks at another tab, or goes on typing meanwhile.

  * what is being saved counts as not saved: the window waits for the answer, says so, and closes then;
  * every answer is told: at the field while its tab is in front, else in a message that names it, and what was refused
    after the window closed is in its form again at the next opening;
  * an answer takes the focus from nothing that has it;
  * an answer changes what was sent and nothing else, and an older answer does not draw over a newer save;
  * an answer that never came is not told as a refusal: the page looks at what is so now, and says what may have been
    done where it cannot see that;
  * Cancel rests while the save runs;
  * the question whether to close goes away when nothing is left to ask about.
"""
import json
import re

import pytest
from playwright.sync_api import Page, expect

from _account_window import WINDOW, change_email_form, change_password_form, open_account, show_tab
from _sf_helpers import totp
from _ui_hand_over import tour_check_answered
from conftest import personal
from test_ui_account_tabs import ASKS, _dots, _sign_in, _wrong, errors, person  # noqa: F401 -- fixtures

pytestmark = pytest.mark.ui

NEW_PASSWORD = "BrandNewPass1!"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG1kZ0m1xk1o3y1v8m0F0uZr1C1a2b3c4d5e6f7g8h9i test"

# hold(method, path, answer): the next requests for it wait for release(). ``answer``: null for the server's own, 'lost'
# for a connection that broke before the server had it, 'dropped' for one that broke once the server had done it,
# 'proxy' for a proxy's page in place of the server's answer, else [status, body]. deaf(true): no question is answered
# any more.
HOLD = """(() => {
    const real = window.fetch;
    let rule = null;
    let deaf = false;
    window.deaf = (on) => { deaf = on; };
    window.asked = [];
    window.hold = (method, path, answer) => {
        let go;
        const gate = new Promise((resolve) => { go = resolve; });
        rule = { method, path: new RegExp(path), answer, gate };
        window.asked = [];
        window.release = () => { rule = null; go(); };
    };
    window.fetch = async (url, init) => {
        const its = rule;
        const method = (init && init.method) || 'GET';
        const path = new URL(typeof url === 'string' ? url : url.url, location.href).pathname;
        if (deaf && method === 'GET') throw new TypeError('Failed to fetch');
        if (!its || method !== its.method || !its.path.test(path)) return real(url, init);
        window.asked.push((init && init.body) || null);
        await its.gate;
        if (its.answer === 'lost') throw new TypeError('Failed to fetch');
        if (its.answer === 'dropped' || its.answer === 'proxy') {
            await real(url, init);
            if (its.answer === 'dropped') throw new TypeError('Failed to fetch');
            return new Response('<h1>502 Bad Gateway</h1>', { status: 502, headers: { 'Content-Type': 'text/html' } });
        }
        if (!its.answer) return real(url, init);
        return new Response(JSON.stringify(its.answer[1]),
            { status: its.answer[0], headers: { 'Content-Type': 'application/json' } });
    };
})()"""


def _details(page, _person):
    show_tab(page, "profile")
    expect(page.locator("#us-full-name")).to_be_enabled(timeout=10000)
    page.fill("#us-full-name", "Ada Lovelace")


def _email(page, person):
    change_email_form(page)
    page.fill("#us-new-email", "ada.new@example.com")
    page.fill("#us-email-cur-pw", person["_password"])


def _sftp(page, _person):
    show_tab(page, "sftp")
    page.click("#us-sftp-enabled")


def _key(page, _person):
    show_tab(page, "sftp")
    page.fill("#us-ssh-name", "laptop")
    page.fill("#us-ssh-public", KEY)


def _password(page, person):
    change_password_form(page)
    page.fill("#us-cur-pw", person["_password"])
    page.fill("#us-new-pw", NEW_PASSWORD)
    page.fill("#us-new-pw2", NEW_PASSWORD)


# The saves of the window: what is typed, its button, its request, its tab, its two sentences, and the field that holds
# what was typed.
SAVES = {
    "details": (_details, "#us-details-save", ("PATCH", "/users/me$"), "profile", "Your details are being saved.",
                "Your details were not saved: ", ("#us-full-name", "Ada Lovelace")),
    "email": (_email, "#us-email-save", ("PATCH", "/users/me$"), "profile", "Your new address is being saved.",
              "Your new address was not saved: ", ("#us-new-email", "ada.new@example.com")),
    "sftp": (_sftp, "#us-sftp-save", ("PATCH", "/users/me$"), "sftp", "Your SFTP options are being saved.",
             "Your SFTP options were not saved: ", None),
    "key": (_key, "#us-ssh-add", ("POST", "/ssh-keys$"), "sftp", "Your SSH key is being added.",
            "Your SSH key was not added: ", ("#us-ssh-name", "laptop")),
    "password": (_password, "#us-password-save", ("PATCH", "/users/me$"), "sign-in",
                 "Your new password is being saved.", "Your password was not changed: ", None),
}
TAKEN = {"details": "Details saved", "email": "Email updated", "sftp": "SFTP options saved", "key": "SSH key added"}
LEAVE = {"the X": lambda page: page.click(f"{WINDOW} .modal-close"), "Close": lambda page: page.click("#us-close"),
         "Escape": lambda page: page.keyboard.press("Escape")}
BUSY = [503, {"detail": "The vault is busy. Try again."}]


@pytest.fixture(params=list(SAVES))
def save(request):
    if personal() and request.param in ("sftp", "key"):
        pytest.skip("A personal deployment runs no SFTP")
    return request.param


@pytest.fixture
def opened(page: Page, person, errors):  # noqa: F811
    page.add_init_script(HOLD)
    _sign_in(page, person)
    open_account(page)
    expect(page.locator("#us-full-name")).to_be_enabled(timeout=10000)
    yield person
    assert errors == []


def _send(page, person, name, answer=None):  # noqa: F811
    """Type it, press its button, and stand where its answer is still to come."""
    fill, button, (method, path) = SAVES[name][:3]
    fill(page, person)
    if name == "key" and answer is None:
        answer = [200, {"id": "k", "name": "laptop"}]
    if name == "email" and answer is None and personal():      # which asks for a code by mail first
        answer = [200, {"id": person["id"], "email": "ada.new@example.com"}]
    page.evaluate("(rule) => hold(...rule)", [method, path, answer])
    page.click(button)
    page.wait_for_function("() => window.asked.length === 1", timeout=10000)


def _release(page):
    page.evaluate("() => release()")


def _toast(page, text):
    expect(page.locator(".toast", has_text=text).first).to_be_visible(timeout=10000)


# --------------------------------------------------------------------------- closing it

@pytest.mark.parametrize("way", list(LEAVE))
def test_the_window_waits_for_what_is_being_saved_and_closes_then(page: Page, opened, save, way):
    _send(page, opened, save)
    assert SAVES[save][3] in _dots(page)
    LEAVE[way](page)
    expect(page.locator("#us-saving")).to_have_text(SAVES[save][4] + " This window closes then.")
    expect(page.locator(WINDOW)).to_be_visible()
    expect(page.locator(ASKS)).to_have_count(0)                # nothing to ask: it is on its way
    _release(page)
    if save == "password":
        expect(page.get_by_text("Your password was changed. Sign in again.")).to_be_visible(timeout=15000)
        return
    _toast(page, TAKEN[save])
    expect(page.locator(WINDOW)).to_be_hidden(timeout=10000)


def test_a_second_press_closes_it_and_the_answer_is_told_all_the_same(page: Page, opened, save):
    _send(page, opened, save, BUSY)
    page.click("#us-close")
    page.click("#us-close")
    expect(page.locator(WINDOW)).to_be_hidden(timeout=5000)
    _release(page)
    _toast(page, SAVES[save][5] + "The vault is busy. Try again.")
    expect(page.locator(WINDOW)).to_be_hidden()
    # What was typed is there again, with why it was refused; a password never is.
    page.locator(".toast", has_text=SAVES[save][5]).get_by_role("button", name="Show").click()
    expect(page.locator(".us-page:visible")).to_contain_text("The vault is busy. Try again.", timeout=10000)
    if save == "password":
        expect(page.locator("#us-password-form")).to_be_visible()
        assert [page.input_value(i) for i in ("#us-cur-pw", "#us-new-pw", "#us-new-pw2")] == [""] * 3
        assert _dots(page) == []
        return
    if SAVES[save][6]:
        field, typed = SAVES[save][6]
        expect(page.locator(field)).to_have_value(typed)
    if save == "sftp":
        expect(page.locator("#us-sftp-enabled")).not_to_be_checked()
        expect(page.locator("#us-sftp-save")).to_be_enabled()
    if save == "email":
        assert page.input_value("#us-email-cur-pw") == ""
    assert SAVES[save][3] in _dots(page)


def test_a_refusal_keeps_the_window_that_was_waiting_open(page: Page, opened, save):
    _send(page, opened, save, BUSY)
    page.click("#us-close")
    _release(page)
    expect(page.locator(".us-page:visible")).to_contain_text("The vault is busy. Try again.", timeout=10000)
    expect(page.locator(WINDOW)).to_be_visible()
    expect(page.locator("#us-saving")).to_be_hidden()
    page.click("#us-close")                                    # and it is something typed again
    expect(page.locator(ASKS)).to_be_visible()


def test_a_refusal_keeps_the_waiting_window_open_when_nothing_is_typed_too(page: Page, opened):
    page.route("**/people/*/photo/*", lambda route: route.fulfill(status=404, json={"detail": "none"}))
    page.route("**/account/photo", lambda route: route.fulfill(
        json={"enabled": True, "photo": 7, "size": 256, "max_bytes": 65536}))
    page.evaluate("() => ProfilePhoto.sessionKnown({})")
    page.evaluate("(rule) => hold(...rule)", ["DELETE", "/account/photo$", BUSY])
    page.click("#us-photo-remove", timeout=10000)
    page.click("#us-close")
    expect(page.locator("#us-saving")).to_contain_text("This window closes then.")
    _release(page)
    _toast(page, "Your photo was not removed: The vault is busy. Try again.")
    page.wait_for_timeout(500)
    expect(page.locator(WINDOW)).to_be_visible()
    page.click("#us-close")                                    # there is nothing to ask about
    expect(page.locator(WINDOW)).to_be_hidden()


def test_somebody_who_goes_on_in_the_waiting_window_keeps_it(page: Page, opened):
    _send(page, opened, "details")
    page.click("#us-close")
    expect(page.locator("#us-saving")).to_contain_text("This window closes then.")
    show_tab(page, "preferences")
    expect(page.locator("#us-saving")).to_be_hidden()
    _release(page)
    _toast(page, "Details saved")
    page.wait_for_timeout(500)
    expect(page.locator(WINDOW)).to_be_visible()


def test_the_question_names_what_is_typed_and_not_what_is_on_its_way(page: Page, opened):
    _send(page, opened, "details")
    change_password_form(page)
    page.fill("#us-new-pw", "half a password")
    page.click("#us-close")
    expect(page.locator("#confirm-modal-message")).to_have_text(
        "What you changed under Sign-in is not saved yet. Your details are being saved.")
    _release(page)
    expect(page.locator("#confirm-modal-message")).to_have_text(
        "What you changed under Sign-in is not saved yet.", timeout=10000)
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator(WINDOW)).to_be_hidden()


def test_the_question_goes_away_when_nothing_is_left_to_ask(page: Page, opened):
    show_tab(page, "sign-in")
    page.get_by_role("button", name="Set up two-factor").click()
    page.fill("#us-2fa-cur-pw", "half a password")
    page.click("#us-close")
    expect(page.locator(ASKS)).to_be_visible()
    page.evaluate("() => renderAccount2FA().then(() => AccountWindow.mark())")
    expect(page.locator(ASKS)).to_have_count(0, timeout=10000)
    expect(page.locator(WINDOW)).to_be_hidden(timeout=5000)


# --------------------------------------------------------------------------- what the person does meanwhile

def test_an_answer_that_comes_while_another_tab_is_looked_at(page: Page, opened, save):
    """A refusal is said in a message that names it and leads there, and at its place; and the focus stays put."""
    _send(page, opened, save, BUSY)
    show_tab(page, "preferences")
    page.focus("#us-theme")
    _release(page)
    _toast(page, SAVES[save][5] + "The vault is busy. Try again.")
    expect(page.locator("#us-theme")).to_be_focused()
    assert SAVES[save][3] in _dots(page)
    page.locator(".toast", has_text=SAVES[save][5]).get_by_role("button", name="Show").click()
    expect(page.locator(f"#us-tab-{SAVES[save][3]}")).to_have_attribute("aria-selected", "true")
    expect(page.locator(".us-page:visible")).to_contain_text("The vault is busy. Try again.")


def test_an_answer_takes_the_focus_from_nothing_that_has_it(page: Page, opened):
    _send(page, opened, "email", [400, {"detail": "This address is taken."}])
    page.focus("#us-phone")
    page.keyboard.type("142")
    _release(page)
    expect(page.locator("#us-new-email-error")).to_have_text("This address is taken.", timeout=10000)
    expect(page.locator("#us-phone")).to_be_focused()
    expect(page.locator("#us-phone")).to_have_value("142")


def test_with_the_focus_nowhere_a_refusal_puts_it_at_the_field(page: Page, opened):
    _send(page, opened, "email", [400, {"detail": "This address is taken."}])
    _release(page)
    _wrong(page, "us-new-email", "This address is taken.")
    # Which the line pushed down. WebKit scrolls by whole pixels, so a hair of the edge may be out.
    expect(page.locator("#us-email-save")).to_be_in_viewport(ratio=0.98)
    expect(page.locator("#us-email-cancel")).to_be_in_viewport(ratio=0.98)


def test_a_save_changes_nothing_else_that_is_typed(page: Page, opened):
    _send(page, opened, "email")
    page.fill("#us-full-name", "Ada Lovelace")
    _release(page)
    _toast(page, "Email updated")
    expect(page.locator("#us-email-display")).to_have_text("ada.new@example.com")
    expect(page.locator("#us-full-name")).to_have_value("Ada Lovelace")
    assert _dots(page) == ["profile"]


def test_the_form_rests_until_the_answer_and_is_sent_once(page: Page, opened, save):
    cancel = {"email": "#us-email-cancel", "password": "#us-password-cancel"}.get(save)
    _send(page, opened, save, BUSY)
    expect(page.locator(SAVES[save][1])).to_be_disabled()
    if SAVES[save][6]:
        expect(page.locator(SAVES[save][6][0])).to_be_disabled()
    if cancel:
        expect(page.locator(cancel)).to_be_disabled()
    page.evaluate("(id) => { const form = document.querySelector(id).form; if (form) form.requestSubmit(); }",
                  SAVES[save][1])
    assert page.evaluate("() => asked.length") == 1
    _release(page)
    expect(page.locator(SAVES[save][1])).to_be_enabled(timeout=10000)
    if cancel:
        expect(page.locator(cancel)).to_be_enabled()


def test_the_form_of_a_save_that_a_sign_out_cut_short_is_free_for_the_next_person(page: Page, opened):
    _send(page, opened, "email", BUSY)
    expect(page.locator("#us-email-save")).to_be_disabled()
    # What logout() does on this page before another person signs in on it.
    page.evaluate("() => { PersonDetails.reset(); AccountWindow.reset(); }")
    rests = "() => ['us-new-email', 'us-email-cur-pw', 'us-email-save', 'us-email-cancel'].filter((id) => " \
            "document.getElementById(id).disabled)"
    assert page.evaluate(rests) == []
    _release(page)
    page.wait_for_timeout(500)                       # the answer was for the one who has gone
    assert page.evaluate("() => [document.getElementById('us-new-email').value, AccountSaves.doing()]") == ["", ""]
    expect(page.locator("#toast-container")).not_to_contain_text("Your new address")


# --------------------------------------------------------------------------- an answer that never came

LINE = ".us-page:visible :is(.us-form-error, .us-field-error):visible"
# What each save is said to be when nobody can tell what became of it.
PERHAPS = {"details": "Your details may have been saved.", "email": "Your new address may have been saved.",
           "sftp": "Your SFTP options may have been saved.", "key": "Your SSH key may have been added.",
           "password": "Your password may have been changed. If you are signed out, try the new one first."}


def test_a_connection_that_broke_is_said_and_the_text_stays(page: Page, opened, save):
    """The request never reached the server. The page looks, twice, and says that it is not so by now."""
    _send(page, opened, save, "lost")
    _release(page)
    expect(page.locator("#us-saving")).to_have_text(
        "The vault's answer did not arrive. This page looks at what is so now.")
    expect(page.locator(LINE)).to_have_text(SAVES[save][5].rstrip(": ") + " so far: the vault's answer did not arrive. "
                                            "Try again.", timeout=15000)
    expect(page.locator("#us-saving")).to_be_hidden()
    if SAVES[save][6]:
        field, typed = SAVES[save][6]
        expect(page.locator(field)).to_have_value(typed)
        expect(page.locator(field)).to_be_enabled()


@pytest.mark.parametrize("how", ["dropped", "proxy"])
def test_what_was_done_though_its_answer_was_lost_is_told_as_done(page: Page, opened, save, how):
    if personal() and save == "email":
        pytest.skip("There the address asks for a code by mail first")
    if save == "key":                                       # which asks for the password first, and for a real key
        added = [{"id": "k1", "name": "laptop", "fingerprint": "SHA256:abc"}]
        page.route("**/users/*/ssh-keys", lambda route: route.fulfill(
            status=200, json=added if route.request.method == "GET" else {}))
    _send(page, opened, save, how)
    _release(page)
    if save == "password":
        expect(page.get_by_text("Your password was changed. Sign in again.")).to_be_visible(timeout=15000)
        return
    _toast(page, TAKEN[save])
    expect(page.locator(LINE)).to_have_count(0)
    expect(page.locator("#toast-container")).not_to_contain_text(" not ")
    assert _dots(page) == []
    if save == "details":
        expect(page.locator("#us-full-name")).to_have_value("Ada Lovelace")
    if save == "email":
        expect(page.locator("#us-email-display")).to_have_text("ada.new@example.com")


def test_an_older_key_of_the_same_name_is_not_taken_for_the_one_that_was_lost(page: Page, opened):
    if personal():
        pytest.skip("A personal deployment runs no SFTP")
    older = [{"id": "k0", "name": "laptop", "fingerprint": "SHA256:abc", "added_by": opened["_username"]}]
    page.route("**/users/*/ssh-keys", lambda route: route.fulfill(
        status=200, body=json.dumps(older), content_type="application/json"))
    page.click("#us-close")
    open_account(page, "sftp")
    expect(page.locator("#us-page-sftp .ssh-key-delete-btn")).to_have_count(1)
    _send(page, opened, "key", "lost")
    _release(page)
    expect(page.locator(LINE)).to_contain_text("Your SSH key was not added so far", timeout=15000)
    expect(page.locator(".toast", has_text="SSH key added")).to_have_count(0)


def test_what_nobody_can_tell_is_said_to_be_possible(page: Page, opened, save):
    """Neither the save nor the page's own question is answered: no word that it was not done."""
    _send(page, opened, save, "dropped" if save == "details" else "lost")
    page.evaluate("() => deaf(true)")
    _release(page)
    expect(page.locator(LINE)).to_have_text("The vault's answer did not arrive. " + PERHAPS[save], timeout=15000)
    expect(page.locator(SAVES[save][1])).to_be_enabled()
    page.evaluate("() => deaf(false)")


def test_closed_meanwhile_the_page_looks_again_at_the_next_opening(page: Page, opened):
    _send(page, opened, "details", "dropped")
    page.click("#us-close")
    page.click("#us-close")
    page.evaluate("() => deaf(true)")
    _release(page)
    _toast(page, "The vault's answer did not arrive. " + PERHAPS["details"])
    page.evaluate("() => deaf(false)")
    open_account(page, "profile")
    _toast(page, "Details saved")
    expect(page.locator("#us-full-name")).to_have_value("Ada Lovelace")
    expect(page.locator(LINE)).to_have_count(0)
    assert _dots(page) == []


def test_a_photo_and_a_key_taken_away_are_told_as_gone_though_the_answer_was_lost(page: Page, opened):
    keys = [{"id": 71, "name": "old laptop", "fingerprint": "SHA256:abc", "added_by": opened["_username"]}]
    page.route("**/users/*/ssh-keys", lambda route: route.fulfill(
        status=200, body=json.dumps(keys), content_type="application/json"))
    page.route("**/users/*/ssh-keys/*", lambda route: (keys.clear(), route.abort("connectionreset")))
    photo = {"enabled": True, "photo": 7, "size": 256, "max_bytes": 65536}

    def answer(route):
        if route.request.method == "GET":
            route.fulfill(status=200, json=photo)
            return
        photo["photo"] = None
        route.abort("connectionreset")
    page.route("**/account/photo", answer)
    page.route("**/people/*/photo/*", lambda route: route.fulfill(status=404, json={"detail": "none"}))
    page.evaluate("() => { ProfilePhoto.sessionKnown({}); loadUserSshKeys(currentUser.id, "
                  "document.getElementById('user-settings-modal')); }")
    page.click("#us-photo-remove", timeout=10000)
    _toast(page, "Your photo is removed.")
    expect(page.locator("#us-photo-remove")).to_be_hidden()
    if personal():
        return
    show_tab(page, "sftp")
    page.click("#us-page-sftp .ssh-key-delete-btn")
    page.click("#confirm-modal-confirm-btn")
    _toast(page, "SSH key removed")
    expect(page.locator("#us-page-sftp")).to_contain_text("No SSH keys registered.")


def test_a_code_that_may_have_been_sent_to_a_new_address_can_be_entered(page: Page, opened):
    page.route("**/users/me", lambda route: route.fallback() if route.request.method != "PATCH" else route.fulfill(
        status=400, json={"detail": "Changing your email requires verification with a code."}))
    page.route("**/users/me/request-email-change", lambda route: route.abort("connectionreset"))
    _email(page, opened)
    page.click("#us-email-save")
    expect(page.locator("#us-email-code")).to_be_focused(timeout=10000)
    expect(page.locator("#us-email-error")).to_have_text(
        "The vault's answer did not arrive. A code may have been sent to ada.new@example.com. If none comes, "
        "send a new one.")


def test_new_recovery_codes_whose_answer_was_lost_are_said_to_have_replaced_the_old_ones(page: Page, opened, admin):
    """The worst to be told wrongly: the codes on paper are dead, and nobody has seen the new ones."""
    _set_up(page, opened)
    _type_the_code(page)
    page.press("#sf-enroll-code", "Enter")
    page.check("#sf-ack-cb", timeout=10000)
    page.get_by_role("button", name="Finish").click()
    make = page.get_by_role("button", name="Regenerate recovery codes")
    expect(make).to_be_visible(timeout=10000)
    left = {"n": 9}
    page.route("**/users/me/second-factor", lambda route: route.fulfill(status=200, json={
        "enrolled": True, "method": "totp", "status": "active", "recovery_codes_remaining": left["n"]}))

    def lost(route):
        left["n"] = 10
        route.abort("connectionreset")
    page.route("**/second-factor/recovery/regenerate", lost)
    page.evaluate("() => renderAccount2FA()")
    expect(page.locator("#us-2fa-body")).to_contain_text("9 recovery codes remaining")
    make.click()
    said = "The vault's answer did not arrive. Your old codes may no longer work. Make new ones."
    expect(page.locator("#us-2fa-body .alert-error")).to_have_text(said, timeout=10000)
    expect(page.locator("#us-2fa-body")).to_contain_text("10 recovery codes remaining")
    expect(make).to_be_enabled()
    # The same with the window closed: the message, and the sentence in its place at the next opening.
    page.evaluate("() => hold('POST', '/recovery/regenerate$', 'lost')")
    make.click()
    page.wait_for_function("() => window.asked.length === 1", timeout=10000)
    page.click("#us-close")
    page.click("#us-close")
    expect(page.locator(WINDOW)).to_be_hidden()
    _release(page)
    _toast(page, said)
    open_account(page, "sign-in")
    expect(page.locator("#us-2fa-body .alert-error")).to_have_text(said, timeout=10000)


def test_opened_again_while_it_is_saved_the_form_is_as_it_was_sent(page: Page, opened):
    _send(page, opened, "details")
    page.click("#us-close")
    page.click("#us-close")
    open_account(page, "profile")
    expect(page.locator("#us-saving")).to_have_text("Your details are being saved.")
    expect(page.locator("#us-full-name")).to_have_value("Ada Lovelace", timeout=10000)
    expect(page.locator("#us-full-name")).to_be_disabled()
    _release(page)
    _toast(page, "Details saved")
    expect(page.locator("#us-full-name")).to_be_enabled()
    expect(page.locator("#us-saving")).to_be_hidden()
    assert _dots(page) == []


def _asked_before(page, account):
    """Your account is opened, and what it asks of the account is answered by ``account``, once the test says so."""
    waiting = []
    page.route("**/users/me", lambda route: waiting.append(route) if route.request.method == "GET"
               else route.fallback())
    open_account(page, "profile")
    for _ in range(50):
        if waiting:
            break
        page.wait_for_timeout(100)
    assert waiting, "it asked nothing of the account"

    def answer():
        for route in waiting:
            route.fulfill(json=account)
        page.unroute("**/users/me")
    return answer


def test_details_saved_while_the_window_asked_for_them_are_drawn_as_saved(page: Page, opened, admin):
    before = admin.get(f"/users/{opened['id']}").json()
    _send(page, opened, "details")
    page.click("#us-close")
    page.click("#us-close")
    answer = _asked_before(page, before)
    _release(page)
    _toast(page, "Details saved")
    answer()
    expect(page.locator("#us-full-name")).to_be_enabled(timeout=10000)
    expect(page.locator("#us-full-name")).to_have_value("Ada Lovelace")
    assert _dots(page) == []


@pytest.mark.skipif(personal(), reason="A personal deployment runs no SFTP")
def test_an_answer_from_before_does_not_undo_a_save_on_its_way(page: Page, opened, admin):
    before = admin.get(f"/users/{opened['id']}").json()
    assert before["sftp_enabled"] is True
    _send(page, opened, "sftp")
    page.click("#us-close")
    page.click("#us-close")
    answer = _asked_before(page, before)
    answer()
    expect(page.locator("#us-full-name")).to_be_enabled(timeout=10000)
    show_tab(page, "sftp")
    expect(page.locator("#us-sftp-enabled")).not_to_be_checked()
    _release(page)
    _toast(page, "SFTP options saved")
    expect(page.locator("#us-sftp-enabled")).not_to_be_checked()
    assert _dots(page) == []


@pytest.mark.skipif(personal(), reason="A personal deployment runs no SFTP")
def test_an_older_answer_does_not_draw_over_a_newer_save(page: Page, opened, admin):
    page.click("#us-close")
    page.evaluate("() => hold('GET', '/users/me$', null)")
    # The account as it is before the save, answered after it.
    before = admin.get(f"/users/{opened['id']}").json()
    page.evaluate("(me) => hold('GET', '/users/me$', [200, me])", before)
    open_account(page, "sftp")
    page.click("#us-sftp-enabled")
    page.click("#us-sftp-save")
    _toast(page, "SFTP options saved")
    _release(page)
    show_tab(page, "profile")
    expect(page.locator("#us-full-name")).to_be_enabled(timeout=10000)     # the older answer is drawn
    show_tab(page, "sftp")
    expect(page.locator("#us-sftp-enabled")).not_to_be_checked()
    assert admin.get(f"/users/{opened['id']}").json()["sftp_enabled"] is False


# --------------------------------------------------------------------------- the password signs out

def test_a_new_password_asks_first_about_what_is_typed_elsewhere(page: Page, opened):
    _details(page, opened)
    _password(page, opened)
    page.evaluate("() => hold('PATCH', '/users/me$', null)")
    page.click("#us-password-save")
    expect(page.locator("#confirm-modal-message")).to_have_text(
        "A new password signs you out here too. What you changed under Profile is not saved yet.")
    page.keyboard.press("Escape")
    expect(page.locator(ASKS)).to_have_count(0)
    assert page.evaluate("() => asked.length") == 0
    expect(page.locator("#us-new-pw")).to_have_value(NEW_PASSWORD)
    page.click("#us-password-save")
    page.click("#confirm-modal-confirm-btn")
    page.wait_for_function("() => window.asked.length === 1", timeout=10000)
    _release(page)
    expect(page.get_by_text("Your password was changed. Sign in again.")).to_be_visible(timeout=15000)


WAITS = "Your details are being saved. Your new password waits for that."


def _passwords_sent(page):
    sent = []
    page.on("request", lambda r: r.method == "PATCH" and "new_password" in (r.post_data or "")
            and sent.append(r.post_data_json["new_password"]))
    return sent


def _a_password_behind_the_details(page, person):  # noqa: F811
    _send(page, person, "details")
    _password(page, person)
    page.click("#us-password-save")
    expect(page.locator("#us-saving")).to_have_text(WAITS)


def test_a_new_password_waits_for_what_is_being_saved_and_says_so(page: Page, opened):
    sent = _passwords_sent(page)
    _a_password_behind_the_details(page, opened)
    for field in ("#us-cur-pw", "#us-new-pw", "#us-new-pw2", "#us-password-save"):
        expect(page.locator(field)).to_be_disabled()
    expect(page.locator("#us-password-cancel")).to_be_enabled()
    page.click("#us-close")                                   # it does not close over the one that waits
    expect(page.locator("#us-saving")).to_have_text(WAITS + " This window closes then.")
    assert sent == []
    _release(page)
    expect(page.locator("#login-error")).to_have_text("Your password was changed. Sign in again.", timeout=15000)
    assert sent == [NEW_PASSWORD]


def test_a_password_taken_back_while_it_waits_is_not_changed_and_the_next_one_is(page: Page, opened):
    sent = _passwords_sent(page)
    _a_password_behind_the_details(page, opened)
    page.click("#us-password-cancel")
    expect(page.locator("#us-password-form")).to_be_hidden()
    expect(page.locator("#us-password-change")).to_be_focused()
    expect(page.locator("#us-saving")).to_be_hidden()
    _password(page, opened)                                   # typed again, another one
    page.fill("#us-new-pw", NEW_PASSWORD + "2")
    page.fill("#us-new-pw2", NEW_PASSWORD + "2")
    page.click("#us-password-save")
    expect(page.locator("#us-saving")).to_have_text(WAITS)
    page.click("#us-password-cancel")
    _release(page)
    _toast(page, "Details saved")
    page.wait_for_timeout(500)
    assert sent == []
    _password(page, opened)
    page.fill("#us-new-pw", NEW_PASSWORD + "3")
    page.fill("#us-new-pw2", NEW_PASSWORD + "3")
    page.click("#us-password-save")
    expect(page.get_by_text("Your password was changed. Sign in again.")).to_be_visible(timeout=15000)
    assert sent == [NEW_PASSWORD + "3"]


def test_details_still_on_their_way_when_the_new_password_signs_out_are_named(page: Page, opened):
    _send(page, opened, "password")
    _details(page, opened)                                    # begun once the password was sent: it waits for nothing
    page.route("**/users/me", lambda route: None if "full_name" in (route.request.post_data or "")
               else route.fallback())
    page.click("#us-details-save")
    _release(page)
    expect(page.locator("#login-error")).to_have_text(
        "Your password was changed. Sign in again. What you were saving under Your account may not be saved.",
        timeout=15000)


def test_a_new_password_that_ended_the_session_before_its_own_answer_is_not_called_unsaved(page: Page, opened):
    _send(page, opened, "password")
    page.evaluate("() => { logout(undefined, SIGNED_OUT_REASONS.password_changed); }")
    expect(page.locator("#login-error")).to_have_text("Your password was changed. Sign in again.")


def test_the_window_closed_over_a_password_that_waits_does_not_send_it_and_says_so(page: Page, opened):
    sent = _passwords_sent(page)
    _a_password_behind_the_details(page, opened)
    page.click("#us-close")
    page.click("#us-close")
    expect(page.locator(WINDOW)).to_be_hidden()
    why = "Your password was not changed: this window was closed before it was sent."
    _toast(page, why)
    _release(page)
    _toast(page, "Details saved")
    page.wait_for_timeout(500)
    assert sent == []
    page.locator(".toast", has_text=why).get_by_role("button", name="Show").click()
    expect(page.locator("#us-password-error")).to_have_text("This window was closed before it was sent.")
    assert [page.input_value(i) for i in ("#us-cur-pw", "#us-new-pw", "#us-new-pw2")] == [""] * 3


def test_a_password_that_was_dropped_with_the_window_asks_nothing_about_what_is_typed_since(page: Page, opened):
    sent = _passwords_sent(page)
    _a_password_behind_the_details(page, opened)
    page.click("#us-close")
    page.click("#us-close")
    open_account(page)
    _email(page, opened)
    _release(page)
    _toast(page, "Details saved")
    page.wait_for_timeout(500)
    expect(page.locator(ASKS)).to_have_count(0)
    assert sent == []


def test_a_password_whose_details_were_refused_asks_before_it_goes(page: Page, opened):
    sent = _passwords_sent(page)
    _send(page, opened, "details", BUSY)
    _password(page, opened)
    page.click("#us-password-save")
    _release(page)
    expect(page.locator("#confirm-modal-message")).to_have_text(
        "A new password signs you out here too. What you changed under Profile is not saved yet.", timeout=10000)
    page.keyboard.press("Escape")
    expect(page.locator("#us-new-pw")).to_be_enabled()
    expect(page.locator("#us-new-pw")).to_have_value(NEW_PASSWORD)
    assert sent == []


@pytest.mark.parametrize("closed", [True, False])
def test_a_provider_waits_for_what_is_being_saved_and_goes_only_while_the_window_is_open(page: Page, opened, closed):
    started = []

    def start(route):
        started.append(route.request.url)
        route.fulfill(status=409, json={"detail": "Not today."})
    page.route("**/users/me/identities", lambda route: route.fulfill(status=200, json={
        "identities": [], "providers": [{"id": "p1", "label": "Contoso", "linked": False}]}))
    page.route("**/users/me/identities/p1/start", start)
    page.evaluate("() => Sso.renderAccount()")
    _send(page, opened, "details")
    show_tab(page, "sign-in")
    link = page.get_by_role("button", name="Link Contoso")
    link.click()
    expect(link).to_be_disabled()
    expect(page.locator("#us-saving")).to_have_text(
        "Your details are being saved. This page goes to the provider after that.")
    if closed:
        page.click("#us-close")
        page.click("#us-close")
        expect(page.locator(WINDOW)).to_be_hidden()
    _release(page)
    _toast(page, "Details saved")
    if closed:
        page.wait_for_timeout(500)
        assert started == []
        return
    _toast(page, "Not today.")
    expect(link).to_be_enabled()
    assert len(started) == 1
    expect(page.locator("#us-saving")).to_be_hidden()


def test_an_answer_to_an_earlier_question_does_not_draw_over_the_providers(page: Page, opened):
    waiting = []
    page.route("**/users/me/identities", lambda route: waiting.append(route))
    page.evaluate("() => { Sso.renderAccount(); Sso.renderAccount(); }")
    for _ in range(50):
        if len(waiting) == 2:
            break
        page.wait_for_timeout(100)
    waiting[1].fulfill(json={"identities": [], "providers": [{"id": "p1", "label": "Contoso", "linked": False}]})
    show_tab(page, "sign-in")
    link = page.get_by_role("button", name="Link Contoso")
    expect(link).to_be_visible(timeout=10000)
    waiting[0].fulfill(json={"identities": [], "providers": []})
    page.wait_for_timeout(500)
    expect(link).to_be_visible()


@pytest.mark.skipif(personal(), reason="A personal deployment runs no SFTP")
def test_confirming_at_a_provider_asks_about_what_is_typed_and_waits_for_no_save(page: Page, opened):
    """The key that is being added waits for the confirmation itself, so nothing here may wait for the key."""
    started = []

    def start(route):
        started.append(route.request.url)
        route.fulfill(status=409, json={"detail": "Not today."})
    page.route("**/users/me/identities", lambda route: route.fulfill(status=200, json={
        "identities": [], "providers": [{"id": "p1", "label": "Contoso", "linked": True, "reauth": True}]}))
    page.route("**/users/me/identities/p1/reauth", start)
    page.route("**/users/*/ssh-keys", lambda route: route.fallback() if route.request.method != "POST" else
               route.fulfill(status=403, json={"detail": {"second_factor_required": True, "action": "ssh_key.add",
                                                          "reason": "step_up_required",
                                                          "methods": ["idp_reauth", "password"]}}))
    show_tab(page, "profile")
    page.fill("#us-phone", "+30 210 0000000")
    _key(page, opened)
    page.click("#us-ssh-add")
    confirm = page.locator("#stepup-modal .stepup-provider-btn")
    confirm.click(timeout=10000)
    expect(page.locator("#confirm-modal-message")).to_have_text(
        "This page goes to the provider now. What you changed under Profile and SFTP is not saved yet.")
    page.click("#confirm-modal-cancel-btn")
    expect(confirm).to_be_enabled()
    assert started == []
    confirm.click()
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator("#stepup-modal .alert-error")).to_have_text("Not today.")
    assert len(started) == 1


def test_a_new_password_signs_this_tab_out_without_the_live_connection(page: Page, person, errors):  # noqa: F811
    # The connection opens and says nothing, and the tour's one check after a sign-in is over: nothing else is refused.
    page.route_web_socket(re.compile(r"/ws/monitor$"), lambda ws: None)
    with tour_check_answered(page):
        _sign_in(page, person)
    open_account(page)
    _password(page, person)
    page.wait_for_load_state("networkidle")
    page.click("#us-password-save")
    expect(page.get_by_text("Your password was changed. Sign in again.")).to_be_visible(timeout=5000)
    assert errors == []


def test_a_dialog_closed_over_the_window_leaves_the_password_typed_in_it(page: Page, opened):
    change_password_form(page)
    page.fill("#us-new-pw", "half a password")
    show_tab(page, "profile")
    page.click("#us-photo-change")
    expect(page.locator(".modal.active")).to_have_count(2)
    page.keyboard.press("Escape")
    expect(page.locator(".modal.active")).to_have_count(1)
    show_tab(page, "sign-in")
    expect(page.locator("#us-new-pw")).to_have_value("half a password")
    assert _dots(page) == ["sign-in"]


# --------------------------------------------------------------------------- two-factor and its codes

def _set_up(page, person, password=None):  # noqa: F811
    show_tab(page, "sign-in")
    page.locator("#us-2fa-body").get_by_role("button", name=re.compile("Set up two-factor|Start again")).click()
    page.fill("#us-2fa-cur-pw", password or person["_password"])
    page.press("#us-2fa-cur-pw", "Enter")


def _type_the_code(page):
    secret = page.locator("#sf-enroll-secret")
    expect(secret).not_to_be_empty(timeout=10000)
    page.fill("#sf-enroll-code", totp(secret.text_content().strip()))


def test_a_wrong_password_for_two_factor_is_said_at_its_field(page: Page, opened):
    _set_up(page, opened, "not my password 1!")
    _wrong(page, "us-2fa-cur-pw", "current password")
    expect(page.locator("#us-2fa-body")).not_to_contain_text("Your administrator requires")
    page.fill("#us-2fa-cur-pw", opened["_password"])
    page.press("#us-2fa-cur-pw", "Enter")
    expect(page.locator("#sf-enroll-code")).to_be_focused(timeout=10000)
    expect(page.locator("#us-2fa-body")).not_to_contain_text("Your administrator requires")


def test_recovery_codes_in_sight_are_asked_about_and_a_set_up_left_there_says_so(page: Page, opened):
    _set_up(page, opened)
    _type_the_code(page)
    page.press("#sf-enroll-code", "Enter")
    expect(page.locator("#sf-ack-cb")).to_be_visible(timeout=10000)
    page.keyboard.press("Escape")
    expect(page.locator("#confirm-modal-message")).to_have_text(
        "Your recovery codes are shown only now. Two-factor authentication is not on until you press Finish.")
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator(WINDOW)).to_be_hidden()
    assert page.locator("#us-2fa-body").text_content() == ""   # nor do they stay in the page behind it
    open_account(page, "sign-in")
    expect(page.locator("#us-2fa-unfinished")).to_be_visible(timeout=10000)
    page.get_by_role("button", name="I saved them, turn it on").click()
    _toast(page, "Two-factor authentication is on.")
    expect(page.locator("#us-2fa-body")).to_contain_text("Two-factor authentication is on (authenticator app).",
                                                         timeout=10000)


def test_after_a_refused_finish_the_window_asks_about_the_codes_again(page: Page, opened):
    _set_up(page, opened)
    _type_the_code(page)
    page.press("#sf-enroll-code", "Enter")
    page.check("#sf-ack-cb", timeout=10000)
    page.evaluate("(answer) => hold('POST', '/recovery/acknowledge$', answer)", BUSY)
    page.get_by_role("button", name="Finish").click()
    page.wait_for_function("() => window.asked.length === 1", timeout=10000)
    _release(page)
    expect(page.locator("#us-2fa-body")).to_contain_text("The vault is busy. Try again.")
    page.click("#us-close")
    expect(page.locator("#confirm-modal-message")).to_have_text(
        "Two-factor authentication is not on until you press Finish.")
    expect(page.locator(WINDOW)).to_be_visible()


def test_codes_that_came_after_the_window_closed_are_in_it_at_the_next_opening(page: Page, opened):
    _set_up(page, opened)
    _type_the_code(page)
    page.evaluate("() => hold('POST', '/second-factor/totp/confirm$', null)")
    page.press("#sf-enroll-code", "Enter")
    page.wait_for_function("() => window.asked.length === 1", timeout=10000)
    page.click("#us-close")
    expect(page.locator("#us-saving")).to_contain_text("Your authenticator app is being confirmed.")
    page.click("#us-close")
    expect(page.locator(WINDOW)).to_be_hidden()
    _release(page)
    ready = page.locator(".toast", has_text="Your recovery codes are ready. They are shown only once.")
    expect(ready).to_be_visible(timeout=10000)
    page.wait_for_timeout(6000)                               # it stays, longer than any other message of success
    ready.get_by_role("button", name="Show").click()
    expect(ready).to_have_count(0)
    expect(page.locator("#sf-ack-cb")).to_be_visible(timeout=10000)
    page.check("#sf-ack-cb")
    page.get_by_role("button", name="Finish").click()
    # New ones: said while they are made, and asked about while they are in sight.
    make = page.get_by_role("button", name="Regenerate recovery codes")
    expect(make).to_be_visible(timeout=10000)
    ten = [f"aaaa-bbb{n}" for n in range(10)]
    page.evaluate("(codes) => hold('POST', '/recovery/regenerate$', [200, { recovery_codes: codes }])", ten)
    make.click()
    expect(page.locator("#us-2fa-body")).to_contain_text("Making new codes...")
    _release(page)
    expect(page.locator("#us-2fa-codes-kept")).to_be_focused(timeout=10000)
    assert _dots(page) == ["sign-in"]
    page.click("#us-close")
    expect(page.locator("#confirm-modal-message")).to_have_text(
        "Your new recovery codes are shown only now, and the old ones no longer work.")
    page.keyboard.press("Escape")
    page.click("#us-2fa-codes-kept")
    expect(page.locator("#us-2fa-codes-kept")).to_have_count(0, timeout=10000)
    page.click("#us-close")
    expect(page.locator(WINDOW)).to_be_hidden()


def _new_codes_behind_a_closed_window(page):
    """New recovery codes, answered after the window closed: only the page holds them now."""
    ten = [f"aaaa-bbb{n}" for n in range(10)]
    page.evaluate("(codes) => hold('POST', '/recovery/regenerate$', [200, { recovery_codes: codes }])", ten)
    show_tab(page, "sign-in")
    page.evaluate("""() => {
        const line = document.createElement('div');
        document.getElementById('us-2fa-body').appendChild(line);
        account2FARegenerate(line, []);
    }""")
    page.wait_for_function("() => window.asked.length === 1", timeout=10000)
    page.click("#us-close")
    page.click("#us-close")
    expect(page.locator(WINDOW)).to_be_hidden()
    _release(page)
    message = page.locator(".toast", has_text="New recovery codes are made. They are shown only once.")
    expect(message).to_be_visible(timeout=10000)
    return message


def test_new_codes_nobody_has_seen_are_said_until_they_are_in_sight(page: Page, opened):
    # Every wait of the page passes ten times as fast: no other message is there after two seconds.
    page.evaluate("() => { window.slow = setTimeout; window.setTimeout = (run, ms) => slow(run, ms / 10); }")
    message = _new_codes_behind_a_closed_window(page)
    page.wait_for_timeout(2000)
    expect(message).to_be_visible()
    page.evaluate("() => { window.setTimeout = slow; }")
    open_account(page, "profile")                             # opened without the message's button
    expect(message).to_have_count(0, timeout=10000)
    assert _dots(page) == ["sign-in"]
    show_tab(page, "sign-in")
    expect(page.locator("#us-2fa-body")).to_contain_text("aaaa-bbb9")


# --------------------------------------------------------------------------- the page is loaded again, or left

def _browser_asks(page):
    return page.evaluate("() => !window.dispatchEvent(new Event('beforeunload', { cancelable: true }))")


def test_the_browser_asks_before_the_page_goes_with_something_typed_or_being_saved(page: Page, opened, save):
    assert _browser_asks(page) is False
    SAVES[save][0](page, opened)
    assert _browser_asks(page) is (save != "password")        # which is typed again in a moment
    method, path = SAVES[save][2]
    page.evaluate("(rule) => hold(...rule)", [method, path, BUSY])
    page.click(SAVES[save][1])
    page.wait_for_function("() => window.asked.length === 1", timeout=10000)
    page.click("#us-close")
    page.click("#us-close")
    expect(page.locator(WINDOW)).to_be_hidden()
    assert _browser_asks(page) is True                        # on its way, the window closed over it
    _release(page)
    _toast(page, SAVES[save][5])
    assert _browser_asks(page) is False                       # it was told


def test_the_browser_asks_while_only_the_page_holds_the_new_recovery_codes(page: Page, opened):
    message = _new_codes_behind_a_closed_window(page)
    assert _browser_asks(page) is True
    message.get_by_role("button", name="Show").click()
    expect(page.locator("#us-2fa-body")).to_contain_text("aaaa-bbb9", timeout=10000)
    assert _browser_asks(page) is True
    page.click("#us-2fa-codes-kept")
    expect(page.locator("#us-2fa-codes-kept")).to_have_count(0, timeout=10000)
    assert _browser_asks(page) is False


def test_the_browser_asks_nothing_after_a_sign_out_or_a_press_that_asked_already(page: Page, opened):
    """The browser's own question, once: at a reload with something typed, and not at one the window asked about."""
    asked = []
    page.on("dialog", lambda dialog: (asked.append(dialog.type), dialog.accept()))
    _details(page, opened)
    page.reload()
    assert asked == ["beforeunload"]
    open_account(page)
    _details(page, opened)
    show_tab(page, "preferences")
    page.select_option("#us-skin", "v1")
    with page.expect_navigation():
        page.click("#confirm-modal-confirm-btn")
    assert asked == ["beforeunload"]
    open_account(page)
    _email(page, opened)
    _send(page, opened, "details")                            # typed, and on its way
    assert _browser_asks(page) is True
    assert page.evaluate("() => { logout(SIGN_OUT_ASKED);"
                         " return !window.dispatchEvent(new Event('beforeunload', { cancelable: true })); }") is False


# --------------------------------------------------------------------------- the code for a new address

def test_after_three_wrong_codes_the_page_says_to_send_a_new_one(page: Page, opened):
    sent = []
    page.route("**/users/me", lambda route: route.fallback() if route.request.method != "PATCH" else route.fulfill(
        status=400, json={"detail": "Changing your email requires verification with a code."}))
    page.on("request", lambda r: r.url.endswith("/request-email-change") and sent.append(r.post_data_json))
    page.route("**/users/me/request-email-change", lambda route: route.fulfill(
        json={"message": "Check the new address for a verification code."}))
    page.route("**/users/me/confirm-email-change", lambda route: route.fulfill(
        status=400, json={"detail": "That code is invalid or has expired."}))
    _email(page, opened)
    page.click("#us-email-save")
    code = page.locator("#us-email-code")
    expect(code).to_be_focused(timeout=10000)
    assert (code.get_attribute("autocapitalize"), code.get_attribute("spellcheck")) == ("none", "false")
    for said in ("That code is invalid or has expired.",) * 2 + ("A code can be tried three times. Send a new one.",):
        page.fill("#us-email-code", "Abcdef012345")
        page.click("#us-email-confirm-btn")
        _wrong(page, "us-email-code", said)
    # The same address again, and the password, which a new code asks for.
    page.click("#us-email-again")
    expect(page.locator("#us-new-email")).to_have_value("ada.new@example.com")
    page.fill("#us-email-cur-pw", opened["_password"])
    page.click("#us-email-save")
    expect(code).to_be_focused(timeout=10000)
    assert [each["new_email"] for each in sent] == ["ada.new@example.com"] * 2
    page.fill("#us-email-code", "Abcdef012345")                # the new code has its own three tries
    page.click("#us-email-confirm-btn")
    _wrong(page, "us-email-code", "That code is invalid or has expired.")


# --------------------------------------------------------------------------- where the vault runs no SFTP

def NO_SFTP(route):
    route.fulfill(status=200, json={"status": "healthy", "sftp": "disabled"})


def test_sftp_asked_for_where_there_is_none_is_said(page: Page, opened):
    page.route("**/health", NO_SFTP)
    page.click("#us-close")
    page.evaluate("() => openUserSettingsModal('sftp')")
    expect(page.locator("#us-tab-sftp")).to_be_hidden(timeout=10000)
    expect(page.locator("#us-tab-profile")).to_have_attribute("aria-selected", "true")
    _toast(page, "This vault has SFTP turned off.")


@pytest.mark.parametrize("heard", ["the keys first", "the keys last"])
def test_keys_kept_where_there_is_no_sftp_can_be_removed_and_nothing_else_is_offered(page: Page, opened, heard):
    keys = [{"id": 71, "name": "old laptop", "fingerprint": "SHA256:abc", "added_by": opened["_username"]}]
    held = []

    def answer(route):
        if route.request.method == "DELETE":
            keys.clear()
            route.fulfill(status=200, json={"message": "SSH key removed"})
            return
        if heard == "the keys last":
            held.append(route)
        else:
            route.fulfill(status=200, json=keys)

    def the_keys_come():
        if heard == "the keys last":
            page.wait_for_timeout(600)                     # that there is no SFTP is known by now
            while held:
                held.pop().fulfill(status=200, json=keys)
    page.route("**/users/*/ssh-keys*", answer)
    page.route("**/users/*/ssh-keys/*", answer)
    page.route("**/health", NO_SFTP)
    for how in ("a notice", "the tab"):                    # and once it is known that there is no SFTP
        page.click("#us-close")
        page.evaluate("(tab) => openUserSettingsModal(tab)", "sftp" if how == "a notice" else "profile")
        the_keys_come()
        page.click("#us-tab-sftp", timeout=10000)
        expect(page.locator("#us-keys-kept")).to_contain_text("so these keys sign nobody in")
        expect(page.locator("#us-page-sftp .ssh-key-item")).to_have_count(1)
        for gone in ("#us-sftp-access", "#us-ssh-form", "#us-sftp-save"):
            expect(page.locator(gone)).to_be_hidden()
    page.click("#us-page-sftp .ssh-key-delete-btn")
    page.click("#confirm-modal-confirm-btn")
    the_keys_come()
    expect(page.locator("#us-page-sftp")).to_contain_text("No SSH keys registered.", timeout=10000)
    page.click("#us-close")
    page.evaluate("() => openUserSettingsModal('profile')")
    the_keys_come()
    expect(page.locator("#us-tab-sftp")).to_be_hidden(timeout=10000)


def test_the_sftp_tab_is_whole_again_once_the_vault_runs_sftp(page: Page, opened):
    page.route("**/users/*/ssh-keys", lambda route: route.fulfill(status=200, json=[
        {"id": 71, "name": "old laptop", "fingerprint": "SHA256:abc"}]))
    page.route("**/health", NO_SFTP)
    page.click("#us-close")
    page.evaluate("() => openUserSettingsModal('sftp')")
    expect(page.locator("#us-keys-kept")).to_be_visible(timeout=10000)
    page.click("#us-close")
    page.unroute("**/health")
    page.route("**/health", lambda route: route.fulfill(status=200, json={"status": "healthy", "sftp": "external"}))
    page.evaluate("() => openUserSettingsModal('sftp')")
    for there in ("#us-sftp-access", "#us-ssh-form", "#us-sftp-save"):
        expect(page.locator(there)).to_be_visible(timeout=10000)
    expect(page.locator("#us-keys-kept")).to_be_hidden()


# --------------------------------------------------------------------------- a phone, upright and sideways

def test_on_a_phone_the_buttons_stay_where_they_are_while_the_window_waits(page: Page, opened):
    page.set_viewport_size({"width": 390, "height": 844})
    _send(page, opened, "details")
    places = "() => ['us-close', 'us-details-save'].map((id) => document.getElementById(id).getBoundingClientRect().y)"
    before = page.evaluate(places)
    page.click("#us-close")
    expect(page.locator("#us-saving")).to_contain_text("This window closes then.")
    assert page.evaluate(places) == before
    _release(page)


def test_a_phone_held_sideways_has_the_whole_screen(page: Page, opened):
    page.set_viewport_size({"width": 844, "height": 390})
    page.wait_for_function("(at) => { const r = document.querySelector(at).getBoundingClientRect(); "
                           "return r.x === 0 && r.y === 0 && r.width === innerWidth && r.height === innerHeight; }",
                           arg=f"{WINDOW} .us-window")             # once it has come in
    expect(page.locator("#us-details-save")).to_be_in_viewport(ratio=1)
    assert page.locator(f"{WINDOW} .modal-body").bounding_box()["height"] >= 230
