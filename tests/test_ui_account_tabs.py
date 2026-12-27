"""Your account in tabs (static/js/account-window.js): Profile, Sign-in, SFTP and Preferences; what is typed on one
stays through a look at another, and is asked about once before the window closes; what is wrong is said under its field;
and every way in opens the tab it is about.

What the forms change on the server is tested beside each of them (test_ui_user_settings.py, test_ui_email_change.py,
test_ui_person_details.py, test_ui_ssh_key_provenance.py, test_ui_passkeys.py, test_ui_second_factor.py,
test_ui_sso_sign_in.py, test_ui_sftp_held_off.py); that What's new leads to its tabs, in test_ui_whats_new.py."""
import pytest
from playwright.sync_api import Page, expect

from _account_change_helpers import mail_sink
from _account_window import WINDOW, change_email_form, change_password_form, open_account, show_tab
from conftest import personal

pytestmark = pytest.mark.ui

TABS = ["Profile", "Sign-in", "SFTP", "Preferences"]
ASKS = "#confirm-modal.active"


@pytest.fixture
def person(admin):
    user = admin.create_user(role="user")
    yield user
    admin.delete_user(user["id"])


@pytest.fixture
def errors(page: Page):
    seen = []
    # WebKit reports a measuring that goes on in the next frame (the chat's, the rooms') as an error, which it is not.
    page.on("pageerror", lambda e: None if "ResizeObserver loop" in str(e) else seen.append(str(e)))
    return seen


def _sign_in(page: Page, user, at="/"):
    page.goto(at)
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _tab(page: Page, name):
    return page.locator("#us-tabs").get_by_role("tab", name=name)


def _tabs():
    """The tabs this vault has: a personal deployment runs no SFTP, so there is none for it."""
    return [name for name in TABS if name != "SFTP" or not personal()]


def _on(page: Page, name):
    """``name`` is the tab chosen, its page the one shown, and no other is either."""
    expect(_tab(page, name)).to_have_attribute("aria-selected", "true")
    expect(page.locator('#us-tabs [aria-selected="true"]')).to_have_count(1)
    expect(page.locator(".us-page:visible")).to_have_count(1)
    shown = page.locator(".us-page:visible")
    assert shown.get_attribute("role") == "tabpanel"
    assert shown.get_attribute("id") == _tab(page, name).get_attribute("aria-controls")
    assert shown.get_attribute("aria-labelledby") == _tab(page, name).get_attribute("id")


def _close(page: Page):
    page.click("#us-close")
    expect(page.locator(WINDOW)).to_be_hidden(timeout=5000)


def _dots(page: Page):
    return page.evaluate("() => [...document.querySelectorAll('.us-tab')].filter((t) => { const dot = "
                         "t.querySelector('.us-tab-dot'); return dot && !dot.hidden; }).map((t) => t.id.slice(7))")


# --------------------------------------------------------------------------- the tabs

def test_the_tabs_go_by_mouse_and_by_keys_and_are_one_stop(page: Page, person, errors):
    _sign_in(page, person)
    open_account(page)
    expect(page.locator(".us-tab:visible")).to_have_count(len(_tabs()))      # once the server said whether SFTP runs
    assert [t.strip() for t in page.locator(".us-tab").evaluate_all(
        "tabs => tabs.filter((t) => t.checkVisibility()).map((t) => t.firstChild.textContent)")] == _tabs()
    _on(page, "Profile")
    expect(_tab(page, "Profile")).to_be_focused()              # the window opens on its tabs, not on the X
    for key, name in (("ArrowRight", _tabs()[1]), ("ArrowRight", _tabs()[2]), ("End", "Preferences"),
                      ("ArrowRight", "Profile"), ("ArrowLeft", "Preferences"), ("Home", "Profile")):
        page.keyboard.press(key)
        _on(page, name)
        expect(_tab(page, name)).to_be_focused()
        expect(page.locator('.us-tab[tabindex="0"]')).to_have_count(1)
    page.keyboard.press("Tab")                                 # past the other tabs, into the page
    assert page.evaluate("() => document.getElementById('us-page-profile').contains(document.activeElement)")
    page.locator("#us-tab-sign-in").click()
    _on(page, "Sign-in")
    # The focus goes back to the button the menu hangs from.
    page.keyboard.press("Escape")
    expect(page.locator(WINDOW)).to_be_hidden()
    expect(page.locator("#profile-btn")).to_be_focused()
    assert errors == []


def test_the_tab_last_looked_at_is_kept_until_a_reload(page: Page, person):
    _sign_in(page, person)
    open_account(page, "preferences")
    _close(page)
    open_account(page)
    _on(page, "Preferences")
    _close(page)
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    open_account(page)
    _on(page, "Profile")


def test_each_tab_has_its_own_save_and_the_window_keeps_one_height(page: Page, person):
    _sign_in(page, person)
    open_account(page)
    heights, saves = set(), {}
    for name in [tab.lower() for tab in _tabs()]:
        show_tab(page, name)
        heights.add(round(page.locator(f"{WINDOW} .modal-content").bounding_box()["height"]))
        saves[name] = [i for i in ("us-details-save", "us-sftp-save") if page.locator(f"#{i}").is_visible()]
        expect(page.locator("#us-close")).to_be_visible()
    assert len(heights) == 1, heights
    expected = {"profile": ["us-details-save"], "sign-in": [], "sftp": ["us-sftp-save"], "preferences": []}
    assert saves == {name: expected[name] for name in saves}
    if personal():
        return
    # Save rests until there is something to save, and rests again when it is put back.
    save, access = page.locator("#us-sftp-save"), page.locator("#us-sftp-enabled")
    show_tab(page, "sftp")
    expect(save).to_be_disabled()
    access.click()
    expect(save).to_be_enabled()
    access.click()
    expect(save).to_be_disabled()


# --------------------------------------------------------------------------- what is typed and not saved

def test_what_is_typed_stays_and_is_asked_about_once_before_the_window_closes(page: Page, person, errors):
    _sign_in(page, person)
    open_account(page)
    expect(page.locator("#us-full-name")).to_be_enabled(timeout=10000)
    page.fill("#us-full-name", "Ada Lovelace")
    change_password_form(page)
    page.fill("#us-new-pw", "half a password")
    show_tab(page, "preferences")
    assert _dots(page) == ["profile", "sign-in"]
    assert "not saved" in page.locator("#us-tab-profile").text_content()
    show_tab(page, "profile")
    expect(page.locator("#us-full-name")).to_have_value("Ada Lovelace")

    # A press beside the window closes nothing and asks nothing.
    page.mouse.click(5, 5)
    page.wait_for_timeout(300)
    expect(page.locator(WINDOW)).to_be_visible()
    expect(page.locator(ASKS)).to_have_count(0)

    for leave in (lambda: page.click("#us-close"), lambda: page.click(f"{WINDOW} .modal-close"),
                  lambda: page.keyboard.press("Escape")):
        leave()
        expect(page.locator(ASKS)).to_be_visible()
        expect(page.locator("#confirm-modal")).to_contain_text(
            "What you changed under Profile and Sign-in is not saved yet.")
        page.keyboard.press("Escape")                          # no: back in the window, as it was
        expect(page.locator(ASKS)).to_have_count(0)
        expect(page.locator(WINDOW)).to_be_visible()
        expect(page.locator("#us-full-name")).to_have_value("Ada Lovelace")

    if not personal():
        show_tab(page, "sftp")
        page.fill("#us-ssh-name", "laptop")
    page.click("#us-close")
    expect(page.locator("#confirm-modal")).to_contain_text(
        f"under {'Profile and Sign-in' if personal() else 'Profile, Sign-in and SFTP'} is not saved yet.")
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator(WINDOW)).to_be_hidden()
    assert page.input_value("#us-new-pw") == ""                # no password stays in the page behind it
    open_account(page)
    assert _dots(page) == []
    expect(page.locator("#us-full-name")).to_be_enabled(timeout=10000)
    expect(page.locator("#us-full-name")).to_have_value("")
    show_tab(page, "sign-in")
    expect(page.locator("#us-password-form")).to_be_hidden()
    # Nothing typed: nothing asked.
    _close(page)
    assert errors == []


def test_a_password_typed_for_two_factor_or_a_key_counts_as_typed(page: Page, person):
    """Drawn by other scripts, and typed text all the same: the dot goes when they take their field away."""
    _sign_in(page, person)
    open_account(page, "sign-in")
    page.get_by_role("button", name="Set up two-factor").click()
    page.fill("#us-2fa-cur-pw", "half a password")
    assert _dots(page) == ["sign-in"]
    page.evaluate("() => renderAccount2FA()")
    page.wait_for_function("() => document.querySelector('#us-tab-sign-in .us-tab-dot').hidden", timeout=10000)
    if not personal():
        show_tab(page, "sftp")
        page.fill("#us-ssh-name", "laptop")
        assert _dots(page) == ["sftp"]
        page.fill("#us-ssh-name", "")
    _close(page)


def test_a_preference_acts_at_once_and_leaves_nothing_to_save(page: Page, person):
    _sign_in(page, person)
    open_account(page, "preferences")
    was = page.evaluate("() => document.documentElement.getAttribute('data-theme')")
    page.select_option("#us-theme", "light" if was == "dark" else "dark")
    page.wait_for_function("(was) => document.documentElement.getAttribute('data-theme') !== was", arg=was)
    page.locator("#us-never-remember-pw").click()
    assert _dots(page) == []
    page.mouse.click(5, 5)                                     # nothing typed: a press beside it closes it
    expect(page.locator(WINDOW)).to_be_hidden(timeout=5000)


def test_the_other_interface_asks_first_when_something_is_typed(page: Page, person):
    """It comes with a reload of the page, which would take the typed text with it."""
    _sign_in(page, person)
    was = page.evaluate("() => window.themeManager.currentUi")
    other = "v2" if was == "v1" else "v1"
    open_account(page)
    change_password_form(page)
    page.fill("#us-new-pw", "half a password")
    show_tab(page, "preferences")
    page.select_option("#us-skin", other)
    expect(page.locator(ASKS)).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator("#us-skin")).to_have_value(was)
    expect(page.locator("#us-new-pw")).to_have_value("half a password")
    assert page.evaluate("() => window.themeManager.currentUi") == was


# --------------------------------------------------------------------------- said at the field

def _wrong(page: Page, field, text):
    line = page.locator(f"#{field}-error")
    expect(line).to_be_visible(timeout=10000)
    expect(line).to_contain_text(text)
    box = page.locator(f"#{field}")
    expect(box).to_have_attribute("aria-invalid", "true")
    assert f"{field}-error" in box.get_attribute("aria-describedby").split()
    expect(box).to_be_focused()


def test_a_form_opens_with_its_buttons_in_sight(page: Page, person):
    page.set_viewport_size({"width": 375, "height": 740})
    _sign_in(page, person)
    page.evaluate("() => openUserSettingsModal()")
    change_email_form(page)
    expect(page.locator("#us-new-email")).to_be_focused()
    expect(page.locator("#us-email-cancel")).to_be_in_viewport(ratio=1)
    expect(page.locator("#us-new-email")).to_be_in_viewport(ratio=1)


def test_a_password_that_will_not_do_is_said_at_its_field(page: Page, person):
    _sign_in(page, person)
    open_account(page)
    change_password_form(page)
    expect(page.locator("#us-cur-pw")).to_be_focused()
    save = page.locator("#us-password-save")
    save.click()
    _wrong(page, "us-cur-pw", "Enter your current password.")
    page.fill("#us-cur-pw", "not my password 1!")
    expect(page.locator("#us-cur-pw-error")).to_be_hidden()    # gone as soon as something else is typed
    assert page.locator("#us-cur-pw").get_attribute("aria-invalid") is None
    page.fill("#us-new-pw", "NewModalPass1!")
    page.fill("#us-new-pw2", "NewModalPass2!")
    save.click()
    _wrong(page, "us-new-pw2", "The two new passwords are not the same.")
    page.fill("#us-new-pw2", "NewModalPass1!")
    save.click()
    _wrong(page, "us-cur-pw", "current password")              # the server's answer, at the field it is about
    page.fill("#us-cur-pw", person["_password"])
    page.fill("#us-new-pw", "short")
    page.fill("#us-new-pw2", "short")
    save.click()
    _wrong(page, "us-new-pw", "A password has at least 8 characters.")
    # What this vault's own rules say, at the same field.
    page.route("**/users/me", lambda route: route.fulfill(status=400, json={"detail": "Password must contain a digit."})
               if route.request.method == "PATCH" else route.continue_())
    page.fill("#us-new-pw", "NoDigitsHere!")
    page.fill("#us-new-pw2", "NoDigitsHere!")
    save.click()
    _wrong(page, "us-new-pw", "Password must contain a digit.")
    expect(page.locator("#us-error")).to_be_hidden()
    # Cancel puts the line back as it was, with the focus on its button.
    page.click("#us-password-cancel")
    expect(page.locator("#us-password-form")).to_be_hidden()
    expect(page.locator("#us-password-change")).to_be_focused()
    assert [page.input_value(f"#{i}") for i in ("us-cur-pw", "us-new-pw", "us-new-pw2")] == ["", "", ""]
    _close(page)


def test_an_address_and_a_key_that_will_not_do_are_said_at_their_fields(page: Page, person):
    _sign_in(page, person)
    open_account(page)
    change_email_form(page)
    page.fill("#us-new-email", "no address")
    page.click("#us-email-save")
    _wrong(page, "us-new-email", "This is not an email address.")
    page.fill("#us-new-email", "new@example.com")
    page.fill("#us-email-cur-pw", "not my password 1!")
    page.click("#us-email-save")
    _wrong(page, "us-email-cur-pw", "current password")
    page.click("#us-email-cancel")
    expect(page.locator("#us-email-change")).to_be_focused()
    if personal():
        return
    show_tab(page, "sftp")
    page.click("#us-ssh-add")
    _wrong(page, "us-ssh-name", "Give the key a name")
    page.fill("#us-ssh-name", "laptop")
    page.click("#us-ssh-add")
    _wrong(page, "us-ssh-public", "Paste the public key here.")


def test_no_connection_is_said_above_the_buttons_and_the_typed_text_stays(page: Page, person):
    _sign_in(page, person)
    open_account(page)
    change_password_form(page)
    page.route("**/users/me", lambda route: route.fulfill(status=503, json={"detail": "The vault is busy. Try again."})
               if route.request.method == "PATCH" else route.continue_())
    page.fill("#us-cur-pw", person["_password"])
    page.fill("#us-new-pw", "NewModalPass1!")
    page.fill("#us-new-pw2", "NewModalPass1!")
    page.click("#us-password-save")
    expect(page.locator("#us-password-error")).to_have_text("The vault is busy. Try again.", timeout=10000)
    expect(page.locator("#us-new-pw")).to_have_value("NewModalPass1!")
    expect(page.locator("#us-password-save")).to_be_focused()  # ready to be pressed again


# --------------------------------------------------------------------------- the address

def test_a_code_that_is_awaited_is_asked_for_again_after_the_window_was_closed(page: Page, admin, person):
    keys = ("email_change_requires_verification", "smtp_server", "from_email", "smtp_port")
    before = {k: v for k, v in admin.get("/settings").json().items() if k in keys}
    page.route("**/users/me/request-email-change", lambda route: route.fulfill(status=202, json={"message": "Sent."}))
    try:
        with mail_sink(admin):
            on = admin.put("/settings", json={"email_change_requires_verification": True})
            assert on.status_code == 200 or personal(), on.text
            _sign_in(page, person)
            open_account(page)
            change_email_form(page)
            page.fill("#us-new-email", "new@example.com")
            page.fill("#us-email-cur-pw", person["_password"])
            page.press("#us-email-cur-pw", "Enter")
            code = page.locator("#us-email-code")
            expect(code).to_be_focused(timeout=10000)
            expect(page.locator("#us-email-code-hint")).to_contain_text("new@example.com")
            expect(page.locator("#us-new-email")).to_be_hidden()
            _close(page)                                       # a code still on its way is nothing typed
            open_account(page)
            expect(code).to_be_visible()
            page.click("#us-email-confirm-btn")
            _wrong(page, "us-email-code", "Enter the verification code.")
            code.fill("000000000000")
            code.press("Enter")
            expect(page.locator("#us-email-code-error")).to_be_visible(timeout=10000)
            page.click("#us-email-cancel")                     # and Cancel ends the wait
            _close(page)
            open_account(page)
            expect(page.locator("#us-email-form")).to_be_hidden()
            expect(page.locator("#us-email-change")).to_be_visible()
    finally:
        admin.put("/settings", json=before)


def test_an_empty_address_removes_it(page: Page, admin, person):
    if admin.get("/settings").json().get("require_email"):
        pytest.skip("this vault asks every account for an address")
    _sign_in(page, person)
    open_account(page)
    change_email_form(page)
    page.fill("#us-email-cur-pw", person["_password"])
    page.click("#us-email-save")
    expect(page.locator("#us-email-display")).to_have_text("Not set", timeout=10000)
    assert admin.get(f"/users/{person['id']}").json()["email"] is None


def test_an_account_that_signs_in_only_through_its_provider_is_offered_no_password(page: Page, person):
    def me(route):
        if route.request.method != "GET":
            return route.continue_()
        answer = route.fetch()
        return route.fulfill(response=answer, json={**answer.json(), "sso_only": True})
    page.route("**/users/me", me)
    _sign_in(page, person)
    open_account(page)
    expect(page.locator("#us-email-kept")).to_be_visible(timeout=10000)
    expect(page.locator("#us-email-change")).to_be_hidden()
    show_tab(page, "sign-in")
    expect(page.locator("#us-password-says")).to_contain_text("no password here")
    expect(page.locator("#us-password-change")).to_be_hidden()


# --------------------------------------------------------------------------- the ways in

@pytest.mark.parametrize("address, tab", [("#profile", "Profile"), ("#profile/sign-in", "Sign-in"),
                                          ("#profile/sftp", "SFTP"), ("#profile/other", "Profile")])
def test_a_link_opens_the_tab_it_names(page: Page, person, address, tab):
    _sign_in(page, person, at="/" + address)
    expect(page.locator(WINDOW)).to_be_visible(timeout=15000)
    _on(page, tab if tab in _tabs() else "Profile")
    assert page.evaluate("location.hash") == ""                # once: a reload does not open it again


def test_a_notice_opens_the_tab_it_names_over_the_one_last_chosen(page: Page, person):
    _sign_in(page, person)
    open_account(page, "preferences")
    _close(page)
    for target, tab in (("#profile/sftp", "SFTP"), ("#profile/sign-in", "Sign-in"), ("#profile", "Profile"),
                        ("#profile/later", "Profile")):
        assert page.evaluate("(t) => openAppTarget(t)", target) is True
        _on(page, tab if tab in _tabs() else "Profile")
        _close(page)
    page.evaluate("(t) => openAppTarget(t)", "#profile2")      # not one of its addresses
    page.wait_for_timeout(300)
    expect(page.locator(WINDOW)).to_be_hidden()


def test_an_action_that_asks_for_two_factor_leads_to_where_it_is_set_up(page: Page, person):
    _sign_in(page, person)
    page.route("**/probe-step-up", lambda route: route.fulfill(status=403, json={
        "detail": {"second_factor_required": True, "action": "x", "reason": "enroll_required", "methods": []}}))
    page.evaluate("() => apiRequest('/probe-step-up').catch((e) => showError(e.message))")
    toast = page.locator(".toast", has_text="This asks for two-factor authentication.")
    toast.get_by_role("button", name="Set it up").click()
    expect(page.locator(WINDOW)).to_be_visible()
    _on(page, "Sign-in")
    expect(toast).to_have_count(0)


def test_no_sftp_tab_where_the_vault_runs_no_sftp(page: Page, person):
    page.route("**/health", lambda route: route.fulfill(status=200, json={"status": "healthy", "sftp": "disabled"}))
    _sign_in(page, person)
    # From the menu, the tab does not even show for a moment.
    with page.expect_response("**/health"):
        page.click("#profile-btn")
    page.wait_for_timeout(200)
    assert page.evaluate("() => { document.getElementById('settings-btn').click(); "
                         "return document.getElementById('us-tab-sftp').hidden; }")
    _close(page)
    page.evaluate("() => openUserSettingsModal('sftp')")
    expect(page.locator("#us-tab-sftp")).to_be_hidden(timeout=10000)
    _on(page, "Profile")
    page.locator("#us-tab-profile").focus()
    page.keyboard.press("ArrowLeft")
    _on(page, "Preferences")
    page.keyboard.press("ArrowLeft")                           # over the place where it is not
    _on(page, "Sign-in")


def test_a_link_to_the_sftp_tab_ends_on_the_profile_where_there_is_none(page: Page, person):
    """The window opens before the vault has said whether it runs SFTP."""
    page.route("**/health", lambda route: route.fulfill(status=200, json={"status": "healthy", "sftp": "disabled"}))
    _sign_in(page, person, at="/#profile/sftp")
    expect(page.locator(WINDOW)).to_be_visible(timeout=15000)
    expect(page.locator("#us-tab-sftp")).to_be_hidden(timeout=10000)
    _on(page, "Profile")


def test_nothing_of_one_person_waits_for_the_next(page: Page, admin, person):
    other = admin.create_user(role="user")
    try:
        _sign_in(page, person)
        open_account(page, "preferences")
        page.evaluate("() => { document.getElementById('us-cur-pw').value = 'typed'; AccountWindow.reset(); }")
        assert page.input_value("#us-cur-pw") == ""
        assert page.locator("#us-username").text_content() == ""
        page.evaluate("() => closeModal()")
        open_account(page)
        _on(page, "Profile")
    finally:
        admin.delete_user(other["id"])


# --------------------------------------------------------------------------- the photo, and a phone

def test_the_photo_is_changed_from_the_profile(page: Page, person):
    _sign_in(page, person)
    offered = page.wait_for_function("() => ProfilePhoto.mine()").json_value()["enabled"]     # the server's answer
    open_account(page)
    row = page.locator("#us-photo-row")
    if not offered:
        expect(row).to_be_hidden()
        return
    expect(row).to_contain_text("No photo yet")
    expect(page.locator("#us-photo-remove")).to_be_hidden()
    page.click("#us-photo-change")
    dialog = page.locator(".modal.active").last
    expect(dialog).not_to_have_id("user-settings-modal")
    page.keyboard.press("Escape")
    expect(page.locator(WINDOW)).to_be_visible()
    expect(page.locator("#us-photo-change")).to_be_focused()


@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_it_fits_the_narrowest_phone(page: Page, person, skin):
    page.set_viewport_size({"width": 320, "height": 568})
    page.add_init_script(f"localStorage.setItem('ui', '{skin}')")
    _sign_in(page, person)
    page.evaluate("() => openUserSettingsModal('profile')")
    page.wait_for_function("""() => {
        const window = document.getElementById('user-settings-modal');
        return [window, window.querySelector('.modal-content')]
            .every((e) => e.getAnimations().every((a) => a.playState === 'finished'));
    }""")                                                  # it rises into its place: measured before that, it is lower
    for name in [tab.lower() for tab in _tabs()]:
        show_tab(page, name)
        if name == "sign-in":
            page.click("#us-password-change")
        fit = page.evaluate("""() => {
            const box = document.querySelector('#user-settings-modal .modal-content').getBoundingClientRect();
            const body = document.querySelector('#user-settings-modal .modal-body');
            const row = document.getElementById('us-tabs');
            const tabs = [...row.querySelectorAll('.us-tab:not([hidden])')].map((t) => t.getBoundingClientRect());
            const close = document.getElementById('us-close').getBoundingClientRect();
            return {box: [box.left, box.top, box.width, box.height], body: body.scrollWidth - body.clientWidth,
                    tabs: row.scrollWidth - row.clientWidth, low: Math.min(...tabs.map((t) => t.height)),
                    last: Math.max(...tabs.map((t) => t.right)), close: close.bottom};
        }""")
        assert fit["box"] == [0, 0, 320, 568], (name, fit)     # the whole screen
        assert fit["body"] <= 0, (name, fit)                   # nothing wider than the page
        assert fit["tabs"] <= 0 and fit["last"] <= 320, (name, fit)      # every tab in sight
        assert fit["low"] >= 44 and fit["close"] <= 568, (name, fit)
