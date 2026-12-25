"""Where the keyboard is once a dialog, the bell's list or the account menu has closed, and what a dialog keeps.

  * a dialog gives the keyboard back to the button that opened it, also when its row was drawn again meanwhile (someone
    else changed it); where the row is gone, the keyboard is on its list and not lost on the page;
  * every entry of the account menu that opens a dialog gives it back to the menu's button;
  * Escape closes the bell's list and gives the keyboard to the bell; Dismiss moves it to the next notice's Dismiss, and
    after the last one to the bell;
  * "Still there?" closed with Escape over a form with a password in it leaves what was typed;
  * Tab never goes to a control that lies behind a dialog's buttons in a narrow or a low window (a page zoomed in).
"""
import re

import pytest
from playwright.sync_api import Browser, Page, expect

from conftest import BASE_URL, ApiClient, personal, unique

pytestmark = pytest.mark.ui

ACCOUNT, CONTACTS, CONFIRM = "#user-settings-modal", "#contacts-modal", "#confirm-modal"
# What has the keyboard: its id or its words, and the row it stands in.
AT = """() => { const a = document.activeElement; if (!a || a === document.body) return 'the page';
    const row = a.closest('[data-id]');
    return (a.id || a.getAttribute('aria-label') || a.textContent.trim()) + (row ? ' of ' + row.dataset.id : ''); }"""


@pytest.fixture
def people(admin):
    """people(role) -> an account, taken away after the test. Each may be asked by the others to be a contact: on a
    personal vault the suite makes them contacts as it makes them, and nobody is found there by a stranger until they
    choose it."""
    made = []

    def one(role="user"):
        person = admin.create_user(username=unique("kb"), role=role)
        if personal() and role == "user":
            api = _client(person)
            assert api.put("/account/privacy", json={"findable_by": "anyone"}).ok
            for other in made:
                assert api.delete(f"/contacts/{other['id']}").status_code in (200, 204)
        made.append(person)
        return person

    yield one
    for person in made:
        admin.delete_user(person["id"])


def _client(person) -> ApiClient:
    api = ApiClient(BASE_URL)
    api.login(person["_username"], person["_password"])
    return api


def _login(page: Page, person):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    page.fill("#username", person["_username"])
    page.fill("#password", person["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
    page.wait_for_load_state("networkidle")


def _on(page: Page, what: str):
    page.wait_for_function(f"(what) => ({AT})() === what", arg=what, timeout=5000)


def _open_from_the_account_menu(page: Page, entry: str):
    """With the keyboard alone."""
    page.focus("#profile-btn")
    page.keyboard.press("Enter")
    expect(page.locator(".profile-menu.active")).to_be_visible()
    page.focus(entry)
    page.keyboard.press("Enter")


# ------------------------------------------------------------------------------------------ the button of a row


def test_a_question_about_a_contact_gives_the_keyboard_back_though_the_list_was_drawn_again(page: Page, people):
    ada, bob, eve = people(), people(), people()
    a, b = _client(ada), _client(bob)
    assert b.post("/contacts/requests", json={"username": ada["_username"]}).ok
    asked = a.get("/contacts/requests").json()["incoming"][0]["id"]
    assert a.post(f"/contacts/requests/{asked}/accept").ok
    _login(page, ada)
    _open_from_the_account_menu(page, "#contacts-btn")
    remove = page.locator(f"{CONTACTS} .contact-row", has_text=bob["_username"]).get_by_role(
        "button", name="Remove")
    remove.focus()
    held = page.evaluate(AT)
    page.keyboard.press("Enter")
    expect(page.locator(f"{CONFIRM}.active")).to_be_visible()
    # Another person asks meanwhile, and the lists under the question are drawn again.
    assert _client(eve).post("/contacts/requests", json={"username": ada["_username"]}).ok
    expect(page.locator(f"{CONTACTS} .contact-row", has_text=eve["_username"])).to_be_attached(timeout=15000)
    page.keyboard.press("Escape")
    expect(page.locator(f"{CONFIRM}.active")).to_have_count(0)
    _on(page, held)


@pytest.fixture
def edited(page: Page, admin, people):
    """An administrator's Users page with Edit open on an account, by the keyboard: (that account, its Edit button)."""
    person = people()
    _login(page, people("admin"))
    page.click('.sidebar-item[data-section="users"]')
    page.fill("#users-search", person["_username"])
    row = page.locator(f'#users-list .exp-row[data-id="{person["id"]}"]')
    expect(row).to_be_visible(timeout=15000)
    expect(page.locator("#users-list .exp-row")).to_have_count(1, timeout=15000)     # the search has answered
    row.locator(".exp-toggle").click()
    edit = page.locator(f'#users-list .exp-detail[data-id="{person["id"]}"] .edit-user-btn')
    edit.press("Enter")
    expect(page.locator(".modal.active")).to_be_visible()
    edit.evaluate("(b) => { b.__before = true; }")
    return person, edit


def test_a_dialog_opened_from_a_row_gives_the_keyboard_to_that_button_of_the_row_drawn_anew(page: Page, admin, edited):
    person, edit = edited
    assert admin.patch(f"/users/{person['id']}", json={"full_name": "Changed Meanwhile"}).ok
    page.evaluate("() => Follow.notice('#users')")
    expect(page.locator("#users-list")).to_contain_text("Changed Meanwhile", timeout=15000)
    assert edit.evaluate("(b) => !b.__before"), "the row was not drawn anew, so nothing is being tested"
    page.keyboard.press("Escape")
    expect(page.locator(".modal.active")).to_have_count(0)
    expect(edit).to_be_focused()


def test_the_list_drawn_anew_before_the_dialog_is_there(page: Page, admin, edited):
    """Edit reads the account first, and the list is drawn again meanwhile: the keyboard was on nothing after it."""
    person, edit = edited
    page.keyboard.press("Escape")
    expect(edit).to_be_focused()
    held = []
    page.route(re.compile(rf"/users/{person['id']}$"), lambda route: held.append(route))
    page.keyboard.press("Enter")
    page.wait_for_function("() => document.activeElement.matches('.edit-user-btn')")
    for _ in range(50):
        if held:
            break
        page.wait_for_timeout(100)
    page.evaluate("() => renderUsersTable()")
    assert edit.evaluate("(b) => !b.__before && document.activeElement === document.body"), "nothing is being tested"
    held[0].continue_()
    expect(page.locator(".modal.active")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator(".modal.active")).to_have_count(0)
    expect(edit).to_be_focused()


def test_a_dialog_whose_row_is_gone_leaves_the_keyboard_on_the_list(page: Page, admin, people, edited):
    person, edit = edited
    page.evaluate("""(id) => { usersView.users = [{ ...usersView.users.find((u) => u.id === id), id: 'another',
        username: 'another' }]; renderUsersTable(); }""", person["id"])
    expect(edit).to_have_count(0)
    page.keyboard.press("Escape")
    expect(page.locator(".modal.active")).to_have_count(0)
    expect(page.locator("#users-list")).to_be_focused()


# ------------------------------------------------------------------------------------------ the account menu


@pytest.mark.parametrize("entry, dialog", [
    ("#encryption-key-btn", "#encryption-key-modal"), ("#settings-btn", ACCOUNT),
    ("#push-notices-btn", "#push-notices-modal"), ("#contacts-btn", CONTACTS)])
def test_what_the_account_menu_opens_takes_the_keyboard_and_gives_it_back(page: Page, people, entry, dialog):
    _login(page, people())
    expect(page.locator(entry)).to_have_js_property("hidden", False, timeout=15000)
    _open_from_the_account_menu(page, entry)
    expect(page.locator(f"{dialog}.active")).to_be_visible(timeout=10000)
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(600)                   # its answers have come, and it is drawn with them
    assert page.evaluate("(d) => document.querySelector(d).contains(document.activeElement)", dialog), (
        f"the keyboard is not in the dialog but on {page.evaluate(AT)}")
    page.keyboard.press("Escape")
    expect(page.locator(".modal.active")).to_have_count(0)
    _on(page, "profile-btn")
    expect(page.locator("#profile-btn")).to_have_attribute("aria-expanded", "false")


# ------------------------------------------------------------------------------------------ the bell


def _bell(page: Page):
    page.focus("#notif-btn")
    with page.expect_response(lambda r: "/notifications?limit=" in r.url):
        page.keyboard.press("Enter")
    expect(page.locator("#notif-dropdown")).to_be_visible()
    page.wait_for_function("() => !document.getElementById('notif-dropdown').getAnimations().length")


def test_escape_closes_the_bells_list_and_gives_the_keyboard_to_the_bell(page: Page, people):
    ada, bob = people(), people()
    assert _client(bob).post("/contacts/requests", json={"username": ada["_username"]}).ok
    _login(page, ada)
    bell = page.locator("#notif-btn")
    _bell(page)
    expect(bell).to_have_attribute("aria-expanded", "true")
    page.keyboard.press("Tab")                   # into the list
    assert page.evaluate("() => document.getElementById('notif-menu').contains(document.activeElement)")
    page.keyboard.press("Escape")
    expect(page.locator("#notif-menu.active")).to_have_count(0)
    expect(bell).to_have_attribute("aria-expanded", "false")
    expect(bell).to_be_focused()
    # Where the keyboard went on into the page, it stays there.
    _bell(page)
    page.focus("#profile-btn")
    page.keyboard.press("Escape")
    expect(page.locator("#notif-menu.active")).to_have_count(0)
    _on(page, "profile-btn")


def test_escape_closes_a_dialog_over_the_bells_list_and_not_the_list(page: Page, people):
    _login(page, people())
    _bell(page)
    page.evaluate("() => { showConfirm('Clear them all?', 'Clear'); }")
    expect(page.locator(f"{CONFIRM}.active")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator(f"{CONFIRM}.active")).to_have_count(0)
    expect(page.locator("#notif-menu.active")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator("#notif-menu.active")).to_have_count(0)


def test_dismiss_moves_the_keyboard_to_the_next_notice_and_from_the_last_one_to_the_bell(page: Page, people):
    ada = people()
    for _ in range(3):
        assert _client(people()).post("/contacts/requests", json={"username": ada["_username"]}).ok
    _login(page, ada)
    _bell(page)
    rows = page.locator("#notif-list .notif-item")
    expect(rows).to_have_count(3)
    first, second, third = [rows.nth(i).get_attribute("data-id") for i in range(3)]
    page.locator(f'#notif-list [data-id="{second}"] .notif-item-dismiss').focus()
    for left, now in ((2, f"Dismiss of {third}"), (1, f"Dismiss of {first}"), (0, "notif-btn")):
        page.keyboard.press("Enter")
        expect(rows).to_have_count(left)
        _on(page, now)
    expect(page.locator("#notif-menu.active")).to_be_visible()


# ------------------------------------------------------------------------------------------ what is typed


def test_still_there_closed_with_escape_leaves_the_password_typed_under_it(page: Page, people):
    _login(page, people())
    _open_from_the_account_menu(page, "#settings-btn")
    page.click("#us-tab-sign-in")
    page.click("#us-password-change")
    typed = {"#us-new-pw": "typed-a-while-ago-1", "#us-new-pw2": "typed-a-while-ago-1"}
    for field, value in typed.items():
        page.fill(field, value)
    page.evaluate("() => { Live.nobody(); SessionWatch.armAt(Date.now() + 40000); }")
    expect(page.locator("#session-expiry-modal.active")).to_be_visible(timeout=10000)
    page.keyboard.press("Escape")
    expect(page.locator("#session-expiry-modal.active")).to_have_count(0)
    expect(page.locator(f"{ACCOUNT}.active")).to_be_visible()
    assert {field: page.input_value(field) for field in typed} == typed
    # The form itself still keeps nothing once it has closed.
    page.evaluate("() => closeModal()")
    expect(page.locator(f"{ACCOUNT}.active")).to_have_count(0)
    assert [page.input_value(field) for field in typed] == ["", ""]


# ------------------------------------------------------------------------------------------ a dialog's buttons

# How much of the control that has the keyboard can be seen, of nine points on it (its words count for a box).
SEEN = """() => { const a = document.activeElement; if (!a || a === document.body) return null;
    const r = a.getBoundingClientRect(); let seen = 0;
    for (const x of [.1, .5, .9]) for (const y of [.1, .5, .9]) {
        const at = document.elementFromPoint(r.left + r.width * x, r.top + r.height * y);
        if (at && (a.contains(at) || at.contains(a) && !at.closest('.modal-footer')
            || Array.from(a.labels || []).some((l) => l.contains(at)))) seen += 1;
    }
    const foot = a.closest('.modal') && a.closest('.modal').querySelector('.modal-footer');
    return { what: a.id || a.getAttribute('aria-label') || a.textContent.trim().slice(0, 40), seen,
        behind: !!foot && !foot.contains(a) && r.bottom > foot.getBoundingClientRect().top + 1 }; }"""


@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("width, height", [(640, 400), (390, 844), (320, 640)])
def test_tab_never_goes_behind_a_dialogs_buttons(browser: Browser, people, skin, width, height):
    ada, bob = people(), people()
    assert _client(bob).post("/contacts/requests", json={"username": ada["_username"]}).ok
    context = browser.new_context(base_url=BASE_URL, viewport={"width": width, "height": height},
                                  reduced_motion="reduce")
    try:
        page = context.new_page()
        page.add_init_script(f"localStorage.setItem('ui', '{skin}');")
        _login(page, ada)
        for entry, dialog in (("#settings-btn", ACCOUNT), ("#contacts-btn", CONTACTS)):
            page.evaluate("(entry) => document.querySelector(entry).click()", entry)
            expect(page.locator(f"{dialog}.active")).to_be_visible(timeout=10000)
            if dialog == ACCOUNT:
                expect(page.locator("#us-phone")).to_be_enabled(timeout=10000)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(400)
            stops = []
            for _ in range(60):
                page.keyboard.press("Tab")
                page.wait_for_timeout(60)
                at = page.evaluate(SEEN)
                if stops and at["what"] == stops[0]["what"]:
                    break
                stops.append(at)
            assert len(stops) >= 4, stops
            hidden = [s for s in stops if s["seen"] <= 1 or s["behind"]]
            assert not hidden, f"{dialog} {width}x{height}: {hidden}"
            page.keyboard.press("Escape")
            expect(page.locator(f"{dialog}.active")).to_have_count(0)
    finally:
        context.close()


@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_a_field_half_behind_the_buttons_comes_into_sight_with_the_keyboard(browser: Browser, people, skin):
    """Safari does not scroll to a text field of which half can be seen, whatever room the page asks for."""
    context = browser.new_context(base_url=BASE_URL, viewport={"width": 640, "height": 300}, reduced_motion="reduce")
    try:
        page = context.new_page()
        page.add_init_script(f"localStorage.setItem('ui', '{skin}');")
        _login(page, people())
        page.evaluate("() => document.querySelector('#settings-btn').click()")
        expect(page.locator(f"{ACCOUNT}.active")).to_be_visible(timeout=10000)
        expect(page.locator("#us-phone")).to_be_enabled(timeout=10000)       # the person's details are read first
        # Scrolled just so far that the buttons cover the lower half of the field.
        measure = f"""() => {{ const d = document.querySelector('{ACCOUNT}');
            const field = d.querySelector('#us-phone').getBoundingClientRect();
            return [(field.top + field.bottom) / 2, field.bottom,
                d.querySelector('.modal-footer').getBoundingClientRect().top]; }}"""
        middle, _bottom, buttons = page.evaluate(measure)
        page.evaluate("""(by) => { let box = document.querySelector('#us-phone').parentElement;
            while (box.scrollHeight <= box.clientHeight || !/auto|scroll/.test(getComputedStyle(box).overflowY))
                box = box.parentElement;
            box.scrollTop += by; }""", middle - buttons)
        page.evaluate("() => document.querySelector('#us-full-name').focus({ preventScroll: true })")
        middle, bottom, buttons = page.evaluate(measure)
        assert abs(buttons - middle) <= 2 and bottom > buttons + 5, (middle, bottom, buttons)
        page.keyboard.press("Tab")
        expect(page.locator("#us-phone")).to_be_focused()
        page.wait_for_timeout(200)
        seen = page.evaluate(SEEN)
        assert seen["seen"] == 9 and not seen["behind"], seen
    finally:
        context.close()
