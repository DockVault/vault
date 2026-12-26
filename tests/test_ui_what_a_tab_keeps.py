"""What a tab still holds of a person when it is opened again.

A browser gives a tab that was closed and is opened again its store back, whoever is signed in by then. So what the page
keeps there (what a vault gave for its password, the place in the vault, the open chat) belongs to one sign-in, and a
reload of that sign-in alone finds it. A moment in which the vault is too busy to say what the account chose is not
"never remember a password". And the password itself is nowhere in the store. The page's own code, step by step:
test_what_a_tab_keeps.py.
"""
import json
import re

import pytest
from playwright.sync_api import Page, expect

from _account_window import open_account
from conftest import ApiClient, unique
from test_ui_busy_once_costs_nothing import LATE, _refuse, _sign_in, _sign_in_here, wrong   # noqa: F401 -- a fixture

pytestmark = pytest.mark.ui

PASSWORD = "Vault-Pass-2026!"
QUESTION = ".modal.active input[type=password]"
STORE = "() => Object.fromEntries(Object.keys(sessionStorage).map((k) => [k, sessionStorage.getItem(k)]))"
KEPT = "dv_vault_receipts"
ITS_OWN = {KEPT, "dv_nav", "dockvault.chat.active"}
RECEIPT = "dvv1."
HAS_ONE = f"() => (sessionStorage.getItem('{KEPT}') || '').includes('{RECEIPT}')"


@pytest.fixture
def locked(admin, request):
    """A vault with a password and one file, and two people who may read it."""
    vault = admin.create_vault(password=PASSWORD)
    request.addfinalizer(lambda: admin.delete_vault(vault["id"], vault_password=PASSWORD))
    people = []
    for _ in range(2):
        person = admin.create_user(role="user")
        request.addfinalizer(lambda i=person["id"]: admin.delete_user(i))
        given = admin.post(f"/vaults/{vault['id']}/permissions", json={"user_id": person["id"], "level": "read"},
                           headers={"X-Vault-Password": PASSWORD})
        assert given.status_code in (200, 201), given.text
        people.append(person)
    name = f"{unique('plan')}.txt"
    sent = admin.post(f"/vaults/{vault['id']}/files", files={"files": (name, b"the plan", "text/plain")},
                      headers={"X-Vault-Password": PASSWORD})
    assert sent.status_code in (200, 201), sent.text
    return vault, people, name


def _open(page: Page, locked):
    vault, people, name = locked
    _sign_in(page, people[0])
    page.evaluate("(id) => { openVault(id); }", vault["id"])
    page.fill(QUESTION, PASSWORD)
    page.press(QUESTION, "Enter")
    expect(page.get_by_text(name).first).to_be_visible(timeout=15000)
    page.wait_for_function(HAS_ONE, timeout=15000)
    assert PASSWORD not in json.dumps(page.evaluate(STORE))


def _sign_out(page: Page):
    with page.expect_navigation():                 # the page replaces itself: what is typed before that is lost
        page.evaluate("() => { logout(); }")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)


def test_a_reload_asks_for_nothing(page: Page, locked, wrong):                            # noqa: F811
    _open(page, locked)
    for _ in range(2):
        page.reload()
        expect(page.get_by_text(locked[2]).first).to_be_visible(timeout=15000)
        assert not page.locator(QUESTION).count()
    # Signed out: nothing of the person is left in the tab.
    _sign_out(page)
    assert not ITS_OWN & set(page.evaluate(STORE))


def _only_the_place(left, locked):
    """What waits for the same person: which vault was open. Ids alone, no name and no password."""
    assert set(left) <= {"dv_ended_as"}, left
    place = json.loads(left["dv_ended_as"])
    assert place["who"] == str(locked[1][0]["id"]) and place["place"]["nav"]["vaultId"] == locked[0]["id"]
    assert not [one for one in (locked[0]["name"], PASSWORD, RECEIPT) if one in json.dumps(left)]


@pytest.mark.parametrize("who", ["nobody", "somebody else"])
def test_a_tab_opened_again_after_a_sign_out_holds_nothing(page: Page, locked, wrong, who):    # noqa: F811
    _open(page, locked)
    held = page.evaluate(STORE)
    assert RECEIPT in held[KEPT] and "dv_nav" in held
    _sign_out(page)
    if who == "somebody else":
        _sign_in_here(page, locked[1][1])
    # The tab closed before the sign-out, brought back: its store as it was, and the browser's own as it is now.
    again = page.context.new_page()
    # Once, as a browser does: a reload of the tab finds what the page left. The name comes last: an empty page before
    # this one, which Firefox has, runs this too, and has no store.
    again.add_init_script("""if (!window.name) {
        for (const [k, v] of Object.entries(%s)) sessionStorage.setItem(k, v);
        window.name = 'brought back'; }""" % json.dumps(held))
    again.goto("/")
    expect(again.locator("#login-screen" if who == "nobody" else "#dashboard-screen")).to_be_visible(timeout=15000)
    again.wait_for_timeout(1500)
    left = again.evaluate(STORE)
    assert RECEIPT not in json.dumps(left), left
    if who == "nobody":
        _only_the_place(left, locked)
    else:
        assert locked[0]["id"] not in json.dumps(left), left
        assert not again.locator("#vault-view-section.active").count()
        again.evaluate("(id) => { openVault(id); }", locked[0]["id"])
        expect(again.locator(QUESTION)).to_be_visible(timeout=15000)
    again.close()


@pytest.mark.parametrize("path", ["/recording", "/l/not-there", "/p/not-there", "/u/not-there"])
def test_every_other_page_of_the_vault_sees_to_it_too(page: Page, locked, wrong, path):                    # noqa: F811
    """They have the same store. Mutations: the script taken out of the page, its listener: both caught."""
    _open(page, locked)
    held = page.evaluate(STORE)
    page.goto(path)
    assert page.evaluate("() => document.documentElement.hasAttribute('data-no-app')"), "not the page meant"
    assert page.evaluate(STORE) == held, "who looks at a link of their own loses nothing"
    other = page.context.new_page()
    other.goto("/")
    expect(other.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    _sign_out(other)
    page.wait_for_function(f"() => !sessionStorage.getItem('{KEPT}')", timeout=5000)
    _only_the_place(page.evaluate(STORE), locked)
    # Closed before that, and brought back on such a page.
    again = page.context.new_page()
    again.add_init_script("for (const [k, v] of Object.entries(%s)) sessionStorage.setItem(k, v);" % json.dumps(held))
    again.goto(path)
    _only_the_place(again.evaluate(STORE), locked)


def test_a_page_whose_first_file_does_not_come_takes_no_receipt_of_the_one_before(page: Page, locked,  # noqa: F811
                                                                                   wrong):
    """static/js/auth-boot.js stands in for it, and the pages that ask it for a field go on. Mutation: nothing emptied
    then: caught."""
    _open(page, locked)
    held = page.evaluate(STORE)
    assert KEPT in held
    first = re.compile(r"/static/js/tab-store\.js")
    page.context.route(first, lambda route: route.abort())
    page.reload()
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    assert KEPT not in page.evaluate(STORE)
    assert page.evaluate("(id) => VaultReceipts.stored(id)", locked[0]["id"]) is None
    kept = page.evaluate("""() => { const field = document.createElement('textarea'); document.body.append(field);
        DockVaultTab.notKept(field); return field.form && field.form.id; }""")
    assert kept == "not-kept"


def test_a_sign_out_the_vault_did_not_hear_of_leaves_nothing_that_opens_the_session(page: Page, locked, wrong):   # noqa: F811,E501
    """The cookie stays then, and opens the session only together with the session's id. The page says so and goes on
    trying. Mutation: the id kept in the note for the page that comes next: caught."""
    _open(page, locked)
    ask = """async (id) => (await fetch('/users/me', { cache: 'no-store',
        headers: { 'X-DV-Client': 'page', ...(id ? { 'X-DV-Session': id } : {}) } })).status"""
    sid = page.evaluate("() => sessionIdOf(authToken)")
    other = page.context.new_page()
    other.goto("/recording")
    assert [other.evaluate(ask, sid), other.evaluate(ask, None)] == [200, 401]
    gone = re.compile(r"/(auth/sign-out|health)$")
    page.context.route(gone, lambda route: route.abort())
    page.evaluate("() => { logout(SIGN_OUT_ASKED); }")
    line = page.locator("#login-owed")
    expect(line).to_be_visible(timeout=15000)
    expect(line).to_contain_text("could not be reached")
    left = page.evaluate("() => JSON.stringify([{ ...sessionStorage }, { ...localStorage }, window.name])")
    assert "dv_ended_as" in left and sid not in left and PASSWORD not in left and RECEIPT not in left
    assert page.evaluate("(id) => [VaultReceipts.stored(id), VaultReceipts.keyOf(id).value]", locked[0]["id"]) == [
        None, None]
    assert other.evaluate(ask, sid) == 200, "the vault did not hear of it"
    page.context.unroute(gone)
    page.evaluate("() => { window.dispatchEvent(new Event('online')); }")
    expect(line).to_be_hidden(timeout=15000)
    for _ in range(50):
        if other.evaluate(ask, sid) == 401:
            break
        other.wait_for_timeout(200)
    assert other.evaluate(ask, sid) == 401


@pytest.mark.parametrize("status", [429, 500, 502, None])
def test_never_is_obeyed_when_the_choices_do_not_come(page: Page, locked, wrong, status):                  # noqa: F811
    """Whatever the reason: the vault gives nothing to keep, and the page asks again what was chosen. Mutation: only a
    busy vault's answer taken so: caught."""
    client = ApiClient()
    client.login(locked[1][0]["_username"], locked[1][0]["_password"])
    said = client.put("/users/me/preferences", json={"never_remember_vault_password": "on"})
    assert said.status_code == 200, said.text
    asked = _refuse(page, "/users/me/preferences", status=status)
    _sign_in(page, locked[1][0])
    page.evaluate("() => { window._written = 0; const set = Storage.prototype.setItem;"
                  " Storage.prototype.setItem = function (k, v) {"
                  "     if (k === '%s') window._written += 1; return set.call(this, k, v); }; }" % KEPT)
    # Your account offers no choice over one it does not know. Mutation: the box left open: caught.
    open_account(page, "preferences")
    box, says = page.locator("#us-never-remember-pw"), page.locator("#us-never-remember-wait")
    if page.evaluate("() => state.rememberChoiceUnknown"):
        expect(box).to_be_disabled()
        expect(box).not_to_be_checked()
        expect(says).to_be_visible()
    else:
        assert status is None, "asked again at once"
    page.keyboard.press("Escape")
    page.evaluate("(id) => { openVault(id); }", locked[0]["id"])
    page.fill(QUESTION, PASSWORD)
    page.press(QUESTION, "Enter")
    expect(page.get_by_text(locked[2]).first).to_be_visible(timeout=15000)
    page.wait_for_function("() => !state.rememberChoiceUnknown && state.neverRememberVaultPassword", timeout=30000)
    assert len(asked) >= 2 and page.evaluate("() => window._written") == 0
    assert page.locator("#us-never-remember-pw").evaluate("(box) => [box.checked, box.disabled]") == [True, False]
    assert KEPT not in page.evaluate(STORE)


@pytest.mark.parametrize("choice", ["off", "on"])
def test_a_busy_answer_about_the_choices_forgets_nothing(page: Page, locked, wrong, choice):          # noqa: F811
    """Mutation: the choice taken as "never" until it is known: caught."""
    _open(page, locked)
    client = ApiClient()
    client.login(locked[1][0]["_username"], locked[1][0]["_password"])
    said = client.put("/users/me/preferences", json={"never_remember_vault_password": choice})
    assert said.status_code == 200, said.text
    # The welcome tour asks the same address: not refused while the old page is open, and twice, once for each.
    page.goto("about:blank")
    asked = _refuse(page, "/users/me/preferences", times=2, tell="6")
    page.goto("/")
    page.wait_for_function("() => state.rememberChoiceUnknown", timeout=15000)
    if choice == "off":                       # under "never" the vault itself says no, and the question is right then
        assert page.evaluate(HAS_ONE)
        expect(page.get_by_text(locked[2]).first).to_be_visible(timeout=15000)
    page.wait_for_function("() => !state.rememberChoiceUnknown", timeout=LATE)
    assert len(asked) >= 2
    assert page.evaluate(HAS_ONE) is (choice == "off"), "the late answer decides"
