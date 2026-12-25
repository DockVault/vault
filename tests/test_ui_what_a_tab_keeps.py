"""What a tab still holds of a person when it is opened again.

A browser gives a tab that was closed and is opened again its store back, whoever is signed in by then. So what the page
keeps there (a vault's unlocked password, the place in the vault, the open chat) belongs to one sign-in, and a reload of
that sign-in alone finds it. A moment in which the vault is too busy to say what the account chose is not "never
remember a password". The page's own code, step by step: test_what_a_tab_keeps.py.
"""
import json

import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, unique
from test_ui_busy_once_costs_nothing import LATE, _refuse, _sign_in, _sign_in_here, wrong   # noqa: F401 -- a fixture

pytestmark = pytest.mark.ui

PASSWORD = "Vault-Pass-2026!"
QUESTION = ".modal.active input[type=password]"
STORE = "() => Object.fromEntries(Object.keys(sessionStorage).map((k) => [k, sessionStorage.getItem(k)]))"
ITS_OWN = {"dv_remembered", "dv_nav", "dockvault.chat.active"}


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
    page.wait_for_function("(p) => (sessionStorage.getItem('dv_remembered') || '').includes(p)", arg=PASSWORD,
                           timeout=15000)                                    # it is written once the vault stands open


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


@pytest.mark.parametrize("who", ["nobody", "somebody else"])
def test_a_tab_opened_again_after_a_sign_out_holds_nothing(page: Page, locked, wrong, who):    # noqa: F811
    _open(page, locked)
    held = page.evaluate(STORE)
    assert PASSWORD in json.dumps(held) and "dv_nav" in held
    _sign_out(page)
    if who == "somebody else":
        _sign_in_here(page, locked[1][1])
    # The tab closed before the sign-out, brought back: its store as it was, and the browser's own as it is now.
    again = page.context.new_page()
    # Once, as a browser does: a reload of the tab finds what the page left.
    again.add_init_script("""if (!window.name) { window.name = 'brought back';
        for (const [k, v] of Object.entries(%s)) sessionStorage.setItem(k, v); }""" % json.dumps(held))
    again.goto("/")
    expect(again.locator("#login-screen" if who == "nobody" else "#dashboard-screen")).to_be_visible(timeout=15000)
    again.wait_for_timeout(1500)
    left = again.evaluate(STORE)
    assert PASSWORD not in json.dumps(left) and locked[0]["id"] not in json.dumps(left), left
    if who == "somebody else":
        assert not again.locator("#vault-view-section.active").count()
        again.evaluate("(id) => { openVault(id); }", locked[0]["id"])
        expect(again.locator(QUESTION)).to_be_visible(timeout=15000)
    again.close()


@pytest.mark.parametrize("choice", ["off", "on"])
def test_a_busy_answer_about_the_choices_forgets_no_password(page: Page, locked, wrong, choice):          # noqa: F811
    """Mutation: the choice taken as "never" until it is known: caught."""
    _open(page, locked)
    client = ApiClient()
    client.login(locked[1][0]["_username"], locked[1][0]["_password"])
    said = client.put("/users/me/preferences", json={"never_remember_vault_password": choice})
    assert said.status_code == 200, said.text
    asked = _refuse(page, "/users/me/preferences", tell="6")
    page.reload()
    page.wait_for_function("() => state.undecidedVaults !== null", timeout=15000)
    assert PASSWORD in page.evaluate("() => sessionStorage.getItem('dv_remembered') || ''")
    if choice == "off":                       # under "never" the answer may come first, and the question is right then
        expect(page.get_by_text(locked[2]).first).to_be_visible(timeout=15000)
    page.wait_for_function("() => state.undecidedVaults === null", timeout=LATE)
    assert len(asked) >= 2
    kept = page.evaluate("() => sessionStorage.getItem('dv_remembered') || ''")
    assert (PASSWORD in kept) is (choice == "off"), "the late answer decides"
