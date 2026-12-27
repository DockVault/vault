"""One busy answer (503 and when to come back) costs nobody a menu, and nobody the vault they are in.

What a sign-in asks once about the account (its rights, the chats, the rooms and more) decides what its menus hold. The
page shows what is there at once, and the entry whose question was answered busy comes by itself when the vault has
answered: without a reload, with an open menu left open and the focus where it was. Until then nobody is shown more
than somebody without it, and an answer to a session that has ended is not asked for.

A vault opened from inside another one, that could not be opened: the one before stays, whole, its name and its files
and its place in the menu together, and the page says so with a way to try again.
"""
# ruff: noqa: F811 -- the fixtures of the rooms' tests are taken by their names
import json
import re
import time
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, expect

from _account_menu import open_account_menu
from _chat_settings_live import put_chat_setting
from _ui_hand_over import SIGN_OUT_STANDS, replaced, sign_out_as
from conftest import personal, unique
from test_ui_rooms import _domain, _ok, only_rooms, people                         # noqa: F401 -- fixtures
from test_ui_sso_sign_in import kept_in

pytestmark = pytest.mark.ui

SENTENCE = "The vault is busy with this right now. Try again in a moment."
WAITS = "The vault is busy. This page opens as soon as it answers."
RIGHTS = "/permissions/users/[^/]+"
LATE = 25000         # the wait of an answer whose time the page has to guess is up to ten seconds


@pytest.fixture
def wrong(page: Page):
    """What the page threw. WebKit calls a question that a reload cut off refused by "access control checks"."""
    seen = []
    page.on("pageerror", kept_in(seen))
    yield seen
    threw = [one for one in seen if not one.endswith("due to access control checks.")]
    assert not threw, threw


def _refuse(page: Page, path, times=1, status=503, tell="1", body=None):
    """The first ``times`` questions for ``path`` are refused; the list it answers grows with every question. ``status``
    None: they get no answer."""
    asked = []

    def answer(route):
        if route.request.method != "GET":
            return route.fallback()
        asked.append(time.monotonic())
        if len(asked) > times:
            return route.fallback()
        if status is None:
            return route.abort()
        headers = {"Content-Type": "application/json", **({"Retry-After": tell} if status in (429, 503) else {})}
        said = body or ({"detail": SENTENCE, "reason": "busy"} if status == 503 else {"detail": "Not for you."})
        return route.fulfill(status=status, headers=headers, body=json.dumps(said))
    page.route(lambda url: re.fullmatch(path, urlparse(url).path) is not None, answer)
    return asked


def _sign_in(page: Page, user):
    page.goto("/")
    _sign_in_here(page, user)


def _sign_in_here(page: Page, user):
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _menu(page: Page):
    """The entries a person can see: of the side menu, of the account menu, and the search box. An entry that is not
    decided yet keeps an empty row in either menu, which nobody sees (static/js/side-menu.js, account-menu.js)."""
    return set(page.evaluate("""() => [
        ...[...document.querySelectorAll('#sidebar .sidebar-item[data-section]')]
            .filter((e) => getComputedStyle(e).display !== 'none' && getComputedStyle(e).visibility === 'visible')
            .map((e) => e.dataset.section),
        ...[...document.querySelectorAll('#profile-dropdown .profile-dropdown-item')]
            .filter((e) => !e.hidden && !e.hasAttribute('data-row') && getComputedStyle(e).display !== 'none')
            .map((e) => e.id),
        ...[...document.querySelectorAll('#topsearch')].filter((e) => !e.hidden).map(() => 'the search box')]"""))


def _whole_menu(page: Page, user):
    """What this person's menus hold when nothing is refused, once they stand still."""
    _sign_in(page, user)
    before, seen = None, _menu(page)
    end = time.monotonic() + 20
    # The tour's entry comes last: the tour asks for itself about a second after the sign-in.
    while time.monotonic() < end and (seen != before or not {"chats", "contacts-btn", "welcome-tour-btn"} <= seen):
        page.wait_for_timeout(700)
        before, seen = seen, _menu(page)
    with replaced(page):             # a sign-out loads the page again: what comes next is asked of the new one
        page.evaluate("() => logout()")
    expect(page.locator("#login-screen")).to_be_visible(timeout=15000)
    return seen


QUESTIONS = {
    RIGHTS: {"vaults"} if personal() else {"vaults", "temp-creds"},      # no temporary credentials there
    "/chat/config": {"chats", "the search box"},
    "/rooms/config": {"rooms"},
    "/calendar/config": {"calendar"},
    "/auth/session": {"contacts-btn"},
    "/account/photo": {"my-photo-btn"},
}


@pytest.mark.parametrize("path", list(QUESTIONS))
def test_a_question_answered_busy_once_brings_its_entries_with_the_answer(page: Page, people, wrong, path):
    _, user = people("ada")
    whole = _whole_menu(page, user)
    assert QUESTIONS[path] <= whole, whole
    asked = _refuse(page, path)
    _sign_in(page, user)
    # The page does not wait: its other entries are there, and what hangs on the answer is not shown.
    open_account_menu(page)
    focus = page.locator("#appearance-btn")
    focus.focus()
    missing = whole - _menu(page)
    assert QUESTIONS[path] <= missing, (path, missing)
    # It comes by itself, under an open menu, which stays open with the focus where it was.
    end = time.monotonic() + LATE / 1000
    while whole - _menu(page) and time.monotonic() < end:
        page.wait_for_timeout(200)
    assert _menu(page) == whole, (whole - _menu(page), _menu(page) - whole)
    assert len(asked) >= 2
    expect(page.locator(".profile-menu.active")).to_be_visible()
    expect(focus).to_be_focused()
    expect(page.locator("#dashboard-section")).to_be_visible()


# What a sign-in asks besides, which no entry of a menu hangs on alone.
OTHERS = ("/branding", "/users/me/preferences", "/zk-enabled", "/temp-passcode-policy", "/receiver-policy",
          "/privacy/recording/status", "/me/compliance-access")


def test_a_vault_busy_for_every_question_of_a_sign_in_costs_nothing_either(page: Page, people, wrong):
    client, user = people("ada")
    kept = client.put("/users/me/preferences", json={"never_remember_vault_password": "off"})
    assert kept.status_code == 200, kept.text
    whole = _whole_menu(page, user)
    questions = {path: _refuse(page, path) for path in (*QUESTIONS, *OTHERS)}
    _sign_in(page, user)
    # What the account's choices are is not known: the careful side of each holds until it is.
    assert page.evaluate("() => [state.rememberChoiceUnknown, state.notesHideText]") == [True, True]
    assert not (set().union(*QUESTIONS.values()) & _menu(page)), _menu(page)
    end = time.monotonic() + LATE / 1000 + 10
    while time.monotonic() < end and (_menu(page) != whole or min(map(len, questions.values())) < 2):
        page.wait_for_timeout(200)
    assert _menu(page) == whole, (whole - _menu(page), _menu(page) - whole)
    assert {path: len(asked) for path, asked in questions.items() if len(asked) < 2} == {}
    page.wait_for_function("() => !state.rememberChoiceUnknown && !state.neverRememberVaultPassword", timeout=LATE)
    expect(page.locator("#dashboard-section")).to_be_visible()


def test_the_tours_entry_comes_though_the_vault_was_busy_more_than_once(page: Page, people, wrong):
    """The tour asks for itself, a second after the sign-in, what the page has asked before."""
    _, user = people("ada")
    asked = _refuse(page, "/auth/session", times=4)
    _sign_in(page, user)
    end = time.monotonic() + 60
    while time.monotonic() < end and "welcome-tour-btn" not in _menu(page):
        page.wait_for_timeout(300)
    assert "welcome-tour-btn" in _menu(page), len(asked)
    assert len(asked) > 4


@pytest.mark.parametrize("section,path", [("chats", "/chat/config"), ("rooms", "/rooms/config")])
def test_a_page_that_waits_for_a_busy_vault_after_a_reload_says_so(page: Page, people, wrong, section, path):
    _, user = people("ada")
    _sign_in(page, user)
    page.click(f'.sidebar-item[data-section="{section}"]')
    there = page.locator(f"#{section}-section")
    expect(there).to_be_visible()
    _refuse(page, path, tell="4")
    page.wait_for_load_state("networkidle")       # WebKit throws for every question that a reload cuts off
    page.reload()
    expect(there).to_have_attribute("aria-busy", "true", timeout=15000)
    says = page.locator(".nav-waiting")
    expect(says).to_have_text(WAITS)
    expect(says).to_be_visible()
    assert says.bounding_box()["y"] < 300, "it is not at the top of the page"
    expect(there).to_be_visible(timeout=LATE)                          # it opens by itself
    expect(says).to_have_count(0)
    # Left for another page meanwhile: the sentence does not go with the person.
    page.unroute_all()
    _refuse(page, path, tell="4")
    page.wait_for_load_state("networkidle")
    page.reload()
    expect(says).to_have_text(WAITS, timeout=15000)
    page.click('.sidebar-item[data-section="dashboard"]')
    expect(page.locator("#dashboard-section")).to_be_visible()
    expect(says).to_have_count(0)


def test_a_dashboards_buttons_come_with_the_rights(page: Page, people, wrong):
    _, user = people("ada")
    _refuse(page, RIGHTS)
    _sign_in(page, user)
    button = page.locator("#qa-new-vault")
    assert not button.count()
    expect(button).to_be_visible(timeout=LATE)


@pytest.mark.parametrize("status", [403, 404])
def test_a_refusal_hides_the_entry_and_is_not_asked_again(page: Page, people, wrong, status):
    _, user = people("ada")
    asked = _refuse(page, "/rooms/config", times=99, status=status)
    _sign_in(page, user)
    expect(page.locator("#nav-chats")).to_be_visible(timeout=15000)
    page.wait_for_timeout(11000)
    expect(page.locator("#nav-rooms")).to_be_hidden()
    assert len(asked) == 1


@pytest.mark.parametrize("how", SIGN_OUT_STANDS)
def test_who_has_signed_out_is_not_asked_about_again(page: Page, people, wrong, how):
    """And the next person's menus are their own: with their rights not known, they hold nothing of the one before.
    While the sign-out itself is on its way, the page that wanted to ask again is still there."""
    _, ada = people("ada")
    _, bob = people("bob", role="external")
    asked = _refuse(page, "/rooms/config", times=1, tell="4")          # asked again after four to eight seconds
    _sign_in(page, ada)
    expect(page.locator('.sidebar-item[data-section="vaults"]')).to_be_visible(timeout=15000)
    held = sign_out_as(page, how)
    page.wait_for_timeout(11000)
    assert len(asked) == 1, "the vault was asked for somebody who has left"
    if held:
        with replaced(page):
            held.release()
    rights = _refuse(page, RIGHTS, times=99, tell="60")
    _sign_in_here(page, bob)
    expect(page.locator("#profile-btn")).to_be_visible()
    page.wait_for_timeout(1500)
    assert rights and not {"vaults", "temp-creds"} & _menu(page), _menu(page)
    assert page.evaluate("() => [hasPermission('VAULT_VIEW'), tempCredRights().create]") == [False, False]


# ---------------------------------------------------------------------------------- somebody from outside

@pytest.fixture
def guest(people, only_rooms):
    client, user = people("eve", role="external", domain=_domain())
    end = time.monotonic() + 15          # each web process reads a changed setting within its refresh interval
    while not _ok(client.get("/rooms/config")).get("guest_shell") and time.monotonic() < end:
        time.sleep(0.5)
    assert _ok(client.get("/rooms/config")).get("guest_shell"), "the rule did not reach the web process"
    return user


def test_a_guest_lands_in_rooms_and_is_shown_nothing_else_meanwhile(page: Page, guest, wrong):
    asked = _refuse(page, "/rooms/config", tell="1")
    _sign_in(page, guest)
    section = page.locator("#rooms-section")
    expect(section).to_have_attribute("aria-busy", "true", timeout=15000)      # empty, and waiting
    assert not {"dashboard", "notes", "shared", "uploadlinks", "vaults"} & _menu(page), _menu(page)
    expect(page.get_by_text(WAITS)).to_be_visible()
    expect(page.locator("#nav-rooms")).to_be_visible(timeout=LATE)
    expect(section).to_be_visible()
    expect(section).not_to_have_attribute("aria-busy", "true")
    expect(section.get_by_role("heading").first).to_be_visible()
    assert "dashboard" not in _menu(page) and len(asked) >= 2


def test_what_a_guest_opened_meanwhile_stays_open(page: Page, guest, wrong):
    _refuse(page, "/rooms/config")
    _sign_in(page, guest)
    expect(page.locator("#rooms-section")).to_have_attribute("aria-busy", "true", timeout=15000)
    open_account_menu(page)
    page.click("#settings-btn")
    window = page.locator(".modal.active")
    expect(window).to_be_visible(timeout=15000)
    name = window.get_attribute("id")
    expect(page.locator("#rooms-section")).not_to_have_attribute("aria-busy", "true", timeout=LATE)
    expect(page.locator(f"#{name}.active")).to_be_visible()


@pytest.fixture
def more_than_rooms(admin):
    """People from outside have the pages their rights open, as well as their rooms; put back afterwards."""
    key = "externals_only_through_rooms"
    body = _ok(admin.get("/settings/managed"))
    rows = body if isinstance(body, list) else body.get("settings", [])
    before = next(row.get("stored") for row in rows if row.get("key") == key)
    _ok(put_chat_setting(admin, key, False))
    yield
    put_chat_setting(admin, key, before)


@pytest.mark.parametrize("stays", [True, False], ids=["waiting there", "gone elsewhere"])
def test_who_has_more_than_rooms_is_back_on_the_dashboard(page: Page, people, more_than_rooms, wrong, stays):
    client, user = people("eve", role="external", domain=_domain())
    end = time.monotonic() + 15
    while _ok(client.get("/rooms/config")).get("guest_shell") and time.monotonic() < end:
        time.sleep(0.5)
    _refuse(page, "/rooms/config")
    _sign_in(page, user)
    expect(page.locator("#rooms-section")).to_have_attribute("aria-busy", "true", timeout=15000)
    if not stays:
        page.evaluate("() => { document.documentElement.removeAttribute('data-guest'); navigateToSection('notes'); }")
        expect(page.locator("#notes-section")).to_be_visible()
    expect(page.locator("#nav-rooms")).to_be_visible(timeout=LATE)
    expect(page.locator("#dashboard-section" if stays else "#notes-section")).to_be_visible()
    assert "dashboard" in _menu(page)


# ------------------------------------------------------------------------ a vault opened from inside another

@pytest.fixture
def two_vaults(people):
    client, user = people("ada")
    first = client.create_vault(name=unique("Papers"))
    second = client.create_vault(name=unique("Plans"))
    folder = client.post(f"/vaults/{first['id']}/folders", json={"name": "Letters"})
    folder.raise_for_status()
    for vault, name, where in ((first, "one.txt", folder.json()["folder"]["id"]), (second, "two.txt", None)):
        r = client.post(f"/vaults/{vault['id']}/files", files=[("files", (name, b"hello", "text/plain"))],
                        params={"folder_id": where} if where else {})
        assert r.status_code in (200, 201), (r.status_code, r.text)
    yield client, user, first, second
    for vault in (first, second):
        client.delete_vault(vault["id"])


HERE = """() => ({
    title: document.getElementById('vault-view-title').textContent,
    open: state.currentVault && state.currentVault.id, id: state.currentVaultId, folder: state.currentFolderId,
    kept: JSON.parse(sessionStorage.getItem('dv_nav')), from: vaultOriginSection(),
    files: state.currentFiles.map((f) => f.name), rows: document.querySelectorAll('#vault-files-table-body tr').length,
    path: document.getElementById('vault-breadcrumb').textContent.replace(/\\s+/g, ' ').trim(),
    tab: document.querySelector('[data-vault-tab].active').dataset.vaultTab,
    write: state.canWriteCurrentVault,
    watched: !!state.currentVault && state.listed.vaultId === state.currentVault.id })"""


def _inside(page: Page, user, vault):
    """The person is in ``vault``, in its folder Letters."""
    _sign_in(page, user)
    page.evaluate("(id) => openVault(id)", vault["id"])
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=15000)
    page.locator("#vault-files-table-body, #vault-files-grid").get_by_text("Letters", exact=True).first.click()
    expect(page.get_by_text("one.txt").first).to_be_visible(timeout=15000)
    here = page.evaluate(HERE)
    assert here["title"] == vault["name"] and here["open"] == vault["id"] and here["folder"], here
    return here


def _whole(page: Page, before, vault):
    """The vault from before is what the page shows, and all of it is that vault's."""
    assert page.evaluate(HERE) == before
    expect(page.locator("#vault-view-section")).to_be_visible()
    expect(page.get_by_text("one.txt").first).to_be_visible()
    page.click('[data-vault-tab="info"]')
    expect(page.locator("#info-vault-name")).to_have_text(vault["name"])
    page.click('[data-vault-tab="files"]')


QUESTION = "#confirm-modal"


def _break(page: Page, held):
    """The question held on its way (it is asked a moment after the name has changed) is answered with a fault."""
    end = time.monotonic() + 15
    while not held and time.monotonic() < end:
        page.wait_for_timeout(50)
    held[0].fulfill(status=500, headers={"Content-Type": "application/json"}, body='{"detail": "Something broke."}')


def test_name_and_rights_change_over_in_one_step(page: Page, people, two_vaults, wrong):
    """From one's own vault to one that may only be read: no moment has the one's name and the other's buttons."""
    _, user, first, _ = two_vaults
    other, _ = people("eve")
    read = other.create_vault(name=unique("Only to read"))
    try:
        given = other.post(f"/vaults/{read['id']}/permissions", json={"user_id": user["id"], "level": "read"})
        assert given.status_code in (200, 201), given.text
        _inside(page, user, first)
        page.evaluate("""() => {
            const title = document.getElementById('vault-view-title');
            const upload = document.getElementById('upload-file-btn');
            const look = () => [title.textContent, state.currentVault.name, state.canWriteCurrentVault,
                                getComputedStyle(upload).display !== 'none'].join(' | ');
            window.__seen = [look()];
            const note = () => { const now = look(); if (now !== window.__seen.at(-1)) window.__seen.push(now); };
            new MutationObserver(note).observe(document.body,
                { subtree: true, childList: true, characterData: true, attributes: true });
        }""")
        page.evaluate("(id) => openVault(id)", read["id"])
        expect(page.locator("#vault-files-tab").get_by_text("No files yet")).to_be_visible(timeout=15000)
        assert page.locator("#vault-files-tab .files-place-says:visible").count() == 0, "still being loaded, it says"
        assert page.evaluate("() => window.__seen") == [
            f"{first['name']} | {first['name']} | true | true", f"{read['name']} | {read['name']} | false | false"]
    finally:
        other.delete_vault(read["id"])


@pytest.mark.parametrize("step", ["", "/files"], ids=["its details", "its files"])
def test_a_vault_that_was_busy_leaves_the_open_one_whole_and_is_offered_again(page: Page, two_vaults, wrong, step):
    _, user, first, second = two_vaults
    before = _inside(page, user, first)
    _refuse(page, f"/vaults/{second['id']}{step}", times=5 if step else 1)
    page.evaluate("(id) => { openVault(id, { from: 'uploadlinks' }); }", second["id"])
    ask = page.locator(QUESTION)
    expect(ask).to_contain_text(f"“{second['name']}” could not be opened just now", timeout=30000)
    assert page.locator(".toast-error").count() == 0, "it was said twice"
    page.locator("#confirm-modal-cancel-btn").click()
    expect(ask).to_be_hidden()
    _whole(page, before, first)

    # Once more, and this time the person tries again.
    page.unroute_all()
    _refuse(page, f"/vaults/{second['id']}{step}", times=5 if step else 1)
    page.evaluate("(id) => { openVault(id, { from: 'uploadlinks' }); }", second["id"])
    expect(ask).to_be_visible(timeout=30000)
    expect(page.locator("#confirm-modal-confirm-btn")).to_have_text("Try again")
    page.locator("#confirm-modal-confirm-btn").click()
    expect(page.locator("#vault-view-title")).to_have_text(second["name"], timeout=15000)
    expect(page.get_by_text("two.txt").first).to_be_visible(timeout=15000)
    expect(page.get_by_text("one.txt")).to_have_count(0)
    now = page.evaluate(HERE)
    assert (now["open"], now["folder"], now["kept"]["vaultId"], now["from"]) == (second["id"], None, second["id"],
                                                                                 "uploadlinks"), now


def test_while_a_vault_is_being_opened_nothing_of_the_one_before_stands_under_its_name(page: Page, two_vaults, wrong):
    _, user, first, second = two_vaults
    before = _inside(page, user, first)
    page.click('[data-vault-tab="settings"]')
    expect(page.locator("#settings-vault-name")).to_have_text(first["name"])
    held = []
    page.route(lambda url: urlparse(url).path == f"/vaults/{second['id']}/files", lambda route: held.append(route))
    page.evaluate("(id) => { openVault(id); }", second["id"])
    expect(page.locator("#vault-view-title")).to_have_text(second["name"], timeout=15000)
    now = page.evaluate(HERE)
    assert (now["open"], now["id"], now["folder"], now["tab"], now["kept"]["vaultId"]) == (
        second["id"], second["id"], None, "files", second["id"]), now
    expect(page.get_by_text("one.txt")).to_have_count(0)
    expect(page.locator("#vault-files-tab")).to_contain_text("Loading files...")
    page.click('[data-vault-tab="info"]')
    expect(page.locator("#info-vault-name")).to_have_text(second["name"])
    # Refused after that: every part of the page is the first vault's again.
    _break(page, held)
    expect(page.locator("#vault-view-title")).to_have_text(first["name"], timeout=15000)
    _whole(page, {**before, "tab": "files"}, first)


def test_what_was_ticked_in_the_vault_before_does_not_stand_under_the_new_ones_name(page: Page, two_vaults, wrong):
    """Nor the folder it was in. Both are there again when the new one could not be opened."""
    _, user, first, second = two_vaults
    _inside(page, user, first)
    page.locator("#vault-files-table-body .file-check").first.check()
    bar, path = page.locator("#files-bulk-bar"), page.locator("#vault-breadcrumb")
    expect(bar).to_be_visible()
    before = page.evaluate(HERE)
    assert "Letters" in before["path"], before
    held = []
    page.route(lambda url: urlparse(url).path == f"/vaults/{second['id']}/files", lambda route: held.append(route))
    page.evaluate("(id) => { openVault(id); }", second["id"])
    expect(page.locator("#vault-view-title")).to_have_text(second["name"], timeout=15000)
    expect(page.locator("#vault-files-tab")).to_contain_text("Loading files...")
    expect(path).to_have_text("Root")
    expect(bar).to_be_hidden()
    assert page.evaluate("() => state.selectedFileIds.size") == 0
    _break(page, held)
    expect(page.locator("#vault-view-title")).to_have_text(first["name"], timeout=15000)
    assert page.evaluate(HERE) == before
    expect(bar).to_be_visible()
    expect(page.locator("#files-bulk-count")).to_have_text("1")
    expect(page.locator("#vault-files-table-body .file-check").first).to_be_checked()


def test_the_buttons_of_ones_own_vault_are_back_when_one_to_read_did_not_open(page: Page, people, two_vaults, wrong):
    _, user, first, _ = two_vaults
    other, _ = people("eve")
    read = other.create_vault(name=unique("Only to read"))
    try:
        given = other.post(f"/vaults/{read['id']}/permissions", json={"user_id": user["id"], "level": "read"})
        assert given.status_code in (200, 201), given.text
        before = _inside(page, user, first)
        shown = """() => [...document.querySelectorAll('#vault-view-section button, [data-vault-tab]')]
            .filter((e) => getComputedStyle(e).display !== 'none' && e.getClientRects().length)
            .map((e) => e.id || e.dataset.vaultTab || e.textContent.trim())"""
        own = page.evaluate(shown)
        assert "upload-file-btn" in own and "settings" in own, own
        held = []
        page.route(lambda url: urlparse(url).path == f"/vaults/{read['id']}/files", lambda route: held.append(route))
        page.evaluate("(id) => { openVault(id); }", read["id"])
        expect(page.locator("#vault-view-title")).to_have_text(read["name"], timeout=15000)
        assert not {"upload-file-btn", "settings"} & set(page.evaluate(shown))
        _break(page, held)
        expect(page.locator("#vault-view-title")).to_have_text(first["name"], timeout=15000)
        assert page.evaluate(shown) == own
        assert page.evaluate(HERE) == before
    finally:
        other.delete_vault(read["id"])


def test_a_passphrase_typed_late_opens_nothing_over_the_vault_opened_meanwhile(page: Page, two_vaults, wrong):
    client, user, first, second = two_vaults
    _inside(page, user, first)
    # The second one is told to be a zero-knowledge vault, and the question for the passphrase stands until answered.
    def answer(route):
        got = route.fetch()
        route.fulfill(response=got, json={**got.json(), "type": "zero_knowledge"})
    page.route(lambda url: urlparse(url).path == f"/vaults/{second['id']}", answer)
    page.evaluate("() => { window.zkEnsureUnlocked = () => new Promise((ok) => { window.__typed = ok; }); }")
    third = client.create_vault(name=unique("Third"))
    try:
        page.evaluate("(id) => { openVault(id); }", second["id"])
        page.wait_for_function("() => window.__typed", timeout=15000)
        assert page.evaluate(HERE)["open"] == first["id"]
        page.evaluate("(id) => openVault(id)", third["id"])
        expect(page.locator("#vault-view-title")).to_have_text(third["name"], timeout=15000)
        now = page.evaluate(HERE)
        page.evaluate("() => window.__typed()")
        page.wait_for_timeout(1500)
        assert page.evaluate(HERE) == now and now["open"] == third["id"]
    finally:
        client.delete_vault(third["id"])


@pytest.mark.parametrize("how", ["cancelled", "wrong"])
def test_a_vault_whose_password_is_not_given_leaves_the_open_one_whole(page: Page, two_vaults, wrong, how):
    client, user, first, _second = two_vaults
    locked = client.create_vault(name=unique("Locked"), password="A-right-Passw0rd!")
    try:
        before = _inside(page, user, first)
        page.evaluate("(id) => { openVault(id); }", locked["id"])
        field = page.locator(".modal.active input[type=password]")
        expect(field).to_be_visible(timeout=15000)
        assert page.evaluate(HERE) == before, "the page changed before the password was given"
        if how == "cancelled":
            page.keyboard.press("Escape")
        else:
            field.fill("not the password")
            field.press("Enter")
            expect(page.locator("#confirm-modal-problem")).to_be_visible(timeout=15000)      # it is asked again
            assert page.evaluate(HERE) == before
            page.keyboard.press("Escape")
        expect(page.locator(".modal.active")).to_have_count(0, timeout=15000)
        page.wait_for_timeout(1000)
        _whole(page, before, first)
    finally:
        client.delete_vault(locked["id"], "A-right-Passw0rd!")


@pytest.mark.parametrize("asked", ["its password", "its new password"])
def test_a_password_typed_for_one_vault_does_nothing_in_the_one_opened_meanwhile(page: Page, two_vaults, wrong, asked):
    client, user, first, second = two_vaults
    locked = client.create_vault(name=unique("Locked"), password="A-right-Passw0rd!")
    try:
        _inside(page, user, first)
        if asked == "its new password":
            page.evaluate("""(id) => { VaultReceipts.take(id, { open: 'the one before', open_seconds: 1800, hours: 12,
                stored: 'the one before', stored_seconds: 1800 }); }""", locked["id"])
        page.evaluate("(id) => { openVault(id); }", locked["id"])
        field = page.locator(".modal.active input[type=password]")
        expect(field).to_be_visible(timeout=15000)
        page.evaluate("(id) => { openVault(id); }", second["id"])
        expect(page.locator("#vault-view-title")).to_have_text(second["name"], timeout=15000)
        expect(page.get_by_text("two.txt").first).to_be_visible(timeout=15000)
        if field.count():                   # the question still stands there: answered late
            field.fill("A-right-Passw0rd!")
            field.press("Enter")
        page.wait_for_timeout(1500)
        now = page.evaluate(HERE)
        assert (now["title"], now["open"], now["id"], now["files"]) == (
            second["name"], second["id"], second["id"], ["two.txt"]), now
        assert page.evaluate("() => (state.vaultKey ? [state.vaultKey.vaultId, state.vaultKey.value] : null)") == [
            second["id"], None]
        assert page.locator(".toast").count() == 0
    finally:
        client.delete_vault(locked["id"], "A-right-Passw0rd!")


def test_a_shared_folder_of_a_vault_that_did_not_open_moves_nothing_in_the_open_one(page: Page, two_vaults, wrong):
    _, user, first, second = two_vaults
    before = _inside(page, user, first)
    _refuse(page, f"/vaults/{second['id']}")
    page.evaluate("([v, f]) => { openSharedItem(v, f); }", [second["id"], before["folder"]])
    expect(page.locator(QUESTION)).to_contain_text("could not be opened just now", timeout=15000)
    assert page.evaluate(HERE) == before
    # Trying again asks for the folder in it again, too.
    page.evaluate("""() => {
        const go = navigateToFolder;
        navigateToFolder = (f) => { window.__asked = f; return go(f); };
    }""")
    page.locator("#confirm-modal-confirm-btn").click()
    expect(page.locator("#vault-view-title")).to_have_text(second["name"], timeout=15000)
    page.wait_for_function("(f) => window.__asked === f", arg=before["folder"], timeout=15000)


def test_who_has_left_the_vault_meanwhile_stays_where_they_are(page: Page, two_vaults, wrong):
    _, user, first, second = two_vaults
    _inside(page, user, first)
    held = []
    page.route(lambda url: urlparse(url).path == f"/vaults/{second['id']}/files", lambda route: held.append(route))
    page.evaluate("(id) => { openVault(id); }", second["id"])
    expect(page.locator("#vault-view-title")).to_have_text(second["name"], timeout=15000)
    page.locator('.sidebar-item[data-section="notes"]').click()
    expect(page.locator("#notes-section")).to_be_visible()
    page.wait_for_timeout(500)
    try:
        held[0].fulfill(status=503, headers={"Retry-After": "1", "Content-Type": "application/json"},
                        body=json.dumps({"detail": SENTENCE, "reason": "busy"}))
    except Exception:  # noqa: BLE001 -- the page has given the question up
        pass
    page.wait_for_timeout(1500)
    expect(page.locator("#notes-section")).to_be_visible()
    expect(page.locator(QUESTION)).to_be_hidden()
    assert page.evaluate("() => state.currentVault") is None
