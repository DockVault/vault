"""UI: wherever somebody is looked for, the person is shown the same way: the photo, the name, and below it the full
name (static/js/people.js), at the same height, chosen with the same keys. One person with a photo and a full name is
looked for in every place of the app, by somebody who shares and by an administrator; whoever is chosen keeps the photo
on their chip. The search itself is tests/test_ui_people_search.py; adding somebody to a room is
tests/test_ui_rooms.py, and handing one over tests/test_ui_room_own_page.py. PEOPLE_SHOTS names a folder for
screenshots, when set.
"""
import os
import re

import pytest
from playwright.sync_api import Page, expect

from _settings_ui import open_settings, open_settings_page, show_advanced
from conftest import ApiClient, BASE_URL, personal, unique
from test_api_profile_photo import picture, send_photo
from test_ui_people_chips import _login

pytestmark = pytest.mark.ui

SHOTS = os.environ.get("PEOPLE_SHOTS")
FULL = "Nadia Petrova"


def _ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text)
    return r.json()


@pytest.fixture(scope="module")
def world(admin):
    """Ada, who owns a vault and a note, and Nadia, with a photo and a full name, whom everybody looks
    for; an administrator of the test's own, and a department."""
    sharing = admin.get("/settings").json().get("sharing_enabled")
    admin.put("/settings", json={"sharing_enabled": True})
    ada, nadia = (admin.create_user(username=unique(name), role="user") for name in ("ada", "nadia"))
    boss = admin.create_user(role="admin")
    mine, hers = ApiClient(BASE_URL), ApiClient(BASE_URL)
    mine.login(ada["_username"], ada["_password"])
    hers.login(nadia["_username"], nadia["_password"])
    _ok(hers.patch("/users/me", json={"full_name": FULL}))
    _ok(send_photo(hers, picture(40, 110, 160)))
    vault = mine.create_vault()
    _ok(mine.post("/notes", json={"title": "Tide tables", "body": "High water at six."}))
    group = admin.post("/groups", json={"name": unique("harbour")}).json()
    tag = _ok(admin.post("/share-tags", json={"name": unique("people"), "auto_enroll_new_users": True,
                                              "allowed_audiences": ["users"], "allow_custom": True}))
    yield {"ada": ada, "nadia": nadia, "boss": boss, "vault": vault, "group": group, "tag": tag}
    admin.delete(f"/share-tags/{tag['id']}")
    admin.delete(f"/groups/{group['id']}")
    mine.delete_vault(vault["id"])
    for who in (ada, nadia, boss):
        admin.delete_user(who["id"])
    admin.put("/settings", json={"sharing_enabled": bool(sharing)})


# --------------------------------------------------------------------------- how each place is opened

def _vault(page, world):
    page.evaluate("(id) => { openVault(id); }", world["vault"]["id"])
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=15000)


def _share(page, world):
    _vault(page, world)
    page.evaluate("() => { openCreateShareModal('vault', null, null); }")
    select = page.locator("#share-tag-select")
    expect(select.locator(f'option[value="{world["tag"]["id"]}"]')).to_have_count(1, timeout=10000)
    select.select_option(world["tag"]["id"])
    page.select_option("#share-audience-select", "users")


def _access(page, world):
    _vault(page, world)
    page.click('[data-vault-tab="permissions"]')
    page.click("#add-permission-btn")


def _note(page, world):
    page.click('.sidebar-item[data-section="notes"]')
    card = page.locator("#notes-section", has_text="Tide tables")
    expect(card).to_be_visible(timeout=10000)
    page.evaluate("() => openSendNote('00000000-0000-4000-8000-000000000001')")


def _group_chat(page, world):
    page.click("#nav-chats")
    page.locator("#chats-section").get_by_role("button", name="New group").first.click()


def _department(page, world):
    page.click('.sidebar-item[data-section="groups"]')
    page.locator(f'.tree-node[data-group-id="{world["group"]["id"]}"]').click()
    page.evaluate("(id) => openAddMembersModal(id)", world["group"]["id"])


def _share_tag(page, world):
    open_settings(page)
    open_settings_page(page, "sharing")
    show_advanced(page, "sharing")
    expect(page.locator("#save-all-settings-btn")).to_have_attribute("data-settings-ready", "true", timeout=10000)
    page.click("#share-tag-add-btn")
    expect(page.locator("#share-tag-editor")).to_be_visible()


def _email(page):
    open_settings(page)
    open_settings_page(page, "email")
    show_advanced(page, "email")


def _test_email(page, world):
    _email(page)
    page.locator('.email-action-row[data-action-key="account_welcome"] .ear-test').click()


def _email_to_people(page, world):
    _email(page)
    page.evaluate("() => openSendModal({ id: 'none', name: 'A notice' })")


def _activity(page, world):
    page.click('.sidebar-item[data-section="activity"]')
    expect(page.locator("#activity-section")).to_be_visible(timeout=10000)
    page.click("#act-filter-btn")


def _case(page, world):
    page.evaluate("() => { navigateToSection('compliance'); openNewCase({}); }")


def _auditor(page, world):
    page.evaluate("() => navigateToSection('compliance')")
    page.locator('#compliance-section .tab-btn[data-cmp-tab="auditors"]').click()
    page.locator(".cmp-propose").click()


# name: (who looks, how the place is opened, the field, the list, where the chosen person stands and whether as a chip
# with the photo; None: their name is the field's text, or a row with a tick)
PLACES = {
    "sharing with a person": ("ada", _share, "#share-user-search", "#share-user-results", "#share-user-chips"),
    "access to a vault": ("ada", _access, "#vault-grant-search", "#vault-grant-list", None),
    "sending a note": ("ada", _note, "#note-send-search", "#note-send-results", "#note-send-modal .person-picked"),
    "a new group chat": ("ada", _group_chat, "#chat-people-q", "#chat-people-q-found", ".modal.active .person-chosen"),
    "people of a department": ("boss", _department, "#add-members-search", "#add-members-list", None),
    "who may use a share tag": ("boss", _share_tag, "#share-tag-allow-user-search", "#share-tag-allow-user-results",
                                "#share-tag-allow-user-chips"),
    "who may not use a share tag": ("boss", _share_tag, "#share-tag-block-user-search",
                                    "#share-tag-block-user-results", "#share-tag-block-user-chips"),
    "a test email": ("boss", _test_email, "#et-test-search", "#et-test-results", "#et-test-selected"),
    "an email to people": ("boss", _email_to_people, "#et-send-users-search", "#et-send-users-search-found",
                           "#et-send-users .person-chosen"),
    "the activity of a person": ("boss", _activity, "#act-fp-user", "#act-fp-user-list", None),
    "a case about somebody": ("boss", _case, "#cmp-case-people", "#cmp-case-people-found",
                              ".modal.active .person-chosen"),
    "a new auditor": ("boss", _auditor, "#cmp-propose-who", "#cmp-propose-who-found", ".modal.active .person-chosen"),
}
# The log's own search gives names and photos, and no full name (tests/test_people_found.py).
WITHOUT_A_FULL_NAME = {"the activity of a person"}
NOT_ON_THE_PERSONAL_PROFILE = {"people of a department"}


@pytest.fixture
def errors(page: Page):
    seen = []

    def said(message):
        # Sharing asks for the departments, which only an administrator is told; the page goes on without them.
        url = (message.location or {}).get("url", "")
        if message.type == "error" and not ("403" in message.text and url.endswith("/groups")):
            seen.append(f"{message.text} {url}")
    page.on("console", said)
    # WebKit says so whenever a watched size changes again in the same frame; nothing went wrong
    page.on("pageerror", lambda e: None if "ResizeObserver loop" in str(e) else seen.append(str(e)))
    return seen


@pytest.mark.parametrize("place", list(PLACES))
def test_somebody_looked_for_is_shown_with_the_photo_and_chosen_with_the_keys(page: Page, world, errors, place):
    if personal() and place in NOT_ON_THE_PERSONAL_PROFILE:
        pytest.skip("there are no departments on the personal profile")
    who, opens, field, found, chosen = PLACES[place]
    nadia = world["nadia"]["_username"]
    _login(page, world[who]["_username"], world[who]["_password"])
    opens(page, world)
    box = page.locator(field)
    expect(box).to_be_visible(timeout=10000)
    box.fill(nadia)
    row = page.locator(f"{found} .person-row")
    expect(row).to_have_count(1, timeout=10000)
    expect(row.locator(".person-row-name")).to_have_text(nadia)
    expect(row.locator("img.person-photo")).to_have_count(1, timeout=10000)
    if place not in WITHOUT_A_FULL_NAME:
        expect(row.locator(".person-row-sub")).to_contain_text(FULL)
    assert row.bounding_box()["height"] >= 44
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.wait_for_timeout(400)
        page.screenshot(path=os.path.join(SHOTS, place.replace(" ", "-") + ".png"))
    # Down goes to the person, Enter chooses them.
    box.press("ArrowDown")
    page.keyboard.press("Enter")
    if chosen:
        chip = page.locator(chosen)
        expect(chip).to_contain_text(nadia)
        expect(chip.locator("img.person-photo")).to_have_count(1, timeout=10000)
    elif place == "the activity of a person":
        expect(page.locator("#act-chips")).to_contain_text(nadia)
    else:
        expect(row.locator("input")).to_be_checked()
    assert errors == []


def test_a_look_at_a_card_leaves_the_activity_filter_as_it_is(page: Page, world, errors):
    """Mutation: the text typed so far becomes the filter as soon as the card has the focus: caught."""
    nadia = world["nadia"]["_username"]
    _login(page, world["boss"]["_username"], world["boss"]["_password"])
    _activity(page, world)
    box, row = page.locator("#act-fp-user"), page.locator("#act-fp-user-list .person-row")
    box.fill(nadia[:-1])
    expect(row).to_have_count(1, timeout=10000)
    box.press("ArrowDown")
    box.press("Alt+Enter")
    card = page.locator(".person-card")
    expect(card).to_contain_text(FULL, timeout=10000)
    expect(card).to_be_focused()
    page.keyboard.press("Escape")
    expect(card).to_have_count(0)
    expect(box).to_be_focused()
    expect(row).to_have_count(1)
    expect(page.locator("#act-chips")).not_to_contain_text(nadia[:-1])
    page.keyboard.press("Enter")
    expect(page.locator("#act-chips")).to_contain_text(nadia)
    assert errors == []


def test_the_search_beside_the_chats_and_the_one_at_the_top_show_the_photo_and_the_full_name(page: Page, world,
                                                                                             errors):
    nadia = world["nadia"]["_username"]
    _login(page, world["ada"]["_username"], world["ada"]["_password"])
    page.click("#topsearch-input")
    page.keyboard.type(nadia)
    person = page.locator('#topsearch-results .topsearch-item[data-kind="person"]')
    expect(person).to_have_count(1, timeout=10000)
    expect(person.locator("img.person-photo")).to_have_count(1, timeout=10000)
    expect(person).to_contain_text(FULL)
    page.keyboard.press("Escape")
    page.click("#nav-chats")
    page.fill(".chat-search", nadia)
    found = page.locator(".chat-person", has_text=nadia)
    expect(found).to_have_count(1, timeout=10000)
    expect(found.locator("img.person-photo")).to_have_count(1, timeout=10000)
    expect(found).to_contain_text(FULL)
    assert errors == []


def test_a_full_name_that_says_contact_is_not_the_label_contact(page: Page, world, errors):
    """At the top a contact has the label "Contact", as on the card. Whoever only writes the word into their full name
    has the word in the name and no label. Mutation: the label written behind the name as text: no label is found."""
    nadia, wrote = world["nadia"]["_username"], f"{FULL} \u00b7 Contact"
    said = {"contact": False}

    def answer(route):
        got = route.fetch()
        body = got.json()
        for person in body.get("people") or []:
            person.update(full_name=wrote, contact=said["contact"])
        route.fulfill(response=got, json=body)

    _login(page, world["ada"]["_username"], world["ada"]["_password"])
    page.route(re.compile(r"/search\?"), answer)
    person = page.locator('#topsearch-results .topsearch-item[data-kind="person"]')
    page.click("#topsearch-input")
    page.keyboard.type(nadia)
    expect(person.locator("bdi")).to_have_text(wrote, timeout=10000)
    expect(person.locator(".person-card-tag")).to_have_count(0)
    said["contact"] = True
    page.fill("#topsearch-input", "")
    page.fill("#topsearch-input", nadia[:-1])
    expect(person.locator(".person-card-tag")).to_have_text("Contact", timeout=10000)
    assert errors == []


def test_a_contact_and_a_request_show_the_face(page: Page, admin, world, errors):
    """Whoever asks to be a contact is shown with the photo, and so is a contact; the person asked is a name alone."""
    cleo = admin.create_user(username=unique("cleo"), role="user")
    try:
        nadia, asks = ApiClient(BASE_URL), ApiClient(BASE_URL)
        nadia.login(world["nadia"]["_username"], world["nadia"]["_password"])
        asks.login(cleo["_username"], cleo["_password"])
        if personal():
            _ok(asks.delete(f"/contacts/{world['nadia']['id']}"))
        for client in (nadia, asks):
            _ok(client.put("/account/privacy", json={"findable_by": "anyone"}))
        assert nadia.post("/contacts/requests", json={"username": cleo["_username"]}).status_code in (200, 201, 202)
        _login(page, cleo["_username"], cleo["_password"])
        page.evaluate("() => AccountPages.openContacts()")
        modal = page.locator("#contacts-modal")
        asking = modal.locator('[data-list="incoming"] .contact-row', has_text=world["nadia"]["_username"])
        expect(asking.locator("img.person-photo")).to_have_count(1, timeout=10000)
        asking.get_by_role("button", name=re.compile("Accept")).click()
        contact = modal.locator('[data-list="contacts"] .contact-row', has_text=world["nadia"]["_username"])
        expect(contact.locator("img.person-photo")).to_have_count(1, timeout=10000)
        assert errors == []
    finally:
        admin.delete_user(cleo["id"])
