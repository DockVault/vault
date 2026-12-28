"""UI: where a name opens the card with that person's details (static/js/person-card.js), in the app's own pages.

Every place marks its names one of two ways: a name of its own opens the card with a press, and a name that is part of
a row or a picker's line keeps that row's press and opens it on a rest of the pointer, or with Alt+Enter. The list of
places, checked one by one here: Users and the changes waiting for approval there, a department's members, a vault's
owner, its members and its Files, a share's recipients, temporary credentials, a note's sender and the people to send
one to, the picker that gives access to a vault, Activity, one event's details and who is online there, a chat's
heading, its people, who wrote a message and who invites to a group, a room's people, and contacts. The settings pages
that name an administrator are in tests/test_person_card_page.py.

What the card shows follows the settings under What people see about each other and the person's own Who can find me;
the whole rule is tests/test_person_card.py. Seen here is that a change of either reaches an open page's next card, that
what is changed on the page itself is on the next card at once, that a list drawn anew as the pointer rests on a name
leaves no card where no name is, that a person seen nowhere gives nothing away, and that a card reads in both interfaces
and both themes on a desktop and a phone. PERSON_CARD_SHOTS names a folder for screenshots, when set.
"""
import os
import re
import time

import pytest
from playwright.sync_api import Page, expect

from _account_change_helpers import make_independent
from _sf_helpers import confirm_with_the_password
from _users_ui import search_users
from conftest import ApiClient, BASE_URL, personal, unique
from test_ui_people_chips import _login, _skin_and_theme, world  # noqa: F401 -- a fixture

pytestmark = pytest.mark.ui

CARD = ".person-card"
SHOTS = os.environ.get("PERSON_CARD_SHOTS")
SEES = ("people_see_full_name", "people_see_email", "people_see_phone", "people_outside_see_details")


def _ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text)
    return r.json()


def _shot(page: Page, name: str):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.wait_for_timeout(400)
        page.screenshot(path=os.path.join(SHOTS, name + ".png"))


def set_what_people_see(admin, **values):
    """Change the settings of the card, and wait until every web process answers with them. An administrator of its own
    makes the changes: each needs a confirmation, and one account may ask for ten in five minutes."""
    account = admin.create_user(role="admin")
    try:
        client = ApiClient(BASE_URL)
        client.login(account["_username"], account["_password"])
        for key, value in values.items():
            step = _ok(client.post("/auth/second-factor/step-up", json={
                "action": "admin.people.write", "method": "password", "code": account["_password"]}))
            _ok(client.put(f"/settings/managed/{key}", json={"value": value},
                           headers={"X-Second-Factor": step["receipt"]}))
    finally:
        admin.delete_user(account["id"])
    time.sleep(6)                                      # each process reads a changed setting again within five seconds


@pytest.fixture
def details(admin, world):  # noqa: F811
    """The two people of ``world`` with a full name and a phone number, as they stand on the card."""
    a, b = world["a"], world["b"]
    _ok(world["ca"].patch("/users/me", json={"full_name": "Ada Lovelace", "phone": "+30 210 123 4567"}))
    _ok(world["cb"].patch("/users/me", json={"full_name": "Bob Noyce", "phone": "0044 20 7946 0018"}))
    return dict(world, names={a["id"]: "Ada Lovelace", b["id"]: "Bob Noyce"})


def _strangers(client, person):
    """``person`` is no contact of the one signed in as ``client``: on the personal profile the suite makes the people
    of a test contacts of each other."""
    if personal():
        _ok(client.delete(f"/contacts/{person['id']}"))


def _closed(page: Page):
    page.keyboard.press("Escape")
    expect(page.locator(CARD)).to_have_count(0)


def _presses(page: Page, name, full_name):
    """A name of its own: a press opens the card, Escape closes it, and the focus is back on the name."""
    expect(name).to_have_attribute("aria-haspopup", "dialog", timeout=15000)
    name.click()
    card = page.locator(CARD)
    expect(card.locator(".person-card-name")).to_have_text(full_name, timeout=10000)
    _closed(page)
    expect(name).to_be_focused()
    return card


def _rests(page: Page, name, full_name):
    """A name that is part of something: no press of its own, and the card opens on a rest of the pointer."""
    expect(name).to_have_attribute("data-card-ready", "1", timeout=15000)
    assert name.get_attribute("tabindex") is None
    page.mouse.move(3, 3)
    name.scroll_into_view_if_needed()
    box = name.bounding_box()
    page.mouse.move(box["x"] + 4, box["y"] + box["height"] / 2, steps=3)
    expect(page.locator(f"{CARD} .person-card-name")).to_have_text(full_name, timeout=10000)
    _closed(page)
    page.mouse.move(3, 3)


@pytest.fixture
def errors(page: Page):
    """What the page reports as an error. Not Safari's engine saying that a size changed while sizes were told of (the
    browser's own notice, at a layout that settles a frame later): that text alone."""
    quiet = "ResizeObserver loop completed with undelivered notifications."
    seen = []
    page.on("console", lambda m: seen.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: None if str(e) == quiet else seen.append(str(e)))
    return seen


def test_an_administrators_pages(page: Page, admin_creds, details):
    a, group = details["a"], details["group"]
    _login(page, admin_creds["username"], admin_creds["password"])
    page.click('.sidebar-item[data-section="users"]')
    search_users(page, details["token"], 2)
    row = page.locator(f'#users-list .exp-row[data-id="{a["id"]}"]')
    name = row.locator(".cell-user-name")
    _rests(page, name, "Ada Lovelace")
    # The row's own press opens the row, with the name under it too; Alt+Enter on its button opens the card.
    name.click()
    expect(row).to_have_class(re.compile(r"\bopen\b"))
    expect(page.locator(CARD)).to_have_count(0)
    toggle = page.locator(f'#users-list .exp-row[data-id="{a["id"]}"] .exp-toggle')
    toggle.focus()
    page.keyboard.press("Alt+Enter")
    card = page.locator(CARD)
    expect(card.locator('[data-field="phone"] .person-card-value')).to_have_text("+30 210 123 4567")
    expect(card.locator('[data-field="email"] .person-card-value')).to_have_text(a["email"])
    expect(card.locator(".person-card-tag", has_text="User")).to_have_count(1)
    _closed(page)
    expect(toggle).to_be_focused()

    page.click('.sidebar-item[data-section="groups"]')
    page.locator(f'.tree-node[data-group-id="{group["id"]}"]').click()
    member = page.locator(".member-list .member-row .cell-user-name", has_text=a["_username"])
    _presses(page, member, "Ada Lovelace")

    page.click('.sidebar-item[data-section="activity"]')
    event = page.locator("#activity-section tr.act-row", has=page.locator(".act-c-who .person-chip",
                                                                          has_text=a["_username"])).first
    expect(event).to_be_visible(timeout=20000)
    _rests(page, event.locator(".act-c-who .person-chip"), "Ada Lovelace")
    # The list stays one stop for Tab, and a press on a name is the row's: it opens the event, whose own name is one.
    assert page.locator("#activity-section .act-row [tabindex='0']").count() == 0
    expect(event).to_have_attribute("aria-keyshortcuts", "Alt+Enter")
    event.locator(".act-c-who .person-chip").click()
    _presses(page, page.locator("#act-detail .act-d-value[data-card-name]"), "Ada Lovelace")


def test_changes_waiting_for_approval_name_two_people(page: Page, admin, admin_creds, details):
    """Who it is for and who asked: what an administrator wants to know before they decide."""
    a = details["a"]
    account = admin.create_user(role="admin")
    try:
        make_independent(account["id"])
        asker = ApiClient(BASE_URL)
        asker.login(account["_username"], account["_password"])
        _ok(asker.patch(f"/users/{a['id']}", json={"email": f"{unique('first')}@example.com"}))
        held = asker.patch(f"/users/{a['id']}", json={"email": f"{unique('second')}@example.com"})
        assert held.status_code == 202, held.text
        _login(page, admin_creds["username"], admin_creds["password"])
        page.click('.sidebar-item[data-section="users"]')
        row = page.locator(f'[data-request-id="{held.json()["held_changes"][0]["request"]["id"]}"]')
        expect(row).to_be_visible(timeout=15000)
        _presses(page, row.locator(".credential-request-title [data-card-name]"), "Ada Lovelace")
        _presses(page, row.locator(".credential-request-meta [data-card-name]"), account["_username"])
    finally:
        admin.delete_user(account["id"])


def test_the_online_list_of_activity(page: Page, admin_creds, details):
    _login(page, admin_creds["username"], admin_creds["password"])
    page.click('.sidebar-item[data-section="activity"]')
    opener = page.locator('#activity-section button.act-now-row[data-fkey="now-online"]')
    expect(opener).to_be_visible(timeout=20000)
    opener.click()
    a = details["a"]
    name = page.locator(".act-pop-name [data-card-name]", has_text=a["_username"])
    expect(name).to_have_count(1, timeout=15000)
    _presses(page, name, "Ada Lovelace")
    expect(page.locator(".act-pop-list").first).to_be_visible()             # Escape closed the card alone
    # The list is drawn anew with what the vault says next, and the focus stays on the name. Mutations: the name without
    # its data-fkey, and the list not made ready (PersonCard.ready) before the focus is put back: both caught.
    expect(name).to_be_focused()
    name.evaluate("(node) => { node.dataset.earlier = '1'; }")
    expect(page.locator(".act-pop-name [data-earlier]")).to_have_count(0, timeout=25000)
    expect(name).to_be_focused()


def test_a_vault_its_files_its_members_and_what_was_shared(page: Page, details):
    a, b, vault = details["a"], details["b"], details["vault"]
    _login(page, a["_username"], a["_password"])
    page.click('.sidebar-item[data-section="vaults"]')
    page.click(f'.open-vault-btn[data-vault-id="{vault["id"]}"]')
    by = page.locator("#vault-files-table-body .file-modified-by .person-chip").first
    _presses(page, by, "Ada Lovelace")
    page.click('[data-vault-tab="permissions"]')
    member = page.locator("#permissions-table-body tr", has_text=b["_username"]).locator("td").first
    card = _presses(page, member.locator(".person-chip"), "Bob Noyce")
    # A member of the same vault, as the settings stand at first: the full name and the address, not the number. The
    # personal profile holds the address back too.
    member.locator(".person-chip").click()
    expect(card.locator('[data-field="email"]')).to_have_count(0 if personal() else 1)
    expect(card.locator('[data-field="phone"]')).to_have_count(0)
    assert "phone" not in card.inner_text().lower()
    _closed(page)
    page.click('.sidebar-item[data-section="shared"]')
    page.click('[data-shared-tab="by-me"]')
    share = page.locator(f'[data-share-id="{details["share"].get("share_id") or details["share"]["id"]}"]')
    share.locator("button", has_text="Recipients").click()
    _presses(page, share.locator(".share-claim-row .person-chip"), "Bob Noyce")


def test_a_vaults_owner_and_the_people_a_note_can_go_to(page: Page, details):
    a, b, vault = details["a"], details["b"], details["vault"]
    title = unique("note")
    assert details["cb"].post("/notes", json={"title": title, "body": "x"}).status_code in (200, 201)
    _login(page, b["_username"], b["_password"])
    page.evaluate("(id) => openVault(id)", vault["id"])
    page.click('[data-vault-tab="info"]')
    _presses(page, page.locator("#info-vault-owner [data-card-name]"), "Ada Lovelace")
    page.click('.sidebar-item[data-section="notes"]')
    page.locator("#notes-list .card", has_text=title).get_by_role("button", name="Share", exact=True).click()
    page.click("#note-share-internal")
    page.fill("#note-send-search", a["_username"])
    line = page.locator("#note-send-results .person-row", has_text=a["_username"])
    expect(line).to_be_visible(timeout=15000)
    _rests(page, line.locator("[data-card-name]"), "Ada Lovelace")
    line.locator("[data-card-name]").click()                             # the press chooses the person
    expect(page.locator("#note-send-chosen")).to_have_text(f"Sending to: {a['_username']}")
    expect(page.locator(CARD)).to_have_count(0)


def test_a_temporary_credentials_maker_is_the_rows(page: Page, details):
    a = details["a"]
    _login(page, a["_username"], a["_password"])
    page.click('.sidebar-item[data-section="temp-creds"]')
    row = page.locator(f'.cred-row[data-id="{details["cred"]["temp_username"]}"]')
    expect(row).to_be_visible(timeout=15000)
    _rests(page, row.locator(".person-chip"), "Ada Lovelace")
    row.locator(".person-chip").click()
    expect(row).to_have_class(re.compile(r"\bopen\b"))
    expect(page.locator(CARD)).to_have_count(0)


def test_the_picker_that_gives_access_keeps_its_press(page: Page, admin, details):
    a, vault = details["a"], details["vault"]
    other = admin.create_user(username=unique("cleo"), role="user")
    try:
        _login(page, a["_username"], a["_password"])
        page.click('.sidebar-item[data-section="vaults"]')
        page.click(f'.open-vault-btn[data-vault-id="{vault["id"]}"]')
        page.click('[data-vault-tab="permissions"]')
        page.click("#add-permission-btn")
        page.fill("#vault-grant-search", other["_username"])
        line = page.locator("#vault-grant-list .person-row", has_text=other["_username"])
        expect(line).to_be_visible(timeout=15000)
        name = line.locator(".person-row-name")
        _rests(page, name, other["_username"])
        name.click()
        tick = line.locator("input[type=checkbox]")
        expect(tick).to_be_checked()
        expect(page.locator(CARD)).to_have_count(0)
        # From the keyboard, on the tick box itself: the card opens inside the dialog, and Escape closes it alone.
        tick.focus()
        expect(tick).to_have_attribute("aria-keyshortcuts", "Alt+Enter")
        page.keyboard.press("Alt+Enter")
        expect(page.locator(f".modal.active {CARD}")).to_be_visible()
        # Something is ticked in this dialog: no chat is offered from the card, which would leave it behind.
        assert page.locator(f"{CARD} [data-action]").count() == 0
        _closed(page)
        expect(line).to_be_visible()
        expect(tick).to_be_focused()
        expect(tick).to_be_checked()
    finally:
        admin.delete_user(other["id"])


def test_a_note_received_names_its_sender(page: Page, details):
    b = details["b"]
    _login(page, b["_username"], b["_password"])
    page.click('.sidebar-item[data-section="notes"]')
    page.click('[data-notes-tab="received"]')
    name = page.locator(".note-sent-from .person-chip").first
    _rests(page, name, "Ada Lovelace")
    title = page.locator(".note-open-title").first
    title.focus()
    page.keyboard.press("Alt+Enter")
    expect(page.locator(f"{CARD} .person-card-name")).to_have_text("Ada Lovelace")
    _closed(page)
    name.click()                                                         # the card of the note opens the note
    opened = page.locator(".modal.active", has_text="Sent from")
    expect(opened).to_be_visible(timeout=10000)
    expect(page.locator(CARD)).to_have_count(0)
    _presses(page, opened.locator("[data-card-name]"), "Ada Lovelace")


def test_a_conversation_names_its_people(page: Page, admin, details, errors):
    a, b = details["a"], details["b"]
    third = admin.create_user(username=unique("cleo"), role="user")
    try:
        ca, cb = details["ca"], details["cb"]
        direct = _ok(ca.post("/chat/conversations", json={"people": [b["id"]]}))["conversation"]
        group = _ok(ca.post("/chat/conversations", json={"people": [b["id"], third["id"]], "title": "Launch"}))[
            "conversation"]
        _ok(cb.post(f"/chat/conversations/{group['id']}/messages", json={"text": "hello all"}))
        _login(page, a["_username"], a["_password"])
        page.click("#nav-chats")
        page.locator(f'.chat-item[data-conversation-id="{direct["id"]}"]').click()
        card = _presses(page, page.locator(".chat-head-title [data-card-name]"), "Bob Noyce")
        page.locator(f'.chat-item[data-conversation-id="{group["id"]}"]').click()
        expect(page.locator(".chat-head-title")).to_have_text("Launch")
        assert page.locator(".chat-head-title [data-card-name]").count() == 0, "a group is nobody"
        _presses(page, page.locator(".chat-sender", has_text=b["_username"]).first, "Bob Noyce")
        # The messages are one stop for Tab, with the arrow keys between them; Alt+Enter on one opens its sender's.
        assert page.locator(".chat-messages .chat-row [data-card-ready][tabindex='0']").count() == 0
        page.locator(".chat-row", has_text="hello all").focus()
        page.keyboard.press("Alt+Enter")
        expect(card.locator(".person-card-name")).to_have_text("Bob Noyce")
        _closed(page)
        page.locator(".chat-head-sub.is-link").click()
        listed = page.locator(".chat-member .person-chip", has_text=b["_username"])
        _presses(page, listed, "Bob Noyce")
        # Message, from the group: the conversation between the two opens.
        listed.click()
        card.locator('[data-action="message"]').click()
        expect(card).to_have_count(0)
        expect(page.locator(".chat-head-title")).to_have_text(b["_username"], timeout=10000)
        assert errors == []
    finally:
        admin.delete_user(third["id"])


def test_a_message_that_comes_as_the_pointer_rests_leaves_no_card_in_the_corner(page: Page, admin, details, errors):
    """A group chat draws all its messages anew with every one that comes: the name under the pointer is another one
    then. A card for the old one stood in the window's corner, over the menu's button."""
    a, b, ca, cb = details["a"], details["b"], details["ca"], details["cb"]
    third = admin.create_user(username=unique("cleo"), role="user")
    try:
        group = _ok(ca.post("/chat/conversations", json={"people": [b["id"], third["id"]], "title": "Launch"}))
        chat = f"/chat/conversations/{group['conversation']['id']}"
        cb.post(f"{chat}/accept", json={})                               # where a group asks first
        _ok(cb.post(f"{chat}/messages", json={"text": "The first one"}))
        # The pointer's rest is 350 ms, too short for a message sent from here to come in it for certain.
        page.add_init_script("""{ const real = window.setTimeout;
            window.setTimeout = (run, ms, ...more) => real(run, ms === 350 ? 4000 : ms, ...more); }""")
        _login(page, a["_username"], a["_password"])
        page.click("#nav-chats")
        page.locator(f'.chat-item[data-conversation-id="{group["conversation"]["id"]}"]').click()
        name = page.locator(".chat-sender", has_text=b["_username"]).last
        expect(name).to_have_attribute("data-card-ready", "1", timeout=15000)
        # The chat is drawn once more when what its opening asks for has come; the name is marked and measured after.
        page.wait_for_load_state("networkidle")
        page.wait_for_timeout(1000)
        box = name.evaluate("""(n) => { n.dataset.old = '1'; const r = n.getBoundingClientRect();
            return { x: r.x, y: r.y, width: r.width }; }""")
        assert box["width"] > 0, box
        page.mouse.move(600, 60)
        page.mouse.move(box["x"] + 6, box["y"] + 6, steps=3)
        page.wait_for_timeout(100)
        _ok(cb.post(f"{chat}/messages", json={"text": "One more"}))
        expect(page.locator(".chat-row", has_text="One more").first).to_be_visible(timeout=3500)
        expect(page.locator("[data-old]")).to_have_count(0)
        page.evaluate("""() => { window.cards = 0; new MutationObserver(() => {
            if (document.querySelector('.person-card')) window.cards += 1; })
            .observe(document.body, { childList: true, subtree: true }); }""")
        page.wait_for_timeout(5000)
        assert page.evaluate("() => window.cards") == 0
        # The name that stands there now opens its card as any does.
        page.locator(".chat-sender", has_text=b["_username"]).last.click()
        card = page.locator(CARD)
        expect(card.locator(".person-card-name")).to_have_text("Bob Noyce", timeout=10000)
        assert card.bounding_box()["x"] > 60, card.bounding_box()
        assert errors == []
    finally:
        admin.delete_user(third["id"])


def test_an_invitation_to_a_group_chat_names_who_asks(page: Page, admin, details, errors):
    a, b = details["a"], details["b"]
    third = admin.create_user(username=unique("cleo"), role="user")
    try:
        _ok(details["cb"].put("/account/privacy", json={"group_addable_by": "nobody"}))
        _ok(details["ca"].post("/chat/conversations", json={"people": [b["id"], third["id"]], "title": "Launch"}))
        _login(page, b["_username"], b["_password"])
        page.click("#nav-chats")
        asks = page.locator(".chat-invitation-by")
        expect(asks).to_have_text(f"{a['_username']} invites you to this group chat.", timeout=15000)
        _presses(page, asks.locator("[data-card-name]"), "Ada Lovelace")
        assert errors == []
    finally:
        admin.delete_user(third["id"])


@pytest.mark.skipif(personal(), reason="there are no rooms on the personal profile")
def test_a_rooms_people(page: Page, admin, details, errors):
    a, b = details["a"], details["b"]
    _ok(admin.post(f"/permissions/users/{a['id']}/grant", json={"endpoint_group": "ROOM_CREATE"}))
    room = _ok(details["ca"].post("/rooms", json={"name": "Quay"}))
    _ok(details["ca"].post(f"/rooms/{room['id']}/members", json={"user_id": b["id"], "role": "member"}))
    _login(page, a["_username"], a["_password"])
    page.click("#nav-rooms")
    page.locator(".rooms-card", has_text="Quay").click()
    page.locator(".rooms-tabs .tab-btn", has_text="People").click()
    row = page.locator(".rooms-people tr", has_text=b["_username"])
    _presses(page, row.locator("[data-card-name]"), "Bob Noyce")
    assert errors == []


def test_contacts_and_a_request_still_waiting(page: Page, admin, details):
    """A request sent says nothing of the person it was sent to, on the page or in a question to the server."""
    a, b = details["a"], details["b"]
    waiting = admin.create_user(username=unique("cleo"), role="user")
    try:
        ca, cb = details["ca"], details["cb"]
        _strangers(ca, b)
        _strangers(ca, waiting)
        for person in (b, waiting):                        # found by the exact name, whatever is chosen at first
            client = ApiClient(BASE_URL)
            client.login(person["_username"], person["_password"])
            _ok(client.put("/account/privacy", json={"findable_by": "anyone"}))
        assert ca.post("/contacts/requests", json={"username": b["_username"]}).status_code in (200, 201, 202)
        asked = _ok(cb.get("/contacts/requests"))["incoming"]
        assert cb.post(f"/contacts/requests/{asked[0]['id']}/accept").status_code in (200, 204)
        assert ca.post("/contacts/requests", json={"username": waiting["_username"]}).status_code in (200, 201, 202)
        _login(page, a["_username"], a["_password"])
        page.evaluate("() => AccountPages.openContacts()")
        box = page.locator("#contacts-modal")
        _presses(page, box.locator('[data-list="contacts"] .contact-name', has_text=b["_username"]), "Bob Noyce")
        questions = []
        page.on("request", lambda r: questions.append(r.url) if r.url.endswith("/card") else None)
        outgoing = box.locator('[data-list="outgoing"] .contact-name', has_text=waiting["_username"])
        card = _presses(page, outgoing, waiting["_username"])
        outgoing.click()
        expect(card.locator(".person-card-note")).to_have_text("There is nothing more to show.")
        assert questions == []
        expect(box).to_be_visible()
    finally:
        admin.delete_user(waiting["id"])


def test_what_an_administrator_changes_is_on_the_next_card(page: Page, admin, details):
    b = details["b"]
    account = admin.create_user(role="admin")                  # its own confirmations: one account may ask for ten
    try:
        _login(page, account["_username"], account["_password"])
        page.click('.sidebar-item[data-section="users"]')
        search_users(page, details["token"], 2)
        row = page.locator(f'#users-list .exp-row[data-id="{b["id"]}"]')
        _rests(page, row.locator(".cell-user-name"), "Bob Noyce")
        row.locator(".exp-toggle").click()
        page.locator(f'.edit-user-btn[data-user-id="{b["id"]}"]').click()
        page.fill("#edit-user-full-name", "Robert Noyce")
        page.locator("#edit-user-form button[type=submit]").click()
        page.wait_for_timeout(800)
        if page.locator("#stepup-modal.active").count():
            confirm_with_the_password(page, account["_username"], account["_password"])
        expect(page.locator("#edit-user-modal")).to_be_hidden(timeout=10000)
        expect(row.locator(".cell-user-name")).to_have_count(1, timeout=10000)
        _rests(page, row.locator(".cell-user-name"), "Robert Noyce")
    finally:
        admin.delete_user(account["id"])


def test_ones_own_change_is_on_the_next_card(page: Page, details):
    a, vault = details["a"], details["vault"]
    _login(page, a["_username"], a["_password"])
    page.evaluate("(id) => openVault(id)", vault["id"])
    page.click('[data-vault-tab="info"]')
    owner = page.locator("#info-vault-owner [data-card-name]")
    _presses(page, owner, "Ada Lovelace")
    page.evaluate("() => openUserSettingsModal()")
    expect(page.locator("#us-full-name")).to_be_enabled(timeout=10000)
    page.fill("#us-full-name", "Ada King")
    page.click("#us-details-save")
    expect(page.locator(".toast", has_text="Details saved").first).to_be_visible(timeout=10000)
    page.keyboard.press("Escape")
    expect(page.locator("#user-settings-modal")).to_be_hidden()
    _presses(page, owner, "Ada King")


def test_who_becomes_a_contact_shows_more_at_once(page: Page, admin, details):
    b = details["b"]
    asker = admin.create_user(username=unique("cleo"), role="user")
    client = ApiClient(BASE_URL)
    client.login(asker["_username"], asker["_password"])
    try:
        _strangers(details["cb"], asker)
        _ok(client.patch("/users/me", json={"full_name": "Cleo Asker"}))
        _ok(client.put("/account/privacy", json={"findable_by": "contacts"}))
        _ok(details["cb"].put("/account/privacy", json={"findable_by": "anyone"}))
        assert client.post("/contacts/requests", json={"username": b["_username"]}).status_code in (200, 201, 202)
        _login(page, b["_username"], b["_password"])
        page.evaluate("() => AccountPages.openContacts()")
        box = page.locator("#contacts-modal")

        def named(which):
            return box.locator(f'[data-list="{which}"] .contact-name', has_text=asker["_username"])

        _presses(page, named("incoming"), asker["_username"])
        box.get_by_role("button", name=re.compile("^Accept " + re.escape(asker["_username"]))).click()
        expect(named("contacts")).to_be_visible(timeout=10000)
        _presses(page, named("contacts"), "Cleo Asker")
    finally:
        admin.delete_user(asker["id"])


def test_a_changed_setting_and_a_persons_own_choice_reach_the_next_card(page: Page, admin, details):
    a, b, vault = details["a"], details["b"], details["vault"]
    if personal():
        pytest.skip("the personal profile holds these settings off")

    def shown():
        page.evaluate("() => PersonCard.reset()")                       # as an hour later: an answer is kept a minute
        page.locator("#permissions-table-body tr", has_text=b["_username"]).locator("td .person-chip").first.click()
        card = page.locator(CARD)
        expect(card).to_have_attribute("aria-busy", "false", timeout=10000)
        fields = card.locator(".person-card-line").evaluate_all("(all) => all.map((l) => l.dataset.field)")
        name = card.locator(".person-card-name").inner_text()
        _closed(page)
        return name, fields

    _login(page, a["_username"], a["_password"])
    page.click('.sidebar-item[data-section="vaults"]')
    page.click(f'.open-vault-btn[data-vault-id="{vault["id"]}"]')
    page.click('[data-vault-tab="permissions"]')
    try:
        assert shown() == ("Bob Noyce", ["email"])
        set_what_people_see(admin, people_see_phone=True)
        assert shown() == ("Bob Noyce", ["email", "phone"])
        set_what_people_see(admin, people_see_email=False, people_see_full_name=False)
        assert shown() == (b["_username"], ["phone"])
        set_what_people_see(admin, people_see_email=True, people_see_full_name=True)
        # Bob hides himself from everybody: his card is his username, whatever the switches say.
        _ok(details["cb"].put("/account/privacy", json={"findable_by": "nobody"}))
        assert shown() == (b["_username"], [])
    finally:
        set_what_people_see(admin, **{key: None for key in SEES})


@pytest.mark.parametrize("width,height", [(1280, 800), (375, 812)], ids=["1280", "375"])
@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("skin", ["v1", "v2"])
def test_a_card_reads_in_both_interfaces_and_themes_on_a_desktop_and_a_phone(page: Page, details, skin, theme, width,
                                                                             height):
    a, b, vault = details["a"], details["b"], details["vault"]
    page.set_viewport_size({"width": width, "height": height})
    _skin_and_theme(page, skin, theme)
    _login(page, a["_username"], a["_password"])
    page.evaluate("(id) => openVault(id)", vault["id"])
    page.locator('[data-vault-tab="permissions"]').click()
    chip = page.locator("#permissions-table-body tr", has_text=b["_username"]).locator("td .person-chip").first
    chip.click()
    card = page.locator(CARD)
    expect(card.locator(".person-card-name")).to_have_text("Bob Noyce", timeout=10000)
    box = card.bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= width and box["y"] >= 0 and box["y"] + box["height"] <= height
    # An edge of its own, or it runs into what lies under it in the dark theme.
    assert card.evaluate("(n) => getComputedStyle(n).borderTopWidth") == "1px"
    # Every word on it reads at AA against the card.
    worst = card.evaluate("""(card) => {
        const nums = (c) => c.match(/[\\d.]+/g).map(Number);
        const lum = (c) => { const [r, g, b] = nums(c).slice(0, 3).map((v) => { v /= 255;
            return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
            return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
        const behind = (n) => { for (let at = n; at; at = at.parentElement) {
            const c = getComputedStyle(at).backgroundColor, a = nums(c);
            if (a.length < 4 || a[3] === 1) return c; } return 'rgb(255, 255, 255)'; };
        // A button of the glass look is painted with a gradient: each of its colours counts.
        const grounds = (n) => { const drawn = getComputedStyle(n).backgroundImage.match(/rgb\\([^)]*\\)/g);
            return drawn || [behind(n)]; };
        let low = [99, ''];
        for (const n of card.querySelectorAll('.person-card-name, .person-card-username, .person-card-tag, '
                + '.person-card-label, .person-card-value, .btn')) {
            for (const ground of grounds(n)) {
                const [x, y] = [lum(getComputedStyle(n).color), lum(ground)].sort((p, q) => q - p);
                const ratio = (x + 0.05) / (y + 0.05);
                if (ratio < low[0]) low = [ratio, n.className, ground, getComputedStyle(n).color];
            }
        }
        return low;
    }""")
    assert worst[0] >= 4.5, worst
    _shot(page, f"card-{skin}-{theme}-{width}")


def test_a_person_seen_nowhere_gives_nothing_away_to_the_page(page: Page, admin, details):
    """A card forged for an account the viewer meets nowhere, and for an id nobody has: the same words."""
    stranger = admin.create_user(username=unique("cleo"), role="user")
    try:
        c = ApiClient(BASE_URL)
        c.login(stranger["_username"], stranger["_password"])
        _ok(c.patch("/users/me", json={"full_name": "Cleo Hidden", "phone": "+30 2310 000000"}))
        _ok(c.put("/account/privacy", json={"findable_by": "nobody"}))
        a = details["a"]
        _strangers(details["ca"], stranger)
        _login(page, a["_username"], a["_password"])
        said = []
        for who in (stranger["id"], "00000000-0000-4000-8000-000000000000"):
            page.evaluate("(id) => PersonCard.open({ id, username: 'someone' }, {})", who)
            expect(page.locator(f"{CARD} .person-card-note")).to_have_text("There is nothing more to show.",
                                                                          timeout=10000)
            said.append(page.locator(CARD).inner_text())
            _closed(page)
        assert said[0] == said[1] and "Cleo" not in said[0] and "2310" not in said[0]
    finally:
        admin.delete_user(stranger["id"])
