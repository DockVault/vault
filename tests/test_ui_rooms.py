"""UI: secure rooms (static/js/rooms.js, the channel view of static/js/chat.js).

  * the Rooms page lists a person's rooms; a room opens on its channels, the General channel shows its messages
    with the chat's own view, a message written there is sent and one from another member arrives live; a channel
    offers the room's files to attach (tests/test_ui_room_channel_files.py), and the Chats page does not list it;
  * an account from outside the vault sees nothing in the side menu but Rooms, lands there, and opens the room's
    files in the Files view; Back from them is the room again, never the vault list;
  * Back from a channel's files is that room and channel, with Rooms marked in the side menu meanwhile, and a refresh
    comes back to them;
  * an invitation's link opens its own page with no session: the address hidden but for a hint, the token taken
    out of the address bar, a wrong code refused in words;
  * the room's admin turning the second-factor rule on without having signed in with one is refused in words and
    the switch goes back;
  * marking someone from outside as an overseer, where the room lets in more than one company, says first what they
    will read and what they will not;
  * with the chat off, "Add someone from this vault" asks the room's own lookup, worded by the discovery rule;
  * nothing of this writes an error to the console (but the browser's own line for a refused request).
"""
import re
import time
import uuid
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, TimeoutError as PlaywrightTimeout, expect

from _chat_settings_live import put_chat_setting
from conftest import ApiClient, BASE_URL, personal, unique
from test_api_profile_photo import picture, send_photo
from test_ui_sso_sign_in import kept_in

pytestmark = pytest.mark.ui


def _login(page: Page, username: str, password: str):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", username)
    page.fill("#password", password)
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)


def _ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text)
    return r.json()


@pytest.fixture
def people(admin):
    made = []

    def make(first="ada", *, role="user", domain="example.com", may_make_rooms=True):
        name = unique(first)
        user = admin.create_user(username=name, role=role, email=f"{name}@{domain}")
        made.append(user["id"])
        if role == "user" and may_make_rooms:
            # Who makes rooms is an administrator's choice; by default, the people given the permission.
            r = admin.post(f"/permissions/users/{user['id']}/grant", json={"endpoint_group": "ROOM_CREATE"})
            assert r.status_code == 200, (r.status_code, r.text)
        c = ApiClient(BASE_URL)
        c.login(user["_username"], user["_password"])
        return c, user

    yield make
    for uid in made:
        try:
            admin.delete_user(uid)
        except Exception:  # noqa: BLE001 -- best-effort cleanup
            pass


@pytest.fixture
def errors(page: Page):
    seen = []
    page.on("console", lambda m: seen.append(m.text) if m.type == "error" else None)
    page.on("pageerror", kept_in(seen))
    return seen


def _domain():
    return f"{uuid.uuid4().hex[:10]}.example"


def _open_rooms(page: Page):
    expect(page.locator("#nav-rooms")).to_be_visible(timeout=10000)
    page.click("#nav-rooms")
    expect(page.locator("#rooms-section")).to_be_visible()


def test_a_room_opens_on_its_channel_and_messages_arrive_live(page: Page, people, errors):
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    room = _ok(ada.post("/rooms", json={"name": "Falcon deal"}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/members", json={"user_id": bob_u["id"], "role": "member"}))
    general = room["general_id"]
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Falcon deal").click()
    expect(page.locator(".rooms-room-name")).to_have_text("Falcon deal")
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("General")
    composer = page.locator("#rooms-section .chat-input")
    expect(composer).to_be_visible()
    # A channel's message takes the room's files (tests/test_ui_room_channel_files.py).
    expect(page.locator('#rooms-section .chat-tool[aria-label="Attach files"]')).to_be_visible()
    composer.fill("hello room")
    composer.press("Enter")
    expect(page.locator("#rooms-section .chat-text", has_text="hello room")).to_be_visible(timeout=10000)
    _ok(bob.post(f"/chat/conversations/{general}/messages", json={"text": "hello from bob"}))
    expect(page.locator("#rooms-section .chat-text", has_text="hello from bob")).to_be_visible(timeout=10000)
    # The Chats page lists conversations, not the rooms' channels.
    page.click("#nav-chats")
    expect(page.locator("#chats-section")).to_be_visible()
    expect(page.locator(f'.chat-item[data-conversation-id="{general}"]')).to_have_count(0)
    assert errors == []


@pytest.fixture
def only_rooms(admin):
    """People from outside reach the vault only through its rooms, as on a new deployment; put back afterwards."""
    key = "externals_only_through_rooms"
    body = _ok(admin.get("/settings/managed"))
    rows = body if isinstance(body, list) else body.get("settings", [])
    before = next(row.get("stored") for row in rows if row.get("key") == key)
    _ok(put_chat_setting(admin, key, True))
    yield
    put_chat_setting(admin, key, before)


def test_someone_from_outside_sees_only_their_rooms(page: Page, people, errors, only_rooms):
    ada, _ = people("ada")
    dom = _domain()
    eve, eve_u = people("eve", role="external", domain=dom)
    import time
    end = time.monotonic() + 15          # each web process reads a changed setting within its refresh interval
    while not _ok(eve.get("/rooms/config")).get("guest_shell") and time.monotonic() < end:
        time.sleep(0.5)
    assert _ok(eve.get("/rooms/config")).get("guest_shell"), "the rule did not reach the web process"
    room = _ok(ada.post("/rooms", json={"name": "Supplier room"}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
    _ok(ada.post(f"/rooms/{rid}/members", json={"user_id": eve_u["id"], "role": "member"}))
    vault = _ok(ada.post(f"/rooms/{rid}/channels/{room['general_id']}/vault", json={}))
    _login(page, eve_u["_username"], eve_u["_password"])
    expect(page.locator("#rooms-section")).to_be_visible(timeout=10000)
    # In the side menu, Rooms under Collaborate, the one heading over anything they have.
    labels = page.locator(".sidebar-nav:not(.sidebar-settings-nav) .nav-group-label")
    expect(labels.filter(has_text="Collaborate")).to_be_visible()
    expect(labels.filter(has_text="Storage")).to_be_hidden()
    rail = page.locator("nav.sidebar-nav:not(.sidebar-settings-nav)")
    assert rail.evaluate(
        "n => { const l = [...n.querySelectorAll('.nav-group-label')].find(e => e.textContent === 'Collaborate');"
        " let s = l.nextElementSibling; const run = [];"
        " while (s && !s.classList.contains('nav-group-label')) { run.push(s.dataset.section); s = s.nextElementSibling; }"
        " return run; }") == ["chats", "rooms", "calendar"]
    # Of these they are shown their rooms alone: people from outside have no calendar.
    visible = page.evaluate("""() => [...document.querySelectorAll('.sidebar-item[data-section]')]
        .filter((n) => getComputedStyle(n).display !== 'none').map((n) => n.dataset.section)""")
    assert visible == ["rooms"], visible
    page.locator(".rooms-card", has_text="Supplier room").click()
    expect(page.locator(".rooms-tabs .tab-btn", has_text="Invitations")).to_have_count(0)
    expect(page.locator(".rooms-tabs .tab-btn", has_text="Settings")).to_have_count(0)
    page.locator(".rooms-tabs .tab-btn", has_text="Files").click()
    card = page.locator(".rooms-card", has_text="Files of #General")      # the channel's vault, named for it
    expect(card).to_be_visible()
    # Back from the files is the room again, never the vault list, which is not a page of theirs: nothing asks for it.
    asked = []
    page.on("request", lambda r: asked.append(r.url) if urlparse(r.url).path == "/vaults" else None)
    card.locator("button", has_text="Open").click()
    # Opened, it is called what its card calls it, not by its stored name.
    expect(page.locator("#vault-view-title")).to_have_text("Files of #General", timeout=10000)
    assert vault["name"] != "Files of #General"
    expect(page.locator('.sidebar-item[data-section="rooms"]')).to_have_class(re.compile(r"\bactive\b"))
    page.click("#close-vault-btn")
    expect(page.locator("#rooms-section")).to_be_visible()
    expect(page.locator(".rooms-room-name")).to_have_text("Supplier room")
    expect(page.locator(".rooms-tabs .tab-btn.active")).to_have_text("Files")
    expect(page.locator("#vaults-section")).to_be_hidden()
    assert asked == []
    assert errors == []


def _channel(owner, rid, name, people=()):
    made = _ok(owner.post(f"/rooms/{rid}/channels", json={"name": name, "people": list(people)}))["channels"]
    return next(c["id"] for c in made if c["title"] == name)


def _channel_bar_button(page: Page, name: str):
    return page.locator(".rooms-channel-bar").get_by_role("button", name=name, exact=True)


def test_back_from_a_channels_files_is_the_room_and_channel_and_a_refresh_keeps_them(page: Page, people, errors):
    ada, ada_u = people("ada")
    room = _ok(ada.post("/rooms", json={"name": "Harbour deal"}))
    rid = room["id"]
    _channel(ada, rid, "Pricing")
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Harbour deal").click()
    page.locator(".rooms-channel-item", has_text="Pricing").click()
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("Pricing")
    _channel_bar_button(page, "Files").click()
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
    # While in the room's files the side menu says Rooms, and Back says where it goes no more than "Back".
    expect(page.locator('.sidebar-item[data-section="rooms"]')).to_have_class(re.compile(r"\bactive\b"))
    expect(page.locator('.sidebar-item[data-section="vaults"]')).not_to_have_class(re.compile(r"\bactive\b"))
    expect(page.locator("#close-vault-btn")).to_have_attribute("title", "Back")
    page.click("#close-vault-btn")
    expect(page.locator("#rooms-section")).to_be_visible()
    expect(page.locator(".rooms-room-name")).to_have_text("Harbour deal")
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("Pricing")
    # A refresh comes back to the room and the channel ...
    page.reload()
    expect(page.locator(".rooms-room-name")).to_have_text("Harbour deal", timeout=15000)
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("Pricing")
    # ... and so does Back after a refresh inside the channel's files.
    _channel_bar_button(page, "Files").click()
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
    expect(page.locator("#vault-view-title")).to_have_text("Files of #Pricing")
    page.reload()
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=15000)
    # Still under the room's name for it, not the stored one every channel's vault has.
    expect(page.locator("#vault-view-title")).to_have_text("Files of #Pricing", timeout=10000)
    page.click("#close-vault-btn")
    expect(page.locator(".rooms-room-name")).to_have_text("Harbour deal", timeout=10000)
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("Pricing")
    # Back to the list of rooms forgets it: a refresh then shows the list.
    page.locator(".rooms-room-head button", has_text="Rooms").click()
    expect(page.locator(".rooms-card", has_text="Harbour deal")).to_be_visible()
    page.reload()
    expect(page.locator(".rooms-card", has_text="Harbour deal")).to_be_visible(timeout=15000)
    expect(page.locator(".rooms-room-name")).to_have_count(0)
    assert errors == []


def test_a_refresh_while_the_room_is_being_read_still_comes_back_to_it(page: Page, people, errors):
    """The room is read again on Back from its files, and after a refresh. A refresh during either stops that
    request with no answer, which says nothing about the room: it is kept. A room the server says is not there is
    forgotten, and the list is shown."""
    ada, ada_u = people("ada")
    rid = _ok(ada.post("/rooms", json={"name": "Harbour deal"}))["id"]
    _channel(ada, rid, "Pricing")
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Harbour deal").click()
    page.locator(".rooms-channel-item", has_text="Pricing").click()
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("Pricing")
    _channel_bar_button(page, "Files").click()
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
    held = []
    hold = {"next": 1}

    def maybe_hold(route):
        if hold["next"]:
            hold["next"] -= 1
            held.append(route)                                         # never answered: the refresh stops it
        else:
            route.continue_()

    def wait_held(n):
        end = time.monotonic() + 15
        while len(held) < n:
            assert time.monotonic() < end, f"{len(held)} of {n} requests for the room were held"
            page.wait_for_timeout(50)

    page.route(re.compile(rf"/rooms/{rid}$"), maybe_hold)
    page.click("#close-vault-btn")                                     # Back reads the room again
    wait_held(1)
    hold["next"] = 1                                                   # and so does the page after the refresh
    page.reload()
    wait_held(2)
    page.reload()
    expect(page.locator(".rooms-room-name")).to_have_text("Harbour deal", timeout=15000)
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("Pricing")
    # With no answer while the room is on the page, it stays there, and the page says so.
    page.unroute_all()
    page.route(re.compile(rf"/rooms/{rid}$"), lambda route: route.abort())
    page.click("#nav-rooms")
    expect(page.locator(".toast").last).to_be_visible(timeout=10000)
    expect(page.locator(".rooms-room-name")).to_have_text("Harbour deal")
    page.unroute_all()
    errors.clear()                                                     # the stopped request's own line
    # Erased meanwhile: the server says so, and the room is forgotten.
    _ok(ada.post(f"/rooms/{rid}/close"))
    _ok(ada.delete(f"/rooms/{rid}"))
    page.reload()
    expect(page.get_by_role("button", name="New room").first).to_be_visible(timeout=15000)
    expect(page.locator(".rooms-room-name")).to_have_count(0)
    assert page.evaluate("() => sessionStorage.getItem('dv_room')") is None


def test_a_guest_views_a_read_only_rooms_file_and_is_offered_no_download(page: Page, people, errors):
    ada, _ = people("ada")
    dom = _domain()
    _eve, eve_u = people("eve", role="external", domain=dom)
    room = _ok(ada.post("/rooms", json={"name": "Data room"}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
    _ok(ada.post(f"/rooms/{rid}/members", json={"user_id": eve_u["id"], "role": "member"}))
    vault = _ok(ada.post(f"/rooms/{rid}/vaults", json={"name": "Term sheets"}))["vaults"][0]
    r = ada.post(f"/vaults/{vault['id']}/files", files=[("files", ("terms.txt", b"the price is 12", "text/plain"))])
    assert r.status_code in (200, 201), r.text
    _ok(ada.patch(f"/rooms/{rid}/vaults/{vault['id']}", json={"read_only": True}))
    _login(page, eve_u["_username"], eve_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Data room").click()
    page.locator(".rooms-tabs .tab-btn", has_text="Files").click()
    card = page.locator(".rooms-card", has_text="Term sheets")
    expect(card).to_contain_text("view in the browser, no downloads")
    card.locator("button", has_text="Open").click()
    expect(page.locator("#vault-view-title")).to_have_text("Term sheets", timeout=10000)
    # The header is drawn before the vault's access is known; its files only once it is. Ask after they are listed.
    expect(page.get_by_text("terms.txt", exact=True).first).to_be_visible(timeout=10000)
    assert page.evaluate("() => [vaultCapAllowed('file.download'), allowBulkSelect()]") == [False, False]
    page.get_by_text("terms.txt", exact=True).first.click()
    expect(page.locator("#file-preview-body")).to_contain_text("the price is 12", timeout=10000)
    expect(page.locator("#file-preview-download")).to_be_hidden()
    assert errors == []


def test_a_catch_up_asks_someone_with_only_rooms_for_no_chat_list(page: Page, people, errors, only_rooms):
    """Someone from outside who has only their rooms has no chat list. When the live connection opened or caught up,
    the list was asked for all the same: the server refused it, and the browser logged the refusal as an error."""
    ada, _ = people("ada")
    dom = _domain()
    _eve, eve_u = people("eve", role="external", domain=dom)
    room = _ok(ada.post("/rooms", json={"name": "Pier room"}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
    _ok(ada.post(f"/rooms/{rid}/members", json={"user_id": eve_u["id"], "role": "member"}))
    _login(page, eve_u["_username"], eve_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Pier room").click()
    expect(page.locator("#rooms-section .chat-input")).to_be_visible(timeout=10000)
    asked, refused = [], []
    page.on("request", lambda r: asked.append(r.url) if urlparse(r.url).path == "/chat/conversations" else None)
    page.on("response", lambda r: refused.append(r.url) if r.status == 403 else None)
    # Both ways the page catches up: the app's catch-up, and the live connection opening (asked 1.5 s later).
    page.evaluate("""() => {
        window.dispatchEvent(new CustomEvent('dockvault:catch-up'));
        window.dispatchEvent(new CustomEvent('dockvault:socket', { detail: { state: 'open' } }));
    }""")
    page.wait_for_timeout(2500)
    assert asked == []
    assert refused == []
    assert errors == []


def test_a_line_that_was_only_late_makes_the_page_ask_for_nothing(page: Page, people, errors):
    """The live connection says how it opened: anew, and the chats, the rooms and the calls ask for what they may have
    missed, after the moment it names, so that the pages of a server that stood still do not all ask at once; or as
    the line there was, which missed nothing. Mutations: a line that was only late asked after like any other, and the
    moment it names not waited for (the listeners of chat.js, rooms.js, calls.js and group_calls.js): each caught."""
    ada, bob, bob_u, room = _pair(people, "Yarrow")
    _signed_in_and_listening(page, bob_u)
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Yarrow").click()
    expect(page.locator("#rooms-section .chat-input")).to_be_visible(timeout=10000)
    page.wait_for_timeout(2500)
    asked = []
    page.on("request", lambda r: asked.append(urlparse(r.url).path) if r.method == "GET" else None)

    def opened(wait, **more):
        asked.clear()
        # Both read the settings of calls again only when those they have are not just read, and one answer does for both.
        page.evaluate("""(more) => {
            Calls._state.config = GroupCalls._state.config = null;
            window.dispatchEvent(new CustomEvent('dockvault:socket', { detail: { state: 'open', ...more } }));
        }""", more)
        page.wait_for_timeout(wait)
        return sorted(path for path in asked if path.startswith(("/chat/", "/rooms/")))
    have = "() => [!!Calls._state.config, !!GroupCalls._state.config]"
    after = opened(3000)
    assert after.count("/chat/calls/config") == 1 and page.evaluate(have) == [True, True], after
    assert {"/chat/conversations", "/rooms/unread"} <= set(after), after
    assert opened(3500, kept=True) == [] and page.evaluate(have) == [False, False]
    assert opened(3200, spread=2500) == [] and page.evaluate(have) == [False, False]
    page.wait_for_timeout(2000)
    assert asked.count("/chat/calls/config") == 1 and page.evaluate(have) == [True, True]
    assert {"/chat/conversations", "/rooms/unread"} <= set(asked), asked
    assert errors == []


def test_an_invitation_link_opens_its_own_page(page: Page, people):
    ada, _ = people("ada")
    dom = _domain()
    room = _ok(ada.post("/rooms", json={"name": "Audit room"}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
    inv = _ok(ada.post(f"/rooms/{rid}/invitations", json={"email": f"nina@{dom}", "role": "member", "send": False}))
    link = inv["link"]
    path = link[link.index("/?room_invitation="):]
    page.goto(path)
    expect(page.locator("#invite-screen")).to_be_visible()
    card = page.locator("#invite-card-body")
    expect(card).to_contain_text("You are invited to a secure room")
    expect(card).to_contain_text(f"n***@{dom}")
    expect(card).not_to_contain_text(f"nina@{dom}")
    assert "room_invitation" not in page.url
    page.fill("#room-invite-code-from-the-email", "000000")
    page.fill("#room-invite-username", unique("nina"))
    page.fill("#room-invite-password", f"Pw-{uuid.uuid4().hex}")
    page.click("#invite-card-body button:has-text('Make my account and join')")
    expect(card.locator(".alert-error")).to_be_visible(timeout=10000)
    # Nothing was made: the invitation is still open.
    assert _ok(ada.get(f"/rooms/{rid}/invitations"))["invitations"][0]["state"] == "open"

    # A sign-up holds the address and never confirmed it (the server's answer, given here): the page offers to take
    # the address, and sends that only when its own button is pressed.
    take = page.locator("#invite-card-body button:has-text('That sign-up is not mine')")
    expect(take).to_be_hidden()
    sent = []

    def answer(route):
        sent.append(route.request.post_data_json["take_address"])
        if sent[-1]:
            route.fulfill(status=200, json={"ok": True, "username": "nina"})
        else:
            route.fulfill(status=409, json={"detail": {"code": "unconfirmed_sign_up", "message": "Is it yours?"}})
    page.route("**/room-invitations/accept", answer)
    page.click("#invite-card-body button:has-text('Make my account and join')")
    expect(card.locator(".alert-error")).to_have_text("Is it yours?")
    expect(take).to_be_visible()
    take.click()
    expect(card).to_contain_text("Your account nina is made and in the room")
    assert sent == [False, True]


def test_the_second_factor_rule_needs_the_admins_own_second_factor(page: Page, people, errors):
    ada, ada_u = people("ada")
    _ok(ada.post("/rooms", json={"name": "Board room"}))
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Board room").click()
    page.locator(".rooms-tabs .tab-btn", has_text="Settings").click()
    switch = page.locator(".rooms-section", has_text="Second factor").locator("input[type=checkbox]")
    expect(switch).not_to_be_checked()
    switch.click()                       # refused: the switch goes back, so not .check()
    expect(page.locator(".toast", has_text="Sign in with a second factor first")).to_be_visible(timeout=10000)
    expect(switch).not_to_be_checked()
    # The browser itself reports the refused request; nothing else is written.
    assert [e for e in errors if "Failed to load resource" not in e] == []


def test_each_room_setting_and_its_button_sit_on_one_line(page: Page, people, errors):
    ada, ada_u = people("ada")
    _ok(ada.post("/rooms", json={"name": "Quay room"}))
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Quay room").click()
    page.locator(".rooms-tabs .tab-btn", has_text="Settings").click()
    pairs = (("Name of the room", "Rename", False), ("Most guests in this room", "Save", True),
             ("Domain or address to let in", "Let in", False), ("Close the room by itself at", "Save the date", False),
             ("Days to keep the room after closing", "Save the days", True))
    for label, button, number in pairs:
        field = page.get_by_label(label, exact=True)
        expect(field).to_be_visible()
        save = field.locator("xpath=following-sibling::button[1]")
        expect(save).to_have_text(button)
        f, b = field.bounding_box(), save.bounding_box()
        # The button beside its field, on the field's line, at its own size (not stretched across the card) ...
        assert abs((f["y"] + f["height"] / 2) - (b["y"] + b["height"] / 2)) < 4, (label, f, b)
        assert b["x"] >= f["x"] + f["width"], (label, f, b)
        assert b["width"] < 200, (label, b)
        # ... and a number field narrow.
        if number:
            assert f["width"] <= 200, (label, f)
    assert errors == []


def test_make_internal_asks_first_and_a_new_channel_may_start_internal(page: Page, people, errors):
    ada, ada_u = people("ada")
    room = _ok(ada.post("/rooms", json={"name": "Dock room"}))
    rid = room["id"]
    cid = _channel(ada, rid, "Freight")
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Dock room").click()
    page.locator(".rooms-channel-item", has_text="Freight").click()
    # Asked first, saying it cannot be undone and why; Cancel changes nothing.
    _channel_bar_button(page, "Make internal").click()
    dialog = page.locator("#confirm-modal")
    expect(dialog).to_be_visible()
    expect(dialog).to_contain_text("cannot be undone")
    expect(dialog).to_contain_text("never be in this channel or see its files")
    expect(dialog).to_contain_text("make a new channel")
    # The vault's own overseers lose the seat their role gave them: said too.
    expect(dialog).to_contain_text("overseers are then in it only if someone adds them; its admins stay")
    page.click("#confirm-modal-cancel-btn")
    expect(dialog).to_be_hidden()
    assert not next(c for c in _ok(ada.get(f"/rooms/{rid}/channels"))["channels"] if c["id"] == cid)["internal_only"]
    _channel_bar_button(page, "Make internal").click()
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator(".rooms-channel-item", has_text="Freight").locator(".rooms-chip")).to_have_text("Internal")
    assert next(c for c in _ok(ada.get(f"/rooms/{rid}/channels"))["channels"] if c["id"] == cid)["internal_only"]
    # A new channel made internal-only from the start, by one of the vault's own.
    page.locator(".rooms-rail button", has_text="New channel").click()
    made = page.get_by_role("dialog", name="New channel")
    made.get_by_label("Name of the channel").fill("Margins")
    made.get_by_label("Internal-only").check()
    made.get_by_role("button", name="Make the channel").click()
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("Margins")
    expect(page.locator(".rooms-channel-item.active .rooms-chip")).to_have_text("Internal")
    margins = next(c for c in _ok(ada.get(f"/rooms/{rid}/channels"))["channels"] if c["title"] == "Margins")
    assert margins["internal_only"] is True
    assert errors == []


def test_a_manager_from_outside_is_offered_no_internal_only_channel(page: Page, people, errors):
    ada, _ = people("ada")
    dom = _domain()
    eve, eve_u = people("eve", role="external", domain=dom)
    room = _ok(ada.post("/rooms", json={"name": "Wharf room"}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
    _ok(ada.post(f"/rooms/{rid}/members", json={"user_id": eve_u["id"], "role": "manager"}))
    _login(page, eve_u["_username"], eve_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Wharf room").click()
    page.locator(".rooms-rail button", has_text="New channel").click()
    made = page.get_by_role("dialog", name="New channel")
    expect(made.get_by_label("Name of the channel")).to_be_visible()
    expect(made.get_by_label("Internal-only")).to_have_count(0)
    # Typed with spaces the server runs together: the channel made is still the one opened. Another manager made a
    # channel since the page drew its list, and a message reached it just as this one was made (it comes first in
    # the answer's list): the one opened is still the one made here.
    _channel(ada, rid, "Tally", people=[eve_u["id"]])

    def a_message_reached_another_first(route):
        if route.request.method != "POST":
            route.continue_()
            return
        answer = route.fetch()
        body = answer.json()
        body["channels"].sort(key=lambda c: c["title"] != "Tally")
        route.fulfill(response=answer, json=body)
    page.route(re.compile(r".*/rooms/[^/?]+/channels$"), a_message_reached_another_first)
    made.get_by_label("Name of the channel").fill("Ours   by the  quay")
    made.get_by_role("button", name="Make the channel").click()
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("Ours by the quay")
    expect(page.locator(".rooms-channel-title")).to_have_text("Ours by the quay")
    expect(_channel_bar_button(page, "Make internal")).to_have_count(0)
    assert errors == []


def _overseer_of(client, rid, uid, soon=None):
    """Whether they are an overseer. ``soon``: what it becomes after a press; the page may read its people once more
    before the server has the press, so a reading of the page does not say that it has."""
    for _ in range(50):
        now = next(p for p in _ok(client.get(f"/rooms/{rid}/members"))["members"] if p["id"] == uid)["overseer"]
        if soon is None or now is soon:
            break
        time.sleep(0.1)
    return now


def test_marking_an_overseer_from_outside_says_first_what_they_will_read(page: Page, people, errors):
    """Where the room's list lets in more than one company (an address counts by its domain), marking someone from
    outside as an overseer says first what they will read and what they will not; Cancel changes nothing. With one
    company let in, or to take the mark away, nothing is asked."""
    ada, ada_u = people("ada")
    dom, other = _domain(), _domain()
    _eve, eve_u = people("eve", role="external", domain=dom)
    room = _ok(ada.post("/rooms", json={"name": "Quay room"}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
    _ok(ada.post(f"/rooms/{rid}/members", json={"user_id": eve_u["id"], "role": "manager"}))

    def people_read():
        # The page has the room and its people again (after a change, or the People tab).
        return page.expect_response(lambda r: r.request.method == "GET"
                                    and urlparse(r.url).path.endswith(f"/rooms/{rid}/members"))
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Quay room").click()
    with people_read():
        page.locator(".rooms-tabs .tab-btn", has_text="People").click()
    row = page.locator(".rooms-people tr", has_text=eve_u["_username"])
    mark = row.get_by_label("Overseer")
    dialog = page.locator("#confirm-modal")
    with people_read():
        mark.click()
    expect(mark).to_be_checked()
    expect(dialog).to_be_hidden()
    assert _overseer_of(ada, rid, eve_u["id"], soon=True) is True
    with people_read():
        mark.click()
    expect(mark).not_to_be_checked()
    expect(dialog).to_be_hidden()
    assert _overseer_of(ada, rid, eve_u["id"], soon=False) is False
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "address", "value": f"pat@{other}"}))
    with people_read():
        page.locator(".rooms-tabs .tab-btn", has_text="People").click()
    mark.click()
    expect(dialog).to_be_visible()
    expect(dialog).to_contain_text("more than one company")
    expect(dialog).to_contain_text("every channel that is not internal-only where everyone from outside is from their "
                                   "own company")
    expect(dialog).to_contain_text("They will not read internal-only channels, or a channel someone from another "
                                   "company is in")
    expect(dialog).to_contain_text("never what was said or shared before")
    page.click("#confirm-modal-cancel-btn")
    expect(dialog).to_be_hidden()
    expect(mark).not_to_be_checked()
    assert _overseer_of(ada, rid, eve_u["id"]) is False
    mark.click()
    expect(dialog).to_be_visible()
    with people_read():
        page.click("#confirm-modal-confirm-btn")
    expect(mark).to_be_checked()
    assert _overseer_of(ada, rid, eve_u["id"], soon=True) is True
    assert errors == []


@pytest.fixture
def chat_off(admin, people):
    """The chat turned off, as an administrator may while keeping secure rooms; put back afterwards."""
    import time
    key = "chat_enabled"
    body = _ok(admin.get("/settings/managed"))
    rows = body if isinstance(body, list) else body.get("settings", [])
    before = next(row.get("stored") for row in rows if row.get("key") == key)
    _ok(put_chat_setting(admin, key, False))
    probe, _ = people("probe")
    end = time.monotonic() + 15          # each web process reads a changed setting within its refresh interval
    while probe.get("/chat/people", params={"q": "zz"}).status_code != 403 and time.monotonic() < end:
        time.sleep(0.5)
    assert probe.get("/chat/people", params={"q": "zz"}).status_code == 403, "the chat is still on"
    yield
    put_chat_setting(admin, key, before)


def test_add_someone_from_this_vault_works_with_the_chat_off(page: Page, people, errors, chat_off):
    """With the chat off, "Add someone from this vault" asks the room's own lookup, worded by how people are found on
    this vault, and adds the person picked, whose photo is beside their name there and in the room's list."""
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    assert send_photo(bob, picture(20, 200, 40)).status_code == 200
    room = _ok(ada.post("/rooms", json={"name": "Pier room"}))
    rid = room["id"]
    mode = _ok(ada.get(f"/rooms/{rid}/people"))["discovery"]
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Pier room").click()
    page.locator(".rooms-tabs .tab-btn", has_text="People").click()
    page.get_by_role("button", name="Add someone from this vault").click()
    pick = page.locator(".rooms-modal", has_text='Add someone from this vault to "Pier room"')
    expect(pick).to_be_visible()
    asks = {"prefix": "The start of their username or address", "exact_username": "Their exact username"}
    expect(pick).to_contain_text(asks[mode])
    expect(pick.get_by_role("button", name="Add", exact=True)).to_be_disabled()
    pick.get_by_role("combobox").fill(bob_u["_username"])
    found = pick.get_by_role("option", name=bob_u["_username"])
    expect(found.locator("img.person-photo")).to_have_count(1, timeout=10000)
    found.click()
    chosen = pick.locator(".person-picked")
    expect(chosen).to_have_text(bob_u["_username"])
    expect(chosen.locator("img.person-photo")).to_have_count(1)
    with page.expect_response(lambda r: r.request.method == "POST"
                              and urlparse(r.url).path.endswith(f"/rooms/{rid}/members")) as added:
        pick.get_by_role("button", name="Add", exact=True).click()
    assert added.value.status == 200
    assert added.value.request.post_data_json == {"username": bob_u["_username"], "role": "member"}
    page.locator(".rooms-tabs .tab-btn", has_text="People").click()
    listed = page.locator(".rooms-people tr", has_text=bob_u["_username"])
    expect(listed).to_be_visible()
    expect(listed.locator("img.person-photo")).to_have_count(1, timeout=10000)
    expect(page.locator(".rooms-people img.person-photo")).to_have_count(1)               # ada has none
    assert errors == []


def test_add_files_opens_the_channels_vault_at_its_upload_picker(page: Page, people, errors):
    ada, ada_u = people("ada")
    room = _ok(ada.post("/rooms", json={"name": "Berth room"}))
    rid = room["id"]
    _channel(ada, rid, "Manifests")
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Berth room").click()
    page.locator(".rooms-channel-item", has_text="Manifests").click()
    expect(page.locator(".rooms-channel-title")).to_have_text("Manifests")       # General's page and button until then
    add = _channel_bar_button(page, "Add files")
    expect(add).to_be_visible()
    # Before the channel has a vault: the click makes it, opens it, and starts its upload picker.
    with page.expect_file_chooser(timeout=10000) as chosen:
        add.click()
    expect(page.locator("#vault-view-section")).to_be_visible()
    chosen.value.set_files([{"name": "manifest.txt", "mimeType": "text/plain", "buffer": b"made-up cargo list"}])
    expect(page.locator("#vault-view-section", has_text="manifest.txt")).to_be_visible(timeout=15000)
    expect(page.locator("#vault-view-title")).to_have_text("Files of #Manifests")
    assert errors == []


def test_add_files_shows_upload_ready_where_the_browser_would_not_open_the_picker(page: Page, people, errors):
    ada, ada_u = people("ada")
    room = _ok(ada.post("/rooms", json={"name": "Slip room"}))
    _channel(ada, room["id"], "Waybills")
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Slip room").click()
    page.locator(".rooms-channel-item", has_text="Waybills").click()
    expect(page.locator(".rooms-channel-title")).to_have_text("Waybills")       # General's page and button until then
    add = _channel_bar_button(page, "Add files")
    expect(add).to_be_visible()
    # The moment after the click has passed by the time the vault is open (as on a slow connection).
    page.evaluate("() => Object.defineProperty(navigator, 'userActivation', { value: { isActive: false } })")
    chosen = []
    page.on("filechooser", lambda c: chosen.append(c))
    add.click()
    upload = page.locator("#upload-file-btn")
    expect(upload).to_have_class(re.compile(r"\brooms-upload-ready\b"), timeout=10000)
    expect(upload).to_be_focused()
    expect(page.locator("#vault-view-title")).to_have_text("Files of #Waybills")
    page.wait_for_timeout(500)
    assert chosen == []
    assert errors == []


def test_add_files_is_not_offered_to_a_guest_in_a_read_only_vault(page: Page, people, errors):
    ada, _ = people("ada")
    dom = _domain()
    eve, eve_u = people("eve", role="external", domain=dom)
    room = _ok(ada.post("/rooms", json={"name": "Pier room"}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
    _ok(ada.post(f"/rooms/{rid}/members", json={"user_id": eve_u["id"], "role": "member"}))
    vault = _ok(ada.post(f"/rooms/{rid}/channels/{room['general_id']}/vault", json={}))
    _ok(ada.patch(f"/rooms/{rid}/vaults/{vault['id']}", json={"read_only": True}))
    _login(page, eve_u["_username"], eve_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Pier room").click()
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("General")
    # The button starts hidden; its answer is waited for, so a wrong answer (shown) cannot pass unseen.
    add = page.locator(".rooms-channel-bar .rooms-add-files")
    expect(add).to_have_attribute("data-decided", "hidden", timeout=10000)
    expect(add).to_be_hidden()
    # Where the vault is not read-only, the same guest is offered it.
    _ok(ada.patch(f"/rooms/{rid}/vaults/{vault['id']}", json={"read_only": False}))
    page.reload()
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("General", timeout=15000)
    expect(add).to_have_attribute("data-decided", "shown", timeout=10000)
    expect(_channel_bar_button(page, "Add files")).to_be_visible()
    assert errors == []


def test_add_files_is_not_offered_in_a_closed_room(page: Page, people, errors):
    """A closed room changes nothing, so Add files is not offered there, even before the channel's vault exists (the
    first press would make it). The room's list of vaults says the vault cannot be made; the page also asks the room's
    state itself. The list is answered here as if the vault could be made, so only the page's own check can hide the
    button, and a made vault (whose own answer hides it) is not what hides it."""
    ada, ada_u = people("ada")
    room = _ok(ada.post("/rooms", json={"name": "Shut room"}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/close", json={}))
    assert _ok(ada.get(f"/rooms/{rid}/vaults")) == {"vaults": [], "may_make_channel_vault": False}
    asked = []

    def as_if_it_could_be_made(route):
        answer = route.fetch()
        body = answer.json()
        body["may_make_channel_vault"] = True
        asked.append(body["vaults"])
        route.fulfill(response=answer, json=body)
    vaults_of_the_room = re.compile(r".*/rooms/[^/?]+/vaults(\?.*)?$")
    page.route(vaults_of_the_room, as_if_it_could_be_made)
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    # The page may hide the button by the room's state before the list is there: the test goes on once it is.
    with page.expect_response(vaults_of_the_room):
        page.locator(".rooms-card", has_text="Shut room").click()
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("General")
    add = page.locator(".rooms-channel-bar .rooms-add-files")
    expect(add).to_have_attribute("data-decided", "hidden", timeout=10000)
    expect(add).to_be_hidden()
    # No vault was made, or listed: the closed room's state alone hid it.
    assert asked and all(vaults == [] for vaults in asked)
    assert _ok(ada.get(f"/rooms/{rid}/vaults"))["vaults"] == []
    # The list may be asked for once more: that answer is waited for, or it fails in the middle of the next test.
    page.unroute_all(behavior="wait")
    assert errors == []


def test_the_files_tab_names_each_channels_vault_and_groups_them(page: Page, people, errors):
    ada, ada_u = people("ada")
    room = _ok(ada.post("/rooms", json={"name": "Quay files"}))
    rid = room["id"]
    pricing = _channel(ada, rid, "Pricing")
    _ok(ada.post(f"/rooms/{rid}/channels/{pricing}/vault", json={}))
    _ok(ada.post(f"/rooms/{rid}/channels/{room['general_id']}/vault", json={}))
    _ok(ada.post(f"/rooms/{rid}/vaults", json={"name": "Contracts"}))
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Quay files").click()
    page.locator(".rooms-tabs .tab-btn", has_text="Files").click()
    groups = page.locator(".rooms-files-group")
    expect(groups).to_have_count(2)
    expect(groups.locator(".rooms-files-title")).to_have_text(["Room", "Channels"])
    expect(page.get_by_role("region", name="Room").locator(".rooms-card-name")).to_have_text(["Contracts"])
    names = page.get_by_role("region", name="Channels").locator(".rooms-card-name")
    expect(names).to_have_count(2)
    assert sorted(names.all_inner_texts()) == ["Files of #General", "Files of #Pricing"]
    # Each still opens its vault.
    page.get_by_role("region", name="Channels").locator(".rooms-card", has_text="Files of #Pricing") \
        .get_by_role("button", name="Open").click()
    expect(page.locator("#vault-view-section")).to_be_visible(timeout=10000)
    expect(page.locator("#vault-view-title")).to_have_text("Files of #Pricing")
    # A room vault's Delete looks like what it is; the channels' vaults have none.
    page.click("#close-vault-btn")
    room_card = page.get_by_role("region", name="Room").locator(".rooms-card", has_text="Contracts")
    expect(room_card.get_by_role("button", name="Delete")).to_have_class(re.compile(r"\brooms-danger\b"))
    expect(page.get_by_role("region", name="Channels").get_by_role("button", name="Delete")).to_have_count(0)
    assert errors == []


ROOM_SETTING_LABELS = ["Secure rooms", "Who may make a room", "Keep a closed room at most", "Storage for each room",
                       "People from outside only in rooms", "Temporary credentials for people from outside",
                       "SFTP for people from outside"]


def test_the_rooms_settings_are_drawn_on_the_chats_and_rooms_page(page: Page, admin_creds, errors):
    _login(page, admin_creds["username"], admin_creds["password"])
    page.click('.sidebar-item[data-section="settings"]')
    item = page.locator('#sidebar .sidebar-settings-item[data-tab="chat"]')
    expect(item).to_have_text("Chats and rooms")
    item.click()
    panel = page.locator("#settings-tab-chat")
    expect(panel.locator(".card-header h3").first).to_have_text("Chats and rooms")
    rooms = panel.locator('.retention-group[data-group="rooms"]')
    expect(rooms).to_be_visible(timeout=10000)
    expect(rooms.locator("h4")).to_have_text("Secure rooms")
    expect(rooms.locator("[data-setting]")).to_have_count(len(ROOM_SETTING_LABELS))
    # Each row's own label, in this order (its words only: a "New" mark may sit inside it).
    assert rooms.evaluate("""n => [...n.querySelectorAll('[data-setting] .retention-label')].map((l) =>
        [...l.childNodes].filter((c) => c.nodeType === 3).map((c) => c.textContent).join('').trim())""") \
        == ROOM_SETTING_LABELS
    # "Who may make a room" offers its choices in the words its help uses, not the code's.
    creators = rooms.locator('[data-setting="rooms_creators"] select option')
    expect(creators).to_have_text(["Granted: administrators and those given the permission",
                                   "People: everyone who may create vaults", "Administrators only"])
    # The chat's own come first, without a heading of their own.
    expect(panel.locator(".retention-group").first).to_have_attribute("data-group", "chat")
    assert errors == []


def _room_with_talk(people, name, lines=40):
    ada, ada_u = people("ada")
    bob, bob_u = people("bob")
    room = _ok(ada.post("/rooms", json={"name": name}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/members", json={"user_id": bob_u["id"], "role": "member"}))
    cid = _channel(ada, rid, "Pricing", people=[bob_u["id"]])
    for i in range(lines):
        who = ada if i % 2 else bob
        _ok(who.post(f"/chat/conversations/{cid}/messages", json={"text": f"line {i} about the made-up freight rate"}))
    return ada, ada_u, rid, cid


def test_a_channel_is_a_chat_in_a_frame_of_its_own_with_search(page: Page, people, errors):
    _ada, ada_u, _rid, _cid = _room_with_talk(people, "Tide room")
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Tide room").click()
    page.locator(".rooms-channel-item", has_text="Pricing").click()
    expect(page.locator("#rooms-section .chat-text", has_text="line 39 about")).to_be_visible(timeout=10000)
    # The frame is bounded: the page does not grow with the talk, the message box stays in view, the list scrolls.
    composer = page.locator("#rooms-section .chat-composer")
    expect(composer).to_be_in_viewport()
    box = composer.bounding_box()
    assert box["y"] + box["height"] <= 900, box
    assert page.evaluate("() => document.scrollingElement.scrollHeight") <= 900 + 4
    # Something shown above the room later (a notice) moves it down: the frame is fitted again, the box stays in view.
    page.evaluate("""() => { const d = document.createElement('div'); d.className = 'probe-notice';
        d.style.height = '160px'; document.getElementById('rooms-section').prepend(d); }""")
    page.wait_for_function("""() => { const c = document.querySelector('#rooms-section .chat-composer');
        return c && c.getBoundingClientRect().bottom <= innerHeight; }""", timeout=5000)
    page.evaluate("() => document.querySelector('.probe-notice').remove()")
    page.wait_for_function("() => document.scrollingElement.scrollHeight <= innerHeight + 4", timeout=5000)
    scroller = page.locator("#rooms-section .chat-scroll")
    assert scroller.evaluate("n => n.scrollHeight > n.clientHeight + 100")
    # Going up shows "Go to the newest message", which goes back down.
    scroller.evaluate("n => { n.scrollTop = 0; n.dispatchEvent(new Event('scroll')); }")
    jump = page.locator("#rooms-section .chat-jump")
    expect(jump).to_be_visible()
    jump.click()
    expect(jump).to_be_hidden(timeout=5000)
    page.wait_for_function("""() => { const n = document.querySelector('#rooms-section .chat-scroll');
        return n.scrollHeight - n.scrollTop - n.clientHeight < 48; }""", timeout=5000)   # it may glide there
    # Search opens the conversation's own find bar.
    _channel_bar_button(page, "Search in this channel").click()
    find = page.locator("#rooms-section .chat-find")
    expect(find).to_be_visible()
    expect(find.locator("input")).to_be_focused()
    # Delete looks like what it does, unlike Files.
    files_colour = _channel_bar_button(page, "Files").evaluate("n => getComputedStyle(n).color")
    danger = _channel_bar_button(page, "Delete")
    expect(danger).to_have_class(re.compile(r"\brooms-danger\b"))
    assert danger.evaluate("n => getComputedStyle(n).color") != files_colour
    assert errors == []


LONG_CHANNEL = "Pricing for the northern quay freight, pallets and the late fees"


def test_on_a_phone_the_channels_and_a_channel_show_in_turns(page: Page, people, errors):
    ada, _ada_u = people("ada")
    bob, bob_u = people("bob")
    # A long room name and the overseer's chip wrap the room's head onto more lines: the frame still fits below it.
    room = _ok(ada.post("/rooms", json={"name": "Ebb room for the northern quay freight and pallet talks"}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/members", json={"user_id": bob_u["id"], "role": "manager"}))
    _ok(ada.patch(f"/rooms/{rid}/members/{bob_u['id']}", json={"overseer": True}))
    cid = _channel(ada, rid, LONG_CHANNEL, people=[bob_u["id"]])
    for i in range(40):
        who = ada if i % 2 else bob
        _ok(who.post(f"/chat/conversations/{cid}/messages", json={"text": f"line {i} about the made-up freight rate"}))
    page.set_viewport_size({"width": 390, "height": 844})
    _login(page, bob_u["_username"], bob_u["_password"])
    page.evaluate("() => navigateToSection('rooms')")
    expect(page.locator("#rooms-section")).to_be_visible()
    page.locator(".rooms-card", has_text="Ebb room").click()
    head = page.locator(".rooms-room-head")
    expect(head.locator(".rooms-chip", has_text="overseer")).to_be_visible()
    assert head.bounding_box()["height"] > 60, "the head should wrap onto more lines"
    rail = page.locator(".rooms-rail")
    channel = page.locator("section.rooms-channel")
    # The list first, with no channel marked as the one open ...
    expect(rail).to_be_visible()
    expect(channel).to_be_hidden()
    expect(page.locator(".rooms-channel-item.active")).to_have_count(0)
    page.locator(".rooms-channel-item", has_text="Pricing for the northern").click()
    # ... then the channel alone, whole, with Back to the list.
    expect(rail).to_be_hidden()
    expect(page.locator("#rooms-section .chat-text", has_text="line 39 about")).to_be_visible(timeout=10000)
    composer = page.locator("#rooms-section .chat-composer")
    expect(composer).to_be_in_viewport()
    assert composer.bounding_box()["y"] + composer.bounding_box()["height"] <= 844
    # The channel's name is read whole; its actions are below it, every one on the screen.
    title = page.locator(".rooms-channel-title")
    expect(title).to_have_text(LONG_CHANNEL)
    assert title.evaluate("n => n.scrollWidth <= n.clientWidth && n.scrollHeight <= n.clientHeight + 1")
    actions = page.locator(".rooms-channel-bar .rooms-actions")
    tb = title.bounding_box()
    assert actions.bounding_box()["y"] >= tb["y"] + tb["height"] - 1
    assert actions.evaluate("n => n.scrollWidth <= n.clientWidth")
    for box in [b.bounding_box() for b in actions.locator(".btn").all() if b.is_visible()]:
        assert box["x"] >= 0 and box["x"] + box["width"] <= 390, box
    back = page.get_by_role("button", name="Back to the channels")
    expect(back).to_be_visible()
    back.click()
    expect(rail).to_be_visible()
    expect(channel).to_be_hidden()
    assert errors == []


def _every_strip_shown(page: Page):
    """The page is told that this account still has to set its encryption key up and that group calls are on, whatever
    the settings of the vault are when the test runs: the line and the strip above the messages both show."""
    def told(route, change):
        got = route.fetch()
        body = got.json()
        change(body)
        route.fulfill(response=got, json=body)

    def key(body):
        body["encryption_key"] = "missing"

    def calls(body):
        body["settings"].update(calls=True, group_calls=True)
    page.route("**/zk-enabled", lambda route: told(route, key))
    page.route("**/notifications/unread-count?encryption_key=true", lambda route: told(route, key))
    page.route("**/chat/config", lambda route: told(route, calls))


# A phone upright with its browser's bars in view, and turned sideways: the window, and the least height of messages.
SHORT_WINDOWS = [(390, 640, 120), (360, 600, 120), (740, 360, 48), (667, 375, 48), (844, 390, 48), (932, 430, 48),
                 (390, 640, 120)]
LONG_NAME = "Low room for the northern quay freight and pallet talks"

# What is wrong in a short window with a conversation open, in words; nothing when all is well.
WRONG_IN_A_SHORT_WINDOW = """([at, least]) => {
    const q = (s) => document.querySelector(at + s), box = (n) => n.getBoundingClientRect(), wrong = [];
    const list = box(q(' .chat-scroll')), write = box(q(' .chat-composer')), bar = box(q(' .group-call-bar'));
    const texts = document.querySelectorAll(at + ' .chat-text'), newest = box(texts[texts.length - 1]);
    if (scrollY) wrong.push('the page is scrolled');
    if (list.height < least) wrong.push(`${list.height} px of messages`);
    if (write.height < 40 || write.bottom > innerHeight) wrong.push(`the message box ends at ${write.bottom}`);
    // Whole, and not behind the day that stays at the top of the list.
    const behind = Array.from(document.querySelectorAll(at + ' .chat-day'))
        .some((day) => box(day).bottom > newest.top + 1 && box(day).top < newest.bottom);
    if (behind || newest.top < list.top || newest.bottom > list.bottom) {
        wrong.push(`the newest message: ${newest.top} to ${newest.bottom}, the list: ${list.top} to ${list.bottom}`);
    }
    // A phone's keyboard covers the lower part of the window and leaves about 300 px of it, moved to the message box.
    if (innerHeight > innerWidth && innerHeight - newest.top > 300) wrong.push('the newest message is far up');
    if (bar.height < 20 || bar.height > 42) wrong.push(`what is said about a group call is ${bar.height} px high`);
    for (const n of q(' .group-call-bar').querySelectorAll('button')) {
        if (box(n).right > bar.right || box(n).width < 20) wrong.push(`${n.textContent} is off the bar`);
    }
    const words = q(' .group-call-card-words');
    if (words && box(words).width < 50) wrong.push(`${box(words).width} px for the words about the call`);
    if (box(document.getElementById('key-line')).height) wrong.push('the line about the key takes height');
    if (!box(document.getElementById('profile-key-mark')).height) wrong.push('no mark on the picture');
    const name = document.querySelector(at + ' .rooms-room-name');
    if (name) {
        const role = document.querySelector('.rooms-room-head .rooms-chip');
        const { width, height } = box(name);
        if (height > 34 || width < 90) wrong.push(`the name is ${width} x ${height}`);
        if (role.scrollWidth > role.clientWidth) wrong.push('the role is cut');
    }
    return wrong; }"""


@pytest.mark.parametrize("skin", ["v1", "v2"])
@pytest.mark.parametrize("where", ["a room's channel", "a chat"])
def test_a_short_window_leaves_room_to_read_and_to_write(page: Page, people, errors, where, skin):
    """A phone turned sideways, or upright with its browser's bars in view, leaves a conversation little height. With
    everything shown that can be (the key still to be set up, a long name, the strip that offers a group call or the
    card of one that is going on) there are messages to read, the newest one whole above the message box, and the box is
    in view without scrolling the page: after every turn of the phone too. The line about the encryption key waits: it
    is back once the conversation is left, or the window is higher."""
    ada, ada_u = people("ada")
    in_room = where == "a room's channel"
    if in_room:
        cid = _channel(ada, _ok(ada.post("/rooms", json={"name": LONG_NAME}))["id"], "Pricing")
    else:
        others = [people(name)[1]["id"] for name in ("bob", "cy")]
        made = _ok(ada.post("/chat/conversations", json={"people": others, "title": LONG_NAME}))
        cid = made["conversation"]["id"]
    for i in range(20):
        _ok(ada.post(f"/chat/conversations/{cid}/messages", json={"text": f"line {i} about the made-up freight rate"}))
    _ok(ada.post(f"/chat/conversations/{cid}/messages", json={"text": "agreed"}))
    _every_strip_shown(page)
    call = {"call": None}
    page.route(f"**/chat/conversations/{cid}/group-call", lambda route: route.fulfill(json=call))
    page.set_viewport_size({"width": 390, "height": 640})
    page.goto("/")
    page.evaluate("(ui) => localStorage.setItem('ui', ui)", skin)
    _login(page, ada_u["_username"], ada_u["_password"])
    at = "#rooms-section" if in_room else "#chats-section"
    line = page.locator("#key-line")
    page.evaluate("(name) => navigateToSection(name)", "rooms" if in_room else "chats")
    if in_room:
        page.locator(".rooms-card", has_text="Low room").click()
        # The room's list of channels: no conversation is open, the name is read whole and the line stands there.
        name = page.locator(".rooms-room-name")
        assert name.bounding_box()["height"] > 40, "the name should wrap onto more lines here"
        page.locator(".rooms-channel-item", has_text="Pricing").wait_for()
    expect(line).to_be_visible()
    opens = page.locator(".rooms-channel-item", has_text="Pricing") if in_room \
        else page.locator(f'.chat-item[data-conversation-id="{cid}"]')
    opens.click()
    expect(page.locator(f"{at} .chat-text", has_text="agreed")).to_be_attached(timeout=10000)

    right = f"(told) => !({WRONG_IN_A_SHORT_WINDOW})(told).length"

    def every_window():
        for width, height, least in SHORT_WINDOWS:
            page.set_viewport_size({"width": width, "height": height})
            try:
                page.wait_for_function(right, arg=[at, least], timeout=5000)
            except PlaywrightTimeout:
                raise AssertionError((width, height, page.evaluate(WRONG_IN_A_SHORT_WINDOW, [at, least]))) from None
    expect(page.locator(f"{at} .group-call-start-btn").first).to_be_visible()
    every_window()
    call["call"] = {"id": "made-up", "kind": "audio", "max_people": 6, "people": [
        {"user_id": "somebody", "device": "one"}, {"user_id": "somebody else", "device": "two"}]}
    page.evaluate("([at, cid]) => GroupCalls.attach(document.querySelector(at + ' .group-call-bar'), cid)", [at, cid])
    expect(page.locator(f"{at} .group-call-card")).to_be_visible()
    every_window()
    if in_room:
        expect(name).to_have_attribute("title", LONG_NAME)
        assert name.evaluate("n => n.scrollWidth > n.clientWidth"), "the name should be cut here"
        # More to say beside it, as for an overseer in a room that asks for a second factor: one line all the same.
        page.set_viewport_size({"width": 360, "height": 600})
        head = page.locator(".rooms-room-head")
        head.evaluate("""(n) => { const role = n.querySelector('.rooms-chip'), more = role.cloneNode();
            role.textContent = 'Member · overseer'; more.textContent = 'Second factor'; n.append(more); }""")
        size = head.evaluate("n => [n.offsetHeight, n.scrollWidth - n.clientWidth]")
        assert size[0] <= 34 and size[1] <= 0 and name.bounding_box()["width"] >= 60, size
    # A higher window has a place for the line, and so has the list once the conversation is left.
    page.set_viewport_size({"width": 390, "height": 844})
    expect(line).to_be_visible()
    page.set_viewport_size({"width": 390, "height": 640})
    expect(line).to_be_hidden()
    page.get_by_role("button", name="Back to the channels" if in_room else "Back to conversations").click()
    expect(line).to_be_visible()
    assert errors == []


def test_on_a_phone_the_rooms_pages_fit_the_width(page: Page, people, errors):
    """An admin has five of a room's pages: on a phone they no longer run off the side in a row that scrolls."""
    ada, ada_u = people("ada")
    _ok(ada.post("/rooms", json={"name": "Narrow room"}))
    page.set_viewport_size({"width": 390, "height": 844})
    _login(page, ada_u["_username"], ada_u["_password"])
    page.evaluate("() => navigateToSection('rooms')")
    page.locator(".rooms-card", has_text="Narrow room").click()
    tabs = page.locator(".rooms-tabs")
    expect(tabs.locator(".tab-btn")).to_have_text(["Channels", "People", "Files", "Invitations", "Settings"])
    assert tabs.evaluate("n => n.scrollWidth <= n.clientWidth")
    for box in [b.bounding_box() for b in tabs.locator(".tab-btn").all()]:
        assert box["x"] >= 0 and box["x"] + box["width"] <= 390, box
    assert errors == []


def test_the_rooms_empty_pages_look_as_the_chats_do(page: Page, people, errors):
    _ada, ada_u = people("ada")
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u["_username"], ada_u["_password"])
    _open_rooms(page)
    # No room yet: a picture, a title, a line, and what to do.
    empty = page.locator("#rooms-root .rooms-empty")
    expect(empty.locator(".rooms-empty-title")).to_have_text("No rooms yet")
    expect(empty.locator(".rooms-empty-sub")).to_be_visible()
    expect(empty.get_by_role("button", name="New room")).to_be_visible()
    empty.get_by_role("button", name="New room").click()
    page.fill("#confirm-modal-input", "Lagoon room")
    page.click("#confirm-modal-confirm-btn")
    expect(page.locator(".rooms-room-name")).to_have_text("Lagoon room", timeout=10000)
    page.locator(".rooms-tabs .tab-btn", has_text="Invitations").click()
    expect(page.locator(".rooms-invitations .rooms-empty-title")).to_have_text("No invitations yet")
    page.locator(".rooms-tabs .tab-btn", has_text="Files").click()
    expect(page.locator("#rooms-root .rooms-empty-title")).to_have_text("No files yet")
    assert errors == []


def test_the_rooms_list_head_keeps_its_buttons_together_at_its_end(page: Page, admin_creds, errors):
    """An administrator who makes rooms has New room and Every room: together at the head's end, on the heading's
    line, not one of them in the middle."""
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, admin_creds["username"], admin_creds["password"])
    _open_rooms(page)
    head = page.locator(".rooms-head")
    new_room = head.get_by_role("button", name="New room")
    every = head.get_by_role("button", name="Every room")
    expect(new_room).to_be_visible()
    expect(every).to_be_visible()
    h, n, e = head.bounding_box(), new_room.bounding_box(), every.bounding_box()
    assert n["x"] > h["x"] + h["width"] / 2, (h, n)
    assert 0 <= e["x"] - (n["x"] + n["width"]) <= 16, (n, e)
    title = head.locator("h2").bounding_box()
    assert abs((title["y"] + title["height"] / 2) - (n["y"] + n["height"] / 2)) < 6, (title, n)
    assert errors == []


def _cross(page, size, asked):
    """Resize across the phone's width and return once the page has answered it, with no fixed wait: the change has
    reached a listener made after the page's own (the lists of one width are told in the order they were made, so the
    page's ran first, and a redraw's request for the room was sent in it), and a request sent after that change is
    answered. Returns the paths asked for meanwhile (``asked`` collects every GET)."""
    page.evaluate("""() => { window.__crossed = false; window.matchMedia('(max-width: 760px)')
        .addEventListener('change', () => { window.__crossed = true; }, { once: true }); }""")
    start = len(asked)
    page.set_viewport_size(size)
    page.wait_for_function("() => window.__crossed === true")
    page.evaluate("() => apiRequest('/rooms', { silent: true })")
    return asked[start:]


def test_crossing_the_phone_width_keeps_the_open_channel_and_what_is_written(page: Page, people, errors):
    """Turning a phone (or resizing a window) across the phone's width drew the room again: a new message box, and
    the reply being written was gone. The open channel is now kept, only which half shows changes. Each crossing is
    waited for by the page's own answer to it; a redraw would have asked for the room again."""
    _ada, ada_u, rid, _cid = _room_with_talk(people, "Swell room", lines=4)
    asked = []
    page.on("request", lambda r: asked.append(urlparse(r.url).path) if r.method == "GET" else None)
    room_path = re.compile(rf".*/rooms/{re.escape(rid)}(/channels)?$")
    page.set_viewport_size({"width": 390, "height": 844})
    _login(page, ada_u["_username"], ada_u["_password"])
    page.evaluate("() => navigateToSection('rooms')")
    page.locator(".rooms-card", has_text="Swell room").click()
    page.locator(".rooms-channel-item", has_text="Pricing").click()
    box = page.locator("#rooms-section .chat-input")
    expect(box).to_be_visible(timeout=10000)
    box.fill("a reply half written")
    page.evaluate("() => { document.querySelector('#rooms-section .chat-input').dataset.kept = 'yes'; }")
    kept = "() => (document.querySelector('#rooms-section .chat-input') || {dataset: {}}).dataset.kept === 'yes'"
    # Turned sideways: wider than a phone. The list shows beside the same channel, the text still in its box.
    assert not [p for p in _cross(page, {"width": 900, "height": 390}, asked) if room_path.match(p)]
    expect(page.locator(".rooms-rail")).to_be_visible()
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("Pricing")
    assert page.evaluate(kept)
    expect(box).to_have_value("a reply half written")
    # Upright again: the channel, not the list, and still the same box.
    assert not [p for p in _cross(page, {"width": 390, "height": 844}, asked) if room_path.match(p)]
    expect(page.locator(".rooms-rail")).to_be_hidden()
    assert page.evaluate(kept)
    expect(box).to_have_value("a reply half written")
    # Wide, with General open as the first channel nobody picked: narrowed to a phone, it stays open.
    page.set_viewport_size({"width": 1440, "height": 900})
    page.get_by_role("button", name="Back to the rooms").click()
    page.locator(".rooms-card", has_text="Swell room").click()
    expect(page.locator(".rooms-channel-title")).to_have_text("General", timeout=10000)
    expect(box).to_be_visible(timeout=10000)
    box.fill("one more")
    page.evaluate("() => { document.querySelector('#rooms-section .chat-input').dataset.kept = 'yes'; }")
    assert not [p for p in _cross(page, {"width": 390, "height": 844}, asked) if room_path.match(p)]
    expect(page.locator("section.rooms-channel")).to_be_visible()
    assert page.evaluate(kept)
    expect(box).to_have_value("one more")
    assert errors == []


# --------------------------------------------------------------------------- how much is new, on every page

# Keeps the page's live connections where a test reaches them, and closes each new one while ``__held``.
SOCKETS = """(() => {
    const Real = window.WebSocket;
    window.__socks = [];
    window.__held = false;
    const Kept = function (url, protocols) {
        const s = protocols === undefined ? new Real(url) : new Real(url, protocols);
        window.__socks.push(s);
        if (window.__held) setTimeout(() => s.close(), 0);
        return s;
    };
    Kept.prototype = Real.prototype;
    ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED'].forEach((k) => { Kept[k] = Real[k]; });
    window.WebSocket = Kept;
})()"""
NUMBER = "#nav-rooms-count"


def _pair(people, name, *, role="user", domain="example.com"):
    """(ada, bob, bob's account, the room): bob is in a room of ada's, and has read nothing of it."""
    ada, _ = people("ada")
    bob, bob_u = people("bob", role=role, domain=domain)
    room = _ok(ada.post("/rooms", json={"name": name}))
    if role == "external":
        _ok(ada.post(f"/rooms/{room['id']}/allow", json={"kind": "domain", "value": domain}))
    _ok(ada.post(f"/rooms/{room['id']}/members", json={"user_id": bob_u["id"], "role": "member"}))
    return ada, bob, bob_u, room


def _write(who, conversation, text="hello"):
    return _ok(who.post(f"/chat/conversations/{conversation}/messages", json={"text": text}))


def _signed_in_and_listening(page: Page, user, asked=None):
    """``user`` signed in, their live connection open and their rooms and chats counted once."""
    page.add_init_script(SOCKETS)
    if asked is not None:
        page.on("request", lambda r: asked.append(urlparse(r.url).path))
    # A personal deployment has no secure rooms: the page counts the chats alone there.
    counted = "/chat/conversations" if personal() else "/rooms/unread"
    with page.expect_response(lambda r: urlparse(r.url).path == counted, timeout=20000):
        _login(page, user["_username"], user["_password"])
    page.wait_for_function("() => window.__socks.some((s) => s.readyState === 1)", timeout=15000)
    page.wait_for_timeout(2500)         # the connection's subscription, and the count asked again once it stands


def _toasts(page: Page):
    return page.locator("#toast-container .toast", has_text="new message").or_(
        page.locator("#toast-container .toast", has_text="New message"))


def test_a_message_in_a_room_shows_its_number_in_the_menu_on_any_page(page: Page, people, errors):
    ada, _bob, bob_u, room = _pair(people, "Heron deal")
    _signed_in_and_listening(page, bob_u)
    expect(page.locator(NUMBER)).to_be_hidden()
    _write(ada, room["general_id"])
    expect(page.locator(NUMBER)).to_have_text("1", timeout=5000)
    _write(ada, room["general_id"], "again")
    expect(page.locator(NUMBER)).to_have_text("2", timeout=5000)
    assert errors == []


def test_someone_from_outside_sees_the_number_and_asks_for_no_chat_list(page: Page, people, errors, only_rooms):
    ada, _eve, eve_u, room = _pair(people, "Egret deal", role="external", domain=_domain())
    asked, refused = [], []
    page.on("response", lambda r: refused.append(r.url) if r.status == 403 else None)
    _signed_in_and_listening(page, eve_u, asked)
    page.evaluate("() => navigateToSection('settings')")        # away from their rooms, on their own account
    _write(ada, room["general_id"])
    expect(page.locator(NUMBER)).to_have_text("1", timeout=5000)
    assert "/chat/conversations" not in asked and refused == [] and errors == []


def test_the_open_list_and_the_open_room_follow_without_being_drawn_again(page: Page, people, errors):
    ada, _bob, bob_u, room = _pair(people, "Ibis deal")
    plans = _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _signed_in_and_listening(page, bob_u)
    _open_rooms(page)
    card = page.locator(".rooms-card", has_text="Ibis deal")
    expect(card).to_be_visible()
    _write(ada, plans)
    expect(card.locator(".rooms-badge")).to_have_text("1", timeout=5000)
    card.click()
    expect(page.locator(".rooms-channel-item.active")).to_contain_text("General")
    row = page.locator(f'.rooms-channel-item[data-channel="{plans}"]')
    expect(row.locator(".rooms-badge")).to_have_text("1")
    box = page.locator("#rooms-section .chat-input")
    box.fill("half a sentence")
    box.evaluate("(e) => { e.dataset.mark = 'same'; }")
    _write(ada, plans, "again")
    expect(row.locator(".rooms-badge")).to_have_text("2", timeout=5000)
    expect(box).to_have_value("half a sentence")
    expect(box).to_have_attribute("data-mark", "same")
    assert errors == []


def test_reading_a_channel_takes_its_number_away_everywhere(page: Page, people, errors):
    """The channel's row, the card and the menu, here and in the person's other tab."""
    ada, _bob, bob_u, room = _pair(people, "Crane deal")
    plans = _channel(ada, room["id"], "Plans", [bob_u["id"]])
    _write(ada, plans)
    _signed_in_and_listening(page, bob_u)
    expect(page.locator(NUMBER)).to_have_text("1")
    other = page.context.new_page()
    other.goto("/")
    expect(other.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    expect(other.locator(NUMBER)).to_have_text("1", timeout=10000)
    other.wait_for_timeout(2500)
    page.bring_to_front()
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Crane deal").click()
    row = page.locator(f'.rooms-channel-item[data-channel="{plans}"]')
    row.click()
    expect(page.locator("#rooms-section .chat-text", has_text="hello")).to_be_visible(timeout=10000)
    expect(row.locator(".rooms-badge")).to_have_count(0, timeout=5000)
    expect(page.locator(NUMBER)).to_be_hidden(timeout=5000)
    expect(other.locator(NUMBER)).to_be_hidden(timeout=5000)
    page.get_by_role("button", name="Back to the rooms").click()
    expect(page.locator(".rooms-card", has_text="Crane deal").locator(".rooms-badge")).to_have_count(0)
    other.close()
    assert errors == []


def test_what_came_while_the_connection_was_gone_is_counted_and_told_once(page: Page, people):
    ada, _bob, bob_u, room = _pair(people, "Stork deal")
    _signed_in_and_listening(page, bob_u)
    page.evaluate("() => { window.__held = true; window.__socks.forEach((s) => s.close()); }")
    page.wait_for_function("() => window.__socks.every((s) => s.readyState === 3)", timeout=10000)
    _write(ada, room["general_id"])
    _write(ada, room["general_id"], "again")
    page.wait_for_timeout(1500)
    expect(page.locator(NUMBER)).to_be_hidden()
    page.evaluate("() => { window.__seen = 0; new MutationObserver((l) => l.forEach((m) => { window.__seen += "
                  "[...m.addedNodes].filter((n) => /new message/i.test(n.textContent || '')).length; }))"
                  ".observe(document.getElementById('toast-container'), { childList: true }); window.__held = false; }")
    expect(page.locator(NUMBER)).to_have_text("2", timeout=60000)
    expect(_toasts(page)).to_have_text(re.compile("While you were away.*2 new messages"))
    page.wait_for_timeout(4000)
    assert page.evaluate("() => window.__seen") == 1


def test_a_rooms_channel_never_appears_among_the_chats(page: Page, people, errors):
    """Someone else read a channel: the page read the channel again and listed it in Chats, until its next refresh."""
    ada, _bob, bob_u, room = _pair(people, "Rail deal")
    dan, dan_u = people("dan")
    _ok(ada.post(f"/rooms/{room['id']}/members", json={"user_id": dan_u["id"], "role": "member"}))
    plans = _channel(ada, room["id"], "Plans", [bob_u["id"], dan_u["id"]])
    seq = _write(ada, plans)["message"]["seq"]
    _signed_in_and_listening(page, bob_u)
    page.click("#nav-chats")
    expect(page.locator("#chats-section")).to_be_visible()
    page.evaluate("() => { window.__listed = 0; new MutationObserver(() => { window.__listed += "
                  "document.querySelectorAll('.chat-item').length; }).observe(document.getElementById('chat-list'), "
                  "{ childList: true, subtree: true }); }")
    _ok(dan.post(f"/chat/conversations/{plans}/read", json={"seq": seq}))
    page.wait_for_timeout(2500)
    expect(page.locator(".chat-item", has_text="Plans")).to_have_count(0)
    assert page.evaluate("() => window.__listed") == 0 and errors == []


def test_a_busy_room_is_asked_about_a_few_times_only(page: Page, people, errors):
    ada, _bob, bob_u, room = _pair(people, "Swift deal")
    asked, refused = [], []
    page.on("response", lambda r: refused.append(r.url) if r.status == 429 else None)
    _signed_in_and_listening(page, bob_u, asked)
    asked.clear()
    start = time.monotonic()
    for i in range(30):
        _write(ada, room["general_id"], f"message {i}")
        page.wait_for_timeout(max(0, int((start + (i + 1) / 3 - time.monotonic()) * 1000)))
    took = time.monotonic() - start
    expect(page.locator(NUMBER)).to_have_text("30", timeout=5000)
    numbers = [p for p in asked if p == "/rooms/unread"]
    assert 1 <= len(numbers) <= max(6, int(took / 2) + 2), (len(numbers), took)
    assert refused == [] and errors == []


def test_a_phone_shows_that_something_is_new_with_the_menu_closed(page: Page, people, errors):
    """A dot on the menu button, whose spoken name says how much; none while the drawer shows the numbers."""
    ada, _bob, bob_u, room = _pair(people, "Wren deal")
    page.set_viewport_size({"width": 375, "height": 812})
    _signed_in_and_listening(page, bob_u)
    menu, dot = page.locator("#mobile-nav-toggle"), page.locator("#mobile-nav-toggle .menu-dot")
    expect(menu).to_have_attribute("aria-label", "Open menu")
    expect(dot).to_be_hidden()
    _write(ada, room["general_id"])
    expect(dot).to_be_visible(timeout=5000)
    expect(menu).to_have_attribute("aria-label", "Open menu, 1 new")
    menu.click()
    expect(page.locator(NUMBER)).to_be_visible()
    expect(menu).to_have_attribute("aria-label", "Close menu")
    expect(dot).to_be_hidden()
    page.keyboard.press("Escape")
    expect(dot).to_be_visible()
    assert errors == []


def test_settings_and_the_folded_menu_show_it_too(page: Page, people, errors):
    ada, _bob, bob_u, room = _pair(people, "Robin deal", role="admin")
    _signed_in_and_listening(page, bob_u)
    page.locator("#mobile-nav-toggle").click()          # folds the menu
    expect(page.locator("#sidebar")).to_have_class(re.compile("collapsed"))
    _write(ada, room["general_id"])
    expect(page.locator(NUMBER)).to_be_visible(timeout=5000)
    page.wait_for_timeout(400)                          # the menu's own movement
    rail, number, icon = (page.locator(at).bounding_box() for at in ("#sidebar", NUMBER, "#nav-rooms .sidebar-icon"))
    for box in (number, icon):
        assert box["x"] >= rail["x"] and box["x"] + box["width"] <= rail["x"] + rail["width"], (box, rail)
    page.evaluate("() => navigateToSection('settings')")
    back = page.locator("#sidebar-settings-back")
    expect(back).to_be_visible()
    expect(back.locator(".menu-dot")).to_be_visible()
    expect(back).to_have_attribute("aria-label", "Back, 1 new")
    assert errors == []


def test_the_tabs_title_says_how_much_is_new_and_comes_back_after_a_call(page: Page, people, errors):
    ada, _bob, bob_u, room = _pair(people, "Finch deal")
    _signed_in_and_listening(page, bob_u)
    name = page.title()
    assert not name.startswith("(")
    _write(ada, room["general_id"])
    expect(page).to_have_title(f"(1) {name}", timeout=5000)
    page.evaluate("() => window.Live.flash('Call from ada')")       # as a ringing call does (static/js/calls.js)
    expect(page).to_have_title("Call from ada", timeout=5000)
    _write(ada, room["general_id"], "again")
    expect(page.locator(NUMBER)).to_have_text("2", timeout=5000)
    page.evaluate("() => window.Live.flash(null)")
    expect(page).to_have_title(f"(2) {name}")
    page.evaluate("() => { document.title = 'Another name'; }")     # as a change of the brand does
    expect(page).to_have_title("(2) Another name")
    _open_rooms(page)
    page.locator(".rooms-card", has_text="Finch deal").click()
    expect(page.locator("#rooms-section .chat-text", has_text="again")).to_be_visible(timeout=10000)
    expect(page).to_have_title("Another name", timeout=5000)
    assert errors == []
