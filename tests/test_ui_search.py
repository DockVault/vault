"""UI: the search box at the top of the web app (static/js/search.js).

  * the keyboard: Ctrl+K puts the cursor in the box, from a text field too, but never while a dialog, a person's
    card or a full-screen call is showing; "/" alone never does, on any page (WCAG 2.1.4); the arrows move
    through the results, Enter opens one (not an input method's Enter), Escape closes the card, then the list, then leaves the box; a
    search still waiting when the person leaves the box never opens the list after them; a press on the list keeps
    the cursor in the box;
  * a person found opens a small card with their name and Message (Call only while calls are on); a card closed by
    the page's own dialog handling gives the cursor back to the box; Message opens their conversation on the Chats
    page; Call opens it and rings them;
  * a channel found opens its room on that channel, and the Rooms page opened by hand afterwards shows that room;
    when the lookup's limits left people out of an answer, the list says so and still shows the channels;
  * on a phone the box is a button that opens a field across the top bar, with the results under it, and a
    channel found opens on the channel itself, as one picked from the room's list does;
  * a person from outside the vault is offered the channels of their rooms only (the server answers them no
    people, which tests/test_api_search.py also holds); on a Mac the shortcut is Cmd+K, not Ctrl+K;
  * nothing of this writes an error to the console.

Screenshots of the box and the card, at a desktop and a phone size, are saved where SEARCH_SHOTS names, when set.
"""
import os
import re
import time
import uuid
from urllib.parse import urlparse

import pytest
from playwright.sync_api import Page, expect

from _chat_settings_live import put_chat_setting
from conftest import ApiClient, BASE_URL, personal, unique
from test_api_profile_photo import picture, send_photo

pytestmark = pytest.mark.ui

SHOTS = os.environ.get("SEARCH_SHOTS")

# A browser that may use a microphone and a camera, as tests/test_ui_calls.py launches one: fake devices, no prompt.
MEDIA_FLAGS = ["--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream",
               "--autoplay-policy=no-user-gesture-required"]


def _shot(page: Page, name: str):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.wait_for_timeout(600)                                     # past the dialog's fade and slide
        page.screenshot(path=os.path.join(SHOTS, name))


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

    def make(first="ada", *, role="user", domain="example.com"):
        name = unique(first)
        user = admin.create_user(username=name, role=role, email=f"{name}@{domain}")
        made.append(user["id"])
        if role == "user":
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
def calls_turned_on(admin):
    """Calls are off until an administrator turns them on: on for one test, then put back as they were. Each web
    process reads a changed setting within its refresh interval, so wait until the answers say so."""
    key = "chat_calls_enabled"
    body = admin.get("/settings/managed").json()
    rows = body if isinstance(body, list) else body.get("settings", [])
    before = next(row.get("stored") for row in rows if row.get("key") == key)
    r = put_chat_setting(admin, key, True)
    assert r.status_code == 200, r.text
    end = time.monotonic() + 30
    while sum(admin.get("/chat/calls/config").json().get("available") is True for _ in range(4)) < 4:
        assert time.monotonic() < end, "calls were not turned on"
        time.sleep(0.5)
    yield
    put_chat_setting(admin, key, before)


@pytest.fixture
def media_page(playwright, browser_type_launch_args):
    args = dict(browser_type_launch_args)
    args["args"] = list(args.get("args") or []) + MEDIA_FLAGS
    browser = playwright.chromium.launch(**args)
    ctx = browser.new_context(base_url=BASE_URL, permissions=["microphone", "camera"])
    yield ctx.new_page()
    browser.close()


@pytest.fixture
def errors(page: Page):
    seen = []
    page.on("console", lambda m: seen.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: None if "ResizeObserver loop" in str(e) else seen.append(str(e)))
    return seen


def _word():
    return "sx" + uuid.uuid4().hex[:6]


BOX = "#topsearch-input"
RESULTS = "#topsearch-results"
CARD = ".person-card"


def _focused_is_box(page: Page) -> bool:
    return page.evaluate("() => document.activeElement && document.activeElement.id === 'topsearch-input'")


def _focused_id(page: Page) -> str:
    return page.evaluate("() => (document.activeElement && document.activeElement.id) || ''")


def _active_text(page: Page) -> str:
    return page.evaluate("""() => {
        const id = document.getElementById('topsearch-input').getAttribute('aria-activedescendant');
        const node = id && document.getElementById(id);
        return node ? node.textContent : '';
    }""")


def test_the_keyboard_the_card_and_message(page: Page, people, errors):
    word = _word()
    ada, ada_u = people("ada")
    one_c, one = people(word + "a")
    _, two = people(word + "b")
    assert send_photo(one_c, picture(20, 200, 40)).status_code == 200
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u["_username"], ada_u["_password"])
    box = page.locator(BOX)
    expect(box).to_be_visible(timeout=10000)
    # Under the personal profile there are no rooms, and so no channels to search.
    expect(box).to_have_attribute("placeholder", "Search people" if personal() else "Search people and channels")
    expect(page.locator(".topsearch-key")).to_have_text("Ctrl+K")
    # Ctrl+K puts the cursor in the box.
    page.evaluate("() => document.activeElement && document.activeElement.blur()")
    page.keyboard.press("Control+k")
    assert _focused_is_box(page)
    expect(box).to_have_value("")
    # Leaving the box while its search still waits: the answer never opens the list after the person left, whether
    # they left with Escape or with Tab.
    box.fill(word)
    page.keyboard.press("Escape")
    assert not _focused_is_box(page)
    page.wait_for_timeout(1500)
    expect(page.locator(RESULTS)).to_be_hidden()
    page.keyboard.press("Control+k")                                   # back in, the text kept: it searches again
    page.keyboard.press("Tab")
    assert not _focused_is_box(page)
    page.wait_for_timeout(1500)
    expect(page.locator(RESULTS)).to_be_hidden()
    # While a call fills the window (a group call's stage, which is not marked modal), Ctrl+K is the call's;
    # shrunk to its corner, it is the box's again.
    page.evaluate("""() => {
        const stage = document.createElement('div');
        stage.className = 'call-stage group-call-stage';
        stage.id = 'probe-stage';
        stage.setAttribute('role', 'dialog');
        const mute = document.createElement('button');
        mute.id = 'probe-stage-button';
        mute.textContent = 'Mute';
        stage.appendChild(mute);
        document.body.appendChild(stage);
        mute.focus();
    }""")
    page.keyboard.press("Control+k")
    assert _focused_id(page) == "probe-stage-button"
    page.evaluate("() => document.getElementById('probe-stage').classList.add('is-mini')")
    page.keyboard.press("Control+k")
    assert _focused_is_box(page)
    page.evaluate("() => document.getElementById('probe-stage').remove()")
    box.fill(word)
    people_found = page.locator(f'{RESULTS} .topsearch-item[data-kind="person"]')
    expect(people_found).to_have_count(2, timeout=10000)
    # The one who has a photo is shown with it, the other with initials.
    with_photo = page.locator(f"{RESULTS} .topsearch-item", has=page.locator("img.person-photo"))
    expect(with_photo).to_have_count(1, timeout=10000)
    expect(with_photo).to_contain_text(one["_username"])
    # A press on a heading of the list keeps the cursor in the box, and the list open.
    page.locator(f"{RESULTS} .topsearch-group-title").first.click()
    assert _focused_is_box(page)
    expect(people_found).to_have_count(2)
    # An input method's Enter, which ends a word being composed, opens nothing.
    page.evaluate("""() => document.getElementById('topsearch-input').dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Enter', isComposing: true, bubbles: true, cancelable: true }))""")
    page.wait_for_timeout(300)
    expect(page.locator(CARD)).to_have_count(0)
    assert one["_username"] in _active_text(page)                     # the first one is ready for Enter
    page.keyboard.press("ArrowDown")
    assert two["_username"] in _active_text(page)
    page.keyboard.press("ArrowDown")
    assert two["_username"] in _active_text(page)                     # stays on the last
    page.keyboard.press("ArrowUp")
    assert one["_username"] in _active_text(page)
    _shot(page, "desktop-results.png")
    # Enter opens the card: the name, Message, and no Call while calls are off.
    page.keyboard.press("ArrowDown")
    page.keyboard.press("Enter")
    card = page.locator(CARD)
    expect(card).to_be_visible()
    expect(card.locator(".person-card-name")).to_have_text(two["_username"])
    expect(card.locator('[data-action="message"]')).to_be_focused()
    # The card's keys are its own: Ctrl+K leaves the cursor in it.
    page.keyboard.press("Control+k")
    expect(card.locator('[data-action="message"]')).to_be_focused()
    calls = page.evaluate("() => !!(window.Chat.config().settings || {}).calls")      # off unless turned on
    expect(card.locator('[data-action="call"]')).to_have_count(1 if calls else 0)
    _shot(page, "desktop-card.png")
    # Escape: the card closes and the cursor is back in the box with its list; again, the list; again, the box.
    page.keyboard.press("Escape")
    expect(card).to_have_count(0)
    assert _focused_is_box(page)
    expect(page.locator(RESULTS)).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator(RESULTS)).to_be_hidden()
    page.keyboard.press("Escape")
    assert not _focused_is_box(page)
    # Ctrl+K comes back to it; Message opens the conversation on the Chats page.
    page.keyboard.press("Control+k")
    assert _focused_is_box(page)
    expect(people_found).to_have_count(2)                              # the list again, with the text kept
    assert one["_username"] in _active_text(page)
    page.keyboard.press("Enter")
    expect(card.locator(".person-card-name")).to_have_text(one["_username"])
    # A press on the card's text keeps the card open: Escape there closes it all the same, and the cursor is back in the
    # box with its list.
    card.locator(".person-card-name").click()
    assert not _focused_is_box(page)
    page.keyboard.press("Escape")
    expect(card).to_have_count(0)
    assert _focused_is_box(page)
    expect(people_found).to_have_count(2)
    page.keyboard.press("Enter")
    expect(card.locator(".person-card-name")).to_have_text(one["_username"])
    card.locator('[data-action="message"]').click()
    expect(card).to_have_count(0)
    expect(page.locator("#chats-section")).to_be_visible(timeout=10000)
    expect(page.locator(".chat-head-title")).to_have_text(one["_username"], timeout=10000)
    expect(box).to_have_value("")
    # The conversation is the one the API knows between the two, made once.
    convs = _ok(ada.get("/chat/conversations"))["conversations"]
    direct = [c for c in convs if c["kind"] == "direct" and one["id"] in {m["id"] for m in c["members"]}]
    assert len(direct) == 1
    expect(page.locator(".chat-item.is-active")).to_have_attribute("data-conversation-id", direct[0]["id"])
    # "/" typed in a text field is a character: in the message box and in the chat's own search.
    for field in ("#chats-section .chat-input", "#chats-section .chat-search"):
        target = page.locator(field).first
        target.click()
        page.keyboard.type("a/b")
        expect(target).to_have_value("a/b")
        expect(target).to_be_focused()
        assert not _focused_is_box(page)
        target.fill("")
        page.keyboard.press("Control+k")                               # Ctrl+K works from a text field too
        assert _focused_is_box(page)
    assert errors == []


def test_a_slash_alone_never_takes_the_focus(page: Page, people, errors):
    """A single key is no shortcut for the box on any page (WCAG 2.1.4): with the focus on no control, and on a
    button, "/" leaves it where it was. Ctrl+K from the same place does move it, so the box was there to be found."""
    _, ada_u = people("ada")
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u["_username"], ada_u["_password"])
    expect(page.locator(BOX)).to_be_visible(timeout=10000)
    for section in ("vaults", "chats"):
        item = page.locator(f'.sidebar-item[data-section="{section}"]')
        item.click()
        expect(page.locator(f"#{section}-section")).to_be_visible(timeout=10000)
        page.evaluate("() => document.activeElement && document.activeElement.blur()")
        page.keyboard.press("/")
        assert page.evaluate("() => document.activeElement === document.body"), section
        item.focus()
        page.keyboard.press("/")
        expect(item).to_be_focused()
        page.keyboard.press("Control+k")
        assert _focused_is_box(page), section
        page.keyboard.press("Escape")
    assert errors == []


def test_call_opens_the_conversation_and_rings(media_page: Page, people, calls_turned_on):
    page = media_page
    errors = []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: None if "ResizeObserver loop" in str(e) else errors.append(str(e)))
    word = _word()
    ada, ada_u = people("ada")
    _, bob_u = people(word)
    page.set_viewport_size({"width": 1440, "height": 900})
    _login(page, ada_u["_username"], ada_u["_password"])
    page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
    box = page.locator(BOX)
    expect(box).to_be_visible(timeout=10000)
    box.fill(word)
    expect(page.locator(f'{RESULTS} .topsearch-item[data-kind="person"]')).to_have_count(1, timeout=10000)
    box.press("Enter")
    card = page.locator(CARD)
    expect(card.locator(".person-card-name")).to_have_text(bob_u["_username"])
    call = card.locator('[data-action="call"]')
    expect(call).to_be_visible()
    _shot(page, "desktop-card-calls-on.png")
    # Call: the conversation with them opens on the Chats page, and they are rung on it, by voice.
    with page.expect_request(lambda r: r.method == "POST" and re.search(r"/chat/conversations/[^/]+/calls$",
                                                                         urlparse(r.url).path)) as rung:
        call.click()
    expect(card).to_have_count(0)
    expect(page.locator("#chats-section")).to_be_visible(timeout=10000)
    expect(page.locator(".chat-head-title")).to_have_text(bob_u["_username"], timeout=10000)
    convs = _ok(ada.get("/chat/conversations"))["conversations"]
    direct = [c for c in convs if c["kind"] == "direct" and bob_u["id"] in {m["id"] for m in c["members"]}]
    assert len(direct) == 1
    assert urlparse(rung.value.url).path.endswith(f"/chat/conversations/{direct[0]['id']}/calls")
    assert rung.value.post_data_json["kind"] == "audio"
    stage = page.locator(".call-stage")
    expect(stage).to_be_visible(timeout=10000)
    expect(page.locator("#call-status")).to_have_text("Calling…", timeout=10000)
    _shot(page, "desktop-call-ringing.png")
    stage.locator('[data-key="leave"]').click()
    expect(stage).to_have_count(0, timeout=10000)
    assert errors == [], errors


def test_a_channel_found_opens_its_room_on_it(page: Page, people, errors):
    word = _word()
    ada, ada_u = people("ada")
    room = _ok(ada.post("/rooms", json={"name": f"Falcon {word}"}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/channels", json={"name": f"Plans {word}", "people": []}))
    _ok(ada.post(f"/rooms/{rid}/channels", json={"name": f"Board {word}", "people": []}))
    _login(page, ada_u["_username"], ada_u["_password"])
    box = page.locator(BOX)
    expect(box).to_be_visible(timeout=10000)
    box.fill(f"plans {word}")
    found = page.locator(f'{RESULTS} .topsearch-item[data-kind="channel"]')
    expect(found).to_have_count(1, timeout=10000)
    expect(found).to_contain_text(f"Falcon {word}")
    box.press("Enter")
    expect(page.locator("#rooms-section")).to_be_visible(timeout=10000)
    expect(page.locator(".rooms-room-name")).to_have_text(f"Falcon {word}", timeout=10000)
    expect(page.locator(".rooms-channel-item.active")).to_contain_text(f"Plans {word}", timeout=10000)
    # Another channel of the same room, from the Rooms page itself.
    box.fill(f"board {word}")
    expect(found).to_have_count(1, timeout=10000)
    found.click()
    expect(page.locator(".rooms-channel-item.active")).to_contain_text(f"Board {word}", timeout=10000)
    # The Rooms page opened by hand afterwards, from another page, still shows that room.
    page.click("#nav-chats")
    expect(page.locator("#rooms-section")).to_be_hidden(timeout=10000)
    page.click("#nav-rooms")
    expect(page.locator("#rooms-section")).to_be_visible(timeout=10000)
    expect(page.locator(".rooms-room-name")).to_have_text(f"Falcon {word}", timeout=10000)
    # When the lookup's limits left people out of an answer, the list says so and still shows the channels.
    def limited(route):
        answer = route.fetch()
        body = answer.json()
        body["people"], body["people_limited"] = [], True
        route.fulfill(response=answer, json=body)
    searches = re.compile(r"/search\?q=")
    page.route(searches, limited)
    box.fill(f"plans {word}")
    expect(page.locator(f"{RESULTS} .topsearch-limited")).to_be_visible(timeout=10000)
    expect(found).to_have_count(1)
    expect(found).to_contain_text(f"Plans {word}")
    _shot(page, "desktop-people-limited.png")
    page.unroute(searches)
    assert errors == []


def test_a_partner_not_known_to_be_online_is_shown_nothing_not_offline(page: Page, people, errors):
    """The chat knows only who is online and shows it: a partner away, one who hides it and one out of reach look
    alike, so the result and the card say nothing of them rather than "Offline"."""
    word = _word()
    _, ada_u = people("ada")
    bob, bob_u = people(word)
    _ok(bob.post("/chat/conversations", json={"people": [ada_u["id"]]}))      # a partner, never online here
    _login(page, ada_u["_username"], ada_u["_password"])
    expect(page.locator("#nav-chats")).to_be_visible(timeout=10000)
    page.click("#nav-chats")                                                  # the chat has its conversations
    expect(page.locator(".chat-item", has_text=bob_u["_username"])).to_be_visible(timeout=10000)
    page.locator(BOX).fill(bob_u["_username"])
    row = page.locator(f'{RESULTS} .topsearch-item[data-kind="person"]', has_text=bob_u["_username"])
    expect(row).to_be_visible(timeout=10000)
    assert "Offline" not in row.inner_text()
    row.click()
    card = page.locator(CARD)
    expect(card.locator(".person-card-name")).to_have_text(bob_u["_username"])
    assert "Offline" not in card.inner_text()
    assert errors == []


def test_on_a_phone_the_box_opens_across_the_top_bar(page: Page, people, errors):
    word = _word()
    _, ada_u = people("ada")
    _, bob_u = people(word)
    host, _ = people(word + "x")
    rooms = not personal()                                             # the personal profile has none, nor channels
    if rooms:
        room = _ok(host.post("/rooms", json={"name": "Harbour"}))
        _ok(host.post(f"/rooms/{room['id']}/members", json={"user_id": ada_u["id"], "role": "member"}))
        _ok(host.post(f"/rooms/{room['id']}/channels", json={"name": f"Deck {word}", "people": [ada_u["id"]]}))
    page.set_viewport_size({"width": 390, "height": 844})
    _login(page, ada_u["_username"], ada_u["_password"])
    opener = page.locator("#topsearch-open")
    expect(opener).to_be_visible(timeout=10000)
    expect(page.locator(BOX)).to_be_hidden()
    opener.click()
    box = page.locator(BOX)
    expect(box).to_be_visible()
    assert _focused_is_box(page)
    width = page.evaluate("() => document.getElementById('topsearch-panel').getBoundingClientRect().width")
    assert width >= 389, width                                         # edge to edge
    box.fill(word)
    # Two people, and the channel where there are any.
    expect(page.locator(f'{RESULTS} .topsearch-item')).to_have_count(3 if rooms else 2, timeout=10000)
    under = page.evaluate("""() => ({
        list: document.getElementById('topsearch-results').getBoundingClientRect().top,
        field: document.getElementById('topsearch-input').getBoundingClientRect().bottom,
    })""")
    assert under["list"] >= under["field"] - 1, under                  # the results under the field
    _shot(page, "phone-results.png")
    page.locator(f'{RESULTS} .topsearch-item[data-kind="person"]', has_text=bob_u["_username"]).click()
    expect(page.locator(f"{CARD} .person-card-name")).to_have_text(bob_u["_username"])
    _shot(page, "phone-card.png")
    page.locator(f"{CARD} .person-card-close").click()
    expect(page.locator(CARD)).to_have_count(0)
    page.locator("#topsearch-close").click()
    expect(box).to_be_hidden()
    expect(opener).to_be_visible()
    if not rooms:
        assert errors == []
        return
    # A channel found opens as one picked from a room's list does on a phone: the channel itself, not the list.
    opener.click()
    box.fill(word)
    channel = page.locator(f'{RESULTS} .topsearch-item[data-kind="channel"]')
    expect(channel).to_have_count(1, timeout=10000)
    channel.click()
    expect(page.locator("#rooms-section")).to_be_visible(timeout=10000)
    expect(page.locator(".rooms-channel-title")).to_have_text(f"Deck {word}", timeout=10000)
    expect(page.locator(".rooms-back")).to_be_visible()                # and Back leads to the room's channels
    assert errors == []


def test_someone_from_outside_is_offered_their_rooms_channels_only(page: Page, people, errors):
    word = _word()
    ada, _ = people("ada")
    dom = f"{uuid.uuid4().hex[:10]}.example"
    _, eve_u = people("eve", role="external", domain=dom)
    _, bob_u = people(word)
    room = _ok(ada.post("/rooms", json={"name": f"Supplier {word}"}))
    rid = room["id"]
    _ok(ada.post(f"/rooms/{rid}/allow", json={"kind": "domain", "value": dom}))
    _ok(ada.post(f"/rooms/{rid}/members", json={"user_id": eve_u["id"], "role": "member"}))
    _ok(ada.post(f"/rooms/{rid}/channels", json={"name": f"Quotes {word}", "people": [eve_u["id"]]}))
    # On a Mac the shortcut is Cmd+K: Ctrl+K is left to the text field (it deletes to the end of the line there).
    page.add_init_script("Object.defineProperty(Navigator.prototype, 'platform', { get: () => 'MacIntel' })")
    refused = []
    page.on("response", lambda r: refused.append((r.request.method, urlparse(r.url).path)) if r.status == 403
            else None)
    _login(page, eve_u["_username"], eve_u["_password"])
    box = page.locator(BOX)
    expect(box).to_be_visible(timeout=10000)
    expect(box).to_have_attribute("placeholder", "Search channels")
    expect(page.locator(".topsearch-key")).to_have_text("\u2318K")
    page.evaluate("() => document.activeElement && document.activeElement.blur()")
    page.keyboard.press("Control+k")
    assert not _focused_is_box(page)
    page.keyboard.press("Meta+k")
    assert _focused_is_box(page)
    with page.expect_response(lambda r: urlparse(r.url).path.endswith("/search")) as answered:
        box.fill(word)
    body = answered.value.json()
    assert body["people"] == [] and [c["title"] for c in body["channels"]] == [f"Quotes {word}"]   # from the server
    expect(page.locator(f'{RESULTS} .topsearch-item[data-kind="channel"]')).to_have_count(1, timeout=10000)
    expect(page.locator(f'{RESULTS} .topsearch-item[data-kind="person"]')).to_have_count(0)
    assert bob_u["_username"] not in page.locator(RESULTS).text_content()
    page.wait_for_timeout(250)                                         # the page's events so far, all delivered
    # One refusal is known and is not the search's: the chat lists its conversations once the live socket opens, also
    # for an account that sees room channels only, which the chat's own list refuses (403). Fixed apart from the
    # search box; until then that one refusal, and its console line, are set aside here, and any other fails.
    chat_list = [r for r in refused if r[0] == "GET" and r[1].endswith("/chat/conversations")]
    assert [r for r in refused if r not in chat_list] == [], refused
    seen = [e for e in errors if not ("status of 403" in e and chat_list)]
    assert len(errors) - len(seen) <= len(chat_list)
    assert seen == [], errors
