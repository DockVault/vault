""""Show me" of What's new (static/js/whats-new.js) where it is harder than on a large and quiet screen: the page of a
place that comes late or not at all, somebody who goes elsewhere meanwhile, a conversation, a room or a vault that is
already open, vaults filtered or folded away, a call that rings, and low windows. What opens by itself behind the
pointer counts as read by nobody.

The rest of What's new, and every place on ordinary screens, is in tests/test_ui_whats_new.py; the page's own rules are
in tests/test_whats_new_page.py.
"""

import pytest
from playwright.sync_api import Page, expect

from _call_keyed import V1
from conftest import ApiClient, unique
from test_api_calls import TAB_A, calls_on  # noqa: F401
from test_ui_accessibility import _findings, _said
from test_ui_push import _until
from test_ui_rooms import _pair, _write, people  # noqa: F401 -- people is a fixture
from test_ui_whats_new import (DESKTOP, PHONE, RING, SHOW_ME, TITLE, VERSIONS, WINDOW, WORDS, _fits, _sign_in,
                               _told_all, _updated, an_administrator, person, receivers_enabled)  # noqa: F401

pytestmark = pytest.mark.ui

LINE, STOP = ".wn-wait-line", f"{WORDS} button"
LOW = [{"width": 640, "height": 400}, {"width": 844, "height": 390}, {"width": 320, "height": 568},
       {"width": 911, "height": 480}]
BOTH_SKINS = pytest.mark.parametrize("skin,theme", [("v1", "light"), ("v2", "dark")])


@pytest.fixture
def chatting(person, admin):  # noqa: F811
    """A conversation of the person's with somebody who writes to them and can call them."""
    other = admin.create_user(role="user")
    client = ApiClient()
    client.login(other["_username"], other["_password"])
    made = client.post("/chat/conversations", json={"people": [str(person["id"])]})
    made.raise_for_status()
    talk = made.json()["conversation"]["id"]
    client.post(f"/chat/conversations/{talk}/messages", json={"text": "Shall we look at it?"}).raise_for_status()
    yield {"id": talk, "client": client}
    admin.delete_user(other["id"])


def _ready(page: Page, somebody, skin="v2", theme="light", size=None, administrators=False):
    """Signed in and told of every version of the file: the highlights they are told of."""
    items = _told_all(page, administrators)
    _sign_in(page, somebody, skin, theme, size)
    page.wait_for_load_state("networkidle")
    return [h for v in VERSIONS for h in v["highlights"] if h["id"] in items.get(v["version"], ())]


def _open(page: Page, name: str):
    version, h = next((v["version"], h) for v in VERSIONS for h in v["highlights"] if h["id"] == name)
    page.evaluate("([v, h]) => { WhatsNew.open(v, h); }", [version, name])
    expect(page.locator(TITLE)).to_have_text(h["title"])
    return h


def _show(page: Page, name: str):
    h = _open(page, name)
    page.click(SHOW_ME)
    expect(page.locator(WINDOW)).to_have_count(0)
    return h


def _pointed(page: Page):
    expect(page.locator(RING)).to_be_visible(timeout=15000)
    expect(page.locator(STOP)).to_be_focused()


def _late(page: Page, of: str, by_ms: int = 60000):
    """What the page asks of an address that matches ``of`` is answered that much later."""
    page.evaluate("""([of, ms]) => { const really = window.fetch; const late = new RegExp(of);
        window.fetch = async (...a) => { const url = String((a[0] && a[0].url) || a[0]);
            if (late.test(url)) await new Promise((r) => setTimeout(r, ms));
            return really(...a); }; }""", [of, by_ms])


def _nothing_of_it(page: Page):
    for what in (".wn-show", ".wn-wait", WINDOW):
        expect(page.locator(what)).to_have_count(0)


# --------------------------------------------------------------------------- a place that comes late

@pytest.mark.parametrize("skin,theme,size", [("v1", "light", DESKTOP), ("v2", "dark", PHONE)])
def test_a_line_says_that_it_looks_and_a_press_or_escape_goes_back(page: Page, person, skin, theme, size):  # noqa: F811
    _ready(page, person, skin, theme, size)
    h = _open(page, "vault-groups")
    _late(page, r"/vaults(\?|$)")
    page.click(SHOW_ME)
    line = page.locator(LINE)
    expect(line).to_be_visible(timeout=2000)
    expect(line).to_have_text("Looking for it\u2026Stop")
    expect(page.locator(".wn-show")).to_be_hidden()
    _fits(page, ".wn-wait", "the line")
    found = _findings(page, "the line", ".wn-wait")
    assert not found, _said(found)
    line.click()
    for again in (True, False):
        expect(page.locator(TITLE)).to_have_text(h["title"])
        expect(page.locator(SHOW_ME)).to_be_focused()
        expect(page.locator(LINE)).to_have_count(0)
        expect(page.locator("#dashboard-section")).to_be_visible()
        if again:
            page.click(SHOW_ME)
            expect(line).to_be_visible(timeout=2000)
            page.keyboard.press("Escape")
    assert page.locator(".toast").count() == 0


def test_after_three_seconds_it_gives_up_and_says_so(page: Page, person):  # noqa: F811
    _ready(page, person)
    h = _open(page, "vault-groups")
    _late(page, r"/vaults(\?|$)")
    took = page.evaluate("""async ([button, back]) => { const began = performance.now();
        document.querySelector(button).click();
        await new Promise((r) => setTimeout(r, 50));
        while (!document.querySelector(back) && performance.now() - began < 20000) {
            await new Promise((r) => setTimeout(r, 20)); }
        return performance.now() - began; }""", [SHOW_ME, WINDOW])
    assert 2900 <= took <= 5000, took
    expect(page.locator(TITLE)).to_have_text(h["title"])
    expect(page.locator(".toast")).to_contain_text("That is not on the page just now.")


def test_somebody_who_goes_elsewhere_meanwhile_stays_there(page: Page, person):  # noqa: F811
    _ready(page, person)
    _open(page, "vault-groups")
    _late(page, r"/vaults(\?|$)", 1500)
    page.click(SHOW_ME)
    expect(page.locator(LINE)).to_be_visible(timeout=2000)
    page.click(".sidebar-item[data-section='notes']")
    expect(page.locator("#notes-section")).to_be_visible()
    _nothing_of_it(page)
    page.wait_for_timeout(4000)                     # the list of vaults came, and the time to look for it is over
    _nothing_of_it(page)
    expect(page.locator("#notes-section")).to_be_visible()
    assert page.locator(".toast").count() == 0


def test_the_window_that_comes_late_opens_for_nobody_who_left(page: Page, person):  # noqa: F811
    _ready(page, person)
    _late(page, r"whats-new\.json", 1500)
    page.evaluate("() => { WhatsNew.open(); }")
    line = page.locator(LINE)
    expect(line).to_have_text("Opening What's new\u2026Stop", timeout=2000)
    page.click(".sidebar-item[data-section='vaults']")
    expect(line).to_have_count(0)
    page.wait_for_timeout(2500)
    _nothing_of_it(page)
    expect(page.locator("#vaults-section")).to_be_visible()
    page.evaluate("() => { WhatsNew.open(); }")     # and the next press has it at once
    expect(page.locator(WINDOW)).to_be_visible()


# --------------------------------------------------------------------------- something is open already

@pytest.mark.parametrize("size", [DESKTOP, PHONE], ids=["desktop", "phone"])
@pytest.mark.parametrize("reloaded", [False, True], ids=["opened", "reloaded"])
def test_chats_are_pointed_at_with_a_conversation_open(page: Page, person, chatting, size, reloaded):  # noqa: F811
    _ready(page, person, size=size)
    page.evaluate("() => navigateToSection('chats')")
    page.locator(".chat-item").first.click()
    expect(page.locator("#chat-main-head")).to_be_visible()
    page.evaluate("() => navigateToSection('dashboard')")
    if reloaded:
        page.reload()
        expect(page.locator("#nav-whats-new")).to_have_css("display", "flex", timeout=15000)
        page.wait_for_load_state("networkidle")
    _show(page, "chats")
    _pointed(page)
    # The page puts the focus into the message box, late: it stays here, and what is typed goes nowhere.
    page.wait_for_timeout(1500)
    expect(page.locator(STOP)).to_be_focused()
    page.keyboard.type("typed behind")
    assert "typed behind" not in chatting["client"].get(f"/chat/conversations/{chatting['id']}/messages").text


@pytest.mark.parametrize("reloaded", [False, True], ids=["opened", "reloaded"])
def test_rooms_are_pointed_at_with_a_room_open(page: Page, person, admin, reloaded):  # noqa: F811
    admin.post(f"/permissions/users/{person['id']}/grant", json={"endpoint_group": "ROOM_CREATE"}).raise_for_status()
    name = unique("Falcon")
    person["client"].post("/rooms", json={"name": name}).raise_for_status()
    _ready(page, person)
    page.evaluate("() => navigateToSection('rooms')")
    page.locator(f"#rooms-section >> text={name}").first.click()
    expect(page.locator("#rooms-section .rooms-room-head")).to_be_visible()
    page.evaluate("() => navigateToSection('dashboard')")
    if reloaded:
        page.reload()
        expect(page.locator("#nav-whats-new")).to_have_css("display", "flex", timeout=15000)
        page.wait_for_load_state("networkidle")
    _show(page, "rooms")
    _pointed(page)


def _goes_on(page: Page, how: str, thing: str):
    """From what is pointed at: back to where they were, or on from there by using the thing."""
    if how == "back":
        page.click(STOP)
        expect(page.locator(TITLE)).to_be_visible()
        expect(page.locator("#dashboard-section")).to_be_visible()
    else:
        page.locator(thing).locator("visible=true").first.click()
    expect(page.locator(".wn-show")).to_have_count(0)


def _stays_unread_until(page: Page, unread, how: str, thing: str, section: str):
    """``unread``: how many the person has not read, as the server says it."""
    assert unread() == 1
    page.wait_for_timeout(1500)                     # what an open conversation says is said by then
    assert unread() == 1, "read while it was only pointed at"
    _goes_on(page, how, thing)
    if how == "back":
        page.wait_for_timeout(1000)
        assert unread() == 1, "read on the way back"
        page.keyboard.press("Escape")
        page.evaluate("(s) => navigateToSection(s)", section)
    _until(lambda: unread() == 0, "what the person has in front of them now stays unread")


@pytest.mark.parametrize("how", ["back", "used"])
def test_a_message_in_the_chat_that_show_me_opens_stays_unread(page: Page, person, chatting, how):  # noqa: F811
    _ready(page, person)
    page.evaluate("() => navigateToSection('chats')")
    page.locator(".chat-item").first.click()
    expect(page.locator("#chat-main-head")).to_be_visible()

    def unread():
        return person["client"].get("/chat/unread").json()["unread"]
    _until(lambda: unread() == 0, "the first message is not read")
    page.evaluate("() => navigateToSection('dashboard')")
    _write(chatting["client"], chatting["id"], "Did you see this one?")
    _until(lambda: unread() == 1, "the second message does not count")
    _show(page, "chats")
    _pointed(page)
    expect(page.locator("#chats-section")).to_contain_text("Did you see this one?")
    _stays_unread_until(page, unread, how, "#chats-section .chat-search", "chats")


@pytest.mark.parametrize("how", ["back", "used"])
def test_a_message_in_the_room_that_show_me_opens_stays_unread(page: Page, people, how):  # noqa: F811
    ada, bob, bob_u, room = _pair(people, unique("Falcon"))
    _ready(page, bob_u)
    page.evaluate("() => navigateToSection('rooms')")
    page.locator("#rooms-section .rooms-card").first.click()
    expect(page.locator("#rooms-section .chat-input")).to_be_visible()
    page.evaluate("() => navigateToSection('dashboard')")

    def unread():
        return sum(c["unread"] for r in bob.get("/rooms/unread").json()["rooms"] for c in r["channels"])
    _write(ada, room["general_id"], "Did you see this one?")
    _until(lambda: unread() == 1, "the message does not count")
    _show(page, "rooms")
    _pointed(page)
    expect(page.locator("#rooms-section")).to_contain_text("Did you see this one?")
    _stays_unread_until(page, unread, how, "#rooms-section .rooms-room-name", "rooms")


@pytest.mark.parametrize("how", ["favorites", "folded"])
def test_vaults_are_pointed_at_when_filtered_or_folded_away(page: Page, person, how):  # noqa: F811
    vaults = [v for v in person["client"].get("/vaults").json() if not v.get("is_default")]
    assert vaults
    for vault in vaults if how == "folded" else ():
        assert person["client"].put(f"/vaults/{vault['id']}/group", json={"group": "Finance"}).ok
    _ready(page, person)
    page.evaluate("() => { state.vaultsOpen = 'all'; navigateToSection('vaults'); }")
    expect(page.locator("#vaults-list .vault-more").first).to_be_visible()
    if how == "folded":
        page.locator(".vault-group-toggle[aria-expanded=true]").first.click()
        expect(page.locator(f"#vaults-list .vault-card[data-vault-id='{vaults[0]['id']}']")).to_be_hidden()
    else:
        page.click("#vault-filter-fav")
    expect(page.locator("#vaults-list .vault-more:visible")).to_have_count(0)
    page.evaluate("() => navigateToSection('dashboard')")
    _show(page, "vault-groups")
    _pointed(page)
    page.keyboard.press("Escape")
    expect(page.locator(TITLE)).to_be_visible()
    page.keyboard.press("Escape")
    page.evaluate("() => { state.vaultsOpen = 'all'; navigateToSection('vaults'); }")
    chosen = "#vault-filter-fav" if how == "favorites" else "#vault-filter-all"
    expect(page.locator(f"{chosen}.active")).to_be_visible()


def test_from_inside_a_vault_the_way_back_is_that_folder(page: Page, person):  # noqa: F811
    client = person["client"]
    vault = next(v for v in client.get("/vaults").json() if not v.get("is_default"))
    made = client.post(f"/vaults/{vault['id']}/folders", json={"name": "Offers"})
    made.raise_for_status()
    _ready(page, person)
    page.evaluate("(id) => openVault(id)", vault["id"])
    page.locator("#vault-view-section >> text=Offers").first.dblclick()
    where = page.locator("#vault-view-section .breadcrumb")
    expect(where).to_contain_text("Offers")
    h = _show(page, "profile-photo")                # in the menu: they never leave
    _pointed(page)
    page.keyboard.press("Escape")
    expect(page.locator(TITLE)).to_have_text(h["title"])
    page.keyboard.press("Escape")
    h = _show(page, "vault-groups")                 # on another page
    _pointed(page)
    page.keyboard.press("Escape")
    expect(page.locator(TITLE)).to_have_text(h["title"])
    expect(page.locator("#vault-view-section")).to_be_visible()
    expect(where).to_contain_text("Offers")


def test_no_show_me_for_an_upload_link_where_no_type_of_link_is_theirs(page: Page, person):  # noqa: F811
    page.route("**/receiver-policy", lambda route: route.fulfill(json={"enabled": True, "entitled": True, "tags": []}))
    page.route("**/receivers", lambda route: route.fulfill(json={"receivers": [{"id": "x", "label": "Old"}]})
               if route.request.resource_type in ("fetch", "xhr") else route.fallback())
    _ready(page, person)
    expect(page.locator("#nav-uploadlinks")).to_be_visible()     # they have links of before
    _open(page, "links-terminal")
    page.wait_for_timeout(500)
    expect(page.locator(SHOW_ME)).to_have_count(0)


# --------------------------------------------------------------------------- while the pointer shows

@pytest.mark.parametrize("name", ["profile-photo", "ssh-keys"])
def test_a_press_on_the_words_leaves_the_menu_open(page: Page, person, name):  # noqa: F811
    _ready(page, person)
    _show(page, name)
    _pointed(page)
    page.locator(".wn-show-title").click()
    page.locator(".wn-show-text").click()
    page.wait_for_timeout(300)
    expect(page.locator(".profile-menu.active")).to_have_count(1)
    expect(page.locator(RING)).to_be_visible()
    expect(page.locator(STOP)).to_be_focused()


def _pointed_at_while_it_rings(page: Page, person, chatting):  # noqa: F811
    _ready(page, person)
    page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
    _show(page, "vault-groups")
    _pointed(page)
    made = chatting["client"].post(f"/chat/conversations/{chatting['id']}/calls",
                                   json={"kind": "audio", "device": TAB_A, "media": V1})
    made.raise_for_status()
    expect(page.locator(".call-incoming")).to_be_visible(timeout=10000)
    expect(page.locator(STOP)).to_be_focused()      # it takes no focus


def test_a_call_that_rings_is_reached_and_declined_by_keyboard(page: Page, person, chatting):  # noqa: F811
    _pointed_at_while_it_rings(page, person, chatting)
    decline = page.locator(".call-incoming .is-danger")
    for _ in range(8):
        page.keyboard.press("Tab")
        if decline.evaluate("(n) => n === document.activeElement"):
            break
    expect(decline).to_be_focused()
    page.wait_for_timeout(300)
    expect(decline).to_be_focused()                 # and keeps it
    page.keyboard.press("Enter")
    expect(page.locator(".call-incoming")).to_have_count(0)
    expect(page.locator(STOP)).to_be_focused()      # the button that had it is gone
    expect(page.locator(RING)).to_be_visible()


def test_a_call_that_is_taken_ends_the_pointing(page: Page, person, chatting, browser_name):  # noqa: F811
    if browser_name == "webkit":
        pytest.skip("the page of this WebKit crashes as soon as a call opens its connection")
    # A computer that runs tests has no microphone: this one is silent.
    page.add_init_script("""if (navigator.mediaDevices) navigator.mediaDevices.getUserMedia = async () =>
        new AudioContext().createMediaStreamDestination().stream;""")
    _pointed_at_while_it_rings(page, person, chatting)
    page.locator(".call-incoming .is-accept").click()
    expect(page.locator(".wn-show")).to_have_count(0)
    expect(page.locator(WINDOW)).to_have_count(0)


def test_the_advanced_settings_are_hidden_again_unless_the_setting_was_used(page: Page, an_administrator):  # noqa: F811
    told = {h["id"] for h in _ready(page, an_administrator, administrators=True)}
    advanced = "() => SettingsLevels.advanced()"
    assert page.evaluate(advanced) is False
    assert "tell-people" in told
    for name in [name for name in ("tell-people", "step-up-groups") if name in told]:
        _show(page, name)
        _pointed(page)
        assert page.evaluate(advanced) is True, name
        page.keyboard.press("Escape")
        expect(page.locator(TITLE)).to_be_visible()
        assert page.evaluate(advanced) is False, name
        page.keyboard.press("Escape")
    # Loaded again in the middle of it: there is no way back then.
    _show(page, "tell-people")
    _pointed(page)
    assert page.evaluate(advanced) is True
    page.reload()
    expect(page.locator("#nav-whats-new")).to_have_css("display", "flex", timeout=15000)
    assert page.evaluate(advanced) is False


# --------------------------------------------------------------------------- low and small windows

# What is pointed at begins with its name: the first words inside the ring. How much of them, and of all of it, lies
# under the words beside it.
COVERED = """() => {
    const at = (s) => document.querySelector(s).getBoundingClientRect();
    const [ring, box, bar] = [at('.wn-show-ring'), at('.wn-show-box'), at('.navbar')];
    const over = (r, b) => Math.max(0, Math.min(r.right, b.right) - Math.max(r.left, b.left))
        * Math.max(0, Math.min(r.bottom, b.bottom) - Math.max(r.top, b.top));
    let name = null;
    const walk = document.createTreeWalker(document.querySelector('#dashboard-screen'), NodeFilter.SHOW_TEXT);
    const range = document.createRange();       // one for all: a page with thousands of them stands still for seconds
    while (walk.nextNode()) {
        range.selectNodeContents(walk.currentNode);
        const r = range.getBoundingClientRect();
        if (!walk.currentNode.textContent.trim() || r.width < 4 || r.left < ring.left - 1 || r.right > ring.right + 1
            || r.top < ring.top - 1 || r.top > ring.bottom
            || getComputedStyle(walk.currentNode.parentElement).visibility !== 'visible'    // the closed account menu's
            || walk.currentNode.parentElement.closest('.wt-sr-only, .sr-only')) continue;
        if (!name || r.top < name.r.top - 1) name = { r, text: walk.currentNode.textContent.trim() };
    }
    const placeholder = !name;
    const r = name ? name.r : ring;
    const h = document.elementFromPoint(r.left + Math.min(r.width, 30) / 2, r.top + r.height / 2);
    return { name: name && name.text, hidden: over(r, box) + (placeholder ? 0 : over(r, bar) * (ring.top > 60 ? 1 : 0)),
        reached: !!h && !h.closest('.wn-show'), covered: over(ring, box) / (ring.width * ring.height),
        box: [box.left, box.top, box.right, box.bottom], small: !!document.querySelector('.wn-show-box.is-small'),
        page: [window.scrollY, document.documentElement.scrollHeight] };
}"""


# Where the ring, the words and the page are.
STANDS = """() => [...['.wn-show-ring', '.wn-show-box'].flatMap((s) => { const r = document.querySelector(s)
    .getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; }), window.scrollY,
    document.documentElement.scrollHeight]"""


def _at_rest(page: Page, looks: int):
    """What is covered when the page and the pointer have stood still for so many looks. Settings draws long lists
    late, and in Safari what stands below them jumps for a moment; a pointer that never comes to rest is a fault."""
    before, same = None, 0
    for _ in range(50):
        now = page.evaluate(STANDS)
        same = same + 1 if now == before else 0
        if same == looks:
            return page.evaluate(COVERED)
        before = now
        page.wait_for_timeout(100)
    return {**page.evaluate(COVERED), "restless": True}


def _names_stay_in_sight(page: Page, highlights, looks=3):
    once = {h["target"]: h for h in reversed(highlights) if h.get("target")}
    bad = []
    for size, h in [(size, h) for size in LOW for h in once.values()]:
        page.set_viewport_size(size)
        _show(page, h["id"])
        _pointed(page)
        got = _at_rest(page, looks)
        left, top, right, bottom = got["box"]
        if got.get("restless") or got["hidden"] or not got["reached"] or got["covered"] > .34 or left < 0 or top < 0 \
                or right > size["width"] or bottom > size["height"]:
            bad.append((h["target"], size, got))
        expect(page.locator(STOP)).to_be_visible()
        page.keyboard.press("Escape")
        expect(page.locator(TITLE)).to_have_text(h["title"])
        page.keyboard.press("Escape")
        expect(page.locator(WINDOW)).to_have_count(0)
    assert once and not bad, bad


@pytest.mark.usefixtures("receivers_enabled")
@BOTH_SKINS
def test_on_a_low_window_the_words_leave_the_name_of_the_thing_in_sight(page: Page, person, skin, theme):  # noqa: F811
    _names_stay_in_sight(page, _ready(page, person, skin, theme, LOW[0]))


@BOTH_SKINS
def test_on_a_low_window_the_words_leave_a_settings_name_in_sight(page: Page, an_administrator, skin,  # noqa: F811
                                                                  theme):
    told = _ready(page, an_administrator, skin, theme, LOW[0], administrators=True)
    _names_stay_in_sight(page, [h for h in told if h["for"] == "administrators"], looks=8)


def test_a_page_that_scrolls_by_itself_keeps_the_thing_and_who_scrolls_is_left_alone(page: Page,
                                                                                     an_administrator):  # noqa: F811
    """A page that is shorter while a list on it is drawn again scrolls by that, and does not scroll back."""
    _ready(page, an_administrator, size=LOW[3], administrators=True)
    _show(page, "step-up-groups")
    _pointed(page)
    there = _at_rest(page, 5)
    assert there["name"] and there["page"][0] > 480, "it stands below the first screen"
    scrolled = page.evaluate("""() => {
        const page = document.querySelector('#settings-section');
        page.style.display = 'none';
        document.documentElement.getBoundingClientRect();       // measured meanwhile, as a page does that draws
        page.style.display = '';
        return window.scrollY; }""")
    assert scrolled == 0
    again = _at_rest(page, 5)
    assert again["name"] == there["name"] and again["reached"], (there, again)
    page.mouse.move(450, 240)
    for _ in range(60):                         # a turn of the wheel at a time: Firefox takes no more than a page of it
        page.mouse.wheel(0, -200)
        page.wait_for_timeout(50)
        if page.evaluate("() => window.scrollY") == 0:
            break
    page.wait_for_timeout(300)
    assert page.evaluate("() => window.scrollY") == 0


@BOTH_SKINS
def test_on_a_low_window_the_text_and_show_me_are_in_sight(page: Page, an_administrator, skin, theme):  # noqa: F811
    """For every highlight, the longest too, with none of them scrolled. And each has its dot in sight."""
    told = _ready(page, an_administrator, skin, theme, LOW[0], administrators=True)
    for size, name in [(size, h["id"]) for size in LOW for h in told]:
        page.set_viewport_size(size)
        _open(page, name)
        for _ in range(20):                     # it may take a moment to be drawn for good, on a busy computer
            out = page.evaluate("""(sel) => { const body = document.querySelector('#whats-new-window .modal-body')
                    .getBoundingClientRect();
                const foot = document.querySelector('#whats-new-window .modal-footer').getBoundingClientRect();
                return sel.map((s) => document.querySelector(s)).filter(Boolean).map((n) => n.getBoundingClientRect())
                    .map((r) => [Math.round(body.top - r.top),
                        Math.round(r.bottom - Math.min(body.bottom, foot.top))]); }""", [TITLE, SHOW_ME])
            inside = all(over <= 0 and under <= 0 for over, under in out)
            if inside:
                break
            page.wait_for_timeout(50)
        assert inside, (size, name, out)
        aside = page.evaluate("""() => { const box = (s) => document.querySelector(`#whats-new-window ${s}`)
                .getBoundingClientRect();
            const foot = box('.modal-footer'), first = box('.wt-dot:first-child'), last = box('.wt-dot:last-child');
            return [foot.left - first.left, last.right - foot.right].map(Math.round); }""")
        assert max(aside) <= 0, (name, "a dot is cut off", aside)
        page.keyboard.press("Escape")
        expect(page.locator(WINDOW)).to_have_count(0)


@BOTH_SKINS
def test_what_a_drawing_says_ends_inside_it(page: Page, an_administrator, skin, theme):  # noqa: F811
    """On a phone too: what has no room ends in dots, and is not cut off in the middle of a letter."""
    told = _ready(page, an_administrator, skin, theme, PHONE, administrators=True)
    for size in (PHONE, {"width": 320, "height": 800}):
        page.set_viewport_size(size)
        for h in told:
            _open(page, h["id"])
            expect(page.locator(f"{WINDOW} .wt-stage")).to_be_visible()
            cut = page.evaluate("""() => Array.from(document.querySelectorAll('#whats-new-window .wt-stage *'))
                .filter((n) => n.clientWidth && n.scrollWidth > n.clientWidth && n.textContent
                    && getComputedStyle(n).textOverflow !== 'ellipsis')
                .map((n) => [n.className, n.textContent, n.scrollWidth - n.clientWidth])""")
            assert cut == [], (size, h["id"], cut)
            page.keyboard.press("Escape")
            expect(page.locator(WINDOW)).to_have_count(0)


# --------------------------------------------------------------------------- the dot

def test_a_tab_the_person_comes_back_to_drops_the_dot_seen_elsewhere(page: Page, person):  # noqa: F811
    _updated(person)
    _sign_in(page, person)
    dot = page.locator("#nav-whats-new-dot")
    expect(dot).to_be_visible()
    page.wait_for_load_state("networkidle")
    now = person["client"].get("/users/me/preferences").json()["whats_new"]["version"]
    assert person["client"].post("/users/me/whats-new", json={"seen": now}).ok
    page.evaluate("() => document.dispatchEvent(new Event('visibilitychange'))")
    expect(dot).to_be_hidden()
    expect(page.locator("#whats-new-card")).to_be_hidden()


def test_the_dots_show_in_forced_colours(page: Page, person, browser_name):  # noqa: F811
    if browser_name == "webkit":
        pytest.skip("WebKit has no forced colours")
    _updated(person)
    _sign_in(page, person, size=PHONE)
    page.emulate_media(forced_colors="active")
    for dot in ("#nav-whats-new-dot", "#mobile-nav-toggle .menu-dot"):
        paint, under = page.locator(dot).evaluate("""(n) => { const c = getComputedStyle(n).backgroundColor;
            const canvas = document.createElement('i'); canvas.style.cssText = 'background: Canvas;';
            document.body.appendChild(canvas); const u = getComputedStyle(canvas).backgroundColor; canvas.remove();
            return [c, u]; }""")
        assert paint != under, (dot, paint)
