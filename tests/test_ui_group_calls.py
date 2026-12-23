"""UI: a group call among three real browsers (static/js/group_calls.js, app/core/group_calls.py).

Three Chromium browsers, each with a fake microphone and camera, sign in as three people of one group conversation:

  * the bar above the conversation offers a group call; one starts it, the other two see the card with how many
    are in it and join; every two of them connect browser to browser with the sound arriving both ways;
  * a reload of one of them moves its place to the new page: the others drop the old connection and take the new
    one, and the sound flows again on every connection;
  * joining from a second tab while in the call moves the place there: the first tab leaves the call and stops its
    microphone, and the others connect to the new tab;
  * a muted microphone shows on the others' tiles;
  * the card can be put away and comes back by its quiet button;
  * as each leaves, the others' connections to it close; the last one ends the call, the card goes and the bar
    offers a call again; every microphone the pages opened is stopped;
  * a direct conversation shows no group-call bar;
  * at 1280 px with the conversation's details open beside it, the card keeps its title on one line: its buttons go
    under its words;
  * the line that says there is no encryption key yet waits until the call no longer fills the window;
  * nothing of this writes an error to the console.
"""
import pytest
from playwright.sync_api import Page, expect

from conftest import ApiClient, BASE_URL, unique
from _page_wait import wait_until_true
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_group_calls import group_calls_on  # noqa: F401 -- and group calls, besides
from test_api_profile_photo import picture, send_photo
from test_ui_key_reminder import AVATAR_MARK, LINE, _the_minute_passes, allowed  # noqa: F401 -- a fixture

pytestmark = pytest.mark.ui

MEDIA_FLAGS = ["--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream",
               "--autoplay-policy=no-user-gesture-required"]

# Every microphone, camera and screen track the page is given, so a test can see whether any is left running.
TRACKS = """(() => {
    window.__tracks = [];
    const md = navigator.mediaDevices;
    const real = md.getUserMedia.bind(md);
    md.getUserMedia = async (c) => { const s = await real(c); s.getTracks().forEach((t) => window.__tracks.push(t)); return s; };
    // A screen shown too, wrapped where the browser keeps it, so a page's own script can still take it away.
    const shown = window.MediaDevices && MediaDevices.prototype.getDisplayMedia;
    if (shown) {
        MediaDevices.prototype.getDisplayMedia = async function (c) {
            const s = await shown.call(this, c);
            s.getTracks().forEach((t) => window.__tracks.push(t));
            return s;
        };
    }
})();"""


@pytest.fixture
def browsers(playwright, browser_type_launch_args):
    """One browser for each person, as each has a device of their own."""
    args = dict(browser_type_launch_args)
    args["args"] = list(args.get("args") or []) + MEDIA_FLAGS
    made = [playwright.chromium.launch(**args) for _ in range(3)]
    yield made
    for b in made:
        b.close()


@pytest.fixture
def trio(admin):
    made = [admin.create_user(username=unique(n)) for n in ("ada", "bob", "cyd")]
    yield made
    for u in made:
        try:
            admin.delete_user(u["id"])
        except Exception:  # noqa: BLE001
            pass


def _sign_in(page: Page, user):
    page.goto("/")
    expect(page.locator("#login-screen")).to_be_visible()
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
    page.wait_for_timeout(800)


def _sign_in_here(page: Page, user):
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")


def _page(browser, user, errors):
    ctx = browser.new_context(base_url=BASE_URL, permissions=["microphone", "camera"])
    ctx.add_init_script(TRACKS)
    page = ctx.new_page()
    page.on("console", lambda m: errors.append(f"{user['_username']}: {m.text}") if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(f"{user['_username']}: {e}"))
    _sign_in(page, user)
    return page


def _open(page: Page, title: str):
    page.click("#nav-chats")
    item = page.locator(".chat-item", has_text=title)
    expect(item.first).to_be_visible(timeout=10000)
    item.first.click()
    expect(page.locator(".chat-head-title")).to_have_text(title)


def _mesh(pages, timeout=30000):
    n = len(pages)
    for p in pages:
        p.wait_for_function(
            "(n) => { const c = window.GroupCalls._state.call; if (!c || c.people.size !== n - 1) return false;"
            " for (const peer of c.people.values()) if (peer.pc.connectionState !== 'connected') return false;"
            " return true; }", arg=n, timeout=timeout)


def _sound_flows(page: Page, timeout=15000):
    """Sound arrives from every other person, more than a moment's worth."""
    wait_until_true(page, """async () => {
        const c = window.GroupCalls._state.call;
        if (!c || !c.people.size) return false;
        for (const peer of c.people.values()) {
            let got = 0;
            (await peer.pc.getStats()).forEach((s) => { if (s.type === 'inbound-rtp' && s.kind === 'audio') got += s.bytesReceived || 0; });
            if (got < 2000) return false;
        }
        return true;
    }""", timeout=timeout)


def test_three_people_call_reload_and_leave(browsers, trio):
    ada, bob, cyd = trio
    c = ApiClient(BASE_URL)
    c.login(ada["_username"], ada["_password"])
    title = unique("Team")
    r = c.post("/chat/conversations", json={"people": [bob["id"], cyd["id"]], "title": title})
    assert r.status_code in (200, 201), r.text
    direct = c.post("/chat/conversations", json={"people": [bob["id"]]})
    assert direct.status_code in (200, 201), direct.text
    assert send_photo(c, picture(20, 200, 40)).status_code == 200

    errors = []
    a, b, d = (_page(br, u, errors) for br, u in zip(browsers, trio))
    for p in (a, b, d):
        _open(p, title)

    # ada starts; the others see the card and join. Group calls are a preview, and both say so.
    expect(a.locator(".group-call-start-btn", has_text="Start a group call")).to_be_visible()
    expect(a.locator(".group-call-start .group-call-preview")).to_have_text("Preview")
    a.locator(".group-call-start-btn", has_text="Start a group call").click()
    expect(a.locator(".group-call-stage")).to_be_visible(timeout=15000)
    for p in (b, d):
        card = p.locator(".group-call-card")
        expect(card).to_be_visible(timeout=15000)
        expect(card).to_contain_text("A group call is going on")
        expect(card.locator(".group-call-card-title .group-call-preview")).to_have_text("Preview")
        card.get_by_role("button", name="Join", exact=True).click()
        expect(p.locator(".group-call-stage")).to_be_visible(timeout=15000)
    _mesh([a, b, d])
    for p in (a, b, d):
        _sound_flows(p)
    expect(a.locator(".group-call-tile")).to_have_count(3)
    # ada's tile shows her photo to the others, and nobody else has one.
    for p in (b, d):
        tile = p.locator(f".group-call-tile[data-user='{ada['id']}'] .group-call-avatar")
        expect(tile.locator("img.person-photo")).to_have_count(1, timeout=10000)
        expect(p.locator(".group-call-tile img.person-photo")).to_have_count(1)

    # bob mutes: the others' tiles show it.
    b.locator(".group-call-stage").get_by_role("button", name="Mute", exact=True).click()
    for p in (a, d):
        expect(p.locator(f".group-call-tile[data-user='{bob['id']}'] .group-call-mic")).to_be_visible(timeout=10000)

    # cyd reloads: the place moves to the new page and every connection comes back.
    d.reload()
    d.wait_for_selector("#login-screen.active, #dashboard-screen.active", timeout=15000)
    if d.locator("#login-screen.active").count():
        _sign_in_here(d, cyd)
    expect(d.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    d.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
    _open(d, title)
    d.locator(".group-call-card").get_by_role("button", name="Join", exact=True).click()
    _mesh([a, b, d])
    for p in (a, d):
        _sound_flows(p)

    # cyd joins from a second tab while the first is in the call: the place moves to the new tab, the first leaves
    # the call and stops its microphone, and the others take the new tab's connection with the sound flowing.
    old_tab = d
    d = old_tab.context.new_page()
    d.on("console", lambda m: errors.append(f"{cyd['_username']} (tab 2): {m.text}") if m.type == "error" else None)
    d.on("pageerror", lambda e: errors.append(f"{cyd['_username']} (tab 2): {e}"))
    d.goto("/")
    d.wait_for_selector("#login-screen.active, #dashboard-screen.active", timeout=15000)
    if d.locator("#login-screen.active").count():
        _sign_in_here(d, cyd)
    expect(d.locator("#dashboard-screen")).to_be_visible(timeout=15000)
    d.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
    _open(d, title)
    card = d.locator(".group-call-card")
    expect(card).to_contain_text("A group call is going on", timeout=15000)
    card.get_by_role("button", name="Join", exact=True).click()
    old_tab.wait_for_function("() => !window.GroupCalls.inCall()", timeout=15000)
    expect(old_tab.locator(".group-call-stage")).to_have_count(0)
    _mesh([a, b, d])
    for p in (a, b, d):
        _sound_flows(p)
    assert old_tab.evaluate("() => window.__tracks.filter((t) => t.readyState !== 'ended').length") == 0
    for p in (a, b):
        assert p.evaluate("(id) => window.GroupCalls._state.call.people.get(id).device", cyd["id"]) == \
            d.evaluate("() => window.GroupCalls._device")

    # Each tile is watched for its size while it is in the grid, and no longer once taken away.
    a.evaluate("""() => {
        const sizes = window.GroupCalls._state.call.tileSizes;
        window.__unwatched = [];
        const unobserve = sizes.unobserve.bind(sizes);
        sizes.unobserve = (tile) => { window.__unwatched.push(tile.dataset.user); unobserve(tile); };
    }""")

    # The card shrinks into a quiet button when put away, and comes back from it (on a page outside the call).
    for p in (b,):
        p.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
        p.wait_for_function("() => !window.GroupCalls.inCall()", timeout=10000)
    card = b.locator(".group-call-card")
    expect(card).to_be_visible(timeout=10000)
    card.get_by_role("button", name="Put away the call card").click()
    expect(b.locator(".group-call-quiet")).to_be_visible()
    b.locator(".group-call-quiet").click()
    expect(b.locator(".group-call-card")).to_be_visible()

    # The others drop bob; the last to leave ends the call: the card goes, the bar offers a call again.
    for p in (a, d):
        p.wait_for_function("() => window.GroupCalls._state.call && window.GroupCalls._state.call.people.size === 1",
                            timeout=10000)
    expect(a.locator(".group-call-tile")).to_have_count(2)
    assert a.evaluate("() => window.__unwatched") == [str(bob["id"])]
    for p in (a, d):
        p.locator(".group-call-stage").get_by_role("button", name="Leave the call").click()
        p.wait_for_function("() => !window.GroupCalls.inCall()", timeout=10000)
    for p in (a, b, d):
        expect(p.locator(".group-call-card")).to_have_count(0, timeout=15000)
        expect(p.locator(".group-call-start-btn", has_text="Start a group call")).to_be_visible(timeout=10000)
        assert p.evaluate("() => window.__tracks.filter((t) => t.readyState !== 'ended').length") == 0

    # A direct conversation has no group-call bar.
    a.click("#nav-chats")
    a.locator(".chat-item", has_text=bob["_username"]).first.click()
    expect(a.locator(".chat-head-title")).to_have_text(bob["_username"])
    expect(a.locator(".group-call-start-btn")).to_have_count(0)

    assert errors == [], errors


def test_the_card_keeps_its_title_on_one_line_beside_the_details(browsers, trio):
    """A laptop's window, 1280 px wide, with the conversation's details open: the chat column is narrow, and the
    card's buttons go under its words rather than squeezing its title into a narrow column."""
    ada, bob, cyd = trio
    c = ApiClient(BASE_URL)
    c.login(ada["_username"], ada["_password"])
    title = unique("Team")
    r = c.post("/chat/conversations", json={"people": [bob["id"], cyd["id"]], "title": title})
    assert r.status_code in (200, 201), r.text
    errors = []
    a, b = (_page(br, u, errors) for br, u in zip(browsers, (ada, bob)))
    b.set_viewport_size({"width": 1280, "height": 800})
    for p in (a, b):
        _open(p, title)
    if b.locator("#chats-section .chat-shell.detail-closed").count():
        b.locator("#chat-main-head").get_by_role("button", name="Details").click()
    expect(b.locator("#chats-section .chat-shell.detail-closed")).to_have_count(0)
    a.locator(".group-call-start-btn", has_text="Start a group call").click()
    card = b.locator(".group-call-card")
    expect(card).to_be_visible(timeout=15000)
    expect(card.locator(".group-call-card-title")).to_contain_text("A group call is going on")
    # The page may draw the card again as the call's count changes: measured once it has a size.
    sizes = b.wait_for_function("""() => {
        const c = document.querySelector('.group-call-card');
        const box = (e) => e.getBoundingClientRect();
        if (!c || !box(c).height || !c.querySelector('.group-call-preview')) return null;
        return { title: box(c.querySelector('.group-call-card-title')).height,
                 mark: box(c.querySelector('.group-call-preview')).height,
                 card: [box(c).left, box(c).right],
                 buttons: [...c.querySelectorAll('.group-call-card-actions > *')]
                     .map((e) => [box(e).left, box(e).right]) };
    }""", timeout=15000).json_value()
    # One line: the title is about as tall as the Preview mark it holds (two lines would be twice that).
    assert sizes["title"] < 1.6 * sizes["mark"], sizes
    # Every button within the card.
    assert sizes["buttons"] and all(sizes["card"][0] <= left and right <= sizes["card"][1] + 0.5
                                    for left, right in sizes["buttons"]), sizes
    assert errors == [], errors


def test_the_line_about_the_encryption_key_waits_while_the_call_fills_the_window(browsers, trio, allowed):  # noqa: F811
    """A group call's window is not marked as a dialog (static/js/key-reminder.js). Mutation: only dialogs asked for:
    the line comes under the call, caught."""
    c = ApiClient(BASE_URL)
    c.login(trio[0]["_username"], trio[0]["_password"])
    title = unique("Team")
    r = c.post("/chat/conversations", json={"people": [p["id"] for p in trio[1:]], "title": title})
    assert r.status_code in (200, 201), r.text
    allowed(False)
    errors = []
    page = _page(browsers[0], trio[0], errors)
    _open(page, title)
    page.locator(".group-call-start-btn", has_text="Start a group call").click()
    stage = page.locator(".group-call-stage")
    expect(stage).to_be_visible(timeout=15000)

    allowed(True)
    _the_minute_passes(page)
    page.wait_for_function("(mark) => !document.querySelector(mark).hidden", arg=AVATAR_MARK, timeout=10000)
    page.wait_for_timeout(2500)                                 # the line asks again every second
    expect(page.locator(LINE)).to_be_hidden()
    stage.get_by_role("button", name="Make the call small").click()
    expect(page.locator(LINE)).to_be_visible(timeout=5000)
    stage.get_by_role("button", name="Leave the call").click()
    expect(stage).to_have_count(0)
    assert errors == []
