"""UI: what stays at the top of a conversation while it is scrolled (static/css/chat.css, group_calls.css).

  * the day of the messages in view stays at the top, on a strip of its own: no line of a message is ever partly
    behind it, and no two days show at one height, at any place the list is scrolled to, on a wide screen and on a
    phone's;
  * nor does a line of the message behind show above that strip on a screen whose pixels are not whole CSS pixels;
  * a message reached with the arrow keys is below that strip, not under it;
  * the bar that offers a group call ends in a line, with room under its buttons: messages go under the line, not
    right under the buttons;
  * someone at the newest message stays at it when a call's card comes above the list or their own message grows to
    several lines below it; someone reading further up is not moved, nor is someone who goes up at that
    moment.
"""
import base64
from datetime import datetime, timedelta

import pytest
from playwright.sync_api import Page, expect

from _call_keyed import V1, key_of
from conftest import BASE_URL, personal, unique
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_group_calls import group_calls_on  # noqa: F401 -- and group calls, besides
from test_ui_chat import _client, _direct, _login, _open_chats, errors, pair  # noqa: F401

pytestmark = pytest.mark.ui

# At every 2 pixels of height in the top of the list, what is drawn there from left to right: the day strip or chip on
# top (its day), or not one. What a strip does not paint (a transparent one) is looked through.
DRAWN = """(top) => {
    const s = document.querySelector('.chat-main .chat-scroll');
    s.scrollTop = top;
    const list = s.querySelector('.chat-messages').getBoundingClientRect();
    const box = s.getBoundingClientRect();
    s.querySelectorAll('.chat-day, .chat-day span').forEach((n) => { n.style.pointerEvents = 'auto'; });
    const clear = (n) => ['transparent', 'rgba(0, 0, 0, 0)'].includes(getComputedStyle(n).backgroundColor);
    const rows = [];
    for (let y = box.top + 1; y < box.top + 90; y += 2) {
        const days = new Set();
        let strip = 0, text = 0;
        for (let x = list.left + 2; x < list.right - 2; x += 6) {
            const on = document.elementsFromPoint(x, y).find((n) => !n.classList.contains('chat-day') || !clear(n));
            const day = on && on.closest('.chat-day');
            if (day) { strip += 1; days.add(day.textContent); }
            else if (on && on.closest('.chat-bubble, .chat-msg-head')) text += 1;
        }
        rows.push({ y: Math.round(y - box.top), strip, text, days: [...days] });
    }
    return { at: s.scrollTop, rows };
}"""


@pytest.fixture(autouse=True)
def answers_let_go(page: Page):
    """A request for messages still on its way when a test ends must not fail it (or the next one)."""
    yield
    page.unroute_all(behavior="ignoreErrors")


def _three_days(page: Page, writer, cid, n=24):
    """A conversation of ``n`` long messages, shown as written over three days (the page is given other times)."""
    for i in range(n):
        assert writer.post(f"/chat/conversations/{cid}/messages",
                           json={"text": f"Message {i}: " + "words that fill the whole line of a bubble " * 4}
                           ).status_code == 200
    noon = datetime.utcnow().replace(hour=12, minute=0, second=0, microsecond=0)      # far from any midnight

    def older(route):
        answer = route.fetch()
        body = answer.json()
        messages = body.get("messages", [])
        for k, m in enumerate(messages):                        # the three days before today, a third of them each
            m["created_at"] = (noon - timedelta(days=3 - k * 3 // len(messages)) + timedelta(minutes=k)).isoformat()
        route.fulfill(response=answer, json=body)
    page.route(f"**/chat/conversations/{cid}/messages*", older)


def _open(page: Page, name: str):
    _open_chats(page)
    page.locator(".chat-item", has_text=name).first.click()
    expect(page.locator(".chat-main .chat-row").first).to_be_attached(timeout=10000)
    expect(page.locator(".chat-main .chat-day")).to_have_count(3, timeout=10000)


@pytest.mark.parametrize("size", [(1280, 800), (390, 844)], ids=["wide", "phone"])
def test_the_day_at_the_top_never_hides_part_of_a_line_or_meets_another_day(page: Page, pair, errors, size):  # noqa: F811
    """Mutations: the strip without its background, or narrower than the list: caught."""
    ada, bob = pair
    page.set_viewport_size({"width": size[0], "height": size[1]})
    bob_c = _client(bob)
    cid = _direct(bob_c, ada)
    _three_days(page, bob_c, cid)
    _login(page, ada["_username"], ada["_password"])
    if size[0] < 760:
        # As a link in the page: of an address typed into the open tab WebKit does not say that it is no step back.
        page.evaluate("(to) => { location.hash = to; }", f"#chat={cid}")
        expect(page.locator(".chat-main .chat-day")).to_have_count(3, timeout=15000)
    else:
        _open(page, bob["_username"])
    end, turns = page.evaluate("""() => {
        const s = document.querySelector('.chat-main .chat-scroll');
        s.scrollTop = 0;
        const top = s.getBoundingClientRect().top;
        return [s.scrollHeight - s.clientHeight,
                [...s.querySelectorAll('.chat-day')].map((d) => Math.round(d.getBoundingClientRect().top - top))];
    }""")
    assert end > 800, "the conversation is not longer than the page"
    # All along the list, and closely where one day gives way to the next.
    places = sorted({*range(60, end, 101), *(t + d for t in turns[1:] for d in range(-70, 30, 7) if 60 < t + d < end)})
    assert len(places) > 25, (turns, end)
    wrong, met, seen = [], [], set()
    for top in places:
        drawn = page.evaluate(DRAWN, top)
        for row in drawn["rows"]:
            seen.update(row["days"])
            if row["strip"] and row["text"]:
                wrong.append((drawn["at"], row))
            if len(row["days"]) > 1:
                met.append((drawn["at"], row))
        assert any(r["strip"] for r in drawn["rows"]), f"no day at the top, scrolled to {drawn['at']}"
    assert len(seen) == 3, seen
    assert not wrong, f"{len(wrong)} heights where a day covers part of a line: {wrong[:3]}"
    assert not met, f"{len(met)} heights where two days meet: {met[:3]}"
    assert errors == []


# How many rows of the picture's pixels are red, read on a blank page of its own.
RED_ROWS = """async (png) => {
    const bytes = Uint8Array.from(atob(png), (c) => c.charCodeAt(0));
    const picture = await createImageBitmap(new Blob([bytes], { type: 'image/png' }));
    const canvas = new OffscreenCanvas(picture.width, picture.height).getContext('2d');
    canvas.drawImage(picture, 0, 0);
    // In the middle: where the place is no whole pixel of the screen, WebKit's picture begins one before it.
    let red = 0, x = Math.floor(picture.width / 2);
    for (let y = 0; y < picture.height; y += 1) {
        const [r, g, b] = canvas.getImageData(x, y, 1, 1).data;
        if (r > 200 && g < 200 && b < 200) red += 1;
    }
    return red;
}"""


@pytest.mark.parametrize("scale", [1.25, 1.5, 2.625])
def test_no_line_of_a_message_shows_above_the_day_at_the_top(browser, pair, scale):  # noqa: F811
    """A display at 125 or 150 %, and a phone's. Mutations: the strip flush with the list's edge; the list without its
    border; the list's own edge drawn (at 150 %, half a pixel or one lower): caught."""
    ada, bob = pair
    bob_c = _client(bob)
    cid = _direct(bob_c, ada)
    ctx = browser.new_context(base_url=BASE_URL, viewport={"width": 1280, "height": 800}, device_scale_factor=scale)
    try:
        page, blank = ctx.new_page(), ctx.new_page()
        page.bring_to_front()
        _three_days(page, bob_c, cid)
        _login(page, ada["_username"], ada["_password"])
        _open(page, bob["_username"])

        def rule(css):
            # A style sheet of the test's own: it holds when the page draws its messages anew.
            page.evaluate("""(css) => { const own = new CSSStyleSheet(); own.replaceSync(css);
                document.adoptedStyleSheets = [...document.adoptedStyleSheets, own]; }""", css)
        # The messages as one red surface, so that any of it above the strip is plain to see.
        rule(".chat-main .chat-row { background: #f00 !important; margin-top: 0 !important; border-radius: 0 !important; }")

        def red_places():
            seen = []
            for top in (60, 61, 97.3, 150.5, 203.62, 260.25, 333.33, 412.9, 555.15, 811.45, 1003.8, 1200.2):
                at = page.evaluate("""(y) => {
                    const s = document.querySelector('.chat-main .chat-scroll');
                    s.scrollTop = y;
                    const r = s.getBoundingClientRect();
                    const list = s.querySelector('.chat-messages').getBoundingClientRect();
                    return { x: list.left + 4, y: r.top };
                }""", top)
                shot = page.screenshot(clip={"x": int(at["x"]), "y": int(at["y"]) - 1, "width": 2, "height": 8})
                if blank.evaluate(RED_ROWS, base64.b64encode(shot).decode()):
                    seen.append(top)
            return seen
        assert red_places() == []
        # Where the list begins matters: on an odd or an even pixel of the screen, or between two of them.
        for lower in (0.5, 1, 1.5):
            rule(".chat-main .chat-scroll { margin-top: %spx !important; }" % lower)
            assert red_places() == [], f"with the list {lower} pixels lower"
        # The same look does see a message above the strip: the strip moved down by 3 pixels.
        rule(".chat-main .chat-day { top: 3px !important; }")
        assert len(red_places()) >= 6, "the picture would not show a line above the strip"
        page.unroute_all(behavior="ignoreErrors")
    finally:
        ctx.close()


def test_a_message_reached_with_the_arrow_keys_is_below_the_day_at_the_top(page: Page, pair, errors):  # noqa: F811
    """Mutations: without the rows' scroll-margin-top the message stops under the strip: caught. The focus alone, which
    in Firefox does not move the list to a message partly in view: caught there."""
    ada, bob = pair
    bob_c = _client(bob)
    cid = _direct(bob_c, ada)
    _three_days(page, bob_c, cid)
    _login(page, ada["_username"], ada["_password"])
    _open(page, bob["_username"])
    page.locator(".chat-main .chat-row").last.focus()
    reached = set()
    for _ in range(18):
        page.keyboard.press("ArrowUp")
        where = page.evaluate("""() => {
            const row = document.activeElement.closest('.chat-row');
            const top = document.querySelector('.chat-main .chat-scroll').getBoundingClientRect().top;
            const r = row.getBoundingClientRect();
            const day = [...document.querySelectorAll('.chat-main .chat-day')]
                .map((d) => d.getBoundingClientRect()).filter((d) => d.top <= top + 12).map((d) => d.bottom);
            return { id: row.dataset.messageId, under: Math.round(Math.max(top, ...day) - r.top) };
        }""")
        assert where["under"] <= 0, f"{where['under']} pixels of the message are under the day at the top"
        reached.add(where["id"])
    assert len(reached) >= 15, "the arrow keys did not move through the messages"
    assert errors == []


def test_messages_go_under_a_line_below_the_group_call_buttons(page: Page, pair, admin, group_calls_on, errors):  # noqa: F811
    """Mutation: the bar without its line or the room under its buttons: caught."""
    ada, bob = pair
    cyd = admin.create_user(username=unique("cyd"))
    try:
        bob_c = _client(bob)
        title = unique("Plans")
        made = bob_c.post("/chat/conversations", json={"people": [ada["id"], cyd["id"]], "title": title})
        assert made.status_code == 200, made.text
        _three_days(page, bob_c, made.json()["conversation"]["id"])
        _login(page, ada["_username"], ada["_password"])
        _open(page, title)
        expect(page.locator(".chat-main .group-call-start-btn").first).to_be_visible(timeout=10000)
        got = page.evaluate("""() => {
            const bar = document.querySelector('.chat-main .group-call-bar');
            const b = bar.getBoundingClientRect();
            const button = Math.max(...[...bar.querySelectorAll('button')].map((n) => n.getBoundingClientRect().bottom));
            return { room: b.bottom - button, line: parseFloat(getComputedStyle(bar).borderBottomWidth),
                     gap: document.querySelector('.chat-main .chat-scroll').getBoundingClientRect().top - b.bottom };
        }""")
        assert got["line"] >= 0.5 and got["room"] >= 6 and abs(got["gap"]) < 1, got
        assert errors == []
    finally:
        admin.delete_user(cyd["id"])


PLACE = """() => {
    const s = document.querySelector('.chat-main .chat-scroll');
    return { top: s.scrollTop, left: s.scrollHeight - s.scrollTop - s.clientHeight, height: s.clientHeight };
}"""


def test_the_newest_message_stays_in_view_when_the_list_gets_shorter(page: Page, pair, admin, group_calls_on, errors):  # noqa: F811
    """Mutations: without the watch on the list's height the newest message goes under the message box; with one that
    does not ask where the reader is, the reader further up is moved: both caught."""
    ada, bob = pair
    cyd = admin.create_user(username=unique("cyd"))
    try:
        bob_c = _client(bob)
        title = unique("Plans")
        made = bob_c.post("/chat/conversations", json={"people": [ada["id"], cyd["id"]], "title": title})
        assert made.status_code == 200, made.text
        cid = made.json()["conversation"]["id"]
        _three_days(page, bob_c, cid)
        _login(page, ada["_username"], ada["_password"])
        _open(page, title)
        page.wait_for_function(f"() => ({PLACE})().left < 2", timeout=10000)
        start = page.evaluate(PLACE)

        card = start
        if not personal():          # calls are pinned off there (conftest.CALLS_AND_ROOMS_PINNED)
            call = bob_c.post(f"/chat/conversations/{cid}/group-call",
                              json={"kind": "audio", "device": "groupTabBBBBBBBB", "media": V1,
                                    "key": key_of("groupTabBBBBBBBB")})
            assert call.status_code == 200, call.text
            page.wait_for_function(f"(h) => ({PLACE})().height < h - 40", arg=start["height"], timeout=15000)
            page.wait_for_timeout(300)
            card = page.evaluate(PLACE)
            assert card["left"] < 2, f"the call's card moved the newest message {card['left']} pixels out of view"

        box = page.locator(".chat-main .chat-input")
        box.fill("one\ntwo\nthree\nfour\nfive\nsix")
        page.wait_for_function(f"(h) => ({PLACE})().height < h - 40", arg=card["height"], timeout=10000)
        page.wait_for_timeout(300)
        tall = page.evaluate(PLACE)
        assert tall["left"] < 2, f"writing several lines moved the newest message {tall['left']} pixels out of view"

        # Further up, the same changes move nothing.
        box.fill("")
        page.wait_for_function(f"(h) => ({PLACE})().height > h + 40", arg=tall["height"], timeout=10000)
        page.evaluate("() => { document.querySelector('.chat-main .chat-scroll').scrollTop = 300; }")
        page.wait_for_timeout(300)
        up = page.evaluate(PLACE)
        assert abs(up["top"] - 300) < 2 and up["left"] > 300, up
        box.fill("one\ntwo\nthree\nfour\nfive\nsix")
        page.wait_for_function(f"(h) => ({PLACE})().height < h - 40", arg=up["height"], timeout=10000)
        page.wait_for_timeout(300)
        assert abs(page.evaluate(PLACE)["top"] - 300) < 2, "someone reading further up was moved"
        assert errors == []
    finally:
        admin.delete_user(cyd["id"])


def test_a_move_at_the_moment_the_list_gets_shorter_is_the_persons(page: Page, pair, errors):  # noqa: F811
    """Someone goes up from the newest message just as the list gets shorter: they are not taken back down.

    Mutation: a list of another height taken for a phone that was turned, where the browser moves it by itself: caught."""
    ada, bob = pair
    bob_c = _client(bob)
    _three_days(page, bob_c, _direct(bob_c, ada))
    _login(page, ada["_username"], ada["_password"])
    _open(page, bob["_username"])
    page.wait_for_function(f"() => ({PLACE})().left < 2", timeout=10000)
    page.wait_for_timeout(300)
    start = page.evaluate(PLACE)
    page.evaluate("""() => {
        const box = document.querySelector('.chat-main .chat-input');
        box.value = 'one\\ntwo\\nthree\\nfour\\nfive\\nsix';
        box.dispatchEvent(new Event('input', { bubbles: true }));
        document.querySelector('.chat-main .chat-scroll').scrollTop -= 400;
    }""")
    page.wait_for_function(f"(h) => ({PLACE})().height < h - 40", arg=start["height"], timeout=10000)
    page.wait_for_timeout(300)
    now = page.evaluate(PLACE)
    assert abs(start["top"] - 400 - now["top"]) < 2, f"taken from {start['top'] - 400} to {now['top']}"
    assert errors == []
