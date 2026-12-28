"""UI: an encrypted group call among real browsers, Chromium and Firefox in one call (static/js/group_calls.js,
static/js/group_call_crypto.js). The pages are the vault's own, with nothing of the test in what they encrypt with.

  * whoever keeps every frame on the way between any two of them finds none of what was said or shown, from the first
    one on, whichever browser offered;
  * a connection that ends, on another network or by itself, or with a page reloaded, is made anew with new keys, and
    the others go on; so do two offers that cross and one that is lost;
  * a vault that changes a key, a half, a line, a certificate or its list for one page gets no sound for it, and the
    page says what happened;
  * whoever left and goes on listening opens nothing;
  * the numbers of the check: heard, wrong, not given while somebody's page is held back or shows another name;
  * a vault that does not answer for 75 seconds ends a call of three, not one of two;
  * six people hear and see each other and check the call.
"""
import json
import os
import time

import pytest
from playwright.sync_api import expect

import _call_page as cp
from _group_call_browsers import crew  # noqa: F401
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_group_calls import group_calls_on  # noqa: F401 -- and group calls, besides

pytestmark = pytest.mark.ui

MIXED = ("chromium", "firefox", "chromium")
SIGN = "Encrypted between the people in this call"


def _nothing_readable(call, sender, receiver, media: str, least: int):
    """Of what left one page for another and came there, nothing holds a frame the microphone or camera gave, nor any
    piece of 12 bytes of it (a picture's first 10 may be read, by the browsers and a relay)."""
    where, end = f"{media} from {sender} to {receiver}", time.monotonic() + 30
    while True:                                     # as many as are looked at, however slow the machine is
        opened = call.frames(receiver, sender, "receive", media, "out")
        came = [f for f in call.frames(receiver, sender, "receive", media, "in") if f]
        left = call.frames(sender, receiver, "send", media, "out")
        plain = call.frames(sender, receiver, "send", media, "in")
        many = [len(x) for x in (plain, left, came, opened)]
        if min(many) >= least:
            break
        assert time.monotonic() < end, (where, many)
        call.pages[sender].wait_for_timeout(500)
    clear = 10 if media == "video" else 0
    pieces = {f[i:i + 12] for f in plain for i in range(clear, len(f) - 11, 12) if len(set(f[i:i + 12])) > 3}
    assert pieces, f"{where}: the source gave nothing to look for"
    for one in left + came:
        found = [i for i in range(clear, len(one) - 11) if one[i:i + 12] in pieces]
        assert not found, f"{where}: readable at {found[:3]}"
    # The first frame that came is one that left: none slipped by before the worker was in the way.
    assert came[0] in left, where
    # The control of this look itself: in what was opened again the pieces are found.
    assert any(one[i:i + 12] in pieces for one in opened for i in range(clear, max(clear, len(one) - 11))), where


def test_whoever_keeps_every_frame_reads_none(crew):  # noqa: F811
    call = crew(*MIXED)
    everybody = (0, 1, 2)
    call.calls(*everybody, video=True)
    # Whoever began the call has offered to nobody so far. They leave and come back, so every browser offers.
    call.leaves(0)
    call.everyone(1, 2)
    call.joins(0, video=True)
    call.everyone(*everybody)
    assert [call.offered(n) for n in everybody] == [[1, 2], [0], [0, 1]]
    for one in everybody:
        page = call.pages[one]
        expect(page.locator("#group-call-sign")).to_have_text(SIGN)
        expect(page.locator("#group-call-checked")).to_have_text("Not checked")
        assert set(page.evaluate("() => window.__puts")) == {"sealed"}
        assert "Browser to browser" not in page.locator(".group-call-stage").inner_text()
        for other in everybody:
            if other == one:
                continue
            expect(call.tile(one, other).locator("video")).to_be_visible(timeout=10000)
            _nothing_readable(call, one, other, "audio", 60)
            _nothing_readable(call, one, other, "video", 20)
    assert call.own_errors() == [], call.errors


def _numbers(call, *who):
    """The round's number of each person, as every page shows it: the same one everywhere."""
    shown = []
    for n in who:
        page = call.pages[n]
        expect(page.locator(".group-call-seal")).to_have_attribute("data-check", "numbers", timeout=20000)
        shown.append({n: page.locator("#group-call-check-own").inner_text(), **{
            m: call.tile(n, m).locator(".call-check-number").inner_text() for m in who if m != n}})
    return shown


def _press(call, n, m, same=True):
    button = call.tile(n, m).locator(".group-call-check-" + ("same" if same else "different"))
    expect(button).to_be_enabled(timeout=8000)
    button.click()


# The grid as it is with six people: whose number or button is cut off by the edge of its tile, or covered by something.
SIX_TILES = """() => {
    const grid = document.querySelector('.group-call-grid');
    const count = grid.dataset.count;
    const tile = grid.querySelector('.group-call-tile:not(.is-self)');
    const more = Array.from({ length: 6 - Number(count) }, () => tile.cloneNode(true));
    grid.append(...more);
    grid.dataset.count = '6';
    const cut = [];
    grid.querySelectorAll('.call-check-number, .call-check-btn, .group-call-check-status').forEach((node) => {
        node.scrollIntoView({ block: 'center', behavior: 'instant' });
        const [box, its] = [node.getBoundingClientRect(), node.closest('.group-call-tile').getBoundingClientRect()];
        const at = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
        if (box.top < its.top || box.bottom > its.bottom || at !== node) {
            cut.push([node.className, node.textContent, Math.round(box.y), at && at.className]);
        }
    });
    more.forEach((node) => node.remove());
    grid.dataset.count = count;
    grid.parentNode.scrollTop = 0;
    return cut;
}"""


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("engines", [MIXED[:2], MIXED], ids=["two", "three"])
def test_nothing_is_cut_off_at_any_size(crew, engines, theme):  # noqa: F811
    """What an encrypted call says about itself, the numbers and the buttons inside the window, on a computer and on a
    phone. With CALL_SHOTS set to a folder, a picture of each is left there."""
    call = crew(*engines, has={n: {"color_scheme": theme} for n in range(len(engines))})
    everybody = range(len(engines))
    call.calls(*everybody, video=True)
    page = call.pages[0]
    others = [m for m in everybody if m]

    def looked_at(name, *ids):
        for width, height in ((1280, 800), (390, 844)):
            page.set_viewport_size({"width": width, "height": height})
            page.wait_for_timeout(400)
            if os.environ.get("CALL_SHOTS"):
                page.screenshot(path=f"{os.environ['CALL_SHOTS']}/{len(engines)}-{name}-{width}-{theme}.png")
            for one in ids:
                for part in page.locator(one).all():
                    part.scroll_into_view_if_needed()
                    box = part.bounding_box()
                    assert box and box["x"] >= 0 and box["x"] + box["width"] <= width, (name, width, one, box)
                    assert box["y"] >= 0 and box["y"] + box["height"] <= height, (name, width, one, box)
        page.set_viewport_size({"width": 1280, "height": 800})

    page.wait_for_timeout(1500)
    looked_at("sign", "#group-call-sign", "#group-call-checked", "#group-call-check")
    page.locator("#group-call-check").click()
    _numbers(call, *everybody)
    page.wait_for_timeout(3500)
    ours = ("#group-call-check-own", ".group-call-check-same", ".group-call-check-different", "#group-call-check-close")
    looked_at("numbers", "#group-call-check-note", *ours)
    for size in ((1280, 800), (1280, 600), (844, 390), (390, 844)):
        page.set_viewport_size({"width": size[0], "height": size[1]})
        page.wait_for_timeout(300)
        assert page.evaluate(SIX_TILES) == [], size
    page.set_viewport_size({"width": 1280, "height": 800})
    if len(others) > 1:
        _press(call, 0, others[0])
        looked_at("one-heard", "#group-call-checked", *ours)
    _press(call, 0, others[-1], same=False)
    looked_at("again", ".group-call-check-status")
    _press(call, 0, others[-1], same=False)
    looked_at("wrong", "#group-call-checked", "#group-call-was-wrong", ".group-call-check-status")
    page.evaluate("() => window.GroupCalls._state.call.mesh.seal.frames.worker.terminate()")
    expect(page.locator("#group-call-ended .call-ended[data-why=worker]")).to_be_visible(timeout=8000)
    looked_at("ended", "#group-call-ended-why", "#group-call-ended-again", "#group-call-ended-close")


# ---- another network

def test_the_sound_comes_back_on_another_network(crew):  # noqa: F811
    """Firefox called by Chromium ends the connection itself there; then a new one is made with that person, with new
    keys. Everybody's network changes once."""
    call = crew(*MIXED)
    everybody = (0, 1, 2)
    call.calls(*everybody)
    first = call.sound_goes_on(*everybody)
    for n in everybody:
        call.pages[n].evaluate("() => window.dispatchEvent(new Event('online'))")
        call.pages[n].wait_for_timeout(1500)
        last = call.sound_goes_on(*everybody)
    for n in everybody:
        page = call.pages[n]
        expect(page.locator("#group-call-sign")).to_have_text(SIGN)
        assert set(page.evaluate("() => window.__puts")) == {"sealed"}
        assert page.evaluate("() => window.__pcs.filter((pc) => pc.signalingState !== 'closed').length") == 2
        for m in everybody:
            if m != n:
                expect(call.tile(n, m)).to_have_attribute("data-wrong", "")
    # Between the two Chromiums the connection lasted, with its keys.
    assert first[0][2]["line"] == last[0][2]["line"]
    for one, other in ((0, 1), (1, 0), (1, 2), (2, 1)):
        _nothing_readable(call, one, other, "audio", 100)
    assert call.own_errors() == [], call.errors


@pytest.mark.parametrize("who", ["who offered", "who answered"])
@pytest.mark.parametrize("engines", [("chromium", "firefox"), ("firefox", "chromium")], ids="-".join)
def test_the_sound_does_not_stop_for_either_while_one_changes_networks(crew, engines, who):  # noqa: F811
    """As in a call between two (tests/test_ui_calls_encrypted.py): the addresses of the other network are in the offer
    itself, ranked above those before. Those said beside it never come here."""
    call = crew(*engines)
    call.calls(0, 1)
    before = call.sound_goes_on(0, 1)
    cp.meddle(call.pages[0], cp.ADDRESSES_ALONE)
    pages = call.pages[1], call.pages[0]
    silent = cp.silence_on_another_network(*(pages if who == "who offered" else reversed(pages)))
    assert max(silent.values()) < 1500, f"no sound for so many ms: {silent}"
    after = call.sound_goes_on(0, 1)
    assert [after[n][1 - n]["line"] for n in (0, 1)] == [before[n][1 - n]["line"] for n in (0, 1)], "a new connection"
    said = [one["try"] for one in call.pages[1].evaluate("() => window.__setup") if one["type"] == "offer"]
    assert said[:2] == [0, 1], "new addresses for the connection there is"


# The connection to one person as Firefox leaves it when its own encryption has ended, and whether the browser says so.
ENDED = """([id, says]) => {
    const { pc } = window.GroupCalls._state.call.people.get(id);
    Object.defineProperty(pc, 'connectionState', { configurable: true, get: () => 'failed' });
    pc.getSenders = () => [{ transport: { state: 'failed' }, track: null }];
    if (says) pc.onconnectionstatechange();
}"""


@pytest.mark.parametrize("who, other", [(1, 0), (0, 1), (0, 2)])
def test_a_connection_that_ends_by_itself_is_made_anew_and_the_others_go_on(crew, who, other):  # noqa: F811
    call = crew(*MIXED)
    everybody = (0, 1, 2)
    third = 3 - who - other
    call.calls(*everybody)
    before = call.sound_goes_on(*everybody)
    call.pages[who].evaluate(ENDED, [call.ids[other], True])
    after = call.sound_goes_on(*everybody)
    assert after[who][other]["line"] != before[who][other]["line"]
    assert after[other][who]["line"] != before[other][who]["line"]
    for one in (who, other):
        assert after[one][third] == {**before[one][third], "frames": after[one][third]["frames"]}


@pytest.mark.parametrize("who, other", [(1, 0), (0, 1)])
def test_the_offer_of_a_new_connection_that_is_lost_is_made_again_within_seconds(crew, who, other):  # noqa: F811
    """The browser says nothing of the end either, and nothing this page sends that person arrives for three seconds
    from its first offer on."""
    call = crew(*MIXED)
    everybody = (0, 1, 2)
    call.calls(*everybody)
    before = call.sound_goes_on(*everybody)
    lost = []

    def loses(route):
        data = json.loads(route.request.post_data)
        if data["to_user"] != call.ids[other] or (lost and time.monotonic() - lost[0][0] > 3):
            route.continue_()
            return
        lost.append((time.monotonic(), data["data"]["type"]))
        route.fulfill(json={})
    call.pages[who].route("**/signal", loses)
    call.pages[who].evaluate(ENDED, [call.ids[other], False])
    at = time.monotonic()
    after = call.sound_goes_on(*everybody, within=15)
    print("sound again after", round(time.monotonic() - at, 1), "s")
    assert lost[0][1] == "offer", lost
    assert after[who][other]["line"] != before[who][other]["line"]
    third = 3 - who - other
    assert after[who][third]["line"] == before[who][third]["line"]


def test_a_reload_gets_new_connections_with_new_keys(crew):  # noqa: F811
    call = crew(*MIXED)
    everybody = (0, 1, 2)
    call.calls(*everybody)
    before = call.sound_goes_on(*everybody)
    name = "() => window.GroupCalls._state.call.mesh.tab.name"
    was = call.pages[1].evaluate(name)
    call.reloads(1)
    call.joins(1)
    after = call.sound_goes_on(*everybody)
    assert call.pages[1].evaluate(name) != was
    assert after[0][1]["line"] != before[0][1]["line"] and after[2][1]["line"] != before[2][1]["line"]
    assert after[0][2]["line"] == before[0][2]["line"]
    # What Ben's page got before the reload is gone with it.
    for other in (0, 2):
        _nothing_readable(call, other, 1, "audio", 60)


@pytest.mark.parametrize("pair", [(0, 1), (0, 2)], ids=["chromium-firefox", "chromium-chromium"])
def test_two_who_offer_to_each_other_at_once_come_together(crew, pair):  # noqa: F811
    call = crew(*MIXED)
    everybody = (0, 1, 2)
    call.calls(*everybody)
    before = call.sound_goes_on(*everybody)
    # Each offer is kept back until the other side has made one too.
    one, other = pair
    held = {one: [], other: []}
    call.pages[one].route("**/signal", lambda route: held[one].append(route) if held else route.continue_())
    call.pages[other].route("**/signal", lambda route: held[other].append(route) if held else route.continue_())
    for n, m in (pair, pair[::-1]):
        call.pages[n].evaluate("(id) => { window.GroupCalls._state.call.mesh.tryAgain(id); }", call.ids[m])
    end = time.monotonic() + 20
    while not all(any('"offer"' in route.request.post_data for route in held[n]) for n in pair):
        assert time.monotonic() < end, "not both have offered"
        call.pages[0].wait_for_timeout(100)
    kept = held[one] + held[other]
    held.clear()
    for route in kept:
        route.continue_()
    after = call.sound_goes_on(*everybody)
    assert after[one][other]["line"] != before[one][other]["line"]
    for n in pair:
        assert call.pages[n].evaluate(
            "() => window.__pcs.filter((pc) => pc.signalingState !== 'closed').length") == 2
        assert set(call.pages[n].evaluate("() => window.__puts")) == {"sealed"}


def test_a_side_that_gave_up_and_gets_the_old_offer_again_has_new_keys(crew):  # noqa: F811
    """Tom offered to Ben. Ben's page let the connection go, and Tom's offers it again for a new network."""
    call = crew(*MIXED)
    everybody = (0, 1, 2)
    call.calls(*everybody)
    before = call.sound_goes_on(*everybody)
    call.pages[1].evaluate("""(id) => {
        const { mesh } = window.GroupCalls._state.call;
        const one = mesh.with(id);
        return mesh.inTurn(one, () => mesh.closes(one));
    }""", call.ids[2])
    call.pages[2].evaluate("""(id) => {
        const { mesh } = window.GroupCalls._state.call;
        mesh.page.again(mesh.with(id).peer);
    }""", call.ids[1])
    after = call.sound_goes_on(*everybody)
    assert after[1][2]["line"] != before[1][2]["line"] and after[2][1]["line"] != before[2][1]["line"]
    assert after[1][0]["line"] == before[1][0]["line"]
    # Nothing left twice with the same key and the same counter: every sealed frame begins with its own.
    for one, other in ((1, 2), (2, 1)):
        left = call.frames(one, other, "send", "audio", "out")
        assert len(set(left)) == len(left) > 100


# ---- a vault that changes what it passes on

NO_KEYS = "{}'s page has a problem. Ask them to reload it, then try again."
CHANGED = "The connection to {} was changed on the way. Try again."
SECOND_SOUND = r"""
    const [top, ...parts] = s.sdp.split(/^(?=m=)/m);
    const more = parts[0].replace(/^a=mid:.*$/m, 'a=mid:more\r').replace(/^a=ssrc.*\r?\n/gm, '');
    s.sdp = top.replace(/^(a=group:BUNDLE .*?)(\r?)$/m, '$1 more$2') + parts.join('') + more;"""
ANOTHER_CERTIFICATE = r"""
    const other = Array.from(crypto.getRandomValues(new Uint8Array(32)), (x) => x.toString(16).padStart(2, '0'));
    s.sdp = s.sdp.replace(/^a=fingerprint:sha-256 \S+/gm, `a=fingerprint:sha-256 ${other.join(':').toUpperCase()}`);"""


def _meddle_with_setup(call, to, by, kind, change):
    cp.meddle(call.pages[to], f"""(e) => {{
        const s = e.signal;
        if (!s || s.type !== arg.kind || String(e.actor_id) !== arg.by) return;
        {change}
    }}""", {"kind": kind, "by": call.ids[by]})


def _sent_to(call, n, m) -> int:
    """The most bytes of sound and pictures this page's connections with one person said they sent."""
    return call.pages[n].evaluate("""async (id) => {
        const peer = window.GroupCalls._state.call.people.get(id);
        let sent = 0;
        if (peer) (await peer.pc.getStats()).forEach((s) => { if (s.type === 'outbound-rtp') sent += s.bytesSent; });
        return sent;
    }""", call.ids[m])


# Tom comes last and offers to both; what passes between him and Ben is changed: the offer Ben gets, or his answer. An
# answer has no key in it.
@pytest.mark.parametrize("what, words, kind", [
    ("key", NO_KEYS, "offer"), ("half", NO_KEYS, "offer"), ("half", NO_KEYS, "answer"), ("line", CHANGED, "offer"),
    ("line", CHANGED, "answer"), ("certificate", CHANGED, "offer"), ("certificate", CHANGED, "answer")],
    ids=["key-offer", "half-offer", "half-answer", "line-offer", "line-answer", "certificate-offer",
         "certificate-answer"])
def test_what_is_changed_between_two_ends_only_their_connection(crew, what, words, kind):  # noqa: F811
    call = crew(*MIXED)
    call.calls(0, 1)
    to, by = (1, 2) if kind == "offer" else (2, 1)
    _meddle_with_setup(call, to, by, kind, {"line": SECOND_SOUND, "certificate": ANOTHER_CERTIFICATE}.get(
        what, f"delete s.{what};"))
    call.joins(2)
    # The one who got what was changed says so of that person, and hears the other one.
    tile = call.tile(to, by)
    expect(tile).to_have_attribute("data-wrong", "no-keys" if words == NO_KEYS else "changed", timeout=30000)
    expect(tile.locator(".group-call-unreachable")).to_contain_text(words.format(call.names[by]))
    call.sound_goes_on(0, 1)
    call.sound_goes_on(0, 2)
    for one, other in ((1, 2), (2, 1)):
        page = call.pages[one]
        assert call.frames(one, other, "send", "audio", "out") == []
        assert call.frames(one, other, "receive", "audio", "out") == []
        assert _sent_to(call, one, other) == 0
        expect(page.locator("#group-call-check")).to_be_disabled()
        expect(page.locator("#group-call-check-missing")).to_have_text(f"Not connected to {call.names[other]} yet.")
        assert page.evaluate("() => window.__lines") <= 2
    # With nothing changed any more, a press brings the two together.
    call.pages[to].evaluate("() => { window.__meddle = null; }")
    call.tile(to, by).locator(".group-call-again").click()
    call.sound_goes_on(0, 1, 2)


# A key pair of nobody in the call, as the vault could put it in: its full key and its name.
STRANGER = """async () => {
    const { publicKey, name } = await CallKeys.join(window.CallPrimitives, null);
    return window.__stranger = { key: publicKey, name };
}"""


@pytest.mark.parametrize("always", [True, False], ids=["always", "once"])
def test_a_key_changed_on_one_pages_list_connects_nobody(crew, always):  # noqa: F811
    """Ada's page is told another key for Tom than he has: the two do not come together, and no number is shown there
    for a key that nobody in the call could compare. A vault that says so only once, and not when the page reads the
    whole list again, is found out by that: the page no longer knows who is in the call and leaves it."""
    call = crew(*MIXED)
    call.calls(0, 1)
    page = call.pages[0]
    stranger = page.evaluate(STRANGER)

    def read(route):
        answer = route.fetch().json()
        for one in answer["people"]:
            if one[0] == call.ids[2]:
                del answer["keys"][one[2]]
                one[2] = stranger["name"]
                answer["keys"][one[2]] = stranger["key"]
        route.fulfill(json=answer)
    if always:
        page.route("**/keys?device=*", read)
    cp.meddle(page, """(e) => {
        const told = e.about_keys;
        if (e.call_event !== 'change' || !told.joined.length) return;
        const { key, name } = window.__stranger;
        told.joined.forEach((one) => { one[2] = name; });
        told.keys = { [name]: key };
    }""")
    call.joins(2)
    if not always:
        expect(page.locator("#group-call-ended .call-ended[data-why=list]")).to_be_visible(timeout=30000)
        call.sound_goes_on(1, 2)
        return
    expect(call.tile(0, 2)).to_have_attribute("data-wrong", "changed", timeout=30000)
    call.sound_goes_on(0, 1)
    call.sound_goes_on(1, 2)
    assert call.frames(2, 0, "send", "audio", "out") == [] == call.frames(0, 2, "send", "audio", "out")
    expect(page.locator("#group-call-check")).to_be_disabled()
    expect(page.locator("#group-call-check-missing")).to_have_text(f"Not connected to {call.names[2]} yet.")


def test_somebody_put_on_one_pages_list_is_on_the_screen_there(crew):  # noqa: F811
    """The vault tells Ada of one more person, and nobody else: her page shows them, and the check waits for them."""
    call = crew(*MIXED)
    call.calls(0, 1)
    page = call.pages[0]
    page.evaluate(STRANGER)
    cp.meddle(page, """(e) => {
        const told = e.about_keys;
        if (e.call_event !== 'change' || !told.joined.length) return;
        const { key, name } = window.__stranger;
        told.joined.push(['00000000-0000-4000-8000-00000000000e', 'eve', name]);
        told.keys[name] = key;
    }""")
    call.joins(2)
    # Nothing is heard of them: named beside the call's time at once, and with a tile a few seconds later.
    expect(page.locator(".group-call-tile[aria-label='eve']")).to_be_visible(timeout=15000)
    call.sound_goes_on(0, 1, 2)
    assert [p.locator(".group-call-tile").count() for p in call.pages] == [4, 3, 3]
    expect(page.locator("#group-call-check")).to_be_disabled()
    expect(page.locator("#group-call-check-missing")).to_have_text("Not connected to eve yet.")


@pytest.mark.parametrize("who", [1, 2])
def test_whoever_leaves_and_goes_on_listening_opens_nothing(crew, who):  # noqa: F811
    """The vault says that somebody left; their page hears of nothing and stays as it was."""
    call = crew(*MIXED)
    others = [n for n in (0, 1, 2) if n != who]
    call.calls(0, 1, 2)
    call.sound_goes_on(0, 1, 2)
    page = call.pages[who]
    cp.meddle(page, "() => false")
    page.route("**/alive", lambda route: route.abort())
    page.evaluate("""() => window.apiRequest(
        `/chat/group-calls/${window.GroupCalls._state.call.id}/leave`,
        { method: 'POST', body: JSON.stringify({ device: window.GroupCalls._device }) })""")
    for n in others:
        expect(call.tile(n, who)).to_have_count(0, timeout=10000)
    page.wait_for_timeout(500)                      # what was on its way
    before = call.opened(who)
    came = [len(call.frames(who, n, "receive", "audio", "in")) for n in others]
    call.sound_goes_on(*others)
    page.wait_for_timeout(2000)
    assert [call.opened(who)[n]["frames"] for n in others] == [before[n]["frames"] for n in others]
    assert [len(call.frames(who, n, "receive", "audio", "in")) for n in others] == came
    # They offer again, and a vault that means no good hands it on: nobody takes it.
    handed_on = []
    page.route("**/signal", lambda route: (handed_on.append(json.loads(route.request.post_data)),
                                           route.fulfill(json={})))
    for n in others:
        page.evaluate("(id) => { window.GroupCalls._state.call.mesh.tryAgain(id); }", call.ids[n])
    end = time.monotonic() + 20
    while {one["to_user"] for one in handed_on if one["data"]["type"] == "offer"} != {call.ids[n] for n in others}:
        assert time.monotonic() < end, "no offer was made"
        page.wait_for_timeout(200)
    for one in handed_on:
        n = call.ids.index(one["to_user"])
        call.pages[n].evaluate("""([by, one]) => window.dispatchEvent(new CustomEvent('dockvault:group-call', {
            detail: { call_event: 'signal', call_id: window.GroupCalls._state.call.id, actor_id: by, device: one.device,
                to_device: one.to_device, signal: one.data } }))""", [call.ids[who], one])
    page.wait_for_timeout(3000)
    for n in others:
        assert call.pages[n].evaluate("() => window.__pcs.filter((pc) => pc.signalingState !== 'closed').length") == 1
        expect(call.tile(n, who)).to_have_count(0)
    call.sound_goes_on(*others)


# ---- the check

def _all_right(call, *who):
    """Everybody hears the right number of everybody."""
    shown = _numbers(call, *who)
    assert all(one == shown[0] for one in shown) and len(set(shown[0].values())) == len(who), shown
    for n in who:
        for m in who:
            if m != n:
                _press(call, n, m)
        expect(call.pages[n].locator(".group-call-seal")).to_have_attribute("data-state", "checked")


def test_the_check_and_somebody_who_comes_back_from_another_window(crew):  # noqa: F811
    call = crew(*MIXED)
    everybody = (0, 1, 2)
    call.calls(*everybody)
    call.sound_goes_on(*everybody)
    call.pages[1].locator("#group-call-check").click()
    _all_right(call, *everybody)
    for n in everybody:
        expect(call.pages[n].locator("#group-call-checked")).to_contain_text("You heard everyone's number.")
        for m in everybody:
            if m != n:
                expect(call.tile(n, m).locator(".group-call-check")).to_have_attribute("data-state", "right")
    # Tom goes on in another window: his place moves there, with another key.
    call.comes_back_elsewhere(2)
    call.everyone(*everybody)
    for n in (0, 1):
        page = call.pages[n]
        expect(page.locator(".group-call-seal")).to_have_attribute("data-state", "not-checked")
        expect(page.locator("#group-call-checked")).to_have_text(f"Not checked with {call.names[2]}.")
        expect(call.tile(n, 2).locator(".group-call-check")).to_have_attribute("data-state", "not-checked")
        expect(call.tile(n, 1 - n).locator(".group-call-check")).to_have_attribute("data-state", "right")
        expect(page.locator(".call-note[data-what=came-back]")).to_have_text(
            f"{call.names[2]} joined again from another window. Not checked.")
    # A new round, and all is right again.
    call.pages[2].locator("#group-call-check").click()
    _numbers(call, *everybody)
    _press(call, 0, 2)
    expect(call.pages[0].locator(".group-call-seal")).to_have_attribute("data-state", "checked")
    expect(call.pages[0].locator(".call-note[data-what=came-back]")).to_have_count(0)


def test_somebody_shown_under_another_name_on_one_page_gives_no_number(crew):  # noqa: F811
    """Ada's page is told another name for Tom than the others are: what each promised does not fit there."""
    call = crew(*MIXED)
    call.calls(0, 1)
    cp.meddle(call.pages[0], """(e) => {
        if (e.call_event === 'change') e.about_keys.joined.forEach((one) => { one[1] = 'eve'; });
    }""")
    call.joins(2)
    call.sound_goes_on(0, 1, 2)
    expect(call.tile(0, 2)).to_have_attribute("aria-label", "eve")
    call.pages[1].locator("#group-call-check").click()
    for n in (0, 1, 2):
        expect(call.pages[n].locator("#group-call-check-note")).to_contain_text(
            "did not fit, so nothing was checked.", timeout=20000)
        expect(call.pages[n].locator(".group-call-seal")).to_have_attribute("data-state", "not-checked")
        assert call.pages[n].evaluate("() => window.__numbers") == []


def test_a_wrong_number_stays_wrong_and_three_broken_rounds_are_said(crew):  # noqa: F811
    call = crew(*MIXED)
    everybody = (0, 1, 2)
    call.calls(*everybody)
    ada, ben = call.pages[0], call.pages[1]
    ada.locator("#group-call-check").click()
    _numbers(call, *everybody)
    _press(call, 0, 1)
    # Heard with one of the two: the call is not checked.
    expect(ada.locator(".group-call-seal")).to_have_attribute("data-state", "not-checked")
    expect(call.tile(0, 2).locator(".group-call-check")).to_have_attribute("data-state", "not-checked")
    for _ in range(2):
        _press(call, 0, 2, same=False)
    wrong = "Somebody may be listening. Leave this call and do not use it for anything private."
    expect(ada.locator("#group-call-checked")).to_have_text(wrong)
    # Another round, and the right number this time: it stays.
    ada.locator("#group-call-check-again").click()
    expect(ada.locator(".group-call-seal")).to_have_attribute("data-check", "waiting")
    _numbers(call, *everybody)
    _press(call, 0, 2)
    _press(call, 0, 1)
    ada.wait_for_timeout(1000)
    expect(ada.locator(".group-call-seal")).to_have_attribute("data-state", "wrong")
    expect(ada.locator("#group-call-checked")).to_have_text(wrong)
    # What Ben's page is told of the others' is changed, three times.
    _press(call, 1, 0)
    _press(call, 1, 2)
    cp.meddle(ben, """(e) => {
        const told = e.about_keys || {};
        if (told.kind === 'value') told.value = (told.value[0] === 'A' ? 'B' : 'A') + told.value.slice(1);
    }""")
    for n in range(3):
        ben.locator("#group-call-check" if n else "#group-call-check-again").click()
        expect(ben.locator("#group-call-check-note")).to_contain_text("did not fit, so nothing was checked.",
                                                                     timeout=20000)
        # Whom he heard before he heard: a round without numbers takes nothing of that away.
        expect(ben.locator(".group-call-seal")).to_have_attribute("data-state", "unfinished" if n == 2 else "checked")
        if n < 2:
            ben.locator("#group-call-check-close").click()
    expect(ben.locator("#group-call-checked")).to_have_text(
        "The check does not finish. Treat this call as not private.")


def test_while_one_page_is_held_back_nobody_has_a_number(crew):  # noqa: F811
    call = crew(*MIXED)
    everybody = (0, 1, 2)
    call.calls(*everybody)
    # What Tom's page sends for the check reaches nobody.
    call.pages[2].route("**/keys", lambda route: route.fulfill(json={"status": "sent"})
                        if route.request.method == "POST" else route.continue_())
    call.pages[0].locator("#group-call-check").click()
    for n in (0, 1):
        page = call.pages[n]
        expect(page.locator("#group-call-check-note")).to_have_text(
            f"{call.names[2]}'s page did not take part, so nothing was checked.", timeout=40000)
        expect(page.locator(".group-call-seal")).to_have_attribute("data-state", "not-checked")
    for page in call.pages:
        assert page.evaluate("() => window.__numbers") == []


# ---- the vault out of reach

@pytest.mark.parametrize("engines, stops", [(MIXED, True), (MIXED[:2], False)], ids=["three", "two"])
def test_the_vault_does_not_answer_for_75_seconds(crew, engines, stops):  # noqa: F811
    """With three somebody taken out of the call could still be listening, and nobody would be told. With two there is
    nobody else to keep out."""
    call = crew(*engines)
    everybody = tuple(range(len(engines)))
    call.calls(*everybody)
    call.sound_goes_on(*everybody)
    since = time.monotonic()
    for page in call.pages:
        cp.meddle(page, "() => false")
        page.route("**/chat/group-calls/**", lambda route: route.abort())
    page = call.pages[0]
    page.wait_for_timeout(45000)
    call.sound_goes_on(*everybody)
    assert time.monotonic() - since < 70, "too slow to tell"
    page.wait_for_timeout(max(0, 95 - (time.monotonic() - since)) * 1000)
    if not stops:
        call.sound_goes_on(*everybody)
    for page in call.pages:
        ended = page.locator("#group-call-ended .call-ended[data-why=vault]")
        expect(ended).to_have_count(1 if stops else 0)
        if stops:
            expect(page.locator("#group-call-ended-why")).to_have_text(
                "No contact with the vault. Nobody hears you. Join again when it is back.")
            assert page.evaluate("() => window.__pcs.filter((pc) => pc.signalingState !== 'closed').length") == 0


# ---- six people

def test_six_people_hear_and_see_each_other_and_check_the_call(crew):  # noqa: F811
    """The most a call takes, sound and picture, in all thirty directions."""
    call = crew("chromium", "firefox", "chromium", "chromium", "firefox", "chromium", tapped=False)
    everybody = range(6)
    call.starts(0, video=True)
    for n in everybody[1:]:
        call.joins(n, video=True)
    call.everyone(*everybody, timeout=120000)
    call.sound_goes_on(*everybody, within=120)
    for n in everybody:
        page = call.pages[n]
        expect(page.locator("#group-call-sign")).to_have_text(SIGN)
        assert set(page.evaluate("() => window.__puts")) == {"sealed"}
        for m in everybody:
            if m != n:
                page.wait_for_function("""(id) => {
                    const video = document.querySelector(`.group-call-tile[data-user='${id}'] video`);
                    return !!video && !video.hidden && video.videoWidth > 0 && video.currentTime > 0;
                }""", arg=call.ids[m], timeout=60000)

    def pictures(name):
        for width, height in ((390, 844), (844, 390), (1280, 800)) if os.environ.get("CALL_SHOTS") else ():
            call.pages[0].set_viewport_size({"width": width, "height": height})
            call.pages[0].wait_for_timeout(1000)
            call.pages[0].screenshot(path=f"{os.environ['CALL_SHOTS']}/6-{name}-{width}.png")
    pictures("sign")
    call.pages[3].locator("#group-call-check").click()
    shown = _numbers(call, *everybody)
    assert all(one == shown[0] for one in shown) and len(set(shown[0].values())) == 6, shown
    pictures("numbers")
    for m in everybody[1:]:
        _press(call, 0, m)
    expect(call.pages[0].locator(".group-call-seal")).to_have_attribute("data-state", "checked")
    assert call.own_errors() == [], call.errors
