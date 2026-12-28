"""UI: encrypted calls between two real browsers (static/js/calls.js, static/js/call_crypto.js), in Chromium and in
Firefox where the machine has it. The pages are the vault's own, with nothing of the test in what they encrypt with.

  * whoever keeps every frame on the way finds none that can be read: from the first one on, with a camera and a screen
    too, and when the keys come late;
  * a vault that takes away a key or a half, adds a line of sound (to the first offer or to a later one) or puts in
    another certificate gets no sound, and nothing is sent to it; both people are told;
  * the word "answered" lost: the call connects all the same;
  * all of that which two browsers must agree on also with Firefox calling Chromium and Chromium calling Firefox;
  * another network: the sound comes back, with the same keys and the counters going on where the connection itself
    lasted; a new connection: new keys on both sides;
  * the worker stopped, or something sent past it: the tracks are off within six seconds, and it is said; one frame in
    every hundred sent past it is found too; an answer of the worker that does not come is asked for again;
  * a screen shown after a camera, also over another network and a new connection; in Chromium nothing leaves on a line
    whose transform is missing;
  * no header says how loud a person speaks, also after another network;
  * the page says "Encrypted between the people in this call" only once that is so;
  * a browser that cannot do it places no such call and offers no Accept, and the caller is told; a page from before
    the update is told to reload (test_ui_calls_page_of_before.py has a real one); a page that did not get what
    encrypts a call, or finds it wrong, makes none and says why.
"""
import re
import time

import pytest
import requests
from playwright.sync_api import expect

import _call_page as cp
from _call_page import browser_of, call as _call, engine, every_pair, two  # noqa: F401
from _page_wait import wait_until_true
from conftest import BASE_URL
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_ui_calls import _of_the_page, pair  # noqa: F401

pytestmark = pytest.mark.ui

STAGE = ".call-stage"


def _nothing_readable(sender, receiver, media: str, least: int):
    """Of what left one page and came to the other, nothing holds a frame the microphone or camera gave: not the frame,
    nor any piece of 12 bytes of it (a picture's first 10 may be read, by the browsers and a relay)."""
    plain = cp.frames(sender, "send", media, "in")
    left = cp.frames(sender, "send", media, "out")
    came = [f for f in cp.frames(receiver, "receive", media, "in") if f]
    opened = cp.frames(receiver, "receive", media, "out")
    assert min(len(plain), len(left), len(came), len(opened)) >= least, [len(x) for x in (plain, left, came, opened)]
    clear = 10 if media == "video" else 0
    pieces = {f[i:i + 12] for f in plain for i in range(clear, len(f) - 11, 12) if len(set(f[i:i + 12])) > 3}
    assert pieces, "the source gave nothing to look for"
    for one in left + came:
        found = [i for i in range(clear, len(one) - 11) if one[i:i + 12] in pieces]
        assert not found, f"{media}: readable at {found[:3]}"
    # The first frame that came is the first that left: none slipped by before the worker was in the way.
    assert came[0] in left
    # The control of this look itself: in what was opened again the pieces are found.
    assert any(one[i:i + 12] in pieces for one in opened for i in range(clear, max(clear, len(one) - 11)))


@every_pair
def test_whoever_keeps_every_frame_reads_none(two):  # noqa: F811
    a, b, cid = two()
    _call(a, b, cid, "video", "accept-video")
    for page in (a, b):
        page.wait_for_function("() => window.Calls._state.call.shows.video === 'camera'", timeout=20000)
        expect(page.locator("#call-sign")).to_have_text("Encrypted between the people in this call")
        expect(page.locator("#call-checked")).to_have_text("Not checked")
        expect(page.locator("#call-remote-video")).to_be_visible(timeout=10000)
    # As many as are looked at below, however slow the machine is.
    for page in (a, b):
        page.wait_for_function("""() => Object.entries(window.__taps)
            .every(([id, t]) => Math.min(t.in.length, t.out.length) > (id.endsWith('audio') ? 110 : 30))""",
                               timeout=40000)
    for sender, receiver in ((a, b), (b, a)):
        _nothing_readable(sender, receiver, "audio", 100)
        _nothing_readable(sender, receiver, "video", 20)
        # Every track went on a sender with the worker on it, none before.
        assert set(sender.evaluate("() => window.__puts")) == {"sealed"}
    # The words of the page about the other kind of call are not here, and nothing says secure.
    assert "between your browsers" not in a.locator(STAGE).inner_text()
    assert "secure" not in a.locator(STAGE).inner_text().lower()
    a.get_by_role("button", name="Leave").click()
    expect(b.locator(STAGE)).to_have_count(0, timeout=10000)
    for page in (a, b):
        page.wait_for_function("() => window.__pcs.every((pc) => pc.signalingState === 'closed')", timeout=5000)
    assert _of_the_page(two.errors) == [], two.errors


# A screen to show: a moving picture of the page's own, so that no browser asks which one.
SCREEN = """MediaDevices.prototype.getDisplayMedia = async function () {
    const canvas = document.createElement('canvas');
    Object.assign(canvas, { width: 640, height: 360 });
    const c = canvas.getContext('2d');
    let n = 0;
    setInterval(() => {
        n += 1;
        for (let i = 0; i < 40; i += 1) {
            c.fillStyle = `hsl(${(n * 7 + i * 31) % 360} 80% 50%)`;
            c.fillRect((i * 97 + n * 5) % 640, (i * 53) % 360, 80, 60);
        }
    }, 60);
    return canvas.captureStream(15);
};"""


def _shows(page, source):
    page.wait_for_function("(source) => window.Calls._state.call.shows.video === source", arg=source, timeout=30000)


@every_pair
def test_a_screen_shown_after_a_camera_goes_the_same_way(two):  # noqa: F811
    a, b, cid = two({"init": [SCREEN]})
    _call(a, b, cid, "video", "accept-video")
    _shows(b, "camera")
    a.locator(STAGE).get_by_role("button", name="Show your screen", exact=True).click()
    _shows(b, "screen")
    # Another network, then a new connection: the screen is still what is shown, and nothing else was sent.
    a.evaluate("() => window.dispatchEvent(new Event('online'))")
    a.wait_for_timeout(1500)
    _sound_is_back(a, b)
    before = a.evaluate(WIRE)
    b.evaluate("""() => {
        const { seal, wire } = window.Calls._state.call;
        return seal.frames.tell({ op: 'forget', line: wire.line });
    }""")
    a.wait_for_function("(was) => window.Calls._state.call.wire.line !== was", arg=before["line"], timeout=30000)
    for page in (a, b):
        cp.encrypted(page, timeout=40000)
    _shows(b, "screen")
    a.locator(STAGE).get_by_role("button", name="Stop showing your screen", exact=True).click()
    _shows(b, "camera")
    assert set(a.evaluate("() => window.__puts")) == {"sealed"}
    b.wait_for_function("""() => Object.entries(window.__taps).filter(([id]) => id.endsWith(' receive video'))
        .reduce((sum, [, t]) => sum + t.out.length, 0) > 40""", timeout=40000)
    _nothing_readable(a, b, "video", 30)
    _nothing_readable(a, b, "audio", 100)
    assert _of_the_page(two.errors) == [], two.errors


# The browser is never told of a transform, and the page believes it was.
NO_TRANSFORM_SET = """for (const T of [RTCRtpSender, RTCRtpReceiver]) {
    const kept = new WeakMap();
    Object.defineProperty(T.prototype, 'transform', {
        configurable: true, get() { return kept.get(this) || null; }, set(t) { kept.set(this, t); },
    });
}"""

# Connections are made without the word that has Chromium hold back what has no transform.
WITHOUT_THE_WORD = """(() => {
    const Real = window.RTCPeerConnection;
    window.RTCPeerConnection = class extends Real {
        constructor(config, ...more) {
            const { encodedInsertableStreams, ...rest } = config || {};
            super(rest, ...more);
        }
    };
})();"""


@pytest.mark.parametrize("held", [True, False], ids=["held", "control"])
def test_chromium_itself_sends_nothing_on_a_line_without_a_transform(two, engine, held):  # noqa: F811
    if engine == "firefox":
        pytest.skip("only Chromium holds frames back by itself")
    init = [NO_TRANSFORM_SET] + ([] if held else [WITHOUT_THE_WORD])
    a, b, cid = two({"init": init}, {"init": init})
    cp.ring(a, cid, "video")
    cp.accept(b, "accept-video")
    a.wait_for_function("() => window.__puts.length >= 2", timeout=25000)       # the microphone and the camera are on
    if held:
        a.wait_for_timeout(6000)
        for page in (a, b):
            assert page.evaluate("() => window.__left") == {"audio": 0, "video": 0}
    else:
        a.wait_for_function("() => window.__left.audio > 0 && window.__left.video > 0", timeout=15000)
        # Which the page finds by the counts, and ends.
        _ended(a, "alarm", "The call ended: somebody outside it could have heard a part of it. Call again.",
               timeout=20000)


def test_a_browser_makes_no_connection_without_the_certificate(browser_of):  # noqa: F811
    """Should a call's page ever have no certificate at that point, there is no connection rather than one whose
    certificate the keys do not know (tests/test_call_reconnect_steps.py: the page always names it)."""
    page = browser_of[0][0].new_page()
    made = "(one) => { try { new RTCPeerConnection({ certificates: one }).close(); return 'made'; } " \
           "catch (e) { return e.name; } }"
    assert page.evaluate(f"() => ({made})([undefined])") == "TypeError"
    assert page.evaluate(f"""async () => ({made})([await RTCPeerConnection.generateCertificate(
        {{ name: 'ECDSA', namedCurve: 'P-256' }})])""") == "made"
    page.close()


# The worker has the secret more than a second after it was handed over.
LATE = """
;(() => {
    const hear = self.onmessage;
    self.onmessage = (e) => (e.data.op === 'secret' ? setTimeout(() => hear(e), 1200) : hear(e));
})();
"""


# At each track put on a sender: whether the worker has the secret by then, and what the two texts have come to.
ORDER = """(() => {
    window.__order = [];
    const put = RTCRtpSender.prototype.replaceTrack;
    RTCRtpSender.prototype.replaceTrack = function (track) {
        const { wire } = window.Calls._state.call || {};
        if (track && wire) window.__order.push([wire.has, wire.pc.signalingState, !!wire.pc.remoteDescription]);
        return put.call(this, track);
    };
})();"""


def test_keys_that_come_late_let_nothing_out_before_them(two):  # noqa: F811
    worker = cp.WORKER.read_text(encoding="utf-8") + cp.TAPPED + LATE
    has = {"worker": worker, "init": [ORDER]}
    a, b, cid = two(has, has)
    _call(a, b, cid)
    for page in (a, b):
        order = page.evaluate("() => window.__order")
        assert order and all(one == [True, "stable", True] for one in order), order
    a.wait_for_timeout(2500)
    _nothing_readable(a, b, "audio", 60)
    _nothing_readable(b, a, "audio", 60)
    assert _of_the_page(two.errors) == [], two.errors


# Each state the sign had, with whether a track was on its way by then.
SIGN = """(() => {
    if (window.top !== window) return;
    window.__sign = [];
    new MutationObserver(() => {
        const sign = document.getElementById('call-sign');
        if (!sign || sign.closest('[hidden]')) return;
        const now = [sign.dataset.state, sign.textContent, document.getElementById('call-checked').textContent,
            window.Calls._state.call ? window.Calls._state.call.wire.flows : null,
            window.Calls._state.call ? window.Calls._state.call.pc.connectionState === 'connected' : null];
        const last = window.__sign[window.__sign.length - 1];
        if (!last || last[0] !== now[0]) window.__sign.push(now);
    }).observe(document, { subtree: true, childList: true, attributes: true, characterData: true });
})();"""


def test_encrypted_is_never_said_early(two):  # noqa: F811
    worker = cp.WORKER.read_text(encoding="utf-8") + cp.TAPPED + LATE
    a, b, cid = two({"worker": worker, "init": [SIGN]}, {"worker": worker, "init": [SIGN]})
    _call(a, b, cid)
    for page in (a, b):
        assert page.evaluate("() => window.__sign") == [
            ["making", "Setting up encryption", "Not checked", False, False],
            ["encrypted", "Encrypted between the people in this call", "Not checked", True, True]]
    assert _of_the_page(two.errors) == [], two.errors


def test_the_vault_serves_the_worker_with_a_policy_that_reaches_nobody():
    """The pages here get the worker from the test; this is the vault's own answer."""
    answer = requests.get(f"{BASE_URL}/static/js/call_frames.worker.js", timeout=10)
    assert answer.status_code == 200 and answer.headers["Content-Security-Policy"] == "default-src 'none'"
    assert answer.text.replace("\r\n", "\n") == cp.WORKER.read_text(encoding="utf-8")


def _ended(page, why: str, words: str, timeout=15000):
    card = page.locator(f".call-ended[data-why={why}]")
    expect(card).to_be_visible(timeout=timeout)
    expect(card.locator("#call-ended-why")).to_have_text(words)
    expect(page.locator(STAGE)).to_have_count(0)


def _ended_by_the_other(page):
    expect(page.locator(STAGE)).to_have_count(0, timeout=10000)
    page.wait_for_function("() => !window.Calls.inCall()", timeout=10000)


def _nothing_was_sent(*pages):
    """No connection sent sound or a picture, and none had more lines than a call has."""
    for page in pages:
        assert cp.sent(page) == 0
        assert page.evaluate("() => window.__lines") <= 2


NO_KEYS = "{}'s page has a problem. Ask them to reload it, then call again."
CHANGED = "The connection to {} was changed on the way. Call again."


# What the vault passes on, without the part named: the answer's key (in the word of the answer, and in the call as the
# vault tells it later), or a part of a setup message.
@pytest.mark.parametrize("part", ["answer-key", "offer-key", "offer-half", "answer-half"])
def test_a_vault_that_takes_a_key_or_a_half_away_gets_no_sound(two, part):  # noqa: F811
    a, b, cid = two()
    kind, what = part.split("-")
    if part == "answer-key":
        cp.meddle(a, "(e) => { if (e.about_keys) delete e.about_keys.key; }")

        def without(route):
            answer = route.fetch()
            told = answer.json()
            (told.get("call") or {}).pop("peer_key", None)
            route.fulfill(response=answer, json=told)
        a.route("**/alive", without)
    else:
        cp.meddle(a if kind == "answer" else b,
                  "(e) => { if (e.signal && e.signal.type === arg.kind) delete e.signal[arg.what]; }",
                  {"kind": kind, "what": what})
    cp.ring(a, cid)
    cp.accept(b)
    told, other, name = (b, a, two.ada) if kind == "offer" else (a, b, two.bob)
    _ended(told, "no-keys", NO_KEYS.format(name))
    _ended_by_the_other(other)
    _nothing_was_sent(a, b)


# A second line of sound, a copy of the first under a name of its own, as a browser would write it.
SECOND_SOUND = r"""(e) => {
    const s = e.signal;
    if (!s || s.type !== arg || !s.sdp) return;
    const [top, ...parts] = s.sdp.split(/^(?=m=)/m);
    const more = parts[0].replace(/^a=mid:.*$/m, 'a=mid:more\r').replace(/^a=ssrc.*\r?\n/gm, '');
    s.sdp = top.replace(/^(a=group:BUNDLE .*?)(\r?)$/m, '$1 more$2') + parts.join('') + more;
}"""


@pytest.mark.parametrize("kind", ["offer", "answer"])
def test_a_line_of_sound_the_vault_adds_ends_the_call(two, kind):  # noqa: F811
    a, b, cid = two()
    told, other, name = (b, a, two.ada) if kind == "offer" else (a, b, two.bob)
    cp.meddle(told, SECOND_SOUND, kind)
    cp.ring(a, cid)
    cp.accept(b)
    _ended(told, "changed", CHANGED.format(name))
    _ended_by_the_other(other)
    _nothing_was_sent(a, b)


def test_a_line_of_sound_added_to_a_later_offer_ends_the_call(two):  # noqa: F811
    a, b, cid = two()
    _call(a, b, cid)
    cp.meddle(b, SECOND_SOUND, "offer")
    a.evaluate("() => window.dispatchEvent(new Event('online'))")
    _ended(b, "changed", CHANGED.format(two.ada))
    _ended_by_the_other(a)
    for page in (a, b):
        assert page.evaluate("() => window.__lines") == 2


ANOTHER_CERTIFICATE = r"""(e) => {
    const s = e.signal;
    if (!s || s.type !== arg || !s.sdp) return;
    const other = Array.from(crypto.getRandomValues(new Uint8Array(32)), (x) => x.toString(16).padStart(2, '0'))
        .join(':').toUpperCase();
    s.sdp = s.sdp.replace(/^a=fingerprint:sha-256 \S+/gm, `a=fingerprint:sha-256 ${other}`);
}"""


@pytest.mark.parametrize("kind", ["offer", "answer"])
def test_another_certificate_put_in_ends_the_call(two, kind):  # noqa: F811
    a, b, cid = two({"init": [SIGN]}, {"init": [SIGN]})
    told, other, name = (b, a, two.ada) if kind == "offer" else (a, b, two.bob)
    cp.meddle(told, ANOTHER_CERTIFICATE, kind)
    cp.ring(a, cid)
    cp.accept(b)
    _ended(told, "changed", CHANGED.format(name), timeout=20000)
    _ended_by_the_other(other)
    _nothing_was_sent(a, b)
    # The one whose answer was changed on the way had both halves, and did not say "encrypted" for that alone.
    for page in (a, b):
        assert "encrypted" not in [one[0] for one in page.evaluate("() => window.__sign")]


def test_another_key_put_in_ends_the_call(two):  # noqa: F811
    """The caller is handed a key that is not the other one's: what it seals for it opens nowhere."""
    a, b, cid = two()
    other = a.evaluate("""async () => {
        const tab = await CallKeys.join(window.CallPrimitives, crypto.randomUUID());
        return tab.publicKey;
    }""")
    cp.meddle(a, "(e) => { if (e.about_keys && e.about_keys.key) e.about_keys.key = arg; }", other)
    cp.ring(a, cid)
    cp.accept(b)
    _ended(b, "changed", CHANGED.format(two.ada), timeout=20000)
    _ended_by_the_other(a)
    _nothing_was_sent(a, b)


def test_the_word_answered_lost_the_call_connects_all_the_same(two):  # noqa: F811
    a, b, cid = two()
    cp.meddle(a, "(e) => e.call_event !== 'answered' && e.kind !== 'answered'")
    cp.ring(a, cid)
    cp.accept(b)
    for page in (a, b):
        cp.encrypted(page, timeout=40000)
    assert _of_the_page(two.errors) == [], two.errors


# The connection now: the number of each side, the certificate, and what the worker counted on the line of sound.
WIRE = """async () => {
    const { wire, seal } = window.Calls._state.call;
    const { streams } = await seal.frames.tell({ op: 'alive' });
    return { line: wire.line, mine: wire.mine, theirs: wire.theirs, fingerprint: wire.fingerprint,
        sealed: streams[wire.stream('audio', 'send')].sealed, opened: streams[wire.stream('audio', 'receive')].opened };
}"""


def _sound_is_back(*pages, within=20):
    """Each page opens sound again, a second's worth between two looks, and no longer says that it is connecting."""
    last, back, end = {}, set(), time.monotonic() + within
    while len(back) < len(pages):
        assert time.monotonic() < end, f"no sound after {within} s: {last}"
        pages[0].wait_for_timeout(1000)
        for n, page in enumerate(pages):
            # Nothing to read while a new connection is being made.
            was, last[n] = last.get(n), page.evaluate(f"() => ({WIRE})().catch(() => null)")
            quiet = page.evaluate("() => window.Calls._state.call.reconnecting")
            same = was and last[n] and was["line"] == last[n]["line"]
            if same and last[n]["opened"] > was["opened"] + 25 and not quiet:
                back.add(n)


@every_pair
def test_the_sound_comes_back_on_another_network(two):  # noqa: F811
    """Firefox called by Chromium ends the connection itself there; then a new one is made, with new keys."""
    a, b, cid = two({"init": [SIGN]}, {"init": [SIGN]})
    _call(a, b, cid)
    a.wait_for_timeout(1500)
    for _ in range(2):
        a.evaluate("() => window.dispatchEvent(new Event('online'))")
        a.wait_for_timeout(1500)
        _sound_is_back(a, b)
    for page in (a, b):
        cp.encrypted(page)
        assert set(page.evaluate("() => window.__puts")) == {"sealed"}
        assert page.evaluate("() => window.__pcs.filter((pc) => pc.signalingState !== 'closed').length") == 1
        expect(page.locator("#call-problem")).to_have_count(0)
    _nothing_readable(a, b, "audio", 100)
    _nothing_readable(b, a, "audio", 100)
    assert _of_the_page(two.errors) == [], two.errors


# The browser says that the connection's own encryption has ended.
CONNECTION_ENDS = """() => {
    const { pc } = window.Calls._state.call;
    Object.defineProperty(pc, 'connectionState', { configurable: true, get: () => 'failed' });
    pc.getSenders = () => [{ transport: { state: 'failed' }, track: null }];
    pc.onconnectionstatechange();
}"""

# The vault keeps each answer back until the test lets it go.
ANSWERS_HELD = """(e) => {
    if (!e.signal || e.signal.type !== 'answer') return true;
    (window.__held = window.__held || []).push(e);
    return false;
}"""


def _late(page, times=1):
    """The first answer held back comes now."""
    page.evaluate("""(times) => {
        const kept = window.__meddle;
        window.__meddle = null;
        for (let n = 0; n < times; n += 1) {
            window.dispatchEvent(new CustomEvent('dockvault:call', { detail: structuredClone(window.__held[0]) }));
        }
        window.__meddle = kept;
    }""", times)


def _begins_anew_before_the_answer(a, before):
    """ada's page has made an offer whose answer is held back, and then a new connection. ``before`` is that offer: for
    another connection, or for new addresses of the one there was."""
    cp.meddle(a, ANSWERS_HELD)
    line = a.evaluate(WIRE)["line"]
    ends = [CONNECTION_ENDS] if before == "network" else [CONNECTION_ENDS] * 2
    if before == "network":
        a.evaluate("() => window.dispatchEvent(new Event('online'))")
        a.wait_for_function("() => (window.__held || []).length > 0", timeout=15000)
    for end in ends:
        a.evaluate(end)
        a.wait_for_function("(was) => window.Calls._state.call.wire.line !== was", arg=line, timeout=15000)
        line = a.evaluate("() => window.Calls._state.call.wire.line")
        a.wait_for_function("() => (window.__held || []).length > 0", timeout=15000)


# "They answered" comes a second time at once; or not at all, until the page has asked the vault and learned it so.
ANSWERED_TWICE = """(e) => {
    if (e.call_event !== 'answered' || window.__answered) return true;
    window.__answered = structuredClone(e);
    if (arg === 'fetched') return false;
    setTimeout(() => window.dispatchEvent(new CustomEvent('dockvault:call', { detail: window.__answered })), 0);
    return true;
}"""


@pytest.mark.parametrize("first", ["the event", "fetched"])
def test_an_answer_said_twice_begins_one_connection(two, first):  # noqa: F811
    a, b, cid = two()
    cp.meddle(a, ANSWERED_TWICE, first)
    cp.ring(a, cid)
    cp.accept(b)
    a.wait_for_function("() => window.__answered", timeout=15000)
    if first == "fetched":
        a.wait_for_function("() => window.Calls._state.call.state !== 'ringing'", timeout=30000)
        a.evaluate("""() => window.dispatchEvent(new CustomEvent('dockvault:call', { detail: window.__answered }))""")
    for page in (a, b):
        cp.encrypted(page, timeout=30000)
    _sound_is_back(a, b)
    assert len([s for s in cp.posts(a, "signal") if s["data"]["type"] == "offer"]) == 1


@pytest.mark.parametrize("before", ["connection", "network"])
def test_a_late_answer_to_an_offer_of_before_is_nobodys_doing(two, before):  # noqa: F811
    a, b, cid = two()
    _call(a, b, cid)
    _begins_anew_before_the_answer(a, before)
    _late(a)
    # Longer than something right may take to come after a change on the way.
    a.wait_for_timeout(6500)
    expect(a.locator(STAGE)).to_be_visible()
    cp.meddle(a, "() => true")
    _sound_is_back(a, b, within=30)
    for page in (a, b):
        cp.encrypted(page)


def test_more_answers_that_do_not_fit_than_offers_were_replaced_end_the_call(two):  # noqa: F811
    a, b, cid = two()
    _call(a, b, cid)
    _begins_anew_before_the_answer(a, "connection")
    _late(a, 20)
    _ended(a, "changed", CHANGED.format(two.bob), timeout=20000)


@pytest.mark.parametrize("who", ["caller", "callee"])
def test_a_connection_that_ends_while_it_is_read_is_replaced(two, who):  # noqa: F811
    """The browser says that the connection's own encryption has ended, and never answers what was asked of that
    connection just before."""
    a, b, cid = two()
    _call(a, b, cid)
    page = a if who == "caller" else b
    before = page.evaluate(WIRE)
    page.evaluate("() => { window.Calls._state.call.pc.getStats = () => new Promise(() => {}); }")
    page.wait_for_timeout(1000)
    page.evaluate(CONNECTION_ENDS)
    _sound_is_back(a, b)
    now = page.evaluate(WIRE)
    assert all(now[k] != before[k] for k in ("line", "mine", "theirs", "fingerprint")), (before, now)
    for one in (a, b):
        cp.encrypted(one)
        expect(one.locator("#call-problem")).to_have_count(0)


# What the other side's microphone and camera gave on the connection there is now.
CAME = """async () => {
    const out = { packets: 0, energy: 0, picture: 0 };
    (await window.Calls._state.call.pc.getStats()).forEach((s) => {
        if (s.type !== 'inbound-rtp') return;
        if (s.kind === 'audio') { out.packets += s.packetsReceived || 0; out.energy += s.totalAudioEnergy || 0; }
        else out.picture += (s.framesReceived || 0) + (s.framesDecoded || 0);
    });
    return out;
}"""


# The same end, but the browser had said "failed" before it and says nothing more; and nothing arrives, on its data
# channel either.
CONNECTION_HAS_ENDED = """() => {
    const { pc, dc } = window.Calls._state.call;
    dc.onmessage = null;
    pc.onconnectionstatechange = null;
    pc.getStats = async () => new Map([['T', { id: 'T', type: 'transport', bytesReceived: 1 }]]);
    Object.defineProperty(pc, 'connectionState', { configurable: true, get: () => 'failed' });
    pc.getSenders = () => [{ transport: { state: 'failed' }, track: null }];
}"""


@pytest.mark.parametrize("who", ["caller", "callee"])
def test_a_connection_that_ended_without_another_word_is_replaced(two, who):  # noqa: F811
    """The way to the other side failed first, and the connection's own encryption after it: no event tells of that."""
    a, b, cid = two()
    _call(a, b, cid)
    page = a if who == "caller" else b
    before = page.evaluate(WIRE)
    made = page.evaluate("() => window.__pcs.length")
    page.evaluate(CONNECTION_HAS_ENDED)
    page.wait_for_function("(was) => window.Calls._state.call.wire.line !== was", arg=before["line"], timeout=15000)
    _sound_is_back(a, b)
    now = page.evaluate(WIRE)
    assert all(now[k] != before[k] for k in ("line", "mine", "theirs", "fingerprint")), (before, now)
    # One is enough, however often it is looked at meanwhile: the person called says which one ended, so what the
    # caller offers next is a new one.
    page.wait_for_timeout(5000)
    assert page.evaluate("() => window.__pcs.length") == made + 1
    for one in (a, b):
        cp.encrypted(one)
        expect(one.locator("#call-problem")).to_have_count(0)
    assert _of_the_page(two.errors) == [], two.errors


# The vault loses the first of these on its way to the page.
FIRST_LOST = """(e) => {
    if (!e.signal || e.signal.type !== arg || window.__lost) return true;
    window.__lost = true;
    return false;
}"""


@pytest.mark.parametrize("lost", ["offer", "answer"])
def test_a_first_offer_or_answer_that_is_lost_is_said_again(two, lost):  # noqa: F811
    """The same offer again, with the same half of the secret and the same number, and the same answer to it."""
    a, b, cid = two()
    cp.meddle(b if lost == "offer" else a, FIRST_LOST, lost)
    began = time.monotonic()
    _call(a, b, cid)
    assert time.monotonic() - began < 15
    assert (b if lost == "offer" else a).evaluate("() => window.__lost")
    for page, kind, least in ((a, "offer", 2), (b, "answer", 1 if lost == "offer" else 2)):
        same = {(s["data"]["gen"], s["data"]["half"]) for s in cp.posts(page, "signal") if s["data"]["type"] == kind}
        times = len([s for s in cp.posts(page, "signal") if s["data"]["type"] == kind])
        assert len(same) == 1 and times >= least, (kind, times, len(same))
    _sound_is_back(a, b)


# The relay's credential has run out, and the vault gives another one.
CREDENTIAL_ENDED = """() => {
    const { call } = window.Calls._state;
    call.relay = { half: Infinity, ends: 0 };
    window.__asked = 0;
    const real = window.fetch;
    window.fetch = (url, options) => {
        if (!/\\/calls\\/[^/]+\\/ice$/.test(String(url))) return real(url, options);
        window.__asked += 1;
        return Promise.resolve(new Response(JSON.stringify({
            ice_servers: [{ urls: 'turn:127.0.0.1:3478', username: 'given-anew', credential: 'x' }], ice_seconds: 600,
        }), { headers: { 'Content-Type': 'application/json' } }));
    };
}"""
SERVERS = "() => window.Calls._state.call.pc.getConfiguration().iceServers.map((one) => one.username)"
# Whether the browser itself ends the encryption of the connection there is now. A connection it ended is replaced.
WATCH_THE_LINE = """() => {
    const { transport } = window.Calls._state.call.pc.getSenders()[0];
    window.__endedByTheBrowser = false;
    transport.addEventListener('statechange', () => {
        if (transport.state === 'failed') window.__endedByTheBrowser = true;
    });
}"""


@pytest.mark.parametrize("how", ["another network", "ended"])
def test_a_connection_late_in_a_long_call_has_a_credential_of_the_relay_that_holds(two, how):  # noqa: F811
    """New addresses for the connection there is, and a new connection. The browsers take the new servers on a
    connection whose frames go through the worker as well. Firefox now and then ends the connection's encryption over
    new addresses; then a new connection is right."""
    a, b, cid = two()
    _call(a, b, cid)
    line = a.evaluate(WIRE)["line"]
    a.evaluate(WATCH_THE_LINE)
    b.evaluate(WATCH_THE_LINE)
    a.evaluate(CREDENTIAL_ENDED)
    a.evaluate(CONNECTION_ENDS if how == "ended" else "() => window.dispatchEvent(new Event('online'))")
    wait_until_true(a, f"() => ({SERVERS})().includes('given-anew')", timeout=15000)
    _sound_is_back(a, b)
    assert a.evaluate(SERVERS) == ["given-anew"] and a.evaluate("() => window.__asked") == 1
    by_itself = any(page.evaluate("() => window.__endedByTheBrowser") for page in (a, b))
    assert (a.evaluate(WIRE)["line"] != line) == (how == "ended" or by_itself)


@every_pair
@pytest.mark.parametrize("who", ["caller", "callee"])
def test_who_is_muted_with_the_camera_off_sends_nothing_on_a_new_connection(two, who):  # noqa: F811
    """No frame of a picture and no sound but silence, from the first one on; and nothing is switched on again."""
    a, b, cid = two()
    cp.call(a, b, cid, kind="video", key="accept-video")
    silent, other = (a, b) if who == "caller" else (b, a)
    silent.get_by_role("button", name="Mute", exact=True).click()
    silent.get_by_role("button", name="Turn camera off", exact=True).click()
    silent.wait_for_timeout(500)
    line = other.evaluate("() => window.Calls._state.call.wire.line")
    other.evaluate(CONNECTION_ENDS)
    other.wait_for_function("(was) => window.Calls._state.call.wire.line !== was", arg=line, timeout=15000)
    _sound_is_back(a, b)
    got = other.evaluate(CAME)
    assert got["packets"] > 25 and got["energy"] < 1e-6 and got["picture"] == 0, got
    call = silent.evaluate("() => { const c = window.Calls._state.call; return [c.muted, c.camOn, c.cam]; }")
    assert call == [True, False, None]


@every_pair
def test_another_network_keeps_the_keys_and_the_counters_go_on(two):  # noqa: F811
    a, b, cid = two({"init": [SIGN]}, {"init": [SIGN]})
    _call(a, b, cid)
    a.wait_for_timeout(1500)
    before = [page.evaluate(WIRE) for page in (a, b)]
    first = [m["data"] for m in cp.posts(a, "signal") if m["data"]["type"] == "offer"]
    a.evaluate("() => window.dispatchEvent(new Event('online'))")
    a.wait_for_function("() => window.Calls._state.call.wire.tried > 0 && "
                        "window.Calls._state.call.pc.signalingState === 'stable'", timeout=15000)
    a.wait_for_timeout(3000)
    for page, was in zip((a, b), before):
        now = page.evaluate(WIRE)
        assert {k: now[k] for k in ("line", "mine", "theirs", "fingerprint")} == \
            {k: was[k] for k in ("line", "mine", "theirs", "fingerprint")}
        assert now["sealed"] > was["sealed"] + 50 and now["opened"] > was["opened"] + 50
        expect(page.locator("#call-problem")).to_have_count(0)
    offers = [m["data"] for m in cp.posts(a, "signal") if m["data"]["type"] == "offer"]
    assert len(offers) > len(first) == 1
    assert {(o["gen"], o["half"], o["key"]) for o in offers} == {(o["gen"], o["half"], o["key"]) for o in first}
    # No frame left twice under one counter: each sealed frame begins with its own header.
    left = cp.frames(a, "send", "audio", "out")
    assert len(set(left)) == len(left) > 100
    for page in (a, b):
        assert [one[0] for one in page.evaluate("() => window.__sign")] == ["making", "encrypted"]
    assert _of_the_page(two.errors) == [], two.errors


@every_pair
@pytest.mark.parametrize("who", ["caller", "callee"])
def test_the_sound_does_not_stop_for_either_while_one_changes_networks(two, who):  # noqa: F811
    """The addresses are in the offer itself. Said beside it, they can come after the first packet from there: Chromium
    then goes on sending to the old network for two and a half seconds. Here those said beside it never come. And each
    is ranked above those before it: Chromium lets go of a new way that ranks lower, and a Firefox that was called gives
    its connection up for that (static/js/call_connection.js)."""
    a, b, cid = two()
    _call(a, b, cid)
    a.wait_for_timeout(1500)
    cp.meddle(b, cp.ADDRESSES_ALONE)
    before = [page.evaluate(WIRE)["line"] for page in (a, b)]
    named = [cp.ranks(page) for page in (a, b)]
    silent = cp.silence_on_another_network(*((a, b) if who == "caller" else (b, a)))
    assert max(silent.values()) < 1500, f"no sound for so many ms: {silent}"
    assert [page.evaluate(WIRE)["line"] for page in (a, b)] == before, "a new connection"
    # One, or a second one where the page's own line to the vault opened before the answer to the first had come.
    _first, *others = [m["data"]["sdp"] for m in cp.posts(a, "signal") if m["data"]["type"] == "offer"]
    assert others and all("\na=candidate:" in one for one in others), others
    for page, was in zip((a, b), named):
        now = cp.ranks(page)[len(was):]
        assert was and now and min(now) > max(was), (was, now)


# The headers that this browser puts on its packets of sound, and those it reads from the other side's. Where it does
# not say (Firefox, for one of the two), those the other side's text allows: no browser uses one that is not there.
HEADERS = """() => {
    const { pc } = window.Calls._state.call;
    const { audio } = Object.fromEntries(pc.getTransceivers().map((t) => [t.receiver.track.kind, t]));
    const lines = pc.currentRemoteDescription.sdp.split(/^m=/m).find((part) => part.startsWith('audio'));
    const allowed = [...lines.matchAll(/^a=extmap:\\S+ (\\S+)/gm)].map((found) => found[1]);
    return [audio.sender, audio.receiver].map((end) => end.getParameters().headerExtensions)
        .map((one) => (one && one.length ? one.map((h) => h.uri) : allowed)).concat([allowed]);
}"""


def test_no_header_says_how_loud_a_person_speaks(two):  # noqa: F811
    """It would go beside the seal and beside the connection's own encryption, for everybody on the way to read."""
    a, b, cid = two()
    _call(a, b, cid)
    offered = [m["data"]["sdp"] for m in cp.posts(a, "signal") if m["data"]["type"] == "offer"]
    assert "ssrc-audio-level" in offered[0], "this browser does not offer it: the test says nothing"

    def look():
        for page in (a, b):
            for uris in page.evaluate(HEADERS):
                assert not [uri for uri in uris if "audio-level" in uri], uris
            # What else is agreed on stands: only that one line is taken out.
            assert page.evaluate(HEADERS)[0], "no header at all: the browser does not say"
    look()
    a.evaluate("() => window.dispatchEvent(new Event('online'))")
    a.wait_for_function("() => window.Calls._state.call.wire.tried > 0 && "
                        "window.Calls._state.call.pc.signalingState === 'stable'", timeout=15000)
    a.wait_for_timeout(1500)
    look()


@every_pair
@pytest.mark.parametrize("who", ["caller", "callee"])
def test_a_side_that_opens_nothing_gets_a_new_connection_with_new_keys(two, who):  # noqa: F811
    a, b, cid = two({"init": [SIGN]}, {"init": [SIGN]})
    _call(a, b, cid)
    page, name = (a, two.bob) if who == "caller" else (b, two.ada)
    before = [p.evaluate(WIRE) for p in (a, b)]
    page.evaluate("""() => {
        const { seal, wire } = window.Calls._state.call;
        return seal.frames.tell({ op: 'forget', line: wire.line });
    }""")
    expect(page.locator("#call-problem")).to_have_text(f"Can't hear {name} yet", timeout=10000)
    for p, was in zip((a, b), before):
        p.wait_for_function("(was) => window.Calls._state.call.wire.line !== was", arg=was["line"], timeout=20000)
        cp.encrypted(p)
        now = p.evaluate(WIRE)
        assert all(now[k] != was[k] for k in ("line", "mine", "theirs", "fingerprint")), (was, now)
    expect(page.locator("#call-problem")).to_have_count(0, timeout=5000)
    for p in (a, b):
        assert p.evaluate("() => window.__pcs.filter((pc) => pc.signalingState !== 'closed').length") == 1
        assert set(p.evaluate("() => window.__puts")) == {"sealed"}
    # The new connection had to come up before the page said it again.
    for p in (a, b):
        assert [one[0] for one in p.evaluate("() => window.__sign")] == ["making", "encrypted"] * 2
    assert _of_the_page(two.errors) == [], two.errors


BARE = """() => window.__pcs.some((pc) => pc.signalingState !== 'closed'
    && pc.getSenders().some((s) => s.track))"""


def _tracks_off(page, since) -> float:
    page.wait_for_function(f"() => !({BARE})()", timeout=15000, polling=50)
    return time.monotonic() - since


def test_a_worker_that_stops_takes_the_tracks_off_within_six_seconds(two):  # noqa: F811
    a, b, cid = two()
    _call(a, b, cid)
    assert a.evaluate(BARE)
    since = time.monotonic()
    a.evaluate("() => window.Calls._state.call.seal.frames.worker.terminate()")
    assert _tracks_off(a, since) < 6.0
    _ended(a, "worker", "The call stopped on this device. Join again.")
    _ended_by_the_other(b)


# How many packets of sound this side has sent; null with no call any more.
SOUND_SENT = """async () => {
    const { call } = window.Calls._state;
    if (!call || !call.pc) return null;
    const all = [...(await call.pc.getStats()).values()];
    return all.filter((r) => r.type === 'outbound-rtp' && r.kind === 'audio').reduce((n, r) => n + r.packetsSent, 0);
}"""


def test_nothing_is_sent_past_the_worker(two):  # noqa: F811
    """The transform taken off a sender that carries the microphone. A browser that then sends sends more than the
    worker let out, and the call ends; one that sends nothing more (Chromium) has let nothing out."""
    # Without the word that has Chromium hold such frames back by itself: what the page then finds alone.
    a, b, cid = two({"init": [WITHOUT_THE_WORD]})
    _call(a, b, cid)
    a.wait_for_timeout(500)
    before = a.evaluate(SOUND_SENT)
    since = time.monotonic()
    a.evaluate("""() => {
        const s = window.Calls._state.call.pc.getSenders().find((x) => x.track && x.track.kind === 'audio');
        s.transform = null;
    }""")
    a.wait_for_timeout(1000)
    sent = a.evaluate(SOUND_SENT)
    assert before, "the control: sound had gone out until then"
    if sent is not None:
        a.wait_for_timeout(3000)
        if a.evaluate(SOUND_SENT) == sent:
            return
    assert _tracks_off(a, since) < 6.0
    _ended(a, "alarm", "The call ended: somebody outside it could have heard a part of it. Call again.")


# A worker that does not hear the first (or any) message that says what the microphone's line carries.
DEAF_TO_THE_MICROPHONE = """
;(() => {
    const real = self.onmessage;
    let left = %d;
    self.onmessage = (event) => {
        const { op, side, source } = event.data;
        if (op === 'stream' && side === 'send' && source === 'microphone' && left > 0) { left -= 1; return; }
        real(event);
    };
})();
"""


def test_an_answer_of_the_worker_that_does_not_come_does_not_leave_a_person_unheard(two):  # noqa: F811
    text = cp.WORKER.read_text(encoding="utf-8")
    a, b, cid = two({"worker": text + DEAF_TO_THE_MICROPHONE % 1})
    _call(a, b, cid)        # which waits for ada's sound to open at ben's
    assert _of_the_page(two.errors) == [], two.errors


@pytest.mark.parametrize("off", [True, False], ids=["off", "on"])
def test_called_again_what_was_off_stays_off(two, off):  # noqa: F811
    """A microphone and a camera turned off before the call broke are not turned on by calling again."""
    a, b, cid = two()
    cp.call(a, b, cid, kind="video", key="accept-video")
    if off:
        a.get_by_role("button", name="Mute", exact=True).click()
        a.get_by_role("button", name="Turn camera off", exact=True).click()
    a.evaluate("() => window.Calls._state.call.seal.frames.worker.terminate()")
    _ended(a, "worker", "The call stopped on this device. Join again.", timeout=40000)
    _ended_by_the_other(b)
    a.locator("#call-ended-again").click()
    a.wait_for_function("() => { const c = window.Calls._state.call; return !!c && !!c.local; }", timeout=15000)
    now = a.evaluate("""() => {
        const c = window.Calls._state.call;
        return [c.kind, c.muted, c.camOn, c.local.getAudioTracks()[0].enabled, c.local.getVideoTracks().length];
    }""")
    assert now == (["audio", True, False, False, 0] if off else ["video", False, True, True, 1])


def test_a_microphone_that_never_gets_on_its_way_ends_the_call(two):  # noqa: F811
    text = cp.WORKER.read_text(encoding="utf-8")
    a, b, cid = two({"worker": text + DEAF_TO_THE_MICROPHONE % 1000})
    cp.ring(a, cid)
    cp.accept(b)
    _ended(a, "worker", "The call stopped on this device. Join again.", timeout=40000)
    _ended_by_the_other(b)


# A worker that lets one frame of sound in every hundred by, as the microphone gave it, and says nothing of it.
ONE_IN_A_HUNDRED = """
;(() => {
    const real = self.onrtctransform;
    self.onrtctransform = (event) => {
        const t = event.transformer;
        if (!t.options.stream.endsWith(' send audio')) { real(event); return; }
        const sealed = new TransformStream();
        const writer = t.writable.getWriter();
        let count = 0;
        const reader = sealed.readable.getReader();
        const go = () => reader.read().then(({ value, done }) => { if (!done) { writer.write(value); go(); } });
        go();
        const past = new TransformStream({ transform(frame, controller) {
            count += 1;
            if (count % 100) controller.enqueue(frame);
            else { writer.write(frame); self.postMessage({ op: 'past' }); }
        } });
        const readable = t.readable.pipeThrough(past);
        real({ transformer: { options: t.options, readable, writable: sealed.writable } });
    };
})();
"""


def test_one_frame_in_a_hundred_past_the_worker_ends_the_call(two):
    a, b, cid = two({"worker": cp.WORKER.read_text(encoding="utf-8") + ONE_IN_A_HUNDRED})
    a.evaluate("""() => {
        window.__past = 0;
        const Real = window.Worker;
        window.Worker = class extends Real {
            constructor(...args) {
                super(...args);
                this.addEventListener('message', ({ data }) => {
                    if (data && data.op === 'past') window.__past += 1;
                });
            }
        };
    }""")
    _call(a, b, cid)
    _ended(a, "alarm", "The call ended: somebody outside it could have heard a part of it. Call again.",
           timeout=30000)
    past = a.evaluate("() => window.__past")
    print("frames past the worker when it was found:", past)
    assert 0 < past < 12
    _ended_by_the_other(b)


# A device on which each picture is sealed 400 ms after it was made: a few are on their way at any time, and none is
# sent any other way. With ``self.__past`` said, the next picture goes past the worker, as the camera gave it.
SEALS_LATE = """
;(() => {
    const real = self.onrtctransform;
    const made = [];
    let past = false;
    self.__late = () => new Promise((go) => { setTimeout(go, made.shift() + 400 - performance.now()); });
    const hears = self.onmessage;
    self.onmessage = (event) => { if (event.data.op === 'past') past = true; else hears(event); };
    self.onrtctransform = (event) => {
        const t = event.transformer;
        if (!t.options.stream.endsWith(' send video')) { real(event); return; }
        const sealed = new TransformStream();
        const writer = t.writable.getWriter();
        const reader = sealed.readable.getReader();
        const go = () => reader.read().then(({ value, done }) => { if (!done) { writer.write(value); go(); } });
        go();
        const comes = new TransformStream({ transform(frame, controller) {
            if (past) { past = false; writer.write(frame); return; }
            made.push(performance.now());
            controller.enqueue(frame);
        } });
        real({ transformer: {
            options: t.options, readable: t.readable.pipeThrough(comes), writable: sealed.writable,
            generateKeyFrame: (...a) => t.generateKeyFrame(...a),
        } });
    };
})();
"""
LOOK = """async () => {
    const { wire, seal } = window.Calls._state.call;
    let sent = 0;
    for (const s of (await wire.pc.getStats()).values()) if (s.type === 'outbound-rtp') sent += s.framesSent || 0;
    const { streams } = await seal.frames.tell({ op: 'alive' });
    return { sent, sealed: streams[wire.stream('video', 'send')].sealed };
}"""


def _seals_late():
    text = cp.WORKER.read_text(encoding="utf-8")
    seals = "            const sealed = await sealWith(key, counter, plain, metadataOf(clear));\n"
    assert text.count(seals) == 1
    return text.replace(seals, "            if (stream.media === 'video') await self.__late();\n" + seals) + SEALS_LATE


def test_a_device_that_seals_late_stays_in_the_call(two):  # noqa: F811
    """A browser counts a picture as sent when it was made: here there are more of them than were sealed at every look,
    and nothing went out unsealed. That is no alarm."""
    a, b, cid = two({"worker": _seals_late()})
    cp.call(a, b, cid, kind="video", key="accept-video")
    waiting = []
    for _ in range(24):
        a.wait_for_timeout(500)
        assert a.evaluate("() => window.Calls.inCall()"), f"the call ended after {len(waiting) / 2} s"
        look = a.evaluate(LOOK)
        waiting.append(look["sent"] - look["sealed"])
    print("pictures on their way:", waiting)
    assert min(waiting[2:]) > 0, "the device was not slow"
    assert b.evaluate("() => { const v = document.querySelector('.call-remote-video'); return v.videoWidth > 0; }")
    for page in (a, b):
        cp.encrypted(page)
    assert _of_the_page(two.errors) == [], two.errors


def test_one_picture_past_the_worker_ends_the_call_also_on_a_device_that_seals_late(two):  # noqa: F811
    a, b, cid = two({"worker": _seals_late()})
    cp.call(a, b, cid, kind="video", key="accept-video")
    a.wait_for_timeout(5000)
    look = a.evaluate(LOOK)
    assert look["sent"] > look["sealed"], "the device was not slow"
    since = time.monotonic()
    a.evaluate("() => window.Calls._state.call.seal.frames.worker.postMessage({ op: 'past' })")
    _ended(a, "alarm", "The call ended: somebody outside it could have heard a part of it. Call again.", timeout=15000)
    print(f"found after {time.monotonic() - since:.1f} s")
    _ended_by_the_other(b)


NO_TRANSFORM = "delete window.RTCRtpScriptTransform;"
UNSUPPORTED = ("This browser can't make encrypted calls. Use Chrome or Edge 141, Firefox 142 or Safari 15.4, or newer. "
               "You can still chat here.")


def test_a_browser_without_the_transform_offers_no_call_and_the_caller_is_told(two):  # noqa: F811
    a, b, cid = two(None, {"init": [NO_TRANSFORM]})
    cp.ring(b, cid)
    expect(b.locator(".toast", has_text=UNSUPPORTED)).to_be_visible(timeout=10000)
    assert cp.posts(b, "start") == [] and not b.evaluate("() => window.Calls.inCall()")
    assert b.evaluate("() => window.__pcs.length") == 0

    cp.ring(a, cid)
    card = b.locator(".call-incoming")
    expect(card.locator(".call-incoming-cannot")).to_have_text(
        f"{two.ada} is calling. This browser can't take encrypted calls. Open DockVault in Chrome or Edge 141, "
        "Firefox 142 or Safari 15.4, or newer.", timeout=15000)
    expect(card.locator("[data-key=accept], [data-key=accept-video]")).to_have_count(0)
    expect(card.locator("[data-key=decline]")).to_be_visible()
    expect(a.locator("#call-cannot")).to_have_text(
        f"{two.bob}'s browser can't take encrypted calls. Send a message instead.", timeout=10000)
    assert [p["can"] for p in cp.posts(b, "can-take")] == [False]


OLD = "This page is from before the update. Reload it, then call."


def test_a_page_from_before_the_update_is_told_to_reload_when_it_answers(two):  # noqa: F811
    a, b, cid = two(None, {"init": [cp.BEFORE]})
    cp.ring(a, cid)
    cp.accept(b)
    expect(b.locator(".toast", has_text=OLD)).to_be_visible(timeout=10000)
    _ended(a, "old-callee", f"{two.bob}'s page is from before the update. Ask them to reload it, then call again.")
    assert not b.evaluate("() => window.Calls.inCall()")
    _nothing_was_sent(a, b)


def test_a_page_from_before_the_update_rings_nobody_and_is_told_to_reload(two):  # noqa: F811
    a, b, cid = two({"init": [cp.BEFORE]}, None)
    cp.ring(a, cid)
    expect(a.locator(".toast", has_text=OLD)).to_be_visible(timeout=10000)
    b.wait_for_timeout(2000)
    expect(b.locator(".call-incoming")).to_have_count(0)
    assert not a.evaluate("() => window.Calls.inCall()")
    _nothing_was_sent(a, b)


def test_a_vault_that_leaves_the_kind_of_call_out_gets_no_call(two):  # noqa: F811
    """A vault from before, or one that hides what was asked for: the page makes no call without keys of it."""
    a, b, cid = two()

    def without(route):
        answer = route.fetch()
        told = answer.json()
        (told.get("call") or {}).pop("media", None)
        route.fulfill(response=answer, json=told)
    a.route(re.compile(r"/conversations/[^/]+/calls$"), without)
    cp.ring(a, cid)
    expect(a.locator(".toast", has_text=OLD)).to_be_visible(timeout=10000)
    _ended_by_the_other(a)
    _nothing_was_sent(a, b)


MISSING = "Calls cannot start: a file is missing. Tell your administrator."


def test_a_page_that_did_not_get_what_encrypts_a_call_makes_none_and_says_why(two):  # noqa: F811
    a, b, cid = two(None, {"functions": False})
    cp.ring(b, cid)
    expect(b.locator(".toast", has_text=MISSING)).to_be_visible(timeout=10000)
    assert cp.posts(b, "start") == [] and not b.evaluate("() => window.Calls.inCall()")
    cp.ring(a, cid)
    card = b.locator(".call-incoming")
    expect(card.locator(".call-incoming-cannot")).to_contain_text(MISSING, timeout=15000)
    expect(card.locator("[data-key=accept], [data-key=accept-video]")).to_have_count(0)
    expect(card.locator("[data-key=decline]")).to_be_visible()
    _nothing_was_sent(a, b)


# What a page needs for a call and does not have at its first one: the library that is loaded then does not arrive, or
# what it answers is not what is published.
@pytest.mark.parametrize("what, words", [
    ("not loaded", "A part of this page could not be loaded."), ("wrong", "This does not work in this browser.")])
def test_a_library_that_does_not_come_or_answers_wrong_makes_no_call(two, what, words):  # noqa: F811
    a, b, cid = two()
    if what == "not loaded":
        a.context.route("**/vendor/noble/noble-pq.js*", lambda route: route.abort())
    else:
        a.evaluate("""() => {
            const real = SubtleCrypto.prototype.deriveBits;
            SubtleCrypto.prototype.deriveBits = async function (...args) {
                const bits = new Uint8Array(await real.apply(this, args));
                bits[0] ^= 1;
                return bits.buffer;
            };
        }""")
    cp.ring(a, cid)
    expect(a.locator(".toast", has_text=words)).to_be_visible(timeout=15000)
    assert not a.evaluate("() => window.Calls.inCall()") and cp.posts(a, "start") == []
    b.wait_for_timeout(1500)
    expect(b.locator(".call-incoming")).to_have_count(0)
    _nothing_was_sent(a, b)
