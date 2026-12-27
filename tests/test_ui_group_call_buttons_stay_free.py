"""UI: nothing of a group call ever lies over the call's own buttons (static/js/group_calls.js, static/css/calls.css,
static/css/group_calls.css), so whoever wants to leave a call can.

One person starts a call on a phone-sized page; the others are put into the page's own state, and the page draws them.
Then, for 2 to 6 people, on phones 360, 390 and 430 wide, upright and on their side, in a window as short as a phone's
split screen, on a laptop, in both looks, and with each thing a person's tile can say of the connection (connecting,
good, fair, poor, coming back, no sound, cannot be reached), the whole call lost and back, with and without pictures,
and with a screen shown: at the middle and near the four corners of each button of the call, the page's topmost element
is that button, and the button lies inside the window.

The page gets stand-ins for a microphone and for pictures, so the test runs in each browser's engine.
"""
import pytest
from playwright.sync_api import expect

from conftest import BASE_URL
from test_api_calls import calls_on  # noqa: F401 -- calls are off until an administrator turns them on
from test_api_group_calls import group_calls_on  # noqa: F401
from test_ui_calls_phone_and_laptop import _open_here
from test_ui_group_calls import trio  # noqa: F401
from test_ui_group_calls_setup import _team

pytestmark = pytest.mark.ui

PHONES = [(360, 740), (390, 844), (430, 932)]
WINDOWS = PHONES + [(h, w) for w, h in PHONES] + [(360, 560), (780, 330)]

# A microphone without sound, and streams that say they have a picture, kept and never played: where things lie needs
# no more, and a browser build a test runs in may have nothing to play a real one with.
NO_SOUND = """(() => {
    const track = (kind) => Object.assign(new EventTarget(),
        { kind, readyState: 'live', enabled: true, muted: false, stop() { this.readyState = 'ended'; } });
    window.MediaStream = class extends EventTarget {
        constructor(of) { super(); this.all = Array.isArray(of) ? of.slice() : []; }
        getTracks() { return this.all; }
        getAudioTracks() { return this.all.filter((t) => t.kind === 'audio'); }
        getVideoTracks() { return this.all.filter((t) => t.kind === 'video'); }
        addTrack(t) { this.all.push(t); }
        removeTrack(t) { this.all = this.all.filter((x) => x !== t); }
    };
    window.__stream = (kinds) => new window.MediaStream(kinds.map(track));
    const kept = new WeakMap();
    Object.defineProperty(HTMLMediaElement.prototype, 'srcObject',
        { get() { return kept.get(this) || null; }, set(s) { kept.set(this, s); } });
    // On the prototype: Safari's engine may make navigator.mediaDevices anew, without what was set on it.
    MediaDevices.prototype.getUserMedia = async () => window.__stream(['audio']);
    MediaDevices.prototype.enumerateDevices = async () => [];
    // WebKit as Playwright builds it for Linux cannot encrypt a call, which Safari can. Nobody joins this one.
    if (typeof window.RTCRtpScriptTransform !== 'function') {
        window.RTCRtpScriptTransform = class {};
        RTCRtpSender.prototype.transform = RTCRtpReceiver.prototype.transform = null;
    }
})();"""

# The call's own clocks are stopped, so nothing but this test draws. ``draw`` puts ``people`` persons in the call, each
# in ``state``, and has the page draw them (its microphone button does, pressed twice); ``look`` says what is wrong.
HOLD = """() => {
    const call = window.GroupCalls._state.call;
    call.timers.forEach((t) => { clearInterval(t); clearTimeout(t); });
    clearTimeout(call.wordTimer);
    const STATES = {
        connecting: { connected: false }, good: {}, fair: { shown: 'fair' }, poor: { shown: 'poor' },
        'coming back': { quiet: true }, 'no sound': { unheard: true },
        'cannot be reached': { connected: false, unreachable: true },
        lost: { quiet: true }, back: {},
    };
    // Who stands on the call's list, with their connection: what the page draws its tiles and the line about the
    // encryption from.
    const all = () => Array.from(call.people, ([id, peer]) => ({ person: id, shown: peer.named, name: id, peer,
        wrong: null, late: false, flows: peer.connected, connected: peer.connected }));
    Object.defineProperty(call.mesh, 'each', { configurable: true, get: all });
    const own = call.mesh.shown();
    const draw = (people, state, shows) => {
        call.people.clear();
        const conversation = window.Chat._state.byId.get(String(call.conversationId));
        for (let i = 1; i < people; i++) {
            const id = `person-${i}`;
            if (!conversation.members.some((m) => m.id === id)) {
                conversation.members.push({ id, username: i % 2 ? `p${i}` : `somebody.with.a.long.name.${i}` });
            }
            const s = Object.assign({ connected: true, quiet: false, unheard: false, unreachable: false,
                shows: { video: shows === 'screen' ? 'screen' : 'camera' },
                named: conversation.members.find((m) => m.id === id).username }, STATES[state]);
            // On screen for a while already, so also where nothing is heard of them.
            call.seen.set(id, { at: 0, before: true, shown: true });
            call.people.set(id, Object.assign(s, {
                userId: id, device: id, pc: null, dc: null, outbox: [], pending: [],
                stream: window.__stream(shows === 'nothing' ? [] : ['video']),
                quality: { shown: s.shown || 'good', step: 0 },
                state: { mic: state === 'no sound' || i % 2 === 0, cam: shows !== 'nothing',
                         screen: shows === 'screen' && i === 1 },
            }));
        }
        call.sign.listed(own.concat(all().map(({ person, shown, name }) => ({ person, shown, name }))));
        call.sign.stands(all());
        call.lost = state === 'lost';
        call.stage.toggleAttribute('data-lost', call.lost);
        if (call.lost) call.lostPanel.show(75); else call.lostPanel.hide();
        call.hintNode.textContent = state === 'poor'
            ? 'Your connection is struggling: stopping the screen you show will help.' : '';
        call.micBtn.click();
        call.micBtn.click();
    };
    const look = () => {
        const wrong = [];
        const said = (n) => {
            const of = n && n.closest('[class^=call-], [class^=group-call-]');
            return n ? `${n.tagName} ${n.getAttribute('class') || ''} in ${of ? of.className : 'the page'}` : 'nothing';
        };
        const buttons = Array.from(call.stage.querySelectorAll('.call-btn')).filter((b) => b.offsetParent !== null);
        buttons.forEach((b) => {
            b.scrollIntoView({ block: 'nearest', inline: 'nearest' });
            const r = b.getBoundingClientRect(), name = b.getAttribute('aria-label');
            if (r.left < 0 || r.top < 0 || r.right > innerWidth || r.bottom > innerHeight) {
                wrong.push(`${name}: outside the window, ${[r.left, r.top, r.right, r.bottom].map(Math.round)}`);
            }
            // Near the corners, but on the button's round end.
            const c = Math.min(r.width, r.height) * .15 + 2;
            [[r.left + r.width / 2, r.top + r.height / 2], [r.left + c, r.top + c], [r.right - c, r.top + c],
             [r.left + c, r.bottom - c], [r.right - c, r.bottom - c]].forEach(([x, y]) => {
                const top = document.elementFromPoint(x, y);
                if (top && b.contains(top)) return;
                wrong.push(`${name}: at ${Math.round(x)},${Math.round(y)} lies ${said(top)}`);
            });
        });
        return { wrong, buttons: buttons.map((b) => b.getAttribute('aria-label')) };
    };
    window.__call = { states: Object.keys(STATES), draw, look };
}"""

# Every number of people, state and kind of picture, in the window as it is now. Returns what is wrong, how many looks
# were made, and what the tiles said, by state (so a state that is not drawn cannot pass).
ALL = """() => {
    const { states, draw, look } = window.__call;
    const wrong = [], said = {};
    let looks = 0;
    const kinds = ['nothing', 'pictures', 'screen'];
    for (let people = 2; people <= 6; people++) for (const state of states) for (const shows of kinds) {
        draw(people, state, shows);
        const seen = look();
        looks += 1;
        if (!seen.buttons.includes('Leave the call')) wrong.push(`no button to leave, ${people} people, ${state}`);
        seen.wrong.forEach((w) => wrong.push(`${people} people, ${state}, ${shows}: ${w}`));
        const tiles = Array.from(document.querySelectorAll('.group-call-tile:not(.is-self)'));
        if (tiles.length !== people - 1) wrong.push(`${tiles.length} tiles for ${people} people`);
        const words = new Set();
        tiles.forEach((t) => t.querySelectorAll('.call-signal-word, .group-call-weak, .group-call-unreachable > span')
            .forEach((n) => { if (n.offsetParent !== null) words.add(n.textContent); }));
        if (document.querySelector('.call-lost').offsetParent !== null) words.add('Connection lost');
        said[state] = Array.from(words).sort();
    }
    return { wrong, looks, said };
}"""


@pytest.fixture
def alone(browser_type, browser_type_launch_args, trio):  # noqa: F811
    """One person's page in a group call that nobody else has joined, by window and look."""
    browser = browser_type.launch(**browser_type_launch_args)
    title, cid = _team(trio)
    errors = []

    def make(width, height, look, phone=True):
        device = {"viewport": {"width": width, "height": height}}
        if phone:
            device.update(has_touch=True, device_scale_factor=2)
            if browser_type.name != "firefox":           # which has no phone-like page
                device["is_mobile"] = True
        page = browser.new_context(base_url=BASE_URL, **device).new_page()
        # Not Safari's engine saying that a size changed while sizes were told of (its own notice): that text alone.
        quiet = "ResizeObserver loop completed with undelivered notifications."
        page.on("crash", lambda: errors.append("the page crashed"))
        page.on("pageerror", lambda e: None if str(e) == quiet else errors.append(str(e)))
        page.add_init_script(NO_SOUND)
        page.add_init_script(f"try {{ localStorage.setItem('ui', '{look}'); }} catch (e) {{ /* blocked */ }}")
        page.goto("/")
        page.fill("#username", trio[0]["_username"])
        page.fill("#password", trio[0]["_password"])
        page.click("#login-form button[type=submit]")
        expect(page.locator("#dashboard-screen")).to_be_visible(timeout=15000)
        page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
        _open_here(page, cid, title)
        page.locator(".group-call-start-btn", has_text="Start a group call").click()
        expect(page.locator(".group-call-stage")).to_be_visible(timeout=15000)
        page.wait_for_function("() => window.GroupCalls._state.call.id && window.GroupCalls._state.call.wordTimer",
                               timeout=15000)
        assert page.evaluate("() => document.documentElement.dataset.ui || 'v1'") == look
        page.evaluate(HOLD)
        page.wait_for_timeout(400)                       # the window has faded in
        return page

    yield make
    browser.close()
    assert errors == [], errors


def _every_state_was_drawn(said: dict) -> None:
    assert said["connecting"] == ["Connecting"] and said["coming back"] == ["Connecting"], said
    assert said["no sound"] == ["No sound comes"], said
    assert len(said["cannot be reached"]) == 5 and all("Can't reach" in w for w in said["cannot be reached"]), said
    assert said["lost"] == ["Connecting", "Connection lost"], said
    signs = [said[s] for s in ("good", "fair", "poor")]
    assert all(len(s) == 1 for s in signs) and len({s[0] for s in signs}) == 3 and said["back"] == said["good"], said


@pytest.mark.parametrize("look", ["v2", "v1"])
def test_on_a_phone_nothing_lies_over_the_buttons_of_a_group_call(alone, look):
    page = alone(390, 844, look)
    wrong = []
    for width, height in WINDOWS:
        page.set_viewport_size({"width": width, "height": height})
        page.wait_for_function("([w, h]) => innerWidth === w && innerHeight === h", arg=[width, height], timeout=5000)
        got = page.evaluate(ALL)
        assert got["looks"] == 135, got["looks"]
        _every_state_was_drawn(got["said"])
        wrong += [f"{width}x{height}: {w}" for w in got["wrong"]]
    assert wrong == [], f"{len(wrong)}, the first: {wrong[:12]}"


@pytest.mark.parametrize("look", ["v2", "v1"])
def test_on_a_laptop_nothing_lies_over_the_buttons_of_a_group_call_large_or_small(alone, look):
    page = alone(1280, 800, look, phone=False)
    wrong = []
    for small in (False, True):
        if small:
            page.locator(".group-call-stage").get_by_role("button", name="Make the call small").click()
            expect(page.locator(".group-call-stage.is-mini")).to_be_visible(timeout=5000)
        for width, height in ((1280, 800), (900, 600), (500, 700)):
            page.set_viewport_size({"width": width, "height": height})
            page.wait_for_function("(w) => innerWidth === w", arg=width, timeout=5000)
            got = page.evaluate(ALL)
            _every_state_was_drawn(got["said"])
            wrong += [f"{width}x{height}{' small' if small else ''}: {w}" for w in got["wrong"]]
    assert wrong == [], f"{len(wrong)}, the first: {wrong[:12]}"
