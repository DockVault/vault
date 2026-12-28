"""An encrypted call between two real browsers, for the tests of static/js/calls.js: the vault's own pages, with nothing
of the tests in what they encrypt with; what went over the connection as it was sent and as it arrived, and a vault that
changes what it passes on.

- ``BEFORE`` makes of a page one from before the update: what it asks says nothing of a version and brings no key.
- ``of_release`` gives a page the web files as an earlier release shipped them, from its tag.
- ``without_functions`` keeps the file from a page that its calls are encrypted with.
- ``TAPS`` keeps, on each page, a copy of every frame before the frame worker had it and after: what the microphone and
  the camera gave, what left the page, what came off the network. The copies are taken inside the browser's own stream
  of frames, by code put around the worker's; the worker itself is the app's file, unchanged.
- ``MEDDLE`` lets a test change what the vault tells the page: ``window.__meddle(event)`` gets each call event before
  the page does, and may change it or, by answering false, keep it.
- ``two`` is the fixture: two people in a conversation, each with a page, in Chromium and in Firefox; with
  ``every_pair`` on the test also with Firefox calling Chromium and Chromium calling Firefox.
"""
import base64
import mimetypes
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from playwright.sync_api import Page, expect

from _browsers import needs
from conftest import BASE_URL
from test_ui_calls import _conversation

ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "static" / "js" / "call_frames.worker.js"

FIREFOX = {"media.navigator.streams.fake": True, "media.navigator.permission.disabled": True,
           "media.autoplay.default": 0, "media.autoplay.blocking_policy": 0,
           "media.peerconnection.ice.loopback": True, "media.peerconnection.ice.obfuscate_host_addresses": False}
# Chromium takes part over the machine's own network alone, as Firefox does and as on a person's computer. Else it also
# calls over the bridges that Docker made for the vault, and what goes from there to the other browser has its address
# translated or not, whichever side spoke first. Where a call goes from an address of its own to a translated one,
# Chromium keeps to the way of before for two and a half seconds (docs/design/calls.md): that would be the test
# machine's silence, not the vault's.
CHROMIUM = ["--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream",
            "--autoplay-policy=no-user-gesture-required",
            "--force-webrtc-ip-handling-policy=default_public_and_private_interfaces"]


def launch(playwright, engine: str, launch_args=None):
    needs(playwright, engine)
    if engine == "firefox":
        return playwright.firefox.launch(firefox_user_prefs=FIREFOX)
    args = dict(launch_args or {})
    args["args"] = list(args.get("args") or []) + CHROMIUM
    return playwright.chromium.launch(**args)


# What a page of a release before the calls were encrypted sends (tests/test_ui_calls_page_of_before.py has one).
BEFORE = """(() => {
    const real = window.fetch;
    window.fetch = (url, options) => {
        if (/\\/chat\\/.*call/.test(String(url)) && options && typeof options.body === 'string') {
            const { media, key, ...rest } = JSON.parse(options.body);
            options = { ...options, body: JSON.stringify(rest) };
        }
        return real(url, options);
    };
})();"""


def of_release(context, tag: str):
    """The page and every web file of it as ``tag`` shipped them, on this vault: what a window still runs that was open
    while the vault was updated. A file that release did not have is not there."""
    def file(path):
        done = subprocess.run(["git", "-C", str(ROOT), "show", f"{tag}:{path}"], capture_output=True, check=False)
        return done.stdout if done.returncode == 0 else None
    front = file("static/index.html")
    if front is None:
        pytest.fail(f"cannot read the web files of {tag}: these tests need the release tags")

    def answer(route):
        path = urlsplit(route.request.url).path
        body = front if path == "/" else file(path.lstrip("/"))
        if body is None:
            route.fulfill(status=404, body="")
        else:
            route.fulfill(body=body, content_type="text/html" if path == "/"
                          else mimetypes.guess_type(path)[0] or "application/octet-stream")
    context.route("**/static/**", answer)
    context.route(lambda url: urlsplit(url).path == "/", answer)


def without_functions(context):
    """The file with the calls' cryptography does not arrive: nothing of it is there, and the browser says so."""
    context.route("**/static/js/call_primitives.js*", lambda route: route.abort())


# Around the app's worker: each stream's frames are copied on their way in and out.
TAPPED = """
;(() => {
    const real = self.onrtctransform;
    self.onrtctransform = (event) => {
        const t = event.transformer;
        const copy = (at) => new TransformStream({ transform(frame, controller) {
            self.postMessage({ op: 'tap', at, stream: t.options.stream, data: frame.data.slice(0) });
            controller.enqueue(frame);
        } });
        const out = copy('out');
        out.readable.pipeTo(t.writable).catch(() => {});
        real({ transformer: {
            options: t.options, readable: t.readable.pipeThrough(copy('in')), writable: out.writable,
            generateKeyFrame: (...a) => t.generateKeyFrame(...a),
            sendKeyFrameRequest: (...a) => t.sendKeyFrameRequest(...a),
        } });
    };
})();
"""

# What the worker says it copied, kept by stream; every connection, every worker, every track put on a sender.
TAPS = """(() => {
    window.__taps = {}; window.__workers = []; window.__pcs = []; window.__puts = []; window.__posts = [];
    window.__sent = 0; window.__lines = 0; window.__left = { audio: 0, video: 0 };
    window.Worker = class extends Worker {
        constructor(...args) {
            super(...args);
            window.__workers.push(this);
            this.addEventListener('message', ({ data }) => {
                if (!data || data.op !== 'tap') return;
                const kept = window.__taps[data.stream] = window.__taps[data.stream] || { in: [], out: [] };
                if (kept[data.at].length < 4000) kept[data.at].push(new Uint8Array(data.data));
            });
        }
    };
    const RealPc = window.RTCPeerConnection;
    window.RTCPeerConnection = class extends RealPc {
        constructor(...args) {
            super(...args);
            window.__pcs.push(this);
            // Read all the time: a connection that is closed no longer says what it sent.
            const read = setInterval(async () => {
                if (this.signalingState === 'closed') { clearInterval(read); return; }
                window.__lines = Math.max(window.__lines, this.getTransceivers().length);
                let sent = 0;
                (await this.getStats()).forEach((s) => {
                    if (s.type !== 'outbound-rtp') return;
                    sent += s.bytesSent || 0;
                    window.__left[s.kind] = Math.max(window.__left[s.kind], s.bytesSent || 0);
                });
                window.__sent = Math.max(window.__sent, sent);
            }, 100);
        }
        addTransceiver(what, ...more) {
            if (typeof what !== 'string') window.__puts.push('addTransceiver');
            return super.addTransceiver(what, ...more);
        }
    };
    const put = RTCRtpSender.prototype.replaceTrack;
    RTCRtpSender.prototype.replaceTrack = function (track) {
        if (track) window.__puts.push(this.transform ? 'sealed' : 'bare');
        return put.call(this, track);
    };
    const real = window.fetch;
    window.fetch = (url, options) => {
        try {
            const at = String(url).match(/\\/calls\\/[^/]+\\/(signal|keys|can-take|answer)$|(\\/calls)$/);
            if (at && options && options.body) window.__posts.push([at[1] || 'start', JSON.parse(options.body)]);
        } catch (_) { /* not one of these */ }
        return real(url, options);
    };
})();"""

MEDDLE = """(() => {
    window.addEventListener('dockvault:call', (e) => {
        if (window.__meddle && window.__meddle(e.detail) === false) e.stopImmediatePropagation();
    });
})();"""

PHONE = {"viewport": {"width": 390, "height": 844}}


def open_page(browser, user, errors, *, functions=True, init=(), engine="chromium", worker=None, release=None,
              **context) -> Page:
    """A page signed in as ``user``. ``worker`` is the text of the frame worker it gets (the app's, tapped);
    ``release``: the tag its web files are taken from, in place of this vault's own."""
    options = {"base_url": BASE_URL, **context}
    if engine == "chromium":
        options["permissions"] = ["microphone", "camera"]
        if release:         # a page the test answers for counts as one from elsewhere, and this vault as a local address
            options["permissions"].append("local-network-access")
    ctx = browser.new_context(**options)
    if not functions:
        without_functions(ctx)
    for script in (TAPS, MEDDLE, *init):
        ctx.add_init_script(script)
    text = worker if worker is not None else WORKER.read_text(encoding="utf-8") + TAPPED
    ctx.route("**/call_frames.worker.js*", lambda route: route.fulfill(
        body=text, content_type="text/javascript", headers={"Content-Security-Policy": "default-src 'none'"}))
    if release:
        of_release(ctx, release)
    page = ctx.new_page()
    who = user["_username"]
    # Chromium says ERR_NETWORK_CHANGED when the machine itself gets or loses a network (a container beside the tests):
    # nothing about the page.
    page.on("console", lambda m: errors.append(f"{who}: {m.text}")
            if m.type == "error" and "ERR_NETWORK_CHANGED" not in m.text
            and (functions or "Failed to load resource" not in m.text) else None)
    page.on("pageerror", lambda e: errors.append(f"{who}: {e}"))
    sign_in(page, user)
    return page


def sign_in(page: Page, user):
    page.goto("/")
    page.fill("#username", user["_username"])
    page.fill("#password", user["_password"])
    page.click("#login-form button[type=submit]")
    expect(page.locator("#dashboard-screen")).to_be_visible(timeout=30000)
    page.wait_for_function("() => window.dockvaultSocketState === 'open'", timeout=15000)
    page.wait_for_timeout(1000)


def why_over(opened):
    """Says of each page whose call ended for a reason which one it was; ``opened``: each person's name and a page of
    theirs. pytest shows it beside a test that failed."""
    for who, page in opened:
        try:
            said = page.evaluate("""() => Array.from(document.querySelectorAll('.call-ended[data-why]'),
                (card) => [card.dataset.why, card.innerText.replace(/\\s+/g, ' ')])""")
        except Exception:  # noqa: BLE001
            continue        # closed by the test
        for why, words in said:
            print(f"{who}: the call ended with '{why}': {words}")


def ring(page: Page, conversation: str, kind="audio"):
    page.evaluate("([id, kind]) => { window.Calls.start(id, kind); }", [conversation, kind])


def accept(page: Page, key="accept"):
    page.locator(f".call-incoming [data-key={key}]").click(timeout=20000)


STATE = "() => (document.getElementById('call-sign') || { dataset: {} }).dataset.state || null"


def encrypted(page: Page, timeout=25000):
    """The sign says so, and sound of the other side has opened."""
    page.wait_for_function(
        f"() => ({STATE})() === 'encrypted' && window.Calls._state.call.shows.audio === 'microphone'", timeout=timeout)


def frames(page: Page, side: str, media: str, at: str) -> list:
    """Every frame of this page's lines, as bytes: side 'send' or 'receive', at 'in' or 'out' of the worker."""
    got = page.evaluate("""([end, at]) => Object.entries(window.__taps).filter(([id]) => id.endsWith(end))
        .flatMap(([, t]) => t[at]).map((b) => btoa(Array.from(b, (x) => String.fromCharCode(x)).join('')))
    """, [f" {side} {media}", at])
    return [base64.b64decode(one) for one in got]


def sent(page: Page) -> int:
    """The most bytes of sound and pictures that any connection of this page said it sent."""
    return page.evaluate("() => window.__sent")


# Which browser calls which. Most tests have the same browser on both sides; what the two of a call must agree on is
# asked for in all four: ``@every_pair``.
PAIRS = {"chromium": ("chromium", "chromium"), "firefox": ("firefox", "firefox"),
         "firefox-calls-chromium": ("firefox", "chromium"), "chromium-calls-firefox": ("chromium", "firefox")}
every_pair = pytest.mark.parametrize("engine", list(PAIRS), indirect=True)


@pytest.fixture(params=["chromium", "firefox"])
def engine(request):
    return request.param


@pytest.fixture
def browser_of(playwright, engine, browser_type_launch_args):
    """The browser of the one who calls and of the one who is called: the same one where the kind is the same."""
    open_ones = {}
    try:
        for kind in PAIRS[engine]:
            if kind not in open_ones:
                open_ones[kind] = launch(playwright, kind, browser_type_launch_args)
        yield [(open_ones[kind], kind) for kind in PAIRS[engine]]
    finally:
        for one in open_ones.values():
            one.close()


@pytest.fixture
def two(browser_of, pair):
    """Opens the two pages: ``two()`` or ``two(ada={...}, bob={...})`` with what open_page takes."""
    ada, bob = pair
    cid = _conversation(bob, ada)
    errors, opened = [], []
    (adas, ada_kind), (bobs, bob_kind) = browser_of

    def pages(ada_has=None, bob_has=None):
        a = open_page(adas, ada, errors, engine=ada_kind, **(ada_has or {}))
        b = open_page(bobs, bob, errors, engine=bob_kind, **(bob_has or {}))
        opened.extend([(ada["_username"], a), (bob["_username"], b)])
        return a, b, cid
    # One more window of bob's.
    pages.another_of_bobs = lambda **has: open_page(bobs, bob, errors, engine=bob_kind, **has)
    pages.errors, pages.ada, pages.bob = errors, ada["_username"], bob["_username"]
    yield pages
    why_over(opened)


def call(a, b, cid, kind="audio", key="accept"):
    ring(a, cid, kind)
    accept(b, key)
    for page in (a, b):
        encrypted(page)


def posts(page: Page, what: str) -> list:
    return [body for kind, body in page.evaluate("() => window.__posts") if kind == what]


# The longest time, in ms, in which no packet of sound came to the page, once it was told that it is on another network
# (``told``), or while somebody else's page was.
SILENCE = """async ([ms, told]) => {
    const came = async () => {
        let n = 0;
        for (const pc of window.__pcs.filter((one) => one.signalingState !== 'closed')) {
            (await pc.getStats()).forEach((one) => {
                if (one.type === 'inbound-rtp' && one.kind === 'audio') n += one.packetsReceived;
            });
        }
        return n;
    };
    let last = await came();
    const from = performance.now();
    let [heard, longest] = [from, 0];
    if (told) window.dispatchEvent(new Event('online'));
    for (;;) {
        await new Promise((go) => { setTimeout(go, 50); });
        const [n, now] = [await came(), performance.now()];
        longest = Math.max(longest, now - heard);
        if (n !== last) [last, heard] = [n, now];
        if (now - from >= ms) return Math.round(longest);
    }
}"""

# An address said by itself, beside an offer or an answer, in a call between two and in a group.
ADDRESSES_ALONE = "(e) => !(e.signal && ['candidate', 'candidates'].includes(e.signal.type))"


def silence_on_another_network(page: Page, other: Page, ms: int = 5000) -> dict:
    """How long the one who changes networks heard nothing, and how long the other one did."""
    other.evaluate(f"(ms) => {{ window.__silence = ({SILENCE})([ms, false]); }}", ms)
    mine = page.evaluate(SILENCE, [ms, True])
    return {"who changes": mine, "the other": other.evaluate("() => window.__silence")}


def ranks(page: Page) -> list:
    """Of the addresses this page has named so far, in its texts and one by one."""
    said = [one["data"] for one in posts(page, "signal")]
    texts = [one.get("sdp") or (one.get("candidate") or {}).get("candidate") or "" for one in said]
    return [int(rank) for text in texts for rank in re.findall(r"candidate:\S+ \d+ \S+ (\d+) ", text)]


def meddle(page: Page, body: str, arg=None):
    """``body`` is a function of the event; it may change it, and answers false to keep it from the page."""
    page.evaluate(f"(arg) => {{ window.__meddle = {body}; }}", arg)
