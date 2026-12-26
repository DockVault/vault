"""A hash reached through history, run as shipped.

The section of ``static/js/app.js`` from the hash kept for the sign-in to the ``hashchange`` listener is lifted
verbatim and run under Node with a stand-in browser: a session history of entries, an address read from the current
entry, and a Navigation API whose ``navigate`` event fires as Chromium fires it (for a link followed, Enter in the
address bar on the address shown, a step through history, and the page's own ``pushState`` and ``replaceState``, the
last two never as ``userInitiated``), before the ``popstate`` and ``hashchange`` events.

A link followed or pasted into the tab, or Enter in the address bar on the address shown, is kept: marked as the
page's own when someone is signed in, and out of the address until the sign-in opens it otherwise. A step through
history to an entry the page did not write leaves the address at once, and a sign-in that follows never opens it. How
the last navigation came about speaks only for the address it went to, and the page's own ``pushState`` and
``replaceState`` (the handler's own included) never leave a kind behind for a later step, even at the address it
shows, so a step the browser reports without a ``navigate`` event of its own is dropped.

Where the browser says nothing of how the address moved (an older Safari has no Navigation API, and none tells the page
of an address given to the tab from outside), a link tapped in the page is known by the tap. Anything else is dropped
as ever, and the page says to open a link in a new tab, unless the entry carries an earlier page's mark.

The entry the browser stands on is reported as well (``currententrychange``), for every one of these: 'push' or
'replace' for a link and for the page's own writes, 'traverse' for a step. WebKit says of a link pasted into the address
bar nothing else, with no ``navigate`` event, and there the link is kept by it.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")


def _section() -> str:
    start = APP.index("// A hash the page was loaded with on the sign-in screen")
    end_marker = "window.addEventListener('hashchange', _dropAHashThisPageDidNotWrite);\n"
    return APP[start:APP.index(end_marker, start) + len(end_marker)]


HARNESS = r"""
const [withNavigationApi, signedIn, scenario] = JSON.parse(process.argv[1]);
const ORIGIN = 'https://vault.test';
let authToken = signedIn ? 'token' : null;
let entries = [{ url: ORIGIN + '/', state: null }];
let at = 0;
const said = [];
const showToast = (m, k) => { said.push(['toast', m, k]); };
const _showReasonNote = (m) => { said.push(['sign-in note', m]); };
const taps = [];
const document = { addEventListener(type, fn) { if (type === 'click') taps.push(fn); }, querySelector: () => null };
// A tap on a link of the page: the click, then what follows from it.
function tap(url, { taken = false, target = '', ctrlKey = false } = {}) {
    const to = abs(url);
    const event = { defaultPrevented: false, ctrlKey, target: { closest: () => ({ href: to, target }) } };
    for (const fn of taps) fn(event);
    if (taken) { event.defaultPrevented = true; return; }
    if (!target && !ctrlKey) link(url, 'push');
}
const listeners = {};
const navigateListeners = [];
const entryListeners = [];
const abs = (url) => new URL(url, entries[at].url).href;
const location = {
    get href() { return entries[at].url; },
    get hash() { return new URL(entries[at].url).hash; },
    get pathname() { return new URL(entries[at].url).pathname; },
    get search() { return new URL(entries[at].url).search; },
};
function navigate(navigationType, url, hashChange, userInitiated) {
    for (const fn of navigateListeners) fn({ navigationType, hashChange, userInitiated, destination: { url } });
}
function stand(navigationType) { for (const fn of entryListeners) fn({ navigationType }); }
let pressed = false;               // WebKit: a page's own write after a press is said to be the person's
const history = {
    get state() { return entries[at].state; },
    replaceState(state, _title, url) {
        const to = abs(url);
        navigate('replace', to, false, pressed);
        entries[at] = { url: to, state };
        stand('replace');
    },
    pushState(state, _title, url) {
        const to = abs(url);
        navigate('push', to, false, pressed);
        entries = entries.slice(0, at + 1);
        entries.push({ url: to, state });
        at += 1;
        stand('push');
    },
};
const window = {
    addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
    navigation: withNavigationApi
        ? { addEventListener(type, fn) {
            if (type === 'navigate') navigateListeners.push(fn);
            if (type === 'currententrychange') entryListeners.push(fn);
        } }
        : undefined,
};
function fire(type) { for (const fn of listeners[type] || []) fn({}); }
// A link followed or pasted into the address bar ('push'), or a location.replace ('replace'), to another hash;
// announced says whether the browser fires a navigate event for it.
function link(url, how, announced = true) {
    const to = abs(url);
    const hashMoved = new URL(to).hash !== location.hash;
    if (announced) navigate(how, to, hashMoved, true);
    if (how === 'push') { entries = entries.slice(0, at + 1); entries.push({ url: to, state: null }); at += 1; }
    else entries[at] = { url: to, state: null };
    stand(how);
    fire('popstate');
    if (hashMoved) fire('hashchange');
}
// Enter in the address bar on the address shown: Chromium reports a push with no hash change and a popstate.
function enter(how) {
    navigate(how, location.href, false, true);
    const here = location.href;
    if (how === 'push') { entries = entries.slice(0, at + 1); entries.push({ url: here, state: null }); at += 1; }
    else entries[at] = { url: here, state: null };
    stand(how);
    fire('popstate');
}
// Back or Forward by delta; announced says whether the browser fires a navigate event for the step.
function step(delta, announced) {
    const target = at + delta;
    const hashMoved = new URL(entries[target].url).hash !== location.hash;
    if (announced) navigate('traverse', entries[target].url, hashMoved, true);
    at = target;
    stand('traverse');
    fire('popstate');
    if (hashMoved) fire('hashchange');
}
const EARLIER = ORIGIN + '/#activity?q=earlier';
const SHOWN = ORIGIN + '/#activity?q=shown';
const ours = () => { const s = history.state; return !!(s && typeof s === 'object' && s.dvDoc === _DOC_MARK); };
"""

SCENARIOS = r"""
const out = {};
if (scenario === 'own-write-then-silent-step') {
    // An entry an earlier page left, then this page's own marked write, then a step back to the earlier entry
    // that the browser reports without a navigate event of its own.
    entries = [{ url: EARLIER, state: null }, { url: ORIGIN + '/', state: null }];
    at = 1;
    history.replaceState(dvHistoryState({}), '', '/#activity?q=mine');
    step(-1, false);
} else if (scenario === 'own-write-same-address') {
    // This page's own marked pushState at the very address of an entry an earlier page left (the same search), then
    // a step the browser reports silently back to that earlier entry.
    entries = [{ url: EARLIER, state: null }, { url: ORIGIN + '/', state: null }];
    at = 1;
    history.pushState(dvHistoryState({}), '', EARLIER);
    out.written = location.href === EARLIER && ours();
    step(-2, false);
} else if (scenario === 'navigation-that-never-arrived') {
    // A link's navigate event to another address whose navigation never arrives, then a silent step back.
    entries = [{ url: EARLIER, state: null }, { url: ORIGIN + '/', state: null }];
    at = 1;
    navigate('push', ORIGIN + '/#activity?q=elsewhere', true, true);
    step(-1, false);
} else if (scenario === 'kind-read-at-a-hashless-entry') {
    // A link's navigate event to an earlier entry's address whose navigation never arrives, a silent step to an
    // entry with no hash (the handler reads the kind and has nothing to keep), then a silent step to that earlier
    // entry: the kind was spent on the first step.
    entries = [{ url: EARLIER, state: null }, { url: ORIGIN + '/', state: null }, { url: ORIGIN + '/?x', state: null }];
    at = 2;
    navigate('push', EARLIER, true, true);
    step(-1, false);
    out.between = location.href;
    step(-1, false);
} else if (scenario === 'enter-push' || scenario === 'enter-replace') {
    // The address shown carries a hash (this page's own entry when signed in), and the person presses Enter on it.
    entries = [{ url: SHOWN, state: authToken ? dvHistoryState({}) : null }];
    enter(scenario === 'enter-push' ? 'push' : 'replace');
} else if (scenario === 'own-push-at-the-address-shown') {
    // This page's own pushState at the address it shows (the event's view on a phone), then a step the browser
    // reports silently back to an earlier page's entry at that same address.
    entries = [{ url: EARLIER, state: null }, { url: EARLIER, state: dvHistoryState({}) }];
    at = 1;
    history.pushState(dvHistoryState({ activityDetail: true }), '', location.href);
    out.written = at === 2 && location.href === EARLIER && ours();
    step(-2, false);
} else if (scenario === 'person-went-elsewhere-and-never-arrived') {
    // The person's own navigation to another address with no hash change (a document of its own), which never
    // arrives, then a step the browser reports silently to an earlier page's entry at that address.
    entries = [{ url: EARLIER, state: null }, { url: ORIGIN + '/', state: null }];
    at = 1;
    navigate('push', EARLIER, false, true);
    step(-1, false);
} else if (scenario === 'link') {
    link('/#activity?q=pasted', 'push');
} else if (scenario === 'pasted-in-webkit') {
    link('/#activity?q=pasted', 'push', false);
} else if (scenario === 'pasted-in-webkit-then-back') {
    // The same, then a step back to an entry an earlier page left.
    entries = [{ url: EARLIER, state: null }, { url: ORIGIN + '/', state: null }];
    at = 1;
    link('/#activity?q=pasted', 'push', false);
    step(-2, true);
} else if (scenario === 'pasted-in-webkit-after-a-press' || scenario === 'back-in-webkit-after-a-press') {
    // The page writes the address it shows once more after a press, as the filters of a search do. Then a link pasted
    // in, or a step back to an earlier page's entry at that same address.
    entries = [{ url: SHOWN, state: null }, { url: SHOWN, state: dvHistoryState({}) }];
    at = 1;
    pressed = true;
    history.replaceState(dvHistoryState({}), '', SHOWN);
    pressed = false;
    if (scenario.startsWith('pasted')) link('/#activity?q=pasted', 'push', false);
    else step(-1, false);
} else if (scenario === 'replace-link') {
    link('/#activity?q=pasted', 'replace');
} else if (scenario === 'announced-back') {
    entries = [{ url: EARLIER, state: null }, { url: ORIGIN + '/', state: null }];
    at = 1;
    step(-1, true);
} else if (scenario === 'link-then-sign-in') {
    link('/#activity?q=pasted', 'push');
    out.whileSignedOut = location.href;
    authToken = 'token';
    _openOnlyTheHashThePageCameWith();
}
if (scenario === 'tapped') {
    tap('/#activity?q=pasted');
} else if (scenario.startsWith('tap-that-led-nowhere')) {
    // A tap the page took for itself, or that opened another tab, or a script's own click: a step back to that very
    // address right after it is a step.
    entries = [{ url: EARLIER, state: null }, { url: ORIGIN + '/', state: null }];
    at = 1;
    tap(EARLIER, { taken: scenario.endsWith('taken'), target: scenario.endsWith('new-tab') ? '_blank' : '',
                   ctrlKey: scenario.endsWith('ctrl') });
    step(-1, false);
} else if (scenario === 'tap-speaks-once') {
    entries = [{ url: ORIGIN + '/', state: null }];
    tap('/#activity?q=pasted');
    history.pushState(null, '', '/');
    step(-1, false);
    entries.push({ url: ORIGIN + '/#activity?q=pasted', state: null });
    step(entries.length - 1 - at, false);
} else if (scenario === 'tap-to-another-address') {
    entries = [{ url: EARLIER, state: null }, { url: ORIGIN + '/', state: null }];
    at = 1;
    const elsewhere = { href: ORIGIN + '/#activity?q=elsewhere', target: '' };
    for (const fn of taps) fn({ defaultPrevented: false, target: { closest: () => elsewhere } });
    step(-1, false);
} else if (scenario === 'tap-long-ago') {
    entries = [{ url: EARLIER, state: null }, { url: ORIGIN + '/', state: null }];
    at = 1;
    const now = Date.now();
    for (const fn of taps) fn({ defaultPrevented: false, target: { closest: () => ({ href: EARLIER, target: '' }) } });
    Date.now = () => now + 1500;
    step(-1, false);
} else if (scenario === 'earlier-pages-mark') {
    entries = [{ url: EARLIER, state: { dvDoc: 'another page' } }, { url: ORIGIN + '/', state: null }];
    at = 1;
    step(-1, false);
}
out.href = location.href;
out.ours = ours();
if (said.length) out.said = said.length;
if (!authToken) {
    // The sign-in that follows opens only a hash this page was loaded with.
    authToken = 'token';
    _openOnlyTheHashThePageCameWith();
    out.afterSignIn = location.href;
}
console.log(JSON.stringify(out));
"""


def _run(with_navigation_api: bool, signed_in: bool, scenario: str) -> dict:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    script = HARNESS + _section() + SCENARIOS
    result = subprocess.run(
        [node, "-e", script, json.dumps([with_navigation_api, signed_in, scenario])],
        capture_output=True, text=True, timeout=30, check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.strip().splitlines()[-1])


HOME = "https://vault.test/"


def _dropped(signed_in: bool, said: int = 1) -> dict:
    """The hash left the address, nothing marks it, and a sign-in that follows does not open it. ``said``: where nothing
    told the page how the address came there, it says once what to do with a link."""
    out = {"href": HOME, "ours": False} if signed_in else {"href": HOME, "ours": False, "afterSignIn": HOME}
    return {**out, "said": said} if said else out


@pytest.mark.parametrize("signed_in", [True, False])
def test_a_kind_left_by_the_pages_own_write_does_not_keep_an_earlier_entrys_hash(signed_in):
    assert _run(True, signed_in, "own-write-then-silent-step") == _dropped(signed_in, said=0)


@pytest.mark.parametrize("signed_in", [True, False])
def test_the_pages_own_push_does_not_speak_for_a_step_to_an_earlier_entry_at_its_address(signed_in):
    got = _run(True, signed_in, "own-write-same-address")
    assert got.pop("written") is True
    assert got == _dropped(signed_in, said=0)


@pytest.mark.parametrize("signed_in", [True, False])
def test_a_kind_speaks_only_for_the_address_it_went_to(signed_in):
    # The browser says that it was a step back, so there is nothing to say about a link either.
    assert _run(True, signed_in, "navigation-that-never-arrived") == _dropped(signed_in, said=0)


@pytest.mark.parametrize("signed_in", [True, False])
def test_a_kind_is_spent_on_the_first_step_that_reads_it(signed_in):
    got = _run(True, signed_in, "kind-read-at-a-hashless-entry")
    assert got.pop("between") == HOME
    assert got == _dropped(signed_in, said=0)


@pytest.mark.parametrize("how", ["link", "replace-link"])
def test_a_link_followed_while_signed_in_is_kept_and_marked(how):
    assert _run(True, True, how) == {"href": HOME + "#activity?q=pasted", "ours": True}


def test_a_link_pasted_into_a_browser_that_reports_only_the_entry_is_kept():
    assert _run(True, True, "pasted-in-webkit") == {"href": HOME + "#activity?q=pasted", "ours": True}
    assert _run(True, False, "pasted-in-webkit") == {
        "href": HOME, "ours": False, "afterSignIn": HOME + "#activity?q=pasted"}


def test_the_pages_own_write_after_a_press_speaks_for_nothing_that_comes_later():
    """WebKit says that the person made it. Mutation: it is still believed once the browser stands on another entry:
    the link pasted then was not opened, and the step back was kept."""
    assert _run(True, True, "pasted-in-webkit-after-a-press") == {"href": HOME + "#activity?q=pasted", "ours": True}
    assert _run(True, True, "back-in-webkit-after-a-press") == _dropped(True, said=0)


def test_a_step_back_after_such_a_link_leaves_the_address():
    assert _run(True, True, "pasted-in-webkit-then-back") == _dropped(True, said=0)


def test_a_link_followed_on_the_sign_in_screen_waits_for_the_sign_in():
    assert _run(True, False, "link-then-sign-in") == {
        "whileSignedOut": HOME,
        "href": HOME + "#activity?q=pasted",
        "ours": True,
    }


@pytest.mark.parametrize("signed_in", [True, False])
def test_a_step_back_to_an_entry_the_page_did_not_write_leaves_the_address(signed_in):
    assert _run(True, signed_in, "announced-back") == _dropped(signed_in, said=0)


@pytest.mark.parametrize("signed_in", [True, False])
def test_without_the_navigation_api_a_link_from_outside_is_dropped_and_the_page_says_what_to_do(signed_in):
    assert _run(False, signed_in, "link") == _dropped(signed_in)


def test_without_the_navigation_api_a_link_tapped_in_the_page_is_known_by_the_tap():
    assert _run(False, True, "tapped") == {"href": HOME + "#activity?q=pasted", "ours": True}
    assert _run(False, False, "tapped") == {"href": HOME, "ours": False, "afterSignIn": HOME + "#activity?q=pasted"}


@pytest.mark.parametrize("scenario", ["tap-that-led-nowhere-taken", "tap-that-led-nowhere-new-tab",
                                      "tap-that-led-nowhere-ctrl", "tap-to-another-address", "tap-long-ago"])
@pytest.mark.parametrize("signed_in", [True, False])
def test_a_tap_that_did_not_lead_there_does_not_speak_for_a_step(signed_in, scenario):
    assert _run(False, signed_in, scenario) == _dropped(signed_in)


def test_a_tap_speaks_once():
    assert _run(False, True, "tap-speaks-once")["href"] == HOME


@pytest.mark.parametrize("signed_in", [True, False])
def test_a_step_to_an_entry_with_an_earlier_pages_mark_says_nothing(signed_in):
    assert _run(False, signed_in, "earlier-pages-mark") == _dropped(signed_in, said=0)


@pytest.mark.parametrize("how", ["enter-push", "enter-replace"])
def test_enter_in_the_address_bar_on_the_address_shown_keeps_its_hash_while_signed_in(how):
    assert _run(True, True, how) == {"href": HOME + "#activity?q=shown", "ours": True}


@pytest.mark.parametrize("how", ["enter-push", "enter-replace"])
def test_enter_in_the_address_bar_on_the_address_shown_on_the_sign_in_screen_waits_for_the_sign_in(how):
    assert _run(True, False, how) == {"href": HOME, "ours": False, "afterSignIn": HOME + "#activity?q=shown"}


@pytest.mark.parametrize("signed_in", [True, False])
def test_the_pages_own_push_at_the_address_it_shows_does_not_speak_for_a_step_there(signed_in):
    got = _run(True, signed_in, "own-push-at-the-address-shown")
    assert got.pop("written") is True
    assert got == _dropped(signed_in, said=0)


@pytest.mark.parametrize("signed_in", [True, False])
def test_the_persons_move_with_no_hash_change_speaks_only_for_the_address_shown(signed_in):
    assert _run(True, signed_in, "person-went-elsewhere-and-never-arrived") == _dropped(signed_in, said=0)


@pytest.mark.parametrize("signed_in", [True, False])
def test_without_the_navigation_api_enter_on_the_address_shown_drops_its_hash(signed_in):
    assert _run(False, signed_in, "enter-push") == _dropped(signed_in)
