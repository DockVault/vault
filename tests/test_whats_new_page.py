"""What's new on the page (static/js/whats-new.js): the menu's entry and its dot, the card on the dashboard, the window
with one highlight at a time and the page with every version.

Its own functions run in Node on the small document of tests/js/mini_dom.js, with the app's dialogs, live counts and
welcome tour loaded as the page loads them, against a stand-in for the server. What a person is told, and that nobody
is told more than is theirs, is the server's (tests/test_whats_new.py); the page draws what it was named and no more.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _bare_api_env import set_bare_api_env
from _js_source import strip_comments
from test_locked_settings_pages_ui import LEVELS, LEVELS_DOM, _node as _settings_page

set_bare_api_env()

from app.core import second_factor_actions, settings_registry as registry  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
INDEX = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
SOURCE = (ROOT / "static" / "js" / "whats-new.js").read_text(encoding="utf-8")
FILE = json.loads((ROOT / "static" / "whats-new.json").read_text(encoding="utf-8"))["versions"]

PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
document.contains = (n) => document.documentElement.contains(n);
let holds = document.body;           // as in a browser: what has gone from the page has no focus
Object.defineProperty(document, 'activeElement',
    { get: () => (holds.isConnected ? holds : document.body), set: (n) => { holds = n; } });
const fs = require('fs');
const vm = require('vm');
dom.Element.prototype.scrollIntoView = function () {};
dom.Element.prototype.getClientRects = function () { return this.isConnected ? [{}] : []; };
Object.defineProperty(dom.Element.prototype, 'offsetParent',
    { get() { return this.isConnected ? document.body : null; } });
global.getComputedStyle = (n) => ({ display: n.style.display || 'block', position: 'static',
    zIndex: n.style.zIndex || 'auto' });
let phone = false;
global.matchMedia = () => ({ matches: phone });
const onWindow = {};
global.addEventListener = (type, f) => { (onWindow[type] = onWindow[type] || []).push(f); };
global.requestAnimationFrame = (f) => setTimeout(f, 1).unref();     // the frames alone keep no script running
global.cancelAnimationFrame = (t) => clearTimeout(t);
// Days in one language: a browser follows the person's, and Node the machine's, which differs between machines.
const written = Date.prototype.toLocaleDateString;
Date.prototype.toLocaleDateString = function (language, how) { return written.call(this, language || 'en-GB', how); };
global.CustomEvent = class { constructor(type) { this.type = type; } };
global.dispatchEvent = () => true;
const asked = [];
const posted = () => asked.filter(([m]) => m !== 'GET').map(([m, p, b]) => [m, p, b]);
let refuse = false;
global.apiRequest = async (path, o) => {
    asked.push([(o || {}).method || 'GET', path, o && o.body ? JSON.parse(o.body) : null]);
    if (refuse) throw new Error('refused');
    return {};
};
// The file of texts: three versions, with a highlight for administrators and one that is off here.
const h = (id, more) => Object.assign({ id, short: id, title: `Title of ${id}`, text: `Text of ${id}.`,
    picture: 'photo', for: 'everyone' }, more);
let FILE = { versions: [
    { version: '2.0.0', name: 'The second', highlights: [h('a'), h('b', { tag: 'Preview' }),
        h('c', { for: 'administrators' }), h('d', { by_itself: true })] },
    { version: '1.9.0', name: 'The ninth', date: '2026-12-21', highlights: [h('e'), h('f')] },
    { version: '1.8.0', name: 'The eighth', date: '2026-12-18', highlights: [h('g')] },
] };
let fetched = [];
let answered = null;                 // a promise the file waits for
global.fetch = async (url) => {
    fetched.push(url);
    if (answered) await answered;
    return FILE ? { ok: true, json: async () => JSON.parse(JSON.stringify(FILE)) } : { ok: false, status: 503 };
};
const toasts = [];
global.showToast = (text, kind) => toasts.push([text, kind]);
const went = [];
global.navigateToSection = (s) => went.push(s);
const put = (tag, id, cls) => { const n = document.createElement(tag); n.id = id; if (cls) n.className = cls;
                                document.body.appendChild(n); return n; };
const entry = put('a', 'nav-whats-new'); entry.style.display = 'none';
['nav-whats-new-said', 'nav-whats-new-dot'].forEach((id) => { const n = document.createElement('span'); n.id = id;
                                                              n.hidden = true; entry.appendChild(n); });
const foot = put('div', 'nav-foot'); foot.hidden = true;
// As static/js/side-menu.js puts it there: the line over it is there with the entry.
global.navShow = (section, shown) => { if (section !== 'whats-new') throw new Error(section);
                                       entry.style.display = shown ? 'flex' : 'none'; foot.hidden = !shown; };
const menuButton = put('button', 'mobile-nav-toggle');
const menuDot = document.createElement('span'); menuDot.className = 'menu-dot'; menuDot.hidden = true;
menuButton.appendChild(menuDot);
const card = put('section', 'whats-new-card'); card.hidden = true;
const page = put('div', 'whats-new-page');
document.title = 'Acme Vault';
// As static/js/account-menu.js shows an entry while the menu is closed.
global.AccountMenu = { show(id, on) { const n = document.getElementById(id); if (n) n.hidden = !on; } };
['welcome-tour', 'dialogs', 'live', 'whats-new'].forEach((name) => vm.runInThisContext(
    fs.readFileSync(`static/js/${name}.js`, 'utf8'), { filename: `${name}.js` }));
const W = window.WhatsNew;
// What the server says: 2.0.0 runs, 1.8.0 was the last visit.
const block = (more) => Object.assign({ version: '2.0.0', since: '1.8.0', items: { '2.0.0': ['a', 'b', 'd'],
    '1.9.0': ['e', 'f'], '1.8.0': ['g'] }, off: [], new: ['2.0.0', '1.9.0'], dot: true,
    card: { words: ['a', 'b', 'd'], more: true } }, more);
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const settled = () => wait(5);
const box = () => document.getElementById('whats-new-window');
const press = (words) => {
    const b = [...document.querySelectorAll('button')].find((x) => x.textContent.trim() === words
        && (!box() || box().contains(x) || page.contains(x)));
    if (!b) throw new Error('no button ' + words);
    b.focus();
    b.click();
};
const key = (k, more) => {
    const e = { ...more, key: k, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; },
        stopPropagation() {}, target: document.activeElement };
    (box().listeners.keydown || []).forEach((f) => f(e));
    return e.defaultPrevented;
};
const shown = () => {
    const b = box();
    if (!b) return null;
    const c = b.querySelectorAll('.wt-copy').slice(-1)[0];
    const dots = b.querySelectorAll('.wt-dot');
    const holds = document.activeElement;
    return {
        title: c.querySelector('.wt-title').textContent, eyebrow: c.querySelector('.wt-eyebrow').textContent,
        tags: c.querySelectorAll('.badge').map((t) => t.textContent), alone: c.querySelectorAll('.wn-alone').length,
        show: c.querySelectorAll('.wn-show-me').length, live: b.querySelector('.wt-sr-only').textContent,
        dots: dots.map((d) => d.getAttribute('aria-label')),
        current: dots.findIndex((d) => d.getAttribute('aria-current') === 'step'),
        previous: b.querySelector('.wn-back').disabled, next: b.querySelector('.wn-next').textContent,
        focused: holds === b.querySelector('.wn-next') ? 'next' : holds === b.querySelector('.wn-back') ? 'previous'
            : holds.textContent,
        others: b.querySelectorAll('.wn-version').map((v) => v.textContent),
    };
};
const line = () => { const n = document.querySelector('.wn-wait'); return n && n.textContent; };
// What the scripts listen for from their start comes up the page; what is added later is asked on the way down, first.
const bubbles = new Set(Object.values(document.listeners).flat());
const send = (type, more) => { const e = Object.assign({ type, isTrusted: true, defaultPrevented: false, stopped: false,
    preventDefault() { this.defaultPrevented = true; }, stopPropagation() { this.stopped = true; } }, more);
    const all = (document.listeners[type] || []).slice();
    all.filter((f) => !bubbles.has(f)).forEach((f) => f(e));
    if (!e.stopped) all.filter((f) => bubbles.has(f)).forEach((f) => f(e));
    return e; };
// A page of the app that opens, as the menu does it.
const section = (name) => { const n = put('div', `${name}-section`, 'content-section'); return n; };
const opens = (name) => document.querySelectorAll('.content-section').forEach((n) => {
    n.classList.toggle('active', n.id === `${name}-section`); });
// Ten times as fast, for what gives up after seconds.
const soon = () => { const real = setTimeout; global.setTimeout = (f, ms) => real(f, (ms || 0) / 10); };
const out = (v) => console.log(JSON.stringify(v));
"""


def _node(body: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PRELUDE + "(async () => {\n" + body + "\n})().catch((e) => { "
                          "console.error(e && e.stack || e); process.exit(1); });",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT),
                          env=dict(os.environ, TZ="America/Los_Angeles"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


# --------------------------------------------------------------------------- the entry, the dot and the card

def test_the_entry_the_dot_and_the_card_are_drawn_from_the_answer_and_nothing_is_asked():
    got = _node("""
const see = () => ({ entry: entry.style.display, dot: !entry.children[1].hidden, said: !entry.children[0].hidden,
    menuDot: !menuDot.hidden, menu: Live.named('Open menu'), card: card.hidden ? null : card.textContent,
    foot: !foot.hidden, title: document.title });
const before = see();
W.take(block());
const told = see();
W.take(block({ new: ['2.0.0'], card: { words: ['photos', 'groups'], more: false } }));
const two = card.textContent;
W.take(block({ new: ['2.0.0', '1.9.0', '1.8.0', '1.7.0', '1.6.0'] }));
const many = card.textContent;
W.take(block({ new: ['2.0.0', '1.9.0', '1.8.0'] }));
const three = card.textContent;
W.take(block({ dot: false, card: null }));
const quiet = see();
W.take(undefined);
const none = see();
W.take({ version: 'dev', items: {} });
out({ before, told, two, many, three, quiet, none, odd: see(), asked, fetched, window: !!box() });
""")
    nothing = {"entry": "none", "dot": False, "said": False, "menuDot": False, "menu": "Open menu", "card": None,
               "foot": False, "title": "Acme Vault"}
    assert got["before"] == nothing
    assert got["told"] == dict(nothing, entry="flex", foot=True, dot=True, said=True, menuDot=True,
                               menu="Open menu. What's new has news.",
                               card="Your vault was updated to 2.0.0A, b, d, and more. Version 1.9.0 also came out "
                                    "since your last visit.See what's newDismiss")
    assert got["two"].startswith("Your vault was updated to 2.0.0Photos and groups.See")
    assert "4 more versions came out since your last visit." in got["many"]
    assert "Versions 1.9.0 and 1.8.0 also came out since your last visit." in got["three"]
    assert got["quiet"] == dict(nothing, entry="flex", foot=True), "the entry stays where nothing is new or the switch is off"
    assert got["none"] == got["odd"] == nothing
    assert got["asked"] == got["fetched"] == [], "a page load asks for nothing more"
    assert got["window"] is False, "nothing opens by itself"


def test_dismiss_puts_the_card_away_and_leaves_the_dot():
    got = _node("""
W.take(block());
press('Dismiss');
const line = card.firstElementChild;
out({ posted: posted(), text: card.textContent, role: line.getAttribute('role'),
      focused: document.activeElement === line, box: card.className, dot: !entry.children[1].hidden,
      menuDot: !menuDot.hidden });
""")
    assert got["posted"] == [["POST", "/users/me/whats-new", {"dismissed": "2.0.0"}]]
    assert got["text"] == "Dismissed. What's new stays in the menu, with its dot, until you open it."
    assert (got["role"], got["focused"], got["box"]) == ("status", True, "")
    assert got["dot"] is True and got["menuDot"] is True


def test_live_counts_and_whats_new_share_the_menus_dot():
    got = _node("""
W.take(block());
Live.setCount('chats', 3);
const both = [Live.named('Open menu'), menuDot.hidden, document.title];
W.take(block({ dot: false }));
const counted = [Live.named('Open menu'), menuDot.hidden];
Live.setCount('chats', 0);
W.take(block());
Live.reset();
out({ both, counted, after: [Live.named('Open menu'), menuDot.hidden] });
""")
    assert got["both"] == ["Open menu, 3 new. What's new has news.", False, "(3) Acme Vault"]
    assert got["counted"] == ["Open menu, 3 new", False]
    assert got["after"] == ["Open menu", True], "signed out"


# --------------------------------------------------------------------------- the window

def test_the_window_shows_the_newest_highlights_one_at_a_time_and_keeps_that_it_was_opened():
    got = _node("""
W.take(block());
press("See what's new");
await settled();
const first = shown();
const label = document.getElementById(box().getAttribute('aria-labelledby')).textContent;
const stage = box().querySelector('.wt-stage').getAttribute('aria-hidden');
const after = { dot: entry.children[1].hidden, card: card.hidden, menuDot: menuDot.hidden, posted: posted() };
press('Next');
const second = shown();
press('Next');
const last = shown();
press('Done');
await settled();
out({ first, label, stage, after, second, last, open: !!box(), focused: document.activeElement === entry, fetched });
""")
    first = got["first"]
    assert got["label"] == "What's new" and got["stage"] == "true", "the picture is for the eye only"
    assert (first["title"], first["eyebrow"]) == ("Title of a", "New in 2.0.0 \u00b7 1 of 3")
    assert first["live"] == "Highlight 1 of 3: Title of a. Text of a."
    assert first["dots"] == ["Highlight 1: Title of a", "Highlight 2: Title of b", "Highlight 3: Title of d"]
    assert (first["current"], first["previous"], first["next"], first["focused"]) == (0, True, "Next", "next")
    assert first["tags"] == [] and first["alone"] == 0
    assert got["after"] == {"dot": True, "card": True, "menuDot": True,
                            "posted": [["POST", "/users/me/whats-new", {"seen": "2.0.0"}]]}
    second, last = got["second"], got["last"]
    assert (second["title"], second["tags"], second["previous"]) == ("Title of b", ["Preview"], False)
    assert second["current"] == 1
    assert (last["title"], last["next"], last["alone"]) == ("Title of d", "Done", 1)
    assert got["open"] is False
    assert got["focused"] is True, "the card's button is gone: the focus goes to the menu's entry"
    assert got["fetched"] == ["/static/whats-new.json?v=2.0.0"]


def test_the_arrow_keys_move_between_the_highlights_and_stop_at_the_ends():
    got = _node("""
W.take(block());
await W.open();
const steps = [];
const step = (k) => { const took = key(k); steps.push([k, took, shown().title, shown().focused]); };
step('ArrowLeft'); step('ArrowRight'); step('ArrowRight'); step('ArrowRight');
box().querySelector('.wn-back').focus();
step('ArrowLeft'); step('ArrowLeft'); step('a');
// With one of these an arrow is the browser's: Alt and the left one is its way back.
const others = ['altKey', 'ctrlKey', 'metaKey', 'shiftKey'].map((k) => [key('ArrowRight', { [k]: true }),
    shown().title]);
box().querySelectorAll('.wt-dot')[2].click();
out({ steps, others, dot: shown().title, windows: document.querySelectorAll('.modal').length });
""")
    assert got["steps"] == [
        ["ArrowLeft", True, "Title of a", "next"], ["ArrowRight", True, "Title of b", "next"],
        ["ArrowRight", True, "Title of d", "next"], ["ArrowRight", True, "Title of d", "next"],
        ["ArrowLeft", True, "Title of b", "previous"],
        ["ArrowLeft", True, "Title of a", "next"],          # Previous is off on the first one: it cannot keep the focus
        ["a", False, "Title of a", "next"]]
    assert got["others"] == [[False, "Title of a"]] * 4
    assert got["dot"] == "Title of d" and got["windows"] == 1


def test_a_swipe_moves_and_a_scroll_or_two_fingers_do_not():
    got = _node("""
W.take(block());
await W.open();
const body = box().querySelector('.modal-body');
const swipe = (x, y, fingers) => { const at = (cx, cy) => ({ clientX: cx, clientY: cy });
    body.listeners.touchstart.forEach((f) => f({ touches: Array(fingers || 1).fill(at(200, 200)) }));
    body.listeners.touchend.forEach((f) => f({ changedTouches: [at(200 + x, 200 + y)] })); return shown().title; };
out([swipe(-20, 0), swipe(-80, 10), swipe(-80, 60), swipe(-90, 0, 2), swipe(90, 5)]);
""")
    assert got == ["Title of a", "Title of b", "Title of b", "Title of b", "Title of a"]


def test_the_other_versions_are_picked_in_the_same_window():
    got = _node("""
W.take(block());
await W.open();
const before = shown().others;
const since = box().querySelector('.wn-also').textContent;
box().querySelector('.wn-version').click();
const picked = shown();
const windows = document.querySelectorAll('.modal').length;
press('All versions');
await settled();
out({ before, since, picked, windows, went, open: !!box() });
""")
    assert got["before"] == ["1.9.0The ninth21 December 2026 \u00b7 2 highlights"], "the file's day, in any time zone"
    assert "Your last visit was on 1.8.0" in got["since"] and "Also new since your last visit" in got["since"]
    assert (got["picked"]["title"], got["picked"]["eyebrow"]) == ("Title of e", "New in 1.9.0 \u00b7 1 of 2")
    assert got["picked"]["others"] == ["2.0.0The second3 highlights"], "a version without a day shows none"
    assert got["windows"] == 1 and got["open"] is False and got["went"] == ["whats-new"]


def test_only_what_the_server_named_is_shown_and_what_is_off_is_marked():
    got = _node("""
W.take(block({ items: { '2.0.0': ['a', 'c'], '3.0.0': ['z'] }, off: ['a'], new: ['2.0.0'] }));
await W.open();
const first = shown(); key('ArrowRight'); const second = shown();
await W.openPage();
out({ first, second, page: page.textContent, dots: first.dots.length });
""")
    assert got["first"]["tags"] == ["Off on this vault"] and got["second"]["tags"] == ["Administrators only"]
    assert got["dots"] == 2 and got["first"]["others"] == []
    for word in ("Title of b", "Title of d", "The ninth", "The eighth", "3.0.0"):
        assert word not in got["page"], word


@pytest.mark.parametrize("items, off, name", [
    (["e", "f"], [], "Rooms and calls"), (["f"], [], "Other ways"), (["e", "f"], ["e"], "Rooms and calls"),
], ids=["both shown", "one is not there", "one is off, told to an administrator"])
def test_a_name_that_speaks_of_something_this_person_is_not_shown_gives_way_to_the_plain_one(items, off, name):
    """In the window's line of the version, and on its card on the page."""
    got = _node("""
Object.assign(FILE.versions[1], { name: 'Rooms and calls', name_says: ['e', 'f'], plain_name: 'Other ways' });
W.take(block({ items: { '2.0.0': ['a'], '1.9.0': %s }, off: %s }));
await W.open();
const [line] = shown().others;
await W.openPage();
out({ line, page: page.querySelectorAll('.wn-version-name').map((n) => n.textContent) });
""" % (json.dumps(items), json.dumps(off)))
    assert got["line"].startswith(f"1.9.0{name}21 December") and got["page"] == ["The second", name]


def test_seen_is_kept_once_and_not_when_it_was_seen_before():
    got = _node("""
W.take(block());
await W.open(); press('Next');
await W.openPage();
const once = posted().length;
W.take(block({ since: '2.0.0', new: [], dot: false, card: null }));
await W.openPage();
const never = posted().length - once;
out({ once, never });
""")
    assert got == {"once": 1, "never": 0}


def test_a_file_that_cannot_be_read_says_so_and_is_asked_for_again():
    got = _node("""
W.take(block());
const kept = FILE; FILE = null;
await W.open();
const none = { open: !!box(), toasts: toasts.slice(), dot: !entry.children[1].hidden, posted: posted() };
await W.openPage();
const said = page.textContent;
FILE = kept;
press('Try again');
await settled();
const again = page.querySelectorAll('.wn-entry').length;
await W.open();
out({ none, said, again, open: !!box(), fetched: fetched.length });
""")
    assert got["none"] == {"open": False, "toasts": [["What's new could not be loaded. Try again.", "error"]],
                           "dot": True, "posted": []}, "what was not shown is not kept as seen"
    assert got["said"] == "What's new could not be loaded.Try again"
    assert got["again"] == 3 and got["open"] is True and got["fetched"] == 3


def test_the_window_says_that_it_is_on_its_way_and_a_press_or_escape_ends_it():
    got = _node("""
const listeners = () => ['keydown', 'click', 'input'].map((t) => (document.listeners[t] || []).length);
const before = listeners();
let go; answered = new Promise((r) => { go = r; });
W.take(block());
press("See what's new");
const early = line();
await wait(290);
const said = document.querySelector('.wn-wait');
const late = { words: said.textContent, role: said.getAttribute('role'),
               buttons: said.querySelectorAll('button').length, focused: document.activeElement.textContent };
said.querySelector('button').click();
const stopped = line();
press("See what's new");
press("See what's new");
const lines = document.querySelectorAll('.wn-wait').length;
const escape = send('keydown', { key: 'Escape' });
const ended = line();
// A dialog has the Escape while one is open.
press("See what's new");
const dialog = put('div', 'asks', 'modal active');
send('keydown', { key: 'Escape' });
const waits = line();
dialog.classList.add('active');      // the next one
go();
await wait(20);
const over = { window: !!box(), line: line() };
dialog.remove();
press("See what's new");
await wait(20);
out({ early, late, stopped, lines, escape: [escape.defaultPrevented, escape.stopped], ended, waits,
      over, window: !!box(), left: line(), toasts, posted: posted().length,
      before, listeners: listeners() });
""")
    assert got["early"] == "", "nothing is said while it takes no time"
    assert got["late"] == {"words": "Opening What's new\u2026Stop", "role": "status", "buttons": 1,
                           "focused": "See what's new"}, "it leaves the focus where it is"
    assert got["stopped"] is None and got["ended"] is None and got["lines"] == 1
    assert got["escape"] == [True, True]
    assert got["waits"] == "", "Escape was the dialog's"
    assert got["over"] == {"window": False, "line": None}, "it does not open over what the person has open"
    assert got["window"] is True and got["left"] is None and got["toasts"] == []
    assert got["posted"] == 1, "only what was shown is kept as seen"
    assert got["listeners"][1:] == got["before"][1:]


def test_the_window_does_not_open_for_somebody_who_went_on():
    got = _node("""
['dashboard', 'vaults'].forEach(section);
opens('dashboard');
const field = document.createElement('input');
document.getElementById('dashboard-section').appendChild(field);
let go;
const after = async (then) => {
    answered = new Promise((r) => { go = r; });
    vm.runInThisContext(fs.readFileSync('static/js/whats-new.js', 'utf8'), { filename: 'whats-new.js' });
    window.WhatsNew.take(block());
    window.WhatsNew.open();
    await wait(5);
    await then();
    await wait(5);
    const said = line();
    go();
    await wait(20);
    const got = [said, !!box()];
    window.WhatsNew.reset();
    opens('dashboard');
    return got;
};
out({
    another: await after(() => opens('vaults')),
    back: await after(async () => { opens('vaults'); await wait(5); opens('dashboard'); }),
    writes: await after(() => send('input', { target: field })),
    app: await after(() => send('input', { target: field, isTrusted: false })),
    beside: await after(() => send('click', { target: document.getElementById('dashboard-section') })),
    toasts,
});
""")
    assert got["another"] == got["back"] == got["writes"] == [None, False]
    assert got["app"] == got["beside"] == ["", True]
    assert got["toasts"] == [], "somebody who went on is told of nothing"


def test_the_window_gives_up_after_three_seconds_and_the_next_press_can_find_it():
    got = _node("""
let go; answered = new Promise((r) => { go = r; });
soon();
W.take(block());
press("See what's new");
await wait(2500);
const before = [toasts.length, line()];
await wait(700);
const after = { toasts: toasts.slice(), line: line(), dot: !entry.children[1].hidden, posted: posted() };
go();
press("See what's new");
await wait(100);
out({ before, after, window: !!box(), fetched: fetched.length });
""")
    assert got["before"] == [0, "Opening What's new\u2026Stop"]
    assert got["after"] == {"toasts": [["What's new could not be loaded. Try again.", "error"]], "line": None,
                            "dot": True, "posted": []}
    assert got["window"] is True and got["fetched"] == 1


def test_the_window_opens_where_the_new_ones_start():
    """An administrator who looked at the web app's address is told of theirs at the administration."""
    got = _node("""
W.take(block({ items: { '2.0.0': ['a', 'b', 'c'], '1.9.0': ['e', 'f'] }, new: ['2.0.0'], first: 'c' }));
await W.open();
const starts = shown().title;
press('Done');
await settled();
await W.open('2.0.0');
out({ starts, asked: shown().title });
""")
    assert got == {"starts": "Title of c", "asked": "Title of a"}


def test_a_tab_that_still_shows_the_dot_asks_again_when_the_person_comes_back():
    got = _node("""
let says = {};
const askedFor = global.apiRequest;
global.apiRequest = async (path, o) => { await askedFor(path, o);
    return path === '/users/me/preferences' ? { whats_new: says } : {}; };
const reads = () => asked.filter((a) => a[1] === '/users/me/preferences').length;
const comes = async () => { const n = reads(); send('visibilitychange'); await settled();
    return [reads() - n, !entry.children[1].hidden, card.hidden ? null : card.children.length]; };
const gone = block({ dot: false, new: [], card: null, since: '2.0.0' });
W.take(block());
document.hidden = true;
const away = await comes();
document.hidden = false;
says = block();
const same = await comes();
says = block({ card: null });
const dismissed = await comes();
says = block({ dot: false, version: '2.1.0' });
const another = await comes();
says = gone;
const seen = await comes();
const quiet = await comes();
W.take(block());
press('Dismiss');
says = block({ card: null });
const line = await comes();
const words = card.textContent;
await W.open();
says = gone;
const open = await comes();
press('Next'); W.reset();
const signedOut = await comes();
W.take(block());
refuse = true;
const refused = await comes();
refuse = false;
// Signed out while the answer is on its way.
says = block({ card: null });
send('visibilitychange'); W.reset(); await settled();
out({ away, same, dismissed, another, seen, quiet, line, words, open, signedOut, refused, late: card.hidden, toasts });
""")
    assert got["away"] == [0, True, 3] and got["same"] == [1, True, 3]
    assert got["dismissed"] == [1, True, None], "the card was dismissed somewhere else"
    assert got["another"] == [1, True, None], "another version answers: the next start says what is new in it"
    assert got["seen"] == [1, False, None] and got["quiet"] == [0, False, None], "asked only while something is new"
    assert got["line"] == [1, True, 1] and got["words"].startswith("Dismissed."), "what was just said stays"
    assert got["open"] == [0, False, None] and got["signedOut"] == [0, False, None]
    assert got["refused"] == [1, True, 3] and got["late"] is True and got["toasts"] == []


def test_an_answer_for_the_last_person_is_not_taken_for_the_next():
    """Signed out, and somebody else in, while the tab still waits for what it asked."""
    got = _node("""
let answer;
global.apiRequest = (path) => (path === '/users/me/preferences' ? new Promise((r) => { answer = r; })
    : Promise.resolve({}));
const now = () => [!entry.children[1].hidden, !card.hidden];
W.take(block());
send('visibilitychange');
W.reset();
W.take(block());
answer({ whats_new: block({ dot: false, new: [], card: null, since: '2.0.0' }) });
await settled();
const next = now();
send('visibilitychange');
answer({ whats_new: block({ dot: false, new: [], card: null, since: '2.0.0' }) });
await settled();
out({ next, theirs: now() });
""")
    assert got["next"] == [True, True], "what the next person was told stands"
    assert got["theirs"] == [False, False], "and their own answer is taken"


def test_a_refused_request_leaves_the_page_as_it_is():
    got = _node("""
refuse = true;
W.take(block());
await W.open();
await settled();
out({ open: !!box(), toasts });
""")
    assert got == {"open": True, "toasts": []}


def test_signing_out_closes_the_window_empties_the_page_and_drops_a_late_answer():
    got = _node("""
W.take(block());
await W.openPage();
await W.open();
W.reset();
const now = { open: !!box(), page: page.textContent, card: card.hidden, entry: entry.style.display };
W.take(block());
let go; answered = new Promise((r) => { go = r; });
// Another page load: the file is on its way when the person signs out.
vm.runInThisContext(fs.readFileSync('static/js/whats-new.js', 'utf8'), { filename: 'whats-new.js' });
window.WhatsNew.take(block());
const opening = window.WhatsNew.open();
const filling = window.WhatsNew.openPage();
await wait(290);
const said = line();
window.WhatsNew.reset();
const left = line();
go();
await opening; await filling;
out({ now, said, left, late: { open: !!box(), page: page.textContent } });
""")
    assert got["now"] == {"open": False, "page": "", "card": True, "entry": "none"}
    assert got["said"] and got["left"] is None, "nor does the next person read what the last one waited for"
    assert got["late"] == {"open": False, "page": ""}


def test_a_failure_that_comes_after_signing_out_is_told_to_nobody():
    got = _node("""
let go; answered = new Promise((r) => { go = r; });
FILE = null;
W.take(block());
const opening = W.open();
const filling = W.openPage();
W.reset();
go();
await opening; await filling;
out({ fetched: fetched.length > 0, toasts, page: page.textContent });
""")
    assert got == {"fetched": True, "toasts": [], "page": ""}


def test_the_words_of_the_file_are_put_on_the_page_as_text():
    got = _node("""
const bad = '<img src=x onerror=alert(1)>';
FILE.versions[0].name = bad;
FILE.versions[0].highlights[0] = h('a', { title: bad, text: bad, tag: bad });
W.take(block({ card: { words: [bad], more: false } }));
await W.open(); await W.openPage();
out({ images: document.querySelectorAll('img').length, title: shown().title, card: card.textContent.length });
""")
    assert got["images"] == 0 and got["title"] == "<img src=x onerror=alert(1)>"


# --------------------------------------------------------------------------- the page

def test_the_page_lists_every_version_newest_first_and_marks_them():
    got = _node("""
FILE.versions.reverse();
W.take(block({ items: { '1.9.0': ['e', 'f'], '2.0.0': ['a', 'c'], '1.8.0': ['g'] } }));
await W.openPage();
const cards = page.querySelectorAll('.wn-entry').map((n) => {
    const b = n.querySelector('.wn-head');
    return { head: b.textContent, open: b.getAttribute('aria-expanded'),
        controls: document.getElementById(b.getAttribute('aria-controls')).hidden,
        links: n.querySelectorAll('a').map((a) => [a.href, a.target, a.rel, a.textContent]) };
});
const order = page.querySelector('.wn-timeline').children.map((n) => n.className);
const older = page.querySelector('.wn-older').querySelector('a');
page.querySelectorAll('.wn-head')[2].click();
const unfolded = page.querySelectorAll('.wn-head')[2].getAttribute('aria-expanded');
await W.openPage();
const kept = page.querySelectorAll('.wn-head')[2].getAttribute('aria-expanded');
out({ cards, order, lead: page.querySelector('.wn-page-head').textContent,
      divider: page.querySelector('.wn-divider').textContent,
      older: [older.href, older.rel, older.target], unfolded, kept, posted: posted() });
""")
    cards = got["cards"]
    assert [c["head"] for c in cards] == [
        "2.0.0The second2 highlightsYou are on this versionNew since your last visit",
        "1.9.0The ninth21 December 2026 \u00b7 2 highlightsNew since your last visit",
        "1.8.0The eighth18 December 2026 \u00b7 1 highlight"]
    assert [(c["open"], c["controls"]) for c in cards] == [("true", False), ("true", False), ("false", True)]
    for card, version in zip(cards, ("2.0.0", "1.9.0", "1.8.0")):
        assert card["links"] == [[f"https://github.com/DockVault/vault/releases/tag/v{version}", "_blank",
                                  "noopener noreferrer", f"Full release notes of {version} (opens in a new tab)"]]
    assert got["order"] == ["wn-entry is-here", "wn-entry is-new", "wn-divider", "wn-entry"]
    assert got["divider"] == "Your last visit was on 1.8.0. Everything above is new to you."
    assert got["lead"].startswith("What each version of your vault brought, newest first. You are on 2.0.0.")
    assert "What is marked Administrators only shows because you are an administrator." in got["lead"]
    assert got["lead"].endswith("See the 2.0.0 highlights")
    assert got["older"] == ["https://github.com/DockVault/vault/releases", "noopener noreferrer", "_blank"]
    assert (got["unfolded"], got["kept"]) == ("true", "true"), "a card stays as it was left"
    assert got["posted"] == [["POST", "/users/me/whats-new", {"seen": "2.0.0"}]]


def test_somebody_who_was_here_before_the_record_is_told_of_no_visit():
    got = _node("""
W.take(block({ since: null, items: { '2.0.0': ['a'], '1.9.0': ['e'] }, new: ['2.0.0'] }));
await W.openPage();
const lead = page.querySelector('.wn-page-head').textContent;
await W.open();
out({ page: page.querySelectorAll('.wn-divider').length, also: box().querySelector('.wn-also').textContent,
      administrators: lead.includes('Administrators') });
""")
    assert got == {"page": 0, "also": "All versions", "administrators": False}


def test_the_pages_link_opens_a_version_in_the_window():
    got = _node("""
W.take(block());
await W.openPage();
const links = page.querySelectorAll('.wn-links button');
links[1].click();
await settled();
out(shown().eyebrow);
""")
    assert got == "New in 1.9.0 \u00b7 1 of 2"


# --------------------------------------------------------------------------- "Show me"

# A page to go to, the account's menu, and a pointer that can be placed.
PLACES = r"""
let sftp = true;
global._tcSftpRuns = async () => sftp;
global.navItemHidden = (n) => !n || n.style.display === 'none';
global.scrollTo = () => {};
global.scrollY = 0;
global.innerHeight = 800;
document.documentElement.clientWidth = 1000;
['offsetWidth', 'offsetHeight'].forEach((k) => Object.defineProperty(dom.Element.prototype, k, { get: () => 150 }));
global.state = { allVaults: [{ is_default: true }, {}], vaultsOpen: 'default', vaultFilter: 'all' };
let drawn = 0;
global.renderVaults = () => { drawn += 1; };
const opened = [];
global.navigateToSection = (s) => { went.push(s); opened.push([state.vaultsOpen, state.vaultFilter]); opens(s); };
['dashboard', 'vaults', 'chats', 'uploadlinks'].forEach(section);
opens('dashboard');
const item = (s, off) => { const n = put('a', `item-${s}`, 'sidebar-item'); n.dataset.section = s;
                           if (off) n.style.display = 'none'; return n; };
item('chats'); item('uploadlinks', true);
const menu = put('div', 'menu', 'profile-menu');
const drop = document.createElement('div'); drop.className = 'profile-dropdown'; menu.appendChild(drop);
['my-photo-btn', 'settings-btn', 'push-notices-btn'].forEach((id) => { const b = document.createElement('button');
    b.id = id; b.textContent = id; drop.appendChild(b); });
const list = document.createElement('div'); list.id = 'vaults-list';
document.getElementById('vaults-section').appendChild(list);
const pointer = () => document.querySelector('.wn-show');
FILE.versions[0].highlights = [h('a', { target: 'my-photo' }), h('b', { target: 'vault-groups' }),
    h('c', { target: 'upload-links' }), h('d', { target: 'chats' }), h('e', { target: 'nowhere' }), h('f')];
const all = () => block({ items: { '2.0.0': ['a', 'b', 'c', 'd', 'e', 'f'] }, new: ['2.0.0'] });
const offered = async () => { await W.open(); const got = [];
    for (let i = 0; i < 6; i += 1) { got.push(shown().show); key('ArrowRight'); } return got; };
"""


def test_show_me_stands_only_under_what_this_person_can_be_taken_to():
    got = _node(PLACES + """
state._receiversEnabled = false;
W.take(all());
const here = await offered();
const copies = box().querySelector('.wt-sizer').querySelectorAll('button').length;
W.reset();
W.take(Object.assign(all(), { off: ['a', 'd'] }));
document.getElementById('push-notices-btn').hidden = true;
state.allVaults = [{ is_default: true }, { is_receiver: true }];
const less = await offered();
W.reset();
W.take(all());
document.getElementById('my-photo-btn').hidden = true;
document.getElementById('item-chats').style.display = 'none';
state.allVaults = [];
const none = await offered();
out({ here, copies, less, none, asked: asked.filter((a) => a[0] === 'GET').map((a) => a[1]) });
""")
    assert got["here"] == [1, 1, 0, 1, 0, 0], "upload links are not offered, and a place nobody knows is none"
    assert got["copies"] == 0, "the copies that hold the room carry no button"
    assert got["less"] == [0, 0, 0, 0, 0, 0], "off on this vault, or only the main vault"
    assert got["none"] == [0, 0, 0, 0, 0, 0]
    assert got["asked"] == ["/vaults"], "asked only where the page does not know the vaults yet"


def test_ssh_keys_have_no_place_where_the_vault_runs_no_sftp():
    """Their tab in Your account is not there then (static/js/account-window.js)."""
    got = _node(PLACES + """
FILE.versions[0].highlights = [h('a', { target: 'your-ssh-keys' }), h('b', { target: 'your-account' })];
const settings = document.getElementById('settings-btn');
const block2 = () => block({ items: { '2.0.0': ['a', 'b'] }, new: ['2.0.0'] });
W.take(block2());
const runs = await offered();
W.reset(); sftp = false;
W.take(block2());
const none = await offered();
W.reset(); sftp = true; settings.hidden = true;
W.take(block2());
out([runs, none, await offered()].map((shows) => shows.slice(0, 2)));
""")
    assert got == [[1, 1], [0, 1], [0, 0]]


def test_show_me_opens_the_menu_points_at_the_item_and_goes_back():
    got = _node(PLACES + """
const listeners = () => ['keydown', 'click', 'input'].map((t) => (document.listeners[t] || []).length);
const before = listeners();
W.take(all());
await W.open();
press('Show me');
const closed = !box();
const early = menu.classList.contains('active');
await wait(20);
const p = pointer();
const words = p.querySelector('.wn-show-box');
const now = { menu: menu.classList.contains('active'), hidden: p.hidden, role: words.getAttribute('role'),
    name: document.getElementById(words.getAttribute('aria-labelledby')).textContent,
    text: document.getElementById(words.getAttribute('aria-describedby')).textContent,
    focused: document.activeElement.textContent, hole: p.querySelector('.wn-show-veil').style.clipPath };
const tab = send('keydown', { key: 'Tab' });
const there = document.activeElement.id;
send('keydown', { key: 'Tab' });
const round = document.activeElement.textContent;
const other = send('keydown', { key: 'x' });
const escape = send('keydown', { key: 'Escape' });
await settled();
out({ closed, early, now, tab: tab.defaultPrevented, there, round, other: other.defaultPrevented,
      escape: [escape.defaultPrevented, escape.stopped], gone: !pointer(), menu: menu.classList.contains('active'),
      back: shown(), went, before, listeners: listeners() });
""")
    assert got["closed"] is True and got["early"] is False, "after the press is over, or it would close the menu"
    now = got["now"]
    assert (now["menu"], now["hidden"], now["role"]) == (True, False, "dialog")
    assert (now["name"], now["text"], now["focused"]) == ("Title of a", "Text of a.", "Back to What's new")
    assert now["hole"].startswith('path(evenodd, "M0 0H1000V800H0Z M')
    assert got["tab"] is True and got["there"] == "my-photo-btn" and got["round"] == "Back to What's new"
    assert got["other"] is False and got["escape"] == [True, True]
    assert got["gone"] is True and got["menu"] is False, "the menu is as it was"
    assert (got["back"]["title"], got["back"]["focused"]) == ("Title of a", "Show me")
    assert got["went"] == [], "the person never left the page they were on"
    assert got["listeners"] == got["before"]


def test_the_button_under_the_words_goes_back_and_leaves_the_thing_alone():
    got = _node(PLACES + """
let pressed = 0;
document.getElementById('my-photo-btn').addEventListener('click', () => { pressed += 1; });
W.take(all());
await W.open();
press('Show me');
await wait(20);
const back = pointer().querySelectorAll('button').map((b) => b.textContent);
press("Back to What's new");
await settled();
out({ back, pressed, gone: !pointer(), menu: menu.classList.contains('active'), title: shown().title,
      focused: shown().focused });
""")
    assert got["back"] == ["Back to What's new"]
    assert got["gone"] is True and got["pressed"] == 0
    assert (got["title"], got["focused"], got["menu"]) == ("Title of a", "Show me", False)


def test_what_show_me_opens_is_not_in_front_of_the_person_until_they_are_back_or_go_on():
    """The page opens on the last conversation by itself, and what is in front of the person counts as read
    (static/js/live.js, static/js/chat.js)."""
    got = _node(PLACES + """
const chats = document.getElementById('chats-section');
const search = document.createElement('input'); search.className = 'chat-search'; chats.appendChild(search);
section('vault-view');
const pointed = () => Live.pointing();
const moves = [];
const goes_ = global.navigateToSection;
global.navigateToSection = (s) => { moves.push([s, pointed()]); goes_(s); };
global.getNavState = () => ({ section: 'vault' });
global.saveNavState = () => {};
global.restoreLastView = async () => { moves.push(['vault', pointed()]); await wait(5);
    moves.push(['vault is there', pointed()]); opens('vault-view'); };
const goes = async (then, from = 'dashboard') => {
    W.reset(); opens(from); W.take(all()); moves.length = 0;
    await W.open('2.0.0', 'd');
    const before = pointed();
    press('Show me'); await wait(20);
    const during = pointed();
    then(); await wait(20);
    return [before, during, moves.slice(), pointed()];
};
const escape = () => send('keydown', { key: 'Escape' });
out({ back: await goes(escape), vault: await goes(escape, 'vault-view'),
      used: await goes(() => send('click', { target: search })), left: await goes(() => opens('vaults')),
      signedOut: await goes(() => W.reset()) });
""")
    there = ["chats", True]
    assert got["back"] == [False, True, [there, ["dashboard", True]], False], "held until the page is left"
    assert got["vault"] == [False, True, [there, ["vault", True], ["vault is there", True]], False]
    assert got["used"] == got["left"] == got["signedOut"] == [False, True, [there], False]


def test_show_me_on_another_page_opens_the_list_of_vaults_and_comes_back():
    got = _node(PLACES + """
W.take(all());
await W.open('2.0.0', 'b');
press('Show me');
await wait(10);
const waiting = pointer().hidden;
const more = document.createElement('button'); more.className = 'vault-more'; list.appendChild(more);
await wait(20);
const found = !pointer().hidden;
// Drawn again: the pointer follows to the new one.
const again = document.createElement('button'); again.className = 'vault-more'; list.replaceChildren(again);
await wait(20);
send('keydown', { key: 'Tab' });
const follows = document.activeElement === again;
// A dialog of the app comes first.
const dialog = put('div', 'asks', 'modal active');
await wait(20);
const aside = pointer().hidden;
send('keydown', { key: 'Escape' });
const escape = !pointer();
dialog.remove();
await wait(20);
const after = !pointer().hidden;
pointer().querySelector('.wn-show-veil').click();
await settled();
out({ waiting, found, follows, aside, escape, after, went, opened, keeps: state.vaultsOpen, title: shown().title });
""")
    assert got["waiting"] is True and got["found"] is True, "it waits for the page to be drawn"
    assert got["follows"] is True
    assert (got["aside"], got["escape"], got["after"]) == (True, False, True), "Escape was the dialog's"
    assert got["went"] == ["vaults", "dashboard"] and got["title"] == "Title of b"
    assert got["opened"][0] == ["all", "all"] and got["keeps"] == "default", "the list, and their own choice stays"


@pytest.mark.parametrize("by_hand", ["send('wheel')", "send('touchmove')", "send('pointerdown')",
                                     "send('keydown', { key: 'PageUp' })"])
def test_a_place_that_the_page_moves_out_of_sight_is_brought_back(by_hand):
    """Safari does not hold the page still when something above the place is drawn late, and a page that gets shorter
    for a moment scrolls by it. Who scrolls away themselves is not pulled back."""
    got = _node(PLACES + """
let top = 3000, brought = [];
const more = document.createElement('button'); more.className = 'vault-more'; list.appendChild(more);
more.getBoundingClientRect = () => { const t = top - scrollY;
    return { left: 100, right: 200, top: t, bottom: t + 40, width: 100, height: 40 }; };
more.scrollIntoView = ({ block: how }) => { brought.push(how); global.scrollY = top - 380; };
W.take(all());
// However late the page gets its turn: until it was brought back so often, and a little longer.
const often = async (n) => { for (let i = 0; i < 300 && brought.length < n; i += 1) await wait(10); await wait(20); };
await W.open('2.0.0', 'b'); press('Show me'); await often(1);
const scroll = () => SCROLL;
const steps = [brought.length];
const then = async (change, n = 0) => { change(); await often(n); steps.push(brought.length); };
await then(() => { top = 3100; });                      // drawn above it, and it is still in sight
await then(() => { global.scrollY = 0; }, 2);           // the page scrolled, and nobody touched it
await then(() => { scroll(); global.scrollY = 0; });    // the person scrolls away, up
await then(() => { global.scrollY = 6000; });           // and down
await then(() => { global.scrollY = 2700; });           // and back
await then(() => { top = 900; }, 3);                    // what stood above it is gone: it left upwards
await then(() => { top = 5000; }, 4);                   // and it left downwards
const r = more.getBoundingClientRect();
out({ steps, brought, r: [r.top, r.bottom], ring: pointer().querySelector('.wn-show-ring').style.top });
""".replace("SCROLL", by_hand))
    assert got["steps"] == [1, 1, 2, 2, 2, 2, 3, 4] and got["brought"] == ["center"] * 4
    assert got["r"] == [380, 420] and got["ring"] == "374px"


def test_a_place_put_at_the_top_of_a_low_window_goes_there_again_when_the_page_moves_it():
    """There the words cover its end, and never its name; nobody who scrolls is pulled along."""
    got = _node(PLACES + """
let top = 3000, brought = [];
global.innerHeight = 240;
const more = document.createElement('button'); more.className = 'vault-more'; list.appendChild(more);
more.getBoundingClientRect = () => { const t = top - scrollY;
    return { left: 10, right: 990, top: t, bottom: t + 90, width: 980, height: 90 }; };
more.style = { transition: 'color 1s' };
let at_once = true;
more.scrollIntoView = ({ block: how }) => { brought.push(how); global.scrollY = top - (how === 'start' ? 10 : 80);
    at_once = at_once && more.style.transition === 'none' && more.style.scrollMarginTop === '12px'; };
W.take(all());
await W.open('2.0.0', 'b'); press('Show me'); await wait(20);
const steps = [brought.join(' ')];
const then = async (change) => { brought = []; change(); await wait(20); steps.push(brought.join(' ')); };
await then(() => { top += 60; });                       // drawn above it: still in sight, and lower
await then(() => { global.scrollY -= 40; });            // the page scrolled, and nobody touched it
await then(() => { send('wheel'); global.scrollY -= 40; });     // the person scrolls
await then(() => { top += 1; });                        // a hair is nothing
out([steps, more.getBoundingClientRect().top, at_once, more.style.transition, more.style.scrollMarginTop || '']);
""")
    assert got == [["center start", "start", "start", "", ""], 51, True, "color 1s", ""]


def test_a_setting_is_found_by_the_pages_search_and_the_way_back_has_the_focus():
    """Settings puts the focus on the setting itself once it shows; the step-up is one line of a long list."""
    got = _node(PLACES + """
FILE.versions[0].highlights = [h('a', { target: 'setting-tell' }), h('b', { target: 'setting-step-up' })];
item('settings');
put('div', 'settings-section', 'content-section');
const add = (into, tag, set) => { const n = document.createElement(tag); set(n); into.appendChild(n); return n; };
const place = document.getElementById('settings-section');
const setting = add(place, 'div', (n) => { n.dataset.setting = 'tell_whats_new'; });
const input = add(setting, 'input', () => {});
const steps = [];
window.SettingsLevels = { load: async () => { steps.push('load'); await wait(5); }, advanced: () => false,
    go: async (k) => { steps.push(k); await wait(10); input.focus(); } };
W.take(block({ items: { '2.0.0': ['a', 'b'] }, new: ['2.0.0'] }));
await W.open();
press('Show me');
await wait(10);
const early = pointer().hidden;
await wait(40);
const tell = { shown: !pointer().hidden, focused: document.activeElement.textContent };
send('keydown', { key: 'Tab' });
const thing = document.activeElement === input;
send('keydown', { key: 'Escape' });
await settled();
press('Next');
press('Show me');
await wait(40);
const table = add(place, 'div', (n) => { n.id = 'mfa-actions-table'; });
const line = (key) => { const row = add(table, 'div', (n) => { n.className = 'flex gap-sm'; });
    return ['otp', 'password'].map((f) => add(add(row, 'div', () => {}), 'input', (n) => { n.dataset.mfaKey = key;
        n.id = `${key} ${f}`; })); };
line('vault.delete'); line('admin.user.manage');
await wait(20);
const stops = [];
for (let i = 0; i < 3; i += 1) { send('keydown', { key: 'Tab' }); stops.push(document.activeElement.id
    || document.activeElement.textContent); }
W.reset();
out({ early, tell, thing, steps, stops });
""")
    assert got["early"] is True, "not before the setting shows"
    assert got["tell"] == {"shown": True, "focused": "Back to What's new"} and got["thing"] is True
    assert got["steps"] == ["load", "tell_whats_new", "load", "step_up_actions"]
    assert got["stops"] == ["admin.user.manage otp", "admin.user.manage password", "Back to What's new"]


def test_using_the_thing_ends_the_pointing_and_leaves_the_person_there():
    got = _node(PLACES + """
W.take(all());
await W.open();
press('Show me');
await wait(20);
send('click', { target: document.body });
const beside = !!pointer();
send('click', { target: document.getElementById('my-photo-btn') });
await wait(20);
out({ beside, pointer: !!pointer(), window: !!box(), menu: menu.classList.contains('active') });
""")
    assert got == {"beside": True, "pointer": False, "window": False, "menu": True}


def test_a_place_that_does_not_come_or_goes_ends_the_pointing():
    got = _node(PLACES + """
let clock = 1000; Date.now = () => clock;
W.take(all());
await W.open('2.0.0', 'd');
press('Show me');
await wait(10);
clock += 2900;
await wait(10);
const waiting = !!pointer();
clock += 200;
await wait(20);
const never = { pointer: !!pointer(), title: shown() && shown().title, toasts: toasts.splice(0), went: went.splice(0) };
press('Show me');
await wait(10);
const search = document.createElement('input'); search.className = 'chat-search';
document.getElementById('chats-section').appendChild(search);
await wait(20);
search.remove();
clock += 1000;
await wait(10);
const again = !!pointer();
clock += 1000;
await wait(20);
const left = { pointer: !!pointer(), window: !!box(), toasts, went };
W.reset();
out({ waiting, never, again, left });
""")
    assert got["waiting"] is True
    assert got["never"] == {"pointer": False, "title": "Title of d", "went": ["chats", "dashboard"],
                            "toasts": [["That is not on the page just now.", "info"]]}
    assert got["again"] is True, "a page drawing it again is given a moment"
    assert got["left"] == {"pointer": False, "window": False, "toasts": [], "went": ["chats"]}, \
        "the person went somewhere else: they stay there"


def test_while_a_place_is_looked_for_a_line_says_so_and_a_press_or_escape_ends_it():
    got = _node(PLACES + """
W.take(all());
await W.open('2.0.0', 'd');
press('Show me');
const early = line();
await wait(290);
const late = [line(), document.querySelector('.wn-wait').getAttribute('role'), pointer().hidden];
document.querySelector('.wn-wait-line').click();
await wait(20);
const pressed = { line: line(), pointer: !!pointer(), title: shown().title, focused: shown().focused };
press('Show me');
await wait(10);
const other = send('keydown', { key: 'Tab' });
const escape = send('keydown', { key: 'Escape' });
await wait(20);
const ended = { line: line(), pointer: !!pointer(), title: shown().title };
// It came: the line goes.
press('Show me');
await wait(10);
const search = document.createElement('input'); search.className = 'chat-search';
document.getElementById('chats-section').appendChild(search);
await wait(20);
out({ early, late, pressed, other: other.defaultPrevented, escape: [escape.defaultPrevented, escape.stopped], ended,
      came: [line(), pointer().hidden], went, toasts });
""")
    assert got["early"] == "" and got["late"] == ["Looking for it\u2026Stop", "status", True]
    assert got["pressed"] == {"line": None, "pointer": False, "title": "Title of d", "focused": "Show me"}
    assert got["other"] is False and got["escape"] == [True, True]
    assert got["ended"] == {"line": None, "pointer": False, "title": "Title of d"}
    assert got["came"] == [None, False]
    assert got["went"] == ["chats", "dashboard", "chats", "dashboard", "chats"] and got["toasts"] == []


def test_somebody_who_goes_elsewhere_is_neither_pointed_at_nor_brought_back():
    got = _node(PLACES + """
let clock = 1000; Date.now = () => clock;
const search = document.createElement('input'); search.className = 'chat-search';
const chats = document.getElementById('chats-section');
const field = document.createElement('input');
chats.appendChild(field);
const after = async (then, comes) => {
    W.reset(); search.remove(); opens('dashboard'); W.take(all());
    await W.open('2.0.0', 'd');
    press('Show me');
    await wait(10);
    if (comes) { chats.appendChild(search); await wait(10); }
    const before = [pointer().hidden, line()];
    went.length = 0;
    await then();
    await wait(10);
    const now = [!!pointer(), line()];
    clock += 9000;                          // and later neither
    if (!comes) chats.appendChild(search);
    await wait(20);
    return { before, now, later: [!!pointer(), !!box(), line()], went: went.slice() };
};
out({
    looking: await after(() => opens('vaults')),
    shows: await after(() => opens('vaults'), true),
    // Escape at once, before a frame has seen that they went.
    escapes: await after(() => { opens('vaults'); send('keydown', { key: 'Escape' }); }, true),
    writes: await after(() => send('input', { target: field })),
    presses: await after(() => send('click', { target: field })),
    app: (await after(() => send('click', { target: field, isTrusted: false }))).now,
    toasts,
});
""")
    gone = {"now": [False, None], "later": [False, False, None], "went": []}
    for how in ("looking", "writes", "presses"):
        assert got[how] == dict(gone, before=[True, ""]), how
    for how in ("shows", "escapes"):
        assert got[how] == dict(gone, before=[False, None]), how
    assert got["app"] == [True, ""], "what the app presses to open its own pages is not the person's"
    assert got["toasts"] == [], "and nothing is said to somebody who left"


def test_the_focus_stays_in_the_words_and_the_thing_and_a_call_is_reached():
    got = _node(PLACES + """
const chats = document.getElementById('chats-section');
const add = (into, tag, cls, id) => { const n = document.createElement(tag); n.className = cls || '';
    if (id) n.id = id; into.appendChild(n); return n; };
const search = add(chats, 'input', 'chat-search', 'thing');
const message = add(chats, 'textarea', '', 'message');
const stack = put('div', 'call-incoming-stack');
const who = () => document.activeElement.id || document.activeElement.textContent;
W.take(all());
await W.open('2.0.0', 'd');
press('Show me');
await wait(20);
message.focus();                            // as Chats does, late, for its message box
await wait(20);
const kept = who();
search.focus(); await wait(20);
const thing = who();
const ringing = add(stack, 'div', 'call-incoming');
const accept = add(ringing, 'button', 'is-accept', 'accept');
add(ringing, 'button', 'is-danger', 'decline');
await wait(20);
const taken = who();
const stops = [];
for (let i = 0; i < 4; i += 1) { send('keydown', { key: 'Tab' }); stops.push(who()); }
const back = send('keydown', { key: 'Tab', shiftKey: true }) && who();
accept.focus(); await wait(20);
const call = who();
// Taken: the call has the page, and nothing is pointed at under it.
const stage = add(put('div', 'call-root', 'call-root'), 'div', 'call-stage');
await wait(20);
const during = [!!pointer(), !!box()];
stage.remove();
out({ kept, thing, taken, stops, back, call, during, went });
""")
    assert got["kept"] == "Back to What's new", "what is typed must not go behind the veil"
    assert got["thing"] == "thing" and got["taken"] == "thing", "a call that rings takes no focus"
    assert got["stops"] == ["accept", "decline", "Back to What's new", "thing"] and got["back"] == "Back to What's new"
    assert got["call"] == "accept"
    assert got["during"] == [False, False] and got["went"] == ["chats"], "they stay where they took it"


def test_a_press_on_the_words_is_no_press_elsewhere_on_the_page():
    """The page closes the account's menu at any press that reaches it, and with it what is pointed at."""
    got = _node(PLACES + """
W.take(all());
await W.open();
press('Show me');
await wait(20);
let stopped = 0;
pointer().dispatch('click', { stopPropagation() { stopped += 1; } });
await wait(20);
out({ stopped, pointer: !!pointer(), menu: menu.classList.contains('active') });
""")
    assert got == {"stopped": 1, "pointer": True, "menu": True}


def test_a_list_or_what_is_open_in_its_place_is_pointed_at():
    """With a conversation open a phone shows no list of chats, and with a room open the list of rooms is away."""
    got = _node(PLACES + """
section('rooms'); item('rooms');
FILE.versions[0].highlights = [h('d', { target: 'chats' }), h('r', { target: 'rooms' })];
const add = (into, tag, set) => { const n = document.createElement(tag); set(n); into.appendChild(n); return n; };
const points = async (id, make) => {
    W.reset(); W.take(block({ items: { '2.0.0': ['d', 'r'] }, new: ['2.0.0'] }));
    await W.open('2.0.0', id);
    make(document.getElementById(id === 'd' ? 'chats-section' : 'rooms-section'));
    press('Show me');
    await wait(30);
    const p = pointer();
    const found = p && !p.hidden;
    send('keydown', { key: 'Escape' }); await wait(20);
    return found;
};
const conversation = await points('d', (n) => add(n, 'header', (x) => { x.id = 'chat-main-head'; }));
const room = await points('r', (n) => add(n, 'header', (x) => { x.className = 'rooms-room-head'; }));
out({ conversation, room, toasts });
""")
    assert got == {"conversation": True, "room": True, "toasts": []}


def test_the_vaults_show_all_of_them_and_a_folded_groups_head_will_do():
    got = _node(PLACES + """
state.vaultFilter = 'favorites';
W.take(all());
await W.open('2.0.0', 'b');
press('Show me');
await wait(10);
const during = state.vaultFilter;
const head = document.createElement('button'); head.className = 'vault-group-head'; list.appendChild(head);
await wait(20);
send('keydown', { key: 'Tab' });
const folded = document.activeElement === head;
send('keydown', { key: 'Escape' });
await wait(20);
const back = [state.vaultFilter, drawn];
// Used: all of them stay, as the page shows them.
press('Show me');
await wait(30);
send('click', { target: head });
out({ opened: opened[0], during, folded, back, used: [state.vaultFilter, drawn] });
""")
    assert got["opened"] == ["all", "all"] and got["during"] == "all"
    assert got["folded"] is True, "no card shows with every group folded"
    assert got["back"] == ["favorites", 1], "their own choice is back"
    assert got["used"] == ["all", 1]


def test_upload_links_are_shown_to_whoever_may_make_one_also_when_that_is_heard_late():
    """The page is there for somebody with links of before too, without the button that makes a new one."""
    got = _node(PLACES + """
document.getElementById('item-uploadlinks').style.display = '';
FILE.versions[0].highlights = [h('c', { target: 'upload-links' }), h('f')];
const mine = () => block({ items: { '2.0.0': ['c', 'f'] }, new: ['2.0.0'] });
let answer; let questions = 0;
global.refreshReceiverAvailability = () => { questions += 1; return new Promise((r) => {
    answer = (may) => { state._receiversEnabled = may; r(may); }; }); };
const button = () => box().querySelectorAll('.wn-show-me').filter((b) => b.localName === 'button').length;
const holds = () => box().querySelector('.wt-sizer').querySelectorAll('.wn-show-me').length;
W.take(mine());
const began = Date.now();
await W.open();
const waited = Date.now() - began;
const first = [button(), holds()];
answer(true);
await settled();
const late = button();
press('Next');
const other = button();
key('ArrowLeft');
const again = button();
W.reset(); W.take(mine());
await W.open();
const known = [button(), questions];
W.reset(); state._receiversEnabled = undefined; W.take(mine());
await W.open();
answer(false);
await settled();
const no = button();
W.reset(); W.take(mine()); await W.open();
const never = button();
// For an administrator it is off on this vault: a page to show it on is no reason to.
W.reset(); state._receiversEnabled = undefined;
W.take(block({ items: { '2.0.0': ['c', 'f'] }, off: ['c'], new: ['2.0.0'] })); await W.open();
answer(true);
await settled();
out({ waited: waited < 1000, first, late, other, again, known, no, never, questions, off: button() });
""")
    assert got["waited"] is True, "the window does not wait for it"
    assert got["first"] == [0, 1], "but there is room for its button"
    assert (got["late"], got["other"], got["again"]) == (1, 0, 1)
    assert got["known"] == [1, 1]
    assert (got["no"], got["never"], got["questions"]) == (0, 0, 3)
    assert got["off"] == 0


def test_the_advanced_settings_are_hidden_again_on_the_way_back():
    got = _node(PLACES + """
FILE.versions[0].highlights = [h('a', { target: 'setting-tell' })];
item('settings'); section('settings');
const setting = document.createElement('div'); setting.dataset.setting = 'tell_whats_new';
document.getElementById('settings-section').appendChild(setting);
let on = false; const turns = [];
let asks = null;
window.SettingsLevels = { load: async () => {}, advanced: () => on,
    setAdvanced: (v) => { on = v; turns.push(v); },
    go: async (k, waits) => { asks = waits; if (!on) window.SettingsLevels.setAdvanced(true); await wait(5); } };
const goes = async (then) => {
    turns.length = 0; W.reset(); W.take(block({ items: { '2.0.0': ['a'] }, new: ['2.0.0'] }));
    await W.open(); press('Show me'); await wait(40);
    const waits = asks();
    then(); await wait(20);
    return [turns.slice(), waits, asks()];
};
const back = await goes(() => send('keydown', { key: 'Escape' }));
const left = await goes(() => opens('vaults'));
on = true;
const theirs = await goes(() => send('keydown', { key: 'Escape' }));
on = false;
const used = await goes(() => send('click', { target: setting }));
// The page goes, by a reload, say; and one the browser keeps, and shows again.
const pageGoes = () => onWindow.pagehide.forEach((f) => f());
on = false;
const reloaded = await goes(pageGoes);
send('keydown', { key: 'Escape' }); await wait(20);
const kept = turns.slice();
on = true;
const theirsToo = await goes(pageGoes);
W.reset(); turns.length = 0; pageGoes();
out({ back, left, theirs, used, reloaded, kept, theirsToo, none: turns });
""")
    assert got["back"] == got["left"] == [[True, False], True, False]
    assert got["theirs"] == [[], True, False], "somebody who had them on keeps them"
    assert got["used"] == [[True], True, False], "used: the setting stays in sight"
    assert got["reloaded"][0] == got["kept"] == [True, False], "the page is not there for the way back"
    assert got["theirsToo"][0] == [] and got["none"] == []


def test_settings_that_come_late_do_not_turn_anything_on_for_somebody_who_left():
    got = _node(PLACES + """
FILE.versions[0].highlights = [h('a', { target: 'setting-tell' })];
item('settings'); section('settings');
let went_ = 0; let loaded;
window.SettingsLevels = { load: () => new Promise((r) => { loaded = r; }), advanced: () => false,
    setAdvanced: () => { went_ += 1; }, go: async () => { went_ += 1; } };
W.take(block({ items: { '2.0.0': ['a'] }, new: ['2.0.0'] }));
await W.open(); press('Show me'); await wait(10);
opens('vaults'); await wait(10);
loaded(); await wait(10);
out(went_);
""")
    assert got == 0


def test_the_settings_page_leaves_the_focus_to_somebody_who_left_while_the_setting_was_on_its_way():
    """The page of Settings itself (static/js/settings-levels.js), which waits up to five seconds for a setting."""
    got = _settings_page(LEVELS, LEVELS_DOM + r"""
const make = (tag, id, parent) => { const n = document.createElement(tag); n.id = id;
    parent.appendChild(n); return n; };
const page = make('div', 'settings-tab-accounts', make('section', 'settings-section', document.body));
page.className = 'settings-tab-content';
let scrolled = 0;
dom.Element.prototype.scrollIntoView = () => { scrolled += 1; };
const late = () => setTimeout(() => {
    const row = make('div', 'row', page); row.dataset.setting = 'tell_whats_new'; make('input', 'switch', row); }, 80);
""", r"""
answers['/settings/catalogue'] = { version: '0.41.0', first_visit: false, new_count: 0, entries: [{
    key: 'tell_whats_new', page: 'accounts', level: 'essential', since: '0.41.0', new: true, locked: false }] };
await window.SettingsLevels.load();
const goes = async (...waits) => {
    scrolled = 0; document.activeElement = document.body; page.replaceChildren(); late();
    await window.SettingsLevels.go('tell_whats_new', ...waits);
    return [scrolled, document.activeElement.id || ''];
};
out([await goes(), await goes(() => true), await goes(() => false)]);
""")
    assert got == [[1, "switch"], [1, "switch"], [0, ""]]


def test_settings_only_pointed_at_have_not_been_visited():
    """A visit makes what is marked "New" there old (POST /settings/catalogue/seen)."""
    got = _settings_page(LEVELS, LEVELS_DOM + r"""
const page = document.createElement('section'); page.id = 'settings-section'; document.body.appendChild(page);
let pointing = true;
window.Live = { pointing: () => pointing };
const asks = apiRequest; const paths = [];
apiRequest = async (path, o) => { paths.push(path.split('/').pop()); return asks(path, o); };
""", r"""
answers['/settings/catalogue'] = { version: '0.41.0', first_visit: false, new_count: 0, entries: [] };
const visit = async () => { paths.length = 0; await window.SettingsLevels.load(); return paths.slice(); };
const shown = await visit();
pointing = false;
out([shown, await visit()]);
""")
    assert got == [["catalogue"], ["catalogue", "seen"]]


def test_from_inside_a_vault_the_way_back_is_that_vault_and_its_folder():
    """The vault has no entry in the menu to go back by: it is opened as after a reload."""
    got = _node(PLACES + """
section('vault-view');
const at = { section: 'vault', vaultId: 'v1', folderId: 'f1' };
const kept = []; let restores = true;
global.getNavState = () => at;
global.saveNavState = (nav) => kept.push(nav);
global.restoreLastView = async () => { await wait(5); if (restores) opens('vault-view'); else opens('vaults'); };
const goes = async () => {
    W.reset(); opens('vault-view'); W.take(all());
    await W.open('2.0.0', 'd'); press('Show me'); await wait(20);
    send('keydown', { key: 'Escape' }); await wait(40);
    return [document.querySelector('.content-section.active').id, shown() && shown().title];
};
const back = await goes();
restores = false;
const lost = await goes();
out({ back, lost, kept: kept.length, same: kept[0] === at, went });
""")
    assert got["back"] == ["vault-view-section", "Title of d"]
    assert got["lost"] == ["vaults-section", None], "a vault that opens no more: where the app takes them"
    assert got["same"] is True and got["kept"] == 2 and got["went"] == ["chats", "chats"]


def test_signing_out_takes_the_pointer_away():
    got = _node(PLACES + """
W.take(all());
await W.open();
press('Show me');
await wait(20);
W.reset();
await wait(20);
const now = { pointer: !!pointer(), window: !!box(), menu: menu.classList.contains('active') };
// Also while the place is still looked for.
W.take(all());
await W.open('2.0.0', 'b');
press('Show me');
await wait(290);
const said = line();
W.reset();
const left = [line(), !!pointer()];
await wait(20);
out({ now, said, left, after: [!!pointer(), !!box(), toasts.length] });
""")
    assert got["now"] == {"pointer": False, "window": False, "menu": False}
    assert got["said"] and got["left"] == [None, False] and got["after"] == [False, False, 0]


# --------------------------------------------------------------------------- the file and the page belong together

def test_every_place_the_file_names_is_known_and_still_in_the_app():
    known = _node("out(W.targets);")
    assert set(known) == {h["target"] for v in FILE for h in v["highlights"] if h.get("target")}
    code = strip_comments(SOURCE)
    places = code[code.index("const TARGETS = {"):code.index("function inAccountMenu(")]
    app = INDEX + "".join(p.read_text(encoding="utf-8") for p in sorted((ROOT / "static" / "js").glob("*.js"))
                          if p.name != "whats-new.js")
    selectors = re.findall(r"['\"](#[^'\"]+)['\"]", places) + [
        f"#{name}" for name in re.findall(r"inAccountMenu\('([a-z-]+)'[,)]", places)]
    assert len(selectors) >= 9, selectors
    for name in re.findall(r"#([a-z-]+)", " ".join(selectors)):
        assert f'id="{name}"' in INDEX or f"id = '{name}'" in app, name
    for name in re.findall(r"\.([a-z-]+)", " ".join(selectors)):
        assert re.search(rf"[\"' ]{name}[\"' ]", app), name
    for section in re.findall(r"onPage\('([a-z-]+)'", places) + ["settings", "vaults"]:
        assert f'data-section="{section}"' in INDEX and f'id="{section}-section"' in INDEX, section
    known_settings = {registry.entry_key(e) for e in registry.all_entries()}
    asked = re.findall(r"inSettings\('([a-z_]+)'\)", places)
    assert len(asked) == 5 and set(asked) <= known_settings, asked
    assert re.search(r'class="tab-btn[^"]*" data-tab="records"', INDEX)
    action = re.findall(r'data-mfa-key="([a-z.]+)"', places)
    assert len(action) == 1 and action[0] in second_factor_actions.ACTION_KEYS, action


# --------------------------------------------------------------------------- the texts and the page belong together

def test_every_picture_of_the_file_is_drawn_and_holds_no_control():
    used = {h["picture"] for v in FILE for h in v["highlights"]}
    got = _node(f"""
const used = {json.dumps(sorted(used))};
const drawn = {{}};
for (const name of used) {{
    FILE.versions[0].highlights = [h('a', {{ picture: name }})];
    W.reset(); W.take(block());
    vm.runInThisContext(fs.readFileSync('static/js/whats-new.js', 'utf8'), {{ filename: 'whats-new.js' }});
    window.WhatsNew.take(block()); await window.WhatsNew.open();
    const stage = box().querySelector('.wt-stage');
    drawn[name] = {{ words: stage.textContent, controls: stage.querySelectorAll('button, a, input, select').length,
        icons: stage.querySelectorAll('use').map((u) => u.getAttribute('href')) }};
    window.WhatsNew.reset();
}}
out({{ drawn, known: W.pictures }});
""")
    assert set(got["known"]) == used, "a picture nobody uses goes, and one the file names is drawn"
    words = [d["words"] for d in got["drawn"].values()]
    assert len(set(words)) == len(words) and all(words), "each highlight has a picture of its own"
    assert [n for n, d in got["drawn"].items() if d["controls"]] == []
    icons = {i for d in got["drawn"].values() for i in d["icons"]} | {
        f"#i-{name}" for name in re.findall(r"icon\('([a-z-]+)'\)", SOURCE)}
    assert [i for i in icons if f'id="{i[1:]}"' not in INDEX] == [], "an icon the page does not have"


def test_the_script_writes_no_markup_and_asks_no_other_server():
    code = strip_comments(SOURCE)
    assert not re.search(r"innerHTML|outerHTML|insertAdjacent|document\.write|DOMParser|createContextualFragment", code)
    assert re.findall(r"fetch\(([^)]*)", code) == ["`/static/whats-new.json?v=${encodeURIComponent(told.version"]
    # The other one is an example in a picture, with no server's name in it.
    assert re.findall(r"https?://[^'\"` ]+", code) == ["https://github.com/DockVault/vault/releases",
                                                       "https://.../u/..."]
    assert not re.search(r"\bAudio\b|chime|Notification|Live\.news", code), "no sound and no notice"
    assert "setInterval" not in code


def test_the_page_loads_the_script_after_what_it_draws_with():
    order = [INDEX.index(f"/static/js/{name}.js?") for name in ("dialogs", "app", "welcome-tour", "live", "whats-new")]
    assert order == sorted(order)
    assert INDEX.index("/static/css/welcome-tour.css?") < INDEX.index("/static/css/whats-new.css?") \
        < INDEX.index("/static/css/mobile.css?")
    entry = INDEX[INDEX.index('id="nav-whats-new"'):]
    assert entry.startswith('id="nav-whats-new" style="display:none;"'), "hidden until the server says what is new"
    rail = INDEX[INDEX.index('id="sidebar"'):]
    rail = rail[:rail.index("</aside>")]
    menu, foot = rail.split("</nav>")
    assert 'data-section="settings"' in menu and "whats-new" not in menu
    assert re.findall(r'data-section="([^"]+)"', foot) == ["whats-new"], "on its own, after the menu"
    assert 'id="nav-foot" hidden>' in foot, "and no line over nothing where there is no entry"


def test_the_app_hands_it_the_answer_and_clears_it_at_a_sign_out():
    app = strip_comments((ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8"))
    prefs = app[app.index("async function applyServerPreferences("):]
    prefs = prefs[:prefs.index("\n}\n")]
    assert prefs.index("if (asked !== _sessionsEnded) return false;") < prefs.index("applyAccountChoices(prefs)")
    choices = app[app.index("function applyAccountChoices("):]
    assert choices[:choices.index("\n}\n")].count("WhatsNew.take(prefs.whats_new)") == 1
    assert app.count("WhatsNew.take(") == 1 and app.count("applyAccountChoices(") == 2
    assert app.count("WhatsNew.reset()") == 1
    assert "section === 'whats-new'" in app and app.count("WhatsNew.openPage()") == 1
