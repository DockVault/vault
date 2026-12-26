"""The card that offers a passkey after a sign-in (static/js/passkey-offer.js): when it asks the vault, when it shows
itself, and what each of its buttons does. The page's own script runs in Node on the small document of
tests/js/mini_dom.js, against a stand-in for the server and for the browser's passkey calls, on a clock the test moves.
The browser's own part is in tests/test_ui_passkey_offer.py. Offline."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parent.parent

PRELUDE = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
global.window = global.window || global;
// A clock of the test's own.
let now = 1750000000000, timers = [];
Date.now = () => now;
global.setTimeout = (fn, ms) => { const t = { fn, at: now + (ms || 0) }; timers.push(t); return t; };
global.clearTimeout = (t) => { timers = timers.filter((x) => x !== t); };
const settle = async () => { for (let i = 0; i < 12; i++) await new Promise((go) => setImmediate(go)); };
const pass = async (ms) => {
    const end = now + ms;
    for (;;) {
        const next = timers.filter((t) => t.at <= end).sort((a, b) => a.at - b.at)[0];
        if (!next) break;
        now = Math.max(now, next.at); timers = timers.filter((t) => t !== next); next.fn(); await settle();
    }
    now = end; await settle();
};
const make = (tag, id, into) => { const n = document.createElement(tag); n.id = id; (into || document.body).appendChild(n); return n; };
const profile = make('button', 'profile-btn');
const card = make('div', 'passkey-offer'); card.hidden = true;
const said = make('p', 'passkey-offer-said', card);
const told = make('div', 'passkey-offer-came');
const setUp = make('button', 'passkey-offer-set-up', card);
const notNow = make('button', 'passkey-offer-not-now', card);
const never = make('button', 'passkey-offer-never', card);
document.hidden = false;
let tour = false;
window.WelcomeTour = { isOpen: () => tour };
const dialog = make('div', 'a-dialog'); dialog.className = 'modal';
const open = (on) => dialog.classList.toggle('active', on);
let aside = 0;
window.KeyReminder = global.KeyReminder = { giveWay: () => { aside += 1; } };
// The side menu (static/js/side-menu.js): what comes above it waits while the pointer is on it.
let onTheMenu = false, waits = null;
global.SideMenu = window.SideMenu = { above: (name, change) => { if (onTheMenu) waits = change; else change(); } };
const leaveTheMenu = async () => {
    const change = waits;
    onTheMenu = false; waits = null;
    if (change) change();
    await settle();
};
// The person presses, types or scrolls anywhere on the page.
const hand = (kind) => (document.listeners[kind] || []).forEach((f) => f({ type: kind }));
global.location = window.location = { origin: 'https://vault.example.test' };
Object.defineProperty(global, 'navigator', { value: { userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' }, configurable: true });
let authToken = 'one';
const CLAIMS = { one: {}, two: {}, old: { auth_time: now / 1000 - 3600 }, temporary: { is_temporary: true }, bare: { sign_in_id: null } };
const _tokenClaims = (t) => (t ? Object.assign({ auth_time: now / 1000 - 1, sign_in_id: t }, CLAIMS[t]) : null);
let used = false, marked = null, checks = true;
const _myPasskeyHere = () => (used ? '' : null);
const _markPasskeyUsedHere = (id) => { used = true; marked = id || ''; };
window.PublicKeyCredential = { isUserVerifyingPlatformAuthenticatorAvailable: async () => checks };
let made = [{ id: 'made' }];
const created = [];
window.Passkeys = global.Passkeys = { supported: () => true, kept: () => null,
    create: async (options) => { created.push(options); const a = made.shift(); if (a instanceof Error) throw a; return a; },
    cancelled: (e) => e.name === 'NotAllowedError', failureText: (e) => 'why: ' + e.name };
const named = (name) => Object.assign(new Error(name), { name });
const asked = [], toasts = [], prompts = [];
let answers = {}, password = null;
const apiRequest = async (path, options) => {
    const body = options.body ? JSON.parse(options.body) : null;
    asked.push([options.method, path.replace('/users/me/passkeys/', ''), body]);
    let a = answers[options.method + ' ' + path.replace('/users/me/passkeys/', '')];
    if (Array.isArray(a)) a = a.length > 1 ? a.shift() : a[0];
    if (a instanceof Error) throw a;
    return a === undefined ? {} : a;
};
const showSuccess = (m) => toasts.push(m);
const showToast = (m) => toasts.push(m);
const showError = (m) => toasts.push('error: ' + m);
const showPrompt = async (message, title, options) => { prompts.push([message, options]); return password; };
const OFFER = { offer: true, ticket: 't-1', origin: 'https://vault.example.test' };
const STARTED = { challenge_id: 'c-1', options: { publicKey: { rp: 1 } }, expires_in: 300 };
answers['POST offer'] = OFFER;
answers['POST register/options'] = STARTED;
answers['POST register/verify'] = { id: 'key-1' };
const out = (value) => console.log(JSON.stringify(value));
const signedIn = async () => { PasskeyOffer.afterSignIn(); await settle(); };
const shows = async () => { await signedIn(); await pass(3000); return !card.hidden; };
"""


def page(scenario: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    js = (ROOT / "static" / "js" / "passkey-offer.js").read_text(encoding="utf-8")
    script = (PRELUDE + js + "\nconst PasskeyOffer = window.PasskeyOffer;\n(async () => {\n" + scenario
              + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT), env=dict(os.environ, TZ="UTC"))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_the_card_comes_a_moment_after_the_sign_in_and_says_once_that_it_is_there():
    got = page(r"""
await signedIn();
const at_once = !card.hidden;
await pass(1999);
const before = [!card.hidden, aside];
await pass(1);
const then = !card.hidden;
await pass(60000);
out({ at_once, before, then, aside, asked, focus: document.activeElement === document.body });
""")
    assert got["at_once"] is False and got["then"] is True and got["focus"] is True
    # The encryption key's line gives way as the card comes: whoever answers this is not asked that right after.
    assert got["before"] == [False, 0] and got["aside"] == 1
    assert got["asked"] == [["POST", "offer", None], ["PUT", "offer", {"became": "shown", "ticket": "t-1"}]]


@pytest.mark.parametrize("case, asks", [
    ("checks = false", False), ("used = true", False), ("document.hidden = true", False), ("authToken = 'old'", False),
    ("authToken = 'temporary'", False), ("authToken = 'bare'", False), ("authToken = null", False),
    ("delete window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable", False),
    ("window.Passkeys.supported = () => false", False), ("answers['POST offer'] = { offer: false }", True),
    ("answers['POST offer'] = new Error('no')", True),
    ("answers['POST offer'] = { offer: true, ticket: 't', origin: 'https://other.example.test' }", True)],
    ids=["no fingerprint, face or PIN", "a passkey was used here", "a tab nobody looks at", "an old session",
         "a temporary credential", "a session of an older release", "nobody", "a browser that cannot say",
         "no passkeys here", "the vault says no", "no answer", "opened at another address"])
def test_no_card(case, asks):
    got = page(case + ";\nconst shown = await shows(); await pass(120000);\nout({ shown, again: !card.hidden, asked });")
    assert got["shown"] is False and got["again"] is False
    assert [a[:2] for a in got["asked"]] == ([["POST", "offer"]] if asks else [])


def test_it_waits_for_what_is_open_and_not_for_ever():
    got = page(r"""
open(true);
const seen = [await shows()];
open(false); tour = true; await pass(1500);
seen.push(!card.hidden);
tour = false; document.hidden = true; await pass(1500);
seen.push(!card.hidden);
document.hidden = false; await pass(1500);
seen.push(!card.hidden);
PasskeyOffer.reset(); open(true); authToken = 'two';
await shows(); await pass(30 * 60 * 1000); open(false); await pass(60000);
seen.push(!card.hidden);
out({ seen, left: timers.length });
""")
    assert got["seen"] == [False, False, False, True, False] and got["left"] == 0


def test_it_does_not_push_the_side_menu_from_under_a_pointer():
    """It comes when the pointer has left the menu, and then only where nothing else has come in its way: a press there
    meant that the person is at work, a dialog has opened, or the offer is over."""
    got = page(r"""
onTheMenu = true;
const waited = [await shows()];
await pass(20000);
waited.push(!card.hidden, aside);
await leaveTheMenu();
const left = [!card.hidden, aside];
const next = async (who, meanwhile) => {
    PasskeyOffer.reset(); authToken = who; CLAIMS[who] = {}; onTheMenu = true;
    await shows(); await meanwhile(); await leaveTheMenu();
    return !card.hidden;
};
const pressed = await next('two', async () => hand('pointerdown'));
const dialog = [await next('three', async () => open(true))];
open(false); await pass(1500); dialog.push(!card.hidden);
const over = await next('four', () => pass(30 * 60 * 1000));
out({ waited, left, pressed, dialog, over });
""")
    assert got == {"waited": [False, False, 0], "left": [True, 1], "pressed": False, "dialog": [False, True],
                   "over": False}


@pytest.mark.parametrize("node, over", [
    ("const n = make('div', 'n'); n.className = 'modal active';", "n.className = 'modal';"),
    ("const n = make('div', 'n'); n.className = 'call-root is-stage';", "n.remove();"),
    ("const n = make('div', 'call-incoming-stack'); make('div', 'a-call', n);", "n.replaceChildren();"),
    ("const n = make('section', 'whats-new-card');", "n.setAttribute('hidden', '');"),
    ("const n = make('div', 'n'); n.className = 'notice-banners'; make('div', 'a-notice', n);", "n.replaceChildren();"),
    ("const n = make('div', 'n'); n.setAttribute('aria-modal', 'true'); n.getClientRects = () => [1];",
     "n.getClientRects = () => [];"),
    ("const n = make('div', 'n'); n.className = 'chat-composer'; n.getClientRects = () => [1];",
     "n.getClientRects = () => [];"),
    ("const n = make('textarea', 'n'); n.focus();", "n.blur();"), ("const n = make('input', 'n'); n.focus();", "n.blur();"),
    ("const n = make('div', 'n'); n.isContentEditable = true; n.focus();", "n.blur();")],
    ids=["a dialog", "a call", "a call that rings", "what's new", "a notice", "an open file", "an open conversation",
         "the cursor in a message", "the cursor in a field", "the cursor in a text"])
def test_what_it_waits_for(node, over):
    got = page(node + "\nconst meanwhile = await shows();\n" + over + "\nawait pass(1500);\n"
               "out({ meanwhile, then: !card.hidden });")
    assert got == {"meanwhile": False, "then": True}


def test_a_button_or_a_box_with_the_focus_does_not_hold_it_back():
    got = page(r"""
const box = make('input', 'box'); box.type = 'checkbox'; box.focus();
const seen = [await shows()];
PasskeyOffer.reset(); authToken = 'two'; profile.focus();
seen.push(await shows());
out(seen);
""")
    assert got == [True, True]


def test_it_counts_from_when_it_is_in_view():
    """On a small or enlarged screen the page may stand lower, with the card above what is seen. It was "Not now" for a
    month all the same, unseen. Mutation: counted as it is drawn."""
    got = page(r"""
let looks = null, watched = 0;
global.IntersectionObserver = window.IntersectionObserver = class {
    constructor(f) { looks = f; }
    observe(node) { watched += node === card ? 1 : 0; }
    disconnect() { looks = null; } };
const see = (ratio, tall = 0) => { if (looks) looks([{ intersectionRatio: ratio, intersectionRect: { height: tall },
    rootBounds: { height: 256 } }]); };
const puts = () => asked.filter((a) => a[0] === 'PUT').length;
const seen = {};
await shows(); see(0); see(0.4, 60); await pass(60000);
seen.unseen = [!card.hidden, puts()];
see(0.5, 70); await settle();
seen.seen = [puts(), watched, looks === null];
notNow.click(); await settle(); seen.at_once = puts();              // its first moment counts from here
await pass(700); notNow.click(); await settle(); seen.then = puts();
PasskeyOffer.reset(); authToken = 'two'; asked.length = 0;
await shows(); see(0.3, 128); await settle(); seen.large = puts();   // half the window, where the letters are that large
PasskeyOffer.reset(); authToken = 'three'; asked.length = 0;
await shows(); PasskeyOffer.reset(); see(1); await settle(); seen.ended = [puts(), looks === null];
out(seen);
""")
    assert got == {"unseen": [True, 0], "seen": [1, 1, True], "at_once": 1, "then": 2, "large": 1, "ended": [0, True]}


def test_a_screen_reader_is_told_once_that_it_came():
    """It takes no focus, so nothing else says that it is there. The words stand outside the card: a region that comes
    with its words in it is not read. They go with the card."""
    got = page(r"""
const before = told.textContent;
await signedIn(); const waiting_for = told.textContent;
await pass(3000); const there = told.textContent;
await pass(60000); const later = told.textContent;
notNow.click(); await settle();
out({ before, waiting_for, there, later, after: told.textContent });
""")
    assert got == {"before": "", "waiting_for": "", "there": "New at the top of the page: sign in with one touch next time.",
                   "later": "New at the top of the page: sign in with one touch next time.", "after": ""}
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    region = '<div id="passkey-offer-came" class="sr-only" role="status" aria-live="polite"></div>'
    assert html.index(region) < html.index('<div id="passkey-offer" ')


@pytest.mark.parametrize("kind", ["pointerdown", "keydown", "wheel"])
def test_it_does_not_come_under_a_hand_that_is_on_its_way(kind):
    """It would move the page, and on a phone one of its buttons would stand where the next press was aimed."""
    got = page(r"""
hand(KIND);                                              // before the sign-in: says nothing about this page
const seen = [await shows()];
hand(KIND); seen.push(!card.hidden);                     // on the screen it stays, whatever is pressed beside it
for (const [session, before] of [['two', 0], ['three', 1500]]) {
    PasskeyOffer.reset(); authToken = session; asked.length = 0;
    PasskeyOffer.afterSignIn();                          // the vault has not answered yet, or the card is waiting
    if (before) { await settle(); await pass(before); }
    hand(KIND); await settle(); await pass(120000);
    seen.push(!card.hidden, asked.some((a) => a[0] === 'PUT'));
}
PasskeyOffer.reset(); authToken = 'four';
seen.push(await shows());
out(seen);
""".replace("KIND", json.dumps(kind)))
    # Not told as shown either: it does not count, and the next sign-in asks again.
    assert got == [True, True, False, False, False, False, True]


def test_a_press_in_its_first_moment_was_meant_for_what_stood_there():
    got = page(r"""
const seen = [];
for (const [button, session] of [[setUp, 'two'], [notNow, 'three'], [never, 'four']]) {
    PasskeyOffer.reset(); authToken = session; used = false; asked.length = 0;
    await signedIn(); await pass(2000);
    button.click(); await pass(699); button.click(); await settle();
    const early = asked.length;
    await pass(1); button.click(); await settle();
    seen.push([early, asked.length > early]);
}
out(seen);
""")
    assert got == [[2, True]] * 3               # the offer, and that it is on the screen; then the press


def test_set_it_up_takes_the_ticket_and_says_what_to_press_next_time():
    got = page(r"""
await shows();
setUp.focus(); setUp.click();
const off = [setUp.disabled, notNow.disabled, never.disabled];
await settle();
out({ off, asked: asked.slice(2), created, toasts, marked, gone: card.hidden, on: !setUp.disabled,
      focus: document.activeElement.id, prompts });
""")
    assert got["off"] == [True, True, True] and got["on"] is True
    assert got["asked"] == [
        ["POST", "register/options", {"offer_ticket": "t-1"}],
        ["POST", "register/verify", {"challenge_id": "c-1", "credential": {"id": "made"}, "label": "Windows computer"}]]
    assert got["created"] == [{"publicKey": {"rp": 1}}] and got["prompts"] == []
    assert got["toasts"] == ['Next time press "Sign in with a passkey".']
    assert got["marked"] == "key-1" and got["gone"] is True and got["focus"] == "profile-btn"


def test_cancelled_in_the_browsers_window_it_is_begun_again_without_a_new_proof():
    got = page(r"""
made = [named('NotAllowedError'), { id: 'second' }];
await shows();
setUp.focus(); setUp.click(); await settle();
const first = { said: said.textContent, shown: !card.hidden, on: !setUp.disabled, focus: document.activeElement.id };
setUp.click(); await settle();
out({ first, begun: asked.filter((a) => a[1] === 'register/options').length, gone: card.hidden,
      verified: asked[asked.length - 1][2].credential.id });
""")
    assert got["first"] == {"said": "No passkey was made.", "shown": True, "on": True, "focus": "passkey-offer-set-up"}
    assert got["begun"] == 1 and got["gone"] is True and got["verified"] == "second"


def test_where_the_ticket_is_over_the_password_is_asked_for():
    got = page(r"""
answers['POST register/options'] = [new Error('Your current password is required to add a first passkey.'), STARTED];
password = 'pw';
await shows();
setUp.click(); await settle();
const right = { asked: asked.slice(2, 4).map((a) => a[2]), prompts, gone: card.hidden };
// Left at the question: the card stays, and nothing was made.
PasskeyOffer.reset(); used = false; authToken = 'two'; password = null; asked.length = 0; created.length = 0;
answers['POST register/options'] = new Error('Your current password is required to add a first passkey.');
await shows();
setUp.click(); await settle();
const left = { shown: !card.hidden, created, on: !setUp.disabled };
// Typed wrong: said, and asked for again by the next press only.
prompts.length = 0; password = 'wrong';
answers['POST register/options'] = new Error('Your current password is required and must be correct.');
setUp.click(); await settle();
out({ right, left, wrong: { said: said.textContent, prompts: prompts.length, shown: !card.hidden } });
""")
    assert got["right"]["asked"] == [{"offer_ticket": "t-1"}, {"offer_ticket": "t-1", "current_password": "pw"}]
    assert got["right"]["prompts"][0][1] == {"password": True} and got["right"]["gone"] is True
    assert got["left"] == {"shown": True, "created": [], "on": True}
    assert got["wrong"] == {"said": "Your current password is required and must be correct.", "prompts": 1, "shown": True}


def test_a_device_that_holds_one_already_and_a_refusal_are_said():
    got = page(r"""
made = [named('InvalidStateError')];
await shows();
setUp.click(); await settle();
const holds = { toasts: toasts.slice(), used, gone: card.hidden };
PasskeyOffer.reset(); used = false; authToken = 'two';
made = [{ id: 'made' }];
answers['POST register/verify'] = new Error('The browser\'s answer was not accepted. Try again.');
await shows();
setUp.click(); await settle();
const refused = { said: said.textContent, shown: !card.hidden, used, on: !setUp.disabled };
// The vault takes an answer once: the next press begins anew. One whose answer was lost may have been taken.
made = [{ id: 'again' }];
answers['POST register/verify'] = Object.assign(new Error('no'), { unanswered: true });
setUp.click(); await settle();
out({ holds, refused, begun: asked.filter((a) => a[1] === 'register/options').length, lost: said.textContent });
""")
    assert got["holds"] == {"toasts": ['why: InvalidStateError Next time press "Sign in with a passkey".'], "used": True,
                            "gone": True}
    assert got["begun"] == 3 and "may have been made: look for it under Your account" in got["lost"]
    assert got["refused"] == {"said": "The browser's answer was not accepted. Try again.", "shown": True, "used": False,
                              "on": True}


def test_not_now_and_dont_ask_again_are_told_to_the_vault_and_put_the_card_away():
    got = page(r"""
await shows();
notNow.focus(); notNow.click(); await settle();
const later = { sent: asked[asked.length - 1], gone: card.hidden, focus: document.activeElement.id };
authToken = 'two'; await shows();
never.click(); await settle();
await pass(60000);
out({ later, never: { sent: asked[asked.length - 1], gone: card.hidden }, toasts });
""")
    # The one that is for good says so, and where the same can be had.
    assert got["toasts"] == ["You will not be asked again. You can set one up any time under Your account, Passkeys."]
    assert got["later"] == {"sent": ["PUT", "offer", {"became": "later"}], "gone": True, "focus": "profile-btn"}
    assert got["never"] == {"sent": ["PUT", "offer", {"became": "never"}], "gone": True}


def test_nothing_of_it_reaches_whoever_signs_in_next_on_the_same_page():
    got = page(r"""
// Signed out before the vault answered, then while the browser's own window was open.
PasskeyOffer.afterSignIn(); PasskeyOffer.reset(); await pass(60000);
const early = !card.hidden;
let give; made = [new Promise((go) => { give = go; })];
authToken = 'two'; await shows();
setUp.click(); await settle();
PasskeyOffer.reset();
const cleared = [setUp.disabled, notNow.disabled, never.disabled, said.textContent];
authToken = 'three'; await signedIn();                  // the next person, before that window is closed
give({ id: 'late' }); await settle();
PasskeyOffer.reset();
// The vault's answer to the one before, after the next one's sign-in was asked for and refused.
let tell; answers['POST offer'] = [new Promise((go) => { tell = go; }), { offer: false }];
used = false; authToken = 'four'; PasskeyOffer.afterSignIn(); await settle();
PasskeyOffer.reset(); authToken = 'five'; PasskeyOffer.afterSignIn(); await settle();
tell(OFFER); await settle(); await pass(60000);
const late = !card.hidden;
PasskeyOffer.reset();
out({ cleared, early, card: late, used, toasts, verified: asked.some((a) => a[1] === 'register/verify'),
      on: !setUp.disabled, left: timers.length });
""")
    assert got.pop("cleared") == [False, False, False, ""]
    assert got == {"early": False, "card": False, "used": False, "toasts": [], "verified": False, "on": True, "left": 0}


def test_the_encryption_keys_line_gives_way_for_the_rest_of_the_sign_in():
    """static/js/key-reminder.js: once the card was shown, the line stays away, also after the page is loaded again,
    and comes at the next sign-in. A browser that keeps nothing leaves it away on this page."""
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = r"""
const dom = require('./tests/js/mini_dom.js');
const { document } = dom.install();
document.documentElement.style.setProperty = () => {};
const line = document.createElement('div'); line.id = 'key-line'; line.hidden = true; document.body.appendChild(line);
window.addEventListener = () => {};
global.SideMenu = { above: (name, change) => change() };                  // nobody's pointer is on the side menu
let kept = {}, broken = false;
const storage = { getItem: (k) => { if (broken) throw new Error('none'); return k in kept ? kept[k] : null; },
    setItem: (k, v) => { if (broken) throw new Error('none'); kept[k] = v; }, removeItem: (k) => { delete kept[k]; } };
Object.defineProperty(global, 'localStorage', { value: storage, configurable: true });
let authToken = 'one';
const _tokenClaims = (t) => ({ sign_in_id: t });
const load = () => { new Function('window', 'document', 'localStorage', '_tokenClaims', 'signedIn',
    SOURCE.replace(/authToken/g, 'signedIn()'))(window, document, storage, _tokenClaims, () => authToken); };
const seen = [], look = () => seen.push(!line.hidden);
load(); window.KeyReminder.update('missing'); look();
window.KeyReminder.giveWay(); look();
window.KeyReminder.update('missing'); look();
load(); window.KeyReminder.update('missing'); look();                       // loaded again
window.KeyReminder.reset(); authToken = 'two'; window.KeyReminder.update('missing'); look();
broken = true; window.KeyReminder.giveWay(); window.KeyReminder.update('missing'); look();
console.log(JSON.stringify(seen));
"""
    source = (ROOT / "static" / "js" / "key-reminder.js").read_text(encoding="utf-8")
    done = subprocess.run([node, "-"], input="const SOURCE = " + json.dumps(source) + ";\n" + script, capture_output=True,
                          text=True, encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    assert json.loads(done.stdout.strip().splitlines()[-1]) == [True, False, False, False, True, False]


def test_the_page_starts_and_ends_it_with_the_session():
    js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert js.count("window.PasskeyOffer?.afterSignIn();") == 2 and js.count("window.PasskeyOffer?.reset();") == 1
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    # Before the encryption key's line: the style sheet hides that one while the card shows, never both.
    assert html.index('id="passkey-offer"') < html.index('id="key-line"')
    css = (ROOT / "static" / "css" / "passkey-offer.css").read_text(encoding="utf-8")
    assert ".passkey-offer:not([hidden]) ~ .key-line { display: none; }" in css
    assert ".notice-banners:not(:empty) ~ .passkey-offer { display: none; }" in css
    # What it says of whose device this is, and what a screen reader is told of a refusal.
    card = html[html.index('id="passkey-offer"'):html.index('id="key-line"')]
    assert "Only on your own computer or phone." in card
    assert re.search(r'<p [^>]*id="passkey-offer-said" role="status">', card)
    # The chat fills the window and is told how much of it the card takes.
    line = (ROOT / "static" / "js" / "key-reminder.js").read_text(encoding="utf-8")
    assert "['key-line', 'passkey-offer'].forEach((id) => { if ($(id)) sizes.observe($(id)); });" in line


MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"


@pytest.mark.parametrize("agent, fingers, name", [
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64)", 10, "Windows computer"), (MAC, 0, "Mac"), (MAC, 5, "iPad"),
    ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)", 5, "iPhone"),
    ("Mozilla/5.0 (iPad; CPU OS 12_0 like Mac OS X)", 5, "iPad"),
    ("Mozilla/5.0 (Linux; Android 15; Pixel 9)", 5, "Android device"),
    ("Mozilla/5.0 (X11; CrOS x86_64 15000.0.0)", 0, "Chromebook"),
    ("Mozilla/5.0 (X11; Linux x86_64)", 0, "Linux computer"), ("something else", 0, None)])
def test_the_name_says_the_kind_of_device_as_it_reads_on_any_other(agent, fingers, name):
    got = page(f"navigator.userAgent = {json.dumps(agent)}; navigator.maxTouchPoints = {fingers};" + r"""
await shows(); setUp.click(); await settle();
out(asked[asked.length - 1][2].label);
""")
    assert got == name


def test_the_same_from_your_account_with_the_password():
    """For whoever put the card away: the same kind of passkey, on this device, after the password typed again."""
    got = page(r"""
const can = [await PasskeyOffer.canSetUpHere()];
used = true; can.push(await PasskeyOffer.canSetUpHere());
used = false; checks = false; can.push(await PasskeyOffer.canSetUpHere());
checks = true;
await PasskeyOffer.setUpHere();                                      // left at the question
const left = asked.length;
password = 'pw'; await PasskeyOffer.setUpHere();
const done = { asked: asked.slice(), toasts: toasts.slice(), marked, created: created.length };
asked.length = 0; toasts.length = 0; made = [named('NotAllowedError')];
await PasskeyOffer.setUpHere();
answers['POST register/options'] = new Error('Your current password is required and must be correct.');
await PasskeyOffer.setUpHere();
const refused = toasts.slice();
// Signed out while the browser's window was open: nothing of it is kept or said to the next person.
let give; made = [new Promise((go) => { give = go; })];
answers['POST register/options'] = STARTED; asked.length = 0; toasts.length = 0; used = false;
const late = PasskeyOffer.setUpHere(); await settle();
PasskeyOffer.reset(); give({ id: 'late' }); await late;
out({ can, left, done, refused, late: [asked.map((a) => a[1]), toasts, used] });
""")
    assert got["can"] == [True, False, False] and got["left"] == 0
    assert got["done"]["asked"] == [
        ["POST", "register/options", {"current_password": "pw", "asked_after_password": False, "this_device": True}],
        ["POST", "register/verify", {"challenge_id": "c-1", "credential": {"id": "made"}, "label": "Windows computer"}]]
    assert got["done"]["toasts"] == ['Next time press "Sign in with a passkey".']
    assert got["done"]["marked"] == "key-1" and got["done"]["created"] == 1
    assert got["refused"] == ["error: No passkey was made.",
                              "error: Your current password is required and must be correct."]
    assert got["late"] == [["register/options"], [], False]
