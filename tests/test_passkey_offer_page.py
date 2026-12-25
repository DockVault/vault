"""The card that offers a passkey after a sign-in (static/js/passkey-offer.js): when it asks the vault, when it shows
itself, and what each of its buttons does. The page's own script runs in Node on the small document of
tests/js/mini_dom.js, against a stand-in for the server and for the browser's passkey calls, on a clock the test moves.
The browser's own part is in tests/test_ui_passkey_offer.py. Offline."""
import json
import os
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
const real = setTimeout;
global.setTimeout = (fn, ms) => { const t = { fn, at: now + (ms || 0) }; timers.push(t); return t; };
global.clearTimeout = (t) => { timers = timers.filter((x) => x !== t); };
const settle = async () => { for (let i = 0; i < 12; i++) await new Promise((go) => real(go, 0)); };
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
const setUp = make('button', 'passkey-offer-set-up', card);
const notNow = make('button', 'passkey-offer-not-now', card);
const never = make('button', 'passkey-offer-never', card);
document.hidden = false;
let blocked = false, tour = false;
// What is in the card's way is asked with a selector; the browser test has the real things.
const found = document.querySelector.bind(document);
document.querySelector = (selector) => (selector.startsWith('.modal.active') ? (blocked ? card : null) : found(selector));
window.WelcomeTour = { isOpen: () => tour };
global.location = window.location = { origin: 'https://vault.example.test' };
Object.defineProperty(global, 'navigator', { value: { userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' }, configurable: true });
let authToken = 'one';
const CLAIMS = { one: {}, two: {}, old: { auth_time: now / 1000 - 3600 }, temporary: { is_temporary: true }, bare: { sign_in_id: null } };
const _tokenClaims = (t) => (t ? Object.assign({ auth_time: now / 1000 - 1, sign_in_id: t }, CLAIMS[t]) : null);
let used = false, checks = true;
const _passkeyUsedHere = () => used;
const _markPasskeyUsedHere = () => { used = true; };
window.PublicKeyCredential = { isUserVerifyingPlatformAuthenticatorAvailable: async () => checks };
let made = [{ id: 'made' }];
const created = [];
window.Passkeys = global.Passkeys = { supported: () => true,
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
const showPrompt = async (message, title, options) => { prompts.push([message, options]); return password; };
const OFFER = { offer: true, ticket: 't-1', origin: 'https://vault.example.test' };
const STARTED = { challenge_id: 'c-1', options: { publicKey: { rp: 1 } }, expires_in: 300 };
answers['POST offer'] = OFFER;
answers['POST register/options'] = STARTED;
const out = (value) => console.log(JSON.stringify(value));
const signedIn = async () => { PasskeyOffer.afterSignIn(); await settle(); };
const shows = async () => { await signedIn(); await pass(2500); return !card.hidden; };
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
await pass(2500);
const then = !card.hidden;
await pass(60000);
out({ at_once, then, asked, focus: document.activeElement === document.body });
""")
    assert got["at_once"] is False and got["then"] is True and got["focus"] is True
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
blocked = true;
const seen = [await shows()];
blocked = false; tour = true; await pass(1500);
seen.push(!card.hidden);
tour = false; document.hidden = true; await pass(1500);
seen.push(!card.hidden);
document.hidden = false; await pass(1500);
seen.push(!card.hidden);
PasskeyOffer.reset(); blocked = true; authToken = 'two';
await shows(); await pass(30 * 60 * 1000); blocked = false; await pass(60000);
seen.push(!card.hidden);
out({ seen, left: timers.length });
""")
    assert got["seen"] == [False, False, False, True, False] and got["left"] == 0


def test_set_it_up_takes_the_ticket_and_says_what_to_press_next_time():
    got = page(r"""
await shows();
setUp.focus(); setUp.click();
const off = [setUp.disabled, notNow.disabled, never.disabled];
await settle();
out({ off, asked: asked.slice(2), created, toasts, used, gone: card.hidden, on: !setUp.disabled,
      focus: document.activeElement.id, prompts });
""")
    assert got["off"] == [True, True, True] and got["on"] is True
    assert got["asked"] == [
        ["POST", "register/options", {"offer_ticket": "t-1"}],
        ["POST", "register/verify", {"challenge_id": "c-1", "credential": {"id": "made"}, "label": "This Windows computer"}]]
    assert got["created"] == [{"publicKey": {"rp": 1}}] and got["prompts"] == []
    assert got["toasts"] == ['Next time press "Sign in with a passkey" on the sign-in page.']
    assert got["used"] is True and got["gone"] is True and got["focus"] == "profile-btn"


def test_cancelled_in_the_browsers_window_it_is_begun_again_without_a_new_proof():
    got = page(r"""
made = [named('NotAllowedError'), { id: 'second' }];
await shows();
setUp.click(); await settle();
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
out({ right, left: { shown: !card.hidden, created, on: !setUp.disabled } });
""")
    assert got["right"]["asked"] == [{"offer_ticket": "t-1"}, {"offer_ticket": "t-1", "current_password": "pw"}]
    assert got["right"]["prompts"][0][1] == {"password": True} and got["right"]["gone"] is True
    assert got["left"] == {"shown": True, "created": [], "on": True}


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
out({ holds, refused: { said: said.textContent, shown: !card.hidden, used, on: !setUp.disabled } });
""")
    assert got["holds"] == {"toasts": ["why: InvalidStateError"], "used": True, "gone": True}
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
out({ later, never: { sent: asked[asked.length - 1], gone: card.hidden } });
""")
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
authToken = 'three'; await signedIn();                  // the next person, before that window is closed
give({ id: 'late' }); await settle();
PasskeyOffer.reset();
out({ early, card: !card.hidden, used, toasts, verified: asked.some((a) => a[1] === 'register/verify'),
      on: !setUp.disabled, left: timers.length });
""")
    assert got == {"early": False, "card": False, "used": False, "toasts": [], "verified": False, "on": True, "left": 0}


def test_the_page_starts_and_ends_it_with_the_session():
    js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert js.count("window.PasskeyOffer?.afterSignIn();") == 2 and js.count("window.PasskeyOffer?.reset();") == 1
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    # Before the encryption key's line: the style sheet hides that one while the card shows, never both.
    assert html.index('id="passkey-offer"') < html.index('id="key-line"')
    css = (ROOT / "static" / "css" / "passkey-offer.css").read_text(encoding="utf-8")
    assert ".passkey-offer:not([hidden]) ~ .key-line { display: none; }" in css
