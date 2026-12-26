"""What a failed passkey ceremony shows (static/js/passkeys.js, cancelled and failureText).

The person cancelling, the browser's own timeout and a ceremony the page aborted show nothing. A browser that refuses
passkeys on a page whose certificate it does not trust (Chrome and Edge do, on a self-signed certificate that was
clicked through) reports that as a NotAllowedError too, naming the certificate. Taken as a cancel, adding a passkey,
setting one up at the sign-in, signing in with one and confirming it is you with one did nothing at all, and nothing
said why. Every caller shows failureText for what is not a cancel.

Nor is it a cancel where the vault answered so late that the press was over, and the browser refuses at once: the page
asks for another press, and keeps the vault's answer for it.

passkeys.js runs in Node, with the browser's DOMException.
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
PASSKEYS_JS = ROOT / "static" / "js" / "passkeys.js"
APP_JS = ROOT / "static" / "js" / "app.js"

CERTIFICATE = ("Passkeys need this vault's certificate to be trusted by this browser. Ask whoever runs the vault for a "
               "certificate your browser trusts.")


# What passkeys.js needs of a page: its events, a clock the test moves, and the browser's window for a passkey, which
# answers with `browser` after `takes` milliseconds.
A_PAGE = r"""
const heard = {};
global.addEventListener = (kind, listener) => { heard[kind] = listener; };
const press = (kind = 'click', isTrusted = true) => heard[kind]({ isTrusted });
let clock = 50000, takes = 100, browser = null;
performance.now = () => clock;
Date.now = () => 1700000000000 + clock;
const opened = async (request) => {
    clock += takes;
    if (browser instanceof Error || browser instanceof DOMException) throw browser;
    return browser;
};
const credentials = { create: opened, get: opened };
Object.defineProperty(global, 'navigator', { value: { credentials }, configurable: true });
const NO = () => new DOMException('The operation is not allowed at this time.', 'NotAllowedError');
"""


def passkeys_node(scenario: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    script = ("global.window = global;\n" + A_PAGE + PASSKEYS_JS.read_text(encoding="utf-8")
              + "\nconst out = (value) => console.log(JSON.stringify(value));\n"
              + "\n(async () => {\n" + scenario + "\n})().catch((e) => { console.error(e); process.exit(1); });\n")
    done = subprocess.run([node, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_a_ceremony_refused_for_the_certificate_is_no_cancel_and_says_why():
    got = passkeys_node(r"""
const errors = {
    certificate: new DOMException('WebAuthn is not supported on sites with TLS certificate errors.', 'NotAllowedError'),
    certificate_worded_otherwise: new DOMException('The page has a Certificate error.', 'NotAllowedError'),
    cancelled: new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError'),
    no_words: new DOMException('', 'NotAllowedError'),
    aborted: new DOMException('signal is aborted without reason', 'AbortError'),
    other: new DOMException('Something else.', 'UnknownError'),
};
const seen = {};
for (const [name, error] of Object.entries(errors)) {
    seen[name] = { cancelled: Passkeys.cancelled(error), text: Passkeys.failureText(error) };
}
seen.nothing = { cancelled: Passkeys.cancelled(null), text: Passkeys.failureText(null) };
out(seen);
""")
    for name in ("certificate", "certificate_worded_otherwise"):
        assert got[name] == {"cancelled": False, "text": CERTIFICATE}, got[name]
    for name in ("cancelled", "no_words", "aborted"):
        assert got[name]["cancelled"] is True, got[name]
        assert got[name]["text"] != CERTIFICATE, got[name]
    assert got["other"] == {"cancelled": False, "text": "The passkey did not work. Try again."}
    assert got["nothing"] == {"cancelled": False, "text": "The passkey did not work. Try again."}


def test_every_caller_shows_the_sentence_for_what_is_not_a_cancel():
    """Adding a passkey, setting one up at the sign-in, the second factor and a step-up with a passkey, and the
    sign-in with a passkey: each shows failureText where cancelled says no."""
    js = APP_JS.read_text(encoding="utf-8")
    calls = [m.start() for m in re.finditer(r"Passkeys\.cancelled\(", js)]
    assert len(calls) >= 5, calls
    for at in calls:
        nearby = js[at:at + 200]
        assert "Passkeys.failureText(" in nearby, nearby


# ------------------------------------------------------------------ a press that was over when the vault answered

TRIES = r"""
const JSON_OPTIONS = { publicKey: { challenge: 'AAAA', user: { id: 'AAAA' } } };
const ANSWER = { challenge_id: 'c-1', options: JSON_OPTIONS, expires_in: 300 };
// One ceremony: `after` milliseconds since the press, refused with `error` after `within`.
const tried = async (kind, after, within, error, more = {}) => {
    press(); clock += after; takes = within; browser = error;
    try { await Passkeys[kind](JSON_OPTIONS, { keep: { place: 'here', answer: ANSWER }, ...more }); return 'no error'; }
    catch (e) { return { said: Passkeys.cancelled(e) ? '' : Passkeys.failureText(e), kept: Passkeys.kept('here') }; }
};
"""


def test_a_refusal_at_once_for_a_press_that_was_over_asks_for_another_and_keeps_the_answer():
    got = passkeys_node(TRIES + r"""
out({ make: await tried('create', 1300, 100, NO()), use: await tried('get', 1300, 100, NO()) });
""")
    options = {"publicKey": {"challenge": "AAAA", "user": {"id": "AAAA"}}}
    kept = {"challenge_id": "c-1", "options": options, "expires_in": 270}
    assert got["make"] == {"said": "Press again to make your passkey.", "kept": kept}
    assert got["use"] == {"said": "Press again to use your passkey.", "kept": kept}


@pytest.mark.parametrize("why,kind,after,within,error,more,said", [
    ("the press was a moment ago", "create", 900, 100, "NO()", "{}", ""),
    ("a person looked at the window first", "create", 1300, 900, "NO()", "{}", ""),
    ("the page stopped it", "get", 1300, 100, "new DOMException('x', 'AbortError')", "{}", ""),
    ("the offer on the username field", "get", 1300, 100, "NO()", "{ conditional: true }", ""),
    ("the certificate", "get", 1300, 100, "new DOMException('TLS certificate errors', 'NotAllowedError')", "{}",
     CERTIFICATE),
    ("the device holds one", "create", 1300, 100, "new DOMException('x', 'InvalidStateError')", "{}",
     "This device already holds a passkey for your account."),
])
def test_every_other_refusal_is_what_it_was(why, kind, after, within, error, more, said):
    got = passkeys_node(TRIES + f"out(await tried('{kind}', {after}, {within}, {error}, {more}));")
    assert got == {"said": said, "kept": None}, why


def test_the_kept_answer_is_for_one_press_at_its_own_place_while_the_vault_takes_it():
    got = passkeys_node(TRIES + r"""
const seen = {}, keep = { place: 'here', answer: ANSWER };
const late = async () => { press(); clock += 1300; takes = 100; browser = NO();
    await Passkeys.get(JSON_OPTIONS, { keep }).catch(() => {}); };
await late(); clock += 60000; seen.a_minute_later = Passkeys.kept('here').expires_in;
seen.twice = Passkeys.kept('here');
await late(); seen.elsewhere = Passkeys.kept('there'); seen.after_that = Passkeys.kept('here');
await late(); clock += 269000; seen.just_in_time = !!Passkeys.kept('here');
await late(); clock += 270000; seen.too_late = Passkeys.kept('here');
out(seen);
""")
    assert got == {"a_minute_later": 210, "twice": None, "elsewhere": None, "after_that": None, "just_in_time": True,
                   "too_late": None}


def test_only_a_press_of_a_person_counts():
    """A page's own click() gives a browser no leave to open its window; a key does."""
    got = passkeys_node(TRIES + r"""
const last = async (then) => { press(); clock += 1300; then(); takes = 100; browser = NO();
    return Passkeys.get(JSON_OPTIONS).catch((e) => Passkeys.cancelled(e)); };
out({ nothing: await last(() => {}), by_script: await last(() => press('click', false)),
      a_key: await last(() => press('keydown')) });
""")
    assert got == {"nothing": False, "by_script": False, "a_key": True}
