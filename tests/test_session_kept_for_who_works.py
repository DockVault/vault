"""Whoever works in the vault is not asked whether they are still there, offline.

The shipped pages' own code in Node (tests/js/signed_in_tabs.js: static/js/live.js, static/js/session-watch.js,
static/js/kept-text.js and the sign-out channel of static/js/app.js), one run for each tab, over a browser and a
server that are stand-ins, on one clock that only the test moves:

  * a day of work brings no question: the session is renewed a minute before it ends, by one tab for all;
  * a page left alone asks as always, and ends after the minute; so does one that only looks used: the server asked
    every few seconds, the page put in front, a script's own events, a pointer that lies still, a sound;
  * work in one tab counts for the others of the same sign-in, and for no other person's; a tab that stops answering
    does not;
  * two tabs that are both worked in renew once, with and without the browser's locks;
  * the sign-in's limit stays: some minutes before it a line says when the sign-in ends, in every tab; the last token
    is not renewed again and again, and no dialog offers what the server would refuse;
  * after a question for more proof that was not answered, the page asks;
  * what was being written as the session ended stands once more on the page that ended, and nothing named like a
    secret does; nothing of it stays when nobody was there.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]


def _node(body: str) -> dict:
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run(
        [node, "-"], capture_output=True, text=True, encoding="utf-8", timeout=120, cwd=str(ROOT),
        env=dict(os.environ, TZ="UTC"),
        input="const { MIN, SECOND, LIMIT, START, browser, server, pass, settled, claimsOf, now, out } ="
              " require('./tests/js/signed_in_tabs.js');\n"
              "(async () => {" + body + "})().catch((e) => { console.error(e && e.stack || e); process.exit(1); });")
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


# ------------------------------------------------------------------------------------------- one tab

@pytest.mark.parametrize("kind", ["keydown", "pointerdown", "wheel", "click", "input"])
def test_a_morning_of_work_brings_no_question(kind):
    got = _node(f"""
const vault = server();
const b = browser(vault);
const t = b.tab('one', {{ token: vault.token(START / 1000), front: true }});
await b.pass(4 * 60 * MIN, t, '{kind}');
out({{ dialogs: t.dialogs, notices: t.notices, signedOut: t.signedOut, renewals: vault.renewals,
      lives: vault.live.has(t.token()), stored: b.store.get('authToken') === t.token(),
      asked: vault.extends().length }});
""")
    assert got == {"dialogs": 0, "notices": [], "signedOut": [], "renewals": 8, "lives": True, "stored": True,
                   "asked": 8}


def test_a_page_nobody_uses_asks_as_always_and_ends_after_the_minute():
    got = _node("""
const vault = server();
const b = browser(vault);
const t = b.tab('one', { token: vault.token(START / 1000), front: true });
await b.pass(25 * MIN, t);             // the last key 25 minutes in, five before the end
await b.pass(4 * MIN - 5 * SECOND);
const before = t.dialog();
await b.pass(20 * SECOND);
const asks = t.dialog();
await b.pass(2 * MIN);
out({ before, asks, renewals: vault.renewals, dialogs: t.dialogs, signedOut: t.signedOut.map((s) => s.reason) });
""")
    assert got["before"] is False and got["asks"] is True and got["dialogs"] == 1
    assert got["renewals"] == 0, "nobody was there: nothing is renewed"
    assert got["signedOut"] == ["Your session ended because nobody chose to stay signed in. Sign in again."]


@pytest.mark.parametrize("minutes, last_key, kept", [(2, 45, False), (2, 15, True), (5, 130, False), (5, 60, True)])
def test_a_short_session_counts_a_hand_for_less_long(minutes, last_key, kept):
    """A session of two minutes whose person signed in and left is not renewed for the sign-in's own keys: a hand
    counts for a third of the session's time, three minutes at most."""
    got = _node(f"""
const vault = server({{ timeout: {minutes} * MIN }});
const b = browser(vault);
const t = b.tab('one', {{ token: vault.token(START / 1000), front: true }});
t.on('keydown');
await b.pass(({minutes} - 1) * MIN - {last_key} * SECOND);
t.on('keydown');
await b.pass({last_key} * SECOND + 2 * SECOND);
out({{ asks: t.dialog(), renewals: vault.renewals }});
""")
    assert got == {"asks": not kept, "renewals": int(kept)}


LOOKS_USED = {
    "asked the server every five seconds": "t.ctx.fetch('/users/me');",
    "put in front by the system": "t.on('focus'); t.on('visibilitychange');",
    "a script's own events": "['keydown', 'input', 'click', 'wheel', 'pointerdown'].forEach((k) => t.on(k, { isTrusted: false }));",
    "the page moving under a pointer that lies still": "t.on('pointermove', { screenX: 10, screenY: 20 });",
    "a call that ended": "t.ctx.Live.inCall('call-1', true, false); t.ctx.Live.inCall('call-1', false, false);",
}


@pytest.mark.parametrize("name", LOOKS_USED)
def test_what_only_looks_like_use_keeps_nobody_signed_in(name):
    got = _node(f"""
const vault = server();
const b = browser(vault);
const t = b.tab('one', {{ token: vault.token(START / 1000), front: true }});
t.on('keydown');
while (now() < START + 29 * MIN + 10 * SECOND) {{ {LOOKS_USED[name]} await b.pass(5 * SECOND); }}
const asks = t.dialog();
await b.pass(2 * MIN);
out({{ asks, renewals: vault.renewals, signedOut: t.signedOut.length }});
""")
    assert got == {"asks": True, "renewals": 0, "signedOut": 1}, name


@pytest.mark.parametrize("where", ["t.front = false;", "t.front = t.shown = false;"])
def test_a_page_without_the_keys_is_not_worked_in(where):
    """Somebody pressed a key here a minute ago and is in another window now: asked, as before."""
    got = _node(f"""
const vault = server();
const b = browser(vault);
const t = b.tab('one', {{ token: vault.token(START / 1000), front: true }});
await b.pass(28 * MIN, t);
{where}
await b.pass(MIN + 10 * SECOND);
out({{ asks: t.dialog(), renewals: vault.renewals }});
""")
    assert got == {"asks": True, "renewals": 0}


def test_the_dialog_that_opened_is_answered_by_the_person_alone():
    """The question once asked stays until somebody chooses: a key pressed under it is no answer."""
    got = _node("""
const vault = server();
const b = browser(vault);
const t = b.tab('one', { token: vault.token(START / 1000), front: true });
await b.pass(29 * MIN + 5 * SECOND);
const asks = t.dialog();
await b.pass(20 * SECOND, t);
const still = t.dialog();
t.press('session-stay');
await b.pass(5 * SECOND);
out({ asks, still, after: t.dialog(), renewals: vault.renewals });
""")
    assert got == {"asks": True, "still": True, "after": False, "renewals": 1}


# --------------------------------------------------------------------------------------- several tabs

@pytest.mark.parametrize("options", ["{}", "{ withLocks: false }"])
def test_work_in_one_tab_counts_for_the_others_and_one_of_them_renews(options):
    got = _node(f"""
const vault = server();
const b = browser(vault, {options});
const one = b.tab('one', {{ token: vault.token(START / 1000), front: true }});
const two = b.tab('two');
const three = b.tab('three');
await b.pass(3 * 60 * MIN, one);
out({{ dialogs: b.tabs.map((t) => t.dialogs), signedOut: b.tabs.map((t) => t.signedOut.length),
      renewals: vault.renewals, asked: vault.extends().length,
      same: b.tabs.every((t) => t.token() === one.token()), lives: vault.live.has(one.token()),
      by: [...new Set(vault.extends().map((a) => a.tab))] }});
""")
    assert got == {"dialogs": [0, 0, 0], "signedOut": [0, 0, 0], "renewals": 6, "asked": 6, "same": True,
                   "lives": True, "by": ["one"]}


def test_two_tabs_worked_in_do_not_renew_against_each_other():
    """Both have a hand at the same moment (two windows side by side): one renews, the other takes its token."""
    got = _node("""
const vault = server({ takes: 900 });
const b = browser(vault);
const one = b.tab('one', { token: vault.token(START / 1000), front: true });
const two = b.tab('two', { front: true });
await b.pass(28 * MIN, one);
one.on('keydown'); two.on('keydown');
await b.pass(3 * MIN);
out({ renewals: vault.renewals, asked: vault.extends().length, same: one.token() === two.token(),
      lives: vault.live.has(one.token()), signedOut: [one.signedOut.length, two.signedOut.length],
      dialogs: [one.dialogs, two.dialogs] });
""")
    assert got == {"renewals": 1, "asked": 1, "same": True, "lives": True, "signedOut": [0, 0], "dialogs": [0, 0]}


def test_a_tab_that_goes_quiet_leaves_the_question_to_the_others():
    """The tab somebody worked in is closed at the last minute: the other one asks, and the session ends."""
    got = _node("""
const vault = server();
const b = browser(vault);
const one = b.tab('one', { token: vault.token(START / 1000), front: true });
const two = b.tab('two');
await b.pass(28 * MIN + 50 * SECOND, one);
one.close();
two.toFront();
await b.pass(30 * SECOND);
const asks = two.dialog();
await b.pass(2 * MIN);
out({ asks, renewals: vault.renewals, signedOut: two.signedOut.length });
""")
    assert got == {"asks": True, "renewals": 0, "signedOut": 1}


def test_another_sign_in_of_the_browser_does_not_count():
    """A tab left on a session of its own (another sign-in, in the same browser) answers for itself alone."""
    got = _node("""
const vault = server();
const b = browser(vault);
const one = b.tab('one', { token: vault.token(START / 1000), front: true });
await b.pass(10 * SECOND);
const other = b.tab('other', { token: vault.token(START / 1000 - 3600) });
b.store.set('authToken', one.token());
await b.pass(29 * MIN + 5 * SECOND, one);
out({ one: one.dialogs, other: other.dialogs });
""")
    assert got["one"] == 0 and got["other"] == 1


# ---------------------------------------------------------------------------- the limit of one sign-in

def test_the_limit_is_told_in_time_in_every_tab_and_nothing_offers_more():
    """A sign-in of two hours, worked in all the time: told ten minutes before, no dialog, no renewal the server
    would answer with the same end, and the end where the server says."""
    got = _node("""
const vault = server({ limit: 120 * MIN });
const b = browser(vault);
const one = b.tab('one', { token: vault.token(START / 1000), front: true });
const two = b.tab('two');
await b.pass(120 * MIN + 30 * SECOND, one);
const at = (n) => Math.round((n.at) / MIN);
out({ one: one.notices.map((n) => [at(n), n.text]), two: two.notices.map((n) => [at(n), n.text]),
      dialogs: [one.dialogs, two.dialogs], renewals: vault.renewals,
      extends: vault.extends().length,
      ended: b.tabs.map((t) => t.signedOut.map((s) => [Math.round(s.at / SECOND), s.reason])) });
""")
    limit = "You have been signed in for as long as this vault allows at a stretch; sign in again."
    # The page's count is a second or two short of the server's, so the minute it names is the one before.
    for told in (got["one"], got["two"]):
        assert [at for at, _ in told] == [110, 119]
        first, last = [re.sub(r"\b\d\d:59( [AP]M)?", "HH:MM", text) for _, text in told]
        assert first == ("Your sign-in ends at HH:MM and cannot be kept going longer. Save what you are writing before"
                         " then, and sign in again.")
        assert last == f"Your sign-in ends at HH:MM: {limit}"
    assert got["dialogs"] == [0, 0]
    assert got["renewals"] == got["extends"] == 4, "each renewal gave more time, and none was asked for in vain"
    for ends in got["ended"]:
        assert len(ends) == 1 and ends[0][1] == limit and 7198 <= ends[0][0] <= 7205


def test_nobody_there_at_the_limit_sees_the_end_and_no_dialog():
    got = _node("""
const vault = server({ limit: 30 * MIN });
const b = browser(vault);
const t = b.tab('one', { token: vault.token(START / 1000), front: true });
await b.pass(31 * MIN);
out({ dialogs: t.dialogs, notices: t.notices.length, asked: vault.asked.map((a) => a.what),
      reasons: t.signedOut.map((s) => s.reason) });
""")
    assert got["dialogs"] == 0 and got["notices"] == 2
    assert "auth/session/extend" not in got["asked"], "it would be refused"
    assert got["reasons"] == ["You have been signed in for as long as this vault allows at a stretch; sign in again."]


def test_a_token_that_does_not_say_its_limit_is_renewed_as_before():
    """A session begun before the update: no line ahead of time, and the server's own refusal ends it."""
    got = _node("""
const vault = server({ limit: 65 * MIN, says: false });
const b = browser(vault);
const t = b.tab('one', { token: vault.token(START / 1000), front: true });
await b.pass(40 * MIN, t);
const middle = { renewals: vault.renewals, notices: t.notices.length };
vault.refuse = { status: 403, detail: LIMIT };
await b.pass(25 * MIN, t);
out({ middle, notices: t.notices.map((n) => n.text), dialogs: t.dialogs, reasons: t.signedOut.map((s) => s.reason) });
""")
    assert got["middle"] == {"renewals": 1, "notices": 0}
    limit = "You have been signed in for as long as this vault allows at a stretch; sign in again."
    assert got["dialogs"] == 0 and got["reasons"] == [limit]
    assert len(got["notices"]) == 1 and got["notices"][0].endswith(limit), "the work carries on until the end, told why"


def test_a_refusal_of_the_account_itself_ends_the_work_at_once():
    got = _node("""
const vault = server();
const b = browser(vault);
const t = b.tab('one', { token: vault.token(START / 1000), front: true });
vault.refuse = { status: 403, detail: 'User account is inactive' };
await b.pass(29 * MIN + 10 * SECOND, t);
out({ reasons: t.signedOut.map((s) => s.reason), notices: t.notices.length });
""")
    assert got == {"reasons": ["User account is inactive"], "notices": 0}


def test_a_vault_that_does_not_answer_is_asked_again_and_then_the_person():
    got = _node("""
const vault = server();
const b = browser(vault);
const t = b.tab('one', { token: vault.token(START / 1000), front: true });
await b.pass(28 * MIN + 55 * SECOND, t);
vault.down = true;
await b.pass(50 * SECOND, t);
const asked = vault.extends().length;
const dialog = t.dialog();
vault.down = false;
t.press('session-stay');
await b.pass(5 * SECOND);
out({ asked, dialog, renewals: vault.renewals, signedOut: t.signedOut.length, after: t.dialog() });
""")
    assert got == {"asked": 3, "dialog": True, "renewals": 1, "signedOut": 0, "after": False}


# ------------------------------------------------------------------------- more proof asked for, and not given

@pytest.mark.parametrize("asked_in", ["one", "two"])
def test_after_a_proof_that_was_not_given_the_page_asks(asked_in):
    got = _node(f"""
const vault = server();
const b = browser(vault);
const one = b.tab('one', {{ token: vault.token(START / 1000), front: true }});
const two = b.tab('two');
await b.pass(20 * MIN, one);
{asked_in}.ctx.SessionWatch.proofAsked();
await b.pass(9 * MIN + 10 * SECOND, one);
const asks = one.dialog();
one.press('session-stay');
await b.pass(5 * SECOND, one);
const stayed = vault.renewals;
await b.pass(35 * MIN, one);
out({{ asks, stayed, dialogs: one.dialogs, renewals: vault.renewals }});
""")
    assert got["asks"] is True and got["stayed"] == 1
    assert got["dialogs"] == 1 and got["renewals"] == 2, "the press answered it: the next one is quiet again"


def test_a_proof_that_was_given_asks_nothing():
    got = _node("""
const vault = server();
const b = browser(vault);
const one = b.tab('one', { token: vault.token(START / 1000), front: true });
const two = b.tab('two');
two.ctx.SessionWatch.proofAsked();
await b.pass(MIN, one);
two.ctx.SessionWatch.proofGiven();
await b.pass(30 * MIN, one);
out({ dialogs: one.dialogs, renewals: vault.renewals });
""")
    assert got == {"dialogs": 0, "renewals": 1}


def test_the_step_up_dialog_says_when_it_asks_and_when_it_was_answered():
    app = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    settle = app[app.index("function _stepUpSettle(receipt) {"):]
    settle = settle[:settle.index("\n}\n")]
    asked = app[app.index("async function requestStepUpReceipt("):]
    asked = asked[:asked.index("\n}\n")]
    assert "if (receipt && window.SessionWatch) SessionWatch.proofGiven();" in settle
    assert asked.index("SessionWatch.proofAsked();") < asked.index("return new Promise(")


# ------------------------------------------------------------------ what was being written as the session ended

FIELDS = """
const field = (tab, tag, id, value, more) => {
    const node = tab.doc.createElement(tag);
    node.id = id;
    node.type = tag === 'input' ? 'text' : undefined;
    node.value = value;
    Object.assign(node, (more && more.own) || {});
    Object.entries((more && more.attrs) || {}).forEach(([k, v]) => node.setAttribute(k, v));
    tab.doc.body.appendChild(node);
    if (!more || more.typed !== false) tab.on('input', { target: node });
    return node;
};
const vault = server({ limit: 30 * MIN });
const b = browser(vault);
const t = b.tab('one', { token: vault.token(START / 1000), front: true, scripts: ['kept-text.js'] });
"""


def test_what_was_being_written_at_the_limit_is_kept_for_the_page_that_ended():
    got = _node(FIELDS + """
field(t, 'textarea', 'note-body', 'Dear all, the first half', { attrs: { 'aria-label': 'Note' } });
field(t, 'input', 'note-title', 'Minutes of Monday', { attrs: { placeholder: 'Title' } });
// Not typed by a hand, empty, put away, not to be changed, and everything named like a secret.
field(t, 'textarea', 'from-the-program', 'loaded', { typed: false });
field(t, 'textarea', 'blank', '   ');
field(t, 'textarea', 'away', 'already sent', { own: { hidden: true } });
field(t, 'textarea', 'fixed', 'read only', { own: { readOnly: true } });
field(t, 'input', 'a1', 'hunter2', { own: { type: 'password' } });
field(t, 'input', 'unlock-passphrase', 'correct horse');
field(t, 'input', 'a2', '123456', { attrs: { autocomplete: 'one-time-code' } });
field(t, 'input', 'a3', 'abcd-efgh', { attrs: { placeholder: 'Recovery code' } });
field(t, 'textarea', 'a4', 'words of the phrase', { attrs: { 'aria-label': 'Recovery phrase' } });
field(t, 'textarea', 'a5', '-----BEGIN', { attrs: { 'aria-label': 'Private key' } });
field(t, 'input', 'a6', 'hunter3', { attrs: { name: 'vault_password' } });
await b.pass(31 * MIN, t);
out({ kept: t.kept, ended: t.signedOut.length });
""")
    assert got["ended"] == 1
    assert got["kept"] == [{"from": "Note", "text": "Dear all, the first half"},
                           {"from": "Title", "text": "Minutes of Monday"}]


def test_nothing_is_kept_when_nobody_was_there_or_the_end_was_asked_for():
    got = _node(FIELDS + """
field(t, 'textarea', 'note-body', 'half a sentence', { attrs: { 'aria-label': 'Note' } });
await b.pass(31 * MIN);
const idle = { kept: t.kept, ended: t.signedOut.length };
const again = server();
const c = browser(again);
const u = c.tab('two', { token: again.token(now() / 1000), front: true, scripts: ['kept-text.js'] });
field(u, 'textarea', 'note-body', 'half a sentence', { attrs: { 'aria-label': 'Note' } });
u.on('keydown');
u.ctx.logout('asked');
out({ idle, asked: u.kept });
""")
    assert got == {"idle": {"kept": [], "ended": 1}, "asked": []}


def test_the_texts_stand_once_on_the_page_that_ended_and_go():
    """Shown in the place of the form with a button that copies each; gone when the person continues, two minutes
    after the last use, ten minutes after the end whatever happens, and as the page is left."""
    got = _node("""
const vault = server();
const b = browser(vault);
const run = async (how) => {
    const t = b.tab('t' + b.tabs.length, { token: vault.token(now() / 1000), front: true, scripts: ['kept-text.js'] });
    b.tabs.filter((x) => x !== t).forEach((x) => x.close());
    const make = (id, parent) => {
        const n = t.doc.createElement('div'); n.id = id; (parent || t.doc.body).appendChild(n); return n;
    };
    const screen = make('login-screen');
    make('login-form', screen);
    let gone = null;
    const began = now();
    t.ctx.KeptText.show([{ from: 'Message: Ben', text: 'on my way' }, { from: '', text: 'two\\nlines' }])
        .then(() => { gone = Math.round((now() - began) / 1000); });
    await settled();
    const box = t.doc.getElementById('kept-text');
    const shown = { texts: box.querySelectorAll('textarea').map((a) => a.value), form: screen.classList.contains('has-kept-text'),
                    names: box.querySelectorAll('label').map((l) => l.textContent) };
    box.querySelectorAll('button')[0].click();
    await settled();
    await how(t);
    return { shown, copied: t.copied, gone, left: !!t.doc.getElementById('kept-text'),
             form: screen.classList.contains('has-kept-text'), values: box.querySelectorAll('textarea').map((a) => a.value) };
};
out({
    pressed: await run(async (t) => { await b.pass(5 * SECOND); t.doc.getElementById('kept-text-continue').click(); await settled(); }),
    unused: await run(async () => { await b.pass(3 * MIN); }),
    used: await run(async (t) => { await b.pass(9 * MIN + 30 * SECOND, t); }),
    most: await run(async (t) => { await b.pass(12 * MIN, t); }),
    left: await run(async (t) => { await b.pass(5 * SECOND); t.on('pagehide'); await settled(); }),
    none: await (async () => { let over = false; const t = b.tab('x', { token: vault.token(now() / 1000), scripts: ['kept-text.js'] });
        t.ctx.KeptText.show([]).then(() => { over = true; }); await settled(); return over; })(),
});
""")
    for how in ("pressed", "unused", "used", "most", "left"):
        assert got[how]["shown"] == {"texts": ["on my way", "two\nlines"], "form": True,
                                     "names": ["Message: Ben", "Text"]}, how
        assert got[how]["copied"] == ["on my way"], how
    assert (got["pressed"]["gone"], got["left"]["gone"]) == (5, 5)
    assert 119 <= got["unused"]["gone"] <= 122 and 599 <= got["most"]["gone"] <= 602
    assert got["used"]["gone"] is None and got["used"]["left"] is True
    for how in ("pressed", "unused", "most", "left"):
        assert got[how]["left"] is False and got[how]["form"] is False and got[how]["values"] == ["", ""], how
    assert got["none"] is True


def test_the_page_that_ended_waits_for_the_texts_and_keeps_none_of_them():
    """static/js/app.js, logout: the texts are taken before anything of the page is emptied, only when nobody asked to
    sign out and the session ended for its time or a rule of the sign-in, and the page is replaced once they are
    gone. The script writes to no storage."""
    app = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    out = app[app.index("function logout(how, reason) {"):]
    out = out[:out.index("\n}\n")]
    take = out.index("KeptText.take(replaceAfter && !asked")
    assert "(_reasonCode(reason) === 'ran_out' || _refusedByARenewalRule(reason))" in out[take:take + 200]
    assert take < out.index("window.Chat.reset()") and take < out.index("window.Live.reset()") < out.index("closeModal();")
    show = out.index("KeptText.show(written)")
    assert "signOutOver = Promise.all([signOutOver, read])" in out
    assert out.index("showScreen('login-screen')") < show < out.index("_replacePageAfterSignOut(signOutOver")
    kept = (ROOT / "static" / "js" / "kept-text.js").read_text(encoding="utf-8")
    for word in ("localStorage", "sessionStorage", "storage.", "indexedDB", "document.cookie", "fetch(", "window.name"):
        assert word not in kept, word
    tabs = (ROOT / "static" / "js" / "session-tabs.js").read_text(encoding="utf-8")
    assert "shown('kept-text')" in tabs[tabs.index("function occupied()"):][:300]
