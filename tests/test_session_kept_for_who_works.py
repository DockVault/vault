"""Whoever works in the vault is not asked whether they are still there, offline.

The shipped pages' own code in Node (tests/js/signed_in_tabs.js: static/js/live.js, static/js/session-watch.js,
static/js/kept-text.js and the sign-out channel of static/js/app.js), one run for each tab, over a browser and a
server that are stand-ins, on one clock that only the test moves:

  * a day of work brings no question: the session is renewed as somebody works in it once half of its time is over, by
    one tab for all, and so ends between half of its time and the whole of it after the last use;
  * a page left alone asks as always, and ends after the minute; so does one that only looks used: the server asked
    every few seconds, the page put in front, a script's own events, a pointer that lies still or trembles, a key that
    something lies on, a sound;
  * work in one tab counts for the others of the same sign-in, and for no other person's; a tab that stops answering
    does not;
  * two tabs that are both worked in renew once, with and without the browser's locks;
  * the sign-in's limit stays: some minutes before it a line says when the sign-in ends, in every tab; the last token
    is not renewed again and again, and no dialog offers what the server would refuse;
  * a renewal whose answer is lost says so, and loses nothing that was being written;
  * after a question for more proof that was not answered, the page asks, in whatever page of the sign-in;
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


# The vault answers a renewal that it is busy: what comes at the warning point is seen without the renewal before it.
BUSY = "vault.refuse = { status: 429, detail: 'Too many requests. Try again in a moment.' };"
READY = "vault.refuse = null;"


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


# Fields somebody types in, on a page whose sign-in may last half an hour and no longer.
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
    assert got == {"dialogs": 0, "notices": [], "signedOut": [], "renewals": 15, "lives": True, "stored": True,
                   "asked": 15}


def test_a_page_nobody_uses_asks_as_always_and_ends_after_the_minute():
    got = _node("""
const vault = server();
const b = browser(vault);
const t = b.tab('one', { token: vault.token(START / 1000), front: true });
await b.pass(14 * MIN, t);             // the last key before half of the time is over
await b.pass(15 * MIN - 5 * SECOND);
const before = t.dialog();
await b.pass(20 * SECOND);
const asks = t.dialog();
await b.pass(2 * MIN);
out({ before, asks, renewals: vault.renewals, dialogs: t.dialogs, signedOut: t.signedOut.map((s) => s.reason) });
""")
    assert got["before"] is False and got["asks"] is True and got["dialogs"] == 1
    assert got["renewals"] == 0, "nobody was there: nothing is renewed"
    assert got["signedOut"] == ["Your session ended because nobody chose to stay signed in. Sign in again."]


@pytest.mark.parametrize("minutes", [5, 30, 480])
def test_the_time_counts_from_the_last_use(minutes):
    """The timeout is one on not using the vault: whenever the last key was, the page ends no earlier than half of the
    time after it and no later than the whole of it (and the moment the page takes to ask)."""
    got = _node(f"""
const T = {minutes} * MIN;
const ends = [];
for (const share of [0.05, 0.4, 0.49, 0.51, 0.6, 0.75, 0.85, 0.95, 1.2]) {{
    const vault = server({{ timeout: T }});
    const b = browser(vault);
    const t = b.tab('one', {{ token: vault.token(Math.floor(now() / 1000)), front: true }});
    const began = now();
    let last = began;
    // Somebody comes by now and then, a third of the timeout apart, and for the last time at that share of it.
    for (const at of [0.3, 0.6, 0.9].filter((s) => s < share - 0.05).concat(share)) {{
        await pass(began + at * T - now());
        last = now();
        t.on('keydown');
    }}
    while (!t.signedOut.length && now() < last + 3 * T) await pass(SECOND);
    ends.push([share, (now() - last) / T]);
    t.close();
}}
out(ends);
""")
    for share, after in got:
        assert 0.5 - 5 / (minutes * 60) <= after <= 1 + 5 / (minutes * 60), (share, after, got)


@pytest.mark.parametrize("minutes, last_key, kept", [(2, 45, False), (2, 15, True), (5, 95, False), (5, 80, True)])
def test_a_short_session_counts_a_hand_for_less_long(minutes, last_key, kept):
    """A session of two minutes whose person signed in and left is not renewed for the sign-in's own keys: at the
    warning point a hand counts for a quarter of the session's time, three minutes at most."""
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


def test_a_minutes_session_is_kept_at_a_pace_and_ends_when_nobody_uses_it():
    """A timeout as short as a minute, which a vault may have: a warning as long as the session would renew it again
    and again, as fast as the vault answers, and would open the moment somebody signs in."""
    got = _node("""
const vault = server({ timeout: MIN });
const b = browser(vault);
const t = b.tab('one', { token: vault.token(START / 1000), front: true });
t.on('keydown');
await b.pass(25 * SECOND);
const atOnce = t.dialog();
while (now() < START + 10 * MIN) { t.on('keydown'); await b.pass(5 * SECOND); }
const worked = { renewals: vault.renewals, dialogs: t.dialogs, signedOut: t.signedOut.length };
await b.pass(2 * MIN);
out({ atOnce, worked, dialogs: t.dialogs, signedOut: t.signedOut.map((s) => s.reason) });
""")
    assert got["atOnce"] is False
    assert got["worked"]["dialogs"] == 0 and got["worked"]["signedOut"] == 0
    assert 15 <= got["worked"]["renewals"] <= 21, "about one each half minute"
    assert got["dialogs"] >= 1
    assert got["signedOut"] == ["Your session ended because nobody chose to stay signed in. Sign in again."]


def test_the_page_renews_a_moment_after_the_hand_and_says_nothing_of_a_vault_that_is_busy():
    """Not under the request that the press has just sent. A renewal that does not succeed long before the end is no
    matter for the person: asked again with a later hand, a minute apart, and at the warning point."""
    got = _node(f"""
const vault = server();
const b = browser(vault);
const t = b.tab('one', {{ token: vault.token(START / 1000), front: true }});
const errors = [];
t.ctx.showError = (said) => errors.push(said);
await b.pass(16 * MIN);
{BUSY}
t.on('keydown');
await b.pass(SECOND);
const under = vault.extends().length;
await b.pass(9 * MIN + 59 * SECOND, t);
const tries = vault.extends().map((a) => a.at / SECOND);
const quiet = {{ dialogs: t.dialogs, errors: errors.slice(), signedOut: t.signedOut.length }};
{READY}
await b.pass(2 * MIN, t);
out({{ under, tries, quiet, renewals: vault.renewals, dialogs: t.dialogs }});
""")
    assert got["under"] == 0 and 962 <= got["tries"][0] <= 963
    apart = [b - a for a, b in zip(got["tries"], got["tries"][1:])]
    assert 5 <= len(got["tries"]) <= 10 and min(apart) >= 60, got["tries"]
    assert got["quiet"] == {"dialogs": 0, "errors": [], "signedOut": 0}
    assert got["renewals"] == 1 and got["dialogs"] == 0


def test_a_renewal_that_hangs_as_the_warning_point_comes_leaves_the_question():
    """Asked a little before the warning point and never answered: the page asks the person once it is given up, and the
    session does not run out behind a page that shows nothing."""
    got = _node(f"""
const vault = server({{ takes: 60 * MIN }});
const b = browser(vault);
const t = b.tab('one', {{ token: vault.token(START / 1000), front: true }});
await b.pass(28 * MIN + 50 * SECOND);
t.on('keydown');
await b.pass(SECOND);
t.front = false;                                      // and goes to another window
await b.pass(4 * SECOND);
t.front = true;
t.on('keydown');
await b.pass(4 * SECOND);
t.front = false;
const sent = vault.extends().length;
await b.pass(20 * SECOND);
out({{ sent, dialog: t.dialog() }});
""")
    assert got == {"sent": 1, "dialog": True}


LOOKS_USED = {
    "asked the server every five seconds": "t.ctx.fetch('/users/me');",
    "put in front by the system": "t.on('focus'); t.on('visibilitychange');",
    "a script's own events": "['keydown', 'input', 'click', 'wheel', 'pointerdown'].forEach((k) => t.on(k, { isTrusted: false }));",
    "the page moving under a pointer that lies still": "t.on('pointermove', { screenX: 10, screenY: 20 });",
    "a call that ended": "t.ctx.Live.inCall('call-1', true, false); t.ctx.Live.inCall('call-1', false, false);",
    "a table that trembles under the pointer":
        "for (let i = 0; i < 40; i += 1) { t.on('pointermove', { screenX: 10 + i % 2, screenY: 20 }); await b.pass(100); }",
    "a pointer that drifts by a point each second":
        "for (let i = 0; i < 5; i += 1) { t.x = (t.x || 0) + 1; t.on('pointermove', { screenX: t.x, screenY: 20 });"
        " await b.pass(SECOND); }",
    "a key that something lies on":
        "for (let i = 0; i < 100; i += 1) { t.on('keydown', { repeat: true }); t.on('input'); t.on('click'); await b.pass(50); }",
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


HANDS = {
    "a pointer that is moved": "for (let i = 0; i < 20; i += 1) { t.on('pointermove', { screenX: 10 * i, screenY: 5 }); await pass(20); }",
    "a pointer that is moved slowly":
        "for (let i = 0; i < 20; i += 1) { t.on('pointermove', { screenX: i, screenY: 0 }); await pass(100); }",
    "a key held down and let go, and the next one":
        "t.on('keydown'); t.on('keydown', { repeat: true }); t.on('keyup'); t.on('keydown');",
    "a click after a key that was held": "t.on('keydown', { repeat: true }); t.on('pointerdown'); t.on('click');",
    "a text put in after a key that was held": "t.on('keydown', { repeat: true }); t.on('keyup'); t.on('input');",
}


@pytest.mark.parametrize("name", HANDS)
def test_what_a_hand_does_counts_as_one(name):
    got = _node(f"""
const vault = server();
const b = browser(vault);
const t = b.tab('one', {{ token: vault.token(START / 1000), front: true }});
await b.pass(20 * MIN);
const before = t.ctx.Live.working();
{HANDS[name]}
const working = t.ctx.Live.working();
await b.pass(10 * SECOND);
out({{ before, working, renewals: vault.renewals }});
""")
    assert got == {"before": False, "working": True, "renewals": 1}, name


def test_a_call_nobody_answered_and_a_clock_set_back_leave_no_hand():
    got = _node("""
const vault = server();
const b = browser(vault);
const t = b.tab('one', { token: vault.token(START / 1000), front: true });
const { Live } = t.ctx;
const said = {};
t.on('keydown');
said.hand = Live.working();
Live.nobody();
said.nobody = Live.working() || Live.handLately();
t.on('keydown');
said.again = Live.working();
const clock = t.ctx.Date.now;
t.ctx.Date.now = () => clock() - 10 * MIN;
said.set_back = Live.working() || Live.handLately();
out(said);
""")
    assert got == {"hand": True, "nobody": False, "again": True, "set_back": False}


@pytest.mark.parametrize("where", ["t.front = false;", "t.shown = false;", "t.front = t.shown = false;"])
def test_a_page_without_the_keys_is_not_worked_in(where):
    """Somebody pressed a key here a second ago and is in another window now: asked, as before. So is a page that does
    not show, whatever it says of the keys."""
    got = _node(f"""
const vault = server();
const b = browser(vault);
const t = b.tab('one', {{ token: vault.token(START / 1000), front: true }});
await b.pass(28 * MIN + 59 * SECOND);
t.on('keydown');
{where}
await b.pass(10 * SECOND);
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
    assert got == {"dialogs": [0, 0, 0], "signedOut": [0, 0, 0], "renewals": 11, "asked": 11, "same": True,
                   "lives": True, "by": ["one"]}


@pytest.mark.parametrize("options, asks", [("{}", 1), ("{ withLocks: false }", 2)], ids=["locks", "no-locks"])
@pytest.mark.parametrize("hand", ["15 * MIN + 10 * SECOND", "28 * MIN + 59 * SECOND"], ids=["early", "at-the-warning"])
def test_two_tabs_worked_in_do_not_renew_against_each_other(options, asks, hand):
    """Both have a hand at the same moment (two windows side by side): one renews, the other takes its token. Without
    the browser's locks both ask, the vault refuses the second, and that one takes the first one's token."""
    got = _node(f"""
const vault = server({{ takes: 900 }});
const b = browser(vault, {options});
const one = b.tab('one', {{ token: vault.token(START / 1000), front: true }});
const two = b.tab('two', {{ front: true }});
await b.pass({hand});
one.on('keydown'); two.on('keydown');
await b.pass(3 * MIN);
out({{ renewals: vault.renewals, asked: vault.extends().length, same: one.token() === two.token(),
      lives: vault.live.has(one.token()), signedOut: [one.signedOut.length, two.signedOut.length],
      dialogs: [one.dialogs, two.dialogs] }});
""")
    assert got == {"renewals": 1, "asked": asks, "same": True, "lives": True, "signedOut": [0, 0], "dialogs": [0, 0]}


def test_a_tab_that_goes_quiet_leaves_the_question_to_the_others():
    """The tab somebody worked in is closed at the last minute: the other one asks, and the session ends. Also when it
    had said a moment before that somebody works in it, and its renewal had not succeeded: its word counts for that
    question, and the other tab asks again."""
    got = _node(f"""
const run = async (until) => {{
    const vault = server();
    const b = browser(vault);
    const one = b.tab('one', {{ token: vault.token(Math.floor(now() / 1000)), front: true }});
    const two = b.tab('two');
    let heard = 0;
    two.ctx.BroadcastChannel.prototype.addEventListener.call(b.channels.find((c) => c.tab === two && c.called === 'dockvault-at-work'),
        'message', (event) => {{ heard += event.data.type === 'works-here'; }});
    {BUSY}
    await b.pass(until, one);
    one.close();
    two.toFront();
    const word = heard;
    await b.pass(20 * SECOND);
    const asks = two.dialog();
    await b.pass(2 * MIN);
    two.close();
    return {{ asks, word, renewals: vault.renewals, signedOut: two.signedOut.length }};
}};
out([await run(28 * MIN + 50 * SECOND), await run(29 * MIN + 3 * SECOND)]);
""")
    assert got[0] == {"asks": True, "word": 0, "renewals": 0, "signedOut": 1}
    assert got[1] == {"asks": True, "word": 1, "renewals": 0, "signedOut": 1}


def test_a_tab_that_says_somebody_works_in_it_and_renews_nothing_holds_no_other_past_the_end():
    """The session's end is armed while the others are asked: the vault decides there, whatever another tab says."""
    got = _node(f"""
const vault = server();
const b = browser(vault);
const one = b.tab('one', {{ token: vault.token(START / 1000), front: true }});
const two = b.tab('two');
one.ctx.logout = () => {{}};                 // it hangs: it answers, and neither renews nor ends
{BUSY}
while (now() < START + 30 * MIN + 10 * SECOND) {{ one.on('keydown'); await b.pass(SECOND); }}
out({{ dialogs: two.dialogs, signedOut: two.signedOut.map((s) => Math.round(s.at / SECOND)) }});
""")
    assert got["dialogs"] == 0
    assert len(got["signedOut"]) == 1 and 1798 <= got["signedOut"][0] <= 1805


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
    assert got["renewals"] == got["extends"] == 6, "each renewal gave more time, and none was asked for in vain"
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


def test_a_short_sign_in_is_told_of_its_end_in_its_last_third():
    got = _node("""
const vault = server({ limit: 12 * MIN });
const b = browser(vault);
const t = b.tab('one', { token: vault.token(START / 1000), front: true });
await b.pass(11 * MIN, t);
out(t.notices.map((n) => Math.round(n.at / SECOND)));
""")
    assert 475 <= got[0] <= 485, "four minutes before the end, not two minutes after the sign-in"


def test_the_notice_of_the_limit_comes_once_and_goes_when_it_is_not_so_any_more():
    """Closed by the person, it stays closed through the renewals after it. A sign-in made since, or a limit that was
    raised, ends later than it says: it goes, and comes again before that end."""
    got = _node("""
const run = async (then) => {
    const vault = server({ timeout: 10 * MIN, limit: 60 * MIN });
    const b = browser(vault);
    const began = Math.floor(now() / 1000);
    const t = b.tab('one', { token: vault.token(began), front: true });
    await b.pass(50 * MIN + 30 * SECOND, t);
    const said = t.notice();
    const was = vault.renewals;
    const after = await then(vault, b, t, began);
    t.close();
    return { said, more: vault.renewals - was, after };
};
out({
    closed: await run(async (vault, b, t) => {
        t.press('session-call-notice-close');
        await b.pass(6 * MIN, t);
        return t.notice();
    }),
    again: await run(async (vault, b, t) => {
        t.ctx.SessionWatch.adopt(vault.token(Math.floor(now() / 1000)));
        const gone = t.notice();
        await b.pass(9 * MIN, t);
        return [gone, t.notice()];
    }),
    raised: await run(async (vault, b, t, began) => {
        t.ctx.SessionWatch.adopt(vault.token(began, { stay_until: began + 3 * 3600, exp: Math.floor(now() / 1000) + 600 }));
        return [t.notice()];
    }),
});
""")
    for how in got.values():
        assert how["said"].startswith("Your sign-in ends at ") and "cannot be kept going longer" in how["said"]
    assert got["closed"]["more"] >= 1 and got["closed"]["after"] == ""
    assert got["again"]["after"] == ["", ""] and got["raised"]["after"] == [""]


def test_a_token_that_does_not_say_its_limit_is_renewed_as_before():
    """A session begun before the update: no line ahead of time, and the server's own refusal ends it."""
    got = _node("""
const vault = server({ limit: 65 * MIN, says: false });
const b = browser(vault);
const t = b.tab('one', { token: vault.token(START / 1000), front: true });
await b.pass(40 * MIN, t);
const middle = { renewals: vault.renewals, notices: t.notices.length };
vault.refuse = { status: 403, detail: LIMIT };
await b.pass(10 * MIN, t);
middle.refused = { asked: vault.extends().length, notices: t.notices.length };       // long before the end: not a word
await b.pass(15 * MIN, t);
out({ middle, notices: t.notices.map((n) => n.text), dialogs: t.dialogs, reasons: t.signedOut.map((s) => s.reason) });
""")
    assert got["middle"] == {"renewals": 2, "notices": 0, "refused": {"asked": 3, "notices": 0}}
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
await b.pass(28 * MIN + 59 * SECOND);
t.on('keydown');
vault.down = true;
await b.pass(46 * SECOND, t);
const asked = vault.extends().length;
const dialog = t.dialog();
vault.down = false;
t.press('session-stay');
await b.pass(5 * SECOND);
out({ asked, dialog, renewals: vault.renewals, signedOut: t.signedOut.length, after: t.dialog() });
""")
    assert got == {"asked": 3, "dialog": True, "renewals": 1, "signedOut": 0, "after": False}


LOST = ("Your session ended because the vault could not be reached to keep it going. Sign in again.")


@pytest.mark.parametrize("how", ["lost", "a page of the proxy's", "cut short"])
@pytest.mark.parametrize("hand", ["15 * MIN + 10 * SECOND", "28 * MIN + 59 * SECOND"], ids=["early", "at-the-warning"])
def test_a_renewal_whose_answer_is_lost_loses_nothing_that_was_being_written(how, hand):
    """The vault renews the session, and the answer never arrives: the old session is over and nobody holds the new one.
    The next request says so. The page tells why, and gives back what was being written."""
    got = _node(FIELDS + f"""
const long = server();
const c = browser(long);
const u = c.tab('two', {{ token: long.token(START / 1000), front: true, scripts: ['kept-text.js'] }});
field(u, 'textarea', 'note-body', 'Dear all, the first half', {{ attrs: {{ 'aria-label': 'Note' }} }});
await c.pass({hand});
long.loses = {json.dumps(how)};
while (now() < START + 32 * MIN && !u.signedOut.length) {{ u.on('keydown'); await c.pass(10 * SECOND); }}
out({{ kept: u.kept, reasons: u.signedOut.map((s) => s.reason), renewals: long.renewals, dialogs: u.dialogs,
      after: Math.round(u.signedOut[0].at / SECOND) }});
""")
    assert got["reasons"] == [LOST] and got["renewals"] == 1 and got["dialogs"] == 0
    assert got["kept"] == [{"from": "Note", "text": "Dear all, the first half"}]


def test_a_request_refused_after_a_lost_answer_says_so_too():
    """Another request of the page is the first to be refused. An end that has its own reason keeps it, and so does a
    session that ran out with nobody there, long after a renewal was lost on a bad line."""
    got = _node("""
const run = async (then) => {
    const vault = server();
    const b = browser(vault);
    const t = b.tab('one', { token: vault.token(Math.floor(now() / 1000)), front: true });
    await b.pass(16 * MIN);
    await then(vault, b, t);
    t.close();
    return t.signedOut.map((s) => s.reason);
};
const terminated = 'Session has been terminated. Please login again.';
out({
    request: await run(async (vault, b, t) => {
        vault.loses = 'lost';
        t.on('keydown');
        await b.pass(5 * SECOND);
        await t.ctx.SessionWatch.refusedSession(t.token(), 401, terminated, '');
    }),
    reason: await run(async (vault, b, t) => {
        vault.loses = 'lost';
        t.on('keydown');
        await b.pass(5 * SECOND);
        await t.ctx.SessionWatch.refusedSession(t.token(), 401, terminated, 'Your password was changed. Sign in again.');
    }),
    nothing_lost: await run((vault, b, t) => t.ctx.SessionWatch.refusedSession(t.token(), 401, terminated, '')),
    ran_out: await run(async (vault, b, t) => {
        vault.down = true;                        // the request did not even reach the vault
        t.on('keydown');
        await b.pass(5 * SECOND);
        vault.down = false;
        await b.pass(20 * MIN);
    }),
});
""")
    assert got == {"request": [LOST], "reason": ["Your password was changed. Sign in again."],
                   "nothing_lost": ["Your session has ended. Sign in again."],
                   "ran_out": ["Your session ended because nobody chose to stay signed in. Sign in again."]}


def test_a_vault_out_of_reach_at_the_end_is_what_the_sign_in_screen_names():
    """Whoever works through a bad line to the session's end did not fail to choose."""
    got = _node(FIELDS + """
const far = server();
const c = browser(far);
const u = c.tab('two', { token: far.token(START / 1000), front: true, scripts: ['kept-text.js'] });
field(u, 'textarea', 'note-body', 'half a sentence', { attrs: { 'aria-label': 'Note' } });
await c.pass(28 * MIN + 59 * SECOND);
far.down = true;
await c.pass(70 * SECOND, u);
far.down = false;
await c.pass(40 * SECOND, u);
out({ reasons: u.signedOut.map((s) => s.reason), kept: u.kept.map((k) => k.text) });
""")
    assert got == {"reasons": [LOST], "kept": ["half a sentence"]}


# ------------------------------------------------------------------------- more proof asked for, and not given

@pytest.mark.parametrize("asked_in", ["one", "two"])
def test_after_a_proof_that_was_not_given_the_page_asks(asked_in):
    got = _node(f"""
const vault = server();
const b = browser(vault);
const one = b.tab('one', {{ token: vault.token(START / 1000), front: true }});
const two = b.tab('two');
await b.pass(14 * MIN, one);
{asked_in}.ctx.SessionWatch.proofAsked();
await b.pass(15 * MIN + 10 * SECOND, one);
const asks = one.dialog();
one.press('session-stay');
await b.pass(5 * SECOND, one);
const stayed = vault.renewals;
await b.pass(35 * MIN, one);
out({{ asks, stayed, dialogs: one.dialogs, renewals: vault.renewals }});
""")
    assert got["asks"] is True and got["stayed"] == 1
    assert got["dialogs"] == 1 and got["renewals"] == 3, "the press answered it: the next ones are quiet again"


def test_a_proof_not_given_is_owed_in_the_next_page_and_after_a_call_too():
    """Kept with the sign-in: reloading the page, or opening another tab, pays nothing, and neither does a renewal that a
    call made. Another sign-in in the browser owes nothing."""
    got = _node("""
const vault = server();
const b = browser(vault);
let t = b.tab('one', { token: vault.token(START / 1000), front: true });
t.ctx.SessionWatch.proofAsked();
await b.pass(10 * MIN, t);
t.close();
t = b.tab('reloaded', { front: true });
await b.pass(18 * MIN, t);
const quiet = vault.renewals;
let talks = true;
t.ctx.Calls = { connected: () => talks, inCall: () => talks };
await b.pass(3 * MIN, t);
const call = { renewals: vault.renewals, dialogs: t.dialogs };
talks = false;
await b.pass(27 * MIN + 20 * SECOND, t);
const after = { renewals: vault.renewals, asks: t.dialog() };
t.close();
const own = vault.token(Math.floor(now() / 1000) - 5);
const other = b.tab('another sign-in', { token: own, front: true });
await b.pass(20 * MIN, other);
out({ quiet, call, after, other: vault.renewals });
""")
    assert got["quiet"] == 0 and got["call"] == {"renewals": 1, "dialogs": 0}
    assert got["after"] == {"renewals": 1, "asks": True}, "the call kept the session, and paid nothing"
    assert got["other"] == 2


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
    assert got == {"dialogs": 0, "renewals": 2}


def test_the_step_up_dialog_says_when_it_asks_and_when_it_was_answered():
    app = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    settle = app[app.index("function _stepUpSettle(receipt) {"):]
    settle = settle[:settle.index("\n}\n")]
    asked = app[app.index("async function requestStepUpReceipt("):]
    asked = asked[:asked.index("\n}\n")]
    assert "if (receipt && window.SessionWatch) SessionWatch.proofGiven();" in settle
    assert asked.index("SessionWatch.proofAsked();") < asked.index("return new Promise(")


def test_the_sign_out_takes_away_what_the_browser_keeps_beside_the_token():
    """Every name the page keeps in the browser for the session's time (static/js/session-watch.js), the sign-in that
    owes a proof among them, goes with the token, in the page's own lines of the sign-out."""
    app = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    watch = (ROOT / "static" / "js" / "session-watch.js").read_text(encoding="utf-8")
    kept = re.findall(r"^    const [A-Z_]+_KEY = '(\w+)';", watch, re.M)
    assert {"authTokenAt", "authRenewalRefused", "authProofOwed"} <= set(kept), kept
    sign_out = app[app.index("function logout(how, reason) {"):]
    lines = sign_out[sign_out.index("    if (!leaveStored) {\n        storage.removeItem('authToken');"):]
    lines = lines[:lines.index("\n    }\n") + 6]
    done = subprocess.run([shutil.which("node"), "-"], capture_output=True, text=True, encoding="utf-8", timeout=60,
                          input="const held = new Set(%s);\nconst storage = { removeItem: (k) => held.delete(k) };\n"
                                "const leaveStored = false;\n%s\nconsole.log(JSON.stringify([...held]));"
                                % (json.dumps(["authToken", *kept]), lines))
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == []


# ------------------------------------------------------------------ what was being written as the session ended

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
// Put in by a script's own event, as a password manager or an extension does it.
field(t, 'textarea', 'a7', 'not by a hand', { typed: false });
t.on('input', { target: t.doc.getElementById('a7'), isTrusted: false });
// The text of a mail: its class names the font of code, and says nothing of what stands in it.
field(t, 'textarea', 'et-body', '<p>Hello</p>', { attrs: { class: 'form-control et-code', placeholder: '<p>...</p>' } });
await b.pass(31 * MIN, t);
out({ kept: t.kept, ended: t.signedOut.length });
""")
    assert got["ended"] == 1
    assert got["kept"] == [{"from": "Note", "text": "Dear all, the first half"},
                           {"from": "Title", "text": "Minutes of Monday"},
                           {"from": "<p>...</p>", "text": "<p>Hello</p>"}]


def test_no_field_counts_on_its_class_to_be_known_for_a_secret():
    """A field is known for one by its id, its name, its autocomplete or its words (static/js/kept-text.js). A field of
    text whose class alone is named like one is not a secret, and stands here by name."""
    kept = (ROOT / "static" / "js" / "kept-text.js").read_text(encoding="utf-8")
    secret = re.compile(re.search(r"const SECRET = /(.*)/i;", kept).group(1), re.I)
    page = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    only = []
    for tag in re.findall(r"<(?:input|textarea)\b[^>]*>", page):
        said = dict(re.findall(r'([a-z-]+)="([^"]*)"', tag))
        if tag.startswith("<input") and said.get("type", "text") != "text":
            continue
        words = [said.get(k, "") for k in ("id", "name", "autocomplete", "aria-label", "placeholder", "title")]
        if secret.search(said.get("class", "")) and not any(secret.search(w) for w in words):
            only.append(said["id"])
    # The text of a mail template; the name and the public half of an SSH key.
    assert sorted(only) == ["et-body", "us-ssh-name", "us-ssh-public"]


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


def test_somebody_who_was_there_an_hour_ago_is_shown_nothing():
    """Another tab said that somebody works in it as the session ran low. It is closed, the session ends an hour later on
    an empty desk: what stands in this tab is not put on the screen."""
    got = _node(FIELDS + f"""
const long = server();
const c = browser(long);
const one = c.tab('one', {{ token: long.token(START / 1000), front: true }});
const two = c.tab('two', {{ scripts: ['kept-text.js'] }});
field(two, 'textarea', 'note-body', 'half a sentence', {{ attrs: {{ 'aria-label': 'Note' }} }});
long.refuse = {{ status: 429, detail: 'Too many requests.' }};
await c.pass(29 * MIN + 2 * SECOND, one);
const there = two.ctx.SessionWatch.attended();
long.refuse = null;
await c.pass(20 * SECOND, one);
const renewals = long.renewals;
one.close();
await c.pass(40 * MIN);
out({{ there, renewals, ended: two.signedOut.length, kept: two.kept }});
""")
    assert got == {"there": True, "renewals": 1, "ended": 1, "kept": []}


@pytest.mark.parametrize("kind, kept", [("temporary", ["half a sentence"]), ("locked", [])])
def test_the_end_of_a_temporary_credential_loses_nothing_either(kind, kept):
    """Its session is never renewed, and whoever writes as it ends has the text once more. An end that is about the
    account shows nothing."""
    got = _node(FIELDS + f"""
const own = server();
const c = browser(own);
const u = c.tab('two', {{ token: own.token(START / 1000, {{ is_temporary: {json.dumps(kind == "temporary")} }}), front: true,
                         scripts: ['kept-text.js'] }});
field(u, 'textarea', 'note-body', 'half a sentence', {{ attrs: {{ 'aria-label': 'Note' }} }});
if ({json.dumps(kind)} === 'locked') own.refuse = {{ status: 403, detail: 'User account is locked' }};
await c.pass(31 * MIN, u);
out({{ kept: u.kept.map((k) => k.text), reasons: u.signedOut.map((s) => s.reason) }});
""")
    assert got["kept"] == kept
    assert got["reasons"] == ["Your temporary access ended. Ask for a new credential if you need more time."
                              if kind == "temporary" else "User account is locked"]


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
    const began = now(), off = [];
    t.ctx.DockVaultTab = { notKept: (field) => off.push(field.id) };          // the browser fills none of them in again
    t.ctx.KeptText.show([{ from: 'Message: Ben', text: 'on my way' }, { from: '', text: 'two\\nlines' }])
        .then(() => { gone = Math.round((now() - began) / 1000); });
    await settled();
    const box = t.doc.getElementById('kept-text');
    const shown = { texts: box.querySelectorAll('textarea').map((a) => a.value), off, form: screen.classList.contains('has-kept-text'),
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
                                     "names": ["Message: Ben", "Text"], "off": ["kept-text-0", "kept-text-1"]}, how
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
    take = out.index("KeptText.take(replaceAfter && !asked && _endedByItself(reason))")
    assert take < out.index("window.Chat.reset()") and take < out.index("window.Live.reset()") < out.index("closeModal();")
    show = out.index("KeptText.show(written)")
    assert "signOutOver = Promise.all([signOutOver, read])" in out
    assert out.index("showScreen('login-screen')") < show < out.index("_replacePageAfterSignOut(signOutOver")
    kept = (ROOT / "static" / "js" / "kept-text.js").read_text(encoding="utf-8")
    for word in ("localStorage", "sessionStorage", "storage.", "indexedDB", "document.cookie", "fetch(", "window.name"):
        assert word not in kept, word
    tabs = (ROOT / "static" / "js" / "session-tabs.js").read_text(encoding="utf-8")
    assert "shown('kept-text')" in tabs[tabs.index("function occupied()"):][:300]
