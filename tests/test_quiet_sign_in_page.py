"""The sign-in the browser makes by itself, on the page (static/js/quiet-sign-in.js): when it asks and when it does not,
in one browser with its tabs over days (tests/js/quiet_browser.js), with a clock the test moves; and what
static/js/auth-boot.js shows before the scripts have loaded. The whole page is tests/test_ui_sso_quiet_sign_in.py, the
server tests/test_sso_quiet_sign_in.py. Offline, under Node."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")


def _node(body: str, options: str = "{}"):
    assert NODE, "Node is required: the page's own code must not be skipped"
    script = f"""
const {{ browser, PROVIDER, ANOTHER, MIN, DAY, pass, settled }} = require('./tests/js/quiet_browser.js');
(async () => {{
    const b = browser({options});
    const out = (value) => console.log(JSON.stringify(value));
    {body}
}})().catch((e) => {{ console.error(e); process.exit(1); }});
"""
    done = subprocess.run([NODE, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60,
                          cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


# --------------------------------------------------------------------------- the ordinary morning

def test_the_vault_opened_the_next_day_signs_the_person_in_without_a_press():
    got = _node("""
    await b.usedBefore();
    const kept = b.note();
    const p = await b.tab().open();
    out({ kept, starts: b.starts(), shown: p.shown, signIns: b.signIns, holds: p.holds, asked: b.provider.asked,
          again: b.note().note, toasts: b.toasts });
    """)
    assert got["kept"] == {"provider": "11111111-1111-4111-8111-111111111111", "label": "Contoso", "note": "note-1", "of": "s-1"}
    (start,), body = got["starts"], got["starts"][0]["body"]
    assert start["url"] == "/auth/sso/11111111-1111-4111-8111-111111111111/quiet"
    assert set(body) == {"verifier_hash", "note"} and re.fullmatch(r"[0-9a-f]{64}", body["verifier_hash"])
    assert got["shown"] is True and got["signIns"] == 2 and got["asked"] == 1
    assert got["again"] == "note-2"                        # each finished sign-in through the provider has its own
    # Said once for the browser, with where to turn it off.
    (told,) = got["toasts"]
    assert "Contoso" in told and "automatically" in told and "Your account" in told


def test_the_screen_says_where_it_goes_and_ends_as_it_always_is_when_it_does_not():
    got = _node("""
    await b.usedBefore();
    b.provider.reachable = false;
    const going = await b.tab().open();
    b.local.removeItem('dv_quiet_try');
    b.vault.status = 503;
    const stays = await b.tab().open();
    out({ going: going.holds, left: !!going.left, stays: stays.holds });
    """)
    assert got["going"] == [["out", "Contoso"]] and got["left"] is True
    assert got["stays"] == [["out", "Contoso"], None]


# --------------------------------------------------------------------------- the press on "Sign out"

def test_a_press_on_sign_out_is_forgotten_at_the_press_whether_or_not_the_vault_answers():
    """Before any answer, and before anything is asked: the note is gone when the call returns."""
    got = _node("""
    const tab = await b.usedBefore();
    b.local.setItem('authToken', 'x');
    b.vault.reachable = false;
    const before = !!b.note();
    tab.page.quiet.ended(true, undefined, '', true);
    const at = b.note();                                  // no turn of the event loop in between
    const asked = b.vault.asked.length;
    b.local.removeItem('authToken');
    b.vault.reachable = true;
    const elsewhere = await b.tab().open();
    const here = await tab.open();
    out({ before, at, asked, starts: b.starts().length, shown: [!!elsewhere.shown, !!here.shown], goesOn: here.quiet.goesOn(PROVIDER) });
    """)
    assert got["before"] is True and got["at"] is None and got["asked"] == 0
    assert got["starts"] == 0 and got["shown"] == [False, False] and got["goesOn"] is False


def test_a_note_on_its_way_at_the_press_is_not_kept():
    got = _node("""
    b.vault.slow = 5000;
    const tab = b.tab();
    const p = await tab.open();
    await p.signIn();                                     // the app is shown, the answer takes five seconds
    await p.end(true, undefined, '');
    await pass(60 * 1000);
    // And one that comes after the browser went on with another sign-in is not that one's.
    const q = await b.tab().open();
    await q.signIn();
    b.local.setItem('authToken', 'session.eyJzaWduX2luX2lkIjoicy05In0.x');
    await pass(60 * 1000);
    out({ note: b.note(), asked: b.vault.asked.length });
    """)
    assert got == {"note": None, "asked": 2}


def test_every_end_of_a_session_is_known_and_only_one_that_says_nothing_of_the_person_leaves_the_note():
    """Time that ran out says nothing. An account off or locked, a changed password or sign-in, a sign-out everywhere, a
    provider that does not vouch any more, and whatever this page does not know, do."""
    app = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    listed = app[app.index("const SIGNED_OUT_REASONS = {"):]
    codes = re.findall(r"^    ([a-z_]+): '", listed[:listed.index("\n};")], re.M)
    watch = (ROOT / "static" / "js" / "session-watch.js").read_text(encoding="utf-8")
    ran = re.search(r"REASONS: \{([^}]*)\}", watch)
    codes += re.findall(r"([a-z_]+): ", ran.group(1))
    assert "ran_out" in codes and "account_off" in codes and len(codes) > 20
    got = _node("""
    const kept = {};
    for (const code of [...CODES, '']) {
        const p = await b.tab().open();
        await p.signIn();
        await p.end(false, 'a sentence', code);
        kept[code] = !!b.note();
        b.local.removeItem('dv_quiet_note');
    }
    out(Object.keys(kept).filter((code) => kept[code]));
    """.replace("CODES", json.dumps(codes)))
    assert sorted(got) == ["ended", "not_reached", "ran_out", "renewal_limit", "told"]


@pytest.mark.parametrize("meanwhile", ["signed out", "signed out by somebody else", "ticked", "ticked, the storage gone",
                                       "signed in again", "nothing"])
@pytest.mark.parametrize("answer", ["#sso=code", "#sso-quiet=no", "#sso-error=state_unknown"])
@pytest.mark.parametrize("wait", ["MIN", "2 * DAY"])
def test_an_old_tab_that_comes_back_from_the_provider_signs_in_only_for_the_note_the_browser_still_has(meanwhile, answer, wait):
    """The tab stands on the browser's error page, or at the provider, while the person uses the vault in another one, and
    signs out there, or somebody else does. Loaded again, it brings the provider's yes. Nobody is signed in, nobody is told
    anything, and what is there of a later sign-in stays."""
    got = _node("""
    await b.usedBefore();
    b.provider.reachable = false;
    const old = b.tab();
    const lost = await old.open();
    b.provider.reachable = true;
    const how = HOW;
    if (how !== 'nothing') {
        const p = await b.tab().open();
        await p.signIn(how === 'signed out by somebody else' ? { sub: '8', username: 'bob' } : {});
        if (how.startsWith('signed out')) await p.end(true, undefined, '');
        else if (how === 'signed in again') b.local.removeItem('authToken');
        else { p.quiet.setNever(true); await p.end(false, 'x', 'ran_out'); }
        if (how === 'ticked, the storage gone') b.local.held.clear();
    }
    await pass(WAIT);
    const note = b.local.getItem('dv_quiet_note');
    const signIns = b.signIns;
    const p = await old.open(ANSWER);
    out({ left: !!lost.left, shown: b.signIns > signIns, said: p.said || null, same: b.local.getItem('dv_quiet_note') === note,
          note: !!note });
    """.replace("HOW", json.dumps(meanwhile)).replace("ANSWER", json.dumps(answer)).replace("WAIT", wait))
    still = meanwhile == "nothing"
    assert got["left"] is True and got["said"] is None
    assert got["shown"] is (still and answer == "#sso=code")
    assert got["note"] is (meanwhile in ("signed in again", "nothing"))
    assert got["same"] is not still, "a note of a later sign-in is not this answer's to take away"


def test_a_tick_holds_though_the_browser_lost_that_it_took_the_note_away():
    """A browser stopped in the seconds after the tick: the cookie was written, and what it keeps for the page was not."""
    got = _node("""
    await b.usedBefore();
    b.provider.reachable = false;
    const old = b.tab();
    await old.open();
    b.provider.reachable = true;
    const note = b.local.getItem('dv_quiet_note');
    const p = await b.tab().open();
    p.quiet.setNever(true);
    b.local.setItem('dv_quiet_note', note);
    b.local.removeItem('dv_quiet_never');
    const signIns = b.signIns;
    const q = await old.open('#sso=code');
    out({ shown: b.signIns > signIns, said: q.said || null, note: !!b.local.getItem('dv_quiet_note') });
    """)
    assert got == {"shown": False, "said": None, "note": True}


# --------------------------------------------------------------------------- a page that ended stays ended

def test_a_page_that_ended_waits_through_reloads_and_restores_until_somebody_signs_in():
    got = _node("""
    const tab = await b.usedBefore();
    await tab.page.signIn();
    await tab.page.end(false, 'You were signed out.', 'ran_out');
    b.vault.asked = [];
    const seen = [];
    for (const wait of [0, 30 * MIN, DAY, 13 * DAY]) {
        await pass(wait);
        const p = await tab.open();                       // a reload, or the tab brought back with its storage
        seen.push([!!p.shown, p.quiet.goesOn(PROVIDER), p.quiet.goesOn(ANOTHER), p.holds.length]);
    }
    const here = b.starts().length;
    // The press on "Continue with Contoso" is an ordinary sign-in, and ends it.
    await tab.page.signIn();
    const after = tab.page.quiet.goesOn(PROVIDER);
    b.local.removeItem('authToken');
    await pass(12 * 60 * MIN);
    const p = await tab.open();
    out({ seen, here, after, shown: !!p.shown });
    """)
    assert got["seen"] == [[False, True, False, 0]] * 4 and got["here"] == 0
    assert got["after"] is False and got["shown"] is True


def test_a_session_that_had_run_out_before_the_page_was_opened_ended_on_no_page():
    """The page only found an old session stored: it never showed the app, and the person has just opened the vault."""
    got = _node("""
    await b.usedBefore();
    const tab = b.tab();
    b.local.setItem('authToken', 'session.x.y');
    const p = await tab.open();
    await p.end(false, 'Your session has ended. Sign in again.', 'ended');
    out({ may: p.quiet.may(), goesOn: p.quiet.goesOn(PROVIDER) });
    """)
    assert got == {"may": True, "goesOn": False}


# --------------------------------------------------------------------------- a provider that cannot be reached

@pytest.mark.parametrize("wait", ["0", "11 * MIN", "3 * DAY"])
def test_a_try_that_did_not_come_back_is_the_only_one_until_somebody_signs_in(wait):
    """Written for the whole browser before the page leaves: the vault opened again, in this tab, in a new one or after
    the browser was closed, shows its sign-in page."""
    got = _node("""
    await b.usedBefore();
    b.provider.reachable = false;
    const tab = b.tab();
    const lost = await tab.open();                        // the browser's own error page stands here now
    const before = b.starts()[0].kept.dv_quiet_try;       // what was stored as the vault was asked
    const leaving = Object.fromEntries(b.onLeave).dv_quiet_try;
    await pass(WAIT);
    b.provider.reachable = true;
    const same = await tab.open();
    const other = await b.tab().open();
    const tries = b.starts().length;
    await other.signIn();                                 // somebody pressed
    b.local.removeItem('authToken');
    await pass(DAY);
    const next = await b.tab().open();
    out({ left: !!lost.left, before, leaving, same: !!same.shown, other: other.holds, tries, next: !!next.shown });
    """.replace("WAIT", wait))
    assert got["left"] is True and json.loads(got["before"])["open"] is True and got["leaving"] == got["before"]
    assert got["same"] is False and got["other"] == [] and got["tries"] == 1
    assert got["next"] is True


def test_a_provider_that_does_not_answer_leaves_the_sign_in_page_after_ten_seconds():
    """The page stays where it is while the browser waits for the provider: with its form again, and not with a line that
    says where it goes. It is the one try."""
    got = _node("""
    await b.usedBefore();
    b.provider.hangs = true;
    const tab = b.tab();
    const p = await tab.open();
    await pass(8000);
    const before = { holds: p.holds.slice(), stops: p.stops || 0 };
    await pass(2000);
    const after = { holds: p.holds.slice(), stops: p.stops || 0, note: !!b.note() };
    await tab.open();
    out({ before, after, starts: b.starts().length });
    """)
    assert got["before"] == {"holds": [["out", "Contoso"]], "stops": 0}
    assert got["after"] == {"holds": [["out", "Contoso"], None], "stops": 1, "note": True} and got["starts"] == 1


def test_a_browser_that_cannot_keep_the_try_makes_none():
    """Its storage is full, or keeps nothing: the next page could not know of a try that did not come back."""
    got = _node("""
    await b.usedBefore();
    const p = await b.tab().open();
    out({ note: !!b.note(), starts: b.starts().length, holds: p.holds, left: p.left });
    """, "{ full: true }")
    assert got == {"note": True, "starts": 0, "holds": [["out", "Contoso"], None], "left": None}


@pytest.mark.parametrize("vault", ["reachable = false", "answers = false", "status = 503", "status = 429"])
def test_a_vault_that_does_not_answer_shows_its_sign_in_page_within_four_seconds_and_keeps_the_note(vault):
    got = _node("""
    await b.usedBefore();
    b.vault.VAULT;
    const p = await b.tab().open();
    await pass(4000);
    out({ holds: p.holds, left: p.left, note: !!b.note(), starts: b.starts().length, flow: p.ctx.sessionStorage.getItem('dv_sso_flow') });
    """.replace("VAULT", vault))
    assert got == {"holds": [["out", "Contoso"], None], "left": None, "note": True, "starts": 1, "flow": None}


# --------------------------------------------------------------------------- a no, and no loop

def test_a_no_shows_the_sign_in_page_without_a_word_and_is_the_last():
    got = _node("""
    await b.usedBefore();
    b.provider.knows = null;
    const tab = b.tab();
    const first = await tab.open();
    const holds = first.holds;
    const note = b.note();
    await pass(DAY);
    for (let i = 0; i < 5; i += 1) await tab.open();
    await b.tab().open();
    out({ shown: !!first.shown, holds, note, asked: b.provider.asked, starts: b.starts().length, toasts: b.toasts.length });
    """)
    assert got == {"shown": False, "holds": [], "note": None, "asked": 1, "starts": 1, "toasts": 1}


@pytest.mark.parametrize("answer", ["409", "404", "403"])
def test_a_vault_that_does_not_offer_it_any_more_is_asked_once(answer):
    """The switch off, an administrator now, a release that does not know it: no note is kept for another time."""
    got = _node("""
    await b.usedBefore();
    b.vault.status = ANSWER;
    const p = await b.tab().open();
    await pass(DAY);
    await b.tab().open();
    out({ note: b.note(), starts: b.starts().length, holds: p.holds, asked: b.provider.asked });
    """.replace("ANSWER", answer))
    assert got == {"note": None, "starts": 1, "holds": [["out", "Contoso"], None], "asked": 0}


@pytest.mark.parametrize("options", ["{}", "{ withLocks: false }"])
def test_five_tabs_opened_at_once_make_one_try(options):
    got = _node("""
    await b.usedBefore();
    b.provider.reachable = false;                         // it does not come back: nothing tells the others
    const tabs = [1, 2, 3, 4, 5].map(() => b.tab());
    const pages = await Promise.all(tabs.map((t) => t.open()));
    const again = await Promise.all(tabs.map((t) => t.open()));
    out({ starts: b.starts().length, left: pages.filter((p) => p.left).length, waiting: again.filter((p) => p.holds.length).length,
          ends: pages.filter((p) => !p.left).map((p) => p.holds[p.holds.length - 1]) });
    """, options)
    assert got["starts"] == 1 and got["left"] == 1 and got["waiting"] == 0
    assert got["ends"] == [None] * 4 or got["ends"] == []


def test_a_session_the_vault_ends_at_once_does_not_send_the_browser_round_and_round():
    """Whatever the provider answers: one page that keeps being sent back in and out asks at most once a minute, and a
    page whose session ended there not at all."""
    got = _node("""
    await b.usedBefore();
    const tab = b.tab();
    for (let i = 0; i < 10; i += 1) {
        const p = await tab.open();
        if (p.shown) await p.end(false, 'Your session has ended. Sign in again.', 'ended');
    }
    const inOne = b.starts().length;
    for (let i = 0; i < 10; i += 1) {                     // ten new tabs within the minute
        const p = await b.tab().open();
        if (p.shown) await p.end(false, 'Your session has ended. Sign in again.', 'ended');
    }
    out({ inOne, inAll: b.starts().length });
    """)
    assert got["inOne"] == 1 and got["inAll"] <= 2


# --------------------------------------------------------------------------- whose browser it is

@pytest.mark.parametrize("claims", ["{ idp: null }", "{ is_temporary: true }", "{ idp: undefined }"])
def test_a_sign_in_that_came_another_way_keeps_nothing_and_takes_the_earlier_note_away(claims):
    got = _node("""
    await b.usedBefore();
    const before = !!b.note();
    const p = await b.tab().open('#sso-quiet=no-such');
    b.vault.asked = [];
    await p.signIn(CLAIMS);
    out({ before, note: b.note(), asked: b.vault.asked.length });
    """.replace("CLAIMS", claims))
    assert got == {"before": True, "note": None, "asked": 0}


def test_where_it_is_not_offered_nothing_is_kept_and_nothing_said():
    got = _node("""
    b.vault.offers = false;
    await b.usedBefore();
    await b.tab().open();
    out({ note: b.note(), starts: b.starts().length, toasts: b.toasts });
    """)
    assert got == {"note": None, "starts": 0, "toasts": []}


def test_the_note_is_asked_for_once_for_a_sign_in_and_only_where_the_vault_says_that_there_is_one():
    """The request counts among an account's sign-in requests, a few a minute, and the page is loaded many times a day."""
    got = _node("""
    const loads = async (offers) => {
        b.vault.offers = offers;
        b.vault.asked = [];
        const tab = b.tab();
        const p = await tab.open();
        await p.signIn();
        for (let i = 0; i < 12; i += 1) {
            b.local.removeItem('dv_quiet_try');
            const q = await tab.open();
            await q.shows();
        }
        const asked = b.vault.asked.length;
        const note = !!b.note();
        await tab.page.end(true, undefined, '');
        return { asked, note };
    };
    const off = await loads(false);
    const on = await loads(true);
    // Turned off by an administrator while somebody is signed in: at the next load the browser keeps nothing.
    const tab = b.tab();
    const p = await tab.open();
    await p.signIn();
    const before = !!b.note();
    b.vault.offers = false;
    await p.shows();
    out({ off, on, before, after: b.note() });
    """)
    assert got == {"off": {"asked": 0, "note": False}, "on": {"asked": 1, "note": True}, "before": True, "after": None}


def test_the_next_person_of_a_browser_is_told_too():
    got = _node("""
    const tab = await b.usedBefore();
    await tab.page.signIn();
    const same = b.toasts.length;                         // the same person again: said once
    await tab.page.end(true, undefined, '');
    const p = await b.tab().open();
    await p.signIn({ sub: '8', username: 'bob' });
    out({ same, after: b.toasts.length });
    """)
    assert got == {"same": 1, "after": 2}


@pytest.mark.parametrize("tab", ["{ standalone: true }", "{ framed: true }"])
def test_neither_the_installed_app_nor_a_frame_makes_a_try(tab):
    got = _node("""
    await b.usedBefore();
    const p = await b.tab(TAB).open();
    out({ starts: b.starts().length, holds: p.holds });
    """.replace("TAB", tab))
    assert got == {"starts": 0, "holds": []}


# --------------------------------------------------------------------------- a computer people share

def test_not_on_this_computer_holds_whatever_part_of_the_storage_goes():
    """Kept twice: a refusal of the server may clear the page's storage, and a person the cookies."""
    got = _node("""
    const tab = await b.usedBefore();
    b.local.setItem('authToken', tab.page.ctx.authToken);
    tab.page.quiet.setNever(true);
    const at = { note: b.note(), never: tab.page.quiet.never(), cookie: b.cookieText };
    const seen = [];
    for (const lost of ['nothing', 'the storage', 'the cookies']) {
        const cookies = new Map(b.cookies);
        const held = b.local.getItem('dv_quiet_never');
        if (lost === 'the storage') b.local.held.clear();
        if (lost === 'the cookies') b.cookies.clear();
        const p = await b.tab().open();
        await p.signIn();                                 // through the provider, with a press
        b.local.removeItem('authToken');
        await pass(DAY);
        const q = await b.tab().open();
        seen.push([lost, !!b.note(), !!q.shown, q.quiet.never()]);
        cookies.forEach((v, k) => b.cookies.set(k, v));
        b.local.setItem('dv_quiet_never', held);
    }
    // Taken back: the browser keeps a note of the sign-in it is in, and goes by itself the next day.
    const p = await b.tab().open();
    await p.signIn();
    p.quiet.setNever(false);
    await pass(1000);
    const back = { note: !!b.note(), never: p.quiet.never() };
    b.local.removeItem('authToken');
    await pass(DAY);
    out({ at, seen, starts: b.starts().length, back, next: !!(await b.tab().open()).shown });
    """)
    assert got["at"]["note"] is None and got["at"]["never"] is True
    assert got["at"]["cookie"] == "dv_quiet_never=1; Path=/; SameSite=Strict; Max-Age=34560000; Secure"
    assert got["seen"] == [["nothing", False, False, True], ["the storage", False, False, True], ["the cookies", False, False, True]]
    assert got["starts"] == 0 and got["back"] == {"note": True, "never": False} and got["next"] is True


def test_not_on_this_computer_is_one_vaults_word():
    """A browser keeps one cookie jar for every vault of a host, whatever their ports: each cookie names its own."""
    got = _node("""
    b.cookies.set('dv_quiet_never', '1');
    b.cookies.set('dv_quiet_never_9443', '1');
    const p = await b.tab().open();
    const others = p.quiet.never();
    p.quiet.setNever(true);
    out({ others, never: p.quiet.never(), cookies: [...b.cookies.keys()] });
    """, "{ port: '8443' }")
    assert got == {"others": False, "never": True,
                   "cookies": ["dv_quiet_never", "dv_quiet_never_9443", "dv_quiet_never_8443"]}


# --------------------------------------------------------------------------- what came back

def test_only_an_answer_to_a_try_of_its_own_is_silent():
    """A refusal of a sign-in somebody pressed for is said as before, and its note stays."""
    got = _node("""
    await b.usedBefore();
    const p = await b.tab().open('#nothing');
    const says = (back) => { const note = b.local.getItem('dv_quiet_note'); const no = p.quiet.refused(back);
        const kept = !!b.note(); b.local.setItem('dv_quiet_note', note); return [no, kept]; };
    const { of } = b.note();
    out({ none: says(null), word: says({ kind: 'sso-quiet', value: 'no', flow: { quiet: true, of } }),
          wordAlone: says({ kind: 'sso-quiet', value: 'no', flow: null }),
          own: says({ kind: 'sso-error', value: 'state_unknown', flow: { quiet: true, of } }),
          code: says({ kind: 'sso', value: 'c', flow: { quiet: true, of } }),
          pressed: says({ kind: 'sso-error', value: 'no_account', flow: { quiet: false } }),
          stray: says({ kind: 'sso-error', value: 'no_account', flow: null }) });
    """)
    assert got == {"none": [False, True], "word": [True, False], "wordAlone": [True, True], "own": [True, False],
                   "code": [False, True], "pressed": [False, True], "stray": [False, True]}


# --------------------------------------------------------------------------- the first paint

_NOTE = {"dv_quiet_note": '{"provider":"p","label":"Contoso","note":"n","of":"s-1"}'}


@pytest.mark.parametrize("local, tab, address, hold", [
    (_NOTE, {}, "/", "out"),
    ({**_NOTE, "dv_quiet_try": '{"at":1,"open":false}'}, {}, "/", "out"),
    (_NOTE, {}, "/#vaults", "out"),
    ({}, {}, "/", None),
    ({**_NOTE, "authToken": "session.x.y"}, {}, "/", None),
    ({**_NOTE, "dv_quiet_try": '{"at":1,"open":true}'}, {}, "/", None),
    ({**_NOTE, "dv_quiet_never": "1"}, {}, "/", None),
    (_NOTE, {"dv_quiet_ended": "1"}, "/", None),
    (_NOTE, {"dv_signed_out_reason": ""}, "/", None),
    (_NOTE, {}, "/?room_invitation=abc", None),
    (_NOTE, {}, "/#sso-quiet=no", None),
    (_NOTE, {}, "/#sso-error=no_account", None),
    (_NOTE, {}, "/#reset=abc", None),
])
def test_the_first_picture_is_the_way_to_the_provider_only_where_a_try_is_coming(local, tab, address, hold):
    script = f"""
const area = (kept) => ({{ getItem: (k) => (k in kept ? kept[k] : null), setItem() {{}}, removeItem() {{}} }});
const url = new URL('https://vault.example{address}');
const set = {{}};
global.localStorage = area({json.dumps(local)});
global.sessionStorage = area({json.dumps(tab)});
global.location = {{ hash: url.hash, search: url.search, pathname: url.pathname, href: url.href }};
global.window = global;
global.performance = {{ getEntriesByType: () => [{{ type: 'navigate' }}] }};
global.document = {{ documentElement: {{ setAttribute: (k, v) => {{ set[k] = v; }}, removeAttribute() {{}}, classList: {{ add() {{}}, remove() {{}} }}, style: {{}}, dataset: {{}} }},
    addEventListener() {{}}, getElementById: () => null, querySelector: () => null, cookie: '' }};
global.addEventListener = () => {{}};
global.matchMedia = () => ({{ matches: false, addEventListener() {{}} }});
"""
    script += (ROOT / "static" / "js" / "auth-boot.js").read_text(encoding="utf-8")
    script += "\nconsole.log(JSON.stringify(set['data-sign-in-hold'] || null));"
    done = subprocess.run([NODE, "-"], input=script, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout.strip().splitlines()[-1]) == hold


# --------------------------------------------------------------------------- where the page calls it

def test_whoever_makes_an_account_or_sets_a_password_here_is_not_signed_in_as_the_browsers_last_person():
    """The page that follows loads the sign-in screen as any opening of the vault does: the note goes before that, at an
    invitation accepted, a password set by a link, and an account made for a secure room."""
    app = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    for begins, leaves in (("function _inviteAccepted(username) {", "_reloadToSignIn"),
                           ("function _resetDone(username, keys, factorsRemoved, says) {", "_reloadToSignIn")):
        body = app[app.index(begins):]
        body = body[:body.index("\n}\n")]
        assert body.index("QuietSignIn.forget()") < body.index(leaves), begins
    rooms = (ROOT / "static" / "js" / "rooms.js").read_text(encoding="utf-8")
    made = rooms[rooms.index("call('/room-invitations/accept'"):]
    assert made.index("QuietSignIn.forget()") < made.index("location.href = '/'")


def test_the_page_forgets_before_it_does_anything_else_at_a_sign_out():
    """static/js/app.js, logout, and the "Sign out" of the page that ended while the browser is still signed in
    (static/js/session-tabs.js): the first thing, before a request, a channel or a wait."""
    app = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    out = app[app.index("function logout(how, reason) {"):]
    out = out[:out.index("\n}\n")]
    forgets = out.index("QuietSignIn.ended(asked, reason, _reasonCode(reason), _appShown)")
    code = re.sub(r"//.*", "", out[:forgets])
    assert code.split() == ("function logout(how, reason) { const asked = _signOutAskedFor(how); "
                            "if (window.QuietSignIn)").split()
    tabs = (ROOT / "static" / "js" / "session-tabs.js").read_text(encoding="utf-8")
    still = tabs[tabs.index("function signOutStill() {"):]
    still = still[:still.index("\n    }\n")]
    assert still.index("QuietSignIn.ended(true)") < still.index("_signOutWhatIsHeld")
