"""Several messages read one after another are told to the vault together (static/js/chat.js sayUpTo, the SHIPPED file
run under Node with the stand-ins of tests/test_chat_one_question.py; the chat left for another one, in a browser:
tests/test_ui_chat_one_question.py).

The first read is told at once. What is read after it within a short pause is told as the pause ends, up to the last,
or at once when the person leaves: the page is hidden or closed, the window with the chat put away, the session ended.
On the page itself it is read the moment it is, and what is still to be told counts as on its way to the vault.
"""
from pathlib import Path

import pytest

from test_chat_new_until_read import _page

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

# The pauses are held until the test lets them end (``ends``); ``read(seq)``: a message comes and is read here.
HELD = """
const pauses = [];
const soon = ctx.setTimeout;
ctx.setTimeout = (fn, ms) => { if (ms < 2000 || ms > 8000) return soon(fn, ms);
    const t = { fn, ms, over: false }; pauses.push(t); return t; };
ctx.clearTimeout = (t) => { if (t && t.fn) t.over = true; else clearTimeout(t); };
const ends = async () => { const t = pauses.find((x) => !x.over); if (t) { t.over = true; t.fn(); await settle(); } };
const sent = [];                                        // [how far, whether the page may go before the answer]
let vaultSays = async () => ({});
const others = ctx.apiRequest;
ctx.apiRequest = async (path, o) => { if (!path.endsWith('/read')) return others(path, o);
    sent.push([JSON.parse(o.body).seq, !!o.keepalive]); return vaultSays(path); };
const read = async (...all) => { for (const seq of all) {
    const c = S.byId.get(C1); c.last_seq = seq; c.unread += 1;
    S.threads.get(C1).messages.push(line(seq)); Chat._acts.markRead(C1); await settle(); } };
const told = () => sent.map(([seq]) => seq);
await list(group(C1, %d, 6, 6, 0));
window_(C1);
"""


def _reads(body, people=50):
    return _page(HELD % people + body)


def test_the_first_is_told_at_once_and_the_next_ones_together():
    """Mutations: every read told by itself, the next ones never told or up to the first of them only (sayUpTo), or no
    pause after those told together (sayWaiting): caught, each."""
    out = _reads("""
await read(7, 8, 9);
const at_once = [told(), number(C1), S.byId.get(C1).last_read_seq];
await ends();
const then_ = told();
await read(10);
const paused = told();
await ends();
const next = told();
await ends();                                           // nothing was read in this one
const quiet = [told(), pauses.filter((t) => !t.over).length];
await read(11);
out({ at_once, then_, paused, next, quiet, again: told(), sent });
""")
    assert out["at_once"] == [[7], 0, 9], "read here at once"
    assert out["then_"] == out["paused"] == [7, 9] and out["next"] == [7, 9, 10]
    assert out["quiet"] == [[7, 9, 10], 0], "nothing to tell, and no pause without a read"
    assert out["again"] == [7, 9, 10, 11] and all(not leaving for _seq, leaving in out["sent"])


@pytest.mark.parametrize("people, ms", [(2, 2000), (50, 4000), (500, 8000)])
def test_the_pause_is_longer_the_more_people_there_are_and_never_long(people, ms):
    """Mutation: one of the two ends of it left out (pauseReads): caught."""
    assert _reads("await read(7); out(pauses.map((t) => t.ms));", people) == [ms]


@pytest.mark.parametrize("how", ["hidden", "closed", "put away", "signed out"])
def test_whoever_leaves_has_told_what_they_read(how):
    """Mutations: a way to leave that does not tell it (sayAllWaiting, setMinimized, reset), or told in a way that ends
    with the page: caught, each."""
    out = _reads("""
ctx.authToken = 'x';
await read(7, 8);
const how = '%s';
if (how === 'hidden') { ctx.document.hidden = true; on('visibilitychange'); }
if (how === 'closed') on('pagehide');
if (how === 'signed out') Chat.reset();
if (how === 'put away') {
    const js = fs.readFileSync('static/js/chat.js', 'utf8');
    const from = js.indexOf('    function setMinimized(min) {');
    Object.assign(ctx, { S: { float: { id: C1, minimized: false } }, saveFloat() {}, renderFloatTitle() {},
        floatEl: () => ({ classList: { toggle() {} } }), sayWaiting: (id) => log.push(['tells', id]) });
    vm.runInContext(js.slice(from, js.indexOf('\\n    }', from) + 6) + '; setMinimized(true);', ctx);
    out([says('tells')]);
}
const now = sent.slice();
await ends(); await ends();
out([now, told()]);
""" % how)
    if how == "put away":
        assert out == [[["c1111111-2222-4333-8444-555555555555"]]]
    else:
        assert out == [[[7, False], [8, True]], [7, 8]], "once, and it outlives the page"


def test_the_end_of_the_session_waits_for_what_was_read_and_for_nothing_else():
    """Or the session could be over before it is told. Mutations: reset says nothing of it, or logout does not wait for
    it: caught, each."""
    out = _reads("""
ctx.authToken = 'x';
await read(7);
const nothing = Chat.reset() || null;
S.ready = true; S.me = 'me';
await list(group(C1, 50, 7, 7, 0));
window_(C1);
await read(8, 9);
let answer = null;
vaultSays = () => new Promise((yes) => { answer = yes; });
let over = false;
Chat.reset().then(() => { over = true; });
await settle();
const before = over;
answer({});
await settle();
out({ nothing, told: told(), before, over, left: pauses.filter((t) => !t.over).length, next: S.saying.size });
""")
    assert out == {"nothing": None, "told": [7, 8, 9], "before": False, "over": True, "left": 0, "next": 0}
    js = (ROOT / "static" / "js" / "app.js").read_text(encoding="utf-8")
    assert "callsEnding.push(window.Chat.reset())" in js


def test_a_read_still_to_be_told_counts_as_on_its_way():
    """An answer that does not know of it does not bring the number back nor make the page tell it apart; once it is
    told the page asks what only the vault can count. Mutation: only those sent count (sayUpTo): caught."""
    out = _reads("""
await read(7, 8);
leave();
answers[C1] = group(C1, 50, 9, 7, 2, { missed_calls: 1 });      // what nobody told of: a call nobody answered
Chat._acts.askSoon(C1, 0);
await rest();
const while_ = [told(), number(C1), S.byId.get(C1).last_read_seq];
answers[C1] = group(C1, 50, 9, 8, 1, { missed_calls: 1 });
await ends();
await rest();
out({ while_, then_: [told(), number(C1), S.byId.get(C1).missed_calls], left: [S.saying.size, S.behind.size] });
""")
    assert out["while_"] == [[7], 0, 8]
    assert out["then_"] == [[7, 8], 1, 1] and out["left"] == [0, 0]


def test_what_was_read_in_a_chat_one_is_no_longer_in_is_told_to_nobody():
    """And one is told at once when they are back in it. Mutation: the waiting read kept (forget): caught."""
    out = _reads("""
await read(7, 8);
answers[C1] = Object.assign(new Error('gone'), { status: 404 });
Chat._acts.askSoon(C1, 0);
await rest();
const there = S.byId.has(C1);
await ends(); await ends();
const gone = told();
delete answers[C1];
await list(group(C1, 50, 9, 8, 1));
window_(C1);
S.threads.get(C1).messages.push(line(9));
Chat._acts.markRead(C1);
await settle();
out({ there, gone, back: told(), left: S.saying.size });
""")
    assert out == {"there": False, "gone": [7], "back": [7, 9], "left": 0}


def test_a_read_the_vault_does_not_know_of_is_told_once_and_asked_about_after():
    """Two answers that do not know of it come while it is on its way. Mutation: that one not counted as on its way
    (readBehind): caught."""
    out = _page("""
await list(group(C1, 2, 8, 7, 1, { kind: 'direct' }));
S.activeId = null;
let go = null;
vault = { 'conversations/C1/read': () => new Promise((yes) => { go = yes; }) };
answers[C1] = group(C1, 2, 8, 6, 2, { kind: 'direct' });
for (let i = 0; i < 2; i += 1) { Chat._acts.askSoon(C1, 0); await rest(); }
const reads = paths('/read').length, before = questions().filter((p) => !p.includes('/read')).length;
answers[C1] = group(C1, 2, 8, 7, 1, { kind: 'direct' });
go({});
await rest();
out([reads, questions().filter((p) => !p.includes('/read')).length - before, S.saying.size, S.behind.size]);
""")
    assert out == [1, 1, 0, 0]
