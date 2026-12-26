"""What the chat's page says it has read, and what it does not lose sight of (static/js/chat.js, the SHIPPED file run
under Node with stand-ins for the page, the vault's answers and the other parts of the page):

  * read is said with the number of the message it goes up to, so a notice of a newer one stays
    (static/js/push.js), and with whether the person looked at the conversation here;
  * the line of a call that nobody answered says that nobody is there before it is drawn, or a conversation left open
    on an empty desk would read it, and take "Missed call" off the phone (static/js/calls.js unanswered);
  * a conversation left open is read again the moment somebody uses the page;
  * a message half written is known to the sign-out (static/js/app.js logout), which says that it was not sent;
  * the first list is waited for where the vault is busy, and a group that cannot be read says nothing of a change made.
"""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]

PRELUDE = r"""
const fs = require('fs');
const vm = require('vm');
const settle = async () => { for (let i = 0; i < 20; i += 1) await new Promise((r) => setImmediate(r)); };
const C1 = 'c1111111-2222-4333-8444-555555555555';
const C2 = 'c2222222-2222-4333-8444-555555555555';

const heard = {};
const listen = (type, fn) => { (heard[type] = heard[type] || []).push(fn); };
const log = [];
const says = (kind) => log.filter((e) => e[0] === kind).map((e) => e.slice(1));
const shown = { front: true, lists: [], messages: {} };
const section = { classList: { contains: () => true } };
const ctx = {
    console, Promise, Math, JSON, Map, Set, Object, Array, Number, String, Error, Date, isFinite, encodeURIComponent,
    setTimeout: (fn, ms) => setTimeout(fn, Math.min(ms || 0, 5)), clearTimeout, crypto: globalThis.crypto,
    innerWidth: 1200, matchMedia: () => ({ matches: false }), addEventListener: listen,
    document: { getElementById: (id) => (id === 'chats-section' ? section : null), querySelector: () => null,
        querySelectorAll: () => [], addEventListener: listen, createElement: () => ({}), activeElement: null },
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    currentUser: { id: 'me', username: 'me' }, showToast() {}, navigateToSection() {}, navShow() {},
    apiRequest: async (path, o) => {
        log.push(['asked', path, (o && o.body) ? JSON.parse(o.body) : null]);
        if (path === '/chat/conversations') return { conversations: shown.lists.shift() || [], invitations: [] };
        const m = /^\/chat\/conversations\/([^/]+)\/messages\?/.exec(path);
        if (m) return { messages: shown.messages[m[1]] || [] };
        if (shown.refuses) throw new Error('refused');
        return {};
    },
    Live: { inFront: () => shown.front, seen: (...what) => { log.push(['seen', ...what]); }, news() {}, chime() {},
        away() {}, setCount() {}, oneNew: () => '' },
    Push: { listed: (all) => { log.push(['listed', all.map((c) => [c.id, c.unread, c.read_to])]); } },
    // As calls.js: the first word of an unanswered call that rang here makes the desk an empty one.
    Calls: { unanswered: (id) => { log.push(['unanswered', id]); shown.front = false; } },
};
ctx.window = ctx;
vm.createContext(ctx);
new vm.Script(fs.readFileSync('static/js/chat.js', 'utf8'), { filename: 'chat.js' }).runInContext(ctx);
const { Chat } = ctx;
const S = Chat._state;
S.ready = true;
S.me = 'me';
const on = (type, detail) => (heard[type] || []).forEach((fn) => fn({ detail }));
const conversation = (id, last, read, unread) => ({ id, kind: 'direct', title: 'ada', members: [], last_seq: last,
    last_read_seq: read, unread, muted: false });
const text = (seq) => ({ id: 'm' + seq, seq, kind: 'text', sender_id: 'ada', text: 'x' });
const callLine = (seq, id, outcome) => ({ id: 'm' + seq, seq, kind: 'system', sender_id: 'ada',
    system: { event: 'call', call: { id, outcome } } });
// The list as the vault answers it next, read; and a conversation's messages newer than those the page has.
const list = async (...all) => { shown.lists.push(all); on('dockvault:chat', { chat_event: 'message',
    conversation_id: 'x', actor_id: 'ada' }); await new Promise((r) => setTimeout(r, 15)); await settle(); };
const arrives = async (id, ...all) => { shown.messages[id] = all; S.threads.get(id).loaded = true;
    shown.lists.push(S.conversations.map((c) => Object.assign({}, c)));
    on('dockvault:chat', { chat_event: 'message', conversation_id: id, actor_id: 'ada' }); await settle(); };
// The conversation open on the page, drawn by a view that reads what it shows when somebody has it in front of them.
const open = (id) => { S.activeId = id; S.threads.set(id, { messages: [], loaded: true });
    S.views.add({ changed(kind, of) { if (kind === 'messages' && of === id) {
        const sees = Chat.visibleIn(id); log.push(['drawn', sees]); if (sees) on('dockvault:front'); } } }); };
const out = (o) => { process.stdout.write(JSON.stringify(o)); process.exit(0); };
"""


def _node(body: str):
    node = shutil.which("node")
    assert node, "Node is required: the page's own code must not be skipped"
    done = subprocess.run([node, "-"], input=PRELUDE + "(async () => {" + body + "})()"
                          ".catch((e) => { console.error(e && e.stack || e); process.exit(1); });",
                          capture_output=True, text=True, encoding="utf-8", timeout=60, cwd=str(ROOT))
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


def test_the_list_says_up_to_which_message_each_conversation_is_read():
    """To its end when nothing in it is new, though the last line is a call's that nobody has read; else as far as the
    person has read, here or anywhere, by whichever is further."""
    out = _node("""
S.activeId = null;
await list(conversation(C1, 9, 7, 0), conversation(C2, 5, 3, 2));
await list(conversation(C1, 9, 9, 0), conversation(C2, 6, 3, 3));
S.byId.get(C2).last_read_seq = 6;                       // read here since the next answer was asked for
S.byId.get(C2).unread = 0;
await list(conversation(C2, 7, 3, 4));
out({ listed: says('listed').map(([all]) => all.map((c) => c.slice(1))),
      seen: says('seen').map(([key, ...more]) => [key === 'chat:' + C1 ? 1 : 2, ...more]) });
""")
    assert out["listed"] == [[[0, 9], [2, 3]], [[0, 9], [3, 3]], [[0, 6]]]
    # The first answer after the sign-in tells nothing; then what is read, by number; what one is no longer in, whole.
    assert out["seen"] == [[1, 9], [1], [2, 6]]


def test_a_conversation_in_front_of_the_person_is_read_up_to_the_last_message_the_page_shows():
    out = _node("""
await list(conversation(C1, 6, 6, 0));
open(C1);
log.length = 0;
await arrives(C1, text(7), text(8));
out({ seen: says('seen'), read: says('asked').filter(([path]) => path.endsWith('/read')) });
""")
    assert out["seen"][0] == ["chat:c1111111-2222-4333-8444-555555555555", 8, True]
    assert [body for _, body in out["read"]] == [{"seq": 8}]


@pytest.mark.parametrize("outcome, empty", [("missed", True), ("cancelled", True), ("answered", False),
                                            ("declined", False)])
def test_the_line_of_a_call_nobody_answered_is_not_read_by_a_page_left_open(outcome, empty):
    out = _node("""
await list(conversation(C1, 6, 6, 0));
open(C1);
log.length = 0;
await arrives(C1, callLine(7, 'k1', '%s'));
const before = { told: says('unanswered'), drawn: says('drawn'), seen: says('seen'), order: log.map((e) => e[0]),
                 read: says('asked').filter(([path]) => path.endsWith('/read')).length };
shown.front = true;                                     // somebody comes back and moves the mouse
on('dockvault:front');
await settle();
out(Object.assign(before, { back: says('asked').filter(([path]) => path.endsWith('/read')).map(([, body]) => body) }));
""" % outcome)
    if empty:
        assert out["told"] == [["k1"]] and out["order"].index("unanswered") < out["order"].index("drawn")
        assert out["drawn"] == [[False]] and out["seen"] == [] and out["read"] == 0
    else:
        assert out["told"] == [] and out["drawn"] == [[True]] and out["read"] == 1
    assert out["back"] == [{"seq": 7}], "read once somebody is there"


def test_the_sign_out_learns_whether_a_message_would_be_lost():
    out = _node("""
const r = {};
await list(conversation(C1, 6, 6, 0));
r.nothing_open = Chat.unsent();
// What is being written in a conversation, open or not (one that is not there any more: C2).
const edited = (text) => ({ message: { id: 'm6', text: 'as it was' }, text });
for (const [name, id, d] of [
    ['empty', C1, { text: '  ' }], ['written', C1, { text: 'half a sen' }],
    ['edit_unchanged', C1, { edit: edited('as it was ') }], ['edit_emptied', C1, { edit: edited('') }],
    ['edit_unchanged_over_a_text', C1, { text: 'half a sen', edit: edited('as it was') }],
    ['file_chosen', C1, { files: [{ name: 'a.pdf' }] }],
    ['written_elsewhere', C2, { text: 'half a sen' }], ['file_chosen_elsewhere', C2, { files: [{ name: 'a.pdf' }] }],
]) {
    S.drafts.set(id, { text: '', files: [], replyTo: null, edit: null, ...d });
    r[name] = Chat.unsent();
    S.drafts.delete(id);
}
S.byId.get(C1).closed = true;                           // its room was closed: nothing can be sent any more
S.drafts.set(C1, { text: 'half a sen', files: [], replyTo: null, edit: null });
r.closed = Chat.unsent();
S.drafts.delete(C1);
S.byId.get(C1).closed = false;
S.threads.set(C1, { messages: [text(6)], loaded: true });
r.all_sent = Chat.unsent();
S.threads.get(C1).messages.push({ _local: true, client_id: 'x', _state: 'failed' });
r.not_with_the_vault = Chat.unsent();
Chat.reset();
r.signed_out = Chat.unsent();
out(r);
""")
    assert {k for k, v in out.items() if v} == {"written", "edit_emptied", "edit_unchanged_over_a_text", "file_chosen",
                                                "written_elsewhere", "file_chosen_elsewhere",
                                                "not_with_the_vault"}, out
    assert all(isinstance(v, bool) for v in out.values()), "whether, and nothing of what"


def test_the_first_list_of_conversations_is_waited_for_where_the_vault_is_busy():
    """One with very many people is made in its turn. Later ones are asked for again by the page itself
    (tests/test_chat_new_until_read.py). Mutation: the first not told to wait -> "could not be loaded", and Try again,
    for a list that was only late."""
    out = _node("""
const waits = [], real = ctx.apiRequest;
ctx.apiRequest = (path, o) => { if (path === '/chat/conversations') waits.push(!!(o && o.whenFree));
    return real(path, o); };
await list(conversation(C1, 6, 6, 0));
await list(conversation(C1, 6, 6, 0));
out(waits);
""")
    assert out == [True, False]


@pytest.mark.parametrize("removed, read, said, drawn", (
    (True, True, [], ["put", "drawn"]), (True, False, [], ["list", "drawn"]), (False, True, ["refused"], [])))
def test_somebody_removed_from_a_group_is_said_to_be_only_by_the_removal(removed, read, said, drawn):
    """Mutation: the removal and the read after it told as one -> a busy vault that did remove them is taken to have
    refused it."""
    out = _node("""
const js = fs.readFileSync('static/js/chat.js', 'utf8');
const cut = (from, to) => js.slice(js.indexOf(from), js.indexOf(to, js.indexOf(from)) + to.length);
const did = [], said = [], [removed, read] = %s;
Object.assign(ctx, { did, said, S: { asks: 0 }, c: { id: 'c' }, p: { id: 'p', username: 'max' },
    titleOf: () => 'Plans', showConfirm: async () => true, showToast: (text) => said.push(text), putConversation: () => did.push('put'),
    renderDetail: () => did.push('drawn'), refreshListSoon: () => did.push('list'),
    api: async (_path, o) => { if (!(o.method === 'DELETE' ? removed : read)) throw new Error('refused');
        return { conversation: {} }; } });
const button = "rm.addEventListener('click', ", pressed = cut(button, "\\n                });").slice(button.length, -2);
await vm.runInContext(cut('    async function showPeopleNow', '\\n    }\\n') + '(' + pressed + ')', ctx)();
out({ did, said });
""" % json.dumps([removed, read]))
    assert (out["said"], out["did"]) == (said, drawn)


def test_whoever_writes_as_the_session_ends_gets_each_text_back_with_where_it_belongs():
    """For the page that ended (static/js/kept-text.js): a message half written, a change begun, one the vault has not
    answered for. Not a change that changed nothing, nor one in a room that was closed."""
    out = _node("""
const edited = (text) => ({ message: { id: 'm6', text: 'as it was' }, text });
const draft = (d) => ({ text: '', files: [], replyTo: null, edit: null, ...d });
await list(conversation(C1, 6, 6, 0), Object.assign(conversation(C2, 3, 3, 0), { title: 'ben' }));
const none = Chat.unsentTexts();
S.drafts.set(C1, draft({ text: 'half a sen' }));
S.drafts.set(C2, draft({ text: '  ', edit: edited('as it was, and more') }));
S.threads.set(C2, { messages: [text(3), { _local: true, client_id: 'x', _state: 'failed', text: 'never arrived' }],
    loaded: true });
const all = Chat.unsentTexts();
S.drafts.set(C2, draft({ edit: edited('as it was ') }));
S.threads.get(C2).messages.pop();
S.byId.get(C1).closed = true;
out({ none, all, over: Chat.unsentTexts() });
""")
    assert out == {"none": [], "over": [],
                   "all": [{"from": "Message: ada", "text": "half a sen"},
                           {"from": "Message: ben", "text": "as it was, and more"},
                           {"from": "Message: ben", "text": "never arrived"}]}
