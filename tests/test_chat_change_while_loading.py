"""A change to a conversation that comes while its messages are being read is not lost (static/js/chat.js, the SHIPPED
file run under Node: the stand-ins of tests/test_chat_page_reads.py, with answers that come when the test says so).

The page is told of a change ("update") and reads the conversation again. While it was still reading it, for a message
that had just been sent, it took that answer for the new one: it had been asked for before the change, so the change
never showed. The sender of a file that could not be delivered was not told, and the one it did reach saw it on its way
for ever, until they opened the conversation again. Seen in a long run of the page tests, once in many. Now:

  * a change to the conversation is read once the answer on its way has come, and once however many changes come;
  * an answer that was asked for before another never replaces what that one said, so a message corrected or deleted
    meanwhile is not put back as it was;
  * the same holds while the conversation is read for the first time, for a new message as well.
"""
import pytest

from test_chat_page_reads import ROOT, _node

pytestmark = pytest.mark.unit

# Each question for the messages waits (``waiting``) until the test answers it: ``answer(messages)``, the oldest first.
HELD = """
const waiting = [];
const plain = ctx.apiRequest;
ctx.apiRequest = (path, o) => {
    if (!/\\/messages/.test(path)) return plain(path, o);
    log.push(['asked', path.replace(/^.*\\/messages/, '')]);
    return new Promise((yes, no) => waiting.push({ yes, no }));
};
const answer = async (what) => { waiting.shift().yes(what); await settle(); };
const asked = () => says('asked').map(([path]) => path).filter((p) => p[0] === '?' || p.startsWith('/m'));
const tell = async (kind, more) => { on('dockvault:chat', { chat_event: kind, conversation_id: C1, actor_id: 'ada',
    ...more }); await settle(); };
const shows = () => S.threads.get(C1).messages.map((m) => [m.id, m.text]);
const as = (seq, words) => Object.assign(text(seq), { text: words });
await list(conversation(C1, 6, 6, 0));
S.threads.set(C1, { messages: [as(6, 'first')], loaded: true });
log.length = 0;
"""


def test_a_change_that_comes_while_a_message_is_read_is_read_after_it():
    """The run that was red: the message's own nudge, then the one of its delivery that failed before the first was
    answered. Mutation: the load on its way taken for the new one (loadThread, ``changed``): caught."""
    out = _node(HELD + """
await tell('message');
await tell('update');
await tell('update');
const before = asked();
await answer({ messages: [as(7, 'on its way')] });
const after = asked();
await answer({ messages: [as(6, 'first'), as(7, 'not delivered')] });
const shown = shows();
await tell('message');                                  // new messages alone, after it: only what is newer is asked for
await tell('message');
await answer({ messages: [] });
await answer({ messages: [] });
out({ before, after, later: asked().slice(2), shows: shown, left: waiting.length });
""")
    assert out["before"] == ["?limit=50&after=6"]
    assert out["after"] == ["?limit=50&after=6", "?limit=50"], "read whole, once for both changes"
    assert out["later"] == ["?limit=50&after=7"] * 2
    assert out["shows"] == [["m6", "first"], ["m7", "not delivered"]] and out["left"] == 0


def test_a_change_is_read_also_when_the_answer_on_its_way_never_comes():
    out = _node(HELD + """
await tell('message');
await tell('update');
waiting.shift().no(new Error('gone'));
await settle();
await answer({ messages: [as(6, 'first'), as(7, 'not delivered')] });
out({ asked: asked(), shows: shows() });
""")
    assert out["asked"] == ["?limit=50&after=6", "?limit=50"]
    assert out["shows"] == [["m6", "first"], ["m7", "not delivered"]]


@pytest.mark.parametrize("late", ["the_conversation", "the_message"])
def test_an_older_answer_does_not_put_a_changed_message_back(late):
    """A message was corrected while the conversation was read, or corrected again while it was read itself, and the
    older answer came last. Mutation: the questions not numbered (newest): caught."""
    out = _node(HELD + """
await tell('update', %s);
await tell('update', { message_id: 'm6' });
const older = waiting.shift();
await answer({ message: as(6, 'corrected') });
older.yes({ messages: [as(6, 'first')], message: as(6, 'first') });
await settle();
out({ asked: asked(), shows: shows(), left: waiting.length });
""" % ("{}" if late == "the_conversation" else "{ message_id: 'm6' }"))
    assert out["asked"] == ["?limit=50" if late == "the_conversation" else "/m6", "/m6"]
    assert out["shows"] == [["m6", "corrected"]] and out["left"] == 0


@pytest.mark.parametrize("how", ["for_everybody", "gone"])
@pytest.mark.parametrize("read", ["again", "first"])
def test_a_message_deleted_while_its_conversation_is_read_does_not_come_back(read, how):
    """Its sender believes it gone: deleted for everybody, or not there any more for this person, while the answer on
    its way still has its text. Mutations: the questions not numbered (newest), or one that is gone not noted
    (takeAway); on a first read, the deletion passed over (onNudge): caught."""
    out = _node(HELD + """
await tell('update');
if ('%s' === 'first') Object.assign(S.threads.get(C1), { messages: [], loaded: false });
await tell('update', { message_id: 'm6' });
const older = waiting.shift();
if ('%s' === 'first') { older.yes({ messages: [as(6, 'secret')] }); await settle(); }
if ('%s' === 'gone') waiting.shift().no(Object.assign(new Error('gone'), { status: 404 }));
else waiting.shift().yes({ message: Object.assign(as(6, null), { deleted: true }) });
await settle();
older.yes({ messages: [as(6, 'secret')] });
await settle();
out({ shows: shows(), left: waiting.length });
""" % (read, read, how))
    assert out == {"shows": [] if how == "gone" else [["m6", None]], "left": 0}


def test_the_answer_to_what_was_sent_does_not_hide_what_became_of_it():
    """The file's delivery failed before the page had the answer to its own message. Mutation: the answer to a message
    sent taken for the newest (send): caught."""
    out = _node(HELD + """
Chat._send(C1, 'letter');
await settle();
await tell('update');
const own = waiting.shift();
const { client_id } = S.threads.get(C1).messages.find((m) => m._local);
const mine = (words) => Object.assign(as(7, words), { client_id });
await answer({ messages: [as(6, 'first'), mine('not delivered')] });
own.yes({ message: mine('on its way') });
await settle();
out({ shows: shows(), left: waiting.length });
""")
    assert out["shows"] == [["m6", "first"], ["m7", "not delivered"]] and out["left"] == 0


@pytest.mark.parametrize("kind", ["message", "update"])
def test_what_comes_while_a_conversation_is_first_read_is_not_lost(kind):
    """Mutation: a conversation still being opened passed over (onNudge): caught."""
    out = _node(HELD + """
await tell('update');                                    // asks for the whole conversation, as opening it does
Object.assign(S.threads.get(C1), { messages: [], loaded: false });
await tell('%s');
await answer({ messages: [as(6, 'first')] });
await answer({ messages: [as(6, 'first'), as(7, 'second')] });
out({ asked: asked(), shows: shows(), left: waiting.length });
""" % kind)
    assert out["asked"] == ["?limit=50", "?limit=50&after=6" if kind == "message" else "?limit=50"]
    assert out["shows"] == [["m6", "first"], ["m7", "second"]] and out["left"] == 0


def test_a_conversation_whose_first_answer_was_lost_is_not_filled_with_one_message():
    """It says that its messages could not be loaded, and offers to try again; one message alone would look like all of
    them. Mutations: that the first load worked not asked (loadThread's follow-up, onNudge): caught, each."""
    out = _node(HELD + """
await tell('update');
Object.assign(S.threads.get(C1), { messages: [], loaded: false });
await tell('message');
await tell('update', { message_id: 'm6' });
waiting.shift().no(new Error('gone'));
await settle();
out({ asked: asked(), shows: shows() });
""")
    assert out == {"asked": ["?limit=50"], "shows": []}


def test_a_message_deleted_while_the_connection_was_gone_goes_from_the_chat_in_view():
    """The page is told of nothing while its live connection is down (a laptop asleep), and asked only for newer
    messages when it was back: what somebody had deleted for everybody stayed on the page. A chat that is not in view is
    read when it is opened. Mutation: only what is newer asked for (catchUpThreads): caught."""
    out = _node(HELD + """
S.views.clear();
S.threads.set(C2, { messages: [as(3, 'elsewhere')], loaded: true });
S.views.add({ id: C1, changed() {}, read() {} });
S.roomsOnly = true;                                     // the list of chats is not what this looks at
on('dockvault:catch-up');
await settle();
const before = asked();
waiting.shift().yes({ messages: [] });
waiting.shift().yes({ messages: [] });
await settle();
await answer({ messages: [Object.assign(as(6, null), { deleted: true })] });
out({ before, asked: asked(), shows: shows(), left: waiting.length });
""")
    assert out["before"] == ["?limit=50&after=6", "?limit=50&after=3"]
    assert out["asked"] == out["before"] + ["?limit=50"]
    assert out["shows"] == [["m6", None]] and out["left"] == 0


def test_older_messages_asked_for_while_the_chat_is_read_are_read():
    """One read at a time: a press on "older messages" meanwhile was given the answer on its way, and brought nothing.
    Mutation: that it waits (loadOlder): caught."""
    source = (ROOT / "static" / "js" / "chat.js").read_text(encoding="utf-8")
    method = source[source.index("        async loadOlder() {"):source.index("        scrollToEnd(smooth) {")]
    out = _node("""
const got = await (async () => {
const t = { messages: [{ id: 'm6', seq: 6 }], loading: null };
const thread = () => t;
let over;
t.loading = new Promise((yes) => { over = yes; });
const loadThread = async (id, o) => { log.push(['older', t.loading === null, o]); };
const view = { id: C1, older: {}, scroller: { scrollHeight: 0, scrollTop: 0 }, %s };
const pressed = view.loadOlder();
await settle();
const meanwhile = says('older').length;
t.loading = null;
over();
await pressed;
return { meanwhile, asked: says('older'), off: view.older.disabled };
})();
out(got);
""" % method.rstrip())
    assert out == {"meanwhile": 0, "asked": [[True, {"before": 6}]], "off": False}


# What the page asks at each change elsewhere, with the last word on the page: the SHIPPED functions, cut out of their
# files with the counters they keep.
ELSEWHERE = {
    "the card of a group call": ("group_calls.js", "    async function refreshCard(", """
const G = { asks: 0, told: new Map(), cards: new Map() };
const offered = () => true, renderBars = () => {};""", "refreshCard('c1')",
                                 "{ call: { id: 'k1' } }", "{ call: null }", "G.cards.size"),
    "the recording notice": ("notice-banner.js", "    let asks = 0; ", """
const RECORDING = 'r', page = new Set();
const request = api, show = (b) => page.add(b.id), hide = (id) => page.delete(id);""", "checkRecording()",
                             "{ show: true }", "{ show: false }", "page.size"),
    "the notice of access to one's vaults": ("compliance.js", "    let accessAsks = 0; ", """
const ACCESS_BANNER = 'a', page = new Set(), call = api;
const window = { NoticeBanner: { show: (b) => page.add(b.id), hide: (id) => page.delete(id) } };""",
                                             "checkAccessBanner()", "{ unseen: [{ at: 1 }] }", "{ unseen: [] }",
                                             "page.size"),
    "an auditor's right": ("compliance.js", "    let standingAsks = 0; ", """
const CP = {}, window = {}, cmp = api, signedInUser = () => ({ role: 'user' });
const document = { getElementById: () => null, querySelector: () => null };
const renderAuditorBadge = () => {}, setCount = () => {};""", "refreshStanding()",
                           "{ grant: { live: true, status: 'active' } }", "{ grant: null }", "CP.live ? 1 : 0"),
}


@pytest.mark.parametrize("what", ELSEWHERE)
def test_elsewhere_too_the_answer_to_the_last_question_is_the_last_word(what):
    """Two changes, two questions, and the first is answered last: a group call that ended is not offered again with
    Join, and a notice that was read does not come back. Mutation: the order of the questions not looked at: caught,
    each."""
    name, begins, stand_ins, ask, older, newer, left = ELSEWHERE[what]
    source = (ROOT / "static" / "js" / name).read_text(encoding="utf-8")
    assert source.count(begins) == 1, "the function is not where it was"
    start = source.index(begins)
    function = source[start:source.index("\n    }\n", source.index("async function", start)) + 7]
    out = _node("""
const got = await (async () => {
const waiting = [];
const api = () => new Promise((yes) => waiting.push(yes));
%s
%s
const seen = [];
const first = %s;
const second = %s;
waiting[1](%s); await settle(); seen.push(%s);
waiting[0](%s); await settle(); seen.push(%s);
const third = %s;                                       // and a later question counts again
waiting[2](%s); await settle(); seen.push(%s);
return seen;
})();
out(got);
""" % (stand_ins, function, ask, ask, newer, left, older, left, ask, older, left))
    assert out == [0, 0, 1]
