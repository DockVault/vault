"""What is new in a chat stays new until it was read, whatever comes between (static/js/chat.js, the SHIPPED file run
under Node with the stand-ins of tests/test_chat_one_question.py).

A page is told of a change once and asks once, so whatever it lets go of then does not come back by itself: a message
that came to somebody who was reading further up, or who left the chat as it came; a group they were taken out of and
put into again; a message deleted while the vault was busy.
"""
import pytest

from test_chat_one_question import _run

pytestmark = pytest.mark.unit

# The open chat in a window that draws, and says how far it was read as the page's does; ``view.stuckToBottom``.
OPEN = """
const window_ = (id) => { S.activeId = id;
    const view = { id, stuckToBottom: true, drawDraft() {}, renderChips() {}, changed(kind, of) {
        if (kind === 'messages' && of === id && view.stuckToBottom && Chat.visibleIn(id)) Chat._acts.markRead(id); } };
    S.threads.set(id, { messages: [], loaded: true, told: new Map(), emptied: new Set() });
    S.views.add(view); return view; };
const line = (seq, more) => Object.assign({ id: 'm' + seq, seq, kind: 'text', sender_id: 'p1', text: 'x' }, more);
const real = ctx.apiRequest;
let vault = {};                                         // path without its id and question -> what it answers
ctx.apiRequest = async (path, o) => {
    const key = Object.keys(vault).find((k) => path.startsWith('/chat/' + k.replace('C1', C1)));
    if (!key) return real(path, o);
    log.push(['asked', path, (o && o.body) ? JSON.parse(o.body) : null]);
    return vault[key](path, o); };
ctx.errorKind = () => 'busy';
const busy = () => { throw Object.assign(new Error('busy'), { status: 503 }); };
const paths = (end) => says('asked').filter(([path]) => path.includes(end));
const leave = () => { S.activeId = null; S.views.clear(); };
"""


def _page(body):
    return _run(OPEN + body)


def test_what_comes_below_somebody_who_reads_further_up_is_new_until_they_go_there():
    """Mutations: the place in the chat not looked at (readIn), or a page that comes back reads it all the same
    (cameBack): caught, each."""
    out = _page("""
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }));
const view = window_(C1);
view.stuckToBottom = false;
vault = { 'conversations/C1/messages': () => ({ conversation: group(C1, 2, 7, 6, 1, { kind: 'direct', listed: true }),
    messages: [line(7)] }) };
wrote(C1, 7);
const at_once = number(C1);
await rest();
const up = number(C1);
on('dockvault:front');
await rest();
const back = [number(C1), paths('/read').length];
S.activeId = C2;
await rest();
const left = number(C1);
S.activeId = C1;
view.stuckToBottom = true;
Chat._acts.markRead(C1);
await rest();
out({ at_once, up, back, left, end: number(C1), read: paths('/read').map(([, body]) => body), told: news.length });
""")
    assert out == {"at_once": 1, "up": 1, "back": [1, 0], "left": 1, "end": 0, "read": [{"seq": 7}], "told": 0}


def test_a_message_that_comes_as_its_chat_is_left_is_counted():
    """The vault has not heard yet that the one before it was read. Mutations: what comes in front of the person is not
    kept (arrived), or let go of by a read that did not reach it (markRead), or not looked at in such an answer
    (asItStands): caught, each."""
    out = _page("""
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }));
window_(C1);
const go = {};
vault = { 'conversations/C1/read': () => new Promise((yes) => { go.read = yes; }),
          'conversations/C1/messages': () => new Promise((yes) => { go.newer = yes; }) };
wrote(C1, 7);
await settle();
go.newer({ messages: [line(7)] });
await settle();                                         // drawn, and said to be read: that is slow to get there
wrote(C1, 8);
Chat._acts.markRead(C1);                                // the page scrolls, say
await settle();
leave();
go.newer({ conversation: group(C1, 2, 8, 6, 2, { kind: 'direct', listed: true }), messages: [line(8)] });
await settle();
const now = number(C1);
answers[C1] = group(C1, 2, 8, 7, 1, { kind: 'direct' });
go.read({});
await rest();
out([now, number(C1), S.byId.get(C1).last_read_seq]);
""")
    assert out == [1, 1, 7]


def test_what_only_the_vault_can_count_is_asked_once_it_knows_what_was_read():
    """A call nobody answered is in no event: only the answer counts it, and that one was written before the vault heard
    of the read. Mutation: not asked again after it (sayRead, readBehind): caught. And not for ever."""
    out = _page("""
await list(group(C1, 2, 7, 6, 1, { kind: 'direct' }));
window_(C1);
S.threads.get(C1).messages.push(line(7));
let go = null;
vault = { 'conversations/C1/read': () => new Promise((yes) => { go = yes; }) };
Chat._acts.markRead(C1);
leave();
answers[C1] = group(C1, 2, 8, 6, 2, { kind: 'direct', missed_calls: 1 });
Chat._acts.askSoon(C1, 0);
await rest();
const before = questions().filter((p) => !p.includes('/read')).length;
answers[C1] = group(C1, 2, 8, 7, 1, { kind: 'direct', missed_calls: 1 });
go({});
await rest();
await rest();
out({ asked: questions().filter((p) => !p.includes('/read')).length - before, number: number(C1),
      calls: S.byId.get(C1).missed_calls, left: [S.behind.size, S.saying.size] });
""")
    assert out == {"asked": 1, "number": 1, "calls": 1, "left": [0, 0]}


def test_a_read_the_vault_does_not_know_of_is_said_again_and_the_number_stays_meanwhile():
    """None is on its way: it was given up, say. Mutations: not said (readBehind), or the number as it was let go of
    (asItStands): caught, each."""
    out = _page("""
await list(group(C1, 2, 8, 7, 1, { kind: 'direct' }));
S.activeId = null;
let go = null;
vault = { 'conversations/C1/read': () => new Promise((yes) => { go = yes; }) };
answers[C1] = group(C1, 2, 8, 6, 2, { kind: 'direct' });
Chat._acts.askSoon(C1, 0);
await settle();
const now = [number(C1), paths('/read').map(([, body]) => body.seq)];
answers[C1] = group(C1, 2, 8, 7, 1, { kind: 'direct' });
if (go) go({});
await rest();
out([now, number(C1), paths('/read').length]);
""")
    assert out == [[1, [7]], 1, 1]


def test_a_message_heard_of_while_its_chat_is_open_outlives_an_answer_that_does_not_know_it():
    """Mutation: all that was heard of let go of by an answer while the chat is in front (asItStands): caught."""
    out = _page("""
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }));
window_(C1);
vault = { 'conversations/C1/messages': () => new Promise(() => {}) };
answers[C1] = group(C1, 2, 6, 6, 0, { kind: 'direct' });
wrote(C1, 7);
Chat._acts.askSoon(C1, 0);
await settle();
leave();
Chat._acts.askSoon(C1, 0);
await settle();
out(number(C1));
""")
    assert out == 1


def test_an_answer_from_before_a_read_does_not_take_ones_own_back():
    """The vault was too busy to take it, and an older answer comes before it is said again. Mutation: how far one has
    read taken from the answer (asItStands): the read is never said again, caught."""
    out = _page("""
await list(group(C1, 2, 7, 6, 1, { kind: 'direct' }));
ctx.setTimeout = (fn, ms) => setTimeout(fn, ms > 90 ? 40 : ms);
window_(C1);
S.threads.get(C1).messages.push(line(7));
let n = 0;
vault = { 'conversations/C1/read': () => { n += 1; if (n === 1) busy(); return {}; } };
Chat._acts.markRead(C1);
await settle();
answers[C1] = group(C1, 2, 7, 6, 1, { kind: 'direct' });
Chat._acts.askSoon(C1, 0);
await settle();
const own = S.byId.get(C1).last_read_seq;
await new Promise((r) => setTimeout(r, 120));
out([own, n]);
""")
    assert out == [7, 2]


@pytest.mark.parametrize("answer", [404, 200])
def test_taken_out_and_put_in_again_while_the_page_asks(answer):
    """The answer says that one is not in it any more, and is older than the second event. Mutation: what came during
    the question let go of with the chat (askNow): caught."""
    out = _page("""
await list(group(C1, 9, 6, 6, 0), group(C2, 9, 6, 6, 0));
hold = true;
on('dockvault:chat', { chat_event: 'members', conversation_id: C1, actor_id: 'p1' });
await rest();
on('dockvault:chat', { chat_event: 'members', conversation_id: C1, actor_id: 'p1', seq: 7 });
shown.lists.push([group(C1, 9, 7, 7, 0), group(C2, 9, 6, 6, 0)]);
answers[C1] = %d === 404 ? Object.assign(new Error('no'), { status: 404 }) : group(C1, 9, 7, 7, 0);
hold = false;
held.shift()();
await rest();
await rest();
out(S.conversations.some((c) => c.id === C1));
""" % answer)
    assert out is True


def test_an_older_answer_does_not_bring_back_a_chat_that_is_gone():
    """Mutation: the going not numbered with the questions (forget): caught."""
    out = _page("""
await list(group(C1, 9, 6, 6, 0), group(C2, 9, 6, 6, 0));
hold = true;
answers[C1] = group(C1, 9, 6, 6, 0);
Chat._acts.askSoon(C1, 0);
await settle();
hold = false;
vault = { 'conversations/C1/messages': () => { throw Object.assign(new Error('no'), { status: 404 }); } };
await Chat._acts.loadThread(C1);
held.shift()();
await rest();
out(S.byId.has(C1));
""")
    assert out is False


def test_nobody_is_named_for_a_message_of_somebody_this_page_does_not_know_yet():
    """Just put into the group, and the last line is another person's. Mutation: named by that line (tellNew,
    arrived): caught."""
    out = _page("""
await list(group(C1, 3, 6, 6, 0, { last_message: { seq: 6, text: 'hi', sender_name: 'name1' } }));
S.activeId = null;
wrote(C1, 7, { actor_id: 'just joined' });
const unknown = news.slice();
await list(group(C1, 3, 7, 7, 0));
wrote(C1, 8, { actor_id: 'p2' });
out([unknown, news[news.length - 1]]);
""")
    assert out == [["New message in The team"], "New message in The team from name2"]


def test_how_far_the_others_read_in_a_rooms_channel_only_grows():
    """Mutation: the answer's own taken (putConversation, a channel): caught."""
    out = _page("""
const channel = group(C1, 3, 6, 6, 0, { room_id: 'r1' });
S.channels.set(C1, channel);
S.byId.set(C1, channel);
on('dockvault:chat', { chat_event: 'read', conversation_id: C1, room_id: 'r1', actor_id: 'p1', seq: 6 });
answers[C1] = group(C1, 3, 6, 6, 0, { room_id: 'r1' });
Chat._acts.askSoon(C1, 0);
await rest();
out(S.channels.get(C1).members[1].last_read_seq);
""")
    assert out == 6


def test_a_busy_vault_is_asked_every_few_seconds_however_much_is_said_and_not_given_up():
    """Twenty messages while it answers none of the questions. Mutations: each of them asks at once, uses up the tries,
    or puts the next question off (askSoon): caught, each."""
    out = _page("""
const due = [];
ctx.setTimeout = (fn, ms) => { const at = { fn, ms }; due.push(at); return at; };
ctx.clearTimeout = (at) => { if (at) due.splice(due.indexOf(at), due.includes(at) ? 1 : 0); };
shown.lists.push([group(C1, 2, 6, 6, 0, { kind: 'direct' })]);
on('dockvault:chat-invitation');
due.shift().fn();
await settle();
answers[C1] = Object.assign(new Error('busy'), { status: 503 });
log.length = 0;
let first = null;
for (let i = 7; i < 27; i += 1) { wrote(C1, i); await settle(); first = first || due[0]; }
const burst = [questions().length, due.map((t) => t === first && t.ms >= 2000 && t.ms <= 4000)];
for (let i = 0; i < 4; i += 1) { due.shift().fn(); await settle(); }
const long = due[0].ms > 4000;
wrote(C1, 27);
const again = [due.length === 1 && due[0].ms <= 4000];
due.shift().fn();
await settle();
again.push(due.length === 1);                           // that one was not the last try
answers[C1] = group(C1, 2, 27, 6, 21, { kind: 'direct' });
due.shift().fn();
await settle();
out({ burst, long, again, number: number(C1), left: [due.length, S.asking.size] });
""")
    assert out == {"burst": [1, [True]], "long": True, "again": [True, True], "number": 21, "left": [0, 0]}


def test_what_a_busy_vault_never_answered_comes_with_the_next_change():
    """A deletion nobody will tell this page of again. Mutations: what could not be read not kept, for the next try or
    after the last one (askNow): caught, each."""
    out = _page("""
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }));
window_(C1);
S.threads.get(C1).messages.push(line(6));
let dead = true;
vault = { 'messages/m6': () => (dead ? busy() : { message: line(6, { text: null, deleted: true }) }),
          'conversations/C1': () => (dead ? busy() : { messages: [], conversation: group(C1, 2, 6, 6, 0,
              { kind: 'direct', listed: true }) }) };
on('dockvault:chat', { chat_event: 'update', conversation_id: C1, actor_id: 'p1', message_id: 'm6' });
await new Promise((r) => setTimeout(r, 200));
const tries = paths('messages/m6').length;
dead = false;
wrote(C1, 7);
Chat._acts.askSoon(C1, 0);
await rest();
out([tries, !!S.threads.get(C1).messages[0].deleted, S.asking.size]);
""")
    assert out[0] == 7 and out[1:] == [True, 0]


def test_a_changed_message_newer_than_those_here_comes_with_what_lies_between():
    """The question for the newer ones was not answered. Mutation: the changed one put on the page alone (readMessage),
    after which the page asks for what is newer than that one: caught."""
    out = _page("""
await list(group(C1, 2, 5, 5, 0, { kind: 'direct' }));
window_(C1);
S.threads.get(C1).messages.push(line(5));
let n = 0;
vault = { 'conversations/C1/messages': () => { n += 1; return n === 1 ? busy()
              : { messages: [line(6), line(7), line(8, { text: 'y' })] }; },
          'messages/m8': () => ({ message: line(8, { text: 'y' }) }) };
ctx.setTimeout = () => 0;
wrote(C1, 8);
await settle();
on('dockvault:chat', { chat_event: 'update', conversation_id: C1, actor_id: 'p1', message_id: 'm8' });
await settle();
out(S.threads.get(C1).messages.map((m) => m.seq + m.text));
""")
    assert out == ["5x", "6x", "7x", "8y"]


def test_a_message_deleted_while_it_is_on_its_way_is_deleted_here():
    """Its first answer was written before that. Mutation: the answer about the deletion let go of once the newer ones
    are read (readMessage): caught."""
    out = _page("""
await list(group(C1, 2, 5, 5, 0, { kind: 'direct' }));
window_(C1);
S.threads.get(C1).messages.push(line(5));
const go = [];
vault = { 'conversations/C1/messages': () => new Promise((yes) => go.push(yes)),
          'messages/m6': () => ({ message: line(6, { text: null, deleted: true }) }) };
wrote(C1, 6);
await settle();
on('dockvault:chat', { chat_event: 'update', conversation_id: C1, actor_id: 'p1', message_id: 'm6' });
await settle();
go[0]({ messages: [line(6)] });
await settle();
go[1]({ messages: [] });
await settle();
out([go.length, S.threads.get(C1).messages.map((m) => [m.seq, !!m.deleted])]);
""")
    assert out == [2, [[5, False], [6, True]]]


@pytest.mark.parametrize("how", ["another chat", "the page"])
def test_a_number_hidden_while_the_chat_was_open_comes_back_when_it_was_not_drawn(how):
    """The answer with the number came first, and the messages, asked for before it, only after the person had left:
    that answer is the older one and says no number. Mutation: not asked again (lookAgain, loadThread): caught."""
    out = _page("""
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }));
window_(C1);
let go = null;
vault = { 'conversations/C1/messages': () => new Promise((yes) => { go = yes; }) };
answers[C1] = group(C1, 2, 7, 6, 1, { kind: 'direct' });
on('dockvault:chat', { chat_event: 'message', conversation_id: C1, actor_id: 'p1' });      // a call's line: no number
await settle();
Chat._acts.askSoon(C1, 0);
await settle();
await rest();                                           // longer than the page looks after it (lookAgain)
const open_ = number(C1);
if (%s) { leave(); } else shown.front = false;
go({ conversation: group(C1, 2, 7, 6, 1, { kind: 'direct', listed: true }), messages: [line(7)] });
await rest();
out([open_, number(C1), S.unseen.size]);
""" % str(how == "another chat").lower())
    assert out == [0, 1, 0]


def test_a_group_deleted_for_oneself_elsewhere_still_shows_what_is_said_in_its_open_window():
    """It is in no list until then. Mutation: only the list asked for (changed): caught."""
    out = _page("""
await list(group(C2, 9, 6, 6, 0));
window_(C1);
S.threads.get(C1).messages.push(line(6));
let n = 0;
vault = { 'conversations/C1/messages': () => { n += 1; return n === 1 ? busy() : { messages: [line(7)] }; } };
wrote(C1, 7);
await rest();
out(S.threads.get(C1).messages.map((m) => m.seq));
""")
    assert out == [6, 7]


def test_a_chat_an_older_list_did_not_have_keeps_its_place():
    """Mutation: put before all others (setConversations): caught."""
    out = _page("""
await list(group(C2, 9, 6, 6, 0, { last_message_at: '2026-12-05T10:00:00Z' }));
const late = [];
const was = ctx.apiRequest;
ctx.apiRequest = (path, o) => (path === '/chat/conversations' ? new Promise((yes) => late.push(yes)) : was(path, o));
on('dockvault:chat-invitation');
await rest();
answers[C1] = group(C1, 9, 7, 6, 1);
on('dockvault:chat', { chat_event: 'members', conversation_id: C1, actor_id: 'p1' });
await rest();
late[0]({ conversations: [group(C2, 9, 6, 6, 0, { last_message_at: '2026-12-05T10:00:00Z' })], invitations: [] });
await rest();
out(S.conversations.map((c) => c.id === C1));
""")
    assert out == [False, True]


@pytest.mark.parametrize("stays", [False, True])
def test_a_chat_shown_in_passing_is_not_read_by_an_answer_that_comes_just_then(stays):
    """A notice of another chat opens the page, which shows the last one for a moment. Its new message is here already,
    and not read. Mutations: only messages that are not here looked at (asItStands), or nothing done about them a
    moment later (lookAgain): caught, each."""
    out = _page("""
await list(group(C1, 2, 7, 6, 1, { kind: 'direct' }));
S.threads.set(C1, { messages: [line(6), line(7)], loaded: true, told: new Map(), emptied: new Set() });
const first = number(C1);
S.activeId = C1;                                        // shown, and nothing drawn yet
waits.length = 0;
answers[C1] = group(C1, 2, 7, 6, 1, { kind: 'direct', muted: true });
Chat._acts.askSoon(C1, 0);
await Promise.resolve();
while (!S.byId.get(C1).muted) await Promise.resolve();
const shown_ = number(C1);
if (%s) S.activeId = null;
const looks = waits.filter((ms) => ms === 400).length;  // the vault is asked, or it is read, then: not at once
await rest();
out([first, shown_, number(C1), paths('/read').map(([, body]) => body.seq), S.unseen.size, looks]);
""" % str(not stays).lower())
    assert out == ([1, 0, 0, [7], 0, 1] if stays else [1, 0, 1, [], 0, 1])


@pytest.mark.parametrize("then", ["the other comes", "this one is pressed"])
def test_a_chat_is_not_in_front_while_another_one_is_on_its_way(then):
    """The page scrolls the last one to its end while the list is asked for: nobody has seen it. One pressed meanwhile
    is the one. Mutations: the one on its way not looked at (viewOf), or kept when one is pressed (openConversation):
    caught, each."""
    out = _page("""
ctx.Rooms = undefined;
await list(group(C1, 2, 7, 6, 1, { kind: 'direct' }), group(C2, 2, 6, 6, 0, { kind: 'direct' }));
const view = window_(C1);
S.threads.get(C1).messages.push(line(6), line(7));
Chat.want(C2);
answers[C1] = group(C1, 2, 7, 6, 1, { kind: 'direct', muted: true });
Chat._acts.askSoon(C1, 0);
await rest();
const passing = [Chat.visibleIn(C1), number(C1), paths('/read').length];
Chat._acts.openConversation(%s);
view.id = S.activeId;
out([passing, Chat.visibleIn(S.activeId), S.wanted]);
""" % ("C2" if then == "the other comes" else "C1"))
    assert out == [[False, 1, 0], True, None]


def test_a_number_hidden_while_the_chat_is_open_costs_no_question_once_it_is_read():
    """Drawn and read here; then the person leaves, and older messages come. Mutations: asked though the chat is still
    in front (lookAgain), or though it was read (markRead): caught, each."""
    out = _page("""
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }));
window_(C1);
const go = [];
vault = { 'conversations/C1/messages': () => new Promise((yes) => go.push(yes)) };
answers[C1] = group(C1, 2, 7, 6, 1, { kind: 'direct' });
on('dockvault:chat', { chat_event: 'message', conversation_id: C1, actor_id: 'p1' });
await settle();
Chat._acts.askSoon(C1, 0);
await settle();
const hidden = S.unseen.size;
log.length = 0;
go.shift()({ messages: [] });                           // written before the new one was there
await rest();
const front = paths('/conversations/' + C1).filter(([p]) => !p.endsWith('/read')).length;
Chat._acts.loadThread(C1, { after: 6 });
await settle();
go.shift()({ messages: [line(7)] });
await rest();
log.length = 0;
leave();
const older = Chat._acts.loadThread(C1, { before: 6 });
await settle();
go.shift()({ messages: [line(5)] });
await older;
await rest();
out([hidden, front, S.unseen.size, paths('').map(([p]) => p).filter((p) => !p.includes('/messages')).length]);
""")
    assert out == [1, 0, 0, 0]


def test_what_a_busy_vault_never_answered_is_asked_when_somebody_comes_back_to_the_chat():
    """The last try is over and nothing waits any more. Mutation: only a question with a time asked (askWaiting):
    caught."""
    out = _page("""
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }));
window_(C1);
S.threads.get(C1).messages.push(line(6));
let dead = true;
vault = { 'messages/m6': () => (dead ? busy() : { message: line(6, { text: null, deleted: true }) }),
          'conversations/C1': () => (dead ? busy() : { messages: [] }) };
on('dockvault:chat', { chat_event: 'update', conversation_id: C1, actor_id: 'p1', message_id: 'm6' });
await new Promise((r) => setTimeout(r, 200));
const before = paths('messages/m6').length;
await new Promise((r) => setTimeout(r, 60));
const still = paths('messages/m6').length;
dead = false;
on('dockvault:front');
await rest();
out([before === still, !!S.threads.get(C1).messages[0].deleted, S.asking.size]);
""")
    assert out == [True, True, 0]


def test_what_was_given_up_is_asked_once_more_when_the_vault_answers_again():
    """A message of one open chat, and the list, given up while the vault was busy; then another chat's question is
    answered. Mutations: not asked after it (askNow, askLeft), the list left out, or asked five times over: caught."""
    out = _page("""
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }), group(C2, 2, 6, 6, 0, { kind: 'direct' }));
window_(C1);
S.threads.get(C1).messages.push(line(6));
let dead = true, lists = 0;
const all = () => ({ conversations: [group(C1, 2, 6, 6, 0, { kind: 'direct' }),
    group(C2, 2, 7, 6, 1, { kind: 'direct', title: 'New name' })], invitations: [] });
const before = ctx.apiRequest;
ctx.apiRequest = async (path, o) => { if (path !== '/chat/conversations') return before(path, o);
    lists += 1; return dead ? busy() : all(); };
vault = { 'messages/m6': () => (dead ? busy() : { message: line(6, { text: null, deleted: true }) }),
          'conversations/C1': () => (dead ? busy() : { messages: [] }) };
on('dockvault:chat', { chat_event: 'update', conversation_id: C1, actor_id: 'p1', message_id: 'm6' });
on('dockvault:chat-invitation');
const quiet = () => new Promise((r) => setTimeout(r, 250));
await quiet();
const busy_ = [paths('messages/m6').length, lists];
wrote(C2, 7);                                           // this one is answered, those two are not yet
await quiet();
const once = [paths('messages/m6').length - busy_[0], lists - busy_[1]];
dead = false;
wrote(C2, 8);
await quiet();
out({ busy_, once, deleted: !!S.threads.get(C1).messages[0].deleted, title: S.byId.get(C2).title,
      left: [S.asking.size, S.listFailed] });
""")
    assert out == {"busy_": [7, 6], "once": [1, 1], "deleted": True, "title": "New name", "left": [0, 0]}


def test_what_was_given_up_is_asked_too_when_the_list_is_answered():
    """Mutation: only one chat's answer taken for a sign that the vault is there again (loadConversations): caught."""
    out = _page("""
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }));
window_(C1);
S.threads.get(C1).messages.push(line(6));
let dead = true;
vault = { 'messages/m6': () => (dead ? busy() : { message: line(6, { text: null, deleted: true }) }),
          'conversations/C1': () => (dead ? busy() : { messages: [] }) };
on('dockvault:chat', { chat_event: 'update', conversation_id: C1, actor_id: 'p1', message_id: 'm6' });
await new Promise((r) => setTimeout(r, 250));
dead = false;
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }));
await rest();
out([!!S.threads.get(C1).messages[0].deleted, S.asking.size]);
""")
    assert out == [True, 0]


@pytest.mark.parametrize("what", ["a new message", "a deletion"])
def test_what_comes_while_a_chat_is_opened_is_asked_again_when_the_vault_is_too_busy_for_it(what):
    """The first answer does not have it yet. Mutation: nobody told that it could not be read (follow): caught."""
    new = what == "a new message"
    out = _page("""
await list(group(C1, 2, 6, 5, 1, { kind: 'direct' }));
window_(C1);
S.threads.delete(C1);
let open_ = null, n = 0;
const late = (it) => { n += 1; return n === 1 ? busy() : it; };
vault = { 'messages/m6': () => late({ message: line(6, { text: null, deleted: true }) }),
          'conversations/C1/messages': (path) => (path.includes('after=') ? late({ messages: [line(7)] })
              : new Promise((yes) => { open_ = yes; })) };
Chat._acts.loadThread(C1);
await settle();
if (%s) wrote(C1, 7);
else on('dockvault:chat', { chat_event: 'update', conversation_id: C1, actor_id: 'p1', message_id: 'm6' });
await settle();
open_({ messages: [line(6)] });
await rest();
out([n, S.threads.get(C1).messages.map((m) => [m.seq, !!m.deleted]), S.asking.size]);
""" % str(new).lower())
    assert out == [2, [[6, False], [7, False]] if new else [[6, True]], 0]


@pytest.mark.parametrize("refused", ["none", "the group", "its messages"])
def test_what_one_did_to_a_group_elsewhere_stands_in_its_open_window(refused):
    """The line about it, though the vault was too busy at first. Mutations: not read (onNudge, members), or not asked
    again: caught, each."""
    out = _page("""
await list(group(C1, 9, 6, 6, 0));
window_(C1);
S.threads.get(C1).messages.push(line(6));
let one = 0, more = 0;
vault = { 'conversations/C1/messages': () => { more += 1; return '%s' === 'its messages' && more === 1 ? busy()
              : { messages: [line(7)] }; },
          'conversations/C1': () => { one += 1; return '%s' === 'the group' && one === 1 ? busy()
              : { conversation: group(C1, 9, 7, 6, 0, { listed: true, title: 'New name' }) }; } };
on('dockvault:chat', { chat_event: 'members', conversation_id: C1, actor_id: 'me', seq: 7 });
await rest();
out([S.threads.get(C1).messages.map((m) => m.seq), S.asking.size]);
""" % (refused, refused))
    assert out == [[6, 7], 0]


def test_a_list_that_was_given_up_is_asked_for_when_somebody_comes_back():
    """Mutation: only the chats in view looked at (cameBack): caught."""
    out = _page("""
await list(group(C2, 2, 6, 6, 0, { kind: 'direct' }));
let dead = true;
const before = ctx.apiRequest;
ctx.apiRequest = async (path, o) => { if (path !== '/chat/conversations') return before(path, o);
    return dead ? busy() : { conversations: [group(C1, 9, 6, 6, 0)], invitations: [] }; };
on('dockvault:chat-invitation');
await new Promise((r) => setTimeout(r, 250));
dead = false;
on('dockvault:front');
await rest();
out([S.byId.has(C1), S.listFailed]);
""")
    assert out == [True, 0]


def test_who_comes_back_to_a_large_group_does_not_wait_for_what_was_given_up():
    """Mutation: it waits its turn with all the others (askWaiting): caught."""
    out = _page("""
await list(group(C1, 200, 6, 6, 0));
window_(C1);
S.threads.get(C1).messages.push(line(6));
let dead = true;
vault = { 'messages/m6': () => (dead ? busy() : { message: line(6, { text: null, deleted: true }) }),
          'conversations/C1': () => (dead ? busy() : { messages: [] }) };
on('dockvault:chat', { chat_event: 'update', conversation_id: C1, actor_id: 'p1', message_id: 'm6' });
await new Promise((r) => setTimeout(r, 250));
dead = false;
ctx.setTimeout = () => 0;                               // nothing that waits comes due
on('dockvault:front');
await settle();
out(!!S.threads.get(C1).messages[0].deleted);
""")
    assert out is True


def test_a_read_elsewhere_up_to_before_a_message_only_heard_of_leaves_it_new():
    """Mutation: only what the answers counted looked at (readElsewhere): caught."""
    out = _page("""
await list(group(C1, 200, 6, 5, 1));
ctx.setTimeout = () => 0;
wrote(C1, 7);
on('dockvault:chat', { chat_event: 'read', conversation_id: C1, actor_id: 'me', seq: 6 });
out(number(C1) > 0);
""")
    assert out is True


def test_after_the_sign_out_nothing_is_asked_and_no_read_is_said_for_the_next_person():
    """Mutations: the waiting questions kept (reset), or the read said again whoever is there (sayRead): caught."""
    out = _page("""
await list(group(C1, 200, 7, 6, 1), group(C2, 2, 7, 6, 1, { kind: 'direct' }));
const due = [];
ctx.setTimeout = (fn) => { due.push(fn); return due.length; };
ctx.clearTimeout = () => {};
wrote(C1, 8);
vault = { 'conversations/': (path) => (path.endsWith('/read') ? busy() : {}) };
S.threads.set(C2, { messages: [line(7)], loaded: true });
Chat._acts.markRead(C2);
await settle();
const waiting = due.length;
Chat.reset();
S.ready = true;
S.me = 'somebody else';
S.byId.set(C2, group(C2, 2, 7, 7, 0));
log.length = 0;
due.forEach((fn) => fn());
await settle();
out([waiting, says('asked').length]);
""")
    assert out == [3, 0], "a question, a read to say again, and the pause after it"
