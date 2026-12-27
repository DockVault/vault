"""One change in a chat is one question about that chat (static/js/chat.js, the SHIPPED file run under Node with the
stand-ins of tests/test_chat_page_reads.py; and the vault's answer, app/core/chat.py as_listed).

When a message arrived, every open page of every member asked for its whole list of chats, all in the same moment, and
again for each person who read it. Now:

  * the page asks for the one chat, with its last line and its number, and for the list only when it does not know it;
  * somebody else's read asks for nothing: the event says who read, and how far;
  * a chat that is not on the screen is asked for after a random wait that grows with its members, once for all that
    comes meanwhile, and once more for what came while the question was on its way;
  * the number, the line about it and the sound come with the event and do not wait; the answer corrects the number and
    tells nothing twice.
  * an event that was lost is made good by the list, read again at what is heard next once it is ten minutes old.
"""
import contextlib
import json
import uuid
from datetime import datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import event

from test_chat_core import (  # noqa: F401 -- the vault's own accounts and chats
    _db, _direct, _group, _list, _me, _page, _say, chat, room, world,
)
from test_chat_page_reads import _node
from test_chat_privacy import _set, told  # noqa: F401
from test_host_accounts import _insert

from app.api import chat_router as routes  # noqa: E402
from app.core.models import RoleEnum  # noqa: E402

pytestmark = pytest.mark.unit

START = """
const waits = [];
ctx.setTimeout = (fn, ms) => { if (ms > 20 && ms < 10000) waits.push(ms); return setTimeout(fn, Math.min(ms || 0, 5)); };
const answers = {};                                     // what the vault says of a chat, by its id; else as it was
const held = [];
let hold = false;
const plain = ctx.apiRequest;
ctx.apiRequest = async (path, o) => {
    const m = /^\\/chat\\/conversations\\/([^/]+)$/.exec(path);
    if (!m) return plain(path, o);
    log.push(['asked', path, null]);
    const says = () => { if (answers[m[1]] instanceof Error) throw answers[m[1]];
        return { conversation: Object.assign({ listed: true }, answers[m[1]] || S.byId.get(m[1])) }; };
    if (hold) await new Promise((go) => held.push(go));
    return says();
};
const news = [];
let rang = 0;
ctx.Live.news = (n) => news.push(n.text);
ctx.Live.chime = () => { rang += 1; };
ctx.Live.oneNew = (n) => (n === 1 ? 'New message' : `${n} new messages`);
const people = (n) => Array.from({ length: n }, (_, i) => ({ id: i ? 'p' + i : 'me', username: 'name' + i,
    last_read_seq: 0 }));
const group = (id, n, last, read, unread, more) => Object.assign(conversation(id, last, read, unread),
    { kind: 'group', title: 'The team', members: people(n), last_message_at: '2026-12-01T10:00:00Z' }, more);
const wrote = (id, seq, more) => on('dockvault:chat', Object.assign({ chat_event: 'message', conversation_id: id,
    actor_id: 'p1', seq, message_id: 'm' + seq }, more));
const rest = () => new Promise((r) => setTimeout(r, 40));
const questions = () => says('asked').map(([path]) => path.replace(C1, 'C1').replace(C2, 'C2'));
const number = (id) => S.byId.get(id).unread;
S.activeId = null;
"""


def _run(body):
    return _node(START + body)


def test_a_message_asks_for_its_one_chat_and_a_read_by_somebody_else_for_nothing():
    """Mutations: the list asked for (changed), or the chat asked for at a read (onNudge): caught, each."""
    out = _run("""
await list(group(C1, 30, 6, 6, 0), group(C2, 30, 6, 6, 0));
log.length = 0;
answers[C1] = group(C1, 30, 7, 6, 1);
wrote(C1, 7);
await rest();
const one = questions();
log.length = 0;
for (let i = 1; i <= 20; i += 1) on('dockvault:chat', { chat_event: 'read', conversation_id: C1, actor_id: 'p' + i,
    seq: 7 });
on('dockvault:chat', { chat_event: 'read', conversation_id: C1, actor_id: 'p3', seq: 5 });
await rest();
out({ one, reads: questions(), read: S.byId.get(C1).members.slice(0, 23).map((p) => p.last_read_seq) });
""")
    assert out["one"] == ["/chat/conversations/C1"]
    assert out["reads"] == []
    assert out["read"] == [0] + [7] * 20 + [0, 0]


def test_an_answer_from_before_a_read_does_not_take_it_back():
    """Mutation: what the answer says of the others taken as it is (neverBack): caught."""
    out = _run("""
await list(group(C1, 3, 6, 6, 0));
on('dockvault:chat', { chat_event: 'read', conversation_id: C1, actor_id: 'p1', seq: 6 });
answers[C1] = group(C1, 3, 7, 6, 1);
wrote(C1, 7, { actor_id: 'p2' });
await rest();
const one = S.byId.get(C1).members[1].last_read_seq;
await list(group(C1, 3, 7, 6, 1));
out([one, S.byId.get(C1).members[1].last_read_seq]);
""")
    assert out == [6, 6]


def test_the_wait_grows_with_the_members_and_is_none_for_two():
    """Mutations: no wait, or the same for all (spread): caught."""
    out = _run("""
let luck = 0.999;
ctx.Math = Object.assign(Object.create(Math), { random: () => luck, max: Math.max, min: Math.min });
const of = async (n) => { S.answered = false; await list(group(C1, n, 6, 6, 0)); waits.length = 0; wrote(C1, 7);
    await rest(); S.heard.clear(); return Math.round(Math.max(0, ...waits)); };
const longest = [await of(2), await of(10), await of(100), await of(200), await of(900)];
luck = 0.5;
out([...longest, await of(200)]);
""")
    assert out[0] == 0
    assert 390 <= out[1] <= 400 and 3990 <= out[2] <= 4000 and 7980 <= out[3] <= 8000 and out[4] == out[3]
    assert out[5] == 4000                   # by chance: not everybody's the same


def test_what_comes_meanwhile_is_one_question_and_what_comes_during_it_one_more():
    """Mutations: a question for each (askSoon), or none after the one on its way (askNow): caught."""
    out = _run("""
await list(group(C1, 200, 6, 6, 0));
log.length = 0;
answers[C1] = group(C1, 200, 9, 6, 3);
hold = true;
wrote(C1, 7); wrote(C1, 8); wrote(C1, 9);
await rest();
const first = questions().length;
answers[C1] = group(C1, 200, 11, 6, 5);
wrote(C1, 10); wrote(C1, 11);
await rest();
const during = questions().length;
hold = false;
held.shift()();
await rest();
out({ first, during, all: questions(), number: number(C1) });
""")
    assert (out["first"], out["during"]) == (1, 1)
    assert out["all"] == ["/chat/conversations/C1"] * 2 and out["number"] == 5


def test_the_number_and_the_sound_come_with_the_event_and_only_once():
    """The question is still waiting. Mutations: left to the answer (arrived), told again by it (asItStands): caught."""
    out = _run("""
await list(group(C1, 200, 6, 6, 0));
hold = true;
wrote(C1, 7);
const at_once = { number: number(C1), rang, news: news.slice() };
wrote(C1, 7);                                           // the same one, told twice
answers[C1] = group(C1, 200, 7, 6, 1, { last_message: { seq: 7, sender_name: 'name1' } });
await rest();
hold = false;
held.shift()();
await rest();
const after = { number: number(C1), rang, news: news.length };
wrote(C1, 8, { actor_id: 'me' });                       // written on another device
answers[C1] = group(C1, 200, 8, 8, 0);
await rest();
out({ at_once, after, mine: { number: number(C1), rang } });
""")
    assert out["at_once"] == {"number": 1, "rang": 1, "news": ["New message in The team from name1"]}
    assert out["after"] == {"number": 1, "rang": 1, "news": 1}
    assert out["mine"] == {"number": 0, "rang": 1}


def test_a_message_heard_of_after_the_question_was_answered_stays_counted():
    """The answer is from before the second message: the number does not fall and rise again, and rings no third time.
    Mutation: what was heard of not added (asItStands): caught."""
    out = _run("""
await list(group(C1, 200, 6, 6, 0));
const seen = [];
wrote(C1, 7);
answers[C1] = group(C1, 200, 7, 6, 1);
wrote(C1, 8);
S.views.add({ changed() { seen.push(number(C1)); } });
await rest();
seen.push('and');
shown.lists.push([group(C1, 200, 7, 6, 1)]);
on('dockvault:chat-invitation');
await rest();
answers[C1] = group(C1, 200, 8, 6, 2);
wrote(C1, 8);
S.asking.clear();
Chat._acts.askSoon(C1, 0);
await rest();
out({ low: Math.min(...seen.filter((n) => n !== 'and')), now: number(C1), rang, heard: S.heard.size });
""")
    assert out == {"low": 2, "now": 2, "rang": 2, "heard": 0}


def test_the_numbers_of_a_large_chat_do_not_wait_for_its_messages():
    """They are on their way for the first time, and take long. Mutation: waited for (askFor): caught."""
    out = _run("""
await list(group(C1, 200, 6, 6, 0));
const before = ctx.apiRequest;
ctx.apiRequest = (path, o) => (path.includes('/messages') ? new Promise(() => {}) : before(path, o));
Chat._acts.loadThread(C1);
answers[C1] = group(C1, 200, 7, 6, 1, { title: 'Renamed' });
wrote(C1, 7);
await rest();
out([S.byId.get(C1).title, number(C1)]);
""")
    assert out == ["Renamed", 1]


@pytest.mark.parametrize("what, number, rang", [("muted", 1, 0), ("deleted", 0, 1), ("a line about the group", 0, 0)])
def test_what_is_told_of_a_muted_chat_a_deleted_message_and_a_line_about_the_group(what, number, rang):
    """Mutations: a muted one rings (tellNew), every event counted (arrived, message_id): caught, each."""
    out = _run("""
const what = '%s';
await list(group(C1, 50, 6, 6, 0, { muted: what === 'muted' }));
answers[C1] = group(C1, 50, 7, 6, what === 'muted' ? 1 : 0, { muted: what === 'muted' });
wrote(C1, 7, what === 'a line about the group' ? { message_id: undefined } : {});
await rest();
out([number(C1), rang]);
""" % what)
    assert out == [number, rang]


def test_a_message_deleted_for_everybody_before_it_was_asked_for_goes_from_the_number_without_a_sound():
    """The chat is answered with its number and what is deleted out of the count, whatever came first. The next message
    rings as any other. Mutation: what was heard of stays counted whatever the answer says (lastCounted): caught."""
    out = _run("""
await list(group(C1, 200, 6, 6, 0), group(C2, 9, 3, 3, 0));
const badge = [];
ctx.Live.setCount = (what, n) => badge.push(n);
wrote(C1, 7);
wrote(C1, 7, { chat_event: 'update' });
answers[C1] = group(C1, 200, 7, 6, 0, { last_message: { seq: 7, deleted: true } });
await rest();
const gone = { number: number(C1), rang, badge: badge.slice(), heard: S.heard.size };
answers[C1] = group(C1, 200, 8, 6, 1);
wrote(C1, 8);
await rest();
out({ gone, next: [number(C1), rang, news.length], badge: badge.at(-1) });
""")
    assert out["gone"]["number"] == 0 and out["gone"]["rang"] == 1 and out["gone"]["heard"] == 0
    assert out["gone"]["badge"][0] == 1 and sorted(out["gone"]["badge"], reverse=True) == out["gone"]["badge"]
    assert out["next"] == [1, 2, 2] and out["badge"] == 1


def test_a_chat_one_deleted_for_oneself_comes_back_with_the_next_message_and_rings_once():
    """It is in no list, so the page does not know it: the list says how it stands. Mutations: not asked for (changed),
    or told again by the next answer (setConversations): caught, each."""
    out = _run("""
await list(group(C2, 9, 3, 3, 0));
log.length = 0;
shown.lists.push([group(C1, 9, 7, 6, 1), group(C2, 9, 3, 3, 0)], [group(C1, 9, 7, 6, 1), group(C2, 9, 3, 3, 0)]);
wrote(C1, 7);
await new Promise((r) => setTimeout(r, 60));
const back = { asked: questions(), number: number(C1), rang };
on('dockvault:chat-invitation');
await new Promise((r) => setTimeout(r, 60));
out({ back, after: [number(C1), rang] });
""")
    assert out["back"] == {"asked": ["/chat/conversations"], "number": 1, "rang": 1}
    assert out["after"] == [1, 1]


READS = """
let refuse = 0;
const sent = [];
const before = ctx.apiRequest;
ctx.apiRequest = async (path, o) => {
    if (!path.endsWith('/read')) return before(path, o);
    sent.push(JSON.parse(o.body).seq);
    if (refuse-- > 0) throw Object.assign(new Error('no'), { status: %s });
    return {};
};
const has = (seq) => { S.threads.set(C1, { messages: [{ id: 'm' + seq, seq }], loaded: true, emptied: new Set() }); };
await list(group(C1, 9, 7, 6, 1));
has(7);
"""


@pytest.mark.parametrize("status, times", [("503", 3), ("undefined", 3), ("404", 1)])
def test_a_read_the_vault_was_too_busy_for_is_said_again(status, times):
    """Else what was read here is new again on the person's other devices. A refusal is not said again. Mutations: said
    once, or a refusal said again too (sayRead): caught, each."""
    out = _run(READS % status + """
refuse = 2;
Chat._acts.markRead(C1);
await rest(); await rest();
out(sent);
""")
    assert out == [7] * times


def test_a_read_is_not_said_again_after_a_later_one_nor_for_ever():
    """Mutations: whatever was read since, or no end to it (sayRead): caught, each."""
    out = _run(READS % "503" + """
refuse = 1;
Chat._acts.markRead(C1);
has(8);
Chat._acts.markRead(C1);
await rest(); await rest();
const later = sent.splice(0);
refuse = 99;
has(9);
Chat._acts.markRead(C1);
await new Promise((r) => setTimeout(r, 200));
out([later, sent]);
""")
    assert out == [[7, 8], [9] * 6]


def test_the_chat_moves_to_the_top_with_its_answer():
    """Mutation: the list left in its order (putListed): caught."""
    out = _run("""
await list(group(C2, 9, 6, 6, 0, { last_message_at: '2026-12-02T10:00:00Z' }), group(C1, 9, 6, 6, 0));
answers[C1] = group(C1, 9, 7, 6, 1, { last_message_at: '2026-12-03T10:00:00.5Z',
    last_message: { seq: 7, text: 'hi' } });
wrote(C1, 7);
await rest();
out(S.conversations.map((c) => [c.id === C1, c.last_message ? c.last_message.text : null]));
""")
    assert out == [[True, "hi"], [False, None]]


def test_an_older_answer_never_wins_whether_of_the_list_or_of_the_one_chat():
    """Mutations: the list not numbered with the others, or taken whole (setConversations): caught."""
    out = _run("""
await list(group(C1, 9, 6, 6, 0));
let late = null;
const before = ctx.apiRequest;
ctx.apiRequest = (path, o) => (path === '/chat/conversations' ? new Promise((yes) => { late = yes; })
    : before(path, o));
on('dockvault:chat-invitation');
await rest();
answers[C1] = group(C1, 9, 7, 6, 1, { title: 'Renamed' });
wrote(C1, 7);
await rest();
late({ conversations: [group(C1, 9, 6, 6, 0)], invitations: [] });
await rest();
out([S.byId.get(C1).title, number(C1), S.conversations.length]);
""")
    assert out == ["Renamed", 1, 1]


def test_an_older_list_does_not_drop_a_chat_that_came_back_since():
    """Deleted for oneself, then written in again while the list was on its way. Mutation: the older list taken as it
    is (setConversations, later): caught."""
    out = _run("""
await list(group(C2, 9, 6, 6, 0));
const late = [];
const before = ctx.apiRequest;
ctx.apiRequest = (path, o) => (path === '/chat/conversations' ? new Promise((yes) => late.push(yes))
    : before(path, o));
on('dockvault:chat-invitation');
await rest();
answers[C1] = group(C1, 9, 7, 6, 1, { last_message_at: '2026-12-03T10:00:00Z' });
on('dockvault:chat', { chat_event: 'members', conversation_id: C1, actor_id: 'p1' });
await rest();
late[0]({ conversations: [group(C2, 9, 6, 6, 0)], invitations: [] });
await rest();
out(S.conversations.map((c) => c.id === C1));
""")
    assert out == [True, False]


def test_a_question_the_vault_did_not_answer_is_asked_again_later_each_time():
    """Too busy (503) for the first two. Mutations: not asked again (askNow), or at once (later): caught, each."""
    out = _run("""
ctx.setTimeout = (fn, ms) => { if (ms > 20 && ms < 90000) waits.push(ms);
    return setTimeout(fn, Math.min(ms || 0, 5)); };
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }));
log.length = 0;
waits.length = 0;
answers[C1] = Object.assign(new Error('busy'), { status: 503 });
ctx.document.hidden = true;
wrote(C1, 7);
await settle();
const first = questions().length;
await new Promise((r) => setTimeout(r, 8));
answers[C1] = group(C1, 2, 7, 6, 1, { kind: 'direct', last_message: { seq: 7, text: 'there after all' } });
await rest();
out({ first, all: questions().length, waits, line: S.byId.get(C1).last_message.text, left: S.asking.size });
""")
    assert out["first"] == 1 and out["all"] == len(out["waits"]) + 1 and out["left"] == 0
    assert out["line"] == "there after all"
    for n, ms in enumerate(out["waits"]):
        assert 2000 * 2 ** n <= ms <= 4000 * 2 ** n


@pytest.mark.parametrize("what, path", [("a chat", "/chat/conversations/C1"), ("the list", "/chat/conversations")])
def test_a_vault_that_never_answers_is_not_asked_for_ever(what, path):
    """Five times, then the next change asks. Mutation: no end to it (askNow, loadConversations): caught, each."""
    out = _run("""
const real = ctx.apiRequest;
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }));
ctx.errorKind = () => 'busy';
let n = 0;
ctx.apiRequest = async (path, o) => { if (path.replace(C1, 'C1') !== '%s') return real(path, o);
    n += 1; throw Object.assign(new Error('busy'), { status: 503 }); };
ctx.setTimeout = (fn, ms) => setTimeout(fn, Math.min(ms || 0, 5));
on(...('%s' === 'a chat' ? ['dockvault:chat', { chat_event: 'read', conversation_id: C1, actor_id: 'me' }]
    : ['dockvault:chat-invitation']));
await new Promise((r) => setTimeout(r, 200));
const many = n;
ctx.apiRequest = real;
shown.lists.push([group(C1, 2, 7, 6, 1, { kind: 'direct' })]);
on('dockvault:chat-invitation');
await rest();
out([many, number(C1)]);
""" % (path, what))
    assert out == [6, 1]


def test_the_open_chat_is_asked_for_again_when_the_vault_did_not_answer():
    """Mutation: what could not be read not asked again (changed): caught."""
    out = _run("""
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }));
S.threads.set(C1, { messages: [], loaded: true });
S.views.add({ id: C1, changed() {} });
let n = 0;
const real = ctx.apiRequest;
ctx.apiRequest = async (path, o) => { if (!path.includes('/messages')) return real(path, o);
    n += 1; if (n === 1) throw Object.assign(new Error('busy'), { status: 503 });
    return { conversation: null, messages: [] }; };
wrote(C1, 7);
await new Promise((r) => setTimeout(r, 200));
out([n, S.asking.size]);
""")
    assert out == [2, 0]


def test_who_is_in_a_chat_is_one_question_and_never_the_list():
    """Somebody joined, and was made its owner: one question for both. Mutation: asked at once by every page, or the
    list with it (onNudge, members): caught."""
    out = _run("""
await list(group(C1, 200, 6, 6, 0));
log.length = 0;
waits.length = 0;
answers[C1] = group(C1, 201, 8, 8, 0);
on('dockvault:chat', { chat_event: 'members', conversation_id: C1, actor_id: 'p1', seq: 7 });
on('dockvault:chat', { chat_event: 'members', conversation_id: C1, actor_id: 'p1', seq: 8 });
const at_once = questions().length;
await rest();
out({ at_once, all: questions(), waits: waits.length, people: S.byId.get(C1).members.length });
""")
    assert out == {"at_once": 0, "all": ["/chat/conversations/C1"], "waits": 1, "people": 201}


@pytest.mark.parametrize("muted, told", [(False, 1), (True, 0)])
def test_somebody_taken_out_is_told_so_once(muted, told):
    """Mutation: the line about it left out with the wait (askFor): caught."""
    out = _run("""
await list(group(C1, 50, 6, 6, 0, { muted: %s }), group(C2, 50, 6, 6, 0));
answers[C1] = Object.assign(new Error('no'), { status: 404 });
on('dockvault:chat', { chat_event: 'members', conversation_id: C1, actor_id: 'p1' });
await rest();
out([news.filter((n) => n.startsWith('You are no longer in')).length, S.byId.has(C1), S.asking.size]);
""" % str(muted).lower())
    assert out == [told, False, 0]


def test_an_invitation_that_changed_asks_for_the_list_and_not_for_the_group():
    """The invited person is not in it. Mutation: the group asked for (onNudge): caught."""
    out = _run("""
await list(group(C2, 9, 6, 6, 0));
log.length = 0;
let lists = 0;
const real = ctx.apiRequest;
ctx.apiRequest = async (path, o) => { if (path !== '/chat/conversations') return real(path, o);
    lists += 1; return { conversations: [group(C2, 9, 6, 6, 0)], invitations: [{ id: C1, title: 'New name' }] }; };
on('dockvault:chat', { chat_event: 'members', conversation_id: C1 });
await rest();
out([questions(), lists, S.invitations[0].title]);
""")
    assert out == [[], 1, "New name"]


@pytest.mark.parametrize("open_, known", [(False, False), (True, True)])
def test_a_chat_that_is_in_no_list_is_not_put_into_it_by_asking(open_, known):
    """The one that is open stays usable. Mutation: put into the list as any other (putConversation): caught."""
    out = _run("""
await list(group(C2, 9, 6, 6, 0));
answers[C1] = group(C1, 2, 6, 6, 0, { kind: 'direct', listed: false, last_message: null });
if (%s) S.wanted = C1;
Chat._acts.askSoon(C1, 0);
await rest();
out([S.conversations.map((c) => c.id === C1), S.byId.has(C1)]);
""" % str(open_).lower())
    assert out == [[False], known]


@pytest.mark.parametrize("refused, left", [(404, 0), (503, 1)])
def test_a_chat_one_was_taken_out_of_goes_and_one_the_vault_could_not_answer_for_stays(refused, left):
    """Mutation: any refusal taken for "gone", or none (askFor): caught."""
    out = _run("""
await list(group(C1, 9, 6, 6, 0), group(C2, 9, 6, 6, 0));
answers[C1] = Object.assign(new Error('no'), { status: %d });
wrote(C1, 7);
await rest();
out(S.conversations.filter((c) => c.id === C1).length);
""" % refused)
    assert out == left


def test_a_read_of_ones_own_asks_only_where_the_event_does_not_say_it_all():
    """Read here, or on another device to the end of what this page knows of: known. Not to the end, or no read but
    muted: asked. Mutations: every one asked for, or the end not looked at (readElsewhere): caught, each."""
    out = _run("""
await list(group(C1, 9, 6, 6, 0), group(C2, 9, 6, 3, 3));
log.length = 0;
on('dockvault:chat', { chat_event: 'read', conversation_id: C1, actor_id: 'me', seq: 6 });      // this page's
on('dockvault:chat', { chat_event: 'read', conversation_id: C1, actor_id: 'me', seq: 4 });      // an older one
await rest();
const here = questions();
answers[C2] = group(C2, 9, 6, 4, 2);
on('dockvault:chat', { chat_event: 'read', conversation_id: C2, actor_id: 'me', seq: 4 });      // another device's
await rest();
const part = [questions().length, number(C2)];
on('dockvault:chat', { chat_event: 'read', conversation_id: C2, actor_id: 'me', seq: 6 });
await rest();
const there = [questions().length, number(C2)];
on('dockvault:chat', { chat_event: 'read', conversation_id: C1, actor_id: 'me' });              // muted there
await rest();
out({ here, part, there, muted: questions().length });
""")
    assert out == {"here": [], "part": [1, 2], "there": [1, 0], "muted": 2}


def test_a_page_that_comes_back_to_the_front_does_not_wait():
    """Mutation: the waiting question left to its time (cameBack): caught."""
    out = _run("""
await list(group(C1, 200, 6, 6, 0));
open(C1);
S.views.add({ id: C1, changed() {} });
shown.front = false;
ctx.document.hidden = true;
shown.messages[C1] = [];
ctx.setTimeout = (fn, ms) => setTimeout(fn, ms);
log.length = 0;
wrote(C1, 7);
await settle();
const away = questions().length;
shown.front = true;
ctx.document.hidden = false;
on('dockvault:front');
await settle();
out([away, questions().filter((p) => p.includes('/messages')).length]);
""")
    assert out == [0, 1]


def test_opening_a_chat_takes_the_place_of_the_question_that_was_waiting():
    """Mutation: both asked (answered): caught."""
    out = _run("""
await list(group(C1, 200, 6, 6, 0));
ctx.setTimeout = (fn, ms) => setTimeout(fn, ms);
log.length = 0;
wrote(C1, 7);
const waiting = S.asking.size;
await Chat._acts.loadThread(C1);
out([waiting, S.asking.size, questions().length]);
""")
    assert out == [1, 0, 1]


# --------------------------------------------------------------------------- a list from long ago

# Ten minutes and a second go by. ``lists``: how often the list is asked for from here on; ``long``: the waits for it.
OLD = """
const long = [];
ctx.setTimeout = (fn, ms) => { if (ms > 10000) long.push(ms); return setTimeout(fn, Math.min(ms || 0, 5)); };
const lists = () => says('asked').filter(([path]) => path === '/chat/conversations').length;
const grown = (ms) => { S.listAt -= ms || 601000; };
await list(group(C1, 2, 6, 6, 0, { kind: 'direct' }), group(C2, 2, 6, 6, 0, { kind: 'direct' }));
log.length = 0;
"""


def test_a_list_from_long_ago_is_read_again_once_at_what_is_heard_in_any_chat():
    """What the page was not told of is in it: the number of a chat that stays quiet, a group one was taken out of.
    A list read since is left alone, however much is heard. Mutations: never read again, read at each message, or the
    ten minutes not looked at (refreshOldList): caught, each."""
    out = _run(OLD + """
ctx.Math = Object.assign(Object.create(Math), { random: () => 0.999, max: Math.max, min: Math.min });
wrote(C1, 7);
grown(598000);
wrote(C1, 8);
await rest();
const fresh = lists();
grown(3000);
shown.lists.push([group(C1, 2, 11, 6, 5, { kind: 'direct' }), group(C2, 2, 9, 6, 3, { kind: 'direct' })]);
wrote(C1, 9); wrote(C1, 10);
on('dockvault:chat', { chat_event: 'read', conversation_id: C1, actor_id: 'p1', seq: 10 });
wrote(C1, 11);
await rest();
const once = lists();
wrote(C1, 12);
await rest();
out({ fresh, once, after: lists(), quiet: number(C2), long });
""")
    assert out["fresh"] == 0 and out["once"] == 1 and out["after"] == 1 and out["quiet"] == 3
    assert len(out["long"]) == 1 and 59000 <= out["long"][0] <= 60000


def test_the_people_of_a_chat_do_not_read_their_old_lists_together():
    """By chance within a minute. Mutation: all after the same wait (refreshOldList): caught."""
    out = _run(OLD + """
let luck = 0.5;
ctx.Math = Object.assign(Object.create(Math), { random: () => luck, max: Math.max, min: Math.min });
grown();
wrote(C1, 7);
await rest();
luck = 0.25;
grown();
wrote(C1, 8);
await rest();
out(long);
""")
    assert out == [30000, 15000]


def test_a_page_in_which_nothing_is_heard_does_not_read_its_old_list():
    """No clock of its own: nothing waits either. Mutation: the next one set as the list comes: caught."""
    out = _run(OLD + """
grown();
await rest();
out([lists(), S.listTimer === null, long.length]);
""")
    assert out == [0, True, 0]


@pytest.mark.parametrize("old, times", [(True, 1), (False, 0)])
def test_the_person_who_comes_back_to_an_old_list_gets_it_read_now(old, times):
    """Not after the wait of what was heard meanwhile, and once with it. Mutations: not at the coming back (cameBack),
    after the long wait, or a second time (refreshOldList): caught, each."""
    out = _run(OLD + """
ctx.setTimeout = (fn, ms) => { if (ms > 10000) { long.push(ms); return setTimeout(fn, 60000); }
    return setTimeout(fn, Math.min(ms || 0, 5)); };
if (%s) grown();
ctx.Math = Object.assign(Object.create(Math), { random: () => 0.999, max: Math.max, min: Math.min });
wrote(C1, 7);
await rest();
const before = lists();
on('dockvault:front');
on('focus');
await rest();
on('dockvault:front');
await rest();
out([before, lists(), S.listTimer === null]);
""" % str(old).lower())
    assert out == [0, times, True]


def test_an_old_list_the_vault_was_too_busy_for_is_asked_for_later_each_time_and_not_for_ever():
    """As any list. What is heard meanwhile adds no question. Mutation: the time taken from the last answer in place of
    the last question (loadConversations): caught."""
    out = _run(OLD + """
ctx.errorKind = () => 'busy';
let n = 0;
const real = ctx.apiRequest;
ctx.apiRequest = async (path, o) => { if (path !== '/chat/conversations') return real(path, o);
    n += 1; throw Object.assign(new Error('busy'), { status: 503 }); };
answers[C1] = Object.assign(new Error('busy'), { status: 503 });
grown();
wrote(C1, 7);
await new Promise((r) => setTimeout(r, 200));
const many = n;
wrote(C1, 8); wrote(C1, 9);
await new Promise((r) => setTimeout(r, 200));
out([many, n]);
""")
    assert out == [6, 6]


def test_somebody_with_only_rooms_has_no_list_to_read_again():
    """The vault refuses it to them. Mutation: asked for all the same (refreshOldList): caught."""
    out = _run(OLD + """
S.roomsOnly = true;
grown();
on('dockvault:chat', { chat_event: 'message', conversation_id: C1, actor_id: 'p1', seq: 7, room_id: 'r' });
on('dockvault:front');
await rest();
out(lists());
""")
    assert out == 0


# --------------------------------------------------------------------------- the vault's answer

def _one(w, who, cid):
    with _db(w) as db:
        conv, member = chat.membership(db, cid, who)
        return chat.as_listed(db, _me(db, who), conv, member)


@pytest.fixture
def kinds(room):  # noqa: F811
    """bob's chats, one of every kind: name -> (id, whether it is in his list)."""
    w = room
    two, _ = _direct(w, w.ada, w.bob)
    _say(w, w.ada, two, "one")
    _say(w, w.ada, two, "two")
    out = {"two people": (two, True)}
    out["with files last"] = (_group(w, w.ada, "files", [w.bob]), True)
    files = _say(w, w.ada, out["with files last"][0], "see these")
    for at, whose in enumerate((w.bob, w.bob, w.cy)):                    # two copies of his own, one of somebody else
        _insert(w, "chat_attachments", message_id=files, holder_id=whose, state="failed", size_bytes=1, position=at)
    out["last deleted"] = (_group(w, w.ada, "deleted", [w.bob]), True)
    _say(w, w.ada, out["last deleted"][0], "first")
    gone = _say(w, w.ada, out["last deleted"][0], "a slip")
    out["last deleted for oneself"] = (_group(w, w.ada, "hidden", [w.bob]), True)
    _say(w, w.ada, out["last deleted for oneself"][0], "first")
    hidden = _say(w, w.ada, out["last deleted for oneself"][0], "not for me")
    out["muted"] = (_group(w, w.ada, "muted", [w.bob]), True)
    _say(w, w.ada, out["muted"][0], "quiet")
    out["one's own"] = (_group(w, w.bob, "own", [w.ada]), True)
    out["somebody left"] = (_group(w, w.ada, "left", [w.bob, w.cy]), True)
    out["cleared"] = (_group(w, w.ada, "cleared", [w.bob]), False)
    _say(w, w.ada, out["cleared"][0], "old")
    out["cleared, then written in"] = (_group(w, w.ada, "again", [w.bob]), True)
    _say(w, w.ada, out["cleared, then written in"][0], "old")
    with _db(w) as db:
        chat.delete(db, _me(db, w.ada), gone, "everyone")
        chat.delete(db, _me(db, w.bob), hidden, "me")
        chat.set_muted(db, _me(db, w.bob), out["muted"][0], True)
        chat.leave(db, _me(db, w.cy), out["somebody left"][0])
        for name in ("cleared", "cleared, then written in"):
            chat.clear_for_me(db, _me(db, w.bob), out[name][0])
    _say(w, w.ada, out["cleared, then written in"][0], "new")
    return w, out


def test_the_answer_for_one_chat_is_the_lists_own_row(kinds):
    """For every kind of chat, and with the messages too. One in no list says so and has neither line nor number.
    Mutations: answered without them (as_listed), or an unlisted one called listed: caught."""
    w, chats = kinds
    rows = {c["id"]: c for c in _list(w, w.bob)}
    assert set(rows) == {str(cid) for cid, listed in chats.values() if listed}
    for name, (cid, listed) in chats.items():
        one = _one(w, w.bob, cid)
        assert _page(w, w.bob, cid)["conversation"] == one, name
        assert one.pop("listed") is listed, name
        if listed:
            assert one == rows[str(cid)], name
        else:
            assert one["last_message"] is None and one["unread"] == 0, name
    said = {name: _one(w, w.bob, cid) for name, (cid, _listed) in chats.items()}
    assert said["two people"]["unread"] == 2 and said["two people"]["last_message"]["text"] == "two"
    assert said["with files last"]["last_message"]["files"] == 2
    assert said["last deleted"]["last_message"]["deleted"] and said["last deleted"]["last_message"]["text"] is None
    assert said["last deleted for oneself"]["last_message"]["text"] == "first"
    assert said["muted"]["muted"] is True and "invited" in said["one's own"]
    assert said["cleared, then written in"]["last_message"]["text"] == "new"


@contextlib.contextmanager
def _asked(db):
    """Every statement the database is asked meanwhile, with its values."""
    asked, engine = [], db.get_bind()

    def heard(_conn, _cursor, statement, values, _context, _many):
        asked.append((" ".join(statement.split()), repr(values)))
    event.listen(engine, "before_cursor_execute", heard)
    try:
        yield asked
    finally:
        event.remove(engine, "before_cursor_execute", heard)


def _reads(asked, what):
    return [s for s, _values in asked if what in s]


# How chat._usernames asks (the photos' and the marks' questions read no names).
NAMES = "SELECT users.id AS users_id, users.username AS users_username FROM users WHERE users.id IN"


@pytest.mark.parametrize("name, alone, with_messages", [("two people", 6, 6), ("muted", 6, 6), ("one's own", 7, 7)])
def test_nothing_is_read_twice_for_one_chat(kinds, name, alone, with_messages):
    """The seat is read once and gives the answer, nobody's name is asked for beside the members', who were just read
    with theirs, and the last message is not asked for where the messages were. Whom was invited is asked for the
    owner alone. Mutations: the seat read again (as_listed through the list), the names of the last line's or of the
    messages' senders asked for again (known not given), the newest message or its files read again (newest, files not
    given), the invitations asked for whoever reads: caught, each."""
    w, chats = kinds
    cid = chats[name][0]
    with _db(w) as db:
        me = _me(db, w.bob)
        with _asked(db) as one:
            chat.as_listed(db, me, *chat.membership(db, cid, w.bob))
    with _db(w) as db:
        me = _me(db, w.bob)
        with _asked(db) as page:
            got = chat.page(db, me, cid)
    assert got["messages"] and all(x["sender_name"] for x in got["messages"] if x["kind"] == "text")
    for asked in (one, page):
        assert len(set(asked)) == len(asked), [s for s in asked if asked.count(s) > 1]
        assert len(_reads(asked, "FROM chat_conversations JOIN chat_members")) == 1
        assert not _reads(asked, NAMES)
    assert (len(one), len(page)) == (alone, with_messages)


def test_the_people_of_all_chats_are_read_at_once_and_each_once(kinds):
    """Two statements for the list, however many chats: the seats, then the people in them, each once. One for a chat
    alone. Mutations: the people read with every seat of theirs, or for each chat: caught."""
    w, chats = kinds
    with _db(w) as db:
        me = _me(db, w.bob)
        with _asked(db) as asked:
            assert len(chat.list_for(db, me)) == sum(listed for _cid, listed in chats.values()) > 5
        convs = [chat.membership(db, cid, w.bob)[0] for cid, _listed in chats.values()]
        with _asked(db) as people:
            got = chat._people_in(db, me, convs)
        with _asked(db) as alone:
            one = chat._people_in(db, me, convs[:1])
    assert len(asked) == 9
    assert len(people) == 2 and set(got.persons) == {str(w.ada), str(w.bob)}
    assert len(alone) == 1 and one.persons == got.persons and one.seats == {
        str(convs[0].id): got.seats[str(convs[0].id)]}


def test_somebody_deleted_between_the_two_statements_is_left_out(kinds):
    """Their seat was read and they are gone when the people are. Mutation: looked up all the same: caught."""
    w, chats = kinds
    with _db(w) as db:
        me = _me(db, w.bob)
        conv, member = chat.membership(db, chats["two people"][0], w.bob)
        people = chat._people_in(db, me, [conv])
        del people.persons[str(w.ada)]
        out = chat.conversation_dict(db, me, conv, member, people=people)
    assert [p["username"] for p in out["members"]] == ["bob"] and out["title"] == "Conversation"


def test_a_page_that_ends_before_the_newest_message_still_shows_the_newest_in_the_list(room):  # noqa: F811
    """Older messages, or the first of many new ones: the chat's last line is the newest there is, not the last of
    the page; and so it is where the page asked for has no message. Mutation: the last message of the page taken
    whatever was asked: caught, for each of the three."""
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    for text in ("one", "two", "three", "four"):
        _say(w, w.ada, cid, text)
    seqs = [x["seq"] for x in _page(w, w.bob, cid)["messages"]]
    for asked, texts in (({}, ["one", "two", "three", "four"]), ({"after": seqs[1]}, ["three", "four"]),
                         ({"before": seqs[2]}, ["one", "two"]), ({"after": 0, "limit": 2}, ["one", "two"]),
                         ({"after": seqs[-1]}, [])):
        got = _page(w, w.bob, cid, **asked)
        assert [x["text"] for x in got["messages"]] == texts, asked
        assert got["conversation"]["last_message"]["text"] == "four", asked


def test_what_is_said_while_an_answer_is_made_is_not_counted_in_it(room, monkeypatch):  # noqa: F811
    """The page adds what it hears of after the last message an answer names (lastCounted): counted in the answer as
    well, one message was two new ones. Mutation: everything counted (upto): caught."""
    w = room
    cid = _group(w, w.ada, "Plans", [w.bob, w.cy])
    _say(w, w.ada, cid, "one")
    people = chat._people_in

    def and_somebody_writes(*asked):
        monkeypatch.setattr(chat, "_people_in", people)
        _say(w, w.cy, cid, "two")
        return people(*asked)
    monkeypatch.setattr(chat, "_people_in", and_somebody_writes)
    got = _page(w, w.bob, cid)
    assert [x["text"] for x in got["messages"] if x["kind"] == "text"] == ["one"]
    assert (got["conversation"]["last_message"]["text"], got["conversation"]["unread"]) == ("one", 1)
    assert _page(w, w.bob, cid)["conversation"]["unread"] == 2


def test_somebody_who_is_gone_from_the_chat_keeps_their_name_in_it(room):  # noqa: F811
    """Whoever is no member now, whose account is not active either, is asked for by their id, and by theirs alone.
    Mutation: a name not among the members'
    is left out (_names_for): caught."""
    w = room
    cid = _group(w, w.ada, "left", [w.bob, w.cy])
    said = _say(w, w.cy, cid, "bye")
    with _db(w) as db:
        chat.leave(db, _me(db, w.cy), cid)
        _me(db, w.cy).is_active = False
        db.commit()
    line = _one(w, w.bob, cid)["last_message"]
    _say(w, w.ada, cid, "who was that", reply_to=said)
    with _db(w) as db:
        me = _me(db, w.bob)
        with _asked(db) as asked:
            got = chat.page(db, me, cid)["messages"]
    text = {x["text"]: x for x in got if x["kind"] == "text"}
    assert "cy" in repr(line)
    assert text["bye"]["sender_name"] == "cy" and "cy" in repr(text["who was that"]["reply_to"])
    assert text["who was that"]["sender_name"] == "ada"
    names = [values for s, values in asked if NAMES in s]
    assert names and not any(w.ada.hex in v or str(w.ada) in v for v in names)


def test_a_seat_that_was_read_is_listed_exactly_when_the_list_has_it(room):  # noqa: F811
    """_is_listed says of a row what _in_a_list says in the database, whatever was cleared and whoever asks.
    Mutations: ">=" for ">", a chat never cleared not listed, the internal-only rule left out: caught, each."""
    from sqlalchemy import update
    from app.core.models import ChatConversation, ChatMember
    w = room
    cid = _group(w, w.ada, "seat", [w.bob])
    seen = set()
    for role in (RoleEnum.USER, RoleEnum.EXTERNAL):
        for internal in (None, False, True):
            for cleared_at in (None, datetime(2026, 12, 1)):
                for cleared_seq in (4, 5, 6):
                    with _db(w) as db:
                        db.execute(update(ChatConversation).where(ChatConversation.id == cid)
                                   .values(internal_only=internal, last_seq=5))
                        db.execute(update(ChatMember).where(ChatMember.conversation_id == cid,
                                                            ChatMember.user_id == w.bob)
                                   .values(cleared_at=cleared_at, cleared_seq=cleared_seq))
                        me = SimpleNamespace(id=w.bob, role=role)
                        seat = (db.query(ChatConversation, ChatMember)
                                .join(ChatMember, ChatMember.conversation_id == ChatConversation.id)
                                .filter(ChatConversation.id == cid, ChatMember.user_id == w.bob).one())
                        there = db.query(ChatMember).join(
                            ChatConversation, ChatMember.conversation_id == ChatConversation.id).filter(
                            ChatConversation.id == cid, *chat._in_a_list(me)).count() == 1
                        assert chat._is_listed(me, *seat) is there, (role, internal, cleared_at, cleared_seq)
                        seen.add(there)
                        db.rollback()
    assert seen == {True, False}


def test_whom_a_message_is_told_and_that_a_refused_one_is_told_to_nobody(told, monkeypatch):
    """There is no list of blocked people in the chat: who may write to whom is asked before a message is kept, so one
    that was refused is told to nobody. In a group the people in it are told, and not the ones only asked to join.
    Mutation: told before it is kept, or to whoever is asked to join (send_message): caught, each."""
    w = told
    monkeypatch.setattr(routes.push_notices, "after_message", lambda *a: None)
    monkeypatch.setattr(routes.push_notices, "after_read", lambda *a: None)
    monkeypatch.setattr(routes.push_notices, "session_of", lambda *a: None)
    direct, _ = _direct(w, w.ada, w.bob)
    _set(w, w.cy, group_addable_by="nobody")
    with _db(w) as db:
        made = routes.start_conversation(routes.NewConversation(title="Plans", people=[str(w.bob), str(w.cy)]), None,
                                         current_user=_me(db, w.ada), db=db)

    def say(cid):
        del w.nudges[:]
        with _db(w) as db:
            routes.send_message(uuid.UUID(str(cid)), routes.NewMessage(text="hello", client_id=str(uuid.uuid4())), None,
                                current_user=_me(db, w.ada), db=db)
        return w.nudges
    assert say(direct) == [("message", ["ada", "bob"])]
    assert say(made["conversation"]["id"]) == [("message", ["ada", "bob"])]
    _set(w, w.bob, reachable_by="contacts")
    with pytest.raises(HTTPException) as refused:
        say(direct)
    assert refused.value.status_code == 403 and w.nudges == []


def test_only_a_member_is_answered_and_never_a_temporary_credential(kinds):
    """The one answer is held as the list is. Mutation: membership not asked (get_conversation): caught."""
    from fastapi import HTTPException
    from app.api import chat_router
    w, chats = kinds
    cid = chats["two people"][0]
    refused = []
    for who, temp in ((w.cy, False), (w.eve, False), (w.bob, True)):
        with _db(w) as db, pytest.raises(HTTPException) as e:
            chat_router.get_conversation(cid, _me(db, who, temp=temp), db)
        refused.append(e.value.status_code)
    assert refused == [404, 404, 403] or refused == [404, 403, 403], refused
    with _db(w) as db:
        one = json.loads(chat_router.get_conversation(cid, _me(db, w.bob), db).body)["conversation"]
    assert one["last_message"]["text"] == "two"


def test_the_chats_answers_are_plain_values_written_as_they_always_were(kinds):
    """A page of 0.41.0 and a script read the same letters: what the framework makes of an answer it looks through for
    ids, dates and the like. With a file, an answer to a message, a line of a call, a group's invitation and a room's
    channel among them. Mutations: an id or a time that is not its text, anywhere in one: caught."""
    from fastapi.encoders import jsonable_encoder
    from fastapi.responses import JSONResponse
    from app.core.models import ChatConversation, ChatGroupInvite
    w, chats = kinds
    own = chats["one's own"][0]
    first = _say(w, w.ada, own, "caf\u00e9 \u2013 \u65e5\u672c <b>")
    _say(w, w.bob, own, "an answer", reply_to=first)
    with _db(w) as db:
        db.add(ChatGroupInvite(conversation_id=own, user_id=w.dee, invited_by=w.bob))
        chat._system(db, db.get(ChatConversation, own), _me(db, w.ada), "call", targets=[w.bob], missed=True,
                     call={"id": str(uuid.uuid4()), "kind": "video", "outcome": "missed", "seconds": 0})
        db.commit()

    def before(answer):
        return JSONResponse(jsonable_encoder(answer)).body
    with _db(w) as db:
        me = _me(db, w.bob)
        listed = chat.list_for(db, me)
        assert "dee" in str(listed) and "missed" in str(listed) and any(c["last_message"] for c in listed)
        got = routes.list_conversations(current_user=me, db=db, request=SimpleNamespace(headers={}))
        assert got.body == before({"conversations": listed, "invitations": []})
        for name, (cid, _listed) in chats.items():
            assert routes.get_conversation(cid, me, db).body == before({"conversation": _one(w, w.bob, cid)}), name
            page = routes.list_messages(cid, before=None, after=None, limit=50, people=None,
                                        current_user=me, db=db)
            assert page.body == before(_page(w, w.bob, cid)), name
        assert "an answer" in str(_page(w, w.bob, own)) and "see these" in str(
            _page(w, w.bob, chats["with files last"][0]))
        conv, seat = chat.membership(db, own, w.bob)
        conv.room_id, conv.channel, conv.internal_only = uuid.uuid4(), "general", True
        channel = {"conversation": chat.conversation_dict(db, me, conv, seat)}
        assert routes._as_it_stands(channel).body == before(channel) and str(conv.room_id) in str(channel)


def test_a_rooms_channel_is_answered_as_before(kinds):
    """Its numbers and last line are the room's to tell. Mutation: a channel answered as a chat (as_listed): caught."""
    from types import SimpleNamespace
    w, _chats = kinds
    seen = []
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(chat, "conversation_dict", lambda db, me, conv, member: seen.append(conv) or {"id": "c"})
        mp.setattr(chat, "list_for", lambda *a, **k: pytest.fail("a channel is in no list of chats"))
        channel = SimpleNamespace(id="c", room_id="r")
        assert chat.as_listed(None, None, channel, None) == {"id": "c"}
    assert seen == [channel]
