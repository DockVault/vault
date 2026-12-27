"""A page that has a chat's people is not told them again with every message (app/core/chat.py without_known_people,
offline on a real database; static/js/chat.js withPeople and loadThread, the SHIPPED file run under Node with the
stand-ins of tests/test_chat_page_reads.py).

The page names the mark of the people it has. While nothing of what it is shown of them has changed, an answer with
messages leaves them out and tells only how far each has read; anything else about them makes another mark, and they
come whole. What the page then holds is what a whole answer says at that moment. Who asks without the mark, a page
from before it or a script, is answered as ever.
"""
import json

import pytest
from fastapi import HTTPException

from test_chat_core import _db, _direct, _group, _me, _page, _say, chat, cs, room, world  # noqa: F401
from test_chat_one_question import kinds  # noqa: F401
from test_chat_page_reads import _node
from test_chat_privacy import _set

from app.api import chat_router as routes  # noqa: E402
from app.core import group_invites, profile_photos  # noqa: E402
from app.core import profile_photo_settings as ps  # noqa: E402

pytestmark = pytest.mark.unit


def _mark(w, who, cid):
    return _page(w, who, cid, people="")["conversation"]["people"]


# The page asks three times: whole at first, then for what is newer, of a vault that answers ``answers`` in turn.
PAGE = """
const answers = %s;
const asked = [];
let gone = false;
const real = ctx.apiRequest;
ctx.apiRequest = async (path, o) => {
    if (!/\\/messages\\?/.test(path)) return real(path, o);
    if (gone) throw Object.assign(new Error('gone'), { status: 404 });
    asked.push(new URLSearchParams(path.split('?')[1]).get('people'));
    return answers.shift(); };
S.answered = true;
"""


def _held(answers, body):
    return _node(PAGE % json.dumps(answers) + body)


def test_what_the_page_holds_is_what_a_whole_answer_says(kinds):  # noqa: F811
    """For every kind of chat: everybody reads on, and somebody writes. Mutations: a read number given to another
    person (the order of the ids, on either side), the numbers left as they were, whom the owner invited forgotten, or
    somebody whose mark does not show given one: caught, each."""
    w, chats = kinds
    own = chats["one's own"][0]
    with _db(w) as db:
        group_invites.invite(db, _me(db, w.bob), own, [str(w.dee)])
        db.commit()
    big = _group(w, w.ada, "all of them", [w.bob, w.cy, w.dee])
    _say(w, w.ada, big, "one")
    _set(w, w.dee, chat_show_online=False)
    seen = {}
    for name, cid in [*((n, c) for n, (c, _listed) in chats.items()), ("four people", big)]:
        first = _page(w, w.bob, cid, people="")
        for reader in (w.ada, w.cy, w.dee):
            with _db(w) as db:
                if str(reader) in {str(uid) for uid in chat.member_ids(db, cid)}:
                    chat.mark_read(db, _me(db, reader), cid, 1)
        _say(w, w.ada, cid, "news")
        last = first["messages"][-1]["seq"] if first["messages"] else 0
        lean = _page(w, w.bob, cid, after=last, people=first["conversation"]["people"])
        whole = _page(w, w.bob, cid, after=last)
        assert "members" not in lean["conversation"] and "invited" not in lean["conversation"], name
        assert {k: v for k, v in lean["conversation"].items() if k not in ("people", "read")} \
            == {k: v for k, v in whole["conversation"].items() if k not in ("members", "invited")}, name
        assert {**lean, "conversation": 0} == {**whole, "conversation": 0}, name
        assert len(json.dumps(lean["conversation"])) < len(json.dumps(whole["conversation"])), name
        turned = {**whole["conversation"], "members": whole["conversation"]["members"][::-1]}     # as a database may
        assert chat.without_known_people(turned, lean["conversation"]["people"]) == lean["conversation"], name
        seen[name] = (first, lean, whole["conversation"])
    for name, (first, lean, whole) in seen.items():
        held = _held([first, lean], """
const id = '%s';
await Chat._acts.loadThread(id);
await Chat._acts.loadThread(id, { after: 1 });
out({ asked, held: S.byId.get(id) });
""" % whole["id"])
        assert held["asked"] == ["", first["conversation"]["people"]], name
        assert {k: held["held"].get(k) for k in ("members", "invited")} == {
            k: whole.get(k) for k in ("members", "invited")}, name
        assert "people" not in held["held"] and "read" not in held["held"], name
    shown = {p["username"]: p.get("last_read_seq") for p in seen["four people"][2]["members"]}
    assert shown["dee"] is None and shown["cy"] == 1 and shown["ada"] > 1
    assert [p["username"] for p in seen["one's own"][2]["invited"]] == ["dee"]


CHANGES = {
    "another name": lambda w, cid: _set(w, w.cy, username="cyrus"),
    "a photo": lambda w, cid: _with(w, lambda db: profile_photos.put(db, w.cy, _png())),
    "an account deactivated": lambda w, cid: _set(w, w.cy, is_active=False),
    "somebody joined": lambda w, cid: _with(w, lambda db: chat.add_members(db, _me(db, w.ada), cid, [w.dee])),
    "somebody left": lambda w, cid: _with(w, lambda db: chat.leave(db, _me(db, w.cy), cid)),
    "somebody taken out": lambda w, cid: _with(w, lambda db: chat.remove_member(db, _me(db, w.ada), cid, w.cy)),
    "the owner deactivated": lambda w, cid: _set(w, w.ada, is_active=False),
    "another owner": lambda w, cid: _with(w, lambda db: _hand_to(db, cid, w.cy)),
    "read marks hidden by somebody": lambda w, cid: _set(w, w.cy, chat_show_online=False),
    "read marks turned off": lambda w, cid: w.set(RECEIPTS=False),
}


def _hand_to(db, cid, owner):
    from app.core.models import ChatMember
    for seat in db.query(ChatMember).filter(ChatMember.conversation_id == cid):
        seat.place = "owner" if seat.user_id == owner else "member"


def _png():
    from test_profile_photos import png
    return png()


def _with(w, act):
    with _db(w) as db:
        act(db)
        db.commit()


@pytest.mark.parametrize("change, marks", [*((c, True) for c in CHANGES), ("an account deactivated", False)])
def test_whatever_changes_about_the_people_brings_them_whole(room, monkeypatch, change, marks):  # noqa: F811
    """No event tells a page of most of these: they came with the next message, and still do. Mutation: any one part of
    a person left out of the mark (without_known_people): caught."""
    monkeypatch.setattr(ps, "enabled", lambda: True)
    w = room
    w.set(RECEIPTS=marks)
    cid = _group(w, w.ada, "Plans", [w.bob, w.cy])
    _say(w, w.ada, cid, "one")
    before = _mark(w, w.bob, cid)
    assert "members" not in _page(w, w.bob, cid, people=before)["conversation"]
    CHANGES[change](w, cid)
    now = _page(w, w.bob, cid, people=before)["conversation"]
    assert now["people"] != before and "read" not in now
    assert now["members"] == _page(w, w.bob, cid)["conversation"]["members"]
    assert "members" not in _page(w, w.bob, cid, people=now["people"])["conversation"]


def test_whom_the_owner_invited_is_in_the_mark_and_how_far_somebody_read_is_not(room):  # noqa: F811
    """Mutations: the invited left out of the mark, or the read numbers in it (nothing would ever be left out of the
    answer in a chat that is read): caught, each."""
    w = room
    cid = _group(w, w.bob, "Plans", [w.ada, w.cy])
    _say(w, w.ada, cid, "one")
    before = _mark(w, w.bob, cid)
    _with(w, lambda db: chat.mark_read(db, _me(db, w.cy), cid, 2))
    lean = _page(w, w.bob, cid, people=before)["conversation"]
    assert "members" not in lean and lean["people"] == before and 2 in lean["read"]
    _with(w, lambda db: group_invites.invite(db, _me(db, w.bob), cid, [str(w.dee)]))
    now = _page(w, w.bob, cid, people=before)["conversation"]
    assert [p["username"] for p in now["invited"]] == ["dee"] and now["people"] != before


def test_who_asks_without_the_mark_is_answered_as_before(room):  # noqa: F811
    """A page of 0.41.0 and a script. Mutation: the mark in every answer (page): caught."""
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    _say(w, w.ada, cid, "one")
    for answer in (_page(w, w.bob, cid), _page(w, w.bob, cid, after=0), _page(w, w.bob, cid, before=9)):
        assert {"people", "read"}.isdisjoint(answer["conversation"]) and len(answer["conversation"]["members"]) == 2


def test_somebody_taken_out_is_refused_whatever_mark_they_have(room):  # noqa: F811
    """Who may read is asked anew each time, and before anything else."""
    w = room
    cid = _group(w, w.ada, "Plans", [w.bob, w.cy])
    _say(w, w.ada, cid, "one")

    def ask(mark):
        with _db(w) as db:
            return routes.list_messages(cid, before=None, after=0, limit=50, people=mark, current_user=_me(db, w.bob),
                                        db=db)
    mark = json.loads(ask("").body)["conversation"]["people"]
    assert "members" not in json.loads(ask(mark).body)["conversation"]
    _with(w, lambda db: chat.remove_member(db, _me(db, w.ada), cid, w.bob))
    with pytest.raises(HTTPException) as refused:
        ask(mark)
    assert refused.value.status_code == 404


def _people(*reads, name="ada"):
    return [{"id": "p1", "username": name, "role": "member", "active": True, "last_read_seq": reads[0]},
            {"id": "me", "username": "me", "role": "member", "active": True, "last_read_seq": reads[1]}]


def _answer(seq, **conversation):
    return {"messages": [{"id": f"m{seq}", "seq": seq, "kind": "text", "sender_id": "p1", "text": "x"}],
            "conversation": {"id": "c1111111-2222-4333-8444-555555555555", "kind": "direct", "title": "ada",
                             "last_seq": seq, "last_read_seq": 0, "unread": 1, "listed": True, **conversation}}


def test_a_read_heard_of_meanwhile_changes_only_what_shows():
    """A mark stands for what the vault said, and the page changes its people as they read. The answer's own numbers
    are the newer ones; a person's number never goes back. Mutation: the people kept as they are, not as text
    (withPeople): caught by the photo that was taken away on the page."""
    out = _held([_answer(1, members=_people(0, 0), people="k1"), _answer(2, people="k1", read=[0, 2])], """
S.me = 'me';
await Chat._acts.loadThread(C1);
const shown_ = S.byId.get(C1).members[0];
shown_.last_read_seq = 2;                                // as onNudge does at somebody's read
shown_.photo = 'gone';
await Chat._acts.loadThread(C1, { after: 1 });
out([asked, S.byId.get(C1).members]);
""")
    # In the order of the ids: "me" before "p1".
    assert out[0] == ["", "k1"]
    assert out[1] == [{"id": "p1", "username": "ada", "role": "member", "active": True, "last_read_seq": 2},
                      {"id": "me", "username": "me", "role": "member", "active": True, "last_read_seq": 0}]


def test_other_people_are_named_by_their_own_mark_and_a_chat_left_by_none():
    """Whole again with another mark, that one is named from then on. A chat the person was taken out of, and put into
    again, begins anew. Mutations: the first mark named for ever (withPeople), or kept with the page (forget): caught."""
    out = _held([_answer(1, members=_people(0, 0), people="k1"),
                 _answer(2, members=_people(1, 0, name="adele"), people="k2"),
                 _answer(3, people="k2", read=[0, 3]), _answer(4, members=_people(4, 0), people="k3")], """
S.me = 'me';
for (const after of [0, 1, 2]) await Chat._acts.loadThread(C1, { after });
const names = S.byId.get(C1).members.map((p) => [p.username, p.last_read_seq]);
gone = true;
await Chat._acts.loadThread(C1, { after: 3 });           // not in it any more
gone = false;
await Chat._acts.loadThread(C1);
out([asked, names]);
""")
    assert out == [["", "k1", "k2", ""], [["adele", 3], ["me", 0]]]


def test_a_vault_that_knows_of_no_mark_is_understood():
    """Its answers have the people in them, and nothing else. Mutation: the mark taken for given (withPeople): caught."""
    out = _held([_answer(1, members=_people(0, 0)), _answer(2, members=_people(2, 0, name="adele"))], """
S.me = 'me';
await Chat._acts.loadThread(C1);
await Chat._acts.loadThread(C1, { after: 1 });
out([asked, S.byId.get(C1).members.map((p) => [p.username, p.last_read_seq]), S.threads.get(C1).messages.length]);
""")
    assert out == [["", ""], [["adele", 2], ["me", 0]], 2]
