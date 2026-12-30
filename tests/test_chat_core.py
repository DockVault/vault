"""The chat, offline on a real database (app/core/chat.py, app/core/chat_settings.py, app/core/default_vault.py).

  * who may use it: turned off, a temporary credential, an external account;
  * who may be messaged: the reach rule (the directory's rules, contacts only, everyone), never oneself, never a
    suspended or external account, and a conversation between two people that takes nothing new once the other is
    out of reach;
  * conversations: one between two people made once whoever starts it, groups with an owner who adds and removes
    people, leaving (the owner's role handed on, the last one out deletes it), renaming, muting, read marks;
  * messages: sealed at rest, pages of history, unread counts and the list's previews, a retry with the same
    client_id written once, replies only to what the replier sees, editing and deleting (for oneself, for everyone)
    within the settings, someone added later seeing nothing from before, "delete chat for me";
  * a non-member is answered as if nothing existed, for every route of the core;
  * the socket forwards a chat nudge to its own account only, and never its text;
  * the retention job deletes messages older than the window and none while the audit chain cannot say the window;
  * the settings are on their own page, and the main vault: made once, named after its owner, two fixed folders.

The routes and the file copies are exercised on the running app by tests/test_api_chat.py.
"""
import json
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_host_accounts import _insert, _person, _rows, world  # noqa: E402,F401

from app.core import chat  # noqa: E402
from app.core import chat_settings as cs  # noqa: E402
from app.core import contacts as C  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402
from app.core import socket_frames  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def room(world, monkeypatch):
    """ada, bob, cy, dee (people), eve (external), sid (suspended); the chat's settings as ``room.set`` gives them."""
    w = world
    w.ada = _person(w, "ada", email="ada@example.com")
    w.bob = _person(w, "bob", email="bob@example.com")
    w.cy = _person(w, "cy", email="cy@example.com")
    w.dee = _person(w, "dee", email="dee@example.com")
    w.eve = _person(w, "eve", role=m.RoleEnum.EXTERNAL, email="eve@example.com")
    w.sid = _person(w, "sid", active=False, email="sid@example.com")
    w.values = {}
    real = cs.value
    monkeypatch.setattr(cs, "value", lambda key: w.values[key] if key in w.values else real(key))
    w.set = lambda **kw: w.values.update({getattr(cs, k): v for k, v in kw.items()})
    # The permission groups a real account is given when it is made (rows this database does not hold): every group,
    # but those a test puts in ``room.denied``.
    from app.core import endpoint_permissions as ep
    w.denied = set()
    monkeypatch.setattr(ep, "endpoint_permission_denial",
                        lambda db, user, group, kwargs=None: "missing_required_group" if group in w.denied else None)
    return w


def _db(w):
    return w.factory()


def _me(db, uid, *, temp=False):
    user = db.get(m.User, uid)
    if temp:
        user._is_temp_session = True
    return user


def _status(fn, *a, **kw):
    with pytest.raises(chat.ChatError) as e:
        fn(*a, **kw)
    return e.value.status, e.value.detail


def _direct(w, a, b):
    with _db(w) as db:
        conv, made = chat.open_direct(db, _me(db, a), b)
        return conv.id, made


def _say(w, who, cid, text, **kw):
    with _db(w) as db:
        return chat.post(db, _me(db, who), cid, text, **kw).message.id


def _page(w, who, cid, **kw):
    with _db(w) as db:
        return chat.page(db, _me(db, who), cid, **kw)


def _texts(w, who, cid):
    return [x["text"] for x in _page(w, who, cid)["messages"] if x["kind"] == "text"]


def _list(w, who):
    with _db(w) as db:
        return chat.list_for(db, _me(db, who))


def _group(w, owner, title, people):
    with _db(w) as db:
        return chat.create_group(db, _me(db, owner), title, people).id


def _befriend(w, a, b):
    first, second = C.ordered(a, b)
    _insert(w, "contacts", user_a_id=first, user_b_id=second, created_at=datetime.utcnow())


# --------------------------------------------------------------------------- who may use it

def test_the_chat_refuses_when_off_a_temporary_credential_and_an_external_account(room):
    w = room
    with _db(w) as db:
        assert chat.refusal(_me(db, w.ada)) is None
        assert "temporary" in chat.refusal(_me(db, w.ada, temp=True))
        assert chat.refusal(_me(db, w.eve)) == "This account cannot use the chat."
        w.set(ENABLED=False)
        assert chat.refusal(_me(db, w.ada)) == "Chat is turned off on this vault."
        assert _status(chat.require, _me(db, w.bob))[0] == 403


def test_the_settings_are_on_their_own_page_and_the_config_names_them():
    from app.core import calendar_settings, push_settings, room_settings
    keys = {s.key for s in reg.all_specs() if s.page == "chat"}
    # The secure rooms' settings, the calendar's and the switch for notices through the push services share the page.
    assert keys == {*cs.KEYS, *room_settings.KEYS, *calendar_settings.KEYS, *push_settings.KEYS}
    assert "chat" in reg.PAGES
    assert set(cs.config()) >= {"enabled", "reach", "groups", "max_group_members", "allow_edit",
                                "edit_window_minutes", "allow_delete_for_everyone", "delete_window_minutes",
                                "typing_indicators", "read_receipts", "max_message_length", "attachments",
                                "max_files_per_message", "retention_days"}
    assert cs.value(cs.ENABLED) is True and cs.value(cs.RETENTION_DAYS) == 0      # on, and nothing deleted


# --------------------------------------------------------------------------- who may be messaged

def test_nobody_out_of_reach_is_messaged_and_never_oneself(room):
    w = room
    with _db(w) as db:
        ada = _me(db, w.ada)
        assert chat.may_message(db, ada, [w.bob, w.cy]) == {str(w.bob), str(w.cy)}
        assert chat.may_message(db, ada, [w.ada, w.eve, w.sid, "not-an-id", uuid.uuid4()]) == set()
        w.set(REACH=cs.REACH_CONTACTS)
        assert chat.may_message(db, ada, [w.bob, w.cy]) == set()
    _befriend(w, w.ada, w.bob)
    with _db(w) as db:
        assert chat.may_message(db, _me(db, w.ada), [w.bob, w.cy]) == {str(w.bob)}
    w.set(REACH=cs.REACH_EVERYONE)
    with _db(w) as db:
        assert chat.may_message(db, _me(db, w.ada), [w.bob, w.cy, w.sid]) == {str(w.bob), str(w.cy)}


def test_someone_out_of_reach_is_answered_as_nobody(room):
    w = room
    with _db(w) as db:
        for who in (w.eve, w.sid, uuid.uuid4(), w.ada):
            assert _status(chat.open_direct, db, _me(db, w.ada), who)[0] == 404


def _settings(w, **values):
    """The deployment's general settings (discovery, the department scope), as an administrator saves them."""
    t = w.md.tables["system_settings"]
    with w.engine.begin() as c:
        c.execute(t.delete().where(t.c.key == "global"))
        c.execute(t.insert().values(key="global", value=values))


def _members_of(w, cid):
    with _db(w) as db:
        return chat.member_ids(db, cid)


def test_an_id_whose_name_the_caller_could_not_find_starts_nothing(room):
    """Starting a conversation or adding to a group answers with the people's usernames, so under exact_username,
    and under the department scope, an account id counts only for someone whose name the caller could find (a
    contact; under the scope someone of their departments): anyone else given by id is nobody, alone or among many,
    and is named by their exact username, as the search finds them. A conversation already there takes new messages
    as before. Mutations: the names rule not asked; asked of every reach; asked of the username too: caught."""
    w = room
    _befriend(w, w.ada, w.cy)
    _settings(w, directory_discovery="exact_username")
    with _db(w) as db:
        ada = _me(db, w.ada)
        assert _status(chat.open_direct, db, ada, w.bob) == (404, "Nobody you may message has that name.")
        assert _status(chat.create_group, db, ada, "Plans", [w.bob, w.dee]) == (
            400, "Add at least one person you may message.")
    gid = _group(w, w.ada, "Plans", [w.bob, w.cy, w.dee])                    # many: only the contact is let in
    with _db(w) as db:
        assert set(chat.member_ids(db, gid)) == {w.ada, w.cy}
        assert _status(chat.add_members, db, _me(db, w.ada), gid, [w.bob, w.dee])[0] == 400
        assert chat.add_members(db, _me(db, w.ada), gid, [], ["bob", "nobody-here"]) == [str(w.bob)]
        conv, made = chat.open_direct(db, _me(db, w.ada), username="dee")      # her exact username: found
        cid = conv.id
        assert made and set(chat.member_ids(db, cid)) == {w.ada, w.dee}
        assert _status(chat.open_direct, db, _me(db, w.ada), username="de")[0] == 404
        assert chat.open_direct(db, _me(db, w.ada), w.cy)[1] is True          # a contact, by id
    _say(w, w.dee, cid, "hello")                                               # and back, by the conversation
    _say(w, w.ada, cid, "hi")

    # The department scope: under exact_username a stranger of ada's department is given by username only, and
    # someone of another department not at all.
    _settings(w, directory_discovery="exact_username", directory_search_scope="same_department")
    mine, other = _insert(w, "groups", name="Mine"), _insert(w, "groups", name="Other")
    for who, group in ((w.ada, mine), (w.bob, mine), (w.dee, other)):
        _insert(w, "user_groups", user_id=who, group_id=group, group_role="member")
    with _db(w) as db:
        assert _status(chat.create_group, db, _me(db, w.ada), "Team", [w.bob, w.dee])[0] == 400
        team = chat.create_group(db, _me(db, w.ada), "Team", [], ["bob", "dee"]).id
    assert set(_members_of(w, team)) == {w.ada, w.bob}
    # The controls: under prefix discovery the scope's own rule, and under the other reaches every id, as before.
    _settings(w, directory_discovery="prefix", directory_search_scope="same_department")
    with _db(w) as db:
        assert chat.open_direct(db, _me(db, w.ada), w.bob)[1] is True
    _settings(w, directory_discovery="exact_username")
    w.set(REACH=cs.REACH_EVERYONE)
    assert set(_members_of(w, _group(w, w.ada, "All", [w.bob, w.dee]))) == {w.ada, w.bob, w.dee}


def test_a_name_that_names_nobody_and_one_the_rule_leaves_out_run_the_same_statements(room):
    """Starting a conversation or a group, or adding to one, by username reads the names with the reach rule in one
    statement: a name that names nobody and the name of someone the rule leaves out (dee, hidden from ada, or of
    another department under the scope) run the same statements and are answered alike, under every reach and
    discovery mode; someone found is still found. Mutation: the names read apart from the rule, so that a name found
    runs more: caught."""
    from sqlalchemy import event
    w = room
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == w.dee).values(findable_by="contacts", reachable_by="contacts"))
    gid = _group(w, w.ada, "Team", [w.bob])
    ran = []

    def seen(conn, cursor, statement, parameters, context, executemany):
        ran.append(statement)

    def runs(call, name):
        ran.clear()
        with _db(w) as db:
            answer = _status(call, db, _me(db, w.ada), name)
        return list(ran), answer

    calls = {"direct": lambda db, me, name: chat.open_direct(db, me, username=name),
             "group": lambda db, me, name: chat.create_group(db, me, "G", [], [name]),
             "add": lambda db, me, name: chat.add_members(db, me, gid, [], [name])}
    mine, other = _insert(w, "groups", name="Mine"), _insert(w, "groups", name="Other")
    for who, group in ((w.ada, mine), (w.dee, other)):
        _insert(w, "user_groups", user_id=who, group_id=group, group_role="member")
    cases = [(cs.REACH_DIRECTORY, {"directory_discovery": d}) for d in ("prefix", "exact_username", "off")]
    cases += [(cs.REACH_CONTACTS, {}), (cs.REACH_EVERYONE, {"directory_search_scope": "same_department"})]
    event.listen(w.engine, "before_cursor_execute", seen)
    try:
        for reach, values in cases:
            w.set(REACH=reach)
            _settings(w, **values)
            for kind, call in calls.items():
                runs(call, "nobody-here")                                   # once, as anything first read is
                nobody, hidden = runs(call, "nobody-here"), runs(call, "dee")
                assert hidden == nobody, (reach, values, kind)
    finally:
        event.remove(w.engine, "before_cursor_execute", seen)
        _settings(w)
        w.set(REACH=cs.REACH_DIRECTORY)
    with _db(w) as db:                                                      # the control: one found is found
        assert chat.add_members(db, _me(db, w.ada), gid, [], ["cy"]) == [str(w.cy)]


def test_a_conversation_between_two_takes_nothing_new_once_the_other_is_out_of_reach(room):
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    _say(w, w.ada, cid, "hello")
    w.set(REACH=cs.REACH_CONTACTS)
    with _db(w) as db:
        assert _status(chat.post, db, _me(db, w.ada), cid, "still there?") == (
            403, "You can no longer send messages to this person.")
    assert _texts(w, w.bob, cid) == ["hello"]        # still readable
    _befriend(w, w.ada, w.bob)
    _say(w, w.ada, cid, "back")
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == w.bob).values(is_active=False))
    with _db(w) as db:
        assert _status(chat.post, db, _me(db, w.ada), cid, "gone")[0] == 403


def test_the_search_finds_people_by_the_directorys_rules(room):
    w = room
    with _db(w) as db:
        names = [p["username"] for p in chat.search_people(db, _me(db, w.ada), "bo")]
        assert names == ["bob"]
        assert chat.search_people(db, _me(db, w.ada), "ev") == []             # external
        assert chat.search_people(db, _me(db, w.ada), "si") == []             # suspended
        assert chat.search_people(db, _me(db, w.ada), "ad") == []             # oneself


# --------------------------------------------------------------------------- conversations

def test_a_conversation_between_two_is_made_once_whoever_starts_it(room):
    w = room
    first, made = _direct(w, w.ada, w.bob)
    again, made_again = _direct(w, w.bob, w.ada)
    assert made and not made_again and first == again
    assert len(_rows(w, "chat_conversations")) == 1
    assert {r["user_id"] for r in _rows(w, "chat_members", conversation_id=first)} == {w.ada, w.bob}
    assert [c["title"] for c in _list(w, w.ada)] == ["bob"]
    assert [c["title"] for c in _list(w, w.bob)] == ["ada"]


def test_messages_are_sealed_at_rest_and_read_back_in_order(room):
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    said = ["number one", "number two", "number three"]        # with a space, which no sealed text can hold
    for text in said:
        _say(w, w.ada, cid, text)
    raw = [r["enc_body"] for r in _rows(w, "chat_messages")]
    assert all(r and r.startswith("chenc1:") and not any(text in r for text in said) for r in raw)
    assert _texts(w, w.bob, cid) == said
    assert _page(w, w.bob, cid, limit=2)["has_older"] is True
    newest = _page(w, w.bob, cid, limit=2)["messages"]
    older = _page(w, w.bob, cid, before=newest[0]["seq"])["messages"]
    assert [x["text"] for x in older + newest] == said
    after = _page(w, w.bob, cid, after=newest[0]["seq"])["messages"]
    assert [x["text"] for x in after] == said[2:]


def test_a_title_sealed_at_rest_and_a_body_bound_to_its_row(room):
    w = room
    gid = _group(w, w.ada, "Plans", [w.bob])
    title = _rows(w, "chat_conversations", id=gid)[0]["enc_title"]
    assert title.startswith("chenc1:") and "Plans" not in title
    msg = _rows(w, "chat_messages", kind="system")[0]
    assert chat.unseal(uuid.uuid4(), msg["enc_body"], "body") is None        # another row's id does not open it


def test_unread_counts_previews_and_read_marks(room):
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    _say(w, w.ada, cid, "first")
    _say(w, w.ada, cid, "second " + "x" * 200)
    bob = _list(w, w.bob)[0]
    assert bob["unread"] == 2
    assert bob["last_message"]["text"].startswith("second") and bob["last_message"]["text"].endswith("…")
    assert _list(w, w.ada)[0]["unread"] == 0                       # one's own messages are read
    with _db(w) as db:
        assert chat.unread_total(db, _me(db, w.bob)) == 2
        seq = chat.mark_read(db, _me(db, w.bob), cid, 10 ** 9)     # never past the last message
    assert seq == _list(w, w.bob)[0]["last_seq"]
    assert _list(w, w.bob)[0]["unread"] == 0
    members = {p["username"]: p for p in _list(w, w.ada)[0]["members"]}
    assert members["bob"]["last_read_seq"] == seq                 # read receipts on
    w.set(RECEIPTS=False)
    assert "last_read_seq" not in _list(w, w.ada)[0]["members"][0]


def test_the_unread_count_opens_no_message_and_is_charged_on_the_reading_limit(room, monkeypatch):
    """GET /chat/unread counts what the Chats list counts (muted conversations left out) without opening a message or
    a title, and is charged on the chat's reading limit. Mutations: counted through the list; not charged: caught."""
    from app.api import chat_router
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    _say(w, w.ada, cid, "one")
    _say(w, w.ada, cid, "two")
    gid = _group(w, w.cy, "Quiet", [w.bob])
    _say(w, w.cy, gid, "shh")
    other = _group(w, w.dee, "Loud", [w.bob])
    _say(w, w.dee, other, "hey")
    with _db(w) as db:
        chat.set_muted(db, _me(db, w.bob), gid, True)
        listed = sum(c["unread"] for c in chat.list_for(db, _me(db, w.bob)) if not c["muted"])
    assert listed == 3

    def sealed(*a, **k):
        raise AssertionError("a message or a title was opened")
    monkeypatch.setattr(chat, "unseal", sealed)
    charged = []
    monkeypatch.setattr(chat_router, "_charge", lambda user, limits: charged.append(limits))
    with _db(w) as db:
        assert chat_router.unread(_me(db, w.bob), db) == {"unread": 3}
    assert charged == [chat.READ_LIMIT]


def test_what_is_new_is_counted_from_the_messages_whatever_the_conversation_says_its_last_one_is(room):
    """A conversation carries the number of its newest message. The counts do not go by it: were it ever behind, what
    was said since would be new in the list and counted nowhere. (mutation: only the conversations whose number is past
    the last one read are counted)"""
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    _say(w, w.ada, cid, "one")
    with _db(w) as db:
        seq = chat.mark_read(db, _me(db, w.bob), cid, 10 ** 9)
    _say(w, w.ada, cid, "two")
    with _db(w) as db:
        db.query(m.ChatConversation).filter(m.ChatConversation.id == cid).update({"last_seq": seq})
        db.commit()
        assert chat.unread_total(db, _me(db, w.bob)) == 1
    assert _list(w, w.bob)[0]["unread"] == 1


def test_the_list_reads_of_each_member_what_it_shows_and_writes_its_answer_once(room):
    """Every member of every chat is a row of this list, thousands of them for one person: no more is read of one than
    the page is shown, and the route gives the answer as it is sent, made in its worker thread. (mutations: the
    memberships read whole; the answer left to FastAPI, which goes through it again, on the event loop)"""
    from sqlalchemy import event
    from starlette.responses import Response
    from app.api import chat_router as routes
    w = room
    gid = _group(w, w.ada, "Team", [w.bob, w.cy])
    _say(w, w.bob, gid, "hello")
    sent = []

    def seen(_conn, _cursor, statement, *_a):
        sent.append(statement)
    event.listen(w.engine, "before_cursor_execute", seen)
    try:
        with _db(w) as db:
            answer = routes.list_conversations(current_user=_me(db, w.ada), db=db,
                                               request=SimpleNamespace(headers={}))
    finally:
        event.remove(w.engine, "before_cursor_execute", seen)
    of_members = [s for s in sent if "FROM chat_members JOIN users" in s and "users.username" in s]
    assert len(of_members) == 1 and "last_read_seq" in of_members[0]
    assert not [c for c in ("muted", "cleared_seq", "joined_seq", "cleared_at") if c in of_members[0]], of_members
    assert isinstance(answer, Response)
    said = json.loads(answer.body)
    assert said == {"conversations": _list(w, w.ada), "invitations": []}
    assert {p["username"]: p["role"] for p in said["conversations"][0]["members"]} == {
        "ada": "owner", "bob": "member", "cy": "member"}


def test_a_retry_with_the_same_client_id_is_written_once(room):
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    first = _say(w, w.ada, cid, "once", client_id="abcd1234efgh")
    again = _say(w, w.ada, cid, "once", client_id="abcd1234efgh")
    assert first == again and _texts(w, w.bob, cid) == ["once"]
    with _db(w) as db:
        assert _status(chat.post, db, _me(db, w.ada), cid, "x", client_id="bad id!")[0] == 400
    assert _page(w, w.bob, cid)["messages"][0]["client_id"] is None      # only its sender sees it
    assert _page(w, w.ada, cid)["messages"][0]["client_id"] == "abcd1234efgh"


def test_empty_and_too_long_messages_are_refused(room):
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    w.set(MAX_LENGTH=10)
    with _db(w) as db:
        assert _status(chat.post, db, _me(db, w.ada), cid, "   ")[0] == 400
        assert _status(chat.post, db, _me(db, w.ada), cid, "x" * 11)[0] == 400


def test_a_non_member_is_answered_as_if_nothing_existed(room):
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    mid = _say(w, w.ada, cid, "private")
    with _db(w) as db:
        cy = _me(db, w.cy)
        for call in (lambda: chat.page(db, cy, cid), lambda: chat.post(db, cy, cid, "hi"),
                     lambda: chat.get_message(db, cy, mid), lambda: chat.edit(db, cy, mid, "x"),
                     lambda: chat.delete(db, cy, mid, "me"), lambda: chat.mark_read(db, cy, cid, 1),
                     lambda: chat.clear_for_me(db, cy, cid), lambda: chat.set_muted(db, cy, cid, True),
                     lambda: chat.rename(db, cy, cid, "x"), lambda: chat.leave(db, cy, cid),
                     lambda: chat.page(db, cy, "not-an-id"), lambda: chat.get_message(db, cy, uuid.uuid4())):
            with pytest.raises(chat.ChatError) as e:
                call()
            assert e.value.status == 404
        assert chat.list_for(db, cy) == []


def test_editing_marks_the_message_and_only_its_sender_may(room):
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    mid = _say(w, w.ada, cid, "helo")
    with _db(w) as db:
        chat.edit(db, _me(db, w.ada), mid, "hello")
        assert _status(chat.edit, db, _me(db, w.bob), mid, "mine now")[0] == 403
    shown = _page(w, w.bob, cid)["messages"][0]
    assert shown["text"] == "hello" and shown["edited_at"]
    w.set(ALLOW_EDIT=False)
    with _db(w) as db:
        assert _status(chat.edit, db, _me(db, w.ada), mid, "again")[0] == 403
    w.set(ALLOW_EDIT=True, EDIT_WINDOW=5)
    with w.engine.begin() as c:
        t = w.md.tables["chat_messages"]
        c.execute(t.update().where(t.c.id == mid).values(created_at=datetime.utcnow() - timedelta(minutes=6)))
    with _db(w) as db:
        assert "within 5 minutes" in _status(chat.edit, db, _me(db, w.ada), mid, "late")[1]


def test_deleting_for_oneself_and_for_everyone(room):
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    keep = _say(w, w.ada, cid, "keep")
    gone = _say(w, w.ada, cid, "gone")
    with _db(w) as db:
        chat.delete(db, _me(db, w.bob), keep, "me")
    assert _texts(w, w.bob, cid) == ["gone"] and _texts(w, w.ada, cid) == ["keep", "gone"]
    with _db(w) as db:
        assert _status(chat.delete, db, _me(db, w.bob), gone, "everyone")[0] == 403    # not bob's
        chat.delete(db, _me(db, w.ada), gone, "everyone")
        assert _status(chat.delete, db, _me(db, w.ada), gone, "nobody")[0] == 400
    row = _rows(w, "chat_messages", id=gone)[0]
    assert row["enc_body"] is None and row["deleted_at"] is not None
    shown = [x for x in _page(w, w.bob, cid)["messages"] if x["id"] == str(gone)][0]
    assert shown["deleted"] and shown["text"] is None
    assert _list(w, w.bob)[0]["last_message"]["deleted"] is True
    w.set(ALLOW_DELETE_ALL=False)
    other = _say(w, w.ada, cid, "stays")
    with _db(w) as db:
        assert _status(chat.delete, db, _me(db, w.ada), other, "everyone")[0] == 403


def test_a_reply_quotes_only_what_the_reader_sees(room):
    w = room
    gid = _group(w, w.ada, "Team", [w.bob])
    before = _say(w, w.ada, gid, "before dee came")
    with _db(w) as db:
        chat.add_members(db, _me(db, w.ada), gid, [w.dee])
    _say(w, w.bob, gid, "answering", reply_to=str(before))
    bob_view = [x for x in _page(w, w.bob, gid)["messages"] if x["text"] == "answering"][0]
    assert bob_view["reply_to"]["text"] == "before dee came"
    dee_view = [x for x in _page(w, w.dee, gid)["messages"] if x["text"] == "answering"][0]
    assert dee_view["reply_to"] == {"id": str(before), "missing": True}
    with _db(w) as db:       # dee cannot reply to it either, nor anyone to a message of another chat
        assert _status(chat.post, db, _me(db, w.dee), gid, "x", reply_to=str(before))[0] == 400
        other, _ = chat.open_direct(db, _me(db, w.ada), w.cy)
        assert _status(chat.post, db, _me(db, w.ada), other.id, "x", reply_to=str(before))[0] == 400


# --------------------------------------------------------------------------- groups

def test_a_group_has_an_owner_who_adds_and_removes_people(room):
    w = room
    gid = _group(w, w.ada, "  Launch\n plans ", [w.bob, w.eve, w.sid])
    conv = [c for c in _list(w, w.bob) if c["id"] == str(gid)][0]
    assert conv["title"] == "Launch plans" and conv["kind"] == "group"
    assert {p["username"] for p in conv["members"]} == {"ada", "bob"}            # eve and sid out of reach
    with _db(w) as db:
        assert _status(chat.add_members, db, _me(db, w.bob), gid, [w.cy])[0] == 403
        assert chat.add_members(db, _me(db, w.ada), gid, [w.cy, w.bob]) == [str(w.cy)]
        assert _status(chat.remove_member, db, _me(db, w.bob), gid, w.cy)[0] == 403
        chat.remove_member(db, _me(db, w.ada), gid, w.cy)
        assert _status(chat.page, db, _me(db, w.cy), gid)[0] == 404
    events = [x["system"]["event"] for x in _page(w, w.ada, gid)["messages"] if x["kind"] == "system"]
    assert events == ["created", "added", "removed"]


def test_groups_follow_the_settings(room):
    w = room
    w.set(MAX_GROUP=3)
    with _db(w) as db:
        assert _status(chat.create_group, db, _me(db, w.ada), "Big", [w.bob, w.cy, w.dee])[0] == 400
        gid = chat.create_group(db, _me(db, w.ada), "Small", [w.bob, w.cy]).id
        assert _status(chat.add_members, db, _me(db, w.ada), gid, [w.dee])[0] == 400
        assert _status(chat.create_group, db, _me(db, w.ada), "  ", [w.bob])[0] == 400
        w.set(GROUPS=False)
        assert _status(chat.create_group, db, _me(db, w.ada), "Off", [w.bob])[0] == 403


def test_someone_added_later_sees_nothing_from_before(room):
    w = room
    gid = _group(w, w.ada, "Team", [w.bob])
    _say(w, w.ada, gid, "secret plan")
    with _db(w) as db:
        chat.add_members(db, _me(db, w.ada), gid, [w.cy])
    _say(w, w.bob, gid, "welcome")
    assert _texts(w, w.cy, gid) == ["welcome"]
    conv = [c for c in _list(w, w.cy) if c["id"] == str(gid)][0]
    assert conv["unread"] == 1


def test_leaving_hands_the_group_on_and_the_last_one_out_deletes_it(room):
    w = room
    gid = _group(w, w.ada, "Team", [w.bob, w.cy])
    with _db(w) as db:
        chat.leave(db, _me(db, w.ada), gid)
    roles = {r["user_id"]: r["place"] for r in _rows(w, "chat_members", conversation_id=gid)}
    assert w.ada not in roles and sorted(roles.values()) == ["member", "owner"]
    with _db(w) as db:
        chat.leave(db, _me(db, w.bob), gid)
        chat.leave(db, _me(db, w.cy), gid)
    assert _rows(w, "chat_conversations", id=gid) == []
    assert _rows(w, "chat_messages", conversation_id=gid) == []
    cid, _ = _direct(w, w.ada, w.bob)
    with _db(w) as db:
        assert _status(chat.leave, db, _me(db, w.ada), cid)[0] == 400       # a conversation between two


def test_renaming_and_muting(room):
    w = room
    gid = _group(w, w.ada, "Old", [w.bob])
    with _db(w) as db:
        chat.rename(db, _me(db, w.bob), gid, "New")
        chat.set_muted(db, _me(db, w.bob), gid, True)
    bob = [c for c in _list(w, w.bob) if c["id"] == str(gid)][0]
    assert bob["title"] == "New" and bob["muted"] is True
    assert [c for c in _list(w, w.ada) if c["id"] == str(gid)][0]["muted"] is False
    cid, _ = _direct(w, w.ada, w.cy)
    with _db(w) as db:
        assert _status(chat.rename, db, _me(db, w.ada), cid, "x")[0] == 400


def test_delete_chat_for_me_hides_the_past_until_someone_writes_again(room):
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    _say(w, w.ada, cid, "old")
    with _db(w) as db:
        chat.clear_for_me(db, _me(db, w.bob), cid)
    assert _list(w, w.bob) == [] and _texts(w, w.bob, cid) == []
    assert _texts(w, w.ada, cid) == ["old"]
    _say(w, w.ada, cid, "new")
    assert [c["title"] for c in _list(w, w.bob)] == ["ada"]
    assert _texts(w, w.bob, cid) == ["new"] and _list(w, w.bob)[0]["unread"] == 1


def test_delete_chat_for_me_goes_as_far_as_what_was_seen(room):
    """A message that came while the question was open stays, unread, and so does the chat. A number below what is
    hidden already brings nothing back, and one the chat has not reached hides nothing that is yet to come. Mutations:
    the number not looked at, taken as it is, or without what was hidden before (clear_for_me): each caught."""
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    for text in ("one", "two", "three"):
        _say(w, w.ada, cid, text)
    seqs = [m_["seq"] for m_ in _page(w, w.bob, cid)["messages"]]

    def clear(seq):
        with _db(w) as db:
            chat.clear_for_me(db, _me(db, w.bob), cid, seq)
        listed = _list(w, w.bob)
        return _texts(w, w.bob, cid), [c["unread"] for c in listed]
    assert clear(seqs[1]) == (["three"], [1])
    assert clear(seqs[0]) == (["three"], [1])
    assert clear(seqs[2] + 100) == ([], [])
    _say(w, w.ada, cid, "four")
    assert (_texts(w, w.bob, cid), [c["unread"] for c in _list(w, w.bob)]) == (["four"], [1])
    assert _texts(w, w.ada, cid) == ["one", "two", "three", "four"]


def test_the_route_of_delete_chat_for_me_takes_the_number_or_nothing(room, monkeypatch):
    """Mutation: the number not handed on (clear_conversation): caught."""
    from pydantic import ValidationError
    from app.api import chat_router
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    _say(w, w.ada, cid, "one")
    seen = _page(w, w.bob, cid)["messages"][-1]["seq"]
    _say(w, w.ada, cid, "two")
    monkeypatch.setattr(chat_router, "_charge", lambda *a, **k: True)
    monkeypatch.setattr(chat, "nudge", lambda *a, **k: None)
    with _db(w) as db:
        chat_router.clear_conversation(cid, chat_router.ChatClear(seq=seen), _me(db, w.bob), db)
    assert _texts(w, w.bob, cid) == ["two"]
    with _db(w) as db:                                      # a page of an earlier release, or a tool: no body at all
        chat_router.clear_conversation(cid, None, _me(db, w.bob), db)
    assert _texts(w, w.bob, cid) == []
    for wrong in (-1, 2 ** 53 + 1, "x"):
        with pytest.raises(ValidationError):
            chat_router.ChatClear(seq=wrong)


# --------------------------------------------------------------------------- live and retention

def test_muting_tells_the_persons_own_sessions_and_nobody_else(room, monkeypatch):
    import json
    from app.api import api_server as api, chat_router
    w = room
    gid = _group(w, w.ada, "Tides", [w.bob, w.cy])
    sent = []
    monkeypatch.setattr(chat_router, "_charge", lambda *a, **k: True)
    monkeypatch.setattr(api, "_guarded_publish_many", lambda channel, frames: sent.extend(json.loads(f) for f in frames))
    with _db(w) as db:
        out = chat_router.change_conversation(gid, chat_router.ConversationChange(muted=True), None, _me(db, w.bob), db)
    assert out["conversation"]["muted"] is True
    assert [(f["event"]["owner_user_id"], f["event"]["chat_event"], f["event"]["actor_id"]) for f in sent] == [
        (str(w.bob), "read", str(w.bob))]


def test_a_chat_nudge_reaches_its_own_account_only_and_carries_no_text(room, monkeypatch):
    import json
    from app.api import api_server as api
    w = room
    sent = []
    monkeypatch.setattr(api, "_guarded_publish_shared", lambda message: False)   # each person's frame by itself
    monkeypatch.setattr(api, "_guarded_publish_many", lambda channel, frames: sent.extend((channel, f) for f in frames))
    cid, _ = _direct(w, w.ada, w.bob)
    chat.nudge([w.bob, w.ada], cid, "message", seq=5, actor=w.ada, message_id=uuid.uuid4())
    assert [c for c, _ in sent] == [socket_frames.EVENTS_CHANNEL] * 2
    data = json.loads(sent[0][1])
    assert data["event"]["type"] == "chat" and data["event"]["owner_user_id"] == str(w.bob)
    bob = socket_frames.Viewer(str(w.bob), False, False)
    frame = socket_frames.frame_for(bob, socket_frames.EVENTS_CHANNEL, dict(data, text="smuggled"))
    assert frame == {"event": {"type": "chat", "chat_event": "message", "conversation_id": str(cid), "seq": 5,
                               "actor_id": str(w.ada), "message_id": data["event"]["message_id"],
                               "owner_user_id": str(w.bob)}}
    data["event"]["text"] = "smuggled"
    assert "text" not in socket_frames.frame_for(bob, socket_frames.EVENTS_CHANNEL, data)["event"]
    ada = socket_frames.Viewer(str(w.ada), False, False)
    assert socket_frames.frame_for(ada, socket_frames.EVENTS_CHANNEL, data) is None
    temp = socket_frames.Viewer(str(w.bob), True, False)
    assert socket_frames.frame_for(temp, socket_frames.EVENTS_CHANNEL, data) is None
    data["event"]["chat_event"] = "anything"
    assert socket_frames.frame_for(bob, socket_frames.EVENTS_CHANNEL, data) is None
    sent.clear()
    chat.nudge([w.bob], cid, "anything")
    assert sent == []                                         # nothing anyone could receive is published


def test_the_retention_job_deletes_old_messages_and_none_while_the_window_is_unknown(room, monkeypatch):
    from app.core import retention
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    old = _say(w, w.ada, cid, "old")
    _say(w, w.ada, cid, "new")
    with w.engine.begin() as c:
        t = w.md.tables["chat_messages"]
        c.execute(t.update().where(t.c.id == old).values(created_at=datetime.utcnow() - timedelta(days=40)))
    job = [j for j in retention.JOBS if j.name == "chat_messages"][0]
    assert job.held is True                                       # a legal hold's switch stops it

    def run():
        job.run(retention.Pass(w.factory, batch_rows=100))

    w.set(RETENTION_DAYS=30)
    monkeypatch.setattr(cs, "_chain_days", lambda: None)
    assert cs.retention_days() is None
    run()
    assert _texts(w, w.bob, cid) == ["old", "new"]                # the chain cannot say: nothing deleted
    monkeypatch.setattr(cs, "_chain_days", lambda: 60)
    assert cs.retention_days() == 60                              # whichever keeps longer
    run()
    assert _texts(w, w.bob, cid) == ["old", "new"]
    monkeypatch.setattr(cs, "_chain_days", lambda: 10)
    assert cs.retention_days() == 30
    run()
    assert _texts(w, w.bob, cid) == ["new"]
    w.set(RETENTION_DAYS=0)
    assert cs.retention_days() == 0


# --------------------------------------------------------------------------- the main vault

def test_the_main_vault_is_made_once_named_after_its_owner_with_two_fixed_folders(room, monkeypatch):
    from app.core import default_vault as dv
    w = room
    with _db(w) as db:
        made = dv.ensure(db, _me(db, w.ada))
        db.commit()
    with _db(w) as db:
        again = dv.ensure(db, _me(db, w.ada))
    assert made == again
    vault = _rows(w, "vaults", id=made.vault_id)[0]
    assert vault["owner_id"] == w.ada and vault["type"] == "standard"
    with _db(w) as db:
        assert dv.vault_name(db, _me(db, w.ada)) == "Ada's Vault"
        assert dv.system_roles(db, [made.shared_folder_id]) == {str(made.shared_folder_id): "shared"}
        assert len(_rows(w, "system_folders", vault_id=made.vault_id)) == 1          # Shared, and nothing else
        assert dv.refusal_for_folder(db, made.shared_folder_id) == dv.FOLDER_REFUSAL.format(name="Shared")
        assert dv.refusal_for_vault_delete(db, made.vault_id) == dv.VAULT_REFUSAL
        assert dv.is_default_vault(db, made.vault_id)
    from app.core import account_limits
    with _db(w) as db:
        assert account_limits.owned_vaults(db, w.ada) == 0          # not counted against the owner's vault limit


@pytest.mark.parametrize("when", ["before it starts", "as the vault is made", "before the Shared folder"])
def test_a_main_vault_asked_for_by_an_account_deleted_meanwhile_is_answered_plainly(room, monkeypatch, when):
    """The first sign-in's GET /vaults/default while the account is deleted: 404 with a sentence, and nothing made, not
    an error of the database's. Mutation: the reading of the account under the turn, or the catch, taken out: caught."""
    from fastapi import HTTPException
    from app.api import default_vault_router as dr
    from app.core import account_limits
    from app.core import default_vault as dv
    from app.services.vault_service import VaultService
    w = room
    users = w.md.tables["users"]
    kept = {"vaults": len(_rows(w, "vaults"))}

    def delete():
        with w.engine.begin() as c:
            if when == "before the Shared folder":
                for t in ("default_vaults", "vault_storage_grants", "vaults"):
                    c.execute(w.md.tables[t].delete())
            c.execute(users.delete().where(users.c.id == w.ada))
    with _db(w) as db:
        me = _me(db, w.ada)
        if when == "before it starts":
            db.expire(me)
            delete()
        elif when == "as the vault is made":
            monkeypatch.setattr(account_limits, "take_vault_turn", lambda _db_, _uid: (db.commit(), delete()))
        else:
            def gone(self, *a, **kw):
                db.rollback()
                delete()
                raise RuntimeError("the vault is gone")
            monkeypatch.setattr(VaultService, "add_root_folder", gone)
        with pytest.raises(HTTPException) as refused:
            dr.get_default_vault(request=None, current_user=me, db=db)
    assert (refused.value.status_code, refused.value.detail) == (404, dv.REASONS[dv.GONE])
    assert len(_rows(w, "vaults")) == kept["vaults"] and _rows(w, "default_vaults") == []


def test_a_failure_to_make_a_main_vault_while_the_account_stands_is_not_hidden(room, monkeypatch):
    from app.core import default_vault as dv
    from app.services.vault_service import VaultService

    def broken(self, *a, **kw):
        raise RuntimeError("the disk said no")
    monkeypatch.setattr(VaultService, "create_vault", broken)
    with _db(room) as db, pytest.raises(RuntimeError, match="the disk said no"):
        dv.ensure(db, _me(db, room.ada))


# --------------------------------------------------------------------------- hardening

def test_system_lines_keep_ids_and_read_names_as_they_are_now(room):
    w = room
    gid = _group(w, w.ada, "Plans", [w.bob])
    with _db(w) as db:
        chat.add_members(db, _me(db, w.ada), gid, [w.cy])
    raw = [chat.unseal(r["id"], r["enc_body"], "body") for r in _rows(w, "chat_messages", conversation_id=gid)
           if r["kind"] == "system"]
    assert raw and all("cy" not in body and "bob" not in body for body in raw)   # ids only, no username kept
    added = [x for x in _page(w, w.bob, gid)["messages"] if x["kind"] == "system"
             and x["system"]["event"] == "added"][-1]
    assert added["system"]["actor_name"] == "ada"
    assert added["system"]["targets"] == [{"id": str(w.cy), "username": "cy"}]
    with w.engine.begin() as c:                                   # cy's account renamed: the line reads the name now
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == w.cy).values(username="cy2"))
    added = [x for x in _page(w, w.bob, gid)["messages"] if x["kind"] == "system"
             and x["system"]["event"] == "added"][-1]
    assert added["system"]["targets"][0]["username"] == "cy2"


def test_text_loses_direction_overrides_and_keeps_emoji_joiners():
    zwj = "\u200d"
    family = "\U0001F468" + zwj + "\U0001F469" + zwj + "\U0001F467"
    assert chat.clean_text("invoice\u202efdp.exe", limit=100) == "invoicefdp.exe"         # an override
    assert chat.clean_text("a\u2066b\u2069c\u200bx\ufeff", limit=100) == "abcx"         # isolates, hidden
    assert chat.clean_text(f"hi {family}", limit=100) == f"hi {family}"
    rtl = "\u05e9\u05dc\u05d5\u05dd\u200f world"
    assert chat.clean_text(rtl, limit=100) == rtl                                        # a direction mark
    england = "\U0001F3F4\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F"
    assert chat.clean_text(england, limit=100) == england                                # tags kept
    assert chat.clean_text("\u0627\u061c1", limit=100) == "\u0627\u061c1"                    # Arabic letter mark
    assert chat.clean_text("new \U0001FAEA", limit=100) == "new \U0001FAEA"                # newer than the tables
    assert chat.clean_text("co\u00adop", limit=100) == "co\u00adop"                    # soft hyphen kept
    assert chat.clean_text("a\x85b\x9bc", limit=100) == "abc"                                # C1 controls
    assert chat.clean_title("Q4\u202e audit") == "Q4 audit"


def test_hiding_a_message_twice_is_hiding_it(room):
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    mid = _say(w, w.ada, cid, "once")
    with _db(w) as db:
        chat.delete(db, _me(db, w.bob), mid, "me")
    with _db(w) as db:                                            # asked again: a message they no longer see
        assert _status(chat.delete, db, _me(db, w.bob), mid, "me")[0] == 404
    assert _texts(w, w.bob, cid) == []
    assert len(_rows(w, "chat_message_hides", message_id=mid)) == 1


def _files_on(w, monkeypatch):
    monkeypatch.setattr(chat, "_sharing_on", lambda db: True)
    monkeypatch.setattr(chat, "_may_share", lambda db, me: True)


def test_files_are_refused_to_an_account_that_may_not_download(room, monkeypatch):
    w = room
    _files_on(w, monkeypatch)
    cid, _ = _direct(w, w.ada, w.bob)
    w.denied.add("FILE_DOWNLOAD")
    with _db(w) as db:
        status, detail = _status(chat.post, db, _me(db, w.ada), cid, "here", files=[(uuid.uuid4(), uuid.uuid4())])
    assert status == 403 and "download" in detail
    assert _texts(w, w.bob, cid) == []                              # nothing written


def test_a_rooms_file_posted_in_a_person_chat_is_refused(room, monkeypatch):
    """The vault beside a conversation lists only the person's own vaults, but a page can post any ids: a file of a
    secure room's vault, posted in a person chat by someone the vault lets read it, is refused and nothing is
    written."""
    from app.core.authorization import PermissionService
    monkeypatch.setattr(PermissionService, "require_vault_permission", lambda self, *a, **kw: None)
    w = room
    _files_on(w, monkeypatch)
    _befriend(w, w.ada, w.bob)                                    # bob takes files from ada
    cid, _ = _direct(w, w.ada, w.bob)
    rid = _insert(w, "rooms", enc_name="x", state="active", created_by=w.ada, created_at=datetime.utcnow())
    vid = _insert(w, "vaults", room_id=rid, name="Deal papers", type="standard", is_active=True, size_limit=10 ** 9,
                  total_size_bytes=0, file_count=1, team_key_version=1, dek_version=1)
    fid = _insert(w, "files", vault_id=vid, name="terms.pdf", original_name="terms.pdf", size_bytes=10,
                  storage_path="x", mime_type="application/pdf")
    with _db(w) as db:
        status, detail = _status(chat.post, db, _me(db, w.ada), cid, "see this", files=[(vid, fid)])
    assert (status, detail) == (409, "Files of a secure room stay in the room.")
    assert _texts(w, w.bob, cid) == [] and _rows(w, "chat_attachments") == []


def test_a_message_asks_for_a_bounded_number_of_copies(room, monkeypatch):
    w = room
    _files_on(w, monkeypatch)
    for other in (w.bob, w.cy, w.dee):
        _befriend(w, w.ada, other)                                # people who take files from ada
    gid = _group(w, w.ada, "Many", [w.bob, w.cy, w.dee])
    monkeypatch.setattr(chat, "MAX_COPIES_PER_MESSAGE", 5)
    files = [(uuid.uuid4(), uuid.uuid4()), (uuid.uuid4(), uuid.uuid4())]     # 2 files x 3 people = 6 copies
    with _db(w) as db:
        status, detail = _status(chat.post, db, _me(db, w.ada), gid, "", files=files)
    assert status == 400 and "at most 5 copies" in detail


def test_a_copy_goes_only_while_the_send_stands(room, monkeypatch):
    w = room
    _files_on(w, monkeypatch)
    w.set(ATTACHMENTS=True)
    gid = _group(w, w.ada, "Files", [w.bob, w.cy])
    mid = _say(w, w.ada, gid, "x")
    with _db(w) as db:
        msg = db.query(m.ChatMessage).filter(m.ChatMessage.id == mid).one()
        assert chat._still_sending(db, msg, _me(db, w.ada), w.bob)
        chat.remove_member(db, _me(db, w.ada), gid, w.bob)
    with _db(w) as db:
        msg = db.query(m.ChatMessage).filter(m.ChatMessage.id == mid).one()
        assert not chat._still_sending(db, msg, _me(db, w.ada), w.bob)    # removed meanwhile
        assert chat._still_sending(db, msg, _me(db, w.ada), w.cy)
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == w.ada).values(is_active=False))
    with _db(w) as db:
        msg = db.query(m.ChatMessage).filter(m.ChatMessage.id == mid).one()
        assert not chat._still_sending(db, msg, _me(db, w.ada), w.cy)     # the sender suspended


def _deactivate(w, uid):
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == uid).values(is_active=False))


def test_a_deactivated_member_neither_stops_files_to_a_group_nor_waits_for_a_copy(room, monkeypatch):
    """Someone whose account was deactivated, not deleted, stays in the group's history. They are no one who refuses
    files: the others still send to the group, and no copy waits for the deactivated person."""
    w = room
    _files_on(w, monkeypatch)
    for other in (w.bob, w.cy):
        _befriend(w, w.ada, other)                                # both take files from ada
    gid = _group(w, w.ada, "Deal team", [w.bob, w.cy])
    _deactivate(w, w.cy)
    with _db(w) as db:                     # the files check passes; the made-up vault is what is refused
        status, detail = _status(chat.post, db, _me(db, w.ada), gid, "here", files=[(uuid.uuid4(), uuid.uuid4())])
    assert (status, detail) == (404, "A vault you picked files from is not there."), detail
    vid = _insert(w, "vaults", owner_id=w.ada, name="Mine", type="standard", is_active=True, size_limit=10 ** 9,
                  total_size_bytes=0, file_count=1, team_key_version=1, dek_version=1)
    fid = _insert(w, "files", vault_id=vid, name="figures.txt", original_name="figures.txt", size_bytes=10,
                  storage_path="x", mime_type="text/plain")
    mid = _say(w, w.ada, gid, "the figures")
    with _db(w) as db:
        msg = db.query(m.ChatMessage).filter(m.ChatMessage.id == mid).one()
        conv = db.get(m.ChatConversation, gid)
        chat._write_attachment_rows(db, _me(db, w.ada), conv, msg,
                                    [chat.Source(vid, fid, "figures.txt", "text/plain", 10)])
        db.commit()
    waiting = [r for r in _rows(w, "chat_attachments") if r["state"] == "pending"]
    assert [r["holder_id"] for r in waiting] == [w.bob]


def test_a_deactivated_member_takes_no_place_in_a_group(room):
    w = room
    w.set(MAX_GROUP=3)
    gid = _group(w, w.ada, "Three", [w.bob, w.cy])
    with _db(w) as db:
        assert _status(chat.add_members, db, _me(db, w.ada), gid, [w.dee])[0] == 400    # full
    _deactivate(w, w.cy)
    with _db(w) as db:
        assert chat.add_members(db, _me(db, w.ada), gid, [w.dee]) == [str(w.dee)]


def test_a_group_whose_owner_was_deactivated_is_owned_by_its_longest_standing_active_member(room):
    w = room
    gid = _group(w, w.ada, "Team", [w.bob, w.cy])
    with w.engine.begin() as c:
        t = w.md.tables["chat_members"]
        c.execute(t.update().where(t.c.conversation_id == gid, t.c.user_id == w.cy)
                  .values(joined_at=datetime.utcnow() + timedelta(minutes=5)))
    _deactivate(w, w.ada)
    shown = {x["id"]: x for x in _list(w, w.bob)}[str(gid)]
    assert shown["role"] == "owner"
    assert {p["id"]: p["role"] for p in shown["members"]} == {str(w.ada): "member", str(w.bob): "owner",
                                                              str(w.cy): "member"}
    with _db(w) as db:                             # cy is not the heir
        assert _status(chat.add_members, db, _me(db, w.cy), gid, [w.dee])[0] == 403
    with _db(w) as db:
        assert chat.add_members(db, _me(db, w.bob), gid, [w.dee]) == [str(w.dee)]
    places = {r["user_id"]: r["place"] for r in _rows(w, "chat_members", conversation_id=gid)}
    assert places[w.bob] == "owner" and places[w.ada] == "member"


def test_a_main_vault_takes_no_copies_once_its_owner_may_not_have_one(room, monkeypatch):
    """A main vault made before the administrator took vault creation away from its owner, or before only
    zero-knowledge vaults were allowed them, stays with what is in it but takes no more copies: the sender is told at
    Send, and a copy already waiting fails with the reason, as for someone who never had a main vault."""
    from fastapi import HTTPException
    from app.api import api_server as api
    from app.core import default_vault as dv
    w = room
    _files_on(w, monkeypatch)
    for other in (w.bob, w.cy):
        _befriend(w, w.ada, other)
    with _db(w) as db:
        main = dv.ensure(db, _me(db, w.bob))
        db.commit()
    cid, _ = _direct(w, w.ada, w.bob)
    gid = _group(w, w.ada, "Legal", [w.bob, w.cy])
    vid = _insert(w, "vaults", owner_id=w.ada, name="Mine", type="standard", is_active=True, size_limit=10 ** 9,
                  total_size_bytes=0, file_count=1, team_key_version=1, dek_version=1)
    fid = _insert(w, "files", vault_id=vid, name="terms.txt", original_name="terms.txt", size_bytes=10,
                  storage_path="x", mime_type="text/plain")
    mid = _say(w, w.ada, cid, "the terms")
    with _db(w) as db:
        msg = db.query(m.ChatMessage).filter(m.ChatMessage.id == mid).one()
        chat._write_attachment_rows(db, _me(db, w.ada), db.get(m.ChatConversation, cid), msg,
                                    [chat.Source(vid, fid, "terms.txt", "text/plain", 10)])
        db.commit()
    waiting = [r["id"] for r in _rows(w, "chat_attachments") if r["state"] == "pending"]

    w.denied.add("VAULT_CREATE")                       # vault creation taken away (from everyone here)
    with _db(w) as db:
        assert dv.refusal_to_receive(db, _me(db, w.bob)) == dv.NOT_ALLOWED
        assert dv.ensure(db, _me(db, w.bob)).vault_id == main.vault_id         # the vault itself stays
        status, detail = _status(chat.post, db, _me(db, w.ada), cid, "more", files=[(vid, fid)])
    assert (status, detail) == (403, "Files cannot be sent to this person: their account has no main vault to "
                                     "receive files in.")
    with _db(w) as db:
        chat._deliver_one(db, waiting[0])
    row = _rows(w, "chat_attachments", id=waiting[0])[0]
    assert (row["state"], row["reason"]) == ("failed", dv.NOT_ALLOWED)
    assert _rows(w, "files", vault_id=main.vault_id) == []                   # nothing written into it

    w.denied.discard("VAULT_CREATE")                   # only zero-knowledge vaults allowed them now
    monkeypatch.setattr(api, "_resolve_vault_type_for_create",
                        lambda user, requested, db: (_ for _ in ()).throw(HTTPException(status_code=403)))
    with _db(w) as db:
        assert dv.refusal_to_receive(db, _me(db, w.bob)) == dv.ZK_REQUIRED
        status, detail = _status(chat.post, db, _me(db, w.ada), gid, "for the team", files=[(vid, fid)])
    assert (status, detail) == (403, "Files cannot be sent to everyone in this conversation: someone here has no "
                                     "main vault to receive files in.")


def test_a_copy_stops_once_files_or_sharing_are_turned_off_or_either_side_may_no_longer(room, monkeypatch):
    """What Send asks is asked of each copy again, before it is written and after: an administrator who turns files in
    messages or sharing off, or keeps the sender from sharing, stops the copies still waiting, and a recipient whose
    account was deactivated meanwhile gets none."""
    w = room
    _files_on(w, monkeypatch)
    w.set(ATTACHMENTS=True)
    gid = _group(w, w.ada, "Files", [w.bob, w.cy])
    mid = _say(w, w.ada, gid, "x")

    def going(who):
        with _db(w) as db:
            msg = db.query(m.ChatMessage).filter(m.ChatMessage.id == mid).one()
            return chat._still_sending(db, msg, _me(db, w.ada), who)
    assert going(w.bob) and going(w.cy)
    w.set(ATTACHMENTS=False)
    assert not going(w.bob)
    w.set(ATTACHMENTS=True)
    monkeypatch.setattr(chat, "_sharing_on", lambda db: False)
    assert not going(w.bob)
    monkeypatch.setattr(chat, "_sharing_on", lambda db: True)
    monkeypatch.setattr(chat, "_may_share", lambda db, me: False)
    assert not going(w.bob)
    monkeypatch.setattr(chat, "_may_share", lambda db, me: True)
    _deactivate(w, w.cy)
    assert going(w.bob) and not going(w.cy)


def test_a_senders_card_offers_nothing_once_they_can_no_longer_open_its_vault(room, monkeypatch):
    """The sender's own card of a file they sent offers to download it only while they may still open the vault it
    was sent from (asked once for the page), as opening it asks: otherwise the action would only be refused."""
    from app.core.authorization import PermissionService
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    vid = _insert(w, "vaults", owner_id=w.ada, name="Shared with ada", type="standard", is_active=True,
                  size_limit=10 ** 9, total_size_bytes=0, file_count=1, team_key_version=1, dek_version=1)
    fid = _insert(w, "files", vault_id=vid, name="plan.txt", original_name="plan.txt", size_bytes=10,
                  storage_path="x", mime_type="text/plain")
    mid = _say(w, w.ada, cid, "the plan")
    with _db(w) as db:
        msg = db.query(m.ChatMessage).filter(m.ChatMessage.id == mid).one()
        chat._write_attachment_rows(db, _me(db, w.ada), db.get(m.ChatConversation, cid), msg,
                                    [chat.Source(vid, fid, "plan.txt", "text/plain", 10)])
        db.commit()
    asked = []

    def card(reach):
        monkeypatch.setattr(PermissionService, "can_access_vault",
                            lambda self, user, vault_id, *a, **kw: asked.append(vault_id) or reach)
        shown = [x for x in _page(w, w.ada, cid)["messages"] if str(x["id"]) == str(mid)][0]["files"][0]
        return {k: shown[k] for k in ("state", "available", "can_download", "vault_id")}
    assert card(True) == {"state": "source", "available": True, "can_download": True, "vault_id": str(vid)}
    assert card(False) == {"state": "source", "available": False, "can_download": False, "vault_id": None}
    assert set(asked) == {vid}


def test_a_main_vault_is_recorded_where_it_is_made_whoever_made_it(room):
    """A main vault made by a copy sent in a chat is recorded as one the person's own page made: once, on their own
    row, saying how."""
    from app.core import default_vault as dv
    w = room
    with _db(w) as db:
        made = dv.ensure(db, _me(db, w.bob), via="chat")
        assert dv.ensure(db, _me(db, w.bob), via="chat").vault_id == made.vault_id        # there: nothing again
        assert dv.answer(db, _me(db, w.ada))["available"]
    rows = [(r["user_id"], r["resource_id"], r["details"]) for r in _rows(w, "audit_logs", action="default_vault_created")]
    assert sorted(rows, key=str) == sorted([(w.bob, str(made.vault_id), {"via": "chat"}),
                                            (w.ada, str(dv.find(_db(w), w.ada).vault_id), {})], key=str)


def test_the_main_vault_route_records_a_vault_it_makes_once_and_nothing_after(room):
    """GET /vaults/default: the vault it makes is recorded once, by the commit that makes it, and asking again
    records nothing; the row has the address the request came from. Mutation: the route writing its own row as well,
    or the row taken out of the commit: caught."""
    from types import SimpleNamespace
    from app.api import default_vault_router as dr
    w = room
    request = SimpleNamespace(headers={}, client=SimpleNamespace(host="192.0.2.10"), url=SimpleNamespace(path="/"),
                              method="GET", state=SimpleNamespace())
    for _ in range(2):
        with _db(w) as db:
            out = dr.get_default_vault(request=request, current_user=_me(db, w.cy), db=db)
            assert out["available"]
    rows = [(r["user_id"], r["resource_id"], r["details"], r["ip_address"])
            for r in _rows(w, "audit_logs", action="default_vault_created")]
    assert rows == [(w.cy, out["vault_id"], {}, "192.0.2.10")]


def test_delivery_runs_in_workers_of_its_own(monkeypatch):
    import threading
    seen = []
    done = threading.Event()
    monkeypatch.setattr(chat, "deliver_pending", lambda ids: [f"c-{i}" for i in ids])

    def changed(cid):
        seen.append((cid, threading.current_thread().name))
        if len(seen) == 2:
            done.set()
    chat.deliver_later([1, 2], changed)
    assert done.wait(5)
    assert [c for c, _ in seen] == ["c-1", "c-2"]
    assert all(name.startswith("chat-delivery-") for _, name in seen)


def test_an_attachment_opens_only_from_a_message_its_holder_sees(room):
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    mid = _say(w, w.ada, cid, "with a file")
    aid = uuid.uuid4()
    _insert(w, "chat_attachments", id=aid, message_id=mid, holder_id=w.bob, size_bytes=1, state="failed",
            position=0, reason="no_room")
    with _db(w) as db:
        assert chat.open_attachment(db, _me(db, w.bob), aid)["state"] == "failed"
        chat.delete(db, _me(db, w.bob), mid, "me")
    with _db(w) as db:
        assert _status(chat.open_attachment, db, _me(db, w.bob), aid)[0] == 404


def test_a_thumbnail_is_offered_only_for_a_file_in_a_vault_of_ones_own_with_no_password(room, monkeypatch):
    """The page draws a small picture of an attached file by itself only when the file is in a vault the person owns
    and that vault has no password: a file reached through someone else's vault (or a share, which counts its
    previews) is never fetched unasked."""
    from app.core.authorization import PermissionService
    monkeypatch.setattr(PermissionService, "can_access_vault", lambda self, user, vault_id: True)
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    mid = _say(w, w.ada, cid, "a picture")

    def attached(owner, password=None):
        vid, fid, aid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        _insert(w, "vaults", id=vid, name="v", owner_id=owner, type="standard", password_hash=password)
        _insert(w, "files", id=fid, vault_id=vid, name="p.png", original_name="p.png", size_bytes=10,
                storage_path="x", mime_type="image/png")
        _insert(w, "chat_attachments", id=aid, message_id=mid, holder_id=w.bob, file_id=fid, size_bytes=10,
                state="delivered", position=0)
        with _db(w) as db:
            out = chat.open_attachment(db, _me(db, w.bob), aid)
        assert out["available"]
        return out["thumbnail"]

    assert attached(w.bob) is True                       # the copy in bob's own vault
    assert attached(w.bob, password="x") is False        # bob's own, but behind a password
    assert attached(w.cy) is False                       # a vault of someone else's that bob may read


def test_a_file_out_of_reach_says_whether_it_is_gone(room, monkeypatch):
    """A copy whose file has expired opens as gone, in the message list and when opened, and says nothing of where
    it was; one whose vault its holder no longer reaches is out of reach but not gone; a copy kept may always be
    downloaded by its holder."""
    from app.core import file_expiry
    from app.core.authorization import PermissionService
    reach = {"ok": True}
    monkeypatch.setattr(PermissionService, "can_access_vault", lambda self, user, vault_id: reach["ok"])
    monkeypatch.setattr(file_expiry, "enforcement_enabled", lambda: True)
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    mid = _say(w, w.ada, cid, "two files")
    vid = _insert(w, "vaults", name="Main", owner_id=w.bob, type="standard")
    ids = {}
    for at, (name, expires) in enumerate((("kept.txt", None), ("old.txt", datetime.utcnow() - timedelta(days=1)))):
        fid = _insert(w, "files", vault_id=vid, name=name, original_name=name, size_bytes=5, storage_path="x",
                      mime_type="text/plain", expires_at=expires)
        ids[name] = _insert(w, "chat_attachments", message_id=mid, holder_id=w.bob, vault_id=vid, file_id=fid,
                            size_bytes=5, state="delivered", position=at)

    def opened(name):
        with _db(w) as db:
            return chat.open_attachment(db, _me(db, w.bob), ids[name])

    listed = {f["id"]: f for m in _page(w, w.bob, cid)["messages"] for f in m["files"]}
    for shown in (opened("old.txt"), listed[str(ids["old.txt"])]):
        assert (shown["available"], shown["gone"], shown["can_download"]) == (False, True, False), shown
        assert shown["vault_id"] is None and shown["file_id"] is None
    for shown in (opened("kept.txt"), listed[str(ids["kept.txt"])]):
        assert (shown["available"], shown["gone"], shown["can_download"]) == (True, False, True), shown

    reach["ok"] = False                                           # the vault no longer lets bob in
    lost = opened("kept.txt")
    assert (lost["available"], lost["gone"], lost["can_download"]) == (False, False, False), lost
    assert lost["vault_id"] is None and lost["file_id"] is None and "folder_id" not in lost


def test_a_received_copy_says_whether_it_is_still_in_the_shared_folder(room):
    """The list tells a copy's holder, from the server, whether it still sits in their Shared folder: so a card says
    "in your Shared folder" only while it does, after a reload and on another device too. The sender's own row
    says nothing of the kind."""
    from app.core import default_vault as dv
    w = room
    with _db(w) as db:
        home = dv.ensure(db, _me(db, w.bob))
        db.commit()
    cid, _ = _direct(w, w.ada, w.bob)
    mid = _say(w, w.ada, cid, "two files")
    reports = _insert(w, "folders", vault_id=home.vault_id, name="Reports")
    ids = {}
    for at, (name, folder) in enumerate((("in-shared.txt", home.shared_folder_id), ("filed.txt", reports))):
        fid = _insert(w, "files", vault_id=home.vault_id, folder_id=folder, name=name, original_name=name,
                      size_bytes=5, storage_path="x", mime_type="text/plain")
        ids[name] = _insert(w, "chat_attachments", message_id=mid, holder_id=w.bob, vault_id=home.vault_id,
                            file_id=fid, size_bytes=5, state="delivered", position=at)
    _insert(w, "chat_attachments", message_id=mid, holder_id=w.ada, vault_id=home.vault_id, file_id=fid,
            size_bytes=5, state="source", position=0)
    listed = {f["id"]: f for m in _page(w, w.bob, cid)["messages"] for f in m["files"]}
    assert (listed[str(ids["in-shared.txt"])]["in_shared"], listed[str(ids["filed.txt"])]["in_shared"]) == (True, False)
    assert all("in_shared" not in f and "can_move" not in f for m in _page(w, w.ada, cid)["messages"] for f in m["files"])
    assert [f["can_move"] for f in listed.values()] == [True, True]
    w.denied.add("FILE_DELETE")                                  # a move within a vault needs the right to delete files
    assert [f["can_move"] for m in _page(w, w.bob, cid)["messages"] for f in m["files"]] == [False, False]


def test_only_internal_accounts_that_may_create_vaults_get_a_main_vault(room):
    from app.core import default_vault as dv
    w = room
    with _db(w) as db:
        assert dv.may_have_one(db, _me(db, w.ada))
        assert not dv.may_have_one(db, _me(db, w.eve))              # external
        assert not dv.may_have_one(db, _me(db, w.sid))              # suspended
        with pytest.raises(dv.Unavailable) as e:
            dv.ensure(db, _me(db, w.eve))
        assert e.value.reason == dv.NOT_ALLOWED
    w.denied.add("VAULT_CREATE")
    with _db(w) as db:
        assert not dv.may_have_one(db, _me(db, w.bob))
        with pytest.raises(dv.Unavailable):
            dv.ensure(db, _me(db, w.bob))
    assert _rows(w, "default_vaults") == []


# --------------------------------------------------------------------------- policy edges and races

def test_an_edit_racing_a_delete_for_everyone_never_puts_text_back(room, monkeypatch):
    """The sender edits in one tab while deleting for everyone in another, the delete committing between the edit's
    checks and its write: the edit is refused and the deleted message holds no text."""
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    mid = _say(w, w.ada, cid, "the original words")
    real_clean = chat.clean_text
    fired = {}

    def clean_then_delete(text, *, limit):
        if not fired:
            fired["x"] = True
            with _db(w) as other_tab:
                chat.delete(other_tab, _me(other_tab, w.ada), mid, "everyone")
        return real_clean(text, limit=limit)

    monkeypatch.setattr(chat, "clean_text", clean_then_delete)
    with _db(w) as db:
        assert _status(chat.edit, db, _me(db, w.ada), mid, "edited words") == (409, "This message was deleted.")
    with _db(w) as db:
        row = db.query(m.ChatMessage).filter(m.ChatMessage.id == mid).one()
        assert row.deleted_at is not None and row.enc_body is None and row.edited_at is None


def test_an_edit_does_not_reach_someone_out_of_reach(room):
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    mid = _say(w, w.ada, cid, "hello")
    w.set(REACH=cs.REACH_CONTACTS)                 # bob is out of ada's reach now
    with _db(w) as db:
        assert _status(chat.edit, db, _me(db, w.ada), mid, "new words") == (
            403, "You can no longer send messages to this person.")
    assert _texts(w, w.bob, cid) == ["hello"]
    _befriend(w, w.ada, w.bob)                     # back in reach: editing works again
    with _db(w) as db:
        chat.edit(db, _me(db, w.ada), mid, "new words")
    assert _texts(w, w.bob, cid) == ["new words"]


def _share_tag(w, **values):
    base = {"name": f"tag-{uuid.uuid4().hex[:6]}", "is_active": True, "allowed_user_ids": [],
            "allowed_department_ids": [], "blocked_user_ids": [], "auto_enroll_new_users": False}
    base.update(values)
    return _insert(w, "share_tags", **base)


def test_files_go_only_from_someone_a_share_type_admits(room, monkeypatch):
    w = room
    monkeypatch.setattr(chat, "_sharing_on", lambda db: True)
    with _db(w) as db:
        assert not chat._may_share(db, _me(db, w.ada))                 # no share type at all
    _share_tag(w, auto_enroll_new_users=True, blocked_user_ids=[str(w.ada)])
    with _db(w) as db:
        assert not chat._may_share(db, _me(db, w.ada))                 # blocked wins over enrolment
        assert chat._may_share(db, _me(db, w.bob))
    _share_tag(w, auto_enroll_new_users=True, is_active=False)
    with _db(w) as db:
        assert not chat._may_share(db, _me(db, w.ada))                 # an inactive type admits nobody
    _share_tag(w, allowed_user_ids=[str(w.ada)], force_view_only=True)
    _share_tag(w, allowed_user_ids=[str(w.ada)], max_downloads_cap=0)
    with _db(w) as db:
        assert not chat._may_share(db, _me(db, w.ada))                 # view only, or no download: not a copy
    _share_tag(w, allowed_user_ids=[str(w.ada)])
    with _db(w) as db:
        assert chat._may_share(db, _me(db, w.ada))                     # another type admits her by name
    with w.engine.begin() as c:
        t = w.md.tables["share_tags"]
        c.execute(t.update().values(is_active=False))
    cid, _ = _direct(w, w.ada, w.bob)
    with _db(w) as db:
        assert _status(chat.post, db, _me(db, w.ada), cid, "here", files=[(uuid.uuid4(), uuid.uuid4())]) == (
            403, "Your account may not share files, so it may not send them in a chat.")
    assert _texts(w, w.bob, cid) == []


def test_text_drops_invisible_tags_but_keeps_flags_and_blank_looking_text_is_empty():
    england = "\U0001F3F4\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F"
    hidden = "hi\U000E0061\U000E0062 there"
    assert chat.clean_text(hidden, limit=100) == "hi there"
    assert chat.clean_text(f"go {england}!", limit=100) == f"go {england}!"
    for blank in ("ㅤ", "⠀⠀", " ᅟᅠ ", "ﾠ\nㅤ"):
        assert chat.clean_text(blank, limit=100) == ""
    assert chat.clean_text("aㅤb", limit=100) == "aㅤb"        # inside text it stays
    assert chat.clean_title("ㅤㅤ") is None


def test_a_group_whose_owner_is_gone_is_owned_by_its_longest_standing_member(room):
    w = room
    gid = _group(w, w.ada, "Team", [w.bob, w.cy])
    with w.engine.begin() as c:                    # ada's account deleted: her membership goes with it
        t = w.md.tables["chat_members"]
        c.execute(t.delete().where(t.c.conversation_id == gid, t.c.user_id == w.ada))
        c.execute(t.update().where(t.c.conversation_id == gid, t.c.user_id == w.cy)
                  .values(joined_at=datetime.utcnow() + timedelta(minutes=5)))
    shown = {x["id"]: x for x in _list(w, w.bob)}[str(gid)]
    assert shown["role"] == "owner"
    assert [p["role"] for p in shown["members"] if p["id"] == str(w.bob)] == ["owner"]
    with _db(w) as db:                             # cy is not the heir
        assert _status(chat.add_members, db, _me(db, w.cy), gid, [w.dee])[0] == 403
    with _db(w) as db:
        assert chat.add_members(db, _me(db, w.bob), gid, [w.dee]) == [str(w.dee)]
    assert {r["user_id"]: r["place"] for r in _rows(w, "chat_members", conversation_id=gid)}[w.bob] == "owner"


def test_reading_again_tells_nobody(room):
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    _say(w, w.ada, cid, "one")
    with _db(w) as db:
        seq, moved = chat.read_up_to(db, _me(db, w.bob), cid, 10 ** 6)
    assert moved and seq >= 1
    with _db(w) as db:
        assert chat.read_up_to(db, _me(db, w.bob), cid, seq) == (seq, False)
        assert chat.read_up_to(db, _me(db, w.bob), cid, 0) == (seq, False)


def test_reading_as_one_is_taken_out_is_refused_as_for_anyone_outside(room, monkeypatch):
    """Taken out between the look at the membership and the mark's own write: the usual refusal, not a server error."""
    w = room
    cid, _ = _direct(w, w.ada, w.bob)
    _say(w, w.ada, cid, "one")
    real = chat.membership
    calls = []

    def then_out(db, conversation_id, user_id, *a, **k):
        found = real(db, conversation_id, user_id, *a, **k)
        calls.append(1)
        db.expire_on_commit = False                                 # what was read stays read
        db.commit()
        with _db(w) as other:
            other.query(m.ChatMember).filter(m.ChatMember.user_id == w.bob).delete()
            other.commit()
        return found
    monkeypatch.setattr(chat, "membership", then_out)
    with _db(w) as db:
        assert _status(chat.read_up_to, db, _me(db, w.bob), cid, 1)[0] == 404
    assert calls == [1]                                             # refused at the second look, not let through


def test_reach_everyone_finds_hidden_people_by_username_never_by_their_email(room):
    w = room
    w.set(REACH=cs.REACH_EVERYONE)
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == w.cy).values(findable_by="nobody"))
    with _db(w) as db:
        ada = _me(db, w.ada)
        assert [p["username"] for p in chat.search_people(db, ada, "cy@ex")] == []      # her address stays hidden
        assert [p["username"] for p in chat.search_people(db, ada, "cy")] == ["cy"]    # her name finds her
        assert [p["username"] for p in chat.search_people(db, ada, "bob@ex")] == ["bob"]
    _befriend(w, w.ada, w.cy)
    with _db(w) as db:                              # nor from a contact, who sees it nowhere else either
        assert [p["username"] for p in chat.search_people(db, _me(db, w.ada), "cy@ex")] == []
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == w.cy).values(findable_by="contacts"))
    with _db(w) as db:                              # one who lets contacts find her shows them her address
        assert [p["username"] for p in chat.search_people(db, _me(db, w.ada), "cy@ex")] == ["cy"]


def test_reach_everyone_sends_files_only_to_whom_the_person_lets_share_with_them(room):
    """Under the everyone reach anyone may be found and messaged, but a file gives the recipient a copy in their own
    vault: it asks what the person chose ("who may share with me": only contacts) and share_with_contacts_only, not
    who may find them nor the discovery mode (the chat finds everyone). The person's privacy page is told the chat
    finds them whatever they chose. Mutations: files asked as messages under everyone; files asking who may find
    them, or discovery; share_with_contacts_only or the department scope not asked; the fact not given: caught."""
    w = room
    w.set(REACH=cs.REACH_EVERYONE)
    with w.engine.begin() as c:
        t = w.md.tables["users"]
        c.execute(t.update().where(t.c.id == w.cy).values(reachable_by="contacts"))
        c.execute(t.update().where(t.c.id == w.bob).values(findable_by="contacts", reachable_by="anyone"))
    with _db(w) as db:
        ada = _me(db, w.ada)
        assert chat.may_message(db, ada, [w.bob, w.cy]) == {str(w.bob), str(w.cy)}         # messages: everyone
        assert chat.may_message(db, ada, [w.bob, w.cy], files=True) == {str(w.bob)}         # files: her choice
        assert chat.who_finds(db, _me(db, w.cy)) == "everyone"
        assert chat.who_finds(db, _me(db, w.eve)) is None                                     # the chat is not hers
    for discovery in ("off", "exact_username"):          # bob hides, but lets anyone share with him
        _settings(w, directory_discovery=discovery)
        with _db(w) as db:
            assert chat.may_message(db, _me(db, w.ada), [w.bob, w.cy], files=True) == {str(w.bob)}, discovery
    _settings(w, share_with_contacts_only=True)
    with _db(w) as db:
        assert chat.may_message(db, _me(db, w.ada), [w.bob, w.cy]) == {str(w.bob), str(w.cy)}
        assert chat.may_message(db, _me(db, w.ada), [w.bob, w.cy], files=True) == set()
    # The department scope holds for files as for messages: bob of another department gets neither.
    _settings(w, directory_search_scope="same_department")
    mine, other = _insert(w, "groups", name="Mine"), _insert(w, "groups", name="Other")
    for who, group in ((w.ada, mine), (w.cy, mine), (w.bob, other)):
        _insert(w, "user_groups", user_id=who, group_id=group, group_role="member")
    with _db(w) as db:
        assert chat.may_message(db, _me(db, w.ada), [w.bob, w.cy]) == {str(w.cy)}
        assert chat.may_message(db, _me(db, w.ada), [w.bob, w.cy], files=True) == set()
    _settings(w)
    _befriend(w, w.ada, w.cy)
    with _db(w) as db:
        assert chat.may_message(db, _me(db, w.ada), [w.cy], files=True) == {str(w.cy)}       # a contact: she lets in
    _settings(w, directory_search_scope="same_department")
    with _db(w) as db:
        assert chat.who_finds(db, _me(db, w.cy)) == "department"
    # The controls: under the directory's rules her own choices count in the chat too, and nothing is said.
    w.set(REACH=cs.REACH_DIRECTORY)
    with _db(w) as db:
        assert chat.who_finds(db, _me(db, w.cy)) is None


def test_deliveries_take_turns_by_sender():
    q = chat._TakingTurns()
    for n in range(3):
        q.put("heavy", (f"h{n}", None))
    q.put("light", ("l0", None))
    q.put("other", ("o0", None))
    assert [q.get()[0] for _ in range(5)] == ["h0", "l0", "o0", "h1", "h2"]


# --------------------------------------------------------------------------- temporary administrators

@pytest.mark.parametrize("reach", [cs.REACH_DIRECTORY, cs.REACH_EVERYONE, cs.REACH_CONTACTS])
def test_a_temporary_administrator_is_nobody_to_the_chat(room, reach):
    """An account made for one run of the administration on demand neither writes nor is found or written to, under
    each reach rule, and has no main vault: it is deleted when its run ends."""
    w = room
    from app.core import default_vault, run_admins
    from test_run_admins import _by_hand
    temporary = _by_hand(w, "ab" * 16)
    w.set(REACH=reach)
    if reach == cs.REACH_CONTACTS:
        _befriend(w, w.ada, temporary)
    with w.factory() as db:
        name = db.get(m.User, temporary).username
        me = _me(db, w.ada)
        assert chat.search_people(db, me, name) == []
        assert chat.may_message(db, me, [temporary]) == set()
        assert chat.refusal(_me(db, temporary)) == run_admins.NO_CHAT
        assert not default_vault.may_have_one(db, _me(db, temporary))
