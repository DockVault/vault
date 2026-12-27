"""What a chat lets people learn of each other beyond what is written in it, offline on a real database
(app/core/chat.py, app/core/chat_presence.py, app/api/chat_router.py).

  * typing and read marks go only between people who may message each other now, and never from someone who hides when
    they are online; a person always has their own read mark; in a secure room's channel only the hiding counts;
    a read stored as its reader is taken out is answered, and told to nobody else;
  * with group chats turned off nobody is added to a group there is, and its people still write in it;
  * under the personal profile the chat's reach stays at the directory's rules whatever is saved, and an
    administrator's power does not pass it;
  * the audit row of an administrator who brings people together names them, and nobody else's row does.
"""
import uuid
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chat_core import (_befriend, _db, _direct, _group, _list, _me, _say, _settings, _status,  # noqa: E402,F401
                            room)
from test_host_accounts import _insert, _person, world  # noqa: E402,F401

from app.api import chat_router as routes  # noqa: E402
from app.core import chat, chat_presence  # noqa: E402
from app.core import chat_settings as cs  # noqa: E402
from app.core import deployment_profile as P  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core import settings_registry as reg  # noqa: E402
from app.core import surfaces  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit


def _set(w, who, **values):
    t = w.md.tables["users"]
    with w.engine.begin() as c:
        c.execute(t.update().where(t.c.id == who).values(**values))


@pytest.fixture
def told(room, monkeypatch):
    """The nudges sent, as (kind, the usernames told), and the audit rows written, as (action, details)."""
    w = room
    w.nudges, w.audited = [], []
    names = {str(getattr(w, n)): n for n in ("ada", "bob", "cy", "dee")}

    def nudge(user_ids, conversation_id, kind, **kw):
        w.nudges.append((kind, sorted(names.get(str(u), str(u)) for u in user_ids)))
    monkeypatch.setattr(chat, "nudge", nudge)
    monkeypatch.setattr(routes, "_charge", lambda *a, **k: True)
    monkeypatch.setattr(routes, "_charge_names", lambda *a, **k: None)
    monkeypatch.setattr(routes, "_audit",
                        lambda db, request, user, action, *, resource_id=None, details=None:
                        w.audited.append((action, details)))
    return w


def _typing(w, who, cid):
    del w.nudges[:]
    with _db(w) as db:
        assert routes.typing(cid, current_user=_me(db, who), db=db)["status"] == "sent"
    (kind, people), = w.nudges
    assert kind == "typing"
    return people


def _reads(w, who, cid):
    del w.nudges[:]
    with _db(w) as db:
        routes.mark_read(cid, {"seq": 10 ** 9}, current_user=_me(db, who), db=db)
    (kind, people), = w.nudges
    assert kind == "read"
    return people


def _marks(w, viewer, cid):
    """The usernames whose read mark ``viewer`` is given, by the list and by the conversation read alone."""
    listed, = [c for c in _list(w, viewer) if c["id"] == str(cid)]
    with _db(w) as db:
        conv, member = chat.membership(db, cid, viewer)
        alone = chat.conversation_dict(db, _me(db, viewer), conv, member)
    got = [sorted(p["username"] for p in c["members"] if "last_read_seq" in p) for c in (listed, alone)]
    assert got[0] == got[1], "the list and the conversation say the same"
    return got[0]


# --------------------------------------------------------------------------- typing and read marks

def test_strangers_in_a_group_see_neither_typing_nor_read_marks(told):
    """ada brought bob and cy, both her contacts, into one group; they are nothing to each other. Mutations: the
    nudges sent to every member; the marks of every member listed: caught."""
    w = told
    _settings(w, share_with_contacts_only=True, directory_discovery="exact_username")
    _befriend(w, w.ada, w.bob)
    _befriend(w, w.ada, w.cy)
    cid = _group(w, w.ada, "Plans", [w.bob, w.cy])
    _say(w, w.ada, cid, "hello")
    assert _typing(w, w.bob, cid) == ["ada"]
    assert _typing(w, w.ada, cid) == ["bob", "cy"]
    assert _reads(w, w.bob, cid) == ["ada", "bob"], "their own other sessions hear of it always"
    assert _marks(w, w.cy, cid) == ["ada", "cy"]
    assert _marks(w, w.bob, cid) == ["ada", "bob"]
    assert _marks(w, w.ada, cid) == ["ada", "bob", "cy"]
    _befriend(w, w.bob, w.cy)
    assert _typing(w, w.bob, cid) == ["ada", "cy"]
    assert _marks(w, w.cy, cid) == ["ada", "bob", "cy"]


def test_someone_who_hides_when_they_are_online_shows_neither_typing_nor_read_marks(told):
    """Between two people and in a group. Mutations: the actor's choice not asked for the nudges; not asked for the
    marks: caught."""
    w = told
    direct, _ = _direct(w, w.ada, w.bob)
    group = _group(w, w.ada, "Plans", [w.bob, w.cy])
    for cid in (direct, group):
        _say(w, w.ada, cid, "hello")
    _set(w, w.bob, chat_show_online=False)
    for cid in (direct, group):
        assert _typing(w, w.bob, cid) == []
        assert _reads(w, w.bob, cid) == ["bob"]
        assert "bob" not in _marks(w, w.ada, cid)
        assert "bob" in _marks(w, w.bob, cid), "their own mark stays theirs"
    assert _typing(w, w.ada, direct) == ["bob"], "hiding is bob's: what ada does shows as before"
    _set(w, w.bob, chat_show_online=None)
    assert _typing(w, w.bob, direct) == ["ada"]
    assert _marks(w, w.ada, direct) == ["ada", "bob"]


def test_a_read_stored_as_one_is_taken_out_is_answered_and_told_to_nobody_else(told, monkeypatch):
    """Taken out, or their room closed, between the write of how far they had read and the look at whom to tell: the
    read is stored and answered, and the others hear nothing of someone who is no longer there. It was a server
    error, which someone from outside met when a room closed under a message they had just read. Mutation: the refusal
    let through: caught."""
    w = told
    cid, _ = _direct(w, w.ada, w.bob)
    _say(w, w.ada, cid, "hello")
    real = chat.read_up_to

    def then_out(db, me, conversation_id, seq):
        found = real(db, me, conversation_id, seq)
        assert found[1], "the read is written first"
        db.query(m.ChatMember).filter(m.ChatMember.user_id == w.bob).delete()
        db.commit()
        return found
    monkeypatch.setattr(chat, "read_up_to", then_out)
    del w.nudges[:]
    with _db(w) as db:
        assert routes.mark_read(cid, {"seq": 1}, current_user=_me(db, w.bob), db=db) == {"last_read_seq": 1}
    assert w.nudges == [("read", ["bob"])]


@pytest.mark.parametrize("choice", [{"reachable_by": "contacts"}, {"findable_by": "nobody"}])
def test_it_takes_both_to_be_able_to_message_each_other(told, choice):
    """cy lets only contacts in, so ada, a stranger, may not message cy, though cy may message ada: neither sees what
    the other is doing, as neither may once either says no. Mutations: only the one who acts asked; only the one who
    looks: caught."""
    w = told
    cid = _group(w, w.ada, "Plans", [w.bob, w.cy])
    _say(w, w.bob, cid, "hello")
    _set(w, w.cy, **choice)
    with _db(w) as db:
        assert chat.may_message(db, _me(db, w.cy), [w.ada]) == {str(w.ada)}
        assert chat.may_message(db, _me(db, w.ada), [w.cy]) == set()
    assert _typing(w, w.cy, cid) == [] and _typing(w, w.ada, cid) == ["bob"]
    assert _marks(w, w.ada, cid) == ["ada", "bob"] and _marks(w, w.cy, cid) == ["cy"]
    _befriend(w, w.ada, w.cy)
    assert _typing(w, w.cy, cid) == ["ada"] and _marks(w, w.cy, cid) == ["ada", "cy"]


def test_administrator_power_shows_nobodys_activity(told):
    """ada lets only contacts share with her: the administrator may add her to a group, and sees no more of her for
    it than anybody else. Mutation: the rule asked with administrator power: caught."""
    w = told
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    _set(w, w.ada, reachable_by="contacts")
    cid = _group(w, root, "Plans", [w.ada, w.bob])
    _say(w, w.ada, cid, "hello")
    with _db(w) as db:
        assert chat.may_message(db, _me(db, root), [w.ada]) == {str(w.ada)}, "the power is there"
    assert _marks(w, root, cid) == ["bob", "root"]
    assert _typing(w, w.ada, cid) == []


def _shown(db, viewer, ids, **where):
    return {r[0] for r in db.query(m.User.id).filter(
        m.User.id.in_(ids), chat_presence.activity_shown(db, viewer, **where)).all()}


def test_in_a_rooms_channel_the_reach_rule_is_not_asked_and_hiding_is(told):
    """A room's people were brought together by the room, people from outside among them. Mutations: the reach asked in
    a room; hiding not asked there; the channel's own answer made as that of a chat outside a room (_people_in):
    caught."""
    w = told
    cid = _group(w, w.ada, "Plans", [w.bob])
    _insert(w, "chat_members", conversation_id=cid, user_id=w.eve, place="member")
    w.set(REACH=cs.REACH_CONTACTS)
    with _db(w) as db:
        ada, bob = _me(db, w.ada), _me(db, w.bob)
        assert set(chat_presence.activity_told(db, ada, cid, in_room=True)) == {w.bob, w.eve}
        assert chat_presence.activity_told(db, ada, cid) == []
        assert _shown(db, bob, [w.ada, w.eve], in_room=True) == {w.ada, w.eve}
        assert _shown(db, bob, [w.ada, w.eve]) == set()
        conv, seat = chat.membership(db, cid, w.bob)
        for room, theirs in ((uuid.uuid4(), {w.ada, w.eve}), (None, set())):
            conv.room_id = room
            answer = chat.conversation_dict(db, bob, conv, seat)
            assert {p["id"] for p in answer["members"] if "last_read_seq" in p} == {str(i) for i in theirs | {w.bob}}
        db.rollback()
    _set(w, w.ada, chat_show_online=False)
    with _db(w) as db:
        assert chat_presence.activity_told(db, _me(db, w.ada), cid, in_room=True) == []
        assert _shown(db, _me(db, w.bob), [w.ada, w.eve], in_room=True) == {w.eve}


def test_the_list_reads_whose_marks_show_once_however_many_conversations(told, monkeypatch):
    w = told
    for title in ("One", "Two", "Three"):
        _say(w, w.ada, _group(w, w.ada, title, [w.bob, w.cy]), "hello")
    asked = []
    real = chat_presence.activity_shown
    monkeypatch.setattr(chat_presence, "activity_shown",
                        lambda *a, **k: asked.append(1) or real(*a, **k))
    assert len(_list(w, w.ada)) == 3 and asked == [1]
    w.set(RECEIPTS=False)
    assert len(_list(w, w.ada)) == 3 and asked == [1], "and not at all while read receipts are off"
    assert not any("last_read_seq" in p for c in _list(w, w.ada) for p in c["members"]), "nor one's own then"


def test_the_directorys_rules_are_read_once_for_both_ways(told, monkeypatch):
    """Whom ada may message, and who may message her: one policy says both. Mutation: read for each: caught."""
    from app.core import contacts
    w = told
    cid = _group(w, w.ada, "Plans", [w.bob, w.cy])
    _say(w, w.ada, cid, "hello")
    read, real = [], contacts.policy
    monkeypatch.setattr(contacts, "policy", lambda *a, **k: read.append(1) or real(*a, **k))
    assert cs.value(cs.REACH) == cs.REACH_DIRECTORY and _marks(w, w.ada, cid) == ["ada", "bob", "cy"]
    assert len(read) == 2, "once for the list, once for the conversation alone"


# --------------------------------------------------------------------------- group chats turned off

def test_with_group_chats_off_nobody_is_added_to_a_group_there_is_and_its_people_still_write(told):
    """Mutation: the setting read only where a group is made: caught."""
    w = told
    cid = _group(w, w.ada, "Plans", [w.bob])
    w.set(GROUPS=False)
    with _db(w) as db:
        assert _status(chat.add_members, db, _me(db, w.ada), cid, [w.cy]) == (403, chat.GROUPS_OFF)
        assert _status(chat.create_group, db, _me(db, w.ada), "More", [w.cy]) == (403, chat.GROUPS_OFF)
    _say(w, w.bob, cid, "still here")
    assert _typing(w, w.bob, cid) == ["ada"]
    with _db(w) as db:
        assert {str(i) for i in chat.member_ids(db, cid)} == {str(w.ada), str(w.bob)}
        chat.leave(db, _me(db, w.bob), cid)
    said = reg.spec_for(cs.GROUPS).help
    assert "add people to the ones there are" in said and "keep reading and writing" in said


# --------------------------------------------------------------------------- the personal profile

@pytest.fixture
def personal(told, monkeypatch):
    """A personal deployment, served as its on-demand administration: administrator power acts here."""
    w = told
    monkeypatch.setattr(settings, "deployment_profile", P.PERSONAL)
    monkeypatch.setattr(settings, "admin_surface", "on_demand")
    monkeypatch.setattr(settings, "settings_locked_keys", "")
    surfaces.serve_as(surfaces.ADMIN)
    w.root = _person(w, "root", role=m.RoleEnum.ADMIN)
    return w


def test_a_saved_reach_of_everyone_is_not_in_force_on_a_personal_deployment(personal, monkeypatch):
    """What an administrator saved before the setting was held comes back as the directory's rules, and no other value
    is taken. Mutation: the profile not holding the setting: caught."""
    w = personal
    monkeypatch.setattr(reg._cache, "rows", {cs.REACH: (cs.REACH_EVERYONE, 1)})
    assert cs.value(cs.REACH) == cs.REACH_DIRECTORY
    with _db(w) as db:
        ada = _me(db, w.ada)
        assert chat.search_people(db, ada, "bo") == [] and chat.search_people(db, ada, "bob") == []
        assert chat.may_message(db, ada, [w.bob], usernames=["cy"]) == set()
        assert chat.who_finds(db, ada) is None
    for value in cs.REACH_CHOICES[1:]:
        with pytest.raises(reg.SettingRefused, match="locked by the deployment"):
            reg.store(None, cs.REACH, value)
    monkeypatch.setattr(settings, "deployment_profile", P.STANDARD)
    assert cs.value(cs.REACH) == cs.REACH_EVERYONE, "a deployment that leaves the profile finds its own value"


def test_only_contacts_reach_each_other_on_a_personal_deployment_whatever_they_chose(personal):
    w = personal
    _set(w, w.bob, findable_by="anyone", reachable_by="anyone")
    with _db(w) as db:
        ada = _me(db, w.ada)
        nobody = _status(chat.open_direct, db, ada, username="nobody-here")
        assert nobody == (404, "Nobody you may message has that name.")
        assert _status(chat.open_direct, db, ada, username="bob") == nobody == _status(chat.open_direct, db, ada, w.bob)
        assert _status(chat.create_group, db, ada, "Plans", [w.bob], ["cy"])[0] == 400
        assert chat.search_people(db, ada, "bob") == []
    _befriend(w, w.ada, w.bob)
    with _db(w) as db:
        assert chat.search_people(db, _me(db, w.ada), "bob") == [{"id": str(w.bob), "username": "bob", "contact": True}]
    _direct(w, w.ada, w.bob)


def test_an_administrator_on_a_personal_deployment_messages_only_their_contacts_and_is_told_why(personal, monkeypatch):
    """The administration on demand is for administering: its administrators start nothing with strangers, and hear the
    same of a name that exists and one that does not. On a standard deployment administrator power reaches everyone,
    as before. Mutations: administrator power passing the rule there; the reason said only of someone who exists:
    caught."""
    from app.core import search
    w = personal
    with _db(w) as db:
        root = _me(db, w.root)
        from app.core.admin_power import acts_as_admin
        assert acts_as_admin(root), "the power is there; the chat does not use it"
        missing = _status(chat.open_direct, db, root, username="nobody-here")
        assert missing[0] == 404 and missing[1].endswith(chat.ADMINISTRATORS_REACH_CONTACTS)
        assert _status(chat.open_direct, db, root, username="bob") == missing == _status(chat.open_direct, db, root, w.bob)
        status, words = _status(chat.create_group, db, root, "Plans", [w.ada, w.bob], ["cy"])
        assert status == 400 and words.endswith(chat.ADMINISTRATORS_REACH_CONTACTS)
        assert search.strangers_looked_up(db, root) is False
        assert chat_presence.partners(db, root) == []
    _befriend(w, w.root, w.ada)
    _set(w, w.ada, group_addable_by="contacts")       # added without being asked first (test_group_invites.py)
    gid = _group(w, w.root, "Plans", [w.ada, w.bob])
    with _db(w) as db:
        assert {str(i) for i in chat.member_ids(db, gid)} == {str(w.root), str(w.ada)}
        assert _status(chat.add_members, db, _me(db, w.root), gid, [w.bob])[1].endswith(
            chat.ADMINISTRATORS_REACH_CONTACTS)
    with _db(w) as db:
        assert chat.ADMINISTRATORS_REACH_CONTACTS not in _status(
            chat.open_direct, db, _me(db, w.ada), username="bob")[1], "only an administrator hears of administrators"
    monkeypatch.setattr(settings, "deployment_profile", P.STANDARD)
    monkeypatch.setattr(settings, "admin_surface", "combined")
    _settings(w, share_with_contacts_only=True)
    with _db(w) as db:
        assert chat.open_direct(db, _me(db, w.root), username="bob")[1] is True


# --------------------------------------------------------------------------- who an administrator brought together

def _start(w, who, **body):
    with _db(w) as db:
        return routes.start_conversation(routes.NewConversation(**body), None, current_user=_me(db, who),
                                         db=db)["conversation"]["id"]


def test_an_administrators_conversation_names_its_people_in_the_audit_log_and_nobody_elses_does(told):
    """Mutations: the ids left out of either row; written for everybody: caught."""
    import uuid
    from app.core import audit_privacy
    w = told
    root = _person(w, "root", role=m.RoleEnum.ADMIN)

    def ids(*people):
        return sorted(str(p) for p in people)
    gid = _start(w, root, title="Plans", people=ids(w.ada, w.bob))
    _start(w, root, people=ids(w.cy))
    with _db(w) as db:
        routes.add_people(uuid.UUID(gid), routes.People(people=ids(w.dee)), None, current_user=_me(db, root), db=db)
    assert w.audited == [
        ("chat_conversation_started", {"kind": "group", "people": 3, "user_ids": ids(w.ada, w.bob)}),
        ("chat_conversation_started", {"kind": "direct", "people": 2, "user_ids": ids(w.cy)}),
        ("chat_people_added", {"added": 1, "user_ids": ids(w.dee)})]
    assert "user_ids" in audit_privacy._IDENTIFIER_KEYS, "recorded as ids, at every level"
    del w.audited[:]
    gid = _start(w, w.ada, title="Plans", people=ids(w.bob))
    with _db(w) as db:
        routes.add_people(uuid.UUID(gid), routes.People(people=ids(w.cy)), None, current_user=_me(db, w.ada), db=db)
    assert w.audited == [("chat_conversation_started", {"kind": "group", "people": 2}),
                         ("chat_people_added", {"added": 1})]
