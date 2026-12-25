"""Who may put a person into a group chat, and the invitations of everyone else, offline on a real database
(app/core/group_invites.py, app/core/chat.py, app/api/chat_router.py).

  * a person chooses who adds them without asking: anyone who may message them, their contacts, nobody; the default is
    anyone, and under the personal profile nobody;
  * an invited person is not in the group: they are told its name and who asks, and nothing else, and the other members
    are told nothing;
  * accepting puts them in from the newest message on; declining, withdrawing and the sender leaving end it;
  * a choice is kept as the person picked it, also when it is the deployment's default that day.
"""
import json
import uuid
from types import SimpleNamespace

import pytest

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _async_run import run_coroutine  # noqa: E402
from test_chat_core import _befriend, _db, _group, _list, _me, _members_of, _say, _status, room  # noqa: E402,F401
from test_chat_privacy import _set, told  # noqa: E402,F401
from test_host_accounts import _person, world  # noqa: E402,F401

from app.api import api_server as api  # noqa: E402
from app.api import chat_router as routes  # noqa: E402
from app.core import chat, contacts  # noqa: E402
from app.core import deployment_profile as P  # noqa: E402
from app.core import group_invites as G  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.config import settings  # noqa: E402

pytestmark = pytest.mark.unit


@pytest.fixture
def asked(told, monkeypatch):
    """bob asks to be asked first; the notices given and taken back are kept in ``notices`` and ``forgotten``."""
    w = told
    w.notices, w.forgotten = [], []
    monkeypatch.setattr(api, "_notify_users", lambda ids, kind, **kw: w.notices.append((sorted(ids), kind, kw)))
    monkeypatch.setattr(api, "_forget_notice", lambda uid, key: w.forgotten.append((str(uid), key)))
    _set(w, w.bob, group_addable_by="nobody")
    return w


def _start(w, who, title, *people):
    with _db(w) as db:
        return routes.start_conversation(routes.NewConversation(title=title, people=[str(p) for p in people]), None,
                                         current_user=_me(db, who), db=db)


def _add(w, who, cid, *people):
    with _db(w) as db:
        return routes.add_people(uuid.UUID(str(cid)), routes.People(people=[str(p) for p in people]), None,
                                 current_user=_me(db, who), db=db)


def _listing(w, who):
    with _db(w) as db:
        answer = routes.list_conversations(current_user=_me(db, who), db=db, request=SimpleNamespace(headers={}))
        return json.loads(answer.body)


def _answer(w, who, cid, how):
    with _db(w) as db:
        return getattr(routes, how + "_invitation")(uuid.UUID(str(cid)), None, current_user=_me(db, who), db=db)


def _invites(w):
    with _db(w) as db:
        return {(str(i.conversation_id), str(i.user_id)) for i in db.query(m.ChatGroupInvite).all()}


def test_each_choice_says_who_adds_and_who_invites(told):
    """Mutations: contacts read as anyone, or as nobody; the choice not asked: caught."""
    w = told
    _befriend(w, w.ada, w.bob)
    for choice, stranger, contact in ((None, False, False), ("anyone", False, False), ("contacts", True, False),
                                      ("nobody", True, True), ("something newer", False, False)):
        for who in (w.bob, w.cy):
            _set(w, who, group_addable_by=choice)
        with _db(w) as db:
            asks = G.asked_first(db, _me(db, w.ada), [str(w.bob), w.cy])
        assert (str(w.cy) in asks, str(w.bob) in asks) == (stranger, contact), choice


def test_without_a_choice_people_are_added_and_on_a_personal_deployment_asked(told, monkeypatch):
    """Mutation: the profile's default the ordinary one: caught."""
    w = told
    _befriend(w, w.ada, w.bob)
    assert set(_members_of(w, _group(w, w.ada, "Plans", [w.bob]))) == {w.ada, w.bob}
    monkeypatch.setattr(settings, "deployment_profile", P.PERSONAL)
    cid = _group(w, w.ada, "Home", [w.bob])
    assert _members_of(w, cid) == [w.ada] and _invites(w) == {(str(cid), str(w.bob))}
    _set(w, w.bob, group_addable_by="contacts")
    assert set(_members_of(w, _group(w, w.ada, "Trip", [w.bob]))) == {w.ada, w.bob}, "their own choice counts"


def test_an_invited_person_learns_the_name_and_who_asks_and_nothing_else(asked):
    """Mutations: a member's place written with the invitation; the members or a count put in the invitation; the name
    of the group put in the notice: caught."""
    w = asked
    out = _start(w, w.ada, "Secret plans", w.bob, w.cy)
    cid = out["conversation"]["id"]
    assert out["invited"] == [str(w.bob)]
    assert {p["username"] for p in out["conversation"]["members"]} == {"ada", "cy"}
    _say(w, w.cy, uuid.UUID(cid), "said before bob came")
    listed = _listing(w, w.bob)
    assert listed["conversations"] == []
    invitation, = listed["invitations"]
    assert invitation.pop("created_at")
    assert invitation == {"conversation_id": cid, "title": "Secret plans",
                          "invited_by": {"id": str(w.ada), "username": "ada"}}
    with _db(w) as db:
        bob = _me(db, w.bob)
        for call in (lambda: chat.membership(db, uuid.UUID(cid), w.bob),
                     lambda: chat.rename(db, bob, uuid.UUID(cid), "x"),
                     lambda: chat.leave(db, bob, uuid.UUID(cid)), lambda: chat.mark_read(db, bob, uuid.UUID(cid), 1)):
            with pytest.raises(chat.ChatError) as refused:
                call()
            assert refused.value.status == 404
        assert chat.unread_total(db, bob) == 0
    assert all("bob" not in people for _kind, people in w.nudges), "nothing of the group reaches them live"
    (ids, kind, notice), = w.notices
    assert (ids, kind, notice["title"], notice["target"], notice["once"]) == (
        [str(w.bob)], "chat_invitation", "ada invited you to a group chat", "#chats", True)
    assert "Secret plans" not in str(notice), "the name is sealed at rest, and a notice is not"


def test_only_the_owner_sees_who_is_invited(asked):
    """Mutation: the invited given to every member: caught."""
    w = asked
    cid = _start(w, w.ada, "Plans", w.bob, w.cy)["conversation"]["id"]
    with _db(w) as db:
        conv, member = chat.membership(db, uuid.UUID(cid), w.ada)
        alone = chat.conversation_dict(db, _me(db, w.ada), conv, member)
    assert _list(w, w.ada)[0]["invited"] == alone["invited"] == [{"id": str(w.bob), "username": "bob"}]
    theirs, = _list(w, w.cy)
    assert "invited" not in theirs and "bob" not in str(theirs)
    with _db(w) as db:
        events = [r["system"]["event"] for r in chat.page(db, _me(db, w.cy), uuid.UUID(cid))["messages"]
                  if r["kind"] == "system"]
    assert events == ["created"], "no line of the group names someone who is not in it"


def test_accepting_joins_from_the_newest_message_on(asked):
    """Mutations: the seat given from the group's start; the invitation left behind: caught."""
    w = asked
    cid = _start(w, w.ada, "Plans", w.bob, w.cy)["conversation"]["id"]
    _say(w, w.ada, uuid.UUID(cid), "before")
    out = _answer(w, w.bob, cid, "accept")
    assert {p["username"] for p in out["conversation"]["members"]} == {"ada", "bob", "cy"}
    assert w.nudges[-1] == ("members", ["ada", "bob", "cy"])
    _say(w, w.ada, uuid.UUID(cid), "after")
    with _db(w) as db:
        seen = chat.page(db, _me(db, w.bob), uuid.UUID(cid))["messages"]
    assert [r.get("text") for r in seen if r["kind"] == "text"] == ["after"]
    line, = [r["system"] for r in seen if r["kind"] == "system"]
    assert line["event"] == "added" and line["actor"] == str(w.bob) and line["actor_name"] == "bob"
    assert _invites(w) == set() and _listing(w, w.bob)["invitations"] == []
    assert w.forgotten == [(str(w.bob), f"chat_invitation:{cid}:{w.bob}")]
    with pytest.raises(Exception) as again:
        _answer(w, w.bob, cid, "accept")
    assert (again.value.status_code, again.value.detail) == (404, G.GONE)


def test_someone_nobody_invited_cannot_join(asked):
    """Mutation: the invitation of anybody to the group taken: caught."""
    w = asked
    cid = _start(w, w.ada, "Plans", w.bob)["conversation"]["id"]
    for who in (w.cy, w.dee):
        for how in ("accept", "decline"):
            with pytest.raises(Exception) as refused:
                _answer(w, who, cid, how)
            assert (refused.value.status_code, refused.value.detail) == (404, G.GONE)
    assert _members_of(w, uuid.UUID(cid)) == [w.ada] and len(_invites(w)) == 1
    with pytest.raises(Exception) as nowhere:
        _answer(w, w.bob, uuid.uuid4(), "accept")
    assert (nowhere.value.status_code, nowhere.value.detail) == (404, G.GONE)


def test_declining_and_withdrawing_end_it_and_it_may_be_sent_again(asked):
    w = asked
    cid = _start(w, w.ada, "Plans", w.bob, w.cy)["conversation"]["id"]
    assert _answer(w, w.bob, cid, "decline") == {"status": "declined"}
    assert _invites(w) == set() and w.nudges[-1] == ("members", ["ada"])
    assert _add(w, w.ada, cid, w.bob)["invited"] == [str(w.bob)]
    with _db(w) as db:
        assert _status(chat.remove_member, db, _me(db, w.cy), uuid.UUID(cid), w.bob)[0] == 403, \
            "the owner's to withdraw"
        assert routes.remove_person(uuid.UUID(cid), w.bob, None, current_user=_me(db, w.ada),
                                    db=db) == {"status": "withdrawn"}
    assert _invites(w) == set() and _listing(w, w.bob)["invitations"] == []
    assert [a for a, _d in w.audited] == ["chat_conversation_started", "chat_invitation_declined", "chat_people_added",
                                          "chat_invitation_withdrawn"]
    assert w.audited[0][1] == {"kind": "group", "people": 2, "invited": 1}
    assert w.audited[2][1] == {"added": 0, "invited": 1}
    assert len(w.forgotten) == 2


def test_someone_invited_is_neither_invited_twice_nor_added(asked):
    """Mutation: those invited not counted among the present: caught."""
    w = asked
    cid = uuid.UUID(_start(w, w.ada, "Plans", w.bob)["conversation"]["id"])
    _set(w, w.bob, group_addable_by="anyone")
    with _db(w) as db:
        assert _status(chat.add_members, db, _me(db, w.ada), cid, [w.bob])[0] == 400
    assert _members_of(w, cid) == [w.ada] and len(_invites(w)) == 1


def test_an_invitation_takes_a_place_and_a_full_group_takes_nobody(asked):
    """Mutations: the places of the invited not counted; the size not read again when accepting: caught."""
    w = asked
    w.set(MAX_GROUP=3)
    cid = uuid.UUID(_start(w, w.ada, "Plans", w.bob, w.cy)["conversation"]["id"])
    with _db(w) as db:
        assert _status(chat.add_members, db, _me(db, w.ada), cid, [w.dee])[0] == 400
    w.set(MAX_GROUP=2)
    with _db(w) as db:
        assert _status(G.accept, db, _me(db, w.bob), cid) == (409, G.FULL)
    assert len(_invites(w)) == 1, "it stays for when there is room"
    w.set(MAX_GROUP=3)
    _answer(w, w.bob, cid, "accept")
    assert set(_members_of(w, cid)) == {w.ada, w.bob, w.cy}


def test_an_invitation_ends_with_its_senders_place_and_sleeps_with_their_account(asked):
    """Mutations: the sender's invitations kept when they leave, or when they are taken out by the group's owner after
    them; a deactivated sender's taken: caught."""
    w = asked
    first = uuid.UUID(_start(w, w.ada, "Plans", w.bob, w.cy)["conversation"]["id"])
    _set(w, w.ada, is_active=False)
    assert _listing(w, w.bob)["invitations"] == []
    with _db(w) as db:
        assert _status(G.accept, db, _me(db, w.bob), first) == (404, G.GONE)
    _set(w, w.ada, is_active=True)
    assert len(_listing(w, w.bob)["invitations"]) == 1
    with _db(w) as db:
        chat.leave(db, _me(db, w.ada), first)
    assert _invites(w) == set()
    alone = uuid.UUID(_start(w, w.ada, "Alone", w.bob)["conversation"]["id"])
    with _db(w) as db:
        chat.leave(db, _me(db, w.ada), alone)              # the last to leave deletes the group
        assert db.get(m.ChatConversation, alone) is None
    assert _invites(w) == set()
    # Whoever owns the group after its owner was deactivated takes them out: what they had sent goes too.
    _set(w, w.cy, group_addable_by="anyone")
    kept = _start(w, w.ada, "Kept", w.bob, w.cy)["conversation"]["id"]
    assert _invites(w) == {(kept, str(w.bob))}
    _set(w, w.ada, is_active=False)
    with _db(w) as db:
        assert chat.remove_member(db, _me(db, w.cy), uuid.UUID(kept), w.ada) is True
    assert _invites(w) == set()


def test_with_group_chats_off_an_invitation_waits(asked):
    """Mutation: the setting not asked when accepting: caught."""
    w = asked
    cid = _start(w, w.ada, "Plans", w.bob)["conversation"]["id"]
    w.set(GROUPS=False)
    assert _listing(w, w.bob)["invitations"] == []
    with _db(w) as db:
        assert _status(G.accept, db, _me(db, w.bob), uuid.UUID(cid)) == (403, chat.GROUPS_OFF)
    w.set(GROUPS=True)
    assert len(_listing(w, w.bob)["invitations"]) == 1


def test_an_administrator_invites_too_and_their_row_names_whom(asked):
    """Mutation: administrator power passing the choice: caught."""
    w = asked
    root = _person(w, "root", role=m.RoleEnum.ADMIN)
    _start(w, root, "Plans", w.bob, w.cy)
    assert len(_invites(w)) == 1
    assert w.audited == [("chat_conversation_started", {
        "kind": "group", "people": 2, "invited": 1, "user_ids": sorted([str(w.bob), str(w.cy)])})]


def test_the_choice_is_one_of_the_persons_own_on_the_privacy_page(told, monkeypatch):
    """GET and PUT /account/privacy. Mutations: the field not written; the profile's default not said: caught."""
    w = told
    monkeypatch.setattr(api, "AuditLogger", lambda db: type("Log", (), {
        "log_action": lambda self, **kw: w.audited.append((kw["action"], kw["details"]))})())
    monkeypatch.setattr(api, "get_client_ip", lambda request: None)

    def put(value):
        with _db(w) as db:
            return run_coroutine(api.update_account_privacy(api.PrivacyUpdate(group_addable_by=value), None,
                                                          current_user=_me(db, w.bob), db=db))
    got = put("contacts")
    assert (got["group_addable_by"], got["default"]["group_addable_by"], got["in_force"]["group_addable_by"]) == (
        "contacts", "anyone", "contacts")
    assert got["choices"]["group_addable_by"] == ["anyone", "contacts", "nobody"] and got["group_chats"] is True
    assert got["calendar"] is True          # its invitations do not ask this choice, and the page says so
    assert got["findable_by"] is None, "the others stay as they were"
    assert w.audited == [("privacy_changed", {"changes": {"group_addable_by": {"old": None, "new": "contacts"}}})]
    with pytest.raises(Exception) as refused:
        put("everyone")
    assert refused.value.status_code == 400
    assert put(None)["in_force"]["group_addable_by"] == "anyone"
    monkeypatch.setattr(settings, "deployment_profile", P.PERSONAL)
    with _db(w) as db:
        got = run_coroutine(api.account_privacy(current_user=_me(db, w.bob), db=db))
    assert got["default"]["group_addable_by"] == got["in_force"]["group_addable_by"] == "nobody"
    assert contacts.read_choice("group_addable_by", "nobody") == "nobody"


def test_nobody_picked_on_a_personal_deployment_is_the_persons_own_and_0_40_0_is_told(told, monkeypatch):
    """There nobody is the default. Who picks it keeps it when the deployment changes, and 0.40.0, which would not ask
    them first, does not start; while nobody has chosen, it starts. Mutations: a pick equal to the default stored as
    never chosen; it left out of the marker: caught."""
    from app.core import data_requirements, recording_marker, rollback_markers
    w = told
    rollback_markers.install()
    monkeypatch.setattr(recording_marker, "running_version", lambda: "0.41.0")
    monkeypatch.setattr(api, "get_client_ip", lambda request: None)
    monkeypatch.setattr(settings, "deployment_profile", P.PERSONAL)

    def put(**body):
        with _db(w) as db:
            return run_coroutine(api.update_account_privacy(api.PrivacyUpdate(**body), None,
                                                            current_user=_me(db, w.bob), db=db))

    def refused():
        with _db(w) as db:
            unmet = data_requirements.unmet(data_requirements.read_requirements(db.connection()), "0.40.0")
            return [r.key for r in unmet]
    got = put(findable_by="nobody")
    assert (got["group_addable_by"], got["in_force"]["group_addable_by"]) == (None, "nobody")
    assert refused() == [], "never chosen, and the page is told so"
    got = put(group_addable_by="nobody")
    assert got["group_addable_by"] == got["default"]["group_addable_by"] == "nobody"
    assert refused() == [rollback_markers.GROUP_CHOICES]
    monkeypatch.setattr(settings, "deployment_profile", P.STANDARD)
    with _db(w) as db:
        got = run_coroutine(api.account_privacy(current_user=_me(db, w.bob), db=db))
        assert (got["default"]["group_addable_by"], got["in_force"]["group_addable_by"]) == ("anyone", "nobody")
        assert G.asked_first(db, _me(db, w.ada), [w.bob, w.cy]) == {str(w.bob)}, "cy never chose"
    put(group_addable_by="anyone")
    assert refused() == [], "0.40.0 does what anyone asks for"


def test_a_deactivated_owners_invitation_gives_way_to_another(asked):
    """cy, who owns the group once ada's account is deactivated, sees nobody waiting and can invite bob; the place is
    free, and the invitation bob then has is cy's. Mutations: the unanswerable one counted as waiting (nobody can
    invite bob); shown as waiting; left beside the new one: caught."""
    w = asked
    _befriend(w, w.cy, w.bob)
    cid = _start(w, w.ada, "Trip", w.bob, w.cy)["conversation"]["id"]
    assert [i["invited_by"]["username"] for i in _listing(w, w.bob)["invitations"]] == ["ada"]
    with _db(w) as db:
        db.get(m.User, w.ada).is_active = False
        db.commit()
    assert _listing(w, w.bob)["invitations"] == []
    with _db(w) as db:
        assert G.waiting(db, uuid.UUID(cid)) == {}
        assert G.people_invited(db, _me(db, w.cy), [uuid.UUID(cid)]) == {}
    assert _add(w, w.cy, cid, w.bob)["invited"] == [str(w.bob)]
    assert [i["invited_by"]["username"] for i in _listing(w, w.bob)["invitations"]] == ["cy"]
    assert _invites(w) == {(cid, str(w.bob))}


def test_an_invitation_whose_sender_is_no_longer_in_the_group_counts_nowhere(asked):
    """0.40.0, which knows no invitations, lets their sender leave and keeps the rows: nobody can answer such a one, so
    the group's owner is not told that it waits, it takes no place, and another goes out in its place. Mutation: the
    sender's place in the group not asked for: caught."""
    w = asked
    cid = _start(w, w.ada, "Trip", w.bob, w.cy)["conversation"]["id"]
    with _db(w) as db:
        db.query(m.ChatMember).filter(m.ChatMember.conversation_id == uuid.UUID(cid),
                                      m.ChatMember.user_id == w.ada).delete()
        db.query(m.ChatMember).filter(m.ChatMember.conversation_id == uuid.UUID(cid)).update({"place": "owner"})
        db.commit()
    assert _invites(w) == {(cid, str(w.bob))} and _listing(w, w.bob)["invitations"] == []
    with pytest.raises(Exception) as refused:
        _answer(w, w.bob, cid, "accept")
    assert (refused.value.status_code, refused.value.detail) == (404, G.GONE)
    assert _list(w, w.cy)[0]["invited"] == []
    w.set(MAX_GROUP=2)
    assert _add(w, w.cy, cid, w.dee)["added"] == [str(w.dee)], "the second of two places is free"
    w.set(MAX_GROUP=3)
    assert _add(w, w.cy, cid, w.bob)["invited"] == [str(w.bob)]
    assert [i["invited_by"]["username"] for i in _listing(w, w.bob)["invitations"]] == ["cy"]


def test_who_is_shown_as_the_owner_sees_whom_they_invited_themselves(asked):
    """cy owned the group and invited bob, then ada owned it; her account is deactivated, so cy is shown as its owner,
    in the list as in the conversation read alone. Mutation: the list asks for those of the stored owner only: caught."""
    w = asked
    cid = _start(w, w.ada, "Trip", w.bob, w.cy)["conversation"]["id"]
    with _db(w) as db:
        db.query(m.ChatGroupInvite).update({"invited_by": w.cy})
        db.commit()
    assert "invited" not in _list(w, w.cy)[0]
    _set(w, w.ada, is_active=False)
    with _db(w) as db:
        conv, member = chat.membership(db, uuid.UUID(cid), w.cy)
        alone = chat.conversation_dict(db, _me(db, w.cy), conv, member)
    assert _list(w, w.cy)[0]["invited"] == alone["invited"] == [{"id": str(w.bob), "username": "bob"}]


def test_a_new_owner_is_not_told_whom_an_earlier_one_invited(asked):
    """ada's account is deactivated, cy takes the group over by a change, and ada is back as a member. Her invitation of
    bob still waits for him; cy neither reads his name nor can end it, and asking bob themselves is answered as for
    anybody: cy's invitation takes the place of hers. Mutations: every invitation of the group listed; any of them
    withdrawn by the owner; bob answered as somebody who is already there; his place not counted, or counted twice:
    caught."""
    w = asked
    w.set(MAX_GROUP=3)
    cid = _start(w, w.ada, "Trip", w.bob, w.cy)["conversation"]["id"]
    _set(w, w.ada, is_active=False)
    with _db(w) as db:
        chat.add_members(db, _me(db, w.cy), uuid.UUID(cid), [w.dee])
    _set(w, w.ada, is_active=True)
    assert _list(w, w.cy)[0]["role"] == "owner" and _list(w, w.ada)[0]["role"] == "member"
    assert "bob" not in str(_list(w, w.cy)) and _list(w, w.cy)[0]["invited"] == []
    with _db(w) as db:
        conv, member = chat.membership(db, uuid.UUID(cid), w.cy)
        assert chat.conversation_dict(db, _me(db, w.cy), conv, member)["invited"] == []
        assert _status(chat.remove_member, db, _me(db, w.cy), uuid.UUID(cid), w.bob) == (
            404, "That person is not in the group.")
    assert [i["invited_by"]["username"] for i in _listing(w, w.bob)["invitations"]] == ["ada"], "it waits all the same"
    w.set(MAX_GROUP=4)
    flo = _person(w, "flo", email="flo@example.com")
    with _db(w) as db:
        assert _status(chat.add_members, db, _me(db, w.cy), uuid.UUID(cid), [flo]) == (
            400, "A group holds at most 4 people."), "bob holds the fourth place"
    assert _add(w, w.cy, cid, w.bob)["invited"] == [str(w.bob)], "and it is counted once"
    assert [i["invited_by"]["username"] for i in _listing(w, w.bob)["invitations"]] == ["cy"]
    assert _list(w, w.cy)[0]["invited"] == [{"id": str(w.bob), "username": "bob"}]


@pytest.mark.parametrize("role,named", [(m.RoleEnum.USER, False), (m.RoleEnum.ADMIN, True)])
def test_a_withdrawal_names_whom_only_where_an_administrator_withdraws(asked, role, named):
    """As the rows of people started with or added. Mutation: the person named in everybody's row: caught."""
    w = asked
    me = _person(w, "owner", role=role)
    cid = _start(w, me, "Plans", w.bob)["conversation"]["id"]
    with _db(w) as db:
        routes.remove_person(uuid.UUID(cid), w.bob, None, current_user=_me(db, me), db=db)
    assert w.audited[-1] == ("chat_invitation_withdrawn", {"user_ids": [str(w.bob)]} if named else {})


@pytest.mark.parametrize("how", ["leaves", "removed"])
def test_the_notice_ends_with_the_invitation_when_its_sender_goes(asked, how):
    """Mutation: the notice left in the bell, opening nothing: caught."""
    w = asked
    cid = _start(w, w.ada, "Trip", w.bob, w.cy)["conversation"]["id"]
    if how == "removed":
        with _db(w) as db:          # cy owns it now, and ada is a member
            for row in db.query(m.ChatMember).filter(m.ChatMember.conversation_id == uuid.UUID(cid)):
                row.place = "owner" if str(row.user_id) == str(w.cy) else "member"
            db.commit()
    with _db(w) as db:
        if how == "leaves":
            routes.leave_conversation(uuid.UUID(cid), None, current_user=_me(db, w.ada), db=db)
        else:
            routes.remove_person(uuid.UUID(cid), w.ada, None, current_user=_me(db, w.cy), db=db)
    assert _invites(w) == set() and w.forgotten == [(str(w.bob), f"{G.NOTICE}:{cid}:{w.bob}")]
    assert w.nudges[-1] == ("members", ["bob"]), "and their list of chats is read again"


def test_an_invited_persons_list_is_read_again_when_their_invitation_changes(asked):
    """A page asks for its list when it is told of something in it, not with each message in some other chat. Nothing
    else of the group reaches them. Mutation: nobody told (_tell_waiting): caught."""
    w = asked
    cid = _start(w, w.ada, "Trip", w.bob, w.cy)["conversation"]["id"]
    w.nudges.clear()
    with _db(w) as db:
        routes.change_conversation(uuid.UUID(cid), routes.ConversationChange(title="Journey"), None,
                                   current_user=_me(db, w.ada), db=db)
        routes.change_conversation(uuid.UUID(cid), routes.ConversationChange(muted=True), None,
                                   current_user=_me(db, w.ada), db=db)
    assert [n for n in w.nudges if "bob" in n[1]] == [("members", ["bob"])]
    assert _listing(w, w.bob)["invitations"][0]["title"] == "Journey"
    with _db(w) as db:
        routes.remove_person(uuid.UUID(cid), w.bob, None, current_user=_me(db, w.ada), db=db)
    assert w.nudges[-1] == ("members", ["bob"]) and _listing(w, w.bob)["invitations"] == []


def test_somebody_an_earlier_release_added_has_no_invitation_any_more(asked):
    """0.40.0 knows no invitations: it adds the person and leaves the row, which then said they were invited and in the
    group at once. Mutations: the condition left out of the list, or of the group's own; the start's deletion taking an
    invitation that waits: caught."""
    w = asked
    _set(w, w.cy, group_addable_by="nobody")
    cid = str(_start(w, w.ada, "Plans", w.bob, w.cy)["conversation"]["id"])
    assert _invites(w) == {(cid, str(w.bob)), (cid, str(w.cy))}
    with _db(w) as db:
        db.add(m.ChatMember(conversation_id=uuid.UUID(cid), user_id=w.bob, place="member", joined_seq=0))
        db.commit()
    assert _listing(w, w.bob)["invitations"] == [], "they are in the group"
    with _db(w) as db:
        assert set(map(str, G.waiting(db, uuid.UUID(cid)))) == {str(w.cy)}
        assert G.clear_answered_by_an_earlier_release(db) == 1
        db.commit()
        assert G.clear_answered_by_an_earlier_release(db) == 0
    assert _invites(w) == {(cid, str(w.cy))}
    assert [i["title"] for i in _listing(w, w.cy)["invitations"]] == ["Plans"], "the other still waits"
