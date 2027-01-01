"""Chats in a compliance case: asking for them, the approval, reading them, and who is told (app/core/case_chats.py,
app/core/case_chat_access.py, cases.py, owner_notices.py, owner_access.py). What a hold keeps of them is
tests/test_kept_chats_pg.py's, on a real PostgreSQL; here the kept rows are written by hand.
"""
import uuid
from datetime import timedelta
from types import SimpleNamespace

import pytest

from test_cases import (TEXT, _approve, _ask, _refused, _rows, _user, _vaults, db, people, settings, told)  # noqa: F401

from app.core import case_access as ca
from app.core import case_chat_access as cca
from app.core import case_chats as cch
from app.core import case_eligibility
from app.core import case_rules as rules
from app.core import cases
from app.core import chat
from app.core import hold_refusals
from app.core import independence as ind
from app.core import models as m
from app.core import owner_access as oa
from app.core import owner_notices as on

pytestmark = pytest.mark.unit

NOW = cases.utcnow()


def _chats(*who):
    return [{"kind": "person_chats", "target_id": p.id} for p in who]


def _room_chats(room):
    return [{"kind": "room_chats", "target_id": room.id}]


def _talk(db, *members, kind="group", title="Deal team", room=None, joined=None):  # noqa: F811
    conv = m.ChatConversation(id=uuid.uuid4(), kind=kind, created_at=NOW, room_id=room.id if room else None)
    conv.enc_title = chat.seal(conv.id, title, "title")
    db.add(conv)
    db.flush()
    for p in members:
        db.add(m.ChatMember(conversation_id=conv.id, user_id=p.id, joined_seq=(joined or {}).get(p.username, 0)))
    db.commit()
    return conv


def _say(db, conv, who, words, *, at=None, reply_to=None):  # noqa: F811
    msg = m.ChatMessage(id=uuid.uuid4(), conversation_id=conv.id, sender_id=who.id, kind="text",
                        created_at=at or NOW, reply_to_id=reply_to)
    msg.enc_body = chat.seal(msg.id, words, "body")
    db.add(msg)
    db.commit()
    return msg


def _kept(db, msg, *, why="expired"):  # noqa: F811
    """The message deleted under a hold: gone from the chat, a copy kept."""
    row = m.HeldChatMessage(kept_at=NOW, kept_reason=why, **{c.name: getattr(msg, c.name)
                                                             for c in m.ChatMessage.__table__.columns})
    db.add(row)
    db.delete(msg)
    db.commit()
    return row


def _room(db, admins, others=(), *, vaults=1):  # noqa: F811
    from app.core import rooms
    room = m.Room(id=uuid.uuid4(), enc_name="x", state="active")
    room.enc_name = rooms._seal(room.id, "Project Iris")
    db.add(room)
    db.flush()
    for p in admins:
        db.add(m.RoomMember(room_id=room.id, user_id=p.id, room_role="admin"))
    for p in others:
        db.add(m.RoomMember(room_id=room.id, user_id=p.id, room_role="member"))
    made = []
    for _ in range(vaults):
        v = m.Vault(id=uuid.uuid4(), name="Deal", owner_id=None, room_id=room.id, type="standard", file_count=0,
                    total_size_bytes=0)
        db.add(v)
        made.append(v)
    db.commit()
    return SimpleNamespace(id=room.id, vaults=made)


def _told(db, kind):  # noqa: F811
    return sorted(str(o.user_id) for o in db.query(m.ComplianceNoticeOutbox).filter_by(kind=kind))


def _note(db, who):  # noqa: F811
    return db.query(m.Notification).filter_by(user_id=who.id).order_by(m.Notification.created_at.desc()).first()


def _read(db, case, who, conv, **kw):  # noqa: F811
    return cca.page(db, case.id, who, conv.id, **kw)


def _texts(page):
    return [row["text"] for row in page["messages"]]


def _refused_read(fn, *args, **kw):
    with pytest.raises(ca.Refused) as refused:
        fn(*args, **kw)
    return refused.value.reason


# --------------------------------------------------------------------------- asking

def test_a_case_about_vaults_reads_no_chat_and_one_about_a_persons_vaults_neither(db, people):  # noqa: F811
    conv = _talk(db, people.olga, people.otto)
    _say(db, conv, people.olga, "hello")
    case = _approve(db, _ask(db, people.uma, [{"kind": "custodian", "target_id": people.olga.id}]), people.carl)
    assert db.query(m.ComplianceCaseChat).count() == 0
    assert cca.listing(db, case.id, people.uma) == {"chats": []}
    assert _refused_read(_read, db, case, people.uma, conv) == cca.NO_SUCH_CHAT
    assert cases.case_view(db, case, people.uma)["chats"] is False


def test_a_case_may_ask_for_chats_alone_to_read_but_a_hold_stands_on_vaults(db, people):  # noqa: F811
    scope = _chats(people.olga)
    assert _refused(cases.request_case, db, people.uma, scope=scope, hold=True, **TEXT).reason == \
        rules.HOLD_NEEDS_VAULT
    db.rollback()
    case = _ask(db, people.uma, scope)           # internal_investigation holds by default, when there is a vault
    assert case.hold_requested is False and _rows(db, "case_requested")[-1].details["chats"] == 1
    assert {(p.user_id, p.why) for p in db.query(m.ComplianceCasePerson)} == {(people.olga.id, "custodian")}
    _approve(db, case, people.carl)
    assert case.status == "active" and db.query(m.LegalHoldVault).count() == 0
    with_vault = _ask(db, people.uma, scope + _vaults(people.v1))
    assert with_vault.hold_requested is True


def test_a_hold_is_refused_at_the_approval_when_every_vault_of_the_case_has_gone(db, people):  # noqa: F811
    case = _ask(db, people.uma, _chats(people.olga) + _vaults(people.v3), hold=True)
    db.delete(db.get(m.Vault, people.v3.id))
    db.commit()
    assert _refused(cases.approve, db, case, approver=people.carl).reason == rules.HOLD_NEEDS_VAULT


@pytest.mark.parametrize("item,reason", [("person_chats", rules.NO_SUCH_PERSON), ("room_chats", rules.NO_SUCH_ROOM),
                                         ("room", rules.NO_SUCH_ROOM)])
def test_what_does_not_exist_is_refused(db, people, item, reason):  # noqa: F811
    refused = _refused(cases.request_case, db, people.uma, scope=[{"kind": item, "target_id": uuid.uuid4()}], **TEXT)
    assert (refused.reason, refused.code) == (reason, 404)


def test_an_auditor_asks_for_neither_their_own_chats_nor_those_of_a_room_they_run(db, people):  # noqa: F811
    room = _room(db, [people.uma])
    for scope in (_chats(people.uma), _room_chats(room), [{"kind": "room", "target_id": room.id}]):
        assert _refused(cases.request_case, db, people.uma, scope=scope, **TEXT).reason == rules.AUDITOR_CONCERNED
        db.rollback()


def test_the_person_or_the_rooms_admin_whose_chats_are_asked_for_does_not_approve(db, people):  # noqa: F811
    case = _ask(db, people.uma, _chats(people.carl))
    assert _refused(cases.approve, db, case, approver=people.carl).reason == ind.CONCERNED
    db.rollback()
    assert not cases.may_see(db, case, people.carl) and cases.may_see(db, case, people.ada)
    room = _room(db, [people.olga])
    other = _ask(db, people.uma, _room_chats(room))
    assert cases.approver_refusal(db, other, people.carl) is None
    # Made an admin of the room after the request: concerned at once, and for good once the approval read it.
    db.add(m.RoomMember(room_id=room.id, user_id=people.carl.id, room_role="admin"))
    db.commit()
    assert str(people.carl.id) in {str(p) for p in case_eligibility.concerned(db, other)}
    assert _refused(cases.approve, db, other, approver=people.carl).reason == ind.CONCERNED
    db.rollback()
    _approve(db, other, people.bob)
    db.query(m.RoomMember).filter_by(user_id=people.carl.id).delete()
    db.commit()
    assert cases.concerns(db, other, people.carl)


def test_a_room_stands_for_its_vaults_and_for_no_chat(db, people):  # noqa: F811
    room = _room(db, [people.olga], vaults=2)
    conv = _talk(db, people.olga, room=room)
    _say(db, conv, people.olga, "in the room")
    case = _approve(db, _ask(db, people.uma, [{"kind": "room", "target_id": room.id}]), people.carl)
    assert {r.vault_id for r in cases.vault_rows(db, case)} == {v.id for v in room.vaults}
    assert cca.listing(db, case.id, people.uma)["chats"] == []
    empty = _room(db, [people.olga], vaults=0)
    assert _refused(cases.request_case, db, people.uma, scope=[{"kind": "room", "target_id": empty.id}],
                    **TEXT).reason == rules.NO_VAULTS


# --------------------------------------------------------------------------- what the approval covers

def test_the_approval_writes_each_part_a_person_was_in_and_every_channel_of_a_room(db, people):  # noqa: F811
    old, left = _talk(db, people.olga, people.otto), _talk(db, people.otto)
    first = _say(db, old, people.otto, "before olga")
    late = _talk(db, people.otto, people.olga, joined={"olga": first.seq})
    mine = [_say(db, left, people.olga, "one"), _say(db, left, people.otto, "two"), _say(db, left, people.olga, "three")]
    _say(db, left, people.otto, "after she left")
    room = _room(db, [people.bob])
    channel, _elsewhere = _talk(db, people.otto, room=room), _talk(db, people.otto)
    case = _approve(db, _ask(db, people.uma, _chats(people.olga) + _room_chats(room) + _vaults(people.v1)), people.carl)
    rows = {(r.conversation_id, r.through, r.through_id, r.from_seq, r.to_seq) for r in db.query(m.ComplianceCaseChat)}
    assert rows == {(old.id, "person", people.olga.id, 0, None), (late.id, "person", people.olga.id, first.seq, None),
                    (left.id, "person", people.olga.id, mine[0].seq - 1, mine[2].seq),
                    (channel.id, "room", room.id, 0, None)}
    assert _rows(db, "case_approved")[0].details["chats"] == 4
    assert cch.cover(db, case) == 4 and db.query(m.ComplianceCaseChat).count() == 4      # again: nothing twice


def test_a_group_left_is_covered_from_each_join_to_each_leave_whether_they_wrote_or_only_read(db, people):  # noqa: F811
    """A group a person is no longer in is covered for each time they were in it: from the line that added them, or
    from the group's start for someone in it from when it was made, to the line saying they left or were removed.
    Someone who only read is covered as one who wrote; what was said before they came and after they went is not."""
    team = _talk(db, people.otto)                   # olga is added, only reads, leaves, comes back, and is removed
    chat._system(db, team, people.otto, "created", title="Deal team")
    _say(db, team, people.otto, "before olga")
    added = chat._system(db, team, people.otto, "added", targets=[people.olga.id])
    _say(db, team, people.otto, "while she reads")
    gone = chat._system(db, team, people.olga, "left")
    _say(db, team, people.otto, "after she left")
    back = chat._system(db, team, people.otto, "added", targets=[people.olga.id])
    _say(db, team, people.olga, "back again")
    out = chat._system(db, team, people.otto, "removed", targets=[people.olga.id])
    _say(db, team, people.otto, "after she was removed")
    kickoff = _talk(db, people.otto, people.olga)   # she was in it from its start, and was removed without a word
    chat._system(db, kickoff, people.otto, "created", title="Kickoff")
    _say(db, kickoff, people.otto, "welcome")
    ended = chat._system(db, kickoff, people.otto, "removed", targets=[people.olga.id])
    _say(db, kickoff, people.otto, "after she was removed")
    db.query(m.ChatMember).filter_by(conversation_id=kickoff.id, user_id=people.olga.id).delete()
    db.commit()
    case = _approve(db, _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1)), people.carl)
    rows = {(r.conversation_id, r.from_seq, r.to_seq) for r in db.query(m.ComplianceCaseChat).filter_by(case_id=case.id)}
    assert rows == {(team.id, added.seq - 1, gone.seq), (team.id, back.seq - 1, out.seq), (kickoff.id, 0, ended.seq)}


def test_a_group_someone_is_back_in_is_covered_for_the_earlier_time_too(db, people):  # noqa: F811
    """Olga was in a group, was removed, and was added back: a case on her chats covers the time she was in it before
    as well as from her return, not what was said while she was out."""
    team = _talk(db, people.otto)
    chat._system(db, team, people.otto, "created", title="Deal team")
    added = chat._system(db, team, people.otto, "added", targets=[people.olga.id])
    _say(db, team, people.olga, "first time")
    out = chat._system(db, team, people.otto, "removed", targets=[people.olga.id])
    _say(db, team, people.otto, "while she was out")
    back = chat._system(db, team, people.otto, "added", targets=[people.olga.id])
    db.add(m.ChatMember(conversation_id=team.id, user_id=people.olga.id, joined_seq=back.seq))
    db.commit()
    _say(db, team, people.olga, "back again")
    case = _approve(db, _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1)), people.carl)
    rows = {(r.conversation_id, r.from_seq, r.to_seq) for r in db.query(m.ComplianceCaseChat).filter_by(case_id=case.id)}
    assert rows == {(team.id, added.seq - 1, out.seq), (team.id, back.seq, None)}


def test_a_line_that_names_someone_after_they_left_does_not_put_them_back(db, people):  # noqa: F811
    """Olga starts a group call, leaves the group while it goes on, and the call's line, which says she started it, is
    written once it ends. She comes back later and leaves again: a case on her chats covers her two times in the
    group, not what was said before she first came or while she was out."""
    from app.core import group_calls
    team = _talk(db, people.otto)
    chat._system(db, team, people.otto, "created", title="Deal team")
    _say(db, team, people.otto, "before olga")
    added = chat._system(db, team, people.otto, "added", targets=[people.olga.id])
    gone = chat._system(db, team, people.olga, "left")
    chat._system(db, team, people.olga, group_calls.LINE_EVENT, call={"kind": "audio", "seconds": 60, "people": 2})
    _say(db, team, people.otto, "while she was out")
    back = chat._system(db, team, people.otto, "added", targets=[people.olga.id])
    out = chat._system(db, team, people.otto, "removed", targets=[people.olga.id])
    db.commit()
    case = _approve(db, _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1)), people.carl)
    rows = {(r.conversation_id, r.from_seq, r.to_seq) for r in db.query(m.ComplianceCaseChat).filter_by(case_id=case.id)}
    assert rows == {(team.id, added.seq - 1, gone.seq), (team.id, back.seq - 1, out.seq)}


def test_a_room_handed_over_puts_in_it_who_it_went_to_from_then_and_not_the_administrator(db, people):  # noqa: F811
    """An administrator who is in no room hands one over to olga, who was not in it, and is added to it later
    themselves. Each is covered in General from when they came, not from its start; the person who made the room, and
    is handed it again, from its start."""
    room = _room(db, [people.otto])
    general = _talk(db, room=room, title="General")
    general.created_by = people.otto.id
    _say(db, general, people.otto, "before either of them")
    handed = chat._system(db, general, people.uma, "room_handed_over", targets=[people.olga.id])
    chat._system(db, general, people.uma, "room_handed_over", targets=[people.otto.id])
    _say(db, general, people.otto, "before the administrator came")
    added = chat._system(db, general, people.olga, "added", targets=[people.uma.id])
    ends = {who.id: chat._system(db, general, who, "left").seq for who in (people.uma, people.olga, people.otto)}
    db.commit()
    found = cch._stints(db, [people.uma.id, people.olga.id, people.otto.id])
    assert {who: parts[general.id] for who, parts in found.items()} == {
        str(people.uma.id): [(added.seq - 1, ends[people.uma.id])],
        str(people.olga.id): [(handed.seq - 1, ends[people.olga.id])],
        str(people.otto.id): [(0, ends[people.otto.id])]}


def test_a_group_deleted_between_the_two_reads_is_not_covered(db, people):  # noqa: F811
    """olga's stays in two groups are read before the turn; one of the groups is deleted before they are read again
    under it. The second read keeps the other group as read and leaves the deleted one out, so the case writes no
    record for a conversation that is no longer there."""
    kept = _talk(db, people.olga, people.otto, title="kept")
    gone = _talk(db, people.olga, people.otto, title="gone")
    for conv in (kept, gone):
        _say(db, conv, people.olga, "hello")
        chat._system(db, conv, people.olga, "left")
    db.commit()
    seen = cch._group_seqs(db)
    early = cch._stints(db, [people.olga.id])
    assert {kept.id, gone.id} <= set(early[str(people.olga.id)])
    db.delete(gone)
    db.commit()
    again = cch._stints_again(db, [people.olga.id], early, seen)
    assert kept.id in again[str(people.olga.id)] and gone.id not in again[str(people.olga.id)]


# --------------------------------------------------------------------------- reading

@pytest.fixture
def talk(db, people):  # noqa: F811
    """olga and otto talk; a case with a hold covers olga's chats and her vault v1."""
    conv = _talk(db, people.olga, people.otto)
    said = [_say(db, conv, who, words) for who, words in ((people.olga, "first"), (people.otto, "second"),
                                                          (people.olga, "third"))]
    case = _approve(db, _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1)), people.carl)
    return SimpleNamespace(conv=conv, said=said, case=case)


def test_the_auditor_reads_live_and_kept_messages_in_order_and_each_page_is_recorded(db, people, talk):  # noqa: F811
    second = talk.said[1]
    gone = (second.id, second.seq)
    _kept(db, second)
    (entry,) = cca.listing(db, talk.case.id, people.uma)["chats"]
    assert entry["id"] == str(talk.conv.id) and entry["messages"] == 3 and entry["title"] == "Deal team"
    assert {p["username"] for p in entry["people"]} == {"olga", "otto"} and entry["kind"] == "group"
    (listed,) = _rows(db, "case_chats_listed")
    assert listed.case_id == talk.case.id and listed.details["chats"] == 1
    page = _read(db, talk.case, people.uma, talk.conv)
    assert _texts(page) == ["first", "second", "third"]
    assert [r["sender"]["username"] for r in page["messages"]] == ["olga", "otto", "olga"]
    kept = page["messages"][1]
    assert (kept["id"], kept["seq"]) == (str(gone[0]), gone[1]) and kept["removed_why"] == "expired"
    assert page["messages"][0]["removed_at"] is None
    (row,) = _rows(db, "case_chat_viewed")
    assert row.case_id == talk.case.id and row.resource_id == str(talk.conv.id) and row.user_id == people.uma.id
    assert (row.details["messages"], row.details["first_seq"], row.details["last_seq"]) == (
        3, talk.said[0].seq, talk.said[2].seq)
    _read(db, talk.case, people.uma, talk.conv)
    assert len(_rows(db, "case_chat_viewed")) == 2                      # every page, also one read before


def test_pages_go_forward_and_back(db, people, talk):  # noqa: F811
    first = _read(db, talk.case, people.uma, talk.conv, limit=2)
    assert _texts(first) == ["first", "second"] and first["more_after"] and not first["more_before"]
    rest = _read(db, talk.case, people.uma, talk.conv, after=first["messages"][-1]["seq"], limit=2)
    assert _texts(rest) == ["third"] and not rest["more_after"] and rest["more_before"]
    back = _read(db, talk.case, people.uma, talk.conv, before=talk.said[2].seq, limit=1)
    assert _texts(back) == ["second"] and back["more_before"] and back["more_after"]


def test_an_edited_and_a_deleted_message_show_what_they_said_while_a_hold_kept_it(db, people, talk):  # noqa: F811
    first, second, third = talk.said
    for msg, words, wiped in ((first, "first, as sent", False), (second, "second", True)):
        db.add(m.HeldChatText(id=uuid.uuid4(), message_id=msg.id, conversation_id=talk.conv.id, wiped=wiped,
                              enc_body=chat.seal(msg.id, words, "body"), replaced_at=NOW))
    first.edited_at = second.deleted_at = third.deleted_at = NOW
    second.enc_body = third.enc_body = None                             # the third before any hold: its text is gone
    db.commit()
    one, two, three = _read(db, talk.case, people.uma, talk.conv)["messages"]
    assert one["text"] == "first" and [e["text"] for e in one["earlier"]] == ["first, as sent"]
    assert two["text"] == "second" and two["deleted_at"] and two["earlier"] == [] and not two["text_gone"]
    assert three["text"] is None and three["text_gone"]


def test_only_what_the_case_covers_is_read(db, people, talk):  # noqa: F811
    other = _talk(db, people.otto, people.bob)
    _say(db, other, people.otto, "not hers")
    assert _refused_read(_read, db, talk.case, people.uma, other) == cca.NO_SUCH_CHAT
    assert _refused_read(cca.page, db, talk.case.id, people.uma, uuid.uuid4()) == cca.NO_SUCH_CHAT
    # Covered from the second message to the second: neither side of it.
    db.query(m.ComplianceCaseChat).update({"from_seq": talk.said[0].seq, "to_seq": talk.said[1].seq})
    db.commit()
    assert _texts(_read(db, talk.case, people.uma, talk.conv)) == ["second"]
    assert cca.listing(db, talk.case.id, people.uma)["chats"][0]["messages"] == 1


def test_the_cases_dates_are_the_messages_dates(db, people):  # noqa: F811
    conv = _talk(db, people.olga, people.otto)
    for days, words in ((30, "old"), (10, "in it"), (0, "new")):
        _say(db, conv, people.olga, words, at=NOW - timedelta(days=days))
    case = _approve(db, _ask(db, people.uma, _chats(people.olga), files_from=NOW - timedelta(days=20),
                             files_to=NOW - timedelta(days=5)), people.carl)
    assert _texts(_read(db, case, people.uma, conv)) == ["in it"]


def test_nobody_else_reads_and_nothing_after_the_access(db, people, talk):  # noqa: F811
    for who in (people.carl, people.olga, people.ada):
        assert _refused_read(_read, db, talk.case, who, talk.conv) == ca.NOT_AUDITOR
        assert _refused_read(cca.listing, db, talk.case.id, who) == ca.NOT_AUDITOR
    later = talk.case.access_ends_at + timedelta(seconds=1)
    assert _refused_read(_read, db, talk.case, people.uma, talk.conv, now=later) == rules.ACCESS_ENDED
    assert _refused_read(cca.listing, db, talk.case.id, people.uma, now=later) == rules.ACCESS_ENDED
    assert _rows(db, "case_chat_viewed") == []


def test_pages_of_chats_and_files_count_against_one_hourly_limit(db, people, talk, monkeypatch):  # noqa: F811
    monkeypatch.setattr(ca, "view_rate", lambda case: 2)
    _read(db, talk.case, people.uma, talk.conv)
    ca.record(db, talk.case, people.uma, "case_file_viewed", resource_type="file", resource_id=uuid.uuid4(), details={})
    assert _refused_read(_read, db, talk.case, people.uma, talk.conv) == ca.VIEW_RATE


def test_no_message_is_answered_without_its_record(db, people, talk, monkeypatch):  # noqa: F811
    def no_row(*a, **k):
        raise RuntimeError("no row")
    monkeypatch.setattr(ca, "_row", no_row)
    assert _refused_read(_read, db, talk.case, people.uma, talk.conv) == ca.RECORD_FAILED


def test_what_waits_for_no_hold_any_more_is_not_read(db, people, talk):  # noqa: F811
    """A kept message whose release's delay has passed is about to be purged: it is not read in the meantime."""
    _kept(db, talk.said[1])
    db.query(m.LegalHoldVault).update({"released_at": NOW - timedelta(days=40), "purge_after": NOW + timedelta(days=1)})
    db.commit()
    assert _texts(_read(db, talk.case, people.uma, talk.conv)) == ["first", "second", "third"]
    db.query(m.LegalHoldVault).update({"purge_after": NOW - timedelta(days=1)})
    db.commit()
    assert _texts(_read(db, talk.case, people.uma, talk.conv)) == ["first", "third"]


def test_a_file_sent_is_named_and_opened_only_where_the_case_covers_its_vault(db, people, talk):  # noqa: F811
    import json
    hers = m.File(id=uuid.uuid4(), vault_id=people.v1.id, name="terms.pdf", size_bytes=5, storage_path="x")
    his = m.File(id=uuid.uuid4(), vault_id=people.v3.id, name="terms.pdf", size_bytes=5, storage_path="y")
    db.add_all([hers, his])
    db.commit()

    def attach(msg, holder, f, state, position=0, name="terms.pdf"):
        a = m.ChatAttachment(id=uuid.uuid4(), message_id=msg.id, holder_id=holder.id, vault_id=f.vault_id, file_id=f.id,
                             size_bytes=5, state=state, position=position)
        a.enc_meta = chat.seal(a.id, json.dumps({"name": name, "mime": "application/pdf"}), "meta")
        db.add(a)
    attach(talk.said[1], people.otto, his, "source")
    attach(talk.said[1], people.olga, hers, "delivered")
    attach(talk.said[2], people.otto, his, "source", name="only his.pdf")
    db.commit()
    page = _read(db, talk.case, people.uma, talk.conv)["messages"]
    assert page[0]["files"] == []
    assert page[1]["files"] == [{"name": "terms.pdf", "mime": "application/pdf", "size": 5,
                                 "vault_id": str(people.v1.id), "file_id": str(hers.id), "not_opened": None}]
    assert [(f["name"], f["vault_id"], f["file_id"], f["not_opened"]) for f in page[2]["files"]] == [
        ("only his.pdf", None, None, cca.NOT_OPENED_VAULT)]


def test_a_file_the_case_does_not_open_says_why(db, people):  # noqa: F811
    """Outside the case's dates (judged by the file's own upload and change times, not the message's), outside the
    folders it covers, not in a vault it covers; when copies of one file fail for different reasons, the most telling
    is said, and a file the case opens says nothing. A copy that never arrived has nothing to say."""
    import json
    folder = m.Folder(id=uuid.uuid4(), vault_id=people.v2.id, name="Board")
    db.add(folder)
    db.commit()
    old = NOW - timedelta(days=30)
    early = m.File(id=uuid.uuid4(), vault_id=people.v1.id, name="early.pdf", size_bytes=5, storage_path="a",
                   created_at=old, updated_at=old)
    loose = m.File(id=uuid.uuid4(), vault_id=people.v2.id, name="loose.pdf", size_bytes=5, storage_path="b")
    filed = m.File(id=uuid.uuid4(), vault_id=people.v2.id, folder_id=folder.id, name="filed.pdf", size_bytes=5,
                   storage_path="c")
    his = m.File(id=uuid.uuid4(), vault_id=people.v3.id, name="his.pdf", size_bytes=5, storage_path="d")
    db.add_all([early, loose, filed, his])
    db.commit()
    conv = _talk(db, people.olga, people.otto)
    msg = _say(db, conv, people.olga, "files")
    rows = [(people.olga, early, "source", 0), (people.olga, loose, "source", 1), (people.olga, filed, "source", 2),
            (people.olga, his, "source", 3), (people.otto, early, "delivered", 3), (people.otto, his, "source", 4),
            (people.olga, filed, "delivered", 4), (people.otto, None, "pending", 5),
            (people.olga, early, "source", 6), (people.otto, his, "delivered", 6)]
    for holder, f, state, position in rows:
        a = m.ChatAttachment(id=uuid.uuid4(), message_id=msg.id, holder_id=holder.id, size_bytes=5, state=state,
                             position=position, vault_id=f.vault_id if f else None, file_id=f.id if f else None)
        a.enc_meta = chat.seal(a.id, json.dumps({"name": f"{position}.pdf", "mime": "application/pdf"}), "meta")
        db.add(a)
    db.commit()
    scope = _chats(people.olga) + _vaults(people.v1) + [{"kind": "folder", "target_id": folder.id}]
    case = _approve(db, _ask(db, people.uma, scope, files_from=NOW - timedelta(days=1)), people.carl)
    (said,) = _read(db, case, people.uma, conv)["messages"]
    assert [(f["name"], f["file_id"], f["not_opened"]) for f in said["files"]] == [
        ("0.pdf", None, cca.NOT_OPENED_DATES), ("1.pdf", None, cca.NOT_OPENED_FOLDERS),
        ("2.pdf", str(filed.id), None),
        ("3.pdf", None, cca.NOT_OPENED_DATES),          # one copy in no vault of the case, the other out of its dates
        ("4.pdf", str(filed.id), None), ("5.pdf", None, None),
        ("6.pdf", None, cca.NOT_OPENED_DATES)]          # the more telling reason said first, a less telling one after
    assert cca.NOT_OPENED_DATES == "Not opened: outside the case's dates"
    assert cca.NOT_OPENED_FOLDERS == "Not opened: outside the folders the case covers"
    assert cca.NOT_OPENED_VAULT == "Not opened: not in a vault the case covers"


def test_a_file_whose_vault_was_deleted_says_no_reason(db, people):  # noqa: F811
    """A copy in a vault the case covers, the vault deleted since (the row lost its vault and its file, and keeps the
    id it was written with): the file is not there, so nothing is said of it, not that its vault is not covered."""
    import json
    conv = _talk(db, people.olga, people.otto)
    msg = _say(db, conv, people.olga, "files")
    a = m.ChatAttachment(id=uuid.uuid4(), message_id=msg.id, holder_id=people.otto.id, size_bytes=5,
                         state="delivered", position=0, vault_id=None, file_id=None, sent_file_id=uuid.uuid4())
    a.enc_meta = chat.seal(a.id, json.dumps({"name": "gone.pdf", "mime": "application/pdf"}), "meta")
    db.add(a)
    db.commit()
    case = _approve(db, _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1)), people.carl)
    (said,) = _read(db, case, people.uma, conv)["messages"]
    assert [(f["name"], f["vault_id"], f["file_id"], f["not_opened"]) for f in said["files"]] == [
        ("gone.pdf", None, None, None)]


# --------------------------------------------------------------------------- narrowing

def test_narrowing_the_vaults_leaves_the_chats_and_chats_are_left_out_on_their_own(db, people):  # noqa: F811
    conv = _talk(db, people.olga, people.otto)
    _say(db, conv, people.olga, "hello")
    his = _talk(db, people.otto, people.bob)
    _say(db, his, people.otto, "his own")
    case = _approve(db, _ask(db, people.uma, _chats(people.olga, people.otto) + _vaults(people.v1, people.v2)),
                    people.carl)
    cases.narrow(db, case, by=people.uma, scope=_vaults(people.v1))
    db.commit()
    assert len(cch.items(db, case)) == 2 and len(_texts(_read(db, case, people.uma, conv))) == 1
    cases.narrow(db, case, by=people.uma, chats=_chats(people.olga))
    db.commit()
    assert [i.target_id for i in cch.items(db, case)] == [people.olga.id]
    assert [r.vault_id for r in cases.vault_rows(db, case, covering_only=True)] == [people.v1.id]
    removed = _note(db, people.otto)
    assert removed.title == "An investigation no longer covers your chats"
    assert len(_texts(_read(db, case, people.uma, conv))) == 1         # still hers
    assert _refused_read(_read, db, case, people.uma, his) == cca.NO_SUCH_CHAT
    assert [c["id"] for c in cca.listing(db, case.id, people.uma)["chats"]] == [str(conv.id)]
    assert set(cch.told_of(db, case, [conv.id])) == {str(people.olga.id)}
    cases.narrow(db, case, by=people.uma, chats=[])
    db.commit()
    assert _refused_read(_read, db, case, people.uma, conv) == cca.NO_SUCH_CHAT
    cases.close(db, case, by=people.carl, reason="Done")
    db.commit()
    assert _told(db, on.CLOSED) == sorted([str(people.olga.id), str(people.otto.id)])  # also whose were left out
    assert db.query(m.ComplianceCaseChat).filter_by(case_id=case.id).count() == 3      # the hold keeps covering it


def test_narrowing_never_widens_a_case_to_chats_or_to_nothing(db, people):  # noqa: F811
    case = _approve(db, _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1)), people.carl)
    for args, reason in ((dict(chats=_chats(people.olga, people.otto)), rules.WIDENS),
                         (dict(scope=_vaults(people.v1) + _chats(people.otto)), rules.BAD_SCOPE_KIND),
                         (dict(chats=_vaults(people.v1)), rules.BAD_SCOPE_KIND),
                         (dict(scope=[{"kind": "custodian", "target_id": people.otto.id}]), rules.WIDENS)):
        assert _refused(cases.narrow, db, case, by=people.uma, **args).reason == reason
        db.rollback()
    # The page leaves the vaults out with an empty list: the chats stay, unless the case waits with a hold to place.
    from app.api.compliance_router import Narrowing
    assert Narrowing(scope=[], chats=[]).scope == []
    both = _approve(db, _ask(db, people.uma, _chats(people.otto) + _vaults(people.v1)), people.carl)
    cases.narrow(db, both, by=people.uma, scope=[], chats=_chats(people.otto))
    db.commit()
    assert cases.vault_rows(db, both, covering_only=True) == [] and cch.subjects(db, both)["person"] == [people.otto.id]
    waits = _ask(db, people.uma, _chats(people.otto) + _vaults(people.v1), hold=True)
    assert _refused(cases.narrow, db, waits, by=people.uma, scope=[]).reason == rules.HOLD_NEEDS_VAULT
    alone = _approve(db, _ask(db, people.uma, _chats(people.olga)), people.carl)
    assert _refused(cases.narrow, db, alone, by=people.uma, chats=[]).reason == rules.NO_SCOPE


# --------------------------------------------------------------------------- who is told

def test_the_person_is_told_of_every_step_in_words_about_chats(db, people):  # noqa: F811
    conv = _talk(db, people.olga, people.otto)
    _say(db, conv, people.otto, "hello")
    case = _approve(db, _ask(db, people.uma, _chats(people.olga)), people.carl)
    assert _told(db, on.ACTIVATION) == [str(people.olga.id)]            # otto only wrote to her: not told
    note = _note(db, people.olga)
    assert note.title == "An investigation can open your chats"
    assert "uma (auditor) can read your chats until" in note.body and "vaults until" not in note.body
    assert "Every time a conversation is read is listed" in note.body
    cases.extend(db, case, by=people.carl, days=2)
    db.commit()
    assert _note(db, people.olga).title == "An investigation of your chats was extended"
    _read(db, case, people.uma, conv)
    cases.close(db, case, by=people.carl, reason="Done")
    db.commit()
    closed = _note(db, people.olga)
    assert closed.title == "An investigation of your chats was closed"
    assert "Conversations read: 1." in closed.body and "No legal hold of it remains on your chats." in closed.body


def test_one_notice_names_vaults_and_chats_and_a_rooms_admins_are_told_of_its_channels(db, people):  # noqa: F811
    room = _room(db, [people.olga, people.bob], [people.otto])
    case = _approve(db, _ask(db, people.uma, _chats(people.olga) + _room_chats(room) + _vaults(people.v1)), people.carl)
    assert _told(db, on.ACTIVATION) == sorted([str(people.olga.id), str(people.bob.id)])
    hers = _note(db, people.olga)
    assert hers.title == ("An investigation can open 1 of your vaults, your chats and the channels of your secure "
                          "rooms")
    assert "A legal hold keeps what is deleted or changed in your chats and the channels of your secure rooms" in hers.body
    assert _note(db, people.bob).title == "An investigation can open the channels of your secure rooms"
    # The hold, released on its own, is told to them too.
    from app.core import legal_holds
    legal_holds.release(db, case, by=people.carl, reason="Settled")
    db.commit()
    assert _told(db, "hold_released") == sorted([str(people.olga.id), str(people.bob.id)])


def test_the_person_sees_the_case_and_what_was_read_on_their_page(db, people, talk):  # noqa: F811
    _read(db, talk.case, people.uma, talk.conv)
    (shown,) = oa.page(db, people.olga)["cases"]
    assert shown["chats"] == "own" and shown["chats_now"] and shown["chats_held"]
    (read,) = shown["chats_read"]
    assert read["messages"] == 3 and read["with"] == ["otto"]
    assert oa.page(db, people.otto)["cases"] == []                      # he only wrote in it
    assert cases.objection_refusal(db, talk.case, people.olga) is None
    assert not cases.owns_a_vault_in(db, talk.case, people.otto)
    # Out of the conversation: that it was read stays, who is in it now does not.
    db.query(m.ChatMember).filter_by(user_id=people.olga.id).delete()
    db.commit()
    assert oa.page(db, people.olga)["cases"][0]["chats_read"][0]["with"] is None


def test_a_case_that_waits_is_not_on_the_persons_page(db, people):  # noqa: F811
    case = _ask(db, people.uma, _chats(people.olga))
    assert oa.page(db, people.olga)["cases"] == [] and not cases.owns_a_vault_in(db, case, people.olga)
    assert db.query(m.Notification).count() == 0


def test_an_account_whose_chats_are_held_is_not_deleted(db, people, talk):  # noqa: F811
    db.query(m.ComplianceCasePerson).delete()                           # by the scope alone
    db.commit()
    assert hold_refusals.custodian_keeping(db, people.olga.id).standing
    assert hold_refusals.custodian_keeping(db, people.otto.id) is None


def test_the_case_page_names_whose_chats_to_the_auditor_and_to_no_one_it_concerns(db, people):  # noqa: F811
    room = _room(db, [people.bob])
    case = _ask(db, people.uma, _chats(people.olga) + _room_chats(room))
    seen = cases.case_view(db, case, people.uma)
    assert seen["chats"] is True and seen["chats_of"]["people"] == [{"user_id": str(people.olga.id), "username": "olga"}]
    assert [r["room_id"] for r in seen["chats_of"]["rooms"]] == [str(room.id)]
    assert "chats_of" not in cases.case_view(db, case, people.bob)
    from app.api import compliance_router as cr
    (row,) = cr.list_cases(current_user=people.uma, db=db)["cases"]
    assert row["chats_of"] == seen["chats_of"]                       # the list names them too
    assert "chats_of" not in cases.case_view(db, case, people.bob, light=True), "and not to whom it concerns"
    # The room's name: the auditor's once the case reads it, anyone else's who decides only when they are in it.
    assert [r["name"] for r in seen["chats_of"]["rooms"]] == [None]
    _approve(db, case, people.carl)
    assert cases.case_view(db, case, people.uma)["chats_of"]["rooms"][0]["name"] == "Project Iris"
    assert cases.case_view(db, case, people.carl)["chats_of"]["rooms"][0]["name"] is None


def test_choosing_shows_a_room_by_name_only_to_who_is_in_it(db, people):  # noqa: F811
    room = _room(db, [people.olga], [people.carl], vaults=2)
    _talk(db, people.olga, room=room)
    for viewer, named in ((people.uma, False), (people.carl, True)):
        out = cch.to_pick(db, viewer, people.olga)
        (entry,) = out["rooms"]
        assert out["chats"] == 1 and entry["name"] == ("Project Iris" if named else None)
        assert (entry["role"], entry["people"], entry["channels"], entry["vaults"]) == ("admin", 2, 1, 2)


# --------------------------------------------------------------------------- a hold placed on its own

WHY = dict(purpose="litigation_hold", legal_basis="legal_obligation", justification=TEXT["justification"],
           owner_note="A hold.")


def test_a_hold_placed_on_its_own_covers_chats_with_the_vaults_and_tells_whose_they_are(db, people):  # noqa: F811
    from app.core import legal_holds as holds
    conv = _talk(db, people.otto, people.bob)
    case = holds.place_hold_only(db, people.carl, [people.v1.id], chats=_chats(people.otto), **WHY)
    db.commit()
    assert [(r.conversation_id, r.through_id) for r in db.query(m.ComplianceCaseChat)] == [(conv.id, people.otto.id)]
    assert {(p.user_id, p.why) for p in db.query(m.ComplianceCasePerson)} == {
        (people.olga.id, "owner"), (people.otto.id, "custodian")}
    assert _note(db, people.otto).title == "Legal hold on your chats"
    assert _note(db, people.olga).title == "Legal hold on your vaults"
    (shown,) = oa.page(db, people.otto)["cases"]
    assert shown["chats"] == "own" and shown["vaults"] == [] and shown["hold_only"]
    assert holds.confirm_refusal(db, case, people.ada) is None
    assert hold_refusals.custodian_keeping(db, people.otto.id).standing
    from app.api import compliance_router as cr
    said = _say(db, conv, people.bob, "kept")
    _kept(db, said)
    view = cr._hold_view(db, case, people.ada, NOW)
    assert view["chats_of"]["people"][0]["username"] == "otto" and view["kept"]["messages"] == 1
    # It gives nothing to read.
    assert _refused_read(_read, db, case, people.carl, conv) == rules.NOT_ACTIVE


def test_a_held_case_naming_a_room_keeps_it_tied_after_a_narrowing_with_a_vault_made_later(db, people):  # noqa: F811
    """A held case that names a room ties the room to itself at the approval, its vaults held with the case's. Narrowed
    to one of those vaults, it still keeps the room: a vault made in the room afterwards is held too, and deleting it
    is refused. The hold's release ends that."""
    from app.core import hold_refusals, legal_holds, rooms
    room = _room(db, [people.olga], vaults=2)
    case = _approve(db, _ask(db, people.uma, [{"kind": "room", "target_id": room.id}], hold=True), people.carl)
    ties = db.query(m.ComplianceCaseRoom).filter_by(case_id=case.id).all()
    assert [(t.room_id, t.user_id) for t in ties] == [(room.id, None)]
    held = {r.vault_id for r in db.query(m.LegalHoldVault).filter_by(case_id=case.id)}
    assert held == {v.id for v in room.vaults}
    cases.narrow(db, case, by=people.uma, scope=_vaults(room.vaults[0]))
    db.commit()
    assert [i.kind for i in rules_items(db, case)] == ["vault"]
    later = m.Vault(id=uuid.uuid4(), name="Later", owner_id=None, room_id=room.id, type="standard", file_count=0,
                    total_size_bytes=0)
    db.add(later)
    db.flush()
    legal_holds.hold_new_room_vault(db, room.id, later.id)
    db.commit()
    assert hold_refusals.room_keeping(db, room.id) is not None
    assert hold_refusals.vault_keeping(db, later.id).standing
    with pytest.raises(rooms.RoomError) as refused:
        rooms._refuse_while_held(db, people.olga, db.get(m.Room, room.id), [later])
    assert refused.value.status == 409
    legal_holds.release(db, case, by=people.ada, reason="Done")
    db.commit()
    after = hold_refusals.vault_keeping(db, later.id)
    assert after is None or not after.standing


def rules_items(db, case):  # noqa: F811
    from app.core.models import ComplianceCaseScope as S
    return db.query(S).filter(S.case_id == case.id).all()


def _as_an_earlier_release_left_it(db, *cases_):  # noqa: F811
    """What a release that knew no chats leaves of a case asking for them: no record of its chats, and no count of
    them in the audit rows of its approval or its hold."""
    for case in cases_:
        db.query(m.ComplianceCaseChat).filter_by(case_id=case.id).delete()
        for row in db.query(m.AuditLog).filter(m.AuditLog.case_id == case.id):
            if isinstance(row.details, dict) and "chats" in row.details:
                row.details = {k: v for k, v in row.details.items() if k != "chats"}
    db.commit()


def _covered_said(db, case):  # noqa: F811
    return [(r.details["case_number"], r.details["chats"], r.username)
            for r in db.query(m.AuditLog).filter_by(case_id=case.id, action=cch.COVERED)]


def test_a_case_approved_where_chats_were_unknown_has_them_covered_at_the_next_start(db, people):  # noqa: F811
    """Approved, or held, by a release that knew no chats, a case asking for them records none, so it reads none and
    its hold keeps none. The next start writes their cover as the approval would have, with an audit row under the
    case saying how many conversations; a pending case is left as it is, and a covered one is not covered again."""
    conv = _talk(db, people.olga, people.otto)
    _say(db, conv, people.olga, "hello")
    case = _approve(db, _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1), hold=True), people.carl)
    waits = _ask(db, people.uma, _chats(people.otto) + _vaults(people.v1))
    _as_an_earlier_release_left_it(db, case)
    assert _refused_read(_read, db, case, people.uma, conv) == cca.NO_SUCH_CHAT
    assert cch.cover_unrecorded(db) == [case.id]
    assert [(r.conversation_id, r.through_id) for r in db.query(m.ComplianceCaseChat).filter_by(case_id=case.id)] == [
        (conv.id, people.olga.id)]
    assert _texts(_read(db, case, people.uma, conv)) == ["hello"]
    assert db.query(m.ComplianceCaseChat).filter_by(case_id=waits.id).count() == 0
    assert _covered_said(db, case) == [(case.number, 1, cases.SYSTEM)]
    assert cch.cover_unrecorded(db) == []


def test_a_case_closed_after_the_daily_cover_asked_for_it_is_left_as_it_is(db, people, monkeypatch):  # noqa: F811
    """The daily cover finds a case with its chats unrecorded, and the case is closed before the cover takes it: the
    cover reads its status again under the case's lock and leaves it, with no record of chats and no row saying it was
    covered."""
    conv = _talk(db, people.olga, people.otto)
    _say(db, conv, people.olga, "hello")
    case = _approve(db, _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1), hold=True), people.carl)
    _as_an_earlier_release_left_it(db, case)
    asked = cch.unrecorded(db)
    assert asked == [case.id]
    case.status = "closed"
    db.commit()
    monkeypatch.setattr(cch, "unrecorded", lambda db: asked)
    assert cch.cover_unrecorded(db) == []
    assert db.query(m.ComplianceCaseChat).filter_by(case_id=case.id).count() == 0 and _covered_said(db, case) == []


def test_a_case_whose_cover_found_no_chats_is_not_covered_again_at_each_start(db, people):  # noqa: F811
    """A case this release approved whose cover found no conversation has no record of chats, as one an earlier
    release approved has none; its approval's audit row counts them, so the start and the daily pass leave it."""
    case = _approve(db, _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1), hold=True), people.carl)
    assert db.query(m.ComplianceCaseChat).filter_by(case_id=case.id).count() == 0
    assert cch.cover_unrecorded(db) == []
    assert _covered_said(db, case) == []


def test_a_case_whose_cover_fails_is_said_and_waits_while_the_others_are_covered(db, people, monkeypatch):  # noqa: F811
    """One case's conversations are busy, another's cover fails partway: each is rolled back and said with the kind of
    error, and the third is covered. The next run covers the two. The log says that it is a case and where to look,
    never which one: somebody a case concerns may read the log."""
    conv = _talk(db, people.olga, people.otto)
    _say(db, conv, people.olga, "hello")
    busy, broken, fine = (_approve(db, _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1), hold=True),
                                   people.carl) for _ in range(3))
    _as_an_earlier_release_left_it(db, busy, broken, fine)
    real_lock, real_cover, said = cch.lock, cch.cover, []

    def lock(db_, case, **kw):
        if case.id == busy.id:
            raise cch.Busy()
        return real_lock(db_, case, **kw)

    def cover(db_, case):
        done = real_cover(db_, case)
        if case.id == broken.id:
            raise RuntimeError("the disk went away")
        return done
    monkeypatch.setattr(cch, "lock", lock)
    monkeypatch.setattr(cch, "cover", cover)
    monkeypatch.setattr(cch.logger, "warning", lambda text, *args: said.append(text % args))
    assert cch.cover_unrecorded(db) == [fine.id]
    told_of = ("The chats of a compliance case are not covered yet ({}): asked again at the next pass. "
               "Look at the cases on the Compliance page.")
    assert sorted(said) == [told_of.format("Busy"), told_of.format("RuntimeError")]
    records = {c.id: db.query(m.ComplianceCaseChat).filter_by(case_id=c.id).count() for c in (busy, broken, fine)}
    assert records == {busy.id: 0, broken.id: 0, fine.id: 1}
    assert (_covered_said(db, busy), _covered_said(db, broken)) == ([], [])
    monkeypatch.setattr(cch, "lock", real_lock)
    monkeypatch.setattr(cch, "cover", real_cover)
    assert sorted(cch.cover_unrecorded(db)) == sorted([busy.id, broken.id])


def test_the_start_and_the_daily_pass_cover_what_an_earlier_release_left(db, people, monkeypatch):  # noqa: F811
    """The start covers a case an earlier release left without its chats; one left so after it (a step back and
    forth while the server ran on another node) is covered by the pruner's daily pass, not months later."""
    from contextlib import contextmanager
    from app.api import api_server
    from app.core import database, retention
    conv = _talk(db, people.olga, people.otto)
    _say(db, conv, people.olga, "hello")
    first, second = (_approve(db, _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1), hold=True),
                              people.carl) for _ in range(2))
    _as_an_earlier_release_left_it(db, first)

    @contextmanager
    def session():
        yield db
    monkeypatch.setattr(database, "get_db_context", session)
    api_server._cover_cases_without_chat_records()
    assert _covered_said(db, first) == [(first.number, 1, cases.SYSTEM)]
    _as_an_earlier_release_left_it(db, second)

    class _Pass:
        now = NOW

        def transaction(self):
            @contextmanager
            def tx():
                yield db
                db.commit()
            return tx()
    retention.run_compliance_cases(_Pass())
    assert _covered_said(db, second) == [(second.number, 1, cases.SYSTEM)]
    assert db.query(m.ComplianceCaseChat).filter_by(case_id=second.id).count() == 1


def test_a_case_narrowed_to_leave_its_chats_out_lets_an_earlier_release_start_again(db, people):  # noqa: F811
    """A case asking for chats keeps an earlier release, which knows none, from starting; narrowed to its vaults, the
    row that does so goes in the same commit: the narrowing's own statements on the case's scope are heard."""
    from sqlalchemy import text
    from app.core import rollback_markers as rbm

    def rows():
        return {k for (k,) in db.execute(text("SELECT key FROM data_requirements"))}
    case = _approve(db, _ask(db, people.uma, _chats(people.otto) + _vaults(people.v1)), people.carl)
    assert rbm.CASE_CHATS in rows()
    cases.narrow(db, case, by=people.uma, chats=[])
    db.commit()
    assert rbm.CASE_CHATS not in rows()


def test_a_held_case_narrowed_to_its_vaults_still_shows_the_chats_its_hold_keeps(db, people):  # noqa: F811
    """Narrowing a held case to its vaults leaves the records of the chats it covered, and the hold goes on keeping
    them: the hold's view counts what it keeps there and names whose chats they are, and says the case no longer
    reads them, so whoever decides on its release knows it keeps more than files."""
    from app.api import compliance_router as cr
    conv = _talk(db, people.otto, people.bob)
    case = _approve(db, _ask(db, people.uma, _chats(people.otto) + _vaults(people.v1), hold=True), people.carl)
    _kept(db, _say(db, conv, people.bob, "kept"))
    view = cr._hold_view(db, case, people.ada, NOW)
    assert view["kept"]["messages"] == 1 and view["chats_no_longer_read"] is False
    cases.narrow(db, case, by=people.uma, chats=[])
    db.commit()
    assert cch.items(db, case) == [] and cch.recorded(db, case)
    view = cr._hold_view(db, case, people.ada, NOW)
    assert view["kept"]["messages"] == 1
    assert view["chats_of"]["people"] == [{"user_id": str(people.otto.id), "username": "otto", "no_longer_read": True}]
    assert view["chats_no_longer_read"] is True


def test_a_hold_whose_case_still_reads_some_of_its_chats_marks_only_those_left_out(db, people):  # noqa: F811
    """Narrowed to leave one person's chats out and keep another's, the hold's view marks only the one left out as no
    longer read: the other is still read by the case."""
    from app.api import compliance_router as cr
    _talk(db, people.otto, people.bob)
    _talk(db, people.olga, people.bob)
    case = _approve(db, _ask(db, people.uma, _chats(people.otto) + _chats(people.olga) + _vaults(people.v1),
                             hold=True), people.carl)
    cases.narrow(db, case, by=people.uma, chats=_chats(people.olga))
    db.commit()
    seen = {p["username"]: p["no_longer_read"] for p in cr._hold_view(db, case, people.ada, NOW)["chats_of"]["people"]}
    assert seen == {"otto": True, "olga": False}


def test_a_hold_on_chats_is_refused_to_whom_it_concerns_and_again_after_it_lapsed(db, people):  # noqa: F811
    from app.core import legal_holds as holds

    def refused(who, vault, chats):
        with pytest.raises(holds.HoldRefused) as why:
            holds.place_hold_only(db, who, [vault.id], chats=chats, **WHY)
        db.rollback()
        return why.value.reason
    room = _room(db, [people.bob])
    assert refused(people.carl, people.v1, _chats(people.carl)) == holds.PLACER_CONCERNED
    assert refused(people.bob, people.v1, _room_chats(room)) == holds.PLACER_CONCERNED
    assert refused(people.carl, people.v1, _vaults(people.v2)) == rules.BAD_SCOPE_KIND
    assert refused(people.carl, people.v1, [{"kind": "person_chats", "target_id": uuid.uuid4()}]) == rules.NO_SUCH_PERSON
    case = holds.place_hold_only(db, people.carl, [people.v1.id], chats=_chats(people.otto), **WHY)
    db.commit()
    holds.release(db, case, by=people.carl, reason="A mistake")
    db.commit()
    # Another vault, the same person's chats: their own unconfirmed hold ended less than the block ago.
    assert refused(people.carl, people.v3, _chats(people.otto)) == holds.PLACE_BLOCKED
    holds.place_hold_only(db, people.carl, [people.v3.id], chats=_chats(people.olga), **WHY)


def test_an_approval_locks_the_conversations_before_it_covers_them(db, people, monkeypatch):  # noqa: F811
    _talk(db, people.olga, people.otto)
    case = _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1), hold=True)
    order = []
    for name in ("lock", "cover"):
        def step(*args, _real=getattr(cch, name), _name=name, **kw):
            order.append((_name, kw.get("conversations")))
            return _real(*args, **kw)
        monkeypatch.setattr(cch, name, step)
    _approve(db, case, people.carl)
    assert order == [("lock", True), ("cover", None)]
    # Without a hold too: somebody may leave a conversation, or join one, while it is approved.
    order.clear()
    _approve(db, _ask(db, people.uma, _chats(people.otto)), people.carl)
    assert order == [("lock", False), ("cover", None)]


def _place(db, by, vault, *whose):  # noqa: F811
    from app.core import legal_holds
    case = legal_holds.place_hold_only(db, by, [vault.id], chats=_chats(*whose), **WHY)
    db.commit()
    return case


def test_conversations_that_stay_busy_refuse_the_step_for_now(db, people, monkeypatch):  # noqa: F811
    from app.core import legal_holds
    _talk(db, people.olga, people.otto)

    def busy(*_a, **_k):
        raise cch.Busy()
    monkeypatch.setattr(cch, "lock", busy)
    case = _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1), hold=True)
    refused = _refused(cases.approve, db, case, approver=people.carl)
    assert (refused.reason, refused.code) == (rules.CHATS_BUSY, 409) and rules.CHATS_BUSY in cases.TEXTS
    db.rollback()
    with pytest.raises(legal_holds.HoldRefused) as held:
        _place(db, people.carl, people.v1, people.olga)
    assert (held.value.reason, held.value.code) == (rules.CHATS_BUSY, 409) and "try again" in held.value.detail


def test_a_release_undone_covers_what_the_person_joined_meanwhile(db, people):  # noqa: F811
    from app.core import legal_holds
    stayed, back, left = (_talk(db, people.olga, people.otto) for _ in range(3))
    for who, words in ((people.olga, "mine"), (people.otto, "his"), (people.otto, "again")):
        _say(db, left, who, words)
    case = _place(db, people.carl, people.v1, people.olga)
    legal_holds.confirm(db, case, by=people.ada)
    legal_holds.release(db, case, by=people.ada, reason="Settled")
    db.commit()
    parts = {r.conversation_id: r for r in db.query(m.ComplianceCaseChat).filter_by(case_id=case.id)}
    parts[back.id].to_seq, parts[left.id].to_seq = 0, 3        # she left both, and came back to one of them
    db.query(m.ChatMember).filter_by(conversation_id=left.id, user_id=people.olga.id).delete()
    joined = _talk(db, people.olga, people.otto, joined={"olga": 4})
    db.commit()
    assert legal_holds.undo_release(db, case, by=people.ada) == 1
    db.commit()
    now = {r.conversation_id: (r.from_seq, r.to_seq) for r in db.query(m.ComplianceCaseChat).filter_by(case_id=case.id)}
    assert now == {stayed.id: (0, None), back.id: (0, None), left.id: (0, 3), joined.id: (4, None)}


def test_a_person_is_told_how_many_of_their_own_conversations_were_read(db, people):  # noqa: F811
    room = _room(db, [people.bob])
    hers, his = _talk(db, people.olga, people.ada), _talk(db, people.otto, people.ada)
    channel = _talk(db, people.bob, room=room)
    for conv in (hers, his, channel):
        _say(db, conv, people.ada, "hello")
    case = _approve(db, _ask(db, people.uma, _chats(people.olga, people.otto) + _room_chats(room)), people.carl)
    for conv in (hers, his, his):
        _read(db, case, people.uma, conv)
    told_ = {who: c["chats_read"] for who, c in cch.with_chats(db, case, {}, summary=True).items()}
    assert told_ == {str(people.olga.id): 1, str(people.otto.id): 1, str(people.bob.id): 0}


def test_the_auditor_counts_only_the_messages_their_own_hold_kept(db, people):  # noqa: F811
    conv = _talk(db, people.olga, people.otto)
    said = [_say(db, conv, people.olga, w) for w in ("before", "during")]
    case = _approve(db, _ask(db, people.uma, _chats(people.olga) + _vaults(people.v1), hold=True), people.carl)
    hold = db.query(m.LegalHoldVault).filter_by(case_id=case.id).one()
    for msg, days in zip(said, (-5, 5)):
        _kept(db, msg)
        db.query(m.HeldChatMessage).filter_by(id=msg.id).update({"kept_at": hold.placed_at + timedelta(days=days)})
    db.commit()
    assert cch.kept_messages(db, case) == 2 and cch.kept_messages(db, case, holds=[hold]) == 1
    hold.released_at = hold.placed_at + timedelta(days=1)
    assert cch.kept_messages(db, case, holds=[hold]) == 0 == cch.kept_messages(db, case, holds=[])
