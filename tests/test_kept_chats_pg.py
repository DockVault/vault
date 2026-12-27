"""What a legal hold keeps of the chats, on a real PostgreSQL (app/core/kept_chats.py): the triggers copy a deleted
message with its list of files, the text an edit or a deletion for everyone replaces, a deleted conversation and a
person's place in one, whatever removes them; the cases' coverage follows who joins and leaves; the start refuses a
missing or changed trigger.

A throwaway container of its own, removed by its name. Run: `pytest tests/test_kept_chats_pg.py`.
"""
import secrets
import shutil
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from app.core import case_rules  # noqa: E402
from app.core import kept_chats as kc  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

_PG_NAME = "dvhx-pg-keptchats-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
NOW = datetime(2026, 12, 17, 12, 0)


@pytest.fixture(scope="module")
def engine():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=chats", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    try:
        made = None
        for _ in range(45):
            try:
                made = create_engine(f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/chats")
                with made.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception:  # noqa: BLE001 -- not up yet
                made = None
                time.sleep(1)
        if made is None:
            pytest.skip("throwaway postgres never accepted a connection")
        m.Base.metadata.create_all(made)
        with made.begin() as c:
            kc.install(c)
            kc.install(c)           # every start does it again
        yield made
        made.dispose()
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


@pytest.fixture
def db(engine):
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    yield session
    session.rollback()
    session.execute(text("UPDATE legal_hold_vaults SET released_at = now()"))
    for _live, kept in kc.KEPT:
        session.execute(text(f"DELETE FROM {kept}"))
    session.execute(text("DELETE FROM held_chat_texts"))
    session.commit()
    session.close()


def _person(db, name):
    p = m.User(id=uuid.uuid4(), username=f"{name}-{secrets.token_hex(3)}", password_hash="x", role=m.RoleEnum.USER,
               is_active=True)
    db.add(p)
    db.commit()
    return p


def _talk(db, *people, kind="group", room_id=None):
    conv = m.ChatConversation(id=uuid.uuid4(), kind=kind, enc_title="sealed title", created_at=NOW, room_id=room_id)
    db.add(conv)
    db.flush()
    for p in people:
        db.add(m.ChatMember(conversation_id=conv.id, user_id=p.id, joined_seq=0))
    db.commit()
    return conv


def _say(db, conv, who, body, files=()):
    msg = m.ChatMessage(id=uuid.uuid4(), conversation_id=conv.id, sender_id=who.id, enc_body=body, created_at=NOW)
    db.add(msg)
    db.flush()
    for holder in files:
        db.add(m.ChatAttachment(id=uuid.uuid4(), message_id=msg.id, holder_id=holder.id, enc_meta="name", size_bytes=7))
    db.execute(text("UPDATE chat_conversations SET last_seq = :s WHERE id = :c"), {"s": msg.seq, "c": conv.id})
    db.commit()
    return msg


def _case(db, *scopes, hold=True, status="active"):
    """A case over ``scopes`` ((kind, target) each), its hold standing on a vault of its own."""
    auditor = _person(db, "auditor")
    case = m.ComplianceCase(id=uuid.uuid4(), status=status, purpose="internal_investigation", legal_basis="x",
                            justification_enc="x", owner_note_enc="x", auditor_id=auditor.id, auditor_username="a",
                            requested_at=NOW)
    db.add(case)
    db.flush()
    for kind, target in scopes:
        db.add(m.ComplianceCaseScope(case_id=case.id, kind=kind, target_id=target))
    if hold:
        db.add(m.LegalHoldVault(case_id=case.id, vault_id=uuid.uuid4(), placed_by_username="a", placed_at=NOW))
    db.commit()
    return case


def _cover(db, case, conv, who):
    db.add(m.ComplianceCaseChat(case_id=case.id, conversation_id=conv.id, through_id=who.id, from_seq=0,
                                through="person"))
    db.commit()


def _all(db, table, conv):
    col = kc.CONVERSATION.get(table, "conversation_id")
    return db.execute(text(f"SELECT * FROM {table} WHERE {col} = :c"), {"c": conv.id}).mappings().all()


@pytest.fixture
def held(db):
    """Olga and Bob talk; a case with a standing hold covers Olga's part."""
    olga, bob = _person(db, "olga"), _person(db, "bob")
    conv = _talk(db, olga, bob)
    case = _case(db, (kc.PERSON_CHATS, olga.id))
    _cover(db, case, conv, olga)
    return olga, bob, conv, case


def test_the_start_finds_nothing_wrong_with_what_install_makes(db):
    assert kc.problems(db) == []
    kc.verify(db)


def test_a_deleted_message_is_kept_with_the_files_sent_with_it(db, held):
    olga, bob, conv, _case_ = held
    msg = _say(db, conv, bob, "sealed words", files=(olga, bob))
    mid, seq = msg.id, msg.seq
    db.execute(text("SELECT set_config('dockvault.delete_reason', 'expired', true)"))
    db.execute(text("DELETE FROM chat_messages WHERE id = :m"), {"m": mid})
    db.commit()
    (kept,) = _all(db, "held_chat_messages", conv)
    assert (kept["id"], kept["seq"], kept["enc_body"], kept["sender_id"]) == (mid, seq, "sealed words", bob.id)
    assert kept["kept_reason"] == "expired" and kept["kept_at"] is not None
    files = _all(db, "held_chat_attachments", conv)
    assert {f["holder_id"] for f in files} == {olga.id, bob.id} and {f["message_id"] for f in files} == {mid}


def test_an_edit_and_a_deletion_for_everyone_keep_what_the_message_said(db, held):
    olga, _bob, conv, _case_ = held
    msg = _say(db, conv, olga, "first", files=(olga,))
    for body in ("second", "second", None):
        db.execute(text("UPDATE chat_messages SET enc_body = :b WHERE id = :m"), {"b": body, "m": msg.id})
    db.execute(text("DELETE FROM chat_attachments WHERE message_id = :m"), {"m": msg.id})
    db.execute(text("UPDATE chat_messages SET edited_at = now() WHERE id = :m"), {"m": msg.id})
    db.commit()
    texts = sorted(_all(db, "held_chat_texts", conv), key=lambda r: r["replaced_at"])
    assert [(t["enc_body"], t["wiped"], t["message_id"]) for t in texts] == [
        ("first", False, msg.id), ("second", True, msg.id)]
    assert [f["holder_id"] for f in _all(db, "held_chat_attachments", conv)] == [olga.id]


def test_a_conversation_deleted_whole_is_kept_whole(db, held):
    olga, bob, conv, _case_ = held
    ids = {_say(db, conv, who, f"from {n}", files=(olga,)).id for n, who in enumerate((olga, bob))}
    db.execute(text("DELETE FROM chat_conversations WHERE id = :c"), {"c": conv.id})
    db.commit()
    assert [c["enc_title"] for c in _all(db, "held_chat_conversations", conv)] == ["sealed title"]
    assert {r["id"] for r in _all(db, "held_chat_messages", conv)} == ids
    assert {r["message_id"] for r in _all(db, "held_chat_attachments", conv)} == ids
    assert {r["user_id"] for r in _all(db, "held_chat_members", conv)} == {olga.id, bob.id}


def test_an_account_deleted_takes_nothing_from_a_held_conversation(db, held):
    _olga, bob, conv, _case_ = held
    mid = _say(db, conv, bob, "by bob").id
    db.execute(text("DELETE FROM users WHERE id = :u"), {"u": bob.id})
    db.commit()
    assert [r["id"] for r in _all(db, "held_chat_messages", conv)] == [mid]
    assert [r["user_id"] for r in _all(db, "held_chat_members", conv)] == [bob.id]


def test_a_replication_worker_or_a_restore_still_keeps(db, held):
    olga, _bob, conv, _case_ = held
    mid = _say(db, conv, olga, "x").id
    db.execute(text("SET LOCAL session_replication_role = replica"))
    db.execute(text("DELETE FROM chat_messages WHERE id = :m"), {"m": mid})
    db.commit()
    assert [r["id"] for r in _all(db, "held_chat_messages", conv)] == [mid]


def test_a_conversation_no_hold_covers_keeps_nothing(db, held):
    olga, bob, _conv, case = held
    other = _talk(db, bob, _person(db, "carl"))
    open_only = _talk(db, olga, bob)
    db.query(m.ComplianceCaseChat).filter_by(conversation_id=open_only.id).delete()
    _cover(db, _case(db, (kc.PERSON_CHATS, olga.id), hold=False), open_only, olga)     # read, never held
    for conv in (other, open_only):
        msg = _say(db, conv, bob, "x", files=(bob,))
        db.execute(text("UPDATE chat_messages SET enc_body = 'y' WHERE id = :m"), {"m": msg.id})
        db.execute(text("DELETE FROM chat_conversations WHERE id = :c"), {"c": conv.id})
        db.commit()
        for table in [k for _l, k in kc.KEPT] + ["held_chat_texts"]:
            assert _all(db, table, conv) == [], table
    # Released: nothing more is kept.
    db.execute(text("UPDATE legal_hold_vaults SET released_at = now() WHERE case_id = :c"), {"c": case.id})
    msg = _say(db, held[2], olga, "x")
    db.execute(text("DELETE FROM chat_messages WHERE id = :m"), {"m": msg.id})
    db.commit()
    assert _all(db, "held_chat_messages", held[2]) == []


def test_a_group_call_leaves_a_line_the_hold_keeps_past_the_retention(engine, db, held, monkeypatch):
    """A group call in a held conversation leaves one line when it ends. The retention then deletes the call's own
    record, which no hold keeps, and once the chat's window is past, the line too: the hold keeps the line, and the
    case reads who started the call, when it began, how long it went on and how many took part. Mutation: an end
    that writes no line: caught."""
    from datetime import timedelta
    from app.core import case_chat_access as cca, chat, chat_settings as cs, group_calls as gc, retention
    olga, bob, conv, case = held
    monkeypatch.setattr(gc, "_STARTED", datetime(2000, 1, 1), raising=False)
    monkeypatch.setattr(gc, "_LAST_HEARD", None, raising=False)
    monkeypatch.setattr(gc, "_RESUMED", None, raising=False)
    now = datetime.utcnow()
    began = now - timedelta(minutes=10)
    call = m.ChatGroupCall(id=uuid.uuid4(), conversation_id=conv.id, started_by=olga.id, kind="video",
                           state=gc.ACTIVE, created_at=began)
    db.add(call)
    db.flush()
    db.add(m.ChatGroupCallParticipant(call_id=call.id, user_id=bob.id, device="tabbob", joined_at=began,
                                      seen_at=began + timedelta(minutes=5), left_at=began + timedelta(minutes=5)))
    db.add(m.ChatGroupCallParticipant(call_id=call.id, user_id=olga.id, device="tabolga", joined_at=began,
                                      seen_at=now))
    db.commit()
    assert gc.leave(db, olga, call.id, "tabolga").ended_now
    db.commit()
    old = now - timedelta(days=40)
    db.execute(text("UPDATE chat_group_calls SET created_at = :t WHERE id = :c"), {"t": old, "c": call.id})
    db.execute(text("UPDATE chat_messages SET created_at = :t WHERE conversation_id = :c"), {"t": old, "c": conv.id})
    db.commit()
    monkeypatch.setattr(cs, "retention_days", lambda: 30)
    p = retention.Pass(sessionmaker(bind=engine, expire_on_commit=False), batch_rows=100)
    gc.prune_group_calls(p)
    chat.prune_messages(p)
    assert db.execute(text("SELECT count(*) FROM chat_group_calls WHERE id = :c"), {"c": call.id}).scalar() == 0
    assert db.execute(text("SELECT count(*) FROM chat_messages WHERE conversation_id = :c"),
                      {"c": conv.id}).scalar() == 0
    (kept,) = _all(db, "held_chat_messages", conv)
    assert kept["kind"] == "system" and kept["kept_at"] is not None
    spans = cca.parts(db, case)[conv.id]
    (line,) = cca.shown(db, case, cca.read_rows(db, case, conv.id, spans, datetime.utcnow()), datetime.utcnow())
    said = line["system"]
    assert said["event"] == gc.LINE_EVENT and said["actor"] == str(olga.id) and said["actor_name"] == olga.username
    assert said["call"]["kind"] == "video" and said["call"]["people"] == 2
    assert said["call"]["started_at"] == chat._iso(began) and 595 <= said["call"]["seconds"] <= 605
    assert line["removed_at"] is not None                                # read from what the hold kept


def test_what_the_chats_retention_deletes_under_a_hold_is_kept_as_expired(engine, db, held, monkeypatch):
    """A message the chat's retention deletes in a held conversation is kept as expired, by the system, and one a
    person deletes as deleted: the record tells a policy's expiry from a person's deletion. Mutation: a retention
    that does not say why it deletes: caught."""
    from datetime import timedelta
    from app.core import chat, chat_settings as cs, retention
    olga, bob, conv, _case_ = held
    old = _say(db, conv, bob, "old words")
    gone = _say(db, conv, olga, "taken back")
    db.execute(text("UPDATE chat_messages SET created_at = :t WHERE id = :m"),
               {"t": datetime.utcnow() - timedelta(days=40), "m": old.id})
    db.commit()
    db.execute(text("DELETE FROM chat_messages WHERE id = :m"), {"m": gone.id})
    db.commit()
    monkeypatch.setattr(cs, "retention_days", lambda: 30)
    chat.prune_messages(retention.Pass(sessionmaker(bind=engine, expire_on_commit=False), batch_rows=100))
    assert db.execute(text("SELECT count(*) FROM chat_messages WHERE id = :m"), {"m": old.id}).scalar() == 0
    kept = {r["id"]: (r["kept_reason"], r["kept_by"]) for r in _all(db, "held_chat_messages", conv)}
    assert kept == {old.id: ("expired", "system"), gone.id: ("deleted", None)}, kept


def _parts(db, case, conv):
    return sorted((r.from_seq, r.to_seq) for r in db.query(m.ComplianceCaseChat).filter_by(
        case_id=case.id, conversation_id=conv.id).populate_existing())


def test_the_case_follows_the_person_into_conversations_and_out_of_them(db, held):
    olga, bob, _conv, case = held
    later = _talk(db, bob)
    before = _say(db, later, bob, "before her").seq
    db.add(m.ChatMember(conversation_id=later.id, user_id=olga.id, joined_seq=before))
    db.commit()
    assert _parts(db, case, later) == [(before, None)]
    last = _say(db, later, bob, "with her").seq
    db.query(m.ChatMember).filter_by(conversation_id=later.id, user_id=olga.id).delete()
    db.commit()
    assert _parts(db, case, later) == [(before, last)]
    after = _say(db, later, bob, "without her").seq
    db.add(m.ChatMember(conversation_id=later.id, user_id=olga.id, joined_seq=after))
    db.commit()
    assert _parts(db, case, later) == [(before, last), (after, None)]
    end = _say(db, later, bob, "with her again").seq
    db.query(m.ChatMember).filter_by(conversation_id=later.id, user_id=olga.id).delete()
    db.commit()
    assert _parts(db, case, later) == [(before, last), (after, end)], "her first time there keeps its own end"
    # A case that asked for no hold follows her as long as its access is open.
    reading = _case(db, (kc.PERSON_CHATS, olga.id), hold=False)
    assert _parts(db, reading, _talk(db, olga)) == [(0, None)]
    # Bob's own conversations are nobody's business here, nor are hers once the case is closed and its hold released.
    assert _parts(db, case, _talk(db, bob)) == []
    db.execute(text("UPDATE compliance_cases SET status = 'closed' WHERE id = :c"), {"c": case.id})
    db.commit()
    assert _parts(db, case, _talk(db, olga)) != [], "its hold still stands"
    db.execute(text("UPDATE legal_hold_vaults SET released_at = now() WHERE case_id = :c"), {"c": case.id})
    db.commit()
    assert _parts(db, case, _talk(db, olga)) == []


def test_the_case_follows_the_person_while_compliance_access_is_off(db):
    """A case is shown as suspended then, but stays active in the database, which is what the triggers read: when access
    is on again, nothing the person joined or left meanwhile is missing."""
    olga, bob = _person(db, "olga"), _person(db, "bob")
    case = _case(db, (kc.PERSON_CHATS, olga.id), hold=False)
    for off in ({"access_enabled": False, "auditor_live": True}, {"access_enabled": True, "auditor_live": False}):
        assert case_rules.effective_status(case.status, **off) == case_rules.SUSPENDED
    joined = _talk(db, olga, bob)
    assert _parts(db, case, joined) == [(0, None)]
    last = _say(db, joined, bob, "with her").seq
    db.query(m.ChatMember).filter_by(conversation_id=joined.id, user_id=olga.id).delete()
    db.commit()
    assert _parts(db, case, joined) == [(0, last)]


def test_a_new_channel_of_a_covered_room_is_covered_from_its_start(db):
    ada = _person(db, "ada")
    rooms = [m.Room(id=uuid.uuid4(), enc_name="x", created_by=ada.id) for _ in range(2)]
    db.add_all(rooms)
    db.commit()
    case = _case(db, (kc.ROOM_CHATS, rooms[0].id))
    mine, other = (_talk(db, ada, room_id=r.id) for r in rooms)
    assert _parts(db, case, mine) == [(0, None)] and _parts(db, case, other) == []
    assert db.query(m.ComplianceCaseChat).filter_by(conversation_id=mine.id).one().through == "room"


def test_a_message_deleted_while_the_hold_is_being_placed_waits_for_it_and_is_kept(engine, db):
    olga, bob = _person(db, "olga"), _person(db, "bob")
    conv = _talk(db, olga, bob)
    mid, cid = _say(db, conv, bob, "quick").id, conv.id
    case = _case(db, (kc.PERSON_CHATS, olga.id), hold=False, status="pending")
    # The approval: the conversation's row locked, the cover and the hold written, not yet committed.
    db.execute(text("SELECT 1 FROM chat_conversations WHERE id = :c FOR UPDATE"), {"c": cid})
    db.add(m.ComplianceCaseChat(case_id=case.id, conversation_id=cid, through_id=olga.id, from_seq=0,
                                through="person"))
    db.add(m.LegalHoldVault(case_id=case.id, vault_id=uuid.uuid4(), placed_by_username="a", placed_at=NOW))
    db.flush()
    done = []

    def delete():
        with engine.begin() as c:
            c.execute(text("DELETE FROM chat_messages WHERE id = :m"), {"m": mid})
        done.append(True)
    t = threading.Thread(target=delete)
    t.start()
    time.sleep(1)
    assert not done, "the deletion did not wait for the approval"
    db.commit()
    t.join(20)
    assert done and [r["id"] for r in _all(db, "held_chat_messages", conv)] == [mid]


def test_an_approval_locks_the_conversations_it_is_about_to_cover(engine, db):
    from app.core import case_chats
    olga, bob, carl = (_person(db, n) for n in ("olga", "bob", "carl"))
    hers, his = _talk(db, olga, bob), _talk(db, bob, carl)
    case = _case(db, (kc.PERSON_CHATS, olga.id), hold=False, status="pending")
    case_chats.lock(db, case)

    def free(conv):
        with engine.begin() as c:
            return c.execute(text("SELECT 1 FROM chat_conversations WHERE id = :c FOR NO KEY UPDATE SKIP LOCKED"),
                             {"c": conv.id}).first() is not None
    assert not free(hers) and free(his)


def test_a_person_back_where_they_were_is_covered_again(db, held):
    """Back in a conversation from the very place they joined it before (a channel their role puts them in is theirs
    from its start each time): the part that ended when they left goes on."""
    olga, bob, conv, case = held
    last = _say(db, conv, bob, "with her").seq
    for _ in range(2):
        db.query(m.ChatMember).filter_by(conversation_id=conv.id, user_id=olga.id).delete()
        db.commit()
        assert _parts(db, case, conv) == [(0, last)]
        db.add(m.ChatMember(conversation_id=conv.id, user_id=olga.id, joined_seq=0))
        db.commit()
        assert _parts(db, case, conv) == [(0, None)]


def _aside(engine, work):
    """``work(connection)`` in a transaction of its own on another thread: ({"done": ...}, the thread)."""
    said = {}

    def run():
        try:
            with engine.begin() as c:
                work(c)
            said["done"] = True
        except Exception as exc:  # noqa: BLE001 -- the test reads it
            said["failed"] = repr(exc)
    t = threading.Thread(target=run)
    t.start()
    return said, t


JOIN = ("INSERT INTO chat_members (conversation_id, user_id, place, joined_seq, joined_at, last_read_seq) "
        "SELECT conversation_id, :u, place, 0, joined_at, 0 FROM chat_members WHERE conversation_id = :c LIMIT 1")
LEAVE = "DELETE FROM chat_members WHERE conversation_id = :c AND user_id = :u"


@pytest.mark.parametrize("hold", [True, False])
def test_a_join_that_began_before_an_approval_is_waited_for_and_covered(engine, db, hold):
    from app.core import case_chats
    olga, bob = _person(db, "olga"), _person(db, "bob")
    conv = _talk(db, bob)
    case = _case(db, (kc.PERSON_CHATS, olga.id), hold=False, status="pending")
    began, go = threading.Event(), threading.Event()

    def join(c):
        c.execute(text(JOIN), {"u": olga.id, "c": conv.id})
        began.set()
        go.wait(20)
    said, t = _aside(engine, join)
    assert began.wait(20)
    threading.Timer(1.0, go.set).start()
    case_chats.lock(db, case, conversations=hold)
    t.join(20)
    case_chats.cover(db, case)
    db.commit()
    assert said == {"done": True} and _parts(db, case, conv) == [(0, None)]


@pytest.mark.parametrize("hold", [True, False])
def test_a_join_or_a_leave_during_an_approval_waits_and_follows_it(engine, db, hold):
    from app.core import case_chats
    olga, bob = _person(db, "olga"), _person(db, "bob")
    hers, his = _talk(db, olga, bob), _talk(db, bob)
    last = _say(db, hers, bob, "hello").seq
    case = _case(db, (kc.PERSON_CHATS, olga.id), hold=False, status="pending")
    case_chats.lock(db, case, conversations=hold)
    case_chats.cover(db, case)
    case.status = "active"
    db.flush()
    joined, t1 = _aside(engine, lambda c: c.execute(text(JOIN), {"u": olga.id, "c": his.id}))
    left, t2 = _aside(engine, lambda c: c.execute(text(LEAVE), {"u": olga.id, "c": hers.id}))
    time.sleep(1)
    assert not joined and not left, "they did not wait for the approval"
    db.commit()
    t1.join(20), t2.join(20)
    assert joined == left == {"done": True}
    assert _parts(db, case, his) == [(0, None)] and _parts(db, case, hers) == [(0, last)]


def test_a_new_channel_during_an_approval_waits_and_follows_it(engine, db):
    from app.core import case_chats
    olga = _person(db, "olga")
    room = m.Room(id=uuid.uuid4(), enc_name="x", created_by=olga.id)
    db.add(room)
    db.commit()
    case = _case(db, (kc.ROOM_CHATS, room.id), hold=False, status="pending")
    case_chats.lock(db, case)
    case.status = "active"
    db.flush()
    conv = uuid.uuid4()
    said, t = _aside(engine, lambda c: c.execute(text(
        "INSERT INTO chat_conversations (id, kind, enc_title, created_at, room_id, last_seq) "
        "VALUES (:c, 'group', 'x', now(), :r, 0)"), {"c": conv, "r": room.id}))
    time.sleep(1)
    assert not said
    db.commit()
    t.join(20)
    assert said == {"done": True}
    assert [r.conversation_id for r in db.query(m.ComplianceCaseChat).filter_by(case_id=case.id)] == [conv]


def test_an_approval_gives_way_to_a_deletion_that_goes_through_the_same_conversations(engine, db):
    """A clean-up that deletes in one conversation, then in another the approval has locked already: the approval lets
    go and asks again, so the database ends neither (a deadlock)."""
    from app.core import case_chats
    olga, bob = _person(db, "olga"), _person(db, "bob")
    first, second = sorted((_talk(db, olga, bob), _talk(db, olga, bob)), key=lambda c: c.id)
    mine = {c.id: _say(db, c, bob, "old").id for c in (first, second)}
    case = _case(db, (kc.PERSON_CHATS, olga.id), hold=False, status="pending")
    began = threading.Event()

    def clean_up(c):
        c.execute(text("DELETE FROM chat_messages WHERE id = :m"), {"m": mine[second.id]})
        began.set()
        time.sleep(0.2)                                  # the approval holds the first one now, and wants this one
        c.execute(text("DELETE FROM chat_messages WHERE id = :m"), {"m": mine[first.id]})
    said, t = _aside(engine, clean_up)
    assert began.wait(20)
    case_chats.lock(db, case)
    t.join(20)
    assert said == {"done": True}
    case_chats.cover(db, case)
    db.commit()
    assert _parts(db, case, first) == _parts(db, case, second) == [(0, None)]


def test_an_approval_that_cannot_have_the_conversations_says_so_and_holds_nothing_of_them(engine, db, monkeypatch):
    from app.core import case_chats
    monkeypatch.setattr(case_chats, "LOCK_TRIES", 2)
    olga, bob = _person(db, "olga"), _person(db, "bob")
    conv = _talk(db, olga, bob)
    case = _case(db, (kc.PERSON_CHATS, olga.id), hold=False, status="pending")
    own = db.execute(text("SELECT current_setting('lock_timeout')")).scalar()
    with engine.begin() as other:
        other.execute(text("SELECT 1 FROM chat_conversations WHERE id = :c FOR UPDATE"), {"c": conv.id})
        with pytest.raises(case_chats.Busy):
            case_chats.lock(db, case)
        # Its transaction goes on (the refusal is recorded in it), with nothing of the chats held and its own limits.
        assert db.execute(text("SELECT current_setting('lock_timeout')")).scalar() == own
        other.execute(text(JOIN), {"u": _person(db, "carl").id, "c": conv.id})
    case_chats.lock(db, case)
    assert db.execute(text("SELECT current_setting('lock_timeout')")).scalar() == own
    db.rollback()


def test_the_chat_tables_cannot_be_emptied_while_a_hold_stands_or_kept_rows_wait(db, held):
    olga, _bob, conv, case = held
    msg = _say(db, conv, olga, "x")
    for release in (False, True):
        if release:
            db.execute(text("DELETE FROM chat_messages WHERE id = :m"), {"m": msg.id})
            db.execute(text("UPDATE legal_hold_vaults SET released_at = now()"))
            db.commit()
        for table in ("chat_messages", "chat_members", "chat_attachments", "chat_conversations"):
            with pytest.raises(DBAPIError) as refused:
                db.execute(text(f"TRUNCATE {table} CASCADE"))
            assert refused.value.orig.diag.message_hint == "dockvault-legal-hold"
            db.rollback()


@pytest.mark.parametrize("change, says", [
    ("DROP TRIGGER trg_chat_messages_keep ON chat_messages", "trg_chat_messages_keep is missing"),
    ("ALTER TABLE chat_messages DISABLE TRIGGER trg_chat_messages_keep_text", "not ENABLE ALWAYS"),
    ("ALTER TABLE chat_members ENABLE TRIGGER trg_chat_members_cover", "not ENABLE ALWAYS"),
    ("CREATE OR REPLACE FUNCTION dv_keep_chat_text() RETURNS trigger LANGUAGE plpgsql AS "
     "$$ BEGIN RETURN NEW; END $$", "dv_keep_chat_text is missing, or was not made"),
    ("ALTER TABLE chat_messages ADD COLUMN later TEXT", "held_chat_messages.later is missing"),
    ("DROP TABLE held_chat_texts CASCADE", "the table held_chat_texts is missing"),
])
def test_the_starts_check_refuses_what_is_missing_or_changed(db, change, says):
    db.execute(text(change))
    with pytest.raises(RuntimeError) as refused:
        kc.verify(db)
    assert says in str(refused.value)
    db.rollback()
    kc.verify(db)


def test_a_column_added_later_is_kept_too(db, held):
    olga, _bob, conv, _case_ = held
    msg = _say(db, conv, olga, "x")
    db.execute(text("ALTER TABLE chat_messages ADD COLUMN later TEXT"))
    kc.install(db)
    kc.verify(db)
    db.execute(text("UPDATE chat_messages SET later = 'kept' WHERE id = :m"), {"m": msg.id})
    db.execute(text("DELETE FROM chat_messages WHERE id = :m"), {"m": msg.id})
    assert db.execute(text("SELECT later FROM held_chat_messages WHERE id = :m"), {"m": msg.id}).scalar() == "kept"
    db.rollback()


def test_the_purge_waits_for_every_hold_and_its_delay_then_takes_everything_and_says_so(engine, db, held):
    olga, bob, conv, case = held
    other = _case(db, (kc.PERSON_CHATS, bob.id))
    _cover(db, other, conv, bob)
    for who in (olga, bob):
        msg = _say(db, conv, who, "words", files=(bob,))
        db.execute(text("UPDATE chat_messages SET enc_body = 'other words' WHERE id = :m"), {"m": msg.id})
    db.execute(text("DELETE FROM chat_conversations WHERE id = :c"), {"c": conv.id})
    db.commit()
    factory, counted = sessionmaker(bind=engine), []

    def purge(now):
        return kc.purge(factory, now=now, record=lambda _db, n, table: counted.append((table, n)))

    def release(which, purge_after):
        db.execute(text("UPDATE legal_hold_vaults SET released_at = :n, purge_after = :p WHERE case_id = :c"),
                   {"n": NOW, "p": purge_after, "c": which.id})
        db.commit()
    assert purge(NOW) == 0                                          # both stand
    release(case, NOW + timedelta(days=1))
    assert purge(NOW + timedelta(days=2)) == 0                      # the other case's still does
    release(other, NOW + timedelta(days=30))
    assert purge(NOW + timedelta(days=29)) == 0 and counted == []   # released, the delay not over
    assert len(_all(db, "held_chat_messages", conv)) == 2
    db.commit()
    assert purge(NOW + timedelta(days=31)) == 1
    for table in [k for _l, k in kc.KEPT] + ["held_chat_texts"]:
        assert _all(db, table, conv) == [], table
    assert dict(counted)["held_chat_messages"] == 2
    (row,) = db.query(m.AuditLog).filter_by(action="held_chat_purged").all()
    assert row.resource_id == str(conv.id) and row.details["messages"] == 2 and row.details["texts"] == 2


def test_the_purge_leaves_a_conversation_an_approval_has_locked(engine, db, held):
    olga, _bob, conv, _case_ = held
    db.execute(text("DELETE FROM chat_messages WHERE id = :m"), {"m": _say(db, conv, olga, "x").id})
    db.execute(text("UPDATE legal_hold_vaults SET released_at = :n, purge_after = :n"), {"n": NOW})
    db.commit()
    db.execute(text("SELECT 1 FROM chat_conversations WHERE id = :c FOR UPDATE"), {"c": conv.id})
    assert kc.purge(sessionmaker(bind=engine), now=datetime(2027, 6, 1)) == 0
    db.rollback()
    assert kc.purge(sessionmaker(bind=engine), now=datetime(2027, 6, 1)) == 1


def test_a_later_case_finds_what_an_earlier_hold_kept_of_a_conversation_that_is_gone(engine, db, held):
    """Deleted whole under a hold: a case approved since on olga, who was in it to its end, reads all of it, one on bob,
    who left while it was held, as far as he read, and one on dora, who had left before the hold, up to the line that
    says so. Not one whose dates it lies outside of, nor one on somebody never in it, nor once its purge is due. What
    the later cases hold is purged no more. Mutations: the time of bob's going, the dates or the purge's turn left
    aside: caught."""
    import json
    from app.core import case_chat_access as access
    from app.core import case_chats, chat
    olga, bob, conv, case = held
    dora = _person(db, "dora")

    def say(who, words, kind="text"):
        msg = m.ChatMessage(id=uuid.uuid4(), conversation_id=conv.id, sender_id=who.id, kind=kind,
                            created_at=datetime.utcnow())
        msg.enc_body = chat.seal(msg.id, words, "body")
        db.add(msg)
        db.commit()
        return int(msg.seq)

    def approved(*scopes, meanwhile=lambda: None, **dates):
        later = _case(db, *scopes)
        for name, at in dates.items():
            setattr(later, name, at)
        case_chats.lock(db, later)
        meanwhile()
        found = case_chats.cover(db, later)
        db.commit()
        parts = access.parts(db, later)
        assert found == len(parts) and set(parts) <= {conv.id}
        return [int(r.seq) for r in access.read_rows(db, later, conv.id, parts[conv.id], NOW)] if parts else None
    seqs = [say(bob, "one"), say(dora, json.dumps({"event": "left", "actor": str(dora.id), "targets": []}), "system")]
    db.execute(text("DELETE FROM chat_members WHERE user_id = :u"), {"u": bob.id})
    db.commit()
    seqs.append(say(olga, "three"))
    db.execute(text("DELETE FROM chat_conversations WHERE id = :c"), {"c": conv.id})
    due = datetime.utcnow() + timedelta(days=1)
    db.execute(text("UPDATE legal_hold_vaults SET released_at = :n, purge_after = :p WHERE case_id = :c"),
               {"n": NOW, "p": due, "c": case.id})
    db.commit()
    person, before = kc.PERSON_CHATS, datetime(2020, 1, 1)
    assert approved((person, _person(db, "eve").id)) is approved((person, olga.id), files_to=before) is None
    assert approved((person, bob.id)) == approved((person, dora.id)) == seqs[:2]
    db.execute(text("UPDATE legal_hold_vaults SET released_at = :n, purge_after = :p"), {"n": NOW, "p": due})
    db.commit()
    purged, late = [], due + timedelta(seconds=1)
    assert approved((person, olga.id), meanwhile=lambda: purged.append(
        kc.purge(sessionmaker(bind=engine), now=late))) == seqs
    assert purged == [0] and kc.purge(sessionmaker(bind=engine), now=late) == 0
    db.execute(text("UPDATE legal_hold_vaults SET released_at = :n, purge_after = :n"), {"n": before})
    db.commit()
    assert approved((person, olga.id)) is None and kc.purge(sessionmaker(bind=engine), now=late) == 1


def test_a_later_case_finds_of_the_channels_that_are_gone_those_of_its_own_rooms_alone(db):
    """Two rooms under a hold, a channel of each deleted: a case approved since on one of them has that room's channel,
    and one on somebody who was in neither has none. Mutation: whose room it is not asked: caught."""
    from app.core import case_chats
    ada = _person(db, "ada")
    rooms = [m.Room(id=uuid.uuid4(), enc_name="x", created_by=ada.id) for _ in range(2)]
    db.add_all(rooms)
    db.commit()
    _case(db, *((kc.ROOM_CHATS, room.id) for room in rooms))
    channels = [_talk(db, ada, room_id=room.id).id for room in rooms]
    for channel in channels:
        _say(db, db.get(m.ChatConversation, channel), ada, "said in it")
        db.execute(text("DELETE FROM chat_conversations WHERE id = :c"), {"c": channel})
    db.commit()

    def covered(*scope):
        later = _case(db, scope, hold=False)
        case_chats.lock(db, later)
        case_chats.cover(db, later)
        db.commit()
        return {(r.conversation_id, r.through) for r in db.query(m.ComplianceCaseChat).filter_by(case_id=later.id)}
    assert covered(kc.ROOM_CHATS, rooms[0].id) == {(channels[0], "room")}
    assert covered(kc.PERSON_CHATS, _person(db, "eve").id) == set()
