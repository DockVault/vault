"""Group call requests at once, on a real PostgreSQL in a throwaway container (docker; app/core/group_calls.py).

  * two people take the last place of a call at once: one has it, the other is refused as full, and the call holds
    six people, not seven. The first takes the sixth place and holds its transaction open until the second is seen
    waiting for a row lock (the conversation's, then the call's); the second then counts the places the first
    committed and is refused. Without the locks both counted five and both took a place;
  * two people press start at once in a conversation with no call going on: one call is made and both are in it.
    The first makes the call and holds until the second is seen waiting for a row lock; the second then reads the
    call the first committed and joins it. Without the locks both read none and two calls went on at once;
  * one person, in two tabs at once, starts a call between two in a direct conversation and a group call: one goes
    through, the other is refused, in either order. The first holds the person's turn (an advisory lock) with its
    call written until the second is seen waiting for it; the second then finds the first call and is refused;
  * a tab back to a place gone silent while its person starts a call elsewhere: one call, in either order (the old
    tab's place ends, or the new call is refused). Without the turn both went through;
  * a room's channel deleted while a group call is being started in it: the deletion waits for the channel's lock the
    start holds, then sees the call it deletes with the channel, so its people can be told it ended. Read before
    that lock, the call was not there yet, went with the channel all the same, and nobody was told;
  * a post to a room's channel while the channel is being deleted: the post waits for the channel's lock the deletion
    holds, then finds the channel gone and is answered that it is no such conversation, not with a server error;
  * two people press to show their screen at once (each press is the tab's word that it is there): one shows it, the
    other is told who does. The first marks its place and holds until the second is seen waiting for a row lock; the
    second then finds the first's share and is refused. Without the locks both found none and both showed a screen;
  * the pruner ending a call everyone left, while someone holds its conversation: it passes over the call without
    waiting, and ends it at the next pass with its line. Locking the call first, it waited for the conversation to
    write the line, while a request holding the conversation could wait for the call.

Each race fails the same way if the second request is never seen waiting: it is let through to take its place, and
the counts show what it did. Run as processes of their own, as two web workers would.
tests/test_group_calls_core.py covers the rest offline.
"""
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import textwrap
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from _throwaway_pg import reclaim_stale  # noqa: E402
from _call_keyed import key_of  # noqa: E402
from app.core import call_keys, call_list  # noqa: E402
from app.core import calls  # noqa: E402
from app.core import group_calls  # noqa: E402
from app.core import models as m  # noqa: E402

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parent.parent
_PG_NAME = "dvhx-pg-gcalls-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)

# A backend waiting for a row another transaction locked (SELECT ... FOR UPDATE) waits on that transaction's id.
_ROW_WAIT ="SELECT count(*) FROM pg_locks WHERE NOT granted AND locktype IN ('transactionid', 'tuple')"
_TURN_WAIT = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = :c AND NOT granted"


@pytest.fixture(scope="module")
def pg_url():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
                         "-e", "POSTGRES_DB=gcallsdb", "-p", f"{port}:5432", "postgres:15-alpine"],
                        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    url = f"postgresql+psycopg2://postgres:{_PG_PW}@127.0.0.1:{port}/gcallsdb"
    try:
        last = None
        for _ in range(45):
            try:
                engine = create_engine(url)
                with engine.begin() as c:
                    c.execute(text("SELECT 1"))
                break
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(1)
        else:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        m.Base.metadata.create_all(engine)
        engine.dispose()
        yield url
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _person(c, name):
    uid = uuid.uuid4()
    c.execute(text("INSERT INTO users (id, username, password_hash, role, is_active, is_locked, sessions_ended, "
                   "sftp_enabled, sftp_password_auth) VALUES (:id, :name, 'x', 'USER', true, false, 0, true, true)"),
              {"id": uid, "name": name})
    return uid


def _people(c, *names):
    return [_person(c, n + "-" + secrets.token_hex(2)) for n in names]


def _group(c, owner, *others):
    """A group conversation of the Chats page with ``owner`` and ``others`` in it, as chat.create_group makes one."""
    cid = uuid.uuid4()
    c.execute(text("INSERT INTO chat_conversations (id, kind, created_by, created_at, last_seq) "
                   "VALUES (:id, 'group', :o, :now, 0)"), {"id": cid, "o": owner, "now": datetime.utcnow()})
    for i, uid in enumerate((owner,) + tuple(others)):
        c.execute(text("INSERT INTO chat_members (conversation_id, user_id, place, joined_at, joined_seq, "
                       "last_read_seq, cleared_seq) VALUES (:c, :u, :p, :now, 0, 0, 0)"),
                  {"c": cid, "u": uid, "p": "owner" if i == 0 else "member", "now": datetime.utcnow()})
    return cid


def _call_with(c, conv, started_by, people, *, silent=False):
    """A group call of this release going on in ``conv``, between the browsers, with a place for each of ``people``. Their tabs were last heard from a few
    minutes ahead, so no place is found silent (STALE_SECONDS) however slowly the processes below start; or, with
    ``silent``, longer ago than that."""
    call = uuid.uuid4()
    now = datetime.utcnow()
    seen = now - timedelta(seconds=group_calls.STALE_SECONDS + 15) if silent else now + timedelta(minutes=5)
    c.execute(text("INSERT INTO chat_group_calls (id, conversation_id, started_by, kind, state, created_at, media, "
                   "number, path) VALUES (:id, :c, :s, 'audio', 'active', :now, :v, 1, :path)"),
              {"id": call, "c": conv, "s": started_by, "now": now, "v": call_keys.VERSION, "path": call_list.MESH})
    for uid in people:
        tab = "tab-" + uid.hex[:8]
        c.execute(text("INSERT INTO chat_group_call_participants (id, call_id, user_id, device, joined_at, inside_at, "
                       "seen_at, key, key_name, key_at) VALUES (:id, :call, :u, :d, :now, :now, :seen, :k, :n, :now)"),
                  {"id": uuid.uuid4(), "call": call, "u": uid, "d": tab, "now": now, "seen": seen,
                   "k": key_of(tab), "n": call_keys.name_of(key_of(tab))})
    return call


# One step, as a route makes it: open a direct conversation; start a call between two; start a group call; join a
# group call; a tab says it is there. Given a file, a step that went through holds (its places and calls written, its locks held, nothing
# committed) until that file appears, then commits.
_RUN = textwrap.dedent('''
    import json, os, sys, time, uuid
    sys.path[:0] = [{root!r}, {tests!r}]
    from _bare_api_env import start_a_test_process
    from _call_keyed import V1, key_of
    os.environ["DATABASE_URL"] = {url!r}
    os.environ["FILE_STORAGE_PATH"] = {storage!r}
    start_a_test_process()
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.core import calls, chat, group_calls, rooms
    from app.core import chat_settings as cs
    from app.core import models as m
    from app.core import room_settings as rs
    # Calls and group calls are off until an administrator turns them on: on here, as an administrator would have.
    _value = cs.value
    cs.value = lambda key: True if key in (cs.CALLS, cs.GROUP_CALLS) else _value(key)
    # Secure rooms likewise, and whoever makes one here was given the permission to.
    _room_value = rs.value
    rs.value = lambda key: True if key == rs.ENABLED else _room_value(key)
    rooms.creation_refusal = lambda db, me: None
    # The server has been up for long: a place silent for a while is silent, not one heard of before a start.
    import datetime
    group_calls.mark_started(datetime.datetime(2000, 1, 1))
    action, me, arg, device, go = sys.argv[1], uuid.UUID(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
    def hold():
        if go == "-":
            return
        open(go + ".held", "w").close()
        deadline = time.monotonic() + 90
        while not os.path.exists(go) and time.monotonic() < deadline:
            time.sleep(0.05)
    engine = create_engine({url!r})
    db = sessionmaker(bind=engine)()
    user = db.get(m.User, me)
    try:
        if action == "open":
            conv, _ = chat.open_direct(db, user, uuid.UUID(arg))
            out = str(conv.id)
        elif action == "call":
            rung = calls.start(db, user, uuid.UUID(arg), "audio", device, V1)
            out = {{"state": rung.call.state}}
        elif action == "gstart":
            j = group_calls.start(db, user, uuid.UUID(arg), "audio", device, V1, key_of(device))
            out = {{"call": str(j.call.id), "created": j.created}}
        elif action == "alive":
            j = group_calls.alive(db, user, uuid.UUID(arg), device)
            out = {{"gone": [[str(u), d] for u, d in j.gone], "ended": j.ended_now}}
        elif action == "room":
            room = rooms.create(db, user, "Deal room")
            rooms.add_member(db, user, room.id, uuid.UUID(arg))
            conv = rooms.create_channel(db, user, room.id, "Plans", people=[arg])
            out = {{"room": str(room.id), "channel": str(conv.id)}}
        elif action == "post":
            posted = chat.post(db, user, uuid.UUID(arg), "hello")
            out = {{"posted": str(posted.message.id)}}
        elif action in ("delete", "delete-holding"):
            room_id, channel_id = arg.split(":")
            if action == "delete-holding":
                # The deletion commits inside: it holds before that commit, its locks held and its rows deleted.
                _commit = db.commit
                db.commit = lambda: (hold(), _commit())[1]
            gone = rooms.delete_channel(db, user, room_id, channel_id)
            out = {{"call": str(gone.call[0].id) if gone.call else None,
                   "told": sorted(str(u) for u in gone.call[2]) if gone.call else []}}
        elif action == "share":
            o = group_calls.alive(db, user, uuid.UUID(arg), device, screen="begin")
            out = {{"call": str(o.call.id), "refused": list(o.refused) if o.refused else None}}
        else:
            j = group_calls.join(db, user, uuid.UUID(arg), device, V1, key_of(device))
            out = {{"call": str(j.call.id), "created": j.created}}
        hold()
        db.commit()
    except chat.ChatError as exc:
        db.rollback()
        out = {{"status": exc.status, "detail": exc.detail}}
    print(json.dumps({{"out": out}}))
''')


def _spawn(url, tmp_path, action, me, arg, go="-", device=None):
    storage = tmp_path / "storage"
    storage.mkdir(exist_ok=True)
    code = _RUN.format(root=str(ROOT), tests=str(ROOT / "tests"), url=url, storage=str(storage))
    device = device or "tab-" + me.hex[:8]
    return subprocess.Popen([sys.executable, "-c", code, action, str(me), str(arg), device, go], cwd=str(ROOT),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env={**os.environ, "PYTHONUTF8": "1"})


def _out(proc):
    out, err = proc.communicate(timeout=120)
    assert proc.returncode == 0, err[-2000:]
    return json.loads(out.strip().splitlines()[-1])["out"]


def _run(url, tmp_path, action, me, arg):
    return _out(_spawn(url, tmp_path, action, me, arg))


def _until(fn, what, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = fn()
        if found:
            return found
        time.sleep(0.05)
    raise AssertionError("never: " + what)


def _waiting(url, sql, **params):
    engine = create_engine(url)
    try:
        with engine.begin() as c:
            return bool(c.execute(text(sql), params).scalar())
    finally:
        engine.dispose()


def _race(url, tmp_path, first, second, wait_sql, **params):
    """Run ``first`` until it holds, then ``second`` until it is seen waiting for a lock (``wait_sql``) or, when
    nothing makes it wait, until it too holds or ends; then let both commit, the first before the second. Returns
    (first's answer, second's answer, how the second was found: 'waiting', 'held' or 'ended')."""
    go1, go2 = tmp_path / ("go1-" + secrets.token_hex(3)), tmp_path / ("go2-" + secrets.token_hex(3))
    p1 = _spawn(url, tmp_path, *first[:3], go=str(go1), device=first[3])
    _until(lambda: Path(str(go1) + ".held").exists() or p1.poll() is not None, "the first request holds")
    assert Path(str(go1) + ".held").exists(), "the first request ended before holding: %r" % (_out(p1),)
    p2 = _spawn(url, tmp_path, *second[:3], go=str(go2), device=second[3])

    def seen():
        if _waiting(url, wait_sql, **params):
            return "waiting"
        if Path(str(go2) + ".held").exists():
            return "held"
        if p2.poll() is not None:
            return "ended"
        return None
    how = _until(seen, "the second request waits, holds or ends")
    go1.write_text("go")
    a = _out(p1)
    go2.write_text("go")
    return a, _out(p2), how


@pytest.mark.docker
def test_two_people_taking_the_last_place_at_once_one_has_it(pg_url, tmp_path):
    engine = create_engine(pg_url)
    with engine.begin() as c:
        people = _people(c, "ann", "ben", "cy", "dee", "eve", "fay", "gus")
        conv = _group(c, *people)
        call = _call_with(c, conv, people[0], people[:5])
    fay, gus = people[5], people[6]
    a, b, how = _race(pg_url, tmp_path, ("join", fay, call, "tab-fay-" + fay.hex[:6]),
                      ("join", gus, call, "tab-gus-" + gus.hex[:6]), _ROW_WAIT)
    with engine.begin() as c:
        live = c.execute(text("SELECT user_id FROM chat_group_call_participants WHERE call_id = :c "
                              "AND left_at IS NULL"), {"c": call}).scalars().all()
    engine.dispose()
    assert len(live) == group_calls.MAX_PEOPLE                           # six, not seven
    assert a == {"call": str(call), "created": False}
    assert b == {"status": 409, "detail": group_calls.FULL}
    assert fay in live and gus not in live
    assert how == "waiting"                                              # the interleaving was forced


@pytest.mark.docker
def test_two_people_showing_a_screen_at_once_one_does(pg_url, tmp_path):
    engine = create_engine(pg_url)
    with engine.begin() as c:
        ann, ben, cy = _people(c, "ann", "ben", "cy")
        conv = _group(c, ann, ben, cy)
        call = _call_with(c, conv, ann, [ann, ben, cy])
        name = c.execute(text("SELECT username FROM users WHERE id = :u"), {"u": ann}).scalar()
    a, b, how = _race(pg_url, tmp_path, ("share", ann, call, "tab-" + ann.hex[:8]),
                      ("share", ben, call, "tab-" + ben.hex[:8]), _ROW_WAIT)
    with engine.begin() as c:
        shown = c.execute(text("SELECT user_id FROM chat_group_call_participants WHERE call_id = :c "
                               "AND sharing_at IS NOT NULL"), {"c": call}).scalars().all()
    engine.dispose()
    assert shown == [ann]                                                # one screen, not two
    assert a == {"call": str(call), "refused": None}
    assert b == {"call": str(call), "refused": ["taken", group_calls.sharing_taken(name)]}
    assert how == "waiting"                                              # the interleaving was forced


@pytest.mark.docker
def test_two_people_starting_at_once_make_one_call(pg_url, tmp_path):
    engine = create_engine(pg_url)
    with engine.begin() as c:
        ann, ben, cy = _people(c, "ann", "ben", "cy")
        conv = _group(c, ann, ben, cy)
    a, b, how = _race(pg_url, tmp_path, ("gstart", ann, conv, "tab-ann-" + ann.hex[:6]),
                      ("gstart", ben, conv, "tab-ben-" + ben.hex[:6]), _ROW_WAIT)
    with engine.begin() as c:
        active = c.execute(text("SELECT id FROM chat_group_calls WHERE conversation_id = :c AND state = 'active'"),
                           {"c": conv}).scalars().all()
        rows = c.execute(text("SELECT p.user_id FROM chat_group_call_participants p JOIN chat_group_calls g "
                              "ON g.id = p.call_id WHERE g.conversation_id = :c AND p.left_at IS NULL"),
                         {"c": conv}).scalars().all()
    engine.dispose()
    assert len(active) == 1                                              # one call, not two
    assert a == {"call": str(active[0]), "created": True}
    assert b == {"call": str(active[0]), "created": False}               # the second start joined the first's call
    assert sorted(map(str, rows)) == sorted([str(ann), str(ben)])
    assert how == "waiting"


@pytest.mark.docker
@pytest.mark.parametrize("group_first", [False, True], ids=["two-person-call-first", "group-call-first"])
def test_one_person_starting_both_kinds_in_two_tabs_has_one_call(pg_url, tmp_path, group_first):
    engine = create_engine(pg_url)
    with engine.begin() as c:
        ann, ben, cy = _people(c, "ann", "ben", "cy")
        group = _group(c, ann, cy)
    direct = _run(pg_url, tmp_path, "open", ann, ben)
    two = ("call", ann, direct, "tab1-" + ann.hex[:8])
    many = ("gstart", ann, group, "tab2-" + ann.hex[:8])
    first, second = (many, two) if group_first else (two, many)
    a, b, how = _race(pg_url, tmp_path, first, second, _TURN_WAIT, c=calls.CALLER_LOCK)
    with engine.begin() as c:
        ringing = c.execute(text("SELECT count(*) FROM chat_calls WHERE caller_id = :a AND state <> 'ended'"),
                            {"a": ann}).scalar()
        places = c.execute(text("SELECT count(*) FROM chat_group_call_participants WHERE user_id = :a "
                                "AND left_at IS NULL"), {"a": ann}).scalar()
    engine.dispose()
    assert ringing + places == 1                                         # one call, never both
    if group_first:
        assert a["created"] is True and places == 1
    else:
        assert a == {"state": calls.RINGING} and ringing == 1
    assert b["status"] == 409
    assert how == "waiting"


@pytest.mark.docker
@pytest.mark.parametrize("alive_first", [False, True], ids=["new-call-first", "old-tab-first"])
def test_a_tab_back_to_a_silent_place_while_its_person_starts_another_call_leaves_one_call(pg_url, tmp_path,
                                                                                         alive_first):
    """ann's place in a call went silent; at the same moment she starts a call elsewhere from another tab and her old
    tab comes back and says it is there. Both take her turn: whichever goes second sees what the first did, and she is
    in one call, never both. The first holds her turn with its change written until the second is seen waiting."""
    engine = create_engine(pg_url)
    with engine.begin() as c:
        ann, ben = _people(c, "ann", "ben")
        here, there = _group(c, ann, ben), _group(c, ann, ben)
        old = _call_with(c, here, ann, [ann], silent=True)
    back = ("alive", ann, old, "tab-" + ann.hex[:8])
    new = ("gstart", ann, there, "tab2-" + ann.hex[:8])
    first, second = (back, new) if alive_first else (new, back)
    a, b, how = _race(pg_url, tmp_path, first, second, _TURN_WAIT, c=calls.CALLER_LOCK)
    with engine.begin() as c:
        places = c.execute(text("SELECT g.conversation_id FROM chat_group_call_participants p JOIN chat_group_calls g "
                                "ON g.id = p.call_id WHERE p.user_id = :a AND p.left_at IS NULL "
                                "AND g.state = 'active'"), {"a": ann}).scalars().all()
    engine.dispose()
    assert len(places) == 1                                              # one call, never both
    if alive_first:
        assert a == {"gone": [], "ended": False} and places == [here]
        assert b["status"] == 409                                        # in the call the old tab kept
    else:
        assert a["created"] is True and places == [there]
        assert b == {"gone": [[str(ann), "tab-" + ann.hex[:8]]], "ended": True}
    assert how == "waiting"


@pytest.mark.docker
def test_a_channel_deleted_while_a_group_call_starts_in_it_sees_the_call_it_deletes(pg_url, tmp_path):
    """bob starts a group call in a room's channel and holds, his call written and the channel's lock held; ada, the
    room's admin, deletes the channel meanwhile. The deletion takes the room's turn, waits for the channel's lock,
    and once the call is committed reads it: the call it deletes with the channel, and the people to tell it ended.
    Mutation: the call read before the channel's lock: caught (none seen, as before)."""
    engine = create_engine(pg_url)
    with engine.begin() as c:
        ada, bob = _people(c, "ada", "bob")
    made = _run(pg_url, tmp_path, "room", ada, bob)
    start = ("gstart", bob, made["channel"], "tab-bob-" + bob.hex[:6])
    delete = ("delete", ada, made["room"] + ":" + made["channel"], "tab-ada-" + ada.hex[:6])
    a, b, how = _race(pg_url, tmp_path, start, delete, _ROW_WAIT)
    with engine.begin() as c:
        left = c.execute(text("SELECT count(*) FROM chat_group_calls WHERE conversation_id = :c"),
                         {"c": made["channel"]}).scalar()
        channel = c.execute(text("SELECT count(*) FROM chat_conversations WHERE id = :c"),
                            {"c": made["channel"]}).scalar()
    engine.dispose()
    assert a["created"] is True
    assert b["call"] == a["call"]                                        # the call it deleted, seen
    assert str(bob) in b["told"] and str(ada) in b["told"]
    assert left == 0 and channel == 0                                    # gone with the channel
    assert how == "waiting"                                              # the interleaving was forced


@pytest.mark.docker
def test_a_post_to_a_channel_being_deleted_is_told_it_is_gone(pg_url, tmp_path):
    """ada, the room's admin, deletes a channel and holds, the channel's lock held and its row deleted; bob posts in
    it meanwhile. The post waits for the channel's lock, and once the deletion commits finds no channel: answered
    404, no such conversation. Mutation: the row read under the lock used as found: caught (a server error)."""
    from app.core import chat
    engine = create_engine(pg_url)
    with engine.begin() as c:
        ada, bob = _people(c, "ada", "bob")
    made = _run(pg_url, tmp_path, "room", ada, bob)
    delete = ("delete-holding", ada, made["room"] + ":" + made["channel"], "tab-ada-" + ada.hex[:6])
    post = ("post", bob, made["channel"], "tab-bob-" + bob.hex[:6])
    a, b, how = _race(pg_url, tmp_path, delete, post, _ROW_WAIT)
    with engine.begin() as c:
        written = c.execute(text("SELECT count(*) FROM chat_messages WHERE conversation_id = :c"),
                            {"c": made["channel"]}).scalar()
    engine.dispose()
    assert a["call"] is None
    assert b == {"status": 404, "detail": chat.NOT_FOUND} and written == 0
    assert how == "waiting"                                              # the interleaving was forced


@pytest.mark.docker
def test_the_pruner_passes_over_a_call_whose_conversation_someone_holds_and_ends_it_at_the_next_pass(pg_url,
                                                                                                     monkeypatch):
    """The pruner ends a call everyone left without a word and writes its line in the conversation, so it takes the
    conversation's lock before the call's, as every request does. A conversation someone holds (a post, a tab in the
    call) is passed over without waiting, and the call is ended at the next pass, with its one line. Mutation: the
    call locked first and the conversation waited for when the line is written: caught (the pass waits past its lock
    timeout)."""
    from sqlalchemy.orm import sessionmaker
    monkeypatch.setattr(group_calls, "_STARTED", datetime(2000, 1, 1), raising=False)
    monkeypatch.setattr(group_calls, "_LAST_HEARD", None, raising=False)
    monkeypatch.setattr(group_calls, "_RESUMED", None, raising=False)
    engine = create_engine(pg_url)
    old = datetime.utcnow() - timedelta(seconds=group_calls.ABANDONED_SECONDS + 60)
    with engine.begin() as c:
        ada, bob = _people(c, "ada", "bob")
        conv = _group(c, ada, bob)
        call = _call_with(c, conv, ada, [ada, bob], silent=True)
        c.execute(text("UPDATE chat_group_calls SET created_at = :t WHERE id = :c"),
                  {"t": old - timedelta(minutes=5), "c": call})
        c.execute(text("UPDATE chat_group_call_participants SET seen_at = :t WHERE call_id = :c"), {"t": old, "c": call})
    session = sessionmaker(bind=engine, expire_on_commit=False)
    holder = engine.connect()
    held = holder.begin()
    try:
        holder.execute(text("SELECT id FROM chat_conversations WHERE id = :c FOR UPDATE"), {"c": conv})
        db = session()
        try:
            db.execute(text("SET LOCAL lock_timeout = '3s'"))
            assert group_calls.abandoned(db, datetime.utcnow()) == []
            db.commit()
        finally:
            db.close()
    finally:
        held.commit()
        holder.close()
    db = session()
    try:
        db.execute(text("SET LOCAL lock_timeout = '3s'"))
        assert [c.id for c in group_calls.abandoned(db, datetime.utcnow())] == [call]
        db.commit()
    finally:
        db.close()
    with engine.begin() as c:
        assert c.execute(text("SELECT state FROM chat_group_calls WHERE id = :c"), {"c": call}).scalar() == "ended"
        assert c.execute(text("SELECT count(*) FROM chat_messages WHERE conversation_id = :c AND kind = 'system'"),
                         {"c": conv}).scalar() == 1
    engine.dispose()
