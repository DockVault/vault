"""Note title/body (and public-link snapshots) are sealed at rest and read back transparently.

Notes were stored plaintext. Now a before-flush event seals content at every write (so no write site
can miss it), a load event decrypts it back into the same attribute, and a boot backfill seals legacy
rows. These run against a throwaway Postgres so the real ORM events + a real DB exercise the whole
chain (in-memory SQLite would not reproduce the flush/load event timing the same way).
"""
from __future__ import annotations

import base64
import os
import secrets
import shutil
import socket
import subprocess
import time

import pytest

pytestmark = pytest.mark.unit


@pytest.fixture(scope="module", autouse=True)
def _runtime_secrets():
    """Configure a throwaway ENCRYPTION_KEY so the at-rest crypto can derive keys. The first crypto
    call latches initialize_runtime() from the environment; restore it on teardown."""
    previous = {k: os.environ.get(k) for k in ("ENCRYPTION_KEY", "DATABASE_URL", "JWT_SECRET_KEY")}
    os.environ.setdefault("ENCRYPTION_KEY", base64.urlsafe_b64encode(os.urandom(32)).decode())
    os.environ.setdefault("DATABASE_URL", "postgresql://u:p@localhost/db")
    os.environ.setdefault("JWT_SECRET_KEY", secrets.token_hex(32))
    yield
    for key, value in previous.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value
    try:
        from app.core import config as _config
        _config._runtime_initialized = False
    except Exception:                     # noqa: BLE001 - teardown must never fail the suite
        pass


# Its own name each run: two lanes on one host (or two modules here that once shared a name) never remove
# each other's database; what an earlier run left is reclaimed (tests/_throwaway_pg.py).
from _throwaway_pg import reclaim_stale  # noqa: E402
_PG_NAME = "dvhx-pg-notes-" + secrets.token_hex(4)
_PG_PW = secrets.token_hex(16)
_PG_DB = "notesdb"
_MARK = "nenc1:"


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(scope="module")
def _pg():
    if shutil.which("docker") is None:
        pytest.skip("docker not available")
    if _load_fernet_ok() is False:
        pytest.skip("cryptography not available")
    port = _free_port()
    reclaim_stale(_PG_NAME)
    up = subprocess.run(
        ["docker", "run", "-d", "--name", _PG_NAME, "-e", "POSTGRES_PASSWORD=" + _PG_PW,
         "-e", "POSTGRES_DB=" + _PG_DB, "-p", "%d:5432" % port, "postgres:15-alpine"],
        capture_output=True, text=True)
    if up.returncode != 0:
        pytest.skip("could not start throwaway postgres: %s" % up.stderr[:200])
    try:
        from sqlalchemy import create_engine, text
        from sqlalchemy.engine import URL
        from app.core.models import Base
        url = URL.create("postgresql+psycopg2", username="postgres", password=_PG_PW,
                         host="localhost", port=port, database=_PG_DB)
        engine, last = None, None
        for _ in range(45):
            try:
                cand = create_engine(url)
                with cand.connect() as c:
                    c.execute(text("SELECT 1"))
                engine = cand
                break
            except Exception as exc:
                last = exc
                time.sleep(1)
        if engine is None:
            pytest.skip("throwaway postgres never accepted a connection: %r" % last)
        Base.metadata.create_all(bind=engine)
        yield engine
        engine.dispose()
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", _PG_NAME], capture_output=True, text=True)


def _load_fernet_ok():
    try:
        import cryptography  # noqa: F401
        return True
    except Exception:
        return False


def _session(engine):
    from sqlalchemy.orm import sessionmaker
    return sessionmaker(bind=engine)()


def _a_user(session):
    from app.core.models import RoleEnum, User
    u = User(username="n_" + secrets.token_hex(3), email="n_%s@example.co" % secrets.token_hex(3),
             password_hash="x", role=RoleEnum.USER)
    session.add(u)
    session.flush()
    return u


def _raw(engine, table, field, row_id):
    from sqlalchemy import text
    with engine.connect() as c:
        return c.execute(text("SELECT %s FROM %s WHERE id=:i" % (field, table)),
                         {"i": str(row_id)}).scalar()


@pytest.mark.docker
def test_a_new_note_is_sealed_at_rest_and_reads_back_plaintext(_pg):
    from app.core.models import Note
    s = _session(_pg)
    try:
        u = _a_user(s)
        n = Note(owner_id=u.id, title="Quarterly plan", body="secret body text", adopted=True)
        s.add(n)
        s.commit()
        nid = n.id
        # RAW columns are sealed...
        assert _raw(_pg, "notes", "title", nid).startswith(_MARK)
        assert _raw(_pg, "notes", "body", nid).startswith(_MARK)
        # ...and a fresh ORM read decrypts transparently.
        s.expire_all()
        got = s.get(Note, nid)
        assert got.title == "Quarterly plan" and got.body == "secret body text"
    finally:
        s.close()


@pytest.mark.docker
def test_updating_reseals_only_the_changed_field(_pg):
    from app.core.models import Note
    s = _session(_pg)
    try:
        u = _a_user(s)
        n = Note(owner_id=u.id, title="t1", body="b1", adopted=True)
        s.add(n)
        s.commit()
        nid = n.id
        title_before = _raw(_pg, "notes", "title", nid)
        body_before = _raw(_pg, "notes", "body", nid)

        # Change only the title.
        n.title = "t2"
        s.commit()
        assert _raw(_pg, "notes", "title", nid) != title_before, "changed title re-sealed"
        assert _raw(_pg, "notes", "body", nid) == body_before, "unchanged body not re-encrypted"
        s.expire_all()
        assert s.get(Note, nid).title == "t2" and s.get(Note, nid).body == "b1"

        # An unrelated update must not touch the sealed content at all.
        title_now = _raw(_pg, "notes", "title", nid)
        n2 = s.get(Note, nid)
        n2.is_favorite = True
        s.commit()
        assert _raw(_pg, "notes", "title", nid) == title_now, "is_favorite toggle left title untouched"
    finally:
        s.close()


@pytest.mark.docker
def test_a_public_link_snapshot_is_sealed(_pg):
    from app.core.models import Note, NoteLink
    s = _session(_pg)
    try:
        u = _a_user(s)
        link = NoteLink(owner_id=u.id, token=secrets.token_hex(8), token_len=16,
                        title_snapshot="shared title", body_snapshot="shared body", secret_kind="none")
        s.add(link)
        s.commit()
        lid = link.id
        assert _raw(_pg, "note_public_links", "title_snapshot", lid).startswith(_MARK)
        assert _raw(_pg, "note_public_links", "body_snapshot", lid).startswith(_MARK)
        s.expire_all()
        got = s.get(NoteLink, lid)
        assert got.title_snapshot == "shared title" and got.body_snapshot == "shared body"
    finally:
        s.close()


def _long_notes_link(session, body):
    from datetime import datetime, timedelta
    from app.core.models import NoteLink
    now = datetime.utcnow()
    link = NoteLink(owner_id=_a_user(session).id, token=secrets.token_hex(8), token_len=16, title_snapshot="a title",
                    body_snapshot=body, secret_kind="none", created_at=now - timedelta(days=30),
                    expires_at=now + timedelta(hours=2))
    session.add(link)
    session.commit()
    lid = link.id
    session.expire_all()
    session.expunge_all()
    return lid


@pytest.mark.docker
def test_a_links_text_left_out_of_a_read_is_not_fetched_and_reads_back_when_asked_for(_pg):
    from sqlalchemy.orm import defer
    from app.core.models import NoteLink
    s = _session(_pg)
    try:
        lid = _long_notes_link(s, "the long text")
        got = s.query(NoteLink).options(defer(NoteLink.body_snapshot)).filter(NoteLink.id == lid).one()
        assert "body_snapshot" not in got.__dict__ and got.title_snapshot == "a title"
        assert got.body_snapshot == "the long text" and got.title_snapshot == "a title"
        got.use_count = 1
        s.commit()                                # neither field is written again, nor sealed twice
        s.expire_all()
        assert (got.title_snapshot, got.body_snapshot) == ("a title", "the long text")
    finally:
        s.close()


@pytest.mark.docker
def test_the_administrators_list_and_the_reminders_do_not_read_the_texts(_pg):
    """Up to a thousand links in the list, and every link that ends soon in the reminders: each could carry a text
    of a million characters that neither of them shows."""
    from types import SimpleNamespace
    from sqlalchemy import event
    from _async_run import run_coroutine
    from app.api import api_server as api
    from app.core import expiry_reminders
    from app.core.models import RoleEnum
    s = _session(_pg)
    asked = []

    def note(_conn, _cur, statement, *_rest):
        if "FROM note_public_links" in statement:
            asked.append(statement)
    event.listen(_pg, "before_cursor_execute", note)
    try:
        lid = str(_long_notes_link(s, "the long text"))
        asked.clear()
        listed = run_coroutine(api.admin_list_note_links(
            current_user=SimpleNamespace(id=None, role=RoleEnum.ADMIN), db=s, page=None))
        assert [r["title"] for r in listed["links"] if r["id"] == lid] == ["a title"]
        assert asked and not [q for q in asked if "body_snapshot" in q]
        s.expunge_all()
        asked.clear()
        assert lid in [i["id"] for i in expiry_reminders.due(s)]
        assert asked and not [q for q in asked if "body_snapshot" in q or "title_snapshot" in q]
    finally:
        event.remove(_pg, "before_cursor_execute", note)
        s.close()


@pytest.fixture
def _whole(_pg, monkeypatch):
    """(a list's answer as one JSON, the statements asked) of a route, called with the list taken as long."""
    from sqlalchemy.orm import sessionmaker
    from app.core import database, long_lists

    def ask(route, user_id, *, long, page=None):
        import json
        from types import SimpleNamespace
        from _async_run import run_coroutine
        from starlette.responses import JSONResponse
        from app.core.models import RoleEnum
        monkeypatch.setattr(database, "SessionLocal", sessionmaker(bind=_pg))
        monkeypatch.setattr(long_lists, "SHORT_BYTES", -1 if long else 10 ** 9)
        monkeypatch.setattr(long_lists, "PART_BYTES", 300)
        monkeypatch.setattr(long_lists, "_lists", long_lists.Lists())
        user = SimpleNamespace(id=user_id, role=RoleEnum.USER, _is_temp_session=False)
        kw = {"page": page} if route.__name__ != "list_note_links" else {}

        async def go():
            with _session(_pg) as db:
                got = await route(current_user=user, db=db, **kw)
                assert isinstance(got, long_lists.LongList) is long
                sent = []

                async def send(message):
                    assert not db.in_transaction() or not long, "the request's own connection is given back first"
                    sent.append(message)

                async def receive():
                    import asyncio
                    await asyncio.sleep(3600)
                await (got if long else JSONResponse(got))({"type": "http"}, receive, send)
                return b"".join(m.get("body", b"") for m in sent), len(sent)
        body, messages = run_coroutine(go())
        json.loads(body)
        return body, messages
    return ask


def _encrypted(i, at):
    """Every sixth of the notes and the one after it is encrypted in the browser, and the two after them wait for it."""
    import _sealed_notes as sn
    if i % 6 > 3:
        return {}
    return {"sealed_key": sn.key(), "sealed_text": sn.text(), "sealed_revision": 1,
            "sealed_at": at if i % 6 < 2 else None}


def _some_notes(session):
    """Somebody's notes, those sent to them, and their links; and somebody else's beside them."""
    from datetime import datetime, timedelta
    from app.core.models import Note, NoteLink
    me, other = _a_user(session), _a_user(session)
    at = datetime(2026, 1, 1)
    for owner in (me, other):
        for i in range(12):
            session.add(Note(owner_id=owner.id, title=f"\u00e9 {i}",
                             body="" if i == 3 else "\U0001f600\"\\\n\t" * (i * 9),
                             adopted=i % 2 == 0, is_favorite=i in (4, 8), sent_from_name="ann",
                             created_at=at, updated_at=at + timedelta(days=i // 3), **_encrypted(i, at)))
            session.add(NoteLink(owner_id=owner.id, token=secrets.token_hex(8), token_len=16, title_snapshot=f"t{i}",
                                 body_snapshot="x" * (i * 40), secret_kind="none", created_at=at))
    session.commit()
    return me.id


@pytest.mark.docker
@pytest.mark.parametrize("name", ["list_notes", "list_received_notes", "list_note_links"])
def test_a_long_list_is_answered_in_parts_and_to_the_letter_as_a_short_one(_pg, _whole, name, monkeypatch):
    import json
    from app.api import api_server as api
    from app.core.paging import Page
    monkeypatch.setattr(api, "_publishes_links", lambda *_a, **_k: True)
    route = getattr(api, name)
    with _session(_pg) as s:
        me = _some_notes(s)
    short, _ = _whole(route, me, long=False)
    long, messages = _whole(route, me, long=True)
    assert long == short and messages > 5, "in more than one part"
    rows = next(iter(json.loads(short).values()))
    assert len(rows) == (12 if name == "list_note_links" else 6), "their own, and only the list asked for"
    if name != "list_note_links":
        assert [n["encrypted"] for n in rows].count(True) == 2 == sum("sealed" in n for n in rows)
        for page in (Page(0, 4), Page(4, 4), Page(50, 4)):
            assert _whole(route, me, long=True, page=page)[0] == _whole(route, me, long=False, page=page)[0]


@pytest.mark.docker
def test_a_note_that_leaves_the_list_on_its_way_is_not_answered(_pg, _whole, monkeypatch):
    """Each part asks again whose the rows are and which list they are in."""
    import json
    from sqlalchemy import text
    from app.api import api_server as api
    from app.core import long_lists
    with _session(_pg) as s:
        me = _some_notes(s)
    parts_of = long_lists.parts_of

    def meanwhile(rows):
        with _pg.begin() as c:                                      # after the rows were listed, before they are read
            c.execute(text("UPDATE notes SET adopted = false WHERE id = :i"), {"i": str(rows[0][0])})
            c.execute(text("DELETE FROM notes WHERE id = :i"), {"i": str(rows[1][0])})
        gone.extend(str(r[0]) for r in rows[:2])
        return parts_of(rows)
    gone = []
    monkeypatch.setattr(long_lists, "parts_of", meanwhile)
    got = [n["id"] for n in json.loads(_whole(api.list_notes, me, long=True)[0])["notes"]]
    assert len(gone) == 2 and len(got) == 4 and not set(gone) & set(got)


@pytest.mark.docker
def test_a_note_whose_plaintext_starts_with_the_marker_is_still_sealed(_pg):
    from app.core.models import Note
    s = _session(_pg)
    try:
        u = _a_user(s)
        n = Note(owner_id=u.id, title="nenc1:not actually sealed", body="b", adopted=True)
        s.add(n)
        s.commit()
        nid = n.id
        raw = _raw(_pg, "notes", "title", nid)
        assert raw.startswith(_MARK) and raw != "nenc1:not actually sealed", "user marker text is sealed"
        s.expire_all()
        assert s.get(Note, nid).title == "nenc1:not actually sealed"
    finally:
        s.close()


@pytest.mark.docker
def test_a_sent_note_copy_is_resealed_under_its_own_key(_pg):
    """'Send note' inserts a NEW row (title/body copied from the ORM-decrypted source). It must be
    sealed under the COPY's own id -- a different ciphertext than the source, decrypting to the same
    plaintext -- mirroring POST /notes/{id}/send's `Note(title=src.title, body=src.body)`."""
    from app.core.models import Note
    s = _session(_pg)
    try:
        sender = _a_user(s)
        recipient = _a_user(s)
        src = Note(owner_id=sender.id, title="shared secret", body="the body", adopted=True)
        s.add(src)
        s.commit()
        src_id = src.id
        s.expire_all()
        src = s.get(Note, src_id)                    # load -> event decrypts title/body to plaintext
        copy = Note(owner_id=recipient.id, title=src.title, body=src.body, adopted=False)
        s.add(copy)
        s.commit()
        copy_id = copy.id
        assert copy_id != src_id
        src_raw = _raw(_pg, "notes", "title", src_id)
        copy_raw = _raw(_pg, "notes", "title", copy_id)
        assert copy_raw.startswith(_MARK), "the sent copy is sealed at rest"
        assert copy_raw != src_raw, "sealed under the copy's OWN key (different ciphertext)"
        s.expire_all()
        assert s.get(Note, copy_id).title == "shared secret"
    finally:
        s.close()


@pytest.mark.docker
def test_a_long_title_round_trips_needing_the_text_widen(_pg):
    """A title near the old String(255) limit seals to a >255-char blob, so the column MUST be TEXT."""
    from app.core.models import Note
    s = _session(_pg)
    try:
        u = _a_user(s)
        long_title = "T" * 250
        n = Note(owner_id=u.id, title=long_title, body="b", adopted=True)
        s.add(n)
        s.commit()
        nid = n.id
        raw = _raw(_pg, "notes", "title", nid)
        assert raw.startswith(_MARK) and len(raw) > 255, "the sealed title exceeds 255 chars"
        s.expire_all()
        assert s.get(Note, nid).title == long_title
    finally:
        s.close()


@pytest.mark.docker
def test_backfill_seals_legacy_plaintext_and_is_idempotent(_pg):
    from sqlalchemy import text
    from app.core.models import Note
    from app.core.note_migrations import backfill_note_content
    s = _session(_pg)
    try:
        u = _a_user(s)
        # Insert a LEGACY plaintext note via raw SQL (bypassing the before-flush seal event).
        nid = __import__("uuid").uuid4()
        s.execute(text("INSERT INTO notes (id, owner_id, title, body, is_favorite, adopted, "
                       "created_at, updated_at) VALUES (:i,:o,:t,:b,false,true,now(),now())"),
                  {"i": str(nid), "o": str(u.id), "t": "legacy title", "b": "legacy body"})
        s.commit()
        assert _raw(_pg, "notes", "title", nid) == "legacy title", "seeded plaintext"

        sealed = backfill_note_content(s)
        s.commit()
        assert sealed >= 1
        assert _raw(_pg, "notes", "title", nid).startswith(_MARK), "backfill sealed the legacy row"
        s.expire_all()
        assert s.get(Note, nid).title == "legacy title", "still reads back as the original plaintext"

        # Idempotent: a second run seals nothing.
        assert backfill_note_content(s) == 0
    finally:
        s.close()


@pytest.mark.docker
def test_backfill_never_reseals_a_marked_value_it_cannot_decrypt(_pg, capsys):
    """A row that carries the seal marker but will not decrypt is what a genuine seal under a
    MISMATCHED ENCRYPTION_KEY looks like. The backfill must LEAVE IT UNTOUCHED -- re-sealing would
    double-encrypt it under a key nobody keeps (permanent, silent loss on one wrong-key boot). Here
    we stand in for the wrong-key case with an AAD mismatch: a token sealed and bound to a DIFFERENT
    row id, which the backfill cannot distinguish from a wrong-key seal and must treat identically."""
    import uuid
    from sqlalchemy import text
    from app.core.security import encrypt_note_field, decrypt_note_field
    from app.core.note_migrations import backfill_note_content
    s = _session(_pg)
    try:
        u = _a_user(s)
        nid = uuid.uuid4()
        other = uuid.uuid4()
        # A genuine seal, but bound (via AAD) to `other`, not to `nid`. Stored under `nid` it carries
        # the marker yet cannot be decrypted for `nid` -- exactly the wrong-key shape.
        foreign_title = encrypt_note_field(other, "bank pin 4417", "title")
        assert foreign_title.startswith(_MARK)
        s.execute(text("INSERT INTO notes (id, owner_id, title, body, is_favorite, adopted, "
                       "created_at, updated_at) VALUES (:i,:o,:t,:b,false,true,now(),now())"),
                  {"i": str(nid), "o": str(u.id), "t": foreign_title, "b": "plain body"})
        s.commit()
        assert _raw(_pg, "notes", "title", nid) == foreign_title, "seeded the undecryptable marked value"

        updated = backfill_note_content(s)
        s.commit()

        # The skip is LOUD and COUNTED: a probable key mismatch must be visible, not silent.
        warned = capsys.readouterr().out
        assert "SECURITY" in warned and "do NOT decrypt" in warned, "the boot warning fired for the skip"

        after = _raw(_pg, "notes", "title", nid)
        # The undecryptable marked title is BYTE-IDENTICAL: never re-sealed (no double-encryption).
        assert after == foreign_title, "backfill must never re-seal a marker-carrying value"
        # It is still recoverable under its true binding -- nothing was lost.
        assert decrypt_note_field(other, after, "title") == "bank pin 4417"
        # The genuinely-plaintext body on the SAME row WAS still sealed (backfill still does its job).
        assert _raw(_pg, "notes", "body", nid).startswith(_MARK)
        assert updated >= 1
        s.expire_all()
        # Idempotent + non-lossy across boots: a second run re-seals nothing (title skipped, not
        # re-encrypted each time).
        assert backfill_note_content(s) == 0
    finally:
        s.close()


def _long_notes(session, count, length, sealed):
    """``count`` notes whose texts are ``length`` characters long at rest, written past the seal event."""
    import uuid
    from sqlalchemy import text
    from app.core.security import encrypt_note_field
    owner, ids = _a_user(session), [uuid.uuid4() for _ in range(count)]
    for nid in ids:
        body = encrypt_note_field(nid, "b" * (length * 3 // 4), "body") if sealed else "b" * length
        session.execute(text("INSERT INTO notes (id, owner_id, title, body, is_favorite, adopted, "
                             "created_at, updated_at) VALUES (:i,:o,'',:b,false,true,now(),now())"),
                        {"i": str(nid), "o": str(owner.id), "b": body})
    session.commit()
    return ids


@pytest.mark.docker
@pytest.mark.parametrize("sealed", [True, False])
def test_the_start_reads_long_notes_a_few_at_a_time(_pg, sealed):
    """It runs at every start and read a thousand rows together: ninety-six long notes ended a vault of 448 MiB at each
    one. Mutations: all of them read together; those to seal kept until the end: caught."""
    import tracemalloc
    from sqlalchemy import text
    from app.core.note_migrations import backfill_note_content
    s = _session(_pg)
    try:
        ids = _long_notes(s, 40, 1024 * 1024, sealed)
        tracemalloc.start()
        try:
            changed = backfill_note_content(s)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        s.commit()
        assert changed == (0 if sealed else 40)
        assert peak < 20 * 1024 * 1024, "%d MiB of 40" % (peak // 1024 ** 2)
        assert s.execute(text("SELECT count(*) FROM notes WHERE id = ANY(:ids) AND body LIKE 'nenc1:%'"),
                         {"ids": ids}).scalar() == 40
        s.execute(text("DELETE FROM notes WHERE id = ANY(:ids)"), {"ids": ids})
        s.commit()
    finally:
        s.close()


@pytest.mark.docker
def test_every_note_is_in_one_of_the_groups_the_start_reads(_pg, monkeypatch):
    """Mutations: the last group left out; the count of rows not bounded; one that is longer than a group left out:
    caught."""
    from sqlalchemy import text
    from app.core import note_migrations as nm
    from app.core.models import Note
    s = _session(_pg)
    try:
        ids = _long_notes(s, 7, 40, False) + _long_notes(s, 5, 600, False) + _long_notes(s, 1, 5000, False)
        monkeypatch.setattr(nm, "BYTES_TOGETHER", 1300)
        monkeypatch.setattr(nm, "ROWS_TOGETHER", 5)
        groups = list(nm._a_few_at_a_time(s, Note, [Note.title, Note.body]))
        assert sorted(n for g in groups for n in g if n in ids) == sorted(ids)
        assert max(map(len, groups)) <= 5
        length = dict(s.execute(text("SELECT id, octet_length(body) + octet_length(title) FROM notes")).all())
        assert all(len(g) == 1 or sum(length[n] for n in g) <= 1300 for g in groups)
        s.execute(text("DELETE FROM notes WHERE id = ANY(:ids)"), {"ids": ids})
        s.commit()
    finally:
        s.close()


@pytest.mark.docker
@pytest.mark.parametrize("what", ["written", "read", "read as the vault starts", "a link's copy read"])
def test_a_connection_that_carried_a_long_note_is_not_kept(_pg, what):
    """PostgreSQL's client library keeps the room for it as long as the connection is open: the web server stayed 50 to
    75 MiB larger. Mutations: each of the four not said; every connection closed: caught."""
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import sessionmaker
    from app.core.database import LoopSafeQueuePool
    from app.core.models import Note, NoteLink
    from app.core.note_migrations import backfill_note_content
    engine = create_engine(_pg.url, poolclass=LoopSafeQueuePool, pool_size=1, max_overflow=0)
    opened = []
    event.listen(engine, "connect", lambda *_: opened.append(1))
    make = sessionmaker(bind=engine)
    try:
        with make() as s:
            owner = _a_user(s).id
            s.commit()
        with make() as s:
            s.add(Note(owner_id=owner, title="short", body="short"))
            s.commit()
        with make() as s:
            assert s.query(Note.id).count() and len(opened) == 1, "kept"
        with make() as s:
            note = Note(owner_id=owner, title="long", body="b" * 1024 * 1024)
            s.add(note)
            s.flush()
            nid = note.id
            s.commit()
        with make() as s:
            s.query(Note.id).count()
            assert len(opened) == 2, "opened anew after it was written"
        if what == "written":
            return
        carried = 2
        if what == "a link's copy read":
            with make() as s:
                link = NoteLink(owner_id=owner, token=secrets.token_hex(8), token_len=16, secret_kind="none",
                                body_snapshot="b" * 1024 * 1024)
                s.add(link)
                s.flush()
                lid = link.id
                s.commit()
            carried = 3
        with make() as s:
            if what == "read":
                assert len(s.get(Note, nid).body) == 1024 * 1024
            elif what == "a link's copy read":
                assert len(s.get(NoteLink, lid).body_snapshot) == 1024 * 1024
            else:
                assert backfill_note_content(s) == 0
        with make() as s:
            s.query(Note.id).count()
            assert len(opened) == carried + 1, "and after it was read"
            s.query(Note).filter(Note.id == nid).delete()
            s.commit()
    finally:
        engine.dispose()


def test_wrong_row_decrypt_raises():
    if not _load_fernet_ok():
        pytest.skip("cryptography not available")
    import uuid
    from app.core.security import encrypt_note_field, decrypt_note_field
    a, b = uuid.uuid4(), uuid.uuid4()
    token = encrypt_note_field(a, "hello", "title")
    assert decrypt_note_field(a, token, "title") == "hello"
    with pytest.raises(Exception):
        decrypt_note_field(b, token, "title")          # wrong row id (AAD/key mismatch)
    with pytest.raises(Exception):
        decrypt_note_field(a, token, "body")           # wrong field (AAD mismatch)
