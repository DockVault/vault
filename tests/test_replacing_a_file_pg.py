"""What a write may replace, on a real PostgreSQL in a throwaway container (docker).

The vault has no older versions, so a file that is replaced is gone for good. A write says which files it may replace
(``replaces``: their ids, or "none"); when another one has the name, nothing is stored, nothing is removed, and the
answer says what stands there. It is decided under the vault's row, so a file a colleague stores, renames or moves there
in the last moment is seen too. An upload that is refused this way keeps everything it was sent, and can be finished
under another name. A write that says nothing replaces whatever has the name, as before.

The finish, its storage and its stand-ins are those of test_chunked_finish_cancelled_pg.py.
"""
import contextlib
import json
import secrets
import time
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import psycopg2
import pytest
from sqlalchemy import event, text

from _async_run import run_coroutine
from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chunked_finish_cancelled_pg import MIB, REQUEST, _admit, _state, signed_in  # noqa: E402,F401
from test_deleting_an_account_in_a_case_pg import _person, pg_url  # noqa: E402,F401
from test_upload_link_finish_pg import _session, _staging, world  # noqa: E402,F401
from app.api import api_server as api  # noqa: E402
from app.core import models as m  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.core.security import encrypt_object_field, name_blind_index  # noqa: E402
from app.core.upload_chunk_crypto import seal_stream_to_file  # noqa: E402
from app.services import vault_service as vs  # noqa: E402
from app.sftp import sftp_server as sftp  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


def _open(w, name="plan.txt", data=b"the new one", vault=None, **row):
    """An upload of ``data``, opened as ``name`` into the vault, with its one chunk staged. Its session id."""
    vault = vault or w.vault
    sid, now = uuid.uuid4(), datetime.utcnow()
    held = dict(enc_name=encrypt_object_field(vault, sid, name, "name"), name_bi=name_blind_index(vault, name),
                user_id=w.owner, total_chunks=1)
    held.update(row)
    db = _session(w)
    try:
        db.add(m.ChunkedUploadSession(
            id=sid, vault_id=vault, total_size=len(data), chunks_received=1,
            bytes_received=len(data), created_at=now, last_chunk_at=now, expires_at=now + timedelta(hours=1),
            status="active", **held))
        db.commit()
    finally:
        db.close()
    staged = _staging(w, sid)
    staged.mkdir(parents=True)

    async def body():
        yield data
    run_coroutine(seal_stream_to_file(body(), staged / "chunk_000000", len(data), sid, 0))
    return sid


def _finish(w, sid, vault=None, who=None, **said):
    """Finish it, saying ``said`` in the request's body: the answer, or the refusal."""
    async def body():
        return json.loads(json.dumps(said))
    request = SimpleNamespace(**{**vars(REQUEST), "json": body})
    db = _session(w)
    try:
        return run_coroutine(api._complete_chunked_upload(
            vault or w.vault, sid, request, db.get(m.User, who or w.owner), db, None, None, _admit,
            []))
    except api.HTTPException as refused:
        return refused
    finally:
        db.close()


def _stored(w, name="plan.txt", data=b"the old one", **said):
    return _finish(w, _open(w, name, data), **said)["id"]


def _files(w, vault=None):
    """{id: (name, content)} of the vault, each read as a download reads it."""
    db = _session(w)
    try:
        service, me = vs.VaultService(db, PermissionService(db)), db.get(m.User, w.owner)
        return {str(f.id): (f.original_name, service.download_file(f.id, me)[0])
                for f in db.query(m.File).filter(m.File.vault_id == (vault or w.vault)).all()}
    finally:
        db.close()


def _rename(w, file_id, name):
    db = _session(w)
    try:
        vs.VaultService(db, PermissionService(db)).rename_file(uuid.UUID(file_id), name, db.get(m.User, w.owner))
    finally:
        db.close()


def _move(w, file_id, folder_id):
    db = _session(w)
    try:
        vs.VaultService(db, PermissionService(db)).move_file(
            uuid.UUID(file_id), db.get(m.User, w.owner), w.vault, folder_id)
    finally:
        db.close()


def _nothing_lost(w, sid, refused, *standing):
    """Refused as taken by ``standing``; the upload and its bytes are still there, and no stray file."""
    assert refused.status_code == 409 and refused.more["reason"] == "name_taken", refused
    assert refused.more["can_replace"] and [f["id"] for f in refused.more["standing"]] == list(standing)
    after = _state(w)
    assert after.sessions[sid] == "active" and after.blobs == after.paths
    assert (_staging(w, sid) / "chunk_000000").exists()


def test_a_name_that_is_taken_is_not_replaced_unasked(signed_in):
    w = signed_in
    old = _stored(w)
    sid = _open(w)
    refused = _finish(w, sid, replaces="none")
    _nothing_lost(w, sid, refused, old)
    there = refused.more["standing"][0]
    with w.engine.connect() as c:
        ada = c.execute(text("SELECT username FROM users WHERE id = :i"), {"i": w.owner}).scalar()
    assert (there["size"], there["modified_by_name"]) == (len(b"the old one"), ada) and there["modified"]
    assert _files(w) == {old: ("plan.txt", b"the old one")}
    # Asked again, told to replace what stands there: the bytes that were sent are enough.
    new = _finish(w, sid, replaces=[old])["id"]
    assert _files(w) == {new: ("plan.txt", b"the new one")}


def test_a_free_name_is_taken_whatever_was_said(signed_in):
    w = signed_in
    gone = str(uuid.uuid4())
    for number, said in enumerate(({"replaces": "none"}, {"replaces": []}, {"replaces": gone}, {"replaces": [gone]}, {})):
        assert _stored(w, f"{number}.txt", **said)
    assert len(_files(w)) == 5


def test_the_file_it_was_told_to_replace_was_put_aside_meanwhile(signed_in):
    """A colleague renamed it, to keep it: it stays."""
    w = signed_in
    old = _stored(w)
    sid = _open(w)
    _rename(w, old, "plan of last year.txt")
    new = _finish(w, sid, replaces=[old])["id"]
    assert _files(w) == {old: ("plan of last year.txt", b"the old one"), new: ("plan.txt", b"the new one")}


def test_another_file_has_the_name_than_the_one_it_was_told_to_replace(signed_in):
    w = signed_in
    old = _stored(w)
    sid = _open(w)
    _rename(w, old, "plan of last year.txt")
    other = _stored(w, data=b"a colleague's")
    _nothing_lost(w, sid, _finish(w, sid, replaces=[old]), other)
    assert _files(w) == {old: ("plan of last year.txt", b"the old one"), other: ("plan.txt", b"a colleague's")}


def _once(monkeypatch, method, before):
    """``before`` runs once, as ``method`` of the service is reached."""
    original, left = getattr(vs.VaultService, method), [before]

    def reached(service, *args, **kwargs):
        if left:
            left.pop()()
        return original(service, *args, **kwargs)
    monkeypatch.setattr(vs.VaultService, method, reached)


def test_a_file_stored_while_the_new_one_was_written_is_seen(signed_in, monkeypatch):
    """After the first look, before the vault's row is locked."""
    w, there = signed_in, []
    sid = _open(w)
    _once(monkeypatch, "finalize_streaming_upload", lambda: there.append(_stored(w, data=b"a colleague's")))
    _nothing_lost(w, sid, _finish(w, sid, replaces="none"), *there)
    assert _files(w) == {there[0]: ("plan.txt", b"a colleague's")}


def test_a_file_moved_here_in_the_last_moment_is_seen(signed_in, monkeypatch):
    """A move does not wait for the vault's row: this one comes after the look under the lock and before the old files
    are deleted. It is not deleted with them, and the database's rule for names refuses the new one. Mutation: whatever
    has the name deleted there: caught (the colleague's file gone)."""
    w = signed_in
    aside = _stored(w, data=b"a colleague's")
    with w.engine.begin() as c:
        folder = uuid.uuid4()
        c.execute(m.Folder.__table__.insert().values(id=folder, vault_id=w.vault, name="f"))
    _move(w, aside, folder)
    sid = _open(w)
    _once(monkeypatch, "_stage_same_name_replacement", lambda: _move(w, aside, None))
    _nothing_lost(w, sid, _finish(w, sid, replaces="none"), aside)
    assert _files(w) == {aside: ("plan.txt", b"a colleague's")}


def test_a_file_that_has_expired_is_in_nobodys_way(signed_in):
    """It is gone for everybody already, whether or not its row was swept yet."""
    w = signed_in
    old = _stored(w)
    with w.engine.begin() as c:
        c.execute(text("UPDATE files SET expires_at = now() - interval '1 day' WHERE id = :i"), {"i": old})
    new = _finish(w, _open(w), replaces="none")["id"]
    assert _files(w) == {new: ("plan.txt", b"the new one")}


def test_a_finish_that_says_nothing_replaces_as_before(signed_in):
    w = signed_in
    _stored(w)
    new = _finish(w, _open(w))["id"]
    assert _files(w) == {new: ("plan.txt", b"the new one")}


@pytest.mark.parametrize("said", ["", "all", ["none", "all"], [1], {"id": 1}, 7, ["none"] * 65])
def test_what_cannot_be_read_is_refused_and_replaces_nothing(signed_in, said):
    w = signed_in
    old = _stored(w)
    refused = _finish(w, _open(w), replaces=said)
    assert refused.status_code == 400 and _files(w) == {old: ("plan.txt", b"the old one")}


def test_kept_under_another_name_without_sending_it_again(signed_in):
    w = signed_in
    old = _stored(w)
    second = _stored(w, "plan - 1.txt", b"a colleague's")
    sid = _open(w)
    _nothing_lost(w, sid, _finish(w, sid, replaces="none"), old)
    # The free name the page offered is taken by now as well.
    _nothing_lost(w, sid, _finish(w, sid, replaces="none", new_name={"file_name": "plan - 1.txt"}), second)
    db = _session(w)
    try:        # An upload is gone on with by its name, so it is found under the new one.
        assert db.get(m.ChunkedUploadSession, sid).name_bi == name_blind_index(w.vault, "plan - 1.txt")
    finally:
        db.close()
    new = _finish(w, sid, replaces="none", new_name={"file_name": "plan\t - 2.txt"})
    assert new["name"] == "plan - 2.txt"
    assert _files(w) == {old: ("plan.txt", b"the old one"), second: ("plan - 1.txt", b"a colleague's"),
                         new["id"]: ("plan - 2.txt", b"the new one")}


@pytest.mark.parametrize("named", [
    {}, {"file_name": ""}, {"file_name": "x" * 300}, "plan.txt", {"file_name": 5}, {"file_name": ".."},
    {"file_name": "a/b.txt"}])
def test_a_new_name_is_held_to_the_rules_of_the_first(signed_in, named):
    w = signed_in
    sid = _open(w)
    assert _finish(w, sid, replaces="none", new_name=named).status_code == 400
    assert _finish(w, sid, replaces="none")["name"] == "plan.txt"


def test_a_new_name_of_a_type_that_is_not_allowed_is_refused(signed_in, monkeypatch):
    w = signed_in
    sid = _open(w)
    monkeypatch.setattr(api, "_upload_policy", lambda db: ({".txt"}, 16 * MIB))
    assert _finish(w, sid, new_name={"file_name": "plan.exe"}).status_code == 400
    assert _files(w) == {}


@pytest.mark.parametrize("how", ["no room", "the connection breaks", "the process is killed"])
def test_a_finish_that_fails_leaves_the_file_it_was_to_replace(signed_in, monkeypatch, how):
    w = signed_in
    old = _stored(w)
    sid = _open(w, data=b"n" * MIB)
    if how == "no room":
        with w.engine.begin() as c:
            c.execute(text("UPDATE vaults SET size_limit = 1000 WHERE id = :i"), {"i": w.vault})
        assert _finish(w, sid, replaces=[old]).status_code == 413
    else:
        # As the new row is about to be committed, the old one deleted in the same transaction.
        def cut(session):
            if any(isinstance(row, m.File) for row in session.new):
                if how == "the process is killed":
                    raise KeyboardInterrupt
                with w.engine.begin() as c:
                    c.execute(text("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid <> "
                                   "pg_backend_pid() AND datname = current_database() AND state LIKE 'idle in%'"))
        event.listen(vs.Session, "before_commit", cut)
        try:
            if how == "the process is killed":
                with pytest.raises(KeyboardInterrupt):
                    _finish(w, sid, replaces=[old])
            else:
                assert _finish(w, sid, replaces=[old]).status_code == 500
        finally:
            event.remove(vs.Session, "before_commit", cut)
    assert _files(w) == {old: ("plan.txt", b"the old one")}


def test_whoever_may_not_see_the_files_is_told_only_that_the_name_is_taken(signed_in, monkeypatch):
    w = signed_in
    _stored(w)
    db = _session(w)
    try:
        user, vault = db.get(m.User, w.owner), db.get(m.Vault, w.vault)
        standing = [row[0] for row in db.query(m.File.id).filter(m.File.vault_id == w.vault)]
        assert len(api._name_taken(db, user, vault, standing).more["standing"]) == 1
        user._is_temp_session, user._temp_vault_mode = True, "selected"
        user._temp_scope, user._temp_vault_caps = {"caps": []}, {str(w.vault): ["file.upload"]}
        told = api._name_taken(db, user, vault, standing).more
        assert told == {"reason": "name_taken", "can_replace": False, "standing": []}
        # Nor does naming a file it may not see help it, or one of another vault.
        assert api._of_the_files_seen(db, user, w.vault, frozenset(standing)) == frozenset()
        assert api._of_the_files_seen(db, user, w.vault, None) is None
        user._temp_vault_caps[str(w.vault)].append("vault.see_files")
        assert api._of_the_files_seen(db, user, w.vault, frozenset(standing)) == frozenset(standing)
        assert api._of_the_files_seen(db, user, uuid.uuid4(), frozenset(standing)) == frozenset()
    finally:
        db.close()


def test_a_zero_knowledge_name_is_found_under_every_index_it_may_have(signed_in):
    """A file sealed before the vault's key changed has its name under the old index."""
    w = signed_in
    with w.engine.begin() as c:
        c.execute(text("UPDATE vaults SET type = 'zero_knowledge' WHERE id = :i"), {"i": w.vault})
        old = uuid.uuid4()
        c.execute(text("INSERT INTO files (id, vault_id, size_bytes, storage_path, name_bi, enc_name, is_encrypted, "
                       "created_at, updated_at) VALUES (:i, :v, 3, 'x/files/y', 'an old index', 'sealed', true, "
                       "now(), now())"), {"i": old, "v": w.vault})
    db = _session(w)
    try:
        service, vault = vs.VaultService(db, PermissionService(db)), db.get(m.Vault, w.vault)

        def look(may, *candidates):
            return service.files_in_the_way(vault, w.vault, None, may, name_bi="new", name_bi_candidates=candidates)
        assert look(frozenset()) == [] and look(frozenset(), "new", "an old index") == [old]
        assert look(frozenset([old]), "new", "an old index") == []
        # Two of one name, sealed under different keys: whoever names one is told of both, or never gets past them.
        both = uuid.uuid4()
        db.execute(text("INSERT INTO files (id, vault_id, size_bytes, storage_path, name_bi, enc_name, is_encrypted, "
                        "created_at, updated_at) VALUES (:i, :v, 3, 'x/files/z', 'new', 'sealed', true, now(), null)"),
                   {"i": both, "v": w.vault})
        assert set(look(frozenset([old]), "new", "an old index")) == {old, both}
        assert look(frozenset([old, both]), "new", "an old index") == []
        told = api._name_taken(db, db.get(m.User, w.owner), vault, [old, both]).more["standing"]
        assert {f["id"]: bool(f["modified"]) for f in told} == {str(old): True, str(both): False}
    finally:
        db.close()


def test_a_zero_knowledge_file_without_an_index_goes_when_it_is_named(signed_in):
    """Sealed before names had one: it was not found by its name, and two files of one name stood side by side. One
    that has an index and another name was renamed after the person was asked, and stays."""
    w = signed_in
    rows = {uuid.uuid4(): bi for bi in (None, None, "renamed aside")}
    named, not_named, aside = rows
    with w.engine.begin() as c:
        c.execute(text("UPDATE vaults SET type = 'zero_knowledge', total_size_bytes = 9, file_count = 3 "
                       "WHERE id = :i"), {"i": w.vault})
        for fid, bi in rows.items():
            c.execute(text("INSERT INTO files (id, vault_id, size_bytes, storage_path, name_bi, enc_name, "
                           "is_encrypted, created_at, updated_at) VALUES (:i, :v, 3, :p, :b, 'sealed', true, now(), "
                           "now())"), {"i": fid, "v": w.vault, "p": f"x/files/{fid}", "b": bi})
    db = _session(w)
    try:
        service, vault = vs.VaultService(db, PermissionService(db)), db.get(m.Vault, w.vault)

        def goes(**said):
            return service._stage_same_name_replacement(vault, w.vault, None, name_bi="new",
                                                        name_bi_candidates=["new"], **said)
        assert goes() == goes(may_replace=frozenset()) == goes(may_replace=frozenset([aside])) == []
        assert goes(may_replace=frozenset([named, aside])) == [f"x/files/{named}"]
        db.commit()
        assert {i for (i,) in db.query(m.File.id).filter(m.File.vault_id == w.vault)} == {not_named, aside}
        assert (db.get(m.Vault, w.vault).file_count, db.get(m.Vault, w.vault).total_size_bytes) == (2, 6)
    finally:
        db.close()


def _answer_lost(w, monkeypatch):
    """The next commit that stores a file goes through; its answer does not arrive, and the connection is gone."""
    stores, real, lost = set(), w.engine.dialect.do_commit, []

    def said(conn, cursor, statement, *_):
        if statement.startswith("INSERT INTO files"):
            stores.add(cursor.connection)

    def commit(connection):
        real(connection)
        raw = getattr(connection, "dbapi_connection", connection)
        if not lost and raw in stores:
            lost.append(raw)
            raw.close()
            raise psycopg2.OperationalError("server closed the connection unexpectedly")
    event.listen(w.engine, "before_cursor_execute", said)
    monkeypatch.setattr(w.engine.dialect, "do_commit", commit)
    return lost


def test_a_replacement_whose_commit_was_not_answered_leaves_the_new_file_whole(signed_in, monkeypatch):
    """The file was stored in place of the old one and the server was not told so: the old one is gone, so the new one
    must stay, and the person hears that it is stored. The old one's bytes go too, at once."""
    w = signed_in
    old = _stored(w)
    sid = _open(w)
    lost = _answer_lost(w, monkeypatch)
    answer = _finish(w, sid, replaces=[old])
    assert lost, "the commit was answered"
    files = _files(w)
    assert [content for _, content in files.values()] == [b"the new one"] and old not in files, files
    assert isinstance(answer, dict) and answer["id"] in files, answer
    assert _state(w).paths == _state(w).blobs and _files(w) == files


def test_a_wait_that_ran_out_keeps_what_was_sent(signed_in, monkeypatch):
    """Another write holds the vault for longer than the finish waits: busy, and the same finish asked again stores it.
    The whole file it had written goes at once, while the vault is still held. Mutations: ended as any other failure ->
    every byte has to be sent again; the vault's row waited for before the file goes -> the wait twice, and the file
    left on the disk."""
    monkeypatch.setattr(vs, "STORAGE_TURN_WAIT_SECONDS", 2)
    w = signed_in
    old = _stored(w)
    sid = _open(w)
    event.listen(w.engine, "begin", lambda c: c.exec_driver_sql("SET LOCAL lock_timeout = '300ms'"))
    other = w.engine.connect()
    _once(monkeypatch, "finalize_streaming_upload", lambda: (other.begin(), other.execute(
        text("SELECT 1 FROM vaults WHERE id = :i FOR UPDATE"), {"i": w.vault})))
    try:
        began = time.monotonic()
        busy = _finish(w, sid, replaces=[old])
        assert time.monotonic() - began < 3.8 and _state(w).paths == _state(w).blobs
    finally:
        other.close()
    assert busy.status_code == 503 and busy.headers["Retry-After"], busy
    assert _files(w) == {old: ("plan.txt", b"the old one")} and _state(w).paths == _state(w).blobs
    assert _finish(w, sid, replaces=[old])["id"] in _files(w)
    assert [content for _, content in _files(w).values()] == [b"the new one"]


@pytest.mark.parametrize("way", ["streamed", "buffered"])
def test_over_sftp_the_right_to_replace_is_asked_again_at_the_end(signed_in, monkeypatch, tmp_path, way):
    """Bob may delete when he begins to write over the owner's file, and not any more when he ends."""
    w = signed_in
    old = _stored(w)
    with w.engine.begin() as c:
        bob = _person(c, "bob-" + secrets.token_hex(3))
        c.execute(m.vault_members.insert().values(vault_id=w.vault, user_id=bob, read_permission=True,
                                                  write_permission=True, delete_permission=True))

    @contextlib.contextmanager
    def session():
        with contextlib.closing(_session(w)) as db:
            yield db
            db.commit()
    monkeypatch.setattr(sftp, "get_db_context", session)
    his = sftp.SFTPServerInterface.__new__(sftp.SFTPServerInterface)
    his.server, his._session_over = SimpleNamespace(user_id=bob, user=None), False
    his._check_session_valid, his._audit = lambda: True, lambda *a, **k: None
    his._load_principal, his._vault_password_proven = lambda db: db.get(m.User, bob), lambda *a: True

    def writes(content, meanwhile=lambda: None):
        with session() as db:
            may = his._may_replace_files(vs.VaultService(db, PermissionService(db)), db.get(m.User, bob), w.vault)
        if way == "streamed":
            handle = SimpleNamespace(_set_status_desc=lambda said: None)
            put = sftp._StreamingUpload(handle, his, w.vault, None, "plan.txt", may, 10 * MIB, MIB)
            put.write(0, content)
            meanwhile()
            put.close()
        else:
            sent = tmp_path / "sent"
            sent.write_bytes(content)
            meanwhile()
            with contextlib.suppress(vs.DuplicateNameError):
                his._make_upload_finalizer(w.vault, None, "plan.txt", may)(str(sent))

    def taken_away():
        with w.engine.begin() as c:
            c.execute(m.vault_members.update().where(m.vault_members.c.user_id == bob).values(delete_permission=False))
    writes(b"his first")                                    # with the right it goes through: this test can say something
    [(his_first, (_, content))] = _files(w).items()
    assert his_first != old and content == b"his first"
    writes(b"his second", taken_away)
    assert _files(w) == {his_first: ("plan.txt", b"his first")} and len(_state(w).paths) == 1


def test_a_move_to_another_vault_whose_file_goes_meanwhile_is_done(signed_in, monkeypatch):
    """Deleted, or replaced by an upload of its name, once the copy was there: the answer was "not found", with the
    copy in the other vault, the file it replaced gone and nothing recorded."""
    w = signed_in
    db = _session(w)
    try:
        service, me = vs.VaultService(db, PermissionService(db)), db.get(m.User, w.owner)
        there = service.create_vault(name="there-" + secrets.token_hex(3), owner=me, description="d",
                                     vault_type="standard", size_limit=16 * MIB).id
        mine = uuid.UUID(_stored(w))
        _once(monkeypatch, "delete_file", lambda: _stored(w, data=b"the new one"))
        moved = service.move_file(mine, me, there, may_replace=frozenset(), replace_same_name=True).id
        assert _files(w, there) == {str(moved): ("plan.txt", b"the old one")}
        assert [kept for kept in _files(w).values()] == [("plan.txt", b"the new one")]
        with pytest.raises(vs.FileNotFoundError):                       # gone before it was copied
            service.move_file(mine, me, there)
    finally:
        db.close()


def test_a_move_whose_file_left_the_reach_of_a_limited_credential_is_not_called_done(signed_in, monkeypatch):
    """The deletion says "not found" of that too, but the file stands: it is in both vaults, and never "moved".
    Mutation: every "not found" taken for a source that went."""
    w = signed_in
    db = _session(w)
    try:
        service, me = vs.VaultService(db, PermissionService(db)), db.get(m.User, w.owner)
        there = service.create_vault(name="there-" + secrets.token_hex(3), owner=me, description="d",
                                     vault_type="standard", size_limit=16 * MIB).id
        db.add(m.Folder(id=(seen := uuid.uuid4()), vault_id=w.vault, name="seen"))
        db.commit()
        mine = _stored(w)
        _move(w, mine, seen)
        caps = ["vault.view", "vault.see_files", "file.download", "file.upload", "file.delete"]
        me._is_temp_session, me._temp_vault_mode, me._temp_scope = True, "selected", {"v": 1}
        me._temp_vault_caps = {str(v): caps for v in (w.vault, there)}
        me._temp_vault_scope = {str(w.vault): {"files": [], "folders": [str(seen)]}}
        _once(monkeypatch, "delete_file", lambda: _move(w, mine, None))
        with pytest.raises(vs.FileNotFoundError):
            service.move_file(uuid.UUID(mine), me, there)
        assert set(_files(w)) == {mine} and len(_files(w, there)) == 1
    finally:
        db.close()


def test_a_copy_and_a_move_say_it_too(signed_in):
    w = signed_in
    db = _session(w)
    try:
        service, me = vs.VaultService(db, PermissionService(db)), db.get(m.User, w.owner)
        there = service.create_vault(name="there-" + secrets.token_hex(3), owner=me, description="d",
                                     vault_type="standard", size_limit=16 * MIB).id
        mine = uuid.UUID(_stored(w))
        first = service.copy_file(mine, me, there, may_replace=frozenset(), replace_same_name=True).id
        for act in (service.copy_file, service.move_file):
            with pytest.raises(vs.NameTakenError) as refused:
                act(mine, me, there, may_replace=frozenset(), replace_same_name=True)
            assert refused.value.standing == [first]
        assert set(_files(w, there)) == {str(first)} and set(_files(w)) == {str(mine)}
        second = service.move_file(mine, me, there, may_replace=frozenset([first]), replace_same_name=True).id
        assert set(_files(w, there)) == {str(second)} and _files(w) == {}
        # Within a vault a move replaces nothing, and says what stands there.
        folder = m.Folder(id=uuid.uuid4(), vault_id=w.vault, name="f")
        db.add(folder)
        db.commit()
        top = uuid.UUID(_stored(w))
        inside = service.copy_file(top, me, w.vault, folder.id).id
        with pytest.raises(vs.NameTakenError) as refused:
            service.move_file(top, me, w.vault, folder.id, may_replace=frozenset([inside]))
        assert refused.value.standing == [inside] and len(_files(w)) == 2
    finally:
        db.close()
