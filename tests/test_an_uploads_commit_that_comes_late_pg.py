"""An upload whose COMMIT the database carries out while the vault only sees its connection break, on a real
PostgreSQL in a throwaway container (docker; VaultService.remove_unrecorded in app/services/vault_service.py).

A relay stands between the two and cuts the vault off at the COMMIT of the file's row. "answered": the database has
carried it out, and its answer is lost. "slow": the database is still at it. "late": the database gets the COMMIT only
when the vault waits for the row its open transaction holds, or after a while when it does not wait. The vault then
asks whether a row names the file. Asked without waiting, the answer to the last two was no: the file was removed, its
row came after it, and where the upload had replaced a file, that one was gone as well.

The row is there, so the file is stored, and every way in says so: the page, an upload link, SFTP.
"""
import contextlib
import socket
import threading
import time
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from _bare_api_env import set_bare_api_env

set_bare_api_env()

from test_chunked_finish_cancelled_pg import (  # noqa: E402,F401
    _finish, _open, _session, _state, m, pg_url, signed_in, vs, world,
)
import test_upload_link_finish_pg as link_tests  # noqa: E402
from app.core.authorization import PermissionService  # noqa: E402
from app.sftp import sftp_server  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


class Relay:
    """Between the vault and the database. Once ``armed`` it cuts the vault off at the next COMMIT, and passes that on
    when ``goes_on`` returns; without one, passes it on and cuts the vault off ``after`` seconds, or at the answer."""

    def __init__(self, port, goes_on, after=None):
        self.to, self.goes_on, self.after, self.armed, self.done = port, goes_on, after, False, threading.Event()
        self.listening = socket.create_server(("127.0.0.1", 0))
        self.port = self.listening.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                vault, _ = self.listening.accept()
            except OSError:
                return
            database = socket.create_connection(("127.0.0.1", self.to))
            cut = threading.Event()
            threading.Thread(target=self._up, args=(vault, database, cut), daemon=True).start()
            threading.Thread(target=self._down, args=(vault, database, cut), daemon=True).start()

    def _up(self, vault, database, cut):
        try:
            while data := vault.recv(65536):
                if self.armed and b"COMMIT" in data:
                    self.armed = False
                    cut.set()
                    if self.goes_on is not None:
                        vault.shutdown(socket.SHUT_RDWR)
                        self.goes_on()
                database.sendall(data)
                if cut.is_set() and self.after is not None:
                    time.sleep(self.after)
                    vault.shutdown(socket.SHUT_RDWR)
                    self.done.wait(20)                  # the line to the database stays: it goes on
        except OSError:
            pass

    def _down(self, vault, database, cut):
        try:
            while data := database.recv(65536):
                if cut.is_set():                # the answer to the COMMIT: it is carried out
                    self.done.set()
                    break
                vault.sendall(data)
        except OSError:
            pass
        for end in (vault, database):
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def _behind_a_relay(w, monkeypatch, goes_on, after=None):
    """The vault's sessions go through a relay, armed as the row of a finished upload is about to be committed."""
    url = make_url(w.url)
    relay = Relay(url.port, goes_on, after)
    monkeypatch.setattr(w, "engine", create_engine(url.set(host="127.0.0.1", port=relay.port)))
    real = vs.VaultService.finalize_streaming_upload

    def finalize(self, *args, **kwargs):
        commit = self.db.commit

        def last():
            relay.armed, self.db.commit = True, commit
            commit()
        self.db.commit = last
        return real(self, *args, **kwargs)
    monkeypatch.setattr(vs.VaultService, "finalize_streaming_upload", finalize)
    return relay


def _once_it_is_waited_for(w):
    """Returns when somebody waits for a lock of the database, or after 3 s when nobody does."""
    straight = w.engine

    def goes_on():
        until = time.monotonic() + 3
        with straight.connect() as on:
            while time.monotonic() < until and not on.execute(text(
                    "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'")).scalar():
                on.rollback()
                time.sleep(0.01)
    return goes_on


@pytest.fixture(params=["answered", "slow", "late"])
def relay(request, signed_in, monkeypatch):  # noqa: F811
    straight = signed_in.engine
    if request.param == "slow":
        with straight.begin() as on:
            on.execute(text("CREATE FUNCTION takes_its_time() RETURNS trigger LANGUAGE plpgsql AS "
                            "$$ BEGIN PERFORM pg_sleep(1); RETURN NULL; END $$"))
    how = {"answered": {"goes_on": None}, "slow": {"goes_on": None, "after": 0.05},
           "late": {"goes_on": _once_it_is_waited_for(signed_in)}}[request.param]

    def put():
        if request.param == "slow":
            with straight.begin() as on:
                on.execute(text("CREATE CONSTRAINT TRIGGER slow_commit AFTER INSERT ON files DEFERRABLE "
                                "INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION takes_its_time()"))
        return _behind_a_relay(signed_in, monkeypatch, **how)
    yield SimpleNamespace(w=signed_in, straight=straight, put=put)
    signed_in.engine = straight
    if request.param == "slow":
        with straight.begin() as on:
            on.execute(text("DROP FUNCTION takes_its_time() CASCADE"))


def _afterwards(relay, between):
    assert between.done.wait(20), "the COMMIT never reached the database"
    between.listening.close()
    relay.w.engine = relay.straight
    return _state(relay.w)


def test_a_finished_upload_keeps_its_file_and_is_answered_with_it(relay):
    """Mutations: the question asked without the wait for the vault's row; no question at all."""
    sid = _open(relay.w, 1000)
    between = relay.put()
    said = _finish(relay.w, sid)
    after = _afterwards(relay, between)
    assert (after.sizes, after.sessions, after.blobs) == ([1000], {sid: "completed"}, after.paths), after
    assert said["size"] == 1000


def _replacing(w):
    """An upload that replaces the vault's one file, and what a caller of finalize does with its error: the id it was
    told is stored, or None, and the path of the new file."""
    db = _session(w)
    try:
        service = vs.VaultService(db, PermissionService(db))
        name = db.query(m.File).filter(m.File.vault_id == w.vault).one().original_name
        info, writer = service.upload_file_streaming(w.vault, name, db.get(m.User, w.owner), folder_id=None,
                                                     mime_type="a/b")
        with writer:
            writer.write_chunk(b"x" * 500)
        stored = None
        try:
            stored = service.finalize_streaming_upload(info, writer.get_total_size(), writer.get_checksum(),
                                                       replace_same_name=True)
        except Exception:  # noqa: BLE001 -- whatever the driver says of a broken connection
            service.remove_unrecorded(info)
        return stored and (stored.id, stored.original_name == name), info["storage_path"]
    finally:
        db.close()


def test_a_file_that_replaced_another_stays(relay):
    """The other one's row went in the same COMMIT, so this is the only one left."""
    _finish(relay.w, _open(relay.w, 1000))
    between = relay.put()
    told, new = _replacing(relay.w)
    after = _afterwards(relay, between)
    assert after.sizes == [500] and after.paths == {new} and new in after.blobs, after
    assert told and told[1], "stored, and told that it failed"


def test_an_upload_through_a_link_is_answered_with_its_receipt(relay):
    """It was told that the upload had already ended, and the link's owner was not told of the file."""
    w = relay.w
    link = link_tests._link(w)
    sid = link_tests._open(w, link, 1000)
    between = relay.put()
    said, receipt = link_tests._finish(w, link, sid)
    _afterwards(relay, between)
    after = link_tests._state(w, link)
    assert (said, receipt["size"]) == ("ok", 1000)
    assert (after.count, after.reserved, after.file_count, after.total) == (1, 0, 1, 1000)
    with w.engine.connect() as on:
        (path,) = on.execute(text("SELECT storage_path FROM files WHERE vault_id = :i"), {"i": link.vault}).one()
    assert (w.storage / path).exists()


@pytest.mark.parametrize("way", ["streamed", "buffered"])
def test_an_upload_over_sftp_is_recorded_as_stored(relay, monkeypatch, tmp_path, way):
    """The end of an upload cannot say to an SFTP program that it failed, so the audit log is where it is told."""
    w, told = relay.w, []

    @contextlib.contextmanager
    def session():
        db = _session(w)
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
    monkeypatch.setattr(sftp_server, "get_db_context", session)
    door = sftp_server.SFTPServerInterface.__new__(sftp_server.SFTPServerInterface)
    door.server, door._session_over = SimpleNamespace(user_id=w.owner, user=None), False
    for name, stands in {"_check_session_valid": lambda: True, "_load_principal": lambda db: db.get(m.User, w.owner),
                         "_vault_password_proven": lambda *a: True,
                         "_audit": lambda user, action, item, details, status="success": told.append(
                             (action, status, item))}.items():
        monkeypatch.setattr(door, name, stands, raising=False)
    between = relay.put()
    if way == "streamed":
        upload = sftp_server._StreamingUpload(SimpleNamespace(_set_status_desc=lambda said: None), door, w.vault, None,
                                              "plan.txt", True, 1024 ** 2, 1024 ** 2)
        upload.write(0, b"over sftp")
        upload.close()
    else:
        (tmp_path / "buffered").write_bytes(b"over sftp")
        door._make_upload_finalizer(w.vault, None, "plan.txt", True)(str(tmp_path / "buffered"))
    after = _afterwards(relay, between)
    assert after.sizes == [9] and after.blobs == after.paths, after
    with w.engine.connect() as on:
        stored = on.execute(text("SELECT id FROM files WHERE vault_id = :i"), {"i": w.vault}).scalar()
    assert told == [("file_upload", "success", str(stored))]


def test_a_file_whose_commit_nobody_can_wait_for_stays(signed_in, monkeypatch):  # noqa: F811
    """The vault's row is held for longer than a request waits: nobody knows what comes, so the file is kept.
    Mutation: the wait that ran out taken for a no."""
    _finish(signed_in, _open(signed_in, 1000))
    straight, asked = signed_in.engine, threading.Event()
    monkeypatch.setattr(vs, "STORAGE_TURN_WAIT_SECONDS", 1)
    between = _behind_a_relay(signed_in, monkeypatch, lambda: asked.wait(20))
    told, new = _replacing(signed_in)
    assert told is None and (signed_in.storage / new).exists()
    asked.set()
    after = _afterwards(SimpleNamespace(w=signed_in, straight=straight), between)
    assert after.paths == {new} and new in after.blobs, after


def _whose_commit_never_comes(w, monkeypatch):
    """The database ends the connection just before the COMMIT of a file's row, and rolls back with it."""
    straight, real = w.engine, vs.VaultService.finalize_streaming_upload

    def finalize(self, *args, **kwargs):
        commit = self.db.commit

        def last():
            self.db.commit = commit
            self.db.flush()
            pid = self.db.execute(text("SELECT pg_backend_pid()")).scalar()
            with straight.connect() as on:
                on.execute(text("SELECT pg_terminate_backend(:p)"), {"p": pid})
            commit()
        self.db.commit = last
        return real(self, *args, **kwargs)
    monkeypatch.setattr(vs.VaultService, "finalize_streaming_upload", finalize)


def _files(state):
    """The files on the disk, without the notes of what was about to go (app/core/removal_notes.py): a later pass finds
    the row of a replaced file that stayed, and lets go of its note."""
    return {path for path in state.blobs if not path.startswith(".removals/")}


def test_a_file_whose_commit_never_came_goes(signed_in, monkeypatch):  # noqa: F811
    """No row, and nobody else would ever remove the file."""
    _finish(signed_in, _open(signed_in, 1000))
    before = _state(signed_in)
    _whose_commit_never_comes(signed_in, monkeypatch)
    assert _replacing(signed_in)[0] is None
    after = _state(signed_in)
    assert (after.sizes, after.paths, _files(after)) == (before.sizes, before.paths, before.blobs), after


@pytest.mark.parametrize("how", ["copy_file", "move_file"])
def test_a_copy_and_a_move_whose_commit_never_came_leave_no_file(signed_in, monkeypatch, how):  # noqa: F811
    """The copy's file is removed, and the one it was made from is whole. Mutation: the copy written without
    gone_unless_recorded: a file nobody sees or can delete stays."""
    w = signed_in
    _finish(w, _open(w, 1000))
    db = _session(w)
    try:
        service = vs.VaultService(db, PermissionService(db))
        me = db.get(m.User, w.owner)
        other = service.create_vault(name="other", owner=me, description="Other", vault_type="standard",
                                     size_limit=1024 ** 2).id
        source = db.query(m.File).filter(m.File.vault_id == w.vault).one().id
        before = _state(w)
        _whose_commit_never_comes(w, monkeypatch)
        with pytest.raises(Exception):
            getattr(service, how)(source, me, other, None)
    finally:
        db.close()
    after = _state(w)
    assert (after.paths, _files(after)) == (before.paths, before.blobs), after
    with w.engine.connect() as on:
        assert on.execute(text("SELECT count(*) FROM files WHERE vault_id = :i"), {"i": other}).scalar() == 0
