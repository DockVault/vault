"""An upload whose COMMIT the database carries out while the vault only sees its connection break, on a real
PostgreSQL in a throwaway container (docker; VaultService.remove_unrecorded in app/services/vault_service.py).

A relay stands between the two and cuts the vault off at the COMMIT of the file's row. "answered": the database has
carried it out, and its answer is lost. "late": the database gets the COMMIT only when the vault waits for the row its
open transaction holds, or after a while when it does not wait. The vault then asks whether a row names the file. Asked
without waiting, the answer to the second was no: the file was removed, its row came after it, and where the upload had
replaced a file, that one was gone as well.
"""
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
from app.core.authorization import PermissionService  # noqa: E402

pytestmark = [pytest.mark.unit, pytest.mark.docker]


class Relay:
    """Between the vault and the database. Once ``armed`` it cuts the vault off at the next COMMIT, and passes that on
    when ``goes_on`` returns."""

    def __init__(self, port, goes_on):
        self.to, self.goes_on, self.armed, self.done = port, goes_on, False, threading.Event()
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


def _behind_a_relay(w, monkeypatch, goes_on, **connect_args):
    """The vault's sessions go through a relay, armed as the row of a finished upload is about to be committed."""
    url = make_url(w.url)
    relay = Relay(url.port, goes_on)
    monkeypatch.setattr(w, "engine", create_engine(url.set(host="127.0.0.1", port=relay.port),
                                                   connect_args=connect_args))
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


@pytest.fixture(params=["answered", "late"])
def relay(request, signed_in, monkeypatch):  # noqa: F811
    straight = signed_in.engine
    made = SimpleNamespace(w=signed_in, straight=straight, put=lambda: _behind_a_relay(
        signed_in, monkeypatch, _once_it_is_waited_for(signed_in) if request.param == "late" else None))
    yield made
    signed_in.engine = straight


def _afterwards(relay, between):
    assert between.done.wait(20), "the COMMIT never reached the database"
    between.listening.close()
    relay.w.engine = relay.straight
    return _state(relay.w)


def test_a_finished_upload_keeps_its_file_and_is_answered_with_it(relay):
    """Mutations: the question asked without the wait for the vault's row: "late"; no question at all: both."""
    sid = _open(relay.w, 1000)
    between = relay.put()
    said = _finish(relay.w, sid)
    after = _afterwards(relay, between)
    assert (after.sizes, after.sessions, after.blobs) == ([1000], {sid: "completed"}, after.paths), after
    assert said["size"] == 1000


def _replacing(w):
    """What a caller of finalize does with its error."""
    db = _session(w)
    try:
        service = vs.VaultService(db, PermissionService(db))
        name = db.query(m.File).filter(m.File.vault_id == w.vault).one().original_name
        info, writer = service.upload_file_streaming(w.vault, name, db.get(m.User, w.owner), folder_id=None,
                                                     mime_type="a/b")
        with writer:
            writer.write_chunk(b"x" * 500)
        with pytest.raises(Exception):
            service.finalize_streaming_upload(info, writer.get_total_size(), writer.get_checksum(),
                                              replace_same_name=True)
        service.remove_unrecorded(info)
        return info["storage_path"]
    finally:
        db.close()


def test_a_file_that_replaced_another_stays(relay):
    """The other one's row went in the same COMMIT, so this is the only one left."""
    _finish(relay.w, _open(relay.w, 1000))
    between = relay.put()
    new = _replacing(relay.w)
    after = _afterwards(relay, between)
    assert after.sizes == [500] and after.paths == {new} and new in after.blobs, after


def test_a_file_whose_commit_nobody_can_wait_for_stays(signed_in, monkeypatch):  # noqa: F811
    """The vault's row is held for longer than a request waits: nobody knows what comes, so the file is kept.
    Mutation: the wait that ran out taken for a no."""
    _finish(signed_in, _open(signed_in, 1000))
    straight, asked = signed_in.engine, threading.Event()
    between = _behind_a_relay(signed_in, monkeypatch, lambda: asked.wait(20), options="-c lock_timeout=300")
    began = time.monotonic()
    new = _replacing(signed_in)
    took = time.monotonic() - began
    assert (signed_in.storage / new).exists() and took < 3
    asked.set()
    after = _afterwards(SimpleNamespace(w=signed_in, straight=straight), between)
    assert after.paths == {new} and new in after.blobs, after


def test_a_file_whose_commit_never_came_goes(signed_in, monkeypatch):  # noqa: F811
    """The database rolled back with the connection: no row, and nobody else would ever remove the file."""
    _finish(signed_in, _open(signed_in, 1000))
    before, straight = _state(signed_in), signed_in.engine
    real = vs.VaultService.finalize_streaming_upload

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
    _replacing(signed_in)
    after = _state(signed_in)
    # The note that the replaced file was about to go is on the disk (app/core/removal_notes.py): a later pass finds
    # that file's row, and lets go of the note.
    files = {path for path in after.blobs if not path.startswith(".removals/")}
    assert (after.sizes, after.paths, files) == (before.sizes, before.paths, before.blobs), after
