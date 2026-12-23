"""A copy or a move into a vault that is being deleted, on a real PostgreSQL in a throwaway container (docker):
app/services/vault_service.py move_file, copy_file and delete_file(while_stands=...).

A move to another vault stores a copy there and then deletes the original. The other vault may be deleted at any moment
in between, by whoever owns it: the move answered with an internal error, and where the copy had been stored already it
deleted the original without looking, so that the file was in neither. Now the look at the copy and the deletion of the
original are one transaction, in which the copy's row is held:

  * the vault deleted at any moment of the copy: said in words, and the original stays, its bytes with it;
  * its deletion under way as the move comes to the original: the move waits for it, and keeps the original;
  * the move first: the deletion waits for it, neither for ever, and the copy goes with the vault it reached;
  * the copy alone deleted, by somebody in that vault: said as that, and the original stays.

And a move within one vault says that the folder it was going to went, not that a name is taken.
"""
import threading
import time
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from test_a_hold_keeps_the_files_its_messages_point_at_pg import (  # noqa: F401
    _held_commit, _live, _Run, _store, _waits, server, world)
from test_host_accounts import _person
from test_rooms_core import _me, _own_vault
from app.core import models as m
from app.core import security
from app.core.authorization import PermissionService
from app.services import vault_service as vs

pytestmark = [pytest.mark.unit, pytest.mark.docker]

VAULT_WENT = vs._GONE["vault"]


@pytest.fixture
def w(world):  # noqa: F811
    """otto's vault with one file, and uma's, which otto may write to."""
    world.otto, world.uma = _person(world, "otto"), _person(world, "uma")
    world.mine, world.theirs = _own_vault(world, world.otto), _own_vault(world, world.uma)
    with world.factory() as db:
        db.execute(m.vault_members.insert().values(vault_id=world.theirs, user_id=world.otto, read_permission=True,
                                                   write_permission=True))
        db.commit()
    world.file, world.blob = _store(world, world.mine, world.otto, "contract.pdf")
    return world


def _service(db):
    return vs.VaultService(db, PermissionService(db))


def _uma_deletes_her_vault(w):
    with w.factory() as db:
        _service(db).delete_vault(w.theirs, _me(db, w.uma))


def _brought(w, how, *where):
    """``how``, move_file or copy_file, of otto's file into uma's vault: the new file's id, or what it was refused
    with."""
    with w.factory() as db:
        try:
            return getattr(_service(db), how)(w.file, _me(db, w.otto), w.theirs, *where).id
        except vs.FileServiceError as refused:
            return type(refused), str(refused)


def _counted(w, vault_id):
    with w.engine.connect() as c:
        return c.execute(text("SELECT file_count, total_size_bytes FROM vaults WHERE id = :v"), {"v": vault_id}).one()


def _at(monkeypatch, moment, act):
    """``act`` runs once as VaultService comes to ``moment``: (method, before or after it)."""
    method, when = moment
    real, done = getattr(vs.VaultService, method), []

    def step(self, *args, **kwargs):
        if when == "before" and not done:
            done.append(act())
        result = real(self, *args, **kwargs)
        if when == "after" and not done:
            done.append(act())
        return result
    monkeypatch.setattr(vs.VaultService, method, step)


MOMENTS = {"before its file is opened": ("upload_file_streaming", "before"),
           "with its file open": ("upload_file_streaming", "after"),
           "before its row is written": ("finalize_streaming_upload", "before"),
           "with its row written": ("finalize_streaming_upload", "after")}


@pytest.mark.parametrize("how, adds", [("move_file", " " + vs._NOT_MOVED), ("copy_file", "")])
@pytest.mark.parametrize("moment", MOMENTS)
def test_a_vault_deleted_as_a_file_is_brought_into_it_is_said_and_the_file_stays(w, monkeypatch, moment, how, adds):
    """Mutation: the copy's steps not asked whether their vault went: a file or a row that is not there, answered as an
    internal error."""
    _at(monkeypatch, MOMENTS[moment], lambda: _uma_deletes_her_vault(w))
    said = _brought(w, how)
    if (how, moment) == ("copy_file", "with its row written"):
        assert not isinstance(said, tuple), "the copy was made, and went with the vault afterwards"
    else:
        assert said == (vs.DestinationGoneError, VAULT_WENT + adds)
    assert _live(w, w.file) == 1 and w.blob.exists()
    assert _counted(w, w.mine) == (1, 64)
    assert not (w.storage / str(w.theirs)).exists()


@pytest.mark.parametrize("how", ["move_file", "copy_file"])
def test_the_new_file_has_the_password_the_file_has_by_then(w, monkeypatch, how):
    """A password put on while its bytes were being copied: the copy, which opened without one, was open to whoever may
    read that vault. Mutation: the copy given what the file had as the copy began: caught."""
    given = security.hash_password("put-on-meanwhile")

    def put_on():
        with w.engine.begin() as c:
            c.execute(text("UPDATE files SET password_hash = :h WHERE id = :f"), {"h": given, "f": w.file})
    _at(monkeypatch, MOMENTS["with its file open"], put_on)
    new = _brought(w, how)
    with w.engine.connect() as c:
        assert c.execute(text("SELECT password_hash FROM files WHERE id = :f"), {"f": new}).scalar() == given


def test_whether_the_vault_went_is_asked_after_the_failed_step_is_undone(w):
    """PostgreSQL answers nothing in a transaction in which a step failed. Mutation: it not rolled back first: no vault
    is ever found gone, and the answer is an internal error again, caught."""
    def asked():
        with w.factory() as db:
            with pytest.raises(DBAPIError):
                db.execute(text("SELECT 1 / 0"))
            return vs.vault_is_gone(db, w.theirs)
    assert asked() is False
    _uma_deletes_her_vault(w)
    assert asked() is True


def test_a_deletion_under_way_is_waited_for_and_the_file_stays(w, monkeypatch):
    """The vault's rows are deleted, not yet committed, as the move comes to delete the original: a plain look finds the
    copy still standing. Mutations: the look without the row's lock; no look: the file is in neither vault."""
    reached, go, waited = threading.Event(), threading.Event(), []
    real = vs.VaultService.delete_file

    def deletion():
        with w.factory() as db:
            _held_commit(db, reached, go)
            _service(db).delete_vault(w.theirs, _me(db, w.uma))

    def let_go_once_somebody_waits():
        until = time.monotonic() + 20
        while time.monotonic() < until and not waited:
            with w.engine.connect() as c:
                if c.execute(text("SELECT count(*) FROM pg_locks WHERE NOT granted")).scalar():
                    waited.append(True)
            time.sleep(0.05)
        go.set()
    runs = []

    def delete_file(self, *args, **kwargs):
        runs.append(_Run(deletion))
        assert reached.wait(60)
        runs.append(_Run(let_go_once_somebody_waits))
        return real(self, *args, **kwargs)
    monkeypatch.setattr(vs.VaultService, "delete_file", delete_file)
    said = _brought(w, "move_file")
    for run in runs:
        run.done()
    assert said == (vs.DestinationGoneError, f"{VAULT_WENT} {vs._NOT_MOVED}")
    assert waited, "the move did not wait for the deletion"
    assert _live(w, w.file) == 1 and w.blob.exists()


def test_a_deletion_that_comes_second_waits_for_the_move(w, monkeypatch):
    """The original deleted, not yet committed: the vault's deletion waits for the copy's row, and takes the copy with
    it once the move is done. Nothing is refused, and neither waits for ever."""
    reached, go = threading.Event(), threading.Event()
    real = vs.VaultService.delete_file

    def delete_file(self, *args, **kwargs):
        _held_commit(self.db, reached, go)
        return real(self, *args, **kwargs)
    monkeypatch.setattr(vs.VaultService, "delete_file", delete_file)
    move = _Run(lambda: _brought(w, "move_file"))
    assert reached.wait(60)
    deletion = _Run(lambda: _uma_deletes_her_vault(w))
    _waits(deletion)
    go.set()
    new = move.done()
    deletion.done()
    assert not isinstance(new, tuple), new                  # the answer names the copy, though it is gone by now
    assert (_live(w, w.file), _live(w, new)) == (0, 0) and not w.blob.exists()
    assert _counted(w, w.mine) == (0, 0)


@pytest.mark.parametrize("how, adds", [("move_file", " " + vs._NOT_MOVED), ("copy_file", "")])
def test_a_copy_that_is_deleted_at_once_is_said_and_the_file_stays(w, monkeypatch, how, adds):
    real = vs.VaultService.finalize_streaming_upload

    def stored_and_deleted(self, *args, **kwargs):
        new = real(self, *args, **kwargs)
        with w.factory() as db:
            db.execute(m.File.__table__.delete().where(m.File.id == new.id))
            db.commit()
        self.db.expire(new)
        return new
    monkeypatch.setattr(vs.VaultService, "finalize_streaming_upload", stored_and_deleted)
    assert _brought(w, how) == (vs.DestinationGoneError, vs._GONE["copy"] + adds)
    assert _live(w, w.file) == 1 and w.blob.exists()


def test_a_copy_carries_its_files_password_from_the_moment_it_is_stored(w, monkeypatch):
    """It was put on in a second step: between the two, whoever reads that vault opened the copy without it."""
    kept, seen = security.hash_password("The-files-own-7731"), []
    with w.factory() as db:
        db.get(m.File, w.file).password_hash = kept
        db.commit()
    real = vs.VaultService.finalize_streaming_upload

    def stored(self, *args, **kwargs):
        new = real(self, *args, **kwargs)
        with w.engine.connect() as c:
            seen.append(c.execute(text("SELECT password_hash FROM files WHERE id = :f"), {"f": new.id}).scalar())
        return new
    monkeypatch.setattr(vs.VaultService, "finalize_streaming_upload", stored)
    with w.factory() as db:
        _service(db).copy_file(w.file, _me(db, w.otto), w.theirs, source_file_password="The-files-own-7731")
    assert seen == [kept]


@pytest.mark.parametrize("moment", ["before it is read", "once it is read"])
def test_a_file_deleted_while_it_is_copied_is_not_copied(w, monkeypatch, moment):
    """Mutation: the file not asked for again once it is read: it comes back as a copy, without its password."""
    def gone():
        with w.factory() as db:
            _service(db).delete_file(w.file, _me(db, w.otto))
    if moment == "before it is read":
        _at(monkeypatch, ("upload_file_streaming", "after"), gone)
    else:
        opened = vs.VaultService.open_download_stream

        def closing(self, *args, **kwargs):
            reader = opened(self, *args, **kwargs)
            close, went = reader.close, []

            def then_it_goes():
                close()
                if not went:
                    went.append(gone())
            monkeypatch.setattr(reader, "close", then_it_goes)
            return reader
        monkeypatch.setattr(vs.VaultService, "open_download_stream", closing)
    assert _brought(w, "copy_file") == (vs.FileNotFoundError, "File not found")
    assert _counted(w, w.theirs) == (0, 0)
    assert not [p for p in (w.storage / str(w.theirs)).rglob("*") if p.is_file()]


def test_a_move_whose_copy_is_deleted_right_after_it_is_answered(w, monkeypatch):
    """The move is done: it is answered with the file it made, though somebody deleted that one before the answer was
    written. Mutation: the copy read for the answer after the source is gone: an internal error."""
    _at(monkeypatch, ("delete_file", "after"), lambda: _uma_deletes_her_vault(w))
    assert isinstance(_brought(w, "move_file"), uuid.UUID)
    assert _counted(w, w.mine) == (0, 0)


# ------------------------------------------------------------------------------------------- within one vault

def _folder(w, name):
    with w.factory() as db:
        return _service(db).create_folder(w.mine, name, _me(db, w.otto)).id


@pytest.mark.parametrize("what", ["a file", "a folder"])
@pytest.mark.parametrize("went", ["the folder it goes to", "itself"])
def test_a_move_within_a_vault_says_what_went(w, monkeypatch, what, went):
    """Deleted after the move looked and before it is written. Mutation: every refusal of the database taken for a name
    that is there already."""
    into, moved = _folder(w, "Into"), w.file if what == "a file" else _folder(w, "Moved")
    table = (m.File if what == "a file" and went == "itself" else m.Folder).__table__
    real = vs.VaultService._commit_a_move

    def commit(self, *given):
        with w.engine.begin() as c:
            c.execute(table.delete().where(table.c.id == (moved if went == "itself" else into)))
        return real(self, *given)
    monkeypatch.setattr(vs.VaultService, "_commit_a_move", commit)
    with w.factory() as db, pytest.raises(vs.FileServiceError) as refused:
        getattr(_service(db), "move_file" if what == "a file" else "move_folder")(moved, _me(db, w.otto), w.mine, into)
    if went == "itself":
        assert isinstance(refused.value, vs.FileNotFoundError if what == "a file" else vs.FolderNotFoundError)
    else:
        assert (type(refused.value), str(refused.value)) == (vs.DestinationGoneError, vs._FOLDER_GONE)
        assert not isinstance(refused.value, vs.DuplicateNameError)
