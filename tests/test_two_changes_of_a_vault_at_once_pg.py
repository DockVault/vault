"""Two changes of one vault at the same moment, on a real PostgreSQL in a throwaway container (docker).

  * Two renames to one name, of a file and of a folder (app/services/vault_service.py rename_file): each looked before
    the other had written, both were told it was done, and a program that lists the folder found two things of one name.
    The second waits for the first now, looks then, and is told that the name is taken.
  * The deletion of a vault that meets the deletion or the rename of a file in it, or its move to where an expired file
    had its name (delete_vaults_rows_at_once): each held what the other waited for, and the database ended one of the
    two, an internal error. The deletion takes the rows of the vaults first now, as the others do: the second waits,
    then finds what the first left. A change that is done is told as done, though its row is gone at once.
"""
import inspect
import threading
from datetime import timedelta
from types import SimpleNamespace

import pytest
import sqlalchemy as sa
from fastapi import HTTPException
from sqlalchemy import text

from _async_run import run_coroutine
from test_a_hold_keeps_the_files_its_messages_point_at_pg import (  # noqa: F401
    _held_commit, _Run, _store, _waits, server, world)
from test_host_accounts import _person
from test_rooms_core import _me, _own_vault
from app.api import api_server as api
from app.core import file_expiry
from app.core import models as m
from app.core.authorization import PermissionService
from app.services import vault_service as vs

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture
def w(world):  # noqa: F811
    """otto's vault with a file and a folder."""
    world.otto = _person(world, "otto")
    world.vault = _own_vault(world, world.otto)
    world.file, world.blob = _store(world, world.vault, world.otto, "contract.pdf")
    world.folder = _folder(world, "Older")
    return world


def _service(db):
    return vs.VaultService(db, PermissionService(db))


def _folder(w, name):
    with w.factory() as db:
        return _service(db).create_folder(w.vault, name, _me(db, w.otto)).id


def _names(w) -> list:
    with w.factory() as db:
        return sorted([f.original_name for f in db.query(m.File).filter(m.File.vault_id == w.vault)]
                      + [f.name for f in db.query(m.Folder).filter(m.Folder.vault_id == w.vault)])


def _put_into(w, folder, name):
    with w.factory() as db:
        info, ctx = _service(db).upload_file_streaming(w.vault, name, _me(db, w.otto), folder_id=folder,
                                                       mime_type="application/pdf")
        with ctx:
            ctx.write_chunk(b"x")
        return _service(db).finalize_streaming_upload(info, ctx.get_total_size(), ctx.get_checksum()).id


def _rename(w, what, name, reached=None, go=None):
    with w.factory() as db:
        if go is not None:
            _held_commit(db, reached, go)
        return _service(db).rename_file(what, name, _me(db, w.otto), vault_id=w.vault)["new_name"]


# --------------------------------------------------------------------------------------- two renames to one name

@pytest.mark.parametrize("first", ["the file", "the folder"])
def test_the_second_of_two_renames_to_one_name_is_told_it_is_taken(w, first):
    """Mutation: the vault's row not held from the look to the commit: both done, caught."""
    one, other = (w.file, w.folder) if first == "the file" else (w.folder, w.file)
    reached, go = threading.Event(), threading.Event()
    ahead = _Run(lambda: _rename(w, one, "Plans", reached, go))
    assert reached.wait(60)
    behind = _Run(lambda: _rename(w, other, "Plans"))
    _waits(behind)
    go.set()
    assert ahead.done() == "Plans"
    with pytest.raises(ValueError, match="already exists"):
        behind.done()
    assert _names(w) == sorted(["Plans", "Older" if first == "the file" else "contract.pdf"])


def test_a_file_moved_while_its_rename_waits_is_looked_for_where_it_is_now(w):
    """The folder it was moved to has a file of the new name. Mutation: the file not read again, or not held as it is
    read: an error of the database, caught."""
    _put_into(w, w.folder, "taken.pdf")
    reached, go = threading.Event(), threading.Event()

    def move():
        with w.factory() as db:
            _held_commit(db, reached, go)
            _service(db).move_file(w.file, _me(db, w.otto), w.vault, w.folder)
    moving = _Run(move)
    assert reached.wait(60)
    renaming = _Run(lambda: _rename(w, w.file, "taken.pdf"))
    _waits(renaming)
    go.set()
    moving.done()
    with pytest.raises(ValueError, match="already exists"):
        renaming.done()
    assert _names(w) == ["Older", "contract.pdf", "taken.pdf"]


def test_a_file_deleted_while_its_rename_waits_is_not_there(w):
    """Mutation: the row that went not told apart from a failure: an error nobody can read, caught."""
    reached, go = threading.Event(), threading.Event()

    def delete():
        with w.factory() as db:
            _held_commit(db, reached, go)
            _service(db).delete_file(w.file, _me(db, w.otto))
    deleting = _Run(delete)
    assert reached.wait(60)
    renaming = _Run(lambda: _rename(w, w.file, "other.pdf"))
    _waits(renaming)
    go.set()
    deleting.done()
    with pytest.raises(vs.FileNotFoundError, match="may have been deleted"):
        renaming.done()
    assert _names(w) == ["Older"]


@pytest.mark.parametrize("change", ["a file renamed", "a folder renamed", "a file moved", "a folder moved"])
def test_a_change_is_done_although_its_row_is_deleted_at_once(w, change):
    """Whoever waited for it, the deletion of its vault for one, is let go by the commit, and can be done before the next
    statement. The person was told of an internal error. Mutation: the row read again after the commit: caught."""
    is_file = "file" in change
    of = w.file if is_file else w.folder
    with w.factory() as db:
        me, service = _me(db, w.otto), _service(db)

        def goes(_session):
            with w.engine.begin() as c:
                c.execute(text(f"DELETE FROM {'files' if is_file else 'folders'} WHERE id = :i"), {"i": of})
        if "renamed" in change:
            sa.event.listen(db, "after_commit", goes, once=True)
            assert service.rename_file(of, "new.pdf", me, vault_id=w.vault)["new_name"] == "new.pdf"
        else:
            other = service.create_folder(w.vault, "Another", me).id
            sa.event.listen(db, "after_commit", goes, once=True)
            moved = (service.move_file if is_file else service.move_folder)(of, me, w.vault, other)
            assert moved.id == of
    assert ("contract.pdf" if is_file else "Older") not in _names(w) and "new.pdf" not in _names(w)


# ------------------------------------------------------------- the deletion of a vault, and a change of a file in it

@pytest.fixture
def asked(w, monkeypatch):
    """``asked(route, ...)``: the route as the page asks for it: what it answers, or (status, words) of its refusal."""
    monkeypatch.setattr(api, "get_client_ip", lambda request: "192.0.2.9")
    monkeypatch.setattr("app.core.endpoint_permissions.endpoint_permission_denial", lambda *a, **k: None)

    def call(route, **given):
        with w.factory() as db:
            try:
                return run_coroutine(inspect.unwrap(route)(
                    vault_id=w.vault, x_vault_password=None, current_user=_me(db, w.otto), db=db,
                    request=SimpleNamespace(headers={"authorization": "Bearer t"}), **given), timeout=90)
            except HTTPException as refused:
                return refused.status_code, refused.detail
            except vs.FileServiceError as refused:                      # the app's own handler answers it
                answer = run_coroutine(api.app.exception_handlers[vs.FileServiceError](None, refused))
                return answer.status_code, answer.body
    return call


CHANGES = {
    "deleted": lambda w, asked: asked(api.delete_file, file_id=w.file),
    "renamed": lambda w, asked: asked(api.rename_file, file_id=w.file, rename_data=api.FileRename(new_name="new.pdf")),
    "moved": lambda w, asked: asked(
        api.move_file_endpoint, file_id=w.file, x_dest_vault_password=None, x_file_password=None,
        body=api.ItemMoveCopy(dest_vault_id=w.vault, dest_folder_id=w.folder))}


def _an_expired_file_in_the_way(w):
    """The folder has a file of the same name whose time is over: the move deletes it, and holds the vault's row."""
    with w.factory() as db:
        db.get(m.Vault, w.vault).expire_files_after_days = 1
        db.commit()
    over = _put_into(w, w.folder, "contract.pdf")
    with w.engine.begin() as c:
        c.execute(text("UPDATE files SET expires_at = :t WHERE id = :f"),
                  {"t": file_expiry.utc_now() - timedelta(minutes=1), "f": over})


class _HeldBack:
    """The first statement ``of`` recognizes waits for ``go`` before it is sent."""

    def __init__(self, w, of):
        self.of, self.reached, self.go = of, threading.Event(), threading.Event()
        sa.event.listen(w.engine, "before_cursor_execute", self)

    def __call__(self, _conn, _cursor, statement, _parameters, _context, _many):
        if not self.reached.is_set() and self.of(statement):
            self.reached.set()
            assert self.go.wait(60)


def _locks_a_file(sql):
    """What each of the changes does once it holds the vault's row."""
    return "FROM files" in sql and ("FOR UPDATE" in sql or "FOR NO KEY UPDATE" in sql or "FOR KEY SHARE" in sql)


@pytest.mark.parametrize("change", CHANGES)
def test_a_vault_deleted_while_a_file_of_it_changes_waits_for_the_change(w, asked, change):
    """The change holds the vault's row and is about to take the file's. Mutation: the deletion takes the files before
    the vault: the database ends one of the two, caught."""
    if change == "moved":
        _an_expired_file_in_the_way(w)
    step = _HeldBack(w, _locks_a_file)
    changing = _Run(lambda: CHANGES[change](w, asked))
    assert step.reached.wait(60)
    deleting = _Run(lambda: asked(api.delete_vault, vault_password=None))
    _waits(deleting)
    step.go.set()
    assert "message" in changing.done(), changing.out
    assert "deleted successfully" in deleting.done()["message"], deleting.out
    assert _names(w) == [] and not (w.storage / str(w.vault)).exists()


@pytest.mark.parametrize("change", CHANGES)
def test_a_file_changed_while_its_vault_is_deleted_is_not_there(w, asked, change):
    """The deletion has its statements done and is about to commit."""
    if change == "moved":
        _an_expired_file_in_the_way(w)
    reached, go = threading.Event(), threading.Event()

    def delete():
        with w.factory() as db:
            _held_commit(db, reached, go)
            _service(db).delete_vault(w.vault, _me(db, w.otto))
    deleting = _Run(delete)
    assert reached.wait(60)
    changing = _Run(lambda: CHANGES[change](w, asked))
    _waits(changing)
    go.set()
    deleting.done()
    assert changing.done()[0] == 404, changing.out
    assert _names(w) == []


def _there(w, *vaults) -> int:
    with w.factory() as db:
        return db.query(m.Vault).filter(m.Vault.id.in_(vaults)).count()


def test_two_vaults_deleted_at_once_wait_for_a_move_between_them(w):
    """An account deleted with its vaults takes all their rows at once. The move has stored its copy and holds the row
    of the vault it is leaving."""
    other = _own_vault(w, w.otto)
    step = _HeldBack(w, lambda sql: "files.storage_path" in sql and "FOR UPDATE" in sql)

    def move():
        with w.factory() as db:
            return _service(db).move_file(w.file, _me(db, w.otto), other, None)

    def delete_both():
        with w.factory() as db:
            _service(db).delete_vaults_rows_at_once([w.vault, other], "otto")
            db.commit()
    moving = _Run(move)
    assert step.reached.wait(60)
    deleting = _Run(delete_both)
    _waits(deleting)
    step.go.set()
    moving.done()
    deleting.done()
    with w.engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM files")).scalar() == 0
    assert not _there(w, w.vault, other)


def test_the_rows_of_several_vaults_are_taken_in_the_order_of_their_ids(w):
    """As a legal hold takes them: whoever holds the first of two finds the second free. The second is the one the
    database comes to first here. Mutation: no order asked for: the second is held already, caught."""
    first, second = sorted([w.vault, _own_vault(w, w.otto)])
    with w.engine.begin() as c:
        c.execute(text("UPDATE vaults SET updated_at = now() WHERE id = :v"), {"v": first})    # its row lies last now
    lock = text("SELECT id FROM vaults WHERE id = :v FOR UPDATE NOWAIT")

    def delete_both():
        with w.factory() as db:
            for way in ("indexscan", "indexonlyscan", "bitmapscan"):
                db.execute(text(f"SET LOCAL enable_{way} = off"))
            _service(db).delete_vaults_rows_at_once([second, first], "otto")
            db.commit()
    with w.engine.begin() as holder:
        assert holder.execute(lock, {"v": first}).scalar() == first
        deleting = _Run(delete_both)
        _waits(deleting)
        assert holder.execute(lock, {"v": second}).scalar() == second
    deleting.done()
    assert not _there(w, first, second)
