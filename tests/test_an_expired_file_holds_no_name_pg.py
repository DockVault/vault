"""A file that has expired holds its name no longer, on a real PostgreSQL in a throwaway container (docker):
app/services/vault_service.py _free_an_expired_name.

The sweep deletes expired files once a minute. Until it does, such a file is in no listing and cannot be opened or
deleted, but its row still holds its name (the unique index of a folder's names): a rename to it, a move to its folder
and an upload that may not replace were told that the name is taken, by a file nobody can see. Each now deletes it as
the sweep does, in its own transaction; one that has not expired stays in the way.
"""
import asyncio
import secrets
import threading
from datetime import timedelta

import pytest
from sqlalchemy import text

from _async_run import run_coroutine
from test_a_hold_keeps_the_files_its_messages_point_at_pg import (  # noqa: F401
    _live, _Run, _store, _waits, server, world)
from test_host_accounts import _person
from test_rooms_core import _me, _own_vault
from app.api import api_server as api
from app.core import file_expiry
from app.core import models as m
from app.core.authorization import PermissionService
from app.services import vault_service as vs
from app.services.encrypted_file_storage import EncryptedFileStorage

pytestmark = [pytest.mark.unit, pytest.mark.docker]

NAME = "report.pdf"


@pytest.fixture
def w(world):  # noqa: F811
    """otto's vault, whose files expire after a day, with one of them called NAME."""
    world.otto = _person(world, "otto")
    world.mine = _own_vault(world, world.otto)
    with world.factory() as db:
        db.get(m.Vault, world.mine).expire_files_after_days = 1
        db.commit()
    world.old, world.blob = _store(world, world.mine, world.otto, NAME)
    return world


def _due(w, minutes):
    with w.engine.begin() as c:
        c.execute(text("UPDATE files SET expires_at = :t WHERE id = :f"),
                  {"t": file_expiry.utc_now() + timedelta(minutes=minutes), "f": w.old})


def _service(db):
    return vs.VaultService(db, PermissionService(db))


def _renamed(w):
    new, _blob = _store(w, w.mine, w.otto, "draft-" + secrets.token_hex(3))
    return new, lambda db: _service(db).rename_file(new, NAME, _me(db, w.otto), vault_id=w.mine)


def _moved(w):
    with w.factory() as db:
        folder = _service(db).create_folder(w.mine, "Drafts", _me(db, w.otto)).id
    new, _blob = _store(w, w.mine, w.otto, "draft")
    with w.factory() as db:
        _service(db).move_file(new, _me(db, w.otto), w.mine, folder)
    with w.factory() as db:
        _service(db).rename_file(new, NAME, _me(db, w.otto), vault_id=w.mine)
    return new, lambda db: _service(db).move_file(new, _me(db, w.otto), w.mine, None)


def _uploaded(w):
    return None, lambda db: _store(w, w.mine, w.otto, NAME)[0]


WAYS = {"a rename": _renamed, "a move": _moved, "an upload that may not replace": _uploaded}


@pytest.mark.parametrize("way", WAYS)
def test_its_name_is_free_at_once_and_it_goes_as_the_sweep_takes_it(w, way):
    """Mutations: any of the three not looking for an expired file: refused by the index, caught."""
    new, act = WAYS[way](w)
    _due(w, -1)
    with w.factory() as db:
        made = act(db)
    new = new or made
    with w.engine.connect() as c:
        rows = c.execute(text("SELECT id FROM files WHERE vault_id = :v"), {"v": w.mine}).scalars().all()
        assert rows == [new]
        assert c.execute(text("SELECT file_count, total_size_bytes FROM vaults WHERE id = :v"),
                         {"v": w.mine}).one() == (1, 64)
        assert c.execute(text("SELECT count(*) FROM audit_logs WHERE action = 'file_expired' AND resource_id = :f"),
                         {"f": str(w.old)}).scalar() == 1
    assert not w.blob.exists()


def _through_its_route(w, way, new):
    """The request, on an event loop, while a second one goes on; returns how often that one had its turn while the
    old file's bytes were overwritten, and the thread they were overwritten in."""
    turns, seen = [0], {}

    class Request:
        headers = {"authorization": "Bearer none"}
        client = None

    def overwritten(_storage, path):
        before, seen["thread"] = turns[0], threading.current_thread().name
        threading.Event().wait(0.5)         # a large file
        seen["turns"] = turns[0] - before
        path.unlink()

    async def both():
        async def another():
            while True:
                turns[0] += 1
                await asyncio.sleep(0.01)
        other = asyncio.ensure_future(another())
        try:
            with w.factory() as db:
                me = _me(db, w.otto)
                if way == "a rename":
                    route, body = api.rename_file, api.FileRename(new_name=NAME)
                else:
                    route, body = api.move_file_endpoint, api.ItemMoveCopy(dest_vault_id=w.mine)
                while hasattr(route, "__wrapped__"):
                    route = route.__wrapped__
                passwords = {} if way == "a rename" else {"x_dest_vault_password": None, "x_file_password": None}
                return await route(w.mine, new, body, Request(), current_user=me, db=db, x_vault_password=None,
                                   **passwords)
        finally:
            other.cancel()
    return seen, overwritten, both


@pytest.mark.parametrize("way", ["a rename", "a move"])
def test_everyone_is_answered_while_the_bytes_of_the_one_that_had_the_name_go(w, monkeypatch, way):
    """A large one took ten seconds a gigabyte, on the loop. Mutation: the route not giving its list: the bytes go on
    the loop, caught."""
    new, _act = WAYS[way](w)
    _due(w, -1)
    seen, overwritten, both = _through_its_route(w, way, new)
    monkeypatch.setattr(EncryptedFileStorage, "secure_delete", overwritten)
    monkeypatch.setattr(api, "_bearer_credentials", lambda request: type("Bearer", (), {"credentials": "none"})())
    run_coroutine(asyncio.wait_for(both(), 60))
    assert seen["thread"].startswith("overwriting") and seen["turns"] > 10, seen
    assert not w.blob.exists() and _live(w, w.old) == 0 and _live(w, new) == 1
    notes = w.storage / ".removals"
    assert not notes.exists() or not list(notes.iterdir()), "the note stays though its bytes are gone"


@pytest.mark.parametrize("way", WAYS)
def test_one_that_has_not_expired_stays_in_the_way(w, way):
    """Mutation: its time not asked: a file is deleted for a name, caught."""
    _new, act = WAYS[way](w)
    _due(w, 1)
    with w.factory() as db:
        with pytest.raises((ValueError, vs.FileServiceError, vs.IntegrityError)):
            act(db)
    assert _live(w, w.old) == 1 and w.blob.exists()


@pytest.mark.parametrize("off", ["for the server", "for the vault"])
@pytest.mark.parametrize("way", WAYS)
def test_where_nothing_expires_a_deadline_left_on_a_file_deletes_nothing(w, monkeypatch, way, off):
    """The sweep leaves such a file alone, and so does a name that is asked for. Mutations: whether expiry is enforced
    not asked, or whether the vault's is on: a file nobody lets expire is deleted, caught."""
    _new, act = WAYS[way](w)
    _due(w, -1)
    if off == "for the server":
        monkeypatch.setattr(file_expiry, "enforcement_enabled", lambda: False)
    else:
        with w.engine.begin() as c:
            c.execute(text("UPDATE vaults SET expire_files_after_days = NULL WHERE id = :v"), {"v": w.mine})
    with w.factory() as db:
        with pytest.raises((ValueError, vs.FileServiceError, vs.IntegrityError)):
            act(db)
    assert _live(w, w.old) == 1 and w.blob.exists()


@pytest.mark.parametrize("way, step", [("a rename", (vs, "_seal_named_object")),
                                       ("a move", (vs.VaultService, "_commit_a_move"))])
def test_a_change_that_fails_keeps_even_the_expired_one(w, monkeypatch, way, step):
    """Its deletion is part of the rename, or the move. Mutation: committed by itself, or its bytes destroyed before the
    commit: caught."""
    _new, act = WAYS[way](w)
    _due(w, -1)

    def fails(*_args, **_kwargs):
        raise RuntimeError("the database went away")
    monkeypatch.setattr(*step, fails)
    with w.factory() as db:
        with pytest.raises(RuntimeError):
            act(db)
    assert _live(w, w.old) == 1 and w.blob.exists()


def test_the_sweep_and_a_rename_take_it_once_between_them(w):
    """The sweep waits for nobody and leaves a vault that is locked for its next round; the rename waits for the sweep,
    and finds the file gone. Mutation: the vault's row not locked first: the counters go down twice, or both wait for
    each other, caught."""
    new, act = _renamed(w)
    _due(w, -1)
    with w.factory() as sweeping:
        rows = sweeping.query(m.Vault.id).filter(m.Vault.id == w.mine).with_for_update(key_share=True).all()
        assert rows

        def rename():
            with w.factory() as db:
                act(db)
        run = _Run(rename)
        _waits(run)                         # for whoever holds the vault
        sweeping.query(m.File).filter(m.File.id == w.old).delete(synchronize_session=False)
        sweeping.execute(text("UPDATE vaults SET file_count = file_count - 1, total_size_bytes = total_size_bytes - 64 "
                              "WHERE id = :v"), {"v": w.mine})
        sweeping.commit()
    run.done()
    with w.engine.connect() as c:
        assert c.execute(text("SELECT file_count, total_size_bytes FROM vaults WHERE id = :v"),
                         {"v": w.mine}).one() == (1, 64)
        assert c.execute(text("SELECT id FROM files WHERE vault_id = :v"), {"v": w.mine}).scalars().all() == [new]
