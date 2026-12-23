"""A file whose deadline has passed in a vault whose file expiry is off, on a real PostgreSQL in a throwaway container
(docker; app/core/file_expiry.py give_back_where_expiry_is_off, app/services/vault_service.py set_file_expiry).

Turning a vault's expiry off means that its files stay: it takes every file's deadline off, and the web process takes
off at its start what an earlier version left. One that came to be there later (a row written by hand) hid its file
until the next start: nothing deletes it, no list shows it, and its name stays taken. Each run of the sweep gives such
files back now. And turning expiry on takes the deadline off first, so that the next run does not delete a file that
was given no deadline under that setting.
"""
import contextlib
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from test_a_hold_keeps_the_files_its_messages_point_at_pg import _live, _store, server, world  # noqa: F401
from test_an_expired_file_holds_no_name_pg import NAME, _due, _service, w  # noqa: F401
from test_rooms_core import _me
from app.core import database, emptied_link_vaults, file_expiry, upload_link_deadlines
from app.core import models as m

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture(autouse=True)
def the_sweep(w, monkeypatch):  # noqa: F811
    """The sweep's own sessions on this database."""
    @contextlib.contextmanager
    def session():
        with w.factory() as db:
            yield db
            db.commit()
    monkeypatch.setattr(database, "get_db_context", session)
    monkeypatch.setattr(emptied_link_vaults, "sweep", lambda db: 0)
    monkeypatch.setattr(file_expiry, "enforcement_enabled", lambda: True)


def _setting(w, days):  # noqa: F811
    """The vault's own setting written past the application."""
    with w.engine.begin() as c:
        c.execute(text("UPDATE vaults SET expire_files_after_days = :d WHERE id = :v"), {"d": days, "v": w.mine})


def _stands(w):  # noqa: F811
    with w.engine.connect() as c:
        days = c.execute(text("SELECT expire_files_after_days FROM vaults WHERE id = :v"), {"v": w.mine}).scalar()
        return days, c.execute(text("SELECT expires_at FROM files WHERE id = :f"), {"f": w.old}).scalar_one()


def _shown(w):  # noqa: F811
    with w.factory() as db:
        return db.query(m.File.id).filter(m.File.vault_id == w.mine, file_expiry.live_clause()).scalar()


@pytest.mark.parametrize("off", [None, 0, -2])
def test_the_sweep_gives_it_back(w, off):  # noqa: F811
    """Mutation: the sweep without this step, as it was: hidden until the next start, caught."""
    _due(w, -1)
    _setting(w, off)
    assert _shown(w) is None
    assert file_expiry.sweep_once() == 0
    assert _stands(w) == (off, None) and _shown(w) == w.old and w.blob.exists()
    with w.factory() as db:
        assert _service(db).rename_file(w.old, "kept.pdf", _me(db, w.otto), vault_id=w.mine)["new_name"] == "kept.pdf"
        assert _store(w, w.mine, w.otto, NAME)[0] != w.old


def test_one_in_a_vault_whose_expiry_is_on_goes(w):  # noqa: F811
    """The control. Mutation: the vaults not asked for their setting: the file is kept, caught."""
    _due(w, -1)
    assert file_expiry.sweep_once() == 1
    assert _live(w, w.old) == 0 and not w.blob.exists()


def test_it_waits_for_nobody(w):  # noqa: F811
    """Somebody holds the vault's row (an upload that finishes into it): the vault is left for the next run. Mutation:
    the lock waited for: the run ends in the database's own timeout, or stands, caught."""
    _due(w, -1)
    _setting(w, None)
    with w.engine.connect() as busy:
        busy.execute(text("SELECT id FROM vaults WHERE id = :v FOR NO KEY UPDATE"), {"v": w.mine})
        with w.factory() as db:
            db.execute(text("SET LOCAL lock_timeout = '2s'"))
            assert file_expiry.give_back_where_expiry_is_off(db) == 0
        busy.rollback()
    assert _shown(w) is None
    file_expiry.sweep_once()
    assert _shown(w) == w.old


@pytest.mark.parametrize("by", ["a person", "an upload link"])
def test_turning_expiry_on_again_does_not_delete_it(w, by):  # noqa: F811
    """Mutation: either way of turning it on without taking the deadline off: the next run deletes it, caught."""
    _due(w, -1)
    _setting(w, None)
    with w.factory() as db:
        if by == "a person":
            assert _service(db).set_file_expiry(db.get(m.Vault, w.mine), expire_files_after_days=7) == 1
        else:
            upload_link_deadlines._expiry_on(db, SimpleNamespace(vault_id=w.mine), 7)
        db.commit()
    assert _stands(w) == (7, None)
    assert file_expiry.sweep_once() == 0
    assert _live(w, w.old) == 1 and w.blob.exists()


@pytest.mark.parametrize("loaded, theirs, mine", [(None, 7, 0), (7, None, 7)])
def test_the_one_who_saves_last_is_the_one_who_is_right(w, loaded, theirs, mine):  # noqa: F811
    """Two people save the vault's settings at once. The second request loaded the vault before the first one's save,
    and what it asks for is what it had loaded. Written only where it differs, it was not written: somebody was told
    that the vault's files do not expire, and each new one went after 7 days. Mutation: the setting not read again
    under the vault's lock: caught, both ways."""
    _setting(w, loaded)
    with w.factory() as late, w.factory() as first:
        vault = late.get(m.Vault, w.mine)
        assert vault.expire_files_after_days == loaded
        _service(first).set_file_expiry(first.get(m.Vault, w.mine), expire_files_after_days=theirs)
        first.commit()
        _service(late).set_file_expiry(vault, expire_files_after_days=mine)
        late.commit()
    assert _stands(w)[0] == (mine or None)


def test_a_change_of_the_days_keeps_the_deadline(w):  # noqa: F811
    """Expiry was on and stays on: what was given stands, and what is past it goes. Mutation: the deadlines taken off at
    any change: a file that is to be deleted stays for good, caught."""
    _due(w, -1)
    with w.factory() as db:
        assert _service(db).set_file_expiry(db.get(m.Vault, w.mine), expire_files_after_days=30) == 0
        db.commit()
    assert _stands(w)[1] is not None
    assert file_expiry.sweep_once() == 1 and _live(w, w.old) == 0
