"""An account deleted while a folder it asked to delete is on its way, on a real PostgreSQL in a throwaway container
(docker): the files that went are recorded, under the name the account had, over the web and over SFTP. The record
named the account itself: the web answered with an internal error and SFTP said nothing, and no row told of the files.
The same for a deletion that is done when the account goes, before it is recorded.
Mutation: the record written with ``user`` alone, or ``began_as`` left out of rmdir, in either record."""
import contextlib
import inspect
import uuid
from types import SimpleNamespace

import paramiko
import pytest
from fastapi import HTTPException
from sqlalchemy import text

from test_two_at_once_pg import _person, _request, engine, person, sessions  # noqa: F401
from _async_run import run_coroutine
from app.api import api_server as api
from app.core import kept_chats, kept_tables, models as m, vault_access
from app.core.authorization import PermissionService
from app.core.config import settings
from app.services import security_monitor
from app.sftp import sftp_server

pytestmark = [pytest.mark.unit, pytest.mark.docker]


@pytest.fixture
def world(sessions, person, tmp_path, monkeypatch):                                          # noqa: F811
    """A folder of four files in another person's vault, and ``shut_out(after)``: a question that deletes the account
    of whoever deletes it once ``after`` files went, and says from then on that they may not go on."""
    monkeypatch.setattr(settings, "file_storage_path", str(tmp_path))
    monkeypatch.setattr(vault_access, "_due", lambda *a: False)
    monkeypatch.setattr(PermissionService, "can_access_vault", lambda *a, **k: True)
    monkeypatch.setattr(PermissionService, "require_vault_permission", lambda *a, **k: None)
    told = []                                           # what happens when the deletion is counted, before its record
    monkeypatch.setattr(security_monitor, "get_security_monitor", lambda db: SimpleNamespace(
        record_file_deletion=lambda *a, **k: [f() for f in told]))
    who = _person(sessions)
    vault, folder = uuid.uuid4(), uuid.uuid4()
    with sessions() as db:
        kept_tables.install(db)
        kept_chats.install(db)
        name = db.get(m.User, who).username
        db.add(m.Vault(id=vault, name="v", owner_id=person, total_size_bytes=4, file_count=4))
        db.flush()
        db.add(m.Folder(id=folder, vault_id=vault, name="old"))
        db.flush()
        for n in range(4):
            (tmp_path / f"blob{n}").write_bytes(b"x")
            db.add(m.File(id=uuid.uuid4(), vault_id=vault, folder_id=folder, name=str(n), size_bytes=1,
                          storage_path=f"blob{n}"))
        db.commit()

    def shut_out(after):
        def stands():
            with sessions() as other:
                gone = 4 - other.query(m.File).filter_by(vault_id=vault).count()
                if gone >= after:
                    other.execute(text(f"DELETE FROM users WHERE id = '{who}'"))
                    other.commit()
                    return False
            return True
        return stands

    def recorded():
        with sessions() as db:
            assert db.get(m.User, who) is None, "the account still stands: the test shows nothing"
            (row,) = db.query(m.AuditLog).filter_by(action="folder_delete", resource_id=str(folder)).all()
            return row.status, row.username, row.user_id, row.details.get("files_deleted"), row.details.get("files_left")
    return SimpleNamespace(told=told, who=who, name=name, vault=vault, folder=folder, shut_out=shut_out, recorded=recorded)


@pytest.mark.parametrize("done", [False, True], ids=["part way", "all of it gone"])
def test_over_the_web(sessions, world, monkeypatch, done):                                   # noqa: F811
    stands = world.shut_out(after=2)
    if done:
        world.told.append(stands)
        stands = lambda: True  # noqa: E731

    def admitted_again(db, *a):
        if not stands():
            raise HTTPException(status_code=401, detail="Session has been terminated")
        return db.get(m.User, world.who), None
    monkeypatch.setattr(api, "_admitted_again", admitted_again)
    monkeypatch.setattr(api, "_bearer_credentials", lambda request: SimpleNamespace(credentials="x"))

    def delete():
        with sessions() as db:
            return run_coroutine(inspect.unwrap(api.delete_folder)(
                vault_id=world.vault, folder_id=world.folder, request=_request(),
                current_user=db.get(m.User, world.who), db=db, x_vault_password=None))
    if done:
        assert "deleted" in delete()["message"]
        assert world.recorded() == ("success", world.name, None, None, None)
        return
    with pytest.raises(HTTPException) as answered:
        delete()
    assert answered.value.status_code == 401, answered.value.detail
    assert world.recorded() == ("failure", world.name, None, 2, 2)


@pytest.mark.parametrize("done", [False, True], ids=["part way", "all of it gone"])
def test_over_sftp(sessions, world, monkeypatch, done):                                      # noqa: F811
    stands = world.shut_out(after=2)
    if done:
        world.told.append(stands)
        stands = lambda: True  # noqa: E731

    @contextlib.contextmanager
    def session():
        with sessions() as db:
            yield db
    monkeypatch.setattr(sftp_server, "get_db_context", session)
    interface = sftp_server.SFTPServerInterface(server=object())
    interface._check_session_valid = stands
    interface._load_principal = lambda db: db.get(m.User, world.who)
    interface._resolve_vault = lambda service, user, segment: service.db.get(m.Vault, world.vault)
    interface._has_cap = lambda user, vault_id, cap: True
    interface._resolve_folder = lambda db, vault_id, segments: world.folder
    interface._scope_ok_folder = lambda db, user, vault_id, folder_id: True
    answer = interface.rmdir("/v/old")
    if done:
        assert (answer, world.recorded()) == (paramiko.SFTP_OK, ("success", world.name, None, None, None))
        return
    assert answer == paramiko.SFTP_PERMISSION_DENIED
    assert world.recorded() == ("failure", world.name, None, 2, 2)
